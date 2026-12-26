//! OS service lifecycle primitives (`launchd` / `systemd --user`), read-only UDS `HELLO`
//! mismatch probing, and PIN-free verified stop/start helpers shared between `cortex service`
//! and `cortex upgrade --restart-service`.
//!
//! **Caller invariant:** `stop_installed_service_verified`, `start_installed_service_verified`,
//! and `restart_installed_service_verified` do NOT perform `/dev/tty` human presence checks.
//! Every mutating CLI caller MUST verify human non-subagent ancestry and `/dev/tty` PIN first.

#![forbid(unsafe_code)]

use super::common::resolve_cortex_home_dir;
use super::service_cmd::{
    LINUX_SYSTEMD_SERVICE_NAME, LINUX_SYSTEMD_SOCKET_NAME, MACOS_LAUNCHD_LABEL, ServicePlatform,
};
pub use super::service_cmd::{
    inspect_installed_service_bin, parse_macos_plist_program_bin, parse_systemd_exec_start_bin,
    service_unit_bin_differs_from_current,
};
pub use super::upgrade_restart::{
    refresh_installed_service_units_verified, resolve_service_bin,
    write_refreshed_service_units_nofollow,
};
use crate::ipc::{
    ClientConnectOptions, HelloFrame, IpcClient, PROTOCOL_VERSION, SCHEMA_VERSION,
    compute_binary_build_hash,
};
use crate::neural_embed::artifacts::detect_expected_local_model_id;
use cortex_core::fs_safe::{create_dir_0700_nofollow, verify_no_symlink_chain_full};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub(crate) const SERVICE_SOCKET_POLL_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const SERVICE_START_SOCKET_POLL_TIMEOUT: Duration = Duration::from_secs(8);
pub(crate) const SERVICE_SOCKET_POLL_INTERVAL: Duration = Duration::from_millis(50);
pub(crate) const GRACEFUL_UDS_SHUTDOWN_WAIT: Duration = Duration::from_millis(500);
const DEAD_CHILD_GRACE_WINDOW: Duration = Duration::from_millis(250);
const HELLO_PROBE_TIMEOUT: Duration = Duration::from_millis(800);

pub(crate) const fn socket_poll_timeout_for(want_listening: bool) -> Duration {
    if want_listening {
        SERVICE_START_SOCKET_POLL_TIMEOUT
    } else {
        SERVICE_SOCKET_POLL_TIMEOUT
    }
}

/// Result of a strictly read-only UDS `HELLO` mismatch probe (`<= 1s` timeout).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceHelloProbe {
    pub daemon_listening: bool,
    pub hello_ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mismatch_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Kernel-authenticated listening peer identity on a UDS socket (`PID` + OS start-time token).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketPeerIdentity {
    pub pid: u32,
    pub start_time_token: Option<u64>,
}

/// Verify `socket_path` has zero non-OS symlink components along its full path chain and, if
/// present on disk, is a Unix domain socket rather than a symlink or regular file.
pub fn verify_socket_path_safe(socket_path: &Path) -> Result<(), String> {
    verify_no_symlink_chain_full(socket_path)?;
    match fs::symlink_metadata(socket_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_socket() => Err(format!(
            "POLICY_TAMPER_DETECTED: refusing non-socket daemon path `{}`",
            socket_path.display()
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed inspecting daemon socket `{}`: {e}",
            socket_path.display()
        )),
    }
}

pub(crate) fn is_socket_listening(socket_path: &Path) -> bool {
    verify_socket_path_safe(socket_path).is_ok() && UnixStream::connect(socket_path).is_ok()
}

/// Probe the kernel-authenticated listening peer identity on `socket_path`, verifying zero
/// symlink chain tampering, Unix socket type, matching effective UID, and a valid PID (`2..=i32::MAX`).
pub fn probe_socket_peer_identity(socket_path: &Path) -> Option<SocketPeerIdentity> {
    if verify_socket_path_safe(socket_path).is_err() {
        return None;
    }
    let stream = UnixStream::connect(socket_path).ok()?;
    let creds = cortex_sys::uds::peer_credentials(stream.as_raw_fd()).ok()?;
    if creds.uid != crate::ipc::current_euid() {
        return None;
    }
    let pid = creds.pid.filter(|&p| p > 1 && p <= i32::MAX as u32)?;
    let start_time_token = cortex_sys::proc::read_proc_info(pid)
        .ok()
        .and_then(|info| info.start_time_token);
    Some(SocketPeerIdentity {
        pid,
        start_time_token,
    })
}

pub(crate) fn is_same_socket_peer(cur: SocketPeerIdentity, prev: SocketPeerIdentity) -> bool {
    if cur.pid != prev.pid {
        return false;
    }
    match (cur.start_time_token, prev.start_time_token) {
        (Some(cur_st), Some(prev_st)) => cur_st == prev_st,
        // Fail closed when start-time tokens are unavailable so an un-restarted same-PID peer
        // is never treated as a fresh process.
        _ => true,
    }
}

/// Parse the spawned PID printed by `launchctl kickstart -p` / `-kp`
/// (`service spawned with pid: <PID>`), strictly bounding `2..=i32::MAX`.
pub(crate) fn parse_launchctl_kickstart_pid(stdout: &str) -> Option<u32> {
    const MARKER: &str = "spawned with pid:";
    for line in stdout.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(idx) = lower.find(MARKER) {
            let tail = &line[idx + MARKER.len()..];
            if let Some(tok) = tail.split_whitespace().next()
                && let Ok(pid) = tok.parse::<u32>()
                && pid > 1
                && pid <= i32::MAX as u32
            {
                return Some(pid);
            }
        }
    }
    None
}

fn is_pid_definitely_dead(pid: u32) -> bool {
    matches!(
        cortex_sys::proc::probe_process_alive(pid),
        Err(ref e) if e.raw_os_error() == Some(libc::ESRCH) || e.kind() == io::ErrorKind::NotFound
    )
}

/// Poll until `socket_path` is bound by a kernel-verified EUID listener (matching `expected_pid`
/// when provided), failing fast if an explicitly spawned child exits without leaving a distinct
/// live listener. Rejects pre-existing `previous_peer` if `expected_pid` died so a stray
/// standalone daemon cannot cause false `OK` readiness.
pub(crate) fn poll_socket_started_until(
    socket_path: &Path,
    expected_pid: Option<u32>,
    previous_peer: Option<SocketPeerIdentity>,
    timeout: Duration,
    interval: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    let mut dead_since: Option<Instant> = None;
    loop {
        let cur_peer = probe_socket_peer_identity(socket_path);
        let ready = match (expected_pid, cur_peer) {
            (Some(exp), Some(cur)) => {
                cur.pid == exp
                    || (is_pid_definitely_dead(exp)
                        && previous_peer.is_none_or(|prev| !is_same_socket_peer(cur, prev)))
            }
            (None, Some(cur)) => {
                previous_peer.is_none_or(|prev| !is_same_socket_peer(cur, prev))
            }
            (_, None) => false,
        };
        if ready {
            return true;
        }
        if let Some(exp) = expected_pid
            && is_pid_definitely_dead(exp)
        {
            let since = *dead_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= DEAD_CHILD_GRACE_WINDOW {
                return false;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(interval);
    }
}

/// Poll until `socket_path` is bound by a freshly restarted daemon distinct from `previous_peer`
/// (never accepting an un-restarted process with the same `(pid, start_time_token)`, and failing
/// fast if `expected_pid` exits without handing off to a distinct replacement listener).
pub(crate) fn poll_socket_restarted_until(
    socket_path: &Path,
    expected_pid: Option<u32>,
    previous_peer: Option<SocketPeerIdentity>,
    timeout: Duration,
    interval: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    let mut dead_since: Option<Instant> = None;
    loop {
        let cur_peer = probe_socket_peer_identity(socket_path);
        let distinct_cur = cur_peer.filter(|&cur| {
            previous_peer.is_none_or(|prev| !is_same_socket_peer(cur, prev))
        });
        let expected_is_stale_same_pid =
            expected_pid.is_some_and(|exp| previous_peer.is_some_and(|prev| prev.pid == exp));

        let ready = match (expected_pid, distinct_cur) {
            (Some(_), Some(_)) if expected_is_stale_same_pid => true,
            (Some(exp), Some(cur)) => cur.pid == exp || is_pid_definitely_dead(exp),
            (None, Some(_)) => true,
            (_, None) => false,
        };
        if ready {
            return true;
        }
        if let Some(exp) = expected_pid
            && !expected_is_stale_same_pid
            && is_pid_definitely_dead(exp)
        {
            let since = *dead_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= DEAD_CHILD_GRACE_WINDOW {
                return false;
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(interval);
    }
}

pub(crate) fn poll_socket_listening_until(
    socket_path: &Path,
    expected_listening: bool,
    timeout: Duration,
    interval: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let listening = is_socket_listening(socket_path);
        if listening == expected_listening || Instant::now() >= deadline {
            return listening;
        }
        std::thread::sleep(interval);
    }
}

/// Verify every existing service unit path and its ancestor chain are regular non-symlink paths.
pub fn verify_service_units_regular(unit_paths: &[PathBuf]) -> Result<(), String> {
    for p in unit_paths {
        verify_no_symlink_chain_full(p)?;
        match fs::symlink_metadata(p) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing non-regular service unit path `{}`",
                    p.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("failed inspecting service unit `{}`: {e}", p.display())),
        }
    }
    Ok(())
}

/// Extract a known daemon/client `HELLO` mismatch error code from an IPC rejection message.
pub fn classify_hello_mismatch_code(err_msg: &str) -> Option<String> {
    ["BUILD_HASH_MISMATCH", "SCHEMA_VERSION_MISMATCH", "VERSION_MISMATCH"]
        .into_iter()
        .find(|code| err_msg.contains(code))
        .map(str::to_string)
}

/// Strictly read-only UDS `HELLO` probe (`<= 1s` timeout) surfacing `VERSION_MISMATCH`,
/// `BUILD_HASH_MISMATCH`, or `SCHEMA_VERSION_MISMATCH` without invoking `IpcRequest::Status`.
pub fn probe_daemon_hello_mismatch(socket_path: &Path, workspace_dir: &Path) -> ServiceHelloProbe {
    let offline = |daemon_listening, detail| ServiceHelloProbe {
        daemon_listening,
        hello_ok: false,
        mismatch_code: None,
        detail,
    };
    if !is_socket_listening(socket_path) {
        return offline(false, None);
    }
    let Ok(rt) = crate::runtime_init::build_current_thread_tokio_runtime() else {
        return offline(true, Some("failed creating tokio runtime for HELLO probe".to_string()));
    };
    let opts = ClientConnectOptions {
        socket_path: socket_path.to_path_buf(),
        workspace_dir: workspace_dir.to_path_buf(),
        requested_egress_mode: std::env::var("CORTEX_EGRESS_MODE").ok(),
        local_endpoint_verified: false,
        origin_trace_id: None,
        timeout: HELLO_PROBE_TIMEOUT,
    };
    let (sock, ws) = (socket_path.to_path_buf(), workspace_dir.to_path_buf());
    let res = rt.block_on(async move {
        match IpcClient::connect(&opts).await {
            Ok(_) => Ok(()),
            Err(e) => {
                let msg = e.to_string();
                if classify_hello_mismatch_code(&msg).is_some() {
                    return Err(msg);
                }
                let fallback = HelloFrame {
                    version: PROTOCOL_VERSION.to_string(),
                    build_hash: compute_binary_build_hash().to_string(),
                    schema_version: SCHEMA_VERSION.to_string(),
                    model_id: detect_expected_local_model_id(&resolve_cortex_home_dir()).to_string(),
                    canonical_workspace_root: ws.to_string_lossy().into_owned(),
                    ws_cap_token: String::new(),
                    egress_mode: Some("cloud_llm".to_string()),
                    origin_trace_id: None,
                };
                match IpcClient::connect_with_custom_hello(&sock, fallback, HELLO_PROBE_TIMEOUT).await {
                    Ok(_) => Ok(()),
                    Err(pe) if classify_hello_mismatch_code(&pe.to_string()).is_some() => Err(pe.to_string()),
                    Err(_) => Err(msg),
                }
            }
        }
    });
    match res {
        Ok(()) => ServiceHelloProbe { daemon_listening: true, hello_ok: true, mismatch_code: None, detail: None },
        Err(msg) => ServiceHelloProbe {
            daemon_listening: true,
            hello_ok: false,
            mismatch_code: classify_hello_mismatch_code(&msg),
            detail: Some(msg),
        },
    }
}

/// Attempt a graceful `0600` UDS `IpcRequest::Shutdown` before OS service stop (`DC-4`) so a
/// running `cortex serve` daemon flushes WAL, `CXSNAP35` snapshot, and `events.jsonl` cleanly.
pub fn try_graceful_uds_shutdown(
    socket_path: &Path,
    workspace_dir: Option<&Path>,
) -> Result<bool, String> {
    if !is_socket_listening(socket_path) {
        return Ok(false);
    }
    let ws = match workspace_dir {
        Some(w) => w.to_path_buf(),
        None => std::env::current_dir()
            .map_err(|e| format!("failed resolving current workspace for UDS shutdown: {e}"))?,
    };
    let rt = crate::runtime_init::build_current_thread_tokio_runtime()
        .map_err(|e| format!("failed creating tokio runtime for UDS shutdown: {e}"))?;
    let opts = ClientConnectOptions {
        socket_path: socket_path.to_path_buf(),
        workspace_dir: ws,
        requested_egress_mode: std::env::var("CORTEX_EGRESS_MODE").ok(),
        local_endpoint_verified: false,
        origin_trace_id: None,
        timeout: SERVICE_SOCKET_POLL_TIMEOUT,
    };
    rt.block_on(async move {
        let mut client = IpcClient::connect(&opts)
            .await
            .map_err(|e| format!("UDS shutdown connect failed: {e}"))?;
        client
            .request_shutdown()
            .await
            .map_err(|e| format!("UDS shutdown RPC failed: {e}"))
    })?;
    let _ = poll_socket_listening_until(
        socket_path,
        false,
        GRACEFUL_UDS_SHUTDOWN_WAIT,
        SERVICE_SOCKET_POLL_INTERVAL,
    );
    Ok(true)
}

/// Parse the active service `pid = <N>` line from `launchctl print gui/<uid>/<label>` output.
pub(crate) fn parse_launchctl_print_pid(stdout: &str) -> Option<u32> {
    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("pid")
            && let Some(val) = rest.trim_start().strip_prefix('=')
            && let Some(tok) = val.split_whitespace().next()
            && let Ok(pid) = tok.parse::<u32>()
            && pid > 1
            && pid <= i32::MAX as u32
        {
            return Some(pid);
        }
    }
    None
}

pub(crate) fn read_launchd_service_pid(domain_service: &str) -> Option<u32> {
    let out = Command::new("launchctl")
        .args(["print", domain_service])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    parse_launchctl_print_pid(&String::from_utf8_lossy(&out.stdout))
}

pub(crate) fn is_launchd_service_loaded(domain_service: &str) -> bool {
    Command::new("launchctl")
        .args(["print", domain_service])
        .output()
        .is_ok_and(|o| o.status.success())
}

pub(crate) fn wait_launchd_service_unloaded(
    domain_service: &str,
    timeout: Duration,
    interval: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !is_launchd_service_loaded(domain_service) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(interval);
    }
}

/// Check whether the OS service manager reports the CORTEX service unit as loaded/active.
pub fn is_service_unit_active(platform: ServicePlatform, uid: u32) -> bool {
    match platform {
        ServicePlatform::MacOsLaunchd => {
            is_launchd_service_loaded(&format!("gui/{uid}/{MACOS_LAUNCHD_LABEL}"))
        }
        ServicePlatform::LinuxSystemd => [LINUX_SYSTEMD_SERVICE_NAME, LINUX_SYSTEMD_SOCKET_NAME]
            .into_iter()
            .any(|u| {
                Command::new("systemctl")
                    .args(["--user", "is-active", "--quiet", u])
                    .status()
                    .is_ok_and(|s| s.success())
            }),
    }
}

pub(crate) fn launchd_bootout_clean(
    domain: &str,
    domain_service: &str,
    plist: &Path,
) -> Result<String, String> {
    let out = Command::new("launchctl")
        .args(["bootout", domain])
        .arg(plist)
        .output()
        .map_err(|e| format!("failed invoking `launchctl bootout`: {e}"))?;
    if out.status.success() {
        let _ = wait_launchd_service_unloaded(domain_service, SERVICE_SOCKET_POLL_TIMEOUT, SERVICE_SOCKET_POLL_INTERVAL);
        return Ok("launchd service stopped (bootout)".to_string());
    }
    if !is_launchd_service_loaded(domain_service) {
        return Ok("launchd service already unloaded".to_string());
    }
    let fb = Command::new("launchctl")
        .args(["bootout", domain_service])
        .output()
        .map_err(|e| format!("failed invoking fallback `launchctl bootout {domain_service}`: {e}"))?;
    if fb.status.success() || wait_launchd_service_unloaded(domain_service, SERVICE_SOCKET_POLL_TIMEOUT, SERVICE_SOCKET_POLL_INTERVAL) {
        return Ok("launchd service stopped (bootout)".to_string());
    }
    Err(format!(
        "`launchctl bootout {domain} {}` failed ({}; fallback: {})",
        plist.display(),
        String::from_utf8_lossy(&out.stderr).trim(),
        String::from_utf8_lossy(&fb.stderr).trim()
    ))
}

pub(crate) fn launchd_kickstart_in_place(
    domain_service: &str,
    kill_if_running: bool,
) -> Result<Option<u32>, String> {
    let flag = if kill_if_running { "-kp" } else { "-p" };
    let _ = Command::new("launchctl")
        .args(["enable", domain_service])
        .output();
    let ks = Command::new("launchctl")
        .args(["kickstart", flag, domain_service])
        .output()
        .map_err(|e| format!("failed invoking `launchctl kickstart {flag}`: {e}"))?;
    if ks.status.success() {
        let stdout = String::from_utf8_lossy(&ks.stdout);
        Ok(parse_launchctl_kickstart_pid(&stdout))
    } else {
        let stderr = String::from_utf8_lossy(&ks.stderr);
        let detail = if stderr.trim().is_empty() {
            String::from_utf8_lossy(&ks.stdout).trim().to_string()
        } else {
            stderr.trim().to_string()
        };
        Err(format!("`launchctl kickstart {flag} {domain_service}` failed ({detail})"))
    }
}

pub(crate) fn launchd_bootstrap_or_kickstart(
    domain: &str,
    domain_service: &str,
    plist: &Path,
    kill_if_running: bool,
) -> Result<(String, Option<u32>), String> {
    let flag = if kill_if_running { "-kp" } else { "-p" };
    let run_kickstart = || -> Result<(String, Option<u32>), String> {
        let pid = launchd_kickstart_in_place(domain_service, kill_if_running)?;
        let suffix = pid.map(|p| format!(", pid={p}")).unwrap_or_default();
        Ok((format!("launchd service started (kickstart {flag}{suffix})"), pid))
    };
    let _ = Command::new("launchctl")
        .args(["enable", domain_service])
        .output();
    if is_launchd_service_loaded(domain_service) {
        return run_kickstart();
    }
    let mut boot = Command::new("launchctl")
        .args(["bootstrap", domain])
        .arg(plist)
        .output()
        .map_err(|e| format!("failed invoking `launchctl bootstrap`: {e}"))?;
    if !boot.status.success() {
        if is_launchd_service_loaded(domain_service) {
            return run_kickstart();
        }
        std::thread::sleep(Duration::from_millis(250));
        boot = Command::new("launchctl")
            .args(["bootstrap", domain])
            .arg(plist)
            .output()
            .map_err(|e| format!("failed invoking `launchctl bootstrap`: {e}"))?;
    }
    if boot.status.success() {
        Ok(("launchd service started (bootstrap)".to_string(), None))
    } else {
        Err(format!(
            "`launchctl bootstrap {domain} {}` failed ({})",
            plist.display(),
            String::from_utf8_lossy(&boot.stderr).trim()
        ))
    }
}

fn run_systemctl_user_verb(
    verb: &str,
    socket_path: &Path,
    want_listening: bool,
    graceful: bool,
) -> Result<(String, bool), String> {
    let out = Command::new("systemctl")
        .args(["--user", verb, LINUX_SYSTEMD_SOCKET_NAME, LINUX_SYSTEMD_SERVICE_NAME])
        .output()
        .map_err(|e| format!("failed invoking `systemctl --user {verb}`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`systemctl --user {verb} {LINUX_SYSTEMD_SOCKET_NAME} {LINUX_SYSTEMD_SERVICE_NAME}` failed ({})",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let listening = if want_listening {
        poll_socket_started_until(
            socket_path,
            None,
            None,
            socket_poll_timeout_for(true),
            SERVICE_SOCKET_POLL_INTERVAL,
        )
    } else {
        poll_socket_listening_until(
            socket_path,
            false,
            socket_poll_timeout_for(false),
            SERVICE_SOCKET_POLL_INTERVAL,
        )
    };
    let prefix = if graceful { "graceful UDS shutdown + " } else { "" };
    Ok((format!("{prefix}systemctl --user {verb} completed"), listening))
}

fn launchd_target(unit_paths: &[PathBuf], uid: u32) -> Result<(String, String, &Path), String> {
    let plist = unit_paths
        .first()
        .ok_or_else(|| "no launchd plist unit path provided".to_string())?;
    Ok((format!("gui/{uid}"), format!("gui/{uid}/{MACOS_LAUNCHD_LABEL}"), plist.as_path()))
}

/// Stop an installed OS service cleanly (PIN-free; caller MUST have verified `/dev/tty` PIN).
pub fn stop_installed_service_verified(
    platform: ServicePlatform,
    unit_paths: &[PathBuf],
    socket_path: &Path,
    workspace_dir: Option<&Path>,
    uid: u32,
) -> Result<(String, bool), String> {
    verify_service_units_regular(unit_paths)?;
    verify_socket_path_safe(socket_path)?;
    let graceful = try_graceful_uds_shutdown(socket_path, workspace_dir).unwrap_or(false);
    match platform {
        ServicePlatform::MacOsLaunchd => {
            let (domain, domain_service, plist) = launchd_target(unit_paths, uid)?;
            let detail = launchd_bootout_clean(&domain, &domain_service, plist)?;
            let listening = poll_socket_listening_until(socket_path, false, SERVICE_SOCKET_POLL_TIMEOUT, SERVICE_SOCKET_POLL_INTERVAL);
            let prefix = if graceful { "graceful UDS shutdown + " } else { "" };
            Ok((format!("{prefix}{detail}"), listening))
        }
        ServicePlatform::LinuxSystemd => run_systemctl_user_verb("stop", socket_path, false, graceful),
    }
}

/// Start an installed OS service cleanly (PIN-free; caller MUST have verified `/dev/tty` PIN).
pub fn start_installed_service_verified(
    platform: ServicePlatform,
    unit_paths: &[PathBuf],
    cortex_home: &Path,
    socket_path: &Path,
    uid: u32,
) -> Result<(String, bool), String> {
    verify_service_units_regular(unit_paths)?;
    verify_socket_path_safe(socket_path)?;
    create_dir_0700_nofollow(&cortex_home.join("run"))
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed creating 0700 run dir: {e}"))?;
    match platform {
        ServicePlatform::MacOsLaunchd => {
            let (domain, domain_service, plist) = launchd_target(unit_paths, uid)?;
            let was_loaded = is_launchd_service_loaded(&domain_service);
            let previous_peer = probe_socket_peer_identity(socket_path);
            if !was_loaded && let Some(prev) = previous_peer {
                return Err(format!(
                    "daemon socket `{}` is already held by standalone process PID {}; stop it first (`cortex serve --stop`) before starting the launchd service",
                    socket_path.display(),
                    prev.pid
                ));
            }
            let (detail, spawned_pid) =
                launchd_bootstrap_or_kickstart(&domain, &domain_service, plist, false)?;
            let effective_expected_pid = spawned_pid
                .or_else(|| was_loaded.then(|| read_launchd_service_pid(&domain_service)).flatten());
            let listening = poll_socket_started_until(
                socket_path,
                effective_expected_pid,
                previous_peer,
                SERVICE_START_SOCKET_POLL_TIMEOUT,
                SERVICE_SOCKET_POLL_INTERVAL,
            );
            Ok((detail, listening))
        }
        ServicePlatform::LinuxSystemd => run_systemctl_user_verb("start", socket_path, true, false),
    }
}

/// Restart an installed OS service cleanly (PIN-free; caller MUST have verified `/dev/tty` PIN).
///
/// On macOS `launchd`, when the service is already loaded, restarts in-place via
/// `launchctl kickstart -kp` so `launchd` delivers `SIGTERM` (triggering graceful WAL/snapshot
/// flush in `cortex serve`) and respawns the daemon without unregistering the LaunchAgent from
/// macOS Background Task Management. Falls back to `bootout` + `bootstrap` if the service is
/// unloaded or in-place kickstart fails, verifying a distinct restarted peer across every path.
pub fn restart_installed_service_verified(
    platform: ServicePlatform,
    unit_paths: &[PathBuf],
    cortex_home: &Path,
    socket_path: &Path,
    workspace_dir: Option<&Path>,
    uid: u32,
) -> Result<(String, bool), String> {
    verify_service_units_regular(unit_paths)?;
    verify_socket_path_safe(socket_path)?;
    create_dir_0700_nofollow(&cortex_home.join("run"))
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed creating 0700 run dir: {e}"))?;
    match platform {
        ServicePlatform::MacOsLaunchd => {
            let (domain, domain_service, plist) = launchd_target(unit_paths, uid)?;
            let previous_peer = probe_socket_peer_identity(socket_path);
            if is_launchd_service_loaded(&domain_service) {
                match launchd_kickstart_in_place(&domain_service, true) {
                    Ok(spawned_pid) => {
                        let listening = poll_socket_restarted_until(
                            socket_path,
                            spawned_pid,
                            previous_peer,
                            SERVICE_START_SOCKET_POLL_TIMEOUT,
                            SERVICE_SOCKET_POLL_INTERVAL,
                        );
                        let pid_note = spawned_pid
                            .map(|p| format!(", pid={p}"))
                            .unwrap_or_default();
                        return Ok((
                            format!("restarted in-place (launchd kickstart -kp{pid_note})"),
                            listening,
                        ));
                    }
                    Err(ks_err) => {
                        let graceful =
                            try_graceful_uds_shutdown(socket_path, workspace_dir).unwrap_or(false);
                        let _ = launchd_bootout_clean(&domain, &domain_service, plist);
                        let _ = poll_socket_listening_until(
                            socket_path,
                            false,
                            SERVICE_SOCKET_POLL_TIMEOUT,
                            SERVICE_SOCKET_POLL_INTERVAL,
                        );
                        let (start_detail, spawned_pid) = launchd_bootstrap_or_kickstart(
                            &domain,
                            &domain_service,
                            plist,
                            true,
                        )
                        .map_err(|boot_err| {
                            format!("{ks_err}; bootout/bootstrap fallback failed: {boot_err}")
                        })?;
                        let listening = poll_socket_restarted_until(
                            socket_path,
                            spawned_pid,
                            previous_peer,
                            SERVICE_START_SOCKET_POLL_TIMEOUT,
                            SERVICE_SOCKET_POLL_INTERVAL,
                        );
                        let prefix = if graceful {
                            "graceful UDS shutdown + restarted"
                        } else {
                            "restarted"
                        };
                        return Ok((format!("{prefix} ({start_detail})"), listening));
                    }
                }
            }
            let graceful = try_graceful_uds_shutdown(socket_path, workspace_dir).unwrap_or(false);
            let _ = poll_socket_listening_until(
                socket_path,
                false,
                SERVICE_SOCKET_POLL_TIMEOUT,
                SERVICE_SOCKET_POLL_INTERVAL,
            );
            let (start_detail, spawned_pid) =
                launchd_bootstrap_or_kickstart(&domain, &domain_service, plist, true)?;
            let listening = poll_socket_restarted_until(
                socket_path,
                spawned_pid,
                previous_peer,
                SERVICE_START_SOCKET_POLL_TIMEOUT,
                SERVICE_SOCKET_POLL_INTERVAL,
            );
            let prefix = if graceful {
                "graceful UDS shutdown + restarted"
            } else {
                "restarted"
            };
            Ok((format!("{prefix} ({start_detail})"), listening))
        }
        ServicePlatform::LinuxSystemd => {
            let graceful = try_graceful_uds_shutdown(socket_path, workspace_dir).unwrap_or(false);
            run_systemctl_user_verb("restart", socket_path, true, graceful)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_start_socket_poll_timeout_is_8s_and_stop_stays_2s() {
        assert_eq!(SERVICE_START_SOCKET_POLL_TIMEOUT, Duration::from_secs(8));
        assert_eq!(SERVICE_SOCKET_POLL_TIMEOUT, Duration::from_secs(2));
        assert_eq!(socket_poll_timeout_for(true), Duration::from_secs(8));
        assert_eq!(socket_poll_timeout_for(false), Duration::from_secs(2));
        assert!(SERVICE_START_SOCKET_POLL_TIMEOUT > SERVICE_SOCKET_POLL_TIMEOUT);
    }

    #[test]
    fn parse_launchctl_kickstart_pid_handles_valid_and_adversarial_outputs() {
        assert_eq!(
            parse_launchctl_kickstart_pid("service spawned with pid: 48291\n"),
            Some(48291)
        );
        assert_eq!(
            parse_launchctl_kickstart_pid(
                "terminating old pid: 1111\nService Spawned With PID:   9012  \n"
            ),
            Some(9012)
        );
        // Must ignore non-spawned `pid:` lines and reject PIDs <= 1 or > i32::MAX.
        assert_eq!(parse_launchctl_kickstart_pid("terminating pid: 48291\n"), None);
        assert_eq!(parse_launchctl_kickstart_pid("service spawned with pid: 1\n"), None);
        assert_eq!(parse_launchctl_kickstart_pid("service spawned with pid: 0\n"), None);
        assert_eq!(
            parse_launchctl_kickstart_pid(&format!(
                "service spawned with pid: {}\n",
                (i32::MAX as u64) + 1
            )),
            None
        );
        assert_eq!(parse_launchctl_kickstart_pid("service spawned with pid: abc\n"), None);
        assert_eq!(parse_launchctl_kickstart_pid(""), None);

        assert_eq!(
            parse_launchctl_print_pid("\tstate = running\n\tpid = 54321\n"),
            Some(54321)
        );
        assert_eq!(parse_launchctl_print_pid("\tpid = 1\n"), None);
        assert_eq!(parse_launchctl_print_pid("\tstate = not running\n"), None);
    }

    #[test]
    fn socket_peer_identity_symlink_chain_and_restarted_poll_enforce_invariants() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = PathBuf::from(format!(
            "/tmp/cx-svc-pid-{}-{}",
            std::process::id(),
            &nonce[..8]
        ));
        let _ = fs::remove_dir_all(&root);
        let real_dir = root.join("real");
        fs::create_dir_all(&real_dir).expect("mkdir real");

        let sock = real_dir.join("daemon.sock");
        assert!(verify_socket_path_safe(&sock).is_ok());
        assert_eq!(probe_socket_peer_identity(&sock), None);

        // Regular file at socket path fails closed with POLICY_TAMPER_DETECTED.
        let reg_file = real_dir.join("not-a-sock");
        fs::write(&reg_file, b"decoy").expect("write decoy");
        assert!(
            verify_socket_path_safe(&reg_file)
                .unwrap_err()
                .contains("POLICY_TAMPER_DETECTED")
        );

        let listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind uds");
        let my_peer = probe_socket_peer_identity(&sock).expect("live peer identity");
        assert_eq!(my_peer.pid, std::process::id());

        // Leaf symlink AND symlinked ancestor directory both fail closed.
        let leaf_link = real_dir.join("link.sock");
        std::os::unix::fs::symlink(&sock, &leaf_link).expect("symlink leaf sock");
        assert!(verify_socket_path_safe(&leaf_link).is_err());
        assert_eq!(probe_socket_peer_identity(&leaf_link), None);

        let dir_link = root.join("dir-link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).expect("symlink ancestor dir");
        let via_dir_link = dir_link.join("daemon.sock");
        assert!(
            verify_socket_path_safe(&via_dir_link)
                .unwrap_err()
                .contains("POLICY_TAMPER_DETECTED")
        );
        assert_eq!(probe_socket_peer_identity(&via_dir_link), None);

        // Matching expected_pid distinct from previous_peer succeeds immediately.
        let distinct_prev = SocketPeerIdentity {
            pid: my_peer.pid.saturating_add(1000),
            start_time_token: my_peer.start_time_token.map(|t| t.saturating_sub(1)),
        };
        assert!(poll_socket_restarted_until(
            &sock,
            Some(my_peer.pid),
            Some(distinct_prev),
            Duration::from_millis(200),
            Duration::from_millis(20),
        ));

        // Un-restarted same peer MUST fail even if expected_pid == previous_peer.pid.
        assert!(!poll_socket_restarted_until(
            &sock,
            Some(my_peer.pid),
            Some(my_peer),
            Duration::from_millis(80),
            Duration::from_millis(20),
        ));

        // Stale previous_peer without PID change times out cleanly.
        assert!(!poll_socket_restarted_until(
            &sock,
            None,
            Some(my_peer),
            Duration::from_millis(80),
            Duration::from_millis(20),
        ));

        // Distinct new PID with dead expected_pid (KeepAlive handoff) succeeds.
        assert!(poll_socket_restarted_until(
            &sock,
            Some(i32::MAX as u32),
            Some(distinct_prev),
            Duration::from_millis(200),
            Duration::from_millis(20),
        ));

        // Same-PID reuse with DIFFERENT start_time_token is accepted as distinct.
        if let Some(cur_st) = my_peer.start_time_token {
            let reused_prev = SocketPeerIdentity {
                pid: my_peer.pid,
                start_time_token: Some(cur_st.saturating_sub(100)),
            };
            assert!(!is_same_socket_peer(my_peer, reused_prev));
        }

        // Idempotent start poll succeeds for live EUID listener, rejects pre-existing standalone
        // peer when spawned child dies, and fails fast on closed socket + dead PID.
        assert!(poll_socket_started_until(
            &sock,
            Some(my_peer.pid),
            None,
            Duration::from_millis(200),
            Duration::from_millis(20),
        ));
        let start_dead = Instant::now();
        assert!(!poll_socket_started_until(
            &sock,
            Some(i32::MAX as u32),
            Some(my_peer),
            Duration::from_secs(4),
            Duration::from_millis(20),
        ));
        assert!(
            start_dead.elapsed() < Duration::from_secs(2),
            "dead expected_pid colliding with pre-existing standalone peer must fail fast"
        );
        drop(listener);
        let _ = fs::remove_file(&sock);
        let start = Instant::now();
        assert!(!poll_socket_restarted_until(
            &sock,
            Some(i32::MAX as u32),
            Some(distinct_prev),
            Duration::from_secs(4),
            Duration::from_millis(20),
        ));
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "dead expected_pid with absent socket should fail fast rather than waiting full timeout"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
