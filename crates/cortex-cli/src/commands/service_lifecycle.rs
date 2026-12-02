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
use crate::harnesses::io_safe::ensure_real_dir;
use crate::ipc::{
    ClientConnectOptions, HelloFrame, IpcClient, PROTOCOL_VERSION, SCHEMA_VERSION,
    compute_binary_build_hash,
};
use crate::neural_embed::artifacts::detect_expected_local_model_id;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

pub(crate) const SERVICE_SOCKET_POLL_TIMEOUT: Duration = Duration::from_secs(2);
pub(crate) const SERVICE_START_SOCKET_POLL_TIMEOUT: Duration = Duration::from_secs(8);
pub(crate) const SERVICE_SOCKET_POLL_INTERVAL: Duration = Duration::from_millis(50);
pub(crate) const GRACEFUL_UDS_SHUTDOWN_WAIT: Duration = Duration::from_millis(500);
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

pub(crate) fn is_socket_listening(socket_path: &Path) -> bool {
    fs::symlink_metadata(socket_path).is_ok_and(|m| !m.file_type().is_symlink())
        && UnixStream::connect(socket_path).is_ok()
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

/// Verify every existing service unit path is a regular non-symlink file (`O_NOFOLLOW` hygiene).
pub fn verify_service_units_regular(unit_paths: &[PathBuf]) -> Result<(), String> {
    for p in unit_paths {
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
    let Ok(rt) = crate::runtime_init::build_tokio_runtime(1) else {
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
    let rt = crate::runtime_init::build_tokio_runtime(1)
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

pub(crate) fn launchd_bootstrap_or_kickstart(
    domain: &str,
    domain_service: &str,
    plist: &Path,
    socket_path: &Path,
) -> Result<String, String> {
    let run_kickstart = || -> Result<String, String> {
        let ks = Command::new("launchctl")
            .args(["kickstart", "-k", domain_service])
            .output()
            .map_err(|e| format!("failed invoking `launchctl kickstart -k`: {e}"))?;
        if ks.status.success() {
            Ok("launchd service started (kickstart -k)".to_string())
        } else {
            Err(format!(
                "`launchctl kickstart -k {domain_service}` failed ({})",
                String::from_utf8_lossy(&ks.stderr).trim()
            ))
        }
    };
    if is_launchd_service_loaded(domain_service) {
        return run_kickstart();
    }
    if !is_socket_listening(socket_path)
        && fs::symlink_metadata(socket_path).is_ok_and(|m| m.file_type().is_socket())
    {
        let _ = fs::remove_file(socket_path);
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
        Ok("launchd service started (bootstrap)".to_string())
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
    let listening = poll_socket_listening_until(
        socket_path,
        want_listening,
        socket_poll_timeout_for(want_listening),
        SERVICE_SOCKET_POLL_INTERVAL,
    );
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
    ensure_real_dir(&cortex_home.join("run"))
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed creating run dir: {e}"))?;
    match platform {
        ServicePlatform::MacOsLaunchd => {
            let (domain, domain_service, plist) = launchd_target(unit_paths, uid)?;
            let detail = launchd_bootstrap_or_kickstart(&domain, &domain_service, plist, socket_path)?;
            let listening = poll_socket_listening_until(socket_path, true, SERVICE_START_SOCKET_POLL_TIMEOUT, SERVICE_SOCKET_POLL_INTERVAL);
            Ok((detail, listening))
        }
        ServicePlatform::LinuxSystemd => run_systemctl_user_verb("start", socket_path, true, false),
    }
}

/// Restart an installed OS service cleanly (PIN-free; caller MUST have verified `/dev/tty` PIN).
pub fn restart_installed_service_verified(
    platform: ServicePlatform,
    unit_paths: &[PathBuf],
    cortex_home: &Path,
    socket_path: &Path,
    workspace_dir: Option<&Path>,
    uid: u32,
) -> Result<(String, bool), String> {
    verify_service_units_regular(unit_paths)?;
    ensure_real_dir(&cortex_home.join("run"))
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed creating run dir: {e}"))?;
    let graceful = try_graceful_uds_shutdown(socket_path, workspace_dir).unwrap_or(false);
    match platform {
        ServicePlatform::MacOsLaunchd => {
            let (domain, domain_service, plist) = launchd_target(unit_paths, uid)?;
            let _ = launchd_bootout_clean(&domain, &domain_service, plist);
            let _ = poll_socket_listening_until(socket_path, false, SERVICE_SOCKET_POLL_TIMEOUT, SERVICE_SOCKET_POLL_INTERVAL);
            let start_detail = launchd_bootstrap_or_kickstart(&domain, &domain_service, plist, socket_path)?;
            let listening = poll_socket_listening_until(socket_path, true, SERVICE_START_SOCKET_POLL_TIMEOUT, SERVICE_SOCKET_POLL_INTERVAL);
            let prefix = if graceful { "graceful UDS shutdown + restarted" } else { "restarted" };
            Ok((format!("{prefix} ({start_detail})"), listening))
        }
        ServicePlatform::LinuxSystemd => run_systemctl_user_verb("restart", socket_path, true, graceful),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m1_service_start_socket_poll_timeout_is_8s_and_stop_stays_2s() {
        assert_eq!(SERVICE_START_SOCKET_POLL_TIMEOUT, Duration::from_secs(8));
        assert_eq!(SERVICE_SOCKET_POLL_TIMEOUT, Duration::from_secs(2));
        assert_eq!(socket_poll_timeout_for(true), Duration::from_secs(8));
        assert_eq!(socket_poll_timeout_for(false), Duration::from_secs(2));
        assert!(SERVICE_START_SOCKET_POLL_TIMEOUT > SERVICE_SOCKET_POLL_TIMEOUT);
    }
}
