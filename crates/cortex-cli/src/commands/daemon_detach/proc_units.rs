//! Verified peer process inspection, Linux zombie detection, root-owned `SIGTERM` signaling,
//! and OS service (`launchd` / `systemd --user`) socket-path conflict detection for detached
//! `cortex serve` lifecycle management.

#![forbid(unsafe_code)]

use super::super::common::resolve_canonical_preserving_tail;
use super::super::service_cmd::{
    LINUX_SYSTEMD_SERVICE_NAME, LINUX_SYSTEMD_SOCKET_NAME, ServicePlatform, build_service_units,
};
use super::super::service_lifecycle::{
    SocketPeerIdentity, is_service_unit_active, is_socket_listening,
};
use cortex_core::fs_safe::verify_no_symlink_chain_full;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_SERVICE_UNIT_BYTES: usize = 64 * 1024;
const SYSTEM_KILL_CANDIDATES: &[&str] = &["/bin/kill", "/usr/bin/kill"];

/// Strip a single trailing Linux `/proc/<pid>/exe` `" (deleted)"` suffix produced when a running
/// executable is replaced on disk during an upgrade or rebuild.
pub(crate) fn strip_linux_deleted_suffix(exe: &str) -> &str {
    exe.strip_suffix(" (deleted)").unwrap_or(exe)
}

/// Verify an OS `ProcInfo` record belongs to a same-EUID `cortex` executable with a valid PID.
/// Fails closed when `exe_path` is absent (never trusting spoofable `comm`).
pub fn is_verified_cortex_proc_info(
    info: &cortex_sys::proc::ProcInfo,
    expected_euid: u32,
) -> bool {
    if info.pid <= 1 || info.pid > i32::MAX as u32 || info.uid != expected_euid {
        return false;
    }
    let Some(ref exe) = info.exe_path else {
        return false;
    };
    let effective_exe = if cfg!(target_os = "linux") {
        strip_linux_deleted_suffix(exe)
    } else {
        exe.as_str()
    };
    Path::new(effective_exe)
        .file_name()
        .is_some_and(|name| name == OsStr::new("cortex"))
}

fn verify_root_system_bin_dir(dir: &Path) -> bool {
    let Ok(meta) = fs::metadata(dir) else {
        return false;
    };
    meta.is_dir() && meta.uid() == 0 && (meta.mode() & 0o022) == 0
}

/// Resolve a root-owned system `kill` binary strictly from `/bin/kill` or `/usr/bin/kill`
/// (supporting Alpine `/bin/kill -> /bin/busybox` and merged-`/usr` `/bin -> usr/bin` while
/// verifying root ownership and non-world-writable permissions on both parent and canonical target).
pub(super) fn resolve_system_kill_bin() -> Result<&'static Path, String> {
    for &cand in SYSTEM_KILL_CANDIDATES {
        let p = Path::new(cand);
        let Some(parent) = p.parent() else {
            continue;
        };
        if !verify_root_system_bin_dir(parent) {
            continue;
        }
        let Ok(canon) = fs::canonicalize(p) else {
            continue;
        };
        let in_system_bin = canon.parent().is_some_and(|cp| {
            (cp == Path::new("/bin") || cp == Path::new("/usr/bin"))
                && verify_root_system_bin_dir(cp)
        });
        if !in_system_bin {
            continue;
        }
        let Ok(meta) = fs::metadata(&canon) else {
            continue;
        };
        let mode = meta.mode() & 0o777;
        if meta.is_file() && meta.uid() == 0 && (mode & 0o111) != 0 && (mode & 0o022) == 0 {
            return Ok(p);
        }
    }
    Err(
        "verified root-owned system `kill` binary not found at `/bin/kill` or `/usr/bin/kill`"
            .to_string(),
    )
}

/// Extract the single-character process state (field 3, e.g. `'S'`, `'R'`, `'Z'`, `'X'`) from a
/// Linux `/proc/<pid>/stat` line, safely skipping arbitrary spaces and nested parentheses inside
/// field 2 `(comm)`.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_stat_state(stat_content: &str) -> Option<char> {
    let close_paren = stat_content.rfind(')')?;
    stat_content[close_paren + 1..].trim_start().chars().next()
}

/// Return `true` on Linux when `/proc/<pid>/stat` is absent (`ENOENT`/`ESRCH`) or reports a
/// terminated zombie/dead state (`'Z'`, `'X'`, `'x'`). On non-Linux hosts returns `false`.
fn is_linux_pid_zombie_or_dead(pid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let stat_path = format!("/proc/{pid}/stat");
        match cortex_core::fs_safe::read_to_string_nofollow(Path::new(&stat_path), 4096) {
            Ok(content) => matches!(
                parse_linux_proc_stat_state(&content),
                Some('Z' | 'X' | 'x')
            ),
            Err(e) => {
                e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        false
    }
}

/// Return `true` when `pid` (optionally pinned to `expected_start_time`) has exited, entered a
/// Linux zombie/dead state (all FDs and `flock`s released), or been replaced by a distinct
/// start-time token.
pub(super) fn is_peer_pid_exited(pid: u32, expected_start_time: Option<u64>) -> bool {
    if is_linux_pid_zombie_or_dead(pid) {
        return true;
    }
    match cortex_sys::proc::read_proc_info(pid) {
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => {
            true
        }
        Ok(now_info) => match (expected_start_time, now_info.start_time_token) {
            (Some(orig_st), Some(cur_st)) => orig_st != cur_st,
            _ => false,
        },
        Err(_) => false,
    }
}

pub(super) enum SignalAttempt {
    Sent,
    AlreadyExited,
}

pub(super) fn send_sigterm_to_verified_cortex_pid(
    pid: u32,
    expected_start_time: Option<u64>,
) -> Result<SignalAttempt, String> {
    if pid <= 1 || pid > i32::MAX as u32 || pid == std::process::id() {
        return Err(format!("refusing to signal invalid or self PID {pid}"));
    }
    if is_linux_pid_zombie_or_dead(pid) {
        return Ok(SignalAttempt::AlreadyExited);
    }
    let euid = crate::ipc::current_euid();
    let info = match cortex_sys::proc::read_proc_info(pid) {
        Ok(info) => info,
        Err(e)
            if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) =>
        {
            return Ok(SignalAttempt::AlreadyExited);
        }
        Err(e) => return Err(format!("failed inspecting daemon PID {pid}: {e}")),
    };
    // Check start-time identity BEFORE executable checks so concurrent exit + PID reuse returns
    // `AlreadyExited` instead of a spurious tamper error.
    if let (Some(exp_st), Some(cur_st)) = (expected_start_time, info.start_time_token)
        && exp_st != cur_st
    {
        return Ok(SignalAttempt::AlreadyExited);
    }
    if !is_verified_cortex_proc_info(&info, euid) {
        if is_peer_pid_exited(pid, expected_start_time) {
            return Ok(SignalAttempt::AlreadyExited);
        }
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing to signal PID {pid} (exe={}, uid={})",
            info.exe_path.as_deref().unwrap_or("unknown"),
            info.uid
        ));
    }
    let kill_bin = resolve_system_kill_bin()?;
    let out = Command::new(kill_bin)
        .env_clear()
        .stdin(Stdio::null())
        .args(["-s", "TERM", &pid.to_string()])
        .output()
        .map_err(|e| format!("failed invoking `{}`: {e}", kill_bin.display()))?;
    if out.status.success() {
        Ok(SignalAttempt::Sent)
    } else if is_peer_pid_exited(pid, expected_start_time) {
        Ok(SignalAttempt::AlreadyExited)
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "`{} -s TERM {pid}` failed ({})",
            kill_bin.display(),
            stderr.trim()
        ))
    }
}

/// Poll until `peer` has exited or entered a Linux zombie state (all FDs and `BoundSocketGuard`
/// `flock`s released) and `socket_path` is no longer listening.
pub(super) fn wait_peer_and_socket_stopped(
    socket_path: &Path,
    peer: Option<SocketPeerIdentity>,
    timeout: Duration,
    interval: Duration,
) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        let listening = is_socket_listening(socket_path);
        let peer_exited = peer.is_none_or(|p| is_peer_pid_exited(p.pid, p.start_time_token));
        if !listening && peer_exited {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(interval);
    }
}

fn same_canonical_path(a: &Path, b: &Path) -> bool {
    let ca = resolve_canonical_preserving_tail(a).unwrap_or_else(|| a.to_path_buf());
    let cb = resolve_canonical_preserving_tail(b).unwrap_or_else(|| b.to_path_buf());
    ca == cb
}

fn xml_unescape_basic(raw: &str) -> String {
    raw.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Extract all socket paths configured in a macOS LaunchAgent plist (`ProgramArguments` `--socket`
/// / `--socket=`, plus `EnvironmentVariables` `CORTEX_SOCKET_PATH` and `CORTEX_HOME/run/daemon.sock`).
pub(crate) fn parse_macos_plist_socket_paths(xml: &str) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some((_, after_key)) = xml.split_once("<key>ProgramArguments</key>")
        && let Some((_, after_arr)) = after_key.split_once("<array>")
        && let Some((array_body, _)) = after_arr.split_once("</array>")
    {
        let mut prev_was_socket_flag = false;
        let mut rest = array_body;
        while let Some((_, after_open)) = rest.split_once("<string>") {
            let Some((raw, after_close)) = after_open.split_once("</string>") else {
                break;
            };
            let val = xml_unescape_basic(raw.trim());
            if prev_was_socket_flag && !val.is_empty() {
                out.push(PathBuf::from(&val));
                prev_was_socket_flag = false;
            } else if let Some(inline) = val.strip_prefix("--socket=") {
                if !inline.is_empty() {
                    out.push(PathBuf::from(inline));
                }
                prev_was_socket_flag = false;
            } else {
                prev_was_socket_flag = val == "--socket";
            }
            rest = after_close;
        }
    }

    if let Some((_, after_env)) = xml.split_once("<key>EnvironmentVariables</key>")
        && let Some((_, after_dict)) = after_env.split_once("<dict>")
        && let Some((dict_body, _)) = after_dict.split_once("</dict>")
    {
        let mut rest = dict_body;
        while let Some((_, after_k)) = rest.split_once("<key>") {
            let Some((key_raw, after_k_end)) = after_k.split_once("</key>") else {
                break;
            };
            let Some((_, after_s)) = after_k_end.split_once("<string>") else {
                break;
            };
            let Some((val_raw, after_s_end)) = after_s.split_once("</string>") else {
                break;
            };
            let key = key_raw.trim();
            let val = xml_unescape_basic(val_raw.trim());
            if !val.is_empty() {
                if key == "CORTEX_SOCKET_PATH" {
                    out.push(PathBuf::from(&val));
                } else if key == "CORTEX_HOME" {
                    out.push(PathBuf::from(&val).join("run/daemon.sock"));
                }
            }
            rest = after_s_end;
        }
    }
    out
}

fn expand_systemd_home_specifier(raw: &str, home_dir: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("%h/") {
        home_dir.join(rest)
    } else if trimmed == "%h" {
        home_dir.to_path_buf()
    } else {
        PathBuf::from(trimmed)
    }
}

/// Extract configured socket paths from Linux `systemd --user` `.socket` (`ListenStream=`) and
/// `.service` (`Environment=` `CORTEX_SOCKET_PATH=` / `CORTEX_HOME=`) units.
pub(crate) fn parse_systemd_unit_socket_paths(
    socket_unit: Option<&str>,
    service_unit: Option<&str>,
    home_dir: &Path,
) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(sock_u) = socket_unit {
        for raw_line in sock_u.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(val) = line
                .strip_prefix("ListenStream")
                .and_then(|s| s.trim_start().strip_prefix('='))
            {
                let v = val.trim().trim_matches('"');
                if !v.is_empty() {
                    out.push(expand_systemd_home_specifier(v, home_dir));
                }
            }
        }
    }
    if let Some(svc_u) = service_unit {
        for raw_line in svc_u.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if let Some(val) = line
                .strip_prefix("Environment")
                .and_then(|s| s.trim_start().strip_prefix('='))
            {
                let v = val.trim().trim_matches('"').trim_matches('\'');
                if let Some(sock) = v.strip_prefix("CORTEX_SOCKET_PATH=") {
                    if !sock.is_empty() {
                        out.push(expand_systemd_home_specifier(sock, home_dir));
                    }
                } else if let Some(ch) = v.strip_prefix("CORTEX_HOME=")
                    && !ch.is_empty()
                {
                    out.push(expand_systemd_home_specifier(ch, home_dir).join("run/daemon.sock"));
                }
            }
        }
    }
    out
}

/// Return `true` when an installed OS service (`launchd` / `systemd --user`) is actively loaded
/// and manages `socket_path` (preventing detached session mode from fighting `KeepAlive`).
pub fn is_os_service_managing_socket(
    platform: ServicePlatform,
    home_dir: Option<&Path>,
    cortex_home: &Path,
    socket_path: &Path,
    uid: u32,
) -> bool {
    if !is_service_unit_active(platform, uid) {
        return false;
    }
    let Some(home) = home_dir else {
        return same_canonical_path(socket_path, &cortex_home.join("run/daemon.sock"));
    };
    let default_home_sock = home.join(".cortex/run/daemon.sock");
    if same_canonical_path(socket_path, &default_home_sock) {
        return true;
    }
    let units = build_service_units(
        platform,
        home,
        Path::new("cortex"),
        cortex_home,
        &default_home_sock,
    );
    match platform {
        ServicePlatform::MacOsLaunchd => {
            if let Some(plist) = units.first()
                && verify_no_symlink_chain_full(&plist.path).is_ok()
                && let Ok(xml) =
                    cortex_core::fs_safe::read_to_string_nofollow(&plist.path, MAX_SERVICE_UNIT_BYTES)
            {
                return parse_macos_plist_socket_paths(&xml)
                    .iter()
                    .any(|p| same_canonical_path(socket_path, p));
            }
        }
        ServicePlatform::LinuxSystemd => {
            let sock_unit_content = units
                .iter()
                .find(|u| {
                    u.path.file_name().and_then(|n| n.to_str()) == Some(LINUX_SYSTEMD_SOCKET_NAME)
                })
                .filter(|u| verify_no_symlink_chain_full(&u.path).is_ok())
                .and_then(|u| {
                    cortex_core::fs_safe::read_to_string_nofollow(&u.path, MAX_SERVICE_UNIT_BYTES)
                        .ok()
                });
            let svc_unit_content = units
                .iter()
                .find(|u| {
                    u.path.file_name().and_then(|n| n.to_str()) == Some(LINUX_SYSTEMD_SERVICE_NAME)
                })
                .filter(|u| verify_no_symlink_chain_full(&u.path).is_ok())
                .and_then(|u| {
                    cortex_core::fs_safe::read_to_string_nofollow(&u.path, MAX_SERVICE_UNIT_BYTES)
                        .ok()
                });
            return parse_systemd_unit_socket_paths(
                sock_unit_content.as_deref(),
                svc_unit_content.as_deref(),
                home,
            )
            .iter()
            .any(|p| same_canonical_path(socket_path, p));
        }
    }
    false
}
