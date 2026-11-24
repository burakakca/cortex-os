//! OS peer process and ancestor environment inspection for `CORTEX_ORIGIN_TRACE_ID` (`#15`).

#![deny(unsafe_op_in_unsafe_fn)]

use crate::ipc::current_euid;
use std::collections::HashSet;
use std::io;

pub const MAX_PEER_ENV_BYTES: usize = 256 * 1024;
pub const MAX_PEER_ANCESTOR_HOPS: usize = 8;
const ORIGIN_TRACE_ENV_PREFIX: &[u8] = b"CORTEX_ORIGIN_TRACE_ID=";

/// Outcome of OS-level inspection of a peer process and its ancestor tree for `CORTEX_ORIGIN_TRACE_ID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerTraceInspection {
    /// Non-empty `CORTEX_ORIGIN_TRACE_ID` detected in peer or an ancestor process environment.
    FoundTrace(String),
    /// Peer process environment was verified and no `CORTEX_ORIGIN_TRACE_ID` was found.
    Clean,
    /// OS inspection of peer process failed (fail closed: caller must deny privileged RPCs).
    Unverified(String),
}

/// Extract non-empty trimmed `CORTEX_ORIGIN_TRACE_ID` from NUL-delimited `KEY=VALUE` env bytes.
pub(crate) fn extract_origin_trace_from_nul_env(raw: &[u8]) -> Option<String> {
    for entry in raw.split(|&b| b == 0) {
        if let Some(val_bytes) = entry.strip_prefix(ORIGIN_TRACE_ENV_PREFIX) {
            let trimmed = String::from_utf8_lossy(val_bytes).trim().to_string();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

/// Parse macOS `KERN_PROCARGS2` buffer (`argc: i32`, `exec_path\0+`, `argv[0..argc]\0`, `envp\0`).
pub(crate) fn parse_macos_procargs2_origin_trace(buf: &[u8]) -> Result<Option<String>, String> {
    if buf.len() < 4 {
        return Err("KERN_PROCARGS2 buffer shorter than 4 bytes".to_string());
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if !(0..=100_000).contains(&argc) {
        return Err(format!("invalid KERN_PROCARGS2 argc={argc}"));
    }
    let mut pos = 4usize;
    while pos < buf.len() && buf[pos] != 0 {
        pos += 1;
    }
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    for _ in 0..argc {
        if pos >= buf.len() {
            return Ok(None);
        }
        while pos < buf.len() && buf[pos] != 0 {
            pos += 1;
        }
        if pos < buf.len() {
            pos += 1;
        }
    }
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    if pos >= buf.len() {
        return Ok(None);
    }
    Ok(extract_origin_trace_from_nul_env(&buf[pos..]))
}

/// Parse parent PID from Linux `/proc/<pid>/stat` content safely (handling parens in `comm`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_linux_proc_stat_ppid(stat_content: &str) -> Option<u32> {
    let close_paren = stat_content.rfind(')')?;
    let after = stat_content.get(close_paren + 1..)?.trim_start();
    let mut fields = after.split_ascii_whitespace();
    let _state = fields.next()?;
    fields.next()?.parse::<u32>().ok()
}

#[cfg(target_os = "macos")]
pub(crate) fn read_macos_proc_info(pid: u32) -> io::Result<(u32, u32)> {
    let pid_i32 = i32::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PID exceeds pid_t range"))?;
    // SAFETY: `proc_bsdshortinfo` is plain-old-data; zeroed initialization is valid.
    let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
    let buf_size = std::mem::size_of::<libc::proc_bsdshortinfo>() as libc::c_int;
    // SAFETY: `proc_pidinfo` writes at most `buf_size` bytes into `info` for `PROC_PIDT_SHORTBSDINFO`.
    let rc = unsafe {
        libc::proc_pidinfo(
            pid_i32,
            libc::PROC_PIDT_SHORTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdshortinfo).cast::<libc::c_void>(),
            buf_size,
        )
    };
    if rc <= 0 || rc < buf_size {
        let err = io::Error::last_os_error();
        return Err(if matches!(err.raw_os_error(), Some(0) | Some(libc::ESRCH)) {
            io::Error::new(io::ErrorKind::NotFound, "process not found in proc_pidinfo")
        } else {
            err
        });
    }
    let owner_uid = if info.pbsi_uid == 0 || info.pbsi_svuid == 0 {
        0
    } else {
        info.pbsi_uid
    };
    Ok((info.pbsi_ppid, owner_uid))
}

#[cfg(target_os = "macos")]
fn read_macos_procargs2_env(pid: u32) -> io::Result<Option<String>> {
    let pid_i32 = i32::try_from(pid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "PID exceeds pid_t range"))?;
    let mut mib: [libc::c_int; 3] = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid_i32];
    let mut size: libc::size_t = 0;
    // SAFETY: Querying required buffer size via `sysctl` with `oldp = NULL` writes only to `size`.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if size == 0 || size > MAX_PEER_ENV_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("KERN_PROCARGS2 size {size} out of bounds (max {MAX_PEER_ENV_BYTES})"),
        ));
    }
    let mut buf = vec![0u8; size];
    let mut out_size = size;
    // SAFETY: `buf` has length `out_size`; `sysctl` writes at most `out_size` bytes into `buf`.
    let rc2 = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut out_size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(out_size);
    parse_macos_procargs2_origin_trace(&buf)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))
}

#[cfg(target_os = "linux")]
fn read_linux_proc_environ(pid: u32) -> io::Result<Option<String>> {
    use std::fs::OpenOptions;
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;

    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("/proc/{pid}/environ"))?;
    let mut buf = Vec::with_capacity(4096);
    (&mut file)
        .take((MAX_PEER_ENV_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_PEER_ENV_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "/proc environ exceeded 256 KiB cap",
        ));
    }
    Ok(extract_origin_trace_from_nul_env(&buf))
}

#[cfg(target_os = "linux")]
fn read_linux_proc_info(pid: u32) -> io::Result<(u32, u32)> {
    use std::fs::{self, OpenOptions};
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let dir_meta = fs::symlink_metadata(format!("/proc/{pid}"))?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(format!("/proc/{pid}/stat"))?;
    let mut raw = String::new();
    (&mut file).take(4096).read_to_string(&mut raw)?;
    let ppid = parse_linux_proc_stat_ppid(&raw)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed /proc stat"))?;
    Ok((ppid, dir_meta.uid()))
}

/// Inspect OS process environment of `peer_pid` and up to `MAX_PEER_ANCESTOR_HOPS` (`8`) ancestor
/// processes for a non-empty `CORTEX_ORIGIN_TRACE_ID` (`#15`).
pub fn inspect_peer_process_origin_trace(peer_pid: u32) -> PeerTraceInspection {
    if peer_pid <= 1 || peer_pid > i32::MAX as u32 {
        return PeerTraceInspection::Unverified(format!("invalid peer PID {peer_pid}"));
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = peer_pid;
        return PeerTraceInspection::Unverified("OS peer inspection unsupported".to_string());
    }
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        let daemon_pid = std::process::id();
        let expected_uid = current_euid();
        let mut seen = HashSet::new();
        let mut cur_pid = peer_pid;
        let mut reached_verified_root = false;

        for hop in 0..=MAX_PEER_ANCESTOR_HOPS {
            if cur_pid <= 1 {
                if hop == 1 {
                    return PeerTraceInspection::Unverified(
                        "peer process reparented to PID 1 (unverifiable ancestry)".to_string(),
                    );
                }
                reached_verified_root = true;
                break;
            }
            if !seen.insert(cur_pid) {
                return PeerTraceInspection::Unverified(format!(
                    "process ancestry cycle at PID {cur_pid}"
                ));
            }
            if hop > 0 && cur_pid == daemon_pid {
                reached_verified_root = true;
                break;
            }

            #[cfg(target_os = "macos")]
            let info_res = read_macos_proc_info(cur_pid);
            #[cfg(target_os = "linux")]
            let info_res = read_linux_proc_info(cur_pid);

            let (ppid, uid) = match info_res {
                Ok(pair) => pair,
                Err(e) => {
                    return PeerTraceInspection::Unverified(format!(
                        "failed inspecting PID {cur_pid} at hop {hop}: {e}"
                    ));
                }
            };
            if hop > 0 && expected_uid != 0 && uid != expected_uid {
                reached_verified_root = true;
                break;
            }

            #[cfg(target_os = "macos")]
            let env_res = read_macos_procargs2_env(cur_pid);
            #[cfg(target_os = "linux")]
            let env_res = read_linux_proc_environ(cur_pid);

            match env_res {
                Ok(Some(trace)) => return PeerTraceInspection::FoundTrace(trace),
                Ok(None) => {}
                Err(e) => {
                    return PeerTraceInspection::Unverified(format!(
                        "failed reading PID {cur_pid} environment at hop {hop}: {e}"
                    ));
                }
            }
            cur_pid = ppid;
        }
        if reached_verified_root {
            PeerTraceInspection::Clean
        } else {
            PeerTraceInspection::Unverified(format!(
                "process ancestry exceeded {MAX_PEER_ANCESTOR_HOPS} hops without reaching verified root"
            ))
        }
    }
}

/// Inspect the current process and its OS ancestors, preserving `Unverified` failures so callers
/// never fail open on 9-hop chains, PID-1 reparenting, or `> 256 KiB` ancestor environments.
pub fn inspect_current_process_quarantine() -> PeerTraceInspection {
    if let Some(val) = std::env::var_os("CORTEX_ORIGIN_TRACE_ID") {
        let trimmed = val.to_string_lossy().trim().to_string();
        if !trimmed.is_empty() {
            return PeerTraceInspection::FoundTrace(trimmed);
        }
    }
    inspect_peer_process_origin_trace(std::process::id())
}

/// Shared fail-closed subagent quarantine check (`#2`, `#25`, `#30`).
/// Returns `Ok(())` ONLY when `CORTEX_ORIGIN_TRACE_ID` is absent in the current process and
/// verified absent across its OS process ancestry.
pub fn ensure_human_non_subagent_process(cmd_label: &str) -> Result<(), String> {
    match inspect_current_process_quarantine() {
        PeerTraceInspection::Clean => Ok(()),
        PeerTraceInspection::FoundTrace(trace) => Err(format!(
            "SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID={trace}) cannot invoke `{cmd_label}`."
        )),
        PeerTraceInspection::Unverified(reason) => Err(format!(
            "SelfCorroborationForbidden: unable to verify non-subagent ancestry for `{cmd_label}` ({reason})."
        )),
    }
}

/// Inspect the current process and its OS ancestors for `CORTEX_ORIGIN_TRACE_ID` (`#8`, `#15`).
pub fn inspect_current_process_origin_trace() -> Option<String> {
    match inspect_current_process_quarantine() {
        PeerTraceInspection::FoundTrace(trace) => Some(trace),
        PeerTraceInspection::Unverified(reason) => {
            Some(format!("__unverified_ancestry__:{reason}"))
        }
        PeerTraceInspection::Clean => None,
    }
}
