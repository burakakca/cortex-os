//! Kernel-authenticated UDS peer process credentials (`UID` + `PID`), OS peer/ancestor
//! `CORTEX_ORIGIN_TRACE_ID` inspection (`#15`), and non-subagent human peer verification.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod ancestry;

pub use ancestry::{
    ensure_human_non_subagent_process, inspect_current_process_origin_trace,
    inspect_current_process_quarantine, inspect_peer_process_origin_trace, PeerTraceInspection,
    MAX_PEER_ANCESTOR_HOPS, MAX_PEER_ENV_BYTES,
};

use super::{current_euid, verify_peer_uid_raw_fd};
use std::io;
use std::os::fd::AsRawFd;
use tokio::net::UnixStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredentials {
    pub uid: u32,
    pub pid: Option<u32>,
}

#[cfg(target_os = "macos")]
fn read_kernel_peer_pid(fd: std::os::fd::RawFd) -> io::Result<Option<u32>> {
    const SOL_LOCAL_LEVEL: libc::c_int = 0;
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    // SAFETY: `getsockopt(LOCAL_PEERPID)` writes at most `sizeof(pid_t)` into `pid` on a valid UDS fd.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            SOL_LOCAL_LEVEL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if pid >= 0 { Ok(Some(pid as u32)) } else { Ok(None) }
}

#[cfg(target_os = "linux")]
fn read_kernel_peer_pid(fd: std::os::fd::RawFd) -> io::Result<Option<u32>> {
    // SAFETY: `ucred` is plain-old-data; zeroed initialization is valid.
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `getsockopt(SO_PEERCRED)` writes `struct ucred` into `cred` on a valid UDS fd.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if cred.pid >= 0 { Ok(Some(cred.pid as u32)) } else { Ok(None) }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn read_kernel_peer_pid(_fd: std::os::fd::RawFd) -> io::Result<Option<u32>> {
    Ok(None)
}

/// Verify UDS stream peer UID matches `geteuid()` via `verify_peer_uid_raw_fd` and
/// extract the kernel-verified peer PID (`LOCAL_PEERPID` on macOS, `SO_PEERCRED.pid` on Linux).
pub fn verify_stream_peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let fd = stream.as_raw_fd();
    let uid = verify_peer_uid_raw_fd(fd)?;
    let pid = read_kernel_peer_pid(fd)?;
    Ok(PeerCredentials { uid, pid })
}

/// Enforce privileged human caller constraints:
/// - rejects non-empty `origin_trace_id` (`SelfCorroborationForbidden`)
/// - rejects `uid != geteuid()`
/// - rejects missing/zero PID or `kill(pid, 0)` failure
pub fn verify_privileged_human_peer(
    creds: &PeerCredentials,
    origin_trace_id: Option<&str>,
) -> Result<(), String> {
    if origin_trace_id.map(str::trim).is_some_and(|s| !s.is_empty()) {
        return Err(
            "SelfCorroborationForbidden: subagent session carrying origin_trace_id cannot invoke privileged human operations"
                .to_string(),
        );
    }
    let expected_uid = current_euid();
    if creds.uid != expected_uid {
        return Err(format!(
            "UDS peer UID {} does not match daemon EUID {}",
            creds.uid, expected_uid
        ));
    }
    let Some(pid) = creds.pid else {
        return Err("missing kernel peer PID for privileged human operation".to_string());
    };
    if pid == 0 {
        return Err("invalid peer PID 0 for privileged human operation".to_string());
    }
    if pid > i32::MAX as u32 {
        return Err(format!("peer PID {pid} exceeds pid_t range"));
    }
    // SAFETY: `kill(pid, 0)` with signal `0` performs an existence/permission probe only.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc != 0 {
        return Err(format!(
            "peer process {pid} liveness check failed: {}",
            io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::ancestry::{
        extract_origin_trace_from_nul_env, parse_linux_proc_stat_ppid,
        parse_macos_procargs2_origin_trace,
    };
    use super::*;

    #[test]
    fn parsers_extract_origin_trace_and_linux_ppid() {
        let env = b"PATH=/usr/bin\0CORTEX_ORIGIN_TRACE_ID=subagent-42\0HOME=/tmp\0";
        assert_eq!(extract_origin_trace_from_nul_env(env).as_deref(), Some("subagent-42"));
        assert_eq!(extract_origin_trace_from_nul_env(b"CORTEX_ORIGIN_TRACE_ID=   \0"), None);

        let mut procargs = Vec::new();
        procargs.extend_from_slice(&2i32.to_ne_bytes());
        procargs.extend_from_slice(
            b"/usr/bin/cortex\0\0\0cortex\0serve\0\0FOO=1\0CORTEX_ORIGIN_TRACE_ID=mac-trace-15\0\0",
        );
        assert_eq!(
            parse_macos_procargs2_origin_trace(&procargs).unwrap().as_deref(),
            Some("mac-trace-15")
        );

        let stat = "12345 (weird (proc) name) S 9876 12345 12345 0 -1";
        assert_eq!(parse_linux_proc_stat_ppid(stat), Some(9876));
    }

    #[test]
    fn privileged_human_peer_enforces_subagent_and_pid_guards() {
        let self_creds = PeerCredentials {
            uid: current_euid(),
            pid: Some(std::process::id()),
        };
        assert!(verify_privileged_human_peer(&self_creds, None).is_ok());
        assert!(verify_privileged_human_peer(&self_creds, Some("   ")).is_ok());
        let err_sub = verify_privileged_human_peer(&self_creds, Some("trace-sub-1")).unwrap_err();
        assert!(err_sub.contains("SelfCorroborationForbidden"));
        assert!(verify_privileged_human_peer(&PeerCredentials { uid: current_euid(), pid: None }, None).is_err());
        assert!(verify_privileged_human_peer(&PeerCredentials { uid: current_euid(), pid: Some(0) }, None).is_err());
        assert!(verify_privileged_human_peer(&PeerCredentials { uid: current_euid(), pid: Some(i32::MAX as u32) }, None).is_err());
        assert_eq!(inspect_peer_process_origin_trace(std::process::id()), PeerTraceInspection::Clean);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_short_bsdinfo_reads_root_boundary_and_self_without_eperm() {
        let (launchd_ppid, launchd_uid) = ancestry::read_macos_proc_info(1)
            .expect("PROC_PIDT_SHORTBSDINFO must inspect root PID 1 without EPERM");
        assert_eq!(launchd_ppid, 0);
        assert_eq!(launchd_uid, 0);

        let (self_ppid, self_uid) = ancestry::read_macos_proc_info(std::process::id())
            .expect("PROC_PIDT_SHORTBSDINFO must inspect self PID");
        assert!(self_ppid > 0);
        assert_eq!(self_uid, current_euid());

        let missing = ancestry::read_macos_proc_info(i32::MAX as u32)
            .expect_err("non-existent PID must fail closed");
        assert_eq!(missing.kind(), io::ErrorKind::NotFound);
    }
}
