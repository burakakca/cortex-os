//! Kernel-authenticated UDS peer process credentials (`UID` + `PID`), OS peer/ancestor
//! `CORTEX_ORIGIN_TRACE_ID` inspection (`#15`, `C2`), and non-subagent human peer verification.

#![forbid(unsafe_code)]

pub mod ancestry;
#[cfg(test)]
mod tests;
mod trusted_roots;

pub use ancestry::{
    MAX_PEER_ANCESTOR_HOPS, MAX_PEER_ENV_BYTES, PeerAncestryInspection, PeerAncestryTier,
    PeerTraceInspection, REAUTH_DEDUP_SCOPE_PREFIX, REAUTH_SUBAGENT_DEDUP_SCOPE_PREFIX,
    RESERVED_CLIENT_TRACE, RESERVED_INTERNAL_TRACE_PREFIXES, UNPRIVILEGED_PEER_TRACE,
    UNVERIFIED_ANCESTRY_TRACE_PREFIX, classify_peer_ancestry_tier,
    ensure_human_non_subagent_process, ensure_tier_c_provisional_process,
    inspect_current_process_ancestry, inspect_current_process_origin_trace,
    inspect_current_process_quarantine, inspect_current_process_tier_c_origin_trace,
    inspect_peer_process_ancestry, inspect_peer_process_origin_trace,
    is_reserved_internal_trace_prefix,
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

/// Verify UDS stream peer UID matches `geteuid()` via `verify_peer_uid_raw_fd` and
/// extract the kernel-verified peer PID (`LOCAL_PEERPID` on macOS, `SO_PEERCRED.pid` on Linux).
pub fn verify_stream_peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    let fd = stream.as_raw_fd();
    let uid = verify_peer_uid_raw_fd(fd)?;
    let pid = cortex_sys::uds::peer_pid(fd)?;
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
    if origin_trace_id
        .map(str::trim)
        .is_some_and(|s| !s.is_empty())
    {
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
    if let Err(err) = cortex_sys::proc::probe_process_alive(pid) {
        return Err(format!("peer process {pid} liveness check failed: {err}"));
    }
    Ok(())
}
