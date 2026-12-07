//! Unified 4-state `GrantCallerIdentity` classifier for `grant_use` (`ADR-0027`).
//!
//! Governs `PreToolUse` grant consumption (`guard_phase2.rs`), `Stop` write-receipt acceptance
//! (`stop_gate.rs`), and offline `<active_grants>` visibility (`stateless_fallback`).
//! Human governance CLI mutations (`approve`, `decide`, `reject`, `adr`, `grant`,
//! `grant reauth-session`, `policy`, `orchestrate`) NEVER consult this classifier and remain
//! unconditionally locked behind `ensure_human_non_subagent_process`.

#![forbid(unsafe_code)]

use crate::grants::reauth::find_matching_reauth_attestation;
use crate::ipc::peer_process::{
    PeerAncestryInspection, PeerTraceInspection, inspect_current_process_ancestry,
};
use std::path::Path;

/// Four-state runtime caller identity for scoped access grant use (`ADR-0027` §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantCallerIdentity {
    /// Verified non-subagent human parent session (`PeerTraceInspection::Clean`).
    VerifiedHumanParent,
    /// Legitimate PID-1 / Linux `systemd --user` orphan parent session matched to an active,
    /// MAC-verified, kernel-start-time-pinned `ReauthSessionAttestation` for `workspace_ns`.
    ReauthenticatedOrphanParent {
        attestation_id: String,
        workspace_ns: String,
    },
    /// Subagent session carrying `CORTEX_ORIGIN_TRACE_ID` anywhere in its process ancestry.
    /// Always takes precedence over any attested parent ancestor (`ADR-0027` anti-laundering).
    QuarantinedSubagent { origin_trace_id: String },
    /// Unverified or unattested orphan/ancestry failure; unconditionally denied for all grant use.
    UnverifiedOrphan { reason: String },
}

/// Caller identity scope threaded through grant batch verification and runtime audit attribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchCallerScope<'a> {
    HumanParent,
    ReauthenticatedOrphanParent { attestation_id: &'a str },
    SubagentReadOnly { origin_trace_id: &'a str },
}

/// Classify a pre-inspected OS process ancestry into the unified 4-state [`GrantCallerIdentity`].
///
/// Security invariants (`ADR-0027`):
/// - `PeerTraceInspection::FoundTrace` ALWAYS wins over any attested parent ancestor so child
///   subagents spawned under a re-authenticated orphan parent stay `QuarantinedSubagent`.
/// - `PeerTraceInspection::Unverified` promotes to `ReauthenticatedOrphanParent` ONLY when
///   `all_hops_env_clean == true`, `orphan_reauth_candidate` is present, `grants_dir_opt` is
///   present, and `find_matching_reauth_attestation` verifies an active, exact match for
///   `workspace_ns`. Any store, MAC, rollback, PID-reuse, exe-path, or TTL error fails closed
///   to `UnverifiedOrphan`.
pub fn classify_ancestry_for_grant_use(
    ancestry: &PeerAncestryInspection,
    grants_dir_opt: Option<&Path>,
    workspace_ns: &str,
    now_unix: u64,
) -> GrantCallerIdentity {
    match &ancestry.verdict {
        PeerTraceInspection::FoundTrace(trace) => GrantCallerIdentity::QuarantinedSubagent {
            origin_trace_id: trace.clone(),
        },
        PeerTraceInspection::Clean => GrantCallerIdentity::VerifiedHumanParent,
        PeerTraceInspection::Unverified(reason) => {
            if ancestry.all_hops_env_clean
                && let Some(candidate_proc) = ancestry.orphan_reauth_candidate.as_ref()
                && let Some(grants_dir) = grants_dir_opt
            {
                match find_matching_reauth_attestation(
                    grants_dir,
                    workspace_ns,
                    candidate_proc,
                    now_unix,
                ) {
                    Ok(Some(attestation)) if attestation.workspace_ns == workspace_ns => {
                        return GrantCallerIdentity::ReauthenticatedOrphanParent {
                            attestation_id: attestation.attestation_id,
                            workspace_ns: attestation.workspace_ns,
                        };
                    }
                    Ok(_) => {}
                    Err(store_err) => {
                        return GrantCallerIdentity::UnverifiedOrphan {
                            reason: format!("{reason}; reauth attestation rejected: {store_err}"),
                        };
                    }
                }
            }
            GrantCallerIdentity::UnverifiedOrphan {
                reason: reason.clone(),
            }
        }
    }
}

/// Inspect the current process ancestry and classify it for `grant_use` (`ADR-0027`).
pub fn classify_current_process_for_grant_use(
    grants_dir_opt: Option<&Path>,
    workspace_ns: &str,
    now_unix: u64,
) -> GrantCallerIdentity {
    let ancestry = inspect_current_process_ancestry();
    classify_ancestry_for_grant_use(&ancestry, grants_dir_opt, workspace_ns, now_unix)
}

/// Return `true` ONLY when the current process is a [`GrantCallerIdentity::VerifiedHumanParent`]
/// or a [`GrantCallerIdentity::ReauthenticatedOrphanParent`] for `workspace_ns` (`ADR-0027` §3).
/// Unconditionally returns `false` for `QuarantinedSubagent` and `UnverifiedOrphan`.
pub fn is_current_process_allowed_for_stop_receipts(
    grants_dir: &Path,
    workspace_ns: &str,
    now_unix: u64,
) -> bool {
    matches!(
        classify_current_process_for_grant_use(Some(grants_dir), workspace_ns, now_unix),
        GrantCallerIdentity::VerifiedHumanParent
            | GrantCallerIdentity::ReauthenticatedOrphanParent { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_sys::proc::ProcInfo;

    fn sample_proc(pid: u32) -> ProcInfo {
        ProcInfo {
            pid,
            ppid: 1,
            pgid: pid,
            sid: pid,
            uid: 501,
            exe_path: Some("/usr/local/bin/node".to_string()),
            comm: Some("node".to_string()),
            has_controlling_tty: false,
            start_time_token: Some(42_000),
        }
    }

    #[test]
    fn found_trace_always_overrides_candidate_and_returns_quarantined_subagent() {
        let ancestry = PeerAncestryInspection {
            verdict: PeerTraceInspection::FoundTrace("trace-sub-99".to_string()),
            chain: vec![sample_proc(500)],
            all_hops_env_clean: true,
            orphan_reauth_candidate: Some(sample_proc(500)),
        };
        assert_eq!(
            classify_ancestry_for_grant_use(
                &ancestry,
                Some(Path::new("/nonexistent")),
                "ws:11112222333344445555666677778888",
                1_795_000_000,
            ),
            GrantCallerIdentity::QuarantinedSubagent {
                origin_trace_id: "trace-sub-99".to_string(),
            }
        );
    }

    #[test]
    fn clean_returns_verified_human_parent_and_unverified_without_clean_hops_fails_closed() {
        let clean = PeerAncestryInspection {
            verdict: PeerTraceInspection::Clean,
            chain: vec![sample_proc(500)],
            all_hops_env_clean: true,
            orphan_reauth_candidate: None,
        };
        assert_eq!(
            classify_ancestry_for_grant_use(
                &clean,
                None,
                "ws:11112222333344445555666677778888",
                1_795_000_000,
            ),
            GrantCallerIdentity::VerifiedHumanParent
        );

        let dirty_unverified = PeerAncestryInspection {
            verdict: PeerTraceInspection::Unverified("env bomb".to_string()),
            chain: vec![sample_proc(500)],
            all_hops_env_clean: false,
            orphan_reauth_candidate: Some(sample_proc(500)),
        };
        assert_eq!(
            classify_ancestry_for_grant_use(
                &dirty_unverified,
                Some(Path::new("/nonexistent")),
                "ws:11112222333344445555666677778888",
                1_795_000_000,
            ),
            GrantCallerIdentity::UnverifiedOrphan {
                reason: "env bomb".to_string(),
            }
        );
    }
}
