//! Fast (`< 0.2 ms`) verified [`RepoPathPolicy`] loader and fail-closed denial helper for
//! `PreToolUse` (`ADR-0011` §3).

#![forbid(unsafe_code)]

use crate::harnesses::guard_core::PreToolUseDecision;
use crate::harnesses::path_policy::{PathContext, is_protected_governance_path_ctx};
use cortex_core::RepoPathPolicy;
use cortex_core::policy_ratchet::load_verified_repo_path_policy_fast;
use std::path::Path;

/// Result of fast `O_NOFOLLOW` + canonical `BLAKE3` verification of `<ws_root>/policy.lock.json`.
#[derive(Debug, Clone)]
pub(crate) struct LoadedGuardPolicy {
    pub(crate) policy: RepoPathPolicy,
    pub(crate) tamper_error: Option<String>,
}

/// Load and verify `<ws_root>/policy.lock.json` once per `PreToolUse` call without walking
/// `_genesis/`, `.cortex/rules/`, or `.cortex-pack/`.
///
/// Missing lockfile yields `RepoPathPolicy::empty()` with `tamper_error: None`. Any corrupt,
/// symlinked, v1.0, smuggled-key, or invalid-glob lockfile yields `tamper_error: Some(...)` so
/// write/exec tools fail closed while read-only inspection of non-secret workspace files remains
/// open (`ADR-0011` §3).
pub(crate) fn load_guard_repo_path_policy(ws_root: &Path) -> LoadedGuardPolicy {
    match load_verified_repo_path_policy_fast(ws_root) {
        Ok(policy) => LoadedGuardPolicy {
            policy,
            tamper_error: None,
        },
        Err(err) => LoadedGuardPolicy {
            policy: RepoPathPolicy::empty(),
            tamper_error: Some(err),
        },
    }
}

/// Construct a fail-closed Tier-1 `PreToolUseDecision` when `policy.lock.json` fails strict
/// verification on any write or exec tool call.
pub(crate) fn deny_tampered_policy_lock(err_msg: &str) -> PreToolUseDecision {
    let clean = err_msg
        .strip_prefix("POLICY_TAMPER_DETECTED: ")
        .unwrap_or(err_msg);
    PreToolUseDecision::deny_with_diag(
        "guard.policy.lock-tampered",
        Some("policy.lock.json".to_string()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule=guard.policy.lock-tampered] TIER1_CORTEX_INVARIANT (NON_GRANTABLE_INVARIANT): 'policy.lock.json' failed strict verification ({clean}); all write/exec tools are blocked fail-closed until the human operator repairs or reseals `policy.lock.json` via `cortex policy verify` / `cortex policy reseal` in their terminal. Do NOT attempt workarounds."
        ),
    )
}

/// Policy-aware counterpart of [`crate::harnesses::path_policy::is_protected_governance_path`].
pub fn is_protected_governance_path_with_policy(
    raw_target: &str,
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    policy: &RepoPathPolicy,
) -> bool {
    is_protected_governance_path_ctx(
        raw_target,
        &PathContext::new_with_policy(workspace_root, home_dir_opt, policy.clone()),
    )
}
