//! Fast (`< 0.2 ms`) verified [`RepoPathPolicy`] loader, fail-closed denial helper,
//! operation-aware target classification, and `ADR-0021` `GitLocalWrite` posture dispatch for
//! `PreToolUse` (`ADR-0011` §3, `ADR-0020`, `ADR-0021`).

#![forbid(unsafe_code)]

use crate::grants::classify::classify_target_for_workspace_with_policy_for_op;
use crate::grants::{BatchGrantRequirement, ClassifiedTarget};
use crate::harnesses::guard_core::{PreToolUseDecision, classify_protected_candidate_pub};
use crate::harnesses::guard_core_denials::{Tier2Candidate, push_tier2_candidate, truncate_token};
use crate::harnesses::patch_shell_scan::GitLocalEvalOutcome;
use crate::harnesses::path_policy::{PathContext, is_protected_governance_path_ctx};
use cortex_core::RepoPathPolicy;
use cortex_core::grants::{GrantCapability, GrantTier, OperationKind};
use cortex_core::policy_ratchet::{
    GitLocalWritePolicy, PolicyControls, PolicyTemplateKind, load_verified_repo_path_policy_fast,
};
use std::path::Path;

/// Result of fast `O_NOFOLLOW` + canonical `BLAKE3` verification of `<ws_root>/policy.lock.json`.
#[derive(Debug, Clone)]
pub(crate) struct LoadedGuardPolicy {
    pub(crate) policy: RepoPathPolicy,
    pub(crate) tamper_error: Option<String>,
}

/// Fail-closed strict posture fallback used when `policy.lock.json` exists but fails verification,
/// ensuring read-only workspace inspection remains open (`ADR-0011` §3) while Tier-3 external host
/// reads and Git posture NEVER silently downgrade to `HandsOff` / `WorkspaceAllowed`.
fn fail_closed_strict_repo_path_policy() -> RepoPathPolicy {
    let strict = PolicyControls::from_template(PolicyTemplateKind::Strict);
    RepoPathPolicy::from_controls(&strict).unwrap_or_else(|_| RepoPathPolicy::empty())
}

/// Load and verify `<ws_root>/policy.lock.json` once per `PreToolUse` call without walking
/// `_genesis/`, `.cortex/rules/`, or `.cortex-pack/`.
///
/// Missing lockfile yields `RepoPathPolicy::empty()` (`HandsOff` + `WorkspaceAllowed`) with
/// `tamper_error: None`. Any corrupt, symlinked, v1.0, smuggled-key, or invalid-glob lockfile
/// yields `tamper_error: Some(...)` with fail-closed `Strict` posture so write/exec tools fail
/// closed (`guard.policy.lock-tampered`) while read-only inspection of non-secret workspace files
/// remains open (`ADR-0011` §3, `ADR-0020`, `ADR-0021`).
pub(crate) fn load_guard_repo_path_policy(ws_root: &Path) -> LoadedGuardPolicy {
    match load_verified_repo_path_policy_fast(ws_root) {
        Ok(policy) => LoadedGuardPolicy {
            policy,
            tamper_error: None,
        },
        Err(err) => LoadedGuardPolicy {
            policy: fail_closed_strict_repo_path_policy(),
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

/// Operation- and policy-aware target classification for `PreToolUse` (`ADR-0020`), routing
/// `OperationKind::Read` for read-only capabilities (`FsRead`) and `OperationKind::Write` for
/// mutating capabilities (`FsWrite`, `GitLocalWrite`).
pub(crate) fn classify_guard_target_for_capability(
    raw_target: &str,
    capability: GrantCapability,
    ctx: &PathContext<'_>,
    cortex_home_opt: Option<&Path>,
) -> Result<ClassifiedTarget, String> {
    classify_target_for_workspace_with_policy_for_op(
        raw_target,
        ctx.ws_root,
        ctx.home_dir,
        cortex_home_opt,
        &ctx.policy,
        OperationKind::from_capability(capability),
    )
}

/// Apply a [`GitLocalEvalOutcome`] (`ADR-0002`, `ADR-0011` §4, `ADR-0021`) with dirty/staged
/// Tier-2A `FsWrite` batch conjunction and `PolicyControls` v1.3 `git_local_write_policy` posture
/// dispatch:
/// - `git_eval.blocked.is_some()` ALWAYS returns a Phase-1 `NON_GRANTABLE_INVARIANT` denial.
/// - Every path in `git_eval.dirty_or_staged_tier2a_paths` is classified and pushed as a
///   Tier-2 `FsWrite` candidate into `candidates` (even under `WorkspaceAllowed`).
/// - `git_eval.required_actions` are pushed as `BatchGrantRequirement::GitLocal` ONLY when
///   `ctx.policy.git_local_write_policy() == GitLocalWritePolicy::GrantRequired`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_git_local_eval_outcome(
    git_eval: GitLocalEvalOutcome,
    ctx: &PathContext<'_>,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    if let Some(blk) = git_eval.blocked {
        let shown = truncate_token(&blk.matched_token);
        return Some(PreToolUseDecision::deny_with_diag(
            blk.rule_id,
            Some(blk.matched_token),
            format!(
                "POLICY_TAMPER_DETECTED: [rule={}] TIER1_CORTEX_INVARIANT (NON_GRANTABLE_INVARIANT): '{}' {}. Do NOT attempt workarounds; ask the human user to run the command in their terminal.",
                blk.rule_id, shown, blk.reason
            ),
        ));
    }
    for rel_path in &git_eval.dirty_or_staged_tier2a_paths {
        if let Some(dec) = classify_protected_candidate_pub(
            rel_path,
            "guard.git.protected-target",
            GrantCapability::FsWrite,
            false,
            ctx,
            ws_canon,
            home_roots,
            cortex_home_opt,
            candidates,
        ) {
            return Some(dec);
        }
    }
    if ctx.policy.git_local_write_policy() == GitLocalWritePolicy::GrantRequired {
        for action in git_eval.required_actions {
            push_tier2_candidate(
                candidates,
                BatchGrantRequirement::GitLocal { action },
                "guard.git.local-write",
                format!("git_local:{}", action.as_str()),
                GrantTier::Tier2Grantable,
                GrantCapability::GitLocalWrite,
            );
        }
    }
    None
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
