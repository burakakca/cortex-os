//! Phase-2 Tier-2 scoped grant verification and atomic consumption split from `guard_core.rs`.

#![forbid(unsafe_code)]

use crate::commands::common::resolve_workspace_namespace;
use crate::commands::hooks_common::extract_verified_hook_session_id;
use crate::grants::{
    BatchGrantDecision, BatchGrantRequirement, GrantStoreError, check_and_consume_grants_for_batch,
    check_non_subagent_for_grant_use, current_unix_secs, verify_private_dir_strict,
};
use crate::harnesses::guard_core::{PreToolUseDecision, resolve_git_head_oid};
use crate::harnesses::guard_core_denials::{Tier2Candidate, deny_tier2_batch_failure};
use cortex_core::grants::{GrantCapability, GrantTier};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub(crate) fn evaluate_tier2_grant_phase2(
    ws_root: &Path,
    payload: &Value,
    cortex_home_res: &Result<PathBuf, GrantStoreError>,
    candidates: &[Tier2Candidate],
) -> PreToolUseDecision {
    // Phase 2: If zero Tier-2 candidates remain -> ALLOW (`0` grant-store I/O)!
    if candidates.is_empty() {
        return PreToolUseDecision::allow();
    }

    // Subagent quarantine (`TM-28`): subagents NEVER consume or inherit grants.
    if let Err(msg) = check_non_subagent_for_grant_use() {
        let first = &candidates[0];
        let clean = msg.strip_prefix("POLICY_TAMPER_DETECTED: ").unwrap_or(&msg);
        return PreToolUseDecision::deny_with_diag(
            first.rule_id,
            Some(first.matched_token.clone()),
            format!(
                "POLICY_TAMPER_DETECTED: [rule={}] TIER1_CORTEX_INVARIANT: {clean}. Subagents cannot use scoped access grants. Do NOT attempt workarounds.",
                first.rule_id
            ),
        );
    }

    // Fail-closed strict grant store directory check (never falls back to `/tmp/.cortex`).
    let grants_dir = match cortex_home_res {
        Ok(ch) => ch.join("grants"),
        Err(e) => {
            let first = &candidates[0];
            return PreToolUseDecision::deny_with_diag(
                first.rule_id,
                Some(first.matched_token.clone()),
                format!(
                    "POLICY_TAMPER_DETECTED: [rule={}] {}: {e}. Do NOT attempt workarounds.",
                    first.rule_id,
                    first.tier.denial_code()
                ),
            );
        }
    };

    match verify_private_dir_strict(&grants_dir) {
        Ok(false) => {
            // Fast path when no grants store exists yet: emit tier-accurate denial without touching git/ws_cap.
            let code = if candidates
                .iter()
                .any(|c| c.tier == GrantTier::Tier2SensitiveBreakGlass)
            {
                "TIER2_SENSITIVE_BREAK_GLASS"
            } else {
                "ACCESS_GRANT_REQUIRED"
            };
            return deny_tier2_batch_failure(candidates, code, "no grant store initialized");
        }
        Err(e) => {
            let first = &candidates[0];
            return PreToolUseDecision::deny_with_diag(
                first.rule_id,
                Some(first.matched_token.clone()),
                format!(
                    "POLICY_TAMPER_DETECTED: [rule={}] {}: {e}. Do NOT attempt workarounds.",
                    first.rule_id,
                    first.tier.denial_code()
                ),
            );
        }
        Ok(true) => {}
    }

    let session_id = extract_verified_hook_session_id(payload);
    let workspace_ns = resolve_workspace_namespace(ws_root, None);
    let needs_head_oid = candidates.iter().any(|c| {
        matches!(
            &c.req,
            BatchGrantRequirement::Path {
                capability: GrantCapability::FsWrite,
                workspace_rel_path: Some(_),
                ..
            }
        )
    });
    let head_oid = if needs_head_oid {
        resolve_git_head_oid(ws_root)
    } else {
        None
    };

    let reqs: Vec<BatchGrantRequirement> = candidates.iter().map(|c| c.req.clone()).collect();
    let now_unix = current_unix_secs();

    match check_and_consume_grants_for_batch(
        &grants_dir,
        ws_root,
        &workspace_ns,
        session_id.as_deref(),
        head_oid.as_deref(),
        &reqs,
        now_unix,
    ) {
        BatchGrantDecision::Allowed { .. } => PreToolUseDecision::allow(),
        BatchGrantDecision::Denied { code, reason } => {
            deny_tier2_batch_failure(candidates, &code, &reason)
        }
    }
}
