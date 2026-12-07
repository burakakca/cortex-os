//! Phase-2 Tier-2 scoped grant verification and atomic consumption split from `guard_core.rs`.

#![forbid(unsafe_code)]

use crate::commands::common::resolve_workspace_namespace;
use crate::commands::hooks_common::extract_verified_hook_session_id;
use crate::grants::{
    BatchCallerScope, BatchGrantDecision, BatchGrantRequirement, GrantCallerIdentity,
    GrantStoreError, check_and_consume_grants_for_batch_with_caller,
    classify_ancestry_for_grant_use, current_unix_secs, verify_private_dir_strict,
};
use crate::harnesses::guard_core::{PreToolUseDecision, resolve_git_head_oid};
use crate::harnesses::guard_core_denials::{Tier2Candidate, deny_tier2_batch_failure};
use crate::ipc::peer_process::inspect_current_process_ancestry;
use cortex_core::grants::{GrantCapability, GrantTier};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn deny_self_corroboration(first: &Tier2Candidate, detail: &str) -> PreToolUseDecision {
    let clean = detail
        .strip_prefix("POLICY_TAMPER_DETECTED: ")
        .unwrap_or(detail);
    PreToolUseDecision::deny_with_diag(
        first.rule_id,
        Some(first.matched_token.clone()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule={}] TIER1_CORTEX_INVARIANT: {clean}. Do NOT attempt workarounds.",
            first.rule_id
        ),
    )
}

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

    // Inspect OS process ancestry once before evaluating the 4-state `ADR-0027` caller matrix.
    let ancestry = inspect_current_process_ancestry();

    // Fail-closed strict grant store directory check (never falls back to `/tmp/.cortex`).
    let grants_dir = match cortex_home_res {
        Ok(cortex_home) => cortex_home.join("grants"),
        Err(store_err) => {
            let first = &candidates[0];
            return PreToolUseDecision::deny_with_diag(
                first.rule_id,
                Some(first.matched_token.clone()),
                format!(
                    "POLICY_TAMPER_DETECTED: [rule={}] {}: {store_err}. Do NOT attempt workarounds.",
                    first.rule_id,
                    first.tier.denial_code()
                ),
            );
        }
    };

    let grants_store_exists = match verify_private_dir_strict(&grants_dir) {
        Ok(exists) => exists,
        Err(store_err) => {
            let first = &candidates[0];
            return PreToolUseDecision::deny_with_diag(
                first.rule_id,
                Some(first.matched_token.clone()),
                format!(
                    "POLICY_TAMPER_DETECTED: [rule={}] {}: {store_err}. Do NOT attempt workarounds.",
                    first.rule_id,
                    first.tier.denial_code()
                ),
            );
        }
    };

    let (workspace_ns, now_unix, caller_identity) = if grants_store_exists {
        let workspace_ns = resolve_workspace_namespace(ws_root, None);
        let now_unix = current_unix_secs();
        let identity =
            classify_ancestry_for_grant_use(&ancestry, Some(&grants_dir), &workspace_ns, now_unix);
        (workspace_ns, now_unix, identity)
    } else {
        let identity = classify_ancestry_for_grant_use(&ancestry, None, "", 0);
        (String::new(), 0, identity)
    };

    let (caller_scope, allow_write_receipts) = match &caller_identity {
        GrantCallerIdentity::UnverifiedOrphan { reason } => {
            return deny_self_corroboration(
                &candidates[0],
                &format!(
                    "SelfCorroborationForbidden: unable to verify non-subagent ancestry for `grant_use` ({reason}). Unverified orphan sessions cannot use scoped access grants"
                ),
            );
        }
        GrantCallerIdentity::QuarantinedSubagent { origin_trace_id } => {
            let all_tier2a_read_paths = candidates.iter().all(|candidate| {
                candidate.tier == GrantTier::Tier2Grantable
                    && candidate.capability == GrantCapability::FsRead
                    && matches!(
                        candidate.req,
                        BatchGrantRequirement::Path {
                            tier: GrantTier::Tier2Grantable,
                            capability: GrantCapability::FsRead,
                            ..
                        }
                    )
            });
            if !grants_store_exists || !all_tier2a_read_paths {
                return deny_self_corroboration(
                    &candidates[0],
                    &format!(
                        "SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID={origin_trace_id}) cannot use scoped access grants except explicit --allow-subagents Tier-2A FsRead path grants"
                    ),
                );
            }
            (
                BatchCallerScope::SubagentReadOnly {
                    origin_trace_id: origin_trace_id.as_str(),
                },
                false,
            )
        }
        GrantCallerIdentity::VerifiedHumanParent => {
            if !grants_store_exists {
                // Fast path when no grants store exists yet: emit tier-accurate denial without touching git/ws_cap.
                let code = if candidates
                    .iter()
                    .any(|candidate| candidate.tier == GrantTier::Tier2SensitiveBreakGlass)
                {
                    "TIER2_SENSITIVE_BREAK_GLASS"
                } else {
                    "ACCESS_GRANT_REQUIRED"
                };
                return deny_tier2_batch_failure(candidates, code, "no grant store initialized");
            }
            (BatchCallerScope::HumanParent, true)
        }
        GrantCallerIdentity::ReauthenticatedOrphanParent { attestation_id, .. } => (
            BatchCallerScope::ReauthenticatedOrphanParent {
                attestation_id: attestation_id.as_str(),
            },
            true,
        ),
    };

    let session_id = extract_verified_hook_session_id(payload);
    let needs_head_oid = allow_write_receipts
        && candidates.iter().any(|candidate| {
            matches!(
                &candidate.req,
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

    let reqs: Vec<BatchGrantRequirement> = candidates
        .iter()
        .map(|candidate| candidate.req.clone())
        .collect();

    match check_and_consume_grants_for_batch_with_caller(
        &grants_dir,
        ws_root,
        &workspace_ns,
        session_id.as_deref(),
        head_oid.as_deref(),
        &reqs,
        now_unix,
        caller_scope,
    ) {
        BatchGrantDecision::Allowed { .. } => PreToolUseDecision::allow(),
        BatchGrantDecision::Denied { code, reason } => {
            deny_tier2_batch_failure(candidates, &code, &reason)
        }
    }
}
