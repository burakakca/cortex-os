//! Two-phase multi-target batch verification and atomic `--once` consumption
//! (`flock` + `O_CREAT|O_EXCL`) for Phase 1C (`guard_core.rs` / `stop_gate.rs`).
//! Target classification and `Stop` receipt verification live in [`super::classify`].

#![forbid(unsafe_code)]

pub use super::classify::{
    ClassifiedTarget, canonical_workspace_root_str, classify_target_for_workspace,
    classify_target_for_workspace_with_policy, collect_cortex_home_roots, collect_home_roots,
    has_valid_stop_receipt_or_grant, has_valid_stop_receipt_or_grant_with_policy,
    load_managed_entries_strict, verify_no_materialized_symlink_components,
};

use crate::grants::caller::BatchCallerScope;
use crate::grants::runtime_audit::{
    open_runtime_events_store, persist_grant_runtime_audit, record_expired_grants_audit,
};
use crate::grants::store::{
    GrantStoreError, acquire_grants_lock, claim_once_receipt_atomic, load_grants_key_readonly,
    load_verified_workspace_grants, record_write_receipt_locked,
    save_verified_workspace_grants_locked,
};
use cortex_core::grants::{
    ActiveGrant, ConsumedOnceReceipt, GitLocalAction, GrantCapability, GrantDuration, GrantStatus,
    GrantTarget, GrantTier, GrantWriteReceipt, format_unix_to_rfc3339_utc, grant_covers_git_action,
    grant_covers_path, is_grant_currently_valid, is_grant_eligible_for_subagent_read,
    is_standing_grant_overdue,
};
use std::collections::HashSet;
use std::path::Path;

/// Single access requirement passed into [`check_and_consume_grants_for_batch`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchGrantRequirement {
    Path {
        canonical_path: String,
        workspace_rel_path: Option<String>,
        tier: GrantTier,
        capability: GrantCapability,
    },
    GitLocal {
        action: GitLocalAction,
    },
}

/// Outcome of evaluating a multi-target batch against verified workspace grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchGrantDecision {
    Allowed {
        matched_grant_ids: Vec<String>,
        consumed_once_ids: Vec<String>,
    },
    Denied {
        code: String,
        reason: String,
    },
}

/// Fail-closed check whether the current process is a subagent or has unverifiable OS ancestry (`TM-28`).
pub fn check_non_subagent_for_grant_use() -> Result<(), String> {
    crate::ipc::peer_process::ensure_human_non_subagent_process("grant_use")
}

fn find_overdue_standing_grant_for_req<'a>(
    grants: &'a [ActiveGrant],
    req: &BatchGrantRequirement,
    now_unix: u64,
) -> Option<&'a ActiveGrant> {
    let BatchGrantRequirement::Path {
        canonical_path,
        tier: GrantTier::Tier2Grantable,
        capability,
        ..
    } = req
    else {
        return None;
    };
    grants.iter().find(|g| {
        is_standing_grant_overdue(g, now_unix) && grant_covers_path(g, canonical_path, *capability)
    })
}

fn deny_for_unmatched_with_grants(
    grants: &[ActiveGrant],
    req: &BatchGrantRequirement,
    now_unix: u64,
    caller_scope: BatchCallerScope<'_>,
) -> BatchGrantDecision {
    if !matches!(caller_scope, BatchCallerScope::SubagentReadOnly { .. })
        && let Some(overdue) = find_overdue_standing_grant_for_req(grants, req, now_unix)
    {
        return BatchGrantDecision::Denied {
            code: "STANDING_GRANT_REVIEW_OVERDUE".to_string(),
            reason: format!(
                "STANDING_GRANT_REVIEW_OVERDUE: standing grant `{}` for `{}` exceeded its review horizon and is suspended until renewed. Ask the human user to run `cortex grant review {}` (or `cortex grant revoke {}`) in their terminal.",
                overdue.grant_id,
                overdue.target.display_summary(),
                overdue.grant_id,
                overdue.grant_id
            ),
        };
    }
    deny_for_unmatched_with_scope(std::slice::from_ref(req), caller_scope)
}

fn grant_matches_req_target_and_cap(g: &ActiveGrant, req: &BatchGrantRequirement) -> bool {
    match req {
        BatchGrantRequirement::Path {
            canonical_path,
            tier,
            capability,
            ..
        } => {
            if !tier.is_grantable() {
                false
            } else if *tier == GrantTier::Tier2SensitiveBreakGlass
                && g.tier != GrantTier::Tier2SensitiveBreakGlass
            {
                // Tier 2A recursive grants NEVER cover Tier 2B targets (`ADR-0002` deny-overrides-allow).
                false
            } else {
                grant_covers_path(g, canonical_path, *capability)
            }
        }
        BatchGrantRequirement::GitLocal { action } => grant_covers_git_action(g, *action),
    }
}

fn find_expired_matching_grants<'a>(
    grants: &'a [ActiveGrant],
    req: &BatchGrantRequirement,
    now_unix: u64,
    require_allow_subagents: bool,
) -> Vec<&'a ActiveGrant> {
    grants
        .iter()
        .filter(|grant| {
            (!require_allow_subagents || is_grant_eligible_for_subagent_read(grant))
                && grant.status == GrantStatus::Active
                && grant.expires_at_unix.is_some_and(|exp| now_unix > exp)
                && grant_matches_req_target_and_cap(grant, req)
        })
        .collect()
}

pub(super) fn find_matching_grant_for_req<'a>(
    grants: &'a [ActiveGrant],
    req: &BatchGrantRequirement,
    now_unix: u64,
    session_id: Option<&str>,
) -> Option<&'a ActiveGrant> {
    find_matching_grant_for_req_with_scope(grants, req, now_unix, session_id, false)
}

pub(super) fn find_matching_grant_for_req_with_scope<'a>(
    grants: &'a [ActiveGrant],
    req: &BatchGrantRequirement,
    now_unix: u64,
    session_id: Option<&str>,
    require_allow_subagents: bool,
) -> Option<&'a ActiveGrant> {
    // Prefer reusable grants (Ttl/Session/Standing) over `Once` so we never burn a `--once` pad unnecessarily.
    let mut best_once: Option<&'a ActiveGrant> = None;
    for grant in grants {
        if require_allow_subagents && !is_grant_eligible_for_subagent_read(grant) {
            continue;
        }
        if !is_grant_currently_valid(grant, now_unix, session_id) {
            continue;
        }
        if grant_matches_req_target_and_cap(grant, req) {
            if matches!(grant.duration, GrantDuration::Once { .. }) {
                if best_once.is_none() {
                    best_once = Some(grant);
                }
            } else {
                return Some(grant);
            }
        }
    }
    best_once
}

/// Evaluate a multi-target batch with strict **all-targets-must-pass conjunction** (`TM-13`),
/// pre-creation `lstat` symlink re-walk (`TM-07`), atomic `--once` consumption under `flock(LOCK_EX)`
/// + `O_CREAT|O_EXCL` (`TM-18`), and MAC'd write receipt emission for `Stop` hook parity (`TM-25`).
///
/// Defaults to [`BatchCallerScope::HumanParent`]. Callers enforcing 4-state `ADR-0027` identity
/// MUST invoke [`check_and_consume_grants_for_batch_with_caller`].
#[allow(clippy::too_many_arguments)]
pub fn check_and_consume_grants_for_batch(
    grants_dir: &Path,
    workspace_root: &Path,
    workspace_ns: &str,
    session_id: Option<&str>,
    head_oid: Option<&str>,
    requirements: &[BatchGrantRequirement],
    now_unix: u64,
) -> BatchGrantDecision {
    check_and_consume_grants_for_batch_with_caller(
        grants_dir,
        workspace_root,
        workspace_ns,
        session_id,
        head_oid,
        requirements,
        now_unix,
        BatchCallerScope::HumanParent,
    )
}

fn check_batch_static_preconditions(
    requirements: &[BatchGrantRequirement],
    caller_scope: BatchCallerScope<'_>,
) -> Option<BatchGrantDecision> {
    // Phase 1: Unconditional Tier-1 / Tier-0 Deny-Overrides-Allow floor (zero store I/O!).
    for req in requirements {
        if let BatchGrantRequirement::Path {
            canonical_path,
            tier,
            ..
        } = req
        {
            match tier {
                GrantTier::Tier1CortexInvariant => {
                    return Some(BatchGrantDecision::Denied {
                        code: "NON_GRANTABLE_INVARIANT".to_string(),
                        reason: format!(
                            "NON_GRANTABLE_INVARIANT: target `{canonical_path}` is a Tier-1 protected invariant and can never be granted"
                        ),
                    });
                }
                GrantTier::Tier0ManagedTemplate => {
                    return Some(BatchGrantDecision::Denied {
                        code: "MANAGED_BY_CORTEX_UPGRADE".to_string(),
                        reason: format!(
                            "MANAGED_BY_CORTEX_UPGRADE: target `{canonical_path}` is owned by .cortex/managed.lock.json (run `cortex upgrade`)"
                        ),
                    });
                }
                GrantTier::NormalWorkspace
                | GrantTier::Tier2Grantable
                | GrantTier::Tier2SensitiveBreakGlass => {}
            }
        }
    }

    if let BatchCallerScope::SubagentReadOnly { origin_trace_id } = caller_scope {
        for req in requirements {
            if !matches!(
                req,
                BatchGrantRequirement::Path {
                    tier: GrantTier::Tier2Grantable,
                    capability: GrantCapability::FsRead,
                    ..
                }
            ) {
                return Some(BatchGrantDecision::Denied {
                    code: "SELF_CORROBORATION_FORBIDDEN".to_string(),
                    reason: format!(
                        "SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID={origin_trace_id}) is restricted strictly to Tier-2A FsRead canonical path grants"
                    ),
                });
            }
        }
    }

    // Phase 2: Re-walk `lstat` component-by-component on every path target (`TM-07`).
    for req in requirements {
        if let BatchGrantRequirement::Path { canonical_path, .. } = req
            && let Err(msg) = verify_no_materialized_symlink_components(canonical_path, None)
        {
            return Some(BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: msg,
            });
        }
    }
    None
}

/// Caller-scope-aware variant of [`check_and_consume_grants_for_batch`] enforcing `ADR-0027`
/// subagent read-only Tier-2A boundaries and tagging runtime audit entries with caller attribution.
#[allow(clippy::too_many_arguments)]
pub fn check_and_consume_grants_for_batch_with_caller(
    grants_dir: &Path,
    _workspace_root: &Path,
    workspace_ns: &str,
    session_id: Option<&str>,
    head_oid: Option<&str>,
    requirements: &[BatchGrantRequirement],
    now_unix: u64,
    caller_scope: BatchCallerScope<'_>,
) -> BatchGrantDecision {
    if requirements.is_empty() {
        return BatchGrantDecision::Allowed {
            matched_grant_ids: Vec::new(),
            consumed_once_ids: Vec::new(),
        };
    }

    if let Some(denied) = check_batch_static_preconditions(requirements, caller_scope) {
        return denied;
    }
    let require_allow_subagents = matches!(caller_scope, BatchCallerScope::SubagentReadOnly { .. });

    // Phase 3: Read-only verified load + pre-check conjunction (zero `--once` consumed if anything fails!).
    let initial_snap = match load_verified_workspace_grants(grants_dir, workspace_ns) {
        Ok(Some(snap)) => snap,
        Ok(None) => return deny_for_unmatched_with_scope(requirements, caller_scope),
        Err(store_err) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: store_err.to_string(),
            };
        }
    };

    let mut needs_lock = false;
    let mut initial_matched_ids = Vec::new();
    for req in requirements {
        let Some(grant) = find_matching_grant_for_req_with_scope(
            &initial_snap.grants,
            req,
            now_unix,
            session_id,
            require_allow_subagents,
        ) else {
            let expired = find_expired_matching_grants(
                &initial_snap.grants,
                req,
                now_unix,
                require_allow_subagents,
            );
            if let Err(msg) = record_expired_grants_audit(
                grants_dir,
                &expired,
                workspace_ns,
                caller_scope,
                now_unix,
            ) {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: msg,
                };
            }
            return deny_for_unmatched_with_grants(
                &initial_snap.grants,
                req,
                now_unix,
                caller_scope,
            );
        };
        // Also check pre-creation anchor integrity if grant carries `anchor_ancestor`.
        if let GrantTarget::Path {
            anchor_ancestor: Some(anc),
            ..
        } = &grant.target
            && let BatchGrantRequirement::Path { canonical_path, .. } = req
            && let Err(msg) = verify_no_materialized_symlink_components(canonical_path, Some(anc))
        {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: msg,
            };
        }
        if matches!(grant.duration, GrantDuration::Once { .. }) {
            needs_lock = true;
        }
        if !require_allow_subagents
            && matches!(
                req,
                BatchGrantRequirement::Path {
                    capability: GrantCapability::FsWrite,
                    workspace_rel_path: Some(_),
                    ..
                }
            )
            && head_oid.is_some()
        {
            needs_lock = true;
        }
        if !initial_matched_ids.contains(&grant.grant_id) {
            initial_matched_ids.push(grant.grant_id.clone());
        }
    }

    if !needs_lock {
        let now_iso = format_unix_to_rfc3339_utc(now_unix);
        let ev_store_opt = match open_runtime_events_store(grants_dir) {
            Ok(store) => store,
            Err(msg) => {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: msg,
                };
            }
        };
        for gid in &initial_matched_ids {
            if let Some(grant) = initial_snap
                .grants
                .iter()
                .find(|entry| &entry.grant_id == gid)
                && let Err(msg) = persist_grant_runtime_audit(
                    grants_dir,
                    ev_store_opt.as_ref(),
                    workspace_ns,
                    grant,
                    "used",
                    caller_scope,
                    now_unix,
                    &now_iso,
                )
            {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: msg,
                };
            }
        }
        return BatchGrantDecision::Allowed {
            matched_grant_ids: initial_matched_ids,
            consumed_once_ids: Vec::new(),
        };
    }

    // Phase 4: Exclusive `flock(LOCK_EX)` re-verification + atomic `--once` consumption + `Stop` receipts.
    let _lock = match acquire_grants_lock(grants_dir) {
        Ok(lock_guard) => lock_guard,
        Err(lock_err) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: lock_err.to_string(),
            };
        }
    };

    let key = match load_grants_key_readonly(grants_dir) {
        Ok(Some(key_bytes)) => key_bytes,
        Ok(None) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: "POLICY_TAMPER_DETECTED: grants.key missing under lock".to_string(),
            };
        }
        Err(key_err) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: key_err.to_string(),
            };
        }
    };

    let mut snap = match load_verified_workspace_grants(grants_dir, workspace_ns) {
        Ok(Some(loaded_snap)) => loaded_snap,
        Ok(None) => return deny_for_unmatched_with_scope(requirements, caller_scope),
        Err(store_err) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: store_err.to_string(),
            };
        }
    };

    // Re-match EVERY requirement under lock.
    let mut matched_ids = Vec::new();
    let mut once_targets: Vec<(String, String)> = Vec::new();
    let mut seen_once: HashSet<String> = HashSet::new();
    let mut write_receipt_specs: Vec<(String, String, GrantTier, Option<u64>)> = Vec::new();

    for req in requirements {
        let Some(grant) = find_matching_grant_for_req_with_scope(
            &snap.grants,
            req,
            now_unix,
            session_id,
            require_allow_subagents,
        ) else {
            let expired =
                find_expired_matching_grants(&snap.grants, req, now_unix, require_allow_subagents);
            if let Err(msg) = record_expired_grants_audit(
                grants_dir,
                &expired,
                workspace_ns,
                caller_scope,
                now_unix,
            ) {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: msg,
                };
            }
            return deny_for_unmatched_with_grants(&snap.grants, req, now_unix, caller_scope);
        };
        if !matched_ids.contains(&grant.grant_id) {
            matched_ids.push(grant.grant_id.clone());
        }
        if matches!(grant.duration, GrantDuration::Once { .. })
            && seen_once.insert(grant.grant_id.clone())
        {
            let rel_or_abs = match req {
                BatchGrantRequirement::Path {
                    workspace_rel_path: Some(rel),
                    ..
                } => rel.clone(),
                BatchGrantRequirement::Path { canonical_path, .. } => canonical_path.clone(),
                BatchGrantRequirement::GitLocal { action } => {
                    format!("git_local:{}", action.as_str())
                }
            };
            once_targets.push((grant.grant_id.clone(), rel_or_abs));
        }
        if !require_allow_subagents
            && let BatchGrantRequirement::Path {
                capability: GrantCapability::FsWrite,
                workspace_rel_path: Some(rel),
                tier,
                ..
            } = req
        {
            write_receipt_specs.push((
                grant.grant_id.clone(),
                rel.clone(),
                *tier,
                grant.expires_at_unix,
            ));
        }
    }

    // Open the audit ledger BEFORE consuming any `--once` receipt so tampered/unwritable
    // `events.sqlite` fails closed before burning a single-use grant (`M7`).
    let ev_store_opt = match open_runtime_events_store(grants_dir) {
        Ok(store) => store,
        Err(msg) => {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: msg,
            };
        }
    };

    let now_iso = format_unix_to_rfc3339_utc(now_unix);
    let effective_head = head_oid.unwrap_or("NO_HEAD").to_string();
    let mut consumed_once_ids = Vec::new();

    for (gid, rel_path) in &once_targets {
        let mut receipt = ConsumedOnceReceipt {
            grant_id: gid.clone(),
            workspace_ns: workspace_ns.to_string(),
            head_oid: effective_head.clone(),
            canonical_rel_path: rel_path.clone(),
            session_id: session_id.map(ToOwned::to_owned),
            consumed_at: now_iso.clone(),
            consumed_at_unix: now_unix,
            mac_hex: String::new(),
        };
        match claim_once_receipt_atomic(grants_dir, &key, &mut receipt) {
            Ok(_) => consumed_once_ids.push(gid.clone()),
            Err(GrantStoreError::AlreadyConsumed(msg)) => {
                return BatchGrantDecision::Denied {
                    code: "ACCESS_GRANT_ALREADY_CONSUMED".to_string(),
                    reason: msg,
                };
            }
            Err(claim_err) => {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: claim_err.to_string(),
                };
            }
        }
    }

    if !consumed_once_ids.is_empty() {
        for grant in &mut snap.grants {
            if consumed_once_ids.contains(&grant.grant_id) {
                grant.status = GrantStatus::Consumed;
                grant.consumed_at = Some(now_iso.clone());
                grant.use_count = grant.use_count.saturating_add(1);
                if let Err(msg) = persist_grant_runtime_audit(
                    grants_dir,
                    ev_store_opt.as_ref(),
                    workspace_ns,
                    grant,
                    "consumed",
                    caller_scope,
                    now_unix,
                    &now_iso,
                ) {
                    return BatchGrantDecision::Denied {
                        code: "POLICY_TAMPER_DETECTED".to_string(),
                        reason: msg,
                    };
                }
            }
        }
        snap.updated_at = now_iso.clone();
        if let Err(save_err) = save_verified_workspace_grants_locked(grants_dir, &key, &mut snap) {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: save_err.to_string(),
            };
        }
    }

    if !require_allow_subagents && let Some(oid) = head_oid {
        for (gid, rel, tier, exp_unix) in write_receipt_specs {
            let mut write_receipt = GrantWriteReceipt {
                grant_id: gid,
                workspace_ns: workspace_ns.to_string(),
                head_oid: oid.to_string(),
                canonical_rel_path: rel,
                tier,
                session_id: session_id.map(ToOwned::to_owned),
                issued_at: now_iso.clone(),
                issued_at_unix: now_unix,
                expires_at_unix: exp_unix,
                mac_hex: String::new(),
            };
            if let Err(receipt_err) =
                record_write_receipt_locked(grants_dir, &key, &mut write_receipt)
            {
                return BatchGrantDecision::Denied {
                    code: "POLICY_TAMPER_DETECTED".to_string(),
                    reason: receipt_err.to_string(),
                };
            }
        }
    }

    // Record `GRANT_USED` / `BREAK_GLASS_GRANT_USED` for every reusable matched grant in the locked path.
    for gid in &matched_ids {
        if consumed_once_ids.contains(gid) {
            continue;
        }
        if let Some(grant) = snap.grants.iter().find(|entry| &entry.grant_id == gid)
            && let Err(msg) = persist_grant_runtime_audit(
                grants_dir,
                ev_store_opt.as_ref(),
                workspace_ns,
                grant,
                "used",
                caller_scope,
                now_unix,
                &now_iso,
            )
        {
            return BatchGrantDecision::Denied {
                code: "POLICY_TAMPER_DETECTED".to_string(),
                reason: msg,
            };
        }
    }

    BatchGrantDecision::Allowed {
        matched_grant_ids: matched_ids,
        consumed_once_ids,
    }
}

fn deny_for_unmatched_with_scope(
    reqs: &[BatchGrantRequirement],
    caller_scope: BatchCallerScope<'_>,
) -> BatchGrantDecision {
    if let BatchCallerScope::SubagentReadOnly { origin_trace_id } = caller_scope {
        let target_desc = reqs
            .first()
            .map(|req| match req {
                BatchGrantRequirement::Path { canonical_path, .. } => canonical_path.clone(),
                BatchGrantRequirement::GitLocal { action } => {
                    format!("git_local:{}", action.as_str())
                }
            })
            .unwrap_or_else(|| "<target>".to_string());
        return BatchGrantDecision::Denied {
            code: "SELF_CORROBORATION_FORBIDDEN".to_string(),
            reason: format!(
                "SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID={origin_trace_id}) has no active `--allow-subagents` Tier-2A FsRead grant covering `{target_desc}`"
            ),
        };
    }

    let has_2b = reqs.iter().any(|req| {
        matches!(
            req,
            BatchGrantRequirement::Path {
                tier: GrantTier::Tier2SensitiveBreakGlass,
                ..
            }
        )
    });
    if has_2b {
        let target_desc = reqs
            .iter()
            .find_map(|req| match req {
                BatchGrantRequirement::Path {
                    canonical_path,
                    tier: GrantTier::Tier2SensitiveBreakGlass,
                    ..
                } => Some(canonical_path.as_str()),
                _ => None,
            })
            .unwrap_or("<sensitive>");
        BatchGrantDecision::Denied {
            code: "TIER2_SENSITIVE_BREAK_GLASS".to_string(),
            reason: format!(
                "TIER2_SENSITIVE_BREAK_GLASS: target `{target_desc}` is a sensitive secret/persistence file denied by default. Call `cortex_request_access` for single-file ephemeral break-glass approval (requires human `/dev/tty` `--ack-secret-risk` + PIN + verbatim path)."
            ),
        }
    } else {
        let target_desc = reqs
            .first()
            .map(|req| match req {
                BatchGrantRequirement::Path { canonical_path, .. } => canonical_path.clone(),
                BatchGrantRequirement::GitLocal { action } => {
                    format!("git_local:{}", action.as_str())
                }
            })
            .unwrap_or_else(|| "<target>".to_string());
        BatchGrantDecision::Denied {
            code: "ACCESS_GRANT_REQUIRED".to_string(),
            reason: format!(
                "ACCESS_GRANT_REQUIRED: target `{target_desc}` is Tier-2 protected by default with no active grant. Call MCP tool `cortex_request_access` and present the returned `cortex grant approve <ID> ...` command to the human operator."
            ),
        }
    }
}
