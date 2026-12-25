//! Hardened HITL promotion & rejection RPC entrypoints (`#8`, `#10`, `#14`).

#![forbid(unsafe_code)]

use super::backend_from_state;
use super::challenges::{
    emit_hitl_pin_to_controlling_tty, PromoteChallengeRequest, PromoteChallengeResponse,
    PromoteChallengeStore, PromoteCommitRequest, PromoteCommitResponse, PROMOTE_CHALLENGE_TTL_SECS,
};
pub use super::promote_verify::PromoteCallerContext;
use super::promote_verify::{
    apply_hitl_action_in_tx, build_promote_attestation, count_solo_approvals,
    evaluate_hitl_promotion_verdict, load_maintainers_fail_closed, load_pending_mutation_and_node,
    load_policy_lock_fail_closed, parse_target_sensitivity_fail_closed,
    validate_pending_supersedes_if_present, verify_caller_context,
    verify_proof_and_resolve_reviewer,
};
use crate::commands::governance::sig_verify::OwnedDecisionScopeTarget;
use crate::serve::{
    monotonic_iso8601_after, monotonic_iso8601_utc, AuthenticatedSession, CortexCoreBackend,
    DaemonState,
};
use cortex_core::db::record_hitl_approval;
use cortex_core::GovernanceVerdict;
use rusqlite::TransactionBehavior;
use std::path::Path;

pub use super::handle_promote_reject_with_backend;

pub fn handle_promote_challenge(
    state: &DaemonState,
    session: &AuthenticatedSession,
    peer_pid: Option<u32>,
    challenges: &PromoteChallengeStore,
    req: &PromoteChallengeRequest,
) -> Result<PromoteChallengeResponse, (String, String)> {
    let backend = backend_from_state(state)?;
    let caller = PromoteCallerContext::UdsPeer {
        peer_pid,
        peer_privilege_verified: session.allows_tier_a_human_admin(),
        origin_trace_id: session.origin_trace_id.as_deref(),
    };
    handle_promote_challenge_with_backend(
        backend,
        &session.canonical_workspace_root,
        &session.bound_namespace,
        caller,
        challenges,
        req,
    )
}

pub fn handle_promote_challenge_with_backend(
    backend: &CortexCoreBackend,
    workspace_root: &Path,
    authorized_namespace: &str,
    caller: PromoteCallerContext<'_>,
    challenges: &PromoteChallengeStore,
    req: &PromoteChallengeRequest,
) -> Result<PromoteChallengeResponse, (String, String)> {
    let (binding, tty_available) = verify_caller_context(caller)?;
    let policy_lock_opt = load_policy_lock_fail_closed(workspace_root)?;
    let maintainers_opt = load_maintainers_fail_closed(workspace_root)?;
    let target_sens = parse_target_sensitivity_fail_closed(req.target_sensitivity.as_deref())?;

    let conn = backend
        .engine()
        .cortex_pool()
        .acquire()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let (target_uid, target_rev_seq, db_action, node) =
        load_pending_mutation_and_node(&conn, &req.mutation_id, authorized_namespace)?;
    let action_kind = match req.action_kind.as_deref().map(str::trim) {
        Some(a) if a.eq_ignore_ascii_case("reject") => "REJECT".to_string(),
        None | Some("") | Some("approve") => db_action,
        Some(a) if a == db_action => db_action,
        Some(other) => {
            return Err((
                "INVALID_REQUEST".to_string(),
                format!("action_kind '{other}' does not match mutation action '{db_action}'"),
            ));
        }
    };
    if action_kind == "MODIFY_CONSTITUTIONAL" {
        return Err((
            "INVALID_HITL_ACTION".to_string(),
            "payloadless MODIFY_CONSTITUTIONAL approval is forbidden".to_string(),
        ));
    }

    let scope_target = OwnedDecisionScopeTarget::from_node(&node);
    let lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1);
    let include_tty_pin = tty_available && maintainers_opt.is_none() && lock_quorum <= 1;

    let mut entry = challenges
        .issue_bound(
            &req.mutation_id,
            &target_uid,
            target_rev_seq,
            &action_kind,
            target_sens,
            authorized_namespace,
            binding,
            include_tty_pin,
        )
        .map_err(|e| ("CSPRNG_ERROR".to_string(), e.to_string()))?;

    let mut pin_emitted = false;
    if let Some(ref pin) = entry.tty_pin {
        if emit_hitl_pin_to_controlling_tty(
            &entry.mutation_id,
            &entry.target_uid,
            entry.target_rev_seq,
            pin,
        )
        .is_ok()
        {
            pin_emitted = true;
        } else {
            challenges.clear_tty_pin(&entry.challenge_hex);
            entry.tty_pin = None;
        }
    }

    Ok(PromoteChallengeResponse {
        challenge_hex: entry.challenge_hex,
        mutation_id: entry.mutation_id,
        target_uid: entry.target_uid,
        target_rev_seq: entry.target_rev_seq,
        expires_in_secs: PROMOTE_CHALLENGE_TTL_SECS,
        tty_pin_required: pin_emitted,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn handle_promote_commit(
    state: &DaemonState,
    session: &AuthenticatedSession,
    peer_pid: Option<u32>,
    challenges: &PromoteChallengeStore,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteCommitRequest,
) -> Result<PromoteCommitResponse, (String, String)> {
    let backend = backend_from_state(state)?;
    let caller = PromoteCallerContext::UdsPeer {
        peer_pid,
        peer_privilege_verified: session.allows_tier_a_human_admin(),
        origin_trace_id: session.origin_trace_id.as_deref(),
    };
    handle_promote_commit_with_backend(
        backend,
        &session.canonical_workspace_root,
        &session.bound_namespace,
        caller,
        challenges,
        webauthn_store_opt,
        expected_origins,
        req,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn handle_promote_commit_with_backend(
    backend: &CortexCoreBackend,
    workspace_root: &Path,
    authorized_namespace: &str,
    caller: PromoteCallerContext<'_>,
    challenges: &PromoteChallengeStore,
    webauthn_store_opt: Option<&Path>,
    expected_origins: &[&str],
    req: &PromoteCommitRequest,
) -> Result<PromoteCommitResponse, (String, String)> {
    let (binding, _) = verify_caller_context(caller)?;
    let policy_lock_opt = load_policy_lock_fail_closed(workspace_root)?;
    let maintainers_opt = load_maintainers_fail_closed(workspace_root)?;
    let target_sens = parse_target_sensitivity_fail_closed(req.target_sensitivity.as_deref())?;

    let (target_uid, target_rev_seq, action_raw, existing) = {
        let conn = backend
            .engine()
            .cortex_pool()
            .acquire()
            .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
        load_pending_mutation_and_node(&conn, &req.mutation_id, authorized_namespace)?
    };
    if action_raw == "MODIFY_CONSTITUTIONAL" {
        return Err((
            "INVALID_HITL_ACTION".to_string(),
            "payloadless MODIFY_CONSTITUTIONAL approval is forbidden".to_string(),
        ));
    }

    let trust_utc = monotonic_iso8601_utc();
    if maintainers_opt
        .as_ref()
        .is_some_and(|reg| reg.active_count(&trust_utc) == 0)
    {
        return Err((
            "POLICY_TAMPER_DETECTED".to_string(),
            "_genesis/maintainers.toml has no active maintainers".to_string(),
        ));
    }
    let now_iso = monotonic_iso8601_after(&existing.valid_from);
    let scope_target = OwnedDecisionScopeTarget::from_node(&existing);
    let lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1);
    let effective_policy_opt = maintainers_opt
        .as_ref()
        .map(|reg| reg.evaluate_effective_policy(&scope_target.as_target(), lock_quorum, &trust_utc));
    let pre_required_quorum = effective_policy_opt
        .as_ref()
        .map(|ep| ep.effective_min_quorum)
        .unwrap_or(lock_quorum);
    if maintainers_opt.is_none() && pre_required_quorum > 1 {
        return Err((
            "POLICY_TAMPER_DETECTED".to_string(),
            format!(
                "policy.lock.json requires quorum {pre_required_quorum} >= 2, but `_genesis/maintainers.toml` is absent; refusing unanchored HITL approval"
            ),
        ));
    }

    let challenge = challenges
        .consume_bound(
            &req.challenge_hex,
            &req.mutation_id,
            target_rev_seq,
            &action_raw,
            target_sens,
            authorized_namespace,
            binding,
        )
        .map_err(|m| ("CHALLENGE_INVALID".to_string(), m))?;

    let (reviewer, verified_channel, sig_digest) = verify_proof_and_resolve_reviewer(
        backend,
        &challenge,
        &existing,
        maintainers_opt.as_ref(),
        effective_policy_opt.as_ref(),
        pre_required_quorum,
        &trust_utc,
        webauthn_store_opt,
        expected_origins,
        req,
    )?;

    let reason = req
        .note
        .clone()
        .unwrap_or_else(|| format!("approved via admin RPC by {reviewer} ({})", req.mutation_id));

    let engine = backend.engine();
    let mut conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;

    let (_, _, _, current_node) =
        load_pending_mutation_and_node(&tx, &req.mutation_id, authorized_namespace)?;
    if current_node.rev_seq != target_rev_seq {
        return Err((
            "CONFLICT".to_string(),
            "target node revision changed concurrently".to_string(),
        ));
    }

    let tx_scope = OwnedDecisionScopeTarget::from_node(&current_node);
    let tx_lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, tx_scope.is_high_risk)
        })
        .unwrap_or(1);

    if let Some(reg) = maintainers_opt.as_ref() {
        let pre_verdict = evaluate_hitl_promotion_verdict(
            &tx,
            &req.mutation_id,
            reg,
            &tx_scope,
            tx_lock_quorum,
            &trust_utc,
        )
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
        if let GovernanceVerdict::Vetoed { reason, .. } = pre_verdict {
            return Err(("VETOED".to_string(), reason));
        }
        if !pre_verdict
            .effective_policy()
            .eligible_maintainer_ids
            .contains(&reviewer)
        {
            return Err((
                "UNAUTHORIZED_REVIEWER".to_string(),
                format!(
                    "maintainer '{reviewer}' is outside authorized scope for target '{}'",
                    current_node.uid
                ),
            ));
        }
    }

    // `M5`: When `_genesis/maintainers.toml` is absent and `policy.lock.json` requires
    // `quorum >= 2`, fail closed immediately BEFORE inserting any `hitl_approvals` row!
    if maintainers_opt.is_none() && tx_lock_quorum > 1 {
        return Err((
            "POLICY_TAMPER_DETECTED".to_string(),
            format!(
                "policy.lock.json requires quorum {tx_lock_quorum} >= 2, but `_genesis/maintainers.toml` is absent; refusing to record unanchored HITL approval"
            ),
        ));
    }

    if action_raw == "PROMOTE_TEACH_RULE" {
        validate_pending_supersedes_if_present(
            &tx,
            &req.mutation_id,
            &current_node.namespace,
            &target_uid,
            current_node.node_type,
        )?;
    }

    if !record_hitl_approval(
        &tx,
        &req.mutation_id,
        &reviewer,
        &verified_channel,
        Some(&sig_digest),
        &now_iso,
    )
    .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
    {
        return Err((
            "DUPLICATE_REVIEWER".to_string(),
            format!("reviewer '{reviewer}' already approved '{}'", req.mutation_id),
        ));
    }

    let (approvals_count, required_quorum) = if let Some(reg) = maintainers_opt.as_ref() {
        match evaluate_hitl_promotion_verdict(
            &tx,
            &req.mutation_id,
            reg,
            &tx_scope,
            tx_lock_quorum,
            &trust_utc,
        )
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?
        {
            GovernanceVerdict::Approved {
                effective_policy,
                verified_approvers,
            } => (verified_approvers.len(), effective_policy.effective_min_quorum),
            GovernanceVerdict::Vetoed { reason, .. } => {
                return Err(("VETOED".to_string(), reason));
            }
            GovernanceVerdict::Denied {
                effective_policy,
                verified_approvers,
                reason,
                ..
            } => {
                if effective_policy.unsatisfiable_reason.is_some() {
                    return Err(("POLICY_UNSATISFIABLE".to_string(), reason));
                }
                tx.commit()
                    .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
                let events_db = crate::commands::governance::resolve_events_db_path_for_conn(&conn);
                crate::commands::governance::append_governance_audit_entry(
                    events_db.as_deref(),
                    &reviewer,
                    "PROMOTE_QUORUM_PENDING",
                    Some(&target_uid),
                    authorized_namespace,
                    serde_json::json!({
                        "mutation_id": req.mutation_id,
                        "action": action_raw,
                        "approvals_count": verified_approvers.len(),
                        "required_quorum": effective_policy.effective_min_quorum,
                        "verification_channel": verified_channel,
                    }),
                    &now_iso,
                )
                .map_err(|msg| ("POLICY_TAMPER_DETECTED".to_string(), msg))?;
                return Ok(PromoteCommitResponse {
                    status: "quorum_pending".to_string(),
                    mutation_id: req.mutation_id.clone(),
                    target_uid,
                    approvals_count: verified_approvers.len(),
                    required_quorum: effective_policy.effective_min_quorum,
                    epistemic_status: current_node.epistemic_status.as_str().to_string(),
                    sensitivity: current_node.sensitivity.as_str().to_string(),
                    stage_status: current_node.stage_status.as_str().to_string(),
                });
            }
        }
    } else if tx_lock_quorum > 1 {
        return Err((
            "POLICY_TAMPER_DETECTED".to_string(),
            format!(
                "policy.lock.json requires quorum {tx_lock_quorum} >= 2, but `_genesis/maintainers.toml` is absent"
            ),
        ));
    } else {
        let cnt = count_solo_approvals(&tx, &req.mutation_id, tx_lock_quorum)
            .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
        if cnt < tx_lock_quorum {
            tx.commit()
                .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
            let events_db = crate::commands::governance::resolve_events_db_path_for_conn(&conn);
            crate::commands::governance::append_governance_audit_entry(
                events_db.as_deref(),
                &reviewer,
                "PROMOTE_QUORUM_PENDING",
                Some(&target_uid),
                authorized_namespace,
                serde_json::json!({
                    "mutation_id": req.mutation_id,
                    "action": action_raw,
                    "approvals_count": cnt,
                    "required_quorum": tx_lock_quorum,
                    "verification_channel": verified_channel,
                }),
                &now_iso,
            )
            .map_err(|msg| ("POLICY_TAMPER_DETECTED".to_string(), msg))?;
            return Ok(PromoteCommitResponse {
                status: "quorum_pending".to_string(),
                mutation_id: req.mutation_id.clone(),
                target_uid,
                approvals_count: cnt,
                required_quorum: tx_lock_quorum,
                epistemic_status: current_node.epistemic_status.as_str().to_string(),
                sensitivity: current_node.sensitivity.as_str().to_string(),
                stage_status: current_node.stage_status.as_str().to_string(),
            });
        }
        (cnt, tx_lock_quorum)
    };

    let attestation = build_promote_attestation(&reviewer, &verified_channel, &sig_digest)?;
    let applied = apply_hitl_action_in_tx(
        &tx,
        &req.mutation_id,
        &current_node.namespace,
        &target_uid,
        target_rev_seq,
        &action_raw,
        target_sens,
        &now_iso,
        &reason,
        Some(&attestation),
    )?;
    let updated = applied.node;
    let apply_ts = applied.apply_ts;
    tx.commit().map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;

    let events_db = crate::commands::governance::resolve_events_db_path_for_conn(&conn);
    if action_raw == "PROMOTE_TEACH_RULE" {
        if let Some(ref po) = applied.promotion_outcome
            && cortex_core::db::apply_promotion_outcome_to_rcu_checked(
                Some(&conn),
                engine.rcu(),
                engine.embedder().as_ref(),
                po,
            )
            .unwrap_or(false)
        {
            engine.cache().clear_recall_responses();
        }
    } else if action_raw == "DEPRECATE" || action_raw == "ARCHIVE" {
        let _ = engine.rcu().mark_deprecated_in_namespace(
            Some(&conn),
            &updated.namespace,
            &updated.uid,
            updated.rowid_id,
            updated.wal_seq.max(0) as u64,
            &apply_ts,
        );
        if engine.rcu().advance_wal_seq_checked(updated.wal_seq.max(0) as u64) {
            engine.cache().clear_recall_responses();
        }
    }
    let _ = engine.persist_snapshot();
    let superseded_uid = applied
        .promotion_outcome
        .as_ref()
        .and_then(|po| po.superseded_node.as_ref())
        .map(|n| n.uid.as_str());
    let supersedes_edge_id = applied
        .promotion_outcome
        .as_ref()
        .and_then(|po| po.supersedes_edge.as_ref())
        .map(|e| e.edge_id.as_str());
    crate::commands::governance::append_governance_audit_entry(
        events_db.as_deref(),
        &reviewer,
        "PROMOTE_APPLIED",
        Some(&updated.uid),
        authorized_namespace,
        serde_json::json!({
            "mutation_id": req.mutation_id,
            "action": action_raw,
            "approvals_count": approvals_count,
            "required_quorum": required_quorum,
            "epistemic_status": updated.epistemic_status.as_str(),
            "sensitivity": updated.sensitivity.as_str(),
            "stage_status": updated.stage_status.as_str(),
            "verification_channel": verified_channel,
            "supersedes_uid": superseded_uid,
            "supersedes_edge_id": supersedes_edge_id,
        }),
        &apply_ts,
    )
    .map_err(|msg| ("POLICY_TAMPER_DETECTED".to_string(), msg))?;

    Ok(PromoteCommitResponse {
        status: "applied".to_string(),
        mutation_id: req.mutation_id.clone(),
        target_uid: updated.uid,
        approvals_count,
        required_quorum,
        epistemic_status: updated.epistemic_status.as_str().to_string(),
        sensitivity: updated.sensitivity.as_str().to_string(),
        stage_status: updated.stage_status.as_str().to_string(),
    })
}
