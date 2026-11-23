//! Hardened HITL promotion & rejection RPC entrypoints (`#8`, `#10`, `#14`).

#![forbid(unsafe_code)]

use super::backend_from_state;
use super::challenges::{
    emit_hitl_pin_to_controlling_tty, PromoteChallengeRequest, PromoteChallengeResponse,
    PromoteChallengeStore, PromoteCommitRequest, PromoteCommitResponse, PROMOTE_CHALLENGE_TTL_SECS,
};
pub use super::promote_verify::PromoteCallerContext;
use super::promote_verify::{
    apply_hitl_action_in_tx, count_verified_approvals, load_maintainers_fail_closed,
    load_pending_mutation_and_node, parse_target_sensitivity_fail_closed, verify_caller_context,
    verify_proof_and_resolve_reviewer,
};
use crate::serve::{monotonic_iso8601_after, AuthenticatedSession, CortexCoreBackend, DaemonState};
use cortex_core::db::{approve_hitl_mutation, record_hitl_approval};
use cortex_core::{EpistemicStatus, IndexedNode, Reversibility};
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
        peer_privilege_verified: session.peer_privilege_verified,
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
    let _ = load_maintainers_fail_closed(workspace_root)?;
    let target_sens = parse_target_sensitivity_fail_closed(req.target_sensitivity.as_deref())?;

    let conn = backend
        .engine()
        .cortex_pool()
        .acquire()
        .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
    let (target_uid, target_rev_seq, db_action, _node) =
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

    let mut entry = challenges
        .issue_bound(
            &req.mutation_id,
            &target_uid,
            target_rev_seq,
            &action_kind,
            target_sens,
            authorized_namespace,
            binding,
            tty_available,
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
        peer_privilege_verified: session.peer_privilege_verified,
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

    let now_iso = monotonic_iso8601_after(&existing.valid_from);
    let is_high_risk = existing.reversibility == Reversibility::OneWayDoor
        || existing.epistemic_status == EpistemicStatus::Constitutional;
    let required_quorum = maintainers_opt
        .as_ref()
        .map(|reg| reg.effective_quorum(is_high_risk, &now_iso))
        .unwrap_or(1);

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
        maintainers_opt.as_ref(),
        required_quorum,
        &now_iso,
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

    let approvals_count = count_verified_approvals(
        &tx,
        &req.mutation_id,
        maintainers_opt.as_ref(),
        required_quorum,
        &now_iso,
    )
    .map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;

    if approvals_count < required_quorum {
        tx.commit().map_err(|e| ("ADMIN_DB_ERROR".to_string(), e.to_string()))?;
        return Ok(PromoteCommitResponse {
            status: "quorum_pending".to_string(),
            mutation_id: req.mutation_id.clone(),
            target_uid,
            approvals_count,
            required_quorum,
            epistemic_status: existing.epistemic_status.as_str().to_string(),
            sensitivity: existing.sensitivity.as_str().to_string(),
            stage_status: existing.stage_status.as_str().to_string(),
        });
    }

    let approved_rows = approve_hitl_mutation(&tx, &req.mutation_id, &now_iso)
        .map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;
    if approved_rows != 1 {
        return Err((
            "MUTATION_NOT_PENDING".to_string(),
            format!("approve_hitl_mutation updated {approved_rows} rows (expected 1)"),
        ));
    }

    let updated = apply_hitl_action_in_tx(
        &tx,
        &target_uid,
        target_rev_seq,
        &action_raw,
        target_sens,
        &now_iso,
        &reason,
    )
    .map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;
    tx.commit().map_err(|e| ("PROMOTE_APPLY_ERROR".to_string(), e.to_string()))?;

    if action_raw == "PROMOTE_TEACH_RULE" {
        let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
        let _ = engine
            .rcu()
            .upsert_node(Some(&conn), IndexedNode::from_record(&updated), vec, &now_iso);
    } else if action_raw == "DEPRECATE" || action_raw == "ARCHIVE" {
        let _ = engine.rcu().mark_deprecated(
            Some(&conn),
            &updated.uid,
            updated.rowid_id,
            updated.wal_seq.max(0) as u64,
            &now_iso,
        );
    }
    let _ = engine.persist_snapshot();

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
