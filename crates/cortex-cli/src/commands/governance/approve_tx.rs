//! Single `BEGIN IMMEDIATE` transactional execution for `cortex approve` (`#41`).

#![forbid(unsafe_code)]

use super::sig_verify::MAINTAINER_SSHSIG_CHANNEL;
use crate::exit_codes::CanonicalExitCode;
use crate::serve::monotonic_iso8601_after;
use cortex_core::db::nodes::{approve_hitl_mutation, get_hitl_mutation_row, get_node_by_uid};
use cortex_core::db::{
    count_hitl_approvals_for_mutation, list_hitl_approvals_for_mutation, record_hitl_approval,
};
use cortex_core::{MaintainersRegistry, NodeRecord, Sensitivity};
use rusqlite::{params, Connection, TransactionBehavior};
use std::process::ExitCode;

pub(super) enum ApproveTxOutcome {
    QuorumPending {
        approvals: usize,
    },
    Applied {
        approvals: usize,
        node: Box<NodeRecord>,
        apply_ts: String,
    },
}

pub(super) struct ApproveTxParams<'a> {
    pub mutation_id: &'a str,
    pub expected_action: &'a str,
    pub effective_reviewer: &'a str,
    pub approval_channel: &'a str,
    pub sig_to_store: Option<&'a str>,
    pub target_sens: Sensitivity,
    pub required_quorum: usize,
    pub trust_utc: &'a str,
    pub reason: &'a str,
    pub registry_opt: Option<&'a MaintainersRegistry>,
}

pub(super) fn execute_approve_tx(
    conn: &mut Connection,
    p: &ApproveTxParams<'_>,
) -> Result<ApproveTxOutcome, (ExitCode, String)> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::SandboxUnavailable),
                format!("failed starting BEGIN IMMEDIATE transaction: {e}"),
            )
        })?;
    let usage = |m: String| (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), m);

    let row = get_hitl_mutation_row(&tx, p.mutation_id)
        .map_err(|e| usage(e.to_string()))?
        .ok_or_else(|| usage(format!("unknown mutation_id '{}'", p.mutation_id)))?;
    if row.status != "PENDING" {
        return Err(usage(format!(
            "mutation '{}' is not PENDING (status={})",
            p.mutation_id, row.status
        )));
    }
    let existing = get_node_by_uid(&tx, &row.target_uid)
        .map_err(|e| usage(e.to_string()))?
        .ok_or_else(|| usage(format!("target node '{}' not found", row.target_uid)))?;
    if row.target_rev_seq != existing.rev_seq || row.requested_action != p.expected_action {
        return Err(usage(format!(
            "stale or concurrently modified mutation '{}' (target_rev_seq={}, node rev_seq={})",
            p.mutation_id, row.target_rev_seq, existing.rev_seq
        )));
    }
    let apply_ts = monotonic_iso8601_after(&existing.valid_from);

    let inserted = record_hitl_approval(
        &tx,
        p.mutation_id,
        p.effective_reviewer,
        p.approval_channel,
        p.sig_to_store,
        &apply_ts,
    )
    .map_err(|e| usage(format!("failed recording approval: {e}")))?;
    if !inserted {
        return Err(usage(format!(
            "duplicate reviewer approval rejected (`{}` already approved `{}`)",
            p.effective_reviewer, p.mutation_id
        )));
    }

    // Whenever `_genesis/maintainers.toml` is configured, only active-maintainer cryptographic
    // approvals count, regardless of `required_quorum` (never raw unsigned rows).
    let approvals = if let Some(reg) = p.registry_opt {
        if reg.active_count(p.trust_utc) == 0 {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                "POLICY_TAMPER_DETECTED: no active maintainers in `_genesis/maintainers.toml`"
                    .to_string(),
            ));
        }
        let rows = list_hitl_approvals_for_mutation(&tx, p.mutation_id)
            .map_err(|e| usage(format!("failed listing approvals: {e}")))?;
        rows.iter()
            .filter(|a| {
                matches!(a.channel.as_str(), MAINTAINER_SSHSIG_CHANNEL | "webauthn_verified")
                    && reg
                        .maintainers
                        .iter()
                        .any(|m| m.id == a.reviewer_id && m.is_active_at(p.trust_utc))
            })
            .count()
    } else if p.required_quorum > 1 {
        0
    } else {
        count_hitl_approvals_for_mutation(&tx, p.mutation_id)
            .map_err(|e| usage(format!("failed counting approvals: {e}")))?
    };

    if approvals < p.required_quorum {
        tx.commit().map_err(|e| usage(format!("commit failed: {e}")))?;
        return Ok(ApproveTxOutcome::QuorumPending { approvals });
    }

    let approved_rows = approve_hitl_mutation(&tx, p.mutation_id, &apply_ts)
        .map_err(|e| usage(format!("approve_hitl_mutation failed: {e}")))?;
    if approved_rows != 1 {
        return Err(usage(format!(
            "concurrent HITL state transition rejected (approve_hitl_mutation affected {approved_rows} rows)"
        )));
    }

    let node_rows = match row.requested_action.as_str() {
        "PROMOTE_TEACH_RULE" => tx
            .execute(
                "UPDATE nodes
                 SET epistemic_status = 'HUMAN_VERIFIED',
                     sensitivity = ?2,
                     valid_from = ?3,
                     change_reason = ?4,
                     updated_at = ?3
                 WHERE uid = ?1 AND rev_seq = ?5 AND epistemic_status = 'PROVISIONAL'",
                params![
                    row.target_uid,
                    p.target_sens.as_str(),
                    apply_ts,
                    p.reason,
                    existing.rev_seq
                ],
            )
            .map_err(|e| usage(format!("PROMOTE_TEACH_RULE update failed: {e}")))?,
        "DEPRECATE" => tx
            .execute(
                "UPDATE nodes
                 SET stage_status = 'DEPRECATED',
                     valid_from = ?2,
                     change_reason = ?3,
                     updated_at = ?2
                 WHERE uid = ?1 AND rev_seq = ?4",
                params![row.target_uid, apply_ts, p.reason, existing.rev_seq],
            )
            .map_err(|e| usage(format!("DEPRECATE update failed: {e}")))?,
        "ARCHIVE" => tx
            .execute(
                "UPDATE nodes
                 SET stage_status = 'ARCHIVED',
                     valid_from = ?2,
                     change_reason = ?3,
                     updated_at = ?2
                 WHERE uid = ?1 AND rev_seq = ?4",
                params![row.target_uid, apply_ts, p.reason, existing.rev_seq],
            )
            .map_err(|e| usage(format!("ARCHIVE update failed: {e}")))?,
        other => return Err(usage(format!("unsupported HITL action '{other}'"))),
    };
    if node_rows != 1 {
        return Err(usage(format!(
            "target node '{}' update affected {node_rows} rows (expected 1); transaction rolled back",
            row.target_uid
        )));
    }

    let updated = get_node_by_uid(&tx, &row.target_uid)
        .map_err(|e| usage(e.to_string()))?
        .ok_or_else(|| usage("updated node missing after commit prep".to_string()))?;
    tx.commit().map_err(|e| usage(format!("commit failed: {e}")))?;
    Ok(ApproveTxOutcome::Applied {
        approvals,
        node: Box::new(updated),
        apply_ts,
    })
}
