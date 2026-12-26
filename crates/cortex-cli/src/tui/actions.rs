//! Interactive `/dev/tty` HITL approve and reject governance actions for `cortex tui`.
//!
//! Uses `compute_workspace_namespace_readonly` (zero `.git/cortex/ws_cap.token` writes),
//! `open_local_cli_sqlite_only`, and keeps rejection (`r`) strictly `SqliteOnlyZeroModel`.

#![forbid(unsafe_code)]

use super::sanitize::escape_for_terminal_review;
use crate::commands::common::{
    LocalCliSqliteHandle, compute_workspace_namespace_readonly, open_local_cli_engine,
    open_local_cli_sqlite_only,
};
use crate::commands::governance::approve::{ApproveReviewEvidence, format_approve_review_evidence};
use crate::commands::governance::compute_review_binding_hash;
use crate::commands::governance::sig_verify::{
    OwnedDecisionScopeTarget, partition_hitl_approval_rows,
};
use crate::ipc::current_euid;
use crate::ipc::is_namespace_within_boundary;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::{monotonic_iso8601_after, monotonic_iso8601_utc};
use crate::tty_challenge::{HumanTty, verify_human_tty_presence_for_db};
use cortex_core::adr_health::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
use cortex_core::db::nodes::{
    PendingHitlMutationRow, deprecate_node_in_namespace, get_hitl_mutation_row,
    get_node_by_namespace_and_uid,
};
use cortex_core::db::{
    PromoteTeachRuleRequest, approve_hitl_mutation, count_hitl_approvals_for_mutation,
    list_hitl_approvals_for_mutation, promote_teach_rule_in_tx, record_hitl_approval,
    reject_hitl_mutation_in_namespace, validate_supersedes_target_for_node_type_in_namespace,
};
use cortex_core::{
    GovernanceVerdict, MaintainersRegistry, NodeRecord, PolicyLockfile, Sensitivity,
};
use std::path::Path;

fn load_tui_workspace_governance(
    workspace_root: Option<&Path>,
) -> Result<(Option<PolicyLockfile>, Option<MaintainersRegistry>), String> {
    let Some(ws) = workspace_root else {
        return Ok((None, None));
    };
    let policy_lock_opt = cortex_core::verify_policy_lock_nofollow(ws)?;
    let registry_opt = MaintainersRegistry::load_from_workspace_nofollow(ws)
        .map_err(|e| format!("MAINTAINERS_TAMPERED: {e}"))?;
    Ok((policy_lock_opt, registry_opt))
}

pub(crate) fn evaluate_tui_hitl_verdict(
    conn: &rusqlite::Connection,
    mutation_id: &str,
    reg: &MaintainersRegistry,
    node: &NodeRecord,
    lock_quorum: usize,
    trust_utc: &str,
) -> Result<GovernanceVerdict, String> {
    let rows = list_hitl_approvals_for_mutation(conn, mutation_id)
        .map_err(|e| format!("list approvals failed: {e}"))?;
    let (approvers, vetoers) = partition_hitl_approval_rows(&rows);
    let scope_target = OwnedDecisionScopeTarget::from_node(node);
    Ok(reg.evaluate_decision_signatures(
        &scope_target.as_target(),
        lock_quorum,
        trust_utc,
        &approvers,
        &vetoers,
    ))
}

fn finalize_tui_sqlite_mutation(
    db_handle: LocalCliSqliteHandle,
    cortex_db: &Path,
    workspace_root: Option<&Path>,
    needs_embed_snapshot: bool,
) {
    let is_default_db = db_handle.is_default_db;
    if needs_embed_snapshot {
        if let Ok(conn) = db_handle.pool.acquire() {
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        }
        drop(db_handle);
        if let Ok(eng) = open_local_cli_engine(Some(cortex_db.to_path_buf())) {
            let _ = eng.persist_snapshot();
        }
        if is_default_db
            && let Some(ws) = workspace_root
        {
            crate::commands::adr_cmd::notify_running_daemon_wal_sync(ws);
        }
    } else if let Some(ws) = workspace_root {
        db_handle.checkpoint_and_notify_daemon(ws);
    } else if let Ok(conn) = db_handle.pool.acquire() {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }
}

fn effective_lock_quorum(policy_lock_opt: Option<&PolicyLockfile>, node: &NodeRecord) -> usize {
    let scope_target = OwnedDecisionScopeTarget::from_node(node);
    policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1)
}

fn check_workspace_boundary(
    workspace_root: Option<&Path>,
    mutation_id: &str,
    node: &NodeRecord,
) -> Result<(), String> {
    if let Some(ws) = workspace_root {
        let ws_ns = compute_workspace_namespace_readonly(ws);
        if !is_namespace_within_boundary(&ws_ns, &node.namespace) {
            return Err(format!(
                "NAMESPACE_BOLA_DENIED: mutation '{mutation_id}' target '{}' belongs to namespace '{}', outside workspace '{ws_ns}'",
                node.uid, node.namespace
            ));
        }
    }
    Ok(())
}

fn load_superseded_node_if_promote(
    conn: &rusqlite::Connection,
    row: &PendingHitlMutationRow,
) -> Option<NodeRecord> {
    if row.requested_action != "PROMOTE_TEACH_RULE" {
        return None;
    }
    row.supersedes_uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|sup| {
            get_node_by_namespace_and_uid(conn, &row.target_namespace, sup)
                .ok()
                .flatten()
        })
}

fn preflight_approve_candidate(
    conn: &rusqlite::Connection,
    workspace_root: Option<&Path>,
    mutation_id: &str,
    policy_lock_opt: Option<&PolicyLockfile>,
    registry_opt: Option<&MaintainersRegistry>,
    trust_utc: &str,
) -> Result<(PendingHitlMutationRow, NodeRecord, Option<NodeRecord>), String> {
    let Some(row) = get_hitl_mutation_row(conn, mutation_id).ok().flatten() else {
        return Err(format!("unknown mutation_id '{mutation_id}'"));
    };
    if row.status != "PENDING" {
        return Err(format!(
            "mutation '{mutation_id}' is not PENDING (status={})",
            row.status
        ));
    }
    if row.requested_action == "MODIFY_CONSTITUTIONAL" {
        return Err("payloadless MODIFY_CONSTITUTIONAL approval is forbidden".to_string());
    }
    if !matches!(
        row.requested_action.as_str(),
        "PROMOTE_TEACH_RULE" | "DEPRECATE"
    ) {
        return Err(format!(
            "unsupported HITL action '{}' in interactive TUI (use `cortex approve`)",
            row.requested_action
        ));
    }
    let Some(existing) =
        get_node_by_namespace_and_uid(conn, &row.target_namespace, &row.target_uid)
            .ok()
            .flatten()
    else {
        return Err(format!("target node '{}' missing", row.target_uid));
    };
    if row.target_rev_seq != existing.rev_seq {
        return Err(format!(
            "stale mutation '{mutation_id}' (target_rev_seq={} != current rev_seq={})",
            row.target_rev_seq, existing.rev_seq
        ));
    }
    check_workspace_boundary(workspace_root, mutation_id, &existing)?;

    let lock_quorum = effective_lock_quorum(policy_lock_opt, &existing);
    if let Some(reg) = registry_opt {
        if reg.active_count(trust_utc) == 0 {
            return Err(
                "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` has no active maintainers"
                    .to_string(),
            );
        }
        let verdict = evaluate_tui_hitl_verdict(
            conn,
            mutation_id,
            reg,
            &existing,
            lock_quorum,
            trust_utc,
        )?;
        if let GovernanceVerdict::Vetoed { reason, .. } = verdict {
            return Err(format!("VETOED: {reason}"));
        }
        let eff_quorum = verdict.effective_policy().effective_min_quorum;
        let verified_count = match &verdict {
            GovernanceVerdict::Approved {
                verified_approvers, ..
            }
            | GovernanceVerdict::Denied {
                verified_approvers, ..
            }
            | GovernanceVerdict::Vetoed {
                verified_approvers, ..
            } => verified_approvers.len(),
        };
        return Err(format!(
            "CRYPTO_AUTH_REQUIRED: `_genesis/maintainers.toml` is active (verified approvals={verified_count}/{eff_quorum}); unsigned `/dev/tty` TUI approval is forbidden even at quorum 1 (`ADR-0004`). Approve cryptographically with `cortex approve {mutation_id} --reviewer <id> --sign-key <key>` or the WebAuthn UI."
        ));
    }
    if lock_quorum > 1 {
        return Err(format!(
            "QUORUM_REQUIRED: `policy.lock.json` requires quorum {lock_quorum} > 1; unsigned `/dev/tty` TUI approval cannot satisfy quorum (`ADR-0004`)."
        ));
    }
    let sup_node = load_superseded_node_if_promote(conn, &row);
    Ok((row, existing, sup_node))
}

struct AppliedTuiApprove {
    updated: NodeRecord,
    action_raw: String,
    now_iso: String,
    needs_embed: bool,
}

#[allow(clippy::too_many_arguments)]
fn commit_approve_tx(
    tx: &rusqlite::Transaction<'_>,
    workspace_root: Option<&Path>,
    mutation_id: &str,
    policy_lock_opt: Option<&PolicyLockfile>,
    review_binding_hash: &str,
    approval_sensitivity: Sensitivity,
    channel: &str,
) -> Result<(Option<AppliedTuiApprove>, String), String> {
    let Some(row) = get_hitl_mutation_row(tx, mutation_id).ok().flatten() else {
        return Err(format!("unknown mutation_id '{mutation_id}'"));
    };
    if row.status != "PENDING" {
        return Err(format!(
            "mutation '{mutation_id}' is not PENDING (status={})",
            row.status
        ));
    }
    if row.requested_action == "MODIFY_CONSTITUTIONAL" {
        return Err("payloadless MODIFY_CONSTITUTIONAL approval is forbidden".to_string());
    }
    let Some(existing) =
        get_node_by_namespace_and_uid(tx, &row.target_namespace, &row.target_uid)
            .ok()
            .flatten()
    else {
        return Err(format!("target node '{}' missing", row.target_uid));
    };
    let sup_node = load_superseded_node_if_promote(tx, &row);
    if compute_review_binding_hash(&row, &existing, sup_node.as_ref()) != review_binding_hash {
        return Err(format!(
            "MUTATION_CHANGED_SINCE_REVIEW: mutation '{mutation_id}' or its target node changed between review and commit"
        ));
    }
    if row.target_rev_seq != existing.rev_seq {
        return Err(format!(
            "stale mutation '{mutation_id}' (target_rev_seq={} != current rev_seq={})",
            row.target_rev_seq, existing.rev_seq
        ));
    }
    check_workspace_boundary(workspace_root, mutation_id, &existing)?;

    let target_ns = row.target_namespace;
    let target_uid = row.target_uid;
    let action_raw = row.requested_action;
    if action_raw == "PROMOTE_TEACH_RULE"
        && let Some(sup_uid) = row
            .supersedes_uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        validate_supersedes_target_for_node_type_in_namespace(
            tx,
            &target_ns,
            &target_uid,
            existing.node_type,
            sup_uid,
        )
        .map_err(|e| e.to_string())?;
    }

    let lock_quorum = effective_lock_quorum(policy_lock_opt, &existing);
    if lock_quorum > 1 {
        return Err(format!(
            "QUORUM_REQUIRED: `policy.lock.json` requires quorum {lock_quorum} > 1; unsigned `/dev/tty` TUI approval cannot satisfy quorum (`ADR-0004`)."
        ));
    }

    let now_iso = monotonic_iso8601_after(&existing.valid_from);
    let inserted = record_hitl_approval(tx, mutation_id, "local_human_tty", channel, None, &now_iso)
        .map_err(|e| format!("record_hitl_approval failed: {e}"))?;
    if !inserted {
        return Err(format!("duplicate approval for '{mutation_id}'"));
    }
    let approvals = count_hitl_approvals_for_mutation(tx, mutation_id)
        .map_err(|e| format!("count approvals failed: {e}"))?;
    if approvals < lock_quorum {
        return Ok((
            None,
            format!("quorum pending for {mutation_id}: {approvals}/{lock_quorum}"),
        ));
    }

    let reason = format!("approved via cortex tui ({mutation_id})");
    let (updated, needs_embed) = match action_raw.as_str() {
        "PROMOTE_TEACH_RULE" => {
            let po = promote_teach_rule_in_tx(
                tx,
                &PromoteTeachRuleRequest {
                    namespace: &target_ns,
                    mutation_id,
                    supersedes_override: None,
                    target_sensitivity: Some(approval_sensitivity),
                    reason: &reason,
                    now_iso: &now_iso,
                    attestation: None,
                    allow_pre_approved: false,
                },
            )
            .map_err(|e| e.to_string())?;
            (po.promoted_node, true)
        }
        "DEPRECATE" => {
            let approved_rows =
                approve_hitl_mutation(tx, mutation_id, &now_iso).map_err(|e| e.to_string())?;
            if approved_rows != 1 {
                return Err(format!(
                    "mutation '{mutation_id}' was not PENDING (updated {approved_rows} rows)"
                ));
            }
            let rec = deprecate_node_in_namespace(tx, &target_ns, &target_uid, &now_iso, &reason)
                .map_err(|e| e.to_string())?;
            (rec, false)
        }
        other => return Err(format!("unsupported HITL action '{other}'")),
    };

    let msg = format!(
        "approved {mutation_id} -> {target_uid} ({})",
        updated.sensitivity.as_str()
    );
    Ok((
        Some(AppliedTuiApprove {
            updated,
            action_raw,
            now_iso,
            needs_embed,
        }),
        msg,
    ))
}

fn open_tui_preflight_ro(cortex_db: &Path) -> Result<rusqlite::Connection, String> {
    match open_sqlite_readonly_wal_safe(cortex_db, current_euid(), false) {
        OpenRoOutcome::Opened(conn) => Ok(conn),
        OpenRoOutcome::Absent => Err(format!(
            "cortex.sqlite not found at {}",
            cortex_db.display()
        )),
        OpenRoOutcome::Tamper(msg)
        | OpenRoOutcome::SandboxRestricted(msg)
        | OpenRoOutcome::Unreadable(msg) => Err(msg),
    }
}

#[cfg(test)]
pub(crate) fn handle_interactive_hitl_approve(
    cortex_db: &Path,
    workspace_root: Option<&Path>,
    mutation_id: &str,
) -> Result<String, String> {
    handle_interactive_hitl_approve_with_sensitivity(
        cortex_db,
        workspace_root,
        mutation_id,
        Sensitivity::LocalOnly,
    )
}

pub(crate) fn handle_interactive_hitl_approve_with_sensitivity(
    cortex_db: &Path,
    workspace_root: Option<&Path>,
    mutation_id: &str,
    approval_sensitivity: Sensitivity,
) -> Result<String, String> {
    ensure_human_non_subagent_process("cortex tui approve")?;
    let (policy_lock_opt, registry_opt) = load_tui_workspace_governance(workspace_root)?;
    let trust_utc = monotonic_iso8601_utc();

    // Strictly read-only preflight before any write handle or `/dev/tty` prompt.
    let (pre_row, pre_node, pre_sup_node) = {
        let ro_conn = open_tui_preflight_ro(cortex_db)?;
        preflight_approve_candidate(
            &ro_conn,
            workspace_root,
            mutation_id,
            policy_lock_opt.as_ref(),
            registry_opt.as_ref(),
            &trust_utc,
        )?
    };

    let review_binding_hash =
        compute_review_binding_hash(&pre_row, &pre_node, pre_sup_node.as_ref());
    let evidence = format_approve_review_evidence(&ApproveReviewEvidence {
        mutation_id,
        requested_action: &pre_row.requested_action,
        status: &pre_row.status,
        actor: &pre_row.actor,
        reason: &pre_row.reason,
        target_namespace: &pre_row.target_namespace,
        target_uid: &pre_row.target_uid,
        target_rev_seq: pre_row.target_rev_seq,
        epistemic_status: pre_node.epistemic_status.as_str(),
        stage_status: pre_node.stage_status.as_str(),
        reversibility: pre_node.reversibility.as_str(),
        sensitivity: pre_node.sensitivity.as_str(),
        approval_sensitivity: approval_sensitivity.as_str(),
        title: &pre_node.title,
        body: &pre_node.body,
        supersedes_uid: pre_row
            .supersedes_uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
        supersedes_title: pre_sup_node.as_ref().map(|n| n.title.as_str()),
        related_candidates_json: pre_row.related_candidates_json.as_deref(),
    });
    let (tty_target, _) = escape_for_terminal_review(mutation_id);
    let channel = HumanTty::acquire_for_db("cortex tui approve", Some(cortex_db))?
        .confirm_with_context("cortex tui approve", &tty_target, &evidence)?;

    // Post-PIN TOCTOU re-verification before opening SQLite read-write.
    let (post_lock_opt, post_registry_opt) = load_tui_workspace_governance(workspace_root)?;
    if post_registry_opt.is_some() {
        return Err(
            "CRYPTO_AUTH_REQUIRED: `_genesis/maintainers.toml` became active during `/dev/tty` confirmation; unsigned TUI approval aborted (`ADR-0004`)."
                .to_string(),
        );
    }

    let db_handle = open_local_cli_sqlite_only(Some(cortex_db.to_path_buf()))?;
    let mut conn = db_handle
        .pool
        .acquire()
        .map_err(|e| format!("sqlite acquire failed: {e}"))?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| format!("sqlite BEGIN IMMEDIATE failed: {e}"))?;

    let (applied_opt, status_msg) = commit_approve_tx(
        &tx,
        workspace_root,
        mutation_id,
        post_lock_opt.as_ref(),
        &review_binding_hash,
        approval_sensitivity,
        &channel,
    )?;
    tx.commit().map_err(|e| format!("sqlite commit failed: {e}"))?;

    if let Some(AppliedTuiApprove {
        updated,
        action_raw,
        now_iso,
        needs_embed,
    }) = applied_opt
    {
        let events_db = crate::commands::governance::resolve_events_db_path_for_conn(&conn);
        drop(conn);
        finalize_tui_sqlite_mutation(db_handle, cortex_db, workspace_root, needs_embed);
        crate::commands::governance::append_governance_audit_entry(
            events_db.as_deref(),
            "local_human_tty",
            "TUI_HITL_APPROVE",
            Some(&updated.uid),
            &updated.namespace,
            serde_json::json!({
                "mutation_id": mutation_id,
                "action": action_raw,
                "epistemic_status": updated.epistemic_status.as_str(),
                "stage_status": updated.stage_status.as_str(),
                "sensitivity": updated.sensitivity.as_str(),
                "verification_channel": channel,
            }),
            &now_iso,
        )?;
    }
    Ok(status_msg)
}

pub(crate) fn handle_interactive_hitl_reject(
    cortex_db: &Path,
    workspace_root: Option<&Path>,
    mutation_id: &str,
) -> Result<String, String> {
    ensure_human_non_subagent_process("cortex tui reject")?;
    let (policy_lock_opt, registry_opt) = load_tui_workspace_governance(workspace_root)?;
    let trust_utc = monotonic_iso8601_utc();

    // Strictly read-only preflight before any write handle or `/dev/tty` prompt.
    let pre_node = {
        let ro_conn = open_tui_preflight_ro(cortex_db)?;
        let Some(row) = get_hitl_mutation_row(&ro_conn, mutation_id).ok().flatten() else {
            return Err(format!("unknown mutation_id '{mutation_id}'"));
        };
        let Some(existing) =
            get_node_by_namespace_and_uid(&ro_conn, &row.target_namespace, &row.target_uid)
                .ok()
                .flatten()
        else {
            return Err(format!("target node '{}' missing", row.target_uid));
        };
        check_workspace_boundary(workspace_root, mutation_id, &existing)?;

        let lock_quorum = effective_lock_quorum(policy_lock_opt.as_ref(), &existing);
        if let Some(reg) = registry_opt.as_ref() {
            if reg.active_count(&trust_utc) == 0 {
                return Err(
                    "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` has no active maintainers"
                        .to_string(),
                );
            }
            return Err(format!(
                "CRYPTO_AUTH_REQUIRED: `_genesis/maintainers.toml` is active; unsigned `/dev/tty` TUI rejection is forbidden even at quorum 1 (`ADR-0004`). Veto/reject cryptographically with `cortex reject {mutation_id} --signer <id> --sign-key <key> --reason \"...\"` or the WebAuthn UI."
            ));
        }
        if lock_quorum > 1 {
            return Err(format!(
                "QUORUM_REQUIRED: `policy.lock.json` requires quorum {lock_quorum} > 1; unsigned `/dev/tty` TUI rejection is forbidden (`ADR-0004`)."
            ));
        }
        existing
    };

    let (tty_target, _) = escape_for_terminal_review(mutation_id);
    let channel =
        verify_human_tty_presence_for_db("cortex tui reject", &tty_target, Some(cortex_db), false)?;

    // Post-PIN TOCTOU re-verification before opening SQLite read-write.
    let (post_lock_opt, post_registry_opt) = load_tui_workspace_governance(workspace_root)?;
    if post_registry_opt.is_some() {
        return Err(
            "CRYPTO_AUTH_REQUIRED: `_genesis/maintainers.toml` became active during `/dev/tty` confirmation; unsigned TUI rejection aborted (`ADR-0004`)."
                .to_string(),
        );
    }
    let post_lock_quorum = effective_lock_quorum(post_lock_opt.as_ref(), &pre_node);
    if post_lock_quorum > 1 {
        return Err(format!(
            "QUORUM_REQUIRED: `policy.lock.json` quorum changed to {post_lock_quorum} > 1; unsigned `/dev/tty` TUI rejection aborted (`ADR-0004`)."
        ));
    }

    let db_handle = open_local_cli_sqlite_only(Some(cortex_db.to_path_buf()))?;
    let conn = db_handle
        .pool
        .acquire()
        .map_err(|e| format!("sqlite acquire failed: {e}"))?;
    let now_iso = monotonic_iso8601_utc();
    let changed = reject_hitl_mutation_in_namespace(
        &conn,
        &pre_node.namespace,
        mutation_id,
        &now_iso,
        "rejected in cortex tui",
    )
    .map_err(|e| e.to_string())?;
    if changed {
        let events_db = crate::commands::governance::resolve_events_db_path_for_conn(&conn);
        drop(conn);
        finalize_tui_sqlite_mutation(db_handle, cortex_db, workspace_root, false);
        crate::commands::governance::append_governance_audit_entry(
            events_db.as_deref(),
            "local_human_tty",
            "TUI_HITL_REJECT",
            Some(&pre_node.uid),
            &pre_node.namespace,
            serde_json::json!({
                "mutation_id": mutation_id,
                "reason": "rejected in cortex tui",
                "verification_channel": channel,
            }),
            &now_iso,
        )?;
        Ok(format!("rejected {mutation_id}"))
    } else {
        Err(format!("mutation '{mutation_id}' was not PENDING"))
    }
}
