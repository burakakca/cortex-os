//! Zero-dependency 4-tab terminal TUI (`cortex tui`) and deterministic `--snapshot` entrypoint.

#![forbid(unsafe_code)]

pub mod sanitize;
pub mod term;
pub mod views;

pub use sanitize::{
    escape_for_terminal_review, escape_multiline_for_terminal_review, reveal_invisible_chars,
    sanitize_terminal_text,
};

use crate::commands::common::{open_local_cli_engine, resolve_workspace_namespace};
use crate::commands::governance::approve::{format_approve_review_evidence, ApproveReviewEvidence};
use crate::commands::governance::compute_review_binding_hash;
use crate::commands::governance::sig_verify::{
    partition_hitl_approval_rows, OwnedDecisionScopeTarget,
};
use crate::ipc::is_namespace_within_boundary;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::{monotonic_iso8601_after, monotonic_iso8601_utc};
use crate::tty_challenge::{verify_human_tty_presence_for_db, HumanTty};
use cortex_admin::AdminReadStore;
use cortex_core::db::nodes::{
    deprecate_node_in_namespace, get_hitl_mutation_row, get_node_by_namespace_and_uid,
};
use cortex_core::db::{
    approve_hitl_mutation, count_hitl_approvals_for_mutation, list_hitl_approvals_for_mutation,
    promote_teach_rule_in_tx, record_hitl_approval, reject_hitl_mutation_in_namespace,
    validate_supersedes_target_for_node_type_in_namespace, PromoteTeachRuleRequest,
};
use cortex_core::{
    GovernanceVerdict, MaintainersRegistry, NodeRecord, PolicyLockfile, Sensitivity,
};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use term::{query_terminal_size, RawTerminalGuard};
use views::{
    build_snapshot_payload_for_namespace, render_interactive_frame, render_snapshot_ascii,
    render_snapshot_json, TuiAppState, TuiTab,
};

pub fn run_tui_snapshot(
    store: &AdminReadStore,
    days: u32,
    emit_json: bool,
) -> anyhow::Result<String> {
    run_tui_snapshot_for_namespace(store, None, days, emit_json)
}

pub fn run_tui_snapshot_for_namespace(
    store: &AdminReadStore,
    namespace: Option<&str>,
    days: u32,
    emit_json: bool,
) -> anyhow::Result<String> {
    let payload = build_snapshot_payload_for_namespace(store, namespace, days)?;
    if emit_json {
        render_snapshot_json(&payload)
    } else {
        Ok(render_snapshot_ascii(&payload))
    }
}

fn clamp_selection(state: &mut TuiAppState) {
    let len = state.payload.pending_hitl.len();
    if len == 0 {
        state.selected_hitl_idx = 0;
    } else if state.selected_hitl_idx >= len {
        state.selected_hitl_idx = len - 1;
    }
}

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
    db_handle: crate::commands::common::LocalCliSqliteHandle,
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

fn handle_interactive_hitl_approve(
    cortex_db: &Path,
    workspace_root: Option<&Path>,
    mutation_id: &str,
) -> Result<String, String> {
    ensure_human_non_subagent_process("cortex tui approve")?;
    let (policy_lock_opt, registry_opt) = load_tui_workspace_governance(workspace_root)?;
    let db_handle =
        crate::commands::common::open_local_cli_sqlite_only(Some(cortex_db.to_path_buf()))?;

    // Inspect target node and enforce `ADR-0004` Section 3 uniform invariant BEFORE prompting
    // for an unsigned `/dev/tty` PIN: whenever `_genesis/maintainers.toml` is present (even at
    // quorum 1!) or `policy.lock.json` requires quorum > 1, unsigned TUI approval is refused.
    let trust_utc = monotonic_iso8601_utc();
    let (pre_row, pre_node, pre_sup_node) = {
        let conn = db_handle
            .pool
            .acquire()
            .map_err(|e| format!("sqlite acquire failed: {e}"))?;
        let Some(row) = get_hitl_mutation_row(&conn, mutation_id).ok().flatten() else {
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
            get_node_by_namespace_and_uid(&conn, &row.target_namespace, &row.target_uid)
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
        if let Some(ws) = workspace_root {
            let ws_ns = resolve_workspace_namespace(ws, None);
            if !is_namespace_within_boundary(&ws_ns, &existing.namespace) {
                return Err(format!(
                    "NAMESPACE_BOLA_DENIED: mutation '{mutation_id}' target '{}' belongs to namespace '{}', outside workspace '{ws_ns}'",
                    existing.uid, existing.namespace
                ));
            }
        }
        let scope_target = OwnedDecisionScopeTarget::from_node(&existing);
        let lock_quorum = policy_lock_opt
            .as_ref()
            .map(|lock| {
                cortex_core::effective_quorum_floor(
                    &lock.effective_controls,
                    scope_target.is_high_risk,
                )
            })
            .unwrap_or(1);

        if let Some(reg) = registry_opt.as_ref() {
            if reg.active_count(&trust_utc) == 0 {
                return Err(
                    "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` has no active maintainers"
                        .to_string(),
                );
            }
            let verdict = evaluate_tui_hitl_verdict(
                &conn,
                mutation_id,
                reg,
                &existing,
                lock_quorum,
                &trust_utc,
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
        let sup_node = if row.requested_action == "PROMOTE_TEACH_RULE" {
            row.supersedes_uid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .and_then(|sup| {
                    get_node_by_namespace_and_uid(&conn, &row.target_namespace, sup)
                        .ok()
                        .flatten()
                })
        } else {
            None
        };
        (row, existing, sup_node)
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
        approval_sensitivity: Sensitivity::LocalOnly.as_str(),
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

    let mut conn = db_handle
        .pool
        .acquire()
        .map_err(|e| format!("sqlite acquire failed: {e}"))?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| format!("sqlite BEGIN IMMEDIATE failed: {e}"))?;

    let Some(row) = get_hitl_mutation_row(&tx, mutation_id).ok().flatten() else {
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
        get_node_by_namespace_and_uid(&tx, &row.target_namespace, &row.target_uid)
            .ok()
            .flatten()
    else {
        return Err(format!("target node '{}' missing", row.target_uid));
    };
    let sup_node = if row.requested_action == "PROMOTE_TEACH_RULE" {
        row.supersedes_uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|sup| {
                get_node_by_namespace_and_uid(&tx, &row.target_namespace, sup)
                    .ok()
                    .flatten()
            })
    } else {
        None
    };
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
            &tx,
            &target_ns,
            &target_uid,
            existing.node_type,
            sup_uid,
        )
        .map_err(|e| e.to_string())?;
    }
    if let Some(ws) = workspace_root {
        let ws_ns = resolve_workspace_namespace(ws, None);
        if !is_namespace_within_boundary(&ws_ns, &existing.namespace) {
            return Err(format!(
                "NAMESPACE_BOLA_DENIED: mutation '{mutation_id}' target '{}' belongs to namespace '{}', outside workspace '{ws_ns}'",
                existing.uid, existing.namespace
            ));
        }
    }

    let scope_target = OwnedDecisionScopeTarget::from_node(&existing);
    let lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1);
    if lock_quorum > 1 {
        return Err(format!(
            "QUORUM_REQUIRED: `policy.lock.json` requires quorum {lock_quorum} > 1; unsigned `/dev/tty` TUI approval cannot satisfy quorum (`ADR-0004`)."
        ));
    }

    let now_iso = monotonic_iso8601_after(&existing.valid_from);
    let inserted = record_hitl_approval(
        &tx,
        mutation_id,
        "local_human_tty",
        &channel,
        None,
        &now_iso,
    )
    .map_err(|e| format!("record_hitl_approval failed: {e}"))?;
    if !inserted {
        return Err(format!("duplicate approval for '{mutation_id}'"));
    }
    let approvals = count_hitl_approvals_for_mutation(&tx, mutation_id)
        .map_err(|e| format!("count approvals failed: {e}"))?;
    if approvals < lock_quorum {
        tx.commit().map_err(|e| format!("commit failed: {e}"))?;
        return Ok(format!(
            "quorum pending for {mutation_id}: {approvals}/{lock_quorum}"
        ));
    }

    let reason = format!("approved via cortex tui ({mutation_id})");
    let (updated, promotion_outcome) = match action_raw.as_str() {
        "PROMOTE_TEACH_RULE" => {
            let po = promote_teach_rule_in_tx(
                &tx,
                &PromoteTeachRuleRequest {
                    namespace: &target_ns,
                    mutation_id,
                    supersedes_override: None,
                    target_sensitivity: Some(Sensitivity::LocalOnly),
                    reason: &reason,
                    now_iso: &now_iso,
                    attestation: None,
                    allow_pre_approved: false,
                },
            )
            .map_err(|e| e.to_string())?;
            (po.promoted_node.clone(), Some(po))
        }
        "DEPRECATE" => {
            let approved_rows =
                approve_hitl_mutation(&tx, mutation_id, &now_iso).map_err(|e| e.to_string())?;
            if approved_rows != 1 {
                return Err(format!(
                    "mutation '{mutation_id}' was not PENDING (updated {approved_rows} rows)"
                ));
            }
            let rec = deprecate_node_in_namespace(&tx, &target_ns, &target_uid, &now_iso, &reason)
                .map_err(|e| e.to_string())?;
            (rec, None)
        }
        other => return Err(format!("unsupported HITL action '{other}'")),
    };
    tx.commit().map_err(|e| format!("sqlite commit failed: {e}"))?;

    let events_db = crate::commands::governance::resolve_events_db_path_for_conn(&conn);
    drop(conn);
    finalize_tui_sqlite_mutation(
        db_handle,
        cortex_db,
        workspace_root,
        promotion_outcome.is_some(),
    );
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
            "verification_channel": channel,
        }),
        &now_iso,
    )?;
    Ok(format!("approved {mutation_id} -> {target_uid}"))
}

fn handle_interactive_hitl_reject(
    cortex_db: &Path,
    workspace_root: Option<&Path>,
    mutation_id: &str,
) -> Result<String, String> {
    ensure_human_non_subagent_process("cortex tui reject")?;
    let (policy_lock_opt, registry_opt) = load_tui_workspace_governance(workspace_root)?;
    let db_handle =
        crate::commands::common::open_local_cli_sqlite_only(Some(cortex_db.to_path_buf()))?;
    let trust_utc = monotonic_iso8601_utc();

    let (target_uid, target_ns) = {
        let conn = db_handle
            .pool
            .acquire()
            .map_err(|e| format!("sqlite acquire failed: {e}"))?;
        let Some(row) = get_hitl_mutation_row(&conn, mutation_id).ok().flatten() else {
            return Err(format!("unknown mutation_id '{mutation_id}'"));
        };
        let Some(existing) =
            get_node_by_namespace_and_uid(&conn, &row.target_namespace, &row.target_uid)
                .ok()
                .flatten()
        else {
            return Err(format!("target node '{}' missing", row.target_uid));
        };
        if let Some(ws) = workspace_root {
            let ws_ns = resolve_workspace_namespace(ws, None);
            if !is_namespace_within_boundary(&ws_ns, &existing.namespace) {
                return Err(format!(
                    "NAMESPACE_BOLA_DENIED: mutation '{mutation_id}' target '{}' belongs to namespace '{}', outside workspace '{ws_ns}'",
                    existing.uid, existing.namespace
                ));
            }
        }
        let scope_target = OwnedDecisionScopeTarget::from_node(&existing);
        let lock_quorum = policy_lock_opt
            .as_ref()
            .map(|lock| {
                cortex_core::effective_quorum_floor(
                    &lock.effective_controls,
                    scope_target.is_high_risk,
                )
            })
            .unwrap_or(1);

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
        (existing.uid, existing.namespace)
    };

    let channel = verify_human_tty_presence_for_db(
        "cortex tui reject",
        mutation_id,
        Some(cortex_db),
        false,
    )?;
    let conn = db_handle
        .pool
        .acquire()
        .map_err(|e| format!("sqlite acquire failed: {e}"))?;
    let now_iso = monotonic_iso8601_utc();
    let changed = reject_hitl_mutation_in_namespace(
        &conn,
        &target_ns,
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
            Some(&target_uid),
            &target_ns,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TuiKeyAction {
    None,
    Quit,
    Refresh,
    ApproveHitl(String),
    RejectHitl(String),
}

pub(crate) fn handle_tui_key_input(state: &mut TuiAppState, buf: &[u8]) -> TuiKeyAction {
    let Some(&first) = buf.first() else {
        return TuiKeyAction::None;
    };
    match first {
        b'q' | b'Q' | 3 => TuiKeyAction::Quit,
        b'1' => {
            state.active_tab = TuiTab::Overview;
            TuiKeyAction::None
        }
        b'2' => {
            state.active_tab = TuiTab::HitlQueue;
            TuiKeyAction::None
        }
        b'3' => {
            state.active_tab = TuiTab::RulesAdrs;
            TuiKeyAction::None
        }
        b'4' => {
            state.active_tab = TuiTab::ViolationsFinOps;
            TuiKeyAction::None
        }
        b'\t' => {
            state.active_tab = state.active_tab.next();
            TuiKeyAction::None
        }
        b'j' => {
            if state.selected_hitl_idx + 1 < state.payload.pending_hitl.len() {
                state.selected_hitl_idx += 1;
            }
            TuiKeyAction::None
        }
        b'k' => {
            state.selected_hitl_idx = state.selected_hitl_idx.saturating_sub(1);
            TuiKeyAction::None
        }
        b'R' => TuiKeyAction::Refresh,
        // `M14`: Scope `'a'` / `'r'` approve/reject hotkeys strictly to `TuiTab::HitlQueue`
        // so accidental keystrokes on Overview / RulesAdrs / ViolationsFinOps never mutate HITL.
        b'a' => {
            if state.active_tab == TuiTab::HitlQueue
                && let Some(item) = state.payload.pending_hitl.get(state.selected_hitl_idx)
            {
                TuiKeyAction::ApproveHitl(item.mutation_id.clone())
            } else {
                TuiKeyAction::None
            }
        }
        b'r' => {
            if state.active_tab == TuiTab::HitlQueue
                && let Some(item) = state.payload.pending_hitl.get(state.selected_hitl_idx)
            {
                TuiKeyAction::RejectHitl(item.mutation_id.clone())
            } else {
                TuiKeyAction::None
            }
        }
        0x1b if buf.len() >= 3 && buf[1] == b'[' => {
            match buf[2] {
                b'B' if state.selected_hitl_idx + 1 < state.payload.pending_hitl.len() => {
                    state.selected_hitl_idx += 1;
                }
                b'A' => {
                    state.selected_hitl_idx = state.selected_hitl_idx.saturating_sub(1);
                }
                _ => {}
            }
            TuiKeyAction::None
        }
        _ => TuiKeyAction::None,
    }
}

pub fn run_tui_interactive(
    cortex_db: &Path,
    events_db: Option<&Path>,
    workspace_root: Option<&Path>,
    days: u32,
) -> anyhow::Result<()> {
    if let Err(msg) = ensure_human_non_subagent_process("cortex tui") {
        anyhow::bail!("{msg}");
    }
    let ns_opt = workspace_root.map(|ws| resolve_workspace_namespace(ws, None));
    let store = AdminReadStore::open(cortex_db, events_db, workspace_root)?;
    let payload = build_snapshot_payload_for_namespace(&store, ns_opt.as_deref(), days)?;
    let mut state = TuiAppState {
        active_tab: TuiTab::Overview,
        selected_hitl_idx: 0,
        status_banner: String::new(),
        payload,
    };

    let stdin_fd = io::stdin().as_raw_fd();
    let mut guard = RawTerminalGuard::enter(stdin_fd)?;
    let mut stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        let (cols, rows) = query_terminal_size(stdin_fd);
        let frame = render_interactive_frame(&state, cols, rows);
        stdout.write_all(frame.as_bytes())?;
        stdout.flush()?;

        let mut buf = [0u8; 8];
        let n = stdin.read(&mut buf)?;
        if n == 0 {
            continue;
        }
        match handle_tui_key_input(&mut state, &buf[..n]) {
            TuiKeyAction::None => {}
            TuiKeyAction::Quit => break,
            TuiKeyAction::Refresh => {
                state.payload =
                    build_snapshot_payload_for_namespace(&store, ns_opt.as_deref(), days)?;
                clamp_selection(&mut state);
                state.status_banner = "refreshed".to_string();
            }
            TuiKeyAction::ApproveHitl(mutation_id) => {
                guard.restore_now();
                state.status_banner =
                    match handle_interactive_hitl_approve(cortex_db, workspace_root, &mutation_id) {
                        Ok(m) => m,
                        Err(e) => format!("error: {e}"),
                    };
                guard = RawTerminalGuard::enter(stdin_fd)?;
                state.payload =
                    build_snapshot_payload_for_namespace(&store, ns_opt.as_deref(), days)?;
                clamp_selection(&mut state);
            }
            TuiKeyAction::RejectHitl(mutation_id) => {
                guard.restore_now();
                state.status_banner =
                    match handle_interactive_hitl_reject(cortex_db, workspace_root, &mutation_id) {
                        Ok(m) => m,
                        Err(e) => format!("error: {e}"),
                    };
                guard = RawTerminalGuard::enter(stdin_fd)?;
                state.payload =
                    build_snapshot_payload_for_namespace(&store, ns_opt.as_deref(), days)?;
                clamp_selection(&mut state);
            }
        }
    }

    drop(guard);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::governance::sig_verify::{
        MAINTAINER_SSHSIG_CHANNEL, MAINTAINER_VETO_SSHSIG_CHANNEL,
    };
    use cortex_core::db::nodes::get_node_by_uid;
    use cortex_core::maintainers::create_private_sshsig_tmp_dir;
    use cortex_core::policy_ratchet::{
        build_constitution_from_template, compute_policy_lock, write_policy_lock_nofollow,
        PolicyControls, PolicyTemplateKind,
    };
    use cortex_core::{CortexEngine, Reversibility, TeachRuleRequest};
    use std::fs;

    const FAKE_ED25519_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn tui_refuses_quorum1_unsigned_tty_with_maintainers_checks_policy_lock_and_evaluates_verdict() {
        let dir = create_private_sshsig_tmp_dir("cx_tui_gov").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(ws.join("_genesis")).expect("mkdir");
        let ws_ns = resolve_workspace_namespace(&ws, None);

        let db_path = dir.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let taught = engine
            .teach_rule(&TeachRuleRequest {
                uid_opt: Some("RULE-TUI-Q1"),
                title: "Two-way door rule",
                body: "path_globs: [crates/auth/**]\nEnforce strict headers.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: &ws_ns,
                actor: "agent",
                origin_trace_id: None,
                now_iso: "2026-11-26T10:00:00Z",
            })
            .expect("teach");

        // 1. Write `_genesis/maintainers.toml` with quorum_two_way_door = 1 and a veto policy.
        let toml = format!(
            "version = \"1\"\n\
             quorum_two_way_door = 1\n\
             quorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"security\"\npubkey = \"{FAKE_ED25519_A}\"\n\n\
             [[approval_policies]]\nname = \"auth-veto\"\npath_globs = [\"crates/auth/**\"]\nveto_roles = [\"security\"]\n"
        );
        fs::write(ws.join("_genesis/maintainers.toml"), &toml).expect("write maintainers");

        // Even at quorum 1, BOTH TUI approve and TUI reject MUST refuse unsigned `/dev/tty`!
        let app_err = handle_interactive_hitl_approve(&db_path, Some(&ws), &taught.mutation_id)
            .expect_err("tui approve must fail closed when maintainers.toml exists");
        assert!(app_err.contains("CRYPTO_AUTH_REQUIRED"), "{app_err}");

        let rej_err = handle_interactive_hitl_reject(&db_path, Some(&ws), &taught.mutation_id)
            .expect_err("tui reject must fail closed when maintainers.toml exists");
        assert!(rej_err.contains("CRYPTO_AUTH_REQUIRED"), "{rej_err}");

        // 2. Cryptographic verdict ignores raw unsigned `tty_pin_verified` rows and enforces VETOED!
        let reg = MaintainersRegistry::from_toml_str(&toml).expect("parse reg");
        {
            let conn = engine.cortex_pool().acquire().expect("conn");
            let node = get_node_by_uid(&conn, "RULE-TUI-Q1").unwrap().unwrap();
            record_hitl_approval(
                &conn,
                &taught.mutation_id,
                "local_human_tty",
                "tty_pin_verified",
                None,
                "2026-11-26T10:01:00Z",
            )
            .expect("seed unsigned row");
            let v_unsigned = evaluate_tui_hitl_verdict(
                &conn,
                &taught.mutation_id,
                &reg,
                &node,
                1,
                "2026-11-26T12:00:00Z",
            )
            .expect("eval");
            assert!(!v_unsigned.is_approved(), "unsigned tty row must never satisfy verdict");

            record_hitl_approval(
                &conn,
                &taught.mutation_id,
                "alice",
                MAINTAINER_VETO_SSHSIG_CHANNEL,
                Some("veto-sig"),
                "2026-11-26T10:02:00Z",
            )
            .expect("seed veto");
            let v_vetoed = evaluate_tui_hitl_verdict(
                &conn,
                &taught.mutation_id,
                &reg,
                &node,
                1,
                "2026-11-26T12:00:00Z",
            )
            .expect("eval veto");
            assert!(v_vetoed.is_vetoed());
            let _ = MAINTAINER_SSHSIG_CHANNEL;
        }
        let veto_app_err =
            handle_interactive_hitl_approve(&db_path, Some(&ws), &taught.mutation_id)
                .expect_err("vetoed mutation must report VETOED");
        assert!(veto_app_err.contains("VETOED"), "{veto_app_err}");

        // 3. Remove maintainers.toml, lock quorum_two_way_door = 2 in policy.lock.json -> QUORUM_REQUIRED!
        fs::remove_file(ws.join("_genesis/maintainers.toml")).expect("rm maintainers");
        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("tui-lock"));
        c.write_to_workspace_nofollow(&ws).expect("write const");
        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        controls.quorum_two_way_door = 2;
        let lock = compute_policy_lock(&ws, &controls, &["org:tui".into()]).expect("compute lock");
        write_policy_lock_nofollow(&ws, &lock).expect("write lock");

        let q_app_err = handle_interactive_hitl_approve(&db_path, Some(&ws), &taught.mutation_id)
            .expect_err("solo lock floor=2 approve must fail closed");
        assert!(q_app_err.contains("QUORUM_REQUIRED"), "{q_app_err}");

        let q_rej_err = handle_interactive_hitl_reject(&db_path, Some(&ws), &taught.mutation_id)
            .expect_err("solo lock floor=2 reject must fail closed");
        assert!(q_rej_err.contains("QUORUM_REQUIRED"), "{q_rej_err}");

        // 4. Tamper constitution -> policy.lock.json drift fails closed!
        fs::write(ws.join("_genesis/constitution.yaml"), format!("{}\n# drift\n", c.to_yaml_string()))
            .expect("drift");
        let drift_err = handle_interactive_hitl_approve(&db_path, Some(&ws), &taught.mutation_id)
            .expect_err("drifted policy.lock.json must fail closed");
        assert!(drift_err.contains("POLICY_TAMPER_DETECTED"), "{drift_err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m14_tui_approve_and_reject_hotkeys_only_fire_on_hitl_queue_tab() {
        let dir = create_private_sshsig_tmp_dir("cx_tui_m14_hotkeys").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(&ws).expect("mkdir");
        let ws_ns = resolve_workspace_namespace(&ws, None);

        let db_path = dir.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let taught = engine
            .teach_rule(&TeachRuleRequest {
                uid_opt: Some("RULE-TUI-HOTKEY"),
                title: "Hotkey scoping test rule",
                body: "Approve/reject keys must be ignored outside HitlQueue.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: &ws_ns,
                actor: "agent",
                origin_trace_id: None,
                now_iso: "2026-11-26T10:00:00Z",
            })
            .expect("teach");

        let store = AdminReadStore::open(&db_path, None, Some(&ws)).expect("open admin store");
        let payload =
            build_snapshot_payload_for_namespace(&store, Some(&ws_ns), 7).expect("build payload");
        assert_eq!(payload.pending_hitl.len(), 1);

        let mut state = TuiAppState {
            active_tab: TuiTab::Overview,
            selected_hitl_idx: 0,
            status_banner: String::new(),
            payload,
        };

        // Outside `TuiTab::HitlQueue`, `'a'` and `'r'` MUST be no-ops!
        for non_hitl_tab in [
            TuiTab::Overview,
            TuiTab::RulesAdrs,
            TuiTab::ViolationsFinOps,
        ] {
            state.active_tab = non_hitl_tab;
            assert_eq!(
                handle_tui_key_input(&mut state, b"a"),
                TuiKeyAction::None,
                "'a' must do nothing on {non_hitl_tab:?}"
            );
            assert_eq!(
                handle_tui_key_input(&mut state, b"r"),
                TuiKeyAction::None,
                "'r' must do nothing on {non_hitl_tab:?}"
            );
        }

        // Strictly on `TuiTab::HitlQueue`, `'a'` and `'r'` dispatch approve/reject for selected item.
        state.active_tab = TuiTab::HitlQueue;
        assert_eq!(
            handle_tui_key_input(&mut state, b"a"),
            TuiKeyAction::ApproveHitl(taught.mutation_id.clone())
        );
        assert_eq!(
            handle_tui_key_input(&mut state, b"r"),
            TuiKeyAction::RejectHitl(taught.mutation_id)
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
