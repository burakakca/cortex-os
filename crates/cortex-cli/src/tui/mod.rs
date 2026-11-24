//! Zero-dependency 4-tab terminal TUI (`cortex tui`) and deterministic `--snapshot` entrypoint.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod sanitize;
pub mod term;
pub mod views;

pub use sanitize::sanitize_terminal_text;

use crate::commands::common::{open_local_cli_engine, resolve_workspace_namespace};
use crate::ipc::is_namespace_within_boundary;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::monotonic_iso8601_after;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use cortex_admin::AdminReadStore;
use cortex_core::db::{
    approve_hitl_mutation, count_hitl_approvals_for_mutation, get_hitl_mutation_target_uid,
    get_node_by_uid, record_hitl_approval, reject_hitl_mutation,
};
use cortex_core::{EpistemicStatus, IndexedNode, MaintainersRegistry, Reversibility, Sensitivity};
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

fn handle_interactive_hitl_approve(
    cortex_db: &Path,
    workspace_root: Option<&Path>,
    mutation_id: &str,
) -> Result<String, String> {
    ensure_human_non_subagent_process("cortex tui approve")?;
    let channel = verify_human_tty_presence_for_db(
        "cortex tui approve",
        mutation_id,
        Some(cortex_db),
        false,
    )?;
    let engine = open_local_cli_engine(Some(cortex_db.to_path_buf()))?;
    let mut conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("sqlite acquire failed: {e}"))?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| format!("sqlite BEGIN IMMEDIATE failed: {e}"))?;

    let Some((target_uid, action_raw)) =
        cortex_core::db::get_hitl_mutation_target_uid(&tx, mutation_id)
            .ok()
            .flatten()
    else {
        return Err(format!("unknown mutation_id '{mutation_id}'"));
    };
    if action_raw == "MODIFY_CONSTITUTIONAL" {
        return Err("payloadless MODIFY_CONSTITUTIONAL approval is forbidden".to_string());
    }
    let Some(existing) = get_node_by_uid(&tx, &target_uid).ok().flatten() else {
        return Err(format!("target node '{target_uid}' missing"));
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

    let now_iso = monotonic_iso8601_after(&existing.valid_from);
    let is_high_risk = existing.reversibility == Reversibility::OneWayDoor
        || existing.epistemic_status == EpistemicStatus::Constitutional;
    let required_quorum = match workspace_root {
        Some(ws) => match MaintainersRegistry::load_from_workspace_nofollow(ws) {
            Ok(Some(reg)) => reg.effective_quorum(is_high_risk, &now_iso),
            Ok(None) => 1,
            Err(e) => return Err(format!("MAINTAINERS_TAMPERED: {e}")),
        },
        None => 1,
    };
    if required_quorum > 1 {
        return Err("M-of-N quorum (> 1) requires cryptographic maintainer signature (`cortex approve --sign-key` or WebAuthn UI)".to_string());
    }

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
    if approvals < required_quorum {
        tx.commit().map_err(|e| format!("commit failed: {e}"))?;
        return Ok(format!(
            "quorum pending for {mutation_id}: {approvals}/{required_quorum}"
        ));
    }

    let reason = format!("approved via cortex tui ({mutation_id})");
    let approved_rows = approve_hitl_mutation(&tx, mutation_id, &now_iso).map_err(|e| e.to_string())?;
    if approved_rows != 1 {
        return Err(format!("mutation '{mutation_id}' was not PENDING (updated {approved_rows} rows)"));
    }

    let updated = match action_raw.as_str() {
        "PROMOTE_TEACH_RULE" => {
            let rows = tx
                .execute(
                    "UPDATE nodes SET epistemic_status = 'HUMAN_VERIFIED', sensitivity = ?2,
                     valid_from = ?3, change_reason = ?4, updated_at = ?3
                     WHERE uid = ?1 AND epistemic_status = 'PROVISIONAL' AND rev_seq = ?5",
                    rusqlite::params![
                        target_uid,
                        Sensitivity::LocalOnly.as_str(),
                        now_iso,
                        reason,
                        existing.rev_seq
                    ],
                )
                .map_err(|e| e.to_string())?;
            if rows != 1 {
                return Err("target node changed before promotion commit".to_string());
            }
            get_node_by_uid(&tx, &target_uid)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "promoted node missing".to_string())?
        }
        "DEPRECATE" => cortex_core::db::deprecate_node(&tx, &target_uid, &now_iso, &reason)
            .map_err(|e| e.to_string())?,
        other => return Err(format!("unsupported HITL action '{other}'")),
    };
    tx.commit().map_err(|e| format!("sqlite commit failed: {e}"))?;

    if action_raw == "PROMOTE_TEACH_RULE" {
        let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
        let _ = engine
            .rcu()
            .upsert_node(Some(&conn), IndexedNode::from_record(&updated), vec, &now_iso);
    } else if action_raw == "DEPRECATE" {
        let _ = engine.rcu().mark_deprecated(
            Some(&conn),
            &updated.uid,
            updated.rowid_id,
            updated.wal_seq.max(0) as u64,
            &now_iso,
        );
    }
    let _ = engine.persist_snapshot();
    Ok(format!("approved {mutation_id} -> {target_uid}"))
}

fn handle_interactive_hitl_reject(
    cortex_db: &Path,
    workspace_root: Option<&Path>,
    mutation_id: &str,
) -> Result<String, String> {
    ensure_human_non_subagent_process("cortex tui reject")?;
    let _channel = verify_human_tty_presence_for_db(
        "cortex tui reject",
        mutation_id,
        Some(cortex_db),
        false,
    )?;
    let engine = open_local_cli_engine(Some(cortex_db.to_path_buf()))?;
    let conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("sqlite acquire failed: {e}"))?;
    if let Some(ws) = workspace_root {
        let Some((target_uid, _action)) = get_hitl_mutation_target_uid(&conn, mutation_id)
            .ok()
            .flatten()
        else {
            return Err(format!("unknown mutation_id '{mutation_id}'"));
        };
        let Some(existing) = get_node_by_uid(&conn, &target_uid).ok().flatten() else {
            return Err(format!("target node '{target_uid}' missing"));
        };
        let ws_ns = resolve_workspace_namespace(ws, None);
        if !is_namespace_within_boundary(&ws_ns, &existing.namespace) {
            return Err(format!(
                "NAMESPACE_BOLA_DENIED: mutation '{mutation_id}' target '{}' belongs to namespace '{}', outside workspace '{ws_ns}'",
                existing.uid, existing.namespace
            ));
        }
    }
    let now_iso = crate::serve::monotonic_iso8601_utc();
    let changed = reject_hitl_mutation(&conn, mutation_id, &now_iso, "rejected in cortex tui")
        .map_err(|e| e.to_string())?;
    if changed {
        Ok(format!("rejected {mutation_id}"))
    } else {
        Err(format!("mutation '{mutation_id}' was not PENDING"))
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
        match buf[0] {
            b'q' | b'Q' | 3 => break,
            b'1' => state.active_tab = TuiTab::Overview,
            b'2' => state.active_tab = TuiTab::HitlQueue,
            b'3' => state.active_tab = TuiTab::RulesAdrs,
            b'4' => state.active_tab = TuiTab::ViolationsFinOps,
            b'\t' => state.active_tab = state.active_tab.next(),
            b'j' => {
                if state.selected_hitl_idx + 1 < state.payload.pending_hitl.len() {
                    state.selected_hitl_idx += 1;
                }
            }
            b'k' => {
                state.selected_hitl_idx = state.selected_hitl_idx.saturating_sub(1);
            }
            b'R' => {
                state.payload = build_snapshot_payload_for_namespace(&store, ns_opt.as_deref(), days)?;
                clamp_selection(&mut state);
                state.status_banner = "refreshed".to_string();
            }
            b'a' => {
                if let Some(item) = state.payload.pending_hitl.get(state.selected_hitl_idx).cloned() {
                    guard.restore_now();
                    state.status_banner =
                        match handle_interactive_hitl_approve(cortex_db, workspace_root, &item.mutation_id) {
                            Ok(m) => m,
                            Err(e) => format!("error: {e}"),
                        };
                    guard = RawTerminalGuard::enter(stdin_fd)?;
                    state.payload = build_snapshot_payload_for_namespace(&store, ns_opt.as_deref(), days)?;
                    clamp_selection(&mut state);
                }
            }
            b'r' => {
                if let Some(item) = state.payload.pending_hitl.get(state.selected_hitl_idx).cloned() {
                    guard.restore_now();
                    state.status_banner =
                        match handle_interactive_hitl_reject(cortex_db, workspace_root, &item.mutation_id) {
                            Ok(m) => m,
                            Err(e) => format!("error: {e}"),
                        };
                    guard = RawTerminalGuard::enter(stdin_fd)?;
                    state.payload = build_snapshot_payload_for_namespace(&store, ns_opt.as_deref(), days)?;
                    clamp_selection(&mut state);
                }
            }
            0x1b if n >= 3 && buf[1] == b'[' => match buf[2] {
                b'B' if state.selected_hitl_idx + 1 < state.payload.pending_hitl.len() => {
                    state.selected_hitl_idx += 1;
                }
                b'A' => {
                    state.selected_hitl_idx = state.selected_hitl_idx.saturating_sub(1);
                }
                _ => {}
            },
            _ => {}
        }
    }

    drop(guard);
    Ok(())
}
