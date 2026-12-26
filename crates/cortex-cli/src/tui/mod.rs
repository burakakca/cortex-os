//! Zero-dependency 6-tab terminal TUI (`cortex tui`) and deterministic `--snapshot` entrypoint.

#![forbid(unsafe_code)]

mod actions;
pub mod data;
pub mod render;
pub mod sanitize;
pub mod term;
pub mod views;

pub use data::{
    TuiActiveGrantItem, TuiGrantsSnapshot, TuiPendingGrantItem, TuiShadowSnapshot,
    load_tui_grants_readonly, load_tui_shadow_readonly,
};
pub use render::{render_interactive_frame_mut, render_interactive_frame_with_view};
pub use sanitize::{
    escape_for_terminal_review, escape_multiline_for_terminal_review, reveal_invisible_chars,
    sanitize_terminal_text,
};

#[cfg(test)]
use actions::{evaluate_tui_hitl_verdict, handle_interactive_hitl_approve};
use actions::{handle_interactive_hitl_approve_with_sensitivity, handle_interactive_hitl_reject};
use crate::commands::common::compute_workspace_namespace_readonly;
use crate::ipc::current_euid;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use cortex_admin::AdminReadStore;
use cortex_core::Sensitivity;
use data::resolve_tui_grants_dir;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::path::Path;
use term::{RawTerminalGuard, query_terminal_size};
use views::{
    TuiAppState, TuiTab, TuiViewState, build_snapshot_payload_for_namespace,
    build_snapshot_payload_with_grants_dir, render_snapshot_ascii, render_snapshot_json,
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

pub(crate) fn run_tui_snapshot_for_namespace_with_grants_dir(
    store: &AdminReadStore,
    namespace: Option<&str>,
    days: u32,
    grants_dir: Option<&Path>,
    emit_json: bool,
) -> anyhow::Result<String> {
    let payload = build_snapshot_payload_with_grants_dir(store, namespace, days, grants_dir)?;
    if emit_json {
        render_snapshot_json(&payload)
    } else {
        Ok(render_snapshot_ascii(&payload))
    }
}

fn tab_item_count(state: &TuiAppState, tab: TuiTab) -> usize {
    match tab {
        TuiTab::HitlQueue => state.payload.pending_hitl.len(),
        TuiTab::RulesAdrs => state.payload.rules.len(),
        TuiTab::Grants => state.payload.grants.pending.len() + state.payload.grants.active.len(),
        TuiTab::ShadowBuffer => state.payload.shadow_buffer.candidates.len(),
        TuiTab::Overview | TuiTab::ViolationsFinOps => 0,
    }
}

fn clamp_selection(state: &mut TuiAppState, view: &mut TuiViewState) {
    let hitl_len = state.payload.pending_hitl.len();
    if hitl_len == 0 {
        state.selected_hitl_idx = 0;
    } else if state.selected_hitl_idx >= hitl_len {
        state.selected_hitl_idx = hitl_len - 1;
    }
    view.selected_indices[TuiTab::HitlQueue.index()] = state.selected_hitl_idx;

    for tab in [TuiTab::RulesAdrs, TuiTab::Grants, TuiTab::ShadowBuffer] {
        let len = tab_item_count(state, tab);
        let slot = &mut view.selected_indices[tab.index()];
        if len == 0 {
            *slot = 0;
        } else if *slot >= len {
            *slot = len - 1;
        }
    }
}

fn move_selection_or_scroll(state: &mut TuiAppState, view: &mut TuiViewState, delta: isize) {
    let tab = state.active_tab;
    let idx = tab.index();
    let count = tab_item_count(state, tab);
    if count > 0 {
        let cur = if tab == TuiTab::HitlQueue {
            state.selected_hitl_idx
        } else {
            view.selected_indices[idx]
        };
        let next = if delta >= 0 {
            cur.saturating_add(delta as usize).min(count - 1)
        } else {
            cur.saturating_sub(delta.unsigned_abs())
        };
        view.selected_indices[idx] = next;
        if tab == TuiTab::HitlQueue {
            state.selected_hitl_idx = next;
        }
        view.detail_scroll = 0;
    } else {
        let cur = view.scroll_offsets[idx];
        view.scroll_offsets[idx] = if delta >= 0 {
            cur.saturating_add(delta as usize)
        } else {
            cur.saturating_sub(delta.unsigned_abs())
        };
    }
}

fn jump_selection_or_scroll(state: &mut TuiAppState, view: &mut TuiViewState, to_end: bool) {
    let tab = state.active_tab;
    let idx = tab.index();
    let count = tab_item_count(state, tab);
    if count > 0 {
        let target = if to_end { count - 1 } else { 0 };
        view.selected_indices[idx] = target;
        if tab == TuiTab::HitlQueue {
            state.selected_hitl_idx = target;
        }
        view.detail_scroll = 0;
    } else {
        view.scroll_offsets[idx] = if to_end { usize::MAX } else { 0 };
    }
}

fn toggle_detail_pane(state: &mut TuiAppState, view: &mut TuiViewState, viewport_rows: u16) {
    if view.detail_expanded {
        view.detail_expanded = false;
        view.detail_scroll = 0;
        return;
    }
    if tab_item_count(state, state.active_tab) == 0 {
        state.status_banner = "no expandable detail item on this tab".to_string();
        return;
    }
    if viewport_rows < 12 {
        state.status_banner = "terminal too short for detail pane (need >= 12 rows)".to_string();
        return;
    }
    view.detail_expanded = true;
    view.detail_scroll = 0;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TuiKeyAction {
    None,
    Quit,
    Refresh,
    ApproveHitl(String, Sensitivity),
    RejectHitl(String),
}

fn handle_tui_escape_sequence(
    state: &mut TuiAppState,
    view: &mut TuiViewState,
    buf: &[u8],
    page_step: isize,
) {
    if buf.len() == 1 {
        if view.detail_expanded {
            view.detail_expanded = false;
            view.detail_scroll = 0;
        }
        return;
    }
    if buf.len() >= 3 && buf[1] == b'[' {
        match buf[2] {
            b'B' => move_selection_or_scroll(state, view, 1),
            b'A' => move_selection_or_scroll(state, view, -1),
            b'H' => jump_selection_or_scroll(state, view, false),
            b'F' => jump_selection_or_scroll(state, view, true),
            b'1' if buf.len() >= 4 && buf[3] == b'~' => jump_selection_or_scroll(state, view, false),
            b'4' if buf.len() >= 4 && buf[3] == b'~' => jump_selection_or_scroll(state, view, true),
            b'Z' => {
                state.active_tab = state.active_tab.prev();
                view.detail_scroll = 0;
            }
            b'6' if buf.len() >= 4 && buf[3] == b'~' => {
                move_selection_or_scroll(state, view, page_step);
            }
            b'5' if buf.len() >= 4 && buf[3] == b'~' => {
                move_selection_or_scroll(state, view, -page_step);
            }
            _ => {}
        }
    } else if buf.len() >= 3 && buf[1] == b'O' {
        match buf[2] {
            b'H' => jump_selection_or_scroll(state, view, false),
            b'F' => jump_selection_or_scroll(state, view, true),
            _ => {}
        }
    }
}

pub(crate) fn handle_tui_key_input_with_view(
    state: &mut TuiAppState,
    view: &mut TuiViewState,
    buf: &[u8],
    viewport_rows: u16,
) -> TuiKeyAction {
    let Some(&first) = buf.first() else {
        return TuiKeyAction::None;
    };
    let page_step = (viewport_rows as usize).saturating_sub(6).max(3) as isize;
    match first {
        b'q' | b'Q' | 3 => TuiKeyAction::Quit,
        b'1' | b'2' | b'3' | b'4' | b'5' | b'6' => {
            state.active_tab = TuiTab::all()[(first - b'1') as usize];
            view.detail_scroll = 0;
            TuiKeyAction::None
        }
        b'\t' => {
            state.active_tab = state.active_tab.next();
            view.detail_scroll = 0;
            TuiKeyAction::None
        }
        b'j' => {
            move_selection_or_scroll(state, view, 1);
            TuiKeyAction::None
        }
        b'k' => {
            move_selection_or_scroll(state, view, -1);
            TuiKeyAction::None
        }
        4 => {
            move_selection_or_scroll(state, view, page_step);
            TuiKeyAction::None
        }
        21 => {
            move_selection_or_scroll(state, view, -page_step);
            TuiKeyAction::None
        }
        b'\r' | b'\n' | b'd' => {
            toggle_detail_pane(state, view, viewport_rows);
            TuiKeyAction::None
        }
        b']' => {
            if view.detail_expanded {
                view.detail_scroll = view.detail_scroll.saturating_add(1);
            }
            TuiKeyAction::None
        }
        b'[' => {
            if view.detail_expanded {
                view.detail_scroll = view.detail_scroll.saturating_sub(1);
            }
            TuiKeyAction::None
        }
        b's' => {
            if state.active_tab == TuiTab::HitlQueue {
                let next = view.toggle_approve_sensitivity();
                state.status_banner = format!("approve sensitivity set to {}", next.as_str());
            }
            TuiKeyAction::None
        }
        b'R' => TuiKeyAction::Refresh,
        // Scope `'a'` / `'r'` approve/reject hotkeys strictly to `TuiTab::HitlQueue`
        // so accidental keystrokes on other tabs never mutate HITL.
        b'a' => {
            if state.active_tab == TuiTab::HitlQueue
                && let Some(item) = state.payload.pending_hitl.get(state.selected_hitl_idx)
            {
                TuiKeyAction::ApproveHitl(item.mutation_id.clone(), view.approve_sensitivity)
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
        0x1b => {
            handle_tui_escape_sequence(state, view, buf, page_step);
            TuiKeyAction::None
        }
        _ => TuiKeyAction::None,
    }
}

#[cfg(test)]
pub(crate) fn handle_tui_key_input(state: &mut TuiAppState, buf: &[u8]) -> TuiKeyAction {
    let mut view = TuiViewState::default();
    view.selected_indices[TuiTab::HitlQueue.index()] = state.selected_hitl_idx;
    handle_tui_key_input_with_view(state, &mut view, buf, 24)
}

fn reload_tui_store_and_payload(
    store_slot: &mut Option<AdminReadStore>,
    cortex_db: &Path,
    events_db: Option<&Path>,
    workspace_root: Option<&Path>,
    ns_opt: Option<&str>,
    days: u32,
    grants_dir: Option<&Path>,
) -> anyhow::Result<views::TuiSnapshotPayload> {
    // Drop any previous read-only (`immutable=1` when `-wal` absent) handle before reopening so
    // post-mutation or external writes are always observed cleanly without stale pages/SQLITE_CORRUPT.
    *store_slot = None;
    let fresh = AdminReadStore::open_wal_safe(
        cortex_db,
        events_db,
        workspace_root,
        current_euid(),
        false,
    )?;
    let payload = build_snapshot_payload_with_grants_dir(&fresh, ns_opt, days, grants_dir)?;
    *store_slot = Some(fresh);
    Ok(payload)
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
    let ns_opt = workspace_root.map(compute_workspace_namespace_readonly);
    let grants_dir = resolve_tui_grants_dir(Some(cortex_db));
    let mut store_slot: Option<AdminReadStore> = None;
    let payload = reload_tui_store_and_payload(
        &mut store_slot,
        cortex_db,
        events_db,
        workspace_root,
        ns_opt.as_deref(),
        days,
        grants_dir.as_deref(),
    )?;
    let mut state = TuiAppState {
        active_tab: TuiTab::Overview,
        selected_hitl_idx: 0,
        status_banner: String::new(),
        payload,
    };
    let mut view = TuiViewState::default();

    let stdin_fd = io::stdin().as_raw_fd();
    let mut guard = RawTerminalGuard::enter(stdin_fd)?;
    let mut stdin = io::stdin();
    let mut stdout = io::stdout();

    loop {
        let (cols, rows) = query_terminal_size(stdin_fd);
        let frame = render_interactive_frame_mut(&state, &mut view, cols, rows);
        stdout.write_all(frame.as_bytes())?;
        stdout.flush()?;

        let mut buf = [0u8; 8];
        let n = stdin.read(&mut buf)?;
        if n == 0 {
            continue;
        }
        match handle_tui_key_input_with_view(&mut state, &mut view, &buf[..n], rows) {
            TuiKeyAction::None => {}
            TuiKeyAction::Quit => break,
            TuiKeyAction::Refresh => {
                match reload_tui_store_and_payload(
                    &mut store_slot,
                    cortex_db,
                    events_db,
                    workspace_root,
                    ns_opt.as_deref(),
                    days,
                    grants_dir.as_deref(),
                ) {
                    Ok(fresh_payload) => {
                        state.payload = fresh_payload;
                        clamp_selection(&mut state, &mut view);
                        state.status_banner = "refreshed".to_string();
                    }
                    Err(e) => {
                        state.status_banner = format!("refresh error: {e}");
                    }
                }
            }
            TuiKeyAction::ApproveHitl(mutation_id, sensitivity) => {
                // Release read-only handle before opening write transaction.
                store_slot = None;
                guard.restore_now();
                state.status_banner = match handle_interactive_hitl_approve_with_sensitivity(
                    cortex_db,
                    workspace_root,
                    &mutation_id,
                    sensitivity,
                ) {
                    Ok(m) => m,
                    Err(e) => format!("error: {e}"),
                };
                guard = RawTerminalGuard::enter(stdin_fd)?;
                match reload_tui_store_and_payload(
                    &mut store_slot,
                    cortex_db,
                    events_db,
                    workspace_root,
                    ns_opt.as_deref(),
                    days,
                    grants_dir.as_deref(),
                ) {
                    Ok(fresh_payload) => {
                        state.payload = fresh_payload;
                        clamp_selection(&mut state, &mut view);
                    }
                    Err(e) => {
                        state.status_banner = format!("{} (reload error: {e})", state.status_banner);
                    }
                }
            }
            TuiKeyAction::RejectHitl(mutation_id) => {
                // Release read-only handle before opening write transaction.
                store_slot = None;
                guard.restore_now();
                state.status_banner =
                    match handle_interactive_hitl_reject(cortex_db, workspace_root, &mutation_id) {
                        Ok(m) => m,
                        Err(e) => format!("error: {e}"),
                    };
                guard = RawTerminalGuard::enter(stdin_fd)?;
                match reload_tui_store_and_payload(
                    &mut store_slot,
                    cortex_db,
                    events_db,
                    workspace_root,
                    ns_opt.as_deref(),
                    days,
                    grants_dir.as_deref(),
                ) {
                    Ok(fresh_payload) => {
                        state.payload = fresh_payload;
                        clamp_selection(&mut state, &mut view);
                    }
                    Err(e) => {
                        state.status_banner = format!("{} (reload error: {e})", state.status_banner);
                    }
                }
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
    use crate::grants::store::stage_pending_request;
    use cortex_core::db::nodes::get_node_by_uid;
    use cortex_core::db::record_hitl_approval;
    use cortex_core::grants::{GrantCapability, GrantTarget, GrantTier, PendingGrantRequest};
    use cortex_core::maintainers::create_private_sshsig_tmp_dir;
    use cortex_core::policy_ratchet::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        write_policy_lock_nofollow,
    };
    use cortex_core::{CortexEngine, MaintainersRegistry, Reversibility, TeachRuleRequest};
    use std::fs;

    const FAKE_ED25519_A: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn tui_refuses_quorum1_unsigned_tty_with_maintainers_checks_policy_lock_and_evaluates_verdict()
    {
        let dir = create_private_sshsig_tmp_dir("cx_tui_gov").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(ws.join("_genesis")).expect("mkdir");
        let ws_ns = compute_workspace_namespace_readonly(&ws);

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

        let toml = format!(
            "version = \"1\"\n\
             quorum_two_way_door = 1\n\
             quorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"security\"\npubkey = \"{FAKE_ED25519_A}\"\n\n\
             [[approval_policies]]\nname = \"auth-veto\"\npath_globs = [\"crates/auth/**\"]\nveto_roles = [\"security\"]\n"
        );
        fs::write(ws.join("_genesis/maintainers.toml"), &toml).expect("write maintainers");

        let app_err = handle_interactive_hitl_approve(&db_path, Some(&ws), &taught.mutation_id)
            .expect_err("tui approve must fail closed when maintainers.toml exists");
        assert!(app_err.contains("CRYPTO_AUTH_REQUIRED"), "{app_err}");

        let rej_err = handle_interactive_hitl_reject(&db_path, Some(&ws), &taught.mutation_id)
            .expect_err("tui reject must fail closed when maintainers.toml exists");
        assert!(rej_err.contains("CRYPTO_AUTH_REQUIRED"), "{rej_err}");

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
            assert!(
                !v_unsigned.is_approved(),
                "unsigned tty row must never satisfy verdict"
            );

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

        fs::write(
            ws.join("_genesis/constitution.yaml"),
            format!("{}\n# drift\n", c.to_yaml_string()),
        )
        .expect("drift");
        let drift_err = handle_interactive_hitl_approve(&db_path, Some(&ws), &taught.mutation_id)
            .expect_err("drifted policy.lock.json must fail closed");
        assert!(drift_err.contains("POLICY_TAMPER_DETECTED"), "{drift_err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn m14_tui_approve_reject_and_sensitivity_hotkeys_only_fire_on_hitl_queue_tab() {
        let dir = create_private_sshsig_tmp_dir("cx_tui_m14_hotkeys").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(&ws).expect("mkdir");
        let ws_ns = compute_workspace_namespace_readonly(&ws);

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
        let mut view = TuiViewState::default();

        for non_hitl_tab in [
            TuiTab::Overview,
            TuiTab::RulesAdrs,
            TuiTab::ViolationsFinOps,
            TuiTab::Grants,
            TuiTab::ShadowBuffer,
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
            assert_eq!(
                handle_tui_key_input_with_view(&mut state, &mut view, b"s", 24),
                TuiKeyAction::None
            );
            assert_eq!(
                view.approve_sensitivity,
                Sensitivity::LocalOnly,
                "'s' must do nothing outside HitlQueue"
            );
        }

        state.active_tab = TuiTab::HitlQueue;
        assert_eq!(
            handle_tui_key_input_with_view(&mut state, &mut view, b"a", 24),
            TuiKeyAction::ApproveHitl(taught.mutation_id.clone(), Sensitivity::LocalOnly)
        );
        handle_tui_key_input_with_view(&mut state, &mut view, b"s", 24);
        assert_eq!(view.approve_sensitivity, Sensitivity::Shareable);
        assert_eq!(
            handle_tui_key_input_with_view(&mut state, &mut view, b"a", 24),
            TuiKeyAction::ApproveHitl(taught.mutation_id.clone(), Sensitivity::Shareable)
        );
        handle_tui_key_input_with_view(&mut state, &mut view, b"s", 24);
        assert_eq!(view.approve_sensitivity, Sensitivity::LocalOnly);
        assert_eq!(
            handle_tui_key_input(&mut state, b"r"),
            TuiKeyAction::RejectHitl(taught.mutation_id)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tui_scrolling_detail_pane_grants_shadow_and_zero_write_purity() {
        let dir = create_private_sshsig_tmp_dir("cx_tui_scroll_tabs").expect("tmp");
        let ws = dir.join("repo");
        fs::create_dir_all(ws.join(".git")).expect("mkdir .git");
        let ws_ns = compute_workspace_namespace_readonly(&ws);
        assert!(
            !ws.join(".git/cortex/ws_cap.token").exists(),
            "readonly namespace derivation must write 0 files"
        );

        let db_path = dir.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        for idx in 0..12 {
            engine
                .teach_rule(&TeachRuleRequest {
                    uid_opt: Some(&format!("RULE-SCR-{idx:02}")),
                    title: &format!("Rule number {idx:02}"),
                    body: &format!(
                        "Line1-{idx}\r\nLine2\rCR\x1b_APC\x07\u{202E}BIDI\u{E0041} tail-{idx}"
                    ),
                    reversibility: Reversibility::TwoWayDoor,
                    namespace: &ws_ns,
                    actor: "agent",
                    origin_trace_id: None,
                    now_iso: &format!("2026-12-26T10:{idx:02}:00Z"),
                })
                .expect("teach");
        }
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates
                 (candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                  first_session_id, last_session_id, hit_count, promoted_mutation_id,
                  created_at, updated_at, expires_at)
                 VALUES ('SHD-TUI-1', ?1, 'h1', 'Never use unwrap in prod\x1b[31m', 0.91,
                         X'DEADBEEF', 'secret-sess-first', 'secret-sess-last', 3, NULL,
                         '2026-12-25T00:00:00Z', '2026-12-26T00:00:00Z', '2027-01-10T00:00:00Z')",
                rusqlite::params![&ws_ns],
            )
            .unwrap();
            conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
                .unwrap();
        }
        drop(engine);
        let _ = fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = fs::remove_file(format!("{}-shm", db_path.display()));

        let grants_dir = dir.join("grants");
        let now_unix = crate::grants::current_unix_secs();
        stage_pending_request(
            &grants_dir,
            PendingGrantRequest {
                request_id: "GRQ-TUI-1".into(),
                workspace_ns: ws_ns.clone(),
                tier: GrantTier::Tier2Grantable,
                capability: GrantCapability::FsWrite,
                target: GrantTarget::Path {
                    canonical_path: ".github/workflows/ci.yml".into(),
                    recursive: false,
                    anchor_ancestor: None,
                    rel_tail: None,
                },
                reason: "update CI workflow\x1b[31m".into(),
                suggested_duration: "once".into(),
                request_subagent_read: false,
                session_id: Some("secret-grant-session-token".into()),
                created_at: "2026-12-26T08:00:00Z".into(),
                expires_at: "2099-01-01T00:00:00Z".into(),
                created_at_unix: now_unix,
                expires_at_unix: now_unix + 3600,
            },
            now_unix,
        )
        .expect("stage pending request");

        // Open strictly read-only zero-sidecar and verify 0 `-shm` created.
        let store = AdminReadStore::open_wal_safe(&db_path, None, Some(&ws), current_euid(), false)
            .expect("open wal safe zero sidecar");
        assert!(
            !std::path::PathBuf::from(format!("{}-shm", db_path.display())).exists(),
            "zero-sidecar open must not create -shm"
        );

        let payload = build_snapshot_payload_with_grants_dir(
            &store,
            Some(&ws_ns),
            30,
            Some(&grants_dir),
        )
        .expect("build payload");
        assert_eq!(payload.pending_hitl.len(), 12);
        assert_eq!(payload.grants.pending.len(), 1);
        assert_eq!(payload.shadow_buffer.candidates.len(), 1);

        // JSON must never leak session_id, mac_hex, first_session_id, last_session_id, or embedding_q8.
        let json_out = render_snapshot_json(&payload).expect("json");
        for forbidden in [
            "secret-grant-session-token",
            "secret-sess-first",
            "secret-sess-last",
            "DEADBEEF",
            "mac_hex",
            "embedding_q8",
        ] {
            assert!(
                !json_out.contains(forbidden),
                "TUI JSON leaked forbidden field `{forbidden}`"
            );
        }

        // Render into a tight 14-row viewport -> real vertical scrolling + zero \x1b[2J flicker.
        let mut state = TuiAppState {
            active_tab: TuiTab::HitlQueue,
            selected_hitl_idx: 0,
            status_banner: String::new(),
            payload,
        };
        let mut view = TuiViewState::default();
        let top_frame = render_interactive_frame_with_view(&state, &view, 90, 14);
        assert!(!top_frame.contains("\x1b[2J"));
        assert!(top_frame.contains("[lines "), "{top_frame}");

        for _ in 0..10 {
            handle_tui_key_input_with_view(&mut state, &mut view, b"j", 14);
        }
        assert_eq!(state.selected_hitl_idx, 10);
        // Expand detail pane and verify lossless multiline escaping + detail scrolling (`]`/`[`).
        handle_tui_key_input_with_view(&mut state, &mut view, b"\r", 14);
        assert!(view.detail_expanded);
        handle_tui_key_input_with_view(&mut state, &mut view, b"]", 24);
        handle_tui_key_input_with_view(&mut state, &mut view, b"]", 24);
        let detail_frame = render_interactive_frame_mut(&state, &mut view, 90, 24);
        assert!(detail_frame.contains("Detail Pane"), "{detail_frame}");
        assert!(
            detail_frame.contains("<U+000D>")
                && detail_frame.contains("<U+001B>_APC<U+0007><U+202E>BIDI<U+E0041>"),
            "detail pane must render escaped controls visibly:\n{detail_frame}"
        );
        assert!(!detail_frame.as_bytes().contains(&0x07));
        assert!(!detail_frame.contains('\u{202E}'));

        // Tab 5 (Grants) & Tab 6 (Shadow Buffer) render cleanly and escape untrusted strings.
        handle_tui_key_input_with_view(&mut state, &mut view, b"5", 24);
        assert_eq!(state.active_tab, TuiTab::Grants);
        let grants_frame = render_interactive_frame_with_view(&state, &view, 100, 24);
        assert!(grants_frame.contains("GRQ-TUI-1"), "{grants_frame}");
        assert!(!grants_frame.contains("secret-grant-session-token"));
        assert!(!grants_frame.contains("\x1b[31m"));

        handle_tui_key_input_with_view(&mut state, &mut view, b"6", 24);
        assert_eq!(state.active_tab, TuiTab::ShadowBuffer);
        let shadow_frame = render_interactive_frame_with_view(&state, &view, 100, 24);
        assert!(shadow_frame.contains("SHD-TUI-1"), "{shadow_frame}");
        assert!(shadow_frame.contains("Never use unwrap in prod<U+001B>[31m"), "{shadow_frame}");
        assert!(!shadow_frame.contains("secret-sess-first"));

        // Esc closes detail pane, Home/End jump cleanly, and render_interactive_frame_mut clamps overscroll.
        handle_tui_key_input_with_view(&mut state, &mut view, b"2", 24);
        assert!(view.detail_expanded);
        handle_tui_key_input_with_view(&mut state, &mut view, &[0x1b], 24);
        assert!(!view.detail_expanded, "bare Esc must close detail pane");
        handle_tui_key_input_with_view(&mut state, &mut view, b"\x1b[H", 24);
        assert_eq!(state.selected_hitl_idx, 0, "Home must jump to first item");
        handle_tui_key_input_with_view(&mut state, &mut view, b"\x1b[F", 24);
        assert_eq!(state.selected_hitl_idx, 11, "End must jump to last item");

        // Overscrolled Overview offset must clamp on render_interactive_frame_mut, and 80-col
        // header preserves `CORTEX-OS Admin TUI` + all 6 tabs on one line.
        handle_tui_key_input_with_view(&mut state, &mut view, b"1", 24);
        view.scroll_offsets[TuiTab::Overview.index()] = 9999;
        let ov_80 = render_interactive_frame_mut(&state, &mut view, 80, 24);
        assert!(ov_80.contains("CORTEX-OS Admin TUI"), "{ov_80}");
        assert!(ov_80.contains("[6:Shadow]"), "{ov_80}");
        assert!(
            view.scroll_offsets[TuiTab::Overview.index()] < 10,
            "overscrolled offset must clamp cleanly"
        );

        // Reloading store after an external SQLite mutation observes fresh rows even after immutable=1 open.
        let mut store_slot = Some(store);
        {
            let eng2 = CortexEngine::open(&db_path, None, None, None, 2).expect("reopen rw");
            eng2.teach_rule(&TeachRuleRequest {
                uid_opt: Some("RULE-SCR-FRESH"),
                title: "Fresh post-immutable rule",
                body: "Must appear after reload.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: &ws_ns,
                actor: "agent",
                origin_trace_id: None,
                now_iso: "2026-12-26T11:00:00Z",
            })
            .expect("teach fresh");
        }
        let reloaded = reload_tui_store_and_payload(
            &mut store_slot,
            &db_path,
            None,
            Some(&ws),
            Some(&ws_ns),
            30,
            Some(&grants_dir),
        )
        .expect("reload store");
        assert_eq!(
            reloaded.pending_hitl.len(),
            13,
            "reload_tui_store_and_payload must observe post-open writes"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
