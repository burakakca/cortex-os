//! Zero-dependency 4-tab terminal TUI (`cortex tui`) and deterministic `--snapshot` entrypoint.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod sanitize;
pub mod term;
pub mod views;

pub use sanitize::sanitize_terminal_text;

use crate::commands::common::{open_local_cli_engine, resolve_workspace_namespace};
use crate::commands::governance::sig_verify::{
    partition_hitl_approval_rows, OwnedDecisionScopeTarget,
};
use crate::ipc::is_namespace_within_boundary;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::{monotonic_iso8601_after, monotonic_iso8601_utc};
use crate::tty_challenge::verify_human_tty_presence_for_db;
use cortex_admin::AdminReadStore;
use cortex_core::db::{
    approve_hitl_mutation, count_hitl_approvals_for_mutation, get_hitl_mutation_target_uid,
    get_node_by_uid, list_hitl_approvals_for_mutation, record_hitl_approval, reject_hitl_mutation,
};
use cortex_core::{
    GovernanceVerdict, IndexedNode, MaintainersRegistry, NodeRecord, PolicyLockfile, Sensitivity,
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

fn handle_interactive_hitl_approve(
    cortex_db: &Path,
    workspace_root: Option<&Path>,
    mutation_id: &str,
) -> Result<String, String> {
    ensure_human_non_subagent_process("cortex tui approve")?;
    let (policy_lock_opt, registry_opt) = load_tui_workspace_governance(workspace_root)?;
    let engine = open_local_cli_engine(Some(cortex_db.to_path_buf()))?;

    // Inspect target node and enforce `ADR-0004` Section 3 uniform invariant BEFORE prompting
    // for an unsigned `/dev/tty` PIN: whenever `_genesis/maintainers.toml` is present (even at
    // quorum 1!) or `policy.lock.json` requires quorum > 1, unsigned TUI approval is refused.
    let trust_utc = monotonic_iso8601_utc();
    {
        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("sqlite acquire failed: {e}"))?;
        let Some((target_uid, action_raw)) =
            get_hitl_mutation_target_uid(&conn, mutation_id).ok().flatten()
        else {
            return Err(format!("unknown mutation_id '{mutation_id}'"));
        };
        if action_raw == "MODIFY_CONSTITUTIONAL" {
            return Err("payloadless MODIFY_CONSTITUTIONAL approval is forbidden".to_string());
        }
        let Some(existing) = get_node_by_uid(&conn, &target_uid).ok().flatten() else {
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
    }

    let channel = verify_human_tty_presence_for_db(
        "cortex tui approve",
        mutation_id,
        Some(cortex_db),
        false,
    )?;

    let mut conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("sqlite acquire failed: {e}"))?;
    let tx = conn
        .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
        .map_err(|e| format!("sqlite BEGIN IMMEDIATE failed: {e}"))?;

    let Some((target_uid, action_raw)) =
        get_hitl_mutation_target_uid(&tx, mutation_id).ok().flatten()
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
    let (policy_lock_opt, registry_opt) = load_tui_workspace_governance(workspace_root)?;
    let engine = open_local_cli_engine(Some(cortex_db.to_path_buf()))?;
    let trust_utc = monotonic_iso8601_utc();

    {
        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("sqlite acquire failed: {e}"))?;
        let Some((target_uid, _action)) =
            get_hitl_mutation_target_uid(&conn, mutation_id).ok().flatten()
        else {
            return Err(format!("unknown mutation_id '{mutation_id}'"));
        };
        let Some(existing) = get_node_by_uid(&conn, &target_uid).ok().flatten() else {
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
    }

    let _channel = verify_human_tty_presence_for_db(
        "cortex tui reject",
        mutation_id,
        Some(cortex_db),
        false,
    )?;
    let conn = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| format!("sqlite acquire failed: {e}"))?;
    let now_iso = monotonic_iso8601_utc();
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
}
