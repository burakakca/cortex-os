//! Human-in-the-loop governance commands (`calibrate`, `decide`, `approve`, `reject`) wired to
//! `/dev/tty` 4-digit CSPRNG human presence PIN (`GAP-02`, `D2`) and M-of-N `hitl_approvals` quorum.

#![forbid(unsafe_code)]

use super::common::{open_local_cli_engine, resolve_workspace_namespace, resolve_workspace_or_cwd};
use crate::calibrate::{
    build_constitution_from_choices, default_dilemma_choices, parse_dilemma_answers,
    prompt_interactive_dilemmas, write_constitution_yaml,
};
use crate::cli::{ApproveArgs, CalibrateArgs, DecideArgs};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::{monotonic_iso8601_after, monotonic_iso8601_utc};
use crate::tty_challenge::verify_human_tty_presence_for_db;
use cortex_core::db::nodes::{get_hitl_mutation_row, reject_hitl_mutation};
use cortex_core::db::{count_hitl_approvals_for_mutation, record_hitl_approval};
use cortex_core::{
    EpistemicStatus, HumanDecideRequest, IndexedNode, MaintainersRegistry, NodeType, Reversibility,
    Sensitivity,
};
use serde_json::json;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

pub fn run_calibrate_cli(args: CalibrateArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let choices = if let Some(raw_answers) = args.answers.as_deref() {
        match parse_dilemma_answers(raw_answers) {
            Ok(c) => c,
            Err(msg) => {
                eprintln!("cortex calibrate error: {msg}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    } else if args.defaults {
        default_dilemma_choices()
    } else {
        let stdin = io::stdin();
        let stdout = io::stdout();
        match prompt_interactive_dilemmas(&mut stdin.lock(), &mut stdout.lock()) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cortex calibrate interactive prompt failed: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    };

    let doc = build_constitution_from_choices(&choices);
    match write_constitution_yaml(&ws, &doc) {
        Ok(written_path) => {
            println!(
                "cortex calibrate: wrote {} (primary_language={}, axioms={})",
                written_path.display(),
                doc.identity.primary_language,
                doc.axioms.len()
            );
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex calibrate write failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

pub fn run_decide_cli(args: DecideArgs) -> ExitCode {
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex decide",
        &args.title,
        args.db.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let rev = match args.reversibility.parse::<Reversibility>() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invalid --reversibility: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let sens = match args.sensitivity.parse::<Sensitivity>() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("invalid --sensitivity: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let ns = resolve_workspace_namespace(&ws, args.namespace.as_deref());
    let now_iso = monotonic_iso8601_utc();

    let req = HumanDecideRequest {
        uid_opt: args.uid.as_deref(),
        node_type: NodeType::Decision,
        title: &args.title,
        body: &args.body,
        reversibility: rev,
        sensitivity: Some(sens),
        namespace: &ns,
        now_iso: &now_iso,
        review_horizon_days: 180,
    };

    match engine.human_decide(&req) {
        Ok(rec) => {
            if let Ok(conn) = engine.cortex_pool().acquire() {
                let _ = record_hitl_approval(
                    &conn,
                    &format!("DECIDE-{}", rec.uid),
                    "local_human_cli",
                    &verified_channel,
                    None,
                    &now_iso,
                );
            }
            let _ = engine.persist_snapshot();
            if args.json {
                println!(
                    "{}",
                    json!({
                        "uid": rec.uid,
                        "namespace": rec.namespace,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "reversibility": rec.reversibility.as_str(),
                        "verification_channel": verified_channel
                    })
                );
            } else {
                println!(
                    "cortex decide: recorded {} ({}, namespace={})",
                    rec.uid,
                    rec.epistemic_status.as_str(),
                    rec.namespace
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex decide failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

pub fn run_approve_cli(args: ApproveArgs) -> ExitCode {
    run_approve_cli_with_quorum(args, None)
}

pub fn run_approve_cli_with_quorum(args: ApproveArgs, quorum_override: Option<usize>) -> ExitCode {
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex approve",
        &args.mutation_id,
        args.db.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let reviewer_trimmed = args.reviewer.trim();
    if reviewer_trimmed.is_empty() {
        eprintln!("cortex approve: `--reviewer` must not be empty");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let Ok(target_sens) = args.sensitivity.parse::<Sensitivity>() else {
        eprintln!("invalid --sensitivity: {}", args.sensitivity);
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let (target_uid, action_raw, existing) = {
        let conn = match engine.cortex_pool().acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed acquiring DB connection: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let Some(row) = get_hitl_mutation_row(&conn, &args.mutation_id)
            .ok()
            .flatten()
        else {
            eprintln!("cortex approve: unknown mutation_id '{}'", args.mutation_id);
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        if row.status != "PENDING" {
            eprintln!(
                "cortex approve: mutation '{}' is not PENDING (status={})",
                args.mutation_id, row.status
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        let Some(existing) = cortex_core::db::get_node_by_uid(&conn, &row.target_uid)
            .ok()
            .flatten()
        else {
            eprintln!("cortex approve: target node '{}' not found", row.target_uid);
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        (row.target_uid, row.requested_action, existing)
    };

    if !matches!(
        action_raw.as_str(),
        "PROMOTE_TEACH_RULE" | "DEPRECATE" | "MODIFY_CONSTITUTIONAL"
    ) {
        eprintln!("cortex approve: unsupported HITL action '{action_raw}'");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let now_iso = monotonic_iso8601_after(&existing.valid_from);
    let is_high_risk = existing.reversibility == Reversibility::OneWayDoor
        || existing.epistemic_status == EpistemicStatus::Constitutional
        || action_raw == "MODIFY_CONSTITUTIONAL";

    let required_quorum = match quorum_override {
        Some(0) => {
            eprintln!("cortex approve: quorum override must be >= 1");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        Some(q) => q,
        None => match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
            Ok(Some(reg)) => reg.effective_quorum(is_high_risk, &now_iso),
            Ok(None) => 1,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            Err(e) => {
                eprintln!("cortex approve: failed reading maintainers.toml: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        },
    };

    let approvals = {
        let conn = match engine.cortex_pool().acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed acquiring DB connection: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        match record_hitl_approval(
            &conn,
            &args.mutation_id,
            reviewer_trimmed,
            &verified_channel,
            None,
            &now_iso,
        ) {
            Ok(true) => {}
            Ok(false) => {
                eprintln!(
                    "cortex approve: duplicate reviewer approval rejected (`{reviewer_trimmed}` already approved `{}`)",
                    args.mutation_id
                );
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Err(e) => {
                eprintln!("cortex approve: failed recording approval: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
        match count_hitl_approvals_for_mutation(&conn, &args.mutation_id) {
            Ok(n) => n,
            Err(e) => {
                eprintln!("cortex approve: failed counting approvals: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    };

    if approvals < required_quorum {
        if args.json {
            println!(
                "{}",
                json!({
                    "status": "quorum_pending",
                    "mutation_id": args.mutation_id,
                    "action": action_raw,
                    "uid": target_uid,
                    "reviewer": reviewer_trimmed,
                    "approvals": approvals,
                    "required_quorum": required_quorum,
                    "verification_channel": verified_channel,
                })
            );
        } else {
            println!(
                "cortex approve: quorum_pending for {} ({}) -> approvals={}/{}",
                args.mutation_id, target_uid, approvals, required_quorum
            );
        }
        return ExitCode::from(EXIT_OK);
    }

    let reason = args.note.unwrap_or_else(|| {
        format!(
            "approved via cortex approve by {} ({})",
            reviewer_trimmed, args.mutation_id
        )
    });

    let result_rec = match action_raw.as_str() {
        "PROMOTE_TEACH_RULE" => {
            if target_sens == Sensitivity::LocalOnly {
                engine.approve_teach_rule(&args.mutation_id, &now_iso, &reason)
            } else {
                (|| -> rusqlite::Result<cortex_core::NodeRecord> {
                    let conn = engine.cortex_pool().acquire()?;
                    cortex_core::db::approve_hitl_mutation(&conn, &args.mutation_id, &now_iso)?;
                    let approved_exists: bool = conn.query_row(
                        "SELECT EXISTS(
                            SELECT 1 FROM nodes n
                            JOIN pending_hitl_mutations m
                              ON m.target_uid = n.uid AND m.target_rev_seq = n.rev_seq
                            WHERE n.uid = ?1
                              AND n.epistemic_status = 'PROVISIONAL'
                              AND m.status = 'APPROVED'
                              AND m.requested_action = 'PROMOTE_TEACH_RULE'
                        )",
                        rusqlite::params![target_uid],
                        |r| r.get(0),
                    )?;
                    if !approved_exists {
                        return Err(rusqlite::Error::SqliteFailure(
                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER),
                            Some("HITL_APPROVAL_REQUIRED: missing APPROVED PROMOTE_TEACH_RULE".to_string()),
                        ));
                    }
                    conn.execute(
                        "UPDATE nodes
                         SET epistemic_status = 'HUMAN_VERIFIED',
                             sensitivity = ?2,
                             valid_from = ?3,
                             change_reason = ?4,
                             updated_at = ?3
                         WHERE uid = ?1 AND epistemic_status = 'PROVISIONAL'",
                        rusqlite::params![target_uid, target_sens.as_str(), now_iso, reason],
                    )?;
                    let updated = cortex_core::db::get_node_by_uid(&conn, &target_uid)?
                        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
                    let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
                    engine.rcu().upsert_node(
                        Some(&conn),
                        IndexedNode::from_record(&updated),
                        vec,
                        &now_iso,
                    )?;
                    Ok(updated)
                })()
            }
        }
        "DEPRECATE" => (|| -> rusqlite::Result<cortex_core::NodeRecord> {
            let conn = engine.cortex_pool().acquire()?;
            cortex_core::db::approve_hitl_mutation(&conn, &args.mutation_id, &now_iso)?;
            let updated = cortex_core::db::deprecate_node(&conn, &target_uid, &now_iso, &reason)?;
            engine.rcu().mark_deprecated(
                Some(&conn),
                &updated.uid,
                updated.rowid_id,
                updated.wal_seq.max(0) as u64,
                &now_iso,
            )?;
            Ok(updated)
        })(),
        "MODIFY_CONSTITUTIONAL" => (|| -> rusqlite::Result<cortex_core::NodeRecord> {
            let conn = engine.cortex_pool().acquire()?;
            cortex_core::db::approve_hitl_mutation(&conn, &args.mutation_id, &now_iso)?;
            let updated = cortex_core::db::get_node_by_uid(&conn, &target_uid)?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
            engine.rcu().upsert_node(
                Some(&conn),
                IndexedNode::from_record(&updated),
                vec,
                &now_iso,
            )?;
            Ok(updated)
        })(),
        other => {
            eprintln!("cortex approve: unsupported HITL action '{other}'");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    match result_rec {
        Ok(rec) => {
            let _ = engine.persist_snapshot();
            if args.json {
                println!(
                    "{}",
                    json!({
                        "status": "approved",
                        "mutation_id": args.mutation_id,
                        "action": action_raw,
                        "uid": rec.uid,
                        "approvals": approvals,
                        "required_quorum": required_quorum,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "stage_status": rec.stage_status.as_str(),
                        "verification_channel": verified_channel
                    })
                );
            } else {
                println!(
                    "cortex approve: {} applied on {} -> epistemic={}, sensitivity={}, stage={} (approvals={}/{})",
                    action_raw,
                    rec.uid,
                    rec.epistemic_status.as_str(),
                    rec.sensitivity.as_str(),
                    rec.stage_status.as_str(),
                    approvals,
                    required_quorum
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex approve failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

pub fn run_reject_cli_impl(
    mutation_id: String,
    reviewer: String,
    reason: String,
    workspace: Option<PathBuf>,
    db: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex reject",
        &mutation_id,
        db.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let mut_trimmed = mutation_id.trim();
    let rev_trimmed = reviewer.trim();
    let reason_trimmed = reason.trim();
    if mut_trimmed.is_empty() || rev_trimmed.is_empty() || reason_trimmed.is_empty() {
        eprintln!("cortex reject: `mutation_id`, `--reviewer`, and `--reason` must not be empty");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if let Err(e) = resolve_workspace_or_cwd(workspace) {
        eprintln!("{e}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let engine = match open_local_cli_engine(db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let conn = match engine.cortex_pool().acquire() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed acquiring DB connection: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let now_iso = monotonic_iso8601_utc();
    match reject_hitl_mutation(&conn, mut_trimmed, &now_iso, reason_trimmed) {
        Ok(true) => {
            if emit_json {
                println!(
                    "{}",
                    json!({
                        "status": "rejected",
                        "mutation_id": mut_trimmed,
                        "reviewer": rev_trimmed,
                        "reason": reason_trimmed,
                        "resolved_at": now_iso,
                        "verification_channel": verified_channel,
                    })
                );
            } else {
                println!(
                    "cortex reject: rejected {} by {} ({})",
                    mut_trimmed, rev_trimmed, reason_trimmed
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(false) => {
            eprintln!("cortex reject: mutation_id '{mut_trimmed}' not found or not PENDING");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
        Err(e) => {
            eprintln!("cortex reject failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}
