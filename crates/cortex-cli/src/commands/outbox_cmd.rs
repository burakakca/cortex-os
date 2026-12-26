//! `cortex outbox list|resolve` and `cortex feedback --from-sarif` CLI handlers (`#37`).
//!
//! Enforces `SelfCorroborationForbidden` (`CORTEX_ORIGIN_TRACE_ID` -> `EXIT 78`) across all
//! `outbox` and `feedback` subcommands, workspace namespace scoping + `local_only` payload
//! redaction on `outbox list`, and transactional `--note` persistence on `outbox resolve`.

#![forbid(unsafe_code)]

mod sarif_feedback;

use sarif_feedback::stage_sarif_feedback_candidates;
use super::common::{
    open_local_cli_engine, read_nofollow_utf8_with_tamper_code, resolve_cortex_db_path,
    resolve_workspace_namespace, resolve_workspace_or_cwd,
};
use crate::cli::{FeedbackArgs, OutboxArgs, OutboxSubcommand};
use crate::commands::governance::sig_verify::OwnedDecisionScopeTarget;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::ipc::resolve_client_egress_mode;
use crate::runtime_init::active_quant_profile_id;
use crate::serve::{monotonic_iso8601_after, monotonic_iso8601_utc};
use crate::tty_challenge::verify_human_tty_presence_for_db;
use cortex_core::db::nodes::{
    get_node_by_namespace_and_uid, request_hitl_mutation_for_namespace,
};
use cortex_core::db::{
    apply_promotion_outcome_to_rcu, enqueue_outbox_with_inherited_sensitivity,
    get_hitl_mutation_row, insert_node, promote_teach_rule_in_tx, record_hitl_approval,
    reject_hitl_mutation_in_namespace, PromoteTeachRuleOutcome, PromoteTeachRuleRequest,
};
use cortex_core::{
    EpistemicStatus, HitlAction, MaintainersRegistry, NewNode, NodeRecord, NodeType,
    Reversibility, Sensitivity, SqlitePool, StageStatus,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::process::ExitCode;

fn reject_if_origin_trace_set(cmd_label: &str) -> Option<ExitCode> {
    if let Err(msg) = ensure_human_non_subagent_process(cmd_label) {
        eprintln!("{msg}");
        return Some(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }
    None
}

pub fn run_outbox_cli(args: OutboxArgs) -> ExitCode {
    if let Some(code) = reject_if_origin_trace_set("cortex outbox") {
        return code;
    }
    match args.action {
        OutboxSubcommand::List {
            status,
            limit,
            workspace,
            db,
            json,
        } => run_outbox_list(status, limit, workspace, db, json),
        OutboxSubcommand::Resolve {
            outbox_id,
            status,
            note,
            workspace,
            db,
            json,
        } => run_outbox_resolve(outbox_id, status, note, workspace, db, json),
    }
}

fn run_outbox_list(
    status: String,
    limit: usize,
    workspace: Option<std::path::PathBuf>,
    db: Option<std::path::PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let ns = resolve_workspace_namespace(&ws, None);
    let egress = resolve_client_egress_mode(
        std::env::var("CORTEX_EGRESS_MODE").ok().as_deref(),
        false,
    );

    let db_path = match resolve_cortex_db_path(db) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    if let Err(e) = super::common::guard_default_db_migration_while_daemon_active(&db_path) {
        eprintln!("{e}");
        return if e.contains("POLICY_TAMPER_DETECTED") {
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        } else {
            ExitCode::from(CanonicalExitCode::SandboxUnavailable)
        };
    }
    let pool = match SqlitePool::open_cortex(&db_path, 1) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("failed opening {}: {e}", db_path.display());
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let conn = match pool.acquire() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pool acquire failed: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let status_norm = status.trim().to_ascii_uppercase();
    let lim = limit.clamp(1, 500) as i64;
    let sql = if status_norm == "ALL" {
        "SELECT outbox_id, namespace, event_type, status, sensitivity, payload_json, created_at
         FROM outbox_queue
         WHERE namespace = ?1
         ORDER BY created_at DESC
         LIMIT ?2"
    } else {
        "SELECT outbox_id, namespace, event_type, status, sensitivity, payload_json, created_at
         FROM outbox_queue
         WHERE namespace = ?1 AND status = ?3
         ORDER BY created_at DESC
         LIMIT ?2"
    };
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("outbox query failed: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let map_fn = |r: &rusqlite::Row<'_>| -> rusqlite::Result<Value> {
        let sens_raw: String = r.get(4)?;
        let raw_payload: String = r.get(5)?;
        let parsed_sens = sens_raw.parse::<Sensitivity>().unwrap_or(Sensitivity::LocalOnly);
        let allowed = parsed_sens.is_allowed_for_egress(egress);
        let safe_payload = if allowed {
            raw_payload
        } else {
            json!({ "redacted": true, "reason": "local_only" }).to_string()
        };
        Ok(json!({
            "outbox_id": r.get::<_, String>(0)?,
            "namespace": r.get::<_, String>(1)?,
            "event_type": r.get::<_, String>(2)?,
            "status": r.get::<_, String>(3)?,
            "sensitivity": sens_raw,
            "payload_json": safe_payload,
            "payload_redacted": !allowed,
            "created_at": r.get::<_, String>(6)?,
        }))
    };

    let items: Vec<Value> = if status_norm == "ALL" {
        stmt.query_map(params![ns, lim], map_fn)
            .and_then(Iterator::collect)
            .unwrap_or_default()
    } else {
        stmt.query_map(params![ns, lim, status_norm], map_fn)
            .and_then(Iterator::collect)
            .unwrap_or_default()
    };

    if emit_json {
        crate::fmt::print_json(&items);
    } else {
        println!("cortex outbox list: {} item(s)", items.len());
        for item in &items {
            println!(
                "  - [{} / {}] {} ({})",
                item["outbox_id"].as_str().unwrap_or(""),
                item["status"].as_str().unwrap_or(""),
                item["event_type"].as_str().unwrap_or(""),
                item["created_at"].as_str().unwrap_or("")
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboxResolveMode {
    Complete,
    Promote,
    Fail,
}

#[derive(Debug, Clone)]
struct OutboxResolveOutcome {
    target_status: &'static str,
    linked_node_uid: Option<String>,
    linked_mutation_id: Option<String>,
    promotion_outcome: Option<PromoteTeachRuleOutcome>,
}

fn parse_payload_object(raw_payload: &str) -> Map<String, Value> {
    match serde_json::from_str::<Value>(raw_payload) {
        Ok(Value::Object(obj)) => obj,
        Ok(other) => {
            let mut m = Map::new();
            m.insert("original_payload".to_string(), other);
            m
        }
        Err(_) => {
            let mut m = Map::new();
            m.insert(
                "original_payload".to_string(),
                Value::String(raw_payload.to_string()),
            );
            m
        }
    }
}

fn ensure_staged_outbox_candidate_in_tx(
    tx: &rusqlite::Transaction<'_>,
    outbox_id: &str,
    namespace: &str,
    event_type: &str,
    payload_obj: &Map<String, Value>,
    origin_trace_id: Option<&str>,
    now_iso: &str,
) -> rusqlite::Result<Option<(NodeRecord, String)>> {
    let existing_uid = payload_obj
        .get("candidate_uid")
        .or_else(|| payload_obj.get("linked_node_uid"))
        .or_else(|| payload_obj.get("uid"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let node_rec = if let Some(uid) = existing_uid
        && let Some(rec) = get_node_by_namespace_and_uid(tx, namespace, uid)?
    {
        rec
    } else {
        let Some(body_text) = payload_obj
            .get("sentence")
            .or_else(|| payload_obj.get("message"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let fp = blake3::hash(format!("{namespace}:{outbox_id}").as_bytes()).to_hex();
        let cand_uid = format!("PROV-OB-{}", fp.as_str()[..12].to_ascii_uppercase());
        if let Some(rec) = get_node_by_namespace_and_uid(tx, namespace, &cand_uid)? {
            rec
        } else {
            let title = payload_obj
                .get("title")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("Outbox candidate ({event_type}: {outbox_id})"));
            insert_node(tx, &NewNode {
                uid: cand_uid, namespace: namespace.to_string(), node_type: NodeType::Rule, title,
                body: body_text.to_string(), reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::Provisional, stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(cortex_core::db::read_cortex_meta(tx).ok().map(|m| m.model_id).filter(|m| !m.is_empty()).unwrap_or_else(|| active_quant_profile_id().to_string())),
                    valid_from: now_iso.to_string(),
                    origin_trace_id: origin_trace_id.map(ToOwned::to_owned),
                    review_horizon_days: Some(180),
                    created_at: now_iso.to_string(),
                },
            )?
        }
    };

    let existing_mut_id = payload_obj
        .get("mutation_id")
        .or_else(|| payload_obj.get("linked_mutation_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut_id = if let Some(mid) = existing_mut_id
        && get_hitl_mutation_row(tx, &mid)?
            .is_some_and(|r| r.target_namespace == namespace && r.target_uid == node_rec.uid)
    {
        mid
    } else {
        let fp =
            blake3::hash(format!("{namespace}:{outbox_id}:{}", node_rec.uid).as_bytes()).to_hex();
        let derived_mid = format!("HITL-OB-{}", &fp.as_str()[..12]);
        if node_rec.epistemic_status == EpistemicStatus::Provisional
            && get_hitl_mutation_row(tx, &derived_mid)?.is_none()
        {
            request_hitl_mutation_for_namespace(
                tx,
                &derived_mid,
                &node_rec.namespace,
                &node_rec.uid,
                node_rec.rev_seq,
                HitlAction::PromoteTeachRule,
                "outbox_resolve",
                &format!("Staged via cortex outbox resolve for {outbox_id}"),
                now_iso,
            )?;
        }
        derived_mid
    };

    Ok(Some((node_rec, mut_id)))
}

fn check_outbox_promote_governance(
    ws: &Path,
    target_node: &NodeRecord,
    mutation_id: &str,
) -> Result<(), (ExitCode, String)> {
    let policy_lock_opt = cortex_core::verify_policy_lock_nofollow(ws).map_err(|msg| {
        (
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            msg,
        )
    })?;
    let registry_opt = MaintainersRegistry::load_from_workspace_nofollow(ws).map_err(|e| {
        (
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!("POLICY_TAMPER_DETECTED: failed loading _genesis/maintainers.toml: {e}"),
        )
    })?;
    let scope_target = OwnedDecisionScopeTarget::from_node(target_node);
    let lock_quorum = policy_lock_opt
        .as_ref()
        .map(|lock| {
            cortex_core::effective_quorum_floor(&lock.effective_controls, scope_target.is_high_risk)
        })
        .unwrap_or(1);

    if let Some(reg) = registry_opt.as_ref() {
        let now_utc = monotonic_iso8601_utc();
        if reg.active_count(&now_utc) == 0 {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` has no active maintainers"
                    .to_string(),
            ));
        }
        return Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "CRYPTO_AUTH_REQUIRED: `_genesis/maintainers.toml` is active; unsigned `/dev/tty` outbox promotion is forbidden (`ADR-0004`). Approve cryptographically via `cortex approve {mutation_id} --reviewer <id> --sign-key <key>`."
            ),
        ));
    }
    if lock_quorum > 1 {
        return Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "QUORUM_REQUIRED: `policy.lock.json` requires quorum {lock_quorum} > 1; approve via `cortex approve {mutation_id}` with maintainer quorum."
            ),
        ));
    }
    Ok(())
}

struct OutboxPromoteParams<'a> {
    outbox_id: &'a str,
    ns: &'a str,
    candidate_uid: &'a str,
    mutation_id: &'a str,
    approval_channel: &'a str,
    reviewer_id: &'a str,
    note_clean: Option<&'a str>,
    now_iso: &'a str,
}

fn apply_outbox_promote_with_verified_channel(
    conn: &mut rusqlite::Connection,
    p: &OutboxPromoteParams<'_>,
) -> Result<OutboxResolveOutcome, String> {
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| format!("failed starting BEGIN IMMEDIATE transaction: {e}"))?;

    let existing_row: Option<(String, String)> = tx
        .query_row(
            "SELECT event_type, payload_json FROM outbox_queue WHERE outbox_id = ?1 AND namespace = ?2",
            params![p.outbox_id, p.ns],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|e| format!("outbox lookup failed: {e}"))?;
    let Some((_event_type, raw_payload)) = existing_row else {
        return Err(format!(
            "unknown outbox_id '{}' in namespace '{}'",
            p.outbox_id, p.ns
        ));
    };

    let existing_node = get_node_by_namespace_and_uid(&tx, p.ns, p.candidate_uid)
        .map_err(|e| format!("target node lookup failed: {e}"))?
        .ok_or_else(|| format!("linked candidate node '{}' not found in namespace '{}'", p.candidate_uid, p.ns))?;

    let apply_ts = monotonic_iso8601_after(&existing_node.valid_from);
    let reason = p
        .note_clean
        .map(|n| format!("promoted via cortex outbox resolve ({}): {n}", p.outbox_id))
        .unwrap_or_else(|| format!("promoted via cortex outbox resolve ({})", p.outbox_id));

    let (promoted, promotion_outcome) = if existing_node.epistemic_status == EpistemicStatus::HumanVerified {
        (existing_node, None)
    } else {
        let mut_row = get_hitl_mutation_row(&tx, p.mutation_id)
            .map_err(|e| format!("mutation lookup failed: {e}"))?
            .ok_or_else(|| format!("linked mutation_id '{}' not found", p.mutation_id))?;
        if mut_row.target_uid != p.candidate_uid || mut_row.target_namespace != p.ns {
            return Err(format!(
                "mutation '{}' targets ({}, '{}'), expected ({}, '{}')",
                p.mutation_id, mut_row.target_namespace, mut_row.target_uid, p.ns, p.candidate_uid
            ));
        }
        record_hitl_approval(&tx, p.mutation_id, p.reviewer_id, p.approval_channel, None, &apply_ts)
            .map_err(|e| format!("record_hitl_approval failed: {e}"))?;
        let po = promote_teach_rule_in_tx(&tx, &PromoteTeachRuleRequest {
            namespace: p.ns, mutation_id: p.mutation_id, supersedes_override: None,
            target_sensitivity: None, reason: &reason, now_iso: &apply_ts,
            attestation: None, allow_pre_approved: true,
        })
        .map_err(|e| format!("promote_teach_rule_in_tx failed: {e}"))?;
        (po.promoted_node.clone(), Some(po))
    };

    let mut payload_obj = parse_payload_object(&raw_payload);
    payload_obj.insert("linked_node_uid".to_string(), json!(promoted.uid));
    payload_obj.insert("linked_mutation_id".to_string(), json!(p.mutation_id));
    payload_obj.insert("promoted_uid".to_string(), json!(promoted.uid));
    if let Some(sup) = promotion_outcome.as_ref().and_then(|po| po.superseded_node.as_ref()) {
        payload_obj.insert("superseded_uid".to_string(), json!(sup.uid));
    }
    payload_obj.insert("resolved_at".to_string(), json!(p.now_iso));
    if let Some(note_text) = p.note_clean {
        payload_obj.insert("resolution_note".to_string(), json!(note_text));
    }
    let new_payload = Value::Object(payload_obj).to_string();
    tx.execute(
        "UPDATE outbox_queue SET status = 'COMPLETED', payload_json = ?2, updated_at = ?3 WHERE outbox_id = ?1 AND namespace = ?4",
        params![p.outbox_id, new_payload, p.now_iso, p.ns],
    )
    .map_err(|e| format!("outbox update failed: {e}"))?;
    tx.commit()
        .map_err(|e| format!("sqlite commit failed: {e}"))?;

    Ok(OutboxResolveOutcome {
        target_status: "COMPLETED",
        linked_node_uid: Some(promoted.uid.clone()),
        linked_mutation_id: Some(p.mutation_id.to_string()),
        promotion_outcome,
    })
}

fn run_outbox_resolve(
    outbox_id: String,
    status: String,
    note: Option<String>,
    workspace: Option<std::path::PathBuf>,
    db: Option<std::path::PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let ns = resolve_workspace_namespace(&ws, None);

    let db_path = match resolve_cortex_db_path(db) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    if let Err(e) = super::common::guard_default_db_migration_while_daemon_active(&db_path) {
        eprintln!("{e}");
        return if e.contains("POLICY_TAMPER_DETECTED") {
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        } else {
            ExitCode::from(CanonicalExitCode::SandboxUnavailable)
        };
    }
    let pool = match SqlitePool::open_cortex(&db_path, 1) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("failed opening {}: {e}", db_path.display());
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let mut conn = match pool.acquire() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("pool acquire failed: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let mode = match status.trim().to_ascii_uppercase().as_str() {
        "COMPLETED" | "RESOLVED" | "ACCEPTED" => OutboxResolveMode::Complete,
        "PROMOTE" | "PROMOTED" => OutboxResolveMode::Promote,
        "FAILED" | "REJECTED" | "DISMISSED" => OutboxResolveMode::Fail,
        other => {
            eprintln!(
                "invalid outbox resolution status '{other}' (expected COMPLETED, PROMOTE, or FAILED)"
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let note_clean = note
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let now_iso = monotonic_iso8601_utc();

    if mode == OutboxResolveMode::Promote {
        // Stage or fetch the linked PROVISIONAL node + pending HITL mutation first.
        let staged_res = (|| -> rusqlite::Result<Option<(NodeRecord, String)>> {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row_opt: Option<(String, String, Option<String>)> = tx
                .query_row(
                    "SELECT event_type, payload_json, origin_trace_id FROM outbox_queue WHERE outbox_id = ?1 AND namespace = ?2",
                    params![outbox_id, ns],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((event_type, raw_payload, origin_trace)) = row_opt else {
                return Ok(None);
            };
            let payload_obj = parse_payload_object(&raw_payload);
            let linked = ensure_staged_outbox_candidate_in_tx(
                &tx,
                &outbox_id,
                &ns,
                &event_type,
                &payload_obj,
                origin_trace.as_deref(),
                &now_iso,
            )?;
            tx.commit()?;
            Ok(linked)
        })();
        let (target_node, mutation_id) = match staged_res {
            Ok(Some(pair)) => pair,
            Ok(None) => {
                eprintln!(
                    "cortex outbox resolve --status PROMOTE: outbox_id '{outbox_id}' not found or has no promotable candidate in namespace '{ns}'"
                );
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Err(e) => {
                eprintln!("cortex outbox resolve failed staging candidate: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };

        if let Err((code, msg)) = check_outbox_promote_governance(&ws, &target_node, &mutation_id) {
            eprintln!("{msg}");
            return code;
        }

        let channel = match verify_human_tty_presence_for_db(
            "cortex outbox resolve --status PROMOTE",
            &mutation_id,
            Some(&db_path),
            false,
        ) {
            Ok(ch) => ch,
            Err(msg) => {
                eprintln!("{}: {msg}", CanonicalExitCode::PolicyTamperDetected.symbol());
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };

        let outcome = match apply_outbox_promote_with_verified_channel(
            &mut conn,
            &OutboxPromoteParams {
                outbox_id: &outbox_id,
                ns: &ns,
                candidate_uid: &target_node.uid,
                mutation_id: &mutation_id,
                approval_channel: &channel,
                reviewer_id: "local_human_tty",
                note_clean: note_clean.as_deref(),
                now_iso: &now_iso,
            },
        ) {
            Ok(oc) => oc,
            Err(msg) => {
                eprintln!("cortex outbox resolve --status PROMOTE failed: {msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };

        if let Some(ref po) = outcome.promotion_outcome
            && let Ok(engine) = open_local_cli_engine(Some(db_path.clone()))
        {
            if let Ok(rcu_conn) = engine.cortex_pool().acquire() {
                let _ = apply_promotion_outcome_to_rcu(
                    Some(&rcu_conn),
                    engine.rcu(),
                    engine.embedder().as_ref(),
                    po,
                );
            }
            let _ = engine.persist_snapshot();
        }

        if emit_json {
            crate::fmt::print_json(&json!({
                "outbox_id": outbox_id,
                "status": outcome.target_status,
                "promoted": true,
                "linked_node_uid": outcome.linked_node_uid,
                "linked_mutation_id": outcome.linked_mutation_id,
                "note": note_clean,
                "updated_at": now_iso,
            }));
        } else {
            println!(
                "cortex outbox resolve: {outbox_id} -> COMPLETED (promoted {} via {mutation_id})",
                outcome.linked_node_uid.as_deref().unwrap_or("")
            );
        }
        return ExitCode::from(EXIT_OK);
    }

    let target_status = match mode {
        OutboxResolveMode::Complete => "COMPLETED",
        OutboxResolveMode::Fail => "FAILED",
        OutboxResolveMode::Promote => unreachable!(),
    };

    let res = (|| -> rusqlite::Result<Option<OutboxResolveOutcome>> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_row: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT event_type, payload_json, origin_trace_id FROM outbox_queue WHERE outbox_id = ?1 AND namespace = ?2",
                params![outbox_id, ns],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((event_type, raw_payload, origin_trace)) = existing_row else {
            return Ok(None);
        };
        let mut payload_obj = parse_payload_object(&raw_payload);
        let mut linked_node_uid = payload_obj
            .get("candidate_uid")
            .or_else(|| payload_obj.get("linked_node_uid"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let mut linked_mutation_id = payload_obj
            .get("mutation_id")
            .or_else(|| payload_obj.get("linked_mutation_id"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);

        let mut payload_modified = false;
        match mode {
            OutboxResolveMode::Complete => {
                if let Some((node_rec, mut_id)) = ensure_staged_outbox_candidate_in_tx(
                    &tx,
                    &outbox_id,
                    &ns,
                    &event_type,
                    &payload_obj,
                    origin_trace.as_deref(),
                    &now_iso,
                )? {
                    payload_obj.insert("linked_node_uid".to_string(), json!(node_rec.uid));
                    payload_obj.insert("linked_mutation_id".to_string(), json!(mut_id));
                    payload_obj.insert("resolved_at".to_string(), json!(now_iso));
                    linked_node_uid = Some(node_rec.uid);
                    linked_mutation_id = Some(mut_id);
                    payload_modified = true;
                }
            }
            OutboxResolveMode::Fail => {
                if let Some(ref mid) = linked_mutation_id {
                    if let Some(mut_row) = get_hitl_mutation_row(&tx, mid)?
                        && mut_row.target_namespace != ns
                    {
                        return Err(rusqlite::Error::SqliteFailure(
                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER),
                            Some(format!(
                                "NAMESPACE_BOLA_DENIED: outbox linked mutation '{mid}' belongs to namespace '{}' outside verified workspace namespace '{ns}'",
                                mut_row.target_namespace
                            )),
                        ));
                    }
                    let reject_reason = note_clean
                        .as_deref()
                        .unwrap_or("rejected via cortex outbox resolve");
                    let _ =
                        reject_hitl_mutation_in_namespace(&tx, &ns, mid, &now_iso, reject_reason)?;
                }
            }
            OutboxResolveMode::Promote => unreachable!(),
        }

        if let Some(ref note_text) = note_clean {
            payload_obj.insert("resolution_note".to_string(), json!(note_text));
            payload_obj.insert("resolved_at".to_string(), json!(now_iso));
            payload_modified = true;
        }

        let updated = if payload_modified {
            let new_payload = Value::Object(payload_obj).to_string();
            tx.execute(
                "UPDATE outbox_queue SET status = ?2, payload_json = ?3, updated_at = ?4 WHERE outbox_id = ?1 AND namespace = ?5",
                params![outbox_id, target_status, new_payload, now_iso, ns],
            )?
        } else {
            tx.execute(
                "UPDATE outbox_queue SET status = ?2, updated_at = ?3 WHERE outbox_id = ?1 AND namespace = ?4",
                params![outbox_id, target_status, now_iso, ns],
            )?
        };
        tx.commit()?;
        if updated > 0 {
            Ok(Some(OutboxResolveOutcome {
                target_status,
                linked_node_uid,
                linked_mutation_id,
                promotion_outcome: None,
            }))
        } else {
            Ok(None)
        }
    })();

    match res {
        Ok(None) => {
            eprintln!(
                "cortex outbox resolve: unknown outbox_id '{outbox_id}' in namespace '{ns}'"
            );
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
        Ok(Some(outcome)) => {
            if emit_json {
                crate::fmt::print_json(&json!({
                    "outbox_id": outbox_id,
                    "status": outcome.target_status,
                    "linked_node_uid": outcome.linked_node_uid,
                    "linked_mutation_id": outcome.linked_mutation_id,
                    "note": note_clean,
                    "updated_at": now_iso,
                }));
            } else if let (Some(uid), Some(mid)) = (
                outcome.linked_node_uid.as_deref(),
                outcome.linked_mutation_id.as_deref(),
            ) {
                println!(
                    "cortex outbox resolve: {outbox_id} -> {} (staged PROVISIONAL {uid}; promote via `cortex approve {mid}`)",
                    outcome.target_status
                );
            } else {
                println!("cortex outbox resolve: {outbox_id} -> {}", outcome.target_status);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            let msg = e.to_string();
            eprintln!("cortex outbox resolve failed: {msg}");
            if msg.contains("NAMESPACE_BOLA_DENIED") {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else {
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        }
    }
}

pub fn run_feedback_cli(args: FeedbackArgs) -> ExitCode {
    if let Some(code) = reject_if_origin_trace_set("cortex feedback") {
        return code;
    }
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let ns = resolve_workspace_namespace(&ws, None);
    let now_iso = monotonic_iso8601_utc();

    if let Some(ref sarif_path) = args.from_sarif {
        let raw = match read_nofollow_utf8_with_tamper_code(sarif_path, 16 * 1024 * 1024) {
            Ok(s) => s,
            Err((code, msg)) => {
                eprintln!("cortex feedback --from-sarif error: {msg}");
                return code;
            }
        };
        let doc: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("invalid SARIF JSON in {}: {e}", sarif_path.display());
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        let db_handle = match super::common::open_local_cli_sqlite_only(args.db) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(if e.contains("POLICY_TAMPER_DETECTED") {
                    CanonicalExitCode::PolicyTamperDetected
                } else {
                    CanonicalExitCode::SandboxUnavailable
                });
            }
        };
        let conn = match db_handle.pool.acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("pool acquire failed: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let model_id = super::common::read_sqlite_meta_model_id(&conn);
        let staged_count =
            stage_sarif_feedback_candidates(&conn, &ns, &model_id, &now_iso, &doc);
        drop(conn);
        db_handle.checkpoint_and_notify_daemon(&ws);
        if args.json {
            crate::fmt::print_json(&json!({ "staged_sarif_candidates": staged_count, "namespace": ns }));
        } else {
            println!("cortex feedback: staged {staged_count} PROVISIONAL SARIF candidate(s) into outbox_queue");
        }
        return ExitCode::from(EXIT_OK);
    }

    if let Some(ref uid) = args.uid
        && (args.useful || args.noisy)
    {
        let db_handle = match super::common::open_local_cli_sqlite_only(args.db) {
            Ok(h) => h,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(if e.contains("POLICY_TAMPER_DETECTED") {
                    CanonicalExitCode::PolicyTamperDetected
                } else {
                    CanonicalExitCode::SandboxUnavailable
                });
            }
        };
        let conn = match db_handle.pool.acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("pool acquire failed: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let signal = if args.useful { "useful" } else { "noisy" };
        let fp = blake3::hash(format!("{uid}:{signal}:{now_iso}").as_bytes()).to_hex();
        let oid = format!("OUTBOX-FB-{}", &fp.as_str()[..12]);
        let payload = json!({ "uid": uid, "signal": signal, "note": args.note }).to_string();
        let _ = enqueue_outbox_with_inherited_sensitivity(
            &conn,
            &oid,
            &ns,
            "MUTATION_QUEUE",
            &payload,
            Sensitivity::LocalOnly,
            &[],
            None,
            &now_iso,
        );
        drop(conn);
        db_handle.checkpoint_and_notify_daemon(&ws);
        if args.json {
            crate::fmt::print_json(&json!({ "outbox_id": oid, "uid": uid, "signal": signal }));
        } else {
            println!("cortex feedback: recorded '{signal}' signal for {uid} ({oid})");
        }
        return ExitCode::from(EXIT_OK);
    }

    eprintln!("cortex feedback requires `--from-sarif <path>` or `<uid> --useful|--noisy`");
    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
}

#[cfg(test)]
mod h19_tests {
    use super::*;
    use cortex_core::{CortexEngine, IngestOrigin, TeachRuleOptions, TeachRuleRequest, UGateV2Decision};
    use std::fs;

    fn stage_legacy_outbox_item(
        engine: &CortexEngine,
        ns: &str,
        oid: &str,
        title: &str,
        body: &str,
        now_iso: &str,
    ) -> (String, String) {
        let taught = engine
            .teach_rule_with_options(
                &TeachRuleRequest {
                    uid_opt: None,
                    title,
                    body,
                    reversibility: Reversibility::TwoWayDoor,
                    namespace: ns,
                    actor: "human",
                    origin_trace_id: None,
                    now_iso,
                },
                &TeachRuleOptions::default(),
            )
            .expect("teach_rule");
        let conn = engine.cortex_pool().acquire().unwrap();
        let payload = json!({
            "candidate_uid": taught.node.uid,
            "mutation_id": taught.mutation_id,
        })
        .to_string();
        enqueue_outbox_with_inherited_sensitivity(
            &conn,
            oid,
            ns,
            "NOVELTY_QUEUE",
            &payload,
            Sensitivity::LocalOnly,
            &[],
            None,
            now_iso,
        )
        .expect("enqueue legacy outbox");
        (taught.node.uid, taught.mutation_id)
    }

    #[test]
    fn h19_outbox_resolve_stages_promotes_with_hitl_and_enforces_attestation_governance() {
        let dir = std::env::temp_dir().join(format!("cx_outbox_h19_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        let db_path = dir.join("cortex.sqlite");

        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let ns = resolve_workspace_namespace(&ws, None);

        // 0. ADR-0008 §3 / ADR-0009 §4: passive U-Gate with non-neural embedder fails closed and writes 0 outbox rows.
        let passive = engine
            .ingest_ugate_sentence(
                &ns,
                "All payment webhooks must verify BLAKE3 HMAC signatures with Redis replay cache.",
                "sess-h19",
                IngestOrigin::Eval,
                None,
                "2026-11-26T17:59:00Z",
            )
            .expect("passive ugate v2");
        assert!(matches!(
            passive.decision,
            UGateV2Decision::DropNoise { reason: "neural_e5_unavailable", .. }
        ));
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let outbox_cnt: i64 = conn
                .query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0))
                .unwrap();
            assert_eq!(outbox_cnt, 0, "ADR-0009: passive ugate must never write to outbox_queue");
        }

        // 1. Seed legacy outbox_queue row linked to PROVISIONAL node + PENDING HITL mutation.
        let oid = "OUTBOX-H19-1".to_string();
        let (cand_uid, mut_id) = stage_legacy_outbox_item(
            &engine,
            &ns,
            &oid,
            "Verify payment webhook BLAKE3 HMAC",
            "All payment webhooks must verify BLAKE3 HMAC signatures with Redis replay cache.",
            "2026-11-26T18:00:00Z",
        );

        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let node = get_node_by_namespace_and_uid(&conn, &ns, &cand_uid)
                .unwrap()
                .expect("provisional node");
            assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
            let mrow = get_hitl_mutation_row(&conn, &mut_id).unwrap().expect("pending hitl row");
            assert_eq!(mrow.status, "PENDING");
            assert_eq!(mrow.target_uid, cand_uid);
        }

        // 2. Resolving with COMPLETED links node/mutation cleanly without bypassing ApprovalAttestation.
        let comp_code = run_outbox_resolve(
            oid.clone(),
            "COMPLETED".to_string(),
            Some("triaged-for-approval".to_string()),
            Some(ws.clone()),
            Some(db_path.clone()),
            true,
        );
        assert_eq!(comp_code, ExitCode::from(EXIT_OK));
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let node = get_node_by_namespace_and_uid(&conn, &ns, &cand_uid).unwrap().unwrap();
            assert_eq!(
                node.epistemic_status,
                EpistemicStatus::Provisional,
                "COMPLETED resolve must never bypass HITL/ApprovalAttestation to HUMAN_VERIFIED"
            );
        }

        // 3. Governed promotion transitions PROVISIONAL -> HUMAN_VERIFIED via real HITL approval trigger.
        {
            let mut conn = engine.cortex_pool().acquire().unwrap();
            let promoted = apply_outbox_promote_with_verified_channel(
                &mut conn,
                &OutboxPromoteParams {
                    outbox_id: &oid,
                    ns: &ns,
                    candidate_uid: &cand_uid,
                    mutation_id: &mut_id,
                    approval_channel: "tty_pin_verified",
                    reviewer_id: "local_human_tty",
                    note_clean: Some("verified-human-promote"),
                    now_iso: "2026-11-26T18:05:00Z",
                },
            )
            .expect("governed promote must succeed with verified channel");
            assert_eq!(
                promoted
                    .promotion_outcome
                    .as_ref()
                    .unwrap()
                    .promoted_node
                    .epistemic_status,
                EpistemicStatus::HumanVerified
            );
            let node_after = get_node_by_namespace_and_uid(&conn, &ns, &cand_uid).unwrap().unwrap();
            assert_eq!(node_after.epistemic_status, EpistemicStatus::HumanVerified);
        }

        // 4. Governance check fails closed when `_genesis/maintainers.toml` is active.
        let oid2 = "OUTBOX-H19-2".to_string();
        let (cand_uid2, _mut_id2) = stage_legacy_outbox_item(
            &engine,
            &ns,
            &oid2,
            "PostgreSQL 5000ms statement timeouts",
            "PostgreSQL connection pools must enforce strict 5000 ms statement timeouts.",
            "2026-11-26T18:06:00Z",
        );
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
             [[maintainers]]\nid = \"alice\"\nname = \"Alice\"\nrole = \"security\"\n\
             pubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\"\n",
        )
        .unwrap();
        let promote_denied = run_outbox_resolve(
            oid2.clone(),
            "PROMOTE".to_string(),
            None,
            Some(ws.clone()),
            Some(db_path.clone()),
            true,
        );
        assert_eq!(
            promote_denied,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "unsigned outbox PROMOTE must fail closed when maintainers.toml is present"
        );

        // 5. FAILED resolution rejects linked pending HITL mutation.
        let fail_code = run_outbox_resolve(
            oid2.clone(),
            "FAILED".to_string(),
            Some("discarded".to_string()),
            Some(ws),
            Some(db_path),
            true,
        );
        assert_eq!(fail_code, ExitCode::from(EXIT_OK));
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let payload_raw: String = conn
                .query_row(
                    "SELECT payload_json FROM outbox_queue WHERE outbox_id = ?1",
                    params![oid2],
                    |r| r.get(0),
                )
                .unwrap();
            let payload_val: Value = serde_json::from_str(&payload_raw).unwrap();
            let mid2 = payload_val["mutation_id"].as_str().unwrap();
            let mrow2 = get_hitl_mutation_row(&conn, mid2).unwrap().unwrap();
            assert_eq!(mrow2.status, "REJECTED");
            let node2 = get_node_by_namespace_and_uid(&conn, &ns, &cand_uid2).unwrap().unwrap();
            assert_eq!(node2.epistemic_status, EpistemicStatus::Provisional);
            assert_eq!(
                node2.stage_status,
                StageStatus::Archived,
                "outbox FAILED rejection must atomically archive PROVISIONAL target"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn outbox_resolve_fail_blocks_cross_namespace_linked_mutation_bola() {
        let dir = std::env::temp_dir().join(format!(
            "cx_outbox_bola_reject_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ws_a = dir.join("ws_a");
        let ws_b = dir.join("ws_b");
        fs::create_dir_all(&ws_a).unwrap();
        fs::create_dir_all(&ws_b).unwrap();
        let db_path = dir.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let ns_a = resolve_workspace_namespace(&ws_a, None);
        let ns_b = resolve_workspace_namespace(&ws_b, None);
        assert_ne!(ns_a, ns_b);

        let foreign = engine
            .teach_rule(&cortex_core::TeachRuleRequest {
                uid_opt: Some("PROV-FOREIGN-VICTIM"),
                title: "Foreign workspace rule",
                body: "Must never be rejected or archived from ws_a.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: &ns_b,
                actor: "agent",
                origin_trace_id: None,
                now_iso: "2026-12-20T10:00:00Z",
            })
            .expect("teach foreign rule");

        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let forged_payload = json!({
                "linked_mutation_id": foreign.mutation_id,
                "linked_node_uid": foreign.node.uid,
            })
            .to_string();
            enqueue_outbox_with_inherited_sensitivity(
                &conn,
                "OUTBOX-FORGED-BOLA",
                &ns_a,
                "MUTATION_QUEUE",
                &forged_payload,
                Sensitivity::LocalOnly,
                &[],
                None,
                "2026-12-20T10:01:00Z",
            )
            .unwrap();
        }

        let code = run_outbox_resolve(
            "OUTBOX-FORGED-BOLA".to_string(),
            "FAILED".to_string(),
            Some("cross-tenant attack".to_string()),
            Some(ws_a),
            Some(db_path),
            true,
        );
        assert_eq!(
            code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "cross-namespace linked_mutation_id MUST fail closed with EXIT 78"
        );

        let conn = engine.cortex_pool().acquire().unwrap();
        assert_eq!(
            get_hitl_mutation_row(&conn, &foreign.mutation_id)
                .unwrap()
                .unwrap()
                .status,
            "PENDING"
        );
        assert_eq!(
            get_node_by_namespace_and_uid(&conn, &ns_b, "PROV-FOREIGN-VICTIM")
                .unwrap()
                .unwrap()
                .stage_status,
            StageStatus::Active
        );
        let outbox_status: String = conn
            .query_row(
                "SELECT status FROM outbox_queue WHERE outbox_id = 'OUTBOX-FORGED-BOLA'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(outbox_status, "PENDING", "forged outbox update must roll back");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v390_outbox_promote_preserves_supersedes_uid_and_updates_live_rcu() {
        use cortex_core::db::list_active_edges;
        use cortex_core::{ApprovalAttestation, EdgeRelation, HumanDecideRequest, TeachRuleOptions, TeachRuleRequest};

        let dir = std::env::temp_dir().join(format!("cx_outbox_v390_sup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let db_path = dir.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let ns = resolve_workspace_namespace(&ws, None);

        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-OB-OLD"),
                    node_type: NodeType::Rule,
                    title: "Legacy outbox timeout 5s",
                    body: "Use 5s timeout.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: &ns,
                    now_iso: "2026-11-10T00:00:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TtyPin {
                    reviewer_id: "lead".to_string(),
                    pin_nonce_hash: "22".repeat(32),
                },
            )
            .expect("seed old verified rule");

        let taught = engine
            .teach_rule_with_options(
                &TeachRuleRequest {
                    uid_opt: Some("RULE-OB-NEW"),
                    title: "Updated outbox timeout 30s",
                    body: "Use 30s timeout.",
                    reversibility: Reversibility::TwoWayDoor,
                    namespace: &ns,
                    actor: "human",
                    origin_trace_id: None,
                    now_iso: "2026-11-11T00:00:00Z",
                },
                &TeachRuleOptions {
                    supersedes_uid: Some("RULE-OB-OLD"),
                    polarity_hint: Some("revocation"),
                },
            )
            .expect("stage provisional superseding rule");

        // Seed legacy outbox_queue row pointing to the staged mutation/node.
        let oid = "OUTBOX-LEGACY-SUP-1";
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let payload = json!({
                "candidate_uid": taught.node.uid,
                "mutation_id": taught.mutation_id,
            })
            .to_string();
            enqueue_outbox_with_inherited_sensitivity(
                &conn,
                oid,
                &ns,
                "MUTATION_QUEUE",
                &payload,
                Sensitivity::LocalOnly,
                &[],
                None,
                "2026-11-11T00:00:01Z",
            )
            .expect("enqueue legacy outbox");
        }

        let mut conn = engine.cortex_pool().acquire().unwrap();
        let outcome = apply_outbox_promote_with_verified_channel(
            &mut conn,
            &OutboxPromoteParams {
                outbox_id: oid,
                ns: &ns,
                candidate_uid: &taught.node.uid,
                mutation_id: &taught.mutation_id,
                approval_channel: "tty_pin_verified",
                reviewer_id: "local_human_tty",
                note_clean: Some("legacy outbox supersede"),
                now_iso: "2026-11-12T00:00:00Z",
            },
        )
        .expect("outbox promote with supersedes_uid must succeed");

        let po = outcome
            .promotion_outcome
            .as_ref()
            .expect("promotion_outcome present");
        assert_eq!(po.promoted_node.epistemic_status, EpistemicStatus::HumanVerified);
        assert_eq!(
            po.superseded_node.as_ref().map(|n| (n.uid.as_str(), n.stage_status)),
            Some(("RULE-OB-OLD", StageStatus::Deprecated))
        );
        apply_promotion_outcome_to_rcu(
            Some(&conn),
            engine.rcu(),
            engine.embedder().as_ref(),
            po,
        )
        .expect("apply_promotion_outcome_to_rcu");

        let edges = list_active_edges(&conn).unwrap();
        assert!(edges.iter().any(|e| {
            e.src_uid == "RULE-OB-NEW"
                && e.dst_uid == "RULE-OB-OLD"
                && e.relation == EdgeRelation::Supersedes
        }));
        let snap = engine.rcu().load_snapshot();
        assert!(snap.find_live_node_in_namespace(&ns, "RULE-OB-NEW").is_some());
        assert!(snap.find_live_node_in_namespace(&ns, "RULE-OB-OLD").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sarif_feedback_skips_audit_and_moved_symbol_rules_and_decodes_uris() {
        let dir = std::env::temp_dir().join(format!(
            "cx_outbox_sarif_filter_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let conn = engine.cortex_pool().acquire().expect("acquire");
        let doc = json!({
            "version": "2.1.0",
            "runs": [{
                "results": [
                    {
                        "ruleId": "CORTEX-CUSTOM-TIER2A-AUDIT",
                        "level": "note",
                        "message": { "text": "Custom Tier-2A path modified" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "migrations/001.sql" },
                                "region": { "startLine": 1 }
                            }
                        }]
                    },
                    {
                        "ruleId": "CORTEX-MOVED-SYMBOL-CANDIDATE",
                        "level": "warning",
                        "message": { "text": "[MOVED_SYMBOL_CANDIDATE] foo -> bar" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/new.rs" },
                                "region": { "startLine": 1 }
                            }
                        }]
                    },
                    {
                        "ruleId": "no-raw-sql",
                        "level": "error",
                        "message": { "text": "Use parameterized query" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/my%20api/query%231.rs" },
                                "region": { "startLine": 19 }
                            }
                        }]
                    },
                    {
                        "ruleId": "no-eval",
                        "level": "error",
                        "message": { "text": "No eval" },
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": { "uri": "src/bad%00path.rs" },
                                "region": { "startLine": 7 }
                            }
                        }]
                    }
                ]
            }]
        });

        let staged = stage_sarif_feedback_candidates(
            &conn,
            "ns-sarif-filter",
            "deterministic-test",
            "2026-12-15T00:00:00Z",
            &doc,
        );
        assert_eq!(staged, 2, "audit note and moved-symbol telemetry must be skipped");

        let mut stmt = conn
            .prepare("SELECT payload_json FROM outbox_queue WHERE namespace = 'ns-sarif-filter' ORDER BY outbox_id")
            .unwrap();
        let payloads: Vec<Value> = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|r| serde_json::from_str::<Value>(&r.unwrap()).unwrap())
            .collect();
        assert_eq!(payloads.len(), 2);
        assert!(payloads.iter().any(|p| p["rule_id"] == "no-raw-sql" && p["uri"] == "src/my api/query#1.rs"));
        assert!(payloads.iter().any(|p| p["rule_id"] == "no-eval" && p["uri"] == "unknown"));
        assert!(!payloads.iter().any(|p| {
            matches!(
                p["rule_id"].as_str(),
                Some("CORTEX-CUSTOM-TIER2A-AUDIT" | "CORTEX-MOVED-SYMBOL-CANDIDATE")
            )
        }));

        let _ = fs::remove_dir_all(&dir);
    }
}
