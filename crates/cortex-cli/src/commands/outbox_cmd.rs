//! `cortex outbox list|resolve` and `cortex feedback --from-sarif` CLI handlers (`#37`).
//!
//! Enforces `SelfCorroborationForbidden` (`CORTEX_ORIGIN_TRACE_ID` -> `EXIT 78`) across all
//! `outbox` and `feedback` subcommands, workspace namespace scoping + `local_only` payload
//! redaction on `outbox list`, and transactional `--note` persistence on `outbox resolve`.

#![forbid(unsafe_code)]

use super::common::{
    open_local_cli_engine, read_nofollow_utf8_with_tamper_code, resolve_cortex_db_path,
    resolve_workspace_namespace, resolve_workspace_or_cwd,
};
use crate::cli::{FeedbackArgs, OutboxArgs, OutboxSubcommand};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::resolve_client_egress_mode;
use crate::runtime_init::active_quant_profile_id;
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::CORTEX_ORIGIN_TRACE_ENV;
use cortex_core::db::enqueue_outbox_with_inherited_sensitivity;
use cortex_core::{
    EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity, SqlitePool, StageStatus,
};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::process::ExitCode;

fn reject_if_origin_trace_set(cmd_label: &str) -> Option<ExitCode> {
    if std::env::var_os(CORTEX_ORIGIN_TRACE_ENV)
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        eprintln!(
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is non-empty; subagent sessions cannot run `{cmd_label}`."
        );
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
        println!("{}", serde_json::to_string_pretty(&items).unwrap_or_default());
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
    let target_status = match status.trim().to_ascii_uppercase().as_str() {
        "COMPLETED" | "RESOLVED" | "ACCEPTED" => "COMPLETED",
        "FAILED" | "REJECTED" | "DISMISSED" => "FAILED",
        other => {
            eprintln!(
                "invalid outbox resolution status '{other}' (expected COMPLETED or FAILED)"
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

    let res = (|| -> rusqlite::Result<bool> {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_payload: Option<String> = tx
            .query_row(
                "SELECT payload_json FROM outbox_queue WHERE outbox_id = ?1 AND namespace = ?2",
                params![outbox_id, ns],
                |r| r.get(0),
            )
            .optional()?;
        let Some(raw_payload) = existing_payload else {
            return Ok(false);
        };
        let updated = if let Some(ref note_text) = note_clean {
            let new_payload = match serde_json::from_str::<Value>(&raw_payload) {
                Ok(Value::Object(mut obj)) => {
                    obj.insert("resolution_note".to_string(), json!(note_text));
                    obj.insert("resolved_at".to_string(), json!(now_iso));
                    Value::Object(obj).to_string()
                }
                Ok(other) => json!({
                    "original_payload": other,
                    "resolution_note": note_text,
                    "resolved_at": now_iso,
                })
                .to_string(),
                Err(_) => json!({
                    "original_payload": raw_payload,
                    "resolution_note": note_text,
                    "resolved_at": now_iso,
                })
                .to_string(),
            };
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
        Ok(updated > 0)
    })();

    match res {
        Ok(false) => {
            eprintln!(
                "cortex outbox resolve: unknown outbox_id '{outbox_id}' in namespace '{ns}'"
            );
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
        Ok(true) => {
            if emit_json {
                println!(
                    "{}",
                    json!({
                        "outbox_id": outbox_id,
                        "status": target_status,
                        "note": note_clean,
                        "updated_at": now_iso,
                    })
                );
            } else {
                println!("cortex outbox resolve: {outbox_id} -> {target_status}");
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex outbox resolve failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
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
        let engine = match open_local_cli_engine(args.db) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let conn = match engine.cortex_pool().acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("pool acquire failed: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let mut staged_count = 0usize;
        if let Some(runs) = doc.get("runs").and_then(Value::as_array) {
            for run in runs {
                let Some(results) = run.get("results").and_then(Value::as_array) else {
                    continue;
                };
                for res in results {
                    let rule_id = res.get("ruleId").and_then(Value::as_str).unwrap_or("unknown-rule");
                    let msg = res.pointer("/message/text").and_then(Value::as_str).unwrap_or("");
                    let uri = res
                        .pointer("/locations/0/physicalLocation/artifactLocation/uri")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    let line = res
                        .pointer("/locations/0/physicalLocation/region/startLine")
                        .and_then(Value::as_u64)
                        .unwrap_or(1);
                    let dismissed = res
                        .get("suppressions")
                        .and_then(Value::as_array)
                        .is_some_and(|a| !a.is_empty())
                        || res.pointer("/properties/dismissed").and_then(Value::as_bool) == Some(true);
                    let fp = blake3::hash(format!("{rule_id}:{uri}:{line}:{msg}").as_bytes()).to_hex();
                    let short = &fp.as_str()[..12];
                    let outbox_id = format!("OUTBOX-SARIF-{short}");
                    let cand_uid = format!("PROV-SARIF-{}", short.to_ascii_uppercase());
                    let payload = json!({
                        "source": "sarif_feedback",
                        "rule_id": rule_id,
                        "uri": uri,
                        "line": line,
                        "dismissed": dismissed,
                        "message": msg,
                    })
                    .to_string();
                    let _ = conn.execute(
                        "INSERT OR IGNORE INTO outbox_queue (outbox_id, namespace, event_type, payload_json, sensitivity, status, attempts, created_at, updated_at) VALUES (?1, ?2, 'RULE_CANDIDATE', ?3, 'local_only', 'PENDING', 0, ?4, ?4)",
                        params![outbox_id, ns, payload, now_iso],
                    );
                    if cortex_core::db::get_node_by_uid(&conn, &cand_uid).ok().flatten().is_none() {
                        let _ = cortex_core::db::insert_node(
                            &conn,
                            &NewNode {
                                uid: cand_uid,
                                namespace: ns.clone(),
                                node_type: NodeType::Rule,
                                title: format!("SARIF feedback candidate ({rule_id})"),
                                body: format!("[{rule_id}] {uri}:{line} (dismissed={dismissed}): {msg}"),
                                reversibility: Reversibility::TwoWayDoor,
                                epistemic_status: EpistemicStatus::Provisional,
                                stage_status: StageStatus::Active,
                                sensitivity: Some(Sensitivity::LocalOnly),
                                model_id: Some(active_quant_profile_id().to_string()),
                                valid_from: now_iso.clone(),
                                origin_trace_id: None,
                                review_horizon_days: Some(180),
                                created_at: now_iso.clone(),
                            },
                        );
                    }
                    staged_count += 1;
                }
            }
        }
        if args.json {
            println!("{}", json!({ "staged_sarif_candidates": staged_count, "namespace": ns }));
        } else {
            println!("cortex feedback: staged {staged_count} PROVISIONAL SARIF candidate(s) into outbox_queue");
        }
        return ExitCode::from(EXIT_OK);
    }

    if let Some(ref uid) = args.uid
        && (args.useful || args.noisy)
    {
        let engine = match open_local_cli_engine(args.db) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let conn = match engine.cortex_pool().acquire() {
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
        if args.json {
            println!("{}", json!({ "outbox_id": oid, "uid": uid, "signal": signal }));
        } else {
            println!("cortex feedback: recorded '{signal}' signal for {uid} ({oid})");
        }
        return ExitCode::from(EXIT_OK);
    }

    eprintln!("cortex feedback requires `--from-sarif <path>` or `<uid> --useful|--noisy`");
    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
}
