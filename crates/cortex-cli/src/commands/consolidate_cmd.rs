//! `cortex consolidate` (`F10`): Memory Consolidation Analyzer & HITL Review Stager.
//!
//! - Dry-run by default (`stage_hitl == false`): opens `cortex.sqlite` strictly read-only (`0` writes).
//! - Detects semantic duplicate pairs (`cosine >= sim_threshold`, default `0.85`), expired
//!   `review_horizon_days`, and stale `PROVISIONAL` nodes older than `30` days.
//! - `--stage` queues `PENDING` review items in `pending_hitl_mutations` (never auto-mutates
//!   or auto-promotes `HUMAN_VERIFIED`, and blocks subagents via `CORTEX_ORIGIN_TRACE_ID`).

#![forbid(unsafe_code)]

use super::common::{resolve_cortex_home_dir, resolve_workspace_namespace, resolve_workspace_or_cwd};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::db::{
    SqlitePool, has_pending_hitl_mutation_for_namespace, request_hitl_mutation_for_namespace,
};
use cortex_core::{
    DeterministicEmbedder, Embedder, EpistemicStatus, HitlAction, NodeRecord, NodeType,
    Reversibility, Sensitivity, StageStatus,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub const DEFAULT_CONSOLIDATE_SIM_THRESHOLD: f64 = 0.85;
pub const STALE_PROVISIONAL_DAYS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsolidateCandidate {
    pub kind: String,
    pub primary_uid: String,
    pub secondary_uid: Option<String>,
    pub similarity: Option<f64>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsolidateReport {
    pub ok: bool,
    pub dry_run: bool,
    pub similarity_threshold: f64,
    pub scanned_nodes: usize,
    pub candidates: Vec<ConsolidateCandidate>,
    pub staged_mutation_ids: Vec<String>,
    pub now_iso: String,
}

/// Convert `YYYY-MM-DD...` into days since `1970-01-01` using Howard Hinnant's civil calendar algorithm.
pub fn parse_iso_epoch_days(iso: &str) -> Option<i64> {
    let date_part = iso.trim().get(..10)?;
    let bytes = date_part.as_bytes();
    if bytes.get(4) != Some(&b'-') || bytes.get(7) != Some(&b'-') {
        return None;
    }
    let y: i64 = date_part.get(0..4)?.parse().ok()?;
    let m: u32 = date_part.get(5..7)?.parse().ok()?;
    let d: u32 = date_part.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y_adj = y - if m <= 2 { 1 } else { 0 };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u32;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + (doe as i64) - 719_468)
}

fn normalized_cosine_f64(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut na = 0.0f64;
    let mut nb = 0.0f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = x as f64;
        let yf = y as f64;
        dot += xf * yf;
        na += xf * xf;
        nb += yf * yf;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom <= 1e-12 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

/// Analyze `nodes` for duplicate active verified pairs, expired review horizons, and stale
/// `PROVISIONAL` nodes (`> 30` days old) using `DeterministicEmbedder`.
pub fn analyze_consolidation_candidates(
    nodes: &[NodeRecord],
    now_iso: &str,
    sim_threshold: f64,
) -> Vec<ConsolidateCandidate> {
    let embedder = DeterministicEmbedder::default();
    analyze_consolidation_candidates_with_embedder(nodes, &embedder, now_iso, sim_threshold)
}

/// Analyze `nodes` using an explicit [`Embedder`] instance.
pub fn analyze_consolidation_candidates_with_embedder(
    nodes: &[NodeRecord],
    embedder: &dyn Embedder,
    now_iso: &str,
    sim_threshold: f64,
) -> Vec<ConsolidateCandidate> {
    let mut out = Vec::new();
    let now_days_opt = parse_iso_epoch_days(now_iso);

    let verified_active: Vec<(&NodeRecord, Vec<f32>)> = nodes
        .iter()
        .filter(|n| {
            n.stage_status == StageStatus::Active
                && matches!(
                    n.epistemic_status,
                    EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
                )
        })
        .map(|n| (n, embedder.embed_passage(&n.title, &n.body)))
        .collect();

    for i in 0..verified_active.len() {
        let (n1, v1) = &verified_active[i];
        for (n2, v2) in verified_active.iter().skip(i + 1) {
            if n1.namespace != n2.namespace {
                continue;
            }
            let sim = normalized_cosine_f64(v1, v2);
            if sim >= sim_threshold {
                out.push(ConsolidateCandidate {
                    kind: "duplicate_pair".to_string(),
                    primary_uid: n1.uid.clone(),
                    secondary_uid: Some(n2.uid.clone()),
                    similarity: Some((sim * 10_000.0).round() / 10_000.0),
                    reason: format!(
                        "Active verified nodes `{}` and `{}` have cosine similarity {:.3} >= {:.3}",
                        n1.uid, n2.uid, sim, sim_threshold
                    ),
                });
            }
        }
    }

    if let Some(now_days) = now_days_opt {
        for n in nodes.iter().filter(|n| n.stage_status == StageStatus::Active) {
            let Some(vf_days) = parse_iso_epoch_days(&n.valid_from)
                .or_else(|| parse_iso_epoch_days(&n.created_at))
            else {
                continue;
            };
            if matches!(
                n.epistemic_status,
                EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
            ) {
                let horizon = n.review_horizon_days.max(1);
                if vf_days.saturating_add(horizon) < now_days {
                    let age = now_days - vf_days;
                    out.push(ConsolidateCandidate {
                        kind: "expired_review_horizon".to_string(),
                        primary_uid: n.uid.clone(),
                        secondary_uid: None,
                        similarity: None,
                        reason: format!(
                            "Active node `{}` age ({age}d) exceeded review_horizon_days ({horizon}d)",
                            n.uid
                        ),
                    });
                }
            } else if n.epistemic_status == EpistemicStatus::Provisional
                && vf_days.saturating_add(STALE_PROVISIONAL_DAYS) < now_days
            {
                let age = now_days - vf_days;
                out.push(ConsolidateCandidate {
                    kind: "stale_provisional".to_string(),
                    primary_uid: n.uid.clone(),
                    secondary_uid: None,
                    similarity: None,
                    reason: format!(
                        "PROVISIONAL node `{}` is stale ({age}d > {STALE_PROVISIONAL_DAYS}d)",
                        n.uid
                    ),
                });
            }
        }
    }

    out
}

fn read_active_nodes_from_conn(
    conn: &Connection,
    namespace: &str,
) -> rusqlite::Result<Vec<NodeRecord>> {
    let mut stmt = conn.prepare(
        "SELECT rowid_id, uid, namespace, node_type, title, body, reversibility,
                epistemic_status, stage_status, sensitivity, model_id, rev_seq,
                wal_seq, valid_from, valid_until, origin_trace_id, review_horizon_days,
                change_reason, created_at, updated_at
         FROM nodes
         WHERE namespace = ?1 AND stage_status = 'ACTIVE'
         ORDER BY rowid_id ASC",
    )?;
    let rows = stmt.query_map(params![namespace], |row| {
        let map_err = |m: String| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(std::io::ErrorKind::InvalidData, m)),
            )
        };
        Ok(NodeRecord {
            rowid_id: row.get(0)?, uid: row.get(1)?, namespace: row.get(2)?,
            node_type: row.get::<_, String>(3)?.parse::<NodeType>().map_err(map_err)?,
            title: row.get(4)?, body: row.get(5)?,
            reversibility: row.get::<_, String>(6)?.parse::<Reversibility>().map_err(map_err)?,
            epistemic_status: row.get::<_, String>(7)?.parse::<EpistemicStatus>().map_err(map_err)?,
            stage_status: row.get::<_, String>(8)?.parse::<StageStatus>().map_err(map_err)?,
            sensitivity: row.get::<_, String>(9)?.parse::<Sensitivity>().map_err(map_err)?,
            model_id: row.get(10)?, rev_seq: row.get(11)?, wal_seq: row.get(12)?,
            valid_from: row.get(13)?, valid_until: row.get(14)?,
            origin_trace_id: row.get(15)?, review_horizon_days: row.get(16)?,
            change_reason: row.get(17)?, created_at: row.get(18)?, updated_at: row.get(19)?,
        })
    })?;
    rows.collect()
}

fn check_db_path_safe(db_path: &Path) -> Result<(), (ExitCode, String)> {
    match fs::symlink_metadata(db_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("cortex.sqlite not found at `{}`", db_path.display()),
        )),
        Err(e) => Err((
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("failed stating `{}`: {e}", db_path.display()),
        )),
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular sqlite `{}`",
                db_path.display()
            ),
        )),
        Ok(_) => Ok(()),
    }
}

pub fn run_consolidate_cli_impl(
    workspace_opt: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    similarity_threshold: Option<f64>,
    stage_hitl: bool,
    emit_json: bool,
) -> ExitCode {
    let origin_env = crate::ipc::peer_process::inspect_current_process_origin_trace();
    run_consolidate_cli_with_origin(
        workspace_opt,
        db_opt,
        similarity_threshold,
        stage_hitl,
        origin_env.as_deref(),
        emit_json,
    )
}

pub fn run_consolidate_cli_with_origin(
    workspace_opt: Option<PathBuf>,
    db_opt: Option<PathBuf>,
    similarity_threshold: Option<f64>,
    stage_hitl: bool,
    origin_trace_opt: Option<&str>,
    emit_json: bool,
) -> ExitCode {
    if stage_hitl
        && origin_trace_opt.is_some_and(|v| !v.trim().is_empty())
    {
        let msg = "SelfCorroborationForbidden: subagent sessions cannot stage HITL consolidation mutations.";
        if emit_json {
            println!("{}", json!({ "ok": false, "error": "POLICY_TAMPER_DETECTED", "message": msg }));
        } else {
            eprintln!("{msg}");
        }
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let threshold = similarity_threshold.unwrap_or(DEFAULT_CONSOLIDATE_SIM_THRESHOLD);
    if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
        eprintln!("invalid similarity_threshold `{threshold}` (expected 0.0..=1.0)");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("cortex consolidate error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let namespace = resolve_workspace_namespace(&ws, None);
    let db_path = db_opt.unwrap_or_else(|| resolve_cortex_home_dir().join("cortex.sqlite"));
    if let Err((code, msg)) = check_db_path_safe(&db_path) {
        if emit_json {
            println!("{}", json!({ "ok": false, "message": msg }));
        } else {
            eprintln!("{msg}");
        }
        return code;
    }

    let now_iso = monotonic_iso8601_utc();

    let report_res: Result<ConsolidateReport, String> = (|| {
        let pool = if stage_hitl {
            SqlitePool::open_cortex(&db_path, 1).map_err(|e| e.to_string())?
        } else {
            SqlitePool::open_cortex_readonly(&db_path, 1).map_err(|e| e.to_string())?
        };
        let conn = pool.acquire().map_err(|e| e.to_string())?;
        let nodes = read_active_nodes_from_conn(&conn, &namespace).map_err(|e| e.to_string())?;
        let mut emb_opts = crate::neural_embed::EmbedderResolveOptions::for_cortex_home(
            resolve_cortex_home_dir(),
            crate::neural_embed::EmbedderSelectionMode::Auto,
        );
        emb_opts.db_parent_dir = db_path.parent().map(Path::to_path_buf);
        let embedder = crate::neural_embed::resolve_workspace_embedder(&emb_opts)?;
        let candidates = analyze_consolidation_candidates_with_embedder(
            &nodes,
            embedder.as_ref(),
            &now_iso,
            threshold,
        );

        let mut staged_ids = Vec::new();
        if stage_hitl && !candidates.is_empty() {
            let rev_by_uid: HashMap<&str, i64> =
                nodes.iter().map(|n| (n.uid.as_str(), n.rev_seq)).collect();
            let mut staged_in_run: HashSet<(String, String)> = HashSet::new();

            for cand in &candidates {
                let (target_uid, action) = match cand.kind.as_str() {
                    "duplicate_pair" => (
                        cand.secondary_uid.as_deref().unwrap_or(&cand.primary_uid),
                        HitlAction::Deprecate,
                    ),
                    "stale_provisional" => (cand.primary_uid.as_str(), HitlAction::Archive),
                    _ => (cand.primary_uid.as_str(), HitlAction::Deprecate),
                };
                let dedup_key = (target_uid.to_string(), action.as_str().to_string());
                if staged_in_run.contains(&dedup_key) {
                    continue;
                }
                if has_pending_hitl_mutation_for_namespace(&conn, &namespace, target_uid, action)
                    .map_err(|e| e.to_string())?
                {
                    staged_in_run.insert(dedup_key);
                    continue;
                }
                let Some(&target_rev_seq) = rev_by_uid.get(target_uid) else {
                    continue;
                };
                let nonce = generate_csprng_nonce_128()
                    .unwrap_or_else(|_| format!("{:032x}", staged_ids.len() + 1));
                let mut_id = format!("MUT-CONSOL-{}", &nonce[..12]);
                let reason = format!("[consolidation:{}] {}", cand.kind, cand.reason);
                request_hitl_mutation_for_namespace(
                    &conn,
                    &mut_id,
                    &namespace,
                    target_uid,
                    target_rev_seq,
                    action,
                    "cortex_consolidate",
                    &reason,
                    &now_iso,
                )
                .map_err(|e| e.to_string())?;
                staged_in_run.insert(dedup_key);
                staged_ids.push(mut_id);
            }
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        }

        Ok(ConsolidateReport {
            ok: true,
            dry_run: !stage_hitl,
            similarity_threshold: threshold,
            scanned_nodes: nodes.len(),
            candidates,
            staged_mutation_ids: staged_ids,
            now_iso: now_iso.clone(),
        })
    })();

    match report_res {
        Ok(rep) => {
            if emit_json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "cortex consolidate ({}): scanned {} active node(s), {} candidate(s), {} staged HITL item(s)",
                    if rep.dry_run { "dry-run" } else { "staged" },
                    rep.scanned_nodes,
                    rep.candidates.len(),
                    rep.staged_mutation_ids.len()
                );
                for c in &rep.candidates {
                    println!("  - [{}] {} — {}", c.kind, c.primary_uid, c.reason);
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex consolidate failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}
