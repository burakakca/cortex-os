//! `cortex consolidate` (`F10`, `ADR-0009` §2): Memory Consolidation Analyzer, Shadow Buffer TTL
//! Pruner & HITL Review Stager.
//!
//! - Always prunes expired Tier-2 `shadow_rule_candidates` (> 14-day TTL) scoped strictly to the
//!   verified workspace `namespace` (`AX-002`) and reports `shadow_pruned` + `shadow_active`.
//! - Dry-run by default (`stage_hitl == false`): performs zero `nodes`/`pending_hitl_mutations` writes.
//! - Detects semantic duplicate pairs (`cosine >= sim_threshold`, default `0.85`), expired
//!   `review_horizon_days`, stale `PROVISIONAL` nodes (`> 30` days), and unpromoted shadow candidates.
//! - `--stage` queues `PENDING` review items in `pending_hitl_mutations` (including staging eligible
//!   unpromoted shadow candidates into `PROVISIONAL` + `local_only` nodes with zero `outbox_queue`
//!   writes; never auto-promotes `HUMAN_VERIFIED`, and blocks subagents via `CORTEX_ORIGIN_TRACE_ID`).

#![forbid(unsafe_code)]

use super::common::{resolve_cortex_home_dir, resolve_workspace_namespace, resolve_workspace_or_cwd};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::db::shadow_ops::{
    ShadowCandidateRow, decode_embedding_q8, list_shadow_candidates,
    prune_expired_shadow_candidates,
};
use cortex_core::db::{
    SqlitePool, get_node_by_namespace_and_uid, has_pending_hitl_mutation_for_namespace,
    insert_node, request_hitl_mutation_for_namespace,
};
use cortex_core::schema_v5::{SHADOW_CORROBORATION_COSINE_THRESHOLD, SHADOW_MAX_ROWS_PER_NAMESPACE};
use cortex_core::tensor::{Q8_0_BLOCK_BYTES, Q8_0_BLOCK_ELEMS, cosine_similarity};
use cortex_core::util::truncate_utf8_word_boundary;
use cortex_core::{
    DeterministicEmbedder, Embedder, EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType,
    Reversibility, Sensitivity, StageStatus,
};
use rusqlite::{Connection, OptionalExtension, params};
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
    pub shadow_pruned: usize,
    pub shadow_active: usize,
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

fn decode_shadow_embedding(blob: &[u8]) -> Option<Vec<f32>> {
    if blob.is_empty() || !blob.len().is_multiple_of(Q8_0_BLOCK_BYTES) {
        return None;
    }
    decode_embedding_q8(blob, (blob.len() / Q8_0_BLOCK_BYTES) * Q8_0_BLOCK_ELEMS)
}

fn stage_unpromoted_shadow_candidates(
    conn: &Connection,
    namespace: &str,
    unpromoted: &[&ShadowCandidateRow],
    model_id: &str,
    now_iso: &str,
) -> Result<Vec<String>, String> {
    if unpromoted.is_empty() {
        return Ok(Vec::new());
    }
    conn.execute_batch("BEGIN IMMEDIATE;")
        .map_err(|e| format!("failed starting shadow consolidate tx: {e}"))?;
    let tx_res: Result<Vec<String>, String> = (|| {
        let mut staged_ids = Vec::new();
        let mut staged_reps: Vec<(Vec<f32>, String)> = Vec::new();
        for row in unpromoted {
            let decoded = decode_shadow_embedding(&row.embedding_q8);
            if let Some(ref vec) = decoded
                && let Some((_, rep_mid)) = staged_reps.iter().find(|(rv, _)| {
                    rv.len() == vec.len()
                        && cosine_similarity(rv, vec) >= SHADOW_CORROBORATION_COSINE_THRESHOLD
                })
            {
                conn.execute(
                    "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3, updated_at = ?4
                     WHERE candidate_id = ?1 AND namespace = ?2 AND promoted_mutation_id IS NULL",
                    params![row.candidate_id, namespace, rep_mid, now_iso],
                )
                .map_err(|e| e.to_string())?;
                continue;
            }
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"shadow-consolidate-stage-v1\0");
            hasher.update(namespace.as_bytes());
            hasher.update(b"\0");
            hasher.update(row.dedup_hash.as_bytes());
            let hex = hasher.finalize().to_hex().to_string();
            let short = &hex[..12];
            let node_uid = format!("PROV-SHADOW-{}", short.to_ascii_uppercase());
            let default_mut_id = format!("HITL-CONSOL-SHAD-{short}");
            let rec = match get_node_by_namespace_and_uid(conn, namespace, &node_uid)
                .map_err(|e| e.to_string())?
            {
                Some(existing) => existing,
                None => insert_node(
                    conn,
                    &NewNode {
                        uid: node_uid,
                        namespace: namespace.to_string(),
                        node_type: NodeType::Rule,
                        title: truncate_utf8_word_boundary(&row.text, 96),
                        body: row.text.clone(),
                        reversibility: Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::Provisional,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::LocalOnly),
                        model_id: Some(model_id.to_string()),
                        valid_from: now_iso.to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: now_iso.to_string(),
                    },
                )
                .map_err(|e| e.to_string())?,
            };
            let existing_pending: Option<String> = conn
                .query_row(
                    "SELECT mutation_id FROM pending_hitl_mutations
                     WHERE target_namespace = ?1 AND target_uid = ?2
                       AND requested_action = 'PROMOTE_TEACH_RULE' AND status = 'PENDING'
                     ORDER BY created_at ASC LIMIT 1",
                    params![namespace, rec.uid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            let eff_mut_id = if let Some(mid) = existing_pending {
                mid
            } else {
                let reason = format!(
                    "[consolidation:shadow_candidate] Staged Tier-2 shadow candidate {} (hits={}, score={:.2})",
                    row.candidate_id, row.hit_count, row.decision_score
                );
                request_hitl_mutation_for_namespace(
                    conn,
                    &default_mut_id,
                    namespace,
                    &rec.uid,
                    rec.rev_seq,
                    HitlAction::PromoteTeachRule,
                    "cortex_consolidate_shadow",
                    &reason,
                    now_iso,
                )
                .map_err(|e| e.to_string())?;
                staged_ids.push(default_mut_id.clone());
                default_mut_id
            };
            conn.execute(
                "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3, updated_at = ?4
                 WHERE candidate_id = ?1 AND namespace = ?2 AND promoted_mutation_id IS NULL",
                params![row.candidate_id, namespace, eff_mut_id, now_iso],
            )
            .map_err(|e| e.to_string())?;
            if let Some(vec) = decoded {
                staged_reps.push((vec, eff_mut_id));
            }
        }
        Ok(staged_ids)
    })();
    match tx_res {
        Ok(ids) => {
            conn.execute_batch("COMMIT;").map_err(|e| e.to_string())?;
            Ok(ids)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(err)
        }
    }
}

pub fn execute_consolidate_for_workspace(
    workspace: &Path,
    db_path: &Path,
    cortex_home_override: Option<&Path>,
    threshold: f64,
    stage_hitl: bool,
    now_iso: &str,
) -> Result<ConsolidateReport, String> {
    let embedder_mode = crate::neural_embed::resolve_embedder_selection_mode(None)?;
    let namespace = resolve_workspace_namespace(workspace, None);
    let pool = SqlitePool::open_cortex(db_path, 1).map_err(|e| e.to_string())?;
    let conn = pool.acquire().map_err(|e| e.to_string())?;
    let shadow_pruned =
        prune_expired_shadow_candidates(&conn, Some(&namespace), now_iso).map_err(|e| e.to_string())?;
    let active_shadow =
        list_shadow_candidates(&conn, &namespace, Some(now_iso), SHADOW_MAX_ROWS_PER_NAMESPACE)
            .map_err(|e| e.to_string())?;
    let shadow_active = active_shadow.len();
    let unpromoted_shadow: Vec<&ShadowCandidateRow> = active_shadow
        .iter()
        .filter(|r| r.promoted_mutation_id.is_none())
        .collect();

    let nodes = read_active_nodes_from_conn(&conn, &namespace).map_err(|e| e.to_string())?;
    let cortex_home = cortex_home_override
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_cortex_home_dir);
    let mut emb_opts = crate::neural_embed::EmbedderResolveOptions::for_cortex_home(
        cortex_home,
        embedder_mode,
    );
    emb_opts.db_parent_dir = db_path.parent().map(Path::to_path_buf);
    let embedder = crate::neural_embed::resolve_workspace_embedder(&emb_opts)?;
    let mut candidates = analyze_consolidation_candidates_with_embedder(
        &nodes,
        embedder.as_ref(),
        now_iso,
        threshold,
    );
    for row in &unpromoted_shadow {
        candidates.push(ConsolidateCandidate {
            kind: "shadow_candidate".to_string(),
            primary_uid: row.candidate_id.clone(),
            secondary_uid: None,
            similarity: Some((row.decision_score * 10_000.0).round() / 10_000.0),
            reason: format!(
                "Unpromoted shadow candidate (hits={}, score={:.2}, expires={}): {}",
                row.hit_count,
                row.decision_score,
                row.expires_at,
                truncate_utf8_word_boundary(&row.text, 96)
            ),
        });
    }

    let mut staged_ids = Vec::new();
    if stage_hitl {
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
                "shadow_candidate" => continue,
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
                now_iso,
            )
            .map_err(|e| e.to_string())?;
            staged_in_run.insert(dedup_key);
            staged_ids.push(mut_id);
        }
        staged_ids.extend(stage_unpromoted_shadow_candidates(
            &conn,
            &namespace,
            &unpromoted_shadow,
            embedder.model_id(),
            now_iso,
        )?);
    }
    if stage_hitl || shadow_pruned > 0 {
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    }

    Ok(ConsolidateReport {
        ok: true,
        dry_run: !stage_hitl,
        similarity_threshold: threshold,
        scanned_nodes: nodes.len(),
        shadow_pruned,
        shadow_active,
        candidates,
        staged_mutation_ids: staged_ids,
        now_iso: now_iso.to_string(),
    })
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
    if stage_hitl && origin_trace_opt.is_some_and(|v| !v.trim().is_empty()) {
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
    if let Err(e) = crate::neural_embed::resolve_embedder_selection_mode(None) {
        if emit_json {
            println!("{}", json!({ "ok": false, "message": e }));
        } else {
            eprintln!("cortex consolidate error: {e}");
        }
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("cortex consolidate error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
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
    match execute_consolidate_for_workspace(&ws, &db_path, None, threshold, stage_hitl, &now_iso) {
        Ok(rep) => {
            if emit_json {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            } else {
                println!(
                    "cortex consolidate ({}): scanned {} active node(s), shadow_pruned={}, shadow_active={}, {} candidate(s), {} staged HITL item(s)",
                    if rep.dry_run { "dry-run" } else { "staged" },
                    rep.scanned_nodes,
                    rep.shadow_pruned,
                    rep.shadow_active,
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

#[cfg(test)]
mod shadow_consolidate_tests {
    use super::*;
    use cortex_core::db::shadow_ops::{ShadowUpsertInput, upsert_or_corroborate_shadow_candidate};
    use cortex_core::db::{get_hitl_mutation_row, list_pending_hitl_mutations};
    use cortex_core::tensor::l2_normalize_in_place;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn basis_vec(slot: usize) -> Vec<f32> {
        let mut v = vec![0.0f32; 32];
        v[slot % 32] = 1.0;
        v[(slot * 5 + 1) % 32] += 0.25;
        l2_normalize_in_place(&mut v);
        v
    }

    fn perturbed_near_dup(base: &[f32]) -> Vec<f32> {
        let mut v = base.to_vec();
        v[31] += 0.08;
        l2_normalize_in_place(&mut v);
        v
    }

    #[test]
    fn consolidate_prunes_expired_shadow_strictly_scoped_and_stages_provisional_local_only() {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cx-consol-shadow-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let db_path = dir.join("cortex.sqlite");
        let ns = resolve_workspace_namespace(&ws, None);
        let foreign_ns = "ws:foreign-tenant-isolation";

        let v_a = basis_vec(3);
        let v_a_dup = perturbed_near_dup(&v_a);
        let v_b = basis_vec(17);

        {
            let pool = SqlitePool::open_cortex(&db_path, 1).expect("open db");
            let conn = pool.acquire().expect("conn");
            // 1. Seed active unpromoted shadow candidates in verified namespace (2 near-dups + 1 distinct).
            upsert_or_corroborate_shadow_candidate(
                &conn,
                &ShadowUpsertInput {
                    namespace: &ns,
                    dedup_hash: "active-sql-1",
                    text: "Always bind SQLite parameters across auth boundaries.",
                    decision_score: 0.91,
                    embedding_f32: &v_a,
                    session_id: "sess-1",
                    is_subagent: false,
                    origin_trace_id: None,
                    model_id: "multilingual-e5-small-v1-candle-f16",
                    now_iso: "2026-11-25T00:00:00Z",
                },
            )
            .expect("seed active 1");
            // Insert near-dup directly with distinct dedup_hash in same table to verify clustering.
            let q8_dup = cortex_core::db::shadow_ops::encode_embedding_q8(&v_a_dup).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES ('SHAD-CLUSTER-DUP', ?1, 'active-sql-dup', 'Bind SQLite params on auth queries.',
                           0.87, ?2, 'sess-1', 'sess-1', 1, NULL,
                           '2026-11-25T00:05:00Z', '2026-11-25T00:05:00Z', '2026-12-09T00:05:00Z')",
                params![ns, q8_dup],
            )
            .expect("seed cluster dup");
            upsert_or_corroborate_shadow_candidate(
                &conn,
                &ShadowUpsertInput {
                    namespace: &ns,
                    dedup_hash: "active-tls-1",
                    text: "Enforce TLS 1.3 on all external payment webhook clients.",
                    decision_score: 0.89,
                    embedding_f32: &v_b,
                    session_id: "sess-2",
                    is_subagent: false,
                    origin_trace_id: None,
                    model_id: "multilingual-e5-small-v1-candle-f16",
                    now_iso: "2026-11-26T00:00:00Z",
                },
            )
            .expect("seed active 2");
            // 2. Expired shadow row in verified namespace (> 14-day TTL relative to 2026-11-27),
            //    inserted after active rows so upsert's own TTL pruning doesn't clear it before consolidate.
            let q8_exp = cortex_core::db::shadow_ops::encode_embedding_q8(&basis_vec(9)).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES ('SHAD-EXPIRED-LOCAL', ?1, 'expired-ns-row', 'Old expired rule candidate beyond 14-day TTL.',
                           0.78, ?2, 'sess-old', 'sess-old', 1, NULL,
                           '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
                params![ns, q8_exp],
            )
            .expect("seed expired local shadow");
            // 3. Expired + active shadow rows in FOREIGN namespace (must NEVER be pruned or staged).
            upsert_or_corroborate_shadow_candidate(
                &conn,
                &ShadowUpsertInput {
                    namespace: foreign_ns,
                    dedup_hash: "active-foreign-row",
                    text: "Foreign active shadow row must never leak.",
                    decision_score: 0.94,
                    embedding_f32: &basis_vec(12),
                    session_id: "sess-f2",
                    is_subagent: false,
                    origin_trace_id: None,
                    model_id: "multilingual-e5-small-v1-candle-f16",
                    now_iso: "2026-11-25T00:00:00Z",
                },
            )
            .expect("seed active foreign shadow");
            let q8_fexp = cortex_core::db::shadow_ops::encode_embedding_q8(&basis_vec(11)).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES ('SHAD-EXPIRED-FOREIGN', ?1, 'expired-foreign-row', 'Foreign expired shadow row must stay untouched.',
                           0.81, ?2, 'sess-f1', 'sess-f1', 1, NULL,
                           '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
                params![foreign_ns, q8_fexp],
            )
            .expect("seed expired foreign shadow");
        }

        // Phase A: Dry-run prunes expired shadow in `ns` only, reports counts in struct & JSON, 0 HITL writes.
        let test_cortex_home = dir.join("cortex_home");
        fs::create_dir_all(&test_cortex_home).unwrap();
        let dry_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            "2026-11-27T12:00:00Z",
        )
        .expect("dry-run consolidate");
        assert!(dry_rep.dry_run);
        assert_eq!(dry_rep.shadow_pruned, 1, "must prune exactly 1 expired local shadow row");
        assert_eq!(dry_rep.shadow_active, 3, "must report 3 active local shadow rows");
        assert!(dry_rep.staged_mutation_ids.is_empty());
        assert_eq!(
            dry_rep.candidates.iter().filter(|c| c.kind == "shadow_candidate").count(),
            3
        );
        let dry_json = serde_json::to_value(&dry_rep).expect("serialize report");
        assert_eq!(dry_json["shadow_pruned"], 1);
        assert_eq!(dry_json["shadow_active"], 3);

        // Foreign namespace's expired & active rows must remain untouched!
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert_eq!(list_shadow_candidates(&conn, foreign_ns, None, 10).unwrap().len(), 2);
            assert!(list_pending_hitl_mutations(&conn, 20).unwrap().is_empty());
        }

        // Phase B: Subagent `--stage` fails closed with EXIT 78 (`AC-06.1`).
        let sub_code = run_consolidate_cli_with_origin(
            Some(ws.clone()),
            Some(db_path.clone()),
            Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
            true,
            Some("subagent-trace-ac061"),
            true,
        );
        assert_eq!(sub_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        // Phase C: Human `--stage` promotes the 2 distinct clusters -> 2 PROVISIONAL+local_only nodes
        //          + 2 PENDING HITL mutations, stamps `promoted_mutation_id` on all 3 rows, 0 outbox writes!
        let stage_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            true,
            "2026-11-27T12:01:00Z",
        )
        .expect("stage consolidate");
        assert!(!stage_rep.dry_run);
        assert_eq!(stage_rep.shadow_pruned, 0);
        assert_eq!(stage_rep.shadow_active, 3);
        assert_eq!(
            stage_rep.staged_mutation_ids.len(),
            2,
            "near-duplicate shadow candidates must cluster into 1 HITL item: {:?}",
            stage_rep.staged_mutation_ids
        );

        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let pending = list_pending_hitl_mutations(&conn, 20).unwrap();
            assert_eq!(pending.len(), 2);
            for mid in &stage_rep.staged_mutation_ids {
                let m = get_hitl_mutation_row(&conn, mid).unwrap().expect("hitl row");
                assert_eq!(m.target_namespace, ns);
                assert_eq!(m.status, "PENDING");
                assert_eq!(m.requested_action, "PROMOTE_TEACH_RULE");
                let node = get_node_by_namespace_and_uid(&conn, &ns, &m.target_uid)
                    .unwrap()
                    .expect("staged provisional node");
                assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
                assert_eq!(node.sensitivity, Sensitivity::LocalOnly);
                assert_eq!(node.origin_trace_id, None);
            }
            let shadow_after = list_shadow_candidates(&conn, &ns, None, 10).unwrap();
            assert_eq!(shadow_after.len(), 3);
            assert!(
                shadow_after.iter().all(|r| r.promoted_mutation_id.is_some()),
                "all 3 clustered/staged shadow rows must have promoted_mutation_id stamped: {shadow_after:?}"
            );
            let foreign_after = list_shadow_candidates(&conn, foreign_ns, None, 10).unwrap();
            assert!(
                foreign_after.iter().all(|r| r.promoted_mutation_id.is_none()),
                "foreign namespace shadow rows must never be staged"
            );
            let outbox_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0))
                .unwrap();
            assert_eq!(outbox_count, 0, "ADR-0009: consolidate --stage must write ZERO outbox_queue rows");
        }

        // Phase D: Repeat `--stage` is strictly idempotent (0 new mutations).
        let repeat_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            true,
            "2026-11-27T12:02:00Z",
        )
        .expect("repeat stage consolidate");
        assert!(repeat_rep.staged_mutation_ids.is_empty());
        assert_eq!(
            repeat_rep.candidates.iter().filter(|c| c.kind == "shadow_candidate").count(),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
