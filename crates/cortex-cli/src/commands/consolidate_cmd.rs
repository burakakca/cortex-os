//! `cortex consolidate` (`F10`, `ADR-0009` §2): Memory Consolidation Analyzer, Shadow Buffer TTL
//! Pruner & HITL Review Stager.
//!
//! - Dry-run by default (`!stage_hitl && stage_shadow_ids.is_empty()`):
//!   strictly read-only (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`, zero `BEGIN IMMEDIATE`,
//!   zero DB/WAL/key writes), reuses MAC-verified `snapshot.bin` embeddings by `(rowid_id, wal_seq)`
//!   when `model_id` matches, reports `shadow_pruned: 0` + `shadow_expired` + `shadow_active`, and
//!   renders grouped human output (KB Hygiene Findings first, Shadow Buffer table second).
//! - Mutating modes (`--stage`, `--stage-shadow`, `--dismiss-shadow`) prune expired Tier-2
//!   `shadow_rule_candidates` (> 14-day TTL) scoped strictly to verified workspace `namespace`
//!   (`AX-002`).
//! - `--show-shadow <CANDIDATE_ID>`, `--dismiss-shadow <CANDIDATE_ID>...`, and shadow-only
//!   `--all-shadow` run under `SqliteOnlyZeroModel` (zero model load, zero pairwise scan);
//!   `--stage-shadow` without `--stage` also skips pairwise Tier-1 node scans.
//! - Every `cortex consolidate` CLI invocation fails closed (`EXIT 78`) in subagent sessions
//!   (`CORTEX_ORIGIN_TRACE_ID`) and validates the full `--db` symlink chain + WAL/SHM sidecars.
//! - Detects semantic duplicate pairs (`cosine >= sim_threshold`, default `0.85`), expired
//!   `review_horizon_days`, stale `PROVISIONAL` nodes (`> 30` days), and unpromoted shadow candidates.
//! - `--stage` queues `PENDING` review items in `pending_hitl_mutations` for duplicate,
//!   expired-horizon, and stale-provisional candidates only (stages `0` shadow candidates).
//! - `--stage-shadow <CANDIDATE_ID>...` explicitly stages up to `16` selected active unpromoted
//!   shadow candidates per run via [`cortex_core::db::shadow_ops::stage_shadow_promotion`]
//!   (`PROVISIONAL` + `local_only` nodes, zero `outbox_queue` writes, zero cosine clustering,
//!   never auto-promotes `HUMAN_VERIFIED`).

#![forbid(unsafe_code)]

use super::common::{
    compute_workspace_namespace_readonly, resolve_cortex_home_dir, resolve_workspace_namespace,
};
pub use super::consolidate_display::{
    DEFAULT_SHADOW_PREVIEW_LIMIT, run_consolidate_cli_args, run_consolidate_cli_impl,
    run_consolidate_cli_with_origin,
};
use super::consolidate_shadow::{
    StageShadowTxCtx, fetch_stageable_shadow_candidate_in_tx,
    precompute_stage_shadow_semantic_rejections_out_of_lock, stage_selected_shadow_candidates_in_tx,
};
pub use super::consolidate_shadow::{
    DismissShadowReport, MAX_STAGE_SHADOW_IDS, SHADOW_CORROBORATION_ACTOR,
    SHADOW_REVIEW_OUTCOMES_MIN_RESOLVED, SHADOW_REVIEW_OUTCOMES_WINDOW_DAYS, ShadowCandidateView,
    ShadowReviewOutcomes, execute_dismiss_shadow_for_workspace, query_shadow_review_outcomes_30d,
    validate_dismiss_shadow_ids, validate_stage_shadow_ids,
};
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::db::adr_epistemic_ops::list_adr_epistemic_meta_for_namespace;
use cortex_core::db::shadow_ops::{
    ShadowCandidateRow, canonicalize_shadow_utc_iso, compute_shadow_corroboration_map,
    count_active_shadow_candidates, count_expired_shadow_candidates,
    list_unpromoted_shadow_candidates, prune_expired_shadow_candidates,
};
use cortex_core::db::{
    SqlitePool, get_node_by_namespace_and_uid, has_pending_hitl_mutation_for_namespace,
    request_hitl_mutation_for_namespace,
};
use cortex_core::is_unverified_shadow_session_id;
use cortex_core::rcu::{
    extract_verified_embeddings_for_namespace, load_verified_snapshot_readonly,
};
use cortex_core::retrieval::{
    effective_review_anchor_iso, is_review_horizon_due_with_last_reviewed,
};
use cortex_core::schema_v5::SHADOW_MAX_ROWS_PER_NAMESPACE;
use cortex_core::util::truncate_utf8_word_boundary;
pub use cortex_core::util::parse_iso_epoch_days;
use cortex_core::{
    DeterministicEmbedder, Embedder, EpistemicStatus, HitlAction, NodeRecord, NodeType,
    Reversibility, Sensitivity, StageStatus,
};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const DEFAULT_CONSOLIDATE_SIM_THRESHOLD: f64 = 0.85;
pub const STALE_PROVISIONAL_DAYS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsolidateCandidate {
    pub kind: String,
    pub primary_uid: String,
    pub secondary_uid: Option<String>,
    pub similarity: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_hits: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shadow_verified: Option<bool>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConsolidateReport {
    pub ok: bool,
    pub dry_run: bool,
    pub similarity_threshold: f64,
    pub scanned_nodes: usize,
    #[serde(default)]
    pub pairwise_truncated: bool,
    pub shadow_pruned: usize,
    #[serde(default)]
    pub shadow_expired: usize,
    pub shadow_active: usize,
    #[serde(default)]
    pub shadow_review_outcomes: ShadowReviewOutcomes,
    pub candidates: Vec<ConsolidateCandidate>,
    pub staged_mutation_ids: Vec<String>,
    pub now_iso: String,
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
    analyze_consolidation_candidates_with_embedder_and_reviews(
        nodes,
        &std::collections::HashMap::new(),
        embedder,
        now_iso,
        sim_threshold,
    )
}

/// Analyze `nodes` using an explicit [`Embedder`] and per-UID `last_reviewed_at` map from
/// `adr_epistemic_meta`, honoring `max(valid_from, last_reviewed_at)` with unified `>=` horizon
/// semantics (`ADR-20261222-9807F7`).
pub fn analyze_consolidation_candidates_with_embedder_and_reviews(
    nodes: &[NodeRecord],
    last_reviewed_by_uid: &std::collections::HashMap<String, String>,
    embedder: &dyn Embedder,
    now_iso: &str,
    sim_threshold: f64,
) -> Vec<ConsolidateCandidate> {
    let empty_links = HashSet::new();
    let empty_excludes = std::collections::HashMap::new();
    analyze_consolidation_candidates_with_context(
        nodes,
        last_reviewed_by_uid,
        &empty_links,
        &empty_excludes,
        embedder,
        now_iso,
        sim_threshold,
    )
    .0
}

pub(crate) fn analyze_consolidation_candidates_with_context(
    nodes: &[NodeRecord],
    last_reviewed_by_uid: &std::collections::HashMap<String, String>,
    active_link_skip_set: &HashSet<(String, String)>,
    exclude_globs_by_uid: &std::collections::HashMap<String, Vec<String>>,
    embedder: &dyn Embedder,
    now_iso: &str,
    sim_threshold: f64,
) -> (Vec<ConsolidateCandidate>, bool) {
    analyze_consolidation_candidates_with_context_and_cache(
        nodes,
        last_reviewed_by_uid,
        active_link_skip_set,
        exclude_globs_by_uid,
        embedder,
        now_iso,
        sim_threshold,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn analyze_consolidation_candidates_with_context_and_cache(
    nodes: &[NodeRecord],
    last_reviewed_by_uid: &std::collections::HashMap<String, String>,
    active_link_skip_set: &HashSet<(String, String)>,
    exclude_globs_by_uid: &std::collections::HashMap<String, Vec<String>>,
    embedder: &dyn Embedder,
    now_iso: &str,
    sim_threshold: f64,
    cached_embeddings: Option<&HashMap<(i64, u64), Vec<f32>>>,
) -> (Vec<ConsolidateCandidate>, bool) {
    let (mut out, pairwise_truncated) =
        super::consolidate_conflicts::analyze_pairwise_conflicts_and_duplicates_with_cache(
            nodes,
            embedder,
            sim_threshold,
            active_link_skip_set,
            exclude_globs_by_uid,
            cached_embeddings,
        );
    let now_days_opt = parse_iso_epoch_days(now_iso);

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
                let base_iso = if parse_iso_epoch_days(&n.valid_from).is_some() {
                    n.valid_from.as_str()
                } else {
                    n.created_at.as_str()
                };
                let lr = last_reviewed_by_uid.get(&n.uid).map(String::as_str);
                if is_review_horizon_due_with_last_reviewed(base_iso, lr, horizon, Some(now_iso)) {
                    let (anchor_iso, _) = effective_review_anchor_iso(base_iso, lr, Some(now_iso));
                    let anchor_days = parse_iso_epoch_days(anchor_iso).unwrap_or(vf_days);
                    let age = now_days - anchor_days;
                    out.push(ConsolidateCandidate {
                        kind: "expired_review_horizon".to_string(),
                        primary_uid: n.uid.clone(),
                        secondary_uid: None,
                        similarity: None,
                        shadow_hits: None,
                        shadow_verified: None,
                        reason: format!(
                            "Active node `{}` age ({age}d) reached or exceeded review_horizon_days ({horizon}d)",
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
                    shadow_hits: None,
                    shadow_verified: None,
                    reason: format!(
                        "PROVISIONAL node `{}` is stale ({age}d > {STALE_PROVISIONAL_DAYS}d)",
                        n.uid
                    ),
                });
            }
        }
    }

    (out, pairwise_truncated)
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

struct ConsolidateTxOutput {
    shadow_pruned: usize,
    shadow_active: usize,
    unpromoted_shadow: Vec<ShadowCandidateRow>,
    staged_ids: Vec<String>,
    shadow_review_outcomes: ShadowReviewOutcomes,
}

pub fn execute_consolidate_for_workspace(
    workspace: &Path,
    db_path: &Path,
    cortex_home_override: Option<&Path>,
    threshold: f64,
    stage_hitl: bool,
    stage_shadow_ids: &[String],
    now_iso: &str,
) -> Result<ConsolidateReport, String> {
    if !threshold.is_finite() || !(0.0..=1.0).contains(&threshold) {
        return Err(format!(
            "invalid similarity_threshold `{threshold}` (expected 0.0..=1.0)"
        ));
    }
    let requested_shadow_ids = validate_stage_shadow_ids(stage_shadow_ids)?;
    let _ = canonicalize_shadow_utc_iso(now_iso).map_err(|e| e.to_string())?;

    // Resolve embedder before opening any write transaction so slow model loading or errors
    // never hold a SQLite write lock or partially mutate state.
    let embedder_mode = crate::neural_embed::resolve_embedder_selection_mode(None)?;
    let cortex_home = cortex_home_override
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_cortex_home_dir);
    let mut emb_opts = crate::neural_embed::EmbedderResolveOptions::for_cortex_home(
        cortex_home,
        embedder_mode,
    );
    emb_opts.db_parent_dir = db_path.parent().map(Path::to_path_buf);
    let embedder = crate::neural_embed::resolve_workspace_embedder(&emb_opts)?;
    execute_consolidate_for_workspace_with_embedder(
        workspace,
        db_path,
        embedder.as_ref(),
        threshold,
        stage_hitl,
        &requested_shadow_ids,
        now_iso,
    )
}

fn load_cached_snapshot_embeddings_readonly(
    db_path: &Path,
    namespace: &str,
    expected_model_id: &str,
) -> HashMap<(i64, u64), Vec<f32>> {
    let Some(parent) = db_path.parent() else {
        return HashMap::new();
    };
    let snap_path = parent.join("snapshot.bin");
    let key_path = parent.join("snapshot.key");
    match load_verified_snapshot_readonly(&snap_path, &key_path, expected_model_id) {
        Ok(Some(snap)) => extract_verified_embeddings_for_namespace(&snap, namespace),
        Ok(None) | Err(_) => HashMap::new(),
    }
}

fn load_and_analyze_tier1_nodes(
    conn: &Connection,
    db_path: &Path,
    namespace: &str,
    embedder: &dyn Embedder,
    canon_now: &str,
    threshold: f64,
) -> Result<(usize, Vec<ConsolidateCandidate>, bool), String> {
    let nodes = read_active_nodes_from_conn(conn, namespace).map_err(|e| e.to_string())?;
    let ep_metas = list_adr_epistemic_meta_for_namespace(conn, namespace).unwrap_or_default();
    let mut last_reviewed_by_uid: HashMap<String, String> = HashMap::new();
    let mut exclude_globs_by_uid: HashMap<String, Vec<String>> = HashMap::new();
    for m in ep_metas {
        if let Some(lr) = m.last_reviewed_at {
            last_reviewed_by_uid.insert(m.uid.clone(), lr);
        }
        if !m.exclude_path_globs.is_empty() {
            exclude_globs_by_uid.insert(m.uid, m.exclude_path_globs);
        }
    }
    let mut active_link_skip_set: HashSet<(String, String)> = HashSet::new();
    for am in cortex_core::db::adr_epistemic_ops::list_active_adr_amendments_for_namespace(
        conn, namespace,
    )
    .unwrap_or_default()
    {
        active_link_skip_set.insert(super::consolidate_conflicts::canonical_skip_pair_key(
            &am.src_uid,
            &am.dst_uid,
        ));
    }
    for (s, d) in
        cortex_core::conflicts_ops::list_active_supersedes_and_conflict_pairs_for_namespace(
            conn, namespace,
        )
        .unwrap_or_default()
    {
        active_link_skip_set.insert(super::consolidate_conflicts::canonical_skip_pair_key(&s, &d));
    }
    let cached_embeddings =
        load_cached_snapshot_embeddings_readonly(db_path, namespace, embedder.model_id());
    let (candidates, pairwise_truncated) = analyze_consolidation_candidates_with_context_and_cache(
        &nodes,
        &last_reviewed_by_uid,
        &active_link_skip_set,
        &exclude_globs_by_uid,
        embedder,
        canon_now,
        threshold,
        (!cached_embeddings.is_empty()).then_some(&cached_embeddings),
    );
    Ok((nodes.len(), candidates, pairwise_truncated))
}

fn append_unpromoted_shadow_candidates(
    candidates: &mut Vec<ConsolidateCandidate>,
    unpromoted_shadow: &[ShadowCandidateRow],
) {
    let corrob_map = compute_shadow_corroboration_map(unpromoted_shadow);
    let mut ranked: Vec<(&ShadowCandidateRow, bool, i64, usize)> = unpromoted_shadow
        .iter()
        .map(|row| {
            let verified = !is_unverified_shadow_session_id(&row.first_session_id);
            let summary = corrob_map.get(&row.candidate_id);
            let effective_hits = summary.map_or(row.hit_count, |s| s.effective_hits);
            let variant_count = summary.map_or(0, |s| s.variant_siblings.len());
            (row, verified, effective_hits, variant_count)
        })
        .collect();
    ranked.sort_by(|a, b| {
        let a_corrob = a.1 && a.2 >= 2;
        let b_corrob = b.1 && b.2 >= 2;
        b_corrob
            .cmp(&a_corrob)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.0.decision_score.total_cmp(&a.0.decision_score))
            .then_with(|| b.0.updated_at.cmp(&a.0.updated_at))
            .then_with(|| a.0.candidate_id.cmp(&b.0.candidate_id))
    });
    for (row, verified, effective_hits, variant_count) in ranked {
        let source_label = if verified { "verified" } else { "unverified" };
        let variant_part = if variant_count > 0 {
            format!(", variants={variant_count}")
        } else {
            String::new()
        };
        candidates.push(ConsolidateCandidate {
            kind: "shadow_candidate".to_string(),
            primary_uid: row.candidate_id.clone(),
            secondary_uid: None,
            similarity: Some((row.decision_score * 10_000.0).round() / 10_000.0),
            shadow_hits: Some(effective_hits),
            shadow_verified: Some(verified),
            reason: format!(
                "Unpromoted shadow candidate (hits={effective_hits}{variant_part}, source={source_label}, score={:.2}, expires={}): {}",
                row.decision_score,
                row.expires_at,
                truncate_utf8_word_boundary(&row.text, 96)
            ),
        });
    }
}

/// Open `cortex.sqlite` strictly read-only without creating `-shm` sidecars on cold WAL DBs
/// (`?mode=ro&immutable=1` when `-wal`/`-shm` are absent; `SQLITE_OPEN_READ_ONLY` + `query_only`
/// when live WAL/SHM sidecars are present).
pub(super) fn open_consolidate_readonly_conn(db_path: &Path) -> Result<Connection, String> {
    use cortex_core::adr_health::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
    match open_sqlite_readonly_wal_safe(db_path, crate::ipc::current_euid(), true) {
        OpenRoOutcome::Opened(conn) => Ok(conn),
        OpenRoOutcome::Absent => Err(format!("cortex.sqlite not found at `{}`", db_path.display())),
        OpenRoOutcome::Tamper(msg) => Err(msg),
        OpenRoOutcome::SandboxRestricted(msg) | OpenRoOutcome::Unreadable(msg) => Err(msg),
    }
}

/// Strictly read-only, zero-model (`SqliteOnlyZeroModel`) shadow buffer listing for
/// `cortex consolidate --all-shadow` (without `--stage`, `--stage-shadow`, or `--threshold`).
pub(crate) fn execute_list_all_shadow_readonly(
    workspace: &Path,
    db_path: &Path,
    raw_now: &str,
) -> Result<ConsolidateReport, String> {
    let canon_now = canonicalize_shadow_utc_iso(raw_now).map_err(|e| e.to_string())?;
    let namespace = compute_workspace_namespace_readonly(workspace);
    let conn = open_consolidate_readonly_conn(db_path)?;
    let shadow_expired =
        count_expired_shadow_candidates(&conn, &namespace, &canon_now).map_err(|e| e.to_string())?;
    let shadow_active =
        count_active_shadow_candidates(&conn, &namespace, &canon_now).map_err(|e| e.to_string())?;
    let unpromoted_shadow = list_unpromoted_shadow_candidates(
        &conn,
        &namespace,
        &canon_now,
        SHADOW_MAX_ROWS_PER_NAMESPACE,
    )
    .map_err(|e| e.to_string())?;
    let shadow_review_outcomes = query_shadow_review_outcomes_30d(&conn, &namespace, &canon_now)?;
    let mut candidates = Vec::with_capacity(unpromoted_shadow.len());
    append_unpromoted_shadow_candidates(&mut candidates, &unpromoted_shadow);
    Ok(ConsolidateReport {
        ok: true,
        dry_run: true,
        similarity_threshold: DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
        scanned_nodes: 0,
        pairwise_truncated: false,
        shadow_pruned: 0,
        shadow_expired,
        shadow_active,
        shadow_review_outcomes,
        candidates,
        staged_mutation_ids: Vec::new(),
        now_iso: canon_now,
    })
}

fn execute_consolidate_dry_run_readonly(
    workspace: &Path,
    db_path: &Path,
    embedder: &dyn Embedder,
    threshold: f64,
    canon_now: String,
) -> Result<ConsolidateReport, String> {
    let namespace = compute_workspace_namespace_readonly(workspace);
    let conn = open_consolidate_readonly_conn(db_path)?;

    let (scanned_nodes, mut candidates, pairwise_truncated) =
        load_and_analyze_tier1_nodes(&conn, db_path, &namespace, embedder, &canon_now, threshold)?;
    let shadow_expired =
        count_expired_shadow_candidates(&conn, &namespace, &canon_now).map_err(|e| e.to_string())?;
    let shadow_active =
        count_active_shadow_candidates(&conn, &namespace, &canon_now).map_err(|e| e.to_string())?;
    let unpromoted_shadow = list_unpromoted_shadow_candidates(
        &conn,
        &namespace,
        &canon_now,
        SHADOW_MAX_ROWS_PER_NAMESPACE,
    )
    .map_err(|e| e.to_string())?;
    let shadow_review_outcomes = query_shadow_review_outcomes_30d(&conn, &namespace, &canon_now)?;
    append_unpromoted_shadow_candidates(&mut candidates, &unpromoted_shadow);

    Ok(ConsolidateReport {
        ok: true,
        dry_run: true,
        similarity_threshold: threshold,
        scanned_nodes,
        pairwise_truncated,
        shadow_pruned: 0,
        shadow_expired,
        shadow_active,
        shadow_review_outcomes,
        candidates,
        staged_mutation_ids: Vec::new(),
        now_iso: canon_now,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_consolidate_for_workspace_with_embedder(
    workspace: &Path,
    db_path: &Path,
    embedder: &dyn Embedder,
    threshold: f64,
    stage_hitl: bool,
    requested_shadow_ids: &[String],
    raw_now: &str,
) -> Result<ConsolidateReport, String> {
    let requested_shadow_ids = validate_stage_shadow_ids(requested_shadow_ids)?;
    let canon_now = canonicalize_shadow_utc_iso(raw_now).map_err(|e| e.to_string())?;
    if !stage_hitl && requested_shadow_ids.is_empty() {
        return execute_consolidate_dry_run_readonly(
            workspace, db_path, embedder, threshold, canon_now,
        );
    }

    let namespace = resolve_workspace_namespace(workspace, None);
    super::common::guard_default_db_migration_while_daemon_active(db_path)?;
    let pool = SqlitePool::open_cortex(db_path, 1).map_err(|e| e.to_string())?;
    let conn = pool.acquire().map_err(|e| e.to_string())?;

    // Compute CPU-bound pairwise duplicate analysis strictly outside `BEGIN IMMEDIATE` when
    // `--stage` is requested; shadow-only `--stage-shadow` skips Tier-1 pairwise node scans.
    let (scanned_nodes, mut candidates, pairwise_truncated) = if stage_hitl {
        load_and_analyze_tier1_nodes(&conn, db_path, &namespace, embedder, &canon_now, threshold)?
    } else {
        (0, Vec::new(), false)
    };
    let mut tx_output: Option<ConsolidateTxOutput> = None;
    for _attempt in 0..2 {
        let precomputed = precompute_stage_shadow_semantic_rejections_out_of_lock(
            &conn,
            &namespace,
            &requested_shadow_ids,
            &canon_now,
            embedder,
        )?;

        conn.execute_batch("BEGIN IMMEDIATE;")
            .map_err(|e| format!("failed starting consolidate tx: {e}"))?;
        let tx_res: Result<Option<ConsolidateTxOutput>, String> = (|| {
            // Re-select and validate every requested `--stage-shadow` candidate inside the write
            // transaction before pruning or mutating so invalid, expired, promoted, or foreign
            // IDs fail atomically without partial commits.
            let mut selected_shadow_rows: Vec<ShadowCandidateRow> =
                Vec::with_capacity(requested_shadow_ids.len());
            for cand_id in &requested_shadow_ids {
                selected_shadow_rows.push(fetch_stageable_shadow_candidate_in_tx(
                    &conn,
                    &namespace,
                    cand_id,
                    &canon_now,
                )?);
            }
            if embedder.is_neural_e5()
                && selected_shadow_rows.iter().any(|r| {
                    precomputed
                        .scanned_texts
                        .get(&r.candidate_id)
                        .map(String::as_str)
                        != Some(r.text.as_str())
                })
            {
                return Ok(None);
            }

        let shadow_pruned = prune_expired_shadow_candidates(&conn, Some(&namespace), &canon_now)
            .map_err(|e| e.to_string())?;
        let shadow_active = count_active_shadow_candidates(&conn, &namespace, &canon_now)
            .map_err(|e| e.to_string())?;
        let mut unpromoted_shadow = list_unpromoted_shadow_candidates(
            &conn,
            &namespace,
            &canon_now,
            SHADOW_MAX_ROWS_PER_NAMESPACE,
        )
        .map_err(|e| e.to_string())?;

        let mut staged_ids = Vec::new();
        if stage_hitl {
            let mut staged_in_run: HashSet<(String, String)> = HashSet::new();
            for cand in &candidates {
                let (target_uid, action, require_provisional, pair_primary_uid) =
                    match cand.kind.as_str() {
                        "duplicate_pair" => (
                            cand.secondary_uid.as_deref().unwrap_or(&cand.primary_uid),
                            HitlAction::Deprecate,
                            false,
                            cand.secondary_uid
                                .as_deref()
                                .map(|_| cand.primary_uid.as_str()),
                        ),
                        "expired_review_horizon" => {
                            (cand.primary_uid.as_str(), HitlAction::Deprecate, false, None)
                        }
                        "stale_provisional" => {
                            (cand.primary_uid.as_str(), HitlAction::Archive, true, None)
                        }
                        _ => continue,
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
                let primary_node_opt = if let Some(primary_uid) = pair_primary_uid {
                    let p = get_node_by_namespace_and_uid(&conn, &namespace, primary_uid)
                        .map_err(|e| e.to_string())?
                        .filter(|n| {
                            n.stage_status == StageStatus::Active
                                && matches!(
                                    n.epistemic_status,
                                    EpistemicStatus::HumanVerified
                                        | EpistemicStatus::Constitutional
                                )
                        });
                    if p.is_none() {
                        continue;
                    }
                    p
                } else {
                    None
                };
                let Some(live_node) =
                    get_node_by_namespace_and_uid(&conn, &namespace, target_uid)
                        .map_err(|e| e.to_string())?
                        .filter(|n| {
                            n.stage_status == StageStatus::Active
                                && if require_provisional {
                                    n.epistemic_status == EpistemicStatus::Provisional
                                } else {
                                    n.epistemic_status == EpistemicStatus::HumanVerified
                                }
                        })
                else {
                    continue;
                };
                // H12 guard: never stage `duplicate_pair` DEPRECATE on a Public/Shareable target
                // when `primary_uid` is `LocalOnly` (prevents leaking `local_only` UID via reason).
                if cand.kind == "duplicate_pair"
                    && let Some(ref primary_node) = primary_node_opt
                    && primary_node.sensitivity == cortex_core::Sensitivity::LocalOnly
                    && live_node.sensitivity != cortex_core::Sensitivity::LocalOnly
                {
                    continue;
                }
                let nonce = generate_csprng_nonce_128()
                    .unwrap_or_else(|_| format!("{:032x}", staged_ids.len() + 1));
                let mut_id = format!("MUT-CONSOL-{}", &nonce[..12]);
                let reason = format!("[consolidation:{}] {}", cand.kind, cand.reason);
                request_hitl_mutation_for_namespace(
                    &conn,
                    &mut_id,
                    &namespace,
                    target_uid,
                    live_node.rev_seq,
                    action,
                    "cortex_consolidate",
                    &reason,
                    &canon_now,
                )
                .map_err(|e| e.to_string())?;
                staged_in_run.insert(dedup_key);
                staged_ids.push(mut_id);
            }
        }
        if !selected_shadow_rows.is_empty() {
            let ctx = StageShadowTxCtx {
                namespace: &namespace, selected: &selected_shadow_rows,
                unpromoted_snapshot: &unpromoted_shadow,
                precomputed_semantic_rejections: &precomputed.semantic_rejections,
                model_id: embedder.model_id(), now_iso: raw_now, canon_now: &canon_now,
            };
            staged_ids.extend(stage_selected_shadow_candidates_in_tx(&conn, &ctx)?);
            let staged_cids: HashSet<&str> =
                selected_shadow_rows.iter().map(|r| r.candidate_id.as_str()).collect();
            unpromoted_shadow.retain(|r| !staged_cids.contains(r.candidate_id.as_str()));
        }

        let shadow_review_outcomes =
            query_shadow_review_outcomes_30d(&conn, &namespace, &canon_now)?;

        Ok(Some(ConsolidateTxOutput {
            shadow_pruned,
            shadow_active,
            unpromoted_shadow,
            staged_ids,
            shadow_review_outcomes,
        }))
        })();

        match tx_res {
            Ok(Some(res)) => {
                if let Err(err) = conn.execute_batch("COMMIT;") {
                    let _ = conn.execute_batch("ROLLBACK;");
                    return Err(format!("failed committing consolidate tx: {err}"));
                }
                tx_output = Some(res);
                break;
            }
            Ok(None) => {
                let _ = conn.execute_batch("ROLLBACK;");
            }
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(err);
            }
        }
    }

    let ConsolidateTxOutput {
        shadow_pruned,
        shadow_active,
        unpromoted_shadow,
        staged_ids,
        shadow_review_outcomes,
    } = tx_output.ok_or_else(|| {
        "concurrent --stage-shadow candidate change detected before commit; retry command"
            .to_string()
    })?;

    append_unpromoted_shadow_candidates(&mut candidates, &unpromoted_shadow);

    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");

    Ok(ConsolidateReport {
        ok: true,
        dry_run: false,
        similarity_threshold: threshold,
        scanned_nodes,
        pairwise_truncated,
        shadow_pruned,
        shadow_expired: 0,
        shadow_active,
        shadow_review_outcomes,
        candidates,
        staged_mutation_ids: staged_ids,
        now_iso: canon_now,
    })
}

#[cfg(test)]
mod shadow_consolidate_tests {
    use super::super::consolidate_display::{
        ConsolidateCliContext, format_consolidate_human_report, format_dismiss_shadow_report,
        format_shadow_candidate_detail, run_consolidate_cli_args_with_context,
        run_consolidate_cli_with_context,
    };
    use super::super::consolidate_shadow::fetch_shadow_candidate_for_show;
    use super::*;
    use crate::cli::ConsolidateArgs;
    use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
    use std::fs;
    use std::path::PathBuf;
    use std::process::ExitCode;
    use cortex_core::db::nodes::deprecate_node_in_namespace;
    use cortex_core::db::shadow_ops::{
        MAX_SHADOW_GENERATIONS, SHADOW_CONSOLIDATE_LEGACY_DOMAIN, SHADOW_PROMOTE_DOMAIN,
        ShadowPromotionRequest, ShadowPromotionResult, ShadowUpsertInput, encode_embedding_q8,
        get_shadow_candidate_by_namespace_and_id, list_shadow_candidates, stage_shadow_promotion,
        upsert_or_corroborate_shadow_candidate,
    };
    use cortex_core::db::{
        approve_hitl_mutation, get_hitl_mutation_row, insert_node, insert_node_attested,
        list_pending_hitl_mutations, promote_provisional_teach_rule_in_namespace,
        reject_hitl_mutation,
    };
    use cortex_core::tensor::l2_normalize_in_place;
    use cortex_core::{ApprovalAttestation, NewNode};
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

    fn deterministic_hex(domain: &str, namespace: &str, dedup_hash: &str) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(domain.as_bytes());
        hasher.update(b"\0");
        hasher.update(namespace.as_bytes());
        hasher.update(b"\0");
        hasher.update(dedup_hash.as_bytes());
        hasher.finalize().to_hex().to_string()
    }

    fn setup_workspace(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf, String) {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cx-consol-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        let cortex_home = dir.join("cortex_home");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&cortex_home).unwrap();
        let db_path = dir.join("cortex.sqlite");
        let ns = resolve_workspace_namespace(&ws, None);
        (dir, ws, cortex_home, db_path, ns)
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn consolidate_prunes_expired_shadow_keeps_stage_zero_shadow_and_stages_explicit_ids_only() {
        let (dir, ws, test_cortex_home, db_path, ns) = setup_workspace("shadow-explicit");
        let foreign_ns = "ws:foreign-tenant-isolation";

        let v_a = basis_vec(3);
        let v_a_dup = perturbed_near_dup(&v_a);
        let v_b = basis_vec(17);

        let (sql_id, tls_id) = {
            let pool = SqlitePool::open_cortex(&db_path, 1).expect("open db");
            let conn = pool.acquire().expect("conn");
            // Seed a stale PROVISIONAL node so `--stage` has non-shadow work to stage.
            insert_node(
                &conn,
                &NewNode {
                    uid: "PROV-STALE-01".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "Stale provisional note".to_string(),
                    body: "Pending provisional rule older than thirty days.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
            )
            .expect("seed stale provisional");

            // Seed 3 active unpromoted shadow candidates (2 near-dups + 1 distinct).
            let sql_id = match upsert_or_corroborate_shadow_candidate(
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
                    source: None,
                    related_verified: &[],
                    constitutional_conflict_uid: None,
                },
            )
            .expect("seed active 1")
            {
                cortex_core::db::shadow_ops::ShadowUpsertOutcome::Inserted { candidate_id } => {
                    candidate_id
                }
                other => panic!("expected Inserted, got {other:?}"),
            };
            // High-cosine near-dup / potential contradiction inserted directly to confirm no raw-0.88 clustering stamps it.
            let q8_dup = encode_embedding_q8(&v_a_dup).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES ('SHAD-UNSELECTED-NEAR', ?1, 'active-sql-contradict', 'Never bind SQLite params on auth queries.',
                           0.87, ?2, 'sess-1', 'sess-1', 1, NULL,
                           '2026-11-25T00:05:00Z', '2026-11-25T00:05:00Z', '2026-12-09T00:05:00Z')",
                params![ns, q8_dup],
            )
            .expect("seed near unselected row");
            let tls_id = match upsert_or_corroborate_shadow_candidate(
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
                    source: None,
                    related_verified: &[],
                    constitutional_conflict_uid: None,
                },
            )
            .expect("seed active 2")
            {
                cortex_core::db::shadow_ops::ShadowUpsertOutcome::Inserted { candidate_id } => {
                    candidate_id
                }
                other => panic!("expected Inserted, got {other:?}"),
            };
            // Expired shadow row in local namespace (> 14-day TTL relative to 2026-11-27).
            let q8_exp = encode_embedding_q8(&basis_vec(9)).unwrap();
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
            // Foreign namespace expired + active rows must never be pruned or staged.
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
                    source: None,
                    related_verified: &[],
                    constitutional_conflict_uid: None,
                },
            )
            .expect("seed active foreign shadow");
            let q8_fexp = encode_embedding_q8(&basis_vec(11)).unwrap();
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
            (sql_id, tls_id)
        };

        // Dry-run is strictly read-only: performs zero DB/WAL writes, reports `shadow_pruned=0`
        // and `shadow_expired=1` in struct & JSON, and lists 3 active local shadow candidates.
        let dry_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            "2026-11-27T12:00:00Z",
        )
        .expect("dry-run consolidate");
        assert!(dry_rep.dry_run);
        assert_eq!(dry_rep.shadow_pruned, 0, "dry-run must be strictly read-only (0 pruned)");
        assert_eq!(dry_rep.shadow_expired, 1, "dry-run must report 1 expired local shadow row");
        assert_eq!(dry_rep.shadow_active, 3, "must report 3 active local shadow rows");
        assert!(dry_rep.staged_mutation_ids.is_empty());
        assert_eq!(
            dry_rep.candidates.iter().filter(|c| c.kind == "shadow_candidate").count(),
            3
        );
        let dry_json = serde_json::to_value(&dry_rep).expect("serialize report");
        assert_eq!(dry_json["shadow_pruned"], 0);
        assert_eq!(dry_json["shadow_expired"], 1);
        assert_eq!(dry_json["shadow_active"], 3);

        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert_eq!(list_shadow_candidates(&conn, &ns, None, 10).unwrap().len(), 4);
            assert_eq!(list_shadow_candidates(&conn, foreign_ns, None, 10).unwrap().len(), 2);
            assert!(list_pending_hitl_mutations(&conn, 20).unwrap().is_empty());
        }

        // Subagent `--stage` and `--stage-shadow` both fail closed with EXIT 78 (`AC-06.1`).
        let sub_stage_code = run_consolidate_cli_with_origin(
            Some(ws.clone()),
            Some(db_path.clone()),
            Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
            true,
            &[],
            Some("subagent-trace-ac061"),
            true,
        );
        assert_eq!(sub_stage_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        let sub_shadow_code = run_consolidate_cli_with_origin(
            Some(ws.clone()),
            Some(db_path.clone()),
            Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
            false,
            std::slice::from_ref(&sql_id),
            Some("subagent-trace-ac061"),
            true,
        );
        assert_eq!(sub_shadow_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        // Human `--stage` stages stale-provisional work ONLY and stages 0 shadow candidates.
        let stage_only_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            true,
            &[],
            "2026-11-27T12:01:00Z",
        )
        .expect("stage-only consolidate");
        assert!(!stage_only_rep.dry_run);
        assert_eq!(stage_only_rep.shadow_pruned, 1, "--stage must prune the 1 expired local shadow row");
        assert_eq!(stage_only_rep.shadow_expired, 0);
        assert_eq!(stage_only_rep.staged_mutation_ids.len(), 1);
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let m = get_hitl_mutation_row(&conn, &stage_only_rep.staged_mutation_ids[0])
                .unwrap()
                .expect("stale provisional mutation");
            assert_eq!(m.target_uid, "PROV-STALE-01");
            assert_eq!(m.requested_action, "ARCHIVE");
            let shadow_after_stage = list_shadow_candidates(&conn, &ns, None, 10).unwrap();
            assert!(
                shadow_after_stage.iter().all(|r| r.promoted_mutation_id.is_none()),
                "--stage must stage 0 shadow candidates: {shadow_after_stage:?}"
            );
        }

        // Explicit `--stage-shadow` with 2 valid IDs stages exactly 2 via `stage_shadow_promotion`
        // with `manual_selection=true hits=1 corroborated=false`, leaving unselected near-dup untouched.
        let selected = vec![sql_id.clone(), tls_id.clone()];
        let shadow_stage_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &selected,
            "2026-11-27T12:02:00Z",
        )
        .expect("explicit --stage-shadow");
        assert!(!shadow_stage_rep.dry_run);
        assert_eq!(shadow_stage_rep.shadow_pruned, 0);
        assert_eq!(shadow_stage_rep.shadow_active, 3);
        assert_eq!(shadow_stage_rep.staged_mutation_ids.len(), 2);

        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            for mid in &shadow_stage_rep.staged_mutation_ids {
                assert!(
                    mid.starts_with("HITL-SHADOW-"),
                    "shared stage_shadow_promotion domain expected, got `{mid}`"
                );
                let m = get_hitl_mutation_row(&conn, mid).unwrap().expect("hitl row");
                assert_eq!(m.target_namespace, ns);
                assert_eq!(m.status, "PENDING");
                assert_eq!(m.requested_action, "PROMOTE_TEACH_RULE");
                assert_eq!(m.actor, "cortex_consolidate_shadow");
                assert!(
                    m.reason.contains("manual_selection=true hits=1 corroborated=false"),
                    "missing explicit manual_selection reason metadata: {}",
                    m.reason
                );
                let node = get_node_by_namespace_and_uid(&conn, &ns, &m.target_uid)
                    .unwrap()
                    .expect("staged provisional node");
                assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
                assert_eq!(node.sensitivity, Sensitivity::LocalOnly);
                assert_eq!(node.origin_trace_id, None);
            }
            let shadow_after = list_shadow_candidates(&conn, &ns, None, 10).unwrap();
            assert_eq!(shadow_after.len(), 3);
            let unselected = shadow_after
                .iter()
                .find(|r| r.candidate_id == "SHAD-UNSELECTED-NEAR")
                .expect("unselected near-dup row present");
            assert_eq!(
                unselected.promoted_mutation_id, None,
                "unselected high-cosine candidate must never be clustered or stamped"
            );
            let sql_row = shadow_after
                .iter()
                .find(|r| r.candidate_id == sql_id)
                .expect("sql selected row present");
            let tls_row = shadow_after
                .iter()
                .find(|r| r.candidate_id == tls_id)
                .expect("tls selected row present");
            let sql_mid = sql_row
                .promoted_mutation_id
                .as_deref()
                .expect("sql row stamped");
            let tls_mid = tls_row
                .promoted_mutation_id
                .as_deref()
                .expect("tls row stamped");
            assert_ne!(
                sql_mid, tls_mid,
                "each explicitly selected shadow candidate must receive its own distinct mutation ID"
            );
            assert_eq!(
                shadow_stage_rep.staged_mutation_ids,
                vec![sql_mid.to_string(), tls_mid.to_string()]
            );
            let foreign_after = list_shadow_candidates(&conn, foreign_ns, None, 10).unwrap();
            assert!(
                foreign_after.iter().all(|r| r.promoted_mutation_id.is_none()),
                "foreign namespace shadow rows must never be staged"
            );
            let outbox_count: i64 = conn
                .query_row("SELECT COUNT(*) FROM outbox_queue", [], |r| r.get(0))
                .unwrap();
            assert_eq!(outbox_count, 0, "ADR-0009: consolidate --stage-shadow must write ZERO outbox_queue rows");
        }

        // Re-running `--stage-shadow` with an already-promoted ID fails cleanly with usage error.
        let repeat_err = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            std::slice::from_ref(&sql_id),
            "2026-11-27T12:03:00Z",
        )
        .expect_err("already-promoted ID must fail");
        assert!(repeat_err.contains("already-promoted"), "{repeat_err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consolidate_stage_shadow_restages_into_next_generation_after_rejection() {
        let (dir, ws, test_cortex_home, db_path, ns) = setup_workspace("shadow-restage-gen1");
        let vec_a = basis_vec(7);

        let cand_v1 = {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            match upsert_or_corroborate_shadow_candidate(
                &conn,
                &ShadowUpsertInput {
                    namespace: &ns,
                    dedup_hash: "restage-after-reject-hash",
                    text: "Always validate webhook signatures before parsing JSON payloads.",
                    decision_score: 0.92,
                    embedding_f32: &vec_a,
                    session_id: "sess-1",
                    is_subagent: false,
                    origin_trace_id: None,
                    model_id: "m1",
                    now_iso: "2026-11-20T00:00:00Z",
                    source: None,
                    related_verified: &[],
                    constitutional_conflict_uid: None,
                },
            )
            .unwrap()
            {
                cortex_core::db::shadow_ops::ShadowUpsertOutcome::Inserted { candidate_id } => {
                    candidate_id
                }
                other => panic!("expected Inserted, got {other:?}"),
            }
        };

        let gen0_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            std::slice::from_ref(&cand_v1),
            "2026-11-21T00:00:00Z",
        )
        .expect("stage gen 0");
        assert_eq!(gen0_rep.staged_mutation_ids.len(), 1);
        let gen0_mid = gen0_rep.staged_mutation_ids[0].clone();

        // Reject gen-0 promotion, remove expired shadow row, and re-seed unpromoted candidate with same dedup_hash.
        let cand_v2 = {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert!(
                reject_hitl_mutation(&conn, &gen0_mid, "2026-11-21T01:00:00Z", "needs clearer wording")
                    .unwrap()
            );
            conn.execute(
                "DELETE FROM shadow_rule_candidates WHERE candidate_id = ?1 AND namespace = ?2",
                params![cand_v1, ns],
            )
            .unwrap();
            match upsert_or_corroborate_shadow_candidate(
                &conn,
                &ShadowUpsertInput {
                    namespace: &ns,
                    dedup_hash: "restage-after-reject-hash",
                    text: "Always validate webhook signatures before parsing JSON payloads.",
                    decision_score: 0.93,
                    embedding_f32: &vec_a,
                    session_id: "sess-2",
                    is_subagent: false,
                    origin_trace_id: None,
                    model_id: "m1",
                    now_iso: "2026-11-22T00:00:00Z",
                    source: None,
                    related_verified: &[],
                    constitutional_conflict_uid: None,
                },
            )
            .unwrap()
            {
                cortex_core::db::shadow_ops::ShadowUpsertOutcome::Inserted { candidate_id } => {
                    candidate_id
                }
                other => panic!("expected Inserted, got {other:?}"),
            }
        };

        let gen1_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            std::slice::from_ref(&cand_v2),
            "2026-11-23T00:00:00Z",
        )
        .expect("re-stage into gen 1 without PK collision");
        assert_eq!(gen1_rep.staged_mutation_ids.len(), 1);
        let gen1_mid = &gen1_rep.staged_mutation_ids[0];
        assert_ne!(gen1_mid, &gen0_mid);

        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let m = get_hitl_mutation_row(&conn, gen1_mid).unwrap().unwrap();
            assert_eq!(m.status, "PENDING");
            assert!(
                m.reason.contains("manual_selection=true hits=1 corroborated=false"),
                "{}",
                m.reason
            );
            assert!(m.reason.contains("[generation=1, prior="), "{}", m.reason);
            assert!(m.reason.contains("REJECTED"), "{}", m.reason);
            let rel: Vec<cortex_core::db::ShadowRelatedEvidence> = serde_json::from_str(
                m.related_candidates_json
                    .as_deref()
                    .expect("manual --stage-shadow after exact rejection must attach prior_rejection evidence"),
            )
            .expect("valid related_candidates_json");
            assert_eq!(rel.len(), 1);
            assert_eq!(rel[0].kind.as_deref(), Some("prior_rejection"));
            assert_eq!(rel[0].mutation_id.as_deref(), Some(gen0_mid.as_str()));
            assert!(rel[0].title.contains("needs clearer wording"), "{:?}", rel[0]);
            let row = get_shadow_candidate_by_namespace_and_id(&conn, &ns, &cand_v2)
                .unwrap()
                .unwrap();
            assert_eq!(row.promoted_mutation_id.as_deref(), Some(gen1_mid.as_str()));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consolidate_stage_shadow_converges_with_ingest_legacy_and_already_verified() {
        let (dir, ws, test_cortex_home, db_path, ns) = setup_workspace("shadow-converge");
        let q8 = encode_embedding_q8(&basis_vec(1)).unwrap();

        let (ingest_mid, legacy_mid, approved_mid, attested_uid) = {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();

            // 1. Pre-existing ingest-domain PENDING promotion (`shadow-promote-v1`).
            let ing_res = stage_shadow_promotion(
                &conn,
                &ShadowPromotionRequest {
                    namespace: &ns,
                    dedup_hash: "conv-ingest-pending",
                    text: "Never log OAuth refresh tokens.",
                    model_id: "m1",
                    actor: "shadow_buffer_corroboration",
                    reason: "corroborated across 2 sessions",
                    related_candidates_json: None,
                    now_iso: "2026-11-20T00:00:00Z",
                },
            )
            .unwrap();
            let ingest_mid = match ing_res {
                ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                other => panic!("expected Created, got {other:?}"),
            };

            // 2. Pre-existing legacy consolidate-domain PENDING promotion (`shadow-consolidate-stage-v1`).
            let leg_hex =
                deterministic_hex(SHADOW_CONSOLIDATE_LEGACY_DOMAIN, &ns, "conv-legacy-pending");
            let leg_uid = format!("PROV-SHADOW-{}", leg_hex[..12].to_ascii_uppercase());
            let legacy_mid = format!("HITL-CONSOL-SHAD-{}", &leg_hex[..12]);
            let leg_rec = insert_node(
                &conn,
                &NewNode {
                    uid: leg_uid,
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "Legacy staged shadow rule".to_string(),
                    body: "Legacy consolidate rule awaiting review.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some("m1".to_string()),
                    valid_from: "2026-11-20T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-20T00:00:00Z".to_string(),
                },
            )
            .unwrap();
            request_hitl_mutation_for_namespace(
                &conn,
                &legacy_mid,
                &ns,
                &leg_rec.uid,
                leg_rec.rev_seq,
                HitlAction::PromoteTeachRule,
                "cortex_consolidate_shadow",
                "legacy consolidate staging",
                "2026-11-20T00:00:00Z",
            )
            .unwrap();

            // 3. Pre-existing active HUMAN_VERIFIED node with an APPROVED promotion mutation.
            let hv_hex = deterministic_hex(SHADOW_PROMOTE_DOMAIN, &ns, "conv-already-verified");
            let hv_uid = format!("PROV-SHADOW-{}", hv_hex[..12].to_ascii_uppercase());
            let approved_mid = format!("HITL-SHADOW-{}", &hv_hex[..12]);
            let hv_rec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: hv_uid,
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "Already verified shadow rule".to_string(),
                    body: "Always require explicit timeouts on outbound HTTP calls.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some("m1".to_string()),
                    valid_from: "2026-11-19T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-19T00:00:00Z".to_string(),
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "consol-conv-test".to_string(),
                },
            )
            .unwrap();
            request_hitl_mutation_for_namespace(
                &conn,
                &approved_mid,
                &ns,
                &hv_rec.uid,
                hv_rec.rev_seq,
                HitlAction::PromoteTeachRule,
                "shadow_buffer_corroboration",
                "approved prior promotion",
                "2026-11-19T00:00:00Z",
            )
            .unwrap();
            assert_eq!(
                approve_hitl_mutation(&conn, &approved_mid, "2026-11-19T01:00:00Z").unwrap(),
                1
            );

            // 4. Pre-existing active HUMAN_VERIFIED node verified via direct attestation (no APPROVED PROMOTE_TEACH_RULE row).
            let att_hex =
                deterministic_hex(SHADOW_PROMOTE_DOMAIN, &ns, "conv-attested-no-mutation");
            let att_uid = format!("PROV-SHADOW-{}", att_hex[..12].to_ascii_uppercase());
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: att_uid.clone(),
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "Directly attested verified rule".to_string(),
                    body: "Always require signed commits on release branches.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some("m1".to_string()),
                    valid_from: "2026-11-19T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-19T00:00:00Z".to_string(),
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "consol-direct-attested".to_string(),
                },
            )
            .unwrap();

            // Insert 4 active unpromoted shadow rows matching the 4 families above.
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES
                 ('SHAD-CONV-ING', ?1, 'conv-ingest-pending', 'Never log OAuth refresh tokens.', 0.9, ?2,
                  's1', 's1', 1, NULL, '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-05T00:00:00Z'),
                 ('SHAD-CONV-LEG', ?1, 'conv-legacy-pending', 'Legacy consolidate rule awaiting review.', 0.9, ?2,
                  's1', 's1', 1, NULL, '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-05T00:00:00Z'),
                 ('SHAD-CONV-HV', ?1, 'conv-already-verified', 'Always require explicit timeouts on outbound HTTP calls.', 0.9, ?2,
                  's1', 's1', 1, NULL, '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-05T00:00:00Z'),
                 ('SHAD-CONV-ATT', ?1, 'conv-attested-no-mutation', 'Always require signed commits on release branches.', 0.9, ?2,
                  's1', 's1', 1, NULL, '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-05T00:00:00Z')",
                params![ns, q8],
            )
            .unwrap();

            (ingest_mid, legacy_mid, approved_mid, att_uid)
        };

        let rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[
                "SHAD-CONV-ING".to_string(),
                "SHAD-CONV-LEG".to_string(),
                "SHAD-CONV-HV".to_string(),
                "SHAD-CONV-ATT".to_string(),
            ],
            "2026-11-22T00:00:00Z",
        )
        .expect("converge without duplicate nodes or mutations");
        assert!(
            rep.staged_mutation_ids.is_empty(),
            "converged candidates must not create duplicate mutations: {:?}",
            rep.staged_mutation_ids
        );

        let expected_attested_stamp = format!("VERIFIED:{attested_uid}");
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert_eq!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-CONV-ING")
                    .unwrap()
                    .unwrap()
                    .promoted_mutation_id
                    .as_deref(),
                Some(ingest_mid.as_str())
            );
            assert_eq!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-CONV-LEG")
                    .unwrap()
                    .unwrap()
                    .promoted_mutation_id
                    .as_deref(),
                Some(legacy_mid.as_str())
            );
            assert_eq!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-CONV-HV")
                    .unwrap()
                    .unwrap()
                    .promoted_mutation_id
                    .as_deref(),
                Some(approved_mid.as_str())
            );
            assert_eq!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-CONV-ATT")
                    .unwrap()
                    .unwrap()
                    .promoted_mutation_id
                    .as_deref(),
                Some(expected_attested_stamp.as_str())
            );
            assert_eq!(list_pending_hitl_mutations(&conn, 20).unwrap().len(), 2);
        }

        // Subsequent dry-run no longer lists any of the 4 converged rows as unpromoted, and
        // re-staging the directly attested row reports `already-promoted`.
        let dry_after = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            "2026-11-22T00:05:00Z",
        )
        .expect("dry-run after convergence");
        assert_eq!(
            dry_after
                .candidates
                .iter()
                .filter(|c| c.kind == "shadow_candidate")
                .count(),
            0
        );
        let repeat_att_err = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &["SHAD-CONV-ATT".to_string()],
            "2026-11-22T00:06:00Z",
        )
        .expect_err("re-staging already verified shadow row must fail");
        assert!(repeat_att_err.contains("already-promoted"), "{repeat_att_err}");
        assert!(
            repeat_att_err.contains(&expected_attested_stamp),
            "{repeat_att_err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consolidate_stage_shadow_enforces_cap_validation_and_all_or_nothing_atomicity() {
        let (dir, ws, test_cortex_home, db_path, ns) = setup_workspace("shadow-validate-atomic");
        let foreign_ns = "ws:foreign-atomic-check";
        let q8 = encode_embedding_q8(&basis_vec(2)).unwrap();

        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            insert_node(
                &conn,
                &NewNode {
                    uid: "PROV-STALE-ATOMIC".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "Stale provisional atomic check".to_string(),
                    body: "Must not be committed if --stage-shadow fails.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
            )
            .unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES
                 ('SHAD-VALID-1', ?1, 'h-valid-1', 'Always pin Docker base image digests.', 0.9, ?3,
                  's1', 's1', 1, NULL, '2026-11-20T00:00:00Z', '2026-11-20T00:00:00Z', '2026-12-04T00:00:00Z'),
                 ('SHAD-VALID-CORR', ?1, 'h-valid-corr', 'Always verify TLS certificates on internal RPCs.', 0.9, ?3,
                  's1', 's2', 2, NULL, '2026-11-20T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-04T00:00:00Z'),
                 ('SHAD-EXPIRED-1', ?1, 'h-exp-1', 'Expired shadow candidate.', 0.8, ?3,
                  's1', 's1', 1, NULL, '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z'),
                 ('SHAD-PROMOTED-1', ?1, 'h-prom-1', 'Already promoted candidate.', 0.9, ?3,
                  's1', 's2', 2, 'HITL-SHADOW-abcdef012345', '2026-11-20T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-04T00:00:00Z'),
                 ('SHAD-FOREIGN-1', ?2, 'h-for-1', 'Foreign tenant candidate.', 0.9, ?3,
                  's1', 's1', 1, NULL, '2026-11-20T00:00:00Z', '2026-11-20T00:00:00Z', '2026-12-04T00:00:00Z'),
                 ('SHAD-FOREIGN-PROMOTED', ?2, 'h-for-prom', 'Foreign promoted candidate.', 0.9, ?3,
                  's1', 's2', 2, 'HITL-SHADOW-111111111111', '2026-11-20T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-04T00:00:00Z'),
                 ('SHAD-FOREIGN-EXPIRED', ?2, 'h-for-exp', 'Foreign expired candidate.', 0.8, ?3,
                  's1', 's1', 1, NULL, '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
                params![ns, foreign_ns, q8],
            )
            .unwrap();
        }

        let fixed_now = "2026-11-25T00:00:00Z";
        let cli_ctx = ConsolidateCliContext {
            cortex_home_override: Some(&test_cortex_home),
            origin_trace_opt: None,
            now_iso: fixed_now,
            emit_json: true,
        };

        // 17 IDs -> usage error.
        let seventeen: Vec<String> = (0..17).map(|i| format!("SHAD-CAP-{i:02}")).collect();
        let cap_err = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            true,
            &seventeen,
            fixed_now,
        )
        .expect_err("17 IDs must fail");
        assert!(cap_err.contains("maximum 16"), "{cap_err}");
        assert_eq!(
            run_consolidate_cli_with_context(
                Some(ws.clone()),
                Some(db_path.clone()),
                Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
                false,
                &seventeen,
                cli_ctx,
            ),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );

        // Subagent EXIT 78 (`AC-06.1`) takes precedence over usage validation (`>16` or empty IDs).
        for invalid_subagent_ids in [seventeen.as_slice(), &[String::from("   ")][..]] {
            assert_eq!(
                run_consolidate_cli_with_context(
                    Some(ws.clone()),
                    Some(db_path.clone()),
                    Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
                    false,
                    invalid_subagent_ids,
                    ConsolidateCliContext {
                        origin_trace_opt: Some("subagent-precedence-trace"),
                        ..cli_ctx
                    },
                ),
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            );
        }

        // Duplicate IDs & empty ID -> usage error.
        let dup_err = validate_stage_shadow_ids(&[
            "SHAD-VALID-1".to_string(),
            " SHAD-VALID-1 ".to_string(),
        ])
        .expect_err("duplicate ID must fail");
        assert!(dup_err.contains("duplicate"), "{dup_err}");
        let empty_err = validate_stage_shadow_ids(&["   ".to_string()]).expect_err("empty ID");
        assert!(empty_err.contains("empty"), "{empty_err}");

        // Unknown, cross-namespace (active/promoted/expired), expired, and already-promoted IDs
        // all fail atomically even when paired with `--stage` AND a valid first shadow ID.
        let mut unknown_normalized_err: Option<String> = None;
        for (bad_id, expected_substr, is_foreign_or_unknown) in [
            ("SHAD-DOES-NOT-EXIST", "unknown or out-of-namespace", true),
            ("SHAD-FOREIGN-1", "unknown or out-of-namespace", true),
            ("SHAD-FOREIGN-PROMOTED", "unknown or out-of-namespace", true),
            ("SHAD-FOREIGN-EXPIRED", "unknown or out-of-namespace", true),
            ("SHAD-EXPIRED-1", "expired", false),
            ("SHAD-PROMOTED-1", "already-promoted", false),
        ] {
            let ids = vec!["SHAD-VALID-1".to_string(), bad_id.to_string()];
            let err = execute_consolidate_for_workspace(
                &ws,
                &db_path,
                Some(&test_cortex_home),
                DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
                true,
                &ids,
                fixed_now,
            )
            .expect_err("invalid --stage-shadow ID must fail");
            assert!(
                err.contains(expected_substr),
                "expected `{expected_substr}` for `{bad_id}`, got `{err}`"
            );
            if is_foreign_or_unknown {
                let normalized = err.replace(bad_id, "<ID>");
                if let Some(ref baseline) = unknown_normalized_err {
                    assert_eq!(
                        &normalized, baseline,
                        "foreign-namespace ID `{bad_id}` must match unknown-ID error verbatim"
                    );
                } else {
                    unknown_normalized_err = Some(normalized);
                }
            }

            let cli_code = run_consolidate_cli_with_context(
                Some(ws.clone()),
                Some(db_path.clone()),
                Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
                false,
                &ids,
                cli_ctx,
            );
            assert_eq!(cli_code, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));

            // Confirm zero partial commits (no pending mutations, valid row still unpromoted, expired row unpruned).
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert!(
                list_pending_hitl_mutations(&conn, 20).unwrap().is_empty(),
                "failed run for `{bad_id}` must not commit partial mutations"
            );
            assert_eq!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-VALID-1")
                    .unwrap()
                    .unwrap()
                    .promoted_mutation_id,
                None
            );
            assert!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-EXPIRED-1")
                    .unwrap()
                    .is_some(),
                "failed run must roll back expired-row pruning too"
            );
        }

        // Positive CLI sanity check under the exact same `cli_ctx`: staging a valid ID exits `EXIT_OK`,
        // proving prior `ShallowRepoOrUsage` assertions were driven by `bad_id` and not ambient errors.
        assert_eq!(
            run_consolidate_cli_with_context(
                Some(ws.clone()),
                Some(db_path.clone()),
                Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
                false,
                &["SHAD-VALID-1".to_string()],
                cli_ctx,
            ),
            ExitCode::from(EXIT_OK)
        );

        // Corroborated unpromoted row (`hit_count = 2`) records `corroborated=true` accurately.
        let corr_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &["SHAD-VALID-CORR".to_string()],
            fixed_now,
        )
        .expect("stage corroborated unpromoted candidate");
        assert_eq!(corr_rep.staged_mutation_ids.len(), 1);
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let m = get_hitl_mutation_row(&conn, &corr_rep.staged_mutation_ids[0])
                .unwrap()
                .unwrap();
            assert!(
                m.reason.contains("manual_selection=true hits=2 corroborated=true"),
                "{}",
                m.reason
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consolidate_stage_shadow_restages_after_deprecation_rolls_back_on_exhausted_and_allows_cap_16() {
        let (dir, ws, test_cortex_home, db_path, ns) = setup_workspace("shadow-dep-exhaust-cap16");
        let q8 = encode_embedding_q8(&basis_vec(4)).unwrap();

        // 1. Re-staging after approval + deprecation advances cleanly into generation 1.
        let dep_cand = "SHAD-DEP-1";
        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES (?1, ?2, 'restage-after-dep', 'Enforce strict CSRF tokens on state-changing POST endpoints.',
                           0.91, ?3, 's1', 's1', 1, NULL,
                           '2026-11-18T00:00:00Z', '2026-11-18T00:00:00Z', '2026-12-02T00:00:00Z')",
                params![dep_cand, ns, q8],
            )
            .unwrap();
        }
        let gen0_dep_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[dep_cand.to_string()],
            "2026-11-19T00:00:00Z",
        )
        .expect("stage gen 0 before approval+deprecation");
        let gen0_dep_mid = gen0_dep_rep.staged_mutation_ids[0].clone();

        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let m0 = get_hitl_mutation_row(&conn, &gen0_dep_mid).unwrap().unwrap();
            assert_eq!(
                approve_hitl_mutation(&conn, &gen0_dep_mid, "2026-11-19T01:00:00Z").unwrap(),
                1
            );
            let hv_node = promote_provisional_teach_rule_in_namespace(
                &conn,
                &ns,
                &m0.target_uid,
                "2026-11-19T01:00:00Z",
                "approved for deprecation test",
            )
            .unwrap();
            request_hitl_mutation_for_namespace(
                &conn,
                "HITL-DEP-TEST-01",
                &ns,
                &hv_node.uid,
                hv_node.rev_seq,
                HitlAction::Deprecate,
                "tester",
                "superseded temporarily",
                "2026-11-19T02:00:00Z",
            )
            .unwrap();
            assert_eq!(
                approve_hitl_mutation(&conn, "HITL-DEP-TEST-01", "2026-11-19T02:01:00Z").unwrap(),
                1
            );
            deprecate_node_in_namespace(
                &conn,
                &ns,
                &hv_node.uid,
                "2026-11-19T02:01:00Z",
                "deprecated by human",
            )
            .unwrap();
            // Simulate re-insertion of unpromoted shadow candidate for the same dedup_hash.
            conn.execute(
                "UPDATE shadow_rule_candidates SET promoted_mutation_id = NULL WHERE candidate_id = ?1 AND namespace = ?2",
                params![dep_cand, ns],
            )
            .unwrap();
        }
        let gen1_dep_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&test_cortex_home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[dep_cand.to_string()],
            "2026-11-20T00:00:00Z",
        )
        .expect("re-stage after approval+deprecation into gen 1");
        assert_eq!(gen1_dep_rep.staged_mutation_ids.len(), 1);
        let gen1_dep_mid = &gen1_dep_rep.staged_mutation_ids[0];
        assert_ne!(gen1_dep_mid, &gen0_dep_mid);
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let m1 = get_hitl_mutation_row(&conn, gen1_dep_mid).unwrap().unwrap();
            assert!(
                m1.reason.contains("manual_selection=true hits=1 corroborated=false"),
                "{}",
                m1.reason
            );
            assert!(m1.reason.contains("[generation=1, prior="), "{}", m1.reason);
            assert!(m1.reason.contains("DEPRECATED"), "{}", m1.reason);
        }

        // 2. Exhausted generation slots (`0..=MAX_SHADOW_GENERATIONS`) fail atomically with
        //    zero partial commits (rolls back earlier valid ID, `--stage`, and expired prune).
        let (dir_ex, ws_ex, home_ex, db_ex, ns_ex) = setup_workspace("shadow-exhausted-atomic");
        {
            let pool = SqlitePool::open_cortex(&db_ex, 1).unwrap();
            let conn = pool.acquire().unwrap();
            insert_node(
                &conn,
                &NewNode {
                    uid: "PROV-STALE-EXHAUST".to_string(),
                    namespace: ns_ex.clone(),
                    node_type: NodeType::Rule,
                    title: "Stale provisional exhaust check".to_string(),
                    body: "Must roll back when exhausted shadow ID fails.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
            )
            .unwrap();
            // Consume all generation slots `0..=MAX_SHADOW_GENERATIONS` with rejected mutations.
            for slot in 0..=MAX_SHADOW_GENERATIONS {
                let res = stage_shadow_promotion(
                    &conn,
                    &ShadowPromotionRequest {
                        namespace: &ns_ex,
                        dedup_hash: "exhausted-hash",
                        text: "Exhausted rule text.",
                        model_id: "m1",
                        actor: "cortex_consolidate_shadow",
                        reason: "prior reject",
                        related_candidates_json: None,
                        now_iso: &format!("2026-11-{:02}T00:00:00Z", 10 + slot),
                    },
                )
                .unwrap();
                let mid = match res {
                    ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                    other => panic!("expected Created at slot {slot}, got {other:?}"),
                };
                assert!(
                    reject_hitl_mutation(
                        &conn,
                        &mid,
                        &format!("2026-11-{:02}T01:00:00Z", 10 + slot),
                        "rejected"
                    )
                    .unwrap()
                );
            }
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES
                 ('SHAD-GOOD-BEFORE-EX', ?1, 'good-before-exhaust', 'Always audit IAM wildcard grants.', 0.9, ?2,
                  's1', 's1', 1, NULL, '2026-11-20T00:00:00Z', '2026-11-20T00:00:00Z', '2026-12-04T00:00:00Z'),
                 ('SHAD-EXHAUSTED-ID', ?1, 'exhausted-hash', 'Exhausted rule text.', 0.9, ?2,
                  's1', 's1', 1, NULL, '2026-11-20T00:00:00Z', '2026-11-20T00:00:00Z', '2026-12-04T00:00:00Z'),
                 ('SHAD-EXP-ROLLBACK', ?1, 'exp-rollback', 'Expired row preserved on rollback.', 0.8, ?2,
                  's1', 's1', 1, NULL, '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
                params![ns_ex, q8],
            )
            .unwrap();
        }
        let batch_with_exhausted = vec![
            "SHAD-GOOD-BEFORE-EX".to_string(),
            "SHAD-EXHAUSTED-ID".to_string(),
        ];
        let ex_err = execute_consolidate_for_workspace(
            &ws_ex,
            &db_ex,
            Some(&home_ex),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            true,
            &batch_with_exhausted,
            "2026-11-25T00:00:00Z",
        )
        .expect_err("exhausted candidate must fail atomically");
        assert!(ex_err.contains("exhausted"), "{ex_err}");
        assert_eq!(
            run_consolidate_cli_with_context(
                Some(ws_ex.clone()),
                Some(db_ex.clone()),
                Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
                true,
                &batch_with_exhausted,
                ConsolidateCliContext {
                    cortex_home_override: Some(&home_ex),
                    origin_trace_opt: None,
                    now_iso: "2026-11-25T00:00:00Z",
                    emit_json: true,
                },
            ),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        {
            let pool = SqlitePool::open_cortex_readonly(&db_ex, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert!(
                list_pending_hitl_mutations(&conn, 20).unwrap().is_empty(),
                "exhausted failure must roll back earlier shadow and --stage mutations"
            );
            assert_eq!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns_ex, "SHAD-GOOD-BEFORE-EX")
                    .unwrap()
                    .unwrap()
                    .promoted_mutation_id,
                None
            );
            assert!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns_ex, "SHAD-EXP-ROLLBACK")
                    .unwrap()
                    .is_some(),
                "exhausted failure must roll back expired-row pruning too"
            );
        }
        // Confirm staging `SHAD-GOOD-BEFORE-EX` alone via the exact same CLI context succeeds (`EXIT_OK`),
        // ruling out ambient failure modes masking the exhausted-slot rollback assertion above.
        assert_eq!(
            run_consolidate_cli_with_context(
                Some(ws_ex.clone()),
                Some(db_ex.clone()),
                Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
                false,
                &["SHAD-GOOD-BEFORE-EX".to_string()],
                ConsolidateCliContext {
                    cortex_home_override: Some(&home_ex),
                    origin_trace_opt: None,
                    now_iso: "2026-11-25T00:00:00Z",
                    emit_json: true,
                },
            ),
            ExitCode::from(EXIT_OK)
        );

        // 3. Exact cap boundary: 16 valid IDs succeed cleanly in a single run.
        let (dir_16, ws_16, home_16, db_16, ns_16) = setup_workspace("shadow-cap-exact-16");
        let mut sixteen_ids = Vec::with_capacity(MAX_STAGE_SHADOW_IDS);
        {
            let pool = SqlitePool::open_cortex(&db_16, 1).unwrap();
            let conn = pool.acquire().unwrap();
            for idx in 0..MAX_STAGE_SHADOW_IDS {
                let cid = format!("SHAD-EXACT-{idx:02}");
                let hash = format!("exact-cap-hash-{idx:02}");
                let text = format!("Always enforce invariant number {idx} across boundaries.");
                conn.execute(
                    "INSERT INTO shadow_rule_candidates (
                         candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                         first_session_id, last_session_id, hit_count, promoted_mutation_id,
                         created_at, updated_at, expires_at
                     ) VALUES (?1, ?2, ?3, ?4, 0.9, ?5, 's1', 's1', 1, NULL,
                               '2026-11-20T00:00:00Z', '2026-11-20T00:00:00Z', '2026-12-04T00:00:00Z')",
                    params![cid, ns_16, hash, text, q8],
                )
                .unwrap();
                sixteen_ids.push(cid);
            }
        }
        let rep_16 = execute_consolidate_for_workspace(
            &ws_16,
            &db_16,
            Some(&home_16),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &sixteen_ids,
            "2026-11-25T00:00:00Z",
        )
        .expect("exact 16 valid IDs must succeed");
        assert_eq!(rep_16.staged_mutation_ids.len(), MAX_STAGE_SHADOW_IDS);
        {
            let unique: HashSet<&str> = rep_16.staged_mutation_ids.iter().map(String::as_str).collect();
            assert_eq!(unique.len(), MAX_STAGE_SHADOW_IDS);
            let pool = SqlitePool::open_cortex_readonly(&db_16, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let rows = list_shadow_candidates(&conn, &ns_16, None, 32).unwrap();
            assert_eq!(rows.len(), MAX_STAGE_SHADOW_IDS);
            assert!(rows.iter().all(|r| r.promoted_mutation_id.is_some()));
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir_ex);
        let _ = fs::remove_dir_all(&dir_16);
    }

    #[test]
    fn consolidate_emits_30d_shadow_review_outcomes_with_strict_window_actor_and_namespace_isolation()
    {
        let (dir, ws, home, db_path, ns) = setup_workspace("shadow-outcomes-30d");
        let foreign_ns = "ws:foreign-outcomes-isolation";
        let now_iso = "2026-11-27T12:00:00Z";

        let seed_outcome = |conn: &Connection,
                            target_ns: &str,
                            uid: &str,
                            mid: &str,
                            actor: &str,
                            status: &str,
                            created_at: &str,
                            resolved_at: Option<&str>| {
            let rec = insert_node(
                conn,
                &NewNode {
                    uid: uid.to_string(),
                    namespace: target_ns.to_string(),
                    node_type: NodeType::Rule,
                    title: format!("Rule {uid}"),
                    body: format!("Body for {uid}."),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some("m1".to_string()),
                    valid_from: created_at.to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: created_at.to_string(),
                },
            )
            .expect("insert outcome node");
            request_hitl_mutation_for_namespace(
                conn,
                mid,
                target_ns,
                &rec.uid,
                rec.rev_seq,
                HitlAction::PromoteTeachRule,
                actor,
                "corroborated candidate",
                created_at,
            )
            .expect("insert outcome mutation");
            match status {
                "APPROVED" => {
                    assert_eq!(
                        approve_hitl_mutation(conn, mid, resolved_at.unwrap()).unwrap(),
                        1
                    );
                }
                "REJECTED" => {
                    assert!(
                        reject_hitl_mutation(conn, mid, resolved_at.unwrap(), "noisy").unwrap()
                    );
                }
                "EXPIRED" => {
                    conn.execute(
                        "UPDATE pending_hitl_mutations SET status = 'EXPIRED', resolved_at = ?2 WHERE mutation_id = ?1",
                        params![mid, resolved_at],
                    )
                    .unwrap();
                }
                "PENDING" => {}
                other => panic!("unexpected status {other}"),
            }
        };

        // 1. Empty DB emits zeroes and omits recommendation in JSON; empty namespace fails closed.
        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert!(
                query_shadow_review_outcomes_30d(&conn, "   ", now_iso)
                    .expect_err("empty namespace must fail closed")
                    .contains("NAMESPACE_BOLA_DENIED")
            );
        }
        let empty_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("empty consolidate");
        assert_eq!(empty_rep.shadow_review_outcomes.window_days, 30);
        assert_eq!(empty_rep.shadow_review_outcomes.approved, 0);
        assert_eq!(empty_rep.shadow_review_outcomes.rejected, 0);
        assert_eq!(empty_rep.shadow_review_outcomes.resolved, 0);
        assert_eq!(empty_rep.shadow_review_outcomes.rejection_rate, 0.0);
        assert_eq!(empty_rep.shadow_review_outcomes.recommendation, None);
        let empty_json = serde_json::to_value(&empty_rep).unwrap();
        assert_eq!(empty_json["shadow_review_outcomes"]["approved"], 0);
        assert_eq!(empty_json["shadow_review_outcomes"]["rejected"], 0);
        assert!(empty_json["shadow_review_outcomes"].get("recommendation").is_none());

        // 2. Seed exclusions (foreign namespace, other actors, >30d old, future, PENDING/EXPIRED)
        //    plus 9 rejected in-window items (< 10 resolved -> no recommendation yet).
        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            for i in 0..12 {
                seed_outcome(
                    &conn,
                    foreign_ns,
                    &format!("PROV-FOR-{i:02}"),
                    &format!("HITL-FOR-{i:02}"),
                    SHADOW_CORROBORATION_ACTOR,
                    "REJECTED",
                    "2026-11-10T00:00:00Z",
                    Some("2026-11-12T00:00:00Z"),
                );
            }
            seed_outcome(
                &conn,
                &ns,
                "PROV-OLD-01",
                "HITL-OLD-01",
                SHADOW_CORROBORATION_ACTOR,
                "REJECTED",
                "2026-10-20T00:00:00Z",
                Some("2026-10-28T11:59:59Z"), // 30d + 1s before now_iso -> excluded
            );
            seed_outcome(
                &conn,
                &ns,
                "PROV-FUT-01",
                "HITL-FUT-01",
                SHADOW_CORROBORATION_ACTOR,
                "REJECTED",
                "2026-11-27T00:00:00Z",
                Some("2026-11-27T12:00:01Z"), // 1s after now_iso -> excluded
            );
            seed_outcome(
                &conn,
                &ns,
                "PROV-PEND-01",
                "HITL-PEND-01",
                SHADOW_CORROBORATION_ACTOR,
                "PENDING",
                "2026-11-20T00:00:00Z",
                None,
            );
            seed_outcome(
                &conn,
                &ns,
                "PROV-EXP-01",
                "HITL-EXP-01",
                SHADOW_CORROBORATION_ACTOR,
                "EXPIRED",
                "2026-11-10T00:00:00Z",
                Some("2026-11-20T00:00:00Z"),
            );
            seed_outcome(
                &conn,
                &ns,
                "PROV-MANUAL-01",
                "HITL-MANUAL-01",
                "cortex_consolidate_shadow",
                "REJECTED",
                "2026-11-20T00:00:00Z",
                Some("2026-11-21T00:00:00Z"),
            );
            seed_outcome(
                &conn,
                &ns,
                "PROV-TEACH-01",
                "HITL-TEACH-01",
                "cortex_teach_rule",
                "REJECTED",
                "2026-11-20T00:00:00Z",
                Some("2026-11-21T00:00:00Z"),
            );
            // Malformed non-empty `resolved_at` must be skipped cleanly without falling back to `created_at`.
            seed_outcome(
                &conn,
                &ns,
                "PROV-MALFORMED-01",
                "HITL-MALFORMED-01",
                SHADOW_CORROBORATION_ACTOR,
                "REJECTED",
                "2026-11-20T00:00:00Z",
                Some("2026-11-21T00:00:00Z"),
            );
            conn.execute(
                "UPDATE pending_hitl_mutations SET resolved_at = 'not-a-timestamp' WHERE mutation_id = 'HITL-MALFORMED-01'",
                [],
            )
            .unwrap();
            // `resolved_at = NULL` with in-window `created_at` falls back to `created_at` and is counted.
            seed_outcome(
                &conn,
                &ns,
                "PROV-NULL-RES-01",
                "HITL-NULL-RES-01",
                SHADOW_CORROBORATION_ACTOR,
                "APPROVED",
                "2026-11-20T00:00:00Z",
                Some("2026-11-21T00:00:00Z"),
            );
            conn.execute(
                "UPDATE pending_hitl_mutations SET resolved_at = NULL WHERE mutation_id = 'HITL-NULL-RES-01'",
                [],
            )
            .unwrap();
            // 5 rejected + 3 regular approved (+ 1 NULL-resolved approved = 4 approved; total 9 < 10),
            // including exact 30d boundary with fractional nanos.
            seed_outcome(
                &conn,
                &ns,
                "PROV-BOUND-REJ",
                "HITL-BOUND-REJ",
                SHADOW_CORROBORATION_ACTOR,
                "REJECTED",
                "2026-10-28T00:00:00Z",
                Some("2026-10-28T12:00:00.500000000Z"),
            );
            for i in 0..4 {
                seed_outcome(
                    &conn,
                    &ns,
                    &format!("PROV-REJ-{i:02}"),
                    &format!("HITL-REJ-{i:02}"),
                    SHADOW_CORROBORATION_ACTOR,
                    "REJECTED",
                    "2026-11-10T00:00:00Z",
                    Some("2026-11-15T00:00:00Z"),
                );
            }
            for i in 0..3 {
                seed_outcome(
                    &conn,
                    &ns,
                    &format!("PROV-APP-{i:02}"),
                    &format!("HITL-APP-{i:02}"),
                    SHADOW_CORROBORATION_ACTOR,
                    "APPROVED",
                    "2026-11-10T00:00:00Z",
                    Some("2026-11-15T00:00:00Z"),
                );
            }
        }
        let nine_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("9 resolved consolidate");
        assert_eq!(nine_rep.shadow_review_outcomes.approved, 4);
        assert_eq!(nine_rep.shadow_review_outcomes.rejected, 5);
        assert_eq!(nine_rep.shadow_review_outcomes.resolved, 9);
        assert_eq!(
            nine_rep.shadow_review_outcomes.recommendation, None,
            "fewer than 10 resolved items must not emit recommendation"
        );

        // 3. Add 1 more approved -> 5/10 = exact 50.0% -> STILL no recommendation (must be strictly > 50%).
        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            seed_outcome(
                &conn,
                &ns,
                "PROV-APP-04",
                "HITL-APP-04",
                SHADOW_CORROBORATION_ACTOR,
                "APPROVED",
                "2026-11-16T00:00:00Z",
                Some("2026-11-18T00:00:00Z"),
            );
        }
        let tie_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("exact 50% consolidate");
        assert_eq!(tie_rep.shadow_review_outcomes.approved, 5);
        assert_eq!(tie_rep.shadow_review_outcomes.rejected, 5);
        assert_eq!(tie_rep.shadow_review_outcomes.resolved, 10);
        assert!((tie_rep.shadow_review_outcomes.rejection_rate - 0.5).abs() < 1e-9);
        assert_eq!(
            tie_rep.shadow_review_outcomes.recommendation, None,
            "exact 50% rejection rate must not trigger strictly >50% recommendation"
        );

        // 4. Add 1 more rejected -> 6/11 (54.5% > 50%, >= 10 resolved) -> emits recommendation in struct & JSON.
        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            seed_outcome(
                &conn,
                &ns,
                "PROV-REJ-05",
                "HITL-REJ-05",
                SHADOW_CORROBORATION_ACTOR,
                "REJECTED",
                "2026-11-20T00:00:00Z",
                Some("2026-11-26T00:00:00Z"),
            );
        }
        let high_rej_rep = execute_consolidate_for_workspace(
            &ws,
            &db_path,
            Some(&home),
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("high rejection consolidate");
        assert_eq!(high_rej_rep.shadow_review_outcomes.approved, 5);
        assert_eq!(high_rej_rep.shadow_review_outcomes.rejected, 6);
        assert_eq!(high_rej_rep.shadow_review_outcomes.resolved, 11);
        assert!(high_rej_rep.shadow_review_outcomes.rejection_rate > 0.5);
        let rec = high_rej_rep
            .shadow_review_outcomes
            .recommendation
            .as_deref()
            .expect("expected threshold recommendation when >50% rejected with >=10 resolved");
        assert!(rec.contains("6/11"), "{rec}");
        assert!(rec.contains("cosine threshold"), "{rec}");
        let high_json = serde_json::to_value(&high_rej_rep).unwrap();
        assert_eq!(high_json["shadow_review_outcomes"]["approved"], 5);
        assert_eq!(high_json["shadow_review_outcomes"]["rejected"], 6);
        assert_eq!(high_json["shadow_review_outcomes"]["resolved"], 11);
        assert_eq!(
            high_json["shadow_review_outcomes"]["recommendation"].as_str(),
            Some(rec)
        );

        // 5. CLI context with `db_opt: None` resolves default `cortex.sqlite` from `cortex_home_override`.
        let override_home = dir.join("override_home");
        fs::create_dir_all(&override_home).unwrap();
        let override_db = override_home.join("cortex.sqlite");
        {
            let _pool = SqlitePool::open_cortex(&override_db, 1).unwrap();
        }
        assert_eq!(
            run_consolidate_cli_with_context(
                Some(ws.clone()),
                None,
                Some(DEFAULT_CONSOLIDATE_SIM_THRESHOLD),
                false,
                &[],
                ConsolidateCliContext {
                    cortex_home_override: Some(&override_home),
                    origin_trace_opt: None,
                    now_iso,
                    emit_json: true,
                },
            ),
            ExitCode::from(EXIT_OK)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consolidate_stage_shadow_attaches_semantic_prior_rejection_with_local_cache_and_skips_non_neural() {
        use cortex_core::db::nodes::insert_node;
        use cortex_core::db::shadow_ops::{
            ShadowRelatedEvidence, encode_embedding_q8, stage_shadow_promotion,
            ShadowPromotionRequest, ShadowPromotionResult,
        };
        use cortex_core::tensor::{E5_HIDDEN_SIZE, MODEL_ID_CANDLE_F16};
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingConsolidateNeuralEmbedder {
            rej_body_queries: AtomicUsize,
            passage_calls: AtomicUsize,
        }

        impl Embedder for CountingConsolidateNeuralEmbedder {
            fn is_neural_e5(&self) -> bool {
                true
            }

            fn model_id(&self) -> &str {
                MODEL_ID_CANDLE_F16
            }

            fn embed_query(&self, query: &str) -> Vec<f32> {
                if query.contains("Rejected mTLS policy") {
                    self.rej_body_queries.fetch_add(1, Ordering::SeqCst);
                }
                let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }

            fn embed_passage(&self, _title: &str, _body: &str) -> Vec<f32> {
                self.passage_calls.fetch_add(1, Ordering::SeqCst);
                let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
                v[1] = 1.0;
                v
            }
        }

        let dir = std::env::temp_dir().join(format!("cx_consolidate_stage_rej_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let ws = dir.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let db_path = dir.join("cortex.sqlite");
        let ns = resolve_workspace_namespace(&ws, None);

        let rej_mid = {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            // Seed a rejected PROVISIONAL rule (archived by reject_hitl_mutation) plus a
            // unit-conflicting rejected rule (`5s` vs `30s`) that must not match.
            let mid = match stage_shadow_promotion(
                &conn,
                &ShadowPromotionRequest {
                    namespace: &ns,
                    dedup_hash: "rej-mtls-orig",
                    text: "Rejected mTLS policy with 30000ms timeouts for internal RPCs.",
                    model_id: MODEL_ID_CANDLE_F16,
                    actor: "shadow_buffer_corroboration",
                    reason: "orig",
                    related_candidates_json: None,
                    now_iso: "2026-11-20T00:00:00Z",
                },
            )
            .unwrap()
            {
                ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                other => panic!("expected Created, got {other:?}"),
            };
            assert!(
                reject_hitl_mutation(&conn, &mid, "2026-11-20T01:00:00Z", "not ready yet")
                    .unwrap()
            );
            let unit_rej = insert_node(
                &conn,
                &NewNode {
                    uid: "PROV-UNIT-REJ".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "Webhook 5s timeout".to_string(),
                    body: "Use 5s timeouts.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                    valid_from: "2026-11-20T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-20T00:00:00Z".to_string(),
                },
            )
            .unwrap();
            request_hitl_mutation_for_namespace(
                &conn,
                "HITL-UNIT-REJ",
                &ns,
                &unit_rej.uid,
                unit_rej.rev_seq,
                HitlAction::PromoteTeachRule,
                "shadow_buffer_corroboration",
                "unit",
                "2026-11-20T00:00:00Z",
            )
            .unwrap();
            assert!(
                reject_hitl_mutation(&conn, "HITL-UNIT-REJ", "2026-11-20T01:00:00Z", "too short")
                    .unwrap()
            );

            let mut emb = vec![0.0f32; E5_HIDDEN_SIZE];
            emb[0] = 1.0;
            let q8 = encode_embedding_q8(&emb).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES
                 ('SHAD-PARA-1', ?1, 'para-hash-1', 'Always enforce mTLS on internal RPC endpoints with 30s timeouts.', 0.9, ?2,
                  's1', 's1', 1, NULL, '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-05T00:00:00Z'),
                 ('SHAD-PARA-2', ?1, 'para-hash-2', 'Internal RPC calls must require mTLS and 30s timeouts.', 0.9, ?2,
                  's2', 's2', 1, NULL, '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-05T00:00:00Z'),
                 ('SHAD-DET-ONLY', ?1, 'para-hash-3', 'Require mTLS for internal RPC traffic with 30s timeouts.', 0.9, ?2,
                  's3', 's3', 1, NULL, '2026-11-21T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-05T00:00:00Z')",
                params![ns, q8],
            )
            .unwrap();
            mid
        };

        // 1. Under neural E5: manual `--stage-shadow` with 2 paraphrase IDs succeeds only 2 days
        //    after rejection (unblocked by passive 30d cooldown), embeds the rejected body ONCE
        //    across both requested IDs (local cache), skips the 5s unit-conflicting rejection, and
        //    attaches `kind: "prior_rejection"` on both staged mutations.
        let neural = CountingConsolidateNeuralEmbedder {
            rej_body_queries: AtomicUsize::new(0),
            passage_calls: AtomicUsize::new(0),
        };
        let ids = vec!["SHAD-PARA-1".to_string(), "SHAD-PARA-2".to_string()];
        let rep = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &neural,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &ids,
            "2026-11-22T00:00:00Z",
        )
        .expect("neural manual --stage-shadow succeeds unblocked");
        assert_eq!(rep.staged_mutation_ids.len(), 2);
        assert_eq!(
            neural.rej_body_queries.load(Ordering::SeqCst),
            1,
            "rejected node body must be embedded at most once across all requested IDs"
        );
        assert_eq!(neural.passage_calls.load(Ordering::SeqCst), 0);
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let first_mid = &rep.staged_mutation_ids[0];
            let second_mid = &rep.staged_mutation_ids[1];

            // First staged candidate attaches unpromoted `shadow_variant` siblings + `prior_rejection`.
            let row0 = get_hitl_mutation_row(&conn, first_mid).unwrap().unwrap();
            let rel0: Vec<ShadowRelatedEvidence> = serde_json::from_str(
                row0.related_candidates_json
                    .as_deref()
                    .expect("semantic prior_rejection and variant siblings must be attached"),
            )
            .unwrap();
            assert_eq!(rel0.len(), 3, "{rel0:?}");
            assert_eq!(rel0[0].kind.as_deref(), Some("shadow_variant"));
            assert_eq!(rel0[1].kind.as_deref(), Some("shadow_variant"));
            assert_eq!(rel0[2].kind.as_deref(), Some("prior_rejection"));
            assert_eq!(rel0[2].mutation_id.as_deref(), Some(rej_mid.as_str()));
            assert!(rel0[2].title.contains("not ready yet"), "{:?}", rel0[2]);

            // Second staged candidate in the same `--stage-shadow` run surfaces the first staged
            // candidate via `related_pending` (without duplicating it as `shadow_variant`), keeps
            // remaining unpromoted `SHAD-DET-ONLY` as `shadow_variant`, and attaches `prior_rejection`.
            let row1 = get_hitl_mutation_row(&conn, second_mid).unwrap().unwrap();
            let rel1: Vec<ShadowRelatedEvidence> = serde_json::from_str(
                row1.related_candidates_json
                    .as_deref()
                    .expect("second candidate must carry variant, prior_rejection, and related_pending"),
            )
            .unwrap();
            assert_eq!(rel1.len(), 3, "{rel1:?}");
            assert_eq!(rel1[0].kind.as_deref(), Some("shadow_variant"));
            assert!(rel1[0].uid.starts_with("SHADOW-VARIANT:SHAD-DET-ONLY:"), "{:?}", rel1[0]);
            assert_eq!(rel1[1].kind.as_deref(), Some("prior_rejection"));
            assert_eq!(rel1[1].mutation_id.as_deref(), Some(rej_mid.as_str()));
            assert_eq!(rel1[2].kind.as_deref(), Some("related_pending"));
            assert_eq!(rel1[2].mutation_id.as_deref(), Some(first_mid.as_str()));
        }

        // 2. Under DeterministicEmbedder (`!is_neural_e5()`): skips semantic paraphrase rejection
        //    checks cleanly (zero `prior_rejection`) while preserving zero-model Q8 `related_pending`
        //    links to already-staged sibling mutations.
        let det = DeterministicEmbedder::default();
        let det_rep = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &det,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &["SHAD-DET-ONLY".to_string()],
            "2026-11-22T00:00:00Z",
        )
        .expect("non-neural manual --stage-shadow succeeds");
        assert_eq!(det_rep.staged_mutation_ids.len(), 1);
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let row = get_hitl_mutation_row(&conn, &det_rep.staged_mutation_ids[0])
                .unwrap()
                .unwrap();
            let rel: Vec<ShadowRelatedEvidence> = serde_json::from_str(
                row.related_candidates_json
                    .as_deref()
                    .expect("zero-model Q8 related_pending siblings must attach"),
            )
            .unwrap();
            assert!(
                !rel.iter().any(|e| e.kind.as_deref() == Some("prior_rejection")),
                "non-neural embedder must skip semantic prior_rejection checks: {rel:?}"
            );
            assert!(
                rel.iter().all(|e| e.kind.as_deref() == Some("related_pending")),
                "expected strictly zero-model related_pending links: {rel:?}"
            );
            assert_eq!(rel.len(), 2, "{rel:?}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn consolidate_grouped_display_provenance_readonly_show_shadow_and_guarded_dismiss() {
        let (dir, ws, test_cortex_home, db_path, ns) = setup_workspace("display-show-dismiss");
        let foreign_ns = "ws:foreign-show-dismiss";
        let long_text = "Always enforce mutual TLS certificate verification on every internal gRPC service endpoint and never allow plaintext fallback in production.";
        assert!(long_text.len() > 96);

        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let q8 = encode_embedding_q8(&basis_vec(5)).unwrap();

            // Seed 1 stale provisional (Tier-1 finding), 1 multi-hit unpromoted shadow row,
            // 7 single-hit shadow rows (mix of verified and `unverified:cli-text`), 1 promoted
            // shadow row, 1 expired same-namespace row, and 1 foreign-namespace row.
            insert_node(
                &conn,
                &NewNode {
                    uid: "PROV-STALE-DISP".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "Stale provisional".to_string(),
                    body: "Stale rule body.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(90),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
            )
            .unwrap();

            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES
                 ('SHAD-MULTI-1', ?1, 'h-multi', ?3, 0.96, ?2, 'verified-sess-a', 'verified-sess-b', 2, NULL,
                  '2026-11-20T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-05T00:00:00Z'),
                 ('SHAD-PROM-LOCK', ?1, 'h-prom', 'Already promoted candidate.', 0.95, ?2, 'verified-sess-a', 'verified-sess-b', 2, 'HITL-SHADOW-LOCKED',
                  '2026-11-20T00:00:00Z', '2026-11-21T00:00:00Z', '2026-12-05T00:00:00Z'),
                 ('SHAD-EXP-SHOW', ?1, 'h-exp', 'Expired local shadow candidate.', 0.80, ?2, 'unverified:cli-text', 'unverified:cli-text', 1, NULL,
                  '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z'),
                 ('SHAD-FOREIGN-ONLY', ?4, 'h-for', 'Foreign tenant shadow candidate.', 0.99, ?2, 'verified-f', 'verified-f', 1, NULL,
                  '2026-11-20T00:00:00Z', '2026-11-20T00:00:00Z', '2026-12-05T00:00:00Z')",
                params![ns, q8, format!("{long_text}\x1b[31m"), foreign_ns],
            )
            .unwrap();

            for i in 0..7usize {
                let sess = if i % 2 == 0 {
                    "verified-sess-a"
                } else {
                    "unverified:cli-text"
                };
                let q8_one = encode_embedding_q8(&basis_vec(10 + i)).unwrap();
                conn.execute(
                    "INSERT INTO shadow_rule_candidates (
                         candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                         first_session_id, last_session_id, hit_count, promoted_mutation_id,
                         created_at, updated_at, expires_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, NULL,
                               '2026-11-22T00:00:00Z', '2026-11-22T00:00:00Z', '2026-12-06T00:00:00Z')",
                    params![
                        format!("SHAD-ONE-{i:02}"),
                        ns,
                        format!("h-one-{i:02}"),
                        format!("Single-hit rule candidate number {i} for display grouping."),
                        0.92 - (i as f64) * 0.01,
                        q8_one,
                        sess
                    ],
                )
                .unwrap();
            }
        }

        // 1. Read-only `--show-shadow`: full untruncated escaped text, provenance without raw
        //    session IDs, expired same-namespace row visible with `expired=true`, foreign/unknown
        //    identical diagnostic (zero BOLA oracle).
        let now_iso = "2026-11-25T00:00:00Z";
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let view = fetch_shadow_candidate_for_show(&conn, &ns, "SHAD-MULTI-1", now_iso)
                .expect("show active candidate");
            assert_eq!(view.hits, 2);
            assert!(view.verified);
            assert_eq!(view.provenance, "verified");
            assert!(!view.expired);
            assert!(view.text.contains(long_text));
            let detail = format_shadow_candidate_detail(&view);
            assert!(detail.contains(long_text));
            assert!(detail.contains("escaped 1 hidden/control"));
            assert!(!detail.contains("verified-sess-a"));

            let exp_view = fetch_shadow_candidate_for_show(&conn, &ns, "SHAD-EXP-SHOW", now_iso)
                .expect("read-only show reports expired same-ns row");
            assert!(exp_view.expired);
            assert!(!exp_view.verified);
            assert_eq!(exp_view.provenance, "unverified");

            let err_missing = fetch_shadow_candidate_for_show(&conn, &ns, "SHAD-NOPE", now_iso)
                .expect_err("missing ID fails");
            let err_foreign =
                fetch_shadow_candidate_for_show(&conn, &ns, "SHAD-FOREIGN-ONLY", now_iso)
                    .expect_err("foreign ID fails");
            assert_eq!(
                err_missing.replace("SHAD-NOPE", "<ID>"),
                err_foreign.replace("SHAD-FOREIGN-ONLY", "<ID>"),
                "missing and foreign --show-shadow errors must stay identical"
            );
        }

        // Unconditional subagent quarantine (`EXIT 78`) covers EVERY `consolidate` mode: bare
        // dry-run, `--all-shadow --json`, `--show-shadow`, and `--dismiss-shadow` (ahead of usage
        // validation, DB opens, and model loading).
        for sub_args in [
            ConsolidateArgs {
                workspace: Some(ws.clone()),
                db: Some(db_path.clone()),
                threshold: None,
                stage: false,
                stage_shadow: Vec::new(),
                all_shadow: false,
                show_shadow: None,
                dismiss_shadow: Vec::new(),
                json: true,
            },
            ConsolidateArgs {
                workspace: Some(ws.clone()),
                db: Some(db_path.clone()),
                threshold: None,
                stage: false,
                stage_shadow: Vec::new(),
                all_shadow: true,
                show_shadow: None,
                dismiss_shadow: Vec::new(),
                json: true,
            },
            ConsolidateArgs {
                workspace: Some(ws.clone()),
                db: Some(db_path.clone()),
                threshold: None,
                stage: false,
                stage_shadow: Vec::new(),
                all_shadow: false,
                show_shadow: Some("SHAD-MULTI-1".to_string()),
                dismiss_shadow: Vec::new(),
                json: true,
            },
            ConsolidateArgs {
                workspace: Some(ws.clone()),
                db: Some(db_path.clone()),
                threshold: None,
                stage: false,
                stage_shadow: Vec::new(),
                all_shadow: false,
                show_shadow: None,
                dismiss_shadow: vec!["   ".to_string()],
                json: true,
            },
        ] {
            let sub_code = run_consolidate_cli_args_with_context(
                sub_args,
                ConsolidateCliContext {
                    cortex_home_override: Some(&test_cortex_home),
                    origin_trace_opt: Some("subagent-all-modes-blocked"),
                    now_iso,
                    emit_json: true,
                },
            );
            assert_eq!(
                sub_code,
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                "every consolidate mode must fail closed with EXIT 78 in subagent sessions"
            );
        }

        // Verify `--show-shadow` succeeds cleanly under active `SqliteOnlyZeroModel` runtime guard.
        let show_args = ConsolidateArgs {
            workspace: Some(ws.clone()),
            db: Some(db_path.clone()),
            threshold: None,
            stage: false,
            stage_shadow: Vec::new(),
            all_shadow: false,
            show_shadow: Some("SHAD-MULTI-1".to_string()),
            dismiss_shadow: Vec::new(),
            json: true,
        };
        assert_eq!(
            crate::cli::Commands::Consolidate(show_args.clone()).init_policy(),
            crate::runtime_init::CommandInitPolicy::SqliteOnlyZeroModel
        );
        let show_code = {
            let gate = crate::runtime_init::SubcommandLazyResource::<()>::new(
                crate::runtime_init::CommandInitPolicy::SqliteOnlyZeroModel,
            );
            let _scoped = gate.enter_scoped_policy();
            run_consolidate_cli_args_with_context(
                show_args,
                ConsolidateCliContext {
                    cortex_home_override: Some(&test_cortex_home),
                    origin_trace_opt: None,
                    now_iso,
                    emit_json: true,
                },
            )
        };
        assert_eq!(show_code, ExitCode::from(EXIT_OK));

        // Empty `--show-shadow` fails with usage error (EXIT 64); symlinked leaf `--db`,
        // symlinked parent directory, and symlinked `-wal` sidecar all fail closed with EXIT 78.
        let empty_show = run_consolidate_cli_args_with_context(
            ConsolidateArgs {
                workspace: Some(ws.clone()),
                db: Some(db_path.clone()),
                threshold: None,
                stage: false,
                stage_shadow: Vec::new(),
                all_shadow: false,
                show_shadow: Some("   ".to_string()),
                dismiss_shadow: Vec::new(),
                json: true,
            },
            ConsolidateCliContext {
                cortex_home_override: Some(&test_cortex_home),
                origin_trace_opt: None,
                now_iso,
                emit_json: true,
            },
        );
        assert_eq!(empty_show, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        #[cfg(unix)]
        {
            let sym_db = dir.join("symlink-cortex.sqlite");
            std::os::unix::fs::symlink(&db_path, &sym_db).unwrap();
            let sym_parent = dir.join("evil-symlink-parent");
            std::os::unix::fs::symlink(db_path.parent().unwrap(), &sym_parent).unwrap();
            let via_sym_parent = sym_parent.join(db_path.file_name().unwrap());
            let parent_traversal = db_path
                .parent()
                .unwrap()
                .join("sub")
                .join("..")
                .join(db_path.file_name().unwrap());

            for bad_db in [sym_db, via_sym_parent, parent_traversal] {
                let sym_show = run_consolidate_cli_args_with_context(
                    ConsolidateArgs {
                        workspace: Some(ws.clone()),
                        db: Some(bad_db.clone()),
                        threshold: None,
                        stage: false,
                        stage_shadow: Vec::new(),
                        all_shadow: false,
                        show_shadow: Some("SHAD-MULTI-1".to_string()),
                        dismiss_shadow: Vec::new(),
                        json: true,
                    },
                    ConsolidateCliContext {
                        cortex_home_override: Some(&test_cortex_home),
                        origin_trace_opt: None,
                        now_iso,
                        emit_json: true,
                    },
                );
                assert_eq!(sym_show, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

                let sym_dismiss = run_consolidate_cli_args_with_context(
                    ConsolidateArgs {
                        workspace: Some(ws.clone()),
                        db: Some(bad_db.clone()),
                        threshold: None,
                        stage: false,
                        stage_shadow: Vec::new(),
                        all_shadow: false,
                        show_shadow: None,
                        dismiss_shadow: vec!["SHAD-ONE-00".to_string()],
                        json: true,
                    },
                    ConsolidateCliContext {
                        cortex_home_override: Some(&test_cortex_home),
                        origin_trace_opt: None,
                        now_iso,
                        emit_json: true,
                    },
                );
                assert_eq!(sym_dismiss, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }

            // Symlinked `-wal` and `-journal` sidecars fail closed with EXIT 78 on both
            // `--show-shadow` and `--dismiss-shadow`.
            for sidecar_suffix in ["-wal", "-journal"] {
                let sidecar_dir = dir.join(format!("sidecar-test{}", sidecar_suffix));
                fs::create_dir_all(&sidecar_dir).unwrap();
                let sidecar_db = sidecar_dir.join("cortex.sqlite");
                fs::copy(&db_path, &sidecar_db).unwrap();
                let decoy = sidecar_dir.join("decoy.sidecar");
                fs::write(&decoy, b"decoy").unwrap();
                let sym_sidecar = sidecar_dir.join(format!("cortex.sqlite{sidecar_suffix}"));
                std::os::unix::fs::symlink(&decoy, &sym_sidecar).unwrap();
                let sc_show = run_consolidate_cli_args_with_context(
                    ConsolidateArgs {
                        workspace: Some(ws.clone()),
                        db: Some(sidecar_db.clone()),
                        threshold: None,
                        stage: false,
                        stage_shadow: Vec::new(),
                        all_shadow: false,
                        show_shadow: Some("SHAD-MULTI-1".to_string()),
                        dismiss_shadow: Vec::new(),
                        json: true,
                    },
                    ConsolidateCliContext {
                        cortex_home_override: Some(&test_cortex_home),
                        origin_trace_opt: None,
                        now_iso,
                        emit_json: true,
                    },
                );
                assert_eq!(sc_show, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
                let sc_dismiss = run_consolidate_cli_args_with_context(
                    ConsolidateArgs {
                        workspace: Some(ws.clone()),
                        db: Some(sidecar_db),
                        threshold: None,
                        stage: false,
                        stage_shadow: Vec::new(),
                        all_shadow: false,
                        show_shadow: None,
                        dismiss_shadow: vec!["SHAD-ONE-00".to_string()],
                        json: true,
                    },
                    ConsolidateCliContext {
                        cortex_home_override: Some(&test_cortex_home),
                        origin_trace_opt: None,
                        now_iso,
                        emit_json: true,
                    },
                );
                assert_eq!(sc_dismiss, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
        }

        // 2. Grouped human display: Tier-1 before Tier-2, multi-hit before single-hit, collapse
        //    excess `hits=1` rows after top 5 unless `--all-shadow`, while `--json` keeps all rows.
        //    Also cover 0-item and exact-5 boundary formatting + terminal escape safety.
        let empty_rep = ConsolidateReport {
            ok: true,
            dry_run: true,
            similarity_threshold: DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            scanned_nodes: 0,
            pairwise_truncated: false,
            shadow_pruned: 0,
            shadow_expired: 0,
            shadow_active: 0,
            shadow_review_outcomes: ShadowReviewOutcomes::default(),
            candidates: Vec::new(),
            staged_mutation_ids: Vec::new(),
            now_iso: now_iso.to_string(),
        };
        let empty_human = format_consolidate_human_report(&empty_rep, false);
        assert!(!empty_human.contains("Consolidation findings"));
        assert!(!empty_human.contains("Tier-2 shadow buffer"));

        let det = DeterministicEmbedder::default();
        let dry_rep = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &det,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("dry-run consolidate");
        assert!(dry_rep.dry_run);
        assert_eq!(
            dry_rep.candidates.iter().filter(|c| c.kind == "shadow_candidate").count(),
            8,
            "JSON report must keep all 8 unpromoted shadow candidates"
        );
        let compact = format_consolidate_human_report(&dry_rep, false);
        let tier1_pos = compact.find("Consolidation findings (1):").expect("Tier-1 header");
        let tier2_pos = compact.find("Tier-2 shadow buffer (8 unpromoted; 1 multi-hit, 7 single-hit):").expect("Tier-2 header");
        let multi_pos = compact.find("SHAD-MULTI-1").expect("multi-hit shown");
        let one00_pos = compact.find("SHAD-ONE-00").expect("top single-hit shown");
        assert!(tier1_pos < tier2_pos && tier2_pos < multi_pos && multi_pos < one00_pos);
        assert!(compact.contains("source=verified") && compact.contains("source=unverified"));
        assert!(compact.contains("... and 2 more uncorroborated (hits=1) shadow candidate(s) (1 verified, 1 unverified;"));
        assert!(!compact.contains("SHAD-ONE-05") && !compact.contains("SHAD-ONE-06"));
        assert!(!compact.contains('\x1b'), "raw ESC control sequences must be escaped in stdout");
        let full = format_consolidate_human_report(&dry_rep, true);
        assert!(full.contains("SHAD-ONE-05") && full.contains("SHAD-ONE-06"));
        assert!(!full.contains("... and "));

        // 3. Zero-model SQLite-only `--dismiss-shadow`: validation catches >16/empty/duplicate IDs,
        //    conflicting flags fail closed, expired/promoted/foreign/unknown IDs roll back
        //    atomically, valid unpromoted IDs delete cleanly without loading any model weights or
        //    touching Tier-1 nodes, and exact 16-ID boundary succeeds cleanly.
        let seventeen: Vec<String> = (0..17).map(|i| format!("SHAD-D-{i:02}")).collect();
        assert!(validate_dismiss_shadow_ids(&seventeen).is_err());
        assert!(validate_dismiss_shadow_ids(&["SHAD-A".into(), " SHAD-A ".into()]).is_err());
        assert!(validate_dismiss_shadow_ids(&["  ".into()]).is_err());

        // Programmatic conflicting flags (`--dismiss-shadow` + `--stage`) fail closed with EXIT 64.
        let conflict_dismiss = run_consolidate_cli_args_with_context(
            ConsolidateArgs {
                workspace: Some(ws.clone()),
                db: Some(db_path.clone()),
                threshold: None,
                stage: true,
                stage_shadow: Vec::new(),
                all_shadow: false,
                show_shadow: None,
                dismiss_shadow: vec!["SHAD-ONE-05".to_string()],
                json: true,
            },
            ConsolidateCliContext {
                cortex_home_override: Some(&test_cortex_home),
                origin_trace_opt: None,
                now_iso,
                emit_json: true,
            },
        );
        assert_eq!(conflict_dismiss, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));

        // Seed a fresh expired same-namespace row to test atomic rollback + prune on `--dismiss-shadow`.
        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let q8 = encode_embedding_q8(&basis_vec(6)).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES ('SHAD-EXP-DISM', ?1, 'h-exp-dism', 'Expired dismiss target.', 0.80, ?2,
                           'verified-sess-a', 'verified-sess-a', 1, NULL,
                           '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
                params![ns, q8],
            )
            .unwrap();
        }

        for (bad_id, expected_err) in [
            ("SHAD-EXP-DISM", "expired"),
            ("SHAD-PROM-LOCK", "already-promoted"),
            ("SHAD-FOREIGN-ONLY", "unknown or out-of-namespace"),
            ("SHAD-DOES-NOT-EXIST", "unknown or out-of-namespace"),
        ] {
            let err = execute_dismiss_shadow_for_workspace(
                &ws,
                &db_path,
                &["SHAD-ONE-00".to_string(), bad_id.to_string()],
                now_iso,
            )
            .expect_err("invalid dismiss pair must roll back atomically");
            assert!(err.contains(expected_err), "expected {expected_err} in {err}");
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-ONE-00")
                    .unwrap()
                    .is_some(),
                "atomic rollback must preserve first valid ID on failure against {bad_id}"
            );
            assert!(
                get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-EXP-DISM")
                    .unwrap()
                    .is_some(),
                "atomic rollback must not prune expired rows on failure against {bad_id}"
            );
        }

        // Valid zero-model `--dismiss-shadow` deletes 2 rows AND prunes both expired rows (the
        // initial expired row preserved by strictly read-only dry-run + `SHAD-EXP-DISM`) without
        // loading any embedder or staging any Tier-1 HITL mutations; subsequent dry-run consolidate
        // leaves exact 5 single-hit rows (boundary: no `... and` collapse line).
        let dismiss_rep = execute_dismiss_shadow_for_workspace(
            &ws,
            &db_path,
            &["SHAD-ONE-05".to_string(), "SHAD-ONE-06".to_string()],
            now_iso,
        )
        .expect("valid zero-model --dismiss-shadow succeeds");
        assert!(!dismiss_rep.dry_run, "--dismiss-shadow must set dry_run=false");
        assert_eq!(dismiss_rep.shadow_pruned, 2);
        assert_eq!(dismiss_rep.shadow_active, 7); // 1 promoted + 1 multi-hit + 5 single-hit
        assert_eq!(dismiss_rep.shadow_unpromoted, 6);
        assert_eq!(
            dismiss_rep.dismissed_shadow_ids,
            vec!["SHAD-ONE-05".to_string(), "SHAD-ONE-06".to_string()]
        );
        let dismiss_human = format_dismiss_shadow_report(&dismiss_rep);
        assert!(dismiss_human.contains("cortex consolidate (--dismiss-shadow): dismissed 2 shadow candidate(s)"));
        assert!(dismiss_human.contains("SHAD-ONE-05") && dismiss_human.contains("SHAD-ONE-06"));
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert!(get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-ONE-05").unwrap().is_none());
            assert!(get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-EXP-DISM").unwrap().is_none());
            assert!(get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-PROM-LOCK").unwrap().is_some());
            assert!(get_shadow_candidate_by_namespace_and_id(&conn, foreign_ns, "SHAD-FOREIGN-ONLY").unwrap().is_some());
            assert!(list_pending_hitl_mutations(&conn, 20).unwrap().is_empty());
        }

        // Exact 5 single-hit boundary renders without collapse summary line.
        let post_dismiss_dry = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &det,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("post-dismiss dry-run");
        let post_dismiss_human = format_consolidate_human_report(&post_dismiss_dry, false);
        assert!(
            !post_dismiss_human.contains("... and "),
            "exact 5 single-hit rows must render without collapse summary: {post_dismiss_human}"
        );

        // Exact 16-ID `--dismiss-shadow` boundary succeeds cleanly via the zero-model CLI path
        // even with an empty `cortex_home_override` containing zero model weights.
        let mut batch16 = Vec::new();
        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let q8 = encode_embedding_q8(&basis_vec(7)).unwrap();
            for i in 0..MAX_STAGE_SHADOW_IDS {
                let cid = format!("SHAD-B16-{i:02}");
                conn.execute(
                    "INSERT INTO shadow_rule_candidates (
                         candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                         first_session_id, last_session_id, hit_count, promoted_mutation_id,
                         created_at, updated_at, expires_at
                     ) VALUES (?1, ?2, ?3, 'Batch 16 dismiss target.', 0.75, ?4,
                               'verified-sess-a', 'verified-sess-a', 1, NULL,
                               '2026-11-22T00:00:00Z', '2026-11-22T00:00:00Z', '2026-12-06T00:00:00Z')",
                    params![cid, ns, format!("h-b16-{i:02}"), q8],
                )
                .unwrap();
                batch16.push(cid);
            }
        }
        let empty_models_home = dir.join("empty-zero-model-home");
        fs::create_dir_all(&empty_models_home).unwrap();
        let b16_args = ConsolidateArgs {
            workspace: Some(ws.clone()),
            db: Some(db_path.clone()),
            threshold: None,
            stage: false,
            stage_shadow: Vec::new(),
            all_shadow: false,
            show_shadow: None,
            dismiss_shadow: batch16,
            json: true,
        };
        assert_eq!(
            crate::cli::Commands::Consolidate(b16_args.clone()).init_policy(),
            crate::runtime_init::CommandInitPolicy::SqliteOnlyZeroModel
        );
        let b16_cli_code = {
            let gate = crate::runtime_init::SubcommandLazyResource::<()>::new(
                crate::runtime_init::CommandInitPolicy::SqliteOnlyZeroModel,
            );
            let _scoped = gate.enter_scoped_policy();
            run_consolidate_cli_args_with_context(
                b16_args,
                ConsolidateCliContext {
                    cortex_home_override: Some(&empty_models_home),
                    origin_trace_opt: None,
                    now_iso,
                    emit_json: true,
                },
            )
        };
        assert_eq!(b16_cli_code, ExitCode::from(EXIT_OK));
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            assert!(get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-B16-00").unwrap().is_none());
            assert!(get_shadow_candidate_by_namespace_and_id(&conn, &ns, "SHAD-B16-15").unwrap().is_none());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dry_run_reuses_mac_verified_snapshot_never_creates_key_and_shadow_flags_skip_pairwise() {
        use cortex_core::rcu::{
            ActiveSnapshot, DeltaOverlay, IndexedNode, load_or_create_snapshot_key,
            write_verified_snapshot,
        };
        use std::sync::Arc;
        use std::sync::atomic::AtomicUsize;

        struct CountingDetEmbedder {
            inner: DeterministicEmbedder,
            passage_calls: AtomicUsize,
        }
        impl Embedder for CountingDetEmbedder {
            fn model_id(&self) -> &str {
                self.inner.model_id()
            }
            fn embed_query(&self, query: &str) -> Vec<f32> {
                self.inner.embed_query(query)
            }
            fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
                self.passage_calls.fetch_add(1, Ordering::Relaxed);
                self.inner.embed_passage(title, body)
            }
        }

        let (dir, ws, _ch, db_path, ns) = setup_workspace("ro-snapshot-reuse");
        let now_iso = "2026-11-27T12:00:00Z";
        let det = DeterministicEmbedder::default();
        let test_att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "test-reviewer".to_string(),
        };

        let (rec1, rec2) = {
            let pool = SqlitePool::open_cortex(&db_path, 1).expect("open db");
            let conn = pool.acquire().expect("conn");
            let r1 = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "RULE-SNAP-A".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "SQL Bind Rule A".to_string(),
                    body: "Always use bound SQL parameters for auth queries.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(det.model_id().to_string()),
                    valid_from: "2026-11-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-01T00:00:00Z".to_string(),
                },
                &test_att,
            )
            .expect("seed rule A");
            let r2 = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "RULE-SNAP-B".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Rule,
                    title: "TLS Strict Rule B".to_string(),
                    body: "Never disable TLS certificate validation on payment webhooks."
                        .to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(det.model_id().to_string()),
                    valid_from: "2026-11-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-01T00:00:00Z".to_string(),
                },
                &test_att,
            )
            .expect("seed rule B");
            let q8 = encode_embedding_q8(&basis_vec(4)).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES ('SHAD-ACT-RO', ?1, 'h-act-ro', 'Keep error payloads sanitized.', 0.88, ?2,
                           'verified-s1', 'verified-s2', 2, NULL,
                           '2026-11-25T00:00:00Z', '2026-11-25T00:00:00Z', '2026-12-09T00:00:00Z')",
                params![ns, q8],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES ('SHAD-EXP-RO', ?1, 'h-exp-ro', 'Old expired shadow.', 0.77, ?2,
                           'verified-s1', 'verified-s1', 1, NULL,
                           '2026-11-01T00:00:00Z', '2026-11-01T00:00:00Z', '2026-11-15T00:00:00Z')",
                params![ns, q8],
            )
            .unwrap();
            (r1, r2)
        };

        let key_path = dir.join("snapshot.key");
        let snap_path = dir.join("snapshot.bin");
        assert!(!key_path.exists());

        // 1. Dry-run without snapshot.bin never creates snapshot.key, reports shadow_expired=1,
        //    shadow_pruned=0, and embeds both nodes via fallback.
        let emb1 = CountingDetEmbedder {
            inner: DeterministicEmbedder::default(),
            passage_calls: AtomicUsize::new(0),
        };
        let rep1 = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &emb1,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("dry-run without snapshot");
        assert!(!key_path.exists(), "dry-run must NEVER create snapshot.key");
        assert_eq!(rep1.shadow_pruned, 0);
        assert_eq!(rep1.shadow_expired, 1);
        assert_eq!(emb1.passage_calls.load(Ordering::Relaxed), 2);

        // 2. Write a MAC-verified CXSNAP37 snapshot covering rec1 & rec2 -> dry-run reuses both
        //    vectors with ZERO `embed_passage` calls!
        let key = load_or_create_snapshot_key(&key_path).expect("create key");
        let v1 = det.embed_passage(&rec1.title, &rec1.body);
        let v2 = det.embed_passage(&rec2.title, &rec2.body);
        let snap = ActiveSnapshot::build(
            1,
            rec2.wal_seq.max(0) as u64,
            det.model_id().to_string(),
            v1.len(),
            vec![
                (IndexedNode::from_record(&rec1), v1.clone()),
                (IndexedNode::from_record(&rec2), v2),
            ],
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );
        write_verified_snapshot(&snap_path, &key, &snap).expect("write verified snapshot");

        let emb2 = CountingDetEmbedder {
            inner: DeterministicEmbedder::default(),
            passage_calls: AtomicUsize::new(0),
        };
        let rep2 = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &emb2,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("dry-run with verified snapshot");
        assert_eq!(
            emb2.passage_calls.load(Ordering::Relaxed),
            0,
            "all nodes matched (rowid_id, wal_seq) in verified snapshot.bin -> 0 re-embeds"
        );
        assert_eq!(rep2.scanned_nodes, 2);

        // 3. Stale wal_seq for rec2 (only rec1 matches snapshot) -> re-embeds ONLY rec2 (1 call).
        let snap_partial = ActiveSnapshot::build(
            2,
            rec1.wal_seq.max(0) as u64,
            det.model_id().to_string(),
            v1.len(),
            vec![(IndexedNode::from_record(&rec1), v1)],
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );
        write_verified_snapshot(&snap_path, &key, &snap_partial).expect("write partial snapshot");
        let emb3 = CountingDetEmbedder {
            inner: DeterministicEmbedder::default(),
            passage_calls: AtomicUsize::new(0),
        };
        let _ = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &emb3,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("dry-run with partial snapshot");
        assert_eq!(emb3.passage_calls.load(Ordering::Relaxed), 1);

        // 4. Tampered snapshot.bin (1-bit flip) fails MAC verification and falls back to live embedding.
        let mut raw = fs::read(&snap_path).expect("read snap");
        let idx = raw.len() - 1;
        raw[idx] ^= 0x01;
        fs::write(&snap_path, &raw).expect("write tampered snap");
        let emb4 = CountingDetEmbedder {
            inner: DeterministicEmbedder::default(),
            passage_calls: AtomicUsize::new(0),
        };
        let _ = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &emb4,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[],
            now_iso,
        )
        .expect("dry-run fallback on tampered snapshot");
        assert_eq!(emb4.passage_calls.load(Ordering::Relaxed), 2);

        // 5. Shadow-only `--all-shadow` runs strictly `SqliteOnlyZeroModel` read-only with empty model home.
        let empty_models_home = dir.join("empty-models-all-shadow");
        fs::create_dir_all(&empty_models_home).unwrap();
        let all_shadow_args = ConsolidateArgs {
            workspace: Some(ws.clone()),
            db: Some(db_path.clone()),
            threshold: None,
            stage: false,
            stage_shadow: Vec::new(),
            all_shadow: true,
            show_shadow: None,
            dismiss_shadow: Vec::new(),
            json: true,
        };
        assert_eq!(
            crate::cli::Commands::Consolidate(all_shadow_args.clone()).init_policy(),
            crate::runtime_init::CommandInitPolicy::SqliteOnlyZeroModel
        );
        let all_shadow_code = {
            let gate = crate::runtime_init::SubcommandLazyResource::<()>::new(
                crate::runtime_init::CommandInitPolicy::SqliteOnlyZeroModel,
            );
            let _scoped = gate.enter_scoped_policy();
            run_consolidate_cli_args_with_context(
                all_shadow_args,
                ConsolidateCliContext {
                    cortex_home_override: Some(&empty_models_home),
                    origin_trace_opt: None,
                    now_iso,
                    emit_json: true,
                },
            )
        };
        assert_eq!(all_shadow_code, ExitCode::from(EXIT_OK));

        // 6. `--stage-shadow` without `--stage` skips Tier-1 pairwise node scans (`scanned_nodes=0`).
        let emb5 = CountingDetEmbedder {
            inner: DeterministicEmbedder::default(),
            passage_calls: AtomicUsize::new(0),
        };
        let stage_shadow_rep = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &emb5,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &["SHAD-ACT-RO".to_string()],
            now_iso,
        )
        .expect("--stage-shadow without --stage");
        assert_eq!(stage_shadow_rep.scanned_nodes, 0);
        assert_eq!(emb5.passage_calls.load(Ordering::Relaxed), 0);
        assert_eq!(stage_shadow_rep.shadow_pruned, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consolidate_show_and_stage_shadow_variant_siblings_overflow_prior_rejection_and_adr_units() {
        use cortex_core::db::nodes::insert_node_attested;
        use cortex_core::db::shadow_ops::{
            ShadowPromotionRequest, ShadowPromotionResult, ShadowRelatedEvidence,
            encode_embedding_q8, stage_shadow_promotion,
        };
        use cortex_core::tensor::{E5_HIDDEN_SIZE, MODEL_ID_CANDLE_F16};
        use cortex_core::ApprovalAttestation;

        let (dir, ws, _home, db_path, ns) = setup_workspace("variant-evidence-overflow");
        let now_iso = "2026-11-22T00:00:00Z";
        let mut emb = vec![0.0f32; E5_HIDDEN_SIZE];
        emb[0] = 1.0;
        let q8 = encode_embedding_q8(&emb).unwrap();

        let (rej_mid, prim_id) = {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let att = ApprovalAttestation::TestSynthetic {
                reviewer_id: "lead".to_string(),
            };

            // Seed 1 checkout-gateway ADR (`30s`) matching `SHAD-PRIM`'s topic + 4 payment-api
            // ADRs (`30s`) matching strictly `SHAD-VAR-1`'s topic (`5000ms` vs `30s`) so combined
            // primary+variant scanning hits 5 active ADRs and proves the unified cap of 4.
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-GW-01".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Decision,
                    title: "Checkout Gateway Timeout".to_string(),
                    body: "Checkout gateway calls must enforce a 30s ceiling.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                    valid_from: "2026-11-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();
            for i in 1..=4usize {
                insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: format!("ADR-PAY-{i:02}"),
                        namespace: ns.clone(),
                        node_type: NodeType::Decision,
                        title: format!("Payment API Deadline {i}"),
                        body: "Payment api deadline for client requests is 30s.".to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Shareable),
                        model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                        valid_from: "2026-11-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-11-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .unwrap();
            }

            // Seed a prior rejection matching ONLY the top variant sibling's dedup_hash (`h-var-1`),
            // NOT the primary row's dedup_hash (`h-prim`).
            let mid = match stage_shadow_promotion(
                &conn,
                &ShadowPromotionRequest {
                    namespace: &ns,
                    dedup_hash: "h-var-1",
                    text: "Payment api deadline for client requests must stay at 5000ms.",
                    model_id: MODEL_ID_CANDLE_F16,
                    actor: "shadow_buffer_corroboration",
                    reason: "prior variant rejection",
                    related_candidates_json: None,
                    now_iso: "2026-11-10T00:00:00Z",
                },
            )
            .unwrap()
            {
                ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                other => panic!("expected Created, got {other:?}"),
            };
            assert!(
                reject_hitl_mutation(&conn, &mid, "2026-11-11T00:00:00Z", "too aggressive")
                    .unwrap()
            );

            // Primary shadow candidate carries `5000ms` on checkout gateway (no hidden chars).
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES
                 ('SHAD-PRIM', ?1, 'h-prim', 'Checkout gateway calls must enforce a 5000ms ceiling.', 0.90, ?2,
                  'vt:000000000000000000000000', 'vt:000000000000000000000000', 1, NULL,
                  '2026-11-15T00:00:00Z', '2026-11-15T00:00:00Z', '2026-12-05T00:00:00Z')",
                params![ns, &q8],
            )
            .unwrap();

            // 5 distinct-session unit-compatible (`5000ms`) variant siblings (`> MAX_SHADOW_VARIANT_SIBLINGS = 4`):
            // - SHAD-VAR-1 overlaps `ADR-PAY-*` (`payment api deadline`) + matches prior rejection hash `h-var-1`
            // - SHAD-VAR-2 carries a hidden Unicode BiDi override (`\u{202E}`) strictly inside the variant text
            for (idx, (cid, hash, text, sess)) in [
                (
                    "SHAD-VAR-1",
                    "h-var-1",
                    "Payment api deadline for client requests must stay at 5000ms.",
                    "vt:111111111111111111111111",
                ),
                (
                    "SHAD-VAR-2",
                    "h-var-2",
                    "Always bound gateway latency\u{202E} at 5000ms across services.",
                    "vt:222222222222222222222222",
                ),
                (
                    "SHAD-VAR-3",
                    "h-var-3",
                    "Never leave checkout gateway calls without 5000ms deadlines.",
                    "vt:333333333333333333333333",
                ),
                (
                    "SHAD-VAR-4",
                    "h-var-4",
                    "Enforce strict 5000ms per-hop gateway deadline propagation.",
                    "vt:444444444444444444444444",
                ),
                (
                    "SHAD-VAR-5",
                    "h-var-5",
                    "Reject unbudgeted gateway requests exceeding 5000ms at entry.",
                    "vt:555555555555555555555555",
                ),
            ]
            .iter()
            .enumerate()
            {
                conn.execute(
                    "INSERT INTO shadow_rule_candidates (
                         candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                         first_session_id, last_session_id, hit_count, promoted_mutation_id,
                         created_at, updated_at, expires_at
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, 1, NULL,
                               '2026-11-16T00:00:00Z', '2026-11-16T00:00:00Z', '2026-12-05T00:00:00Z')",
                    params![cid, ns, hash, text, 0.88 - (idx as f64) * 0.01, &q8, sess],
                )
                .unwrap();
            }
            (mid, "SHAD-PRIM".to_string())
        };

        // 1. `--show-shadow` populates `effective_hits = 6`, all 5 `variant_siblings`, emits
        //    escaped variant text + hidden-char warning BEFORE body, and omits raw session IDs/hashes.
        let view = {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            crate::commands::consolidate_shadow::fetch_shadow_candidate_for_show(
                &conn, &ns, &prim_id, now_iso,
            )
            .expect("show shadow")
        };
        assert_eq!(view.hits, 1);
        assert_eq!(view.effective_hits, Some(6));
        assert_eq!(view.variant_siblings.len(), 5);
        let view_json = serde_json::to_string(&view).unwrap();
        assert!(!view_json.contains("vt:111111"));
        assert!(!view_json.contains("h-var-1"));
        let rendered = crate::commands::consolidate_display::format_shadow_candidate_detail(&view);
        let warn_pos = rendered
            .find("warning:    escaped 1 hidden/control terminal character(s)")
            .expect("hidden-char warning must appear for variant-only bidi char");
        let text_pos = rendered
            .find("  text:       ")
            .expect("text line must appear");
        assert!(warn_pos < text_pos, "warning must precede candidate body:\n{rendered}");
        assert!(rendered.contains("hits:       1 (effective=6)"), "{rendered}");
        assert!(rendered.contains("<U+202E>"), "{rendered}");
        assert!(!rendered.contains('\u{202E}'), "{rendered}");
        assert!(rendered.contains("variants (5):"), "{rendered}");

        // 2. `--stage-shadow SHAD-PRIM`: attaches 4 `shadow_variant` entries (overflow noted in
        //    reason as `variants=5 shown_variants=4`), top-variant `prior_rejection`, and 4
        //    `adr_unit_conflict` entries triggered strictly by `SHAD-VAR-1`'s `5s` unit!
        let det = DeterministicEmbedder::default();
        let stage_rep = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &det,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &[prim_id],
            now_iso,
        )
        .expect("stage shadow with variants");
        assert_eq!(stage_rep.staged_mutation_ids.len(), 1);
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let row = get_hitl_mutation_row(&conn, &stage_rep.staged_mutation_ids[0])
                .unwrap()
                .unwrap();
            assert!(
                row.reason.contains("variants=5 shown_variants=4"),
                "reason must record variant overflow: {}",
                row.reason
            );
            assert!(row.reason.contains("hits=6 corroborated=true"), "{}", row.reason);
            let rel: Vec<ShadowRelatedEvidence> = serde_json::from_str(
                row.related_candidates_json
                    .as_deref()
                    .expect("governance evidence must be attached"),
            )
            .unwrap();
            let variants: Vec<_> = rel
                .iter()
                .filter(|e| e.kind.as_deref() == Some("shadow_variant"))
                .collect();
            let priors: Vec<_> = rel
                .iter()
                .filter(|e| e.kind.as_deref() == Some("prior_rejection"))
                .collect();
            let unit_confs: Vec<_> = rel
                .iter()
                .filter(|e| e.kind.as_deref() == Some("adr_unit_conflict"))
                .collect();
            assert_eq!(variants.len(), 4, "shadow_variant cap is 4: {rel:?}");
            assert_eq!(priors.len(), 1, "top variant prior_rejection must attach: {rel:?}");
            assert_eq!(priors[0].mutation_id.as_deref(), Some(rej_mid.as_str()));
            assert_eq!(
                unit_confs.len(),
                4,
                "single-query adr_unit_conflict must scan primary + variant texts and cap at 4: {rel:?}"
            );
            assert!(
                unit_confs.iter().any(|e| e.uid == "ADR-GW-01")
                    && unit_confs.iter().any(|e| e.uid == "ADR-PAY-01"),
                "must surface conflicts from both primary (ADR-GW-01) and variant sibling (ADR-PAY-01): {unit_confs:?}"
            );
            // Canonical governance-critical-first order: shadow_variant -> prior_rejection -> adr_unit_conflict
            assert_eq!(rel[0].kind.as_deref(), Some("shadow_variant"));
            assert_eq!(rel[3].kind.as_deref(), Some("shadow_variant"));
            assert_eq!(rel[4].kind.as_deref(), Some("prior_rejection"));
            assert_eq!(rel[5].kind.as_deref(), Some("adr_unit_conflict"));
        }
        // Newly staged candidate `SHAD-PRIM` must not remain in the returned unpromoted report.
        assert!(
            !stage_rep
                .candidates
                .iter()
                .any(|c| c.kind == "shadow_candidate" && c.primary_uid == "SHAD-PRIM"),
            "just-staged candidate must be excluded from post-stage unpromoted list"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn consolidate_256_promoted_rows_never_truncate_unpromoted_and_legacy_unverified_not_corroborated() {
        use cortex_core::db::shadow_ops::encode_embedding_q8;
        use cortex_core::tensor::E5_HIDDEN_SIZE;

        let (dir, ws, _home, db_path, ns) = setup_workspace("promoted-256-and-legacy-unv");
        let now_iso = "2026-11-22T00:00:00Z";
        let mut emb_a = vec![0.0f32; E5_HIDDEN_SIZE];
        emb_a[0] = 1.0;
        let q8_a = encode_embedding_q8(&emb_a).unwrap();
        let mut emb_b = vec![0.0f32; E5_HIDDEN_SIZE];
        emb_b[1] = 1.0;
        let q8_b = encode_embedding_q8(&emb_b).unwrap();

        {
            let pool = SqlitePool::open_cortex(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            // Seed 256 active promoted rows (`hit_count = 5`) + 2 unpromoted verified variant
            // siblings (`hit_count = 1`) + 1 legacy unverified `hit_count = 2` row.
            for i in 0..SHADOW_MAX_ROWS_PER_NAMESPACE {
                conn.execute(
                    "INSERT INTO shadow_rule_candidates (
                         candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                         first_session_id, last_session_id, hit_count, promoted_mutation_id,
                         created_at, updated_at, expires_at
                     ) VALUES (?1, ?2, ?3, 'Already promoted row.', 0.99, ?4,
                               'vt:111111111111111111111111', 'vt:222222222222222222222222',
                               5, ?5, '2026-11-01T00:00:00Z', '2026-11-10T00:00:00Z',
                               '2026-12-05T00:00:00Z')",
                    params![
                        format!("SHAD-PROM-{i:03}"),
                        ns,
                        format!("hp-{i:03}"),
                        &q8_b,
                        format!("HITL-PROM-{i:03}")
                    ],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES
                 ('SHAD-UNP-V1', ?1, 'huv-1', 'Always validate JWT audience claims.', 0.72, ?2,
                  'vt:aaaaaaaaaaaaaaaaaaaaaaaa', 'vt:aaaaaaaaaaaaaaaaaaaaaaaa', 1, NULL,
                  '2026-11-12T00:00:00Z', '2026-11-12T00:00:00Z', '2026-12-05T00:00:00Z'),
                 ('SHAD-UNP-V2', ?1, 'huv-2', 'JWT verification must enforce audience claims.', 0.73, ?2,
                  'vt:bbbbbbbbbbbbbbbbbbbbbbbb', 'vt:bbbbbbbbbbbbbbbbbbbbbbbb', 1, NULL,
                  '2026-11-13T00:00:00Z', '2026-11-13T00:00:00Z', '2026-12-05T00:00:00Z'),
                 ('SHAD-LEG-UNV', ?1, 'hlu-1', 'Legacy unverified multi-hit row.', 0.99, ?3,
                  'default-session', 'default-session', 2, NULL,
                  '2026-11-14T00:00:00Z', '2026-11-14T00:00:00Z', '2026-12-05T00:00:00Z')",
                params![ns, &q8_a, &q8_b],
            )
            .unwrap();
        }

        // 1. `--all-shadow` read-only sees all 3 unpromoted rows despite 256 promoted rows, counts
        //    `shadow_active == 259`, and renders `SHAD-LEG-UNV` as `single-hit` (not `corroborated`).
        let ro_rep = execute_list_all_shadow_readonly(&ws, &db_path, now_iso).expect("all-shadow");
        assert_eq!(ro_rep.shadow_active, SHADOW_MAX_ROWS_PER_NAMESPACE + 3);
        assert_eq!(ro_rep.candidates.len(), 3);
        let human = format_consolidate_human_report(&ro_rep, true);
        assert!(human.contains("2 multi-hit, 1 single-hit"), "{human}");
        let leg_line = human
            .lines()
            .find(|l| l.contains("SHAD-LEG-UNV"))
            .expect("SHAD-LEG-UNV line");
        assert!(leg_line.contains("single-hit"), "legacy unverified row must not be corroborated: {leg_line}");
        assert!(leg_line.contains("source=unverified"), "{leg_line}");

        // 2. `--stage-shadow SHAD-UNP-V1 SHAD-LEG-UNV`: despite 256 promoted rows, `SHAD-UNP-V1`
        //    still discovers `SHAD-UNP-V2` as `shadow_variant` (`corroborated=true`), while
        //    `SHAD-LEG-UNV` records `corroborated=false` in its HITL reason!
        let det = DeterministicEmbedder::default();
        let stage_rep = execute_consolidate_for_workspace_with_embedder(
            &ws,
            &db_path,
            &det,
            DEFAULT_CONSOLIDATE_SIM_THRESHOLD,
            false,
            &["SHAD-UNP-V1".to_string(), "SHAD-LEG-UNV".to_string()],
            now_iso,
        )
        .expect("stage shadow with 256 promoted rows");
        assert_eq!(stage_rep.staged_mutation_ids.len(), 2);
        // Only the unstaged `SHAD-UNP-V2` remains in post-stage `candidates`.
        assert_eq!(stage_rep.candidates.len(), 1);
        assert_eq!(stage_rep.candidates[0].primary_uid, "SHAD-UNP-V2");
        {
            let pool = SqlitePool::open_cortex_readonly(&db_path, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let m0 = get_hitl_mutation_row(&conn, &stage_rep.staged_mutation_ids[0])
                .unwrap()
                .unwrap();
            assert!(m0.reason.contains("hits=2 corroborated=true"), "{}", m0.reason);
            assert!(
                m0.related_candidates_json
                    .as_deref()
                    .is_some_and(|j| j.contains("SHADOW-VARIANT:SHAD-UNP-V2:")),
                "256 promoted rows must not drop variant evidence: {:?}",
                m0.related_candidates_json
            );
            let m1 = get_hitl_mutation_row(&conn, &stage_rep.staged_mutation_ids[1])
                .unwrap()
                .unwrap();
            assert!(
                m1.reason.contains("hits=2 corroborated=false"),
                "legacy unverified row must record corroborated=false: {}",
                m1.reason
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
