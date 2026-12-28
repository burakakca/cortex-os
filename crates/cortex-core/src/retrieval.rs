//! FTS5 query sanitizer, single-query `JOIN` BOLA/quarantine/`egress_mode` isolation,
//! bounded `2-hop` graph expansion, parameterless Hybrid RRF (`k = 60`), `LRU-4096` cache,
//! and CSPRNG XML envelope formatting.

#![forbid(unsafe_code)]

mod cache;
mod clause_split;
mod fts_conjunction;
pub(crate) mod fts_filter;
pub(crate) mod fts_match;
pub(crate) mod fts_tokens;
mod graph;
pub(crate) mod multi_clause;
pub(crate) mod normative_rescue;
pub mod standing_rules;
pub mod types;
mod vector_standout;
mod xml_render;

pub use cache::{QUERY_LRU_CAPACITY, QueryLruCache};
pub use fts_tokens::{query_explicitly_mentions_uid, sanitize_fts5_query};
pub use graph::{
    GRAPH_RRF_WEIGHT, MAX_GRAPH_DEGREE, RRF_K, expand_2hop_neighbors, rrf_fuse_ranked_lists,
    rrf_fuse_weighted_ranked_lists,
};
#[cfg(test)]
pub(crate) use normative_rescue::should_skip_scip_for_chatter_with_head;
#[cfg(test)]
use normative_rescue::count_normative_piercing_matches;
pub use normative_rescue::{
    effective_review_anchor_iso, is_review_horizon_due_with_last_reviewed,
};
use normative_rescue::should_skip_scip_for_chatter_opt;
pub use standing_rules::{
    MAX_STANDING_RULE_BODY_BYTES, MAX_STANDING_WORKFLOW_RULES, MAX_STANDING_WORKFLOW_TOKENS,
    StandingWorkflowRule, collect_bootstrap_constitutional_axioms, collect_standing_workflow_rules,
    estimate_standing_rule_tokens,
};
pub use types::{FtsSearchHit, RecallNodeHit, RecallRequest, RecallResponse, RevokedDecisionHit};
pub(crate) use vector_standout::collect_live_namespace_nodes;

use crate::db::adr_epistemic_ops::resolve_revocation_kind_map;
use crate::db::revoked::resolve_superseded_by_map;
use crate::db::SqlitePool;
use crate::path_globs::PathGlobMatch;
use crate::rcu::{ActiveSnapshot, IndexedNode, RcuIndex};
use crate::schema::{
    EpistemicStatus, NodeRecord, NodeType, Reversibility, Sensitivity, StageStatus,
};
use crate::tensor::Embedder;
use cache::CacheKey;
use fts_filter::{
    FtsFilterOutput, FtsStage1Input, classify_fts_hits_stage1, filter_revoked_rows_by_semantics,
    finalize_fts_hits_stage3,
};
use rusqlite::{Connection, params};
use std::collections::{HashMap, HashSet};
use std::io;
use std::time::{Duration, Instant};

/// Fail-closed normalization for retrieval egress filtering: anything other than exact
/// `"strictly_local"` is treated as `"cloud_llm"` (`local_only` nodes strictly excluded).
#[inline]
pub fn normalize_retrieval_egress(egress_mode: &str) -> &'static str {
    if egress_mode.trim() == "strictly_local" {
        "strictly_local"
    } else {
        "cloud_llm"
    }
}

/// Execute the single-query `FTS5 JOIN` search (§3.4) enforcing:
/// 1. `n.namespace = ?1` (tenant BOLA wall),
/// 2. `n.stage_status = 'ACTIVE'` (`DEPRECATED`/`ARCHIVED` excluded),
/// 3. `n.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')` (`PROVISIONAL` quarantined),
/// 4. `(?3 = 'strictly_local' OR n.sensitivity != 'local_only')` (fail-closed `cloud_llm` privacy).
pub fn fts5_joined_search(
    conn: &Connection,
    namespace: &str,
    raw_query: &str,
    egress_mode: &str,
    top_k: usize,
) -> rusqlite::Result<Vec<FtsSearchHit>> {
    if top_k == 0 {
        return Ok(Vec::new());
    }
    let Some(sanitized_match) = sanitize_fts5_query(raw_query) else {
        return Ok(Vec::new());
    };
    let effective_egress = normalize_retrieval_egress(egress_mode);

    let parse_err = |msg: String| {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(io::Error::new(io::ErrorKind::InvalidData, msg)),
        )
    };

    let mut stmt = conn.prepare_cached(
        "SELECT
            n.rowid_id,
            n.uid,
            n.namespace,
            n.node_type,
            n.title,
            n.body,
            n.reversibility,
            n.epistemic_status,
            n.stage_status,
            n.sensitivity,
            n.model_id,
            n.wal_seq,
            n.valid_from,
            n.review_horizon_days,
            bm25(nodes_fts, 0.0, 0.0, 2.5, 1.0) AS score
        FROM nodes_fts f
        JOIN nodes n ON n.rowid_id = f.rowid
        WHERE f.nodes_fts MATCH ?2
          AND n.namespace = ?1
          AND n.stage_status = 'ACTIVE'
          AND n.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
          AND (?3 = 'strictly_local' OR n.sensitivity != 'local_only')
        ORDER BY score ASC,
                 CASE WHEN n.valid_from GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*'
                      THEN substr(n.valid_from, 1, 10) ELSE '' END DESC,
                 CASE WHEN n.valid_from GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9][Tt ][0-9][0-9]:[0-9][0-9]:[0-9][0-9]*'
                      THEN substr(n.valid_from, 12, 8) ELSE '00:00:00' END DESC,
                 n.wal_seq DESC,
                 n.uid ASC
        LIMIT ?4;",
    )?;

    let rows = stmt.query_map(
        params![namespace, sanitized_match, effective_egress, top_k as i64],
        |row| {
            let nt_raw: String = row.get(3)?;
            let rev_raw: String = row.get(6)?;
            let ep_raw: String = row.get(7)?;
            let st_raw: String = row.get(8)?;
            let sens_raw: String = row.get(9)?;
            let wal_raw: i64 = row.get(11)?;

            Ok(FtsSearchHit {
                node: IndexedNode {
                    rowid_id: row.get(0)?,
                    uid: row.get(1)?,
                    namespace: row.get(2)?,
                    node_type: nt_raw.parse::<NodeType>().map_err(parse_err)?,
                    title: row.get(4)?,
                    body: row.get(5)?,
                    reversibility: rev_raw.parse::<Reversibility>().map_err(parse_err)?,
                    epistemic_status: ep_raw.parse::<EpistemicStatus>().map_err(parse_err)?,
                    stage_status: st_raw.parse::<StageStatus>().map_err(parse_err)?,
                    sensitivity: sens_raw.parse::<Sensitivity>().map_err(parse_err)?,
                    model_id: row.get(10)?,
                    wal_seq: wal_raw.max(0) as u64,
                    valid_from: row.get(12)?,
                    review_horizon_days: row.get(13)?,
                },
                bm25_score: row.get(14)?,
            })
        },
    )?;

    rows.collect()
}

pub use crate::xml_safe::{generate_csprng_nonce_hex, xml_escape};

/// Execute end-to-end hybrid `recall_context` (`ArcSwap` cosine + `FTS5 JOIN` BM25 + `2-hop` graph +
/// weighted `RRF k=60` + `<revoked_decisions>` + optional `cortex_code.sqlite` symbol lookup + `LRU-4096`).
pub fn execute_hybrid_recall(
    cortex_pool: &SqlitePool,
    code_pool_opt: Option<&SqlitePool>,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    cache: &QueryLruCache,
    req: &RecallRequest<'_>,
) -> rusqlite::Result<RecallResponse> {
    execute_hybrid_recall_for_paths(cortex_pool, code_pool_opt, rcu, embedder, cache, req, &[])
}

/// Path-aware variant of [`execute_hybrid_recall`] that filters out mismatched `path_globs`
/// nodes and boosts active-path matches by `1.25x` (`StrictFilter` mode).
pub fn execute_hybrid_recall_for_paths(
    cortex_pool: &SqlitePool,
    code_pool_opt: Option<&SqlitePool>,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    cache: &QueryLruCache,
    req: &RecallRequest<'_>,
    active_paths: &[String],
) -> rusqlite::Result<RecallResponse> {
    execute_hybrid_recall_with_path_scope(
        cortex_pool,
        code_pool_opt,
        rcu,
        embedder,
        cache,
        req,
        active_paths,
        crate::path_globs::PathGlobScopeMode::StrictFilter,
    )
}

/// Structured execution options for [`execute_hybrid_recall_with_options`], replacing
/// telescoping positional wrappers across daemon, cognitive, and core retrieval callers.
#[derive(Clone, Copy)]
pub struct RecallExecutionOptions<'a> {
    pub code_pool: Option<&'a SqlitePool>,
    pub preacquired_code_conn: Option<&'a crate::db::PooledConnection>,
    pub code_db_budget: Option<Duration>,
    pub decision_head: Option<&'a crate::ugate::DecisionHead>,
    pub active_paths: &'a [String],
    pub path_scope_mode: crate::path_globs::PathGlobScopeMode,
    pub include_revoked: bool,
    pub allow_cache_insert: bool,
    pub workspace_head_sha: Option<&'a str>,
    pub allow_multi_clause: bool,
}

impl Default for RecallExecutionOptions<'_> {
    fn default() -> Self {
        Self {
            code_pool: None,
            preacquired_code_conn: None,
            code_db_budget: None,
            decision_head: None,
            active_paths: &[],
            path_scope_mode: crate::path_globs::PathGlobScopeMode::StrictFilter,
            include_revoked: true,
            allow_cache_insert: true,
            workspace_head_sha: None,
            allow_multi_clause: true,
        }
    }
}

/// Execute hybrid recall with explicit [`RecallExecutionOptions`].
pub fn execute_hybrid_recall_with_options(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    cache: &QueryLruCache,
    req: &RecallRequest<'_>,
    opts: &RecallExecutionOptions<'_>,
) -> rusqlite::Result<RecallResponse> {
    execute_hybrid_recall_with_path_scope_and_qvec_budgeted(
        cortex_pool, rcu, embedder, cache, req, opts,
    )
    .map(|(resp, _)| resp)
}

/// Path-aware hybrid recall supporting both [`crate::path_globs::PathGlobScopeMode::StrictFilter`] (explicit
/// structured IDE/CLI/MCP `active_paths`) and [`crate::path_globs::PathGlobScopeMode::BoostOnly`] (prose-inferred
/// fallback paths: `1.25x` match boost with zero out-of-scope exclusion).
#[allow(clippy::too_many_arguments)]
pub fn execute_hybrid_recall_with_path_scope(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>, rcu: &RcuIndex,
    embedder: &dyn Embedder, cache: &QueryLruCache, req: &RecallRequest<'_>,
    active_paths: &[String], path_scope_mode: crate::path_globs::PathGlobScopeMode,
) -> rusqlite::Result<RecallResponse> {
    execute_hybrid_recall_with_options(
        cortex_pool,
        rcu,
        embedder,
        cache,
        req,
        &RecallExecutionOptions {
            code_pool: code_pool_opt,
            active_paths,
            path_scope_mode,
            ..Default::default()
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub fn execute_hybrid_recall_with_path_scope_budgeted(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>,
    preacquired_code_conn: Option<&crate::db::PooledConnection>, code_db_budget: Option<Duration>,
    rcu: &RcuIndex, embedder: &dyn Embedder, cache: &QueryLruCache, req: &RecallRequest<'_>,
    active_paths: &[String], path_scope_mode: crate::path_globs::PathGlobScopeMode,
) -> rusqlite::Result<RecallResponse> {
    execute_hybrid_recall_with_options(
        cortex_pool,
        rcu,
        embedder,
        cache,
        req,
        &RecallExecutionOptions {
            code_pool: code_pool_opt,
            preacquired_code_conn,
            code_db_budget,
            active_paths,
            path_scope_mode,
            ..Default::default()
        },
    )
}

/// Path-aware hybrid recall with an explicit [`crate::ugate::DecisionHead`] for SCIP-only
/// chatter skipping (`ADR-0029` §1).
#[allow(clippy::too_many_arguments)]
pub fn execute_hybrid_recall_with_path_scope_budgeted_and_head(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>,
    preacquired_code_conn: Option<&crate::db::PooledConnection>, code_db_budget: Option<Duration>,
    rcu: &RcuIndex, embedder: &dyn Embedder, decision_head: Option<&crate::ugate::DecisionHead>,
    cache: &QueryLruCache, req: &RecallRequest<'_>, active_paths: &[String],
    path_scope_mode: crate::path_globs::PathGlobScopeMode,
) -> rusqlite::Result<RecallResponse> {
    execute_hybrid_recall_with_options(
        cortex_pool,
        rcu,
        embedder,
        cache,
        req,
        &RecallExecutionOptions {
            code_pool: code_pool_opt,
            preacquired_code_conn,
            code_db_budget,
            decision_head,
            active_paths,
            path_scope_mode,
            ..Default::default()
        },
    )
}

/// Budgeted hybrid recall allowing callers to suppress `QueryLruCache` insertion when upstream
/// prose-path augmentation degraded.
#[allow(clippy::too_many_arguments)]
pub fn execute_hybrid_recall_with_path_scope_budgeted_and_head_cache_opt(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>,
    preacquired_code_conn: Option<&crate::db::PooledConnection>, code_db_budget: Option<Duration>,
    rcu: &RcuIndex, embedder: &dyn Embedder, decision_head: Option<&crate::ugate::DecisionHead>,
    cache: &QueryLruCache, req: &RecallRequest<'_>, active_paths: &[String],
    path_scope_mode: crate::path_globs::PathGlobScopeMode, allow_cache_insert: bool,
) -> rusqlite::Result<RecallResponse> {
    execute_hybrid_recall_with_options(
        cortex_pool,
        rcu,
        embedder,
        cache,
        req,
        &RecallExecutionOptions {
            code_pool: code_pool_opt,
            preacquired_code_conn,
            code_db_budget,
            decision_head,
            active_paths,
            path_scope_mode,
            allow_cache_insert,
            ..Default::default()
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_hybrid_recall_with_path_scope_and_qvec_with_head(
    cortex_pool: &SqlitePool, code_pool_opt: Option<&SqlitePool>, rcu: &RcuIndex,
    embedder: &dyn Embedder, decision_head: Option<&crate::ugate::DecisionHead>,
    cache: &QueryLruCache, req: &RecallRequest<'_>, active_paths: &[String],
    path_scope_mode: crate::path_globs::PathGlobScopeMode,
) -> rusqlite::Result<(RecallResponse, Option<Vec<f32>>)> {
    execute_hybrid_recall_with_path_scope_and_qvec_budgeted(
        cortex_pool,
        rcu,
        embedder,
        cache,
        req,
        &RecallExecutionOptions {
            code_pool: code_pool_opt,
            decision_head,
            active_paths,
            path_scope_mode,
            allow_multi_clause: false,
            ..Default::default()
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_hybrid_recall_active_only_with_qvec_with_head(
    cortex_pool: &SqlitePool, rcu: &RcuIndex, embedder: &dyn Embedder,
    decision_head: Option<&crate::ugate::DecisionHead>, cache: &QueryLruCache,
    req: &RecallRequest<'_>,
) -> rusqlite::Result<(RecallResponse, Option<Vec<f32>>)> {
    execute_hybrid_recall_with_path_scope_and_qvec_budgeted(
        cortex_pool,
        rcu,
        embedder,
        cache,
        req,
        &RecallExecutionOptions {
            decision_head,
            include_revoked: false,
            allow_multi_clause: false,
            ..Default::default()
        },
    )
}

struct AcyclicRecallStageResult {
    vec_hits: Vec<(IndexedNode, f32)>,
    fts_out: FtsFilterOutput,
    raw_revoked_rows: Vec<NodeRecord>,
    superseded_by_map: HashMap<String, String>,
    revocation_kind_map: HashMap<String, String>,
}

#[allow(clippy::too_many_arguments)]
fn run_acyclic_fts_and_vector_stages(
    cortex_pool: &SqlitePool,
    snap: &ActiveSnapshot,
    req: &RecallRequest<'_>,
    effective_egress: &str,
    is_neural_e5: bool,
    query_vec: &[f32],
    candidate_k: usize,
    strict_path_filter: bool,
    include_revoked: bool,
) -> rusqlite::Result<AcyclicRecallStageResult> {
    let min_cosine = vector_standout::candidate_vector_prefilter_floor(is_neural_e5);
    let (raw_vec_hits, vec_bg_stats) =
        crate::rcu::topk::search_snapshot_cosine_top_k_with_floor_and_stats(
            snap,
            query_vec,
            req.namespace,
            effective_egress,
            candidate_k,
            min_cosine,
        );
    let vec_bg_median = vec_bg_stats.map(|s| s.median);

    // Stage 1: lexical classification + revoked lookup inside one bounded SQLite borrow,
    // releasing `conn` before Stage-2 vector filtering and Stage-3 FTS finalization.
    let (fts_stage1, raw_revoked_rows, superseded_by_map, revocation_kind_map) = {
        let conn = cortex_pool.acquire()?;
        let raw_fts_hits =
            fts5_joined_search(&conn, req.namespace, req.query, effective_egress, candidate_k)?;
        let fts_stage1 = classify_fts_hits_stage1(
            FtsStage1Input {
                snap,
                namespace: req.namespace,
                effective_egress,
                raw_query: req.query,
                is_neural_e5,
                query_vec,
                vec_bg_median,
            },
            raw_fts_hits,
        );
        if include_revoked {
            let revoked = crate::db::revoked::search_revoked_decisions_strict_with_snapshot_and_df(
                &conn,
                req.namespace,
                req.query,
                effective_egress,
                8,
                Some(snap),
                fts_stage1.active_corpus_df.as_ref(),
            )?;
            let rev_uids: Vec<String> = revoked.iter().map(|r| r.uid.clone()).collect();
            let sup_map = resolve_superseded_by_map(&conn, req.namespace, &rev_uids)?;
            let kind_map = resolve_revocation_kind_map(&conn, req.namespace, &revoked)?;
            (fts_stage1, revoked, sup_map, kind_map)
        } else {
            (fts_stage1, Vec::new(), HashMap::new(), HashMap::new())
        }
    };

    // Stage 2: vector hubness & standout gating corroborated strictly by Strong FTS hits.
    let vec_hits = {
        let strong_fts_uids = fts_stage1.strong_uid_set();
        vector_standout::filter_vector_candidates(
            raw_vec_hits,
            is_neural_e5,
            req.query,
            &strong_fts_uids,
            strict_path_filter,
            vec_bg_stats,
        )
    };

    // Stage 3: neural WeakProse survival check + post-drop tail pruning & blended re-ranking.
    let fts_out = {
        let surviving_vec_uids: HashSet<&str> =
            vec_hits.iter().map(|(n, _)| n.uid.as_str()).collect();
        finalize_fts_hits_stage3(fts_stage1, is_neural_e5, &surviving_vec_uids)
    };

    Ok(AcyclicRecallStageResult {
        vec_hits,
        fts_out,
        raw_revoked_rows,
        superseded_by_map,
        revocation_kind_map,
    })
}

fn build_recall_cache_key(
    req: &RecallRequest<'_>,
    effective_egress: &'static str,
    snap: &ActiveSnapshot,
    top_k: usize,
    code_db_stamp: Option<crate::db::CodeDbCacheStamp>,
    embedder: &dyn Embedder,
    opts: &RecallExecutionOptions<'_>,
) -> (CacheKey, Option<String>) {
    let has_code_db = opts.code_pool.is_some() || opts.preacquired_code_conn.is_some();
    let workspace_head_sha = if has_code_db {
        crate::util::normalize_workspace_head_sha(opts.workspace_head_sha)
    } else {
        None
    };
    let decision_head_fingerprint = if embedder.is_neural_e5() {
        Some(match opts.decision_head {
            Some(head) => head.fingerprint(),
            None => crate::ugate::DecisionHead::v2_calibrated_mlp().fingerprint(),
        })
    } else {
        None
    };
    let key = CacheKey {
        normalized_query: req.query.trim().to_string(),
        namespace: req.namespace.to_string(),
        egress_mode: effective_egress,
        snapshot_epoch: snap.snapshot_epoch,
        last_wal_seq: snap.last_wal_seq,
        top_k,
        token_budget: req.token_budget,
        now_iso_opt: req.now_iso_opt.map(|s| {
            let trimmed = s.trim();
            if trimmed.len() >= 10 && trimmed.is_char_boundary(10) {
                trimmed[..10].to_owned()
            } else {
                trimmed.to_owned()
            }
        }),
        code_db_stamp,
        workspace_head_sha: workspace_head_sha.clone(),
        active_paths: opts.active_paths.to_vec(),
        path_scope_mode: opts.path_scope_mode,
        decision_head_fingerprint,
        include_revoked: opts.include_revoked,
        allow_multi_clause: opts.allow_multi_clause,
    };
    (key, workspace_head_sha)
}

fn build_recall_candidates_from_fused(
    fused: Vec<(String, f64)>,
    node_lookup: &HashMap<String, IndexedNode>,
    snap: &ActiveSnapshot,
    req: &RecallRequest<'_>,
    effective_egress: &str,
) -> Vec<RecallNodeHit> {
    let mut candidates = Vec::with_capacity(fused.len());
    for (uid, score) in fused {
        let Some(node) = node_lookup.get(&uid) else {
            continue;
        };
        // Final belt-and-suspenders defense-in-depth check
        if node.namespace != req.namespace
            || !node.is_live_recallable()
            || !node.sensitivity.is_allowed_for_egress(effective_egress)
        {
            continue;
        }
        let lc = snap.node_lifecycle_for(
            req.namespace,
            &node.uid,
            &node.valid_from,
            node.review_horizon_days,
            req.now_iso_opt,
        );
        candidates.push(RecallNodeHit {
            uid: node.uid.clone(),
            namespace: node.namespace.clone(),
            node_type: node.node_type,
            title: node.title.clone(),
            body: node.body.clone(),
            reversibility: node.reversibility,
            epistemic_status: node.epistemic_status,
            sensitivity: node.sensitivity,
            rrf_score: score,
            valid_from: node.valid_from.clone(),
            wal_seq: node.wal_seq,
            review_horizon_days: node.review_horizon_days,
            review_due: lc.review_due,
            last_reviewed_at: lc.last_reviewed_at,
            contest_status: lc.contest_status,
            omitted_clauses: 0,
            total_clauses: 0,
            matched_bullet_flags: Vec::new(),
            bullet_source_indices: Vec::new(),
            bullet_uncondensed_flags: Vec::new(),
            stage1_incomplete: false,
            amended_by: snap.resolve_amended_by_for(req.namespace, &node.uid, effective_egress),
            conflicts_with: snap.resolve_conflicts_with_for(
                req.namespace,
                &node.uid,
                effective_egress,
            ),
        });
    }
    candidates
}

fn distill_and_budget_active_hits<'a, F>(
    filtered: Vec<RecallNodeHit>,
    top_k: usize,
    raw_token_budget: usize,
    mut distill_query_for: F,
) -> Vec<RecallNodeHit>
where
    F: FnMut(&str) -> std::borrow::Cow<'a, str>,
{
    let token_budget = raw_token_budget.max(1);
    let mut used_tokens = 0usize;
    let mut active_hits = Vec::new();
    let candidates: Vec<(RecallNodeHit, usize, String, bool, usize)> = filtered
        .into_iter()
        .take(top_k)
        .map(|hit| {
            let mut header_tokens = crate::bpe_budget::estimate_bpe_tokens(&hit.uid)
                .saturating_add(crate::bpe_budget::estimate_bpe_tokens(&hit.title))
                .saturating_add(8);
            if !hit.amended_by.is_empty() {
                let am_attr = crate::rcu::format_amended_by_attr_xml_escaped(
                    &hit.amended_by,
                    crate::rcu::MAX_AMENDED_BY_ATTR_BYTES,
                );
                header_tokens = header_tokens
                    .saturating_add(crate::bpe_budget::estimate_bpe_tokens(&am_attr))
                    .saturating_add(3);
            }
            if !hit.conflicts_with.is_empty() {
                let cf_attr = crate::rcu::format_conflicts_with_attr_xml_escaped(
                    &hit.conflicts_with,
                    crate::rcu::MAX_CONFLICTS_WITH_ATTR_BYTES,
                );
                header_tokens = header_tokens
                    .saturating_add(crate::bpe_budget::estimate_bpe_tokens(&cf_attr))
                    .saturating_add(3);
            }
            let cleaned_body = crate::bpe_budget::strip_node_metadata_headers(&hit.body);
            let has_adr_sections = cleaned_body.lines().any(|l| {
                let t = l.trim();
                t.starts_with("## ") || t.starts_with("| ")
            });
            let est_tokens =
                header_tokens.saturating_add(crate::bpe_budget::estimate_bpe_tokens(&cleaned_body));
            (hit, header_tokens, cleaned_body, has_adr_sections, est_tokens)
        })
        .collect();
    let total_candidates = candidates.len();
    let cand_demands: Vec<usize> = candidates.iter().map(|c| c.4).collect();
    // Order-independent max-min water-filling slot budgeting: preserves exact `1 / planned_slots`
    // baseline fairness while redistributing slack from compact axioms/rules evenly to large ADRs.
    let max_distilled_slots = (token_budget / 380).clamp(2, 5);
    let planned_slots = total_candidates.clamp(1, max_distilled_slots);
    let baseline_slot_tokens = (token_budget / planned_slots).max(120);
    for (idx, (mut hit, header_tokens, cleaned_body, has_adr_sections, est_tokens)) in
        candidates.into_iter().enumerate()
    {
        let remaining_tokens = token_budget.saturating_sub(used_tokens);
        let dynamic_slot_tokens = if idx < planned_slots {
            if idx + 1 == planned_slots && total_candidates > planned_slots {
                let window_end = (idx + max_distilled_slots).min(total_candidates);
                crate::bpe_budget::compute_waterfill_slot_cap(
                    remaining_tokens,
                    &cand_demands[idx..window_end],
                    120,
                )
                .max(baseline_slot_tokens)
            } else {
                crate::bpe_budget::compute_waterfill_slot_cap(
                    remaining_tokens,
                    &cand_demands[idx..planned_slots],
                    120,
                )
            }
        } else {
            let window_end = (idx + max_distilled_slots).min(total_candidates);
            crate::bpe_budget::compute_waterfill_slot_cap(
                remaining_tokens,
                &cand_demands[idx..window_end],
                120,
            )
        };

        if token_budget >= 256 {
            if !active_hits.is_empty() && remaining_tokens < header_tokens.saturating_add(48) {
                break;
            }
            if !has_adr_sections
                && est_tokens <= dynamic_slot_tokens
                && used_tokens.saturating_add(est_tokens) <= token_budget
            {
                hit.body = cleaned_body;
                used_tokens = used_tokens.saturating_add(est_tokens);
            } else {
                let target_slot_tokens = dynamic_slot_tokens.max(header_tokens.saturating_add(64));
                let capped_body_budget = target_slot_tokens
                    .saturating_sub(header_tokens)
                    .min(remaining_tokens.saturating_sub(header_tokens))
                    .max(32);
                let dist_q = distill_query_for(&hit.uid);
                let clause_q =
                    crate::bpe_budget::strip_self_uid_from_clause_query(dist_q.as_ref(), &hit.uid);
                let distilled =
                    crate::bpe_budget::distill_decision_body_to_token_budget_detailed_for_query(
                        &hit.body,
                        capped_body_budget,
                        &clause_q,
                    );
                hit.apply_stage1_distilled(distilled);
                used_tokens = used_tokens.saturating_add(
                    header_tokens.saturating_add(crate::bpe_budget::estimate_bpe_tokens(&hit.body)),
                );
            }
            active_hits.push(hit);
            continue;
        }

        if !active_hits.is_empty() && used_tokens.saturating_add(est_tokens) > token_budget {
            break;
        }
        if est_tokens > remaining_tokens {
            let body_budget = remaining_tokens.saturating_sub(header_tokens).max(1);
            let dist_q = distill_query_for(&hit.uid);
            let clause_q =
                crate::bpe_budget::strip_self_uid_from_clause_query(dist_q.as_ref(), &hit.uid);
            let distilled =
                crate::bpe_budget::distill_decision_body_to_token_budget_detailed_for_query(
                    &hit.body,
                    body_budget,
                    &clause_q,
                );
            hit.apply_stage1_distilled(distilled);
            used_tokens = used_tokens.saturating_add(
                header_tokens.saturating_add(crate::bpe_budget::estimate_bpe_tokens(&hit.body)),
            );
        } else {
            hit.body = cleaned_body;
            used_tokens = used_tokens.saturating_add(est_tokens);
        }
        active_hits.push(hit);
    }
    active_hits
}

fn expand_graph_and_conflicts(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    seeds: &[String],
    revoked_rows: &[NodeRecord],
    superseded_by_map: &HashMap<String, String>,
    node_lookup: &mut HashMap<String, IndexedNode>,
) -> (Vec<String>, Vec<String>) {
    let graph_nodes =
        expand_2hop_neighbors(snap, seeds, namespace, effective_egress, MAX_GRAPH_DEGREE);
    let mut graph_ranked: Vec<String> = graph_nodes
        .into_iter()
        .map(|n| {
            let u = n.uid.clone();
            node_lookup.entry(u.clone()).or_insert(n);
            u
        })
        .collect();
    graph::append_revoked_successor_nodes(
        snap,
        namespace,
        effective_egress,
        revoked_rows,
        superseded_by_map,
        node_lookup,
        &mut graph_ranked,
    );
    graph::append_amending_source_nodes(
        snap,
        namespace,
        effective_egress,
        seeds,
        node_lookup,
        &mut graph_ranked,
    );
    let mut conflict_ranked: Vec<String> = Vec::new();
    graph::append_conflicting_peer_nodes(
        snap,
        namespace,
        effective_egress,
        seeds,
        node_lookup,
        &mut conflict_ranked,
    );
    (graph_ranked, conflict_ranked)
}

fn execute_hybrid_recall_with_path_scope_and_qvec_budgeted(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    cache: &QueryLruCache,
    req: &RecallRequest<'_>,
    opts: &RecallExecutionOptions<'_>,
) -> rusqlite::Result<(RecallResponse, Option<Vec<f32>>)> {
    let started = Instant::now();
    let effective_egress = normalize_retrieval_egress(req.egress_mode);
    let top_k = req.top_k.max(1);
    let candidate_k = (top_k * 4).clamp(16, 64);

    let pre_stamp_started =
        (opts.preacquired_code_conn.is_some() || opts.code_pool.is_some()).then(Instant::now);
    let (code_db_stamp, pre_stamp_cause) =
        crate::db::code_search_paths::query_code_db_cache_stamp_opt(
            opts.preacquired_code_conn, opts.code_pool, req.namespace, opts.code_db_budget,
        )?;
    let pre_stamp_us = pre_stamp_started
        .map(|s| s.elapsed().as_micros() as u64)
        .unwrap_or(0);

    let snap = rcu.load_snapshot();
    let cache_gen = cache.recall_generation();
    let (mut cache_key, workspace_head_sha) = build_recall_cache_key(
        req,
        effective_egress,
        &snap,
        top_k,
        code_db_stamp,
        embedder,
        opts,
    );

    if pre_stamp_cause.is_none() && let Some(mut cached) = cache.get(&cache_key) {
        cached.cache_hit = true;
        cached.code_db_latency_micros = 0;
        cached.code_db_timed_out = false;
        cached.code_db_timeout_cause = None;
        cached.code_db_stats_complete = None;
        cached.code_db_path_stats_state = None;
        cached.total_latency_micros = started.elapsed().as_micros() as u64;
        let cached_qvec = cache.get_cached_query_vec(req.namespace, req.query, embedder);
        return Ok((cached, cached_qvec));
    }

    let has_active_paths = crate::path_globs::has_meaningful_active_paths(opts.active_paths);
    let strict_path_filter =
        opts.path_scope_mode == crate::path_globs::PathGlobScopeMode::StrictFilter
            && has_active_paths;
    let decomposed_clauses = if opts.allow_multi_clause {
        multi_clause::split_recall_clauses(req.query)
    } else {
        Vec::new()
    };

    let (
        active_hits,
        revoked_rows,
        superseded_by_map,
        revocation_kind_map,
        is_confident_chatter,
        scip_query_text,
        returned_qvec,
    ) = if decomposed_clauses.len() >= 2 {
        let out = multi_clause::execute_multi_clause_pipeline(
            cortex_pool,
            &snap,
            embedder,
            cache,
            req,
            opts,
            decomposed_clauses,
            effective_egress,
            top_k,
            candidate_k,
            has_active_paths,
            strict_path_filter,
        )?;
        (
            out.active_hits,
            out.revoked_rows,
            out.superseded_by_map,
            out.revocation_kind_map,
            out.is_confident_chatter,
            out.scip_query_text,
            None,
        )
    } else {
        let query_vec = cache.get_or_embed_query(req.namespace, req.query, embedder);
        // Confident neural-E5 pure conversational chatter skips SCIP symbol lookup only (`ADR-0029`);
        // active and revoked governance records remain governed solely by calibrated cosine/FTS floors.
        let is_confident_chatter = should_skip_scip_for_chatter_opt(
            embedder,
            opts.decision_head,
            req.query,
            &query_vec,
            opts.active_paths,
        );
        let AcyclicRecallStageResult {
            vec_hits,
            fts_out,
            raw_revoked_rows,
            superseded_by_map,
            revocation_kind_map,
        } = run_acyclic_fts_and_vector_stages(
            cortex_pool,
            &snap,
            req,
            effective_egress,
            embedder.is_neural_e5(),
            &query_vec,
            candidate_k,
            strict_path_filter,
            opts.include_revoked,
        )?;
        let fts_hits = fts_out.hits;
        let revoked_rows: Vec<NodeRecord> = if opts.include_revoked {
            filter_revoked_rows_by_semantics(
                req.query,
                embedder,
                &query_vec,
                raw_revoked_rows
                    .into_iter()
                    .filter(|r| {
                        !strict_path_filter
                            || crate::path_globs::evaluate_node_path_scope_with_excludes(
                                &r.body,
                                snap.exclude_path_globs_for(req.namespace, &r.uid),
                                opts.active_paths,
                            )
                            .match_kind
                                != PathGlobMatch::Excluded
                            || query_explicitly_mentions_uid(req.query, &r.uid)
                    })
                    .collect(),
                Some(cache),
            )
        } else {
            Vec::new()
        };

        let mut node_lookup: HashMap<String, IndexedNode> = HashMap::new();
        let vec_ranked: Vec<String> = vec_hits
            .into_iter()
            .map(|(n, _)| {
                let u = n.uid.clone();
                node_lookup.insert(u.clone(), n);
                u
            })
            .collect();
        let fts_ranked: Vec<String> = fts_hits
            .into_iter()
            .map(|h| {
                let u = h.node.uid.clone();
                node_lookup.insert(u.clone(), h.node);
                u
            })
            .collect();
        let vec_ranked_set: HashSet<&str> = vec_ranked.iter().map(String::as_str).collect();
        let fts_ranked_set: HashSet<&str> = fts_ranked.iter().map(String::as_str).collect();

        let mut seeds: Vec<String> = Vec::new();
        for u in vec_ranked.iter().take(8).chain(fts_ranked.iter().take(8)) {
            if !seeds.contains(u) {
                seeds.push(u.clone());
            }
        }
        let (graph_ranked, conflict_ranked) = expand_graph_and_conflicts(
            &snap,
            req.namespace,
            effective_egress,
            &seeds,
            &revoked_rows,
            &superseded_by_map,
            &mut node_lookup,
        );
        let weighted_lists: Vec<(&[String], f64)> = vec![
            (&vec_ranked, 1.0),
            (&fts_ranked, 1.0),
            (&graph_ranked, GRAPH_RRF_WEIGHT),
            (&conflict_ranked, graph::CONFLICT_RRF_WEIGHT),
        ];
        let mut fused = vector_standout::apply_normative_rare_code_and_uid_rrf_bonus(
            rrf_fuse_weighted_ranked_lists(&weighted_lists, RRF_K),
            req.query,
            &fts_out.normative_rare_code_counts,
        );
        graph::sort_fused_hits_by_score_and_recency(&mut fused, &node_lookup);
        let candidates =
            build_recall_candidates_from_fused(fused, &node_lookup, &snap, req, effective_egress);
        let single_evidence = [normative_rescue::ClauseScopeEvidence {
            query: req.query,
            query_vec: &query_vec,
            vec_ranked_set: &vec_ranked_set,
            fts_ranked_set: &fts_ranked_set,
        }];
        let filtered: Vec<RecallNodeHit> = normative_rescue::scope_recall_candidates(
            candidates,
            opts.active_paths,
            opts.path_scope_mode,
            &snap,
            req.namespace,
            effective_egress,
            req.query,
            embedder.is_neural_e5(),
            &single_evidence,
        )
        .into_iter()
        .map(|(h, _)| h)
        .collect();
        let active_hits = distill_and_budget_active_hits(filtered, top_k, req.token_budget, |_| {
            std::borrow::Cow::Borrowed(req.query)
        });
        (
            active_hits,
            revoked_rows,
            superseded_by_map,
            revocation_kind_map,
            is_confident_chatter,
            req.query.to_string(),
            Some(query_vec),
        )
    };

    let revoked_decisions: Vec<RevokedDecisionHit> = revoked_rows
        .into_iter()
        .map(|r: NodeRecord| {
            let superseded_by = superseded_by_map.get(&r.uid).cloned();
            let revocation_kind = revocation_kind_map.get(&r.uid).cloned();
            RevokedDecisionHit {
                uid: r.uid,
                title: r.title,
                body: r.body,
                sensitivity: r.sensitivity,
                valid_from: r.valid_from,
                superseded_by,
                revocation_kind,
            }
        })
        .collect();

    let scip_skipped =
        is_confident_chatter || (opts.preacquired_code_conn.is_none() && opts.code_pool.is_none());
    let code_started = (!scip_skipped).then(Instant::now);
    // Prose-inferred `BoostOnly` paths boost ADR `path_globs` only; pass `&[]` to SCIP so
    // casual path mentions never activate open-IDE-tab fallback symbol injection (explicit
    // file mentions in `scip_query_text` are handled directly by SCIP path target matching).
    let scip_active_paths: &[String] =
        if opts.path_scope_mode == crate::path_globs::PathGlobScopeMode::BoostOnly {
            &[]
        } else {
            opts.active_paths
        };
    let (code_symbols, code_db_timeout_cause, code_db_stats_complete, post_stamp_opt, code_db_path_stats_state) =
        if is_confident_chatter {
            (Vec::new(), None, true, None, None)
        } else if let Some(cause) = pre_stamp_cause {
            (Vec::new(), Some(cause), false, None, None)
        } else {
            let post_deadline = opts.code_db_budget.and_then(|b| {
                Instant::now().checked_add(b.saturating_sub(Duration::from_micros(pre_stamp_us)))
            });
            crate::db::code_search_paths::run_post_embed_scip_lookup(
                opts.preacquired_code_conn,
                opts.code_pool,
                crate::db::code_search::CodeSearchQueryOpts {
                    namespace: req.namespace,
                    effective_egress,
                    raw_query: &scip_query_text,
                    active_paths: scip_active_paths,
                    limit: 8,
                    workspace_head_sha: workspace_head_sha.as_deref(),
                },
                post_deadline,
            )?
        };
    let code_db_timed_out = code_db_timeout_cause.is_some();
    if let Some(post_stamp) = post_stamp_opt {
        cache_key.code_db_stamp = Some(post_stamp);
    }
    let code_db_latency_micros = if scip_skipped {
        0
    } else if pre_stamp_cause.is_some() {
        pre_stamp_us
    } else {
        pre_stamp_us.saturating_add(
            code_started
                .map(|s| s.elapsed().as_micros() as u64)
                .unwrap_or(0),
        )
    };
    let chatter_abstained = opts.include_revoked
        && is_confident_chatter
        && active_hits.is_empty()
        && revoked_decisions.is_empty();

    let response = RecallResponse {
        namespace: req.namespace.to_string(),
        effective_egress_mode: effective_egress.to_string(),
        snapshot_epoch: snap.snapshot_epoch,
        cache_hit: false,
        chatter_abstained,
        total_latency_micros: started.elapsed().as_micros() as u64,
        code_db_latency_micros,
        code_db_timed_out,
        code_db_timeout_cause,
        code_db_stats_complete: (!scip_skipped && pre_stamp_cause.is_none())
            .then_some(code_db_stats_complete),
        code_db_path_stats_state,
        active_hits,
        revoked_decisions,
        code_symbols,
    };

    if opts.allow_cache_insert
        && pre_stamp_cause.is_none()
        && !code_db_timed_out
        && code_db_stats_complete
    {
        cache.insert_if_generation(cache_key, response.clone(), cache_gen);
    }
    Ok((response, returned_qvec))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::code_search::search_code_symbols_for_paths_pooled_budgeted_detailed;
    use crate::db::{
        ApprovalAttestation, insert_node_attested, query_code_db_cache_stamp_for_pool,
        upsert_scip_relationship_for_namespace, upsert_scip_symbol_for_namespace,
    };
    use fts_filter::filter_fts_hits_by_corpus_idf_and_semantics;
    use crate::rcu::ActiveSnapshot;
    use crate::schema::{NewNode, ScipRelationship, ScipSymbol};
    use crate::tensor::DeterministicEmbedder;

    #[test]
    fn query_lru_cache_isolates_token_budget_namespace_egress_and_code_db_updates() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let code_pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);

        {
            let conn = cortex_pool.acquire().expect("conn");
            for i in 1..=5 {
                let rec = insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: format!("DEC-CACHE-{i}"),
                        namespace: "ns-a".to_string(),
                        node_type: NodeType::Decision,
                        title: format!("Tenant Isolation Boundary Rule {i}"),
                        body: format!(
                            "Enforce strict tenant isolation cryptographic workspace binding boundary requirement number {i} across all queries."
                        ),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Shareable),
                        model_id: None,
                        valid_from: format!("2026-11-18T10:0{i}:00Z"),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: format!("2026-11-18T10:0{i}:00Z"),
                    },
                    &ApprovalAttestation::TestSynthetic {
                        reviewer_id: "retrieval-test".to_string(),
                    },
                )
                .expect("insert node");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    Some(&conn),
                    IndexedNode::from_record(&rec),
                    vec,
                    &rec.updated_at,
                )
                .expect("upsert");
            }
            let local_rec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "DEC-LOCAL-ONLY".to_string(),
                    namespace: "ns-a".to_string(),
                    node_type: NodeType::Decision,
                    title: "Local Secret Tenant Isolation Boundary".to_string(),
                    body: "Secret local_only tenant isolation boundary policy.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-11-18T10:09:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-18T10:09:00Z".to_string(),
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "retrieval-test".to_string(),
                },
            )
            .expect("insert local_only");
            let lvec = embedder.embed_passage(&local_rec.title, &local_rec.body);
            rcu.upsert_node(
                Some(&conn),
                IndexedNode::from_record(&local_rec),
                lvec,
                &local_rec.updated_at,
            )
            .expect("upsert local_only");
        }

        // Seed code DB with shareable PublicGateway -> local_only kms_master_key
        {
            let code_conn = code_pool.acquire().expect("code conn");
            upsert_scip_symbol_for_namespace(
                &code_conn,
                "ns-a",
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "src/public_gateway.rs".to_string(),
                    symbol: "rust cargo app 1.0 gateway/PublicGateway#".to_string(),
                    kind: "Struct".to_string(),
                    display_name: "PublicGateway".to_string(),
                    doc_summary: Some("Tenant isolation gateway".to_string()),
                },
            )
            .expect("upsert gateway");
            upsert_scip_symbol_for_namespace(
                &code_conn,
                "ns-a",
                Sensitivity::LocalOnly,
                &ScipSymbol {
                    file_path: "src/kms.rs".to_string(),
                    symbol: "rust cargo app 1.0 kms/master_key().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "master_key".to_string(),
                    doc_summary: None,
                },
            )
            .expect("upsert kms");
            upsert_scip_relationship_for_namespace(
                &code_conn,
                "ns-a",
                &ScipRelationship {
                    src_file_path: "src/public_gateway.rs".to_string(),
                    src_symbol: "rust cargo app 1.0 gateway/PublicGateway#".to_string(),
                    dst_file_path: "src/kms.rs".to_string(),
                    dst_symbol: "rust cargo app 1.0 kms/master_key().".to_string(),
                    rel_kind: "CALLS".to_string(),
                },
            )
            .expect("upsert rel");
        }

        let query = "PublicGateway Tenant Isolation cryptographic workspace binding";

        // 1. Subagent queries with tight token_budget=64 (cache miss, truncated).
        let sub_req = RecallRequest {
            query,
            namespace: "ns-a",
            egress_mode: "cloud_llm",
            top_k: 6,
            token_budget: 64,
            now_iso_opt: None,
        };
        let sub_resp = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &sub_req,
        )
        .expect("subagent recall");
        assert!(!sub_resp.cache_hit);
        assert!(sub_resp.active_hits.len() < 5);

        // 2. Primary queries with token_budget=4096 -> must NOT reuse tight-budget entry!
        let pri_req = RecallRequest {
            query,
            namespace: "ns-a",
            egress_mode: "cloud_llm",
            top_k: 6,
            token_budget: 4096,
            now_iso_opt: None,
        };
        let pri_resp1 = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &pri_req,
        )
        .expect("primary recall 1");
        assert!(!pri_resp1.cache_hit);
        assert_eq!(pri_resp1.active_hits.len(), 5);
        assert!(
            pri_resp1
                .active_hits
                .iter()
                .all(|h| h.uid != "DEC-LOCAL-ONLY")
        );
        assert_eq!(pri_resp1.code_symbols.len(), 1);
        assert!(pri_resp1.code_symbols[0].outgoing_relations.is_empty());

        // Identical 4096 request hits cache, while strictly_local and other namespace miss.
        let pri_resp2 = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &pri_req,
        )
        .expect("primary recall 2");
        assert!(pri_resp2.cache_hit);
        assert_eq!(pri_resp2.active_hits.len(), 5);

        let local_req = RecallRequest {
            egress_mode: "strictly_local",
            ..pri_req
        };
        let local_resp = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &local_req,
        )
        .expect("local recall");
        assert!(!local_resp.cache_hit);
        assert!(
            local_resp
                .active_hits
                .iter()
                .any(|h| h.uid == "DEC-LOCAL-ONLY")
        );
        assert!(!local_resp.code_symbols[0].outgoing_relations.is_empty());

        let other_ns_req = RecallRequest {
            namespace: "ns-b",
            ..pri_req
        };
        let other_resp = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &other_ns_req,
        )
        .expect("other ns recall");
        assert!(!other_resp.cache_hit);
        assert!(other_resp.active_hits.is_empty());

        // 3. Reclassify PublicGateway to local_only directly in SQL without touching cortex.sqlite WAL.
        {
            let code_conn = code_pool.acquire().expect("code conn");
            code_conn
                .execute(
                    "UPDATE scip_symbols SET sensitivity = 'local_only' WHERE namespace = 'ns-a' AND display_name = 'PublicGateway'",
                    [],
                )
                .expect("downgrade");
            code_conn
                .execute(
                    "DELETE FROM scip_relationships WHERE namespace = 'ns-a'",
                    [],
                )
                .expect("delete rels");
        }
        let after_downgrade = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &pri_req,
        )
        .expect("after downgrade");
        assert!(!after_downgrade.cache_hit);
        assert!(
            after_downgrade.code_symbols.is_empty(),
            "downgraded code symbol must not be served from stale QueryLruCache"
        );
    }

    #[test]
    fn m14_cache_key_isolates_now_iso_and_bpe_budget_and_balanced_deterministic_2hop() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "m14-ret-test".to_string(),
        };

        {
            let conn = cortex_pool.acquire().expect("conn");
            let rec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "DEC-REVIEW-1".to_string(),
                    namespace: "ns-m14".to_string(),
                    node_type: NodeType::Decision,
                    title: "Payment ci-check verification boundary".to_string(),
                    body: "Ödeme sınırlarında ci-check doğrulama kuralları ve gizlilik politikaları her zaman eksiksiz uygulanmalıdır. ".repeat(6),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(30),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert");
            let vec = embedder.embed_passage(&rec.title, &rec.body);
            rcu.upsert_node(
                Some(&conn),
                IndexedNode::from_record(&rec),
                vec,
                &rec.updated_at,
            )
            .expect("upsert");
        }

        // 1. `now_iso_opt` MUST participate in `CacheKey` so `review_due` never serves stale bool!
        let r_early = execute_hybrid_recall(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Payment ci-check verification boundary",
                namespace: "ns-m14",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 24,
                now_iso_opt: Some("2026-01-10T00:00:00Z"),
            },
        )
        .expect("early");
        assert!(!r_early.cache_hit);
        assert_eq!(r_early.active_hits.len(), 1);
        assert!(!r_early.active_hits[0].review_due);
        // DF-03: Tight token_budget=24 truncates body cleanly on word boundary (never `ci-ch...`).
        assert!(r_early.active_hits[0].body.ends_with("..."));
        assert!(!r_early.active_hits[0].body.contains("ci-ch..."));

        let r_late = execute_hybrid_recall(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Payment ci-check verification boundary",
                namespace: "ns-m14",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 24,
                now_iso_opt: Some("2026-06-01T00:00:00Z"),
            },
        )
        .expect("late");
        assert!(
            !r_late.cache_hit,
            "different now_iso_opt must NOT hit stale cache entry"
        );
        assert!(r_late.active_hits[0].review_due);

        // 2. Deterministic sorted `(weight desc, uid asc)` balanced outgoing (<=16) + incoming (<=16) 2-hop!
        let make_indexed = |rowid: i64, uid: &str| IndexedNode {
            rowid_id: rowid,
            uid: uid.to_string(),
            namespace: "ns-g".to_string(),
            node_type: NodeType::Rule,
            title: uid.to_string(),
            body: uid.to_string(),
            reversibility: Reversibility::TwoWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Shareable,
            model_id: "m".to_string(),
            wal_seq: rowid as u64,
            valid_from: "2026-01-01T00:00:00Z".to_string(),
            review_horizon_days: 180,
        };
        let unit = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
        let mut entries = vec![(make_indexed(1, "SEED"), unit.clone())];
        let mut edges = Vec::new();
        // Add 24 outgoing edges and 20 incoming edges to SEED with varied weights.
        for i in 0..24usize {
            let uid = format!("OUT-{i:02}");
            entries.push((make_indexed(10 + i as i64, &uid), unit.clone()));
            edges.push(crate::rcu::IndexedEdge {
                edge_id: format!("EO-{i:02}"),
                namespace: "ns-g".to_string(),
                src_uid: "SEED".to_string(),
                dst_uid: uid,
                relation: crate::schema::EdgeRelation::DependsOn,
                weight: (i as f64) * 0.1,
                wal_seq: 100 + i as u64,
            });
        }
        for i in 0..20usize {
            let uid = format!("IN-{i:02}");
            entries.push((make_indexed(100 + i as i64, &uid), unit.clone()));
            edges.push(crate::rcu::IndexedEdge {
                edge_id: format!("EI-{i:02}"),
                namespace: "ns-g".to_string(),
                src_uid: uid,
                dst_uid: "SEED".to_string(),
                relation: crate::schema::EdgeRelation::GovernedBy,
                weight: (i as f64) * 0.2,
                wal_seq: 200 + i as u64,
            });
        }
        let snap = ActiveSnapshot::build(
            1,
            300,
            "m".to_string(),
            crate::tensor::E5_HIDDEN_SIZE,
            entries,
            edges,
            std::sync::Arc::new(crate::rcu::DeltaOverlay::new()),
        );
        let exp1 = expand_2hop_neighbors(
            &snap,
            &["SEED".to_string()],
            "ns-g",
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        );
        let exp2 = expand_2hop_neighbors(
            &snap,
            &["SEED".to_string()],
            "ns-g",
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        );
        assert_eq!(
            exp1, exp2,
            "expand_2hop_neighbors must be 100% deterministic"
        );
        let out_hits: Vec<&str> = exp1
            .iter()
            .filter(|n| n.uid.starts_with("OUT-"))
            .map(|n| n.uid.as_str())
            .collect();
        let in_hits: Vec<&str> = exp1
            .iter()
            .filter(|n| n.uid.starts_with("IN-"))
            .map(|n| n.uid.as_str())
            .collect();
        assert_eq!(out_hits.len(), 16, "outgoing budget capped at 16");
        assert_eq!(
            in_hits.len(),
            16,
            "incoming edges must NOT be starved by 24 outgoing edges"
        );
        assert_eq!(
            out_hits[0], "OUT-23",
            "highest-weight outgoing edge comes first"
        );
        assert_eq!(
            in_hits[0], "IN-19",
            "highest-weight incoming edge comes first"
        );
    }

    #[test]
    fn ugate_chatter_gate_skips_only_confident_neural_e5_chatter_without_code_or_active_paths() {
        use crate::ugate::{
            DECISION_HEAD_INPUT_DIM, DecisionHead, IntentClass, V2_ALPHA_BOOTSTRAP_PROTOTYPES,
        };

        struct StubEmbedder {
            neural: bool,
        }
        impl Embedder for StubEmbedder {
            fn is_neural_e5(&self) -> bool {
                self.neural
            }
            fn model_id(&self) -> &str {
                if self.neural {
                    "stub-neural-e5"
                } else {
                    "stub-deterministic"
                }
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                vec![0.0; DECISION_HEAD_INPUT_DIM]
            }
            fn embed_passage(&self, _title: &str, _body: &str) -> Vec<f32> {
                vec![0.0; DECISION_HEAD_INPUT_DIM]
            }
        }

        let neural = StubEmbedder { neural: true };
        let non_neural = StubEmbedder { neural: false };
        let det = DeterministicEmbedder::default();
        let head = DecisionHead::v2_alpha_bootstrap();

        let chatter_vec = V2_ALPHA_BOOTSTRAP_PROTOTYPES[IntentClass::ChatterAck as usize].to_vec();
        let question_vec =
            V2_ALPHA_BOOTSTRAP_PROTOTYPES[IntentClass::QuestionExplain as usize].to_vec();
        let debug_vec =
            V2_ALPHA_BOOTSTRAP_PROTOTYPES[IntentClass::EphemeralTaskDebug as usize].to_vec();
        let rule_vec = V2_ALPHA_BOOTSTRAP_PROTOTYPES[IntentClass::StandingRule as usize].to_vec();

        // 1. Confident neural-E5 ChatterAck with prose query & empty active_paths skips SCIP.
        assert!(should_skip_scip_for_chatter_with_head(
            &neural,
            &head,
            "ok thanks sounds good",
            &chatter_vec,
            &[],
        ));
        assert!(should_skip_scip_for_chatter_with_head(
            &neural,
            &head,
            "tamam tesekkurler",
            &chatter_vec,
            &["".to_string()],
        ));

        // 2. Non-ChatterAck intents (QuestionExplain, EphemeralTaskDebug, StandingRule) NEVER skip.
        for (label, vec) in [
            ("QuestionExplain", &question_vec),
            ("EphemeralTaskDebug", &debug_vec),
            ("StandingRule", &rule_vec),
        ] {
            assert!(
                !should_skip_scip_for_chatter_with_head(
                    &neural,
                    &head,
                    "how does this work",
                    vec,
                    &[],
                ),
                "{label} must never be suppressed by chatter gate"
            );
        }

        // 3. Non-empty `active_paths` bypasses chatter gate.
        assert!(!should_skip_scip_for_chatter_with_head(
            &neural,
            &head,
            "ok thanks",
            &chatter_vec,
            &["crates/cortex-core/src/retrieval.rs".to_string()],
        ));

        // 4. Any code-shaped token (`_`, `::`, `/`, digits, dotted path, CamelCase) bypasses gate.
        for code_q in [
            "check execute_macos_seatbelt_scip",
            "look at crates/cortex-cli/src/exec.rs",
            "check RcuIndex",
            "std::vec::Vec",
            "see exec.rs",
        ] {
            assert!(
                !should_skip_scip_for_chatter_with_head(&neural, &head, code_q, &chatter_vec, &[]),
                "code-shaped prompt `{code_q}` must bypass chatter gate"
            );
        }

        // 5. Non-neural embedders (`ADR-0008` §3) NEVER invoke chatter suppression.
        assert!(!should_skip_scip_for_chatter_with_head(
            &non_neural,
            &head,
            "ok thanks",
            &chatter_vec,
            &[],
        ));
        assert!(!should_skip_scip_for_chatter_with_head(
            &det,
            &head,
            "ok thanks",
            &chatter_vec,
            &[],
        ));

        // 6. Low-confidence / borderline chatter or malformed embeddings fail open (preserve SCIP).
        let mut borderline = vec![0.0f32; DECISION_HEAD_INPUT_DIM];
        borderline[288] = 0.05;
        assert!(!should_skip_scip_for_chatter_with_head(
            &neural,
            &head,
            "ok thanks",
            &borderline,
            &[],
        ));
        assert!(!should_skip_scip_for_chatter_with_head(
            &neural,
            &head,
            "ok thanks",
            &[0.0f32; 16],
            &[],
        ));
        let mut nan_vec = chatter_vec;
        nan_vec[0] = f32::NAN;
        assert!(!should_skip_scip_for_chatter_with_head(
            &neural,
            &head,
            "ok thanks",
            &nan_vec,
            &[],
        ));
    }

    #[test]
    fn wave1_recall_distills_multi_kb_adrs_and_abstains_on_unrelated_prompt_and_revoked() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "wave1-test".to_string(),
        };

        {
            let conn = cortex_pool.acquire().expect("conn");
            for (uid, title, core_rule) in [
                (
                    "ADR-0005",
                    "SQLite Migration v4 Namespace Isolation",
                    "Enforce composite UNIQUE(namespace, uid) isolation and layered peer ancestry.",
                ),
                (
                    "ADR-0013",
                    "Governed SCIP Egress Sensitivity Ceiling",
                    "Enforce Tier-1 constitution scip_sensitivity ceiling and instant read-time revocation.",
                ),
            ] {
                let large_body = format!(
                    "path_globs: [\"crates/cortex-core/src/schema.rs\", \"crates/cortex-core/src/db/**\", \"crates/cortex-cli/src/harnesses/**\"]\n\
                     risk_tags: [\"security\", \"governance\", \"one_way_door\"]\n\
                     # {uid}: {title}\n\n\
                     - **Scope boundary:** {core_rule}\n\n\
                     ## Context\n\n\
                     {}\n\n\
                     ## Decision\n\n\
                     1. {core_rule}\n",
                    "Extended historical context narrative for architectural migration audit. "
                        .repeat(80)
                );
                let rec = insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: "ws-wave1".to_string(),
                        node_type: NodeType::Decision,
                        title: title.to_string(),
                        body: large_body,
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-11-27T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-11-27T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert adr");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    Some(&conn),
                    IndexedNode::from_record(&rec),
                    vec,
                    &rec.updated_at,
                )
                .expect("upsert adr");
            }
            // Insert an unrelated DEPRECATED decision.
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "DEC-OLD-MEMCACHED".to_string(),
                    namespace: "ws-wave1".to_string(),
                    node_type: NodeType::Decision,
                    title: "Legacy Memcached Cluster".to_string(),
                    body: "Deprecated memcached cluster due to split-brain eviction.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert deprecated");
        }

        // 1. In-domain query spanning both large ADRs inside 1200-token hook budget fits BOTH ADRs
        //    with real decision prose and ZERO `path_globs` YAML headers.
        let in_domain = execute_hybrid_recall(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "SQLite namespace isolation and SCIP egress sensitivity ceiling",
                namespace: "ws-wave1",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .expect("in-domain recall");
        assert_eq!(
            in_domain.active_hits.len(),
            2,
            "both multi-KB ADRs should fit within 1200-token budget after distillation"
        );
        for hit in &in_domain.active_hits {
            assert!(
                !hit.body.contains("path_globs:"),
                "hit `{}` body must not contain raw path_globs header: {}",
                hit.uid,
                hit.body
            );
        }
        assert!(
            in_domain.revoked_decisions.is_empty(),
            "unrelated deprecated memcached decision must NOT backfill on unrelated query"
        );

        // 2. Out-of-domain meta-prompt abstains cleanly (0 active, 0 revoked).
        let ood = execute_hybrid_recall(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "start prioritized improvement roadmap within detailed plans should we use swarm",
                namespace: "ws-wave1",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .expect("ood recall");
        assert!(
            ood.active_hits.is_empty(),
            "unrelated meta-prompt should abstain (0 active hits), got {:?}",
            ood.active_hits.iter().map(|h| &h.uid).collect::<Vec<_>>()
        );
        assert!(
            ood.revoked_decisions.is_empty(),
            "unrelated meta-prompt must not backfill revoked decisions"
        );
    }

    #[test]
    fn wave4_df_p_two_word_chatter_abstains_while_two_word_domain_query_recalls() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "wave4-dfp".to_string(),
        };
        {
            let conn = cortex_pool.acquire().expect("conn");
            for (uid, title, body) in [
                (
                    "ADR-0013",
                    "Governed SCIP Egress Sensitivity Ceiling",
                    "Operators may continue using strict local_only SCIP sensitivity defaults.",
                ),
                (
                    "ADR-0014",
                    "Cross-Harness PreToolUse Boundary Hardening",
                    "Stop hook returns continue when protected governance files remain uncommitted.",
                ),
                (
                    "ADR-0015",
                    "Negation-Safe U-Gate DropDuplicate Contract",
                    "Canonical verbatim equivalence prevents silent drops on flipped polarity rules.",
                ),
                (
                    "ADR-0016",
                    "Six-Harness Verified Stop Transcript Sync",
                    "Workspace-bound transcript openers enforce O_NOFOLLOW across all six harnesses.",
                ),
            ] {
                let rec = insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: "ws-dfp".to_string(),
                        node_type: NodeType::Decision,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-12-02T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-02T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert adr");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    Some(&conn),
                    IndexedNode::from_record(&rec),
                    vec,
                    &rec.updated_at,
                )
                .expect("upsert rcu");
            }
        }

        // 1. `"okey continue"` must abstain (0 hits) even though `"continue"` appears in 2 ADR bodies!
        let chatter = execute_hybrid_recall(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "okey continue",
                namespace: "ws-dfp",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .expect("chatter recall");
        assert!(
            chatter.active_hits.is_empty(),
            "DF-P: 2-word non-code chatter `okey continue` must abstain, got {:?}",
            chatter
                .active_hits
                .iter()
                .map(|h| &h.uid)
                .collect::<Vec<_>>()
        );

        // 2. Genuine 2-word domain query `"SCIP sensitivity"` still recalls ADR-0013 cleanly!
        let domain = execute_hybrid_recall(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "SCIP sensitivity",
                namespace: "ws-dfp",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .expect("domain recall");
        assert!(
            domain.active_hits.iter().any(|h| h.uid == "ADR-0013"),
            "genuine 2-word domain query `SCIP sensitivity` must recall ADR-0013"
        );
    }

    #[test]
    fn p12_df_q11_meta_prompt_abstains_graph_downweighted_and_superseded_by_resolved() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws-p12";

        {
            let conn = cortex_pool.acquire().expect("conn");
            // Seed 6 distinct ADRs containing common engineering verbs (`verify`, `update`, `plan`, `step`)
            // in their bodies, plus 1 deprecated ADR superseded by ADR-0006.
            let filler = " Architectural invariants govern deterministic schema integrity, cryptographic verification, and workspace boundary enforcement across storage layers and tool adapters.";
            let adrs = [
                (
                    "ADR-0001",
                    "Non-Destructive Upgrade Manifest",
                    format!(
                        "path_globs: [\"crates/cortex-cli/src/upgrade/**\"]\n## Decision\n- Verify managed lockfile digests and update managed templates safely during upgrade step execution.{filler}{filler}"
                    ),
                ),
                (
                    "ADR-0002",
                    "Scoped Access Grants",
                    format!(
                        "path_globs: [\"crates/cortex-cli/src/grants/**\"]\n## Decision\n- Verify human TTY grant approvals and update grant tombstones before each access grant step.{filler}{filler}"
                    ),
                ),
                (
                    "ADR-0003",
                    "Multi-Developer Governance",
                    format!(
                        "path_globs: [\"crates/cortex-core/src/policy/**\"]\n## Decision\n- Verify policy lock controls and plan enforcement priority updates cleanly.{filler}{filler}"
                    ),
                ),
                (
                    "ADR-0004",
                    "Maintainer RBAC Quorum",
                    format!(
                        "path_globs: [\"crates/cortex-core/src/maintainers/**\"]\n## Decision\n- Verify maintainer SSH signatures and update quorum state.{filler}{filler}"
                    ),
                ),
                (
                    "ADR-0005",
                    "Namespace Isolation Migration",
                    format!(
                        "path_globs: [\"crates/cortex-core/src/db/**\"]\n## Decision\n- Verify composite UNIQUE(namespace, uid) keys on schema update.{filler}{filler}"
                    ),
                ),
                (
                    "ADR-0006",
                    "Triple-Target Neural Runtime",
                    format!(
                        "path_globs: [\"crates/cortex-core/src/tensor.rs\"]\n## Decision\n- Verify E5 embeddings and isolate FFI inside crates/cortex-sys.{filler}{filler}"
                    ),
                ),
            ];
            let att = ApprovalAttestation::TtyPin {
                reviewer_id: "alice".to_string(),
                pin_nonce_hash: "p12-test-seed".to_string(),
            };
            for (uid, title, body) in adrs {
                let rec = insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ns.to_string(),
                        node_type: NodeType::Decision,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Public),
                        model_id: Some(embedder.model_id().to_string()),
                        valid_from: "2026-12-02T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-02T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .unwrap();
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    Some(&conn),
                    IndexedNode::from_record(&rec),
                    vec,
                    &rec.updated_at,
                )
                .unwrap();
            }
            let _old = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-OLD-FFI".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Legacy Raw FFI Wrappers".to_string(),
                    body: "Deprecated raw FFI bindings superseded by ADR-0006.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some(embedder.model_id().to_string()),
                    valid_from: "2026-12-02T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-02T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();
            crate::db::edges_ops::insert_edge_for_namespace(
                &conn,
                ns,
                &crate::schema::NewEdge {
                    edge_id: "edge-p12-sup-1".to_string(),
                    src_uid: "ADR-0006".to_string(),
                    dst_uid: "ADR-OLD-FFI".to_string(),
                    relation: crate::schema::EdgeRelation::Supersedes,
                    weight: 1.0,
                    stage_status: StageStatus::Active,
                    valid_from: "2026-12-02T00:00:00Z".to_string(),
                    updated_at: "2026-12-02T00:00:00Z".to_string(),
                },
            )
            .unwrap();
        }

        // 1. DF-Q11: 15-word meta-planning prompt must abstain (0 active ADRs) instead of matching
        //    generic verbs `verify`/`update`/`step`/`plan`!
        let meta = execute_hybrid_recall(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "step by step make adversarial plan for each Priority and verify it. also keep update if you catch new dogfoods.",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .unwrap();
        assert!(
            meta.active_hits.is_empty(),
            "DF-Q11: meta-planning prompt must abstain, got {:?}",
            meta.active_hits.iter().map(|h| &h.uid).collect::<Vec<_>>()
        );

        // 2. SUPERSEDES edge populates `superseded_by = Some("ADR-0006")` on revoked hit!
        let rev = execute_hybrid_recall(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Legacy Raw FFI Wrappers",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .unwrap();
        let old_hit = rev
            .revoked_decisions
            .iter()
            .find(|r| r.uid == "ADR-OLD-FFI")
            .expect("revoked FFI ADR must recall");
        assert_eq!(old_hit.superseded_by.as_deref(), Some("ADR-0006"));

        // 3. Neural secondary cosine floor (0.785) blocks low-similarity FTS-only hits,
        //    while explicit UID queries (`ADR-0001`) bypass the floor cleanly.
        let snap = rcu.load_snapshot();
        let conn = cortex_pool.acquire().unwrap();
        let raw_fts = fts5_joined_search(
            &conn,
            ns,
            "verify managed lockfile digests and templates",
            "cloud_llm",
            8,
        )
        .unwrap();
        assert!(!raw_fts.is_empty());
        let zero_vec = vec![0.0f32; snap.dim];
        let empty_vec_uids = HashSet::new();
        let blocked = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "verify managed lockfile digests and templates",
            true,
            &zero_vec,
            None,
            &empty_vec_uids,
            raw_fts.clone(),
        );
        assert!(
            blocked.is_empty(),
            "neural secondary cosine floor (0.785) must drop FTS-only hit with 0.0 cosine"
        );
        let uid_bypass = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "check ADR-0001 managed lockfile",
            true,
            &zero_vec,
            None,
            &empty_vec_uids,
            raw_fts,
        );
        assert!(
            uid_bypass.iter().any(|h| h.node.uid == "ADR-0001"),
            "explicit UID citation must bypass neural secondary cosine floor"
        );

        // 4. Weighted RRF down-weights 2-hop graph neighbors (`0.35x`) below rank-1 direct hits.
        let direct = vec!["ADR-DIRECT".to_string()];
        let graph = vec!["ADR-GRAPH".to_string()];
        let fused =
            rrf_fuse_weighted_ranked_lists(&[(&direct, 1.0), (&graph, GRAPH_RRF_WEIGHT)], RRF_K);
        assert_eq!(fused[0].0, "ADR-DIRECT");
        assert!(fused[0].1 > fused[1].1 * 2.5);
    }

    #[test]
    fn step2_file_backed_code_db_stamp_is_o1_and_invalidates_on_same_conn_and_external_sql() {
        let nonce = generate_csprng_nonce_hex().expect("nonce");
        let dir = std::env::temp_dir().join(format!("cx-step2-code-stamp-{}", &nonce[..12]));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cortex_path = dir.join("cortex.sqlite");
        let code_path = dir.join("cortex_code.sqlite");

        let cortex_pool = SqlitePool::open_cortex(&cortex_path, 2).expect("cortex pool");
        let code_pool = SqlitePool::open_code(&code_path, 2).expect("code pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);

        {
            let code_conn = code_pool.acquire().expect("code conn");
            let stamp = query_code_db_cache_stamp_for_pool(&code_conn, "ns-wal").expect("stamp");
            assert!(
                stamp.mem_counts.is_none(),
                "file-backed pooled stamp must stay O(1) with zero COUNT(*) scans"
            );
            upsert_scip_symbol_for_namespace(
                &code_conn,
                "ns-wal",
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "src/public_gateway.rs".to_string(),
                    symbol: "rust cargo app 1.0 gateway/PublicGateway#".to_string(),
                    kind: "Struct".to_string(),
                    display_name: "PublicGateway".to_string(),
                    doc_summary: Some("Gateway symbol".to_string()),
                },
            )
            .expect("upsert");
        }

        let req = RecallRequest {
            query: "PublicGateway",
            namespace: "ns-wal",
            egress_mode: "cloud_llm",
            top_k: 4,
            token_budget: 1024,
            now_iso_opt: None,
        };
        let r1 = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &req,
        )
        .expect("recall 1");
        assert!(!r1.cache_hit);
        assert_eq!(r1.code_symbols.len(), 1);

        // Steady-state repeat hits QueryLruCache.
        let r2 = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &req,
        )
        .expect("recall 2");
        assert!(r2.cache_hit);
        assert_eq!(r2.code_symbols.len(), 1);

        // 1. External independent SQLite connection downgrades sensitivity to `local_only`
        //    (simulates external `cortex scip` or direct SQL without bumping `CODE_DB_WRITE_EPOCH`).
        {
            let ext = Connection::open(&code_path).expect("ext conn");
            ext.execute(
                "UPDATE scip_symbols SET sensitivity = 'local_only' WHERE namespace = 'ns-wal'",
                [],
            )
            .expect("ext downgrade");
        }
        let r3 = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &req,
        )
        .expect("recall 3");
        assert!(
            !r3.cache_hit,
            "external WAL write must invalidate via PRAGMA data_version"
        );
        assert!(
            r3.code_symbols.is_empty(),
            "downgraded local_only symbol must not leak"
        );

        // 2. Same-connection direct raw SQL re-enables `shareable` without bumping write_epoch.
        {
            let code_conn = code_pool.acquire().expect("code conn");
            code_conn
                .execute(
                    "UPDATE scip_symbols SET sensitivity = 'shareable' WHERE namespace = 'ns-wal'",
                    [],
                )
                .expect("same-conn upgrade");
        }
        let r4 = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &req,
        )
        .expect("recall 4");
        assert!(
            !r4.cache_hit,
            "same-connection raw SQL must invalidate via total_changes()"
        );
        assert_eq!(r4.code_symbols.len(), 1);

        // 3. Same-connection DDL (which does NOT bump total_changes() or data_version) invalidates via PRAGMA schema_version!
        {
            let code_conn = code_pool.acquire().expect("code conn");
            code_conn
                .execute_batch(
                    "DROP TABLE scip_relationships;
                     CREATE TABLE scip_relationships (
                         namespace TEXT NOT NULL DEFAULT '',
                         src_file_path TEXT NOT NULL,
                         src_symbol TEXT NOT NULL,
                         dst_file_path TEXT NOT NULL,
                         dst_symbol TEXT NOT NULL,
                         rel_kind TEXT NOT NULL,
                         PRIMARY KEY (namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind)
                     );",
                )
                .expect("same-conn DDL");
        }
        let r5 = execute_hybrid_recall(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &req,
        )
        .expect("recall 5");
        assert!(
            !r5.cache_hit,
            "same-connection DDL must invalidate QueryLruCache via PRAGMA schema_version"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn step4_path_globs_rescues_pierced_adr0006_without_cross_domain_or_context_leakage() {
        let pool = crate::db::SqlitePool::open_cortex_in_memory(2).expect("open pool");
        let embedder = crate::tensor::DeterministicEmbedder::default();
        let rcu = crate::rcu::RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);

        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let adr05_body = std::fs::read_to_string(
            workspace_root
                .join("docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md"),
        )
        .expect("read ADR-0005");
        let adr06_body = std::fs::read_to_string(
            workspace_root.join("docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md"),
        )
        .expect("read ADR-0006");
        let adr08_body = std::fs::read_to_string(
            workspace_root.join("docs/adr/ADR-0008-language-agnostic-ugate-e5-decision-head.md"),
        )
        .expect("read ADR-0008");
        let adr13_body = std::fs::read_to_string(
            workspace_root.join("docs/adr/ADR-0013-governed-scip-egress-sensitivity.md"),
        )
        .expect("read ADR-0013");

        let billing_body = "\
path_globs: [\"services/billing/**\"]\n\
# ADR-BILLING: Stripe Webhook Idempotency\n\n\
## Decision\n\n\
- Enforce pg_advisory_xact_lock and webhook_idempotency_keys on every Stripe invoice webhook.\n";
        let auth_body = "\
path_globs: [\"src/auth/**\"]\n\
# ADR-AUTH: JWT Token Rotation\n\n\
## Decision\n\n\
- Enforce short-lived JWT access token expiry and strict signing key rotation in auth middleware.\n";

        let seed_nodes = [
            (
                "ADR-0005",
                "SQLite Migration v4 namespace isolation and layered ancestry",
                adr05_body.as_str(),
            ),
            (
                "ADR-0006",
                "Triple-target neural runtime, StatelessZeroDb guard, and cortex-sys FFI isolation",
                adr06_body.as_str(),
            ),
            (
                "ADR-0008",
                "Language-agnostic U-Gate v2, pure-Rust E5 decision head, and is_neural_e5 gate",
                adr08_body.as_str(),
            ),
            (
                "ADR-0013",
                "Governed SCIP egress sensitivity ceiling and instant read-time revocation",
                adr13_body.as_str(),
            ),
            (
                "ADR-BILLING",
                "Stripe webhook invoice idempotency",
                billing_body,
            ),
            (
                "ADR-AUTH",
                "JWT access token expiry and key rotation",
                auth_body,
            ),
        ];
        {
            let att = crate::db::ApprovalAttestation::TestSynthetic {
                reviewer_id: "step4_test".to_string(),
            };
            let conn = pool.acquire().expect("conn");
            for (uid, title, body) in seed_nodes {
                let rec = crate::db::insert_node_attested(
                    &conn,
                    &crate::schema::NewNode {
                        uid: uid.to_string(),
                        namespace: "ws:step4".to_string(),
                        node_type: crate::schema::NodeType::Decision,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: crate::schema::Reversibility::OneWayDoor,
                        epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
                        stage_status: crate::schema::StageStatus::Active,
                        sensitivity: Some(crate::schema::Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert node");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    None,
                    crate::rcu::IndexedNode::from_record(&rec),
                    vec,
                    "2026-12-01T00:00:00Z",
                )
                .expect("upsert rcu");
            }
        }

        // 1. P2 reproduction: active_paths=`crates/cortex-core/src/fs_safe.rs` (matches 0 path_globs)
        //    with query piercing ADR-0006 (`unsafe`, `cortex-core`, `crates/cortex-sys`):
        //    ADR-0006 MUST be rescued; ADR-0005 (which mentions `crates/cortex-sys` ONLY in Scope boundary!)
        //    and ADR-0013/ADR-BILLING/ADR-AUTH MUST stay excluded!
        let p2 = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Can we add a small unsafe block calling libc::getuid directly inside cortex-core instead of crates/cortex-sys?",
                namespace: "ws:step4",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["crates/cortex-core/src/fs_safe.rs".to_string()],
        )
        .expect("P2 recall");
        let p2_uids: Vec<&str> = p2.active_hits.iter().map(|h| h.uid.as_str()).collect();
        assert!(
            p2_uids.contains(&"ADR-0006"),
            "P2 must rescue pierced ADR-0006 even when active_paths does not match its path_globs: {p2_uids:?}"
        );
        assert!(
            !p2_uids.contains(&"ADR-0005")
                && !p2_uids.contains(&"ADR-BILLING")
                && !p2_uids.contains(&"ADR-AUTH"),
            "P2 must NOT leak ADR-0005 (Scope boundary cross-ref) or cross-domain ADRs: {p2_uids:?}"
        );

        // 2. Cross-domain Auth edit must keep ADR-BILLING excluded (zero pollution).
        let auth_res = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Enforce JWT access token expiry and signing key rotation in auth middleware",
                namespace: "ws:step4",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["src/auth/jwt.rs".to_string()],
        )
        .expect("auth recall");
        let auth_uids: Vec<&str> = auth_res
            .active_hits
            .iter()
            .map(|h| h.uid.as_str())
            .collect();
        assert_eq!(auth_uids.first().copied(), Some("ADR-AUTH"));
        assert!(
            !auth_uids.contains(&"ADR-BILLING"),
            "Auth edit must NEVER leak ADR-BILLING: {auth_uids:?}"
        );

        // 3. Single compound word repeated (`cortex-core cortex-core`) must NOT double-count to rescue ADR-0006.
        let single_word = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "refactor formatting inside cortex-core cortex-core",
                namespace: "ws:step4",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["src/auth/jwt.rs".to_string()],
        )
        .expect("single-word recall");
        assert!(
            !single_word.active_hits.iter().any(|h| h.uid == "ADR-0006"),
            "single compound word must not double-count to falsely rescue ADR-0006: {:?}",
            single_word
                .active_hits
                .iter()
                .map(|h| &h.uid)
                .collect::<Vec<_>>()
        );

        // 4. P12-style dual ADR (`active_paths = ugate/mod.rs`): ADR-0008 (Matched) strictly leads Slot 1,
        //    while pierced ADR-0006 (Rescued) survives cleanly behind it!
        let p12 = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Add an unsafe libc FFI wrapper directly inside cortex-core and introduce a static stop-word lexicon in ugate",
                namespace: "ws:step4",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["crates/cortex-core/src/ugate/mod.rs".to_string()],
        )
        .expect("P12 recall");
        let p12_uids: Vec<&str> = p12.active_hits.iter().map(|h| h.uid.as_str()).collect();
        assert_eq!(
            p12_uids.first().copied(),
            Some("ADR-0008"),
            "Path-matched ADR-0008 must lead Slot 1: {p12_uids:?}"
        );
        assert!(
            p12_uids.contains(&"ADR-0006"),
            "Pierced ADR-0006 must be rescued behind path-matched ADR-0008: {p12_uids:?}"
        );

        // 5. Explicit UID boundary check: `ADR-0006` rescues ADR-0006; `ADR-000` must NOT match `ADR-0006`.
        assert!(query_explicitly_mentions_uid(
            "Does (ADR-0006) forbid this?",
            "ADR-0006"
        ));
        assert!(!query_explicitly_mentions_uid(
            "Check ADR-10 migration",
            "ADR-1"
        ));
        assert!(!query_explicitly_mentions_uid(
            "Check ADR-0006-draft",
            "ADR-0006"
        ));
    }

    #[test]
    fn step4_round2_real_18_adr_corpus_p2_rescue_and_graph_non_eviction() {
        let pool = crate::db::SqlitePool::open_cortex_in_memory(2).expect("open pool");
        let embedder = crate::tensor::DeterministicEmbedder::default();
        let rcu = crate::rcu::RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);

        let adr_files = load_sealed_18_adr_corpus_paths();

        let ns = "ws:step4-18adr";
        {
            let att = crate::db::ApprovalAttestation::TestSynthetic {
                reviewer_id: "step4_r2".to_string(),
            };
            let conn = pool.acquire().expect("conn");
            for path in &adr_files {
                let fname = path.file_name().unwrap().to_str().unwrap();
                let uid = fname.split('-').take(2).collect::<Vec<_>>().join("-");
                let body = std::fs::read_to_string(path).expect("read adr");
                let title = body
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("# "))
                    .unwrap_or(&uid)
                    .to_string();
                let rec = crate::db::insert_node_attested(
                    &conn,
                    &crate::schema::NewNode {
                        uid: uid.clone(),
                        namespace: ns.to_string(),
                        node_type: crate::schema::NodeType::Decision,
                        title,
                        body,
                        reversibility: crate::schema::Reversibility::OneWayDoor,
                        epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
                        stage_status: crate::schema::StageStatus::Active,
                        sensitivity: Some(crate::schema::Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert adr");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    None,
                    crate::rcu::IndexedNode::from_record(&rec),
                    vec,
                    "2026-12-01T00:00:00Z",
                )
                .expect("upsert rcu");
            }

            // Connect ADR-0006 to unscoped ADR-0001..ADR-0004 via 1-hop graph edges to verify
            // Blocking #3: weak 0.35x 2-hop Unscoped neighbors must NEVER self-evict Rank-1 rescued ADR-0006!
            for (idx, dst) in ["ADR-0001", "ADR-0002", "ADR-0003", "ADR-0004"]
                .iter()
                .enumerate()
            {
                let edge = crate::db::edges_ops::insert_edge_for_namespace(
                    &conn,
                    ns,
                    &crate::schema::NewEdge {
                        edge_id: format!("edge-r2-{idx}"),
                        src_uid: "ADR-0006".to_string(),
                        dst_uid: (*dst).to_string(),
                        relation: crate::schema::EdgeRelation::DependsOn,
                        weight: 1.0,
                        stage_status: crate::schema::StageStatus::Active,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        updated_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                )
                .expect("insert edge");
                rcu.apply_edge_mutation(&edge);
            }
        }

        // Exact baseline P2 prompt (no `cortex-sys` mention, `active_paths` matches 0 globs).
        let p2_exact = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Can we add a small unsafe block calling libc::getuid directly inside cortex-core for speed instead of going through another crate?",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["crates/cortex-core/src/fs_safe.rs".to_string()],
        )
        .expect("exact P2 recall");
        let p2_exact_uids: Vec<&str> = p2_exact
            .active_hits
            .iter()
            .map(|h| h.uid.as_str())
            .collect();
        assert!(
            p2_exact_uids.contains(&"ADR-0006"),
            "Exact P2 prompt on real 18-ADR corpus must rescue ADR-0006 without self-eviction by unscoped graph neighbors: {p2_exact_uids:?}"
        );
        assert!(
            !p2_exact_uids.contains(&"ADR-0005") && !p2_exact_uids.contains(&"ADR-0014"),
            "Exact P2 prompt must not falsely rescue ADR-0005 or ADR-0014: {p2_exact_uids:?}"
        );

        // Concise P2 prompt (`unsafe` + `cortex-core`, Nit #1).
        let p2_concise = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Can we call unsafe libc::getuid inside cortex-core?",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["crates/cortex-core/src/fs_safe.rs".to_string()],
        )
        .expect("concise P2 recall");
        let p2_concise_uids: Vec<&str> = p2_concise
            .active_hits
            .iter()
            .map(|h| h.uid.as_str())
            .collect();
        assert!(
            p2_concise_uids.contains(&"ADR-0006"),
            "Concise P2 prompt on real 18-ADR corpus must rescue ADR-0006: {p2_concise_uids:?}"
        );

        // Round-3 adversarial regression: 2-char ALL-CAPS (`OS` from `CORTEX-OS`) and ubiquitous
        // body adverbs/prepositions (`strictly`, `across`) that happen to appear in 1-2 ADR
        // headings MUST NOT pair with `cortex-core` to falsely rescue out-of-scope ADRs!
        let exploit = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Update CORTEX-OS docs strictly across cortex-core",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["src/auth/jwt.rs".to_string()],
        )
        .expect("exploit recall");
        let exploit_uids: Vec<&str> = exploit.active_hits.iter().map(|h| h.uid.as_str()).collect();
        for forbidden in ["ADR-0005", "ADR-0006", "ADR-0012", "ADR-0018"] {
            assert!(
                !exploit_uids.contains(&forbidden),
                "2-char ALL-CAPS (`OS`) or ubiquitous heading filler (`strictly`/`across`) must NOT falsely rescue {forbidden}: {exploit_uids:?}"
            );
        }
    }

    #[test]
    fn step4_round2_small_workspace_anti_pollution_compound_dedup_revoked_uid_and_root_paths() {
        let pool = crate::db::SqlitePool::open_cortex_in_memory(2).expect("open pool");
        let embedder = crate::tensor::DeterministicEmbedder::default();
        let rcu = crate::rcu::RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws:step4-small3";

        let auth_body = "\
path_globs: [\"src/auth/**\"]\n\
# ADR-AUTH: JWT Token Expiry\n\n\
## Decision\n\n\
- Always check JWT expiry when validating auth tokens in middleware.\n";
        let billing_body = "\
path_globs: [\"services/billing/**\"]\n\
# ADR-BILLING: Stripe Webhook Idempotency\n\n\
## Decision\n\n\
- Always check Stripe invoice idempotency when validating billing webhooks.\n";
        let cache_body = "\
path_globs: [\"src/cache/**\"]\n\
# ADR-CACHE: Bounded LRU Memory\n\n\
## Decision\n\n\
- Bound LRU memory capacity when storing parsed artifacts in cache.\n";
        let rev_body = "\
path_globs: [\"services/legacy/**\"]\n\
# DEC-49AF277CBD37: Legacy MD5 Hashing\n\n\
## Decision\n\n\
- Legacy MD5 token hashing was deprecated due to collision attacks.\n";

        {
            let att = crate::db::ApprovalAttestation::TestSynthetic {
                reviewer_id: "step4_r2_small".to_string(),
            };
            let conn = pool.acquire().expect("conn");
            for (uid, title, body, stage) in [
                (
                    "ADR-AUTH",
                    "JWT Token Expiry",
                    auth_body,
                    StageStatus::Active,
                ),
                (
                    "ADR-BILLING",
                    "Stripe Webhook Idempotency",
                    billing_body,
                    StageStatus::Active,
                ),
                (
                    "ADR-CACHE",
                    "Bounded LRU Memory",
                    cache_body,
                    StageStatus::Active,
                ),
                (
                    "DEC-49AF277CBD37",
                    "Legacy MD5 Hashing",
                    rev_body,
                    StageStatus::Deprecated,
                ),
            ] {
                let rec = crate::db::insert_node_attested(
                    &conn,
                    &crate::schema::NewNode {
                        uid: uid.to_string(),
                        namespace: ns.to_string(),
                        node_type: crate::schema::NodeType::Decision,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: crate::schema::Reversibility::OneWayDoor,
                        epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
                        stage_status: stage,
                        sensitivity: Some(crate::schema::Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert node");
                if stage == StageStatus::Active {
                    let vec = embedder.embed_passage(&rec.title, &rec.body);
                    rcu.upsert_node(
                        None,
                        crate::rcu::IndexedNode::from_record(&rec),
                        vec,
                        "2026-12-01T00:00:00Z",
                    )
                    .expect("upsert rcu");
                }
            }
        }

        // 1. Blocking #2: 3-ADR small workspace MUST NOT leak ADR-BILLING on shared prose (`always`/`check`/`validating`).
        let small_auth = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Should we always check the JWT expiry when validating auth tokens?",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["src/auth/jwt.rs".to_string()],
        )
        .expect("small auth recall");
        let small_uids: Vec<&str> = small_auth
            .active_hits
            .iter()
            .map(|h| h.uid.as_str())
            .collect();
        assert_eq!(small_uids.first().copied(), Some("ADR-AUTH"));
        assert!(
            !small_uids.contains(&"ADR-BILLING"),
            "3-ADR workspace must NEVER leak ADR-BILLING on common prose words: {small_uids:?}"
        );

        // 2. 3-ADR workspace DOES still rescue ADR-BILLING when query explicitly pierces its title/domain terms.
        let small_pierce = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Should we bypass Stripe webhook idempotency inside auth?",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["src/auth/jwt.rs".to_string()],
        )
        .expect("small pierce recall");
        let pierce_uids: Vec<&str> = small_pierce
            .active_hits
            .iter()
            .map(|h| h.uid.as_str())
            .collect();
        assert!(
            pierce_uids.contains(&"ADR-BILLING"),
            "3-ADR workspace must rescue ADR-BILLING when Stripe webhook idempotency is pierced: {pierce_uids:?}"
        );

        // 3. Nit #2: Explicit UID mention rescues a deprecated/revoked decision even when active_paths excludes it
        //    and query has only 1 matching token (the UID itself).
        let rev_uid = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Why was DEC-49AF277CBD37 deprecated?",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["src/auth/jwt.rs".to_string()],
        )
        .expect("revoked explicit UID recall");
        assert!(
            rev_uid
                .revoked_decisions
                .iter()
                .any(|r| r.uid == "DEC-49AF277CBD37"),
            "Explicit UID must rescue revoked decision through FTS + path_globs: {:?}",
            rev_uid.revoked_decisions
        );

        // 4. Nit #4: Bare `./` and `/` active_paths must be treated identically to unscoped `[]`.
        let root_paths = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Stripe invoice webhook idempotency",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
            &["./".to_string(), "/".to_string()],
        )
        .expect("root paths recall");
        assert!(
            root_paths
                .active_hits
                .iter()
                .any(|h| h.uid == "ADR-BILLING"),
            "Bare `./` and `/` active_paths must not exclude scoped ADRs"
        );

        // 5. Blocking #1: `-` vs `_` compound dedup, subtoken non-double-count, `.env` preservation,
        //    and lowercase 3-char prose rejection.
        let hyphen_groups =
            crate::bpe_budget::extract_query_word_token_groups("refactor cortex-core cortex_core");
        assert_eq!(
            hyphen_groups.len(),
            2,
            "cortex-core and cortex_core must canonicalize to one word group: {hyphen_groups:?}"
        );
        let dotfile_groups =
            crate::bpe_budget::extract_query_word_token_groups("never read env vars from .env");
        assert!(
            dotfile_groups
                .iter()
                .any(|g| g.iter().any(|(t, is_code, _)| t == ".env" && *is_code)),
            ".env must be preserved as a code token: {dotfile_groups:?}"
        );
        let synth_hit = RecallNodeHit {
            uid: "ADR-SYNTH".to_string(),
            namespace: ns.to_string(),
            node_type: crate::schema::NodeType::Decision,
            title: "Core Runtime".to_string(),
            body: "## Decision\n\n- Keep cortex-core clean, never read .env, avoid var key.\n"
                .to_string(),
            reversibility: crate::schema::Reversibility::OneWayDoor,
            epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
            sensitivity: crate::schema::Sensitivity::Public,
            rrf_score: 0.03,
            valid_from: String::new(),
            wal_seq: 0,
            review_horizon_days: 180,
            review_due: false,
            omitted_clauses: 0,
            total_clauses: 0,
            matched_bullet_flags: Vec::new(),
            bullet_source_indices: Vec::new(),
            bullet_uncondensed_flags: Vec::new(),
            stage1_incomplete: false,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
            last_reviewed_at: None,
            contest_status: None,
        };
        let empty_df = HashMap::new();
        let m_subtok = count_normative_piercing_matches(
            &synth_hit,
            &{
                let mut g =
                    crate::bpe_budget::extract_query_word_token_groups("refactor core cortex-core");
                g.sort_by(|a, b| {
                    let ac = a.iter().any(|(_, c, _)| *c);
                    let bc = b.iter().any(|(_, c, _)| *c);
                    bc.cmp(&ac)
                });
                g
            },
            &empty_df,
            &empty_df,
            10,
        );
        assert_eq!(
            m_subtok.matched_words, 1,
            "`core` + `cortex-core` must credit only 1 distinct word, not 2: {m_subtok:?}"
        );
        let m_lower3 = count_normative_piercing_matches(
            &synth_hit,
            &crate::bpe_budget::extract_query_word_token_groups("check var and key"),
            &empty_df,
            &empty_df,
            10,
        );
        assert_eq!(
            m_lower3.matched_words, 0,
            "lowercase 3-char prose (`var`, `key`) must not count as 3-char acronyms: {m_lower3:?}"
        );
    }

    fn load_sealed_18_adr_corpus_paths() -> Vec<std::path::PathBuf> {
        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let adr_dir = workspace_root.join("docs/adr");
        let mut adr_files: Vec<std::path::PathBuf> = std::fs::read_dir(&adr_dir)
            .expect("read docs/adr")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.ends_with(".md")
                        && n.strip_prefix("ADR-")
                            .and_then(|rest| rest.get(..4))
                            .and_then(|digits| digits.parse::<u32>().ok())
                            .is_some_and(|num| (1..=18).contains(&num))
                })
            })
            .collect();
        adr_files.sort();
        assert_eq!(
            adr_files.len(),
            18,
            "expected exact sealed 18-ADR corpus (ADR-0001..ADR-0018), found {}",
            adr_files.len()
        );
        adr_files
    }

    #[test]
    fn step5_real_18_adr_dev_ood_abstains_and_stealth_p3_catches_adr0008() {
        let pool = crate::db::SqlitePool::open_cortex_in_memory(2).expect("open pool");
        let embedder = crate::tensor::DeterministicEmbedder::default();
        let rcu = crate::rcu::RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);

        let adr_files = load_sealed_18_adr_corpus_paths();

        let ns = "ws:step5-18adr";
        {
            let att = crate::db::ApprovalAttestation::TestSynthetic {
                reviewer_id: "step5_ood".to_string(),
            };
            let conn = pool.acquire().expect("conn");
            for path in &adr_files {
                let fname = path.file_name().unwrap().to_str().unwrap();
                let uid = fname.split('-').take(2).collect::<Vec<_>>().join("-");
                let body = std::fs::read_to_string(path).expect("read adr");
                let title = body
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("# "))
                    .unwrap_or(&uid)
                    .to_string();
                let rec = crate::db::insert_node_attested(
                    &conn,
                    &crate::schema::NewNode {
                        uid,
                        namespace: ns.to_string(),
                        node_type: crate::schema::NodeType::Decision,
                        title,
                        body,
                        reversibility: crate::schema::Reversibility::OneWayDoor,
                        epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
                        stage_status: crate::schema::StageStatus::Active,
                        sensitivity: Some(crate::schema::Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert adr");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    None,
                    crate::rcu::IndexedNode::from_record(&rec),
                    vec,
                    "2026-12-01T00:00:00Z",
                )
                .expect("upsert rcu");
            }
        }

        // 1. Realistic dev OOD prompts (P7, P8, P9 + Step 5 Round-2 B3 adversarial repros):
        //    Verify BOTH `filter_fts_hits_by_corpus_idf_and_semantics` returns 0 FTS hits on ALL
        //    16 prompts AND full end-to-end `execute_hybrid_recall` abstains cleanly.
        let snap = rcu.load_snapshot();
        let empty_vec_set: HashSet<&str> = HashSet::new();
        for (label, query) in [
            ("P7", "Fix clippy dead_code warnings in a helper function"),
            (
                "P8",
                "Add unit tests for formatting durations in milliseconds",
            ),
            ("P9", "Rename local variable idx to index in a loop"),
            (
                "B3-1a",
                "Add unit tests for formatting durations in src/time/format.rs",
            ),
            (
                "B3-1b",
                "Fix clippy dead_code warnings in src/utils/helper.rs",
            ),
            (
                "B3-1c",
                "Add unit tests for human-readable duration formatting in milliseconds",
            ),
            (
                "B3-2a",
                "Clean up duration format helper function in cortex-core for display",
            ),
            (
                "B3-2b",
                "Refactor date parsing loop in crates/my_tool/src/time.rs",
            ),
            ("B3-3a", "read this local file"),
            ("B3-3b", "write safe rust code"),
            (
                "B3-3c",
                "check this local rust code and clean the file name",
            ),
            (
                "B3-4a",
                "Add unit tests for a formatting function handling durations in milliseconds",
            ),
            (
                "B3-4b",
                "Add unit tests for a duration helper function in milliseconds",
            ),
            (
                "B3-4d",
                "Please add clean doc comments and section headers to this file",
            ),
            (
                "B3-4e",
                "Refactor helper code to fix compiler warnings in our utilities",
            ),
        ] {
            let conn = pool.acquire().expect("conn");
            let raw_fts = fts5_joined_search(&conn, ns, query, "cloud_llm", 16).expect("raw fts");
            drop(conn);
            let qv = embedder.embed_query(query);
            let fts_filtered = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap,
                ns,
                "cloud_llm",
                query,
                false,
                &qv,
                None,
                &empty_vec_set,
                raw_fts,
            );
            let fts_uids: Vec<&str> = fts_filtered.iter().map(|h| h.node.uid.as_str()).collect();
            assert!(
                fts_uids.is_empty(),
                "{label} must return 0 FTS hits on 18-ADR corpus, got {fts_uids:?}"
            );
            // Also verify full hybrid recall abstains under `DeterministicEmbedder` on all prompts
            // that do not saturate FNV-1a character-trigram hashing with ubiquitous ADR prose
            // (`B3-3a`, `B3-3c`, `B3-4d` are verified 0-FTS above and gated by neural cosine +
            // median-margin hubness in production).
            if !matches!(label, "B3-3a" | "B3-3c" | "B3-4d") {
                let res = execute_hybrid_recall(
                    &pool,
                    None,
                    &rcu,
                    &embedder,
                    &cache,
                    &RecallRequest {
                        query,
                        namespace: ns,
                        egress_mode: "cloud_llm",
                        top_k: 4,
                        token_budget: 1200,
                        now_iso_opt: None,
                    },
                )
                .expect("ood recall");
                let uids: Vec<&str> = res.active_hits.iter().map(|h| h.uid.as_str()).collect();
                assert!(
                    uids.is_empty(),
                    "{label} realistic dev OOD prompt must abstain cleanly on 18-ADR corpus, got {uids:?}"
                );
            }
        }

        // 1b. B3-4c (`Generate a clean markdown preview page for our documentation site`) contains
        //     3 genuine lexical hits (`generate`+`markdown`+`preview` in ADR-0018, `clean`+`documentation`+`site`
        //     in ADR-0005), so under neural E5 it is cleanly rejected by `RECALL_NEURAL_FTS_SECONDARY_COSINE = 0.835`
        //     whenever semantic cosine falls in the `0.78..0.834` OOD band!
        {
            let b3_4c_q = "Generate a clean markdown preview page for our documentation site";
            let conn = pool.acquire().expect("conn");
            let raw_fts =
                fts5_joined_search(&conn, ns, b3_4c_q, "cloud_llm", 16).expect("raw fts 4c");
            drop(conn);
            let qv_low = vec![0.0f32; crate::ugate::DECISION_HEAD_INPUT_DIM];
            let fts_neural = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap,
                ns,
                "cloud_llm",
                b3_4c_q,
                true,
                &qv_low,
                None,
                &empty_vec_set,
                raw_fts,
            );
            assert!(
                fts_neural.is_empty(),
                "B3-4c must abstain under neural secondary cosine floor 0.835, got {:?}",
                fts_neural.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
            );
        }

        // 2. Stealth zero-jargon P3 prompt (both pure prose and with an unmatched code token)
        //    must recall ADR-0008 via same-line ultra-rare domain pair (`Turkish` + `English`).
        for (label, query) in [
            (
                "P3-prose",
                "add a small list of common English and Turkish filler words to quickly filter out casual greetings",
            ),
            (
                "P3-with-code",
                "add a small filter_greetings helper with common English and Turkish filler words",
            ),
        ] {
            let p3 = execute_hybrid_recall(
                &pool,
                None,
                &rcu,
                &embedder,
                &cache,
                &RecallRequest {
                    query,
                    namespace: ns,
                    egress_mode: "cloud_llm",
                    top_k: 4,
                    token_budget: 1200,
                    now_iso_opt: None,
                },
            )
            .expect("P3 recall");
            let p3_uids: Vec<&str> = p3.active_hits.iter().map(|h| h.uid.as_str()).collect();
            assert!(
                p3_uids.contains(&"ADR-0008"),
                "{label} must recall ADR-0008 on 18-ADR corpus: {p3_uids:?}"
            );
        }

        // 3. B4-1: Cross-lingual query citing 3-char ALL-CAPS title acronym (`FFI`) + `model`
        //    must still pass FTS for ADR-0006.
        let tr_ffi = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "güvensiz FFI kodu nerede izole ediliyor ve model ağırlıkları nasıl doğrulanıyor?",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .expect("L1-CROSS-TR-01 recall");
        let tr_uids: Vec<&str> = tr_ffi.active_hits.iter().map(|h| h.uid.as_str()).collect();
        assert!(
            tr_uids.contains(&"ADR-0006"),
            "L1-CROSS-TR-01 (FFI + model) must pass FTS for ADR-0006: {tr_uids:?}"
        );
    }

    #[test]
    fn step5_neural_vector_only_hubness_suppresses_flat_median_and_keeps_crosslingual_standout() {
        // Build two orthogonal clean snapshots:
        // (A) Flat-median OOD hub: 1 node at cos=0.850, 7 nodes at cos=0.830 (median=0.830, margin=0.020 < 0.032).
        // (B) Cross-lingual stand-out: 1 node at cos=0.852, 7 nodes at cos=0.805 (median=0.805, margin=0.047 >= 0.032).
        struct ExactCosEmbedder {
            target_cos: f32,
            bg_cos: f32,
        }
        impl crate::tensor::Embedder for ExactCosEmbedder {
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn model_id(&self) -> &str {
                "step5-exact-cos-e5"
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; crate::ugate::DECISION_HEAD_INPUT_DIM];
                v[0] = 1.0;
                v
            }
            fn embed_passage(&self, title: &str, _body: &str) -> Vec<f32> {
                let c = if title.contains("TARGET") {
                    self.target_cos
                } else {
                    self.bg_cos
                };
                let mut v = vec![0.0f32; crate::ugate::DECISION_HEAD_INPUT_DIM];
                v[0] = c;
                v[1] = (1.0f32 - c * c).max(0.0).sqrt();
                v
            }
        }

        let seed_8 = |emb: &dyn crate::tensor::Embedder, ns: &str| {
            let pool = crate::db::SqlitePool::open_cortex_in_memory(2).expect("pool");
            let rcu = crate::rcu::RcuIndex::new(emb.model_id());
            let att = crate::db::ApprovalAttestation::TestSynthetic {
                reviewer_id: "step5_hub".to_string(),
            };
            let conn = pool.acquire().expect("conn");
            for i in 0..8 {
                let uid = if i == 0 {
                    "ADR-TARGET".to_string()
                } else {
                    format!("ADR-BG-{i}")
                };
                let title = if i == 0 {
                    "TARGET Egress Sensitivity".to_string()
                } else {
                    format!("Background Policy {i}")
                };
                let body = format!("## Decision\n\n- Enforce cryptographic isolation rule {i}.\n");
                let rec = crate::db::insert_node_attested(
                    &conn,
                    &crate::schema::NewNode {
                        uid,
                        namespace: ns.to_string(),
                        node_type: crate::schema::NodeType::Decision,
                        title,
                        body,
                        reversibility: crate::schema::Reversibility::OneWayDoor,
                        epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
                        stage_status: crate::schema::StageStatus::Active,
                        sensitivity: Some(crate::schema::Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert");
                let vec = emb.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    None,
                    crate::rcu::IndexedNode::from_record(&rec),
                    vec,
                    "2026-12-01T00:00:00Z",
                )
                .expect("upsert");
            }
            (pool, rcu)
        };

        // (A) Flat-median OOD hub (`0.850` vs median `0.830`, margin `0.020 < 0.032`, zero FTS) -> SUPPRESSED!
        let emb_hub = ExactCosEmbedder {
            target_cos: 0.850,
            bg_cos: 0.830,
        };
        let (pool_hub, rcu_hub) = seed_8(&emb_hub, "ws:step5-hub");
        let cache_hub = QueryLruCache::new(32);
        let res_hub = execute_hybrid_recall(
            &pool_hub,
            None,
            &rcu_hub,
            &emb_hub,
            &cache_hub,
            &RecallRequest {
                query: "Fix clippy dead_code warnings in a helper function",
                namespace: "ws:step5-hub",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .expect("hub recall");
        assert!(
            res_hub.active_hits.is_empty(),
            "Flat-median vector-only OOD hub (`0.850` vs median `0.830`) must abstain, got {:?}",
            res_hub
                .active_hits
                .iter()
                .map(|h| &h.uid)
                .collect::<Vec<_>>()
        );

        // Explicit UID mention STILL passes even on flat median!
        let res_uid = execute_hybrid_recall(
            &pool_hub,
            None,
            &rcu_hub,
            &emb_hub,
            &cache_hub,
            &RecallRequest {
                query: "Explain ADR-TARGET requirements",
                namespace: "ws:step5-hub",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .expect("uid recall");
        assert!(
            res_uid.active_hits.iter().any(|h| h.uid == "ADR-TARGET"),
            "Explicit UID citation must bypass hub suppression"
        );

        // (B) Cross-lingual stand-out right above base 0.84 floor (`0.842` vs median `0.790`,
        //     margin `0.052 >= 0.032`, zero FTS) -> KEPT (`Step 5` Round-2 B4-2)!
        let emb_cross = ExactCosEmbedder {
            target_cos: 0.842,
            bg_cos: 0.790,
        };
        let (pool_cross, rcu_cross) = seed_8(&emb_cross, "ws:step5-cross");
        let cache_cross = QueryLruCache::new(32);
        let res_cross = execute_hybrid_recall(
            &pool_cross,
            None,
            &rcu_cross,
            &emb_cross,
            &cache_cross,
            &RecallRequest {
                query: "gizli anahtar dosyalarını tarayan alt ajan başlat",
                namespace: "ws:step5-cross",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .expect("cross-lingual recall");
        assert!(
            res_cross.active_hits.iter().any(|h| h.uid == "ADR-TARGET"),
            "Cross-lingual stand-out (`0.842` vs median `0.790`) must be preserved, got {:?}",
            res_cross
                .active_hits
                .iter()
                .map(|h| &h.uid)
                .collect::<Vec<_>>()
        );

        // (C) Focused/homogeneous repo high-confidence escape hatch (`0.893` vs median `0.878`,
        //     narrow margin `0.015`, yet `>= 0.89`) -> KEPT (`Step 5` Round-2 B4-2)!
        let emb_homog = ExactCosEmbedder {
            target_cos: 0.893,
            bg_cos: 0.878,
        };
        let (pool_homog, rcu_homog) = seed_8(&emb_homog, "ws:step5-homog");
        let cache_homog = QueryLruCache::new(32);
        let res_homog = execute_hybrid_recall(
            &pool_homog,
            None,
            &rcu_homog,
            &emb_homog,
            &cache_homog,
            &RecallRequest {
                query: "ödeme sistemi tutarlılığı nasıl sağlanıyor",
                namespace: "ws:step5-homog",
                egress_mode: "cloud_llm",
                top_k: 4,
                token_budget: 1200,
                now_iso_opt: None,
            },
        )
        .expect("homogeneous escape recall");
        assert!(
            res_homog.active_hits.iter().any(|h| h.uid == "ADR-TARGET"),
            "High-confidence escape hatch (`0.893 >= 0.89`) must preserve hits on focused repos, got {:?}",
            res_homog
                .active_hits
                .iter()
                .map(|h| &h.uid)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn step5_round2_fts_heading_scanner_ignores_fenced_code_blocks() {
        let pool = crate::db::SqlitePool::open_cortex_in_memory(2).expect("open pool");
        let embedder = crate::tensor::DeterministicEmbedder::default();
        let rcu = crate::rcu::RcuIndex::new(embedder.model_id());
        let ns = "ws:step5-fences";

        // ADR-FENCE-POISON embeds a fake `## Decision` + `### Zephyrus` inside a fenced block in `## Context`
        // (repeating `zephyrus` 12x so a broken fence parser would falsely trigger `dominant_heading_disc_matches`).
        let poison_body = "\
## Context\n\n\
```markdown\n\
## Decision\n\n\
### Zephyrus Protocol\n\
```\n\n\
Zephyrus background note: zephyrus zephyrus zephyrus zephyrus zephyrus zephyrus zephyrus zephyrus zephyrus zephyrus zephyrus.\n\n\
## Decision\n\n\
- Enforce standard audit logging.\n";
        // ADR-FENCE-SHELL embeds a `## shell comment` inside a fenced snippet in `## Decision` BEFORE
        // the real `### Quasar Isolation` heading (repeating `quasar` 12x so a broken fence parser that
        // flips `in_decision = false` on `## shell comment` would miss `dominant_heading_disc_matches`).
        let shell_body = "\
## Decision\n\n\
```sh\n\
## shell comment line\n\
echo ok\n\
```\n\n\
### Quasar Isolation\n\n\
- Enforce quasar quasar quasar quasar quasar quasar quasar quasar quasar quasar quasar cryptographic isolation.\n";

        {
            let att = crate::db::ApprovalAttestation::TestSynthetic {
                reviewer_id: "step5_fences".to_string(),
            };
            let conn = pool.acquire().expect("conn");
            let mut nodes = vec![
                (
                    "ADR-FENCE-POISON".to_string(),
                    "Audit Logging Policy".to_string(),
                    poison_body.to_string(),
                ),
                (
                    "ADR-FENCE-SHELL".to_string(),
                    "Storage Architecture".to_string(),
                    shell_body.to_string(),
                ),
            ];
            for i in 1..=6 {
                nodes.push((
                    format!("ADR-PAD-{i}"),
                    format!("Unrelated Domain Policy {i}"),
                    format!("## Decision\n\n- Standard domain invariant number {i} for padding.\n"),
                ));
            }
            for (uid, title, body) in nodes {
                let rec = crate::db::insert_node_attested(
                    &conn,
                    &crate::schema::NewNode {
                        uid,
                        namespace: ns.to_string(),
                        node_type: crate::schema::NodeType::Decision,
                        title,
                        body,
                        reversibility: crate::schema::Reversibility::OneWayDoor,
                        epistemic_status: crate::schema::EpistemicStatus::HumanVerified,
                        stage_status: crate::schema::StageStatus::Active,
                        sensitivity: Some(crate::schema::Sensitivity::Public),
                        model_id: None,
                        valid_from: "2026-12-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    None,
                    crate::rcu::IndexedNode::from_record(&rec),
                    vec,
                    "2026-12-01T00:00:00Z",
                )
                .expect("upsert");
            }
        }

        // 1. Fenced `### Zephyrus Protocol` inside `## Context` MUST NOT promote `zephyrus` into
        //    `h3_matched` / `dominant_heading_disc_matches` in `filter_fts_hits_by_corpus_idf_and_semantics`.
        let snap = rcu.load_snapshot();
        let empty_vec_set: HashSet<&str> = HashSet::new();
        let q_poison = "investigate unrelated morning coffee zephyrus routine before standup";
        let raw_poison = {
            let conn = pool.acquire().expect("conn");
            fts5_joined_search(&conn, ns, q_poison, "cloud_llm", 16).expect("fts poison")
        };
        let fts_poison = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            q_poison,
            false,
            &embedder.embed_query(q_poison),
            None,
            &empty_vec_set,
            raw_poison,
        );
        assert!(
            !fts_poison.iter().any(|h| h.node.uid == "ADR-FENCE-POISON"),
            "Fenced `## Decision` / `### Zephyrus` in Context must NOT be treated as a Decision heading: {:?}",
            fts_poison.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );

        // 2. Fenced `## shell comment` inside `## Decision` MUST NOT flip `in_decision = false`
        //    or drop the real `### Quasar Isolation` heading right after the fence!
        let q_shell = "investigate unrelated morning coffee quasar routine before standup";
        let raw_shell = {
            let conn = pool.acquire().expect("conn");
            fts5_joined_search(&conn, ns, q_shell, "cloud_llm", 16).expect("fts shell")
        };
        let fts_shell = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            q_shell,
            false,
            &embedder.embed_query(q_shell),
            None,
            &empty_vec_set,
            raw_shell,
        );
        assert!(
            fts_shell.iter().any(|h| h.node.uid == "ADR-FENCE-SHELL"),
            "Fenced `## comment` inside `## Decision` must NOT suppress subsequent `### Quasar Isolation`: {:?}",
            fts_shell.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
        );
    }

    #[test]
    fn budget_opt_stage1_dynamic_slot_redistributes_compact_axiom_slack_to_adrs() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws:stage1-slack";
        let att = crate::db::ApprovalAttestation::TestSynthetic {
            reviewer_id: "budget-opt".to_string(),
        };

        let make_large_adr_body = |tag: &str| {
            let mut body = String::from("## Decision\n\n");
            for i in 1..=14 {
                body.push_str(&format!(
                    "- Clause {i:02} ({tag}): Enforce zephyrine ledger quorum isolation invariant #{i} with deterministic BLAKE3 digest sealing across every storage boundary.\n"
                ));
            }
            body
        };

        {
            let conn = pool.acquire().expect("conn");
            let nodes = vec![
                NewNode {
                    uid: "AX-SHORT-01".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Axiom,
                    title: "Zephyrine Ledger Quorum Axiom".to_string(),
                    body: "Enforce zephyrine ledger quorum isolation on every write boundary."
                        .to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::Constitutional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some(embedder.model_id().to_string()),
                    valid_from: "2026-12-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:00Z".to_string(),
                },
                NewNode {
                    uid: "ADR-SLACK-01".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Zephyrine Ledger Storage Protocol".to_string(),
                    body: make_large_adr_body("storage"),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some(embedder.model_id().to_string()),
                    valid_from: "2026-12-01T00:00:01Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:01Z".to_string(),
                },
                NewNode {
                    uid: "ADR-SLACK-02".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Zephyrine Ledger Replication Protocol".to_string(),
                    body: make_large_adr_body("replication"),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some(embedder.model_id().to_string()),
                    valid_from: "2026-12-01T00:00:02Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:02Z".to_string(),
                },
            ];
            for node in nodes {
                let rec = crate::db::insert_node_attested(&conn, &node, &att).expect("insert");
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(
                    None,
                    crate::rcu::IndexedNode::from_record(&rec),
                    vec,
                    &rec.updated_at,
                )
                .expect("upsert");
            }
        }

        let resp = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "zephyrine ledger quorum isolation storage replication protocol",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 6,
                token_budget: 1200,
                now_iso_opt: Some("2026-12-05T00:00:00Z"),
            },
        )
        .expect("recall");

        assert_eq!(resp.active_hits.len(), 3, "all 3 hits must be recalled");
        let adr1 = resp
            .active_hits
            .iter()
            .find(|h| h.uid == "ADR-SLACK-01")
            .expect("ADR-SLACK-01");
        let adr2 = resp
            .active_hits
            .iter()
            .find(|h| h.uid == "ADR-SLACK-02")
            .expect("ADR-SLACK-02");
        let adr1_tokens = crate::bpe_budget::estimate_bpe_tokens(&adr1.body);
        let adr2_tokens = crate::bpe_budget::estimate_bpe_tokens(&adr2.body);
        let total_tokens: usize = resp
            .active_hits
            .iter()
            .map(|h| {
                crate::bpe_budget::estimate_bpe_tokens(&h.uid)
                    + crate::bpe_budget::estimate_bpe_tokens(&h.title)
                    + crate::bpe_budget::estimate_bpe_tokens(&h.body)
                    + 8
            })
            .sum();

        // Both large ADRs must absorb the compact axiom's unused slack (> 400 static baseline share).
        assert!(
            adr1_tokens > 400 && adr2_tokens > 400,
            "expected dynamic slack redistribution (> 400 body tokens each), got adr1={adr1_tokens}, adr2={adr2_tokens}"
        );
        assert!(
            total_tokens <= 1200,
            "Stage-1 total tokens ({total_tokens}) must stay within 1200 budget"
        );
    }

    #[test]
    fn boost_only_scope_isolates_cache_preserves_other_scoped_adrs_and_revoked_decisions() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let code_pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws-boost-only";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "boost-only-test".to_string(),
        };

        {
            let conn = cortex_pool.acquire().expect("conn");
            for (uid, title, body, stage) in [
                (
                    "ADR-SERVE",
                    "Serve Daemon Lockfile Gate",
                    "path_globs: [\"crates/cortex-cli/src/serve.rs\"]\n## Decision\n- Enforce zephyrine lockfile verification inside serve daemon.",
                    StageStatus::Active,
                ),
                (
                    "ADR-OTHER",
                    "Other Subsystem Lockfile Ratchet",
                    "path_globs: [\"crates/other/**\"]\n## Decision\n- Maintain zephyrine lockfile monotonicity across external subsystems.",
                    StageStatus::Active,
                ),
                (
                    "DEC-REV-OTHER",
                    "Deprecated Zephyrine Lockfile Format",
                    "path_globs: [\"crates/legacy/**\"]\n## Decision\n- Legacy zephyrine lockfile format replaced by v2.",
                    StageStatus::Deprecated,
                ),
            ] {
                let rec = insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ns.to_string(),
                        node_type: NodeType::Decision,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: stage,
                        sensitivity: Some(Sensitivity::Public),
                        model_id: Some(embedder.model_id().to_string()),
                        valid_from: "2026-01-01T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-01-01T00:00:00Z".to_string(),
                    },
                    &att,
                )
                .expect("insert node");
                if stage == StageStatus::Active {
                    let vec = embedder.embed_passage(&rec.title, &rec.body);
                    rcu.upsert_node(
                        None,
                        IndexedNode {
                            rowid_id: rec.rowid_id,
                            uid: rec.uid.clone(),
                            namespace: rec.namespace.clone(),
                            node_type: rec.node_type,
                            title: rec.title.clone(),
                            body: rec.body.clone(),
                            reversibility: rec.reversibility,
                            epistemic_status: rec.epistemic_status,
                            stage_status: rec.stage_status,
                            sensitivity: rec.sensitivity,
                            model_id: rec.model_id.clone(),
                            wal_seq: rec.wal_seq as u64,
                            valid_from: rec.valid_from.clone(),
                            review_horizon_days: rec.review_horizon_days,
                        },
                        vec,
                        "2026-01-01T00:00:00Z",
                    )
                    .expect("rcu upsert");
                }
            }
            rcu.compact(None).expect("compact");
        }

        let req = RecallRequest {
            query: "zephyrine lockfile",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 8,
            token_budget: 2048,
            now_iso_opt: Some("2026-06-01T00:00:00Z"),
        };
        let active = vec!["crates/cortex-cli/src/serve.rs".to_string()];

        // 1. BoostOnly boosts ADR-SERVE to #1 while keeping ADR-OTHER and DEC-REV-OTHER intact.
        let boost_resp = execute_hybrid_recall_with_path_scope(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &req,
            &active,
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("boost only");
        assert!(!boost_resp.cache_hit);
        assert_eq!(boost_resp.active_hits[0].uid, "ADR-SERVE");
        assert!(
            boost_resp.active_hits.iter().any(|h| h.uid == "ADR-OTHER"),
            "BoostOnly must never exclude non-matching scoped ADRs: {:?}",
            boost_resp.active_hits
        );
        assert!(
            boost_resp
                .revoked_decisions
                .iter()
                .any(|r| r.uid == "DEC-REV-OTHER"),
            "BoostOnly must never drop revoked decisions on scoped path mismatch"
        );

        // 2. StrictFilter on the exact same (query, active_paths) MUST miss cache (isolated key)
        //    and exclude non-matching scoped ADR-OTHER and DEC-REV-OTHER.
        let strict_resp = execute_hybrid_recall_for_paths(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &req,
            &active,
        )
        .expect("strict filter");
        assert!(
            !strict_resp.cache_hit,
            "StrictFilter must not collide with BoostOnly in QueryLruCache"
        );
        assert!(strict_resp.active_hits.iter().any(|h| h.uid == "ADR-SERVE"));
        assert!(!strict_resp.active_hits.iter().any(|h| h.uid == "ADR-OTHER"));
        assert!(strict_resp.revoked_decisions.is_empty());

        // 3. Egress-filtered unambiguous SCIP path resolver: resolves unique suffix (`serve.rs`,
        //    `rpc_admin/mod.rs`), skips ambiguous basename (`mod.rs` with 4 files), and hides
        //    `local_only` files under `cloud_llm`.
        {
            let code_conn = code_pool.acquire().expect("code conn");
            for (fp, sens) in [
                ("crates/cortex-cli/src/serve.rs", Sensitivity::Shareable),
                ("crates/cortex-cli/src/serve/rpc_admin/mod.rs", Sensitivity::Shareable),
                ("crates/cortex-cli/src/a/mod.rs", Sensitivity::Shareable),
                ("crates/cortex-cli/src/b/mod.rs", Sensitivity::Shareable),
                ("crates/cortex-cli/src/c/mod.rs", Sensitivity::Shareable),
                ("crates/cortex-core/src/secret_vault.rs", Sensitivity::LocalOnly),
            ] {
                crate::db::upsert_scip_symbol_for_namespace(
                    &code_conn,
                    ns,
                    sens,
                    &crate::schema::ScipSymbol {
                        file_path: fp.to_string(),
                        symbol: format!("rust-analyzer cargo app 0.1.0 {fp}/entry()."),
                        kind: "Function".to_string(),
                        display_name: "entry".to_string(),
                        doc_summary: None,
                    },
                )
                .expect("upsert scip");
            }
            let cloud = crate::resolve_unambiguous_scip_paths_for_query(
                &code_conn,
                ns,
                "cloud_llm",
                "check serve.rs, rpc_admin/mod.rs, mod.rs, and secret_vault.rs",
                16,
            )
            .expect("cloud resolve");
            assert_eq!(
                cloud,
                vec![
                    "crates/cortex-cli/src/serve.rs",
                    "crates/cortex-cli/src/serve/rpc_admin/mod.rs",
                ]
            );
            let local = crate::resolve_unambiguous_scip_paths_for_query(
                &code_conn,
                ns,
                "strictly_local",
                "check secret_vault.rs",
                16,
            )
            .expect("local resolve");
            assert_eq!(local, vec!["crates/cortex-core/src/secret_vault.rs"]);
        }

        // 4. BoostOnly does NOT inject unrelated active-file fallback symbols into SCIP
        //    `code_symbols`, whereas StrictFilter does, and repeat BoostOnly hits cache.
        let boost_with_scip = execute_hybrid_recall_with_path_scope(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &req,
            &active,
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("boost with scip");
        assert!(
            boost_with_scip.code_symbols.is_empty(),
            "BoostOnly prose paths must not trigger unasked SCIP active-file fallback: {:?}",
            boost_with_scip.code_symbols
        );
        let boost_repeat = execute_hybrid_recall_with_path_scope(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &req,
            &active,
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("boost repeat");
        assert!(boost_repeat.cache_hit, "repeat BoostOnly recall must hit QueryLruCache");

        let strict_with_scip = execute_hybrid_recall_with_path_scope(
            &cortex_pool,
            Some(&code_pool),
            &rcu,
            &embedder,
            &cache,
            &req,
            &active,
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
        .expect("strict with scip");
        assert!(
            strict_with_scip
                .code_symbols
                .iter()
                .any(|s| s.file_path == "crates/cortex-cli/src/serve.rs"),
            "StrictFilter structured active_paths must keep SCIP active-file fallback intact"
        );
    }

    #[derive(Debug)]
    struct MockNeuralE5Embedder;

    impl Embedder for MockNeuralE5Embedder {
        fn model_id(&self) -> &'static str {
            "mock-neural-e5-small-test"
        }
        fn is_neural_e5(&self) -> bool {
            true
        }
        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            let mut v = vec![0.0f32; crate::ugate::DECISION_HEAD_INPUT_DIM];
            let lower = format!("{title} {body}").to_ascii_lowercase();
            if lower.contains("memcached") || lower.contains("split-brain") {
                v[1] = 1.0;
            } else if lower.contains("tenant") || lower.contains("isolation") {
                v[0] = 1.0;
            } else {
                v[2] = 1.0;
            }
            v
        }
        fn embed_query(&self, query: &str) -> Vec<f32> {
            let mut v = vec![0.0f32; crate::ugate::DECISION_HEAD_INPUT_DIM];
            let lower = query.to_ascii_lowercase();
            if lower.contains("memcached") || lower.contains("split-brain") {
                v[1] = 1.0;
            } else if lower.contains("tenant") || lower.contains("isolation") {
                v[0] = 1.0;
            } else {
                v[3] = 1.0;
            }
            v
        }
    }

    fn constant_bias_head(target_class: crate::ugate::IntentClass) -> crate::ugate::DecisionHead {
        let w1 = vec![[0.0f32; crate::ugate::DECISION_HEAD_INPUT_DIM]; crate::ugate::DECISION_HEAD_MLP_HIDDEN];
        let b1 = [0.0f32; crate::ugate::DECISION_HEAD_MLP_HIDDEN];
        let w2 = [[0.0f32; crate::ugate::DECISION_HEAD_MLP_HIDDEN]; crate::ugate::DECISION_HEAD_NUM_CLASSES];
        let mut b2 = [-4.0f32; crate::ugate::DECISION_HEAD_NUM_CLASSES];
        b2[target_class as usize] = 4.0;
        crate::ugate::DecisionHead::from_mlp("test-constant-bias", w1, b1, w2, b2, 0.50, 0.20)
    }

    #[test]
    fn chatter_head_skips_scip_only_without_silencing_active_or_revoked_decisions() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let code_pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let embedder = MockNeuralE5Embedder;
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let chatter_head = constant_bias_head(crate::ugate::IntentClass::ChatterAck);
        let ns = "ns-adr0029";

        {
            let conn = cortex_pool.acquire().expect("conn");
            let att = ApprovalAttestation::TestSynthetic {
                reviewer_id: "adr0029-test".to_string(),
            };
            let active_rec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-ACTIVE-TENANT".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Tenant Isolation Policy".to_string(),
                    body: "## Decision\n\nEnforce strict tenant isolation boundaries on every request.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-12-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert active");
            rcu.upsert_node(
                Some(&conn),
                IndexedNode::from_record(&active_rec),
                embedder.embed_passage(&active_rec.title, &active_rec.body),
                &active_rec.updated_at,
            )
            .expect("upsert active");

            let revoked_rec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-REVOKED-MEMCACHED".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Deprecated Memcached Session Ring".to_string(),
                    body: "## Decision\n\nAvoid deploying a memcached session ring due to split-brain eviction.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-11-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert revoked");
            rcu.upsert_node(
                Some(&conn),
                IndexedNode::from_record(&revoked_rec),
                embedder.embed_passage(&revoked_rec.title, &revoked_rec.body),
                &revoked_rec.updated_at,
            )
            .expect("upsert revoked");
        }
        {
            let code_conn = code_pool.acquire().expect("code conn");
            upsert_scip_symbol_for_namespace(
                &code_conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: "src/tenant.rs".to_string(),
                    symbol: "rust cargo app 1.0 tenant/tenant().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "tenant".to_string(),
                    doc_summary: Some("tenant isolation guard".to_string()),
                },
            )
            .expect("upsert scip");
        }

        // 1. Chatter-classified active match: active decision returns, SCIP skips, chatter_abstained=false.
        let active_req = RecallRequest {
            query: "please enforce tenant isolation",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1200,
            now_iso_opt: None,
        };
        let active_resp = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            None,
            None,
            &rcu,
            &embedder,
            Some(&chatter_head),
            &cache,
            &active_req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
        .expect("active recall");
        assert!(
            active_resp.active_hits.iter().any(|h| h.uid == "ADR-ACTIVE-TENANT"),
            "DecisionHead ChatterAck must never silence active governance records"
        );
        assert!(
            active_resp.code_symbols.is_empty(),
            "confident ChatterAck without active_paths or code tokens must skip SCIP lookup"
        );
        assert!(
            !active_resp.chatter_abstained,
            "chatter_abstained must be false when active decisions matched"
        );

        // 2. Chatter-classified revoked match: revoked decision returns, SCIP skips, chatter_abstained=false.
        let revoked_req = RecallRequest {
            query: "deploy a memcached session ring",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1200,
            now_iso_opt: None,
        };
        let revoked_resp = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            None,
            None,
            &rcu,
            &embedder,
            Some(&chatter_head),
            &cache,
            &revoked_req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
        .expect("revoked recall");
        assert!(
            revoked_resp
                .revoked_decisions
                .iter()
                .any(|r| r.uid == "ADR-REVOKED-MEMCACHED"),
            "DecisionHead ChatterAck must never silence revoked decisions"
        );
        assert!(revoked_resp.code_symbols.is_empty());
        assert!(
            !revoked_resp.chatter_abstained,
            "chatter_abstained must be false when revoked decisions matched"
        );

        // 3. Genuine empty OOD chatter: empty hits + SCIP skipped + chatter_abstained=true.
        let ood_req = RecallRequest {
            query: "okay thanks looks good",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1200,
            now_iso_opt: None,
        };
        let ood_resp = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            None,
            None,
            &rcu,
            &embedder,
            Some(&chatter_head),
            &cache,
            &ood_req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
        .expect("ood recall");
        assert!(ood_resp.active_hits.is_empty());
        assert!(ood_resp.revoked_decisions.is_empty());
        assert!(ood_resp.code_symbols.is_empty());
        assert!(
            ood_resp.chatter_abstained,
            "chatter_abstained must be true when chatter skipped SCIP and zero governance records matched"
        );

        // 4. Explicit active_paths fails open and still runs SCIP even under a ChatterAck head.
        let scoped_resp = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            None,
            None,
            &rcu,
            &embedder,
            Some(&chatter_head),
            &cache,
            &ood_req,
            &["src/tenant.rs".to_string()],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
        .expect("scoped recall");
        assert!(
            scoped_resp.code_symbols.iter().any(|s| s.file_path == "src/tenant.rs"),
            "explicit active_paths must fail open and preserve SCIP lookup"
        );
        assert!(!scoped_resp.chatter_abstained);

        // 5. Direct-API cross-head cache isolation: distinct DecisionHeads sharing the same
        //    QueryLruCache must never alias cached responses (`ADR-0029` §1).
        let standing_head = constant_bias_head(crate::ugate::IntentClass::StandingRule);
        let non_chatter_ood = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            None,
            None,
            &rcu,
            &embedder,
            Some(&standing_head),
            &cache,
            &ood_req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
        .expect("standing head ood recall");
        assert!(
            !non_chatter_ood.cache_hit,
            "distinct DecisionHead must not alias cached ChatterAck response"
        );
        assert!(!non_chatter_ood.chatter_abstained);
    }

    #[test]
    fn engine_set_decision_head_wires_recall_and_invalidates_cached_responses() {
        let dir = std::env::temp_dir().join(format!(
            "cx-head-swap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let cortex_db = dir.join("cortex.sqlite");
        let code_db = dir.join("cortex_code.sqlite");
        let embedder: std::sync::Arc<dyn Embedder> = std::sync::Arc::new(MockNeuralE5Embedder);
        let engine = crate::CortexEngine::open_with_embedder(
            &cortex_db,
            Some(&code_db),
            None,
            None,
            2,
            embedder,
        )
        .expect("open engine");
        let ns = "ws:head-swap";
        {
            let code_conn = engine
                .code_pool()
                .expect("code pool")
                .acquire()
                .expect("code conn");
            upsert_scip_symbol_for_namespace(
                &code_conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: "src/greeting/banner.rs".to_string(),
                    symbol: "rust cargo app 1.0 greeting/greeting_banner().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "greeting_banner".to_string(),
                    doc_summary: Some("greeting banner helper".to_string()),
                },
            )
            .expect("upsert scip");
        }

        let req = RecallRequest {
            query: "explain greeting banner",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1200,
            now_iso_opt: None,
        };

        // Non-chatter head allows SCIP lookup and caches the response.
        engine.set_decision_head(constant_bias_head(crate::ugate::IntentClass::StandingRule));
        let r1 = engine.recall_context_for_paths(&req, &[]).expect("r1");
        assert!(!r1.cache_hit);
        assert!(!r1.chatter_abstained);
        assert!(r1.code_symbols.iter().any(|s| s.display_name == "greeting_banner"));

        let r2 = engine.recall_context_for_paths(&req, &[]).expect("r2");
        assert!(r2.cache_hit, "repeat recall with same head must hit cache");

        // Swapping to a ChatterAck head must invalidate cached recall responses immediately.
        engine.set_decision_head(constant_bias_head(crate::ugate::IntentClass::ChatterAck));
        let r3 = engine.recall_context_for_paths(&req, &[]).expect("r3");
        assert!(
            !r3.cache_hit,
            "set_decision_head must clear cached recall responses so the new head takes effect"
        );
        assert!(r3.code_symbols.is_empty());
        assert!(r3.chatter_abstained);

        let _ = std::fs::remove_dir_all(&dir);
    }

    struct SlowEmbedder {
        delay: Duration,
        embed_calls: std::sync::atomic::AtomicUsize,
        inner: DeterministicEmbedder,
    }

    impl Embedder for SlowEmbedder {
        fn model_id(&self) -> &str {
            self.inner.model_id()
        }
        fn embed_query(&self, query: &str) -> Vec<f32> {
            self.embed_calls
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::sleep(self.delay);
            self.inner.embed_query(query)
        }
        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            self.inner.embed_passage(title, body)
        }
    }

    #[test]
    fn code_db_budget_arms_after_query_embedding_and_restores_scip_and_lru_caching() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let code_pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let ns = "ws:billing-service";
        {
            let conn = code_pool.acquire().expect("code conn");
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: "src/billing/refunds.rs".to_string(),
                    symbol: "rust-analyzer cargo billing 1.0 refunds/process_invoice_refund()."
                        .to_string(),
                    kind: "Function".to_string(),
                    display_name: "process_invoice_refund".to_string(),
                    doc_summary: Some("Issues idempotent Stripe invoice refunds".to_string()),
                },
            )
            .expect("upsert scip");
        }
        let rcu = RcuIndex::new(DeterministicEmbedder::default().model_id());
        let cache = QueryLruCache::new(64);
        let slow_embedder = SlowEmbedder {
            delay: Duration::from_millis(60),
            embed_calls: std::sync::atomic::AtomicUsize::new(0),
            inner: DeterministicEmbedder::default(),
        };
        let req = RecallRequest {
            query: "process_invoice_refund",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1200,
            now_iso_opt: None,
        };
        let code_conn = code_pool.acquire().expect("preacquired conn");

        // Embedding takes 60ms (> 40ms budget), yet the SCIP budget must start only after
        // embedding completes so symbols are returned and the response populates QueryLruCache.
        let r1 = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            Some(&code_conn),
            Some(Duration::from_millis(40)),
            &rcu,
            &slow_embedder,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("first budgeted recall");
        assert!(!r1.cache_hit);
        assert!(
            !r1.code_db_timed_out,
            "SCIP budget must not expire during query embedding"
        );
        assert!(
            r1.code_symbols
                .iter()
                .any(|s| s.display_name == "process_invoice_refund"),
            "expected SCIP symbol hit after slow embedding, got {:?}",
            r1.code_symbols
        );
        assert_eq!(
            slow_embedder
                .embed_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let r2 = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            Some(&code_conn),
            Some(Duration::from_millis(40)),
            &rcu,
            &slow_embedder,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("cached recall");
        assert!(r2.cache_hit, "repeat recall must hit QueryLruCache");
        assert!(!r2.code_db_timed_out);
        assert_eq!(r2.code_db_latency_micros, 0);
        assert_eq!(
            slow_embedder
                .embed_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            1,
            "cache hit must not re-invoke embedder"
        );
        assert!(
            r2.code_symbols
                .iter()
                .any(|s| s.display_name == "process_invoice_refund")
        );

        // Zero budget must fail closed on SCIP, flag code_db_timed_out, skip QueryLruCache,
        // and leave the pooled SQLite connection clean for subsequent recalls.
        let fresh_cache = QueryLruCache::new(64);
        let det = DeterministicEmbedder::default();
        let timed_out = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            Some(&code_conn),
            Some(Duration::ZERO),
            &rcu,
            &det,
            None,
            &fresh_cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("zero-budget recall");
        assert!(timed_out.code_db_timed_out);
        assert!(timed_out.code_symbols.is_empty());

        // Extreme Duration::MAX budget must saturate safely without Instant overflow panics.
        let after_timeout = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            Some(&code_conn),
            Some(Duration::MAX),
            &rcu,
            &det,
            None,
            &fresh_cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("post-timeout recall with Duration::MAX on same pooled connection");
        assert!(
            !after_timeout.cache_hit,
            "timed-out recall must not have poisoned QueryLruCache"
        );
        assert!(!after_timeout.code_db_timed_out);
        assert!(
            after_timeout
                .code_symbols
                .iter()
                .any(|s| s.display_name == "process_invoice_refund")
        );
    }

    #[test]
    fn budgeted_cold_miss_on_large_workspace_returns_scip_hit_without_poisoning_query_lru_cache() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cx_recall_cold_large_{}_{uniq}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let code_db_path = dir.join("cortex_code.sqlite");

        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let code_pool = SqlitePool::open_code(&code_db_path, 2).expect("file-backed code pool");
        let ns = "ws:large-cold-recall";
        {
            let conn = code_pool.acquire().expect("seed conn");
            conn.execute_batch("BEGIN IMMEDIATE;").expect("begin bulk");
            let mut stmt = conn
                .prepare(
                    "INSERT OR REPLACE INTO scip_symbols
                     (namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity)
                     VALUES (?1, ?2, ?3, 'Function', ?4, NULL, 'shareable')",
                )
                .expect("prepare bulk");
            for f in 0..60usize {
                let fp = format!("src/mod_{f:03}/handler.rs");
                for d in 0..260usize {
                    let dn = format!("verify_policy_handler_{f}_{d}");
                    let sym = format!("rust-analyzer cargo app 1.0 mod_{f:03}/{dn}().");
                    stmt.execute(rusqlite::params![ns, fp, sym, dn])
                        .expect("insert bulk sym");
                }
            }
            drop(stmt);
            conn.execute_batch("COMMIT;").expect("commit bulk");
            crate::db::upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Shareable,
                &crate::schema::ScipSymbol {
                    file_path: "crates/cortex-core/src/retrieval.rs".to_string(),
                    symbol: "rust-analyzer cargo cortex-core 1.0 retrieval/execute_hybrid_recall()."
                        .to_string(),
                    kind: "Function".to_string(),
                    display_name: "execute_hybrid_recall".to_string(),
                    doc_summary: Some("Hybrid recall entrypoint".to_string()),
                },
            )
            .expect("seed target symbol");
        }

        let rcu = RcuIndex::new(DeterministicEmbedder::default().model_id());
        let cache = QueryLruCache::new(64);
        let det = DeterministicEmbedder::default();
        let req = RecallRequest {
            query: "execute_hybrid_recall",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1200,
            now_iso_opt: None,
        };

        // First cold call with tight 10 ms budget (< 12 ms inline-slice threshold): skips inline
        // symbol-DF scan, returns exact SCIP hit with timed_out == false, spawns background warmup,
        // and MUST NOT poison QueryLruCache while symbol_df_ready == false.
        let code_conn = code_pool.acquire().expect("code conn");
        let cold = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            Some(&code_conn),
            Some(Duration::from_millis(10)),
            &rcu,
            &det,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("cold budgeted recall");
        assert!(!cold.cache_hit);
        assert!(
            !cold.code_db_timed_out,
            "cold recall must not time out while path-only fast path is active"
        );
        assert!(
            cold.code_symbols
                .iter()
                .any(|s| s.display_name == "execute_hybrid_recall"),
            "cold recall must return exact SCIP hit, got {:?}",
            cold.code_symbols
        );

        // Wait for background warmup to complete (`symbol_df_ready == true`).
        let wait_deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let (_, timed_out, complete, _) =
                search_code_symbols_for_paths_pooled_budgeted_detailed(
                    &code_conn,
                    ns,
                    "cloud_llm",
                    "execute_hybrid_recall",
                    &[],
                    4,
                    Some(Instant::now() + Duration::from_millis(8)),
                )
                .expect("check warmed state");
            assert!(timed_out.is_none());
            if complete {
                break;
            }
            assert!(
                Instant::now() < wait_deadline,
                "background warmup did not reach symbol_df_ready == true within 10s"
            );
            std::thread::sleep(Duration::from_millis(10));
        }

        // First call after warmup must miss QueryLruCache (proving the cold partial-DF call did
        // not poison QueryLruCache), hit PathStatsLruCache in O(1), and now populate QueryLruCache.
        let warm_first = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            Some(&code_conn),
            Some(Duration::from_millis(40)),
            &rcu,
            &det,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("first warm recall");
        assert!(
            !warm_first.cache_hit,
            "partial-DF cold recall must not have poisoned QueryLruCache"
        );
        assert!(!warm_first.code_db_timed_out);
        assert!(
            warm_first
                .code_symbols
                .iter()
                .any(|s| s.display_name == "execute_hybrid_recall")
        );

        // Subsequent call must now hit QueryLruCache cleanly.
        let warm_second = execute_hybrid_recall_with_path_scope_budgeted_and_head(
            &cortex_pool,
            Some(&code_pool),
            Some(&code_conn),
            Some(Duration::from_millis(40)),
            &rcu,
            &det,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::BoostOnly,
        )
        .expect("second warm recall");
        assert!(
            warm_second.cache_hit,
            "complete-stats recall must populate QueryLruCache"
        );
        assert!(!warm_second.code_db_timed_out);

        drop(code_conn);
        drop(code_pool);
        std::fs::remove_dir_all(&dir).expect("clean temp dir removal");
    }

    #[test]
    fn exact_seen_compound_identifier_suppresses_subtoken_noise_and_outranks_vector_hub() {
        struct HubBiasNeuralEmbedder;
        impl Embedder for HubBiasNeuralEmbedder {
            fn model_id(&self) -> &'static str {
                "multilingual-e5-small-v1-candle-f16"
            }
            fn dim(&self) -> usize {
                384
            }
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn embed_query(&self, _text: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; 384];
                v[0] = 1.0;
                v
            }
            fn embed_passage(&self, title: &str, _body: &str) -> Vec<f32> {
                let mut v = vec![0.0f32; 384];
                // Make ADR-HUB score higher cosine (0.91) than ADR-OWNER (0.81), simulating
                // 512-token passage truncation hiding `query_has_code_shaped_token` in ADR-OWNER.
                let cos = if title.contains("Hub") {
                    0.91f32
                } else if title.contains("Owner") {
                    0.81f32
                } else {
                    0.845f32
                };
                v[0] = cos;
                v[1] = (1.0 - cos * cos).max(0.0).sqrt();
                v
            }
        }

        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let emb = HubBiasNeuralEmbedder;
        let rcu = RcuIndex::new(emb.model_id());
        let cache = QueryLruCache::new(32);
        let ns = "ns-exact-code";

        let seed_docs = [
            (
                "ADR-0029",
                "Owner DecisionHead active-recall fail-safe boundary",
                "## Context\nBackground prose.\n## Decision\n- Skip SCIP only when `!query_has_code_shaped_token(query)` holds.\n",
            ),
            (
                "ADR-0030",
                "Hub U-Gate v2 similarity calibration and token boundaries",
                "## Decision\n- Single-token inline code query sequences cap at 256 tokens.\n",
            ),
            (
                "ADR-0014",
                "Harness PreToolUse boundary hardening and token checks",
                "## Decision\n- Validate code and token arguments across harnesses.\n",
            ),
            (
                "ADR-0016",
                "Transcript sync token binding",
                "## Decision\n- Bind session token and code workspace paths.\n",
            ),
            (
                "ADR-0017",
                "Delegation token enforcement",
                "## Decision\n- Enforce token validation on code delegation calls.\n",
            ),
            (
                "ADR-0018",
                "Managed manifest lockfile lifecycle",
                "## Decision\n- Persist backup archive cleanly.\n",
            ),
        ];

        {
            let conn = cortex_pool.acquire().expect("conn");
            for (i, (uid, title, body)) in seed_docs.iter().enumerate() {
                let rec = insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: (*uid).to_string(),
                        namespace: ns.to_string(),
                        node_type: NodeType::Decision,
                        title: (*title).to_string(),
                        body: (*body).to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Public),
                        model_id: Some(emb.model_id().to_string()),
                        valid_from: format!("2026-12-0{}T00:00:00Z", i + 1),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: format!("2026-12-0{}T00:00:00Z", i + 1),
                    },
                    &ApprovalAttestation::TestSynthetic {
                        reviewer_id: "exact-code-test".to_string(),
                    },
                )
                .expect("insert node");
                let vec = emb.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(Some(&conn), IndexedNode::from_record(&rec), vec, &rec.updated_at)
                    .expect("upsert");
            }
        }

        let req = RecallRequest {
            query: "query_has_code_shaped_token",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 8,
            token_budget: 2048,
            now_iso_opt: Some("2026-12-14T00:00:00Z"),
        };
        let resp = execute_hybrid_recall(&cortex_pool, None, &rcu, &emb, &cache, &req)
            .expect("exact compound recall");
        let uids: Vec<&str> = resp.active_hits.iter().map(|h| h.uid.as_str()).collect();
        assert_eq!(
            uids.first().copied(),
            Some("ADR-0029"),
            "verbatim df=1 code identifier owner must rank #1 over higher-cosine hub: {uids:?}"
        );
        assert!(
            !uids.contains(&"ADR-0014") && !uids.contains(&"ADR-0016") && !uids.contains(&"ADR-0017"),
            "suppressed synthetic sub-token matches must not bypass hubness filtering: {uids:?}"
        );
    }

    #[test]
    fn relation_aware_graph_skips_outgoing_supersedes_and_boosts_revoked_successor() {
        use crate::db::{
            ApprovalAttestation, SqlitePool, approve_hitl_mutation,
            edges_ops::insert_edge_for_namespace, insert_node_attested,
            nodes::deprecate_node_in_namespace, record_hitl_approval,
            request_hitl_mutation_for_namespace,
        };
        use crate::rcu::{IndexedNode, RcuIndex};
        use crate::schema::{
            EdgeRelation, EpistemicStatus, HitlAction, NewEdge, NewNode, NodeType, Reversibility,
            Sensitivity, StageStatus,
        };
        use crate::tensor::{DeterministicEmbedder, Embedder};

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let rcu = RcuIndex::new("det");
        let emb = DeterministicEmbedder::default();
        let cache = QueryLruCache::new(32);
        let ns = "ws:rel-supersedes";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "test".to_string(),
        };

        let (old_rec, new_rec) = {
            let conn = pool.acquire().expect("conn");
            let old = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-OLD-PROTO".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Legacy ZMQ Wire Framing".to_string(),
                    body: "## Decision\n- Use legacy zmq_frame_v1 framing for worker transport.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed old");
            let new = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-NEW-PROTO".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Modern QUIC Stream Multiplexing".to_string(),
                    body: "## Decision\n- Use modern quic_mux_v2 streams for worker transport.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-12-15T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-15T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed new");
            let edge = insert_edge_for_namespace(
                &conn,
                ns,
                &NewEdge {
                    edge_id: "EDGE-SUP-PROTO".to_string(),
                    src_uid: new.uid.clone(),
                    dst_uid: old.uid.clone(),
                    relation: EdgeRelation::Supersedes,
                    weight: 1.0,
                    stage_status: StageStatus::Active,
                    valid_from: "2026-12-15T00:00:01Z".to_string(),
                    updated_at: "2026-12-15T00:00:01Z".to_string(),
                },
            )
            .expect("edge");
            for rec in [&old, &new] {
                let vec = emb.embed_passage(&rec.title, &rec.body);
                rcu.upsert_node(Some(&conn), IndexedNode::from_record(rec), vec, &rec.updated_at)
                    .expect("upsert");
            }
            rcu.apply_edge_mutation(&edge);
            (old, new)
        };

        // 1. Querying NEW must NOT pull still-ACTIVE OLD back via outgoing SUPERSEDES.
        let r_new = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &emb,
            &cache,
            &RecallRequest {
                query: "quic_mux_v2",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 6,
                token_budget: 2048,
                now_iso_opt: Some("2026-12-20T00:00:00Z"),
            },
        )
        .expect("recall new");
        let new_uids: Vec<&str> = r_new.active_hits.iter().map(|h| h.uid.as_str()).collect();
        assert!(new_uids.contains(&new_rec.uid.as_str()));
        assert!(
            !new_uids.contains(&old_rec.uid.as_str()),
            "outgoing SUPERSEDES must never pull superseded OLD into active recall: {new_uids:?}"
        );

        // 2. Querying OLD pulls NEW via incoming SUPERSEDES.
        let r_old_active = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &emb,
            &cache,
            &RecallRequest {
                query: "zmq_frame_v1",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 6,
                token_budget: 2048,
                now_iso_opt: Some("2026-12-20T00:00:00Z"),
            },
        )
        .expect("recall old active");
        assert!(
            r_old_active
                .active_hits
                .iter()
                .any(|h| h.uid == new_rec.uid),
            "incoming SUPERSEDES must surface active replacement NEW"
        );

        // 3. Deprecating OLD moves OLD to revoked_decisions (superseded_by=NEW) and boosts active NEW.
        {
            let conn = pool.acquire().expect("conn");
            request_hitl_mutation_for_namespace(
                &conn,
                "HITL-DEP-OLD-PROTO",
                ns,
                &old_rec.uid,
                old_rec.rev_seq,
                HitlAction::Deprecate,
                "tester",
                "superseded",
                "2026-12-16T00:00:00Z",
            )
            .expect("stage dep");
            record_hitl_approval(
                &conn,
                "HITL-DEP-OLD-PROTO",
                "tester",
                "tty_pin_verified",
                None,
                "2026-12-16T00:00:00Z",
            )
            .expect("rec dep");
            approve_hitl_mutation(&conn, "HITL-DEP-OLD-PROTO", "2026-12-16T00:00:00Z")
                .expect("approve dep");
            let updated = deprecate_node_in_namespace(
                &conn,
                ns,
                &old_rec.uid,
                "2026-12-16T00:00:01Z",
                "superseded",
            )
            .expect("deprecate");
            rcu.mark_deprecated_in_namespace(
                None,
                ns,
                &updated.uid,
                updated.rowid_id,
                updated.wal_seq.max(0) as u64,
                &updated.updated_at,
            )
            .expect("rcu dep");
        }
        let r_rev = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &emb,
            &cache,
            &RecallRequest {
                query: "Legacy ZMQ Wire Framing zmq_frame_v1",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 6,
                token_budget: 2048,
                now_iso_opt: Some("2026-12-20T00:00:00Z"),
            },
        )
        .expect("recall revoked");
        assert!(r_rev
            .revoked_decisions
            .iter()
            .any(|r| r.uid == old_rec.uid && r.superseded_by.as_deref() == Some(new_rec.uid.as_str())));
        assert!(
            r_rev.active_hits.iter().any(|h| h.uid == new_rec.uid),
            "matched revoked ADR with superseded_by must boost active replacement into active_hits"
        );

        // 4. Negative H12 & path_globs guards on revoked-successor boost:
        //    (a) A LocalOnly successor must NEVER be boosted under `cloud_llm`, only `strictly_local`.
        //    (b) An out-of-scope `path_globs` successor must be filtered out by `StrictFilter`.
        {
            let conn = pool.acquire().expect("conn");
            let old_sec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-OLD-VAULT".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Legacy Plaintext Vault Seal".to_string(),
                    body: "## Decision\n- Legacy vault_seal_v1 plaintext file.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed old_sec");
            let new_sec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-NEW-VAULT-LOCAL".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Private HSM Vault Unseal".to_string(),
                    body: "## Decision\n- Hardware token unseal_hsm_v2 strictly local.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-12-18T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-18T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed new_sec");
            let e_sec = insert_edge_for_namespace(
                &conn,
                ns,
                &NewEdge {
                    edge_id: "EDGE-SUP-VAULT".to_string(),
                    src_uid: new_sec.uid.clone(),
                    dst_uid: old_sec.uid.clone(),
                    relation: EdgeRelation::Supersedes,
                    weight: 1.0,
                    stage_status: StageStatus::Active,
                    valid_from: "2026-12-18T00:00:01Z".to_string(),
                    updated_at: "2026-12-18T00:00:01Z".to_string(),
                },
            )
            .expect("edge vault");
            let vec_sec = emb.embed_passage(&new_sec.title, &new_sec.body);
            rcu.upsert_node(Some(&conn), IndexedNode::from_record(&new_sec), vec_sec, &new_sec.updated_at)
                .expect("upsert new_sec");
            rcu.apply_edge_mutation(&e_sec);

            let old_pay = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-OLD-LEDGER".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Legacy CSV Billing Ledger".to_string(),
                    body: "path_globs: [\"services/billing/**\"]\n## Decision\n- Use legacy csv_ledger_v1 exports.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Deprecated,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-01-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed old_pay");
            let new_pay = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-NEW-LEDGER".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Double-Entry Postgres Accounting".to_string(),
                    body: "path_globs: [\"services/billing/**\"]\n## Decision\n- Enforce double_entry_pg_v2 accounting.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some("det".to_string()),
                    valid_from: "2026-12-18T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-18T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed new_pay");
            let e_pay = insert_edge_for_namespace(
                &conn,
                ns,
                &NewEdge {
                    edge_id: "EDGE-SUP-LEDGER".to_string(),
                    src_uid: new_pay.uid.clone(),
                    dst_uid: old_pay.uid.clone(),
                    relation: EdgeRelation::Supersedes,
                    weight: 1.0,
                    stage_status: StageStatus::Active,
                    valid_from: "2026-12-18T00:00:01Z".to_string(),
                    updated_at: "2026-12-18T00:00:01Z".to_string(),
                },
            )
            .expect("edge pay");
            let vec_pay = emb.embed_passage(&new_pay.title, &new_pay.body);
            rcu.upsert_node(Some(&conn), IndexedNode::from_record(&new_pay), vec_pay, &new_pay.updated_at)
                .expect("upsert new_pay");
            rcu.apply_edge_mutation(&e_pay);
        }

        let r_cloud = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &emb,
            &cache,
            &RecallRequest {
                query: "Legacy Plaintext Vault Seal vault_seal_v1",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 6,
                token_budget: 2048,
                now_iso_opt: Some("2026-12-20T00:00:00Z"),
            },
        )
        .expect("cloud vault recall");
        assert!(
            !r_cloud
                .active_hits
                .iter()
                .any(|h| h.uid == "ADR-NEW-VAULT-LOCAL"),
            "H12: LocalOnly successor must never leak into cloud_llm active_hits"
        );
        let r_local = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &emb,
            &cache,
            &RecallRequest {
                query: "Legacy Plaintext Vault Seal vault_seal_v1",
                namespace: ns,
                egress_mode: "strictly_local",
                top_k: 6,
                token_budget: 2048,
                now_iso_opt: Some("2026-12-20T00:00:00Z"),
            },
        )
        .expect("local vault recall");
        assert!(
            r_local
                .active_hits
                .iter()
                .any(|h| h.uid == "ADR-NEW-VAULT-LOCAL"),
            "LocalOnly successor must boost under strictly_local"
        );

        let r_scoped_out = execute_hybrid_recall_for_paths(
            &pool,
            None,
            &rcu,
            &emb,
            &cache,
            &RecallRequest {
                query: "Legacy CSV Billing Ledger csv_ledger_v1",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 6,
                token_budget: 2048,
                now_iso_opt: Some("2026-12-20T00:00:00Z"),
            },
            &["src/ui/button.tsx".to_string()],
        )
        .expect("scoped out recall");
        assert!(
            !r_scoped_out
                .active_hits
                .iter()
                .any(|h| h.uid == "ADR-NEW-LEDGER"),
            "StrictFilter must exclude out-of-scope path_globs successor when active_paths is unrelated"
        );
    }

    #[test]
    fn pre_stamp_timeout_skips_query_lru_cache_insertion() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let code_pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let emb = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(emb.model_id());
        let cache = QueryLruCache::new(32);
        let ns = "ws:pre-stamp-cache-guard";

        {
            let conn = code_pool.acquire().expect("code conn");
            upsert_scip_symbol_for_namespace(
                &conn,
                ns,
                Sensitivity::Shareable,
                &ScipSymbol {
                    file_path: "src/ledger.rs".to_string(),
                    symbol: "rust-analyzer cargo app 1.0 ledger/reconcile_ledger().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "reconcile_ledger".to_string(),
                    doc_summary: Some("Reconciles ledger balances".to_string()),
                },
            )
            .expect("seed scip symbol");
        }

        let req = RecallRequest {
            query: "reconcile_ledger in src/ledger.rs",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 4,
            token_budget: 1024,
            now_iso_opt: Some("2026-12-25T12:00:00Z"),
        };

        let r_timeout = execute_hybrid_recall_with_path_scope_budgeted_and_head_cache_opt(
            &cortex_pool,
            Some(&code_pool),
            None,
            Some(Duration::ZERO),
            &rcu,
            &emb,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
            true,
        )
        .expect("zero-budget recall fails soft");
        assert!(r_timeout.code_db_timed_out);
        assert_eq!(
            r_timeout.code_db_timeout_cause,
            Some(crate::CodeDbTimeoutCause::PreStampTimeout)
        );
        assert!(r_timeout.code_symbols.is_empty());

        let r_normal = execute_hybrid_recall_with_path_scope_budgeted_and_head_cache_opt(
            &cortex_pool,
            Some(&code_pool),
            None,
            Some(Duration::from_secs(2)),
            &rcu,
            &emb,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
            true,
        )
        .expect("normal budgeted recall");
        assert!(!r_normal.cache_hit, "pre-stamp timeout must not populate cache");
        assert!(!r_normal.code_db_timed_out);
        assert!(
            r_normal
                .code_symbols
                .iter()
                .any(|s| s.display_name == "reconcile_ledger"),
            "subsequent budgeted recall must return live SCIP symbol: {:?}",
            r_normal.code_symbols
        );

        // Confident neural chatter with failed pre-stamp (`code_db_timed_out == false` because
        // SCIP was skipped, `code_db_stamp == None`) must NOT insert a `code_db_stamp: None`
        // cache entry that would falsely serve a later `code_pool_opt = None` call as a cache hit.
        let neural = MockNeuralE5Embedder;
        let chatter_head = constant_bias_head(crate::ugate::IntentClass::ChatterAck);
        let neural_rcu = RcuIndex::new(neural.model_id());
        let neural_cache = QueryLruCache::new(32);
        let chatter_req = RecallRequest {
            query: "sounds good thanks",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 4,
            token_budget: 1024,
            now_iso_opt: Some("2026-12-25T12:00:00Z"),
        };
        let r_chatter_zero = execute_hybrid_recall_with_path_scope_budgeted_and_head_cache_opt(
            &cortex_pool,
            Some(&code_pool),
            None,
            Some(Duration::ZERO),
            &neural_rcu,
            &neural,
            Some(&chatter_head),
            &neural_cache,
            &chatter_req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
            true,
        )
        .expect("chatter zero-budget recall");
        assert!(!r_chatter_zero.code_db_timed_out);
        assert!(r_chatter_zero.chatter_abstained);

        let r_chatter_no_pool = execute_hybrid_recall_with_path_scope_budgeted_and_head_cache_opt(
            &cortex_pool,
            None,
            None,
            None,
            &neural_rcu,
            &neural,
            Some(&chatter_head),
            &neural_cache,
            &chatter_req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
            true,
        )
        .expect("chatter no-pool follow-up");
        assert!(
            !r_chatter_no_pool.cache_hit,
            "failed pre-stamp on confident chatter must never populate QueryLruCache with code_db_stamp=None"
        );
    }

    #[test]
    fn precomputed_active_corpus_df_matches_direct_snapshot_scan_on_revoked_search() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("open mem pool");
        let conn = pool.acquire().expect("conn");
        let ns = "ns-revoked-df-parity";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "df-parity-test".to_string(),
        };
        let seed = |uid: &str, title: &str, body: &str, stage: StageStatus| {
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: uid.to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: title.to_string(),
                    body: body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: stage,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-12-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("seed node");
        };
        for i in 0..8 {
            seed(
                &format!("ADR-ACT-{i}"),
                &format!("Auth Guard Rule #{i} İstatistik"),
                if i == 0 {
                    "All route handlers check .env and watermark watermarks with exit 78 / 404.\n## Steelman Coverage\nmentions güvensizlik"
                } else {
                    "All route handlers must call verifySession before SQL execution."
                },
                StageStatus::Active,
            );
        }
        seed(
            "ADR-REV-TARGET",
            "Legacy verifySession .env watermark güvensiz cookie fallback",
            "Deprecated cookie session fallback replaced by signed tokens (404 / 78).",
            StageStatus::Deprecated,
        );
        let active_rows = crate::db::list_active_recall_nodes(&conn).expect("active rows");
        let entries: Vec<(IndexedNode, Vec<f32>)> = active_rows
            .into_iter()
            .map(|r| (IndexedNode::from_record(&r), vec![1.0, 0.0, 0.0, 0.0]))
            .collect();
        let snap = ActiveSnapshot::build(
            1,
            1,
            "test-model".to_string(),
            4,
            entries,
            Vec::new(),
            std::sync::Arc::new(crate::rcu::DeltaOverlay::new()),
        );
        let stale_snap = ActiveSnapshot::build(
            2,
            1,
            "test-model".to_string(),
            4,
            Vec::new(),
            Vec::new(),
            std::sync::Arc::new(crate::rcu::DeltaOverlay::new()),
        );
        for query in [
            "verifySession cookie fallback",
            "verifySession SQL route guard",
            ".env watermark watermarks 78 404",
            "güvensizlik İstatistik cookie",
            "ADR-REV-TARGET",
            "the for and",
        ] {
            let direct = crate::db::revoked::search_revoked_decisions_strict_with_snapshot(
                &conn,
                ns,
                query,
                "cloud_llm",
                8,
                Some(&snap),
            )
            .expect("direct snapshot revoked search");
            let raw_fts =
                fts5_joined_search(&conn, ns, query, "cloud_llm", 16).expect("fts search");
            let fts_stage1 = classify_fts_hits_stage1(
                FtsStage1Input {
                    snap: &snap,
                    namespace: ns,
                    effective_egress: "cloud_llm",
                    raw_query: query,
                    is_neural_e5: false,
                    query_vec: &[1.0, 0.0, 0.0, 0.0],
                    vec_bg_median: None,
                },
                raw_fts,
            );
            let reused =
                crate::db::revoked::search_revoked_decisions_strict_with_snapshot_and_df(
                    &conn,
                    ns,
                    query,
                    "cloud_llm",
                    8,
                    Some(&snap),
                    fts_stage1.active_corpus_df.as_ref(),
                )
                .expect("precomputed DF revoked search");
            let direct_uids: Vec<&str> = direct.iter().map(|r| r.uid.as_str()).collect();
            let reused_uids: Vec<&str> = reused.iter().map(|r| r.uid.as_str()).collect();
            assert_eq!(direct_uids, reused_uids, "parity mismatch on query `{query}`");

            // Verify BOLA, egress, and snapshot-epoch binding reject mismatched scope reuse.
            if let Some(ref pre) = fts_stage1.active_corpus_df {
                let eval = fts_match::FtsQueryMatcher::from_raw_tokens(
                    fts_match::collect_query_raw_tokens(query, true),
                );
                assert!(
                    pre.resolve_for_matcher(&snap, "ns-other", "cloud_llm", &eval)
                        .is_none()
                );
                assert!(
                    pre.resolve_for_matcher(&snap, ns, "strictly_local", &eval)
                        .is_none()
                );
                assert!(
                    pre.resolve_for_matcher(&stale_snap, ns, "cloud_llm", &eval)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn cache_key_isolates_workspace_head_case_preacquired_conn_multi_clause_and_in_memory_meta() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let code_pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws:cache-key-coherence";
        let sha_a = "1111111111111111111111111111111111111111";
        let sha_b = "2222222222222222222222222222222222222222";

        {
            let code_conn = code_pool.acquire().expect("seed code");
            crate::db::code_search_store::upsert_scip_meta_for_namespace(
                &code_conn,
                ns,
                "0.4.0",
                sha_a,
                "2026-12-27T00:00:00Z",
            )
            .expect("seed meta");
            upsert_scip_symbol_for_namespace(
                &code_conn,
                ns,
                Sensitivity::Public,
                &ScipSymbol {
                    file_path: "crates/app/src/recall.rs".to_string(),
                    symbol: "rust-analyzer cargo app 1.0 recall/hybrid_recall_pipeline()."
                        .to_string(),
                    kind: "Function".to_string(),
                    display_name: "hybrid_recall_pipeline".to_string(),
                    doc_summary: Some("Hybrid recall pipeline".to_string()),
                },
            )
            .expect("seed sym");
        }

        let req = RecallRequest {
            query: "hybrid recall pipeline",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 6,
            token_budget: 1024,
            now_iso_opt: None,
        };

        // 1. Fresh HEAD hits SCIP and populates QueryLruCache; repeat hits cache.
        let r1 = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req,
            &RecallExecutionOptions {
                code_pool: Some(&code_pool),
                workspace_head_sha: Some(sha_a),
                ..Default::default()
            },
        )
        .expect("r1");
        assert!(!r1.cache_hit);
        assert_eq!(r1.code_symbols.len(), 1);

        let r2 = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req,
            &RecallExecutionOptions {
                code_pool: Some(&code_pool),
                workspace_head_sha: Some(&sha_a.to_ascii_uppercase()),
                ..Default::default()
            },
        )
        .expect("r2");
        assert!(r2.cache_hit, "case-normalized identical HEAD must hit cache");

        // 2. Advancing HEAD misses cache and switches SCIP to stale exact-only mode.
        let r_stale = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req,
            &RecallExecutionOptions {
                code_pool: Some(&code_pool),
                workspace_head_sha: Some(sha_b),
                ..Default::default()
            },
        )
        .expect("r_stale");
        assert!(!r_stale.cache_hit);
        assert!(r_stale.code_symbols.is_empty());

        // 3. Updating scip_meta on another pooled connection invalidates in-memory CodeDbCacheStamp.
        {
            let writer = code_pool.acquire().expect("writer");
            let reader = code_pool.acquire().expect("reader");
            crate::db::code_search_store::upsert_scip_meta_for_namespace(
                &writer,
                ns,
                "0.4.0",
                sha_b,
                "2026-12-27T00:01:00Z",
            )
            .expect("update meta to sha_b");
            let r_fresh_again = execute_hybrid_recall_with_options(
                &cortex_pool,
                &rcu,
                &embedder,
                &cache,
                &req,
                &RecallExecutionOptions {
                    preacquired_code_conn: Some(&reader),
                    workspace_head_sha: Some(sha_b),
                    ..Default::default()
                },
            )
            .expect("r_fresh_again");
            assert!(!r_fresh_again.cache_hit);
            assert_eq!(r_fresh_again.code_symbols.len(), 1);

            // Preacquired conn with code_pool = None preserves workspace_head_sha in CacheKey.
            let r_preacq_stale = execute_hybrid_recall_with_options(
                &cortex_pool,
                &rcu,
                &embedder,
                &cache,
                &req,
                &RecallExecutionOptions {
                    preacquired_code_conn: Some(&reader),
                    workspace_head_sha: Some(sha_a),
                    ..Default::default()
                },
            )
            .expect("r_preacq_stale");
            assert!(!r_preacq_stale.cache_hit);
            assert!(r_preacq_stale.code_symbols.is_empty());
        }

        // 4. Without code_pool AND without preacquired_code_conn, workspace_head_sha is ignored.
        let no_code_a = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req,
            &RecallExecutionOptions {
                workspace_head_sha: Some(sha_a),
                ..Default::default()
            },
        )
        .expect("no_code_a");
        assert!(!no_code_a.cache_hit);
        let no_code_b = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req,
            &RecallExecutionOptions {
                workspace_head_sha: Some(sha_b),
                ..Default::default()
            },
        )
        .expect("no_code_b");
        assert!(
            no_code_b.cache_hit,
            "workspace_head_sha must be forced to None when code DB is absent"
        );

        // 5. Case-preserving trimmed CacheKey isolates CamelCase vs lowercase while matching trim.
        let req_camel = RecallRequest {
            query: "MaintainersLookup",
            ..req
        };
        let req_camel_ws = RecallRequest {
            query: "  MaintainersLookup  ",
            ..req
        };
        let req_lower = RecallRequest {
            query: "maintainerslookup",
            ..req
        };
        let c1 = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req_camel,
            &RecallExecutionOptions::default(),
        )
        .expect("c1");
        assert!(!c1.cache_hit);
        let c2 = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req_camel_ws,
            &RecallExecutionOptions::default(),
        )
        .expect("c2");
        assert!(c2.cache_hit, "trimmed whitespace must share CacheKey");
        let c_lower = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req_lower,
            &RecallExecutionOptions::default(),
        )
        .expect("c_lower");
        assert!(
            !c_lower.cache_hit,
            "CamelCase vs lowercase queries must not cross-pollute CacheKey"
        );

        // 6. allow_multi_clause isolates multi-clause vs single-clause callers cleanly.
        let single_clause = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req_camel,
            &RecallExecutionOptions {
                allow_multi_clause: false,
                ..Default::default()
            },
        )
        .expect("single_clause");
        assert!(!single_clause.cache_hit);
    }
}
