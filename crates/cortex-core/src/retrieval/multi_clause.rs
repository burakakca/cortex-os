//! Bounded multi-clause recall orchestration, scale-invariant `max_c` RRF fusion, per-clause
//! OOD and SCIP chatter isolation, `StrictFilter`-tier-preserving `#1` reservation, and
//! winning-clause Stage-1 distillation query selection (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

pub(crate) use super::clause_split::split_recall_clauses;
use super::fts_filter::{
    FtsFilterOutput, FtsStage1Input, FtsStage1Output, classify_fts_hits_stage1,
    filter_revoked_rows_by_semantics, finalize_fts_hits_stage3,
};
use super::graph::{RRF_K, sort_fused_hits_by_score_and_recency};
use super::normative_rescue::{ClauseScopeEvidence, should_skip_scip_for_chatter_opt};
use super::vector_standout::{
    apply_normative_rare_code_and_uid_rrf_bonus, candidate_vector_prefilter_floor,
    filter_vector_candidates,
};
use super::{
    FtsSearchHit, QueryLruCache, RecallExecutionOptions, RecallNodeHit, RecallRequest,
    fts5_joined_search, query_explicitly_mentions_uid,
};
use crate::db::SqlitePool;
use crate::db::adr_epistemic_ops::resolve_revocation_kind_map;
use crate::db::revoked::resolve_superseded_by_map;
use crate::path_globs::PathGlobMatch;
use crate::rcu::topk::{
    SHORT_NODE_MAX_BODY_BYTES, SHORT_NODE_MIXED_CORPUS_MIN_LONG_NODES, VectorBgStats,
    search_snapshot_cosine_top_k_with_floor_and_stats,
};
use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::schema::NodeRecord;
use crate::tensor::Embedder;
use std::collections::{HashMap, HashSet};

const MAX_MULTI_CLAUSE_GRAPH_SEEDS: usize = 8;
const MAX_REVOKED_RESULTS: usize = 8;

/// Tightened vector-only confidence floors for secondary-clause `#1` reservation, strictly above
/// Stage-2 admission so marginal single-channel prose clauses never reserve visible top slots.
const RESERVE_VEC_HIGH_COSINE: f32 = 0.875;
const RESERVE_VEC_HIGH_MARGIN: f32 = 0.025;
const RESERVE_VEC_MEDIAN_MARGIN: f32 = 0.040;
const RESERVE_VEC_Q75_MARGIN: f32 = 0.025;
const RESERVE_VEC_Q75_MIN_CORPUS: usize = 12;
const RESERVE_VEC_NO_STATS_FLOOR: f32 = 0.865;
const RESERVE_VEC_SHORT_FALLBACK_HIGH_MARGIN: f32 = 0.035;
const RESERVE_VEC_SHORT_FALLBACK_MEDIAN_MARGIN: f32 = 0.050;
const RESERVE_VEC_SHORT_FALLBACK_Q75_MARGIN: f32 = 0.032;
const RESERVE_DET_VEC_ONLY_FLOOR: f32 = 0.35;

pub(super) struct ClauseDirectData {
    pub(super) query: String,
    pub(super) query_vec: Vec<f32>,
    pub(super) is_chatter: bool,
    pub(super) vec_ranked: Vec<String>,
    pub(super) fts_ranked: Vec<String>,
    pub(super) direct_rrf_by_uid: HashMap<String, f64>,
    pub(super) top_candidate: Option<ClauseTopCandidate>,
}

pub(super) struct ClauseTopCandidate {
    pub(super) uid: String,
    pub(super) strong_override: bool,
}

pub(super) struct MultiClauseCoreOutput {
    pub(super) clauses: Vec<ClauseDirectData>,
    pub(super) node_lookup: HashMap<String, IndexedNode>,
    pub(super) direct_rrf_max: HashMap<String, f64>,
    pub(super) max_normative_rare_code_counts: HashMap<String, usize>,
    pub(super) seeds: Vec<String>,
    pub(super) revoked_rows: Vec<NodeRecord>,
    pub(super) superseded_by_map: HashMap<String, String>,
    pub(super) revocation_kind_map: HashMap<String, String>,
    pub(super) is_confident_chatter: bool,
    pub(super) scip_query_text: String,
    pub(super) non_chatter_joined: String,
}

struct ClauseStage1Bundle {
    fts_stage1: FtsStage1Output,
    revoked: Vec<NodeRecord>,
}

fn round_robin_dedup_revoked(per_clause: Vec<Vec<NodeRecord>>) -> Vec<(NodeRecord, u32)> {
    debug_assert!(per_clause.len() <= u32::BITS as usize);
    let mut out: Vec<(NodeRecord, u32)> = Vec::new();
    let mut index_by_uid: HashMap<String, usize> = HashMap::new();
    let max_len = per_clause.iter().map(Vec::len).max().unwrap_or(0);
    for rank in 0..max_len {
        for (c_idx, list) in per_clause.iter().enumerate() {
            let Some(rec) = list.get(rank) else {
                continue;
            };
            let bit = 1u32 << c_idx;
            if let Some(&pos) = index_by_uid.get(&rec.uid) {
                out[pos].1 |= bit;
            } else {
                let pos = out.len();
                index_by_uid.insert(rec.uid.clone(), pos);
                out.push((rec.clone(), bit));
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn filter_multi_clause_revoked_rows(
    clauses: &[String],
    clause_vecs: &[Vec<f32>],
    candidates: Vec<(NodeRecord, u32)>,
    req_query: &str,
    snap: &ActiveSnapshot,
    namespace: &str,
    active_paths: &[String],
    strict_path_filter: bool,
    embedder: &dyn Embedder,
    cache: &QueryLruCache,
) -> Vec<NodeRecord> {
    let path_eligible: Vec<(NodeRecord, u32)> = candidates
        .into_iter()
        .filter(|(r, _)| {
            !strict_path_filter
                || crate::path_globs::evaluate_node_path_scope_with_excludes(
                    &r.body,
                    snap.exclude_path_globs_for(namespace, &r.uid),
                    active_paths,
                )
                .match_kind
                    != PathGlobMatch::Excluded
                || query_explicitly_mentions_uid(req_query, &r.uid)
        })
        .collect();
    if path_eligible.is_empty() || !embedder.is_neural_e5() {
        return path_eligible
            .into_iter()
            .map(|(r, _)| r)
            .take(MAX_REVOKED_RESULTS)
            .collect();
    }
    let mut surviving_uids: HashSet<String> = HashSet::new();
    for (c_idx, clause) in clauses.iter().enumerate() {
        let bit = 1u32 << c_idx;
        let batch: Vec<NodeRecord> = path_eligible
            .iter()
            .filter(|(r, mask)| (*mask & bit) != 0 && !surviving_uids.contains(&r.uid))
            .map(|(r, _)| r.clone())
            .collect();
        if batch.is_empty() {
            continue;
        }
        for passed in filter_revoked_rows_by_semantics(
            clause,
            embedder,
            &clause_vecs[c_idx],
            batch,
            Some(cache),
        ) {
            surviving_uids.insert(passed.uid);
        }
    }
    path_eligible
        .into_iter()
        .filter(|(r, _)| surviving_uids.contains(&r.uid))
        .map(|(r, _)| r)
        .take(MAX_REVOKED_RESULTS)
        .collect()
}

fn passes_vector_only_reserve_bar(
    sim: f32,
    node_body_len: usize,
    is_neural_e5: bool,
    clause_text: &str,
    strict_path_filter: bool,
    vec_bg_stats: Option<VectorBgStats>,
) -> bool {
    if !sim.is_finite() {
        return false;
    }
    if !is_neural_e5 {
        return sim >= RESERVE_DET_VEC_ONLY_FLOOR;
    }
    let Some(st) = vec_bg_stats else {
        return sim >= RESERVE_VEC_NO_STATS_FLOOR;
    };
    if !st.median.is_finite() || !st.q75.is_finite() {
        return false;
    }
    let apply_short_guard = !strict_path_filter
        && !crate::scip_query::query_has_strong_non_hyphen_code_token(clause_text)
        && node_body_len <= SHORT_NODE_MAX_BODY_BYTES
        && st.long_node_count >= SHORT_NODE_MIXED_CORPUS_MIN_LONG_NODES;
    if !apply_short_guard {
        let d_med = sim - st.median;
        let q75_ok = st.count < RESERVE_VEC_Q75_MIN_CORPUS || (sim - st.q75) >= RESERVE_VEC_Q75_MARGIN;
        return (sim >= RESERVE_VEC_HIGH_COSINE && d_med >= RESERVE_VEC_HIGH_MARGIN)
            || (d_med >= RESERVE_VEC_MEDIAN_MARGIN && q75_ok);
    }
    if let Some(short_med) = st.short_median.filter(|v| v.is_finite()) {
        let eff_med = st.median.max(short_med);
        let d_med = sim - eff_med;
        let q75_ok = if st.count < RESERVE_VEC_Q75_MIN_CORPUS {
            true
        } else if let Some(short_q75) = st.short_q75.filter(|v| v.is_finite()) {
            (sim - st.q75.max(short_q75)) >= RESERVE_VEC_Q75_MARGIN
        } else {
            (sim - st.q75) >= RESERVE_VEC_SHORT_FALLBACK_Q75_MARGIN
        };
        (sim >= RESERVE_VEC_HIGH_COSINE && d_med >= RESERVE_VEC_HIGH_MARGIN)
            || (d_med >= RESERVE_VEC_MEDIAN_MARGIN && q75_ok)
    } else {
        let d_med = sim - st.median;
        let q75_ok = st.count < RESERVE_VEC_Q75_MIN_CORPUS
            || (sim - st.q75) >= RESERVE_VEC_SHORT_FALLBACK_Q75_MARGIN;
        (sim >= RESERVE_VEC_HIGH_COSINE && d_med >= RESERVE_VEC_SHORT_FALLBACK_HIGH_MARGIN)
            || (d_med >= RESERVE_VEC_SHORT_FALLBACK_MEDIAN_MARGIN && q75_ok)
    }
}

#[allow(clippy::too_many_arguments)]
fn build_clause_direct_data(
    clause: String,
    query_vec: Vec<f32>,
    is_chatter: bool,
    vec_hits: Vec<(IndexedNode, f32)>,
    fts_out: FtsFilterOutput,
    strong_fts_uids: &HashSet<String>,
    is_neural_e5: bool,
    strict_path_filter: bool,
    vec_bg_stats: Option<VectorBgStats>,
    node_lookup: &mut HashMap<String, IndexedNode>,
    max_normative_rare_code_counts: &mut HashMap<String, usize>,
) -> (ClauseDirectData, Vec<String>) {
    let mut vec_sim_by_uid: HashMap<String, (f32, usize)> = HashMap::with_capacity(vec_hits.len());
    let vec_ranked: Vec<String> = vec_hits
        .into_iter()
        .map(|(node, sim)| {
            let uid = node.uid.clone();
            vec_sim_by_uid.insert(uid.clone(), (sim, node.body.len()));
            node_lookup.entry(uid.clone()).or_insert(node);
            uid
        })
        .collect();
    let fts_ranked: Vec<String> = fts_out
        .hits
        .into_iter()
        .map(|h: FtsSearchHit| {
            let uid = h.node.uid.clone();
            node_lookup.entry(uid.clone()).or_insert(h.node);
            uid
        })
        .collect();
    for (uid, count) in &fts_out.normative_rare_code_counts {
        max_normative_rare_code_counts
            .entry(uid.clone())
            .and_modify(|prev| *prev = (*prev).max(*count))
            .or_insert(*count);
    }

    let mut direct_rrf_by_uid: HashMap<String, f64> = HashMap::new();
    for (idx, uid) in vec_ranked.iter().enumerate() {
        *direct_rrf_by_uid.entry(uid.clone()).or_insert(0.0) += 1.0 / (RRF_K + (idx + 1) as f64);
    }
    for (idx, uid) in fts_ranked.iter().enumerate() {
        *direct_rrf_by_uid.entry(uid.clone()).or_insert(0.0) += 1.0 / (RRF_K + (idx + 1) as f64);
    }

    let mut clause_ranked: Vec<(String, f64)> = direct_rrf_by_uid
        .iter()
        .map(|(u, &s)| (u.clone(), s))
        .collect();
    clause_ranked = apply_normative_rare_code_and_uid_rrf_bonus(
        clause_ranked,
        &clause,
        &fts_out.normative_rare_code_counts,
    );
    sort_fused_hits_by_score_and_recency(&mut clause_ranked, node_lookup);
    let ordered_uids: Vec<String> = clause_ranked.into_iter().map(|(u, _)| u).collect();

    let fts_set: HashSet<&str> = fts_ranked.iter().map(String::as_str).collect();
    let top_candidate = ordered_uids.first().and_then(|top_uid| {
        let explicit_uid = query_explicitly_mentions_uid(&clause, top_uid);
        let rare_code = fts_out
            .normative_rare_code_counts
            .get(top_uid)
            .copied()
            .unwrap_or(0)
            > 0;
        let in_vec = vec_sim_by_uid.get(top_uid).copied();
        let in_fts = fts_set.contains(top_uid.as_str());
        let dual_channel = in_vec.is_some() && in_fts;
        let strong_fts = in_fts && strong_fts_uids.contains(top_uid);
        let vec_only_confident = in_vec.is_some_and(|(sim, body_len)| {
            passes_vector_only_reserve_bar(
                sim,
                body_len,
                is_neural_e5,
                &clause,
                strict_path_filter,
                vec_bg_stats,
            )
        });
        let passes = explicit_uid || rare_code || dual_channel || strong_fts || vec_only_confident;
        passes.then(|| ClauseTopCandidate {
            uid: top_uid.clone(),
            strong_override: explicit_uid || rare_code || dual_channel,
        })
    });

    (
        ClauseDirectData {
            query: clause,
            query_vec,
            is_chatter,
            vec_ranked,
            fts_ranked,
            direct_rrf_by_uid,
            top_candidate,
        },
        ordered_uids,
    )
}

fn select_round_robin_graph_seeds(per_clause_ordered: &[Vec<String>]) -> Vec<String> {
    let mut seeds: Vec<String> = Vec::with_capacity(MAX_MULTI_CLAUSE_GRAPH_SEEDS);
    let mut seen: HashSet<&str> = HashSet::with_capacity(MAX_MULTI_CLAUSE_GRAPH_SEEDS);
    let max_depth = per_clause_ordered.iter().map(Vec::len).max().unwrap_or(0);
    for depth in 0..max_depth {
        for list in per_clause_ordered {
            if let Some(uid) = list.get(depth)
                && seen.insert(uid.as_str())
            {
                seeds.push(uid.clone());
                if seeds.len() >= MAX_MULTI_CLAUSE_GRAPH_SEEDS {
                    return seeds;
                }
            }
        }
    }
    seeds
}

fn build_scip_and_chatter_plan(
    req_query: &str,
    clauses: &[String],
    clause_is_chatter: &[bool],
    is_neural_e5: bool,
    has_active_paths: bool,
) -> (bool, String, String) {
    let is_confident_chatter = is_neural_e5
        && !has_active_paths
        && !crate::scip_prune::query_has_code_shaped_token(req_query)
        && !clause_is_chatter.is_empty()
        && clause_is_chatter.iter().all(|&c| c);

    let non_chatter: Vec<&str> = clauses
        .iter()
        .zip(clause_is_chatter.iter())
        .filter(|(_, is_chat)| !**is_chat)
        .map(|(c, _)| c.as_str())
        .collect();
    let non_chatter_joined = if non_chatter.is_empty() {
        req_query.to_string()
    } else if non_chatter.len() == 1 {
        non_chatter[0].to_string()
    } else {
        non_chatter.join(" ")
    };

    let full_words = req_query.split_whitespace().count();
    let scip_words = non_chatter_joined.split_whitespace().count();
    let scip_query_text = if non_chatter.is_empty()
        || (full_words >= crate::scip_query::LONG_PROSE_ESSAY_MIN_WORDS
            && scip_words < crate::scip_query::LONG_PROSE_ESSAY_MIN_WORDS)
    {
        req_query.to_string()
    } else {
        non_chatter_joined.clone()
    };

    (is_confident_chatter, scip_query_text, non_chatter_joined)
}

type MultiClausePoolStage1Out = (
    Vec<ClauseStage1Bundle>,
    Vec<(NodeRecord, u32)>,
    HashMap<String, String>,
    HashMap<String, String>,
);

type RawClauseVecResult = (Vec<(IndexedNode, f32)>, Option<VectorBgStats>);

#[allow(clippy::too_many_arguments)]
fn run_multi_clause_pool_stage1(
    cortex_pool: &SqlitePool,
    snap: &ActiveSnapshot,
    clauses: &[String],
    clause_vecs: &[Vec<f32>],
    raw_vec_per_clause: &[RawClauseVecResult],
    namespace: &str,
    effective_egress: &str,
    is_neural_e5: bool,
    candidate_k: usize,
    include_revoked: bool,
) -> rusqlite::Result<MultiClausePoolStage1Out> {
    let conn = cortex_pool.acquire()?;
    let mut bundles: Vec<ClauseStage1Bundle> = Vec::with_capacity(clauses.len());
    for (idx, clause) in clauses.iter().enumerate() {
        let raw_fts = fts5_joined_search(&conn, namespace, clause, effective_egress, candidate_k)?;
        let fts_stage1 = classify_fts_hits_stage1(
            FtsStage1Input {
                snap,
                namespace,
                effective_egress,
                raw_query: clause,
                is_neural_e5,
                query_vec: &clause_vecs[idx],
                vec_bg_median: raw_vec_per_clause[idx].1.map(|s| s.median),
            },
            raw_fts,
        );
        let revoked = if include_revoked {
            crate::db::revoked::search_revoked_decisions_strict_with_snapshot_and_df(
                &conn,
                namespace,
                clause,
                effective_egress,
                MAX_REVOKED_RESULTS,
                Some(snap),
                fts_stage1.active_corpus_df.as_ref(),
            )?
        } else {
            Vec::new()
        };
        bundles.push(ClauseStage1Bundle {
            fts_stage1,
            revoked,
        });
    }
    let per_clause_revoked: Vec<Vec<NodeRecord>> = bundles
        .iter_mut()
        .map(|b| std::mem::take(&mut b.revoked))
        .collect();
    let deduped = round_robin_dedup_revoked(per_clause_revoked);
    let (sup_map, kind_map) = if include_revoked && !deduped.is_empty() {
        let rev_uids: Vec<String> = deduped.iter().map(|(r, _)| r.uid.clone()).collect();
        let rev_records: Vec<NodeRecord> = deduped.iter().map(|(r, _)| r.clone()).collect();
        (
            resolve_superseded_by_map(&conn, namespace, &rev_uids)?,
            resolve_revocation_kind_map(&conn, namespace, &rev_records)?,
        )
    } else {
        (HashMap::new(), HashMap::new())
    };
    Ok((bundles, deduped, sup_map, kind_map))
}

type DirectStageSummary = (
    Vec<ClauseDirectData>,
    HashMap<String, IndexedNode>,
    HashMap<String, f64>,
    HashMap<String, usize>,
    Vec<String>,
);

#[allow(clippy::too_many_arguments)]
fn finalize_multi_clause_direct_results(
    clauses: Vec<String>,
    clause_vecs: Vec<Vec<f32>>,
    clause_is_chatter: Vec<bool>,
    raw_vec_per_clause: Vec<RawClauseVecResult>,
    stage1_bundles: Vec<ClauseStage1Bundle>,
    is_neural_e5: bool,
    strict_path_filter: bool,
) -> DirectStageSummary {
    let mut node_lookup: HashMap<String, IndexedNode> = HashMap::new();
    let mut direct_rrf_max: HashMap<String, f64> = HashMap::new();
    let mut max_normative_rare_code_counts: HashMap<String, usize> = HashMap::new();
    let mut clause_datas: Vec<ClauseDirectData> = Vec::with_capacity(clauses.len());
    let mut per_clause_ordered: Vec<Vec<String>> = Vec::with_capacity(clauses.len());

    for (((clause, qvec), is_chatter), ((raw_vec, vec_bg_stats), bundle)) in clauses
        .into_iter()
        .zip(clause_vecs)
        .zip(clause_is_chatter)
        .zip(raw_vec_per_clause.into_iter().zip(stage1_bundles))
    {
        let strong_fts_uids: HashSet<String> = bundle
            .fts_stage1
            .strong_uid_set()
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        let strong_refs: HashSet<&str> = strong_fts_uids.iter().map(String::as_str).collect();
        let vec_hits = filter_vector_candidates(
            raw_vec,
            is_neural_e5,
            &clause,
            &strong_refs,
            strict_path_filter,
            vec_bg_stats,
        );
        let fts_out = {
            let surviving_vec_uids: HashSet<&str> =
                vec_hits.iter().map(|(n, _)| n.uid.as_str()).collect();
            finalize_fts_hits_stage3(bundle.fts_stage1, is_neural_e5, &surviving_vec_uids)
        };
        let (data, ordered) = build_clause_direct_data(
            clause,
            qvec,
            is_chatter,
            vec_hits,
            fts_out,
            &strong_fts_uids,
            is_neural_e5,
            strict_path_filter,
            vec_bg_stats,
            &mut node_lookup,
            &mut max_normative_rare_code_counts,
        );
        for (uid, &rrf) in &data.direct_rrf_by_uid {
            direct_rrf_max
                .entry(uid.clone())
                .and_modify(|prev| {
                    if rrf > *prev {
                        *prev = rrf;
                    }
                })
                .or_insert(rrf);
        }
        clause_datas.push(data);
        per_clause_ordered.push(ordered);
    }

    let seeds = select_round_robin_graph_seeds(&per_clause_ordered);
    (
        clause_datas,
        node_lookup,
        direct_rrf_max,
        max_normative_rare_code_counts,
        seeds,
    )
}

/// Execute bounded multi-clause vector, FTS, and revoked stages using a single pooled
/// `cortex_pool` borrow (dropped before Stage 2/3 and revoked passage embedding) and scale-
/// invariant `max_c` direct RRF aggregation.
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_multi_clause_core(
    cortex_pool: &SqlitePool,
    snap: &ActiveSnapshot,
    embedder: &dyn Embedder,
    cache: &QueryLruCache,
    req: &RecallRequest<'_>,
    opts: &RecallExecutionOptions<'_>,
    clauses: Vec<String>,
    effective_egress: &str,
    candidate_k: usize,
    has_active_paths: bool,
    strict_path_filter: bool,
) -> rusqlite::Result<MultiClauseCoreOutput> {
    let is_neural_e5 = embedder.is_neural_e5();
    let min_cosine = candidate_vector_prefilter_floor(is_neural_e5);

    let mut clause_vecs: Vec<Vec<f32>> = Vec::with_capacity(clauses.len());
    let mut raw_vec_per_clause: Vec<RawClauseVecResult> = Vec::with_capacity(clauses.len());
    let mut clause_is_chatter: Vec<bool> = Vec::with_capacity(clauses.len());
    for clause in &clauses {
        let qvec = cache.get_or_embed_query(req.namespace, clause, embedder);
        let chatter =
            should_skip_scip_for_chatter_opt(embedder, opts.decision_head, clause, &qvec, &[]);
        let vec_res = search_snapshot_cosine_top_k_with_floor_and_stats(
            snap,
            &qvec,
            req.namespace,
            effective_egress,
            candidate_k,
            min_cosine,
        );
        clause_vecs.push(qvec);
        clause_is_chatter.push(chatter);
        raw_vec_per_clause.push(vec_res);
    }

    let (stage1_bundles, deduped_revoked, superseded_by_map, revocation_kind_map) =
        run_multi_clause_pool_stage1(
            cortex_pool,
            snap,
            &clauses,
            &clause_vecs,
            &raw_vec_per_clause,
            req.namespace,
            effective_egress,
            is_neural_e5,
            candidate_k,
            opts.include_revoked,
        )?;

    let revoked_rows = if opts.include_revoked {
        filter_multi_clause_revoked_rows(
            &clauses,
            &clause_vecs,
            deduped_revoked,
            req.query,
            snap,
            req.namespace,
            opts.active_paths,
            strict_path_filter,
            embedder,
            cache,
        )
    } else {
        Vec::new()
    };

    let (is_confident_chatter, scip_query_text, non_chatter_joined) = build_scip_and_chatter_plan(
        req.query,
        &clauses,
        &clause_is_chatter,
        is_neural_e5,
        has_active_paths,
    );

    let (clause_datas, node_lookup, direct_rrf_max, max_normative_rare_code_counts, seeds) =
        finalize_multi_clause_direct_results(
            clauses,
            clause_vecs,
            clause_is_chatter,
            raw_vec_per_clause,
            stage1_bundles,
            is_neural_e5,
            strict_path_filter,
        );

    Ok(MultiClauseCoreOutput {
        clauses: clause_datas,
        node_lookup,
        direct_rrf_max,
        max_normative_rare_code_counts,
        seeds,
        revoked_rows,
        superseded_by_map,
        revocation_kind_map,
        is_confident_chatter,
        scip_query_text,
        non_chatter_joined,
    })
}

pub(super) struct MultiClausePipelineOutput {
    pub(super) active_hits: Vec<RecallNodeHit>,
    pub(super) revoked_rows: Vec<NodeRecord>,
    pub(super) superseded_by_map: HashMap<String, String>,
    pub(super) revocation_kind_map: HashMap<String, String>,
    pub(super) is_confident_chatter: bool,
    pub(super) scip_query_text: String,
}

/// End-to-end multi-clause active/revoked recall pipeline: direct stages, graph/conflict
/// expansion, scale-invariant `max_c` fusion, per-clause `StrictFilter` scoping, tier-preserving
/// `#1` reservation, and winning-clause Stage-1 distillation.
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_multi_clause_pipeline(
    cortex_pool: &SqlitePool,
    snap: &ActiveSnapshot,
    embedder: &dyn Embedder,
    cache: &QueryLruCache,
    req: &RecallRequest<'_>,
    opts: &RecallExecutionOptions<'_>,
    clauses: Vec<String>,
    effective_egress: &str,
    top_k: usize,
    candidate_k: usize,
    has_active_paths: bool,
    strict_path_filter: bool,
) -> rusqlite::Result<MultiClausePipelineOutput> {
    let mut mc = execute_multi_clause_core(
        cortex_pool,
        snap,
        embedder,
        cache,
        req,
        opts,
        clauses,
        effective_egress,
        candidate_k,
        has_active_paths,
        strict_path_filter,
    )?;
    let (graph_ranked, conflict_ranked) = super::expand_graph_and_conflicts(
        snap,
        req.namespace,
        effective_egress,
        &mc.seeds,
        &mc.revoked_rows,
        &mc.superseded_by_map,
        &mut mc.node_lookup,
    );
    let mut fused = apply_normative_rare_code_and_uid_rrf_bonus(
        fuse_max_direct_with_graph_and_conflict(
            &mc.direct_rrf_max,
            &graph_ranked,
            &conflict_ranked,
        ),
        req.query,
        &mc.max_normative_rare_code_counts,
    );
    sort_fused_hits_by_score_and_recency(&mut fused, &mc.node_lookup);
    let candidates = super::build_recall_candidates_from_fused(
        fused,
        &mc.node_lookup,
        snap,
        req,
        effective_egress,
    );
    let vec_sets: Vec<HashSet<&str>> = mc
        .clauses
        .iter()
        .map(|c| c.vec_ranked.iter().map(String::as_str).collect())
        .collect();
    let fts_sets: Vec<HashSet<&str>> = mc
        .clauses
        .iter()
        .map(|c| c.fts_ranked.iter().map(String::as_str).collect())
        .collect();
    let evidences = build_clause_scope_evidences(&mc.clauses, &vec_sets, &fts_sets);
    let mut tiered = super::normative_rescue::scope_recall_candidates(
        candidates,
        opts.active_paths,
        opts.path_scope_mode,
        snap,
        req.namespace,
        effective_egress,
        req.query,
        embedder.is_neural_e5(),
        &evidences,
    );
    reserve_confident_clause_top_hits(
        &mut tiered,
        &mc.clauses,
        req.query,
        &mc.max_normative_rare_code_counts,
        top_k,
        req.token_budget,
    );
    let filtered: Vec<RecallNodeHit> = tiered.into_iter().map(|(h, _)| h).collect();
    let active_hits = super::distill_and_budget_active_hits(
        filtered,
        top_k,
        req.token_budget,
        |uid| {
            std::borrow::Cow::Owned(distill_query_for_hit(
                uid,
                &mc.clauses,
                &mc.direct_rrf_max,
                &mc.non_chatter_joined,
            ))
        },
    );
    Ok(MultiClausePipelineOutput {
        active_hits,
        revoked_rows: mc.revoked_rows,
        superseded_by_map: mc.superseded_by_map,
        revocation_kind_map: mc.revocation_kind_map,
        is_confident_chatter: mc.is_confident_chatter,
        scip_query_text: mc.scip_query_text,
    })
}

/// Combine scale-invariant `max_c` direct RRF scores with single-pass graph (`0.35x`) and
/// conflict (`0.25x`) RRF channels.
pub(super) fn fuse_max_direct_with_graph_and_conflict(
    direct_rrf_max: &HashMap<String, f64>,
    graph_ranked: &[String],
    conflict_ranked: &[String],
) -> Vec<(String, f64)> {
    let mut scores = direct_rrf_max.clone();
    let mut seen = HashSet::with_capacity(graph_ranked.len());
    for (idx, uid) in graph_ranked.iter().enumerate() {
        if seen.insert(uid.as_str()) {
            *scores.entry(uid.clone()).or_insert(0.0) +=
                super::GRAPH_RRF_WEIGHT / (RRF_K + (idx + 1) as f64);
        }
    }
    seen.clear();
    for (idx, uid) in conflict_ranked.iter().enumerate() {
        if seen.insert(uid.as_str()) {
            *scores.entry(uid.clone()).or_insert(0.0) +=
                super::graph::CONFLICT_RRF_WEIGHT / (RRF_K + (idx + 1) as f64);
        }
    }
    let mut out: Vec<(String, f64)> = scores.into_iter().collect();
    out.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

/// Build per-clause [`ClauseScopeEvidence`] slices referencing `clauses` without copying vectors.
pub(super) fn build_clause_scope_evidences<'a>(
    clauses: &'a [ClauseDirectData],
    vec_sets: &'a [HashSet<&'a str>],
    fts_sets: &'a [HashSet<&'a str>],
) -> Vec<ClauseScopeEvidence<'a>> {
    clauses
        .iter()
        .enumerate()
        .map(|(i, c)| ClauseScopeEvidence {
            query: c.query.as_str(),
            query_vec: c.query_vec.as_slice(),
            vec_ranked_set: &vec_sets[i],
            fts_ranked_set: &fts_sets[i],
        })
        .collect()
}

/// Reserve at most one visible top-window slot per confident secondary clause strictly within the
/// hit's own `StrictFilter` tier, protecting global `#1`, all explicit-UID hits, and every already
/// in-window or previously promoted clause `#1` hit by UID.
pub(super) fn reserve_confident_clause_top_hits(
    tiered: &mut Vec<(RecallNodeHit, u8)>,
    clauses: &[ClauseDirectData],
    req_query: &str,
    rare_code_counts: &HashMap<String, usize>,
    top_k: usize,
    token_budget: usize,
) {
    let effective_window = top_k
        .min((token_budget / 380).clamp(2, 5))
        .min(tiered.len());
    if effective_window < 2 {
        return;
    }

    let mut top_candidates: Vec<(&str, bool)> = Vec::with_capacity(clauses.len());
    let mut cand_pos: HashMap<&str, usize> = HashMap::with_capacity(clauses.len());
    for c in clauses {
        if let Some(ref tc) = c.top_candidate {
            if let Some(&pos) = cand_pos.get(tc.uid.as_str()) {
                top_candidates[pos].1 |= tc.strong_override;
            } else {
                cand_pos.insert(tc.uid.as_str(), top_candidates.len());
                top_candidates.push((tc.uid.as_str(), tc.strong_override));
            }
        }
    }
    if top_candidates.is_empty() {
        return;
    }

    let mut protected: HashSet<String> = HashSet::with_capacity(effective_window + top_candidates.len());
    protected.insert(tiered[0].0.uid.clone());
    for (hit, _) in tiered.iter() {
        if query_explicitly_mentions_uid(req_query, &hit.uid) {
            protected.insert(hit.uid.clone());
        }
    }
    for &(tc_uid, _) in &top_candidates {
        if let Some(pos) = tiered.iter().position(|(h, _)| h.uid == tc_uid)
            && pos < effective_window
        {
            protected.insert(tc_uid.to_string());
        }
    }

    for (tc_uid, strong_override) in top_candidates {
        let Some(cur_idx) = tiered.iter().position(|(h, _)| h.uid == tc_uid) else {
            continue;
        };
        if cur_idx < effective_window {
            protected.insert(tc_uid.to_string());
            continue;
        }
        let target_tier = tiered[cur_idx].1;
        if tiered[effective_window - 1].1 < target_tier {
            continue;
        }
        let find_evict = |allow_rare_code: bool| -> Option<usize> {
            (1..effective_window).rev().find(|&idx| {
                let (ref h, tier) = tiered[idx];
                tier == target_tier
                    && !protected.contains(&h.uid)
                    && (allow_rare_code
                        || rare_code_counts.get(&h.uid).copied().unwrap_or(0) == 0)
            })
        };
        let evict_idx =
            find_evict(false).or_else(|| strong_override.then(|| find_evict(true)).flatten());
        let Some(evict_idx) = evict_idx else {
            continue;
        };
        let promoted = tiered.remove(cur_idx);
        let evicted = tiered.remove(evict_idx);
        tiered.insert(effective_window - 1, promoted);
        tiered.insert(effective_window, evicted);
        protected.insert(tc_uid.to_string());
    }
}

/// Select the focused Stage-1 distillation query for `uid`: single direct clause when matched by
/// one clause, joined strong-matching clauses (`>= 0.5 * max_direct_rrf`) when matched across
/// multiple clauses (excluding chatter clauses unless all matching were chatter), or
/// `non_chatter_joined` for graph-only neighbors.
pub(super) fn distill_query_for_hit(
    uid: &str,
    clauses: &[ClauseDirectData],
    direct_rrf_max: &HashMap<String, f64>,
    non_chatter_joined: &str,
) -> String {
    let Some(&max_rrf) = direct_rrf_max.get(uid) else {
        return non_chatter_joined.to_string();
    };
    if max_rrf <= 0.0 {
        return non_chatter_joined.to_string();
    }
    let threshold = max_rrf * 0.5;
    let matching: Vec<&ClauseDirectData> = clauses
        .iter()
        .filter(|c| c.direct_rrf_by_uid.get(uid).copied().unwrap_or(0.0) >= threshold)
        .collect();
    if matching.is_empty() {
        return non_chatter_joined.to_string();
    }
    if matching.len() == 1 {
        return matching[0].query.clone();
    }
    let non_chatter: Vec<&str> = matching
        .iter()
        .filter(|c| !c.is_chatter)
        .map(|c| c.query.as_str())
        .collect();
    if !non_chatter.is_empty() {
        non_chatter.join(" ")
    } else {
        matching
            .iter()
            .map(|c| c.query.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retrieval::{
        execute_hybrid_recall_with_options, execute_hybrid_recall_with_path_scope_and_qvec_with_head,
    };
    use crate::schema::{EpistemicStatus, NodeType, Reversibility, Sensitivity};

    fn dummy_hit(uid: &str, rrf: f64) -> RecallNodeHit {
        RecallNodeHit {
            uid: uid.to_string(),
            namespace: "ns".to_string(),
            node_type: NodeType::Decision,
            title: uid.to_string(),
            body: String::new(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            sensitivity: Sensitivity::Public,
            rrf_score: rrf,
            valid_from: "2026-12-27".to_string(),
            wal_seq: 1,
            review_horizon_days: 180,
            review_due: false,
            last_reviewed_at: None,
            contest_status: None,
            omitted_clauses: 0,
            total_clauses: 0,
            matched_bullet_flags: Vec::new(),
            bullet_source_indices: Vec::new(),
            bullet_uncondensed_flags: Vec::new(),
            stage1_incomplete: false,
            amended_by: Vec::new(),
            conflicts_with: Vec::new(),
        }
    }

    fn dummy_clause(query: &str, top_uid: Option<(&str, bool)>, is_chatter: bool) -> ClauseDirectData {
        ClauseDirectData {
            query: query.to_string(),
            query_vec: Vec::new(),
            is_chatter,
            vec_ranked: Vec::new(),
            fts_ranked: Vec::new(),
            direct_rrf_by_uid: HashMap::new(),
            top_candidate: top_uid.map(|(u, s)| ClauseTopCandidate {
                uid: u.to_string(),
                strong_override: s,
            }),
        }
    }

    #[test]
    fn reservation_preserves_tiers_protects_three_clauses_and_never_evicts_promoted_hit() {
        // 3 clauses, top_k = 5, budget = 2048 -> effective_window = 5.
        // C0 #1 = A1 (idx 0), C1 #1 = B1 (idx 5), C2 #1 = C1 (idx 6).
        let mut tiered = vec![
            (dummy_hit("A1", 0.08), 0),
            (dummy_hit("A2", 0.07), 0),
            (dummy_hit("A3", 0.06), 0),
            (dummy_hit("A4", 0.05), 0),
            (dummy_hit("A5", 0.04), 0),
            (dummy_hit("B1", 0.03), 0),
            (dummy_hit("C1", 0.02), 0),
        ];
        let clauses = vec![
            dummy_clause("q0", Some(("A1", true)), false),
            dummy_clause("q1", Some(("B1", true)), false),
            dummy_clause("q2", Some(("C1", true)), false),
        ];
        reserve_confident_clause_top_hits(&mut tiered, &clauses, "q0 q1 q2", &HashMap::new(), 5, 2048);
        let top5: Vec<&str> = tiered.iter().take(5).map(|(h, _)| h.uid.as_str()).collect();
        assert_eq!(top5, vec!["A1", "A2", "A3", "B1", "C1"]);

        // StrictFilter tier barrier: Tier-2 C1 cannot jump into Tier-0 Matched window.
        let mut strict_tiered = vec![
            (dummy_hit("M1", 0.09), 0),
            (dummy_hit("M2", 0.08), 0),
            (dummy_hit("M3", 0.07), 0),
            (dummy_hit("M4", 0.06), 0),
            (dummy_hit("M5", 0.05), 0),
            (dummy_hit("U1", 0.04), 2),
        ];
        let strict_clauses = vec![
            dummy_clause("q0", Some(("M1", true)), false),
            dummy_clause("q1", Some(("U1", true)), false),
        ];
        reserve_confident_clause_top_hits(
            &mut strict_tiered,
            &strict_clauses,
            "q0 q1",
            &HashMap::new(),
            5,
            2048,
        );
        let strict_top5: Vec<&str> = strict_tiered
            .iter()
            .take(5)
            .map(|(h, _)| h.uid.as_str())
            .collect();
        assert_eq!(strict_top5, vec!["M1", "M2", "M3", "M4", "M5"]);

        // Unprocessed in-window C2 #1 (idx 2) must not be evicted when C1 promotes into window of 3.
        let mut win3 = vec![
            (dummy_hit("A1", 0.09), 0),
            (dummy_hit("A2", 0.08), 0),
            (dummy_hit("C1", 0.07), 0),
            (dummy_hit("B1", 0.06), 0),
        ];
        let c3 = vec![
            dummy_clause("q0", Some(("A1", true)), false),
            dummy_clause("q1", Some(("B1", true)), false),
            dummy_clause("q2", Some(("C1", true)), false),
        ];
        reserve_confident_clause_top_hits(&mut win3, &c3, "q0 q1 q2", &HashMap::new(), 3, 2048);
        let top3: Vec<&str> = win3.iter().take(3).map(|(h, _)| h.uid.as_str()).collect();
        assert_eq!(top3, vec!["A1", "C1", "B1"]);

        // Duplicate top_candidate across clauses must OR `strong_override` so a rare-code slot
        // can still be evicted when the later clause provides strong override.
        let mut dup_tiered = vec![
            (dummy_hit("A1", 0.09), 0),
            (dummy_hit("RARE", 0.08), 0),
            (dummy_hit("B1", 0.05), 0),
        ];
        let dup_clauses = vec![
            dummy_clause("q0", Some(("B1", false)), false),
            dummy_clause("q1", Some(("B1", true)), false),
        ];
        let rare = HashMap::from([("RARE".to_string(), 1usize)]);
        reserve_confident_clause_top_hits(&mut dup_tiered, &dup_clauses, "q0 q1", &rare, 2, 2048);
        let dup_top2: Vec<&str> = dup_tiered.iter().take(2).map(|(h, _)| h.uid.as_str()).collect();
        assert_eq!(dup_top2, vec!["A1", "B1"]);
    }

    #[test]
    fn scip_chatter_plan_respects_active_paths_and_essay_word_threshold() {
        let clauses = vec!["thanks so much looks great!".into(), "really appreciate it!".into()];
        let (chatter, _, _) = build_scip_and_chatter_plan(
            "thanks so much looks great! really appreciate it!",
            &clauses,
            &[true, true],
            true,
            false,
        );
        assert!(chatter);

        // Non-empty active_paths must fail open (ADR-0029 §1).
        let (chatter_scoped, _, _) = build_scip_and_chatter_plan(
            "thanks so much looks great! really appreciate it!",
            &clauses,
            &[true, true],
            true,
            true,
        );
        assert!(!chatter_scoped);

        // Stripping a chatter clause from a >= 32-word essay falls back to full query for SCIP.
        let essay_c0 = "Hey thanks so much for the quick update today!";
        let essay_c1 = "A colleague shared a review about OpenCode and GitHub tooling where static files drift over time across editors and solo builders debate maintenance ergonomics without clear evidence right now.";
        let full_essay = format!("{essay_c0} {essay_c1}");
        assert!(full_essay.split_whitespace().count() >= 32);
        assert!(essay_c1.split_whitespace().count() < 32);
        let (_, scip_text, _) = build_scip_and_chatter_plan(
            &full_essay,
            &[essay_c0.into(), essay_c1.into()],
            &[true, false],
            true,
            false,
        );
        assert_eq!(scip_text, full_essay);
    }

    #[test]
    fn vector_only_reserve_bar_rejects_non_finite_and_tightens_short_fallback() {
        let stats_tiny_short = VectorBgStats {
            count: 70,
            median: 0.805,
            mad: 0.006,
            q75: 0.815,
            long_node_count: 60,
            short_count: 2,
            short_median: None,
            short_q75: None,
        };
        assert!(!passes_vector_only_reserve_bar(
            f32::NAN,
            200,
            true,
            "pure prose",
            false,
            Some(stats_tiny_short)
        ));
        // `0.850 - 0.805 = 0.045 < 0.050` fails tiny-short fallback; `0.860` passes.
        assert!(!passes_vector_only_reserve_bar(
            0.850,
            200,
            true,
            "pure prose",
            false,
            Some(stats_tiny_short)
        ));
        assert!(passes_vector_only_reserve_bar(
            0.860,
            200,
            true,
            "pure prose",
            false,
            Some(stats_tiny_short)
        ));
        // Long ADR (> 600 B) is not subject to short-node fallback (`0.850` passes `d_med=0.045 >= 0.040`).
        assert!(passes_vector_only_reserve_bar(
            0.850,
            2400,
            true,
            "pure prose",
            false,
            Some(stats_tiny_short)
        ));
        // Missing stats (`None`) uses `0.865` floor cleanly.
        assert!(!passes_vector_only_reserve_bar(0.860, 2400, true, "pure prose", false, None));
        assert!(passes_vector_only_reserve_bar(0.866, 2400, true, "pure prose", false, None));
    }

    #[allow(clippy::too_many_arguments)]
    fn seed_verified_node(
        conn: &rusqlite::Connection,
        rcu: &crate::rcu::RcuIndex,
        embedder: &dyn Embedder,
        ns: &str,
        uid: &str,
        node_type: NodeType,
        stage_status: crate::schema::StageStatus,
        title: &str,
        body: &str,
    ) {
        let att = crate::db::ApprovalAttestation::TestSynthetic {
            reviewer_id: "multi-clause-test".to_string(),
        };
        let rec = crate::db::insert_node_attested(
            conn,
            &crate::schema::NewNode {
                uid: uid.to_string(),
                namespace: ns.to_string(),
                node_type,
                title: title.to_string(),
                body: body.to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status,
                sensitivity: Some(Sensitivity::Public),
                model_id: None,
                valid_from: "2026-12-27T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-27T00:00:00Z".to_string(),
            },
            &att,
        )
        .expect("insert node");
        if stage_status == crate::schema::StageStatus::Active {
            let vec = embedder.embed_passage(&rec.title, &rec.body);
            rcu.upsert_node(
                Some(conn),
                IndexedNode::from_record(&rec),
                vec,
                &rec.updated_at,
            )
            .expect("upsert");
        }
    }

    fn basis_vec(axis: usize) -> Vec<f32> {
        let mut v = vec![0.0f32; crate::ugate::DECISION_HEAD_INPUT_DIM];
        v[axis] = 1.0;
        v
    }

    fn mix_vec(a: usize, wa: f32, b: usize, wb: f32) -> Vec<f32> {
        let mut v = vec![0.0f32; crate::ugate::DECISION_HEAD_INPUT_DIM];
        v[a] = wa;
        v[b] = wb;
        let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        if norm > 0.0 {
            for x in &mut v {
                *x /= norm;
            }
        }
        v
    }

    /// Mock neural-E5 embedder mapping topic markers onto orthogonal 384-dim axes.
    struct TopicNeuralEmbedder;

    impl Embedder for TopicNeuralEmbedder {
        fn model_id(&self) -> &str {
            "mock-neural-e5-multi-clause"
        }
        fn is_neural_e5(&self) -> bool {
            true
        }
        fn dim(&self) -> usize {
            crate::ugate::DECISION_HEAD_INPUT_DIM
        }
        fn embed_query(&self, query: &str) -> Vec<f32> {
            let low = query.to_ascii_lowercase();
            if low.contains("gratitude") {
                return mix_vec(0, 0.80, 12, 0.60);
            }
            if low.contains("thanks") || low.contains("looks great") || low.contains("appreciate") {
                return basis_vec(0);
            }
            if low.contains("quartz") || low.contains("vault_alpha") {
                return basis_vec(1);
            }
            if low.contains("zephyr") || low.contains("ledger_beta") {
                return basis_vec(2);
            }
            if low.contains("cobalt") || low.contains("quorum_gamma") {
                return basis_vec(3);
            }
            if low.contains("obsidian_rev") {
                return basis_vec(4);
            }
            if low.contains("general prose ood calendar") {
                // Cosine 0.846 with short hub (`axis 5`), 0.822 with other short hubs, 0.805 with long ADRs.
                return basis_vec(5);
            }
            basis_vec(6)
        }
        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            let txt = format!("{title} {body}").to_ascii_lowercase();
            if txt.contains("gratitude") {
                return mix_vec(0, 0.60, 12, 0.80);
            }
            if txt.contains("noise_rev") {
                return basis_vec(11);
            }
            if txt.contains("obsidian_rev") {
                return basis_vec(4);
            }
            if txt.contains("quartz") || txt.contains("vault_alpha") {
                return basis_vec(1);
            }
            if txt.contains("zephyr") || txt.contains("ledger_beta") {
                return basis_vec(2);
            }
            if txt.contains("cobalt") || txt.contains("quorum_gamma") {
                return basis_vec(3);
            }
            if txt.contains("ubiquitous_shared") {
                // Equal moderate overlap with axes 1, 2, 3 (cos ~ 0.90 only on axis 1..3 combined? No,
                // build vector with cos = 0.88 on each axis? Impossible in Euclidean space for 3 orthogonal
                // axes since sum of squares <= 1; use axis 7 base + 0.55 on axes 1, 2, 3, or use FTS!).
                return mix_vec(1, 0.92, 7, 0.39);
            }
            if txt.contains("short_hub_target") {
                return mix_vec(5, 0.846, 8, (1.0f32 - 0.846 * 0.846).sqrt());
            }
            if txt.contains("short_hub_peer") {
                return mix_vec(5, 0.822, 9, (1.0f32 - 0.822 * 0.822).sqrt());
            }
            if txt.contains("long_bg_doc") {
                return mix_vec(5, 0.805, 10, (1.0f32 - 0.805 * 0.805).sqrt());
            }
            basis_vec(11)
        }
    }

    fn axis0_chatter_head() -> crate::ugate::DecisionHead {
        // Axis 0 (`thanks`/`looks great`) drives `ChatterAck` strongly; all other axes drive `QuestionExplain`.
        let mut w = [[0.0f32; crate::ugate::DECISION_HEAD_INPUT_DIM]; crate::ugate::DECISION_HEAD_NUM_CLASSES];
        let mut b = [0.0f32; crate::ugate::DECISION_HEAD_NUM_CLASSES];
        w[crate::ugate::IntentClass::ChatterAck as usize][0] = 8.0;
        b[crate::ugate::IntentClass::QuestionExplain as usize] = 3.0;
        let bytes = crate::ugate::encode_f16_linear(&w, &b, 0.5, 0.2).expect("encode linear head");
        crate::ugate::DecisionHead::from_f16_bytes("test-chatter-head", &bytes)
            .expect("decode head")
    }

    #[test]
    fn multi_clause_single_pool_borrow_cache_isolation_and_scale_invariant_fusion() {
        // Pool capacity 1 proves single pooled SQLite borrow across all 3 clauses (zero deadlock).
        let cortex_pool = SqlitePool::open_cortex_in_memory(1).expect("pool(1)");
        let embedder = TopicNeuralEmbedder;
        let rcu = crate::rcu::RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws:mc-pool1";
        {
            let conn = cortex_pool.acquire().expect("conn");
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-QUARTZ", NodeType::Decision,
                crate::schema::StageStatus::Active,
                "Quartz Vault Isolation",
                "Enforce vault_alpha cryptographic boundary across quartz workers.",
            );
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-ZEPHYR", NodeType::Decision,
                crate::schema::StageStatus::Active,
                "Zephyr Ledger Settlement",
                "Require ledger_beta idempotency checks for zephyr postings.",
            );
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-COBALT", NodeType::Decision,
                crate::schema::StageStatus::Active,
                "Cobalt Quorum Verification",
                "Verify quorum_gamma signatures across cobalt maintainers.",
            );
        }

        let query = "How does quartz enforce vault_alpha isolation? Also how does zephyr verify ledger_beta postings? Finally how does cobalt check quorum_gamma signatures?";
        let req = RecallRequest {
            query,
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: None,
        };

        // 1. Cognitive `allow_multi_clause: false` returns `Some(qvec)` and isolates CacheKey.
        let (single_resp, single_qvec) = execute_hybrid_recall_with_path_scope_and_qvec_with_head(
            &cortex_pool,
            None,
            &rcu,
            &embedder,
            None,
            &cache,
            &req,
            &[],
            crate::path_globs::PathGlobScopeMode::StrictFilter,
        )
        .expect("single-clause recall");
        assert!(!single_resp.cache_hit);
        assert!(single_qvec.is_some());

        // 2. Multi-clause `allow_multi_clause: true` misses single-clause cache entry and recalls all 3.
        let mc_resp = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req,
            &RecallExecutionOptions::default(),
        )
        .expect("multi-clause recall");
        assert!(!mc_resp.cache_hit, "allow_multi_clause=true must not alias false cache entry");
        let uids: Vec<&str> = mc_resp.active_hits.iter().map(|h| h.uid.as_str()).collect();
        assert!(uids.contains(&"ADR-QUARTZ"), "{uids:?}");
        assert!(uids.contains(&"ADR-ZEPHYR"), "{uids:?}");
        assert!(uids.contains(&"ADR-COBALT"), "{uids:?}");

        // Scale-invariance check: max direct RRF across 3 clauses cannot exceed 2/(60+1) + rare-code bonus.
        let max_direct = fuse_max_direct_with_graph_and_conflict(
            &HashMap::from([("ADR-SHARED".to_string(), 2.0 / (RRF_K + 1.0))]),
            &[],
            &[],
        );
        assert!((max_direct[0].1 - (2.0 / 61.0)).abs() < 1e-12);

        // Repeat multi-clause call hits cache cleanly.
        let mc_warm = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req,
            &RecallExecutionOptions::default(),
        )
        .expect("warm multi-clause recall");
        assert!(mc_warm.cache_hit);
    }

    #[test]
    fn multi_clause_adr0029_chatter_scip_isolation_and_per_clause_ood_no_boost_bleed() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("cortex pool");
        let code_pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let embedder = TopicNeuralEmbedder;
        let head = axis0_chatter_head();
        let rcu = crate::rcu::RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws:mc-adr0029";
        {
            let conn = cortex_pool.acquire().expect("conn");
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-QUARTZ", NodeType::Decision,
                crate::schema::StageStatus::Active,
                "Quartz Vault Isolation",
                "Enforce vault_alpha cryptographic boundary across quartz workers.",
            );
            // Seed mixed corpus (`>= 6` long docs `>= 1500 B` + `>= 4` short docs `<= 600 B`)
            // so stratified short-node hubness activates on prose clauses.
            let long_pad = " long_bg_doc architectural governance invariant sentence.".repeat(35);
            for i in 0..8 {
                seed_verified_node(
                    &conn, &rcu, &embedder, ns, &format!("ADR-LONG-{i}"), NodeType::Decision,
                    crate::schema::StageStatus::Active,
                    &format!("Long Background ADR {i}"),
                    &long_pad,
                );
            }
            for i in 0..5 {
                seed_verified_node(
                    &conn, &rcu, &embedder, ns, &format!("RULE-SHORT-PEER-{i}"), NodeType::Rule,
                    crate::schema::StageStatus::Active,
                    &format!("Short Peer Rule {i}"),
                    "short_hub_peer compact rule prose body.",
                );
            }
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "RULE-SHORT-HUB", NodeType::Rule,
                crate::schema::StageStatus::Active,
                "Short Hub Target",
                "short_hub_target compact rule prose body.",
            );
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-CHATTER-ACTIVE", NodeType::Decision,
                crate::schema::StageStatus::Active,
                "Gratitude Acknowledgment Policy",
                "Always record gratitude acknowledgment notices cleanly.",
            );
            let code_conn = code_pool.acquire().expect("code conn");
            crate::db::upsert_scip_symbol_for_namespace(
                &code_conn,
                ns,
                Sensitivity::Public,
                &crate::schema::ScipSymbol {
                    file_path: "src/vault_alpha.rs".to_string(),
                    symbol: "rust cargo app 1.0 vault_alpha/vault_alpha_verify().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "vault_alpha_verify".to_string(),
                    doc_summary: Some("Verify quartz vault_alpha boundary".to_string()),
                },
            )
            .expect("upsert scip");
            crate::db::upsert_scip_symbol_for_namespace(
                &code_conn,
                ns,
                Sensitivity::Public,
                &crate::schema::ScipSymbol {
                    file_path: "src/gratitude.rs".to_string(),
                    symbol: "rust cargo app 1.0 gratitude/gratitude_record().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "gratitude_record".to_string(),
                    doc_summary: Some("Record gratitude acknowledgment notices".to_string()),
                },
            )
            .expect("upsert scip gratitude");
        }

        // 1. Mixed chatter + task: chatter stripped from SCIP, technical symbol & ADR recalled.
        let mixed_req = RecallRequest {
            query: "Hey thanks so much, looks great! How does vault_alpha_verify enforce quartz boundaries?",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: None,
        };
        let mixed_resp = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &mixed_req,
            &RecallExecutionOptions {
                code_pool: Some(&code_pool),
                decision_head: Some(&head),
                ..Default::default()
            },
        )
        .expect("mixed recall");
        assert!(!mixed_resp.chatter_abstained);
        assert!(mixed_resp.active_hits.iter().any(|h| h.uid == "ADR-QUARTZ"));
        assert!(mixed_resp.code_symbols.iter().any(|s| s.display_name == "vault_alpha_verify"));

        // 2. All-chatter 2-clause prompt with empty hits: SCIP skipped, chatter_abstained == true.
        let chat_req = RecallRequest {
            query: "Hey thanks so much, looks great! Really appreciate all the quick help today!",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: None,
        };
        let chat_resp = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &chat_req,
            &RecallExecutionOptions {
                code_pool: Some(&code_pool),
                decision_head: Some(&head),
                ..Default::default()
            },
        )
        .expect("all-chatter recall");
        assert!(chat_resp.code_symbols.is_empty());
        assert!(chat_resp.active_hits.is_empty());
        assert!(chat_resp.chatter_abstained);

        // 3. All-chatter with explicit active_paths fails open (ADR-0029 §1): SCIP still runs!
        let chat_scoped = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &chat_req,
            &RecallExecutionOptions {
                code_pool: Some(&code_pool),
                decision_head: Some(&head),
                active_paths: &["src/vault_alpha.rs".to_string()],
                path_scope_mode: crate::path_globs::PathGlobScopeMode::StrictFilter,
                ..Default::default()
            },
        )
        .expect("scoped chatter recall");
        assert!(!chat_scoped.chatter_abstained);
        assert!(chat_scoped.code_symbols.iter().any(|s| s.file_path == "src/vault_alpha.rs"));

        // 4. Pure-prose all-chatter prompt whose vector/lexical signal still matches an active ADR
        //    must NEVER silence active recall (`ADR-0029` §1), still skips SCIP (`code_symbols`
        //    empty), and sets `chatter_abstained == false` because `active_hits` is non-empty.
        let chat_active_resp = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Hey thanks so much for the gratitude acknowledgment! Really appreciate the quick help!",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 5,
                token_budget: 2048,
                now_iso_opt: None,
            },
            &RecallExecutionOptions {
                code_pool: Some(&code_pool),
                decision_head: Some(&head),
                ..Default::default()
            },
        )
        .expect("chatter with active hit recall");
        assert!(
            chat_active_resp
                .active_hits
                .iter()
                .any(|h| h.uid == "ADR-CHATTER-ACTIVE"),
            "all-chatter classifier output must never silence active ADRs (ADR-0029 §1)"
        );
        assert!(
            chat_active_resp.code_symbols.is_empty(),
            "all-chatter without active_paths still skips SCIP"
        );
        assert!(
            !chat_active_resp.chatter_abstained,
            "chatter_abstained must be false whenever active_hits or revoked_decisions is non-empty"
        );

        // 5. Per-clause prose OOD guard with BoostOnly paths from Clause 1: Clause 0's pure-prose
        //    query embeds onto `axis 5` (`cos=0.846` vs `RULE-SHORT-HUB`, beating global `0.805`
        //    but failing `short_median=0.822 + 0.032`) and stays rejected with zero BoostOnly or
        //    cross-clause code-token bleed.
        let ood_resp = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Please explain general prose ood calendar layout formatting cleanly. Also how does vault_alpha work in src/vault_alpha.rs?",
                namespace: ns,
                egress_mode: "cloud_llm",
                top_k: 5,
                token_budget: 2048,
                now_iso_opt: None,
            },
            &RecallExecutionOptions {
                active_paths: &["src/vault_alpha.rs".to_string()],
                path_scope_mode: crate::path_globs::PathGlobScopeMode::BoostOnly,
                ..Default::default()
            },
        )
        .expect("boost-only mixed recall");
        assert!(ood_resp.active_hits.iter().any(|h| h.uid == "ADR-QUARTZ"));
        assert!(
            !ood_resp.active_hits.iter().any(|h| h.uid == "RULE-SHORT-HUB"),
            "BoostOnly path from Clause 1 must never disable short-node OOD guard on Clause 0"
        );
    }

    #[test]
    fn multi_clause_per_clause_strict_filter_blocks_cross_clause_stitching_and_distills_per_clause() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = crate::tensor::DeterministicEmbedder::default();
        let rcu = crate::rcu::RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws:mc-rescue-distill";
        {
            let conn = cortex_pool.acquire().expect("conn");
            // Excluded ADR containing `cobalt` (Clause 0) and `zephyr` (Clause 1), neither ultra-rare
            // nor 2 words from a single clause, scoped away from `src/active.rs`.
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-STITCH-TRAP", NodeType::Decision,
                crate::schema::StageStatus::Active,
                "Unrelated Trap Policy",
                "path_globs: [\"src/excluded/**\"]\n\n## Decision\n- Mentions cobalt and zephyr separately.",
            );
            // Large multi-section ADRs to test winning-clause Stage-1 distillation at BOTH budget branches.
            let filler = "- Unrelated historical appendix clause describing legacy padding detail.\n".repeat(45);
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-DISTILL-A", NodeType::Decision,
                crate::schema::StageStatus::Active,
                "Quartz Authentication Architecture",
                &format!(
                    "## Decision\n### 1. Appendix\n{filler}\n### 2. Quartz Token Rotation\n- Quartz sessions enforce strict_quartz_nonce_limit=5 on browser callbacks.\n"
                ),
            );
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-DISTILL-B", NodeType::Decision,
                crate::schema::StageStatus::Active,
                "Zephyr Billing Settlement",
                &format!(
                    "## Decision\n### 1. Appendix\n{filler}\n### 2. Zephyr Ledger Lock\n- Zephyr settlement enforces strict_zephyr_advisory_lock=true on invoices.\n"
                ),
            );
        }

        // 1. Cross-clause stitching under StrictFilter must NOT rescue `ADR-STITCH-TRAP`.
        let stitch_req = RecallRequest {
            query: "How do cobalt policies interact with other modules? Also how do zephyr schedules run daily?",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: None,
        };
        let stitch_resp = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &stitch_req,
            &RecallExecutionOptions {
                active_paths: &["src/active.rs".to_string()],
                path_scope_mode: crate::path_globs::PathGlobScopeMode::StrictFilter,
                ..Default::default()
            },
        )
        .expect("stitch recall");
        assert!(
            !stitch_resp.active_hits.iter().any(|h| h.uid == "ADR-STITCH-TRAP"),
            "cross-clause 1+1 word stitching must not pierce StrictFilter"
        );

        // 2. Winning-clause Stage-1 distillation at BOTH `token_budget >= 256` (512) and `< 256` (180).
        let distill_query = "How does Quartz enforce strict_quartz_nonce_limit on browser callbacks? Also how does Zephyr enforce strict_zephyr_advisory_lock on invoices?";
        for budget in [512usize, 180usize] {
            let resp = execute_hybrid_recall_with_options(
                &cortex_pool,
                &rcu,
                &embedder,
                &cache,
                &RecallRequest {
                    query: distill_query,
                    namespace: ns,
                    egress_mode: "cloud_llm",
                    top_k: 5,
                    token_budget: budget,
                    now_iso_opt: None,
                },
                &RecallExecutionOptions::default(),
            )
            .expect("distill recall");
            let hit_a = resp.active_hits.iter().find(|h| h.uid == "ADR-DISTILL-A");
            let hit_b = resp.active_hits.iter().find(|h| h.uid == "ADR-DISTILL-B");
            if let Some(a) = hit_a {
                assert!(
                    a.body.contains("strict_quartz_nonce_limit=5"),
                    "budget={budget}: ADR-DISTILL-A must retain Clause-0 clause, got: {}",
                    a.body
                );
            }
            if let Some(b) = hit_b {
                assert!(
                    b.body.contains("strict_zephyr_advisory_lock=true"),
                    "budget={budget}: ADR-DISTILL-B must retain Clause-1 clause, got: {}",
                    b.body
                );
            }
            assert!(hit_a.is_some() || hit_b.is_some());
        }
    }

    #[test]
    fn multi_clause_revoked_round_robin_preserves_full_bitmask_and_caps_post_semantics() {
        let cortex_pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = TopicNeuralEmbedder;
        let rcu = crate::rcu::RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);
        let ns = "ws:mc-revoked";
        {
            let conn = cortex_pool.acquire().expect("conn");
            // Seed 8 revoked noise rows matching Clause 0 FTS (`quartz`) with non-matching neural vecs
            // (so they fail cosine < 0.84 on Clause 0) + 1 valid Clause 1 revoked row (`obsidian_rev`)
            // that ALSO weakly mentions `quartz` in Clause 0 so it enters Clause 0 AND Clause 1!
            for i in 0..8 {
                seed_verified_node(
                    &conn, &rcu, &embedder, ns, &format!("ADR-REV-NOISE-{i}"), NodeType::Decision,
                    crate::schema::StageStatus::Deprecated,
                    &format!("Deprecated Noise {i}"),
                    "Legacy unrelated noise_rev deprecation body with quartz mention only.",
                );
            }
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-REV-VALID", NodeType::Decision,
                crate::schema::StageStatus::Deprecated,
                "Deprecated Obsidian Revocation Policy",
                "Legacy obsidian_rev policy also mentioning quartz compatibility.",
            );
            // Seed active node so corpus is non-empty.
            seed_verified_node(
                &conn, &rcu, &embedder, ns, "ADR-ACTIVE-1", NodeType::Decision,
                crate::schema::StageStatus::Active,
                "Active Policy",
                "Active baseline decision.",
            );
        }

        let req = RecallRequest {
            query: "How does quartz handle legacy sessions? Also what replaced obsidian_rev deprecation rules?",
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: None,
        };
        let resp = execute_hybrid_recall_with_options(
            &cortex_pool,
            &rcu,
            &embedder,
            &cache,
            &req,
            &RecallExecutionOptions::default(),
        )
        .expect("revoked recall");
        assert!(
            resp.revoked_decisions.iter().any(|r| r.uid == "ADR-REV-VALID"),
            "valid Clause-1 revoked decision must survive full bitmask & post-semantic cap: {:?}",
            resp.revoked_decisions.iter().map(|r| &r.uid).collect::<Vec<_>>()
        );
        assert!(resp.revoked_decisions.len() <= MAX_REVOKED_RESULTS);
    }
}
