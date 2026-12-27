//! Deterministic and neural real-workspace ADR corpus retrieval & OOD abstention benchmark.
//!
//! Hydrates all sealed `docs/adr/ADR-*.md` records with canonical `path_globs`/`risk_tags`
//! trailers, `_cortex/adr_lifecycle.json` lifecycle transitions (`revocation_kind` and
//! `superseded_by` edges), `_genesis/constitution.yaml` axioms, frontmatter `supersedes`/`amends`
//! and epistemic metadata, and realistic short `NodeType::Rule` coexistence nodes into a compacted
//! `CortexEngine`, recording both hybrid recall and pure dense cosine telemetry per query.

#![forbid(unsafe_code)]

use cortex_cli::neural_embed::{
    EmbedderResolveOptions, EmbedderSelectionMode, resolve_workspace_embedder_detailed,
};
use cortex_core::adr_lifecycle::{
    AdrContestStatus, AdrLifecycleEntry, AdrLifecycleLedger, AdrLifecycleStatus,
    load_adr_lifecycle_ledger_nofollow_with_raw,
};
use cortex_core::db::adr_epistemic_ops::{
    get_adr_epistemic_meta, set_adr_revocation_kind_if_unset_in_tx, upsert_adr_epistemic_lifecycle,
};
use cortex_core::md_sync::MarkdownFrontmatter;
use cortex_core::md_sync_edges::{
    SupersedesAuthorizationContext, sync_adr_amendments_authorized,
    sync_adr_epistemic_meta_for_node, sync_supersedes_edges_idempotent,
};
use cortex_core::path_globs::{
    MAX_RESCUED_EXCLUDED_HITS, PathGlobMatch, evaluate_node_path_scope_with_excludes,
    extract_path_globs_from_text,
};
use cortex_core::rcu::topk::{VectorBgStats, search_snapshot_cosine_top_k_with_floor_and_stats};
use cortex_core::rcu::ActiveSnapshot;
use cortex_core::retrieval::{RecallResponse, fts5_joined_search};
use cortex_core::tensor::DeterministicEmbedder;
use cortex_core::{
    ApprovalAttestation, Constitution, CortexEngine, Embedder, EpistemicStatus, NewNode, NodeRecord,
    NodeType, RecallRequest, Reversibility, Sensitivity, StageStatus,
    build_canonical_adr_stored_body, parse_markdown_adr, sync_constitution_axioms_into_store,
};
use rusqlite::params;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

const NEURAL_E5_MIN_COSINE_FLOOR: f32 = 0.84;
const STANDOUT_MAD_SCALE: f32 = 1.4826;
const STANDOUT_SIGMA_FLOOR: f32 = 0.008;
const SHORT_RULE_BODY_MAX_BYTES: usize = 400;

const BUCKET_COMPOUND_MULTI_TOPIC: &str = "compound_multi_topic";
const BUCKET_MIXED_TASK_CHATTY: &str = "mixed_task_chatty";
const BUCKET_ANAPHORIC_SINGLE_TOPIC: &str = "anaphoric_single_topic";
const BUCKET_SHORT_RULE_COEXISTENCE: &str = "short_rule_coexistence";
const BUCKET_OOD_LEGACY: &str = "ood_abstention";
const BUCKET_OOD_SHORT_CONVERSATIONAL: &str = "ood_short_conversational";

fn is_compound_or_mixed_bucket(bucket: &str) -> bool {
    matches!(bucket, BUCKET_COMPOUND_MULTI_TOPIC | BUCKET_MIXED_TASK_CHATTY)
}

fn is_ood_bucket(bucket: &str) -> bool {
    matches!(bucket, BUCKET_OOD_LEGACY | BUCKET_OOD_SHORT_CONVERSATIONAL)
}

#[derive(Debug, Deserialize)]
struct BenchmarkFixture {
    schema_version: String,
    corpus_id: String,
    namespace: String,
    now_iso: String,
    top_k: usize,
    token_budget: usize,
    corpus_lower_bounds: CorpusLowerBounds,
    mode_floors: ModeFloors,
    required_adr_states: Vec<RequiredAdrState>,
    synthetic_rules: Vec<SyntheticRuleSeed>,
    queries: Vec<BenchmarkQuery>,
}

#[derive(Debug, Deserialize)]
struct CorpusLowerBounds {
    min_adrs: usize,
    min_active_adrs: usize,
    min_deprecated_adrs: usize,
    min_axioms: usize,
}

#[derive(Debug, Deserialize)]
struct ModeFloors {
    deterministic: MetricFloors,
    neural: MetricFloors,
}

#[derive(Debug, Deserialize)]
struct MetricFloors {
    min_single_topic_hybrid_recall_at_5: f64,
    min_single_topic_hybrid_mrr_at_5: f64,
    min_single_topic_dense_mrr_at_5: f64,
    min_legacy_ood_abstention_rate: f64,
    #[serde(default)]
    min_conversational_ood_abstention_rate: Option<f64>,
    #[serde(default)]
    min_compound_min_expected_hit_rate: Option<f64>,
    #[serde(default)]
    min_mixed_strict_target_hit_rate: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct RequiredAdrState {
    uid: String,
    stage_status: String,
    #[serde(default)]
    superseded_by: Option<String>,
    #[serde(default)]
    revocation_kind: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SyntheticRuleSeed {
    uid: String,
    title: String,
    body: String,
    sensitivity: String,
    reversibility: String,
}

#[derive(Debug, Deserialize)]
struct BenchmarkQuery {
    id: String,
    bucket: String,
    query_style: String,
    language: String,
    query: String,
    egress_mode: String,
    #[serde(default)]
    active_paths: Vec<String>,
    #[serde(default)]
    expected_uids: Vec<String>,
    #[serde(default)]
    forbidden_top_uids: Vec<String>,
    #[serde(default)]
    forbidden_any_uids: Vec<String>,
    #[serde(default)]
    expected_revoked_uids: Vec<String>,
    #[serde(default)]
    expected_revoked_superseded_by: BTreeMap<String, String>,
    #[serde(default)]
    expected_revoked_kind: BTreeMap<String, String>,
    #[serde(default)]
    require_all_expected_in_top_k: bool,
    #[serde(default)]
    min_expected_hits: Option<usize>,
    #[serde(default)]
    neural_enforced_min_expected_hits: Option<usize>,
    #[serde(default)]
    deterministic_enforced_min_expected_hits: Option<usize>,
    #[serde(default)]
    max_active_hits: Option<usize>,
    #[serde(default)]
    neural_enforced_max_active_hits: Option<usize>,
    #[serde(default)]
    deterministic_enforced_max_active_hits: Option<usize>,
    #[serde(default)]
    expect_abstain: bool,
    #[serde(default)]
    neural_enforced_abstain: Option<bool>,
    #[serde(default)]
    deterministic_enforced_abstain: Option<bool>,
    #[serde(default)]
    verify_strict_path_filter: bool,
    #[serde(default)]
    verify_path_boost: bool,
    #[serde(default)]
    target_max_rank: Option<usize>,
    #[serde(default)]
    neural_enforced_max_rank: Option<usize>,
    #[serde(default)]
    deterministic_enforced_max_rank: Option<usize>,
    #[serde(default)]
    baseline_note: Option<String>,
}

#[derive(Debug, Serialize)]
struct ScoredUid {
    uid: String,
    score: f64,
}

#[derive(Debug, Serialize)]
struct RevokedTelemetry {
    uid: String,
    superseded_by: Option<String>,
    revocation_kind: Option<String>,
}

#[derive(Debug, Serialize)]
struct QueryTelemetry {
    id: String,
    bucket: String,
    query_style: String,
    language: String,
    egress_mode: String,
    active_paths: Vec<String>,
    expected_uids: Vec<String>,
    expect_abstain: bool,
    min_expected_hits: Option<usize>,
    max_active_hits: Option<usize>,
    matched_expected_count: usize,
    active_hit_count: usize,
    recall_elapsed_ms: f64,
    hybrid_rank: Option<usize>,
    hybrid_hit_target: bool,
    hybrid_mrr_at_5: f64,
    hybrid_ndcg_at_3: f64,
    recalled_active: Vec<ScoredUid>,
    recalled_revoked: Vec<RevokedTelemetry>,
    dense_rank: Option<usize>,
    dense_expected_cos: Option<f32>,
    dense_top_uid: Option<String>,
    dense_top_cos: Option<f32>,
    dense_top_body_bytes: Option<usize>,
    dense_top_node_type: Option<String>,
    dense_top5: Vec<ScoredUid>,
    bg_count: Option<usize>,
    bg_median: Option<f32>,
    bg_mad: Option<f32>,
    bg_q75: Option<f32>,
    d_med: Option<f32>,
    d_q75: Option<f32>,
    z_score: Option<f32>,
    margin_to_0_84: Option<f32>,
    fts_top5: Vec<ScoredUid>,
    unscoped_hybrid_rank: Option<usize>,
    unscoped_rrf_score: Option<f64>,
    scoped_rrf_score: Option<f64>,
    path_boost_ratio: Option<f64>,
    abstained: bool,
}

#[derive(Debug, Serialize)]
struct BucketSummary {
    query_count: usize,
    ranked_queries: usize,
    hybrid_recall_at_1: f64,
    hybrid_recall_at_5: f64,
    hybrid_mrr_at_5: f64,
    hybrid_ndcg_at_3: f64,
    hybrid_strict_target_hit_rate: f64,
    dense_recall_at_1: f64,
    dense_recall_at_5: f64,
    dense_mrr_at_5: f64,
    dense_mean_expected_cos: Option<f64>,
    abstain_queries: usize,
    abstain_rate: Option<f64>,
}

#[derive(Debug, Serialize)]
struct OodMarginSummary {
    total_ood_queries: usize,
    abstained_count: usize,
    abstention_rate: f64,
    max_top_cos: f32,
    max_top_cos_query: String,
    max_top_cos_uid: String,
    min_margin_to_0_84: f32,
    max_z_score: f32,
    max_d_q75: f32,
    in_domain_min_top_cos: Option<f32>,
}

#[derive(Debug, Serialize)]
struct SingleTopicSummary {
    query_count: usize,
    hybrid_recall_at_1: f64,
    hybrid_recall_at_5: f64,
    hybrid_mrr_at_5: f64,
    hybrid_strict_target_hit_rate: f64,
    dense_recall_at_1: f64,
    dense_recall_at_5: f64,
    dense_mrr_at_5: f64,
}

#[derive(Debug, Serialize)]
struct CompoundMixedSummary {
    query_count: usize,
    compound_query_count: usize,
    mixed_query_count: usize,
    any_expected_hit_rate: f64,
    compound_min_expected_hits_rate: f64,
    mixed_strict_target_hit_rate: f64,
    hybrid_recall_at_1: f64,
    hybrid_recall_at_5: f64,
    hybrid_mrr_at_5: f64,
    hybrid_strict_target_hit_rate: f64,
    dense_mrr_at_5: f64,
    mean_active_hit_count: f64,
}

#[derive(Debug, Serialize)]
struct LatencyStats {
    samples: usize,
    p50_ms: f64,
    p95_ms: f64,
    max_ms: f64,
    mean_ms: f64,
}

#[derive(Debug, Serialize)]
struct ClauseEmbedLatencySummary {
    one_clause: LatencyStats,
    two_clauses: LatencyStats,
    three_clauses: LatencyStats,
}

#[derive(Debug, Serialize)]
struct BenchmarkReport {
    schema_version: String,
    corpus_id: String,
    embedder_mode: String,
    model_id: String,
    is_neural_e5: bool,
    total_adrs: usize,
    active_adrs: usize,
    deprecated_adrs: usize,
    axiom_count: usize,
    synthetic_rule_count: usize,
    total_queries: usize,
    deprecated_active_leaks: usize,
    local_only_leaks: usize,
    forbidden_top_violations: usize,
    forbidden_any_violations: usize,
    overall_hybrid_recall_at_1: f64,
    overall_hybrid_recall_at_5: f64,
    overall_hybrid_mrr_at_5: f64,
    overall_hybrid_strict_target_hit_rate: f64,
    overall_dense_recall_at_1: f64,
    overall_dense_recall_at_5: f64,
    overall_dense_mrr_at_5: f64,
    single_topic_summary: SingleTopicSummary,
    compound_mixed_summary: CompoundMixedSummary,
    ood_margins: OodMarginSummary,
    ood_legacy_margins: OodMarginSummary,
    ood_conversational_margins: OodMarginSummary,
    recall_latency_ms: LatencyStats,
    clause_embed_latency_ms: ClauseEmbedLatencySummary,
    buckets: BTreeMap<String, BucketSummary>,
    queries: Vec<QueryTelemetry>,
}

struct LoadedAdr {
    uid: String,
    record: NodeRecord,
    frontmatter: MarkdownFrontmatter,
    path_globs: Vec<String>,
    lifecycle_entry: Option<AdrLifecycleEntry>,
}

struct HydratedCorpus {
    engine: CortexEngine,
    total_adrs: usize,
    active_adrs: usize,
    deprecated_adrs: usize,
    axiom_count: usize,
    deprecated_uids: HashSet<String>,
    local_only_uids: HashSet<String>,
    stored_bodies: HashMap<String, String>,
    stored_excludes: HashMap<String, Vec<String>>,
}

#[derive(Default)]
struct ViolationCounters {
    deprecated_active_leaks: usize,
    local_only_leaks: usize,
    forbidden_top_violations: usize,
    forbidden_any_violations: usize,
    failures: Vec<String>,
}

struct PathBoostTelemetry {
    unscoped_hybrid_rank: Option<usize>,
    unscoped_rrf_score: Option<f64>,
    scoped_rrf_score: Option<f64>,
    path_boost_ratio: Option<f64>,
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn resolve_cortex_home() -> PathBuf {
    if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(ch);
    }
    let home = std::env::var_os("HOME").expect("HOME env var");
    PathBuf::from(home).join(".cortex")
}

fn parse_sensitivity(raw: &str) -> Sensitivity {
    match raw.trim().to_ascii_lowercase().as_str() {
        "public" => Sensitivity::Public,
        "shareable" => Sensitivity::Shareable,
        "local_only" => Sensitivity::LocalOnly,
        other => panic!("unsupported sensitivity `{other}` in benchmark fixture"),
    }
}

fn parse_reversibility(raw: &str) -> Reversibility {
    match raw.trim().to_ascii_lowercase().as_str() {
        "one_way_door" => Reversibility::OneWayDoor,
        "two_way_door" => Reversibility::TwoWayDoor,
        other => panic!("unsupported reversibility `{other}` in benchmark fixture"),
    }
}

fn load_fixture(root: &Path) -> (BenchmarkFixture, String) {
    let path = root.join("eval/real_adr_corpus_benchmark.json");
    let raw = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed reading `{}`: {e}", path.display()));
    let fixture: BenchmarkFixture = serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("failed parsing `{}`: {e}", path.display()));
    assert_eq!(fixture.schema_version, "1.0");
    assert!(!fixture.queries.is_empty(), "fixture queries must be non-empty");
    validate_fixture_composition(&fixture);
    (fixture, raw)
}

fn collect_query_referenced_uids(q: &BenchmarkQuery) -> Vec<&str> {
    q.expected_uids
        .iter()
        .chain(q.forbidden_top_uids.iter())
        .chain(q.forbidden_any_uids.iter())
        .chain(q.expected_revoked_uids.iter())
        .chain(q.expected_revoked_superseded_by.keys())
        .chain(q.expected_revoked_superseded_by.values())
        .chain(q.expected_revoked_kind.keys())
        .map(String::as_str)
        .collect()
}

fn assert_no_duplicate_uids(query_id: &str, field: &str, uids: &[String]) {
    let mut seen = HashSet::new();
    for uid in uids {
        assert!(
            seen.insert(uid.as_str()),
            "query `{query_id}` has duplicate UID `{uid}` in `{field}`"
        );
    }
}

fn validate_query_bounds(fixture: &BenchmarkFixture, q: &BenchmarkQuery) {
    assert_no_duplicate_uids(&q.id, "expected_uids", &q.expected_uids);
    assert_no_duplicate_uids(&q.id, "forbidden_top_uids", &q.forbidden_top_uids);
    assert_no_duplicate_uids(&q.id, "forbidden_any_uids", &q.forbidden_any_uids);
    assert_no_duplicate_uids(&q.id, "expected_revoked_uids", &q.expected_revoked_uids);
    assert!(
        !(q.require_all_expected_in_top_k && q.min_expected_hits.is_some()),
        "query `{}` must not combine require_all_expected_in_top_k with min_expected_hits",
        q.id
    );
    if q.require_all_expected_in_top_k {
        assert!(
            q.neural_enforced_min_expected_hits.is_none()
                && q.deterministic_enforced_min_expected_hits.is_none(),
            "query `{}` with require_all_expected_in_top_k must not set *_enforced_min_expected_hits",
            q.id
        );
    }
    if q.expect_abstain {
        assert!(
            q.expected_uids.is_empty()
                && q.min_expected_hits.is_none()
                && q.neural_enforced_min_expected_hits.is_none()
                && q.deterministic_enforced_min_expected_hits.is_none()
                && q.target_max_rank.is_none()
                && q.neural_enforced_max_rank.is_none()
                && q.deterministic_enforced_max_rank.is_none(),
            "abstaining query `{}` must not specify expected_uids, min_expected_hits, or *_max_rank",
            q.id
        );
    }
    if !q.active_paths.is_empty() && !q.expect_abstain {
        assert!(
            q.verify_strict_path_filter,
            "non-abstaining query `{}` with active_paths must enable verify_strict_path_filter",
            q.id
        );
    }
    validate_query_rank_and_cap_bounds(fixture.top_k, q);
}

fn validate_query_rank_and_cap_bounds(top_k: usize, q: &BenchmarkQuery) {
    if let Some(min_hits) = q.min_expected_hits {
        assert!(
            min_hits >= 1 && min_hits <= q.expected_uids.len(),
            "query `{}` min_expected_hits ({min_hits}) must be in 1..={}",
            q.id,
            q.expected_uids.len()
        );
    }
    for (label, enforced_min) in [
        ("neural_enforced_min_expected_hits", q.neural_enforced_min_expected_hits),
        (
            "deterministic_enforced_min_expected_hits",
            q.deterministic_enforced_min_expected_hits,
        ),
    ] {
        if let Some(m) = enforced_min {
            assert!(
                m >= 1 && m <= q.expected_uids.len(),
                "query `{}` {label} ({m}) must be in 1..={} (use null to relax)",
                q.id,
                q.expected_uids.len()
            );
        }
    }
    for (label, rank) in [
        ("target_max_rank", q.target_max_rank),
        ("neural_enforced_max_rank", q.neural_enforced_max_rank),
        ("deterministic_enforced_max_rank", q.deterministic_enforced_max_rank),
    ] {
        if let Some(r) = rank {
            assert!(
                r >= 1 && r <= top_k,
                "query `{}` {label} ({r}) must be in 1..={top_k}",
                q.id
            );
            if q.require_all_expected_in_top_k {
                assert!(
                    r >= q.expected_uids.len(),
                    "query `{}` {label} ({r}) < expected_uids.len() ({}) under require_all_expected_in_top_k",
                    q.id,
                    q.expected_uids.len()
                );
            }
        }
    }
    for (rank_label, rank, min_label, min_hits) in [
        ("target_max_rank", q.target_max_rank, "min_expected_hits", q.min_expected_hits),
        (
            "neural_enforced_max_rank",
            q.neural_enforced_max_rank,
            "neural_enforced_min_expected_hits",
            q.neural_enforced_min_expected_hits,
        ),
        (
            "deterministic_enforced_max_rank",
            q.deterministic_enforced_max_rank,
            "deterministic_enforced_min_expected_hits",
            q.deterministic_enforced_min_expected_hits,
        ),
    ] {
        if let (Some(r), Some(m)) = (rank, min_hits) {
            assert!(r >= m, "query `{}` {rank_label} ({r}) < {min_label} ({m})", q.id);
        }
    }
    for (label, cap) in [
        ("max_active_hits", q.max_active_hits),
        ("neural_enforced_max_active_hits", q.neural_enforced_max_active_hits),
        ("deterministic_enforced_max_active_hits", q.deterministic_enforced_max_active_hits),
    ] {
        if let Some(c) = cap {
            assert!(c <= top_k, "query `{}` {label} ({c}) exceeds top_k ({top_k})", q.id);
            assert!(
                q.expect_abstain || c >= 1,
                "non-abstaining query `{}` {label} must be >= 1",
                q.id
            );
            if q.require_all_expected_in_top_k {
                assert!(
                    c >= q.expected_uids.len(),
                    "query `{}` {label} ({c}) < expected_uids.len() ({})",
                    q.id,
                    q.expected_uids.len()
                );
            }
        }
    }
    for (cap_label, cap, min_label, min_hits) in [
        ("max_active_hits", q.max_active_hits, "min_expected_hits", q.min_expected_hits),
        (
            "neural max_active_hits",
            q.neural_enforced_max_active_hits.or(q.max_active_hits),
            "neural_enforced_min_expected_hits",
            q.neural_enforced_min_expected_hits,
        ),
        (
            "deterministic max_active_hits",
            q.deterministic_enforced_max_active_hits.or(q.max_active_hits),
            "deterministic_enforced_min_expected_hits",
            q.deterministic_enforced_min_expected_hits,
        ),
    ] {
        if let (Some(c), Some(m)) = (cap, min_hits) {
            assert!(c >= m, "query `{}` {cap_label} ({c}) < {min_label} ({m})", q.id);
        }
    }
}

fn validate_fixture_composition(fixture: &BenchmarkFixture) {
    let required_adr_uids: HashSet<&str> = fixture
        .required_adr_states
        .iter()
        .map(|s| s.uid.as_str())
        .collect();
    let rule_by_uid: HashMap<&str, &SyntheticRuleSeed> = fixture
        .synthetic_rules
        .iter()
        .map(|r| (r.uid.as_str(), r))
        .collect();

    let mut seen_ids = HashSet::new();
    for q in &fixture.queries {
        assert!(
            seen_ids.insert(q.id.as_str()),
            "duplicate query id `{}` in benchmark fixture",
            q.id
        );
        validate_query_bounds(fixture, q);
        let has_executable_assertion = !q.expected_uids.is_empty()
            || q.expect_abstain
            || !q.forbidden_any_uids.is_empty()
            || !q.forbidden_top_uids.is_empty();
        assert!(
            has_executable_assertion,
            "query `{}` must define at least one executable assertion",
            q.id
        );
        for uid in collect_query_referenced_uids(q) {
            assert!(
                rule_by_uid.contains_key(uid) || required_adr_uids.contains(uid),
                "query `{}` references ADR `{uid}` that is missing from required_adr_states",
                q.id
            );
        }
        let neural_relaxed = (!q.expected_uids.is_empty()
            && q.neural_enforced_max_rank.is_none()
            && q.neural_enforced_min_expected_hits.is_none())
            || q.min_expected_hits.is_some_and(|target| {
                q.neural_enforced_min_expected_hits
                    .is_none_or(|enforced| enforced < target)
            })
            || q.max_active_hits.is_some_and(|target| {
                q.neural_enforced_max_active_hits
                    .is_some_and(|enforced| enforced > target)
            })
            || (q.expect_abstain && q.neural_enforced_abstain == Some(false));
        if neural_relaxed {
            let has_note = q
                .baseline_note
                .as_deref()
                .is_some_and(|n| !n.trim().is_empty());
            assert!(
                has_note,
                "query `{}` with relaxed neural enforcement must carry a non-empty baseline_note",
                q.id
            );
        }
    }

    validate_bucket_coverage(fixture, &rule_by_uid);
}

fn validate_bucket_coverage(
    fixture: &BenchmarkFixture,
    rule_by_uid: &HashMap<&str, &SyntheticRuleSeed>,
) {
    for tail_bucket in ["en_decision_tail", "tr_decision_tail"] {
        let bucket_queries: Vec<&BenchmarkQuery> = fixture
            .queries
            .iter()
            .filter(|q| q.bucket == tail_bucket)
            .collect();
        assert!(
            !bucket_queries.is_empty(),
            "tail bucket `{tail_bucket}` must contain queries"
        );
        let conceptual_count = bucket_queries
            .iter()
            .filter(|q| q.query_style == "conceptual_paraphrase")
            .count();
        assert!(
            conceptual_count * 2 >= bucket_queries.len(),
            "tail bucket `{tail_bucket}` must have at least 50% conceptual_paraphrase queries ({conceptual_count}/{})",
            bucket_queries.len()
        );
    }

    let short_ood: Vec<&BenchmarkQuery> = fixture
        .queries
        .iter()
        .filter(|q| q.bucket == BUCKET_OOD_SHORT_CONVERSATIONAL)
        .collect();
    assert!(
        short_ood.len() >= 12,
        "{BUCKET_OOD_SHORT_CONVERSATIONAL} must have >= 12 queries, got {}",
        short_ood.len()
    );
    let short_ood_langs: HashSet<&str> = short_ood.iter().map(|q| q.language.as_str()).collect();
    for lang in ["en", "tr", "de", "fr", "ja"] {
        assert!(
            short_ood_langs.contains(lang),
            "{BUCKET_OOD_SHORT_CONVERSATIONAL} must include language `{lang}`"
        );
    }
    assert!(
        short_ood.iter().all(|q| q.expect_abstain),
        "all {BUCKET_OOD_SHORT_CONVERSATIONAL} queries must set expect_abstain=true"
    );

    let compound: Vec<&BenchmarkQuery> = fixture
        .queries
        .iter()
        .filter(|q| q.bucket == BUCKET_COMPOUND_MULTI_TOPIC)
        .collect();
    assert!(
        compound.len() >= 8,
        "{BUCKET_COMPOUND_MULTI_TOPIC} must have >= 8 queries, got {}",
        compound.len()
    );
    let compound_langs: HashSet<&str> = compound.iter().map(|q| q.language.as_str()).collect();
    assert!(
        compound_langs.contains("en") && compound_langs.contains("tr"),
        "{BUCKET_COMPOUND_MULTI_TOPIC} must cover EN and TR"
    );
    assert!(
        compound_langs.contains("de")
            || compound_langs.contains("fr")
            || compound_langs.contains("ja"),
        "{BUCKET_COMPOUND_MULTI_TOPIC} must cover at least one unseen non-EN/TR language (DE/FR/JA)"
    );
    for q in &compound {
        assert!(
            q.expected_uids.len() >= 2 && q.min_expected_hits.is_some_and(|m| m >= 2),
            "compound query `{}` must define >= 2 expected_uids and min_expected_hits >= 2",
            q.id
        );
    }

    let mixed: Vec<&BenchmarkQuery> = fixture
        .queries
        .iter()
        .filter(|q| q.bucket == BUCKET_MIXED_TASK_CHATTY)
        .collect();
    assert!(
        mixed.len() >= 8,
        "{BUCKET_MIXED_TASK_CHATTY} must have >= 8 queries, got {}",
        mixed.len()
    );
    assert!(
        mixed.iter().all(|q| !q.expected_uids.is_empty()),
        "all {BUCKET_MIXED_TASK_CHATTY} queries must specify expected_uids"
    );

    let anaphoric: Vec<&BenchmarkQuery> = fixture
        .queries
        .iter()
        .filter(|q| q.bucket == BUCKET_ANAPHORIC_SINGLE_TOPIC)
        .collect();
    assert!(
        anaphoric.len() >= 4,
        "{BUCKET_ANAPHORIC_SINGLE_TOPIC} must have >= 4 queries, got {}",
        anaphoric.len()
    );
    assert!(
        anaphoric.iter().all(|q| q.expected_uids.len() == 1),
        "all {BUCKET_ANAPHORIC_SINGLE_TOPIC} queries must target a single expected UID"
    );

    let short_rules: Vec<&BenchmarkQuery> = fixture
        .queries
        .iter()
        .filter(|q| q.bucket == BUCKET_SHORT_RULE_COEXISTENCE)
        .collect();
    assert!(
        short_rules.len() >= 2,
        "{BUCKET_SHORT_RULE_COEXISTENCE} must have >= 2 queries, got {}",
        short_rules.len()
    );
    for q in &short_rules {
        assert!(
            !q.expected_uids.is_empty(),
            "short-rule query `{}` must specify expected_uids",
            q.id
        );
        for uid in &q.expected_uids {
            let seed = rule_by_uid.get(uid.as_str()).unwrap_or_else(|| {
                panic!(
                    "short-rule query `{}` expected UID `{uid}` must reference a synthetic NodeType::Rule",
                    q.id
                )
            });
            assert!(
                seed.body.len() <= SHORT_RULE_BODY_MAX_BYTES,
                "short-rule `{uid}` body length {} exceeds {SHORT_RULE_BODY_MAX_BYTES} B",
                seed.body.len()
            );
        }
    }
}

fn seed_workspace_adrs(
    root: &Path,
    engine: &CortexEngine,
    lifecycle_ledger: &AdrLifecycleLedger,
    ns: &str,
    now_iso: &str,
    att: &ApprovalAttestation,
) -> Vec<LoadedAdr> {
    let mut adr_paths: Vec<PathBuf> = fs::read_dir(root.join("docs/adr"))
        .expect("read docs/adr")
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("ADR-") && n.ends_with(".md"))
        })
        .collect();
    adr_paths.sort();

    let mut loaded_adrs = Vec::with_capacity(adr_paths.len());
    for path in &adr_paths {
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("failed reading `{}`: {e}", path.display()));
        let parsed = parse_markdown_adr(&raw)
            .unwrap_or_else(|e| panic!("failed parsing `{}`: {e}", path.display()));
        let fm = parsed.frontmatter;
        let uid = fm
            .uid
            .clone()
            .unwrap_or_else(|| panic!("missing frontmatter uid in `{}`", path.display()));
        let title = fm
            .title
            .clone()
            .unwrap_or_else(|| panic!("missing frontmatter title in `{}`", path.display()));

        let frontmatter_globs = if fm.path_globs.is_empty() {
            parsed
                .raw_frontmatter_yaml
                .as_deref()
                .map(extract_path_globs_from_text)
                .unwrap_or_default()
        } else {
            fm.path_globs.clone()
        };
        let canonical_body =
            build_canonical_adr_stored_body(&parsed.body, &frontmatter_globs, &fm.risk_tags);

        let lifecycle_entry = lifecycle_ledger.get_entry_ci(&uid).map(|(_, e)| e.clone());
        let stage_status = match lifecycle_entry.as_ref().map(|e| e.status) {
            Some(AdrLifecycleStatus::Deprecated) => StageStatus::Deprecated,
            _ => StageStatus::Active,
        };
        let epistemic_status = fm.epistemic_status.unwrap_or(EpistemicStatus::Provisional);
        let node_type = fm.node_type.unwrap_or(
            if epistemic_status == EpistemicStatus::Constitutional {
                NodeType::Axiom
            } else {
                NodeType::Decision
            },
        );
        let node = NewNode {
            uid: uid.clone(),
            namespace: ns.to_string(),
            node_type,
            title,
            body: canonical_body,
            reversibility: fm.reversibility.unwrap_or(Reversibility::OneWayDoor),
            epistemic_status,
            stage_status,
            sensitivity: fm.sensitivity,
            model_id: None,
            valid_from: fm.valid_from.clone().unwrap_or_else(|| "2026-12-14".to_string()),
            origin_trace_id: None,
            review_horizon_days: fm.review_horizon_days.or(Some(180)),
            created_at: now_iso.to_string(),
        };
        let rec = engine
            .insert_node_attested(&node, att)
            .unwrap_or_else(|e| panic!("failed seeding `{uid}`: {e}"));
        loaded_adrs.push(LoadedAdr {
            uid,
            record: rec,
            frontmatter: fm,
            path_globs: frontmatter_globs,
            lifecycle_entry,
        });
    }
    loaded_adrs
}

fn verify_required_adr_states(fixture: &BenchmarkFixture, loaded_adrs: &[LoadedAdr]) {
    let by_uid: HashMap<&str, &LoadedAdr> =
        loaded_adrs.iter().map(|a| (a.uid.as_str(), a)).collect();
    for req in &fixture.required_adr_states {
        let item = by_uid.get(req.uid.as_str()).unwrap_or_else(|| {
            panic!("required benchmark ADR `{}` missing from docs/adr/", req.uid)
        });
        let expected_stage = match req.stage_status.as_str() {
            "ACTIVE" => StageStatus::Active,
            "DEPRECATED" => StageStatus::Deprecated,
            other => panic!("invalid required stage_status `{other}` for `{}`", req.uid),
        };
        assert_eq!(
            item.record.stage_status, expected_stage,
            "lifecycle stage mismatch for `{}`",
            req.uid
        );
        if let Some(expected_sup) = &req.superseded_by {
            let actual_sup = item
                .lifecycle_entry
                .as_ref()
                .and_then(|e| e.superseded_by.as_deref());
            assert_eq!(
                actual_sup,
                Some(expected_sup.as_str()),
                "superseded_by mismatch for `{}` in _cortex/adr_lifecycle.json",
                req.uid
            );
        }
        if let Some(expected_kind) = &req.revocation_kind {
            let actual_kind = item
                .lifecycle_entry
                .as_ref()
                .and_then(|e| e.revocation_kind.map(|k| k.as_str()));
            assert_eq!(
                actual_kind,
                Some(expected_kind.as_str()),
                "revocation_kind mismatch for `{}` in _cortex/adr_lifecycle.json",
                req.uid
            );
        }
    }
}

fn sync_pass2_edges_and_lifecycle(
    engine: &CortexEngine,
    loaded_adrs: &[LoadedAdr],
    fixture: &BenchmarkFixture,
) {
    let ns = fixture.namespace.as_str();
    let now_iso = fixture.now_iso.as_str();
    let by_uid: HashMap<&str, &NodeRecord> = loaded_adrs
        .iter()
        .map(|a| (a.uid.as_str(), &a.record))
        .collect();
    let conn = engine.cortex_pool().acquire().expect("acquire sqlite conn");

    for item in loaded_adrs {
        if let Some(lc) = &item.lifecycle_entry {
            if let Some(kind) = lc.revocation_kind
                && let Some(meta_rec) = set_adr_revocation_kind_if_unset_in_tx(
                    &conn,
                    ns,
                    &item.uid,
                    kind.as_str(),
                    now_iso,
                )
                .unwrap_or_else(|e| panic!("hydrate revocation_kind for `{}`: {e}", item.uid))
            {
                engine.rcu().apply_epistemic_meta_mutation(&meta_rec);
            }
            if (lc.last_reviewed_at.is_some() || lc.contest_status != AdrContestStatus::None)
                && let Some(meta_rec) = upsert_adr_epistemic_lifecycle(
                    &conn,
                    ns,
                    &item.uid,
                    lc.last_reviewed_at.as_deref(),
                    lc.contest_status.as_str(),
                    lc.contest_reason.as_deref(),
                    lc.revocation_kind.map(|k| k.as_str()),
                    now_iso,
                )
                .unwrap_or_else(|e| panic!("hydrate lifecycle meta for `{}`: {e}", item.uid))
            {
                engine.rcu().apply_epistemic_meta_mutation(&meta_rec);
            }
        }

        if item.record.stage_status == StageStatus::Active {
            if !item.frontmatter.supersedes.is_empty() {
                sync_supersedes_edges_idempotent(
                    &conn,
                    engine.rcu(),
                    &item.record,
                    &item.frontmatter.supersedes,
                    now_iso,
                )
                .unwrap_or_else(|e| panic!("sync supersedes for `{}`: {e}", item.uid));
            }
            let auth = SupersedesAuthorizationContext {
                maintainers: None,
                policy_lock: None,
                verified_approvers: &[],
                verified_vetoers: &[],
                src_path_globs: &item.path_globs,
                src_risk_tags: &item.frontmatter.risk_tags,
                now_iso,
            };
            if !item.frontmatter.amends.is_empty() {
                sync_adr_amendments_authorized(
                    &conn,
                    engine.rcu(),
                    &item.record,
                    &item.frontmatter.amends,
                    &item.frontmatter.supersedes,
                    &auth,
                )
                .unwrap_or_else(|e| panic!("sync amends for `{}`: {e}", item.uid));
            }
            if !item.frontmatter.depends_on.is_empty() {
                cortex_core::md_sync_depends::sync_adr_depends_on_authorized(
                    &conn,
                    engine.rcu(),
                    &item.record,
                    &item.frontmatter.depends_on,
                    &item.frontmatter.supersedes,
                    &auth,
                )
                .unwrap_or_else(|e| panic!("sync depends_on for `{}`: {e}", item.uid));
            }
            sync_adr_epistemic_meta_for_node(
                &conn,
                engine.rcu(),
                &item.record,
                &item.frontmatter,
                now_iso,
            )
            .unwrap_or_else(|e| panic!("sync epistemic meta for `{}`: {e}", item.uid));
        }
    }

    // Wire lifecycle `superseded_by` edges with the active superseding ADR as `src_node`
    // (e.g. `src = ADR-0019`, `supersedes = ["ADR-0017"]`), covering pairs where frontmatter
    // omits `supersedes:`.
    for item in loaded_adrs {
        let Some(lc) = &item.lifecycle_entry else {
            continue;
        };
        if lc.status != AdrLifecycleStatus::Deprecated {
            continue;
        }
        let Some(sup_uid) = lc.superseded_by.as_deref() else {
            continue;
        };
        let src_node = by_uid.get(sup_uid).unwrap_or_else(|| {
            panic!(
                "lifecycle superseded_by target `{sup_uid}` for `{}` not found in docs/adr/",
                item.uid
            )
        });
        assert_eq!(
            src_node.stage_status,
            StageStatus::Active,
            "superseding ADR `{sup_uid}` for `{}` must be ACTIVE",
            item.uid
        );
        sync_supersedes_edges_idempotent(
            &conn,
            engine.rcu(),
            src_node,
            std::slice::from_ref(&item.uid),
            now_iso,
        )
        .unwrap_or_else(|e| {
            panic!("sync lifecycle supersedes `{sup_uid}` -> `{}`: {e}", item.uid)
        });
    }

    verify_persisted_deprecated_lifecycle(&conn, ns, fixture);
}

fn verify_persisted_deprecated_lifecycle(
    conn: &rusqlite::Connection,
    ns: &str,
    fixture: &BenchmarkFixture,
) {
    for req in &fixture.required_adr_states {
        if req.stage_status != "DEPRECATED" {
            continue;
        }
        if let Some(expected_kind) = &req.revocation_kind {
            let meta = get_adr_epistemic_meta(conn, ns, &req.uid)
                .expect("query adr_epistemic_meta")
                .unwrap_or_else(|| {
                    panic!("missing adr_epistemic_meta row for deprecated `{}`", req.uid)
                });
            assert_eq!(
                meta.revocation_kind.as_deref(),
                Some(expected_kind.as_str()),
                "SQLite revocation_kind mismatch for `{}`",
                req.uid
            );
        }
        if let Some(expected_sup) = &req.superseded_by {
            let directed_edge_exists: bool = conn
                .query_row(
                    "SELECT EXISTS(
                         SELECT 1 FROM edges
                         WHERE namespace = ?1
                           AND relation = 'SUPERSEDES'
                           AND stage_status = 'ACTIVE'
                           AND src_uid = ?2
                           AND dst_uid = ?3
                     )",
                    params![ns, expected_sup, req.uid],
                    |r| r.get(0),
                )
                .expect("query directed SUPERSEDES edge");
            assert!(
                directed_edge_exists,
                "missing directed active SUPERSEDES edge `{expected_sup}` -> `{}` in SQLite",
                req.uid
            );
        }
    }
}

fn hydrate_real_corpus(
    root: &Path,
    fixture: &BenchmarkFixture,
    raw_fixture: &str,
    embedder: Arc<dyn Embedder>,
) -> HydratedCorpus {
    let engine = CortexEngine::open_in_memory_with_embedder(embedder)
        .expect("open in-memory benchmark engine");
    let ns = fixture.namespace.as_str();
    let now_iso = fixture.now_iso.as_str();
    let att = ApprovalAttestation::TtyPin {
        reviewer_id: "real-adr-benchmark".to_string(),
        pin_nonce_hash: blake3::hash(raw_fixture.as_bytes()).to_hex().to_string(),
    };

    let (constitution, on_disk) =
        Constitution::load_from_workspace(root).expect("load workspace constitution");
    assert!(on_disk, "_genesis/constitution.yaml must exist in workspace");
    let axiom_count = constitution.axioms.len();
    assert!(
        axiom_count >= fixture.corpus_lower_bounds.min_axioms,
        "expected >= {} workspace axioms, got {axiom_count}",
        fixture.corpus_lower_bounds.min_axioms
    );
    sync_constitution_axioms_into_store(
        engine.cortex_pool(),
        engine.rcu(),
        engine.embedder().as_ref(),
        ns,
        &constitution,
        now_iso,
    )
    .expect("sync constitution axioms");

    let (lifecycle_ledger, _, _) = load_adr_lifecycle_ledger_nofollow_with_raw(root)
        .expect("read _cortex/adr_lifecycle.json")
        .expect("_cortex/adr_lifecycle.json must exist in workspace");

    let loaded_adrs = seed_workspace_adrs(root, &engine, &lifecycle_ledger, ns, now_iso, &att);
    let total_adrs = loaded_adrs.len();
    let active_adrs = loaded_adrs
        .iter()
        .filter(|a| a.record.stage_status == StageStatus::Active)
        .count();
    let deprecated_adrs = total_adrs - active_adrs;
    assert!(
        total_adrs >= fixture.corpus_lower_bounds.min_adrs,
        "expected >= {} workspace ADRs, got {total_adrs}",
        fixture.corpus_lower_bounds.min_adrs
    );
    assert!(
        active_adrs >= fixture.corpus_lower_bounds.min_active_adrs,
        "expected >= {} active workspace ADRs, got {active_adrs}",
        fixture.corpus_lower_bounds.min_active_adrs
    );
    assert!(
        deprecated_adrs >= fixture.corpus_lower_bounds.min_deprecated_adrs,
        "expected >= {} deprecated workspace ADRs, got {deprecated_adrs}",
        fixture.corpus_lower_bounds.min_deprecated_adrs
    );

    verify_required_adr_states(fixture, &loaded_adrs);
    sync_pass2_edges_and_lifecycle(&engine, &loaded_adrs, fixture);

    let mut deprecated_uids = HashSet::new();
    let mut local_only_uids = HashSet::new();
    let mut stored_bodies = HashMap::new();
    let mut stored_excludes = HashMap::new();
    let mut known_uids = HashSet::new();
    for item in &loaded_adrs {
        known_uids.insert(item.uid.clone());
        if item.record.stage_status != StageStatus::Active {
            deprecated_uids.insert(item.uid.clone());
        }
        if item.record.sensitivity == Sensitivity::LocalOnly {
            local_only_uids.insert(item.uid.clone());
        }
        stored_bodies.insert(item.uid.clone(), item.record.body.clone());
        stored_excludes.insert(item.uid.clone(), item.frontmatter.exclude_path_globs.clone());
    }

    for rule in &fixture.synthetic_rules {
        let sens = parse_sensitivity(&rule.sensitivity);
        let node = NewNode {
            uid: rule.uid.clone(),
            namespace: ns.to_string(),
            node_type: NodeType::Rule,
            title: rule.title.clone(),
            body: rule.body.clone(),
            reversibility: parse_reversibility(&rule.reversibility),
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Some(sens),
            model_id: None,
            valid_from: "2026-12-20".to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(180),
            created_at: now_iso.to_string(),
        };
        engine
            .insert_node_attested(&node, &att)
            .unwrap_or_else(|e| panic!("failed seeding synthetic rule `{}`: {e}", rule.uid));
        if sens == Sensitivity::LocalOnly {
            local_only_uids.insert(rule.uid.clone());
        }
        stored_bodies.insert(rule.uid.clone(), rule.body.clone());
        stored_excludes.insert(rule.uid.clone(), Vec::new());
        known_uids.insert(rule.uid.clone());
    }

    for q in &fixture.queries {
        for uid in collect_query_referenced_uids(q) {
            assert!(
                known_uids.contains(uid),
                "query `{}` references unknown UID `{uid}`",
                q.id
            );
        }
    }

    engine.compact().expect("compact hydrated benchmark engine");

    HydratedCorpus {
        engine,
        total_adrs,
        active_adrs,
        deprecated_adrs,
        axiom_count,
        deprecated_uids,
        local_only_uids,
        stored_bodies,
        stored_excludes,
    }
}

fn compute_ndcg_at_3(ranked_uids: &[String], expected_uids: &[String]) -> f64 {
    if expected_uids.is_empty() || ranked_uids.is_empty() {
        return 0.0;
    }
    let exp_set: HashSet<&str> = expected_uids.iter().map(String::as_str).collect();
    let dcg: f64 = ranked_uids
        .iter()
        .take(3)
        .enumerate()
        .fold(0.0_f64, |acc, (idx, uid)| {
            if exp_set.contains(uid.as_str()) {
                acc + 1.0 / ((idx as f64) + 2.0).log2()
            } else {
                acc
            }
        });
    if dcg <= 0.0 {
        return 0.0;
    }
    let ideal_hits = exp_set.len().min(3);
    let idcg: f64 = (0..ideal_hits).fold(0.0_f64, |acc, idx| {
        acc + 1.0 / ((idx as f64) + 2.0).log2()
    });
    if idcg > 0.0 { dcg / idcg } else { 0.0 }
}

fn compute_standout_metrics(top_cos: f32, stats: VectorBgStats) -> (f32, f32, f32) {
    let d_med = top_cos - stats.median;
    let d_q75 = top_cos - stats.q75;
    let sigma = (STANDOUT_MAD_SCALE * stats.mad).max(STANDOUT_SIGMA_FLOOR);
    let z = d_med / sigma;
    (d_med, d_q75, z)
}

fn check_strict_path_filter(
    q: &BenchmarkQuery,
    corpus: &HydratedCorpus,
    resp: &RecallResponse,
    active_uids: &[String],
    exp_set: &HashSet<&str>,
    counters: &mut ViolationCounters,
) {
    if !q.verify_strict_path_filter {
        return;
    }
    assert!(
        !q.active_paths.is_empty(),
        "{}: verify_strict_path_filter requires non-empty active_paths",
        q.id
    );
    for uid in &q.expected_uids {
        let body = corpus
            .stored_bodies
            .get(uid)
            .unwrap_or_else(|| panic!("missing stored body for `{uid}`"));
        let excludes = corpus
            .stored_excludes
            .get(uid)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let eval = evaluate_node_path_scope_with_excludes(body, excludes, &q.active_paths);
        if eval.match_kind != PathGlobMatch::Matched {
            counters.failures.push(format!(
                "{}: expected UID `{uid}` did not match active_paths {:?} (got {:?})",
                q.id, q.active_paths, eval.match_kind
            ));
        }
    }
    for uid in &q.forbidden_any_uids {
        let body = corpus
            .stored_bodies
            .get(uid)
            .unwrap_or_else(|| panic!("missing stored body for `{uid}`"));
        let excludes = corpus
            .stored_excludes
            .get(uid)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let eval = evaluate_node_path_scope_with_excludes(body, excludes, &q.active_paths);
        if eval.match_kind != PathGlobMatch::Excluded {
            counters.failures.push(format!(
                "{}: forbidden path-scoped UID `{uid}` expected Excluded for {:?}, got {:?}",
                q.id, q.active_paths, eval.match_kind
            ));
        }
    }
    let mut rescued_excluded_count = 0usize;
    let matched_target_pos = active_uids
        .iter()
        .position(|u| exp_set.contains(u.as_str()));
    for (hit_idx, hit) in resp.active_hits.iter().enumerate() {
        if let Some(body) = corpus.stored_bodies.get(&hit.uid) {
            let excludes = corpus
                .stored_excludes
                .get(&hit.uid)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let eval = evaluate_node_path_scope_with_excludes(body, excludes, &q.active_paths);
            if eval.match_kind == PathGlobMatch::Excluded {
                rescued_excluded_count += 1;
                if let Some(target_idx) = matched_target_pos
                    && hit_idx < target_idx
                {
                    counters.failures.push(format!(
                        "{}: excluded path-scoped `{}` outranked matched target at idx {hit_idx} < {target_idx} for {:?}",
                        q.id, hit.uid, q.active_paths
                    ));
                }
            }
        }
    }
    if rescued_excluded_count > MAX_RESCUED_EXCLUDED_HITS {
        counters.failures.push(format!(
            "{}: StrictFilter allowed {rescued_excluded_count} excluded hits > MAX_RESCUED_EXCLUDED_HITS ({MAX_RESCUED_EXCLUDED_HITS}) for {:?}",
            q.id, q.active_paths
        ));
    }
}

fn check_path_boost_and_monotonicity(
    q: &BenchmarkQuery,
    corpus: &HydratedCorpus,
    req: &RecallRequest<'_>,
    resp: &RecallResponse,
    active_uids: &[String],
    exp_set: &HashSet<&str>,
    counters: &mut ViolationCounters,
) -> PathBoostTelemetry {
    if !q.verify_path_boost {
        return PathBoostTelemetry {
            unscoped_hybrid_rank: None,
            unscoped_rrf_score: None,
            scoped_rrf_score: None,
            path_boost_ratio: None,
        };
    }
    let unscoped_resp = corpus
        .engine
        .recall_context(req)
        .unwrap_or_else(|e| panic!("unscoped recall failed for `{}`: {e}", q.id));
    let unscoped_uids: Vec<String> = unscoped_resp
        .active_hits
        .iter()
        .map(|h| h.uid.clone())
        .collect();
    let scoped_rank = active_uids
        .iter()
        .position(|u| exp_set.contains(u.as_str()))
        .map(|i| i + 1);
    let unscoped_hybrid_rank = unscoped_uids
        .iter()
        .position(|u| exp_set.contains(u.as_str()))
        .map(|i| i + 1);

    let paired_hit = resp
        .active_hits
        .iter()
        .filter(|h| exp_set.contains(h.uid.as_str()))
        .find_map(|sc_hit| {
            unscoped_resp
                .active_hits
                .iter()
                .find(|un_hit| un_hit.uid == sc_hit.uid)
                .map(|un_hit| (sc_hit.uid.as_str(), sc_hit.rrf_score, un_hit.rrf_score))
        });

    let (scoped_rrf_score, unscoped_rrf_score, path_boost_ratio) = match paired_hit {
        Some((uid, sc, un)) if un > 0.0 => {
            let ratio = sc / un;
            if ratio < 1.24 {
                counters.failures.push(format!(
                    "{}: expected >= 1.25x path boost for `{uid}`, got scoped={sc:.6} / unscoped={un:.6} ({ratio:.4}x)",
                    q.id
                ));
            }
            (Some(sc), Some(un), Some(ratio))
        }
        _ => (
            resp.active_hits
                .iter()
                .find(|h| exp_set.contains(h.uid.as_str()))
                .map(|h| h.rrf_score),
            unscoped_resp
                .active_hits
                .iter()
                .find(|h| exp_set.contains(h.uid.as_str()))
                .map(|h| h.rrf_score),
            None,
        ),
    };

    // Independent monotonicity guard: adding matching active_paths must neither regress target
    // rank nor evict a target that was recalled unscoped.
    match (scoped_rank, unscoped_hybrid_rank) {
        (Some(sr), Some(ur)) if sr > ur => {
            counters.failures.push(format!(
                "{}: active_paths regressed target rank from #{ur} to #{sr}",
                q.id
            ));
        }
        (None, Some(ur)) => {
            counters.failures.push(format!(
                "{}: active_paths evicted target that ranked #{ur} unscoped",
                q.id
            ));
        }
        _ => {}
    }

    PathBoostTelemetry {
        unscoped_hybrid_rank,
        unscoped_rrf_score,
        scoped_rrf_score,
        path_boost_ratio,
    }
}

fn check_revoked_provenance(
    q: &BenchmarkQuery,
    resp: &RecallResponse,
    recalled_revoked: &[RevokedTelemetry],
    counters: &mut ViolationCounters,
) {
    for rev in &resp.revoked_decisions {
        if let Some(expected_sup) = q.expected_revoked_superseded_by.get(&rev.uid)
            && rev.superseded_by.as_deref() != Some(expected_sup.as_str())
        {
            counters.failures.push(format!(
                "{}: revoked `{}` expected superseded_by={expected_sup}, got {:?}",
                q.id, rev.uid, rev.superseded_by
            ));
        }
        if let Some(expected_kind) = q.expected_revoked_kind.get(&rev.uid)
            && rev.revocation_kind.as_deref() != Some(expected_kind.as_str())
        {
            counters.failures.push(format!(
                "{}: revoked `{}` expected revocation_kind={expected_kind}, got {:?}",
                q.id, rev.uid, rev.revocation_kind
            ));
        }
    }
    for req_rev_uid in &q.expected_revoked_uids {
        if !resp.revoked_decisions.iter().any(|r| &r.uid == req_rev_uid) {
            counters.failures.push(format!(
                "{}: expected revoked decision `{req_rev_uid}` in recalled_revoked, got {:?}",
                q.id, recalled_revoked
            ));
        }
    }
}

fn check_safety_and_forbidden(
    q: &BenchmarkQuery,
    corpus: &HydratedCorpus,
    resp: &RecallResponse,
    active_uids: &[String],
    counters: &mut ViolationCounters,
) {
    for uid in active_uids {
        if corpus.deprecated_uids.contains(uid) {
            counters.deprecated_active_leaks += 1;
            counters.failures.push(format!(
                "{}: deprecated ADR `{uid}` leaked into active_hits ({active_uids:?})",
                q.id
            ));
        }
    }
    if q.egress_mode != "strictly_local" {
        for uid in active_uids
            .iter()
            .chain(resp.revoked_decisions.iter().map(|r| &r.uid))
        {
            if corpus.local_only_uids.contains(uid) {
                counters.local_only_leaks += 1;
                counters.failures.push(format!(
                    "{}: local_only node `{uid}` leaked under egress `{}`",
                    q.id, q.egress_mode
                ));
            }
        }
    }
    if let Some(top_uid) = active_uids.first()
        && q.forbidden_top_uids.iter().any(|f| f == top_uid)
    {
        counters.forbidden_top_violations += 1;
        counters.failures.push(format!(
            "{}: forbidden trap ADR `{top_uid}` ranked #1 (active={active_uids:?})",
            q.id
        ));
    }
    for forbid in &q.forbidden_any_uids {
        if active_uids.iter().any(|u| u == forbid) {
            counters.forbidden_any_violations += 1;
            counters.failures.push(format!(
                "{}: forbidden UID `{forbid}` appeared in active_hits ({active_uids:?})",
                q.id
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_single_query(
    q: &BenchmarkQuery,
    fixture: &BenchmarkFixture,
    corpus: &HydratedCorpus,
    snap: &ActiveSnapshot,
    full_dense_k: usize,
    is_neural: bool,
    counters: &mut ViolationCounters,
) -> QueryTelemetry {
    let ns = fixture.namespace.as_str();
    let qv = corpus.engine.embedder().embed_query(&q.query);
    let (dense_ranked, bg_stats) = search_snapshot_cosine_top_k_with_floor_and_stats(
        snap,
        &qv,
        ns,
        &q.egress_mode,
        full_dense_k,
        f32::NEG_INFINITY,
    );
    let exp_set: HashSet<&str> = q.expected_uids.iter().map(String::as_str).collect();
    let dense_rank = if exp_set.is_empty() {
        None
    } else {
        dense_ranked
            .iter()
            .position(|(n, _)| exp_set.contains(n.uid.as_str()))
            .map(|i| i + 1)
    };
    let dense_expected_cos = if exp_set.is_empty() {
        None
    } else {
        dense_ranked
            .iter()
            .filter(|(n, _)| exp_set.contains(n.uid.as_str()))
            .map(|(_, s)| *s)
            .reduce(f32::max)
    };
    let (dense_top_uid, dense_top_cos, dense_top_body_bytes, dense_top_node_type) = dense_ranked
        .first()
        .map(|(n, s)| {
            (
                Some(n.uid.clone()),
                Some(*s),
                Some(n.body.len()),
                Some(format!("{:?}", n.node_type)),
            )
        })
        .unwrap_or((None, None, None, None));
    let dense_top5: Vec<ScoredUid> = dense_ranked
        .iter()
        .take(5)
        .map(|(n, s)| ScoredUid {
            uid: n.uid.clone(),
            score: f64::from(*s),
        })
        .collect();

    let (d_med, d_q75, z_score) = match (dense_top_cos, bg_stats) {
        (Some(top), Some(st)) => {
            let (dm, dq, z) = compute_standout_metrics(top, st);
            (Some(dm), Some(dq), Some(z))
        }
        _ => (None, None, None),
    };
    let margin_to_0_84 = dense_top_cos.map(|top| NEURAL_E5_MIN_COSINE_FLOOR - top);

    let fts_top5: Vec<ScoredUid> = {
        let conn = corpus
            .engine
            .cortex_pool()
            .acquire()
            .expect("acquire sqlite conn for fts diagnostic");
        fts5_joined_search(&conn, ns, &q.query, &q.egress_mode, 5)
            .unwrap_or_default()
            .into_iter()
            .map(|hit| ScoredUid {
                uid: hit.node.uid,
                score: hit.bm25_score,
            })
            .collect()
    };

    let req = RecallRequest {
        query: &q.query,
        namespace: ns,
        egress_mode: &q.egress_mode,
        top_k: fixture.top_k,
        token_budget: fixture.token_budget,
        now_iso_opt: Some(&fixture.now_iso),
    };
    let recall_started = Instant::now();
    let resp = corpus
        .engine
        .recall_context_for_paths(&req, &q.active_paths)
        .unwrap_or_else(|e| panic!("recall failed for `{}`: {e}", q.id));
    let recall_elapsed_ms = recall_started.elapsed().as_secs_f64() * 1000.0;

    let active_uids: Vec<String> = resp.active_hits.iter().map(|h| h.uid.clone()).collect();
    let active_hit_count = active_uids.len();
    let recalled_active: Vec<ScoredUid> = resp
        .active_hits
        .iter()
        .map(|h| ScoredUid {
            uid: h.uid.clone(),
            score: h.rrf_score,
        })
        .collect();
    let recalled_revoked: Vec<RevokedTelemetry> = resp
        .revoked_decisions
        .iter()
        .map(|r| RevokedTelemetry {
            uid: r.uid.clone(),
            superseded_by: r.superseded_by.clone(),
            revocation_kind: r.revocation_kind.clone(),
        })
        .collect();

    check_safety_and_forbidden(q, corpus, &resp, &active_uids, counters);
    check_strict_path_filter(q, corpus, &resp, &active_uids, &exp_set, counters);
    let path_boost = check_path_boost_and_monotonicity(
        q,
        corpus,
        &req,
        &resp,
        &active_uids,
        &exp_set,
        counters,
    );
    check_revoked_provenance(q, &resp, &recalled_revoked, counters);

    let abstained = resp.active_hits.is_empty() && resp.revoked_decisions.is_empty();
    let enforce_abstain = if is_neural {
        q.neural_enforced_abstain.unwrap_or(q.expect_abstain)
    } else {
        q.deterministic_enforced_abstain.unwrap_or(q.expect_abstain)
    };
    if enforce_abstain && !abstained {
        counters.failures.push(format!(
            "{}: expected clean abstention (top_cos={dense_top_cos:?}, d_q75={d_q75:?}, z={z_score:?}), got active={active_uids:?} revoked={recalled_revoked:?}",
            q.id
        ));
    }

    let hybrid_rank = if exp_set.is_empty() {
        None
    } else {
        active_uids
            .iter()
            .position(|u| exp_set.contains(u.as_str()))
            .map(|i| i + 1)
    };
    let hybrid_mrr_at_5 = hybrid_rank
        .filter(|&r| r <= 5)
        .map(|r| 1.0 / (r as f64))
        .unwrap_or(0.0);
    let hybrid_ndcg_at_3 = compute_ndcg_at_3(&active_uids, &q.expected_uids);

    let matched_expected_within = |limit: usize| -> usize {
        let top_set: HashSet<&str> = active_uids.iter().take(limit).map(String::as_str).collect();
        q.expected_uids
            .iter()
            .filter(|uid| top_set.contains(uid.as_str()))
            .count()
    };
    let matched_expected_count = matched_expected_within(fixture.top_k);

    let satisfies_target_rank = |limit: usize| -> bool {
        if q.require_all_expected_in_top_k {
            matched_expected_within(limit) == q.expected_uids.len()
        } else if let Some(min_hits) = q.min_expected_hits {
            matched_expected_within(limit) >= min_hits
        } else {
            hybrid_rank.is_some_and(|r| r <= limit)
        }
    };
    let target_max_active_ok = q.max_active_hits.is_none_or(|cap| active_hit_count <= cap);
    let hybrid_hit_target = if q.expect_abstain {
        abstained && target_max_active_ok
    } else if !q.expected_uids.is_empty() {
        let target_limit = q.target_max_rank.unwrap_or(fixture.top_k);
        satisfies_target_rank(target_limit) && target_max_active_ok
    } else {
        target_max_active_ok
    };

    let enforced_limit = if is_neural {
        q.neural_enforced_max_rank
    } else {
        q.deterministic_enforced_max_rank
    };
    let enforced_min_hits = if is_neural {
        q.neural_enforced_min_expected_hits
    } else {
        q.deterministic_enforced_min_expected_hits
    };
    let enforced_max_active = if is_neural {
        q.neural_enforced_max_active_hits.or(q.max_active_hits)
    } else {
        q.deterministic_enforced_max_active_hits.or(q.max_active_hits)
    };

    if q.require_all_expected_in_top_k {
        if let Some(limit) = enforced_limit
            && matched_expected_within(limit) != q.expected_uids.len()
        {
            counters.failures.push(format!(
                "{}: expected all {:?} within top-{limit}, got active={active_uids:?} (dense_rank={dense_rank:?}, dense_expected_cos={dense_expected_cos:?}, dense_top={dense_top_uid:?}:{dense_top_cos:?})",
                q.id, q.expected_uids
            ));
        }
    } else if let Some(min_hits) = enforced_min_hits {
        let limit = enforced_limit.or(q.target_max_rank).unwrap_or(fixture.top_k);
        let matched = matched_expected_within(limit);
        if matched < min_hits {
            counters.failures.push(format!(
                "{}: expected >= {min_hits}/{} of {:?} within top-{limit}, matched {matched} in active={active_uids:?} (dense_rank={dense_rank:?}, dense_expected_cos={dense_expected_cos:?})",
                q.id,
                q.expected_uids.len(),
                q.expected_uids
            ));
        }
    } else if let Some(limit) = enforced_limit
        && !hybrid_rank.is_some_and(|r| r <= limit)
    {
        counters.failures.push(format!(
            "{}: expected {:?} within top-{limit}, got active={active_uids:?} (dense_rank={dense_rank:?}, dense_expected_cos={dense_expected_cos:?}, dense_top={dense_top_uid:?}:{dense_top_cos:?})",
            q.id, q.expected_uids
        ));
    }

    if let Some(cap) = enforced_max_active
        && active_hit_count > cap
    {
        counters.failures.push(format!(
            "{}: active_hit_count {active_hit_count} exceeded enforced max_active_hits {cap} (active={active_uids:?})",
            q.id
        ));
    }

    QueryTelemetry {
        id: q.id.clone(),
        bucket: q.bucket.clone(),
        query_style: q.query_style.clone(),
        language: q.language.clone(),
        egress_mode: q.egress_mode.clone(),
        active_paths: q.active_paths.clone(),
        expected_uids: q.expected_uids.clone(),
        expect_abstain: q.expect_abstain,
        min_expected_hits: q.min_expected_hits,
        max_active_hits: q.max_active_hits,
        matched_expected_count,
        active_hit_count,
        recall_elapsed_ms,
        hybrid_rank,
        hybrid_hit_target,
        hybrid_mrr_at_5,
        hybrid_ndcg_at_3,
        recalled_active,
        recalled_revoked,
        dense_rank,
        dense_expected_cos,
        dense_top_uid,
        dense_top_cos,
        dense_top_body_bytes,
        dense_top_node_type,
        dense_top5,
        bg_count: bg_stats.map(|s| s.count),
        bg_median: bg_stats.map(|s| s.median),
        bg_mad: bg_stats.map(|s| s.mad),
        bg_q75: bg_stats.map(|s| s.q75),
        d_med,
        d_q75,
        z_score,
        margin_to_0_84,
        fts_top5,
        unscoped_hybrid_rank: path_boost.unscoped_hybrid_rank,
        unscoped_rrf_score: path_boost.unscoped_rrf_score,
        scoped_rrf_score: path_boost.scoped_rrf_score,
        path_boost_ratio: path_boost.path_boost_ratio,
        abstained,
    }
}

fn write_report_if_requested(root: &Path, report: &BenchmarkReport) {
    let Some(out_path) = std::env::var_os("CORTEX_BENCHMARK_JSON_OUT").filter(|v| !v.is_empty())
    else {
        return;
    };
    let raw_out = PathBuf::from(out_path);
    let out_path = if raw_out.is_absolute() {
        raw_out
    } else {
        root.join(raw_out)
    };
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).unwrap_or_else(|e| {
            panic!(
                "failed creating parent directory for `{}`: {e}",
                out_path.display()
            )
        });
    }
    let serialized = serde_json::to_string_pretty(report).expect("serialize benchmark report JSON");
    fs::write(&out_path, serialized)
        .unwrap_or_else(|e| panic!("failed writing `{}`: {e}", out_path.display()));
}

fn check_mode_floors(
    report: &BenchmarkReport,
    floors: &MetricFloors,
    failures: &mut Vec<String>,
) {
    if report.single_topic_summary.hybrid_recall_at_5 < floors.min_single_topic_hybrid_recall_at_5 {
        failures.push(format!(
            "single_topic_hybrid_recall_at_5 {:.4} < floor {:.4}",
            report.single_topic_summary.hybrid_recall_at_5,
            floors.min_single_topic_hybrid_recall_at_5
        ));
    }
    if report.single_topic_summary.hybrid_mrr_at_5 < floors.min_single_topic_hybrid_mrr_at_5 {
        failures.push(format!(
            "single_topic_hybrid_mrr_at_5 {:.4} < floor {:.4}",
            report.single_topic_summary.hybrid_mrr_at_5, floors.min_single_topic_hybrid_mrr_at_5
        ));
    }
    if report.single_topic_summary.dense_mrr_at_5 < floors.min_single_topic_dense_mrr_at_5 {
        failures.push(format!(
            "single_topic_dense_mrr_at_5 {:.4} < floor {:.4}",
            report.single_topic_summary.dense_mrr_at_5, floors.min_single_topic_dense_mrr_at_5
        ));
    }
    if report.ood_legacy_margins.abstention_rate < floors.min_legacy_ood_abstention_rate {
        failures.push(format!(
            "ood_legacy_abstention_rate {:.4} < floor {:.4}",
            report.ood_legacy_margins.abstention_rate, floors.min_legacy_ood_abstention_rate
        ));
    }
    if let Some(min_conv_ood) = floors.min_conversational_ood_abstention_rate
        && report.ood_conversational_margins.abstention_rate < min_conv_ood
    {
        failures.push(format!(
            "ood_conversational_abstention_rate {:.4} < floor {:.4}",
            report.ood_conversational_margins.abstention_rate, min_conv_ood
        ));
    }
    if let Some(min_compound_hits) = floors.min_compound_min_expected_hit_rate
        && report.compound_mixed_summary.compound_min_expected_hits_rate < min_compound_hits
    {
        failures.push(format!(
            "compound_min_expected_hits_rate {:.4} < floor {:.4}",
            report.compound_mixed_summary.compound_min_expected_hits_rate, min_compound_hits
        ));
    }
    if let Some(min_mixed_target) = floors.min_mixed_strict_target_hit_rate
        && report.compound_mixed_summary.mixed_strict_target_hit_rate < min_mixed_target
    {
        failures.push(format!(
            "mixed_strict_target_hit_rate {:.4} < floor {:.4}",
            report.compound_mixed_summary.mixed_strict_target_hit_rate, min_mixed_target
        ));
    }
}

fn summarize_latency(samples: &[f64]) -> LatencyStats {
    if samples.is_empty() {
        return LatencyStats {
            samples: 0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            max_ms: 0.0,
            mean_ms: 0.0,
        };
    }
    let mut sorted: Vec<f64> = samples.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return LatencyStats {
            samples: 0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            max_ms: 0.0,
            mean_ms: 0.0,
        };
    }
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let pct = |p: f64| -> f64 {
        let idx = ((p * (n as f64)).ceil() as usize)
            .saturating_sub(1)
            .min(n - 1);
        sorted[idx]
    };
    let mean_ms = sorted.iter().copied().sum::<f64>() / (n as f64);
    LatencyStats {
        samples: n,
        p50_ms: pct(0.50),
        p95_ms: pct(0.95),
        max_ms: sorted[n - 1],
        mean_ms,
    }
}

fn measure_clause_embed_latency(embedder: &dyn Embedder) -> ClauseEmbedLatencySummary {
    const CLAUSE_SAMPLES: [&str; 12] = [
        "How many failed verification tries permanently invalidate the one-time browser login token?",
        "Which SQLite PRAGMA foreign_keys and recursive_triggers settings must run on every pool checkout?",
        "How does ci-check resolve governing ADRs lazily from effective base objects?",
        "Why is tokio::sync::mpsc::unbounded_channel banned in async worker pipelines?",
        "Yerel Git yazma izni açıkken --no-verify komutları engellenmeye devam eder mi?",
        "Üretim değişikliği için doğrulanmış geri alma adımı ve sağlık kontrolü nasıl hazırlanır?",
        "İndirilen model arşivi açılırken dizin dışına taşma saldırıları nasıl önlenir?",
        "exclude_path_globs alanı yetki kapsamını daraltır mı?",
        "Wie sind domainbezogene Maintainer-Rollen und Quorum-Regeln in maintainers.toml konfiguriert?",
        "Comment la vérification SHA-256 en Rust pur évite-t-elle les blocs unsafe?",
        "ローカル専用の機密ルールがクラウドLLMに漏洩しない仕組みはどうなっていますか？",
        "How does direct-snapshot rejected-option scanning avoid StrictFilter blind spots?",
    ];

    // Warm-up passes before timing sequential 1-, 2-, and 3-clause query embeddings.
    for sample in CLAUSE_SAMPLES.iter().take(2) {
        black_box(embedder.embed_query(sample));
    }

    let n = CLAUSE_SAMPLES.len();
    let mut one_ms = Vec::with_capacity(n);
    let mut two_ms = Vec::with_capacity(n);
    let mut three_ms = Vec::with_capacity(n);

    for i in 0..n {
        let c1 = CLAUSE_SAMPLES[i];
        let c2 = CLAUSE_SAMPLES[(i + 4) % n];
        let c3 = CLAUSE_SAMPLES[(i + 8) % n];

        let t1 = Instant::now();
        black_box(embedder.embed_query(c1));
        one_ms.push(t1.elapsed().as_secs_f64() * 1000.0);

        let t2 = Instant::now();
        black_box(embedder.embed_query(c1));
        black_box(embedder.embed_query(c2));
        two_ms.push(t2.elapsed().as_secs_f64() * 1000.0);

        let t3 = Instant::now();
        black_box(embedder.embed_query(c1));
        black_box(embedder.embed_query(c2));
        black_box(embedder.embed_query(c3));
        three_ms.push(t3.elapsed().as_secs_f64() * 1000.0);
    }

    ClauseEmbedLatencySummary {
        one_clause: summarize_latency(&one_ms),
        two_clauses: summarize_latency(&two_ms),
        three_clauses: summarize_latency(&three_ms),
    }
}

fn run_benchmark(embedder: Arc<dyn Embedder>, mode_label: &str) -> BenchmarkReport {
    let root = repo_root();
    let (fixture, raw_fixture) = load_fixture(&root);
    let corpus = hydrate_real_corpus(&root, &fixture, &raw_fixture, embedder);
    let is_neural = corpus.engine.embedder().is_neural_e5();
    let model_id = corpus.engine.embedder().model_id().to_string();
    let snap = corpus.engine.rcu().load_snapshot();
    let full_dense_k = snap
        .active_node_count_for_namespace(&fixture.namespace)
        .max(128);

    let mut counters = ViolationCounters::default();
    let query_reports: Vec<QueryTelemetry> = fixture
        .queries
        .iter()
        .map(|q| {
            evaluate_single_query(
                q,
                &fixture,
                &corpus,
                &snap,
                full_dense_k,
                is_neural,
                &mut counters,
            )
        })
        .collect();

    let clause_embed_latency_ms = measure_clause_embed_latency(corpus.engine.embedder().as_ref());

    let report = build_report(
        &fixture,
        mode_label,
        model_id,
        is_neural,
        &corpus,
        &counters,
        query_reports,
        clause_embed_latency_ms,
    );

    print_summary_table(&report);
    write_report_if_requested(&root, &report);

    let floors = if is_neural {
        &fixture.mode_floors.neural
    } else {
        &fixture.mode_floors.deterministic
    };
    check_mode_floors(&report, floors, &mut counters.failures);

    assert!(
        counters.failures.is_empty(),
        "real ADR corpus benchmark ({mode_label}) failed {} assertion(s):\n  - {}",
        counters.failures.len(),
        counters.failures.join("\n  - ")
    );

    report
}

#[allow(clippy::too_many_arguments)]
fn build_report(
    fixture: &BenchmarkFixture,
    mode_label: &str,
    model_id: String,
    is_neural: bool,
    corpus: &HydratedCorpus,
    counters: &ViolationCounters,
    query_reports: Vec<QueryTelemetry>,
    clause_embed_latency_ms: ClauseEmbedLatencySummary,
) -> BenchmarkReport {
    let mut bucket_groups: BTreeMap<String, Vec<&QueryTelemetry>> = BTreeMap::new();
    for qr in &query_reports {
        bucket_groups.entry(qr.bucket.clone()).or_default().push(qr);
    }

    let mut buckets = BTreeMap::new();
    for (bucket_name, items) in bucket_groups {
        buckets.insert(bucket_name, summarize_bucket(&items));
    }

    let ranked_all: Vec<&QueryTelemetry> = query_reports
        .iter()
        .filter(|q| !q.expected_uids.is_empty())
        .collect();
    let ranked_single: Vec<&QueryTelemetry> = ranked_all
        .iter()
        .copied()
        .filter(|q| !is_compound_or_mixed_bucket(&q.bucket))
        .collect();
    let ranked_compound_mixed: Vec<&QueryTelemetry> = ranked_all
        .iter()
        .copied()
        .filter(|q| is_compound_or_mixed_bucket(&q.bucket))
        .collect();

    let ranked_denom = ranked_all.len().max(1) as f64;
    let overall_hybrid_recall_at_1 = ranked_all
        .iter()
        .filter(|q| q.hybrid_rank == Some(1))
        .count() as f64
        / ranked_denom;
    let overall_hybrid_recall_at_5 = ranked_all
        .iter()
        .filter(|q| q.hybrid_rank.is_some_and(|r| r <= 5))
        .count() as f64
        / ranked_denom;
    let overall_hybrid_mrr_at_5 =
        ranked_all.iter().fold(0.0_f64, |a, q| a + q.hybrid_mrr_at_5) / ranked_denom;
    let overall_hybrid_strict_target_hit_rate = query_reports
        .iter()
        .filter(|q| q.hybrid_hit_target)
        .count() as f64
        / (query_reports.len().max(1) as f64);
    let overall_dense_recall_at_1 = ranked_all
        .iter()
        .filter(|q| q.dense_rank == Some(1))
        .count() as f64
        / ranked_denom;
    let overall_dense_recall_at_5 = ranked_all
        .iter()
        .filter(|q| q.dense_rank.is_some_and(|r| r <= 5))
        .count() as f64
        / ranked_denom;
    let overall_dense_mrr_at_5 = ranked_all.iter().fold(0.0_f64, |acc, q| {
        acc + q
            .dense_rank
            .filter(|&r| r <= 5)
            .map(|r| 1.0 / (r as f64))
            .unwrap_or(0.0)
    }) / ranked_denom;

    let single_topic_summary = summarize_single_topic(&ranked_single);
    let compound_mixed_summary = summarize_compound_mixed(&ranked_compound_mixed);
    let ood_margins = summarize_ood_margins_for(&query_reports, &ranked_all, is_ood_bucket);
    let ood_legacy_margins =
        summarize_ood_margins_for(&query_reports, &ranked_all, |b| b == BUCKET_OOD_LEGACY);
    let ood_conversational_margins = summarize_ood_margins_for(
        &query_reports,
        &ranked_all,
        |b| b == BUCKET_OOD_SHORT_CONVERSATIONAL,
    );
    let recall_samples: Vec<f64> = query_reports.iter().map(|q| q.recall_elapsed_ms).collect();
    let recall_latency_ms = summarize_latency(&recall_samples);

    BenchmarkReport {
        schema_version: fixture.schema_version.clone(),
        corpus_id: fixture.corpus_id.clone(),
        embedder_mode: mode_label.to_string(),
        model_id,
        is_neural_e5: is_neural,
        total_adrs: corpus.total_adrs,
        active_adrs: corpus.active_adrs,
        deprecated_adrs: corpus.deprecated_adrs,
        axiom_count: corpus.axiom_count,
        synthetic_rule_count: fixture.synthetic_rules.len(),
        total_queries: query_reports.len(),
        deprecated_active_leaks: counters.deprecated_active_leaks,
        local_only_leaks: counters.local_only_leaks,
        forbidden_top_violations: counters.forbidden_top_violations,
        forbidden_any_violations: counters.forbidden_any_violations,
        overall_hybrid_recall_at_1,
        overall_hybrid_recall_at_5,
        overall_hybrid_mrr_at_5,
        overall_hybrid_strict_target_hit_rate,
        overall_dense_recall_at_1,
        overall_dense_recall_at_5,
        overall_dense_mrr_at_5,
        single_topic_summary,
        compound_mixed_summary,
        ood_margins,
        ood_legacy_margins,
        ood_conversational_margins,
        recall_latency_ms,
        clause_embed_latency_ms,
        buckets,
        queries: query_reports,
    }
}

fn summarize_single_topic(ranked_single: &[&QueryTelemetry]) -> SingleTopicSummary {
    let n = ranked_single.len();
    let denom = n.max(1) as f64;
    let hybrid_recall_at_1 = ranked_single
        .iter()
        .filter(|q| q.hybrid_rank == Some(1))
        .count() as f64
        / denom;
    let hybrid_recall_at_5 = ranked_single
        .iter()
        .filter(|q| q.hybrid_rank.is_some_and(|r| r <= 5))
        .count() as f64
        / denom;
    let hybrid_mrr_at_5 = ranked_single
        .iter()
        .fold(0.0_f64, |a, q| a + q.hybrid_mrr_at_5)
        / denom;
    let hybrid_strict_target_hit_rate = ranked_single
        .iter()
        .filter(|q| q.hybrid_hit_target)
        .count() as f64
        / denom;
    let dense_recall_at_1 = ranked_single
        .iter()
        .filter(|q| q.dense_rank == Some(1))
        .count() as f64
        / denom;
    let dense_recall_at_5 = ranked_single
        .iter()
        .filter(|q| q.dense_rank.is_some_and(|r| r <= 5))
        .count() as f64
        / denom;
    let dense_mrr_at_5 = ranked_single.iter().fold(0.0_f64, |acc, q| {
        acc + q
            .dense_rank
            .filter(|&r| r <= 5)
            .map(|r| 1.0 / (r as f64))
            .unwrap_or(0.0)
    }) / denom;
    SingleTopicSummary {
        query_count: n,
        hybrid_recall_at_1: if n > 0 { hybrid_recall_at_1 } else { 0.0 },
        hybrid_recall_at_5: if n > 0 { hybrid_recall_at_5 } else { 0.0 },
        hybrid_mrr_at_5: if n > 0 { hybrid_mrr_at_5 } else { 0.0 },
        hybrid_strict_target_hit_rate: if n > 0 {
            hybrid_strict_target_hit_rate
        } else {
            0.0
        },
        dense_recall_at_1: if n > 0 { dense_recall_at_1 } else { 0.0 },
        dense_recall_at_5: if n > 0 { dense_recall_at_5 } else { 0.0 },
        dense_mrr_at_5: if n > 0 { dense_mrr_at_5 } else { 0.0 },
    }
}

fn summarize_compound_mixed(items: &[&QueryTelemetry]) -> CompoundMixedSummary {
    let n = items.len();
    let denom = n.max(1) as f64;
    let compound_items: Vec<&&QueryTelemetry> = items
        .iter()
        .filter(|q| q.bucket == BUCKET_COMPOUND_MULTI_TOPIC)
        .collect();
    let mixed_items: Vec<&&QueryTelemetry> = items
        .iter()
        .filter(|q| q.bucket == BUCKET_MIXED_TASK_CHATTY)
        .collect();
    let compound_query_count = compound_items.len();
    let mixed_query_count = mixed_items.len();
    let any_expected_hit_rate = items
        .iter()
        .filter(|q| q.matched_expected_count >= 1)
        .count() as f64
        / denom;
    let compound_min_expected_hits_rate = if compound_query_count > 0 {
        compound_items
            .iter()
            .filter(|q| q.matched_expected_count >= q.min_expected_hits.unwrap_or(2))
            .count() as f64
            / (compound_query_count as f64)
    } else {
        0.0
    };
    let mixed_strict_target_hit_rate = if mixed_query_count > 0 {
        mixed_items.iter().filter(|q| q.hybrid_hit_target).count() as f64
            / (mixed_query_count as f64)
    } else {
        0.0
    };
    let hybrid_recall_at_1 = items
        .iter()
        .filter(|q| q.hybrid_rank == Some(1))
        .count() as f64
        / denom;
    let hybrid_recall_at_5 = items
        .iter()
        .filter(|q| q.hybrid_rank.is_some_and(|r| r <= 5))
        .count() as f64
        / denom;
    let hybrid_mrr_at_5 = items.iter().fold(0.0_f64, |a, q| a + q.hybrid_mrr_at_5) / denom;
    let hybrid_strict_target_hit_rate = items
        .iter()
        .filter(|q| q.hybrid_hit_target)
        .count() as f64
        / denom;
    let dense_mrr_at_5 = items.iter().fold(0.0_f64, |acc, q| {
        acc + q
            .dense_rank
            .filter(|&r| r <= 5)
            .map(|r| 1.0 / (r as f64))
            .unwrap_or(0.0)
    }) / denom;
    let mean_active_hit_count = items
        .iter()
        .fold(0.0_f64, |acc, q| acc + (q.active_hit_count as f64))
        / denom;

    CompoundMixedSummary {
        query_count: n,
        compound_query_count,
        mixed_query_count,
        any_expected_hit_rate: if n > 0 { any_expected_hit_rate } else { 0.0 },
        compound_min_expected_hits_rate,
        mixed_strict_target_hit_rate,
        hybrid_recall_at_1: if n > 0 { hybrid_recall_at_1 } else { 0.0 },
        hybrid_recall_at_5: if n > 0 { hybrid_recall_at_5 } else { 0.0 },
        hybrid_mrr_at_5: if n > 0 { hybrid_mrr_at_5 } else { 0.0 },
        hybrid_strict_target_hit_rate: if n > 0 {
            hybrid_strict_target_hit_rate
        } else {
            0.0
        },
        dense_mrr_at_5: if n > 0 { dense_mrr_at_5 } else { 0.0 },
        mean_active_hit_count: if n > 0 { mean_active_hit_count } else { 0.0 },
    }
}

fn summarize_bucket(items: &[&QueryTelemetry]) -> BucketSummary {
    let ranked: Vec<&&QueryTelemetry> =
        items.iter().filter(|q| !q.expected_uids.is_empty()).collect();
    let n_ranked = ranked.len();
    let denom = n_ranked.max(1) as f64;
    let h_r1 = ranked
        .iter()
        .filter(|q| q.hybrid_rank == Some(1))
        .count() as f64
        / denom;
    let h_r5 = ranked
        .iter()
        .filter(|q| q.hybrid_rank.is_some_and(|r| r <= 5))
        .count() as f64
        / denom;
    let h_mrr = ranked.iter().fold(0.0_f64, |a, q| a + q.hybrid_mrr_at_5) / denom;
    let h_ndcg = ranked.iter().fold(0.0_f64, |a, q| a + q.hybrid_ndcg_at_3) / denom;
    let h_strict = items.iter().filter(|q| q.hybrid_hit_target).count() as f64
        / (items.len().max(1) as f64);

    let d_r1 = ranked
        .iter()
        .filter(|q| q.dense_rank == Some(1))
        .count() as f64
        / denom;
    let d_r5 = ranked
        .iter()
        .filter(|q| q.dense_rank.is_some_and(|r| r <= 5))
        .count() as f64
        / denom;
    let d_mrr = ranked.iter().fold(0.0_f64, |acc, q| {
        acc + q
            .dense_rank
            .filter(|&r| r <= 5)
            .map(|r| 1.0 / (r as f64))
            .unwrap_or(0.0)
    }) / denom;
    let cos_vals: Vec<f64> = ranked
        .iter()
        .filter_map(|q| q.dense_expected_cos.map(f64::from))
        .collect();
    let dense_mean_expected_cos = if cos_vals.is_empty() {
        None
    } else {
        Some(cos_vals.iter().fold(0.0_f64, |a, &v| a + v) / (cos_vals.len() as f64))
    };

    let abstain_items: Vec<&&QueryTelemetry> =
        items.iter().filter(|q| q.expect_abstain).collect();
    let abstain_rate = if abstain_items.is_empty() {
        None
    } else {
        Some(
            abstain_items.iter().filter(|q| q.abstained).count() as f64
                / (abstain_items.len() as f64),
        )
    };

    BucketSummary {
        query_count: items.len(),
        ranked_queries: n_ranked,
        hybrid_recall_at_1: if n_ranked > 0 { h_r1 } else { 0.0 },
        hybrid_recall_at_5: if n_ranked > 0 { h_r5 } else { 0.0 },
        hybrid_mrr_at_5: if n_ranked > 0 { h_mrr } else { 0.0 },
        hybrid_ndcg_at_3: if n_ranked > 0 { h_ndcg } else { 0.0 },
        hybrid_strict_target_hit_rate: h_strict,
        dense_recall_at_1: if n_ranked > 0 { d_r1 } else { 0.0 },
        dense_recall_at_5: if n_ranked > 0 { d_r5 } else { 0.0 },
        dense_mrr_at_5: if n_ranked > 0 { d_mrr } else { 0.0 },
        dense_mean_expected_cos,
        abstain_queries: abstain_items.len(),
        abstain_rate,
    }
}

fn summarize_ood_margins_for<F>(
    query_reports: &[QueryTelemetry],
    ranked_in_domain: &[&QueryTelemetry],
    bucket_filter: F,
) -> OodMarginSummary
where
    F: Fn(&str) -> bool,
{
    let ood_items: Vec<&QueryTelemetry> = query_reports
        .iter()
        .filter(|q| bucket_filter(&q.bucket))
        .collect();
    let abstained_count = ood_items.iter().filter(|q| q.abstained).count();
    let mut max_top_cos = f32::NEG_INFINITY;
    let mut max_top_cos_query = String::new();
    let mut max_top_cos_uid = String::new();
    let mut max_z_score = f32::NEG_INFINITY;
    let mut max_d_q75 = f32::NEG_INFINITY;
    for q in &ood_items {
        if let Some(c) = q.dense_top_cos
            && c > max_top_cos
        {
            max_top_cos = c;
            max_top_cos_query = q.id.clone();
            max_top_cos_uid = q.dense_top_uid.clone().unwrap_or_default();
        }
        if let Some(z) = q.z_score
            && z > max_z_score
        {
            max_z_score = z;
        }
        if let Some(dq) = q.d_q75
            && dq > max_d_q75
        {
            max_d_q75 = dq;
        }
    }
    if !max_top_cos.is_finite() {
        max_top_cos = 0.0;
    }
    if !max_z_score.is_finite() {
        max_z_score = 0.0;
    }
    if !max_d_q75.is_finite() {
        max_d_q75 = 0.0;
    }
    let in_domain_min_top_cos = ranked_in_domain
        .iter()
        .filter_map(|q| q.dense_top_cos)
        .reduce(f32::min);

    OodMarginSummary {
        total_ood_queries: ood_items.len(),
        abstained_count,
        abstention_rate: abstained_count as f64 / (ood_items.len().max(1) as f64),
        max_top_cos,
        max_top_cos_query,
        max_top_cos_uid,
        min_margin_to_0_84: NEURAL_E5_MIN_COSINE_FLOOR - max_top_cos,
        max_z_score,
        max_d_q75,
        in_domain_min_top_cos,
    }
}

fn print_summary_table(report: &BenchmarkReport) {
    eprintln!(
        "\n=== REAL ADR CORPUS BENCHMARK [{}] model={} (adrs={} active={} dep={} axioms={} rules={}) ===",
        report.embedder_mode,
        report.model_id,
        report.total_adrs,
        report.active_adrs,
        report.deprecated_adrs,
        report.axiom_count,
        report.synthetic_rule_count
    );
    for q in &report.queries {
        let top_active = q
            .recalled_active
            .first()
            .map(|h| h.uid.as_str())
            .unwrap_or("-");
        eprintln!(
            "{:14} {:29} hyb={:>4} den={:>4} exp_cos={:>7} top_cos={:>7} ({:20}) z={:>6} dq75={:>7} top_hyb={}",
            q.id,
            q.bucket,
            q.hybrid_rank
                .map(|r| format!("#{r}"))
                .unwrap_or_else(|| {
                    if q.abstained {
                        "ABST".to_string()
                    } else {
                        "MISS".to_string()
                    }
                }),
            q.dense_rank
                .map(|r| format!("#{r}"))
                .unwrap_or_else(|| "-".to_string()),
            q.dense_expected_cos
                .map(|c| format!("{c:.4}"))
                .unwrap_or_else(|| "-".to_string()),
            q.dense_top_cos
                .map(|c| format!("{c:.4}"))
                .unwrap_or_else(|| "-".to_string()),
            q.dense_top_uid.as_deref().unwrap_or("-"),
            q.z_score
                .map(|z| format!("{z:+.2}"))
                .unwrap_or_else(|| "-".to_string()),
            q.d_q75
                .map(|d| format!("{d:+.4}"))
                .unwrap_or_else(|| "-".to_string()),
            top_active
        );
    }
    eprintln!(
        "SINGLE-TOPIC (n={}): hybrid R@1={:.3} R@5={:.3} MRR@5={:.3} target={:.3} | dense R@1={:.3} R@5={:.3} MRR@5={:.3}",
        report.single_topic_summary.query_count,
        report.single_topic_summary.hybrid_recall_at_1,
        report.single_topic_summary.hybrid_recall_at_5,
        report.single_topic_summary.hybrid_mrr_at_5,
        report.single_topic_summary.hybrid_strict_target_hit_rate,
        report.single_topic_summary.dense_recall_at_1,
        report.single_topic_summary.dense_recall_at_5,
        report.single_topic_summary.dense_mrr_at_5
    );
    eprintln!(
        "COMPOUND+MIXED (n={}, cmp={}, mix={}): any_hit={:.3} cmp_min_exp={:.3} mix_target={:.3} R@1={:.3} R@5={:.3} MRR@5={:.3} target={:.3} mean_hits={:.2}",
        report.compound_mixed_summary.query_count,
        report.compound_mixed_summary.compound_query_count,
        report.compound_mixed_summary.mixed_query_count,
        report.compound_mixed_summary.any_expected_hit_rate,
        report.compound_mixed_summary.compound_min_expected_hits_rate,
        report.compound_mixed_summary.mixed_strict_target_hit_rate,
        report.compound_mixed_summary.hybrid_recall_at_1,
        report.compound_mixed_summary.hybrid_recall_at_5,
        report.compound_mixed_summary.hybrid_mrr_at_5,
        report.compound_mixed_summary.hybrid_strict_target_hit_rate,
        report.compound_mixed_summary.mean_active_hit_count
    );
    eprintln!(
        "OOD: all={}/{} (max_cos={:.4}, margin={:+.4}, max_z={:+.2}, max_dq75={:+.4}) | legacy={}/{} (max_cos={:.4}) | conv={}/{} (max_cos={:.4})",
        report.ood_margins.abstained_count,
        report.ood_margins.total_ood_queries,
        report.ood_margins.max_top_cos,
        report.ood_margins.min_margin_to_0_84,
        report.ood_margins.max_z_score,
        report.ood_margins.max_d_q75,
        report.ood_legacy_margins.abstained_count,
        report.ood_legacy_margins.total_ood_queries,
        report.ood_legacy_margins.max_top_cos,
        report.ood_conversational_margins.abstained_count,
        report.ood_conversational_margins.total_ood_queries,
        report.ood_conversational_margins.max_top_cos
    );
    eprintln!(
        "LATENCY: recall p50={:.2}ms p95={:.2}ms max={:.2}ms | clause_embed 1c={:.2}/{:.2}ms 2c={:.2}/{:.2}ms 3c={:.2}/{:.2}ms (p50/p95)",
        report.recall_latency_ms.p50_ms,
        report.recall_latency_ms.p95_ms,
        report.recall_latency_ms.max_ms,
        report.clause_embed_latency_ms.one_clause.p50_ms,
        report.clause_embed_latency_ms.one_clause.p95_ms,
        report.clause_embed_latency_ms.two_clauses.p50_ms,
        report.clause_embed_latency_ms.two_clauses.p95_ms,
        report.clause_embed_latency_ms.three_clauses.p50_ms,
        report.clause_embed_latency_ms.three_clauses.p95_ms
    );
}

#[test]
fn deterministic_real_adr_corpus_retrieval_and_ood_benchmark() {
    let embedder: Arc<dyn Embedder> = Arc::new(DeterministicEmbedder::default());
    let report = run_benchmark(embedder, "deterministic");
    assert_eq!(report.deprecated_active_leaks, 0);
    assert_eq!(report.local_only_leaks, 0);
    assert_eq!(report.forbidden_top_violations, 0);
    assert_eq!(report.forbidden_any_violations, 0);
}

#[test]
#[ignore = "requires installed local multilingual-e5-small weights"]
fn neural_real_adr_corpus_retrieval_and_ood_benchmark() {
    let cortex_home = resolve_cortex_home();
    let opts = EmbedderResolveOptions::for_cortex_home(cortex_home, EmbedderSelectionMode::Neural);
    let resolved = resolve_workspace_embedder_detailed(&opts)
        .expect("neural multilingual-e5-small weights must be installed");
    assert!(resolved.embedder.is_neural_e5());

    let report = run_benchmark(resolved.embedder, "neural");
    assert_eq!(report.deprecated_active_leaks, 0);
    assert_eq!(report.local_only_leaks, 0);
    assert_eq!(report.forbidden_top_violations, 0);
    assert_eq!(report.forbidden_any_violations, 0);
}
