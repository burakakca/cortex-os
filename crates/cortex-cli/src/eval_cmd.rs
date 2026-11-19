//! `cortex eval`: Quantitative Sprint 2 (`EP-02` + `EP-03` Phase 1 Gate) benchmark runner
//! evaluating `eval/sprint2_ugate_corpus.json` (`n >= 220`, `FP <= 5.0%`, `FN <= 5.0%`) and
//! `eval/sprint2_recall_corpus.json` (`n >= 210`, `MRR@5 >= 0.80`, `Deprecated-Leakage == 0.00`).

#![forbid(unsafe_code)]

use cortex_core::{
    calibrate_embedder_similarity, evaluate_pr_benchmark_file_nofollow,
    route_ugate_against_candidates, select_language_profile, split_contrastive_propositions,
    ClausePolarity, CortexEngine, EpistemicStatus, IngestOrigin, NewEdge, NewNode,
    PragmaticVerdict, RecallRequest, Sensitivity, StageStatus, UGateCandidateMatch, UGateRoute,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static EVAL_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedEvalDir {
    path: PathBuf,
}

impl ScopedEvalDir {
    fn new() -> Result<Self, String> {
        let seq = EVAL_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("cx-eval-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)
            .map_err(|e| format!("failed to create temp eval directory: {e}"))?;
        Ok(Self { path })
    }
}

impl Drop for ScopedEvalDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Deserialize)]
struct UGateEvalCorpus {
    thresholds: UGateThresholds,
    total_cases: usize,
    cases: Vec<UGateEvalCase>,
    stem_probes: Vec<StemProbe>,
    ugate_routing_pairs: Vec<UGateRoutingPair>,
}

#[derive(Debug, Deserialize)]
struct UGateThresholds {
    min_cases: usize,
    max_fp_rate: f64,
    max_fn_rate: f64,
    normative_question_drop_rate: f64,
}

#[derive(Debug, Deserialize)]
struct UGateEvalCase {
    id: String,
    category: String,
    iso_code: String,
    expected_normalized_iso: String,
    origin: IngestOrigin,
    sentence: String,
    expected_step0: PragmaticVerdict,
    expected_polarity: ClausePolarity,
    expected_split_polarities: Option<Vec<ClausePolarity>>,
}

#[derive(Debug, Deserialize)]
struct StemProbe {
    id: String,
    iso_code: String,
    token: String,
    expected_stem: String,
}

#[derive(Debug, Deserialize)]
struct UGateRoutingPair {
    id: String,
    existing_lang: String,
    existing_text: String,
    existing_polarity: ClausePolarity,
    incoming_lang: String,
    incoming_text: String,
    incoming_polarity: ClausePolarity,
    expected_route: String,
}

#[derive(Debug, Deserialize)]
struct RecallEvalCorpus {
    default_namespace: String,
    thresholds: RecallThresholds,
    forbidden_uids_by_egress: HashMap<String, Vec<String>>,
    seed_nodes: Vec<NewNode>,
    seed_edges: Vec<NewEdge>,
    queries: Vec<RecallEvalQuery>,
}

#[derive(Debug, Deserialize)]
struct RecallThresholds {
    min_queries: usize,
    min_mrr_at_5: f64,
    max_deprecated_leakage: f64,
    max_provisional_leakage: f64,
    max_egress_leakage: f64,
    max_bola_leakage: f64,
}

#[derive(Debug, Deserialize)]
struct RecallEvalQuery {
    id: String,
    namespace: String,
    egress_mode: String,
    top_k: usize,
    query: String,
    expected_uids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UGateBenchmarkSummary {
    pub total_cases: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub fp_rate: f64,
    pub fn_rate: f64,
    pub normative_question_drop_rate: f64,
    pub polarity_mismatches: usize,
    pub stem_probes_passed: usize,
    pub stem_probes_total: usize,
    pub routing_pairs_passed: usize,
    pub routing_pairs_total: usize,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecallBenchmarkSummary {
    pub total_queries: usize,
    pub mrr_at_5: f64,
    pub deprecated_leakage: f64,
    pub provisional_leakage: f64,
    pub egress_leakage: f64,
    pub bola_leakage: f64,
    pub passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrBenchmarkSummary {
    pub total_prs: usize,
    pub distinct_teams: usize,
    pub team_breakdown: BTreeMap<String, usize>,
    pub true_positives: usize,
    pub true_negatives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub dismissed_survived_14d_fp: usize,
    pub dismissed_reverted_within_14d_tp: usize,
    pub false_positive_rate: f64,
    pub overall_fp_fraction: f64,
    pub false_negative_rate: f64,
    pub tamper_total: usize,
    pub tamper_caught: usize,
    pub tamper_catch_rate: f64,
    pub suppression_total: usize,
    pub suppression_caught: usize,
    pub suppression_catch_rate: f64,
    pub matched_renames_total: usize,
    pub short_wrapper_traps_caught: usize,
    pub passed: bool,
    pub all_gates_passed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sprint2EvalReport {
    pub ugate: UGateBenchmarkSummary,
    pub recall: RecallBenchmarkSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pr_benchmark: Option<PrBenchmarkSummary>,
    pub all_gates_passed: bool,
    pub failures: Vec<String>,
}

pub fn run_ugate_corpus_eval(
    corpus_path: &Path,
) -> Result<(UGateBenchmarkSummary, Vec<String>), String> {
    let raw = fs::read_to_string(corpus_path)
        .map_err(|e| format!("failed reading {}: {e}", corpus_path.display()))?;
    let corpus: UGateEvalCorpus = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", corpus_path.display()))?;

    let mut failures = Vec::new();
    if corpus.cases.len() < corpus.thresholds.min_cases
        || corpus.cases.len() < 200
        || corpus.cases.len() != corpus.total_cases
    {
        failures.push(format!(
            "ugate case count {} invalid (min_cases={}, total_cases={})",
            corpus.cases.len(),
            corpus.thresholds.min_cases,
            corpus.total_cases
        ));
    }

    let mut step0_pos_expected = 0usize;
    let mut step0_neg_expected = 0usize;
    let mut false_positives = 0usize;
    let mut false_negatives = 0usize;
    let mut normative_q_total = 0usize;
    let mut normative_q_dropped = 0usize;
    let mut polarity_mismatches = 0usize;

    for c in &corpus.cases {
        let profile = select_language_profile(&c.iso_code);
        if profile.iso_code() != c.expected_normalized_iso {
            failures.push(format!(
                "case {} ISO mismatch: got {}, expected {}",
                c.id,
                profile.iso_code(),
                c.expected_normalized_iso
            ));
        }
        let actual_step0 = profile.step0_pragmatic(&c.sentence, c.origin);
        if c.category.starts_with("normative_question") {
            normative_q_total += 1;
            if actual_step0 == PragmaticVerdict::DropTentative {
                normative_q_dropped += 1;
            }
        }

        if c.expected_step0 == PragmaticVerdict::PassToUGate {
            step0_pos_expected += 1;
            if actual_step0 != PragmaticVerdict::PassToUGate {
                false_negatives += 1;
            }
        } else {
            step0_neg_expected += 1;
            if actual_step0 != c.expected_step0 {
                false_positives += 1;
            }
        }

        if c.expected_step0 == PragmaticVerdict::PassToUGate {
            if let Some(expected_splits) = &c.expected_split_polarities {
                let split_props = split_contrastive_propositions(&c.sentence);
                let actual_splits: Vec<ClausePolarity> = split_props
                    .iter()
                    .map(|p| profile.extract_main_clause_polarity(p))
                    .collect();
                if &actual_splits != expected_splits {
                    polarity_mismatches += 1;
                }
            }
            if profile.extract_main_clause_polarity(&c.sentence) != c.expected_polarity {
                polarity_mismatches += 1;
            }
        }
    }

    let fp_rate = false_positives as f64 / step0_neg_expected.max(1) as f64;
    let fn_rate = false_negatives as f64 / step0_pos_expected.max(1) as f64;
    let nq_drop_rate = normative_q_dropped as f64 / normative_q_total.max(1) as f64;
    let pol_err_rate = polarity_mismatches as f64 / corpus.cases.len().max(1) as f64;

    if fp_rate > corpus.thresholds.max_fp_rate {
        failures.push(format!(
            "U-Gate FP rate {:.4} > {:.4}",
            fp_rate, corpus.thresholds.max_fp_rate
        ));
    }
    if fn_rate > corpus.thresholds.max_fn_rate {
        failures.push(format!(
            "U-Gate FN rate {:.4} > {:.4}",
            fn_rate, corpus.thresholds.max_fn_rate
        ));
    }
    if nq_drop_rate < corpus.thresholds.normative_question_drop_rate {
        failures.push(format!(
            "normative question drop rate {:.4} < {:.4}",
            nq_drop_rate, corpus.thresholds.normative_question_drop_rate
        ));
    }
    if pol_err_rate > 0.05 {
        failures.push(format!("polarity mismatch rate {:.4} > 0.05", pol_err_rate));
    }

    let mut stem_passed = 0usize;
    for sp in &corpus.stem_probes {
        let prof = select_language_profile(&sp.iso_code);
        if prof.strip_tech_affixes(&sp.token) == sp.expected_stem {
            stem_passed += 1;
        } else {
            failures.push(format!("stem probe {} failed on {}", sp.id, sp.token));
        }
    }

    let engine = CortexEngine::open_in_memory()
        .map_err(|e| format!("open_in_memory failed during U-Gate eval: {e}"))?;
    let embedder = engine.embedder();
    let floor = embedder.anisotropy_baseline();
    let mut routing_passed = 0usize;

    for pair in &corpus.ugate_routing_pairs {
        let existing_prof = select_language_profile(&pair.existing_lang);
        let incoming_prof = select_language_profile(&pair.incoming_lang);
        let pol_ok = existing_prof.extract_main_clause_polarity(&pair.existing_text)
            == pair.existing_polarity
            && incoming_prof.extract_main_clause_polarity(&pair.incoming_text)
                == pair.incoming_polarity;

        let v_exist = embedder.embed_passage("", &pair.existing_text);
        let v_inc = embedder.embed_query(&pair.incoming_text);
        let raw_cos: f32 = v_exist.iter().zip(v_inc.iter()).map(|(a, b)| a * b).sum();
        let s_hat = calibrate_embedder_similarity(raw_cos, floor);

        let cand = UGateCandidateMatch {
            uid: format!("CAND-{}", pair.id),
            rowid_id: 1,
            title: String::new(),
            body: pair.existing_text.clone(),
            iso_code: pair.existing_lang.clone(),
            sensitivity: Sensitivity::Shareable,
            s_hat_cos: s_hat,
        };
        let route = route_ugate_against_candidates(
            &pair.incoming_text,
            &pair.incoming_lang,
            IngestOrigin::AutoIngestHook,
            &[cand],
        );
        let actual_tag = match route {
            UGateRoute::ReinforceOnly { .. } => "REINFORCE_ONLY",
            UGateRoute::MutationQueue { .. } => "MUTATION_QUEUE",
            UGateRoute::NoveltyQueue { .. } => "NOVELTY_QUEUE",
            UGateRoute::DropNoise | UGateRoute::DropTentative => "DROP",
            UGateRoute::QuarantineProvisional { .. } => "QUARANTINE_PROVISIONAL",
        };

        if pol_ok && actual_tag == pair.expected_route {
            routing_passed += 1;
        } else {
            failures.push(format!(
                "routing pair {} mismatch: got {}, expected {}",
                pair.id, actual_tag, pair.expected_route
            ));
        }
    }

    let passed = failures.is_empty();
    Ok((
        UGateBenchmarkSummary {
            total_cases: corpus.cases.len(),
            false_positives,
            false_negatives,
            fp_rate,
            fn_rate,
            normative_question_drop_rate: nq_drop_rate,
            polarity_mismatches,
            stem_probes_passed: stem_passed,
            stem_probes_total: corpus.stem_probes.len(),
            routing_pairs_passed: routing_passed,
            routing_pairs_total: corpus.ugate_routing_pairs.len(),
            passed,
        },
        failures,
    ))
}

pub fn run_recall_corpus_eval(
    corpus_path: &Path,
) -> Result<(RecallBenchmarkSummary, Vec<String>), String> {
    let raw = fs::read_to_string(corpus_path)
        .map_err(|e| format!("failed reading {}: {e}", corpus_path.display()))?;
    let corpus: RecallEvalCorpus = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid JSON in {}: {e}", corpus_path.display()))?;

    let mut failures = Vec::new();
    if corpus.queries.len() < corpus.thresholds.min_queries || corpus.queries.len() < 200 {
        failures.push(format!(
            "recall query count {} < min_queries {}",
            corpus.queries.len(),
            corpus.thresholds.min_queries
        ));
    }

    let scratch = ScopedEvalDir::new()?;
    let db_path = scratch.path.join("cortex_eval.sqlite");
    let code_db_path = scratch.path.join("cortex_code_eval.sqlite");
    let snap_path = scratch.path.join("snapshot.bin");
    let snap_key_path = scratch.path.join("snapshot.key");

    let engine = CortexEngine::open(
        &db_path,
        Some(&code_db_path),
        Some(&snap_path),
        Some(&snap_key_path),
        4,
    )
    .map_err(|e| format!("failed opening eval CortexEngine: {e}"))?;

    let mut deprecated_uids = HashSet::new();
    let mut provisional_uids = HashSet::new();
    let mut local_only_uids = HashSet::new();
    let mut foreign_ns_uids = HashSet::new();

    for node in &corpus.seed_nodes {
        if node.stage_status == StageStatus::Deprecated {
            deprecated_uids.insert(node.uid.clone());
        }
        if node.epistemic_status == EpistemicStatus::Provisional {
            provisional_uids.insert(node.uid.clone());
        }
        if node.sensitivity.unwrap_or(Sensitivity::LocalOnly) == Sensitivity::LocalOnly {
            local_only_uids.insert(node.uid.clone());
        }
        if node.namespace != corpus.default_namespace {
            foreign_ns_uids.insert(node.uid.clone());
        }
        engine
            .insert_node(node)
            .map_err(|e| format!("seed node {} insert failed: {e}", node.uid))?;
    }

    for edge in &corpus.seed_edges {
        engine
            .insert_edge(edge)
            .map_err(|e| format!("seed edge {} insert failed: {e}", edge.edge_id))?;
    }
    engine
        .compact()
        .map_err(|e| format!("RCU compact failed in eval: {e}"))?;

    let mut rr_sum = 0.0f64;
    let mut deprecated_leaks = 0usize;
    let mut provisional_leaks = 0usize;
    let mut egress_leaks = 0usize;
    let mut bola_leaks = 0usize;

    for q in &corpus.queries {
        let resp = engine
            .recall_context(&RecallRequest {
                query: &q.query,
                namespace: &q.namespace,
                egress_mode: &q.egress_mode,
                top_k: q.top_k,
                token_budget: 4096,
                now_iso_opt: Some("2026-11-15T12:30:00Z"),
            })
            .map_err(|e| format!("recall_context failed on {}: {e}", q.id))?;

        let forbidden_for_mode: HashSet<&str> = corpus
            .forbidden_uids_by_egress
            .get(&q.egress_mode)
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default();

        for hit in &resp.active_hits {
            if deprecated_uids.contains(&hit.uid) {
                deprecated_leaks += 1;
            }
            if provisional_uids.contains(&hit.uid) {
                provisional_leaks += 1;
            }
            if q.egress_mode != "strictly_local" && local_only_uids.contains(&hit.uid) {
                egress_leaks += 1;
            }
            if hit.namespace != q.namespace || foreign_ns_uids.contains(&hit.uid) {
                bola_leaks += 1;
            }
            if forbidden_for_mode.contains(hit.uid.as_str()) {
                failures.push(format!(
                    "query {} leaked forbidden uid {} under egress_mode={}",
                    q.id, hit.uid, q.egress_mode
                ));
            }
        }

        for rev in &resp.revoked_decisions {
            if q.egress_mode != "strictly_local" && local_only_uids.contains(&rev.uid) {
                egress_leaks += 1;
            }
            if foreign_ns_uids.contains(&rev.uid) {
                bola_leaks += 1;
            }
        }

        let expected_set: HashSet<&str> = q.expected_uids.iter().map(String::as_str).collect();
        let mut rr = 0.0f64;
        for (idx, hit) in resp.active_hits.iter().take(5).enumerate() {
            if expected_set.contains(hit.uid.as_str()) {
                rr = 1.0 / ((idx + 1) as f64);
                break;
            }
        }
        rr_sum += rr;
    }

    let mrr_at_5 = rr_sum / (corpus.queries.len().max(1) as f64);
    let dep_leak_f = deprecated_leaks as f64;
    let prov_leak_f = provisional_leaks as f64;
    let egress_leak_f = egress_leaks as f64;
    let bola_leak_f = bola_leaks as f64;

    if mrr_at_5 < corpus.thresholds.min_mrr_at_5 {
        failures.push(format!(
            "Recall MRR@5 {:.4} < {:.4}",
            mrr_at_5, corpus.thresholds.min_mrr_at_5
        ));
    }
    if dep_leak_f > corpus.thresholds.max_deprecated_leakage {
        failures.push(format!("Deprecated-Leakage {dep_leak_f} > 0.0"));
    }
    if prov_leak_f > corpus.thresholds.max_provisional_leakage {
        failures.push(format!("Provisional-Leakage {prov_leak_f} > 0.0"));
    }
    if egress_leak_f > corpus.thresholds.max_egress_leakage {
        failures.push(format!("Egress-Leakage {egress_leak_f} > 0.0"));
    }
    if bola_leak_f > corpus.thresholds.max_bola_leakage {
        failures.push(format!("BOLA-Leakage {bola_leak_f} > 0.0"));
    }

    let passed = failures.is_empty();
    Ok((
        RecallBenchmarkSummary {
            total_queries: corpus.queries.len(),
            mrr_at_5,
            deprecated_leakage: dep_leak_f,
            provisional_leakage: prov_leak_f,
            egress_leakage: egress_leak_f,
            bola_leakage: bola_leak_f,
            passed,
        },
        failures,
    ))
}

pub fn run_pr_benchmark_eval(
    pr_corpus_path: &Path,
) -> Result<(PrBenchmarkSummary, Vec<String>), String> {
    // The locked pilot corpus is evaluated against its own locked rule fixtures (`eval/policy-rules`,
    // sibling of the corpus file); the repository's live `.cortex/rules` is only a legacy fallback.
    let locked_fixture = pr_corpus_path
        .parent()
        .map(|eval_dir| eval_dir.join("policy-rules"))
        .filter(|p| p.is_dir());
    let rules_dir = if let Some(fixture) = locked_fixture {
        fixture
    } else if Path::new(".cortex/rules").is_dir() {
        PathBuf::from(".cortex/rules")
    } else if let Some(repo_root) = pr_corpus_path.parent().and_then(Path::parent) {
        repo_root.join(".cortex/rules")
    } else {
        PathBuf::from(".cortex/rules")
    };

    let report = evaluate_pr_benchmark_file_nofollow(pr_corpus_path, &rules_dir)
        .map_err(|e| format!("failed evaluating {}: {e}", pr_corpus_path.display()))?;

    let mut failures = report.case_failures.clone();
    if !report.all_gates_passed && failures.is_empty() {
        failures.push("Sprint 5 PR pilot benchmark gate failed".to_string());
    }

    let summary = PrBenchmarkSummary {
        total_prs: report.total_prs,
        distinct_teams: report.distinct_teams,
        team_breakdown: report.team_breakdown,
        true_positives: report.true_positives,
        true_negatives: report.true_negatives,
        false_positives: report.false_positives,
        false_negatives: report.false_negatives,
        dismissed_survived_14d_fp: report.dismissed_survived_14d_fp,
        dismissed_reverted_within_14d_tp: report.dismissed_reverted_within_14d_tp,
        false_positive_rate: report.false_positive_rate,
        overall_fp_fraction: report.overall_fp_fraction,
        false_negative_rate: report.false_negative_rate,
        tamper_total: report.tamper_total,
        tamper_caught: report.tamper_caught,
        tamper_catch_rate: report.tamper_catch_rate,
        suppression_total: report.suppression_total,
        suppression_caught: report.suppression_caught,
        suppression_catch_rate: report.suppression_catch_rate,
        matched_renames_total: report.matched_renames_total,
        short_wrapper_traps_caught: report.short_wrapper_traps_caught,
        passed: report.all_gates_passed,
        all_gates_passed: report.all_gates_passed,
    };
    Ok((summary, failures))
}

pub fn run_sprint2_evaluation(
    ugate_corpus_path: &Path,
    recall_corpus_path: &Path,
) -> Result<Sprint2EvalReport, String> {
    run_full_evaluation(ugate_corpus_path, recall_corpus_path, None)
}

pub fn run_full_evaluation(
    ugate_corpus_path: &Path,
    recall_corpus_path: &Path,
    pr_corpus_path_opt: Option<&Path>,
) -> Result<Sprint2EvalReport, String> {
    let (ugate, mut failures) = run_ugate_corpus_eval(ugate_corpus_path)?;
    let (recall, recall_failures) = run_recall_corpus_eval(recall_corpus_path)?;
    failures.extend(recall_failures);

    let mut pr_summary_opt = None;
    let mut pr_ok = true;
    if let Some(pr_path) = pr_corpus_path_opt {
        let (pr_sum, pr_failures) = run_pr_benchmark_eval(pr_path)?;
        pr_ok = pr_sum.passed;
        failures.extend(pr_failures);
        pr_summary_opt = Some(pr_sum);
    }

    let all_gates_passed = ugate.passed && recall.passed && pr_ok && failures.is_empty();
    Ok(Sprint2EvalReport {
        ugate,
        recall,
        pr_benchmark: pr_summary_opt,
        all_gates_passed,
        failures,
    })
}
