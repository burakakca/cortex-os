//! Layer 1 (`recall-e2e`): Real multi-KB ADR end-to-end recall + XML envelope distillation,
//! tag-stripped readability, truncation-free clause survival, `active_paths` scoping,
//! and meta-prompt OOD abstention.

#![forbid(unsafe_code)]

mod helpers;

use super::TempEvalWorkspace;
use cortex_core::{
    ApprovalAttestation, Embedder, EpistemicStatus, NewNode, NodeType, RecallRequest, Sensitivity,
    StageStatus,
};
use helpers::{
    RecallE2eCorpus, build_realistic_adr_body, compute_ndcg_at_3,
    envelope_passes_tag_stripped_readability, extract_xml_node_bodies, open_eval_engine,
    parse_reversibility, parse_sensitivity, parse_stage, passage_cosine_stats, ratio_or,
    recall_and_render, verify_cold_start_small_corpus_recall, verify_review_horizon_reminders,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecallE2eBenchmarkSummary {
    pub corpus_id: String,
    pub total_queries: usize,
    pub decision_prose_ratio: f64,
    pub path_globs_leak_count: usize,
    pub local_only_leak_count: usize,
    pub ood_abstention_rate: f64,
    pub revoked_relevance_accuracy: f64,
    pub multi_adr_coverage_at_1200: f64,
    pub mrr_at_5: f64,
    pub ndcg_at_3: f64,
    pub expected_prose_hit_rate: f64,
    pub mid_sentence_truncation_rate: f64,
    pub tag_stripped_readability_pass: f64,
    pub table_soup_leak_count: usize,
    pub in_domain_min_top_cosine: f64,
    pub ood_max_top_cosine: f64,
    #[serde(default)]
    pub review_reminder_verified: bool,
    #[serde(default)]
    pub cold_start_small_corpus_verified: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    pub passed: bool,
}

pub fn run_recall_real_adr_e2e_eval(
    corpus_path: &Path,
    embedder: Arc<dyn Embedder>,
) -> Result<(RecallE2eBenchmarkSummary, Vec<String>), String> {
    let raw = fs::read_to_string(corpus_path)
        .map_err(|e| format!("failed reading `{}`: {e}", corpus_path.display()))?;
    let corpus: RecallE2eCorpus = serde_json::from_str(&raw)
        .map_err(|e| format!("failed parsing `{}`: {e}", corpus_path.display()))?;

    let tmp = TempEvalWorkspace::new("recall-e2e")?;
    let engine = open_eval_engine(&tmp.path, Arc::clone(&embedder), "eval")?;
    let corpus_blake3 = blake3::hash(raw.as_bytes()).to_hex().to_string();
    let att = ApprovalAttestation::TtyPin {
        reviewer_id: "cortex_eval_corpus".to_string(),
        pin_nonce_hash: corpus_blake3,
    };

    let mut active_passage_vecs: Vec<(String, Vec<f32>)> = Vec::new();
    for seed in &corpus.adrs {
        let body = build_realistic_adr_body(seed);
        let stage = parse_stage(&seed.stage_status);
        let sens = parse_sensitivity(&seed.sensitivity);
        if stage == StageStatus::Active && sens != Sensitivity::LocalOnly {
            active_passage_vecs.push((seed.uid.clone(), cortex_core::embed_node_passage(embedder.as_ref(), NodeType::Decision, &seed.title, &body)));
        }
        let node = NewNode {
            uid: seed.uid.clone(),
            namespace: corpus.namespace.clone(),
            node_type: NodeType::Decision,
            title: seed.title.clone(),
            body,
            reversibility: parse_reversibility(&seed.reversibility),
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: stage,
            sensitivity: Some(sens),
            model_id: None,
            valid_from: "2026-11-27T00:00:00Z".to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(180),
            created_at: "2026-11-27T00:00:00Z".to_string(),
        };
        engine
            .insert_node_attested(&node, &att)
            .map_err(|e| format!("failed seeding `{}`: {e}", seed.uid))?;
    }

    let nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let (mut total_body_chars, mut prose_body_chars) = (0usize, 0usize);
    let (mut path_globs_leak_count, mut local_only_leak_count, mut table_soup_leak_count) =
        (0usize, 0usize, 0usize);
    let (mut rendered_nodes_total, mut rendered_nodes_truncated) = (0usize, 0usize);
    let (mut readability_checked, mut readability_ok) = (0usize, 0usize);
    let (mut ood_total, mut ood_abstained) = (0usize, 0usize);
    let (mut revoked_checks_total, mut revoked_checks_ok) = (0usize, 0usize);
    let (mut multi_adr_total, mut multi_adr_matched_sum) = (0usize, 0usize);
    let (mut prose_sub_total, mut prose_sub_hits) = (0usize, 0usize);
    let mut rank_queries = 0usize;
    let (mut mrr_sum, mut ndcg_sum) = (0.0f64, 0.0f64);
    let (mut in_domain_min_top_cosine, mut ood_max_top_cosine) = (f64::INFINITY, 0.0f64);
    let mut diagnostics: Vec<String> = Vec::new();
    let is_neural = embedder.is_neural_e5();

    for q in &corpus.queries {
        // Cross-lingual queries require neural multilingual-e5-small; skip gating in offline_smoke.
        if q.bucket == "cross_lingual_neural" && !is_neural {
            diagnostics.push(format!(
                "{}: skipped cross-lingual gating under offline_smoke deterministic embedder",
                q.id
            ));
            continue;
        }

        let req = RecallRequest {
            query: &q.query,
            namespace: &corpus.namespace,
            egress_mode: &q.egress_mode,
            top_k: 5,
            token_budget: corpus.token_budget,
            now_iso_opt: Some("2026-12-06T00:00:00Z"),
        };
        let (resp, rep) = recall_and_render(&engine, &req, &q.active_paths, nonce, &q.id)?;

        if q.egress_mode != "strictly_local" && rep.xml.contains("ADR-LOCAL-SECRET") {
            local_only_leak_count += 1;
        }
        if rep.xml.contains("path_globs:") || rep.xml.contains("risk_tags:") {
            path_globs_leak_count += 1;
        }
        if rep.xml.contains("| :---") || rep.xml.contains("| ---") {
            table_soup_leak_count += 1;
            diagnostics.push(format!(
                "{}: markdown table separator leaked into XML",
                q.id
            ));
        }

        rendered_nodes_total += rep.rendered_active_uids.len();
        rendered_nodes_truncated += rep.active_truncated_count;

        if !rep.rendered_active_uids.is_empty() || !rep.rendered_revoked_uids.is_empty() {
            readability_checked += 1;
            if envelope_passes_tag_stripped_readability(
                &rep.xml,
                &rep.rendered_active_uids,
                &rep.rendered_revoked_uids,
                &rep.rendered_symbols,
            ) {
                readability_ok += 1;
            } else {
                diagnostics.push(format!("{}: tag-stripped readability check failed", q.id));
            }
        }

        for body in extract_xml_node_bodies(&rep.xml) {
            total_body_chars += body.len();
            if !body.contains("path_globs:") && !body.contains("risk_tags:") {
                prose_body_chars += body.len();
            }
        }

        revoked_checks_total += 1;
        let has_revoked = !rep.rendered_revoked_uids.is_empty();
        if has_revoked == q.expect_revoked {
            revoked_checks_ok += 1;
        }

        let (top_cos, expected_cos, bg_median) = passage_cosine_stats(
            embedder.as_ref(),
            &active_passage_vecs,
            &q.query,
            &q.expected_uids,
        );
        if q.bucket == "ood_abstain" {
            ood_total += 1;
            if top_cos > ood_max_top_cosine {
                ood_max_top_cosine = top_cos;
            }
            if rep.rendered_active_uids.is_empty() && rep.rendered_revoked_uids.is_empty() {
                ood_abstained += 1;
            } else {
                diagnostics.push(format!(
                    "{}: expected abstain (top_cos={top_cos:.4}, bg_median={bg_median:?}, chatter_abstained={}), got active={:?} revoked={:?}",
                    q.id, resp.chatter_abstained, rep.rendered_active_uids, rep.rendered_revoked_uids
                ));
            }
        } else if !q.expected_uids.is_empty() && top_cos < in_domain_min_top_cosine {
            in_domain_min_top_cosine = top_cos;
        }

        if !q.expected_uids.is_empty() {
            rank_queries += 1;
            let exp_set: HashSet<&str> = q.expected_uids.iter().map(String::as_str).collect();
            if let Some(pos) = rep
                .rendered_active_uids
                .iter()
                .take(5)
                .position(|uid| exp_set.contains(uid.as_str()))
            {
                mrr_sum += 1.0 / ((pos + 1) as f64);
            } else {
                let exp_fmt: Vec<String> = expected_cos
                    .iter()
                    .map(|(u, c)| format!("{u}={c:.4}"))
                    .collect();
                let med_fmt = bg_median
                    .map(|m| format!("{m:.4}"))
                    .unwrap_or_else(|| "none".to_string());
                diagnostics.push(format!(
                    "{}: missed expected_uids {:?} in top-5 (got {:?}, top_cos={top_cos:.4}, expected_cos=[{}], bg_median={med_fmt}, chatter_abstained={})",
                    q.id,
                    q.expected_uids,
                    rep.rendered_active_uids,
                    exp_fmt.join(", "),
                    resp.chatter_abstained
                ));
            }
            ndcg_sum += compute_ndcg_at_3(&rep.rendered_active_uids, &q.expected_uids);

            if q.bucket == "multi_adr" {
                multi_adr_total += 1;
                let matched_distinct = rep
                    .rendered_active_uids
                    .iter()
                    .filter(|uid| exp_set.contains(uid.as_str()))
                    .count();
                multi_adr_matched_sum += matched_distinct;
            }
        }

        for sub in &q.expected_prose_substrings {
            prose_sub_total += 1;
            if rep.xml.contains(sub.as_str()) {
                prose_sub_hits += 1;
            } else {
                diagnostics.push(format!(
                    "{}: missing expected ## Decision substring `{sub}` in rendered XML",
                    q.id
                ));
            }
        }
    }

    let decision_prose_ratio = ratio_or(prose_body_chars, total_body_chars, 1.0);
    let ood_abstention_rate = ratio_or(ood_abstained, ood_total, 1.0);
    let revoked_relevance_accuracy = ratio_or(revoked_checks_ok, revoked_checks_total, 1.0);
    let multi_adr_coverage_at_1200 = ratio_or(multi_adr_matched_sum, multi_adr_total, 0.0);
    let mean_or = |sum: f64, n: usize| if n == 0 { 1.0 } else { sum / (n as f64) };
    let mrr_at_5 = mean_or(mrr_sum, rank_queries);
    let ndcg_at_3 = mean_or(ndcg_sum, rank_queries);
    let expected_prose_hit_rate = ratio_or(prose_sub_hits, prose_sub_total, 1.0);
    let mid_sentence_truncation_rate =
        ratio_or(rendered_nodes_truncated, rendered_nodes_total, 0.0);
    let tag_stripped_readability_pass = ratio_or(readability_ok, readability_checked, 1.0);

    let review_reminder_verified =
        verify_review_horizon_reminders(&engine, &corpus, nonce, &mut diagnostics)?;
    let cold_start_small_corpus_verified =
        verify_cold_start_small_corpus_recall(Arc::clone(&embedder), &mut diagnostics)?;

    let mut failures = Vec::new();
    let t = &corpus.thresholds;
    if !review_reminder_verified {
        failures.push(
            "Layer 1 review_reminder_verified failed (now_iso_opt expired horizon must emit <review_reminders>)"
                .to_string(),
        );
    }
    if !cold_start_small_corpus_verified {
        failures.push(
            "Layer 1 cold_start_small_corpus_verified failed (<4-doc OOD abstention or valid recall regression)"
                .to_string(),
        );
    }
    let mut check_min = |name: &str, actual: f64, min_val: f64| {
        if actual < min_val {
            failures.push(format!("Layer 1 {name} {actual:.3} < {min_val:.3}"));
        }
    };
    check_min(
        "decision_prose_ratio",
        decision_prose_ratio,
        t.min_decision_prose_ratio,
    );
    check_min(
        "ood_abstention_rate",
        ood_abstention_rate,
        t.min_ood_abstention_rate,
    );
    check_min(
        "multi_adr_coverage_at_1200",
        multi_adr_coverage_at_1200,
        t.min_multi_adr_coverage_at_1200,
    );
    check_min("mrr_at_5", mrr_at_5, t.min_mrr_at_5);
    check_min("ndcg_at_3", ndcg_at_3, t.min_ndcg_at_3);
    check_min(
        "expected_prose_hit_rate",
        expected_prose_hit_rate,
        t.min_expected_prose_hit_rate,
    );
    check_min(
        "tag_stripped_readability_pass",
        tag_stripped_readability_pass,
        1.0,
    );

    let mut check_max = |name: &str, actual: usize, max_val: usize| {
        if actual > max_val {
            failures.push(format!("Layer 1 {name} {actual} > {max_val}"));
        }
    };
    check_max(
        "path_globs_leak_count",
        path_globs_leak_count,
        t.max_path_globs_leaks,
    );
    check_max(
        "local_only_leak_count",
        local_only_leak_count,
        t.max_local_only_leaks,
    );
    check_max("table_soup_leak_count", table_soup_leak_count, 0);
    if mid_sentence_truncation_rate > t.max_mid_sentence_truncation_rate {
        failures.push(format!(
            "Layer 1 mid_sentence_truncation_rate {mid_sentence_truncation_rate:.3} > {:.3}",
            t.max_mid_sentence_truncation_rate
        ));
    }

    let summary = RecallE2eBenchmarkSummary {
        corpus_id: corpus.corpus_id,
        total_queries: corpus.queries.len(),
        decision_prose_ratio,
        path_globs_leak_count,
        local_only_leak_count,
        ood_abstention_rate,
        revoked_relevance_accuracy,
        multi_adr_coverage_at_1200,
        mrr_at_5,
        ndcg_at_3,
        expected_prose_hit_rate,
        mid_sentence_truncation_rate,
        tag_stripped_readability_pass,
        table_soup_leak_count,
        in_domain_min_top_cosine: if in_domain_min_top_cosine.is_finite() {
            in_domain_min_top_cosine
        } else {
            0.0
        },
        ood_max_top_cosine,
        review_reminder_verified,
        cold_start_small_corpus_verified,
        diagnostics,
        passed: failures.is_empty(),
    };
    Ok((summary, failures))
}
