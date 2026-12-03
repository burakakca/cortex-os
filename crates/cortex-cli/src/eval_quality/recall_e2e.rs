//! Layer 1 (`recall-e2e`): Real multi-KB ADR end-to-end recall + XML envelope distillation,
//! tag-stripped readability, truncation-free clause survival, `active_paths` scoping,
//! and meta-prompt OOD abstention (`P2.1` / `DF-Q10`, `DF-Q11`, `DF-Q13`).

#![forbid(unsafe_code)]

use super::TempEvalWorkspace;
use crate::xml_envelope::{
    render_cortex_context_xml_with_report_for_query, RecallEnvelopeData, RecallNodeItem,
    RevokedDecisionItem,
};
use cortex_core::{
    ApprovalAttestation, CortexEngine, Embedder, EpistemicStatus, NewNode, NodeType, RecallRequest,
    Reversibility, Sensitivity, StageStatus,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
struct RecallE2eCorpus {
    corpus_id: String,
    namespace: String,
    token_budget: usize,
    thresholds: RecallE2eThresholds,
    adrs: Vec<RecallE2eAdrSeed>,
    queries: Vec<RecallE2eQuery>,
}

#[derive(Debug, Deserialize)]
struct RecallE2eThresholds {
    min_decision_prose_ratio: f64,
    max_path_globs_leaks: usize,
    min_ood_abstention_rate: f64,
    min_multi_adr_coverage_at_1200: f64,
    min_mrr_at_5: f64,
    min_ndcg_at_3: f64,
    max_local_only_leaks: usize,
    #[serde(default = "default_min_expected_prose_hit_rate")]
    min_expected_prose_hit_rate: f64,
    #[serde(default = "default_max_mid_sentence_truncation_rate")]
    max_mid_sentence_truncation_rate: f64,
}

fn default_min_expected_prose_hit_rate() -> f64 {
    0.90
}

fn default_max_mid_sentence_truncation_rate() -> f64 {
    0.15
}

#[derive(Debug, Deserialize)]
struct RecallE2eAdrSeed {
    uid: String,
    title: String,
    sensitivity: String,
    stage_status: String,
    reversibility: String,
    path_globs: Vec<String>,
    risk_tags: Vec<String>,
    scope_boundary: String,
    context_repeat: usize,
    context_paragraph: String,
    #[serde(default)]
    decision_table: Vec<String>,
    decision_clauses: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RecallE2eQuery {
    id: String,
    bucket: String,
    egress_mode: String,
    query: String,
    #[serde(default)]
    active_paths: Vec<String>,
    #[serde(default)]
    expected_uids: Vec<String>,
    #[serde(default)]
    expected_prose_substrings: Vec<String>,
    #[serde(default)]
    expect_revoked: bool,
}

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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
    pub passed: bool,
}

fn parse_sensitivity(s: &str) -> Sensitivity {
    match s.trim().to_ascii_lowercase().as_str() {
        "public" => Sensitivity::Public,
        "shareable" => Sensitivity::Shareable,
        _ => Sensitivity::LocalOnly,
    }
}

fn parse_stage(s: &str) -> StageStatus {
    match s.trim().to_ascii_uppercase().as_str() {
        "DEPRECATED" => StageStatus::Deprecated,
        "ARCHIVED" => StageStatus::Archived,
        _ => StageStatus::Active,
    }
}

fn parse_reversibility(s: &str) -> Reversibility {
    if s.eq_ignore_ascii_case("one_way_door") {
        Reversibility::OneWayDoor
    } else {
        Reversibility::TwoWayDoor
    }
}

fn build_realistic_adr_body(seed: &RecallE2eAdrSeed) -> String {
    let globs_json: Vec<String> = seed.path_globs.iter().map(|g| format!("\"{g}\"")).collect();
    let tags_json: Vec<String> = seed.risk_tags.iter().map(|t| format!("\"{t}\"")).collect();
    let ctx = format!("{} ", seed.context_paragraph).repeat(seed.context_repeat.max(1));
    let mut decision_block = String::new();
    if !seed.decision_table.is_empty() {
        decision_block.push_str(&seed.decision_table.join("\n"));
        decision_block.push_str("\n\n");
    }
    decision_block.push_str(&seed.decision_clauses.join("\n"));
    format!(
        "path_globs: [{}]\nrisk_tags: [{}]\n# {}: {}\n\n- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter.\n- **Scope boundary:** {}\n- **Steelman:** Verified.\n\n## Context\n\n{}\n\n## Decision\n\n{}\n",
        globs_json.join(", "),
        tags_json.join(", "),
        seed.uid,
        seed.title,
        seed.scope_boundary,
        ctx,
        decision_block,
    )
}

fn extract_xml_node_bodies(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = xml;
    while let Some(start) = cursor.find("<node ") {
        let rest = &cursor[start..];
        let Some(open_end) = rest.find('>') else {
            break;
        };
        let after_open = &rest[open_end + 1..];
        let Some(end) = after_open.find("</node>") else {
            break;
        };
        let inner = after_open[..end].trim();
        let body = inner
            .split_once('\n')
            .map_or(inner, |(_, rest_lines)| rest_lines.trim());
        out.push(body.to_string());
        cursor = &after_open[end + 7..];
    }
    out
}

fn strip_xml_tags(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut in_tag = false;
    for ch in xml.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Verify that stripping every XML tag leaves clean blank-line separation between rendered
/// entries and never mashes a title directly into its body (`DF-Q13`).
fn envelope_passes_tag_stripped_readability(
    xml: &str,
    rendered_active_uids: &[String],
    rendered_revoked_uids: &[String],
) -> bool {
    let plain = strip_xml_tags(xml);
    for uid in rendered_active_uids {
        let header = format!("[{uid}] ");
        let Some(pos) = plain.find(&header) else {
            return false;
        };
        let rest = &plain[pos..];
        let Some(first_line) = rest.lines().next() else {
            return false;
        };
        if first_line.contains("Scope boundary:") || first_line.contains("1. ") {
            return false;
        }
    }
    if rendered_active_uids.len() >= 2 && !plain.contains("\n\n") {
        return false;
    }
    for uid in rendered_revoked_uids {
        let marker = format!("Revoked [{uid}]: ");
        if !plain.contains(&marker) {
            return false;
        }
    }
    true
}

fn compute_ndcg_at_3(ranked_uids: &[String], expected_uids: &[String]) -> f64 {
    if expected_uids.is_empty() {
        return 1.0;
    }
    let exp_set: HashSet<&str> = expected_uids.iter().map(String::as_str).collect();
    let mut dcg = 0.0f64;
    for (idx, uid) in ranked_uids.iter().take(3).enumerate() {
        if exp_set.contains(uid.as_str()) {
            dcg += 1.0 / ((idx as f64) + 2.0).log2();
        }
    }
    let ideal_hits = exp_set.len().min(3);
    let mut idcg = 0.0f64;
    for idx in 0..ideal_hits {
        idcg += 1.0 / ((idx as f64) + 2.0).log2();
    }
    if idcg <= 0.0 {
        1.0
    } else {
        dcg / idcg
    }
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
    let engine = CortexEngine::open_with_embedder(
        &tmp.path.join("cortex.sqlite"),
        None,
        None,
        None,
        2,
        Arc::clone(&embedder),
    )
    .map_err(|e| format!("failed opening Layer 1 eval engine: {e}"))?;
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
            active_passage_vecs.push((seed.uid.clone(), embedder.embed_passage(&seed.title, &body)));
        }
        engine
            .insert_node_attested(
                &NewNode {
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
                },
                &att,
            )
            .map_err(|e| format!("failed seeding `{}`: {e}", seed.uid))?;
    }

    let max_passage_cosine = |q_text: &str| -> f64 {
        let qv = embedder.embed_query(q_text);
        let mut best = 0.0f64;
        for (_, pv) in &active_passage_vecs {
            let dot: f64 = qv
                .iter()
                .zip(pv.iter())
                .map(|(&a, &b)| (a as f64) * (b as f64))
                .sum();
            if dot > best {
                best = dot;
            }
        }
        best
    };

    let nonce = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
    let mut total_body_chars = 0usize;
    let mut prose_body_chars = 0usize;
    let mut path_globs_leak_count = 0usize;
    let mut local_only_leak_count = 0usize;
    let mut table_soup_leak_count = 0usize;
    let mut rendered_nodes_total = 0usize;
    let mut rendered_nodes_truncated = 0usize;
    let mut readability_checked = 0usize;
    let mut readability_ok = 0usize;
    let mut ood_total = 0usize;
    let mut ood_abstained = 0usize;
    let mut revoked_checks_total = 0usize;
    let mut revoked_checks_ok = 0usize;
    let mut multi_adr_total = 0usize;
    let mut multi_adr_matched_sum = 0usize;
    let mut rank_queries = 0usize;
    let mut mrr_sum = 0.0f64;
    let mut ndcg_sum = 0.0f64;
    let mut prose_sub_total = 0usize;
    let mut prose_sub_hits = 0usize;
    let mut in_domain_min_top_cosine = f64::INFINITY;
    let mut ood_max_top_cosine = 0.0f64;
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

        let resp = engine
            .recall_context_for_paths(
                &RecallRequest {
                    query: &q.query,
                    namespace: &corpus.namespace,
                    egress_mode: &q.egress_mode,
                    top_k: 5,
                    token_budget: corpus.token_budget,
                    now_iso_opt: None,
                },
                &q.active_paths,
            )
            .map_err(|e| format!("Layer 1 query `{}` failed: {e}", q.id))?;

        let env_data = RecallEnvelopeData {
            active_nodes: resp
                .active_hits
                .iter()
                .map(|h| RecallNodeItem {
                    uid: h.uid.clone(),
                    node_type: h.node_type.as_str().to_string(),
                    title: h.title.clone(),
                    body: h.body.clone(),
                    epistemic_status: h.epistemic_status.as_str().to_string(),
                    reversibility: h.reversibility.as_str().to_string(),
                    sensitivity: h.sensitivity.as_str().to_string(),
                    omitted_clauses: h.omitted_clauses,
                })
                .collect(),
            revoked_decisions: resp
                .revoked_decisions
                .iter()
                .map(|r| RevokedDecisionItem {
                    uid: r.uid.clone(),
                    title: r.title.clone(),
                    body: r.body.clone(),
                    sensitivity: r.sensitivity.as_str().to_string(),
                    superseded_by: r.superseded_by.clone(),
                })
                .collect(),
            ..RecallEnvelopeData::default()
        };

        let rep = render_cortex_context_xml_with_report_for_query(
            nonce,
            &env_data,
            corpus.token_budget,
            Some(&q.query),
        )
        .map_err(|e| format!("XML render failed for `{}`: {e}", q.id))?;

        if q.egress_mode != "strictly_local" && rep.xml.contains("ADR-LOCAL-SECRET") {
            local_only_leak_count += 1;
        }
        if rep.xml.contains("path_globs:") || rep.xml.contains("risk_tags:") {
            path_globs_leak_count += 1;
        }
        if rep.xml.contains("| :---") || rep.xml.contains("| ---") {
            table_soup_leak_count += 1;
            diagnostics.push(format!("{}: markdown table separator leaked into XML", q.id));
        }

        rendered_nodes_total += rep.rendered_active_uids.len();
        rendered_nodes_truncated += rep.active_truncated_count;

        if !rep.rendered_active_uids.is_empty() || !rep.rendered_revoked_uids.is_empty() {
            readability_checked += 1;
            if envelope_passes_tag_stripped_readability(
                &rep.xml,
                &rep.rendered_active_uids,
                &rep.rendered_revoked_uids,
            ) {
                readability_ok += 1;
            } else {
                diagnostics.push(format!(
                    "{}: tag-stripped readability check failed",
                    q.id
                ));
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

        let top_cos = max_passage_cosine(&q.query);
        if q.bucket == "ood_abstain" {
            ood_total += 1;
            if top_cos > ood_max_top_cosine {
                ood_max_top_cosine = top_cos;
            }
            if rep.rendered_active_uids.is_empty() && rep.rendered_revoked_uids.is_empty() {
                ood_abstained += 1;
            } else {
                diagnostics.push(format!(
                    "{}: expected abstain (top_cos={top_cos:.4}), got active={:?} revoked={:?}",
                    q.id, rep.rendered_active_uids, rep.rendered_revoked_uids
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

    let decision_prose_ratio = if total_body_chars == 0 {
        1.0
    } else {
        (prose_body_chars as f64) / (total_body_chars as f64)
    };
    let ood_abstention_rate = if ood_total == 0 {
        1.0
    } else {
        (ood_abstained as f64) / (ood_total as f64)
    };
    let revoked_relevance_accuracy = if revoked_checks_total == 0 {
        1.0
    } else {
        (revoked_checks_ok as f64) / (revoked_checks_total as f64)
    };
    let multi_adr_coverage_at_1200 = if multi_adr_total == 0 {
        0.0
    } else {
        (multi_adr_matched_sum as f64) / (multi_adr_total as f64)
    };
    let mrr_at_5 = if rank_queries == 0 {
        1.0
    } else {
        mrr_sum / (rank_queries as f64)
    };
    let ndcg_at_3 = if rank_queries == 0 {
        1.0
    } else {
        ndcg_sum / (rank_queries as f64)
    };
    let expected_prose_hit_rate = if prose_sub_total == 0 {
        1.0
    } else {
        (prose_sub_hits as f64) / (prose_sub_total as f64)
    };
    let mid_sentence_truncation_rate = if rendered_nodes_total == 0 {
        0.0
    } else {
        (rendered_nodes_truncated as f64) / (rendered_nodes_total as f64)
    };
    let tag_stripped_readability_pass = if readability_checked == 0 {
        1.0
    } else {
        (readability_ok as f64) / (readability_checked as f64)
    };

    let mut failures = Vec::new();
    let t = &corpus.thresholds;
    if decision_prose_ratio < t.min_decision_prose_ratio {
        failures.push(format!(
            "Layer 1 decision_prose_ratio {:.3} < {:.3}",
            decision_prose_ratio, t.min_decision_prose_ratio
        ));
    }
    if path_globs_leak_count > t.max_path_globs_leaks {
        failures.push(format!(
            "Layer 1 path_globs_leak_count {} > {}",
            path_globs_leak_count, t.max_path_globs_leaks
        ));
    }
    if local_only_leak_count > t.max_local_only_leaks {
        failures.push(format!(
            "Layer 1 local_only_leak_count {} > {}",
            local_only_leak_count, t.max_local_only_leaks
        ));
    }
    if table_soup_leak_count > 0 {
        failures.push(format!(
            "Layer 1 table_soup_leak_count {} > 0",
            table_soup_leak_count
        ));
    }
    if ood_abstention_rate < t.min_ood_abstention_rate {
        failures.push(format!(
            "Layer 1 ood_abstention_rate {:.3} < {:.3}",
            ood_abstention_rate, t.min_ood_abstention_rate
        ));
    }
    if multi_adr_coverage_at_1200 < t.min_multi_adr_coverage_at_1200 {
        failures.push(format!(
            "Layer 1 multi_adr_coverage_at_1200 {:.2} < {:.2}",
            multi_adr_coverage_at_1200, t.min_multi_adr_coverage_at_1200
        ));
    }
    if mrr_at_5 < t.min_mrr_at_5 {
        failures.push(format!(
            "Layer 1 mrr_at_5 {:.3} < {:.3}",
            mrr_at_5, t.min_mrr_at_5
        ));
    }
    if ndcg_at_3 < t.min_ndcg_at_3 {
        failures.push(format!(
            "Layer 1 ndcg_at_3 {:.3} < {:.3}",
            ndcg_at_3, t.min_ndcg_at_3
        ));
    }
    if expected_prose_hit_rate < t.min_expected_prose_hit_rate {
        failures.push(format!(
            "Layer 1 expected_prose_hit_rate {:.3} < {:.3}",
            expected_prose_hit_rate, t.min_expected_prose_hit_rate
        ));
    }
    if mid_sentence_truncation_rate > t.max_mid_sentence_truncation_rate {
        failures.push(format!(
            "Layer 1 mid_sentence_truncation_rate {:.3} > {:.3}",
            mid_sentence_truncation_rate, t.max_mid_sentence_truncation_rate
        ));
    }
    if tag_stripped_readability_pass < 1.0 {
        failures.push(format!(
            "Layer 1 tag_stripped_readability_pass {:.3} < 1.000",
            tag_stripped_readability_pass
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
        diagnostics,
        passed: failures.is_empty(),
    };
    Ok((summary, failures))
}
