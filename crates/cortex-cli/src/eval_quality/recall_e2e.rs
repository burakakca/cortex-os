//! Layer 1 (`recall-e2e`): Real multi-KB ADR end-to-end recall + XML envelope distillation,
//! tag-stripped readability, truncation-free clause survival, `active_paths` scoping,
//! and meta-prompt OOD abstention (`P2.1` / `DF-Q10`, `DF-Q11`, `DF-Q13`).

#![forbid(unsafe_code)]

use super::TempEvalWorkspace;
use crate::xml_envelope::{
    RecallEnvelopeData, RecallNodeItem, RenderedEnvelopeReport, ReviewReminderItem,
    RevokedDecisionItem, render_cortex_context_xml_with_report_for_query,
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
    #[serde(default)]
    pub review_reminder_verified: bool,
    #[serde(default)]
    pub cold_start_small_corpus_verified: bool,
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
/// entries, never mashes a title directly into its body, and keeps every rendered
/// `<symbol>` self-identifying via its inner `[Kind] name (file_path)` header.
fn envelope_passes_tag_stripped_readability(
    xml: &str,
    rendered_active_uids: &[String],
    rendered_revoked_uids: &[String],
    rendered_symbols: &[(String, String)],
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
    for (file_path, _) in rendered_symbols {
        // The `[Kind] name (file_path)` header line must survive tag stripping (`(path)\n` tail).
        let needle = format!("({})\n", crate::xml_envelope::escape_xml(file_path));
        if !plain.contains(needle.as_str()) {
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
    if idcg <= 0.0 { 1.0 } else { dcg / idcg }
}

fn ratio_or(num: usize, den: usize, empty_default: f64) -> f64 {
    if den == 0 {
        empty_default
    } else {
        (num as f64) / (den as f64)
    }
}

fn build_envelope_data_from_recall(resp: &cortex_core::RecallResponse) -> RecallEnvelopeData {
    RecallEnvelopeData {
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
        review_reminders: resp
            .active_hits
            .iter()
            .filter(|h| h.review_due)
            .map(|h| ReviewReminderItem {
                uid: h.uid.clone(),
                title: h.title.clone(),
                review_horizon_days: h.review_horizon_days,
            })
            .collect(),
        ..RecallEnvelopeData::default()
    }
}

fn open_eval_engine(
    dir: &Path,
    embedder: Arc<dyn Embedder>,
    label: &str,
) -> Result<CortexEngine, String> {
    CortexEngine::open_with_embedder(&dir.join("cortex.sqlite"), None, None, None, 2, embedder)
        .map_err(|e| format!("failed opening Layer 1 {label} engine: {e}"))
}

fn recall_and_render(
    engine: &CortexEngine,
    req: &RecallRequest<'_>,
    active_paths: &[String],
    nonce: &str,
    label: &str,
) -> Result<(cortex_core::RecallResponse, RenderedEnvelopeReport), String> {
    let resp = engine
        .recall_context_for_paths(req, active_paths)
        .map_err(|e| format!("{label} recall failed: {e}"))?;
    let env = build_envelope_data_from_recall(&resp);
    let rep = render_cortex_context_xml_with_report_for_query(
        nonce,
        &env,
        req.token_budget,
        Some(req.query),
    )
    .map_err(|e| format!("{label} XML render failed: {e}"))?;
    Ok((resp, rep))
}

/// Verify `now_iso_opt` review-horizon triggering (`DF-314-21`): before `180`d horizon emits zero
/// `<review_reminders>`, while past `180`d horizon sets `review_due=true` and emits `<review_reminders>`.
fn verify_review_horizon_reminders(
    engine: &CortexEngine,
    corpus: &RecallE2eCorpus,
    nonce: &str,
    diagnostics: &mut Vec<String>,
) -> Result<bool, String> {
    let Some(probe_q) = corpus.queries.iter().find(|q| {
        q.bucket == "in_domain" && q.egress_mode == "cloud_llm" && !q.expected_uids.is_empty()
    }) else {
        diagnostics.push("review-horizon probe skipped: no cloud_llm in_domain query".to_string());
        return Ok(false);
    };
    let target_uid = &probe_q.expected_uids[0];
    let run_at = |now_iso: &str| -> Result<(bool, String), String> {
        let req = RecallRequest {
            query: &probe_q.query,
            namespace: &corpus.namespace,
            egress_mode: &probe_q.egress_mode,
            top_k: 5,
            token_budget: corpus.token_budget,
            now_iso_opt: Some(now_iso),
        };
        let (resp, rep) = recall_and_render(engine, &req, &probe_q.active_paths, nonce, now_iso)?;
        let hit_due = resp
            .active_hits
            .iter()
            .any(|h| h.uid == *target_uid && h.review_due);
        Ok((hit_due, rep.xml))
    };

    let (before_due, before_xml) = run_at("2026-12-06T00:00:00Z")?;
    let (after_due, after_xml) = run_at("2027-07-01T00:00:00Z")?;
    let expected_tag = format!("<reminder uid=\"{target_uid}\" horizon_days=\"180\">");
    let before_clean = !before_due && !before_xml.contains("<review_reminders>");
    let after_triggered =
        after_due && after_xml.contains("<review_reminders>") && after_xml.contains(&expected_tag);
    if !before_clean {
        diagnostics.push(format!(
            "review-horizon pre-expiry failed for `{target_uid}`"
        ));
    }
    if !after_triggered {
        diagnostics.push(format!(
            "review-horizon post-expiry failed for `{target_uid}` (missing `{expected_tag}`)"
        ));
    }
    Ok(before_clean && after_triggered)
}

/// Verify cold-start `< 4`-doc corpus behavior (`DF-314-23`): single-word body collisions and
/// unrelated OOD prompts abstain cleanly while valid code-token and multi-term queries recall.
fn verify_cold_start_small_corpus_recall(
    embedder: Arc<dyn Embedder>,
    diagnostics: &mut Vec<String>,
) -> Result<bool, String> {
    let tmp = TempEvalWorkspace::new("recall-e2e-cold-start")?;
    let engine = open_eval_engine(&tmp.path, embedder, "cold-start")?;
    let ns = "ws:layer1-cold-start";
    let att = ApprovalAttestation::TtyPin {
        reviewer_id: "layer1-cold-start".to_string(),
        pin_nonce_hash: "layer1-cold-start-pin".to_string(),
    };
    let seeds = [
        (
            "ADR-COLD-MIGRATE",
            "Database Migration Rollback Safety",
            "## Decision\n\n1. Never drop production columns without a verified rollback script or calling run_migration_raw inside a transaction.",
        ),
        (
            "ADR-COLD-TLS",
            "Mutual TLS Certificate Pinning",
            "## Decision\n\n1. Verify certificate rotation windows and mutual TLS handshake pinning before accepting upstream gRPC traffic.",
        ),
    ];
    for (uid, title, body) in seeds {
        let node = NewNode {
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Some(Sensitivity::Public),
            model_id: None,
            valid_from: "2026-12-01T00:00:00Z".to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(180),
            created_at: "2026-12-01T00:00:00Z".to_string(),
        };
        engine
            .insert_node_attested(&node, &att)
            .map_err(|e| format!("cold-start seed `{uid}` failed: {e}"))?;
    }

    let recall_uids = |query: &str| -> Result<Vec<String>, String> {
        let req = RecallRequest {
            query,
            namespace: ns,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 1200,
            now_iso_opt: Some("2026-12-06T00:00:00Z"),
        };
        let resp = engine
            .recall_context_for_paths(&req, &[])
            .map_err(|e| format!("cold-start query `{query}` failed: {e}"))?;
        Ok(resp.active_hits.into_iter().map(|h| h.uid).collect())
    };

    let mut all_ok = true;
    for ood in [
        "please review script formatting",
        "help debug this bash script",
        "check weather coffee recipe",
    ] {
        let got = recall_uids(ood)?;
        if !got.is_empty() {
            all_ok = false;
            diagnostics.push(format!("cold-start (<4 docs) OOD `{ood}` leaked: {got:?}"));
        }
    }
    for (query, expected_uid) in [
        (
            "how should run_migration_raw handle production columns",
            "ADR-COLD-MIGRATE",
        ),
        ("Mutual TLS certificate rotation pinning", "ADR-COLD-TLS"),
    ] {
        let got = recall_uids(query)?;
        if !got.iter().any(|uid| uid == expected_uid) {
            all_ok = false;
            diagnostics.push(format!(
                "cold-start (<4 docs) query `{query}` missed `{expected_uid}`, got {got:?}"
            ));
        }
    }
    Ok(all_ok)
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
            active_passage_vecs
                .push((seed.uid.clone(), embedder.embed_passage(&seed.title, &body)));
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

    let max_passage_cosine = |q_text: &str| -> f64 {
        let qv = embedder.embed_query(q_text);
        active_passage_vecs
            .iter()
            .map(|(_, pv)| {
                qv.iter()
                    .zip(pv.iter())
                    .map(|(&a, &b)| (a as f64) * (b as f64))
                    .sum::<f64>()
            })
            .fold(0.0f64, f64::max)
    };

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
        let (_, rep) = recall_and_render(&engine, &req, &q.active_paths, nonce, &q.id)?;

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
            } else {
                diagnostics.push(format!(
                    "{}: missed expected_uids {:?} in top-5 (got {:?}, top_cos={top_cos:.4})",
                    q.id, q.expected_uids, rep.rendered_active_uids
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
