//! Helper types, envelope parsing, and standalone scenario verifiers for Layer 1 (`recall-e2e`).

#![forbid(unsafe_code)]

use super::super::TempEvalWorkspace;
use crate::xml_envelope::{
    RecallEnvelopeData, RecallNodeItem, RenderedEnvelopeReport, ReviewReminderItem,
    RevokedDecisionItem, render_cortex_context_xml_with_report_for_query,
};
use cortex_core::{
    ApprovalAttestation, CortexEngine, Embedder, EpistemicStatus, NewNode, NodeType, RecallRequest,
    Reversibility, Sensitivity, StageStatus,
};
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

#[derive(Debug, Deserialize)]
pub(super) struct RecallE2eCorpus {
    pub(super) corpus_id: String,
    pub(super) namespace: String,
    pub(super) token_budget: usize,
    pub(super) thresholds: RecallE2eThresholds,
    pub(super) adrs: Vec<RecallE2eAdrSeed>,
    pub(super) queries: Vec<RecallE2eQuery>,
}

#[derive(Debug, Deserialize)]
pub(super) struct RecallE2eThresholds {
    pub(super) min_decision_prose_ratio: f64,
    pub(super) max_path_globs_leaks: usize,
    pub(super) min_ood_abstention_rate: f64,
    pub(super) min_multi_adr_coverage_at_1200: f64,
    pub(super) min_mrr_at_5: f64,
    pub(super) min_ndcg_at_3: f64,
    pub(super) max_local_only_leaks: usize,
    #[serde(default = "default_min_expected_prose_hit_rate")]
    pub(super) min_expected_prose_hit_rate: f64,
    #[serde(default = "default_max_mid_sentence_truncation_rate")]
    pub(super) max_mid_sentence_truncation_rate: f64,
}

fn default_min_expected_prose_hit_rate() -> f64 {
    0.90
}

fn default_max_mid_sentence_truncation_rate() -> f64 {
    0.15
}

#[derive(Debug, Deserialize)]
pub(super) struct RecallE2eAdrSeed {
    pub(super) uid: String,
    pub(super) title: String,
    pub(super) sensitivity: String,
    pub(super) stage_status: String,
    pub(super) reversibility: String,
    pub(super) path_globs: Vec<String>,
    pub(super) risk_tags: Vec<String>,
    pub(super) scope_boundary: String,
    pub(super) context_repeat: usize,
    pub(super) context_paragraph: String,
    #[serde(default)]
    pub(super) decision_table: Vec<String>,
    pub(super) decision_clauses: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(super) struct RecallE2eQuery {
    pub(super) id: String,
    pub(super) bucket: String,
    pub(super) egress_mode: String,
    pub(super) query: String,
    #[serde(default)]
    pub(super) active_paths: Vec<String>,
    #[serde(default)]
    pub(super) expected_uids: Vec<String>,
    #[serde(default)]
    pub(super) expected_prose_substrings: Vec<String>,
    #[serde(default)]
    pub(super) expect_revoked: bool,
}

pub(super) fn parse_sensitivity(s: &str) -> Sensitivity {
    match s.trim().to_ascii_lowercase().as_str() {
        "public" => Sensitivity::Public,
        "shareable" => Sensitivity::Shareable,
        _ => Sensitivity::LocalOnly,
    }
}

pub(super) fn parse_stage(s: &str) -> StageStatus {
    match s.trim().to_ascii_uppercase().as_str() {
        "DEPRECATED" => StageStatus::Deprecated,
        "ARCHIVED" => StageStatus::Archived,
        _ => StageStatus::Active,
    }
}

pub(super) fn parse_reversibility(s: &str) -> Reversibility {
    if s.eq_ignore_ascii_case("one_way_door") {
        Reversibility::OneWayDoor
    } else {
        Reversibility::TwoWayDoor
    }
}

pub(super) fn build_realistic_adr_body(seed: &RecallE2eAdrSeed) -> String {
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

pub(super) fn extract_xml_node_bodies(xml: &str) -> Vec<String> {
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
pub(super) fn envelope_passes_tag_stripped_readability(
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
        let needle = format!("({})\n", crate::xml_envelope::escape_xml_text(file_path));
        if !plain.contains(needle.as_str()) {
            return false;
        }
    }
    true
}

pub(super) fn compute_ndcg_at_3(ranked_uids: &[String], expected_uids: &[String]) -> f64 {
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

pub(super) fn ratio_or(num: usize, den: usize, empty_default: f64) -> f64 {
    if den == 0 {
        empty_default
    } else {
        (num as f64) / (den as f64)
    }
}

pub(super) fn build_envelope_data_from_recall(
    resp: &cortex_core::RecallResponse,
) -> RecallEnvelopeData {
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
                valid_from: (!h.valid_from.trim().is_empty()).then(|| h.valid_from.clone()),
                review_due: h.review_due,
                amended_by: h.amended_by.clone(),
                conflicts_with: h.conflicts_with.clone(),
                last_reviewed_at: h.last_reviewed_at.clone(),
                contest_status: h.contest_status.clone(),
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
                revocation_kind: r.revocation_kind.clone(),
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

pub(super) fn open_eval_engine(
    dir: &Path,
    embedder: Arc<dyn Embedder>,
    label: &str,
) -> Result<CortexEngine, String> {
    CortexEngine::open_with_embedder(&dir.join("cortex.sqlite"), None, None, None, 2, embedder)
        .map_err(|e| format!("failed opening Layer 1 {label} engine: {e}"))
}

pub(super) fn recall_and_render(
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

/// Compute top cosine, per-expected-UID cosines, and corpus lower-median cosine across active
/// cloud-visible passages to enrich miss diagnostics.
pub(super) fn passage_cosine_stats(
    embedder: &dyn Embedder,
    active_passage_vecs: &[(String, Vec<f32>)],
    query: &str,
    expected_uids: &[String],
) -> (f64, Vec<(String, f64)>, Option<f64>) {
    let qv = embedder.embed_query(query);
    let mut all_scores: Vec<f64> = Vec::with_capacity(active_passage_vecs.len());
    let mut expected_scores: Vec<(String, f64)> = Vec::new();
    let mut top_cos = 0.0f64;
    for (uid, pv) in active_passage_vecs {
        let cos = qv
            .iter()
            .zip(pv.iter())
            .map(|(&a, &b)| (a as f64) * (b as f64))
            .sum::<f64>();
        if cos > top_cos {
            top_cos = cos;
        }
        if expected_uids.iter().any(|u| u == uid) {
            expected_scores.push((uid.clone(), cos));
        }
        all_scores.push(cos);
    }
    let bg_median = if all_scores.len() >= 6 {
        all_scores.sort_by(|a, b| a.total_cmp(b));
        Some(all_scores[(all_scores.len() - 1) / 2])
    } else {
        None
    };
    (top_cos, expected_scores, bg_median)
}

/// Verify `now_iso_opt` review-horizon triggering: before the 180-day horizon emits zero
/// `<review_reminders>`, while past the horizon sets `review_due=true` and emits `<review_reminders>`.
pub(super) fn verify_review_horizon_reminders(
    engine: &CortexEngine,
    corpus: &RecallE2eCorpus,
    nonce: &str,
    diagnostics: &mut Vec<String>,
) -> Result<bool, String> {
    let Some(probe_q) = corpus.queries.iter().find(|q| {
        q.bucket == "in_domain" && q.egress_mode == "cloud_llm" && !q.expected_uids.is_empty()
    }) else {
        diagnostics.push("review-horizon check skipped: no cloud_llm in_domain query".to_string());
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

/// Verify cold-start `< 4`-doc corpus behavior: single-word body collisions and unrelated OOD
/// prompts abstain cleanly while valid code-token and multi-term queries recall accurately.
pub(super) fn verify_cold_start_small_corpus_recall(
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
