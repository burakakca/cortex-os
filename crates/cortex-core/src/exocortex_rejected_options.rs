//! Direct-snapshot rejected-option Steelman recall across live RCU base and delta nodes
//! (`ADR-20261227-EB62D3`).
//!
//! Scans full raw ADR bodies directly from `ActiveSnapshot` (bypassing `StrictFilter` and
//! Stage-1 `## Decision` distillation) while enforcing namespace isolation, delta-over-base
//! masking, `H12` sensitivity egress walls, fail-closed live-superseder exclusion, fence-aware
//! Alternatives/MADR parsing, all-token workspace DF + scale-invariant smooth IDF anti-spam
//! gating, bi-directional `CONTESTED`/`REVIEW_DUE` framing, and strict sanitization/length caps.

#![forbid(unsafe_code)]

mod parse;

use self::parse::{ParsedRejectedOption, extract_rejected_options_from_body};
use crate::bpe_budget::truncate_utf8_word_boundary_ellipsis;
use crate::exocortex_matching::{
    WorkspaceTermDf, extract_specific_raw_tokens, is_domain_stopword, tokenize_domain_terms,
    tokens_morphologically_match,
};
use crate::exocortex_steelman_draft::{ValidatedDraftAdr, sanitize_single_line_label};
use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::retrieval::{collect_live_namespace_nodes, normalize_retrieval_egress};
use crate::schema::{EdgeRelation, NodeType};
use crate::util::{normalize_unicode_lower, parse_canonical_utc_sort_key};
use std::collections::HashSet;

/// Hard cap on rejected-option blind spots emitted per Steelman invocation.
pub const MAX_REJECTED_OPTION_BLIND_SPOTS: usize = 2;
/// Hard UTF-8 character cap for each rendered rejected-option blind-spot bullet.
pub const MAX_REJECTED_OPTION_BULLET_CHARS: usize = 180;

const MAX_REJECTED_OPTION_SCAN_NODES: usize = 512;
const MAX_QUERY_TERMS: usize = 64;
const MIN_NORMALIZED_SMOOTH_IDF: f64 = 0.60;

/// Return `true` iff `(namespace, target_uid)` has an active same-namespace incoming
/// `EdgeRelation::Supersedes` edge in `snap.adj_in` whose `src_uid` resolves to a live,
/// recallable, egress-allowed node in `snap` (ignoring self-loops).
///
/// Non-live (deprecated/vetoed) or `local_only`-hidden superseders never suppress visible
/// targets under non-local egress (`ADR-20261227-EB62D3`).
pub(crate) fn has_visible_active_superseder(
    snap: &ActiveSnapshot,
    namespace: &str,
    target_uid: &str,
    effective_egress: &str,
) -> bool {
    let Some(in_edges) = snap.adj_in.get(target_uid) else {
        return false;
    };
    in_edges.iter().any(|e| {
        e.namespace == namespace
            && e.relation == EdgeRelation::Supersedes
            && !e.src_uid.eq_ignore_ascii_case(target_uid)
            && snap
                .get_live_node_in_namespace(namespace, &e.src_uid)
                .is_some_and(|src| {
                    src.is_live_recallable()
                        && src.sensitivity.is_allowed_for_egress(effective_egress)
                })
    })
}

#[derive(Debug, Clone)]
struct QueryTermSpec {
    norm: String,
    is_code_or_acronym: bool,
    is_compound: bool,
    compound_parts: Vec<String>,
    ws_df: usize,
    opt_df: usize,
}

#[derive(Debug, Clone)]
struct ScoredOptionCandidate<'a> {
    node: &'a IndexedNode,
    option: ParsedRejectedOption,
    idf_sum: f64,
    matched_count: usize,
}

fn for_each_compound_token(text: &str, mut on_token: impl FnMut(&str) -> bool) {
    for raw in text.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != ':') {
        // Preserve double-dash CLI flags (`--force`, `--allow-domain`, `--no-db`) distinctly from
        // plain prose words (e.g. "in force"), preventing false conflation in workspace DF.
        if let Some(flag_body) = raw.strip_prefix("--") {
            let clean_body = flag_body.trim_end_matches(['_', '-', ':']);
            if clean_body.chars().count() >= 2
                && clean_body.chars().all(|c| c.is_alphanumeric() || c == '-' || c == '_')
                && clean_body.chars().any(char::is_alphabetic)
            {
                let norm = format!("--{}", normalize_unicode_lower(clean_body));
                if !on_token(&norm) {
                    return;
                }
                continue;
            }
        }
        if !(raw.contains('_') || raw.contains('-') || raw.contains("::")) {
            continue;
        }
        let trimmed = raw.trim_matches(['_', '-', ':']);
        if trimmed.chars().count() < 4 {
            continue;
        }
        if !(trimmed.contains('_') || trimmed.contains('-') || trimmed.contains("::")) {
            continue;
        }
        let part_count = trimmed
            .split(|c: char| !c.is_alphanumeric())
            .filter(|p| p.chars().count() >= 2)
            .count();
        if part_count < 2 {
            continue;
        }
        let norm = normalize_unicode_lower(trimmed);
        if !on_token(&norm) {
            return;
        }
    }
}

fn extract_compound_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for_each_compound_token(text, |norm| {
        if !out.iter().any(|existing: &String| existing == norm) {
            out.push(norm.to_string());
        }
        true
    });
    out
}

fn build_query_term_specs(
    query_text: &str,
    live_nodes_for_df: &[&IndexedNode],
    workspace_df: Option<&WorkspaceTermDf>,
) -> (Vec<QueryTermSpec>, usize) {
    let total_docs = workspace_df
        .map(|w| w.total_docs)
        .unwrap_or(live_nodes_for_df.len());
    let (code_tokens, acronyms) = extract_specific_raw_tokens(query_text);
    let mut specs: Vec<QueryTermSpec> = Vec::new();

    for comp in extract_compound_tokens(query_text) {
        if specs.len() >= MAX_QUERY_TERMS {
            break;
        }
        let parts: Vec<String> = comp
            .split(|c: char| !c.is_alphanumeric())
            .filter(|p| p.chars().count() >= 2 && !is_domain_stopword(p))
            .map(ToOwned::to_owned)
            .collect();
        specs.push(QueryTermSpec {
            norm: comp,
            is_code_or_acronym: true,
            is_compound: true,
            compound_parts: parts,
            ws_df: 0,
            opt_df: 0,
        });
    }

    let mut uncached_single_indices: Vec<usize> = Vec::new();
    for term in tokenize_domain_terms(query_text) {
        if specs.len() >= MAX_QUERY_TERMS {
            break;
        }
        if specs.iter().any(|s| s.norm == term) {
            continue;
        }
        let is_code =
            code_tokens.iter().any(|c| c == &term) || acronyms.iter().any(|a| a == &term);
        let ws_df_opt = workspace_df.and_then(|w| w.doc_freq_opt(&term));
        let idx = specs.len();
        if ws_df_opt.is_none() && total_docs >= 6 {
            uncached_single_indices.push(idx);
        }
        specs.push(QueryTermSpec {
            norm: term,
            is_code_or_acronym: is_code,
            is_compound: false,
            compound_parts: Vec::new(),
            ws_df: ws_df_opt.unwrap_or(0),
            opt_df: 0,
        });
    }

    populate_compound_ws_df(&mut specs, live_nodes_for_df);
    if !uncached_single_indices.is_empty() {
        populate_single_term_ws_df(&mut specs, &uncached_single_indices, live_nodes_for_df);
    }
    (specs, total_docs)
}

fn populate_compound_ws_df(specs: &mut [QueryTermSpec], live_nodes: &[&IndexedNode]) {
    let comp_indices: Vec<usize> = specs
        .iter()
        .enumerate()
        .filter_map(|(i, s)| s.is_compound.then_some(i))
        .collect();
    if comp_indices.is_empty() || live_nodes.is_empty() {
        return;
    }
    let mut found = vec![false; comp_indices.len()];
    for node in live_nodes {
        found.fill(false);
        let mut remaining = comp_indices.len();
        for slice in [node.title.as_str(), node.body.as_str()] {
            for_each_compound_token(slice, |tok| {
                for (pos, &spec_idx) in comp_indices.iter().enumerate() {
                    if !found[pos] && specs[spec_idx].norm == tok {
                        found[pos] = true;
                        specs[spec_idx].ws_df += 1;
                        remaining -= 1;
                    }
                }
                remaining > 0
            });
            if remaining == 0 {
                break;
            }
        }
    }
}

fn populate_single_term_ws_df(
    specs: &mut [QueryTermSpec],
    single_indices: &[usize],
    live_nodes: &[&IndexedNode],
) {
    if single_indices.is_empty() {
        return;
    }
    let mut seen = vec![false; single_indices.len()];
    for node in live_nodes {
        seen.fill(false);
        for slice in [node.title.as_str(), node.body.as_str()] {
            for raw_tok in slice.split(|c: char| !c.is_alphanumeric()) {
                if raw_tok.chars().count() < 2 {
                    continue;
                }
                let low = normalize_unicode_lower(raw_tok);
                for (pos, &idx) in single_indices.iter().enumerate() {
                    if !seen[pos] && tokens_morphologically_match(&specs[idx].norm, &low) {
                        seen[pos] = true;
                        specs[idx].ws_df += 1;
                    }
                }
            }
        }
    }
}

fn is_term_ubiquitous_in_workspace(spec: &QueryTermSpec, total_docs: usize) -> bool {
    if total_docs < 6 {
        return false;
    }
    if total_docs >= 10 {
        if spec.is_code_or_acronym {
            spec.ws_df * 10 > total_docs * 4
        } else {
            spec.ws_df * 10 > total_docs * 3
        }
    } else {
        spec.ws_df * 2 > total_docs
    }
}

fn is_term_ubiquitous_in_options(opt_df: usize, total_options: usize) -> bool {
    if total_options >= 8 {
        opt_df * 5 >= total_options * 2
    } else if total_options >= 5 {
        opt_df * 5 >= total_options * 3
    } else if total_options >= 3 {
        opt_df >= total_options
    } else {
        false
    }
}

fn normalized_smooth_idf(df: usize, total_docs: usize) -> f64 {
    if total_docs < 6 {
        return 1.0;
    }
    let n = total_docs as f64;
    let num = ((n + 1.0) / (df.max(1) as f64 + 1.0)).ln();
    let den = ((n + 1.0) / 2.0).ln();
    if den <= 0.0 {
        1.0
    } else {
        (num / den).clamp(0.0, 1.0)
    }
}

fn match_option_against_query(
    opt_match_text: &str,
    specs: &[QueryTermSpec],
    total_docs: usize,
    total_options: usize,
) -> Option<(f64, usize)> {
    let label_terms = tokenize_domain_terms(opt_match_text);
    if label_terms.is_empty() {
        return None;
    }
    let label_compounds = extract_compound_tokens(opt_match_text);
    let (label_code, label_acronyms) = extract_specific_raw_tokens(opt_match_text);

    let mut matched_indices: Vec<usize> = Vec::new();
    let mut covered_sub_terms: HashSet<String> = HashSet::new();
    let mut consumed_label_terms = vec![false; label_terms.len()];
    let mut has_domain_corroboration = false;

    for (idx, spec) in specs.iter().enumerate() {
        if is_term_ubiquitous_in_workspace(spec, total_docs)
            || is_term_ubiquitous_in_options(spec.opt_df, total_options)
        {
            continue;
        }
        if spec.is_compound {
            if label_compounds.iter().any(|lc| lc == &spec.norm) {
                matched_indices.push(idx);
                has_domain_corroboration = true;
                for part in &spec.compound_parts {
                    for (j, lt) in label_terms.iter().enumerate() {
                        if tokens_morphologically_match(part, lt) {
                            consumed_label_terms[j] = true;
                        }
                    }
                    covered_sub_terms.insert(part.clone());
                }
            }
            continue;
        }
        if covered_sub_terms
            .iter()
            .any(|part| tokens_morphologically_match(&spec.norm, part))
        {
            continue;
        }
        let Some((matched_pos, lt)) = label_terms
            .iter()
            .enumerate()
            .find(|(j, lt)| !consumed_label_terms[*j] && tokens_morphologically_match(&spec.norm, lt))
        else {
            continue;
        };
        consumed_label_terms[matched_pos] = true;
        for (j, other_lt) in label_terms.iter().enumerate() {
            if !consumed_label_terms[j] && tokens_morphologically_match(&spec.norm, other_lt) {
                consumed_label_terms[j] = true;
            }
        }
        let label_is_specific = spec.is_code_or_acronym
            || label_code.iter().any(|c| c == lt)
            || label_acronyms.iter().any(|a| a == lt)
            || spec.norm.chars().count() >= 8
            || lt.chars().count() >= 8;
        if label_is_specific {
            has_domain_corroboration = true;
        }
        matched_indices.push(idx);
    }

    let matched_count = matched_indices.len();
    if matched_count < 2 {
        return None;
    }
    let high_coverage = matched_count * 4 >= label_terms.len();
    if matched_count < 3 && !high_coverage && !has_domain_corroboration {
        return None;
    }
    let idf_sum: f64 = matched_indices
        .iter()
        .map(|&idx| normalized_smooth_idf(specs[idx].ws_df, total_docs))
        .sum();
    if total_docs >= 6 && (idf_sum / (matched_count as f64)) < MIN_NORMALIZED_SMOOTH_IDF {
        return None;
    }
    Some((idf_sum, matched_count))
}

fn truncate_strict_max_chars(raw: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    if raw.chars().count() <= max_chars {
        return raw.to_string();
    }
    if max_chars <= 3 {
        return raw.chars().take(max_chars).collect();
    }
    let cut = truncate_utf8_word_boundary_ellipsis(raw, max_chars - 3);
    if cut.chars().count() <= max_chars {
        cut
    } else {
        let mut s: String = raw.chars().take(max_chars - 3).collect();
        s.push_str("...");
        s
    }
}

fn format_rejected_option_bullet(
    snap: &ActiveSnapshot,
    namespace: &str,
    node: &IndexedNode,
    option: &ParsedRejectedOption,
    now_iso_opt: Option<&str>,
) -> String {
    let uid = sanitize_single_line_label(&node.uid, 40);
    let raw_label = sanitize_single_line_label(&option.label, 120);
    let lc = snap.node_lifecycle_for(
        namespace,
        &node.uid,
        &node.valid_from,
        node.review_horizon_days,
        now_iso_opt,
    );
    let is_contested = lc.contest_status.as_deref() == Some("contested");
    let is_review_due = lc.review_due;

    if is_contested || is_review_due {
        let tag = match (is_contested, is_review_due) {
            (true, true) => "CONTESTED; REVIEW_DUE",
            (true, false) => "CONTESTED",
            (false, true) => "REVIEW_DUE",
            (false, false) => unreachable!(),
        };
        let prefix = format!("[Rejected Option: {uid}] [{tag}] \"");
        let suffix = "\" — confirm if prior rejection still holds or merits revisiting.";
        let label_budget = MAX_REJECTED_OPTION_BULLET_CHARS
            .saturating_sub(prefix.chars().count() + suffix.chars().count())
            .max(12);
        let fitted_label = truncate_strict_max_chars(&raw_label, label_budget);
        return truncate_strict_max_chars(
            &format!("{prefix}{fitted_label}{suffix}"),
            MAX_REJECTED_OPTION_BULLET_CHARS,
        );
    }

    let prefix = format!("[Rejected Option: {uid}] Previously rejected \"");
    let clean_rationale = sanitize_single_line_label(&option.rationale, 90);
    let remaining = MAX_REJECTED_OPTION_BULLET_CHARS.saturating_sub(prefix.chars().count());
    if !clean_rationale.is_empty() && remaining >= 40 {
        let sep = "\" — ";
        let avail = remaining.saturating_sub(sep.chars().count());
        let label_cap = raw_label
            .chars()
            .count()
            .min(avail.saturating_mul(3) / 5)
            .max(16)
            .min(avail.saturating_sub(12));
        let fitted_label = truncate_strict_max_chars(&raw_label, label_cap);
        let rat_cap = avail.saturating_sub(fitted_label.chars().count());
        let fitted_rat = truncate_strict_max_chars(&clean_rationale, rat_cap);
        return truncate_strict_max_chars(
            &format!("{prefix}{fitted_label}{sep}{fitted_rat}"),
            MAX_REJECTED_OPTION_BULLET_CHARS,
        );
    }
    let suffix = "\" — confirm what changed before reviving.";
    let label_budget = MAX_REJECTED_OPTION_BULLET_CHARS
        .saturating_sub(prefix.chars().count() + suffix.chars().count())
        .max(12);
    let fitted_label = truncate_strict_max_chars(&raw_label, label_budget);
    truncate_strict_max_chars(
        &format!("{prefix}{fitted_label}{suffix}"),
        MAX_REJECTED_OPTION_BULLET_CHARS,
    )
}

fn populate_option_corpus_df(
    extracted: &[(&IndexedNode, Vec<ParsedRejectedOption>)],
    specs: &mut [QueryTermSpec],
) {
    for (_, opts) in extracted {
        for opt in opts {
            let l_terms = tokenize_domain_terms(&opt.match_text);
            let l_comps = extract_compound_tokens(&opt.match_text);
            for spec in specs.iter_mut() {
                let hit = if spec.is_compound {
                    l_comps.iter().any(|lc| lc == &spec.norm)
                } else {
                    l_terms
                        .iter()
                        .any(|lt| tokens_morphologically_match(&spec.norm, lt))
                };
                if hit {
                    spec.opt_df += 1;
                }
            }
        }
    }
}

fn select_top_rejected_option_matches<'a>(
    extracted: Vec<(&'a IndexedNode, Vec<ParsedRejectedOption>)>,
    specs: &[QueryTermSpec],
    total_docs: usize,
    total_options: usize,
) -> Vec<ScoredOptionCandidate<'a>> {
    let mut winners: Vec<ScoredOptionCandidate<'a>> = Vec::new();
    for (node, opts) in extracted {
        let mut best_for_adr: Option<ScoredOptionCandidate<'a>> = None;
        for opt in opts {
            if let Some((idf_sum, matched_count)) =
                match_option_against_query(&opt.match_text, specs, total_docs, total_options)
            {
                let replace = best_for_adr.as_ref().is_none_or(|prev| {
                    idf_sum > prev.idf_sum
                        || (idf_sum == prev.idf_sum && matched_count > prev.matched_count)
                });
                if replace {
                    best_for_adr = Some(ScoredOptionCandidate {
                        node,
                        option: opt,
                        idf_sum,
                        matched_count,
                    });
                }
            }
        }
        if let Some(best) = best_for_adr {
            winners.push(best);
        }
    }
    winners.sort_by(|a, b| {
        b.idf_sum
            .total_cmp(&a.idf_sum)
            .then_with(|| b.matched_count.cmp(&a.matched_count))
            .then_with(|| {
                let ka = parse_canonical_utc_sort_key(&a.node.valid_from);
                let kb = parse_canonical_utc_sort_key(&b.node.valid_from);
                kb.cmp(&ka)
            })
            .then_with(|| b.node.wal_seq.cmp(&a.node.wal_seq))
            .then_with(|| a.node.uid.cmp(&b.node.uid))
    });
    winners.truncate(MAX_REJECTED_OPTION_BLIND_SPOTS);
    winners
}

/// Scan active, egress-authorized ADR bodies directly from `snap` (bypassing `StrictFilter`)
/// and return up to [`MAX_REJECTED_OPTION_BLIND_SPOTS`] (`2`) sanitized bullets (`<= 180` chars)
/// warning when the proposal overlaps previously rejected alternatives (`ADR-20261227-EB62D3`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_rejected_option_blind_spots(
    snap: &ActiveSnapshot,
    namespace: &str,
    egress_mode: &str,
    decision_summary: &str,
    draft_opt: Option<&ValidatedDraftAdr>,
    now_iso_opt: Option<&str>,
    workspace_df: Option<&WorkspaceTermDf>,
) -> Vec<String> {
    let eff_egress = normalize_retrieval_egress(egress_mode);
    let live_all = collect_live_namespace_nodes(snap, namespace, eff_egress);
    if live_all.is_empty() {
        return Vec::new();
    }
    let query_text = match draft_opt {
        Some(d)
            if !d.sanitized_heading.is_empty()
                && !decision_summary.contains(&d.sanitized_heading) =>
        {
            format!("{} {}", decision_summary.trim(), d.sanitized_heading)
        }
        _ => decision_summary.trim().to_string(),
    };
    if query_text.is_empty() {
        return Vec::new();
    }

    let draft_uid_opt = draft_opt.map(|d| d.uid.as_str());
    let mut eligible_nodes: Vec<&IndexedNode> = live_all
        .iter()
        .copied()
        .filter(|n| {
            matches!(n.node_type, NodeType::Decision | NodeType::Axiom)
                && draft_uid_opt.is_none_or(|du| !n.uid.eq_ignore_ascii_case(du))
                && !has_visible_active_superseder(snap, namespace, &n.uid, eff_egress)
        })
        .collect();
    if eligible_nodes.is_empty() {
        return Vec::new();
    }
    eligible_nodes.sort_by(|a, b| {
        let ka = parse_canonical_utc_sort_key(&a.valid_from);
        let kb = parse_canonical_utc_sort_key(&b.valid_from);
        kb.cmp(&ka)
            .then_with(|| b.wal_seq.cmp(&a.wal_seq))
            .then_with(|| a.uid.cmp(&b.uid))
    });
    eligible_nodes.truncate(MAX_REJECTED_OPTION_SCAN_NODES);

    let (mut specs, total_docs) = build_query_term_specs(&query_text, &live_all, workspace_df);
    if specs.len() < 2 {
        return Vec::new();
    }

    let mut extracted: Vec<(&IndexedNode, Vec<ParsedRejectedOption>)> = Vec::new();
    let mut total_options = 0usize;
    for node in eligible_nodes {
        let opts = extract_rejected_options_from_body(&node.body);
        if !opts.is_empty() {
            total_options += opts.len();
            extracted.push((node, opts));
        }
    }
    if total_options == 0 {
        return Vec::new();
    }

    populate_option_corpus_df(&extracted, &mut specs);
    select_top_rejected_option_matches(extracted, &specs, total_docs, total_options)
        .into_iter()
        .map(|w| format_rejected_option_bullet(snap, namespace, w.node, &w.option, now_iso_opt))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{ApprovalAttestation, SqlitePool, insert_node_attested};
    use crate::exocortex::Constitution;
    use crate::exocortex_cognitive::{
        SteelmanChallengeOptions, SteelmanRequest, execute_steelman_challenge_with_options,
    };
    use crate::exocortex_matching::compute_workspace_term_df_from_snapshot;
    use crate::rcu::{IndexedEdge, IndexedNode, RcuIndex};
    use crate::retrieval::QueryLruCache;
    use crate::schema::{
        EdgeRecord, EpistemicStatus, NewNode, NodeRecord, Reversibility, Sensitivity, StageStatus,
    };
    use crate::tensor::{DeterministicEmbedder, Embedder};

    fn make_decision_node(
        ns: &str,
        rowid: i64,
        uid: &str,
        title: &str,
        body: &str,
        sens: Sensitivity,
        valid_from: &str,
    ) -> IndexedNode {
        IndexedNode::from_record(&NodeRecord {
            rowid_id: rowid,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: sens,
            model_id: "det".to_string(),
            rev_seq: 1,
            wal_seq: rowid,
            valid_from: valid_from.to_string(),
            valid_until: None,
            origin_trace_id: None,
            review_horizon_days: 180,
            change_reason: None,
            created_at: valid_from.to_string(),
            updated_at: valid_from.to_string(),
        })
    }

    fn make_supersedes_edge(ns: &str, id: &str, src: &str, dst: &str, seq: i64) -> EdgeRecord {
        EdgeRecord {
            edge_id: id.to_string(),
            namespace: ns.to_string(),
            src_uid: src.to_string(),
            dst_uid: dst.to_string(),
            relation: EdgeRelation::Supersedes,
            weight: 1.0,
            stage_status: StageStatus::Active,
            rev_seq: 1,
            wal_seq: seq,
            valid_from: "2026-12-01T00:00:00Z".to_string(),
            valid_until: None,
            change_reason: None,
            updated_at: "2026-12-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn cross_module_rejected_option_bypasses_strict_filter_and_delta_masks_base() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(32);
        let ns = "ws:rej-cross-mod";

        let billing_body = "## Decision\n\nUse static Rust policy structs.\n\n## Alternatives Considered\n\n1. **Integrate an external policy DSL (OPA / Cedar / CODEOWNERS parser):** Rejected — violates AX-003.\n\npath_globs: [\"crates/billing/**\"]\nrisk_tags: [\"security\"]\n";
        let vec = embedder.embed_passage("Billing RBAC", billing_body);
        {
            let conn = pool.acquire().expect("conn");
            let att = ApprovalAttestation::TestSynthetic {
                reviewer_id: "test".to_string(),
            };
            let rec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "ADR-BILLING-01".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: "Billing RBAC".to_string(),
                    body: billing_body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some(embedder.model_id().to_string()),
                    valid_from: "2026-12-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert");
            // Live in snap.delta (no compact called).
            rcu.upsert_node(Some(&conn), IndexedNode::from_record(&rec), vec.clone(), &rec.updated_at)
                .expect("upsert");
        }

        let mut constitution = Constitution::neutral_uncalibrated_fallback();
        constitution.axioms.clear();
        constitution.expertise_map.guardian_watch.clear();

        // Changed files point strictly to frontend (out of `crates/billing/**` StrictFilter scope).
        let resp = execute_steelman_challenge_with_options(
            &pool,
            None,
            &rcu,
            &embedder,
            None,
            &cache,
            &constitution,
            &SteelmanRequest {
                decision_summary: "Introduce an external OPA and Cedar policy DSL for frontend auth",
                reversibility: Reversibility::TwoWayDoor,
                namespace: ns,
                egress_mode: "cloud_llm",
            },
            &SteelmanChallengeOptions {
                changed_files: &["crates/frontend/auth.rs".to_string()],
                now_iso_opt: Some("2026-12-27T00:00:00Z"),
                ..SteelmanChallengeOptions::default()
            },
        )
        .expect("steelman");
        assert_eq!(resp.rejected_option_blind_spots.len(), 1, "{:?}", resp.rejected_option_blind_spots);
        assert!(resp.rejected_option_blind_spots[0].contains("ADR-BILLING-01"));
        assert!(resp.rejected_option_blind_spots[0].chars().count() <= MAX_REJECTED_OPTION_BULLET_CHARS);
        assert!(
            !resp.requires_explicit_rationale,
            "advisory rejected-option hit must not alter TwoWayDoor escalation"
        );

        // Compact into base snap.nodes, then downgrade to LocalOnly in snap.delta:
        // delta MUST mask stale Shareable/Public base slot under cloud_llm!
        assert!(rcu.compact(None).expect("compact"));
        let mut downgraded = make_decision_node(
            ns,
            99,
            "ADR-BILLING-01",
            "Billing RBAC",
            billing_body,
            Sensitivity::LocalOnly,
            "2026-12-02T00:00:00Z",
        );
        downgraded.wal_seq = 99;
        rcu.upsert_node(None, downgraded, vec, "2026-12-02T00:00:00Z")
            .expect("delta downgrade");

        let snap = rcu.load_snapshot();
        let cloud_hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "cloud_llm",
            "Introduce an external OPA and Cedar policy DSL",
            None,
            Some("2026-12-27T00:00:00Z"),
            None,
        );
        assert!(cloud_hits.is_empty(), "delta LocalOnly downgrade must mask base slot under cloud_llm: {cloud_hits:?}");

        let local_hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "strictly_local",
            "Introduce an external OPA and Cedar policy DSL",
            None,
            Some("2026-12-27T00:00:00Z"),
            None,
        );
        assert_eq!(local_hits.len(), 1, "strictly_local sees LocalOnly delta node: {local_hits:?}");
    }

    #[test]
    fn fail_closed_supersedes_namespace_and_h12_oracle_guards() {
        let rcu = RcuIndex::new("det");
        let ns = "ws:rej-sup";
        let other_ns = "ws:rej-other";
        let vec = vec![0.0f32; 384];
        let body = "## Decision\n\nKeep pure Rust.\n\n## Alternatives Considered\n\n1. **Embed Redis cluster for caching:** Rejected — external daemon overhead.\n";

        rcu.upsert_node(
            None,
            make_decision_node(ns, 1, "ADR-OLD", "Cache", body, Sensitivity::Shareable, "2026-06-01T00:00:00Z"),
            vec.clone(),
            "2026-06-01T00:00:00Z",
        )
        .unwrap();
        rcu.upsert_node(
            None,
            make_decision_node(other_ns, 2, "ADR-FOREIGN", "Foreign", body, Sensitivity::Public, "2026-06-01T00:00:00Z"),
            vec.clone(),
            "2026-06-01T00:00:00Z",
        )
        .unwrap();
        // LocalOnly superseder MUST NOT create an H12 suppression oracle under cloud_llm.
        rcu.upsert_node(
            None,
            make_decision_node(ns, 3, "ADR-LOC-SUP", "Secret Replacement", "## Decision\n\nPrivate.\n", Sensitivity::LocalOnly, "2026-11-01T00:00:00Z"),
            vec.clone(),
            "2026-11-01T00:00:00Z",
        )
        .unwrap();
        rcu.apply_edge_mutation(&make_supersedes_edge(ns, "E-LOC-SUP", "ADR-LOC-SUP", "ADR-OLD", 10));

        let snap1 = rcu.load_snapshot();
        let cloud_with_local_sup = scan_rejected_option_blind_spots(
            &snap1,
            ns,
            "cloud_llm",
            "Embed a Redis cluster for distributed caching",
            None,
            Some("2026-12-27T00:00:00Z"),
            None,
        );
        assert_eq!(cloud_with_local_sup.len(), 1, "local_only superseder must not suppress under cloud_llm");
        assert!(cloud_with_local_sup[0].contains("ADR-OLD"));
        assert!(!cloud_with_local_sup[0].contains("ADR-FOREIGN"));

        let local_with_local_sup = scan_rejected_option_blind_spots(
            &snap1,
            ns,
            "strictly_local",
            "Embed a Redis cluster for distributed caching",
            None,
            Some("2026-12-27T00:00:00Z"),
            None,
        );
        assert!(local_with_local_sup.is_empty(), "strictly_local sees local_only superseder and suppresses ADR-OLD");

        // Non-live (revoked/vetoed) superseder leaving an edge in adj_in MUST NOT suppress ADR-OLD.
        rcu.apply_edge_mutation(&make_supersedes_edge(ns, "E-DEAD-SUP", "ADR-VETOED-DEAD", "ADR-OLD", 11));
        let snap_dead = rcu.load_snapshot();
        assert_eq!(
            scan_rejected_option_blind_spots(
                &snap_dead,
                ns,
                "cloud_llm",
                "Embed a Redis cluster for distributed caching",
                None,
                Some("2026-12-27T00:00:00Z"),
                None,
            )
            .len(),
            1,
            "non-live superseder must fail closed and not suppress ADR-OLD"
        );

        // Live Shareable superseder cleanly suppresses zombie-active ADR-OLD under cloud_llm.
        rcu.upsert_node(
            None,
            make_decision_node(ns, 4, "ADR-PUB-SUP", "Public Replacement", "## Decision\n\nNew design.\n", Sensitivity::Shareable, "2026-12-01T00:00:00Z"),
            vec,
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        rcu.apply_edge_mutation(&make_supersedes_edge(ns, "E-PUB-SUP", "ADR-PUB-SUP", "ADR-OLD", 12));
        let snap2 = rcu.load_snapshot();
        let _keep: Option<&IndexedEdge> = snap2.edges_by_id.get("E-PUB-SUP");
        assert!(
            scan_rejected_option_blind_spots(
                &snap2,
                ns,
                "cloud_llm",
                "Embed a Redis cluster for distributed caching",
                None,
                Some("2026-12-27T00:00:00Z"),
                None,
            )
            .is_empty(),
            "live shareable superseder must suppress zombie-active ADR-OLD"
        );
    }

    #[test]
    fn parser_covers_adr0001_madr34_fences_trailers_and_adr20261224_1c58c2_non_regression() {
        // 1. Verbatim ADR-20261224-1C58C2 item 1 ("shipped regardless") MUST be excluded while
        //    real rejected items in the same section remain parsed.
        let adr_1c58c2 = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .expect("ws")
                .join("docs/adr/ADR-20261224-1C58C2-init-full-power-setup.md"),
        )
        .expect("read ADR-20261224-1C58C2");
        let opts_1c58c2 = extract_rejected_options_from_body(&adr_1c58c2);
        assert!(
            !opts_1c58c2
                .iter()
                .any(|o| o.label.to_ascii_lowercase().contains("documentation only")),
            "ADR-20261224-1C58C2 item 1 (shipped regardless) must be excluded: {opts_1c58c2:?}"
        );
        assert!(
            opts_1c58c2
                .iter()
                .any(|o| o.label.contains("Default `scip_sensitivity: shareable`")),
            "ADR-20261224-1C58C2 rejected items must still be extracted: {opts_1c58c2:?}"
        );

        // 2. ADR-0001 lowercase `## Alternatives considered` with bold period-inside-bold & trailing `Rejected.`
        let adr_0001 = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .expect("ws")
                .join("docs/adr/ADR-0001-cortex-upgrade.md"),
        )
        .expect("read ADR-0001");
        let opts_0001 = extract_rejected_options_from_body(&adr_0001);
        assert_eq!(opts_0001.len(), 3, "{opts_0001:?}");
        assert!(opts_0001[0].label.contains("cortex init --force"));

        // 3. MADR 3/4 deduplication, fence-aware `Chosen option:`, generic `### Option N`,
        //    stored `path_globs:` trailer termination, and rationale mentioning "chosen" still kept!
        let madr = "\
## Considered Options

* SQLite WAL embedded store
* External PostgreSQL cluster

## Decision Outcome

```markdown
Chosen option: \"External PostgreSQL cluster\", because fake inside fence!
```

Chosen option: \"SQLite WAL embedded store\", because zero external services.

## Pros and Cons of the Options

### SQLite WAL embedded store

* Good, because embedded
* Bad, because single writer

### External PostgreSQL cluster

* Good, because horizontal scaling
* Bad, because requires external daemon and network credentials

## Alternatives Considered

1. **Direct socket tunneling:** Rejected—rationale cites the chosen architecture and selected transport.

path_globs: [\"crates/db/**\"]
risk_tags: [\"storage\"]
";
        let madr_opts = extract_rejected_options_from_body(madr);
        assert_eq!(madr_opts.len(), 2, "must dedup Pros/Cons over Considered Options & exclude chosen: {madr_opts:?}");
        assert!(madr_opts.iter().all(|o| !o.label.contains("SQLite WAL")));
        let pg = madr_opts.iter().find(|o| o.label.contains("PostgreSQL")).expect("pg");
        assert!(pg.rationale.contains("external daemon"));
        let tun = madr_opts.iter().find(|o| o.label.contains("Direct socket")).expect("tun");
        assert!(!tun.rationale.contains("path_globs"), "trailer leaked: {}", tun.rationale);
    }

    #[test]
    fn all_token_workspace_df_blocks_sqlite_json_cli_spam_while_preserving_rare_matches() {
        let rcu = RcuIndex::new("det");
        let ns = "ws:rej-df";
        let vec = vec![0.0f32; 384];

        // Seed 12 ADRs that ALL mention SQLite, JSON, CLI, local_only.
        for i in 1..=12 {
            let body = if i == 1 {
                "## Decision\n\nUse SQLite JSON CLI with local_only defaults.\n\n## Alternatives Considered\n\n1. **Store raw JSON blobs in SQLite CLI tables for local_only cache:** Rejected — untyped.\n2. **Expose `--allow-domain` wildcard flag for sandbox egress:** Rejected — widens exfiltration.\n"
            } else {
                "## Decision\n\nStandard SQLite JSON CLI component preserving local_only defaults.\n"
            };
            rcu.upsert_node(
                None,
                make_decision_node(
                    ns,
                    i,
                    &format!("ADR-CORPUS-{i:02}"),
                    &format!("Component {i} SQLite JSON CLI"),
                    body,
                    Sensitivity::Public,
                    "2026-12-01T00:00:00Z",
                ),
                vec.clone(),
                "2026-12-01T00:00:00Z",
            )
            .unwrap();
        }
        let snap = rcu.load_snapshot();

        // Common tokens SQLite + JSON + CLI + local_only MUST NOT spam!
        let spam_q = "Add JSON output format to SQLite CLI local_only inspector";
        let spam_df = compute_workspace_term_df_from_snapshot(&snap, ns, "cloud_llm", spam_q);
        let spam_hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "cloud_llm",
            spam_q,
            None,
            Some("2026-12-27T00:00:00Z"),
            spam_df.as_ref(),
        );
        assert!(spam_hits.is_empty(), "ubiquitous SQLite/JSON/CLI/local_only must not spam: {spam_hits:?}");

        // Rare compound flag `--allow-domain` + `wildcard` MUST match cleanly!
        let rare_q = "Add --allow-domain wildcard egress flag to sandbox";
        let rare_df = compute_workspace_term_df_from_snapshot(&snap, ns, "cloud_llm", rare_q);
        let rare_hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "cloud_llm",
            rare_q,
            None,
            Some("2026-12-27T00:00:00Z"),
            rare_df.as_ref(),
        );
        assert_eq!(rare_hits.len(), 1, "rare compound flag + domain term must match: {rare_hits:?}");
        assert!(rare_hits[0].contains("ADR-CORPUS-01"));
    }

    #[test]
    fn contested_review_due_framing_sanitization_and_hard_caps() {
        let rcu = RcuIndex::new("det");
        let ns = "ws:rej-cap";
        let vec = vec![0.0f32; 384];

        for i in 1..=3 {
            let body = format!(
                "## Decision\n\nKeep embedded runtime {i}.\n\n## Alternatives Considered\n\n1. **Adopt GraphQL federation\u{202E}\u{00AD} <script> `gateway` mesh for ultra long architectural proposal label number {i} exceeding typical line widths:** Rejected — high latency.\n"
            );
            rcu.upsert_node(
                None,
                make_decision_node(
                    ns,
                    i,
                    &format!("ADR-CAP-{i}"),
                    &format!("Runtime {i}"),
                    &body,
                    Sensitivity::Public,
                    "2025-01-01T00:00:00Z", // review_due under 2026-12-27
                ),
                vec.clone(),
                "2025-01-01T00:00:00Z",
            )
            .unwrap();
        }
        rcu.upsert_node(
            None,
            make_decision_node(
                ns,
                4,
                "ADR-UNRELATED",
                "Blob Storage",
                "## Decision\n\nStore files locally.\n\n## Alternatives Considered\n\n1. **External S3 object bucket replication:** Rejected — network egress.\n",
                Sensitivity::Public,
                "2026-12-01T00:00:00Z",
            ),
            vec,
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        rcu.apply_epistemic_meta_mutation(&crate::schema_v6::AdrEpistemicMetaRecord {
            namespace: ns.to_string(),
            uid: "ADR-CAP-3".to_string(),
            assumptions: Vec::new(),
            revisit_if: Vec::new(),
            exclude_path_globs: Vec::new(),
            verified_by: Vec::new(),
            last_reviewed_at: None,
            contest_status: "contested".to_string(),
            contest_reason: Some("Latency improved".to_string()),
            revocation_kind: None,
            wal_seq: 50,
            updated_at: "2026-12-20T00:00:00Z".to_string(),
        });

        let snap = rcu.load_snapshot();
        let hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "cloud_llm",
            "Introduce GraphQL federation gateway mesh",
            None,
            Some("2026-12-27T00:00:00Z"),
            None,
        );
        assert_eq!(hits.len(), MAX_REJECTED_OPTION_BLIND_SPOTS, "must hard-cap to <= 2: {hits:?}");
        for b in &hits {
            assert!(
                b.chars().count() <= MAX_REJECTED_OPTION_BULLET_CHARS,
                "exceeded 180 chars ({}): {b}",
                b.chars().count()
            );
            assert!(!b.contains('\u{202E}') && !b.contains('\u{00AD}') && !b.contains('<') && !b.contains('`'));
            assert!(
                b.contains("merits revisiting"),
                "bi-directional trailing prompt must not be clipped: {b}"
            );
        }
        assert!(
            hits.iter().any(|b| b.contains("[CONTESTED; REVIEW_DUE]")),
            "contested + overdue ADR must show both tags: {hits:?}"
        );
    }

    #[test]
    fn rationale_inversion_neutral_madr_generic_h3_and_small_corpus_idf() {
        // 1. Generic `### Option 1` skips `* Good, because` and uses summary line for matching;
        //    neutral `## Considered Options` without `Chosen option:` requires explicit rejection.
        let body = "\
## Considered Options

* Unmarked neutral candidate alpha
* Marked beta: Rejected — too slow.

## Pros and Cons of the Options

### Option 1

* Good, because blazing fast
External Memcached daemon pool
* Bad, because requires external server

## Alternatives Considered

1. **Single C++ ONNX Runtime (ort) everywhere:** Rejected — breaks Apple Silicon CoreML Metal acceleration.
";
        let opts = extract_rejected_options_from_body(body);
        assert!(
            opts.iter().all(|o| !o.label.contains("Unmarked neutral")),
            "neutral option without Chosen option or rejection marker must be excluded: {opts:?}"
        );
        assert!(
            opts.iter().any(|o| o.label.contains("Marked beta")),
            "neutral option with explicit Rejected verdict must be kept: {opts:?}"
        );
        // Generic Option 1 without Chosen option and without explicit Rejected is also neutral.
        let body_with_chosen = format!("Chosen option: \"Embedded LRU\", because zero ops.\n\n{body}");
        let opts_chosen = extract_rejected_options_from_body(&body_with_chosen);
        let opt1 = opts_chosen.iter().find(|o| o.label == "Option 1").expect("Option 1");
        assert!(
            opt1.match_text.contains("External Memcached daemon pool"),
            "generic Option 1 must skip Good bullet and take summary line: {:?}",
            opt1.match_text
        );

        // 2. Rationale-inversion guard: proposing work on Apple Silicon CoreML Metal acceleration
        //    (mentioned ONLY in the rejection rationale, not the option label) MUST NOT trigger!
        let rcu = RcuIndex::new("det");
        let ns = "ws:rej-inv";
        let vec = vec![0.0f32; 384];
        rcu.upsert_node(
            None,
            make_decision_node(ns, 1, "ADR-ORT", "Runtime", body, Sensitivity::Public, "2026-12-01T00:00:00Z"),
            vec.clone(),
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        let snap = rcu.load_snapshot();
        let inv_hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "cloud_llm",
            "Optimize Apple Silicon CoreML Metal acceleration pipeline",
            None,
            Some("2026-12-27T00:00:00Z"),
            None,
        );
        assert!(
            inv_hits.is_empty(),
            "matching rationale-only chosen tech must not cause rationale-inversion false positive: {inv_hits:?}"
        );

        // 3. Small corpus (N = 7) normalized smooth IDF: rare pair (df=1..2) passes, ubiquitous
        //    pair (df=4/7 > 50%) and 2-char ubiquitous tokens (CI/UI) are pruned properly!
        for i in 2..=7 {
            let filler = "## Decision\n\nCI UI telemetry pipeline.\n";
            rcu.upsert_node(
                None,
                make_decision_node(ns, i, &format!("ADR-SM-{i}"), "CI UI", filler, Sensitivity::Public, "2026-12-01T00:00:00Z"),
                vec.clone(),
                "2026-12-01T00:00:00Z",
            )
            .unwrap();
        }
        let snap7 = rcu.load_snapshot();
        let rare_q = "Standardize on C++ ONNX Runtime ort across targets";
        let df7 = compute_workspace_term_df_from_snapshot(&snap7, ns, "cloud_llm", rare_q);
        assert!(df7.is_some());
        let rare_hits = scan_rejected_option_blind_spots(
            &snap7,
            ns,
            "cloud_llm",
            rare_q,
            None,
            Some("2026-12-27T00:00:00Z"),
            df7.as_ref(),
        );
        assert_eq!(rare_hits.len(), 1, "N=7 small corpus rare pair must pass normalized IDF: {rare_hits:?}");
    }

    #[test]
    fn real_repo_adr_corpus_smoke_non_regression_and_anti_spam() {
        let ws = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let adr_dir = ws.join("docs/adr");
        let rcu = RcuIndex::new("det");
        let ns = "ws:real-corpus-rejected-options";
        let vec = vec![0.0f32; 384];
        let mut rowid = 1i64;

        let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(&adr_dir)
            .expect("read docs/adr")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
            .collect();
        paths.sort();

        for p in paths {
            let raw = std::fs::read_to_string(&p).expect("read adr");
            let Ok(parsed) = crate::md_sync::parse_markdown_adr(&raw) else {
                continue;
            };
            if parsed.frontmatter.epistemic_status != Some(EpistemicStatus::HumanVerified) {
                continue;
            }
            let Some(uid) = parsed.frontmatter.uid else {
                continue;
            };
            let title = parsed.frontmatter.title.unwrap_or_else(|| uid.clone());
            let sens = parsed.frontmatter.sensitivity.unwrap_or(Sensitivity::Public);
            let vf = parsed
                .frontmatter
                .valid_from
                .unwrap_or_else(|| "2026-12-01".to_string());
            rcu.upsert_node(
                None,
                make_decision_node(ns, rowid, &uid, &title, &parsed.body, sens, &vf),
                vec.clone(),
                "2026-12-27T00:00:00Z",
            )
            .unwrap();
            rowid += 1;
        }
        let snap = rcu.load_snapshot();

        // 1. Spam query with ubiquitous repo terms (SQLite, JSON, CLI, YAML, local_only) -> 0 hits!
        let spam_q = "Add JSON and YAML export options to SQLite CLI with local_only config";
        let spam_df = compute_workspace_term_df_from_snapshot(&snap, ns, "cloud_llm", spam_q);
        let spam_hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "cloud_llm",
            spam_q,
            None,
            Some("2026-12-27T00:00:00Z"),
            spam_df.as_ref(),
        );
        assert!(spam_hits.is_empty(), "ubiquitous repo terms must not spam across real corpus: {spam_hits:?}");

        // 2. ADR-20261224-1C58C2 item 1 ("Documentation only (manual setup procedure): Lowest risk
        //    and shipped regardless") MUST NOT fire!
        let doc_q = "Ship manual setup procedure documentation only for full power setup";
        let doc_df = compute_workspace_term_df_from_snapshot(&snap, ns, "cloud_llm", doc_q);
        let doc_hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "cloud_llm",
            doc_q,
            None,
            Some("2026-12-27T00:00:00Z"),
            doc_df.as_ref(),
        );
        assert!(
            doc_hits.iter().all(|h| !h.contains("ADR-20261224-1C58C2")),
            "ADR-20261224-1C58C2 shipped-regardless item must never fire: {doc_hits:?}"
        );

        // 3. Real cross-module rejected options DO fire cleanly!
        let opa_q = "Integrate an external OPA Cedar policy DSL for authorization";
        let opa_df = compute_workspace_term_df_from_snapshot(&snap, ns, "cloud_llm", opa_q);
        let opa_hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "cloud_llm",
            opa_q,
            None,
            Some("2026-12-27T00:00:00Z"),
            opa_df.as_ref(),
        );
        assert!(
            opa_hits.iter().any(|h| h.contains("ADR-0004")),
            "OPA/Cedar DSL proposal must recall ADR-0004 rejected option: {opa_hits:?}"
        );

        let upg_q = "Re-run cortex init --force during workspace upgrade";
        let upg_df = compute_workspace_term_df_from_snapshot(&snap, ns, "cloud_llm", upg_q);
        let upg_hits = scan_rejected_option_blind_spots(
            &snap,
            ns,
            "cloud_llm",
            upg_q,
            None,
            Some("2026-12-27T00:00:00Z"),
            upg_df.as_ref(),
        );
        assert!(
            upg_hits.iter().any(|h| h.contains("ADR-0001")),
            "init --force proposal must recall ADR-0001 lowercase Alternatives considered: {upg_hits:?}"
        );
    }

    #[test]
    fn parser_edge_cases_backtick_globs_madr_designators_subbullets_and_morph_dedup() {
        // 1. Bold label with `**` inside inline backticks (real sealed ADR-0010 pattern).
        let adr_0010 = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .expect("ws")
                .join("docs/adr/ADR-0010-exact-cortex-path-ssot-and-zero-collision-defaults.md"),
        )
        .expect("read ADR-0010");
        let opts_0010 = extract_rejected_options_from_body(&adr_0010);
        let blanket = opts_0010
            .iter()
            .find(|o| o.label.contains("Keep blanket"))
            .expect("ADR-0010 blanket lock option");
        assert!(
            blanket.label.contains("locks behind grants"),
            "bold closing scan must skip `**` inside backticked globs: {:?}",
            blanket
        );
        assert!(
            !blanket.rationale.contains("**"),
            "raw closing `**` must not leak into rationale: {:?}",
            blanket.rationale
        );

        // 2. MADR `Chosen option:` exclusion on generic `### Option 1` via match_text,
        //    `Option 1: <title>` list items, bare `## Options` H2, no-space `—`, and post-bold `(Chosen)`.
        let madr_cases = "\
## Options

* Option 1: SQLite WAL embedded store
* Option 2: External PostgreSQL cluster

## Decision Outcome

Chosen option: \"SQLite WAL embedded store\"—because zero external services.

## Pros and Cons of the Options

### Option 1

SQLite WAL embedded store
* Bad, because single writer

### Option 2: External PostgreSQL cluster

* Bad, because external daemon

## Alternatives Considered

- **Embedded LMDB** (Chosen): zero-copy reads.
- **Option Redis**
  - Rejected — breaks embedded SQLite WAL store.
- **Option Kafka**
  - Rejected — requires broker quorum.
- **Option 3: External ZooKeeper ensemble**
   - Rejected — heavyweight JVM coordination.

### Option 4

Rejected — breaks Apple Silicon CoreML acceleration.
";
        let opts = extract_rejected_options_from_body(madr_cases);
        assert!(
            opts.iter().all(|o| !o.label.contains("SQLite WAL") && o.label != "Option 1"),
            "chosen Option 1 must be excluded via match_text and Option N: prefix: {opts:?}"
        );
        assert!(
            opts.iter().all(|o| !o.label.contains("Embedded LMDB")),
            "post-bold (Chosen) tag must exclude option: {opts:?}"
        );
        assert!(
            opts.iter().all(|o| o.label != "Rejected"),
            "2-space/3-space nested sub-bullets must not spawn top-level Rejected options: {opts:?}"
        );
        assert!(
            opts.iter().any(|o| o.label.contains("External PostgreSQL cluster")),
            "Option 2 title must survive Option N: prefix parsing: {opts:?}"
        );
        let redis = opts.iter().find(|o| o.label == "Option Redis").expect("Option Redis");
        assert_eq!(redis.match_text, "Option Redis", "descriptive Option <word> must not be generic");
        assert!(redis.rationale.contains("breaks embedded SQLite"), "sub-bullet rationale preserved");
        assert!(opts.iter().any(|o| o.label == "Option Kafka"), "distinct Option <word> must not collide");
        let opt4 = opts.iter().find(|o| o.label == "Option 4").expect("Option 4");
        assert_eq!(
            opt4.match_text, "Option 4",
            "leading Rejected sentence must never become generic match_text: {:?}",
            opt4
        );

        // 3. `Chosen option: "Option 1"` excludes `### Option 1: SQLite WAL`.
        let chosen_id_body = "\
Chosen option: \"Option 1\", because embedded.

## Options

* Option 1: SQLite WAL embedded store
* Option 2: External ClickHouse cluster
";
        let id_opts = extract_rejected_options_from_body(chosen_id_body);
        assert_eq!(id_opts.len(), 1, "{id_opts:?}");
        assert!(id_opts[0].label.contains("ClickHouse"));

        // 4. Morphological double-counting guards in `match_option_against_query`:
        //    (a) compound `--allow-domain` + inflected single `"domains"` must NOT reach 2 matches;
        //    (b) query `"container ... containers"` against single label token `"container"` must NOT reach 2 matches.
        let rcu = RcuIndex::new("det");
        let ns = "ws:rej-morph";
        let vec = vec![0.0f32; 384];
        rcu.upsert_node(
            None,
            make_decision_node(
                ns,
                1,
                "ADR-MORPH",
                "Guards",
                "## Alternatives Considered\n\n1. **Expose `--allow-domain` flag:** Rejected — widens egress.\n2. **External container daemon:** Rejected — runtime overhead.\n",
                Sensitivity::Public,
                "2026-12-01T00:00:00Z",
            ),
            vec,
            "2026-12-01T00:00:00Z",
        )
        .unwrap();
        let snap = rcu.load_snapshot();
        assert!(
            scan_rejected_option_blind_spots(
                &snap,
                ns,
                "cloud_llm",
                "Use --allow-domain for domains",
                None,
                Some("2026-12-27T00:00:00Z"),
                None,
            )
            .is_empty(),
            "compound + inflected sub-part must not double-count to 2 matches"
        );
        assert!(
            scan_rejected_option_blind_spots(
                &snap,
                ns,
                "cloud_llm",
                "Add container runtime for containers",
                None,
                Some("2026-12-27T00:00:00Z"),
                None,
            )
            .is_empty(),
            "singular + plural query tokens must not double-count one label token"
        );
    }
}
