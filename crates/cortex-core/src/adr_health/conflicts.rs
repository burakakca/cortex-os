//! Deterministic normative decision-clause physical-unit conflict detection
//! (`ADR_UNIT_PARAM_CONFLICT`) with zero static natural-language lexicons.

#![forbid(unsafe_code)]

use super::workspace_files::WorkspaceContext;
use super::{
    AdrHealthFinding, AdrHealthSeverity, CODE_ADR_UNIT_PARAM_CONFLICT, GlobExpansion,
    ParsedLocalAdr, adr_effective_globs_match_path, expand_normalized_glob,
    is_strict_normative_decision_heading,
};
use crate::bpe_budget::{
    extract_decision_clauses_with_heading, extract_distill_tokens_with_flags,
};
use crate::ugate::units::{CanonicalUnitParam, find_canonical_unit_spans, unit_params_conflict};
use crate::util::nfc_cow;
use std::collections::{BTreeSet, HashSet};

const MIN_SUBJECT_OVERLAP_COEFF: f64 = 0.45;
const MIN_TOKEN_CHARS: usize = 4;

pub struct UnitBearingClause {
    pub(crate) tokens: HashSet<String>,
    pub(crate) code_tokens: HashSet<String>,
    pub(crate) ms_values: BTreeSet<u64>,
    pub(crate) byte_values: BTreeSet<u64>,
}

fn is_ambiguous_unit_span(nfc: &str, start: usize, end: usize) -> bool {
    if start > nfc.len() || end > nfc.len() || start >= end {
        return true;
    }
    let slice = &nfc[start..end];
    // Skip spans embedded inside identifiers (`timeout_500ms`, `v2_64kb`).
    if let Some(prev) = nfc[..start].chars().next_back()
        && (prev.is_alphanumeric() || prev == '_')
    {
        return true;
    }
    if let Some(next) = nfc[end..].chars().next()
        && (next.is_alphanumeric() || next == '_')
    {
        return true;
    }
    // Skip right half of a numeric hyphenated range (`15-20ms`).
    if let Some(before) = nfc[..start].strip_suffix('-')
        && before.chars().next_back().is_some_and(|c| c.is_ascii_digit())
    {
        return true;
    }
    // Skip dimension shorthand like `3D` / `2D` (uppercase `D` immediately after digit).
    if let Some(prefix) = slice.strip_suffix('D')
        && !prefix.is_empty()
        && prefix.chars().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    false
}

/// Return `true` iff `(a, b)` represent the same nominal byte count across SI decimal
/// (`1000^k`) and IEC binary (`1024^k`) prefixes (e.g. `64 KB` vs `64 KiB`, `1.5 MB` vs `1.5 MiB`).
fn is_si_iec_same_nominal(a: u64, b: u64) -> bool {
    if a == b || a == 0 || b == 0 {
        return false;
    }
    let a128 = u128::from(a);
    let b128 = u128::from(b);
    for k in 1u32..=4 {
        let dec = 1000u128.pow(k);
        let bin = 1024u128.pow(k);
        if a128 * bin == b128 * dec || b128 * bin == a128 * dec {
            return true;
        }
    }
    false
}

fn is_si_iec_same_nominal_set(vals_a: &BTreeSet<u64>, vals_b: &BTreeSet<u64>) -> bool {
    vals_a.len() == vals_b.len()
        && vals_a
            .iter()
            .zip(vals_b.iter())
            .all(|(&va, &vb)| va == vb || is_si_iec_same_nominal(va, vb))
}

pub(super) fn extract_unit_bearing_clause_from_text(text: &str) -> Option<UnitBearingClause> {
    let nfc = nfc_cow(text);
    let raw_spans = find_canonical_unit_spans(&nfc);
    let spans: Vec<(usize, usize, CanonicalUnitParam)> = raw_spans
        .into_iter()
        .filter(|&(s, e, _)| !is_ambiguous_unit_span(&nfc, s, e))
        .collect();
    if spans.is_empty() {
        return None;
    }

    let mut ms_values = BTreeSet::new();
    let mut byte_values = BTreeSet::new();
    let mut stripped = String::with_capacity(nfc.len());
    let mut cursor = 0usize;
    for (start, end, param) in &spans {
        if *start >= cursor {
            stripped.push_str(&nfc[cursor..*start]);
            stripped.push(' ');
            cursor = *end;
        }
        match param.base_unit {
            "ms" => {
                ms_values.insert(param.base_value);
            }
            "B" => {
                byte_values.insert(param.base_value);
            }
            _ => {}
        }
    }
    if cursor < nfc.len() {
        stripped.push_str(&nfc[cursor..]);
    }

    if ms_values.is_empty() && byte_values.is_empty() {
        return None;
    }

    let token_map = extract_distill_tokens_with_flags(&stripped);
    let mut tokens = HashSet::new();
    let mut code_tokens = HashSet::new();
    for (tok, (is_code, _is_acr)) in token_map {
        if is_code || tok.chars().count() >= MIN_TOKEN_CHARS {
            if is_code {
                code_tokens.insert(tok.clone());
            }
            tokens.insert(tok);
        }
    }
    if tokens.is_empty() {
        return None;
    }
    Some(UnitBearingClause {
        tokens,
        code_tokens,
        ms_values,
        byte_values,
    })
}

pub(super) fn extract_unit_bearing_clauses(body: &str) -> Vec<UnitBearingClause> {
    let clauses =
        extract_decision_clauses_with_heading(body, is_strict_normative_decision_heading);
    clauses
        .iter()
        .filter_map(|clause| extract_unit_bearing_clause_from_text(&clause.text))
        .collect()
}

fn adr_supersedes_or_amends_other(a: &ParsedLocalAdr, b: &ParsedLocalAdr) -> bool {
    a.frontmatter
        .supersedes
        .iter()
        .chain(a.frontmatter.amends.iter())
        .any(|s| s.trim().eq_ignore_ascii_case(&b.uid))
        || b.frontmatter
            .supersedes
            .iter()
            .chain(b.frontmatter.amends.iter())
            .any(|s| s.trim().eq_ignore_ascii_case(&a.uid))
}

fn normalized_glob_literals(globs: &[String]) -> HashSet<String> {
    let mut set = HashSet::new();
    for g in globs {
        if let GlobExpansion::Patterns(pats) = expand_normalized_glob(g) {
            for p in pats {
                set.insert(p.to_ascii_lowercase());
            }
        }
    }
    set
}

fn adrs_have_overlapping_scope(
    a: &ParsedLocalAdr,
    b: &ParsedLocalAdr,
    matched_files_a: &HashSet<usize>,
    matched_files_b: &HashSet<usize>,
    globs_a: &HashSet<String>,
    globs_b: &HashSet<String>,
) -> bool {
    if a.path_globs.is_empty() || b.path_globs.is_empty() {
        return false;
    }
    if matched_files_a.iter().any(|idx| matched_files_b.contains(idx)) {
        return true;
    }
    globs_a.iter().any(|g| globs_b.contains(g))
}

pub fn clauses_share_subject(a: &UnitBearingClause, b: &UnitBearingClause) -> bool {
    let min_len = a.tokens.len().min(b.tokens.len());
    if min_len == 0 {
        return false;
    }
    let shared_count = a.tokens.iter().filter(|t| b.tokens.contains(*t)).count();
    let shared_code = a
        .code_tokens
        .iter()
        .filter(|t| b.code_tokens.contains(*t))
        .count();
    let overlap_coeff = (shared_count as f64) / (min_len as f64);
    (shared_count >= 2 || shared_code >= 1) && overlap_coeff >= MIN_SUBJECT_OVERLAP_COEFF
}

pub fn sets_conflict_for_dimension(
    base_unit: &'static str,
    vals_a: &BTreeSet<u64>,
    vals_b: &BTreeSet<u64>,
) -> bool {
    if vals_a.is_empty() || vals_b.is_empty() || !vals_a.is_disjoint(vals_b) {
        return false;
    }
    let params_a: Vec<CanonicalUnitParam> = vals_a
        .iter()
        .map(|&v| CanonicalUnitParam {
            base_unit,
            base_value: v,
        })
        .collect();
    let params_b: Vec<CanonicalUnitParam> = vals_b
        .iter()
        .map(|&v| CanonicalUnitParam {
            base_unit,
            base_value: v,
        })
        .collect();
    if !unit_params_conflict(&params_a, &params_b) {
        return false;
    }
    if base_unit == "B" && is_si_iec_same_nominal_set(vals_a, vals_b) {
        return false;
    }
    true
}

pub(super) fn format_unit_set(vals: &BTreeSet<u64>, unit: &str) -> String {
    vals.iter()
        .map(|v| format!("{v}{unit}"))
        .collect::<Vec<_>>()
        .join("/")
}

/// Detect deterministic conflicting duration (`ms`) and byte-size (`B`) normative decision clauses
/// across distinct active sealed ADRs with overlapping `path_globs`.
pub(crate) fn check_unit_param_conflicts(
    adrs: &[ParsedLocalAdr],
    ws_ctx: &WorkspaceContext,
    findings: &mut Vec<AdrHealthFinding>,
) {
    let active: Vec<&ParsedLocalAdr> = adrs.iter().filter(|a| a.is_active_sealed).collect();
    if active.len() < 2 {
        return;
    }

    let clauses_by_adr: Vec<Vec<UnitBearingClause>> = active
        .iter()
        .map(|a| extract_unit_bearing_clauses(&a.parsed_body))
        .collect();

    let matched_files_by_adr: Vec<HashSet<usize>> = active
        .iter()
        .enumerate()
        .map(|(idx, adr)| {
            if clauses_by_adr[idx].is_empty() || adr.path_globs.is_empty() {
                return HashSet::new();
            }
            ws_ctx
                .tracked_files
                .iter()
                .enumerate()
                .filter_map(|(fi, fp)| {
                    adr_effective_globs_match_path(
                        &adr.path_globs,
                        &adr.frontmatter.exclude_path_globs,
                        fp,
                    )
                    .then_some(fi)
                })
                .collect()
        })
        .collect();

    let glob_lits_by_adr: Vec<HashSet<String>> = active
        .iter()
        .enumerate()
        .map(|(idx, adr)| {
            if clauses_by_adr[idx].is_empty() {
                HashSet::new()
            } else {
                normalized_glob_literals(&adr.path_globs)
            }
        })
        .collect();

    for i in 0..active.len() {
        if clauses_by_adr[i].is_empty() {
            continue;
        }
        for j in (i + 1)..active.len() {
            if clauses_by_adr[j].is_empty() {
                continue;
            }
            let adr_a = active[i];
            let adr_b = active[j];
            if adr_a.uid.eq_ignore_ascii_case(&adr_b.uid)
                || adr_supersedes_or_amends_other(adr_a, adr_b)
            {
                continue;
            }
            if !adrs_have_overlapping_scope(
                adr_a,
                adr_b,
                &matched_files_by_adr[i],
                &matched_files_by_adr[j],
                &glob_lits_by_adr[i],
                &glob_lits_by_adr[j],
            ) {
                continue;
            }

            let mut emitted_ms = false;
            let mut emitted_bytes = false;

            for ca in &clauses_by_adr[i] {
                for cb in &clauses_by_adr[j] {
                    if !clauses_share_subject(ca, cb) {
                        continue;
                    }
                    if !emitted_ms && sets_conflict_for_dimension("ms", &ca.ms_values, &cb.ms_values)
                    {
                        emitted_ms = true;
                        findings.push(AdrHealthFinding {
                            code: CODE_ADR_UNIT_PARAM_CONFLICT.to_string(),
                            severity: AdrHealthSeverity::Warning,
                            uid: Some(adr_a.uid.clone()),
                            related_uid: Some(adr_b.uid.clone()),
                            path: Some(adr_a.rel_path.clone()),
                            message: format!(
                                "conflicting duration (ms) decision parameter on overlapping scope with `{}` ({} vs {})",
                                adr_b.uid,
                                format_unit_set(&ca.ms_values, "ms"),
                                format_unit_set(&cb.ms_values, "ms"),
                            ),
                        });
                    }
                    if !emitted_bytes
                        && sets_conflict_for_dimension("B", &ca.byte_values, &cb.byte_values)
                    {
                        emitted_bytes = true;
                        findings.push(AdrHealthFinding {
                            code: CODE_ADR_UNIT_PARAM_CONFLICT.to_string(),
                            severity: AdrHealthSeverity::Warning,
                            uid: Some(adr_a.uid.clone()),
                            related_uid: Some(adr_b.uid.clone()),
                            path: Some(adr_a.rel_path.clone()),
                            message: format!(
                                "conflicting byte-size (B) decision parameter on overlapping scope with `{}` ({} vs {})",
                                adr_b.uid,
                                format_unit_set(&ca.byte_values, "B"),
                                format_unit_set(&cb.byte_values, "B"),
                            ),
                        });
                    }
                    if emitted_ms && emitted_bytes {
                        break;
                    }
                }
                if emitted_ms && emitted_bytes {
                    break;
                }
            }
        }
    }
}

/// Detect deterministic conflicting duration (`ms`) and byte-size (`B`) normative decision clauses
/// between two ADR bodies, scanning at most `max_clauses` unit-bearing clauses per document.
pub(crate) fn find_unit_conflicts_between_bodies(
    draft_body: &str,
    peer_body: &str,
    max_clauses: usize,
) -> Vec<(&'static str, String)> {
    let clauses_a = extract_unit_bearing_clauses(draft_body);
    let clauses_b = extract_unit_bearing_clauses(peer_body);
    if clauses_a.is_empty() || clauses_b.is_empty() || max_clauses == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut emitted_ms = false;
    let mut emitted_bytes = false;
    for ca in clauses_a.iter().take(max_clauses) {
        for cb in clauses_b.iter().take(max_clauses) {
            if !clauses_share_subject(ca, cb) {
                continue;
            }
            if !emitted_ms && sets_conflict_for_dimension("ms", &ca.ms_values, &cb.ms_values) {
                emitted_ms = true;
                out.push((
                    "ms",
                    format!(
                        "{} vs {}",
                        format_unit_set(&ca.ms_values, "ms"),
                        format_unit_set(&cb.ms_values, "ms")
                    ),
                ));
            }
            if !emitted_bytes && sets_conflict_for_dimension("B", &ca.byte_values, &cb.byte_values)
            {
                emitted_bytes = true;
                out.push((
                    "B",
                    format!(
                        "{} vs {}",
                        format_unit_set(&ca.byte_values, "B"),
                        format_unit_set(&cb.byte_values, "B")
                    ),
                ));
            }
            if emitted_ms && emitted_bytes {
                return out;
            }
        }
    }
    out
}

/// Extract language-agnostic normative text across all 6 `NodeType` variants (`ADR-0008`,
/// `ADR-20261223-63CB25`):
/// - Strips stored `path_globs:` / `risk_tags:` metadata headers first.
/// - For `NodeType::Decision`, uses strict normative decision headings falling back to
///   `extract_structured_clauses` (zero English-only negative-heading denylists).
/// - For `Rule | Axiom | Convention | Gotcha | AntiPattern`, preserves `title + cleaned body`.
pub fn extract_normative_text_for_node(
    node_type: crate::schema::NodeType,
    title: &str,
    raw_body: &str,
) -> String {
    let cleaned = crate::bpe_budget::strip_node_metadata_headers(raw_body);
    let title_t = title.trim();
    if node_type == crate::schema::NodeType::Decision {
        let strict = extract_decision_clauses_with_heading(
            &cleaned,
            is_strict_normative_decision_heading,
        );
        let body_part = if !strict.is_empty() {
            strict
                .into_iter()
                .map(|c| c.text)
                .collect::<Vec<_>>()
                .join("\n")
        } else {
            let structured = crate::bpe_budget::extract_structured_clauses(&cleaned);
            if !structured.is_empty() {
                structured
                    .into_iter()
                    .map(|c| c.text)
                    .collect::<Vec<_>>()
                    .join("\n")
            } else {
                cleaned
            }
        };
        if title_t.is_empty() {
            body_part
        } else if body_part.trim().is_empty() {
            title_t.to_string()
        } else {
            format!("{title_t}\n{body_part}")
        }
    } else if title_t.is_empty() {
        cleaned
    } else if cleaned.trim().is_empty() {
        title_t.to_string()
    } else {
        format!("{title_t}\n{cleaned}")
    }
}

fn attach_title_subject_tokens(clause: &mut UnitBearingClause, title: &str) {
    if title.trim().is_empty() {
        return;
    }
    let nfc = nfc_cow(title);
    for (tok, (is_code, _)) in extract_distill_tokens_with_flags(&nfc) {
        if is_code || tok.chars().count() >= MIN_TOKEN_CHARS {
            if is_code {
                clause.code_tokens.insert(tok.clone());
            }
            clause.tokens.insert(tok);
        }
    }
}

/// Extract up to `max_clauses` unit-bearing clauses across all 6 `NodeType` variants while
/// retaining `title` subject tokens for heading-less `Decision` nodes and non-`Decision` nodes.
pub fn extract_unit_bearing_clauses_for_node(
    node_type: crate::schema::NodeType,
    title: &str,
    raw_body: &str,
    max_clauses: usize,
) -> Vec<UnitBearingClause> {
    if max_clauses == 0 {
        return Vec::new();
    }
    let cleaned = crate::bpe_budget::strip_node_metadata_headers(raw_body);
    if node_type == crate::schema::NodeType::Decision {
        let strict_decision = extract_decision_clauses_with_heading(
            &cleaned,
            is_strict_normative_decision_heading,
        );
        if !strict_decision.is_empty() {
            return strict_decision
                .into_iter()
                .filter_map(|c| {
                    let mut u = extract_unit_bearing_clause_from_text(&c.text)?;
                    attach_title_subject_tokens(&mut u, title);
                    Some(u)
                })
                .take(max_clauses)
                .collect();
        }
    }
    let mut clauses: Vec<UnitBearingClause> = crate::bpe_budget::extract_structured_clauses(&cleaned)
        .into_iter()
        .filter_map(|c| {
            let mut u = extract_unit_bearing_clause_from_text(&c.text)?;
            attach_title_subject_tokens(&mut u, title);
            Some(u)
        })
        .take(max_clauses)
        .collect();
    if clauses.is_empty() {
        let combined = format!("{title}\n{cleaned}");
        if let Some(c) = extract_unit_bearing_clause_from_text(&combined) {
            clauses.push(c);
        }
    }
    clauses
}

/// Detect conflicting physical-unit (`ms` / `B`) clauses across two pre-extracted clause slices
/// (shared by `consolidate` and `cortex_teach_rule`, preserving SI/IEC nominal equivalence).
pub fn find_unit_conflicts_for_clauses(
    clauses_a: &[UnitBearingClause],
    clauses_b: &[UnitBearingClause],
) -> Vec<(&'static str, String)> {
    if clauses_a.is_empty() || clauses_b.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut emitted_ms = false;
    let mut emitted_bytes = false;
    for ca in clauses_a {
        for cb in clauses_b {
            if !clauses_share_subject(ca, cb) {
                continue;
            }
            if !emitted_ms && sets_conflict_for_dimension("ms", &ca.ms_values, &cb.ms_values) {
                emitted_ms = true;
                out.push((
                    "ms",
                    format!(
                        "{} vs {}",
                        format_unit_set(&ca.ms_values, "ms"),
                        format_unit_set(&cb.ms_values, "ms")
                    ),
                ));
            }
            if !emitted_bytes && sets_conflict_for_dimension("B", &ca.byte_values, &cb.byte_values)
            {
                emitted_bytes = true;
                out.push((
                    "B",
                    format!(
                        "{} vs {}",
                        format_unit_set(&ca.byte_values, "B"),
                        format_unit_set(&cb.byte_values, "B")
                    ),
                ));
            }
            if emitted_ms && emitted_bytes {
                return out;
            }
        }
    }
    out
}

/// Convenience wrapper detecting unit conflicts between two nodes across all 6 `NodeType` variants.
pub fn find_unit_conflicts_for_nodes(
    node_type_a: crate::schema::NodeType,
    title_a: &str,
    body_a: &str,
    node_type_b: crate::schema::NodeType,
    title_b: &str,
    body_b: &str,
    max_clauses: usize,
) -> Vec<(&'static str, String)> {
    let ca = extract_unit_bearing_clauses_for_node(node_type_a, title_a, body_a, max_clauses);
    if ca.is_empty() {
        return Vec::new();
    }
    let cb = extract_unit_bearing_clauses_for_node(node_type_b, title_b, body_b, max_clauses);
    find_unit_conflicts_for_clauses(&ca, &cb)
}

/// Canonicalized verbatim equivalence key: NFC + Unicode lowercase + collapsed whitespace.
pub fn canonical_verbatim_normative_key(text: &str) -> String {
    let nfc = nfc_cow(text);
    nfc.to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Symmetric brace-expanded glob intersection backed by [`crate::maintainers::globs_overlap`].
pub fn globs_overlap_expanded(globs_a: &[String], globs_b: &[String]) -> bool {
    if globs_a.is_empty() || globs_b.is_empty() {
        return false;
    }
    let expand_all = |globs: &[String]| -> Vec<String> {
        let mut out = Vec::new();
        for g in globs {
            match expand_normalized_glob(g) {
                GlobExpansion::Patterns(list) => out.extend(list),
                GlobExpansion::Unverifiable => {
                    let trimmed = g.trim();
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_string());
                    }
                }
            }
        }
        out
    };
    let ea = expand_all(globs_a);
    let eb = expand_all(globs_b);
    ea.iter()
        .any(|ga| eb.iter().any(|gb| crate::maintainers::globs_overlap(ga, gb)))
}

#[cfg(test)]
mod node_unit_clause_tests {
    use super::*;
    use crate::schema::NodeType;

    #[test]
    fn structured_decision_without_decision_units_does_not_leak_context_or_alternatives_units() {
        let body = "## Context\n\nLegacy gateway timeout was 500ms.\n\n## Decision\n\nSwitch gateway to async queues with no synchronous timeout.\n\n## Alternatives Considered\n\nRejected 100ms timeout because retries spiked.\n";
        let clauses = extract_unit_bearing_clauses_for_node(
            NodeType::Decision,
            "Async Gateway Queues",
            body,
            32,
        );
        assert!(
            clauses.is_empty(),
            "structured Decision ADR with unit-free ## Decision must not fall through to ## Context / ## Alternatives (got {} clauses)",
            clauses.len()
        );

        // Heading-less Decision ADR still extracts units and attaches title subject tokens.
        let headingless = extract_unit_bearing_clauses_for_node(
            NodeType::Decision,
            "Gateway checkout timeout",
            "Limit checkout RPC timeout to 5000ms.",
            32,
        );
        assert_eq!(headingless.len(), 1);
    }
}
