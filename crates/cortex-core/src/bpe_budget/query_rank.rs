//! Language-agnostic intra-ADR IDF tokenization and query-guided clause ranking (`ADR-0008`)
//! split from `bpe_budget.rs`.

#![forbid(unsafe_code)]

use super::clause_extract::{StructuredClause, extract_structured_clauses};
use super::sentence::strip_node_metadata_headers;
use std::collections::{HashMap, HashSet};

/// Minimum scale-invariant weighted intra-ADR score for a clause to be promoted ahead of
/// section-breadth coverage (with normalized IDF in `[0, 1]`, guarantees NO single 3-char or
/// 4-5 char plain word can hijack ranking at any ADR size `N`, while code-shaped tokens,
/// rare 7+ char domain nouns, and corroborated multi-word matches promote cleanly).
const CLAUSE_QUERY_MATCH_FLOOR: f64 = 0.55;

fn has_camel_case_boundary(raw: &str) -> bool {
    let mut prev_lower = false;
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() && prev_lower {
            return true;
        }
        prev_lower = ch.is_ascii_lowercase();
    }
    false
}

fn push_camel_subtokens(raw: &str, out: &mut Vec<(String, bool)>) {
    if !has_camel_case_boundary(raw) {
        return;
    }
    let mut cur = String::new();
    let mut prev_lower = false;
    for ch in raw.chars() {
        if ch.is_ascii_uppercase() && prev_lower && cur.chars().count() >= 3 {
            out.push((crate::util::normalize_unicode_lower(&cur), false));
            cur.clear();
        }
        if ch.is_alphanumeric() {
            cur.push(ch);
            prev_lower = ch.is_ascii_lowercase();
        } else {
            if cur.chars().count() >= 3 {
                out.push((crate::util::normalize_unicode_lower(&cur), false));
            }
            cur.clear();
            prev_lower = false;
        }
    }
    if cur.chars().count() >= 3 {
        out.push((crate::util::normalize_unicode_lower(&cur), false));
    }
}

/// Language-agnostic (`ADR-0008`-compliant, zero static stop-words) token extractor that emits
/// `(normalized_token, is_code_shaped)` pairs preserving dotfiles (`.env`), compound identifiers
/// (`cortex-core` <-> `cortex_core`, `unsafe_code`), paths (`crates/cortex-sys`), qualified symbols
/// (`libc::getuid`), camelCase tokens (`StatelessZeroDb`), and Unicode words.
fn extract_distill_tokens(text: &str) -> Vec<(String, bool)> {
    let mut out: Vec<(String, bool)> = Vec::new();
    let push_tok = |out_vec: &mut Vec<(String, bool)>, tok: String, code: bool| {
        let min_chars = if code { 2 } else { 3 };
        if tok.chars().count() >= min_chars {
            out_vec.push((tok, code));
        }
    };

    for raw_chunk in text.split_whitespace() {
        let trimmed = raw_chunk.trim_matches(|c: char| {
            matches!(
                c,
                '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | '*' | ',' | ';' | ':' | '!'
                    | '?' | '<' | '>' | '#'
            )
        });
        let trimmed = trimmed.trim_end_matches('.');
        if trimmed.is_empty() {
            continue;
        }
        let norm_chunk = crate::util::normalize_unicode_lower(trimmed);

        // Preserve dotfiles like `.env`, `.env*`, `*.env*`, `.pem`, `.agents`.
        if let Some(after_dot) = norm_chunk.strip_prefix('.')
            && after_dot.chars().next().is_some_and(char::is_alphanumeric)
        {
            let dot_seg: String = after_dot
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                .collect();
            if !dot_seg.is_empty() {
                push_tok(&mut out, format!(".{dot_seg}"), true);
                push_tok(&mut out, dot_seg, false);
            }
        }

        // Preserve qualified/path/dotted code tokens (`libc::getuid`, `crates/cortex-sys`, `policy.lock.json`).
        let has_code_punct = trimmed.contains("::")
            || trimmed.contains('/')
            || trimmed
                .as_bytes()
                .windows(3)
                .any(|w| w[0].is_ascii_alphanumeric() && w[1] == b'.' && w[2].is_ascii_alphanumeric());
        if has_code_punct && norm_chunk.len() <= 80 {
            push_tok(&mut out, norm_chunk.clone(), true);
        }

        // Scan inner identifier spans (allowing `_` and `-` inside alnum runs, plus leading `.`).
        let mut span_raw = String::new();
        let flush_span = |raw: &str, out_vec: &mut Vec<(String, bool)>| {
            let s = raw.trim_matches(|c: char| c == '-' || c == '_');
            let s = s.trim_end_matches('.');
            if s.is_empty() {
                return;
            }
            let norm = crate::util::normalize_unicode_lower(s);
            if let Some(after_dot) = norm.strip_prefix('.')
                && after_dot.chars().next().is_some_and(char::is_alphanumeric)
            {
                let dot_clean: String = after_dot
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '-')
                    .collect();
                if !dot_clean.is_empty() {
                    if dot_clean.chars().count() + 1 >= 2 {
                        out_vec.push((format!(".{dot_clean}"), true));
                    }
                    if dot_clean.chars().count() >= 3 {
                        out_vec.push((dot_clean, false));
                    }
                }
                return;
            }

            let has_sep = s.contains('_') || s.contains('-');
            let has_digit = s.chars().any(|c| c.is_ascii_digit());
            let has_camel = has_camel_case_boundary(s);
            let is_code = has_sep || has_digit || has_camel;
            let canonical = if s.contains('-') {
                norm.replace('-', "_")
            } else {
                norm.clone()
            };
            let min_c = if is_code { 2 } else { 3 };
            if canonical.chars().count() >= min_c {
                out_vec.push((canonical, is_code));
            }
            if has_sep {
                for part in norm.split(['_', '-']) {
                    let part_has_digit = part.chars().any(|c| c.is_ascii_digit());
                    let p_min = if part_has_digit { 2 } else { 3 };
                    if part.chars().count() >= p_min {
                        out_vec.push((part.to_string(), part_has_digit));
                    }
                }
            }
            if has_camel {
                push_camel_subtokens(s, out_vec);
            }
        };

        let chars: Vec<char> = trimmed.chars().collect();
        for (idx, &ch) in chars.iter().enumerate() {
            let is_leading_dot = ch == '.'
                && span_raw.is_empty()
                && chars
                    .get(idx + 1)
                    .is_some_and(|next| next.is_alphanumeric());
            if ch.is_alphanumeric() || ch == '_' || ch == '-' || is_leading_dot {
                span_raw.push(ch);
            } else if !span_raw.is_empty() {
                flush_span(&span_raw, &mut out);
                span_raw.clear();
            }
        }
        if !span_raw.is_empty() {
            flush_span(&span_raw, &mut out);
        }
    }
    out
}

fn is_all_caps_acronym_raw(raw: &str) -> bool {
    let chars_count = raw.chars().count();
    (3..=6).contains(&chars_count)
        && raw.chars().any(|c| c.is_ascii_uppercase())
        && raw.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Extract `(is_code, is_upper_acronym)` per unique normalized token in `text` (`Step 4`).
/// Guarantees exact token-set parity with [`extract_distill_tokens`] (and therefore
/// [`collect_present_query_tokens`]) by only annotating acronym flags onto tokens already
/// emitted by `extract_distill_tokens`.
pub(crate) fn extract_distill_tokens_with_flags(text: &str) -> HashMap<String, (bool, bool)> {
    let mut map: HashMap<String, (bool, bool)> = HashMap::new();
    for (tok, is_code) in extract_distill_tokens(text) {
        map.entry(tok)
            .and_modify(|(prev_code, _)| *prev_code |= is_code)
            .or_insert((is_code, false));
    }
    for raw_word in text.split_whitespace() {
        for raw_seg in raw_word.split(|c: char| !c.is_alphanumeric()) {
            if is_all_caps_acronym_raw(raw_seg) {
                let norm = crate::util::normalize_unicode_lower(raw_seg);
                if let Some((_, prev_acr)) = map.get_mut(&norm) {
                    *prev_acr = true;
                }
            }
        }
    }
    map
}

/// Extract deterministically sorted per-whitespace-word deduplicated `(token, is_code, is_acronym)`
/// groups from `query`, preserving leading dotfiles (`.env`) and canonicalizing `-` -> `_` so
/// `"cortex-core cortex_core"` cannot double-count as two independent words (`Step 4`).
pub(crate) fn extract_query_word_token_groups(query: &str) -> Vec<Vec<(String, bool, bool)>> {
    let mut seen_words: HashSet<String> = HashSet::new();
    let mut groups: Vec<Vec<(String, bool, bool)>> = Vec::new();
    for raw_word in query.split_whitespace() {
        let trimmed = raw_word
            .trim_matches(|c: char| {
                matches!(
                    c,
                    '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | '*' | ',' | ';' | ':'
                        | '!' | '?' | '<' | '>' | '#'
                )
            })
            .trim_end_matches('.');
        let norm_word = crate::util::normalize_unicode_lower(trimmed).replace('-', "_");
        if norm_word.is_empty() || !seen_words.insert(norm_word) {
            continue;
        }
        let tok_map = extract_distill_tokens_with_flags(raw_word);
        if !tok_map.is_empty() {
            let mut items: Vec<(String, bool, bool)> = tok_map
                .into_iter()
                .map(|(t, (is_code, is_acr))| (t, is_code, is_acr))
                .collect();
            items.sort_by(|a, b| a.0.cmp(&b.0));
            groups.push(items);
        }
    }
    groups
}

/// Record which tokens from `query_tok_set` occur in `text` into `present` without allocating a
/// full per-document token `HashMap` across all tokens in `text` (`Step 4` Nit #3).
pub(crate) fn collect_present_query_tokens<'a>(
    text: &str,
    query_tok_set: &HashSet<&'a str>,
    present: &mut HashSet<&'a str>,
) {
    present.clear();
    if query_tok_set.is_empty() {
        return;
    }
    for (tok, _) in extract_distill_tokens(text) {
        if let Some(&qt) = query_tok_set.get(tok.as_str())
            && present.insert(qt)
            && present.len() == query_tok_set.len()
        {
            break;
        }
    }
}

/// Extract strictly normative `(section_headings, decision_clauses)` text (`###` headings and
/// `## Decision` clauses, or fallback rule prose when no `## Decision` exists) with `path_globs:`,
/// `risk_tags:`, `Scope boundary:`, `## Context`, and Markdown tables stripped (`Step 4`).
pub(crate) fn extract_normative_decision_headings_and_body(raw_body: &str) -> (String, String) {
    let cleaned = strip_node_metadata_headers(raw_body);
    let clauses = extract_structured_clauses(&cleaned);
    if clauses.is_empty() {
        return (String::new(), String::new());
    }
    let mut headings = String::new();
    let mut body = String::new();
    let mut last_sec: Option<usize> = None;
    for c in clauses {
        if last_sec != Some(c.section_idx) {
            last_sec = Some(c.section_idx);
            if !c.section_heading.is_empty() {
                if !headings.is_empty() {
                    headings.push(' ');
                }
                headings.push_str(&c.section_heading);
            }
        }
        if !body.is_empty() {
            body.push(' ');
        }
        body.push_str(&c.text);
    }
    (headings, body)
}

fn unique_token_map(text: &str) -> HashMap<String, bool> {
    let mut map: HashMap<String, bool> = HashMap::new();
    for (tok, is_code) in extract_distill_tokens(text) {
        map.entry(tok)
            .and_modify(|prev| *prev |= is_code)
            .or_insert(is_code);
    }
    map
}

pub(super) fn score_text_with_term_weights(text: &str, weights: &HashMap<String, f64>) -> f64 {
    if weights.is_empty() {
        return 0.0;
    }
    let toks = unique_token_map(text);
    let mut total = 0.0f64;
    for tok in toks.keys() {
        if let Some(&w) = weights.get(tok) {
            total += w;
        }
    }
    total
}

type ClauseTokenSets = (HashSet<String>, HashSet<String>);

/// Build intra-ADR IDF term weights for the query tokens (100% language-agnostic, zero static
/// stop-word lists per `ADR-0008`).
fn build_query_term_weights(
    clauses: &[StructuredClause],
    query: &str,
) -> (HashMap<String, f64>, Vec<ClauseTokenSets>) {
    let query_toks = unique_token_map(query);
    if query_toks.is_empty() || clauses.is_empty() {
        return (HashMap::new(), Vec::new());
    }

    let n = clauses.len();
    let mut df: HashMap<String, usize> = HashMap::new();
    let mut clause_code_flags: HashMap<String, bool> = HashMap::new();
    let mut per_clause_toks: Vec<(HashSet<String>, HashSet<String>)> = Vec::with_capacity(n);

    let mut heading_only_toks: HashSet<String> = HashSet::new();
    for clause in clauses {
        let body_map = unique_token_map(&clause.text);
        let head_map = unique_token_map(&clause.section_heading);
        // Compute document frequency strictly over clause bodies (never inflating DF from repeated
        // `###` section headings shared across 6-8 clauses of a single subsection).
        for (tok, is_code) in &body_map {
            clause_code_flags
                .entry(tok.clone())
                .and_modify(|prev| *prev |= *is_code)
                .or_insert(*is_code);
            *df.entry(tok.clone()).or_insert(0) += 1;
        }
        for (tok, is_code) in &head_map {
            clause_code_flags
                .entry(tok.clone())
                .and_modify(|prev| *prev |= *is_code)
                .or_insert(*is_code);
            heading_only_toks.insert(tok.clone());
        }
        per_clause_toks.push((
            body_map.into_keys().collect(),
            head_map.into_keys().collect(),
        ));
    }
    // Seed `df = 1` strictly AFTER the clause loop for heading-only tokens so clause order never
    // inflates a body-matched token's document frequency (`R2-2`).
    for tok in heading_only_toks {
        df.entry(tok).or_insert(1);
    }

    let denom = ((n as f64) + 1.0).ln().max(1e-9);
    let mut weights: HashMap<String, f64> = HashMap::new();
    for (qtok, q_is_code) in query_toks {
        let Some(&doc_freq) = df.get(&qtok) else {
            continue;
        };
        if doc_freq == 0 {
            continue;
        }
        let is_code = q_is_code || clause_code_flags.get(&qtok).copied().unwrap_or(false);
        // Zero out terms that appear in every single clause (zero discriminative power) or
        // high-frequency non-code function words (`df > 50%` when `N >= 4`) purely statistically.
        if n > 1 && doc_freq == n {
            continue;
        }
        if !is_code && n >= 4 && doc_freq * 10 > n * 5 {
            continue;
        }
        // Scale-invariant normalized IDF in `[0, 1]` so thresholds hold identically from `N=4` to `N=100`.
        let norm_idf = ((((n as f64) + 1.0) / ((doc_freq as f64) + 0.5)).ln() / denom).clamp(0.0, 1.0);
        let char_len = qtok.chars().count();
        let mult = if is_code {
            2.0
        } else if char_len <= 3 {
            0.35
        } else if char_len <= 5 {
            0.50
        } else if char_len == 6 {
            0.85
        } else {
            1.0
        };
        let w = norm_idf * mult;
        if w > 0.0 {
            weights.insert(qtok, w);
        }
    }

    (weights, per_clause_toks)
}

/// Build direct (non-DF-pruned) token weights for sentence-level condensation on an already-ranked
/// Stage-1 distilled body so primary query terms shared across all kept Stage-1 bullets are never
/// zeroed out (`Step 3` Stage-2 B1 fix).
pub(super) fn build_direct_query_term_weights(query: &str) -> HashMap<String, f64> {
    let mut weights = HashMap::new();
    for (qtok, is_code) in unique_token_map(query) {
        let char_len = qtok.chars().count();
        let w = if is_code {
            2.0
        } else if char_len <= 3 {
            0.35
        } else if char_len <= 5 {
            0.55
        } else if char_len == 6 {
            0.65
        } else {
            1.0
        };
        weights.insert(qtok, w);
    }
    weights
}

/// Rank extracted clauses for `query`:
/// 1. Query-matched clauses (`score >= CLAUSE_QUERY_MATCH_FLOOR`), sorted by `(score DESC, orig_idx ASC)`.
/// 2. Remaining clauses ordered by **section-breadth round-robin** across `###` subsections
///    (visiting unrepresented subsections first, then round-robin across all sections), ensuring
///    cross-lingual queries with zero lexical overlap still receive multi-section coverage.
pub(super) fn rank_clauses_for_query<'a>(
    clauses: &'a [StructuredClause],
    query: &str,
) -> (Vec<&'a StructuredClause>, HashMap<String, f64>) {
    if clauses.is_empty() {
        return (Vec::new(), HashMap::new());
    }

    let (weights, per_clause_toks) = build_query_term_weights(clauses, query);
    if clauses.len() == 1 {
        return (clauses.iter().collect(), weights);
    }
    let mut matched: Vec<(f64, usize, &'a StructuredClause)> = Vec::new();
    let mut unmatched: Vec<&'a StructuredClause> = Vec::new();

    if weights.is_empty() {
        unmatched.extend(clauses.iter());
    } else {
        for (idx, clause) in clauses.iter().enumerate() {
            let (body_toks, head_toks) = &per_clause_toks[idx];
            let mut score = 0.0f64;
            for (tok, &w) in &weights {
                if body_toks.contains(tok) {
                    score += w;
                } else if head_toks.contains(tok) {
                    score += w * 0.45;
                }
            }
            if score >= CLAUSE_QUERY_MATCH_FLOOR {
                matched.push((score, clause.orig_idx, clause));
            } else {
                unmatched.push(clause);
            }
        }
    }

    matched.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.cmp(&b.1))
    });

    let mut represented_sections: HashSet<usize> = HashSet::new();
    let mut ordered: Vec<&'a StructuredClause> = Vec::with_capacity(clauses.len());
    for (_, _, c) in matched {
        represented_sections.insert(c.section_idx);
        ordered.push(c);
    }

    // Group remaining clauses by section_idx preserving original document order.
    let mut section_order: Vec<usize> = Vec::new();
    let mut by_section: HashMap<usize, Vec<&'a StructuredClause>> = HashMap::new();
    for c in unmatched {
        by_section
            .entry(c.section_idx)
            .or_insert_with(|| {
                section_order.push(c.section_idx);
                Vec::new()
            })
            .push(c);
    }
    // Visit subsections NOT yet covered by query-matched clauses first.
    let mut prioritized_sections: Vec<usize> = section_order
        .iter()
        .copied()
        .filter(|s| !represented_sections.contains(s))
        .collect();
    prioritized_sections.extend(
        section_order
            .into_iter()
            .filter(|s| represented_sections.contains(s)),
    );

    let mut depth = 0usize;
    loop {
        let mut added_in_round = false;
        for &sec in &prioritized_sections {
            if let Some(list) = by_section.get(&sec)
                && let Some(&clause) = list.get(depth)
            {
                ordered.push(clause);
                added_in_round = true;
            }
        }
        if !added_in_round {
            break;
        }
        depth += 1;
    }

    (ordered, weights)
}
