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

/// Iterate whitespace-delimited chunks on each line, tracking whether a chunk lies inside a
/// closed single-line backtick code span (matching exact opening/closing backtick run lengths per
/// CommonMark, skipping ```` ``` ```` code fences, and leaving unclosed backticks outside code
/// state so subsequent lines are never affected).
fn for_each_chunk_with_backtick_state(text: &str, mut f: impl FnMut(&str, bool)) {
    for line in text.lines() {
        let trimmed_line = line.trim_start();
        if trimmed_line.starts_with("```") {
            continue;
        }
        let bytes = line.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'`' {
                let run_start = i;
                while i < bytes.len() && bytes[i] == b'`' {
                    i += 1;
                }
                let run_len = i - run_start;
                let mut scan = i;
                let mut close_span = None;
                while scan < bytes.len() {
                    if bytes[scan] == b'`' {
                        let cstart = scan;
                        while scan < bytes.len() && bytes[scan] == b'`' {
                            scan += 1;
                        }
                        if scan - cstart == run_len {
                            close_span = Some((cstart, scan));
                            break;
                        }
                    } else {
                        scan += 1;
                    }
                }
                if let Some((cstart, cend)) = close_span {
                    for chunk in line[i..cstart].split_whitespace() {
                        f(chunk, true);
                    }
                    i = cend;
                } else {
                    for chunk in line[i..].split_whitespace() {
                        f(chunk, false);
                    }
                    break;
                }
                continue;
            }
            let next_bt = line[i..].find('`').map_or(bytes.len(), |r| i + r);
            for chunk in line[i..next_bt].split_whitespace() {
                f(chunk, false);
            }
            i = next_bt;
        }
    }
}

/// Language-agnostic (`ADR-0008`-compliant, zero static stop-words) token extractor that emits
/// `(normalized_token, is_code_shaped)` pairs preserving dotfiles (`.env`), CLI flags (`--base`,
/// `--accept-local`), backticked kebab-case code (`` `ast-grep` ``, `` `cortex-core` ``), compound
/// identifiers (`unsafe_code`), paths (`crates/cortex-sys`), qualified symbols (`libc::getuid`),
/// camelCase tokens (`StatelessZeroDb`), and Unicode words while keeping bare hyphenated prose
/// (`read-only`, `fail-closed`) non-code.
fn extract_distill_tokens(text: &str) -> Vec<(String, bool)> {
    let nfc = crate::util::nfc_cow(text);
    let mut out: Vec<(String, bool)> = Vec::new();
    let push_tok = |out_vec: &mut Vec<(String, bool)>, tok: String, code: bool| {
        let min_chars = if code { 2 } else { 3 };
        if tok.chars().count() >= min_chars {
            out_vec.push((tok, code));
        }
    };

    for_each_chunk_with_backtick_state(&nfc, |raw_chunk, in_bt| {
        let trimmed = raw_chunk.trim_matches(|c: char| {
            matches!(
                c,
                '`' | '\'' | '"' | '(' | ')' | '[' | ']' | '{' | '}' | '*' | ',' | ';' | ':' | '!'
                    | '?' | '<' | '>' | '#'
            )
        });
        let trimmed = trimmed.trim_end_matches('.');
        if trimmed.is_empty() {
            return;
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
            let is_cli_flag = raw.starts_with("--")
                && raw[2..]
                    .chars()
                    .next()
                    .is_some_and(char::is_alphabetic);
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

            if is_cli_flag && norm.chars().count() >= 2 {
                out_vec.push((format!("--{norm}"), true));
            }
            // Bare hyphenated prose (`read-only`, `fail-closed`, `salt-okunur`) and pure numbers
            // are NOT code tokens, while backticked kebab-case spans (`` `ast-grep` ``,
            // `` `ci-check` ``, `` `cortex-core` ``) and CLI flags retain code weighting.
            let has_underscore = s.contains('_');
            let has_sep = has_underscore || s.contains('-');
            let has_alnum_digit = s.chars().any(|c| c.is_ascii_digit())
                && s.chars().any(|c| c.is_ascii_alphabetic());
            let has_camel = has_camel_case_boundary(s);
            let is_backticked_kebab = in_bt && s.contains('-');
            let is_code = has_underscore || has_alnum_digit || has_camel || is_backticked_kebab;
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
                    let part_is_code = part.chars().any(|c| c.is_ascii_digit())
                        && part.chars().any(|c| c.is_ascii_alphabetic());
                    let p_min = if part_is_code { 2 } else { 3 };
                    if part.chars().count() >= p_min {
                        out_vec.push((part.to_string(), part_is_code));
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
            if ch.is_alphanumeric()
                || ch == '_'
                || ch == '-'
                || is_leading_dot
                || (!span_raw.is_empty() && crate::util::is_combining_mark(ch))
            {
                span_raw.push(ch);
            } else if !span_raw.is_empty() {
                flush_span(&span_raw, &mut out);
                span_raw.clear();
            }
        }
        if !span_raw.is_empty() {
            flush_span(&span_raw, &mut out);
        }
    });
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
    let nfc = crate::util::nfc_cow(text);
    let mut map: HashMap<String, (bool, bool)> = HashMap::new();
    for (tok, is_code) in extract_distill_tokens(&nfc) {
        map.entry(tok)
            .and_modify(|(prev_code, _)| *prev_code |= is_code)
            .or_insert((is_code, false));
    }
    for raw_word in nfc.split_whitespace() {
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
/// groups from `query`, preserving leading dotfiles (`.env`), CLI flags (`--base`), and backticked
/// kebab-case spans while canonicalizing `-` -> `_` so `"cortex-core cortex_core"` cannot
/// double-count as two independent words.
pub(crate) fn extract_query_word_token_groups(query: &str) -> Vec<Vec<(String, bool, bool)>> {
    let mut seen_words: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<Vec<(String, bool, bool)>> = Vec::new();
    for_each_chunk_with_backtick_state(query, |raw_word, in_bt| {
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
        if norm_word.is_empty() {
            return;
        }
        let wrapped;
        let input = if in_bt {
            wrapped = format!("`{raw_word}`");
            wrapped.as_str()
        } else {
            raw_word
        };
        let tok_map = extract_distill_tokens_with_flags(input);
        if tok_map.is_empty() {
            return;
        }
        if let Some(&idx) = seen_words.get(&norm_word) {
            let group = &mut groups[idx];
            for (t, (is_code, is_acr)) in tok_map {
                if let Some(existing) = group.iter_mut().find(|(et, _, _)| et == &t) {
                    existing.1 |= is_code;
                    existing.2 |= is_acr;
                } else {
                    group.push((t, is_code, is_acr));
                }
            }
            group.sort_by(|a, b| a.0.cmp(&b.0));
            return;
        }
        let mut items: Vec<(String, bool, bool)> = tok_map
            .into_iter()
            .map(|(t, (is_code, is_acr))| (t, is_code, is_acr))
            .collect();
        items.sort_by(|a, b| a.0.cmp(&b.0));
        seen_words.insert(norm_word, groups.len());
        groups.push(items);
    });
    // Deterministic specificity order: code-bearing words first, then longer compound words
    // before shorter subwords (`cortex-core` before `core`), then lexical tie-break.
    groups.sort_by(|a, b| {
        let a_code = a.iter().any(|(_, c, _)| *c);
        let b_code = b.iter().any(|(_, c, _)| *c);
        let a_max = a
            .iter()
            .map(|(t, _, _)| t.chars().count())
            .max()
            .unwrap_or(0);
        let b_max = b
            .iter()
            .map(|(t, _, _)| t.chars().count())
            .max()
            .unwrap_or(0);
        b_code
            .cmp(&a_code)
            .then_with(|| b_max.cmp(&a_max))
            .then_with(|| a.cmp(b))
    });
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
    let mut folded = String::with_capacity(32);
    for (tok, is_code) in extract_distill_tokens(text) {
        crate::util::fold_diacritics_for_fts_into(&tok, &mut folded);
        map.entry(folded.clone())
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

/// Strip exact case-insensitive mentions of `uid` (both `ADR-0022` and `ADR_0022` forms) from
/// `query` before ranking clauses inside that node's own body so self-citing clauses do not
/// falsely score as topic matches.
pub fn strip_self_uid_from_clause_query(query: &str, uid: &str) -> String {
    let uid_trim = uid.trim();
    if uid_trim.is_empty() || query.is_empty() {
        return query.to_string();
    }
    let norm_uid = uid_trim.to_ascii_lowercase();
    let alt_uid = norm_uid.replace('-', "_");
    let mut out = String::with_capacity(query.len());
    for raw_word in query.split_whitespace() {
        let stripped = raw_word
            .trim_matches(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
            .to_ascii_lowercase();
        if stripped == norm_uid || stripped == alt_uid {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(raw_word);
    }
    out
}

/// Rank extracted clauses for `query`:
/// 1. Query-matched clauses (`score >= CLAUSE_QUERY_MATCH_FLOOR`), sorted by `(score DESC, orig_idx ASC)`.
/// 2. Remaining clauses ordered by **section-breadth round-robin** across `###` subsections
///    (visiting unrepresented subsections first, then round-robin across all sections), ensuring
///    cross-lingual queries with zero lexical overlap still receive multi-section coverage.
#[cfg(test)]
pub(super) fn rank_clauses_for_query<'a>(
    clauses: &'a [StructuredClause],
    query: &str,
) -> (Vec<&'a StructuredClause>, HashMap<String, f64>) {
    let (ordered, weights, _) = rank_clauses_for_query_with_match_count(clauses, query);
    (ordered, weights)
}

/// Same as [`rank_clauses_for_query`], also returning the exact count of leading clauses that
/// scored at or above [`CLAUSE_QUERY_MATCH_FLOOR`] (separating query-matched clauses from
/// section-breadth round-robin backfill).
pub(super) fn rank_clauses_for_query_with_match_count<'a>(
    clauses: &'a [StructuredClause],
    query: &str,
) -> (Vec<&'a StructuredClause>, HashMap<String, f64>, usize) {
    if clauses.is_empty() {
        return (Vec::new(), HashMap::new(), 0);
    }

    let (weights, per_clause_toks) = build_query_term_weights(clauses, query);
    if clauses.len() == 1 {
        let matched_one = if weights.is_empty() {
            0
        } else {
            let (body_toks, head_toks) = &per_clause_toks[0];
            let mut score = 0.0f64;
            for (tok, &w) in &weights {
                if body_toks.contains(tok) {
                    score += w;
                } else if head_toks.contains(tok) {
                    score += w * 0.45;
                }
            }
            usize::from(score >= CLAUSE_QUERY_MATCH_FLOOR)
        };
        return (clauses.iter().collect(), weights, matched_one);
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

    let matched_len = matched.len();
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

    (ordered, weights, matched_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_clause(idx: usize, text: &str) -> StructuredClause {
        StructuredClause {
            orig_idx: idx,
            section_idx: 0,
            section_heading: String::new(),
            text: text.to_string(),
        }
    }

    #[test]
    fn fix4a_hyphenated_prose_is_not_code_while_real_code_identifiers_stay_code() {
        let map = extract_distill_tokens_with_flags(
            "Enforce read-only fail-closed human-readable salt-okunur 2026 rules for \
             unsafe_code ADR-0006 DOC-07 Tier-2A StatelessZeroDb .env libc::getuid \
             crates/cortex-sys policy.lock.json",
        );

        // Plain hyphenated prose and pure numbers must NOT receive `is_code = true` (2.0x).
        for prose in ["read_only", "fail_closed", "human_readable", "salt_okunur", "2026"] {
            let entry = map.get(prose).unwrap_or_else(|| panic!("missing token {prose}"));
            assert!(!entry.0, "hyphenated prose/number `{prose}` must have is_code = false");
        }

        // Genuine code tokens retain `is_code = true` (2.0x).
        for code in [
            "unsafe_code",
            "adr_0006",
            "doc_07",
            "tier_2a",
            "2a",
            "statelesszerodb",
            ".env",
            "libc::getuid",
            "crates/cortex-sys",
            "policy.lock.json",
        ] {
            let entry = map.get(code).unwrap_or_else(|| panic!("missing code token {code}"));
            assert!(entry.0, "genuine code token `{code}` must stay is_code = true");
        }
    }

    #[test]
    fn fix4a_ubiquitous_hyphenated_prose_is_df_pruned_and_outranked_by_rare_domain_terms() {
        // 5 clauses: 4 of 5 mention `read-only` (80% > 50% intra-ADR DF ceiling); only clause #3
        // mentions the rare domain noun `quorum` / code identifier `O_NOFOLLOW`.
        let clauses = vec![
            mk_clause(0, "Allow read-only shell inspection of standard source files."),
            mk_clause(1, "Preserve read-only access for non-secret workspace probes."),
            mk_clause(2, "Keep read-only diagnostics available under tamper lock."),
            mk_clause(3, "Require O_NOFOLLOW verification and quorum attestation on writes."),
            mk_clause(4, "Maintain read-only parity across all supported harnesses."),
        ];
        let (ranked, weights) = rank_clauses_for_query(&clauses, "read-only quorum O_NOFOLLOW");
        assert!(
            !weights.contains_key("read_only"),
            "read_only at 80% intra-ADR DF must be pruned when is_code = false: {weights:?}"
        );
        assert!(
            weights.get("o_nofollow").copied().unwrap_or(0.0)
                > weights.get("quorum").copied().unwrap_or(0.0),
            "rare code token must still outrank non-code noun: {weights:?}"
        );
        assert_eq!(
            ranked[0].orig_idx, 3,
            "rare domain/code clause must rank #1 ahead of ubiquitous read-only clauses"
        );

        // Direct query weights also cap hyphenated prose at `<= 1.0x` (never `2.0x`).
        let direct = build_direct_query_term_weights("read-only O_NOFOLLOW");
        assert!(
            direct.get("read_only").copied().unwrap_or(0.0) <= 1.0,
            "read_only must not get 2.0x in direct query weights: {direct:?}"
        );
        assert!(
            (direct.get("o_nofollow").copied().unwrap_or(0.0) - 2.0).abs() < 1e-9,
            "O_NOFOLLOW must keep 2.0x in direct query weights: {direct:?}"
        );
    }

    #[test]
    fn fix4a_query_word_token_groups_orders_compound_before_subword() {
        let groups = extract_query_word_token_groups("refactor core cortex-core");
        let pos_compound = groups
            .iter()
            .position(|g| g.iter().any(|(t, _, _)| t == "cortex_core"))
            .expect("compound group");
        let pos_sub = groups
            .iter()
            .position(|g| g.len() == 1 && g[0].0 == "core")
            .expect("subword group");
        assert!(
            pos_compound < pos_sub,
            "longer compound `cortex-core` must precede subword `core`: {groups:?}"
        );
    }

    #[test]
    fn cli_flags_and_backticked_kebab_spans_are_code_while_bare_prose_stays_non_code() {
        let map = extract_distill_tokens_with_flags(
            "Use --accept-local, --base, --superseded-by with `ast-grep`, `ci-check`, `cortex-core` in read-only fail-closed base mode.",
        );
        for code_tok in [
            "--accept-local",
            "--base",
            "--superseded-by",
            "ast_grep",
            "ci_check",
            "cortex_core",
        ] {
            let entry = map
                .get(code_tok)
                .unwrap_or_else(|| panic!("missing expected code token `{code_tok}`: {map:?}"));
            assert!(entry.0, "expected `{code_tok}` marked is_code = true");
        }
        for prose_tok in ["read_only", "fail_closed", "base"] {
            let entry = map
                .get(prose_tok)
                .unwrap_or_else(|| panic!("missing prose token `{prose_tok}`: {map:?}"));
            assert!(!entry.0, "plain prose `{prose_tok}` must stay is_code = false");
        }

        // Unclosed single backtick on a line must not poison subsequent lines.
        let unclosed = extract_distill_tokens_with_flags("broken `unclosed\nplain read-only text");
        assert!(
            !unclosed.get("read_only").map(|e| e.0).unwrap_or(false),
            "unclosed backtick on prior line must not mark next line as backticked code"
        );

        // Multi-backtick spans (``a ` b``, ``ast-grep``) match exact run lengths without inverting
        // subsequent inline code spans or prose.
        let multi = extract_distill_tokens_with_flags(
            "Use ``a ` b`` for read-only `foo-bar` and ``ast-grep`` checks",
        );
        assert!(
            !multi.get("read_only").map(|e| e.0).unwrap_or(false),
            "read-only outside multi-backtick span must remain non-code: {multi:?}"
        );
        assert!(
            multi.get("foo_bar").map(|e| e.0).unwrap_or(false),
            "single-backticked foo-bar after multi-backtick span must be is_code: {multi:?}"
        );
        assert!(
            multi.get("ast_grep").map(|e| e.0).unwrap_or(false),
            "double-backticked ast-grep must be is_code: {multi:?}"
        );

        // Repeat word where bare form precedes backticked form still merges `is_code = true`.
        let groups = extract_query_word_token_groups("check ast-grep using `ast-grep`");
        assert!(
            groups
                .iter()
                .flatten()
                .any(|(t, c, _)| t == "ast_grep" && *c),
            "backticked repeat word must merge is_code=true into existing group: {groups:?}"
        );
    }

    #[test]
    fn nfd_tokens_compose_before_splitting_and_ascii_queries_rank_diacritic_clauses() {
        let nfd_map = extract_distill_tokens_with_flags("O\u{0308}nbellek S\u{0327}ema");
        assert!(nfd_map.contains_key("önbellek"), "NFD önbellek shattered: {nfd_map:?}");
        assert!(nfd_map.contains_key("şema"), "NFD şema shattered: {nfd_map:?}");

        let clauses = vec![
            mk_clause(0, "Genel çalışma alanı kuralları."),
            mk_clause(1, "Önbellek düğüm şifre izolasyonu zorunludur."),
            mk_clause(2, "Standart sürüm yükseltme notları."),
        ];
        let (ranked, _) = rank_clauses_for_query(&clauses, "onbellek dugum sifre");
        assert_eq!(ranked[0].orig_idx, 1, "ASCII query must rank Turkish diacritic clause #1");

        // Non-precomposable lowercase Turkish `i\u{0307}` must not shatter tokens mid-word.
        let lowered_tr = "İSTANBUL İZOLASYON".to_lowercase();
        let tr_map = extract_distill_tokens_with_flags(&lowered_tr);
        assert!(tr_map.contains_key("istanbul"), "i\\u{{0307}} shattered istanbul: {tr_map:?}");
        assert!(tr_map.contains_key("izolasyon"), "i\\u{{0307}} shattered izolasyon: {tr_map:?}");
    }
}
