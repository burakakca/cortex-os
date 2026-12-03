//! Node metadata stripping, markdown cleanup, and query-aware sentence splitting
//! split from `bpe_budget.rs`.

#![forbid(unsafe_code)]

use super::clause_extract::extract_short_colon_prefix_bounded;
use super::query_rank::score_text_with_term_weights;
use std::collections::HashMap;

fn is_metadata_yaml_key_line(trimmed: &str) -> bool {
    trimmed.starts_with("path_globs:") || trimmed.starts_with("risk_tags:")
}

/// Strip canonical `path_globs:` and `risk_tags:` YAML header/trailer blocks (inline `[...]` or
/// indented bullet lists) from a stored node body so recall envelopes and summaries surface actual
/// architectural decision prose rather than file-glob metadata (`Wave 1 / DF-A`).
pub fn strip_node_metadata_headers(raw: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut in_meta_block = false;

    for raw_line in raw.lines() {
        let trimmed = raw_line.trim();
        if in_meta_block {
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with("- ") {
                continue;
            }
            in_meta_block = false;
        }
        if is_metadata_yaml_key_line(trimmed) {
            let after_colon = trimmed.split_once(':').map_or("", |(_, v)| v.trim());
            if after_colon.is_empty() {
                in_meta_block = true;
            }
            continue;
        }
        kept.push(raw_line);
    }

    let cleaned = kept.join("\n").trim().to_string();
    if cleaned.is_empty() {
        raw.trim().to_string()
    } else {
        cleaned
    }
}

pub(super) fn is_boilerplate_adr_bullet(trimmed: &str) -> bool {
    let low = trimmed.to_ascii_lowercase();
    low.starts_with("- **lifecycle:**")
        || low.starts_with("- **steelman:**")
        || low.starts_with("- **status:**")
}

pub(super) fn is_decision_heading(trimmed: &str) -> bool {
    if !trimmed.starts_with("## ") {
        return false;
    }
    let title = trimmed[3..].trim().to_ascii_lowercase();
    title == "decision"
        || title.starts_with("decision ")
        || title.starts_with("decision:")
        || title == "decisions"
        || title == "decision outcome"
        || title == "summary"
        || title == "executive summary"
        || title == "architecture decision"
        || title == "contract"
        || title == "invariants"
        || title == "rules"
        || title == "policy"
        || title == "karar"
        || title == "kararlar"
}

pub(super) fn strip_list_marker(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed.strip_prefix("- ").or_else(|| trimmed.strip_prefix("* ")) {
        return Some(rest.trim());
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i > 0 && i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1] == b' ' {
        return Some(trimmed[i + 2..].trim());
    }
    None
}

fn strip_markdown_bold_outside_backticks(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut in_backticks = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            in_backticks = !in_backticks;
            out.push('`');
            i += 1;
            continue;
        }
        if !in_backticks && i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'*' {
            i += 2;
            continue;
        }
        let ch = raw[i..].chars().next().expect("valid UTF-8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

pub(super) fn clean_clause_markdown(raw: &str) -> String {
    let no_bold = strip_markdown_bold_outside_backticks(raw);
    no_bold.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn split_complete_sentences(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let mut in_backticks = false;
    let mut paren_depth = 0usize;
    let mut i = 0usize;
    while i < chars.len() {
        let (bidx, ch) = chars[i];
        if ch == '`' {
            in_backticks = !in_backticks;
            i += 1;
            continue;
        }
        if !in_backticks {
            if matches!(ch, '(' | '（') {
                paren_depth = paren_depth.saturating_add(1);
                i += 1;
                continue;
            }
            if matches!(ch, ')' | '）') {
                paren_depth = paren_depth.saturating_sub(1);
                i += 1;
                continue;
            }
        }
        if in_backticks || paren_depth > 0 {
            i += 1;
            continue;
        }
        let is_cjk_end = matches!(ch, '。' | '！' | '？');
        let is_ascii_end = matches!(ch, '.' | '!' | '?')
            && (i + 1 == chars.len()
                || chars[i + 1].1.is_whitespace()
                || matches!(chars[i + 1].1, ')' | ']' | '"' | '\''));
        // Avoid splitting on version numbers (`v3.10.0`), decimals (`0.95`), filenames
        // (`policy.lock.json`), or inline numbered-list markers (`1. Foo > 2. Bar`, `DF-Q19`).
        let prev_is_digit = i > 0 && chars[i - 1].1.is_ascii_digit();
        let next_is_digit = i + 1 < chars.len() && chars[i + 1].1.is_ascii_digit();
        let next_is_alnum = i + 1 < chars.len() && chars[i + 1].1.is_alphanumeric();
        let is_list_number_dot = ch == '.'
            && prev_is_digit
            && i + 1 < chars.len()
            && chars[i + 1].1.is_whitespace()
            && {
                let mut j = i;
                let mut digits = 0usize;
                while j > 0 && chars[j - 1].1.is_ascii_digit() {
                    j -= 1;
                    digits += 1;
                }
                if (1..=2).contains(&digits) && (j == 0 || chars[j - 1].1.is_whitespace()) {
                    let mut k = j;
                    while k > 0 && chars[k - 1].1.is_whitespace() {
                        k -= 1;
                    }
                    k == 0
                        || matches!(
                            chars[k - 1].1,
                            ':' | '>'
                                | ';'
                                | ','
                                | '('
                                | '['
                                | '-'
                                | '–'
                                | '—'
                                | '/'
                                | '·'
                                | '|'
                                | '+'
                        )
                } else {
                    false
                }
            };
        let real_boundary = is_cjk_end
            || (is_ascii_end
                && !(ch == '.'
                    && ((prev_is_digit && next_is_digit) || next_is_alnum || is_list_number_dot)));
        if real_boundary {
            let end_byte = bidx + ch.len_utf8();
            let seg = text[start..end_byte].trim();
            if !seg.is_empty() {
                out.push(seg.to_string());
            }
            start = end_byte;
        }
        i += 1;
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        out.push(tail.to_string());
    }
    out
}

fn select_best_query_sentence<'a>(
    sentences: &'a [String],
    query_terms: &HashMap<String, f64>,
) -> Option<(usize, &'a str)> {
    if query_terms.is_empty() || sentences.len() <= 1 {
        return None;
    }
    let s0_score = score_text_with_term_weights(&sentences[0], query_terms);
    let mut best_idx = 0usize;
    let mut best_score = s0_score;
    for (idx, sent) in sentences.iter().enumerate().skip(1) {
        let s = score_text_with_term_weights(sent, query_terms);
        if s > best_score + 1e-9 {
            best_score = s;
            best_idx = idx;
        }
    }
    if best_idx > 0 && best_score >= 0.40 {
        Some((best_idx, sentences[best_idx].as_str()))
    } else {
        None
    }
}

/// Condense an overly long single normative clause to 1-2 complete sentences within
/// `preferred_max_bytes` so 3-5 distinct rules across subsections fit cleanly with zero mid-sentence `...`.
/// When `query_terms` is non-empty and a later sentence matches more strongly than sentence 0,
/// preserves the best-matching sentence (retaining any backtick-safe short leading `Label: ` prefix when it fits).
pub(super) fn condense_clause_on_sentence_boundary_for_query(
    clause: &str,
    preferred_max_bytes: usize,
    query_terms: &HashMap<String, f64>,
) -> String {
    if clause.len() <= preferred_max_bytes {
        return clause.to_string();
    }
    let sentences = split_complete_sentences(clause);
    if sentences.len() <= 1 {
        return clause.to_string();
    }
    if let Some((_, chosen)) = select_best_query_sentence(&sentences, query_terms) {
        if let Some(prefix_colon) = extract_short_colon_prefix_bounded(&sentences[0], 80)
            && !chosen.starts_with(prefix_colon.as_str())
        {
            let with_label = format!("{prefix_colon} {chosen}");
            if with_label.len() <= preferred_max_bytes {
                return with_label;
            }
        }
        return chosen.to_string();
    }
    let mut acc = String::new();
    for s in sentences {
        let candidate_len = if acc.is_empty() { s.len() } else { acc.len() + 1 + s.len() };
        if !acc.is_empty() && candidate_len > preferred_max_bytes {
            break;
        }
        if !acc.is_empty() {
            acc.push(' ');
        }
        acc.push_str(&s);
        if acc.len() >= preferred_max_bytes / 2 {
            break;
        }
    }
    if acc.is_empty() { clause.to_string() } else { acc }
}

pub(super) fn best_single_sentence_for_query(
    clause: &str,
    max_text_bytes: usize,
    query_terms: &HashMap<String, f64>,
) -> Option<String> {
    let sentences = split_complete_sentences(clause);
    if sentences.is_empty() {
        return None;
    }
    if let Some((_, chosen)) = select_best_query_sentence(&sentences, query_terms) {
        if let Some(prefix_colon) = extract_short_colon_prefix_bounded(&sentences[0], 80)
            && !chosen.starts_with(prefix_colon.as_str())
        {
            let with_label = format!("{prefix_colon} {chosen}");
            if with_label.len() <= max_text_bytes {
                return Some(with_label);
            }
        }
        if chosen.len() <= max_text_bytes {
            return Some(chosen.to_string());
        }
        // Never silently replace an oversized query-matched sentence with an unrelated `sentences[0]`.
        return None;
    }
    sentences.into_iter().next()
}

pub(super) fn best_fallback_clause_text_for_query(
    clause: &str,
    query_terms: &HashMap<String, f64>,
) -> String {
    let sentences = split_complete_sentences(clause);
    if let Some((_, chosen)) = select_best_query_sentence(&sentences, query_terms) {
        chosen.to_string()
    } else {
        clause.to_string()
    }
}

pub(super) fn is_markdown_table_or_rule(trimmed: &str) -> bool {
    trimmed.starts_with('|')
        || trimmed == "---"
        || trimmed == "***"
        || trimmed == "___"
        || trimmed.starts_with("```")
}
