//! Node metadata stripping, markdown cleanup, and query-aware sentence splitting
//! split from `bpe_budget.rs`.

#![forbid(unsafe_code)]

use super::colon_prefix::{compact_leading_intro_clause, nearest_colon_label_bounded};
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
    let Some((2, heading)) = crate::adr_frontmatter_lint::parse_atx_heading(trimmed) else {
        return false;
    };
    let title = heading.to_ascii_lowercase();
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

/// Strip one level of list marker, then repeatedly strip ONLY nested dash/star bullets
/// (`- - item`, `1. - item`) so no rendered clause ever re-emits a bare marker prefix like
/// `"- -"`. The repeat step deliberately stops at numbered markers: continuing to strip `N. `
/// would eat substantive content such as the year in `- 2024. The rollout began.`. Returns
/// `None` only when `trimmed` carries no marker at all.
pub(super) fn strip_list_markers_deep(trimmed: &str) -> Option<&str> {
    let mut current = strip_list_marker(trimmed)?;
    while let Some(rest) = current
        .strip_prefix("- ")
        .or_else(|| current.strip_prefix("* "))
    {
        current = rest.trim();
    }
    Some(current)
}

/// `true` when `trimmed` is a bare list marker with no content (`"-"`, `"*"`, `"+"`, `"- -"`,
/// `"3."`), i.e. an empty bullet that must never be distilled or passed through verbatim.
/// Horizontal rules (`---`, `***`, `___`) are NOT bare bullets (they are content separators and
/// are handled separately by `is_markdown_table_or_rule`).
pub(super) fn is_bare_bullet_marker(trimmed: &str) -> bool {
    let t = trimmed.trim();
    if t.is_empty() {
        return false;
    }
    // Pure horizontal rules (`---`, `***`, `___`: >= 3 identical rule chars, no spaces) are kept.
    let first = t.chars().next().unwrap_or(' ');
    if t.chars().count() >= 3
        && matches!(first, '-' | '*' | '_')
        && t.chars().all(|c| c == first)
    {
        return false;
    }
    if t
        .chars()
        .all(|c| matches!(c, '-' | '*' | '+' | '–' | '—' | ' '))
    {
        return true;
    }
    let stripped = t.trim_end_matches('.');
    !stripped.is_empty()
        && stripped.len() < t.len()
        && stripped.chars().all(|c| c.is_ascii_digit())
}

/// Drop bare bullet-marker lines (keeping ordinary blank paragraph breaks AND fenced code blocks)
/// so a non-ADR verbatim pass-through can never emit empty `- ` bullets
/// without eating `-` content lines inside ```` ``` ```` / `~~~` fences (e.g.
/// diffs, which commonly use `-`/`+` lines).
pub fn strip_bare_bullet_lines(text: &str) -> String {
    // Track the OPENING fence marker char: a `~~~` line inside a ```` ``` ```` block (or vice
    // versa) is content, not a fence close.
    let mut open_fence: Option<char> = None;
    text.lines()
        .filter(|line| {
            let trimmed = line.trim();
            let marker = if trimmed.starts_with("```") {
                Some('`')
            } else if trimmed.starts_with("~~~") {
                Some('~')
            } else {
                None
            };
            if let Some(m) = marker {
                match open_fence {
                    None => open_fence = Some(m),
                    Some(open) if open == m => open_fence = None,
                    Some(_) => {}
                }
                return true; // keep the fence markers themselves
            }
            if open_fence.is_some() {
                return true; // keep everything inside a fenced code block verbatim
            }
            !is_bare_bullet_marker(line) // outside fences: drop bare `- ` / `* ` bullets only
        })
        .collect::<Vec<_>>()
        .join("\n")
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

/// `true` when the `.` at `chars[i]` terminates a technical abbreviation (`vs.`, `etc.`, `e.g.`,
/// `U.S.`) rather than ending a sentence, preventing truncated fragments like `- Split Static vs.`.
fn dot_is_abbreviation(text: &str, chars: &[(usize, char)], i: usize) -> bool {
    let mut j = i;
    while j > 0 && (chars[j - 1].1.is_ascii_alphanumeric() || chars[j - 1].1 == '.') {
        j -= 1;
    }
    crate::util::is_technical_sentence_abbreviation(&text[chars[j].0..chars[i].0])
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
        let is_abbreviation_dot = ch == '.' && dot_is_abbreviation(text, &chars, i);
        // Do not split after code macro bangs (e.g. `include_bytes! (0 external weights)` or
        // `panic! (reason)`): macro identifiers or bangs followed by `(`/`[`/`{`/`,`/`;`/lowercase
        // are inline code tokens, not sentence terminators.
        let is_code_macro_bang = ch == '!' && {
            let mut next_non_ws = i + 1;
            while next_non_ws < chars.len() && chars[next_non_ws].1.is_whitespace() {
                next_non_ws += 1;
            }
            let followed_by_continuation = next_non_ws < chars.len()
                && (matches!(chars[next_non_ws].1, '(' | '[' | '{' | ',' | ';')
                    || chars[next_non_ws].1.is_ascii_lowercase());
            let mut prev = i;
            let mut has_code_sep = false;
            while prev > 0 && !chars[prev - 1].1.is_whitespace() {
                prev -= 1;
                if matches!(chars[prev].1, '_' | ':' | '/') {
                    has_code_sep = true;
                }
            }
            followed_by_continuation || (has_code_sep && next_non_ws < chars.len())
        };
        let real_boundary = is_cjk_end
            || (is_ascii_end
                && !is_code_macro_bang
                && !(ch == '.'
                    && ((prev_is_digit && next_is_digit)
                        || next_is_alnum
                        || is_list_number_dot
                        || is_abbreviation_dot)));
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
        if sent.starts_with('(') {
            continue;
        }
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
        if let Some(compacted) = compact_leading_intro_clause(clause)
            && compacted.len() <= preferred_max_bytes
        {
            return compacted;
        }
        return clause.to_string();
    }
    if let Some((_, chosen)) = select_best_query_sentence(&sentences, query_terms) {
        // Always keep the clause's own short label in front of a later chosen sentence: the
        // preference here is soft (an oversized `chosen` is returned anyway), and the packer's
        // hard `max_bytes` check + `best_single_sentence_for_query` retry (label first, then
        // bare) still enforce the budget.
        if let Some(prefix_colon) = nearest_colon_label_bounded(&sentences[0], 80)
            && !chosen.starts_with(prefix_colon.as_str())
        {
            return format!("{prefix_colon} {chosen}");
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
        if let Some(prefix_colon) = nearest_colon_label_bounded(&sentences[0], 80)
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
    let first = sentences.into_iter().next()?;
    if first.len() > max_text_bytes
        && let Some(compacted) = compact_leading_intro_clause(&first)
    {
        return Some(compacted);
    }
    Some(first)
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

/// Snap `normalized[..cut_byte]` to a clean UTF-8 word boundary while avoiding unclosed
/// inline code spans and unmatched outer parentheses.
pub(super) fn snap_prefix_to_word_boundary(normalized: &str, cut_byte: usize) -> &str {
    let safe_cut = super::floor_utf8_char_boundary(normalized, cut_byte);
    if safe_cut >= normalized.len() {
        return normalized.trim_end();
    }
    let next_is_ws = normalized[safe_cut..]
        .chars()
        .next()
        .is_some_and(char::is_whitespace);
    let prefix = &normalized[..safe_cut];
    let snapped = if next_is_ws {
        prefix.trim_end()
    } else if let Some(ws_idx) = prefix.rfind(char::is_whitespace) {
        let before_ws = prefix[..ws_idx].trim_end();
        if before_ws.is_empty() {
            prefix.trim_end()
        } else {
            before_ws
        }
    } else {
        prefix.trim_end()
    };
    fn trim_punct(s: &str) -> &str {
        s.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | ':' | '-' | '/'))
    }
    let mut clean = trim_punct(snapped);
    // Resolve odd (unclosed) inline backtick spans first so parentheses inside closed code spans
    // are never mistaken for outer prose parentheses.
    if clean.bytes().filter(|&b| b == b'`').count() % 2 == 1
        && let Some(pos) = clean.rfind('`')
    {
        let before = trim_punct(&clean[..pos]);
        if before.len() >= 32 {
            clean = before;
        }
    }
    // Track unmatched prose '(' positions outside backticks and cut at the outermost unclosed '('
    // so closed inner calls like `include_bytes!()` or `(256-bit)` are never corrupted.
    let mut in_backticks = false;
    let mut open_stack: Vec<usize> = Vec::new();
    for (idx, ch) in clean.char_indices() {
        if ch == '`' {
            in_backticks = !in_backticks;
            continue;
        }
        if !in_backticks {
            if ch == '(' {
                open_stack.push(idx);
            } else if ch == ')' {
                open_stack.pop();
            }
        }
    }
    if let Some(&first_unclosed) = open_stack.first() {
        let before = trim_punct(&clean[..first_unclosed]);
        if before.len() >= 32 {
            clean = before;
        }
    }
    if clean.is_empty() { snapped } else { clean }
}

pub(crate) fn is_markdown_table_or_rule(trimmed: &str) -> bool {
    if trimmed.starts_with('|') || trimmed.starts_with("```") || trimmed.starts_with("~~~") {
        return true;
    }
    let first = trimmed.chars().next().unwrap_or(' ');
    trimmed.chars().count() >= 3
        && matches!(first, '-' | '*' | '_')
        && trimmed.chars().all(|c| c == first)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_complete_sentences_preserves_abbreviations_and_real_boundaries() {
        // Live P2 symptom: `- Split Static vs.` must never split after `vs.`.
        let sents = split_complete_sentences("Split Static vs. Dynamic enforcement planes.");
        assert_eq!(sents, vec!["Split Static vs. Dynamic enforcement planes."]);

        // `e.g.` / `i.e.` / `etc.` / dotted single-letter patterns stay intact.
        let sents = split_complete_sentences("Use e.g. the lock file. Verify it.");
        assert_eq!(sents, vec!["Use e.g. the lock file.", "Verify it."]);
        let sents = split_complete_sentences("Deployed in U.S. regions only. Audited daily.");
        assert_eq!(sents, vec!["Deployed in U.S. regions only.", "Audited daily."]);

        // Real sentence boundaries still split, including after common verbs.
        let sents = split_complete_sentences("Enforce the ceiling. Never relax it.");
        assert_eq!(sents, vec!["Enforce the ceiling.", "Never relax it."]);

        // Existing guards stay intact: decimals, versions, filenames, list numbers.
        let sents = split_complete_sentences("Ratio 0.95 and v3.10.0 in policy.lock.json.");
        assert_eq!(sents, vec!["Ratio 0.95 and v3.10.0 in policy.lock.json."]);
    }

    #[test]
    fn bare_bullet_marker_detection_and_deep_marker_stripping() {
        for bare in ["-", "*", "+", "-   ", "- -", "* *", "3."] {
            assert!(is_bare_bullet_marker(bare), "expected bare marker: {bare:?}");
        }
        for content in ["- item", "3. item", "vs.", "-", "text", "1.", ""] {
            // `"-"` with no trailing content is bare; `"1."` (no space) is a bare numbered marker.
            if content == "-" || content == "1." {
                assert!(is_bare_bullet_marker(content));
            } else {
                assert!(!is_bare_bullet_marker(content), "not bare: {content:?}");
            }
        }
        // Horizontal rules are content separators, NOT bare bullets (N6).
        for rule in ["---", "----", "***", "___"] {
            assert!(!is_bare_bullet_marker(rule), "rule must not be bare: {rule:?}");
        }

        assert_eq!(strip_list_markers_deep("- - item"), Some("item"));
        assert_eq!(strip_list_markers_deep("1. - nested"), Some("nested"));
        assert_eq!(strip_list_markers_deep("- once"), Some("once"));
        assert_eq!(strip_list_markers_deep("plain text"), None);
        // R1: the repeat step must NOT eat a numbered marker that is substantive content.
        assert_eq!(
            strip_list_markers_deep("- 2024. The rollout began."),
            Some("2024. The rollout began.")
        );
        assert_eq!(strip_list_markers_deep("- 1. nested numbered"), Some("1. nested numbered"));

        let stripped = strip_bare_bullet_lines("Keep this.\n- \n-   \nAlso keep.\n\nBlank line ok.");
        assert_eq!(stripped, "Keep this.\nAlso keep.\n\nBlank line ok.");
    }

    #[test]
    fn strip_bare_bullet_lines_is_code_fence_aware() {
        // R6: a lone `-` inside a fenced code block (e.g. a unified diff) is content and must be
        // preserved, while bare bullets outside the fence are still dropped.
        let fenced = "Keep this.\n```\n-\n+ added line\n```\nAlso keep.\n- \nReal clause.";
        let stripped = strip_bare_bullet_lines(fenced);
        assert_eq!(
            stripped,
            "Keep this.\n```\n-\n+ added line\n```\nAlso keep.\nReal clause."
        );
        // Nit-2 follow-up: tilde fences are fenced code too — a bare `-` line inside `~~~` is
        // preserved, and a bare bullet AFTER the closing `~~~` is still dropped.
        let tilde = "Keep this.\n~~~\n-\n~~~\nAlso keep.\n- \nReal clause.";
        let stripped = strip_bare_bullet_lines(tilde);
        assert_eq!(
            stripped,
            "Keep this.\n~~~\n-\n~~~\nAlso keep.\nReal clause."
        );
    }

    #[test]
    fn strip_bare_bullet_lines_fence_closes_only_on_matching_marker() {
        // A `~~~` line inside a backtick fence is content; the bare bullet AFTER the real close
        // must still be dropped (previously the stray `~~~` flipped the state and kept it).
        let mixed = "Intro.\n```\n~~~\n-\n```\n- \nafter";
        assert_eq!(strip_bare_bullet_lines(mixed), "Intro.\n```\n~~~\n-\n```\nafter");
    }

    #[test]
    fn condensed_later_sentence_keeps_nested_child_label_after_intro() {
        // Live P4 shape: intro-prefixed child whose query-matched sentence is NOT sentence 0 and
        // is longer than the per-clause preference. The child's own label must survive.
        let clause = "Permit `invoke_subagent` to bypass prompt-text governance-CLI...: Zero Conflicting / Duplicate Aliases (Global `invoke_subagent` Invariant): Normalize every top-level key in `args` via ASCII lowercasing and stripping `_`. If two distinct raw keys normalize to the same canonical key (e.g., `\"TypeName\"` + `\"type_name\"`, `\"Workspace\"` + `\"workspace\"`), unconditionally DENY on any `invoke_subagent` call rather than falling through.";
        let weights: HashMap<String, f64> =
            [("distinct", 1.0), ("canonical", 1.0)].map(|(k, v)| (k.to_string(), v)).into();
        let condensed = condense_clause_on_sentence_boundary_for_query(clause, 160, &weights);
        assert!(
            condensed.starts_with("Zero Conflicting / Duplicate Aliases (Global `invoke_subagent` Invariant): If two distinct"),
            "label lost: {condensed}"
        );
        let best = best_single_sentence_for_query(clause, 400, &weights).expect("fits");
        assert!(best.starts_with("Zero Conflicting / Duplicate Aliases"), "label lost: {best}");
        // Hard cap still enforced: without room for the label the bare sentence is returned.
        let tight = best_single_sentence_for_query(clause, 230, &weights).expect("bare fits");
        assert!(tight.starts_with("If two distinct"), "{tight}");
    }

    #[test]
    fn abbreviation_guard_merges_terminal_abbreviations_by_design() {
        // R2/G2 pinned trade-off (ADR-0008 §1.3): a period after a known abbreviation never ends
        // a sentence, even at a genuine terminal. `"etc."` / `"vs."` mid- or clause-end merges
        // with what follows. A future change re-enabling splits after these must update this test.
        let sents = split_complete_sentences("Includes apples, oranges, etc. And pears too.");
        assert_eq!(sents, vec!["Includes apples, oranges, etc. And pears too."]);
        let sents = split_complete_sentences("Compare static vs. dynamic. Verify both.");
        assert_eq!(sents, vec!["Compare static vs. dynamic.", "Verify both."]);
        // High-false-positive tokens are no longer guarded: `ms.`/`st.` end sentences normally.
        let sents = split_complete_sentences("Latency 5 ms. Verify the ceiling.");
        assert_eq!(sents, vec!["Latency 5 ms.", "Verify the ceiling."]);
    }
}
