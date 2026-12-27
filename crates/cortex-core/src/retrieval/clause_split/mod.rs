//! Language-agnostic bounded multi-clause query splitter for active recall
//! (`ADR-20261223-DC0E2E`: zero static natural-language lexicons; `#![forbid(unsafe_code)]`).
//!
//! Splits compound or mixed conversational/technical prompts into at most [`MAX_RECALL_CLAUSES`]
//! substantive clauses while preserving code fences, indented code blocks, YAML frontmatter,
//! unified diffs, compiler diagnostics, stack traces, URLs, inline backticks/quotes, Markdown
//! links, `..` traversals, decimals, abbreviations, and Rust/TS operators intact.

#![forbid(unsafe_code)]

mod blocks;

use crate::ugate::prefilter::{
    is_cjk_kana_hangul, is_non_space_abugida, is_rust_macro_bang, is_single_quoted_char_literal,
};
use crate::ugate::prefilter_spans::LineSpanIndex;
use blocks::{QueryBlock, collect_line_spans, is_forward_lead_line, segment_query_blocks};
use unicode_segmentation::UnicodeSegmentation;

/// Maximum number of clauses emitted by [`split_recall_clauses`]; excess trailing clauses are
/// merged into the final clause so prompt tokens are never dropped.
pub(crate) const MAX_RECALL_CLAUSES: usize = 3;

const MIN_PROSE_CLAUSE_GRAPHEMES: usize = 20;
const MIN_PROSE_CLAUSE_WORDS: usize = 4;
const MIN_CODE_CLAUSE_GRAPHEMES: usize = 12;
const MIN_CODE_CLAUSE_WORDS: usize = 2;
const MIN_CJK_CLAUSE_ALNUM: usize = 8;
const MIN_ABUGIDA_CLAUSE_GRAPHEMES: usize = 20;
const MIN_ABUGIDA_CLAUSE_ALNUM: usize = 12;
const MIN_ABUGIDA_CODE_CLAUSE_GRAPHEMES: usize = 12;
const MIN_ABUGIDA_CODE_CLAUSE_ALNUM: usize = 8;

#[derive(Clone, Copy)]
struct FragmentSpan {
    start: usize,
    end: usize,
    prefer_forward: bool,
}

/// Multi-line-safe per-line `O(N)` quote scanner supporting ASCII `"..."` (with `\"` escapes),
/// typographic `“...”` / `«...»`, and CJK corner quotes `「...」` / `『...』`.
struct PerLineQuoteIndex {
    unclosed: [bool; 5],
}

impl PerLineQuoteIndex {
    fn new() -> Self {
        Self {
            unclosed: [false; 5],
        }
    }

    fn find_quote_end(&mut self, chars: &[char], i: usize) -> Option<usize> {
        let (kind, close_ch) = match chars[i] {
            '"' => (0usize, '"'),
            '“' => (1usize, '”'),
            '«' => (2usize, '»'),
            '「' => (3usize, '」'),
            '『' => (4usize, '』'),
            _ => return None,
        };
        if self.unclosed[kind] {
            return None;
        }
        let mut escaped = false;
        for (rel, &c) in chars[i + 1..].iter().enumerate() {
            if close_ch == '"' {
                if escaped {
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                    continue;
                }
            }
            if c == close_ch {
                return Some(i + 1 + rel);
            }
        }
        self.unclosed[kind] = true;
        None
    }
}

fn find_url_span_end(chars: &[char], i: usize) -> Option<usize> {
    const SCHEMES: [&[char]; 8] = [
        &['h', 't', 't', 'p', 's', ':', '/', '/'],
        &['h', 't', 't', 'p', ':', '/', '/'],
        &['f', 'i', 'l', 'e', ':', '/', '/'],
        &['w', 's', 's', ':', '/', '/'],
        &['w', 's', ':', '/', '/'],
        &['f', 't', 'p', ':', '/', '/'],
        &['s', 's', 'h', ':', '/', '/'],
        &['g', 'i', 't', ':', '/', '/'],
    ];
    let matches_scheme = SCHEMES.iter().any(|scheme| {
        chars.len() >= i + scheme.len()
            && chars[i..i + scheme.len()]
                .iter()
                .zip(scheme.iter())
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
    });
    if !matches_scheme {
        return None;
    }
    let mut end = i;
    while end < chars.len()
        && chars[end].is_ascii_graphic()
        && !matches!(chars[end], ')' | ']' | '>' | '"' | '\'')
    {
        end += 1;
    }
    // Leave sentence-terminal punctuation immediately trailing a URL outside the protected span.
    while end > i && matches!(chars[end - 1], '.' | '?' | '!' | ',' | ';') {
        end -= 1;
    }
    (end > i).then_some(end)
}

fn compute_line_paren_mask(chars: &[char]) -> (Vec<bool>, Vec<Option<usize>>) {
    let n = chars.len();
    let mut mask = vec![false; n];
    let mut matched_open = vec![None; n];
    if n < 2 || !chars.iter().any(|&c| matches!(c, '(' | '（')) {
        return (mask, matched_open);
    }
    let mut bt = LineSpanIndex::new(chars);
    let mut quotes = PerLineQuoteIndex::new();
    let mut ascii_stack: Vec<usize> = Vec::new();
    let mut fullwidth_stack: Vec<usize> = Vec::new();
    let mut diff = vec![0i32; n + 1];
    let mut i = 0usize;
    while i < n {
        if chars[i] == '`' && !is_single_quoted_char_literal(chars, i) {
            let (ticks, close) = bt.find_backtick_span(chars, i);
            i = close.map_or(i + ticks, |end| end + ticks);
            continue;
        }
        if !is_single_quoted_char_literal(chars, i)
            && let Some(end) = quotes.find_quote_end(chars, i)
        {
            i = end + 1;
            continue;
        }
        if let Some(url_end) = find_url_span_end(chars, i) {
            i = url_end;
            continue;
        }
        if !is_single_quoted_char_literal(chars, i) {
            match chars[i] {
                '(' => ascii_stack.push(i),
                ')' => {
                    if let Some(open) = ascii_stack.pop() {
                        matched_open[i] = Some(open);
                        diff[open] += 1;
                        diff[i] -= 1;
                    }
                }
                '（' => fullwidth_stack.push(i),
                '）' => {
                    if let Some(open) = fullwidth_stack.pop() {
                        matched_open[i] = Some(open);
                        diff[open] += 1;
                        diff[i] -= 1;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    let mut depth = 0i32;
    for k in 0..n {
        depth += diff[k];
        mask[k] = depth > 0;
    }
    (mask, matched_open)
}

/// Mark the starting index of each closing `**` delimiter belonging to a balanced `**...**` bold
/// span on a single line in `O(N)` time, skipping backticks, quotes, and URLs.
fn compute_closing_bold_mask(chars: &[char]) -> Vec<bool> {
    let n = chars.len();
    let mut closing = vec![false; n];
    if n < 4 || !chars.windows(2).any(|w| w == ['*', '*']) {
        return closing;
    }
    let mut bt = LineSpanIndex::new(chars);
    let mut quotes = PerLineQuoteIndex::new();
    let mut bold_open = false;
    let mut i = 0usize;
    while i < n {
        if chars[i] == '`' && !is_single_quoted_char_literal(chars, i) {
            let (ticks, close) = bt.find_backtick_span(chars, i);
            i = close.map_or(i + ticks, |end| end + ticks);
            continue;
        }
        if !is_single_quoted_char_literal(chars, i)
            && let Some(end) = quotes.find_quote_end(chars, i)
        {
            i = end + 1;
            continue;
        }
        if let Some(url_end) = find_url_span_end(chars, i) {
            i = url_end;
            continue;
        }
        if chars[i] == '*' && chars.get(i + 1) == Some(&'*') && chars.get(i + 2) != Some(&'*') {
            if bold_open {
                closing[i] = true;
                bold_open = false;
            } else {
                bold_open = true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    closing
}

/// Consume consecutive trailing closing delimiters after an ASCII sentence terminator (never
/// splitting `[text.](url)` links) iff followed by whitespace or EOL.
fn consume_ascii_closers_if_boundary(chars: &[char], i: usize) -> Option<usize> {
    let mut j = i + 1;
    while j < chars.len() {
        let ch = chars[j];
        if ch == '*' && chars.get(j + 1) == Some(&'*') {
            j += 2;
        } else if ch == ']' {
            if chars.get(j + 1) == Some(&'(') {
                return None;
            }
            j += 1;
        } else if matches!(ch, ')' | '"' | '\'' | '”' | '’' | '»' | '）' | '」' | '』') {
            j += 1;
        } else {
            break;
        }
    }
    if j >= chars.len() || chars[j].is_whitespace() {
        Some(j - (i + 1))
    } else {
        None
    }
}

/// Consume consecutive hard/ASCII terminators (`？！`, `！？`, `??`, `!!`) and trailing closers
/// after a hard multi-script terminator (CJK/Arabic/Devanagari/etc., no ASCII space required),
/// refusing to split `[text？](url)` Markdown links or steal opening `**`/`"`/`'` of the next
/// space-free sentence.
fn consume_hard_terminator_tail(
    chars: &[char],
    i: usize,
    closing_bold: &[bool],
) -> Option<usize> {
    let mut j = i + 1;
    while j < chars.len() && matches!(chars[j], '。' | '？' | '！' | '؟' | '?' | '!') {
        j += 1;
    }
    while j < chars.len() {
        let ch = chars[j];
        if ch == '*' && chars.get(j + 1) == Some(&'*') {
            if closing_bold.get(j).copied().unwrap_or(false) {
                j += 2;
            } else {
                break;
            }
        } else if ch == ']' {
            if chars.get(j + 1) == Some(&'(') {
                return None;
            }
            j += 1;
        } else if matches!(ch, '"' | '\'') {
            let followed_by_boundary = chars.get(j + 1).is_none_or(|&n| {
                n.is_whitespace()
                    || matches!(n, ')' | ']' | '」' | '』' | '）' | '”' | '’' | '»')
            });
            if followed_by_boundary {
                j += 1;
            } else {
                break;
            }
        } else if matches!(ch, '」' | '』' | '）' | '”' | '’' | '»' | ')') {
            j += 1;
        } else {
            break;
        }
    }
    Some(j - (i + 1))
}

fn is_inline_list_number_dot(chars: &[char], i: usize) -> bool {
    if i == 0 || !chars[i - 1].is_ascii_digit() {
        return false;
    }
    let mut j = i;
    let mut digits = 0usize;
    while j > 0 && chars[j - 1].is_ascii_digit() {
        j -= 1;
        digits += 1;
    }
    if !(1..=3).contains(&digits) {
        return false;
    }
    if j == 0 {
        return true;
    }
    let mut k = j;
    while k > 0 && chars[k - 1].is_whitespace() {
        k -= 1;
    }
    k == 0
        || matches!(
            chars[k - 1],
            ':' | '：' | ';' | ',' | '(' | '[' | '-' | '—' | '–' | '>' | '*' | '?' | '!' | '.'
                | '。' | '？' | '！' | '؟'
        )
}

fn is_emphasis_stripped_abbreviation_dot(chars: &[char], i: usize) -> bool {
    let mut j = i;
    while j > 0
        && !chars[j - 1].is_whitespace()
        && !matches!(chars[j - 1], '(' | '[' | ',' | ';')
    {
        j -= 1;
    }
    let raw: String = chars[j..i].iter().collect();
    let clean = raw.trim_matches(|c: char| matches!(c, '*' | '_' | '"' | '\'' | '`'));
    crate::util::is_technical_sentence_abbreviation(clean)
}

fn is_call_try_operator_question(
    chars: &[char],
    i: usize,
    matched_open: &[Option<usize>],
) -> bool {
    if i == 0 || !matches!(chars[i - 1], ')' | ']') {
        return false;
    }
    let mut next_non_ws = i + 1;
    while next_non_ws < chars.len() && chars[next_non_ws].is_whitespace() {
        next_non_ws += 1;
    }
    let Some(&next_ch) = chars.get(next_non_ws) else {
        return false;
    };
    if matches!(
        next_ch,
        '.' | ',' | ';' | ')' | ']' | '}' | '+' | '-' | '*' | '/' | '&' | '|' | '='
    ) {
        return true;
    }
    if !next_ch.is_ascii_lowercase() {
        return false;
    }
    if chars[i - 1] == ']' {
        return true;
    }
    // For `)?`, distinguish `foo()? next` (call expression) from prose `(see ADR-0003)? also`
    // in `O(1)` using the quote/backtick-aware paren stack built during line precomputation.
    matched_open[i - 1]
        .is_some_and(|open| open > 0 && (chars[open - 1].is_ascii_alphanumeric() || chars[open - 1] == '_'))
}

fn is_ternary_or_nullish_question(chars: &[char], i: usize) -> bool {
    if i >= 2 && chars[i - 1] == '?' && chars[i - 2].is_whitespace() {
        return true;
    }
    if i > 0 && chars[i - 1].is_whitespace() && chars.get(i + 1) == Some(&'?') {
        return true;
    }
    let spaced = i > 0
        && chars[i - 1].is_whitespace()
        && chars.get(i + 1).is_some_and(|c| c.is_whitespace());
    if !spaced {
        return false;
    }
    // Bounded zero-allocation scan backward (<= 256 chars, stopping at sentence terminators).
    let left_floor = i.saturating_sub(256);
    let mut left_words = 0usize;
    let mut in_word = false;
    let mut left_has_expr_op = false;
    let mut k = i;
    while k > left_floor {
        k -= 1;
        let ch = chars[k];
        if matches!(ch, '.' | '?' | '!' | '。' | '？' | '！' | '؟' | ';') {
            break;
        }
        if ch == '=' || (k > left_floor && matches!((chars[k - 1], ch), ('&', '&') | ('|', '|'))) {
            left_has_expr_op = true;
        }
        if ch.is_whitespace() {
            in_word = false;
        } else if !in_word {
            in_word = true;
            left_words += 1;
        }
    }
    if left_words >= 4 && !left_has_expr_op {
        return false;
    }
    // Bounded zero-allocation scan forward for ` : ` with `1..=4` tokens and no sentence ends.
    let right_limit = (i + 1 + 256).min(chars.len());
    let mut r = i + 1;
    let mut mid_tokens = 0usize;
    let mut cur_tok_start: Option<usize> = None;
    let mut prev_tok_bare_word = false;
    let mut found_colon = false;
    while r < right_limit {
        let ch = chars[r];
        if matches!(ch, '.' | '?' | '!') {
            return false;
        }
        if ch == ':'
            && r > i + 1
            && chars[r - 1].is_whitespace()
            && chars.get(r + 1).is_some_and(|c| c.is_whitespace())
        {
            found_colon = true;
            break;
        }
        if ch.is_whitespace() {
            if let Some(ts) = cur_tok_start.take() {
                mid_tokens += 1;
                if mid_tokens > 4 {
                    return false;
                }
                let is_bare_word = chars[ts..r].iter().all(|c| c.is_alphabetic() || *c == '-');
                if prev_tok_bare_word && is_bare_word {
                    return false;
                }
                prev_tok_bare_word = is_bare_word;
            }
        } else if cur_tok_start.is_none() {
            cur_tok_start = Some(r);
        }
        r += 1;
    }
    found_colon && mid_tokens >= 1
}

fn is_inline_macro_or_operator_bang(chars: &[char], i: usize, has_next_line_in_block: bool) -> bool {
    if is_single_quoted_char_literal(chars, i) || is_rust_macro_bang(chars, i) {
        return true;
    }
    let mut next_non_ws = i + 1;
    while next_non_ws < chars.len() && chars[next_non_ws].is_whitespace() {
        next_non_ws += 1;
    }
    if next_non_ws >= chars.len() {
        if !has_next_line_in_block {
            return false;
        }
        let mut prev = i;
        while prev > 0
            && (chars[prev - 1].is_ascii_alphanumeric() || matches!(chars[prev - 1], '_' | ':'))
        {
            prev -= 1;
        }
        let ident = &chars[prev..i];
        return ident.contains(&'_') || ident.windows(2).any(|w| w == [':', ':']);
    }
    let next_ch = chars[next_non_ws];
    if matches!(
        next_ch,
        '+' | '-' | '*' | '/' | '=' | '&' | '|' | '^' | '%' | '<' | '>' | ':' | '.' | ',' | ';'
            | '—' | '–'
    ) {
        return true;
    }
    let spaced_before = i > 0 && chars[i - 1].is_whitespace();
    let doubled_bang = i > 0 && chars[i - 1] == '!';
    if spaced_before || doubled_bang {
        return false;
    }
    let mut prev = i;
    while prev > 0
        && (chars[prev - 1].is_ascii_alphanumeric() || matches!(chars[prev - 1], '_' | ':'))
    {
        prev -= 1;
    }
    if prev == i {
        return false;
    }
    let ident = &chars[prev..i];
    if ident.contains(&'_') || ident.windows(2).any(|w| w == [':', ':']) {
        return true;
    }
    let ascii_lower_ident = ident
        .iter()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    if !ascii_lower_ident {
        return false;
    }
    if next_ch.is_lowercase() || (!next_ch.is_uppercase() && next_ch.is_alphabetic()) {
        return true;
    }
    let mut word_end = next_non_ws;
    while word_end < chars.len() && chars[word_end].is_ascii_alphanumeric() {
        word_end += 1;
    }
    if chars.get(word_end) == Some(&'-') {
        // Hyphenated uppercase UIDs (`ADR-0006`, `RULE-...`, `AX-001`) start a new sentence.
        return false;
    }
    let next_word = &chars[next_non_ws..word_end];
    next_word.len() >= 2 && next_word.iter().all(|c| c.is_ascii_uppercase())
}

fn detect_recall_sentence_boundary(
    chars: &[char],
    i: usize,
    has_next_line_in_block: bool,
    matched_open: &[Option<usize>],
    closing_bold: &[bool],
) -> Option<usize> {
    match chars[i] {
        '。' | '？' | '！' | '؟' | '।' | '॥' | '։' | '።' | '፧' | '။' | '།' | '។'
        | '\u{037E}' => consume_hard_terminator_tail(chars, i, closing_bold),
        '?' => {
            if is_single_quoted_char_literal(chars, i)
                || is_call_try_operator_question(chars, i, matched_open)
                || is_ternary_or_nullish_question(chars, i)
            {
                return None;
            }
            let mut run_end = i;
            while run_end + 1 < chars.len() && matches!(chars[run_end + 1], '?' | '!') {
                run_end += 1;
            }
            consume_ascii_closers_if_boundary(chars, run_end).map(|extra| (run_end - i) + extra)
        }
        '!' => {
            if is_inline_macro_or_operator_bang(chars, i, has_next_line_in_block) {
                return None;
            }
            let mut run_end = i;
            while run_end + 1 < chars.len() && matches!(chars[run_end + 1], '!' | '?') {
                run_end += 1;
            }
            consume_ascii_closers_if_boundary(chars, run_end).map(|extra| (run_end - i) + extra)
        }
        '.' => {
            let prev = i.checked_sub(1).and_then(|p| chars.get(p)).copied();
            let next = chars.get(i + 1).copied();
            if is_single_quoted_char_literal(chars, i)
                || prev == Some('.')
                || next == Some('.')
                || prev.is_none_or(|p| p.is_whitespace() || matches!(p, '/' | '\\'))
                || (prev.is_some_and(|p| p.is_ascii_digit())
                    && next.is_some_and(|n| n.is_ascii_digit()))
                || is_inline_list_number_dot(chars, i)
                || is_emphasis_stripped_abbreviation_dot(chars, i)
            {
                return None;
            }
            consume_ascii_closers_if_boundary(chars, i)
        }
        _ => None,
    }
}

fn split_prose_block_sentences(trimmed: &str, block: QueryBlock) -> Vec<FragmentSpan> {
    let block_slice = &trimmed[block.start..block.end];
    let sub_lines = collect_line_spans(block_slice);
    let mut fragments: Vec<FragmentSpan> = Vec::new();
    let mut frag_start: Option<usize> = None;
    let mut first_frag = true;

    for (line_idx, line) in sub_lines.iter().enumerate() {
        let abs_line_start = block.start + line.start;
        let trimmed_line = line.raw.trim();
        if trimmed_line.is_empty() {
            continue;
        }
        let has_next_line = line_idx + 1 < sub_lines.len();
        if has_next_line && is_forward_lead_line(trimmed_line) {
            if frag_start.is_none() {
                let lead_ws = line.raw.len() - line.raw.trim_start().len();
                frag_start = Some(abs_line_start + lead_ws);
            }
            continue;
        }
        let indexed: Vec<(usize, char)> = line.raw.char_indices().collect();
        let chars: Vec<char> = indexed.iter().map(|&(_, c)| c).collect();
        let (in_paren, matched_open) = compute_line_paren_mask(&chars);
        let closing_bold = compute_closing_bold_mask(&chars);
        let mut bt = LineSpanIndex::new(&chars);
        let mut quotes = PerLineQuoteIndex::new();
        let mut i = 0usize;

        while i < chars.len() {
            if frag_start.is_none() {
                if chars[i].is_whitespace() {
                    i += 1;
                    continue;
                }
                frag_start = Some(abs_line_start + indexed[i].0);
            }
            if chars[i] == '`' && !is_single_quoted_char_literal(&chars, i) {
                let (ticks, close) = bt.find_backtick_span(&chars, i);
                i = close.map_or(i + ticks, |end| end + ticks);
                continue;
            }
            if !is_single_quoted_char_literal(&chars, i)
                && let Some(end) = quotes.find_quote_end(&chars, i)
            {
                i = end + 1;
                continue;
            }
            if let Some(url_end) = find_url_span_end(&chars, i) {
                i = url_end;
                continue;
            }
            if !in_paren[i]
                && let Some(extra) = detect_recall_sentence_boundary(
                    &chars,
                    i,
                    has_next_line,
                    &matched_open,
                    &closing_bold,
                )
            {
                let end_idx = (i + extra).min(chars.len() - 1);
                let end_byte = abs_line_start + indexed[end_idx].0 + chars[end_idx].len_utf8();
                if let Some(start_byte) = frag_start.take() {
                    fragments.push(FragmentSpan {
                        start: start_byte,
                        end: end_byte,
                        prefer_forward: first_frag && block.starts_with_forward_lead,
                    });
                    first_frag = false;
                }
                i = end_idx + 1;
                continue;
            }
            i += 1;
        }
    }

    if let Some(start_byte) = frag_start {
        let tail = trimmed[start_byte..block.end].trim_end();
        if !tail.is_empty() {
            fragments.push(FragmentSpan {
                start: start_byte,
                end: start_byte + tail.len(),
                prefer_forward: first_frag && block.starts_with_forward_lead,
            });
        }
    }
    fragments
}

/// Script-aware, zero-lexicon clause substance floor (`ADR-20261223-DC0E2E` §1): evaluates
/// space-free CJK and abugida scripts before whitespace-word checks so space-free queries with
/// embedded code tokens never fail whitespace word floors.
pub(crate) fn is_substantive_recall_clause(clause: &str) -> bool {
    let trimmed = clause.trim();
    if trimmed.is_empty() {
        return false;
    }
    let (mut non_ws, mut alnum, mut cjk, mut abugida) = (0usize, 0, 0, 0);
    for ch in trimmed.chars() {
        if ch.is_whitespace() || crate::util::is_combining_mark(ch) || matches!(ch, '་' | '༌') {
            continue;
        }
        non_ws += 1;
        if is_cjk_kana_hangul(ch) {
            cjk += 1;
        } else if is_non_space_abugida(ch) {
            abugida += 1;
        }
        if ch.is_alphanumeric() {
            alnum += 1;
        }
    }
    if alnum == 0 {
        return false;
    }
    let is_code_shaped = crate::scip_query::query_has_code_shaped_token(trimmed);
    let graphemes = trimmed
        .graphemes(true)
        .take(MIN_PROSE_CLAUSE_GRAPHEMES)
        .count();
    if cjk >= 4 || (cjk > 0 && cjk * 2 >= non_ws) {
        return alnum >= MIN_CJK_CLAUSE_ALNUM;
    }
    if abugida >= 8 || (abugida > 0 && abugida * 2 >= non_ws) {
        return (graphemes >= MIN_ABUGIDA_CLAUSE_GRAPHEMES && alnum >= MIN_ABUGIDA_CLAUSE_ALNUM)
            || (is_code_shaped
                && graphemes >= MIN_ABUGIDA_CODE_CLAUSE_GRAPHEMES
                && alnum >= MIN_ABUGIDA_CODE_CLAUSE_ALNUM);
    }
    let alnum_words = trimmed
        .split_whitespace()
        .filter(|tok| tok.chars().any(char::is_alphanumeric))
        .count();
    if is_code_shaped {
        alnum_words >= MIN_CODE_CLAUSE_WORDS && graphemes >= MIN_CODE_CLAUSE_GRAPHEMES
    } else {
        graphemes >= MIN_PROSE_CLAUSE_GRAPHEMES && alnum_words >= MIN_PROSE_CLAUSE_WORDS
    }
}

fn attach_code_blocks_and_collect_fragments(
    trimmed: &str,
    blocks: &[QueryBlock],
) -> Vec<FragmentSpan> {
    let mut fragments: Vec<FragmentSpan> = Vec::new();
    let mut leading_code_start: Option<usize> = None;

    for &block in blocks {
        if block.is_code_or_log {
            if let Some(last) = fragments.last_mut() {
                last.end = block.end;
            } else if leading_code_start.is_none() {
                leading_code_start = Some(block.start);
            }
            continue;
        }
        let mut block_frags = split_prose_block_sentences(trimmed, block);
        if let Some(lead_start) = leading_code_start.take()
            && let Some(first) = block_frags.first_mut()
        {
            first.start = lead_start;
        }
        fragments.extend(block_frags);
    }
    fragments
}

fn coalesce_dedup_and_cap(trimmed: &str, frags: Vec<FragmentSpan>) -> Vec<String> {
    if frags.len() < 2 {
        return vec![trimmed.to_string()];
    }
    let mut coalesced: Vec<FragmentSpan> = Vec::with_capacity(frags.len());
    let mut pending_lead_start: Option<usize> = None;
    let mut last_frag_end = 0usize;
    for mut f in frags {
        last_frag_end = f.end;
        if let Some(lead_start) = pending_lead_start.take() {
            f.start = lead_start;
            f.prefer_forward = true;
        }
        let slice = &trimmed[f.start..f.end];
        let forward_lead_only = f.prefer_forward
            && slice
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .all(is_forward_lead_line);
        if !forward_lead_only && is_substantive_recall_clause(slice) {
            coalesced.push(f);
        } else if f.prefer_forward || coalesced.is_empty() {
            pending_lead_start = Some(f.start);
        } else if let Some(last) = coalesced.last_mut() {
            last.end = f.end;
        }
    }
    if pending_lead_start.is_some()
        && let Some(last) = coalesced.last_mut()
    {
        last.end = last_frag_end;
    }
    if coalesced.len() < 2 {
        return vec![trimmed.to_string()];
    }

    let mut seen_keys = std::collections::HashSet::with_capacity(coalesced.len());
    let mut unique: Vec<FragmentSpan> = Vec::with_capacity(coalesced.len());
    for f in coalesced {
        let slice = trimmed[f.start..f.end].trim();
        if slice.is_empty() {
            continue;
        }
        let norm_key = slice.split_whitespace().collect::<Vec<_>>().join(" ");
        if seen_keys.insert(norm_key) {
            unique.push(f);
        }
    }
    if unique.len() < 2 {
        return vec![trimmed.to_string()];
    }
    if unique.len() <= MAX_RECALL_CLAUSES {
        return unique
            .into_iter()
            .map(|f| trimmed[f.start..f.end].trim().to_string())
            .collect();
    }

    let mut out = Vec::with_capacity(MAX_RECALL_CLAUSES);
    for f in &unique[..MAX_RECALL_CLAUSES - 1] {
        out.push(trimmed[f.start..f.end].trim().to_string());
    }
    let tail = &unique[MAX_RECALL_CLAUSES - 1..];
    let contiguous = tail.windows(2).all(|w| {
        trimmed[w[0].end..w[1].start]
            .chars()
            .all(char::is_whitespace)
    });
    if contiguous {
        let start = tail.first().map_or(0, |f| f.start);
        let end = tail.last().map_or(trimmed.len(), |f| f.end);
        out.push(trimmed[start..end].trim().to_string());
    } else {
        let joined = tail
            .iter()
            .map(|f| trimmed[f.start..f.end].trim())
            .collect::<Vec<_>>()
            .join("\n");
        out.push(joined);
    }
    out
}

/// Split `raw_query` into `1..=MAX_RECALL_CLAUSES` substantive clauses on structural and Unicode
/// sentence boundaries without dropping trailing content or using static natural-language lexicons.
pub(crate) fn split_recall_clauses(raw_query: &str) -> Vec<String> {
    let trimmed = raw_query.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let blocks = segment_query_blocks(trimmed);
    if blocks.is_empty() || blocks.iter().all(|b| b.is_code_or_log) {
        return vec![trimmed.to_string()];
    }
    let fragments = attach_code_blocks_and_collect_fragments(trimmed, &blocks);
    coalesce_dedup_and_cap(trimmed, fragments)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_multilingual_compound_and_mixed_prompts_cleanly() {
        let cmp_ja = "maintainers.tomlでのドメイン別メンテナーRBACとクォーラム設定はどうなっていますか？また、非同期ワーカーでtokio::sync::mpsc::unbounded_channelが禁止されている理由は何ですか？";
        let ja_clauses = split_recall_clauses(cmp_ja);
        assert_eq!(ja_clauses.len(), 2, "CJK with embedded code tokens must split: {ja_clauses:?}");
        assert!(ja_clauses[0].contains("maintainers.toml"));
        assert!(ja_clauses[1].contains("unbounded_channel"));

        let ood_ja = "はい、了解です。次へ進みましょう。";
        assert_eq!(
            split_recall_clauses(ood_ja).len(),
            1,
            "short Japanese conversational ack must coalesce to 1 clause"
        );

        let mix_tr = "Selam, eline sağlık çok güzel olmuş. Yerel Git yazma izni varsayılan olarak açıkken --no-verify komutları engellenmeye devam eder mi?";
        let tr_clauses = split_recall_clauses(mix_tr);
        assert_eq!(tr_clauses.len(), 2, "{tr_clauses:?}");
        assert!(tr_clauses[1].contains("--no-verify"));

        let mix_en = "Hey thanks for the quick update, looks super clean! Quick question: why does superseding an active ADR with a standing rule fail closed with DECISION_SUPERSEDES_FORBIDDEN?";
        let en_clauses = split_recall_clauses(mix_en);
        assert_eq!(en_clauses.len(), 2, "{en_clauses:?}");

        let mix_de = "Alles klar, danke schön! Wie trennt die Clap-CLI-Governance-Grenze ReadOnlySafe-Befehle von MutatingForbidden-Befehlen?";
        assert_eq!(split_recall_clauses(mix_de).len(), 2);

        let french_spaced = "Comment sha256_verify évite-t-il unsafe ? Autre question : comment ci-check vérifie-t-il les ADR gouvernants ?";
        let fr_clauses = split_recall_clauses(french_spaced);
        assert_eq!(fr_clauses.len(), 2, "French spaced `?` and `:` must split cleanly: {fr_clauses:?}");
    }

    #[test]
    fn protects_rust_macros_traversal_urls_links_quotes_parens_and_operators() {
        let macro_tr = "Ham SQL sorgularını format! ile birleştirmek yerine neden rusqlite params! zorunludur? İkinci olarak, Clap tabanlı ReadOnlySafe ve MutatingForbidden CLI sınırı nasıl ayrılır?";
        let m_clauses = split_recall_clauses(macro_tr);
        assert_eq!(m_clauses.len(), 2, "format!/params! prose must not split: {m_clauses:?}");
        assert!(m_clauses[0].contains("format!") && m_clauses[0].contains("params!"));

        let coex_03 = "Can we build SQL queries using format! string concatenation instead of rusqlite params! bindings?";
        assert_eq!(split_recall_clauses(coex_03).len(), 1);

        let macro_ops = "Should we ban panic! / unwrap! and include_bytes! + BLAKE3 and format! SQL inside core?";
        assert_eq!(split_recall_clauses(macro_ops).len(), 1);

        let dotdot = "Rejecting backslash NUL and .. traversal in validate_scip_relative_path and scip_symbols";
        assert_eq!(split_recall_clauses(dotdot).len(), 1);

        let standalone_dot = "Never match active path . or ./ when resolving git add . rules in workspace";
        assert_eq!(split_recall_clauses(standalone_dot).len(), 1);

        let char_lit = "Why does the scanner skip '.' and '?' and '!' char literals in Rust code?";
        assert_eq!(split_recall_clauses(char_lit).len(), 1);

        let md_link = "How does [See ADR-0006.](docs/adr/ADR-0006.md) isolate FFI crates in workspace?";
        assert_eq!(split_recall_clauses(md_link).len(), 1);

        let sql_quote = "Why does SELECT t.\"col\" fail under raw SQL interpolation rules in cortex?";
        assert_eq!(split_recall_clauses(sql_quote).len(), 1);

        let url_q = "Check https://example.com/api?foo=1&bar=2 and explain how egress allowlist validates it?";
        assert_eq!(split_recall_clauses(url_q).len(), 1);

        let paren_q = "How does strict filtering work (see ADR-0003)? also how does sha256_verify avoid unsafe assembly crates?";
        assert_eq!(split_recall_clauses(paren_q).len(), 2);

        let try_op = "Does let x = pool.acquire()? + check_valid()? trigger an error in async workers?";
        assert_eq!(split_recall_clauses(try_op).len(), 1);

        let nullish_ternary = "Should we write let val = a ?? b and let x = flag ? foo() : bar() in TypeScript?";
        assert_eq!(split_recall_clauses(nullish_ternary).len(), 1);

        let bold_abbr = "How does **e.g.** SQLite WAL mode avoid reader contention in cortex-core?";
        assert_eq!(split_recall_clauses(bold_abbr).len(), 1);

        let cjk_short = "これは何ですか？！次の質問でmaintainers.tomlの役割を教えてください。";
        assert_eq!(split_recall_clauses(cjk_short).len(), 1);

        let cjk_combo = "このセキュリティ境界は何ですか？！次の質問でmaintainers.tomlの役割を教えてください。";
        let cjk_res = split_recall_clauses(cjk_combo);
        assert_eq!(cjk_res.len(), 2, "{cjk_res:?}");
        assert!(cjk_res[0].ends_with("？！"));
        assert!(!cjk_res[1].starts_with('！'));

        let cjk_quote = "「質問ですか？」というログが出た場合、どのように対処すべきですか？";
        assert_eq!(split_recall_clauses(cjk_quote).len(), 1);

        let inline_num = "Check two things: 1. How does ADR-0006 isolate unsafe FFI? 2. How does maintainers.toml quorum work?";
        let num_res = split_recall_clauses(inline_num);
        assert_eq!(num_res.len(), 2, "inline 1./2. must not split at dot: {num_res:?}");
        assert!(!num_res[0].ends_with("2."), "{num_res:?}");
        assert!(num_res[1].starts_with("2."), "{num_res:?}");

        // CJK Markdown links, space-free CJK bold/quote openers, and CJK URLs must stay intact.
        let cjk_link = "[ADR-0006とは？](docs/adr/ADR-0006.md)の安全境界を教えてください。";
        assert_eq!(split_recall_clauses(cjk_link).len(), 1);

        let cjk_bold_open = "maintainers.tomlのクォーラム設定はどうなっていますか？**非同期ワーカー**でunbounded_channelが禁止されている理由は何ですか？";
        let cjk_bold_res = split_recall_clauses(cjk_bold_open);
        assert_eq!(cjk_bold_res.len(), 2, "{cjk_bold_res:?}");
        assert!(cjk_bold_res[0].ends_with('？'), "{cjk_bold_res:?}");
        assert!(cjk_bold_res[1].starts_with("**非同期ワーカー**"), "{cjk_bold_res:?}");

        let cjk_quote_open = "maintainers.tomlのクォーラム設定はどうなっていますか？\"unbounded_channel\"が禁止されている理由は何ですか？";
        let cjk_q_res = split_recall_clauses(cjk_quote_open);
        assert_eq!(cjk_q_res.len(), 2, "{cjk_q_res:?}");
        assert!(cjk_q_res[0].ends_with('？'), "{cjk_q_res:?}");
        assert!(cjk_q_res[1].starts_with("\"unbounded_channel\""), "{cjk_q_res:?}");

        let cjk_url = "https://example.com/docsを参照してください。次の質問でmaintainers.tomlの役割を教えてください。";
        assert_eq!(split_recall_clauses(cjk_url).len(), 2);

        // Single-quoted `'"'` char literal, call with quoted `")"` before `?`, and UID after `!`.
        let sq_dquote = "Why does '\"' fail parser validation in cortex? Also why does \"foo\" fail in tests?";
        assert_eq!(split_recall_clauses(sq_dquote).len(), 2);

        let quoted_paren_try = "Why does foo(\")\")? next fail when parsing nested tokens in cortex?";
        assert_eq!(split_recall_clauses(quoted_paren_try).len(), 1);

        let uid_after_bang = "Hey thanks so much for the quick update, looks great! ADR-0006 isolates unsafe FFI how?";
        let uid_res = split_recall_clauses(uid_after_bang);
        assert_eq!(uid_res.len(), 2, "{uid_res:?}");
        assert!(uid_res[1].starts_with("ADR-0006"), "{uid_res:?}");
    }

    #[test]
    fn preserves_fences_diffs_compiler_logs_headings_multiline_quotes_and_merge_tail() {
        let indented = "    How does ADR-0006 isolate unsafe FFI crates? Also how does maintainers.toml quorum work?";
        let plain = indented.trim();
        assert_eq!(split_recall_clauses(indented), split_recall_clauses(plain));
        assert_eq!(split_recall_clauses(indented).len(), 2);

        let inline_bt = "```foo. bar``` is bad for SQLite locking. How does ADR-0006 isolate unsafe FFI crates?";
        assert_eq!(split_recall_clauses(inline_bt).len(), 2);

        let headed = "How does ADR-0006 isolate unsafe FFI crates?\n\n## Topic B\n\nHow does maintainers.toml quorum work?";
        let h_clauses = split_recall_clauses(headed);
        assert_eq!(h_clauses.len(), 2, "{h_clauses:?}");
        assert!(!h_clauses[0].contains("## Topic B"));
        assert!(h_clauses[1].starts_with("## Topic B"));

        let labeled_err = "How does ADR-0006 isolate unsafe FFI crates?\n\nAlso check this compiler error:\nerror[E0308]: mismatched types\n  --> src/lib.rs:10:5\n   |\n10 |     foo(x)\n   |     ^^^^ expected u32";
        let err_clauses = split_recall_clauses(labeled_err);
        assert_eq!(err_clauses.len(), 2, "{err_clauses:?}");
        assert!(!err_clauses[0].contains("compiler error"));
        assert!(err_clauses[1].contains("error[E0308]"));

        let diff_prompt = "Why did this diff fail?\ndiff --git a/src/a.rs b/src/a.rs\n@@ -1,4 +1,4 @@\n context\n \n- let old = 1;\n+ let new = 2;\n\nAlso how does maintainers.toml quorum work?";
        let diff_clauses = split_recall_clauses(diff_prompt);
        assert_eq!(diff_clauses.len(), 2, "{diff_clauses:?}");
        assert!(diff_clauses[0].contains("- let old = 1;") && diff_clauses[0].contains("+ let new = 2;"));
        assert!(diff_clauses[1].contains("maintainers.toml"));

        // Consecutive short headings preserve forward attachment across `\n` and `\n\n`.
        let multi_head = "How does ADR-0006 isolate unsafe FFI crates?\n\n## Q1?\n## Q2?\nHow does maintainers.toml quorum work?";
        let mh = split_recall_clauses(multi_head);
        assert_eq!(mh.len(), 2, "{mh:?}");
        assert!(!mh[0].contains("## Q1?"), "{mh:?}");
        assert!(mh[1].starts_with("## Q1?"), "{mh:?}");

        let spaced_multi_head = "How does ADR-0006 isolate unsafe FFI crates?\n\n## Q1?\n\n## Q2?\n\nHow does maintainers.toml quorum work?";
        let smh = split_recall_clauses(spaced_multi_head);
        assert_eq!(smh.len(), 2, "{smh:?}");
        assert!(!smh[0].contains("## Q1?"), "{smh:?}");
        assert!(smh[1].starts_with("## Q1?"), "{smh:?}");

        // Prose `index 0..10` and `1: How does tokio::...` must NOT be misclassified as diffs/stack frames.
        let index_prose = "An index 0..10 slice must never panic in cortex. Also how does maintainers.toml quorum work?";
        assert_eq!(split_recall_clauses(index_prose).len(), 2);
        let num_colon_prose = "1: How does tokio::sync::mpsc::unbounded_channel get banned? Also how does maintainers.toml quorum work?";
        assert_eq!(split_recall_clauses(num_colon_prose).len(), 2);

        // Adversarial O(N) stress check (10k repetitive short fragments / `?` / `)?`).
        let stress_short = "a. ".repeat(4_000);
        assert_eq!(split_recall_clauses(&stress_short).len(), 1);
        let stress_q = " ? ".repeat(4_000);
        assert!(!split_recall_clauses(&stress_q).is_empty());
        let stress_try = "a)? ".repeat(4_000);
        assert!(!split_recall_clauses(&stress_try).is_empty());

        let at_prose = "How does ADR-0006 isolate FFI?\n\nat scale (e.g. 50k nodes), how does IVF work?";
        assert_eq!(split_recall_clauses(at_prose).len(), 2);

        let multiline_q = "Check unclosed \"quote on line one\nNext line keeps \"quoted. period\" intact. How does ADR-0006 isolate FFI?";
        let mq = split_recall_clauses(multiline_q);
        assert_eq!(mq.len(), 2, "{mq:?}");
        assert!(mq[0].contains("\"quoted. period\""));

        let dup = "How does ADR-0006 isolate unsafe FFI crates? How does ADR-0006 isolate unsafe FFI crates?";
        assert_eq!(split_recall_clauses(dup).len(), 1);

        let five = "First question about ADR-0006 FFI isolation?\nSecond question about maintainers.toml quorum?\nThird question about sha256_verify assembly?\nFourth question about ci-check SARIF attribution?\nFifth question about depends_on graph links?";
        let capped = split_recall_clauses(five);
        assert_eq!(capped.len(), MAX_RECALL_CLAUSES);
        assert!(capped[2].contains("sha256_verify"));
        assert!(capped[2].contains("SARIF"));
        assert!(capped[2].contains("depends_on"));

        let lead = "Ok! Sure! How does ADR-0006 isolate unsafe FFI crates?";
        assert_eq!(split_recall_clauses(lead).len(), 1);
    }
}
