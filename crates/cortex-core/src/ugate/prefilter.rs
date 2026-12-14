//! Language-agnostic 5-stage structural prefilter for U-Gate v2 (`ADR-0008` §1, `ADR-0030` §2,
//! `< 1 ms`, `0` neural passes, `0` static natural-language lexicons).

#![forbid(unsafe_code)]

use super::prefilter_spans::{LineSpanIndex, strip_inline_backticks_and_quotes};
use crate::gemini_transcript::GeminiMessageRole;
use unicode_segmentation::UnicodeSegmentation;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrefilterOutcome {
    Pass { cleaned: String },
    Drop { reason: &'static str },
}

/// Stage 1: strict `User`-only transcript turn gate (drops `Assistant`, `Tool`, `System`, unknown).
#[inline]
pub fn is_ingestible_transcript_turn(role: &GeminiMessageRole) -> bool {
    matches!(role, GeminiMessageRole::User)
}

#[inline]
pub fn is_user_transcript_turn(role: &GeminiMessageRole) -> bool {
    is_ingestible_transcript_turn(role)
}

/// Stage 5: exact language-agnostic dedup key `BLAKE3(namespace || "\0" || normalize_unicode_lower(text))`.
pub fn exact_dedup_hash(namespace: &str, text: &str) -> String {
    let normalized = crate::util::normalize_unicode_lower(text);
    let mut hasher = blake3::Hasher::new();
    hasher.update(namespace.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(normalized.as_bytes());
    hasher.finalize().to_hex().to_string()
}

#[inline]
pub fn provisional_sentence_dedup_hash(namespace: &str, text: &str) -> String {
    exact_dedup_hash(namespace, text)
}

fn is_cjk_kana_hangul(c: char) -> bool {
    matches!(
        c as u32,
        0x1100..=0x11FF
            | 0x3040..=0x30FF
            | 0x3400..=0x4DBF
            | 0x4E00..=0x9FFF
            | 0xAC00..=0xD7AF
            | 0xF900..=0xFAFF
            | 0xFF65..=0xFF9F
    )
}

/// Non-space-delimited abugida scripts (Thai, Lao, Tibetan, Myanmar, Khmer) exempt from the
/// whitespace word-count check while still enforcing `>= 20` graphemes and `>= 12` alnum chars.
fn is_non_space_abugida(c: char) -> bool {
    matches!(
        c as u32,
        0x0E00..=0x0E7F
            | 0x0E80..=0x0EFF
            | 0x0F00..=0x0FFF
            | 0x1000..=0x109F
            | 0x1780..=0x17FF
    )
}

fn collapse_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_diff_json_or_stack_line(t: &str) -> bool {
    !t.is_empty()
        && (t.starts_with("diff --git ")
            || t.starts_with("@@ ")
            || t == "@@"
            || t.starts_with("+++ ")
            || t.starts_with("--- ")
            || (t.starts_with("index ") && t.contains(".."))
            || ((t.starts_with('{') || t.starts_with('['))
                && (t.ends_with(['}', ']', ',']) || t.contains("\":")))
            || matches!(t, "{" | "}" | "}," | "[" | "]" | "],")
            || t.starts_with("Traceback (most recent call last):")
            || t.starts_with("stack backtrace:")
            || (t.starts_with("File \"") && t.contains(", line "))
            || (t.starts_with("thread '") && t.contains("panicked at"))
            || (t.starts_with("goroutine ") && t.contains("[running]:"))
            || (t.starts_with("at ") && t.contains(['(', ':']))
            || t.split_once(':').is_some_and(|(h, r)| {
                !h.is_empty()
                    && h.bytes().all(|b| b.is_ascii_digit())
                    && r.trim_start().contains("::")
            }))
}

fn is_hidden_control_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}')
        || matches!(c, '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

fn strip_hidden_control_and_bidi_line(line: &str) -> String {
    line.chars()
        .filter_map(|c| {
            c.is_whitespace()
                .then_some(' ')
                .or_else(|| (!is_hidden_control_or_bidi(c)).then_some(c))
        })
        .collect()
}

/// Sanitize a raw U-Gate display sentence for persistence (`ADR-0030` §2): strips ASCII/Unicode
/// control characters and Trojan-Source bidi/zero-width controls, collapses whitespace runs to
/// single ASCII spaces, and preserves inline backticks and double-quoted literals verbatim.
pub fn sanitize_ugate_display_text(raw: &str) -> String {
    collapse_whitespace(&strip_hidden_control_and_bidi_line(raw))
}

/// Stage 2 shared line stripper: removes fenced code blocks (including multiple inline fences per
/// line prior to quote scanning so inline fences never split surrounding quotes), diff hunks, JSON
/// payloads, and stack traces; when `strip_inline` is `true`, also strips hidden control/bidi
/// characters, inline quotes, and code/command backticks.
pub(crate) fn strip_structural_lines(raw_block: &str, strip_inline: bool) -> String {
    let mut out = String::with_capacity(raw_block.len());
    let mut in_fence: Option<&str> = None;
    let push_line = |dst: &mut String, seg: &str| {
        if strip_inline {
            let clean = strip_hidden_control_and_bidi_line(seg);
            dst.push_str(&strip_inline_backticks_and_quotes(&clean));
        } else {
            dst.push_str(seg);
        }
    };
    for raw_line in raw_block.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if let Some(fence) = in_fence {
            if trimmed.starts_with(fence) {
                in_fence = None;
            }
            out.push('\n');
            continue;
        }
        if ["```", "~~~"].into_iter().any(|f| line.contains(f)) {
            let mut assembled = String::with_capacity(line.len());
            let mut rest = line;
            while let Some((idx, fence)) = ["```", "~~~"]
                .into_iter()
                .filter_map(|f| rest.find(f).map(|i| (i, f)))
                .min_by_key(|&(i, _)| i)
            {
                let before = rest[..idx].trim();
                if !before.is_empty() && !is_diff_json_or_stack_line(before) {
                    if !assembled.is_empty() {
                        assembled.push(' ');
                    }
                    assembled.push_str(before);
                }
                let after = &rest[idx + fence.len()..];
                if let Some(close_rel) = after.find(fence) {
                    rest = &after[close_rel + fence.len()..];
                } else {
                    in_fence = Some(fence);
                    rest = "";
                    break;
                }
            }
            let tail = rest.trim();
            if !tail.is_empty() && !is_diff_json_or_stack_line(tail) {
                if !assembled.is_empty() {
                    assembled.push(' ');
                }
                assembled.push_str(tail);
            }
            if !assembled.is_empty() {
                push_line(&mut out, &assembled);
            }
        } else if !is_diff_json_or_stack_line(trimmed) {
            push_line(&mut out, line);
        }
        out.push('\n');
    }
    out
}

/// Stage 2: strip fenced code, diff hunks, JSON/stack traces, quotes, and command backticks.
pub fn strip_structural_non_prose(raw_block: &str) -> String {
    strip_structural_lines(raw_block, true)
}

fn is_abbreviation_dot(cur: &str) -> bool {
    let last_tok = cur
        .strip_suffix('.')
        .unwrap_or(cur)
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | '[' | ',' | ';'))
        .next_back()
        .unwrap_or("");
    crate::util::is_technical_sentence_abbreviation(last_tok)
}

/// Return `true` when `chars[i]` terminates a sentence across Latin, CJK, Arabic, Devanagari,
/// Armenian, Ethiopic, Myanmar, Tibetan, Khmer, and raw pre-NFC Greek (`;` `U+037E`).
/// Mid-word Armenian question mark `՞` (`U+055E`) is never a split boundary (`ADR-0030` §2).
fn is_sentence_boundary(chars: &[char], i: usize, cur: &str) -> bool {
    match chars[i] {
        '\n' | '?' | '!' | '。' | '？' | '！' | '؟' | '।' | '॥' | '։' | '።' | '፧' | '။'
        | '།' | '។' | '\u{037E}' => true,
        '.' => {
            let prev_digit = i > 0 && chars[i - 1].is_ascii_digit();
            let next_digit = i + 1 < chars.len() && chars[i + 1].is_ascii_digit();
            let next_brk = i + 1 >= chars.len()
                || chars[i + 1].is_whitespace()
                || matches!(chars[i + 1], ')' | ']' | '»' | '”' | '"');
            !(prev_digit && next_digit) && next_brk && !is_abbreviation_dot(cur)
        }
        _ => false,
    }
}

fn split_sentence_chunks(text: &str, preserve_inline_spans: bool) -> Vec<String> {
    let mut chunks = Vec::new();
    for line in text.split_inclusive('\n') {
        let chars: Vec<char> = line.chars().collect();
        let mut span_idx = preserve_inline_spans.then(|| LineSpanIndex::new(&chars));
        let mut cur = String::new();
        let mut i = 0usize;
        while i < chars.len() {
            let ch = chars[i];
            if let Some(ref mut idx) = span_idx {
                if ch == '`' {
                    let (ticks, close) = idx.find_backtick_span(&chars, i);
                    let next_i = close.map_or(i + ticks, |end| end + ticks);
                    cur.extend(&chars[i..next_i]);
                    i = next_i;
                    continue;
                }
                if let Some(end) = idx.find_quote_span_end(&chars, i) {
                    cur.extend(&chars[i..=end]);
                    i = end + 1;
                    continue;
                }
            }
            cur.push(ch);
            if is_sentence_boundary(&chars, i, &cur) {
                chunks.push(std::mem::take(&mut cur));
            }
            i += 1;
        }
        if !cur.is_empty() {
            chunks.push(cur);
        }
    }
    chunks
}

/// Stage 2 + 3: sanitize and split on Unicode sentence terminators (`ADR-0030` §2).
pub fn split_sentences_for_ingest(raw_block: &str) -> Vec<String> {
    let sanitized = strip_structural_non_prose(raw_block);
    split_sentence_chunks(&sanitized, false)
        .into_iter()
        .map(|chunk| collapse_whitespace(&chunk))
        .filter(|s| s.chars().any(char::is_alphanumeric))
        .collect()
}

/// Stage 2 + 3 (raw-preserving, `ADR-0030` §2): strip fenced code blocks, diff hunks, JSON
/// payloads, and stack traces while preserving inline backticks and double-quoted literals,
/// returning `(raw_display, cleaned)` pairs for each prose sentence.
pub fn split_raw_sentences_for_ingest(raw_block: &str) -> Vec<(String, String)> {
    let block_cleaned = strip_structural_lines(raw_block, false);
    split_sentence_chunks(&block_cleaned, true)
        .into_iter()
        .filter_map(|chunk| {
            let raw_display = sanitize_ugate_display_text(&chunk);
            if raw_display.is_empty() || is_diff_json_or_stack_line(&raw_display) {
                return None;
            }
            let cleaned = collapse_whitespace(&strip_inline_backticks_and_quotes(&raw_display));
            cleaned
                .chars()
                .any(char::is_alphanumeric)
                .then_some((raw_display, cleaned))
        })
        .collect()
}

/// Stage 4 core evaluator strictly over `cleaned` prose (`ADR-0030` §2):
/// evaluates question punctuation prior to NFC (preserving raw Greek `;` `U+037E` distinct from
/// ASCII `;` and mid-word Armenian `՞`), enforces UAX #29 grapheme length on `cleaned`, and
/// excludes full Unicode combining marks and Tibetan tsheg separators from symbol density.
pub(crate) fn prefilter_prepared_sentence(cleaned: String) -> PrefilterOutcome {
    let drop_with = |reason| PrefilterOutcome::Drop { reason };
    if !cleaned.chars().any(char::is_alphanumeric) {
        return drop_with("empty_or_non_prose");
    }
    let trimmed_q = cleaned.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '”' | '’' | ')' | ']' | '»')
    });
    if trimmed_q.ends_with(['?', '？', '؟', '\u{037E}', '፧']) || cleaned.contains('՞') {
        return drop_with("question_punctuation");
    }
    let (mut non_ws, mut alnum, mut cjk, mut abugida, mut symbols) = (0usize, 0, 0, 0, 0);
    for ch in cleaned.chars() {
        if ch.is_whitespace()
            || crate::util::is_combining_mark(ch)
            || matches!(ch, '་' | '༌')
        {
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
        } else {
            symbols += 1;
        }
    }
    let cleaned_graphemes = cleaned.graphemes(true).take(20).count();
    let cleaned_alnum_words = cleaned
        .split_whitespace()
        .filter(|tok| tok.chars().any(char::is_alphanumeric))
        .count();
    if cjk >= 4 || (cjk > 0 && cjk * 2 >= non_ws) {
        if alnum < 8 {
            return drop_with("short_ack_cjk");
        }
    } else if abugida >= 8 || (abugida > 0 && abugida * 2 >= non_ws) {
        if cleaned_graphemes < 20 || alnum < 12 {
            return drop_with("short_ack");
        }
    } else if cleaned_graphemes < 20 || cleaned_alnum_words < 4 {
        return drop_with("short_ack");
    }
    if non_ws > 0 && symbols * 100 > non_ws * 35 {
        return drop_with("high_symbol_density");
    }
    PrefilterOutcome::Pass { cleaned }
}

/// Single-pass block strip + display sanitization + Stage 4 evaluation for `ingest_ugate_sentence`.
pub(crate) fn prefilter_sentence_with_display(raw_sentence: &str) -> (String, PrefilterOutcome) {
    let block_stripped = strip_structural_lines(raw_sentence, false);
    let raw_display = sanitize_ugate_display_text(&block_stripped);
    let mut cleaned = String::with_capacity(block_stripped.len());
    for line in block_stripped.split('\n').filter(|l| !l.is_empty()) {
        let sanitized_line = strip_hidden_control_and_bidi_line(line);
        cleaned.push_str(&strip_inline_backticks_and_quotes(&sanitized_line));
        cleaned.push(' ');
    }
    let outcome = prefilter_prepared_sentence(collapse_whitespace(&cleaned));
    (raw_display, outcome)
}

/// Stage 4: language-agnostic structural noise filter (`< 1 ms`, `0` neural passes).
pub fn prefilter_sentence(raw_sentence: &str) -> PrefilterOutcome {
    prefilter_sentence_with_display(raw_sentence).1
}

/// Evaluate Stages 2–4 across a batch of transcript utterances without invoking SQLite or neural E5,
/// returning `(parsed_sentences, surviving_sentences, prefilter_dropped)`.
pub fn count_prefilter_surviving_sentences(utterances: &[String]) -> (usize, usize, usize) {
    let mut parsed_sentences = 0usize;
    let mut surviving_sentences = 0usize;
    let mut prefilter_dropped = 0usize;
    for utt in utterances {
        for (_raw_display, cleaned) in split_raw_sentences_for_ingest(utt) {
            parsed_sentences += 1;
            match prefilter_prepared_sentence(cleaned) {
                PrefilterOutcome::Pass { .. } => surviving_sentences += 1,
                PrefilterOutcome::Drop { .. } => prefilter_dropped += 1,
            }
        }
    }
    (parsed_sentences, surviving_sentences, prefilter_dropped)
}
