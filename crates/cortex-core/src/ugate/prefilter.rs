//! Language-agnostic 5-stage structural prefilter for U-Gate v2 (`ADR-0008` §1, `< 1 ms`, `0` BERT).

#![forbid(unsafe_code)]

use crate::gemini_transcript::GeminiMessageRole;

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

fn is_combining_mark(c: char) -> bool {
    matches!(
        c as u32,
        0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F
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

fn is_shell_or_sql_head(h: &str) -> bool {
    matches!(h, "select" | "insert" | "update" | "delete" | "drop")
        || matches!(h, "alter" | "create" | "grant" | "revoke" | "truncate")
        || matches!(h, "exec" | "run" | "eval" | "export" | "rm" | "cp" | "mv")
        || matches!(h, "chmod" | "chown" | "sudo" | "curl" | "wget" | "ssh")
        || matches!(h, "bash" | "sh" | "zsh" | "python" | "python3" | "node")
        || matches!(h, "npm" | "npx" | "cargo" | "git" | "docker" | "kubectl")
        || matches!(h, "psql" | "mysql" | "sqlite3" | "redis-cli" | "cat")
        || matches!(h, "grep" | "sed" | "awk" | "find" | "xargs" | "kill")
        || matches!(h, "tar" | "openssl" | "cortex")
}

fn is_code_or_command_backtick_span(inner: &str, ticks: usize) -> bool {
    const CODE_CHARS: [char; 19] = [
        '|', ';', '&', '>', '<', '$', '(', ')', '{', '}', '[', ']', '=', '*', '\\', '"', '\'', '~',
        '\n',
    ];
    let trimmed = inner.trim();
    if ticks >= 2 || trimmed.is_empty() || trimmed.contains('\r') || trimmed.contains(CODE_CHARS) {
        return true;
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() > 3 {
        return true;
    }
    if tokens.len() < 2 {
        return false;
    }
    let is_kw = |t: &str| {
        t.starts_with('-')
            || matches!(t, "FLUSHALL" | "FLUSHDB" | "DROP" | "DELETE" | "TRUNCATE")
            || matches!(t, "SELECT" | "FROM" | "WHERE" | "SET")
    };
    is_shell_or_sql_head(&tokens[0].to_ascii_lowercase()) || tokens[1..].iter().any(|&t| is_kw(t))
}

fn find_backtick_span(chars: &[char], i: usize) -> (usize, Option<usize>) {
    let ticks = chars[i..].iter().take_while(|&&c| c == '`').count();
    let end = (i + ticks..=chars.len().saturating_sub(ticks))
        .take_while(|&j| chars[j] != '\n')
        .find(|&j| {
            chars[j..j + ticks].iter().all(|&c| c == '`') && chars.get(j + ticks) != Some(&'`')
        });
    (ticks, end)
}

fn find_quote_span_end(chars: &[char], i: usize) -> Option<usize> {
    let close_ch = match chars[i] {
        '"' => '"',
        '“' => '”',
        '«' => '»',
        _ => return None,
    };
    chars[i + 1..]
        .iter()
        .take_while(|&&c| c != '\n')
        .position(|&c| c == close_ch)
        .map(|rel| i + 1 + rel)
}

fn strip_inline_backticks_and_quotes(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '`' {
            let (ticks, close) = find_backtick_span(&chars, i);
            if let Some(end) = close {
                let inner: String = chars[i + ticks..end].iter().collect();
                if is_code_or_command_backtick_span(&inner, ticks) {
                    out.push(' ');
                } else {
                    out.push_str(inner.trim());
                }
                i = end + ticks;
            } else {
                i += ticks;
            }
        } else if let Some(end) = find_quote_span_end(&chars, i) {
            out.push(' ');
            i = end + 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

/// Sanitize a raw U-Gate display sentence for persistence (`DF-314-22`): strips ASCII/Unicode
/// control characters and Trojan-Source bidi/zero-width controls, collapses whitespace runs to
/// single ASCII spaces, and preserves inline backticks and double-quoted literals verbatim.
pub fn sanitize_ugate_display_text(raw: &str) -> String {
    let is_hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}')
            || matches!(c, '\u{2060}'..='\u{2069}' | '\u{FEFF}')
    };
    let filtered: String = raw
        .chars()
        .filter_map(|c| {
            c.is_whitespace()
                .then_some(' ')
                .or_else(|| (!is_hidden(c)).then_some(c))
        })
        .collect();
    collapse_whitespace(&filtered)
}

/// Stage 2 shared line stripper: removes fenced code blocks, diff hunks, JSON payloads, and stack
/// traces; when `strip_inline` is `true`, also removes inline quotes and code/command backticks.
pub(crate) fn strip_structural_lines(raw_block: &str, strip_inline: bool) -> String {
    let mut out = String::with_capacity(raw_block.len());
    let mut in_fence: Option<&str> = None;
    let push_seg = |dst: &mut String, seg: &str, space: bool| {
        if space {
            dst.push(' ');
        }
        if strip_inline {
            dst.push_str(&strip_inline_backticks_and_quotes(seg));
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
        if let Some((idx, fence)) = ["```", "~~~"]
            .into_iter()
            .filter_map(|f| line.find(f).map(|i| (i, f)))
            .min_by_key(|&(i, _)| i)
        {
            let before = line[..idx].trim();
            if !before.is_empty() && !is_diff_json_or_stack_line(before) {
                push_seg(&mut out, before, false);
            }
            let after = &line[idx + fence.len()..];
            if let Some(close_rel) = after.find(fence) {
                let tail = after[close_rel + fence.len()..].trim();
                if !tail.is_empty() && !is_diff_json_or_stack_line(tail) {
                    push_seg(&mut out, tail, true);
                }
            } else {
                in_fence = Some(fence);
            }
        } else if !is_diff_json_or_stack_line(trimmed) {
            push_seg(&mut out, line, false);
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
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        last_tok.as_str(),
        "e.g" | "i.e" | "vs" | "etc" | "dr" | "mr" | "ms" | "mrs" | "prof" | "inc" | "ltd" | "st"
    )
}

fn is_sentence_boundary(chars: &[char], i: usize, cur: &str) -> bool {
    match chars[i] {
        '\n' | '?' | '!' | '。' | '？' | '！' | '؟' => true,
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
    let chars: Vec<char> = text.chars().collect();
    let mut chunks = Vec::new();
    let mut cur = String::new();
    let mut i = 0usize;
    while i < chars.len() {
        let ch = chars[i];
        if preserve_inline_spans && ch == '`' {
            let (ticks, close) = find_backtick_span(&chars, i);
            let next_i = close.map_or(i + ticks, |end| end + ticks);
            cur.extend(&chars[i..next_i]);
            i = next_i;
            continue;
        }
        if preserve_inline_spans && let Some(end) = find_quote_span_end(&chars, i) {
            cur.extend(&chars[i..=end]);
            i = end + 1;
            continue;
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
    chunks
}

/// Stage 2 + 3: sanitize and split on Unicode terminators (`\n`, `.`, `!`, `?`, `。`, `？`, `！`, `؟`).
pub fn split_sentences_for_ingest(raw_block: &str) -> Vec<String> {
    let sanitized = strip_structural_non_prose(raw_block);
    split_sentence_chunks(&sanitized, false)
        .into_iter()
        .map(|chunk| collapse_whitespace(&chunk))
        .filter(|s| s.chars().any(char::is_alphanumeric))
        .collect()
}

/// Stage 2 + 3 (raw-preserving, `DF-314-22`): strip fenced code blocks, diff hunks, JSON payloads,
/// and stack traces while preserving inline backticks and double-quoted literals, returning
/// `(raw_display, cleaned)` pairs for each prose sentence.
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

/// Stage 4 core evaluator over already block-stripped `(raw_no_blocks, cleaned)` text.
pub(crate) fn prefilter_prepared_sentence(
    raw_no_blocks: &str,
    cleaned: String,
) -> PrefilterOutcome {
    let drop_with = |reason| PrefilterOutcome::Drop { reason };
    if !cleaned.chars().any(char::is_alphanumeric) {
        return drop_with("empty_or_non_prose");
    }
    let trimmed_q = cleaned.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '”' | '’' | ')' | ']' | '»')
    });
    if trimmed_q.ends_with(['?', '？', '؟']) {
        return drop_with("question_punctuation");
    }
    let (mut graphemes, mut non_ws, mut alnum, mut cjk, mut symbols) = (0usize, 0, 0, 0, 0);
    for ch in cleaned.chars() {
        if !is_combining_mark(ch) {
            graphemes += 1;
        }
        if ch.is_whitespace() {
            continue;
        }
        non_ws += 1;
        if is_cjk_kana_hangul(ch) {
            cjk += 1;
        }
        if ch.is_alphanumeric() {
            alnum += 1;
        } else if !is_combining_mark(ch) {
            symbols += 1;
        }
    }
    let effective_graphemes = if raw_no_blocks != cleaned {
        graphemes.max(
            raw_no_blocks
                .chars()
                .filter(|&c| !is_combining_mark(c))
                .count(),
        )
    } else {
        graphemes
    };
    let cleaned_alnum_words = cleaned
        .split_whitespace()
        .filter(|tok| tok.chars().any(char::is_alphanumeric))
        .count();
    if cjk >= 4 || (cjk > 0 && cjk * 2 >= non_ws) {
        if alnum < 8 {
            return drop_with("short_ack_cjk");
        }
    } else if effective_graphemes < 20 || cleaned_alnum_words < 4 {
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
    let raw_no_blocks = collapse_whitespace(&block_stripped);
    let mut cleaned = String::with_capacity(block_stripped.len());
    for line in block_stripped.split('\n').filter(|l| !l.is_empty()) {
        cleaned.push_str(&strip_inline_backticks_and_quotes(line));
        cleaned.push(' ');
    }
    let outcome = prefilter_prepared_sentence(&raw_no_blocks, collapse_whitespace(&cleaned));
    (raw_display, outcome)
}

/// Stage 4: language-agnostic structural noise filter (`< 1 ms`, `0` BERT).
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
        for (raw_display, cleaned) in split_raw_sentences_for_ingest(utt) {
            parsed_sentences += 1;
            match prefilter_prepared_sentence(&raw_display, cleaned) {
                PrefilterOutcome::Pass { .. } => surviving_sentences += 1,
                PrefilterOutcome::Drop { .. } => prefilter_dropped += 1,
            }
        }
    }
    (parsed_sentences, surviving_sentences, prefilter_dropped)
}
