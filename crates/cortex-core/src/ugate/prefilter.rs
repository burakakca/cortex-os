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
    matches!(c as u32, 0x1100..=0x11FF | 0x3040..=0x30FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF | 0xAC00..=0xD7AF | 0xF900..=0xFAFF | 0xFF65..=0xFF9F)
}

fn is_combining_mark(c: char) -> bool {
    matches!(c as u32, 0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
}

fn is_diff_json_or_stack_line(t: &str) -> bool {
    !t.is_empty() && (t.starts_with("diff --git ") || t.starts_with("@@ ") || t == "@@"
        || t.starts_with("+++ ") || t.starts_with("--- ") || (t.starts_with("index ") && t.contains(".."))
        || ((t.starts_with('{') || t.starts_with('[')) && (t.ends_with(['}', ']', ',']) || t.contains("\":")))
        || matches!(t, "{" | "}" | "}," | "[" | "]" | "],")
        || t.starts_with("Traceback (most recent call last):") || t.starts_with("stack backtrace:")
        || (t.starts_with("File \"") && t.contains(", line "))
        || (t.starts_with("thread '") && t.contains("panicked at"))
        || (t.starts_with("goroutine ") && t.contains("[running]:"))
        || (t.starts_with("at ") && t.contains(['(', ':']))
        || t.split_once(':').is_some_and(|(h, r)| !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit()) && r.trim_start().contains("::")))
}

fn is_code_or_command_backtick_span(inner: &str, ticks: usize) -> bool {
    let trimmed = inner.trim();
    if ticks >= 2 || trimmed.is_empty() || trimmed.contains(['\n', '\r'])
        || trimmed.chars().any(|c| matches!(c, '|' | ';' | '&' | '>' | '<' | '$' | '(' | ')' | '{' | '}' | '[' | ']' | '=' | '*' | '\\' | '"' | '\'' | '~'))
    { return true; }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    if tokens.len() > 3 { return true; }
    const CMD_HEADS: &[&str] = &[
        "select", "insert", "update", "delete", "drop", "alter", "create", "grant", "revoke",
        "truncate", "exec", "run", "rm", "cp", "mv", "chmod", "chown", "sudo", "curl", "wget",
        "bash", "sh", "zsh", "python", "python3", "node", "npm", "npx", "cargo", "git", "docker",
        "kubectl", "psql", "mysql", "sqlite3", "redis-cli", "ssh", "cat", "grep", "sed", "awk",
        "find", "xargs", "kill", "export", "eval", "tar", "openssl", "cortex",
    ];
    tokens.len() >= 2 && (CMD_HEADS.contains(&tokens[0].to_ascii_lowercase().as_str())
        || tokens[1..].iter().any(|t| t.starts_with('-')
            || matches!(*t, "FLUSHALL" | "FLUSHDB" | "DROP" | "DELETE" | "TRUNCATE" | "SELECT" | "FROM" | "WHERE" | "SET")))
}

fn strip_inline_backticks_and_quotes(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let (mut out, mut i) = (String::with_capacity(line.len()), 0usize);
    while i < chars.len() {
        match chars[i] {
            '`' => {
                let ticks = chars[i..].iter().take_while(|&&c| c == '`').count();
                let mut j = i + ticks;
                let close = loop {
                    if j + ticks > chars.len() { break None; }
                    if chars[j..j + ticks].iter().all(|&c| c == '`') && (j + ticks == chars.len() || chars[j + ticks] != '`') { break Some(j); }
                    j += 1;
                };
                if let Some(end) = close {
                    let inner: String = chars[i + ticks..end].iter().collect();
                    if is_code_or_command_backtick_span(&inner, ticks) { out.push(' '); } else { out.push_str(inner.trim()); }
                    i = end + ticks;
                } else { i += ticks; }
            }
            '"' | '“' | '«' => {
                let close = match chars[i] { '"' => '"', '“' => '”', _ => '»' };
                if let Some(rel) = chars[i + 1..].iter().position(|&c| c == close) { out.push(' '); i += 2 + rel; }
                else { out.push(chars[i]); i += 1; }
            }
            ch => { out.push(ch); i += 1; }
        }
    }
    out
}

/// Stage 2: strip fenced code, diff hunks, JSON/stack traces, quotes, and command backticks.
pub fn strip_structural_non_prose(raw_block: &str) -> String {
    let (mut cleaned, mut in_fence) = (String::with_capacity(raw_block.len()), None::<&str>);
    for raw_line in raw_block.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if let Some(fence) = in_fence {
            if trimmed.starts_with(fence) { in_fence = None; }
            cleaned.push('\n');
            continue;
        }
        if let Some((idx, fence)) = ["```", "~~~"].into_iter().filter_map(|f| line.find(f).map(|i| (i, f))).min_by_key(|&(i, _)| i) {
            let before = line[..idx].trim();
            if !before.is_empty() && !is_diff_json_or_stack_line(before) { cleaned.push_str(&strip_inline_backticks_and_quotes(before)); }
            let after = &line[idx + fence.len()..];
            if let Some(close_rel) = after.find(fence) {
                let tail = after[close_rel + fence.len()..].trim();
                if !tail.is_empty() && !is_diff_json_or_stack_line(tail) { cleaned.push(' '); cleaned.push_str(&strip_inline_backticks_and_quotes(tail)); }
            } else { in_fence = Some(fence); }
        } else if !is_diff_json_or_stack_line(trimmed) {
            cleaned.push_str(&strip_inline_backticks_and_quotes(line));
        }
        cleaned.push('\n');
    }
    cleaned
}

fn is_abbreviation_dot(cur: &str) -> bool {
    let last_tok = cur.strip_suffix('.').unwrap_or(cur)
        .split(|c: char| c.is_whitespace() || matches!(c, '(' | '[' | ',' | ';')).next_back().unwrap_or("").to_ascii_lowercase();
    matches!(last_tok.as_str(), "e.g" | "i.e" | "vs" | "etc" | "dr" | "mr" | "ms" | "mrs" | "prof" | "inc" | "ltd" | "st")
}

/// Stage 2 + 3: sanitize and split on Unicode terminators (`\n`, `.`, `!`, `?`, `。`, `？`, `！`, `؟`).
pub fn split_sentences_for_ingest(raw_block: &str) -> Vec<String> {
    let sanitized = strip_structural_non_prose(raw_block);
    let (mut sentences, mut cur, chars) = (Vec::new(), String::new(), sanitized.chars().collect::<Vec<_>>());
    let flush = |buf: &mut String, out: &mut Vec<String>| {
        let collapsed: String = buf.split_whitespace().collect::<Vec<_>>().join(" ");
        if collapsed.chars().any(char::is_alphanumeric) { out.push(collapsed); }
        buf.clear();
    };
    for (i, &ch) in chars.iter().enumerate() {
        cur.push(ch);
        let is_boundary = match ch {
            '\n' | '?' | '!' | '。' | '？' | '！' | '؟' => true,
            '.' => {
                let (pd, nd) = (i > 0 && chars[i - 1].is_ascii_digit(), i + 1 < chars.len() && chars[i + 1].is_ascii_digit());
                let next_brk = i + 1 >= chars.len() || chars[i + 1].is_whitespace() || matches!(chars[i + 1], ')' | ']' | '»' | '”' | '"');
                !(pd && nd) && next_brk && !is_abbreviation_dot(&cur)
            }
            _ => false,
        };
        if is_boundary { flush(&mut cur, &mut sentences); }
    }
    flush(&mut cur, &mut sentences);
    sentences
}

/// Stage 4: language-agnostic structural noise filter (`< 1 ms`, `0` BERT).
pub fn prefilter_sentence(raw_sentence: &str) -> PrefilterOutcome {
    let cleaned = strip_structural_non_prose(raw_sentence).split_whitespace().collect::<Vec<_>>().join(" ");
    if !cleaned.chars().any(char::is_alphanumeric) { return PrefilterOutcome::Drop { reason: "empty_or_non_prose" }; }
    let trimmed_q = cleaned.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '”' | '’' | ')' | ']' | '»'));
    if trimmed_q.ends_with(['?', '？', '؟']) { return PrefilterOutcome::Drop { reason: "question_punctuation" }; }
    let (mut graphemes, mut non_ws, mut alnum, mut cjk, mut symbols) = (0usize, 0, 0, 0, 0);
    for ch in cleaned.chars() {
        if !is_combining_mark(ch) { graphemes += 1; }
        if ch.is_whitespace() { continue; }
        non_ws += 1;
        if is_cjk_kana_hangul(ch) { cjk += 1; }
        if ch.is_alphanumeric() { alnum += 1; } else if !is_combining_mark(ch) { symbols += 1; }
    }
    if cjk >= 4 || (cjk > 0 && cjk * 2 >= non_ws) {
        if alnum < 8 { return PrefilterOutcome::Drop { reason: "short_ack_cjk" }; }
    } else if graphemes < 20 || cleaned.split_whitespace().count() < 4 {
        return PrefilterOutcome::Drop { reason: "short_ack" };
    }
    if non_ws > 0 && symbols * 100 > non_ws * 35 { return PrefilterOutcome::Drop { reason: "high_symbol_density" }; }
    PrefilterOutcome::Pass { cleaned }
}
