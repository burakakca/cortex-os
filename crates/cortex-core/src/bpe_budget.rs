//! Deterministic TR/EN-aware BPE token budget estimator for hook context envelopes (`D4`).
//!
//! Models English/code ASCII at `4.0 B/token` (`ceil(ascii_bytes / 4.0)`) and non-ASCII UTF-8
//! codepoints at `1.35 tokens/char` (`ceil(non_ascii_chars * 1.35)`), accurately capturing
//! agglutinative Turkish morphology (`~2.8–3.1 B/token`) without loading external BPE tables.

#![forbid(unsafe_code)]

/// Default maximum token budget injected per lifecycle hook invocation (`PreInvocation` / `BeforeAgent`).
pub const DEFAULT_HOOK_TOKEN_BUDGET: usize = 1200;

/// Token budget reserved for the opening & closing `<cortex_context_<32-hex-nonce>>` XML tags
/// and untrusted-data preamble line.
pub const HEX_NONCE_PAIR_TOKENS: usize = 40;

/// Estimate BPE token count for `text`:
/// - ASCII bytes: `ceil(ascii_bytes / 4.0)`
/// - Non-ASCII UTF-8 codepoints: `ceil(non_ascii_chars * 1.35)` (exact integer `(n * 135).div_ceil(100)`).
pub fn estimate_bpe_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }

    let mut ascii_bytes = 0usize;
    let mut non_ascii_chars = 0usize;
    for ch in text.chars() {
        if ch.is_ascii() {
            ascii_bytes += 1;
        } else {
            non_ascii_chars += 1;
        }
    }

    let ascii_tokens = ascii_bytes.div_ceil(4);
    let non_ascii_tokens = non_ascii_chars.saturating_mul(135).div_ceil(100);
    ascii_tokens.saturating_add(non_ascii_tokens)
}

/// Estimate total hook XML envelope tokens including [`HEX_NONCE_PAIR_TOKENS`] (`40` tokens).
#[cfg(any(test, feature = "test-support"))]
#[inline]
pub fn estimate_envelope_bpe_tokens(body_text: &str) -> usize {
    estimate_bpe_tokens(body_text).saturating_add(HEX_NONCE_PAIR_TOKENS)
}

#[inline]
fn floor_utf8_char_boundary(s: &str, index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    let mut i = index;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// Compute the maximum UTF-8 byte budget corresponding to `token_budget` calibrated to the
/// ASCII / non-ASCII character density of `text_sample`.
///
/// When the computed byte limit falls inside `text_sample`, snaps downward to a valid UTF-8
/// codepoint boundary so slicing `&text_sample[..limit]` can never panic.
pub fn max_utf8_bytes_for_token_budget(text_sample: &str, token_budget: usize) -> usize {
    if token_budget == 0 {
        return 0;
    }
    if text_sample.is_empty() {
        return token_budget.saturating_mul(4);
    }

    let sample_tokens = estimate_bpe_tokens(text_sample).max(1);
    let sample_bytes = text_sample.len();

    // Exact integer floor of `token_budget * (sample_bytes / sample_tokens)` using u128 to prevent overflow.
    let scaled = (token_budget as u128)
        .saturating_mul(sample_bytes as u128)
        / (sample_tokens as u128);
    let clamped = (scaled as usize).clamp(token_budget, token_budget.saturating_mul(4));

    if clamped < text_sample.len() {
        floor_utf8_char_boundary(text_sample, clamped)
    } else {
        clamped
    }
}

/// Zero-allocation UTF-8-safe prefix slice bounded to `token_budget` estimated BPE tokens.
pub fn truncate_utf8_to_token_budget(text: &str, token_budget: usize) -> &str {
    if token_budget == 0 || text.is_empty() {
        return "";
    }
    if estimate_bpe_tokens(text) <= token_budget {
        return text;
    }

    let mut end = max_utf8_bytes_for_token_budget(text, token_budget).min(text.len());
    end = floor_utf8_char_boundary(text, end);
    while end > 0 && estimate_bpe_tokens(&text[..end]) > token_budget {
        end = floor_utf8_char_boundary(text, end - 1);
    }
    &text[..end]
}

fn snap_prefix_to_word_boundary(normalized: &str, cut_byte: usize) -> &str {
    let safe_cut = floor_utf8_char_boundary(normalized, cut_byte);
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
        // Single unbroken token longer than the cap: fall back safely to char boundary.
        prefix.trim_end()
    };
    let clean = snapped.trim_end_matches(|c: char| {
        c.is_whitespace() || matches!(c, ',' | ';' | ':' | '-' | '/')
    });
    if clean.is_empty() {
        snapped
    } else {
        clean
    }
}

/// Normalize whitespace and truncate `raw` to at most `max_chars` Unicode scalar values on a
/// UTF-8 word boundary with trailing `"..."`, avoiding mid-word cutoffs (`DF-02c`, `DF-03`).
pub fn truncate_utf8_word_boundary_ellipsis(raw: &str, max_chars: usize) -> String {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if max_chars == 0 || normalized.is_empty() {
        return String::new();
    }
    if let Some((byte_idx, _)) = normalized.char_indices().nth(max_chars) {
        let cut = snap_prefix_to_word_boundary(&normalized, byte_idx);
        format!("{cut}...")
    } else {
        normalized
    }
}

/// Truncate `raw` to at most `token_budget` estimated BPE tokens on a clean UTF-8 word boundary
/// with trailing `"..."` when truncated (`DF-03`).
pub fn truncate_utf8_word_boundary_to_token_budget(raw: &str, token_budget: usize) -> String {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if token_budget == 0 || normalized.is_empty() {
        return String::new();
    }
    if estimate_bpe_tokens(&normalized) <= token_budget {
        return normalized;
    }
    // Reserve 1 token for the trailing "...".
    let content_budget = token_budget.saturating_sub(1).max(1);
    let raw_prefix = truncate_utf8_to_token_budget(&normalized, content_budget);
    let cut = snap_prefix_to_word_boundary(&normalized, raw_prefix.len());
    format!("{cut}...")
}

/// Truncate `raw` to at most `max_bytes` UTF-8 bytes on a clean UTF-8 word boundary with trailing
/// `"..."` when truncated (`DF-03`), never cutting mid-word or mid-codepoint.
pub fn truncate_utf8_word_boundary_bytes(raw: &str, max_bytes: usize) -> String {
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if max_bytes == 0 || normalized.is_empty() {
        return String::new();
    }
    if normalized.len() <= max_bytes {
        return normalized;
    }
    if max_bytes <= 3 {
        let end = floor_utf8_char_boundary(&normalized, max_bytes);
        return normalized[..end].to_string();
    }
    let content_cap = max_bytes - 3;
    let cut = snap_prefix_to_word_boundary(&normalized, content_cap);
    format!("{cut}...")
}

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

fn is_boilerplate_adr_bullet(trimmed: &str) -> bool {
    let low = trimmed.to_ascii_lowercase();
    low.starts_with("- **lifecycle:**")
        || low.starts_with("- **steelman:**")
        || low.starts_with("- **status:**")
}

fn is_decision_heading(trimmed: &str) -> bool {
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

fn strip_list_marker(trimmed: &str) -> Option<&str> {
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

fn clean_clause_markdown(raw: &str) -> String {
    let no_bold = strip_markdown_bold_outside_backticks(raw);
    no_bold.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn split_complete_sentences(text: &str) -> Vec<String> {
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

/// Condense an overly long single normative clause to 1-2 complete leading sentences within
/// `preferred_max_bytes` so 3-5 distinct rules across subsections fit cleanly with zero mid-sentence `...`.
fn condense_clause_on_sentence_boundary(clause: &str, preferred_max_bytes: usize) -> String {
    if clause.len() <= preferred_max_bytes {
        return clause.to_string();
    }
    let sentences = split_complete_sentences(clause);
    if sentences.len() <= 1 {
        return clause.to_string();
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

fn is_markdown_table_or_rule(trimmed: &str) -> bool {
    trimmed.starts_with('|')
        || trimmed == "---"
        || trimmed == "***"
        || trimmed == "___"
        || trimmed.starts_with("```")
}

/// Extract ordered, table-free normative decision clauses from a Markdown ADR or rule body.
/// Prioritizes `## Decision` / `## Invariants` / `## Contract` / `## Karar` clauses FIRST so
/// verbose `Scope boundary:` headers never starve actionable rules (`P0.1` / `DF-Q13`).
fn extract_normative_clauses(cleaned: &str) -> Vec<String> {
    let mut decision_clauses: Vec<String> = Vec::new();
    let mut scope_line: Option<String> = None;
    let mut in_decision_section = false;
    let mut in_code_fence = false;
    let mut pending_label: Option<String> = None;

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence {
            continue;
        }
        if scope_line.is_none() {
            let low = trimmed.to_ascii_lowercase();
            if low.starts_with("- **scope boundary:**") || low.starts_with("- **scope:**") {
                let text = clean_clause_markdown(trimmed.trim_start_matches('-').trim());
                if !text.is_empty() {
                    scope_line = Some(text);
                }
            }
        }
        if trimmed.starts_with("## ") {
            pending_label = None;
            in_decision_section = is_decision_heading(trimmed);
            continue;
        }
        if !in_decision_section || trimmed.is_empty() || is_markdown_table_or_rule(trimmed) {
            continue;
        }
        if trimmed.starts_with("### ") || trimmed.starts_with("#### ") {
            pending_label = None;
            continue;
        }
        if let Some(item) = strip_list_marker(trimmed) {
            let clean = clean_clause_markdown(item);
            if clean.is_empty() {
                continue;
            }
            if let Some(lbl) = pending_label.take() {
                decision_clauses.push(format!("{lbl} {clean}"));
            } else if clean.ends_with(':') && clean.len() <= 96 {
                pending_label = Some(clean);
            } else {
                decision_clauses.push(clean);
            }
        } else {
            let clean = clean_clause_markdown(trimmed);
            if clean.is_empty() || clean.ends_with(':') {
                continue;
            }
            for sent in split_complete_sentences(&clean) {
                if sent.len() >= 16 {
                    decision_clauses.push(sent);
                }
            }
        }
    }
    if let Some(lbl) = pending_label {
        decision_clauses.push(lbl);
    }

    if !decision_clauses.is_empty() {
        return decision_clauses;
    }

    // Fallback 1: `Scope boundary:` split into clean sentences when no `## Decision` exists.
    if let Some(scope) = scope_line {
        let sents = split_complete_sentences(&scope);
        if !sents.is_empty() {
            return sents;
        }
        return vec![scope];
    }

    // Fallback 2: non-ADR / already-distilled bullet or plain-prose body.
    let mut fallback: Vec<String> = Vec::new();
    let mut skipped_top_h1 = false;
    in_code_fence = false;
    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("```") {
            in_code_fence = !in_code_fence;
            continue;
        }
        if in_code_fence || trimmed.is_empty() || is_markdown_table_or_rule(trimmed) {
            continue;
        }
        if !skipped_top_h1 && trimmed.starts_with("# ") {
            skipped_top_h1 = true;
            continue;
        }
        if is_boilerplate_adr_bullet(trimmed) || trimmed.starts_with("## ") || trimmed.starts_with("### ") {
            continue;
        }
        if let Some(item) = strip_list_marker(trimmed) {
            let clean = clean_clause_markdown(item);
            if !clean.is_empty() {
                fallback.push(clean);
            }
        } else {
            let clean = clean_clause_markdown(trimmed);
            if !clean.is_empty() {
                fallback.extend(split_complete_sentences(&clean));
            }
        }
    }
    if fallback.is_empty() {
        let single = clean_clause_markdown(cleaned);
        if single.is_empty() { Vec::new() } else { vec![single] }
    } else {
        fallback
    }
}

/// Structured result of ADR/decision distillation, reporting whether any clause had to be
/// hard-truncated mid-sentence with `"..."` due to a tight budget.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistilledBody {
    pub text: String,
    pub truncated: bool,
}

fn pack_clauses_within_bytes(clauses: &[String], max_bytes: usize) -> DistilledBody {
    if max_bytes == 0 || clauses.is_empty() {
        return DistilledBody {
            text: String::new(),
            truncated: false,
        };
    }
    let per_clause_pref = (max_bytes / 2).clamp(160, 280);
    let mut lines: Vec<String> = Vec::new();
    let mut used = 0usize;

    for raw_clause in clauses {
        let condensed = condense_clause_on_sentence_boundary(raw_clause, per_clause_pref);
        let bullet = format!("- {condensed}");
        let needed = if lines.is_empty() { bullet.len() } else { 1 + bullet.len() };
        if used + needed <= max_bytes {
            used += needed;
            lines.push(bullet);
            continue;
        }
        // Try just the very first sentence of this clause before stopping.
        if let Some(first_sent) = split_complete_sentences(raw_clause).into_iter().next() {
            let short_bullet = format!("- {first_sent}");
            let short_needed = if lines.is_empty() {
                short_bullet.len()
            } else {
                1 + short_bullet.len()
            };
            if used + short_needed <= max_bytes {
                used += short_needed;
                lines.push(short_bullet);
                continue;
            }
        }
        break;
    }

    if !lines.is_empty() {
        return DistilledBody {
            text: lines.join("\n"),
            truncated: false,
        };
    }

    // Zero-starvation fallback: even the first clause alone exceeded `max_bytes`; snap on a clean
    // UTF-8 word boundary with trailing `"..."` and mark `truncated = true`.
    let fallback_text = truncate_utf8_word_boundary_bytes(&clauses[0], max_bytes);
    let truncated = fallback_text.ends_with("...");
    DistilledBody {
        text: fallback_text,
        truncated,
    }
}

/// Distill a node/ADR body for XML envelope rendering within `max_bytes` UTF-8 bytes, prioritizing
/// complete `## Decision` clauses (skipping tables and verbose `Scope boundary:` headers) and
/// reporting whether a mid-sentence fallback cutoff occurred (`P0.1` / `DF-Q13`).
pub fn distill_decision_body_bytes_detailed(raw_body: &str, max_bytes: usize) -> DistilledBody {
    if max_bytes == 0 || raw_body.trim().is_empty() {
        return DistilledBody {
            text: String::new(),
            truncated: false,
        };
    }
    let cleaned = strip_node_metadata_headers(raw_body);
    let has_adr_sections = cleaned.lines().any(|l| {
        let t = l.trim();
        t.starts_with("## ") || t.starts_with("| ") || is_boilerplate_adr_bullet(t)
    });
    if !has_adr_sections && cleaned.len() <= max_bytes {
        return DistilledBody {
            text: cleaned,
            truncated: false,
        };
    }
    let clauses = extract_normative_clauses(&cleaned);
    pack_clauses_within_bytes(&clauses, max_bytes)
}

/// Distill a node/ADR body for recall within `token_budget` estimated BPE tokens:
/// strips `path_globs:`/`risk_tags:` metadata, preserves short rules verbatim, and extracts
/// complete normative `## Decision` bullets for multi-KB ADRs (`Wave 1 / DF-A`, `P0.1`).
pub fn distill_decision_body_to_token_budget(raw_body: &str, token_budget: usize) -> String {
    if token_budget == 0 || raw_body.trim().is_empty() {
        return String::new();
    }
    let cleaned = strip_node_metadata_headers(raw_body);
    let has_adr_sections = cleaned.lines().any(|l| {
        let t = l.trim();
        t.starts_with("## ") || t.starts_with("| ") || is_boilerplate_adr_bullet(t)
    });
    if !has_adr_sections && estimate_bpe_tokens(&cleaned) <= token_budget {
        return cleaned;
    }
    let clauses = extract_normative_clauses(&cleaned);
    if clauses.is_empty() {
        return String::new();
    }
    let byte_cap = max_utf8_bytes_for_token_budget(&cleaned, token_budget);
    let mut distilled = pack_clauses_within_bytes(&clauses, byte_cap).text;
    if estimate_bpe_tokens(&distilled) > token_budget {
        // Trim whole lines from the end first to avoid mid-sentence truncation.
        let mut kept: Vec<&str> = distilled.lines().collect();
        while kept.len() > 1 && estimate_bpe_tokens(&kept.join("\n")) > token_budget {
            kept.pop();
        }
        distilled = kept.join("\n");
        if estimate_bpe_tokens(&distilled) > token_budget {
            distilled = truncate_utf8_word_boundary_to_token_budget(&distilled, token_budget);
        }
    }
    distilled
}

/// Distill a node/ADR body for XML envelope rendering within `max_bytes` UTF-8 bytes (`P0.1`).
pub fn distill_decision_body_bytes(raw_body: &str, max_bytes: usize) -> String {
    distill_decision_body_bytes_detailed(raw_body, max_bytes).text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimates_ascii_and_turkish_agglutinative_tokens_accurately() {
        assert_eq!(DEFAULT_HOOK_TOKEN_BUDGET, 1200);
        assert_eq!(HEX_NONCE_PAIR_TOKENS, 40);
        assert_eq!(estimate_bpe_tokens(""), 0);
        assert_eq!(estimate_bpe_tokens("abcd"), 1);
        assert_eq!(estimate_bpe_tokens("abcde"), 2);

        // 20 non-ASCII Turkish chars: exact `ceil(20 * 1.35) == 27` (no IEEE-754 float drift to 28).
        let twenty_tr = "şğüöçıİşğüöçıİşğüöçı";
        assert_eq!(twenty_tr.chars().count(), 20);
        assert_eq!(estimate_bpe_tokens(twenty_tr), 27);
        assert_eq!(estimate_envelope_bpe_tokens(twenty_tr), 67);

        let tr_sentence =
            "Ödeme sınırlarında parametreli SQL sorguları zorunludur ve önbellekleme doğrulaması yapılır.";
        let tr_tokens = estimate_bpe_tokens(tr_sentence);
        let bytes_per_tok = (tr_sentence.len() as f64) / (tr_tokens as f64);
        assert!(
            (2.5..=3.6).contains(&bytes_per_tok),
            "Turkish bytes/token should reflect ~2.8-3.2 density, got {bytes_per_tok:.2}"
        );
    }

    #[test]
    fn max_utf8_bytes_and_truncation_respect_multibyte_boundaries() {
        assert_eq!(max_utf8_bytes_for_token_budget("anything", 0), 0);
        assert_eq!(max_utf8_bytes_for_token_budget("", 100), 400);

        let tr_heavy = "Çalıştırılamayan bağlantılarımızın güvenliği — ".repeat(20);
        let cap = max_utf8_bytes_for_token_budget(&tr_heavy, 50);
        assert!(cap < 50 * 4, "Turkish sample must yield tighter byte budget than pure ASCII");
        assert!(tr_heavy.is_char_boundary(cap));

        let truncated = truncate_utf8_to_token_budget(&tr_heavy, 50);
        assert!(estimate_bpe_tokens(truncated) <= 50);
        assert!(!truncated.is_empty());
    }

    #[test]
    fn word_boundary_ellipsis_never_cuts_mid_word() {
        // Reproduces DF-02c / DF-03 `ci-ch...` mid-word cutoff regression.
        let s = "Refactor ci-check AST pipeline for multi-tenant isolation";
        let cut = truncate_utf8_word_boundary_ellipsis(s, 14);
        assert_eq!(cut, "Refactor...");
        assert!(!cut.contains("ci-ch"));

        // Exact boundary right before whitespace keeps the full word.
        let exact = truncate_utf8_word_boundary_ellipsis(s, 17);
        assert_eq!(exact, "Refactor ci-check...");

        // Token-budget variant keeps UTF-8 Turkish words intact and respects budget.
        let tr = "Ödeme sınırlarında doğrulama kuralları ve ci-check kontrolleri zorunludur.";
        let tok_cut = truncate_utf8_word_boundary_to_token_budget(tr, 10);
        assert!(tok_cut.ends_with("..."));
        assert!(estimate_bpe_tokens(&tok_cut) <= 10);
        assert!(!tok_cut.contains("ci-ch"));
    }

    #[test]
    fn wave1_distill_decision_body_strips_path_globs_and_surfaces_normative_decision_prose() {
        let realistic_adr = format!(
            "path_globs: [\"crates/cortex-core/src/schema.rs\", \"crates/cortex-core/src/db/**\", \"crates/cortex-cli/src/harnesses/**\"]\n\
             risk_tags: [\"security\", \"storage\", \"one_way_door\"]\n\
             # ADR-0005: Migration v4 Namespace Isolation & Strict Governance\n\n\
             - **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter.\n\
             - **Scope boundary:** Covers composite UNIQUE(namespace, uid) isolation, namespace-keyed scip_meta, and layered OS peer ancestry.\n\
             - **Steelman:** Challenge 1 run against v3.7.1.\n\n\
             ## Context\n\n\
             {}\n\n\
             ## Decision\n\n\
             1. Replace global UNIQUE(uid) with composite UNIQUE(namespace, uid) across all workspace tables.\n\
             2. Require typed ApprovalAttestation on every HUMAN_VERIFIED insert.\n",
            "Long background narrative paragraph explaining historical audit observations. ".repeat(40)
        );
        assert!(realistic_adr.len() > 3500);

        let distilled_bytes = distill_decision_body_bytes(&realistic_adr, 480);
        assert!(distilled_bytes.len() <= 480);
        assert!(
            !distilled_bytes.contains("path_globs"),
            "distilled body must NEVER lead with path_globs YAML: {distilled_bytes}"
        );
        assert!(
            !distilled_bytes.contains("risk_tags"),
            "distilled body must strip risk_tags YAML: {distilled_bytes}"
        );
        assert!(
            distilled_bytes.contains("UNIQUE(namespace, uid)"),
            "distilled body must surface Scope boundary / Decision constraints: {distilled_bytes}"
        );

        let distilled_tokens = distill_decision_body_to_token_budget(&realistic_adr, 120);
        assert!(estimate_bpe_tokens(&distilled_tokens) <= 120);
        assert!(!distilled_tokens.contains("path_globs"));
        assert!(distilled_tokens.contains("UNIQUE(namespace, uid)"));
    }

    #[test]
    fn p01_distill_prioritizes_decision_over_verbose_scope_and_skips_markdown_tables() {
        let huge_scope = "Covers historical migration boundaries across crates/cortex-core and crates/cortex-cli with extensive cross-crate rationale. ".repeat(8);
        assert!(huge_scope.len() > 900);
        let real_shape_adr = format!(
            "# ADR-0011: Example Decision With Table\n\n\
             - **Lifecycle:** Sealed.\n\
             - **Scope boundary:** {huge_scope}\n\n\
             ## Context\n\n\
             Background discussion.\n\n\
             ## Decision\n\n\
             | Column A | Column B |\n\
             | --- | --- |\n\
             | TableCellNoise1 | TableCellNoise2 |\n\n\
             ### 1. Core Invariant\n\n\
             - Enforce atomic O_NOFOLLOW verification on every write path.\n\
             - Never ship inline AST suppressions in generated diffs.\n\
             - **Audit rule:**\n\
               - Record canonical Blake3 hashes before sealing.\n"
        );
        let detailed = distill_decision_body_bytes_detailed(&real_shape_adr, 420);
        assert!(
            !detailed.truncated,
            "complete decision clauses must fit without mid-sentence truncation: {:?}",
            detailed
        );
        assert!(detailed.text.contains("O_NOFOLLOW verification"));
        assert!(detailed.text.contains("inline AST suppressions"));
        assert!(detailed.text.contains("Audit rule: Record canonical Blake3 hashes"));
        assert!(!detailed.text.contains("TableCellNoise1"), "tables must be skipped");
        assert!(!detailed.text.contains("| --- |"), "table separators must be skipped");
        assert!(!detailed.text.contains("Scope boundary"), "900B Scope boundary must not starve ## Decision");
        assert!(!detailed.text.ends_with("..."), "must not truncate mid-sentence");

        // Tight budget smaller than clause #1 triggers explicit truncated=true on word boundary.
        let tight = distill_decision_body_bytes_detailed(&real_shape_adr, 32);
        assert!(tight.truncated);
        assert!(tight.text.ends_with("..."));
    }

    #[test]
    fn df_q19_sentence_splitter_ignores_backticks_parens_and_numbered_list_dots() {
        let adr15 = "Operator-Safe Terminal-Period Normalization: trims strictly benign trailing sentence-terminal periods (`.` and CJK `。`) while preserving all intra-sentence tokens and every negation operator. True restatements drop cleanly.";
        let parts15 = split_complete_sentences(adr15);
        assert_eq!(parts15.len(), 2, "must not split inside (`.` and CJK `。`): {parts15:?}");
        assert!(parts15[0].contains("(`.` and CJK `。`) while preserving"));

        let adr11_backticked = "6-Layer Precedence: `1. TIER1_CORTEX_INVARIANT (ADR-0010)` > `2. TIER0_MANAGED_TEMPLATE` > `3. TIER2_SENSITIVE_BREAK_GLASS` > `4. protected_paths_tier1` > `NormalWorkspace`. Second sentence.";
        let parts11_bt = split_complete_sentences(adr11_backticked);
        assert_eq!(parts11_bt.len(), 2, "must not split backticked list numbers: {parts11_bt:?}");
        assert!(parts11_bt[0].contains("4. protected_paths_tier1"));

        let adr11_bare = "Enforce strict precedence: 1. Tier-1 > 2. Tier-0 > 3. Tier-2B > 4. Custom Tier-1. Next rule applies.";
        let parts11_bare = split_complete_sentences(adr11_bare);
        assert_eq!(parts11_bare.len(), 2, "must not split inline numbered list dots: {parts11_bare:?}");
        assert!(parts11_bare[0].contains("4. Custom Tier-1."));

        // Version numbers and normal sentence boundaries after digits still split cleanly.
        let ver = "Targets v3.10.0. Next clause enforces strict parity.";
        let parts_ver = split_complete_sentences(ver);
        assert_eq!(parts_ver.len(), 2, "version sentence boundary must still split: {parts_ver:?}");

        // Markdown bold stripping preserves `**` inside backticked path globs (`DF-Q19`).
        let cleaned = clean_clause_markdown("**6-Layer Precedence:** `dir/**` and `.github/workflows/**` stay intact.");
        assert_eq!(cleaned, "6-Layer Precedence: `dir/**` and `.github/workflows/**` stay intact.");
    }
}
