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
        || title == "summary"
        || title == "executive summary"
        || title == "architecture decision"
        || title == "contract"
        || title == "invariants"
}

fn extract_high_signal_adr_prose(cleaned: &str) -> String {
    let mut scope_line: Option<String> = None;
    let mut decision_lines: Vec<&str> = Vec::new();
    let mut in_decision_section = false;

    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if scope_line.is_none() {
            let low = trimmed.to_ascii_lowercase();
            if low.starts_with("- **scope boundary:**") || low.starts_with("- **scope:**") {
                let text = trimmed
                    .trim_start_matches('-')
                    .trim()
                    .replace("**", "");
                if !text.is_empty() {
                    scope_line = Some(text);
                }
            }
        }
        if trimmed.starts_with("## ") {
            if is_decision_heading(trimmed) {
                in_decision_section = true;
                continue;
            } else if in_decision_section {
                in_decision_section = false;
            }
        }
        if in_decision_section && !trimmed.is_empty() {
            decision_lines.push(trimmed);
        }
    }

    if scope_line.is_some() || !decision_lines.is_empty() {
        let mut parts: Vec<String> = Vec::new();
        if let Some(scope) = scope_line {
            parts.push(scope);
        }
        if !decision_lines.is_empty() {
            parts.push(format!("Decision: {}", decision_lines.join(" ")));
        }
        return parts.join(" ");
    }

    // Fallback for non-ADR or custom-structured Markdown: drop top `# Title` and boilerplate bullets.
    let mut fallback: Vec<&str> = Vec::new();
    let mut skipped_top_h1 = false;
    for raw_line in cleaned.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed == "---" {
            continue;
        }
        if !skipped_top_h1 && trimmed.starts_with("# ") {
            skipped_top_h1 = true;
            continue;
        }
        if is_boilerplate_adr_bullet(trimmed) {
            continue;
        }
        fallback.push(trimmed);
    }
    if fallback.is_empty() {
        cleaned.to_string()
    } else {
        fallback.join(" ")
    }
}

/// Distill a node/ADR body for recall within `token_budget` estimated BPE tokens:
/// strips `path_globs:`/`risk_tags:` metadata, preserves short rules verbatim, and extracts
/// high-signal normative `Scope boundary` + `## Decision` prose for multi-KB ADRs (`Wave 1 / DF-A`).
pub fn distill_decision_body_to_token_budget(raw_body: &str, token_budget: usize) -> String {
    if token_budget == 0 || raw_body.trim().is_empty() {
        return String::new();
    }
    let cleaned = strip_node_metadata_headers(raw_body);
    if estimate_bpe_tokens(&cleaned) <= token_budget {
        return cleaned;
    }
    let distilled = extract_high_signal_adr_prose(&cleaned);
    truncate_utf8_word_boundary_to_token_budget(&distilled, token_budget)
}

/// Distill a node/ADR body for XML envelope rendering within `max_bytes` UTF-8 bytes:
/// strips `path_globs:`/`risk_tags:` metadata, preserves short bodies when they fit, and extracts
/// high-signal `Scope boundary` + `## Decision` prose on clean word boundaries (`Wave 1 / DF-A`).
pub fn distill_decision_body_bytes(raw_body: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || raw_body.trim().is_empty() {
        return String::new();
    }
    let cleaned = strip_node_metadata_headers(raw_body);
    if cleaned.len() <= max_bytes {
        return cleaned;
    }
    let distilled = extract_high_signal_adr_prose(&cleaned);
    truncate_utf8_word_boundary_bytes(&distilled, max_bytes)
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
}
