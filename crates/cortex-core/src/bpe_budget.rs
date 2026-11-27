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
}
