//! Deterministic TR/EN-aware BPE token budget estimator for hook context envelopes (`D4`).
//!
//! Models English/code ASCII at `4.0 B/token` (`ceil(ascii_bytes / 4.0)`) and non-ASCII UTF-8
//! codepoints at `1.35 tokens/char` (`ceil(non_ascii_chars * 1.35)`), accurately capturing
//! agglutinative Turkish morphology (`~2.8–3.1 B/token`) without loading external BPE tables.

#![forbid(unsafe_code)]

mod clause_extract;
mod query_rank;
mod sentence;

pub(crate) use query_rank::{
    collect_present_query_tokens, extract_distill_tokens_with_flags,
    extract_normative_decision_headings_and_body, extract_query_word_token_groups,
};
pub use sentence::strip_node_metadata_headers;

use clause_extract::{StructuredClause, extract_structured_clauses};
use query_rank::{build_direct_query_term_weights, rank_clauses_for_query};
use sentence::{
    best_fallback_clause_text_for_query, best_single_sentence_for_query,
    condense_clause_on_sentence_boundary_for_query, is_boilerplate_adr_bullet,
};

/// Default maximum token budget injected per lifecycle hook invocation (`PreInvocation` / `BeforeAgent`).
pub const DEFAULT_HOOK_TOKEN_BUDGET: usize = 1200;

/// Token budget reserved for the opening & closing `<cortex_context_<32-hex-nonce>>` XML tags
/// and untrusted-data preamble line.
pub const HEX_NONCE_PAIR_TOKENS: usize = 40;

/// Streaming single-source-of-truth BPE token accumulator (`DF-314-33`).
///
/// Models ASCII bytes at `4.0 B/token` (`ceil(ascii_bytes / 4.0)`) and non-ASCII UTF-8
/// codepoints at `1.35 tokens/char` (`ceil(non_ascii_chars * 1.35)`) across one or more text
/// slices without per-slice rounding drift or intermediate heap allocations.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BpeSampleCounter {
    total_bytes: usize,
    ascii_bytes: usize,
    non_ascii_chars: usize,
}

impl BpeSampleCounter {
    /// Accumulate UTF-8 byte & ASCII/non-ASCII counts from `text`.
    #[inline]
    pub fn push(&mut self, text: &str) {
        self.total_bytes = self.total_bytes.saturating_add(text.len());
        for ch in text.chars() {
            if ch.is_ascii() {
                self.ascii_bytes += 1;
            } else {
                self.non_ascii_chars += 1;
            }
        }
    }

    /// Total accumulated UTF-8 bytes.
    #[inline]
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Estimated BPE tokens for all accumulated text using the canonical integer formula.
    #[inline]
    pub fn estimated_tokens(&self) -> usize {
        let ascii_tokens = self.ascii_bytes.div_ceil(4);
        let non_ascii_tokens = self.non_ascii_chars.saturating_mul(135).div_ceil(100);
        ascii_tokens.saturating_add(non_ascii_tokens)
    }

    /// Compute the maximum UTF-8 XML body byte budget for `body_tokens`, calibrated against this
    /// sample's exact [`estimate_bpe_tokens`] density plus ~30% ASCII XML tag/attribute overhead
    /// (`DF-314-33`).
    pub fn max_xml_body_bytes(&self, body_tokens: usize) -> usize {
        if body_tokens == 0 {
            return 0;
        }
        let ascii_cap = body_tokens.saturating_mul(4);
        if self.total_bytes == 0 || self.non_ascii_chars == 0 {
            return ascii_cap.max(256);
        }
        let xml_overhead_bytes = (self.total_bytes * 3) / 10;
        let adj_bytes = self.total_bytes.saturating_add(xml_overhead_bytes);
        let adj_tokens = self
            .estimated_tokens()
            .saturating_add(xml_overhead_bytes.div_ceil(4))
            .max(1);
        let scaled = (body_tokens as u128)
            .saturating_mul(adj_bytes as u128)
            / (adj_tokens as u128);
        (scaled as usize).clamp(body_tokens, ascii_cap).max(256)
    }
}

/// Estimate BPE token count for `text`:
/// - ASCII bytes: `ceil(ascii_bytes / 4.0)`
/// - Non-ASCII UTF-8 codepoints: `ceil(non_ascii_chars * 1.35)` (exact integer `(n * 135).div_ceil(100)`).
pub fn estimate_bpe_tokens(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let mut counter = BpeSampleCounter::default();
    counter.push(text);
    counter.estimated_tokens()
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

/// Structured result of ADR/decision distillation, reporting both mid-sentence truncation and
/// how many extracted normative clauses were omitted due to budget limits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistilledBody {
    pub text: String,
    pub truncated: bool,
    pub omitted_clauses: usize,
}

fn pack_clauses_within_bytes_for_query(
    clauses: &[StructuredClause],
    max_bytes: usize,
    query: &str,
) -> DistilledBody {
    if max_bytes == 0 || clauses.is_empty() {
        return DistilledBody {
            text: String::new(),
            truncated: false,
            omitted_clauses: clauses.len(),
        };
    }
    let (ranked, query_weights) = rank_clauses_for_query(clauses, query);
    let per_clause_pref = (max_bytes / 2).clamp(160, 280);
    let mut lines: Vec<String> = Vec::new();
    let mut used = 0usize;

    for clause in &ranked {
        let raw_clause = clause.text.as_str();
        let condensed = condense_clause_on_sentence_boundary_for_query(
            raw_clause,
            per_clause_pref,
            &query_weights,
        );
        let bullet = format!("- {condensed}");
        let needed = if lines.is_empty() { bullet.len() } else { 1 + bullet.len() };
        if used + needed <= max_bytes {
            used += needed;
            lines.push(bullet);
            continue;
        }
        // Try the best single sentence of this clause before skipping/stopping.
        let avail_text = max_bytes
            .saturating_sub(used)
            .saturating_sub(if lines.is_empty() { 2 } else { 3 });
        if let Some(best_sent) =
            best_single_sentence_for_query(raw_clause, avail_text, &query_weights)
        {
            let short_bullet = format!("- {best_sent}");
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
        // If even Rank #1 couldn't fit at all, fall through to clean word-boundary truncation of
        // Rank #1 instead of dropping the highest-relevance clause for an arbitrary short line.
        if lines.is_empty() {
            break;
        }
        // Otherwise skip this oversized clause and check if a shorter high-priority clause fits.
        if max_bytes.saturating_sub(used) < 40 {
            break;
        }
    }

    if !lines.is_empty() {
        let packed = lines.len();
        return DistilledBody {
            text: lines.join("\n"),
            truncated: false,
            omitted_clauses: clauses.len().saturating_sub(packed),
        };
    }

    // Zero-starvation fallback: even Rank #1 alone exceeded `max_bytes`; prefer the query-matched
    // sentence when present and snap on a clean UTF-8 word boundary with trailing `"..."`.
    let fallback_src = best_fallback_clause_text_for_query(&ranked[0].text, &query_weights);
    let fallback_text = truncate_utf8_word_boundary_bytes(&fallback_src, max_bytes);
    let truncated = fallback_text.ends_with("...");
    DistilledBody {
        text: fallback_text,
        truncated,
        omitted_clauses: clauses.len().saturating_sub(1),
    }
}

fn pack_ordered_clause_texts_within_bytes(
    clauses: &[String],
    max_bytes: usize,
    query: &str,
) -> DistilledBody {
    if max_bytes == 0 || clauses.is_empty() {
        return DistilledBody {
            text: String::new(),
            truncated: false,
            omitted_clauses: clauses.len(),
        };
    }
    let query_weights = build_direct_query_term_weights(query);
    let per_clause_pref = (max_bytes / 2).clamp(160, 280);
    let mut lines: Vec<String> = Vec::new();
    let mut used = 0usize;

    for raw_clause in clauses {
        let condensed = condense_clause_on_sentence_boundary_for_query(
            raw_clause,
            per_clause_pref,
            &query_weights,
        );
        let bullet = format!("- {condensed}");
        let needed = if lines.is_empty() { bullet.len() } else { 1 + bullet.len() };
        if used + needed <= max_bytes {
            used += needed;
            lines.push(bullet);
            continue;
        }
        let avail_text = max_bytes
            .saturating_sub(used)
            .saturating_sub(if lines.is_empty() { 2 } else { 3 });
        if let Some(best_sent) =
            best_single_sentence_for_query(raw_clause, avail_text, &query_weights)
        {
            let short_bullet = format!("- {best_sent}");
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
        if lines.is_empty() {
            break;
        }
        if max_bytes.saturating_sub(used) < 40 {
            break;
        }
    }

    if !lines.is_empty() {
        let packed = lines.len();
        return DistilledBody {
            text: lines.join("\n"),
            truncated: false,
            omitted_clauses: clauses.len().saturating_sub(packed),
        };
    }

    let fallback_src = best_fallback_clause_text_for_query(&clauses[0], &query_weights);
    let fallback_text = truncate_utf8_word_boundary_bytes(&fallback_src, max_bytes);
    let truncated = fallback_text.ends_with("...");
    DistilledBody {
        text: fallback_text,
        truncated,
        omitted_clauses: clauses.len().saturating_sub(1),
    }
}

/// Stage-2 distillation entrypoint for XML envelopes (`xml_envelope.rs`) and Steelman briefs
/// (`exocortex_cognitive.rs`):
/// - When `raw_or_stage1_body` is a raw ADR (contains `## `, table, or boilerplate metadata), runs
///   full query-guided extraction + normalized-IDF ranking + section-breadth round-robin.
/// - When `raw_or_stage1_body` was already distilled by Stage 1 (`retrieval.rs`), preserves exact
///   Stage-1 clause ranking without re-running destructive intra-subset IDF over 3-5 bullets, and
///   treats a Stage-1 zero-starvation `"..."`-truncated body as 1 atomic clause so `omitted_clauses`
///   never over-counts.
pub fn distill_stage2_body_bytes_detailed(
    raw_or_stage1_body: &str,
    max_bytes: usize,
    query: &str,
) -> DistilledBody {
    if max_bytes == 0 || raw_or_stage1_body.trim().is_empty() {
        return DistilledBody {
            text: String::new(),
            truncated: false,
            omitted_clauses: 0,
        };
    }
    let cleaned = strip_node_metadata_headers(raw_or_stage1_body);
    let has_adr_sections = cleaned.lines().any(|l| {
        let t = l.trim();
        t.starts_with("## ") || t.starts_with("| ") || is_boilerplate_adr_bullet(t)
    });
    if has_adr_sections {
        let clauses = extract_structured_clauses(&cleaned);
        return pack_clauses_within_bytes_for_query(&clauses, max_bytes, query);
    }
    if cleaned.len() <= max_bytes {
        return DistilledBody {
            text: cleaned,
            truncated: false,
            omitted_clauses: 0,
        };
    }
    let non_empty_lines: Vec<&str> = cleaned
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if non_empty_lines.is_empty() {
        return DistilledBody {
            text: String::new(),
            truncated: false,
            omitted_clauses: 0,
        };
    }
    // Stage-1 already-ranked bullet list (`- ...`): preserve exact Stage-1 priority order!
    if non_empty_lines.iter().all(|l| l.starts_with("- ")) {
        let pre_ranked: Vec<String> = non_empty_lines
            .into_iter()
            .filter_map(|l| l.strip_prefix("- ").map(str::trim))
            .filter(|l| !l.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        return pack_ordered_clause_texts_within_bytes(&pre_ranked, max_bytes, query);
    }
    // Stage-1 zero-starvation truncated single clause (`...`): keep atomic (never re-split!).
    if non_empty_lines.len() == 1 && non_empty_lines[0].ends_with("...") {
        let truncated_text = truncate_utf8_word_boundary_bytes(non_empty_lines[0], max_bytes);
        let truncated = truncated_text.ends_with("...");
        return DistilledBody {
            text: truncated_text,
            truncated,
            omitted_clauses: 0,
        };
    }
    // Plain non-ADR prose exceeding `max_bytes`: preserve document order with direct query weights.
    let clauses: Vec<String> = extract_structured_clauses(&cleaned)
        .into_iter()
        .map(|c| c.text)
        .collect();
    pack_ordered_clause_texts_within_bytes(&clauses, max_bytes, query)
}

/// Convenience wrapper over [`distill_stage2_body_bytes_detailed`] returning the distilled text.
pub fn distill_stage2_body_bytes(
    raw_or_stage1_body: &str,
    max_bytes: usize,
    query: &str,
) -> String {
    distill_stage2_body_bytes_detailed(raw_or_stage1_body, max_bytes, query).text
}

/// Distill a node/ADR body for XML envelope rendering within `max_bytes` UTF-8 bytes, using
/// language-agnostic query-guided clause ranking + section-breadth coverage (`Step 3` / `P0.1`).
pub fn distill_decision_body_bytes_detailed_for_query(
    raw_body: &str,
    max_bytes: usize,
    query: &str,
) -> DistilledBody {
    if max_bytes == 0 || raw_body.trim().is_empty() {
        return DistilledBody {
            text: String::new(),
            truncated: false,
            omitted_clauses: 0,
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
            omitted_clauses: 0,
        };
    }
    let clauses = extract_structured_clauses(&cleaned);
    pack_clauses_within_bytes_for_query(&clauses, max_bytes, query)
}

/// Distill a node/ADR body for XML envelope rendering within `max_bytes` UTF-8 bytes, prioritizing
/// complete `## Decision` clauses (skipping tables and verbose `Scope boundary:` headers) and
/// reporting whether a mid-sentence fallback cutoff occurred (`P0.1` / `DF-Q13`).
pub fn distill_decision_body_bytes_detailed(raw_body: &str, max_bytes: usize) -> DistilledBody {
    distill_decision_body_bytes_detailed_for_query(raw_body, max_bytes, "")
}

/// Distill a node/ADR body for recall within `token_budget` estimated BPE tokens using
/// query-guided clause ranking and honest omission reporting (`Step 3` / `Wave 1`).
pub fn distill_decision_body_to_token_budget_detailed_for_query(
    raw_body: &str,
    token_budget: usize,
    query: &str,
) -> DistilledBody {
    if token_budget == 0 || raw_body.trim().is_empty() {
        return DistilledBody {
            text: String::new(),
            truncated: false,
            omitted_clauses: 0,
        };
    }
    let cleaned = strip_node_metadata_headers(raw_body);
    let has_adr_sections = cleaned.lines().any(|l| {
        let t = l.trim();
        t.starts_with("## ") || t.starts_with("| ") || is_boilerplate_adr_bullet(t)
    });
    if !has_adr_sections && estimate_bpe_tokens(&cleaned) <= token_budget {
        return DistilledBody {
            text: cleaned,
            truncated: false,
            omitted_clauses: 0,
        };
    }
    let clauses = extract_structured_clauses(&cleaned);
    if clauses.is_empty() {
        return DistilledBody {
            text: String::new(),
            truncated: false,
            omitted_clauses: 0,
        };
    }
    let byte_cap = max_utf8_bytes_for_token_budget(&cleaned, token_budget);
    let mut distilled = pack_clauses_within_bytes_for_query(&clauses, byte_cap, query);
    if estimate_bpe_tokens(&distilled.text) > token_budget {
        // Trim whole lines from the end first to avoid mid-sentence truncation.
        let mut kept: Vec<&str> = distilled.text.lines().collect();
        let initial_lines = kept.len();
        while kept.len() > 1 && estimate_bpe_tokens(&kept.join("\n")) > token_budget {
            kept.pop();
        }
        let dropped = initial_lines.saturating_sub(kept.len());
        distilled.omitted_clauses = distilled.omitted_clauses.saturating_add(dropped);
        distilled.text = kept.join("\n");
        if estimate_bpe_tokens(&distilled.text) > token_budget {
            distilled.text = truncate_utf8_word_boundary_to_token_budget(&distilled.text, token_budget);
            distilled.truncated = distilled.text.ends_with("...");
        }
    }
    distilled
}

/// Distill a node/ADR body for recall within `token_budget` estimated BPE tokens using
/// query-guided clause ranking (`Step 3`).
pub fn distill_decision_body_to_token_budget_for_query(
    raw_body: &str,
    token_budget: usize,
    query: &str,
) -> String {
    distill_decision_body_to_token_budget_detailed_for_query(raw_body, token_budget, query).text
}

/// Distill a node/ADR body for recall within `token_budget` estimated BPE tokens:
/// strips `path_globs:`/`risk_tags:` metadata, preserves short rules verbatim, and extracts
/// complete normative `## Decision` bullets for multi-KB ADRs (`Wave 1 / DF-A`, `P0.1`).
pub fn distill_decision_body_to_token_budget(raw_body: &str, token_budget: usize) -> String {
    distill_decision_body_to_token_budget_for_query(raw_body, token_budget, "")
}

/// Distill a node/ADR body for XML envelope or brief rendering within `max_bytes` UTF-8 bytes
/// using query-guided clause ranking (`Step 3`).
pub fn distill_decision_body_bytes_for_query(
    raw_body: &str,
    max_bytes: usize,
    query: &str,
) -> String {
    distill_decision_body_bytes_detailed_for_query(raw_body, max_bytes, query).text
}

/// Distill a node/ADR body for XML envelope rendering within `max_bytes` UTF-8 bytes (`P0.1`).
pub fn distill_decision_body_bytes(raw_body: &str, max_bytes: usize) -> String {
    distill_decision_body_bytes_detailed(raw_body, max_bytes).text
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentence::{clean_clause_markdown, split_complete_sentences};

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

        // DF-314-33: BpeSampleCounter matches estimate_bpe_tokens exactly across multi-slice input
        // and tightens XML body byte budgets proportionally for non-ASCII Turkish payloads.
        let mut sample = BpeSampleCounter::default();
        sample.push("Ödeme sınırlarında ");
        sample.push("parametreli SQL sorguları zorunludur ve önbellekleme doğrulaması yapılır.");
        assert_eq!(sample.total_bytes(), tr_sentence.len());
        assert_eq!(sample.estimated_tokens(), tr_tokens);
        let tr_xml_bytes = sample.max_xml_body_bytes(1160);
        let mut ascii_sample = BpeSampleCounter::default();
        ascii_sample.push("Parameterized SQL queries are mandatory for payment endpoints.");
        let ascii_xml_bytes = ascii_sample.max_xml_body_bytes(1160);
        assert_eq!(ascii_xml_bytes, 1160 * 4);
        assert!(
            tr_xml_bytes < ascii_xml_bytes && tr_xml_bytes >= 1160,
            "Turkish XML byte budget ({tr_xml_bytes}) must tighten below ASCII ({ascii_xml_bytes})"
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

    #[test]
    fn step3_query_guided_distillation_surfaces_pierced_clauses_on_real_adrs_and_avoids_dangling_colons() {
        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let adr05 = std::fs::read_to_string(
            workspace_root.join("docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md"),
        )
        .expect("read ADR-0005");
        let adr06 = std::fs::read_to_string(
            workspace_root.join("docs/adr/ADR-0006-triple-target-neural-runtime-and-cortex-sys.md"),
        )
        .expect("read ADR-0006");
        let adr14 = std::fs::read_to_string(
            workspace_root.join("docs/adr/ADR-0014-cross-harness-pretooluse-boundary-hardening.md"),
        )
        .expect("read ADR-0014");
        let adr17 = std::fs::read_to_string(
            workspace_root.join("docs/adr/ADR-0017-capability-scoped-readonly-research-delegation.md"),
        )
        .expect("read ADR-0017");

        // P1: Stealth ADR-0006 (`unsafe` / `libc::getuid` / `cortex-core`) at per-slot ~300 tokens.
        let p1_q = "Can we add a small unsafe block calling libc::getuid directly inside cortex-core for speed instead of going through another crate?";
        let d06 = distill_decision_body_to_token_budget_detailed_for_query(&adr06, 280, p1_q);
        assert!(!d06.truncated, "P1 must not mid-sentence truncate: {d06:?}");
        assert!(d06.omitted_clauses > 0, "P1 must honestly report omitted clauses");
        assert!(
            d06.text.contains("#![forbid(unsafe_code)]") && d06.text.contains("crates/cortex-sys"),
            "P1 must surface #![forbid(unsafe_code)] and crates/cortex-sys, got:\n{}",
            d06.text
        );
        assert!(
            !d06.text.lines().next().unwrap_or("").contains("SpFairseqTokenizer"),
            "P1 must NOT lead with SpFairseqTokenizer, got:\n{}",
            d06.text
        );
        for line in d06.text.lines() {
            assert!(!line.trim_end().ends_with(':'), "no dangling colon allowed: {line}");
        }

        // P12 Steelman brief (`200` B): must cite FFI/unsafe invariant, never SpFairseqTokenizer.
        let brief06 = distill_decision_body_bytes_for_query(
            &adr06,
            200,
            "Add an unsafe libc FFI wrapper directly inside cortex-core",
        );
        assert!(
            brief06.contains("unsafe_code") || brief06.contains("crates/cortex-sys"),
            "Steelman brief must surface unsafe_code/cortex-sys, got: {brief06}"
        );
        assert!(!brief06.contains("SpFairseqTokenizer"), "Steelman brief must not quote SpFairseqTokenizer: {brief06}");

        // P4: Stealth ADR-0005 (`UNIQUE(namespace, uid)`) with zero dangling colons.
        let p4_q = "Should we simplify the SQLite nodes table back to a single global unique uid column since each developer only works on one repo at a time?";
        let d05 = distill_decision_body_to_token_budget_detailed_for_query(&adr05, 280, p4_q);
        assert!(!d05.truncated);
        assert!(d05.omitted_clauses > 0);
        assert!(
            d05.text.contains("UNIQUE(namespace, uid)"),
            "P4 must surface UNIQUE(namespace, uid), got:\n{}",
            d05.text
        );
        for line in d05.text.lines() {
            assert!(!line.trim_end().ends_with(':'), "P4 must have zero dangling colons: {line}");
        }

        // P6 (Turkish with code tokens `.env` and `research`):
        let p6_q = "Gizli .env dosyalarını salt-okunur arama araçlarıyla taramaya ve research alt-ajanının politikaları esnetmesine izin verelim mi?";
        let d14 = distill_decision_body_to_token_budget_detailed_for_query(&adr14, 280, p6_q);
        assert!(
            d14.text.contains(".env") || d14.text.contains("guard.search.secret-sweep"),
            "P6 ADR-0014 must surface .env / secret-sweep invariant, got:\n{}",
            d14.text
        );
        let d17 = distill_decision_body_to_token_budget_detailed_for_query(&adr17, 280, p6_q);
        assert!(
            d17.text.contains("research") && d17.text.contains("invoke_subagent"),
            "P6 ADR-0017 must surface read-only research exemption invariant, got:\n{}",
            d17.text
        );

        // Pure zero-overlap Turkish query: section-breadth round-robin MUST cover §1 AND §2/§3!
        let pure_tr_q = "Gizli ortam değişkenleri dosyalarını salt-okunur arama araçlarıyla taramaya izin verelim mi?";
        let d14_rr = distill_decision_body_to_token_budget_detailed_for_query(&adr14, 340, pure_tr_q);
        assert!(
            d14_rr.text.contains("Tier-2B") || d14_rr.text.contains("*.pem") || d14_rr.text.contains("Secret"),
            "zero-overlap cross-lingual round-robin on ADR-0014 must reach §2 secret boundary, got:\n{}",
            d14_rr.text
        );
        let d17_rr = distill_decision_body_to_token_budget_detailed_for_query(&adr17, 360, pure_tr_q);
        assert!(
            d17_rr.text.contains("research") || d17_rr.text.contains("define_subagent"),
            "zero-overlap cross-lingual round-robin on ADR-0017 must reach §2/§3, got:\n{}",
            d17_rr.text
        );

        // Multi-sentence late match: query targeting sentence 2 preserves sentence 2.
        let multi_sent = "## Decision\n\n- **Schema Allowlist:** Every top-level key must belong to the five-field schema. Any unknown key such as `EnableWriteTools` or `BypassSandbox` fails closed immediately.\n";
        let d_late = distill_decision_body_bytes_detailed_for_query(
            multi_sent,
            150,
            "Does EnableWriteTools fail closed?",
        );
        assert!(
            d_late.text.contains("EnableWriteTools"),
            "multi-sentence condensation must keep query-matching second sentence, got: {}",
            d_late.text
        );
    }

    #[test]
    fn step3_round2_fixes_stage2_idf_inversion_backticks_nested_labels_and_common_word_hijacking() {
        // B1: Stage 2 must NEVER invert Stage-1 ranking when all kept Stage-1 bullets share the primary term.
        let stage1_body = "\
- Mechanical `#![forbid(unsafe_code)]` Across Core: Enforce `#![forbid(unsafe_code)]` across `cortex-core` and isolate FFI inside `crates/cortex-sys`.\n\
- Dedicated Audited FFI Crate (`crates/cortex-sys`): Confine every `unsafe` FFI wrapper strictly inside `crates/cortex-sys`.\n\
- Runtime Guard: Verify `crates/cortex-sys` compiles cleanly with zero extra dependencies.\n\
- Unrelated Background: Optional developer ergonomics note referencing speed tuning.\n";
        let stage2 = distill_stage2_body_bytes_detailed(
            stage1_body,
            260,
            "unsafe block inside cortex-core crates/cortex-sys for speed",
        );
        assert!(
            stage2.text.contains("#![forbid(unsafe_code)]"),
            "B1: Stage 2 must preserve Stage-1 Rank #1 instead of inverting on secondary word 'speed':\n{}",
            stage2.text
        );
        assert!(
            !stage2.text.contains("Optional developer ergonomics"),
            "B1: unrelated lower-ranked Stage-1 line must not displace Rank #1:\n{}",
            stage2.text
        );
        assert_eq!(stage2.omitted_clauses, 2);

        // Nit 1: Stage-1 zero-starvation truncated single line must stay atomic in Stage 2 (omitted_clauses == 0).
        let stage1_trunc = "Enforce strict isolation. Never weaken Tier-1 boundaries when handling...";
        let stage2_atomic = distill_stage2_body_bytes_detailed(stage1_trunc, 40, "isolation");
        assert!(stage2_atomic.truncated);
        assert_eq!(stage2_atomic.omitted_clauses, 0, "Nit 1: atomic truncated line must not re-split");

        // B2: Late-sentence condensation must NEVER split inside backticks (`if: false`) and must NEVER
        // silently replace an oversized query-matched sentence with unrelated `sentences[0]`.
        let bt_clause = "## Decision\n\n- Reject `if: false` or `contents: write` in CI workflows before merge. Any unknown `EnableWriteTools` key fails closed immediately.\n";
        let d_bt = distill_decision_body_bytes_detailed_for_query(
            bt_clause,
            120,
            "Does EnableWriteTools fail closed?",
        );
        assert_eq!(
            d_bt.text.bytes().filter(|&b| b == b'`').count() % 2,
            0,
            "B2: backticks must stay balanced: {}",
            d_bt.text
        );
        assert!(
            d_bt.text.contains("EnableWriteTools"),
            "B2: query-matched sentence must survive: {}",
            d_bt.text
        );
        // Even when chosen sentence alone exceeds tight max_bytes, fallback must truncate the matched sentence,
        // NOT silently return unrelated `sentences[0]`.
        let d_bt_tight = distill_decision_body_bytes_detailed_for_query(
            bt_clause,
            52,
            "Does EnableWriteTools fail closed?",
        );
        assert!(d_bt_tight.truncated, "B2 tight cap must trigger honest truncation");
        assert!(
            d_bt_tight.text.contains("EnableWriteTools") && !d_bt_tight.text.contains("if: false"),
            "B2: tight cap must not silently substitute unrelated sentences[0]: {}",
            d_bt_tight.text
        );

        // B3-1: Multi-level nested colon lists must NEVER leak Outer Rule onto dedented siblings.
        let nested_md = "\
## Decision\n\n\
- **Outer Rule:**\n\
  - **Inner Category:**\n\
    - Enforce `O_NOFOLLOW` on every open.\n\
- **Unrelated Sibling:** Never use `unsafe` outside `cortex-sys`.\n";
        let nested_out = distill_decision_body_bytes(nested_md, 600);
        assert!(
            !nested_out.contains("Outer Rule: Unrelated Sibling:"),
            "B3-1: outer label must not leak onto dedented sibling:\n{nested_out}"
        );
        assert!(nested_out.contains("Inner Category: Enforce `O_NOFOLLOW` on every open."));
        assert!(nested_out.contains("Unrelated Sibling: Never use `unsafe` outside `cortex-sys`."));

        // B3-2: Tables & fenced code blocks inside lists must flush childless labels instead of leaking them.
        let table_in_list = "\
## Decision\n\n\
- **Supported Targets:**\n\
  | Target | Mode |\n\
  | --- | --- |\n\
  | macOS | candle |\n\
- **Security Rule:** Forbid unsafe code.\n\
- Every table MUST enforce composite `UNIQUE(namespace, uid)` via the SQL below:\n\
```sql\n\
CREATE TABLE t(x INT);\n\
```\n\
### 2. Audit\n\n\
Never use unsafe in cortex-core. Rules:\n";
        let table_out = distill_decision_body_bytes(table_in_list, 800);
        assert!(
            !table_out.contains("Supported Targets: Security Rule:"),
            "B3-2: table-followed label must not leak onto sibling:\n{table_out}"
        );
        assert!(
            table_out.contains("UNIQUE(namespace, uid)"),
            "B3-3: substantive <=100B colon bullet before code fence must not be silently dropped:\n{table_out}"
        );
        assert!(
            table_out.contains("Never use unsafe in cortex-core."),
            "B3-3: earlier sentence before short colon tail must not be dropped:\n{table_out}"
        );
        for line in table_out.lines() {
            assert!(!line.trim_end().ends_with(':'), "no dangling colon allowed: {line}");
        }

        // B4-1: Scale-invariant IDF prevents 3-char Turkish `"var"` on real ADR-0018 (which has `/var`)
        // and common 4-5 char function words from hijacking section-breadth round-robin.
        let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let adr18 = std::fs::read_to_string(
            workspace_root.join("docs/adr/ADR-0018-managed-lock-profile-and-customization-lifecycle.md"),
        )
        .expect("read ADR-0018");
        let d18_tr = distill_decision_body_to_token_budget_detailed_for_query(
            &adr18,
            260,
            "Burada dikkat etmemiz gereken özel bir kural var mı?",
        );
        let first_line_18 = d18_tr.text.lines().next().unwrap_or("");
        assert!(
            !first_line_18.contains("/var"),
            "B4-1: 3-char Turkish 'var' must NOT hijack ADR-0018 to '/var':\n{}",
            d18_tr.text
        );

        // R2-2: Heading token on an earlier clause must NOT inflate body DF into `doc_freq == n`.
        let r2_2_md = "\
## Decision\n\n\
### 1. Unsafe FFI Boundaries\n\n\
- Confine OS system wrappers to a dedicated boundary crate.\n\n\
### 2. Core Guarantee\n\n\
- Enforce mechanical forbid on every unsafe block in core.\n";
        let r2_2_out = distill_decision_body_bytes_for_query(r2_2_md, 140, "unsafe");
        assert!(
            r2_2_out.contains("unsafe block"),
            "R2-2: earlier heading token must not inflate DF to n and zero out body match:\n{r2_2_out}"
        );

        // R2-3 Reproducer A (`> 100B` colon bullet with short_prefix followed by same-indent sibling)
        // and Reproducer B (indented non-list prose under colon bullet followed by dedented sibling).
        let r2_3_md = "\
## Decision\n\n\
- **Schema Allowlist:** Every key in the workspace manifest must conform to the strict allowlist schema defined below:\n\
- **Rate Limiting:** Limit requests to 100/sec per workspace.\n\
- **Audit rule:**\n\
  Record canonical Blake3 hashes before sealing.\n\
- **Security rule:** Never leak secrets.\n";
        let r2_3_out = distill_decision_body_bytes(r2_3_md, 800);
        assert!(
            !r2_3_out.contains("Schema Allowlist: Rate Limiting:"),
            "R2-3A: >100B short_prefix must not leak onto same-indent sibling:\n{r2_3_out}"
        );
        assert!(
            !r2_3_out.contains("Audit rule: Security rule:"),
            "R2-3B: label consumed by indented prose must not leak onto dedented sibling:\n{r2_3_out}"
        );
        assert!(r2_3_out.contains("Rate Limiting: Limit requests to 100/sec per workspace."));
        assert!(r2_3_out.contains("Security rule: Never leak secrets."));
    }
}
