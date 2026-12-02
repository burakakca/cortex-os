//! Opt-in full-snapshot SCIP deleted-file pruning and file-based ingestion wrapper (`Track 1`).
//!
//! Keeps additive / multi-shard SCIP ingestion (`prune_absent_files = false`) intact by default,
//! while allowing authoritative full-workspace SCIP snapshots (`prune_absent_files = true`) to
//! atomically remove ghost symbols, occurrences, relationships, and FTS entries belonging to
//! deleted or renamed files strictly within the target `namespace`.

#![forbid(unsafe_code)]

use crate::db::CodeContextSymbolHit;
use crate::exocortex::Constitution;
use crate::schema::Sensitivity;
use crate::scip_ingest::{
    MAX_SCIP_INDEX_BYTES, ScipIngestError, ScipIngestSummary, decode_scip_index_protobuf,
    ingest_parsed_scip_index_for_namespace_with_prune, parse_scip_json_index,
};
use rusqlite::{Connection, Transaction, params};
use std::borrow::Borrow;
use std::collections::HashSet;
use std::hash::Hash;
use std::io::Read;
use std::path::Path;

fn trim_code_word_core(raw_word: &str) -> &str {
    raw_word
        .trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '_' && c != ':' && c != '.' && c != '/'
        })
        .trim_end_matches('.')
}

/// Returns `true` when `raw_word` exhibits language-agnostic code identifier/path syntax
/// (`_`, `::`, `/`, ASCII digits, hyphenated package/CLI tokens like `ast-grep` or `cortex-core`,
/// dotfiles/dotted paths/extensions such as `exec.rs` or `req.query`, or mixed-case `CamelCase`
/// such as `RcuIndex` / `verifySession`).
fn is_code_shaped_raw_word(raw_word: &str) -> bool {
    let core = trim_code_word_core(raw_word);
    if core.is_empty() {
        return false;
    }
    if core.contains('_')
        || core.contains("::")
        || core.contains('/')
        || (core.chars().any(|c| c.is_ascii_digit())
            && core.chars().any(|c| c.is_ascii_alphabetic()))
    {
        return true;
    }
    if let Some((lhs, rhs)) = core.split_once('-')
        && lhs.chars().count() >= 2
        && rhs.chars().count() >= 2
        && lhs.chars().all(|c| c.is_alphanumeric() || c == '_')
        && rhs
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
    {
        return true;
    }
    if let Some(rest) = core.strip_prefix('.')
        && rest.chars().count() >= 2
        && rest
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
    {
        return true;
    }
    if let Some((lhs, rhs)) = core.split_once('.')
        && !lhs.is_empty()
        && !rhs.is_empty()
        && (lhs.chars().count() >= 2 || rhs.chars().count() >= 2)
        && lhs.chars().all(|c| c.is_alphanumeric() || c == '_')
        && rhs
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
    {
        return true;
    }
    // Mixed-case `CamelCase` (`RcuIndex`, `verifySession`, `SCIPRunner`), excluding ALL-CAPS prose (`OK`).
    core.chars().any(char::is_lowercase) && core.chars().skip(1).any(char::is_uppercase)
}

/// Returns `true` when any whitespace-delimited word in `raw_query` has language-agnostic code
/// syntax (`_`, `::`, `/`, `-`, digits, dotted path/extension, or `CamelCase`).
pub(crate) fn query_has_code_shaped_token(raw_query: &str) -> bool {
    raw_query.split_whitespace().any(is_code_shaped_raw_word)
}

/// Returns `true` when `(file_path, symbol)` belongs to a test file or inline test module
/// (`tests/*`, `*/tests/*`, `__tests__/*`, `tests.*`, `*_test.*`, `*_tests.*`, `*.test.*`,
/// `*.spec.*`, or SCIP descriptor containing a non-leaf test module segment such as `/tests/`,
/// `/h11_tests/`, `/unit_test/`, or `::tests::`).
pub(crate) fn is_test_scip_symbol(file_path: &str, symbol: &str) -> bool {
    let norm = file_path.trim().replace('\\', "/").to_ascii_lowercase();
    let norm = norm.trim_start_matches("./").trim_start_matches('/');
    if norm.starts_with("tests/")
        || norm.contains("/tests/")
        || norm.starts_with("__tests__/")
        || norm.contains("/__tests__/")
    {
        return true;
    }
    let fname = norm.rsplit('/').next().unwrap_or(norm);
    if let Some((stem, _ext)) = fname.rsplit_once('.')
        && (stem == "tests"
            || stem == "test"
            || stem.ends_with("_test")
            || stem.ends_with("_tests")
            || stem.ends_with(".test")
            || stem.ends_with(".spec"))
    {
        return true;
    }
    let sym_low = symbol.to_ascii_lowercase();
    if sym_low.contains("/tests/") || sym_low.contains("::tests::") {
        return true;
    }
    // Inspect non-leaf module/namespace segments of the stripped SCIP descriptor to catch Rust
    // inline test modules (`mod h11_tests`, `mod l7_tests`, `mod policy_isolation_tests`, etc.)
    // without falsely matching production functions like `run_hook_agy_self_test()`.
    let stripped = strip_scip_symbol_prefix(symbol).to_ascii_lowercase();
    let mut segs: Vec<&str> = Vec::new();
    for part in stripped.split('/') {
        for sub in part.split("::") {
            let clean = sub.trim_matches(|c: char| c == '`' || c.is_whitespace());
            if !clean.is_empty() {
                segs.push(clean);
            }
        }
    }
    if segs.len() >= 2 {
        for &mod_seg in &segs[..segs.len() - 1] {
            if mod_seg == "tests"
                || mod_seg == "test"
                || mod_seg == "__tests__"
                || mod_seg.ends_with("_tests")
                || mod_seg.ends_with("_test")
                || mod_seg.ends_with(".test")
                || mod_seg.ends_with(".spec")
            {
                return true;
            }
        }
    }
    false
}

fn query_mentions_test_intent(raw_query: &str) -> bool {
    raw_query
        .split(|c: char| !c.is_alphanumeric())
        .any(|tok| {
            tok.eq_ignore_ascii_case("test")
                || tok.eq_ignore_ascii_case("tests")
                || tok.eq_ignore_ascii_case("spec")
                || tok.eq_ignore_ascii_case("specs")
        })
}

fn push_alnum_and_camel_segments(text: &str, out: &mut Vec<String>) {
    for raw_seg in text.split(|c: char| !c.is_alphanumeric()) {
        if raw_seg.chars().count() < 2 {
            continue;
        }
        out.push(raw_seg.to_lowercase());
        if raw_seg.chars().any(char::is_lowercase) && raw_seg.chars().any(char::is_uppercase) {
            let chars: Vec<char> = raw_seg.chars().collect();
            let mut start = 0usize;
            for i in 1..chars.len() {
                let prev = chars[i - 1];
                let cur = chars[i];
                let next_lower = chars.get(i + 1).is_some_and(|c| c.is_lowercase());
                let boundary = (prev.is_lowercase() && cur.is_uppercase())
                    || (prev.is_uppercase() && cur.is_uppercase() && next_lower)
                    || (prev.is_ascii_digit() != cur.is_ascii_digit());
                if boundary {
                    if i - start >= 2 {
                        out.push(chars[start..i].iter().collect::<String>().to_lowercase());
                    }
                    start = i;
                }
            }
            if chars.len() - start >= 2 {
                out.push(chars[start..].iter().collect::<String>().to_lowercase());
            }
        }
    }
}

/// Count distinct `len >= 3` query tokens matching alphanumeric / CamelCase segments of
/// `(display_name, file_path, stripped_symbol)`, excluding ubiquitous workspace path prefixes
/// (e.g., repo/crate directory names appearing in >= 50% of indexed files) from inflating
/// multi-word coherence (`Wave 1 / DF-B`). Returns `(total_matched, symbol_matched)`.
pub(crate) fn count_distinct_matched_query_tokens_with_ubiquitous(
    file_path: &str,
    symbol: &str,
    display_name: &str,
    tokens: &[String],
    allow_prefix: bool,
    ubiquitous_path_tokens: &HashSet<String>,
) -> (usize, usize) {
    let mut symbol_segments: Vec<String> = Vec::new();
    push_alnum_and_camel_segments(display_name, &mut symbol_segments);
    push_alnum_and_camel_segments(strip_scip_symbol_prefix(symbol), &mut symbol_segments);

    let mut path_segments: Vec<String> = Vec::new();
    push_alnum_and_camel_segments(file_path, &mut path_segments);
    if !ubiquitous_path_tokens.is_empty() {
        path_segments.retain(|seg| !ubiquitous_path_tokens.contains(seg));
    }

    let mut matched_total = 0usize;
    let mut matched_symbol = 0usize;
    for tok in tokens {
        let char_len = tok.chars().count();
        if char_len < 3 {
            continue;
        }
        let use_prefix = allow_prefix && char_len >= 4;
        let matches_seg = |seg: &String| {
            if use_prefix {
                seg.starts_with(tok.as_str())
            } else {
                seg == tok
            }
        };
        let in_sym = symbol_segments.iter().any(matches_seg);
        let in_path = !ubiquitous_path_tokens.contains(tok) && path_segments.iter().any(matches_seg);
        if in_sym {
            matched_symbol += 1;
            matched_total += 1;
        } else if in_path {
            matched_total += 1;
        }
    }
    (matched_total, matched_symbol)
}

/// Count distinct `len >= 3` query tokens matching alphanumeric / CamelCase segments of
/// `(display_name, file_path, stripped_symbol)`.
#[allow(dead_code)]
pub(crate) fn count_distinct_matched_query_tokens(
    file_path: &str,
    symbol: &str,
    display_name: &str,
    tokens: &[String],
    allow_prefix: bool,
) -> usize {
    let empty = HashSet::new();
    count_distinct_matched_query_tokens_with_ubiquitous(
        file_path,
        symbol,
        display_name,
        tokens,
        allow_prefix,
        &empty,
    )
    .0
}

/// Extract normalized lowercase alphanumeric/CamelCase segments from a file path for workspace-wide
/// ubiquitous path-prefix estimation (`Wave 1 / DF-B`).
pub(crate) fn extract_path_segments_for_df(file_path: &str) -> HashSet<String> {
    let mut segs = Vec::new();
    push_alnum_and_camel_segments(file_path, &mut segs);
    segs.into_iter().collect()
}

/// Maximum number of specificity-ranked query tokens passed to SCIP FTS5 (`Wave 1 / DF-B`:
/// expanded from 6 -> 16 so multi-sentence prompts retain tail domain keywords).
pub(crate) const MAX_SCIP_QUERY_TOKENS: usize = 16;

/// Parsed language-agnostic SCIP search query specification (`ADR-0008`: zero static lexicons).
pub(crate) struct CodeSearchQuerySpec {
    pub(crate) tokens: Vec<String>,
    /// Direct code identifier tokens (`tier == 0`: `snake_case`, `CamelCase`, or digits) tried
    /// first before widening to filename stems or prose tokens (`Wave 2 / DF-M`).
    pub(crate) primary_code_tokens: Vec<String>,
    pub(crate) allow_prefix: bool,
    pub(crate) is_multiword_non_code_prose: bool,
    pub(crate) allow_test_symbols: bool,
    raw_trimmed: String,
    code_shaped_cores: Vec<String>,
}

impl CodeSearchQuerySpec {
    /// Returns `true` when post-filtering is active (either excluding test symbols or requiring
    /// `>= 2` distinct token matches for multi-word non-code prose).
    pub(crate) fn needs_candidate_overfetch(&self) -> bool {
        !self.allow_test_symbols || self.is_multiword_non_code_prose
    }

    /// Evaluate whether a candidate SCIP symbol passes language-agnostic test-exclusion and
    /// multi-word prose multi-token coherence filters, discounting ubiquitous workspace path
    /// prefixes (`Wave 1 / DF-B`).
    pub(crate) fn candidate_passes_with_ubiquitous(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
        ubiquitous_path_tokens: &HashSet<String>,
    ) -> bool {
        if is_test_scip_symbol(file_path, symbol) && !self.allow_test_symbols {
            if self.code_shaped_cores.is_empty() {
                return false;
            }
            let disp_lower = display_name.to_ascii_lowercase();
            let fp_lower = file_path.to_ascii_lowercase();
            let sym_lower = strip_scip_symbol_prefix(symbol).to_ascii_lowercase();
            let direct_code_match = self.code_shaped_cores.iter().any(|core| {
                core.chars().count() >= 4
                    && core.chars().any(|c| c.is_ascii_alphabetic())
                    && (disp_lower.contains(core.as_str())
                        || fp_lower.contains(core.as_str())
                        || sym_lower.contains(core.as_str()))
            });
            if !direct_code_match {
                return false;
            }
        }
        if self.is_multiword_non_code_prose {
            if display_name.eq_ignore_ascii_case(&self.raw_trimmed) {
                return true;
            }
            let (matched_total, matched_symbol) = count_distinct_matched_query_tokens_with_ubiquitous(
                file_path,
                symbol,
                display_name,
                &self.tokens,
                self.allow_prefix,
                ubiquitous_path_tokens,
            );
            return matched_total >= 2 && matched_symbol >= 1;
        }
        true
    }

    /// Convenience wrapper without workspace ubiquitous-path discounting.
    #[cfg(test)]
    pub(crate) fn candidate_passes(&self, file_path: &str, symbol: &str, display_name: &str) -> bool {
        let empty = HashSet::new();
        self.candidate_passes_with_ubiquitous(file_path, symbol, display_name, &empty)
    }
}

/// Analyze `raw_query` + normalized `active_paths` into a [`CodeSearchQuerySpec`].
pub(crate) fn analyze_code_search_query(
    raw_query: &str,
    norm_active_paths: &[String],
) -> CodeSearchQuerySpec {
    let mut ws_word_count = 0usize;
    let mut has_code_shaped_word = false;
    let mut code_shaped_cores: Vec<String> = Vec::new();
    let mut ranked: Vec<(u8, usize, usize, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut tok_idx = 0usize;

    for raw_word in raw_query.split_whitespace() {
        ws_word_count += 1;
        let word_is_code = is_code_shaped_raw_word(raw_word);
        if word_is_code {
            has_code_shaped_word = true;
            let core = trim_code_word_core(raw_word).to_ascii_lowercase();
            if !core.is_empty() {
                code_shaped_cores.push(core);
            }
        }
        for raw in raw_word
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .filter(|s| !s.is_empty())
        {
            let idx = tok_idx;
            tok_idx += 1;
            if raw.chars().count() < 2 {
                continue;
            }
            let lower = raw.to_lowercase();
            if !seen.insert(lower.clone()) {
                continue;
            }
            let is_direct_code = raw.contains('_')
                || (raw.chars().any(|c| c.is_ascii_digit())
                    && raw.chars().any(|c| c.is_ascii_alphabetic()))
                || (raw.chars().any(char::is_lowercase)
                    && raw.chars().skip(1).any(char::is_uppercase));
            let char_len = lower.chars().count();
            // Language-agnostic specificity tiers (`ADR-0008`: zero static stop-word lexicons):
            // 0 = direct code identifiers, 1 = code-shaped word tokens,
            // 2 = longer content words (>= 6 chars, ordered longest-first up to 12 chars),
            // 3 = 5-char content words (`hooks`, `guard`, `grant`, `cache`, `audit`),
            // 4 = 4-char words, 5 = short tokens (2..=3 chars).
            let (tier, rev_len) = if is_direct_code {
                (0u8, 0usize)
            } else if word_is_code && char_len >= 3 {
                (1u8, 0usize)
            } else if char_len >= 6 {
                (2u8, 12usize.saturating_sub(char_len.min(12)))
            } else if char_len == 5 {
                (3u8, 0usize)
            } else if char_len == 4 {
                (4u8, 0usize)
            } else {
                (5u8, 0usize)
            };
            ranked.push((tier, rev_len, idx, lower));
        }
    }

    let is_prose_only = ws_word_count >= 4 && !has_code_shaped_word;
    ranked.sort_by_key(|(tier, rev_len, idx, _)| (*tier, *rev_len, *idx));
    // On long natural-language prose prompts with >= 6 long content words (>= 6 chars), drop
    // 2..=4 char filler words so high-frequency function words never flood FTS5 OR clauses.
    // On code-shaped queries that already have code-identifier / filename-stem tokens (`tier <= 1`),
    // drop short `2..=4` char filler/extension tokens (`in`, `rs`, `ts`, `py`, `go`) so e.g.
    // `retrieval.rs` never expands to `OR "rs"` matching every Rust file in the repo (`DF-M`).
    let long_prose_content_count = ranked.iter().filter(|(tier, _, _, _)| *tier <= 2).count();
    let has_specific_code_token = ranked.iter().any(|(tier, _, _, _)| *tier <= 1);
    let max_tier = if is_prose_only && long_prose_content_count >= 6 {
        3u8
    } else if has_code_shaped_word && has_specific_code_token {
        2u8
    } else {
        5u8
    };
    let primary_code_tokens: Vec<String> = ranked
        .iter()
        .filter(|(tier, _, _, _)| *tier == 0)
        .take(MAX_SCIP_QUERY_TOKENS)
        .map(|(_, _, _, tok)| tok.clone())
        .collect();
    let tokens = ranked
        .into_iter()
        .filter(|(tier, _, _, _)| *tier <= max_tier)
        .take(MAX_SCIP_QUERY_TOKENS)
        .map(|(_, _, _, tok)| tok)
        .collect();
    let allow_test_symbols = norm_active_paths.iter().any(|p| is_test_scip_symbol(p, ""))
        || query_mentions_test_intent(raw_query);

    CodeSearchQuerySpec {
        tokens,
        primary_code_tokens,
        allow_prefix: !is_prose_only,
        is_multiword_non_code_prose: ws_word_count >= 2
            && !has_code_shaped_word
            && norm_active_paths.is_empty(),
        allow_test_symbols,
        raw_trimmed: raw_query.trim().to_string(),
        code_shaped_cores,
    }
}

/// Extract language-agnostic, code-specificity-prioritized query tokens (up to 6) alongside a
/// boolean indicating whether `len >= 4` FTS5 prefix wildcards should be enabled (`ADR-0008`:
/// zero static per-language stop-word lists).
#[cfg(test)]
pub(crate) fn extract_code_search_tokens(raw_query: &str) -> (Vec<String>, bool) {
    let spec = analyze_code_search_query(raw_query, &[]);
    (spec.tokens, spec.allow_prefix)
}

fn parse_scip_relation_parts(raw: &str) -> (&str, &str, &str) {
    let trimmed = raw.trim();
    let (rel_kind, rhs) = trimmed
        .split_once(" -> ")
        .map_or(("", trimmed), |(k, r)| (k.trim(), r.trim()));
    let (dst_file, dst_sym) = rhs
        .split_once("::")
        .map_or(("", rhs), |(f, s)| (f.trim(), s.trim()));
    (rel_kind, dst_file, dst_sym)
}

/// Returns `true` when `rel` (`"REL_KIND -> DST_FILE::DST_SYMBOL"`) points to an `<external>`
/// ubiquitous language-runtime / standard-library target (`core`/`alloc`/`std`, TS `lib.es*`,
/// Python `stdlib`/`builtins`, Go `github.com/golang/go`/`std`/`builtin`) that creates high-volume
/// noise in `<code_symbols>` and `code_anchors`. Preserves ALL in-workspace relations and
/// non-stdlib third-party crates/modules/packages.
pub fn is_noisy_stdlib_external_relation(rel: &str) -> bool {
    let (_, dst_file, dst_sym) = parse_scip_relation_parts(rel);
    if dst_file != "<external>" {
        return false;
    }
    let lower = dst_sym.to_ascii_lowercase();
    lower.contains("rust-lang/rust/library/core")
        || lower.contains("rust-lang/rust/library/alloc")
        || lower.contains("rust-lang/rust/library/std")
        || lower.starts_with("rust-analyzer cargo core ")
        || lower.starts_with("rust-analyzer cargo alloc ")
        || lower.starts_with("rust-analyzer cargo std ")
        || lower.starts_with("rust-analyzer cargo proc_macro ")
        || lower.starts_with("core/")
        || lower.starts_with("alloc/")
        || lower.starts_with("std/")
        || lower.starts_with("std::")
        || (lower.contains("lib.es") && lower.contains(".d.ts"))
        || (lower.contains("lib.dom") && lower.contains(".d.ts"))
        || lower.contains("typescript/lib/lib.")
        || lower.starts_with("builtins/")
        || lower.contains("/builtins/")
        || lower.starts_with("scip-python python stdlib ")
        || lower.starts_with("scip-go gomod github.com/golang/go ")
        || lower.starts_with("scip-go gomod std ")
        || lower.starts_with("builtin/")
}

fn strip_scip_symbol_prefix(sym: &str) -> &str {
    let trimmed = sym.trim();
    if trimmed.is_empty() {
        return trimmed;
    }
    if trimmed.starts_with("rust-analyzer ") || trimmed.starts_with("scip-") {
        let mut spaces = 0usize;
        let mut in_ticks = false;
        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'`' => in_ticks = !in_ticks,
                b' ' if !in_ticks => {
                    while i < bytes.len() && bytes[i] == b' ' {
                        i += 1;
                    }
                    spaces += 1;
                    if spaces == 4 {
                        return trimmed[i..].trim();
                    }
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
    }
    let mut in_ticks = false;
    let mut last_space_end = None;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '`' => in_ticks = !in_ticks,
            ' ' if !in_ticks => last_space_end = Some(idx + 1),
            _ => {}
        }
    }
    match last_space_end {
        Some(pos) if pos < trimmed.len() => trimmed[pos..].trim(),
        _ => trimmed,
    }
}

fn shorten_scip_descriptor(desc: &str) -> String {
    let clean = desc.trim_end_matches(['.', '#']);
    let mut slash_positions = Vec::new();
    let mut in_ticks = false;
    for (idx, ch) in clean.char_indices() {
        match ch {
            '`' => in_ticks = !in_ticks,
            '/' if !in_ticks => slash_positions.push(idx),
            _ => {}
        }
    }
    let tail = if slash_positions.len() >= 2 {
        &clean[slash_positions[slash_positions.len() - 2] + 1..]
    } else {
        clean
    };
    tail.replace('#', "::")
}

fn compact_scip_relation_label(raw: &str) -> String {
    let (rel_kind, _, dst_sym) = parse_scip_relation_parts(raw);
    let desc = strip_scip_symbol_prefix(dst_sym);
    let short_sym = shorten_scip_descriptor(desc);
    if short_sym.is_empty() {
        String::new()
    } else if rel_kind.is_empty() {
        short_sym
    } else {
        format!("{rel_kind} {short_sym}")
    }
}

/// Format outgoing SCIP relations into a compact, workspace-first, stdlib-filtered summary string
/// (`""` when empty, otherwise `"relations: <label1>, <label2>, ..."` capped to `max_items` and
/// `max_bytes` UTF-8 bytes). Preserves backticked generic descriptors containing spaces.
pub fn format_compact_scip_relations(
    outgoing: &[String],
    max_items: usize,
    max_bytes: usize,
) -> String {
    if outgoing.is_empty() || max_items == 0 || max_bytes == 0 {
        return String::new();
    }
    let mut workspace_rels = Vec::new();
    let mut external_rels = Vec::new();
    for raw in outgoing {
        if is_noisy_stdlib_external_relation(raw) {
            continue;
        }
        let (_, dst_file, _) = parse_scip_relation_parts(raw);
        if dst_file != "<external>" {
            workspace_rels.push(raw.as_str());
        } else {
            external_rels.push(raw.as_str());
        }
    }

    let mut labels = Vec::with_capacity(max_items);
    let mut seen = HashSet::new();
    for raw in workspace_rels.into_iter().chain(external_rels) {
        let label = compact_scip_relation_label(raw);
        if !label.is_empty() && seen.insert(label.clone()) {
            labels.push(label);
            if labels.len() >= max_items {
                break;
            }
        }
    }
    if labels.is_empty() {
        return String::new();
    }
    truncate_doc_summary_utf8(&format!("relations: {}", labels.join(", ")), max_bytes)
}

/// Format a SCIP symbol hit as a compact, workspace-first Socratic `code_anchors` entry without
/// verbose raw `<external>` stdlib URIs (`"{display_name} ({kind}) @ {file_path}"` + optional
/// `" -> [{<=3 compact labels}]"`).
pub fn format_socratic_code_anchor(sym: &CodeContextSymbolHit) -> String {
    let compact = format_compact_scip_relations(&sym.outgoing_relations, 3, 160);
    let rel_list = compact.strip_prefix("relations: ").unwrap_or(&compact).trim();
    if rel_list.is_empty() {
        format!("{} ({}) @ {}", sym.display_name, sym.kind, sym.file_path)
    } else {
        format!(
            "{} ({}) @ {} -> [{}]",
            sym.display_name, sym.kind, sym.file_path, rel_list
        )
    }
}

/// Resolve the repository's fail-closed SCIP egress sensitivity ceiling (`ADR-0013` §1).
///
/// Whenever a verified `policy.lock.json` locks `egress_mode` to `"strictly_local"`
/// (case-insensitive, trimmed), the ceiling is unconditionally forced to [`Sensitivity::LocalOnly`].
/// Otherwise, returns `constitution.scip_sensitivity` or defaults fail-closed to
/// [`Sensitivity::LocalOnly`].
pub fn effective_repo_scip_ceiling(
    constitution: Option<&Constitution>,
    locked_egress_mode: Option<&str>,
) -> Sensitivity {
    if locked_egress_mode
        .map(str::trim)
        .is_some_and(|m| m.eq_ignore_ascii_case("strictly_local"))
    {
        return Sensitivity::LocalOnly;
    }
    constitution
        .and_then(|c| c.scip_sensitivity)
        .unwrap_or(Sensitivity::LocalOnly)
}

/// Resolve the effective SCIP ingestion sensitivity from an optional CLI/IPC override and the
/// verified repository ceiling (`ADR-0013` §2).
///
/// Under the monotonic lattice `Public < Shareable < LocalOnly`:
/// - `None` inherits `repo_ceiling`.
/// - `Some(req)` with `req < repo_ceiling` (loosening above the repo ceiling) fails closed.
/// - `Some(req)` with `req >= repo_ceiling` (equal or stricter tightening) succeeds.
pub fn resolve_effective_scip_sensitivity(
    requested: Option<Sensitivity>,
    repo_ceiling: Sensitivity,
) -> std::result::Result<Sensitivity, String> {
    match requested {
        None => Ok(repo_ceiling),
        Some(req) if req < repo_ceiling => Err(format!(
            "POLICY_TAMPER_DETECTED: requested SCIP sensitivity `{req}` relaxes repository ceiling `{repo_ceiling}` \
             (set `scip_sensitivity: {req}` in Tier-1 `_genesis/constitution.yaml` in a human terminal)"
        )),
        Some(req) => Ok(req.inherit_max(repo_ceiling)),
    }
}

/// Case-insensitive path & filename classifier identifying secret, governance, harness, or
/// credential SCIP document paths that MUST be clamped to [`Sensitivity::LocalOnly`] (`ADR-0013` §3).
pub fn is_sensitive_scip_document_path(rel_path: &str) -> bool {
    let mut last_seg_lower: Option<String> = None;
    for raw_seg in rel_path.split(['/', '\\']) {
        if raw_seg.is_empty() {
            continue;
        }
        let seg = raw_seg.to_ascii_lowercase();
        if matches!(
            seg.as_str(),
            ".git"
                | ".cortex"
                | "_cortex"
                | "_genesis"
                | ".agents"
                | ".agent"
                | "_agents"
                | "_agent"
                | ".claude"
                | ".cursor"
                | ".opencode"
                | ".pi"
                | ".gemini"
                | ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | ".docker"
                | ".azure"
                | ".container-use"
        ) {
            return true;
        }
        last_seg_lower = Some(seg);
    }

    let Some(file) = last_seg_lower else {
        return false;
    };
    file == ".env"
        || file.starts_with(".env.")
        || file.ends_with(".pem")
        || file.ends_with(".key")
        || file.ends_with(".p12")
        || file.ends_with(".pfx")
        || file.ends_with(".jks")
        || file.starts_with("id_rsa")
        || file.starts_with("id_ed25519")
        || file == "credentials"
        || file.starts_with("credentials.")
        || matches!(
            file.as_str(),
            ".netrc"
                | ".npmrc"
                | ".pypirc"
                | "ws_cap.token"
                | "snapshot.key"
                | "grants.key"
                | "dek_keyring.json"
        )
}

/// Truncate a SCIP symbol `doc_summary` to at most `max_bytes` UTF-8 bytes, snapping cleanly to
/// a word boundary when possible and appending `"..."` whenever truncated.
pub fn truncate_doc_summary_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    if max_bytes <= 3 {
        let mut end = max_bytes.min(raw.len());
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        return raw[..end].to_string();
    }
    let limit = max_bytes - 3;
    let mut end = limit.min(raw.len());
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    let mid_word = raw[end..]
        .chars()
        .next()
        .is_some_and(|ch| !ch.is_whitespace());
    let mut slice = &raw[..end];
    if mid_word
        && let Some(ws_idx) = slice.rfind(char::is_whitespace)
        && ws_idx >= limit / 2
    {
        slice = &slice[..ws_idx];
    }
    let trimmed = slice.trim_end();
    let mut out = String::with_capacity(trimmed.len() + 3);
    out.push_str(trimmed);
    out.push_str("...");
    out
}

/// Prune `scip_symbols` rows in `namespace` whose `file_path` is absent from `present_paths`.
///
/// Safety invariants:
/// - Empty `present_paths` returns `Ok(0)` immediately so an empty/failed index can never wipe a
///   populated namespace.
/// - Uses strictly static SQL (`security-stride #3`: zero dynamic `IN (...)` parameter lists).
/// - `DELETE FROM scip_symbols` cascades via `ON DELETE CASCADE` to `scip_occurrences` and
///   outgoing `scip_relationships` (`PRAGMA foreign_keys = ON`) and via `trg_scip_symbols_fts_ad`
///   to `scip_symbols_fts`; an additional static `DELETE` cleans any incoming `scip_relationships`
///   referencing the pruned `dst_file_path`.
pub(crate) fn prune_absent_scip_files_in_tx<S>(
    tx: &Transaction<'_>,
    namespace: &str,
    present_paths: &HashSet<S>,
) -> rusqlite::Result<usize>
where
    S: Borrow<str> + Eq + Hash,
{
    if present_paths.is_empty() {
        return Ok(0);
    }

    let stale_paths: Vec<String> = {
        let mut stmt =
            tx.prepare("SELECT DISTINCT file_path FROM scip_symbols WHERE namespace = ?1")?;
        let rows = stmt.query_map(params![namespace], |r| r.get::<_, String>(0))?;
        let mut stale = Vec::new();
        for row in rows {
            let fp = row?;
            if !present_paths.contains(fp.as_str()) {
                stale.push(fp);
            }
        }
        stale
    };

    if stale_paths.is_empty() {
        return Ok(0);
    }

    let mut del_sym =
        tx.prepare("DELETE FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2")?;
    let mut del_dst_rel =
        tx.prepare("DELETE FROM scip_relationships WHERE namespace = ?1 AND dst_file_path = ?2")?;

    let mut pruned_files = 0usize;
    for stale_path in &stale_paths {
        del_sym.execute(params![namespace, stale_path])?;
        del_dst_rel.execute(params![namespace, stale_path])?;
        pruned_files += 1;
    }
    Ok(pruned_files)
}

/// Read an `index.scip` (or `.json` SCIP fixture) file from disk with
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, auto-detect binary protobuf vs JSON fixture, validate
/// all paths, and ingest scoped to `namespace` + `sensitivity` with optional full-snapshot
/// stale-file pruning (`prune_absent_files`).
pub(crate) fn ingest_scip_file_nofollow_for_namespace_with_prune(
    conn: &Connection,
    namespace: &str,
    sensitivity: Sensitivity,
    scip_path: &Path,
    commit_sha: &str,
    indexed_at: &str,
    prune_absent_files: bool,
) -> Result<ScipIngestSummary, ScipIngestError> {
    let mut file = crate::fs_safe::open_read_nofollow(scip_path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_SCIP_INDEX_BYTES as u64 {
        return Err(ScipIngestError::WireFormat(format!(
            "SCIP file exceeds {MAX_SCIP_INDEX_BYTES} bytes limit"
        )));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file)
        .take((MAX_SCIP_INDEX_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SCIP_INDEX_BYTES {
        return Err(ScipIngestError::WireFormat(format!(
            "SCIP file read exceeded {MAX_SCIP_INDEX_BYTES} bytes limit"
        )));
    }

    let is_json = scip_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || buf
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| b == b'{');

    let parsed = if is_json {
        let raw_json = std::str::from_utf8(&buf)
            .map_err(|_| ScipIngestError::JsonFormat("non-UTF8 JSON SCIP file".to_string()))?;
        parse_scip_json_index(raw_json)?
    } else {
        decode_scip_index_protobuf(&buf)?
    };

    ingest_parsed_scip_index_for_namespace_with_prune(
        conn,
        namespace,
        sensitivity,
        &parsed,
        commit_sha,
        indexed_at,
        prune_absent_files,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constitution_scip_sensitivity_preserves_canonical_blake3_when_none_and_roundtrips_yaml() {
        let base = Constitution::default_profile();
        assert_eq!(base.scip_sensitivity, None);

        let serialized_json = serde_json::to_string(&base).expect("serialize json");
        assert!(
            !serialized_json.contains("scip_sensitivity"),
            "None scip_sensitivity must be omitted from JSON so canonical_blake3 stays byte-identical"
        );
        let mut manual_hasher = blake3::Hasher::new();
        manual_hasher.update(b"cortex-constitution-genesis-v1\0");
        manual_hasher.update(serialized_json.as_bytes());
        assert_eq!(
            base.canonical_blake3(),
            manual_hasher.finalize().to_hex().to_string()
        );

        let base_yaml = base.to_yaml_string();
        assert!(!base_yaml.contains("scip_sensitivity"));
        let reparsed_base = Constitution::from_yaml_str(&base_yaml).expect("parse base yaml");
        assert_eq!(reparsed_base.scip_sensitivity, None);
        assert_eq!(reparsed_base.canonical_blake3(), base.canonical_blake3());

        for level in [
            Sensitivity::Shareable,
            Sensitivity::Public,
            Sensitivity::LocalOnly,
        ] {
            let mut c = base.clone();
            c.scip_sensitivity = Some(level);
            assert_ne!(
                c.canonical_blake3(),
                base.canonical_blake3(),
                "setting scip_sensitivity must change canonical_blake3 for policy.lock sealing"
            );
            let yaml = c.to_yaml_string();
            assert!(
                yaml.contains(&format!("scip_sensitivity: \"{}\"", level.as_str())),
                "expected serialized scip_sensitivity in yaml:\n{yaml}"
            );
            let parsed = Constitution::from_yaml_str(&yaml).expect("roundtrip yaml");
            assert_eq!(parsed.scip_sensitivity, Some(level));

            // Also verify unquoted human-edited YAML (`scip_sensitivity: shareable`) parses cleanly.
            let unquoted_yaml = base_yaml.replacen(
                "identity:\n",
                &format!("scip_sensitivity: {}\nidentity:\n", level.as_str()),
                1,
            );
            let parsed_unquoted =
                Constitution::from_yaml_str(&unquoted_yaml).expect("parse unquoted yaml");
            assert_eq!(parsed_unquoted.scip_sensitivity, Some(level));
        }
    }

    #[test]
    fn effective_repo_scip_ceiling_and_resolve_sensitivity_enforce_monotonic_lattice() {
        assert_eq!(
            effective_repo_scip_ceiling(None, None),
            Sensitivity::LocalOnly
        );

        let mut c = Constitution::default_profile();
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), None),
            Sensitivity::LocalOnly
        );

        c.scip_sensitivity = Some(Sensitivity::Shareable);
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), None),
            Sensitivity::Shareable
        );
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), Some("cloud_llm")),
            Sensitivity::Shareable
        );

        c.scip_sensitivity = Some(Sensitivity::Public);
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), None),
            Sensitivity::Public
        );
        // `policy.lock.json` `strictly_local` floor unconditionally forces LocalOnly.
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), Some("strictly_local")),
            Sensitivity::LocalOnly
        );
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), Some(" STRICTLY_LOCAL ")),
            Sensitivity::LocalOnly
        );

        // Inherit ceiling when omitted.
        assert_eq!(
            resolve_effective_scip_sensitivity(None, Sensitivity::LocalOnly),
            Ok(Sensitivity::LocalOnly)
        );
        assert_eq!(
            resolve_effective_scip_sensitivity(None, Sensitivity::Shareable),
            Ok(Sensitivity::Shareable)
        );
        assert_eq!(
            resolve_effective_scip_sensitivity(None, Sensitivity::Public),
            Ok(Sensitivity::Public)
        );

        // Equal or stricter tightening succeeds.
        assert_eq!(
            resolve_effective_scip_sensitivity(
                Some(Sensitivity::LocalOnly),
                Sensitivity::Shareable
            ),
            Ok(Sensitivity::LocalOnly)
        );
        assert_eq!(
            resolve_effective_scip_sensitivity(Some(Sensitivity::Shareable), Sensitivity::Public),
            Ok(Sensitivity::Shareable)
        );
        assert_eq!(
            resolve_effective_scip_sensitivity(
                Some(Sensitivity::Shareable),
                Sensitivity::Shareable
            ),
            Ok(Sensitivity::Shareable)
        );

        // Loosening above ceiling fails closed.
        assert!(
            resolve_effective_scip_sensitivity(
                Some(Sensitivity::Shareable),
                Sensitivity::LocalOnly
            )
            .is_err()
        );
        assert!(
            resolve_effective_scip_sensitivity(Some(Sensitivity::Public), Sensitivity::LocalOnly)
                .is_err()
        );
        assert!(
            resolve_effective_scip_sensitivity(Some(Sensitivity::Public), Sensitivity::Shareable)
                .is_err()
        );
    }

    #[test]
    fn is_sensitive_scip_document_path_classifies_secrets_governance_and_normal_paths() {
        for sensitive in [
            ".env",
            ".env.prod",
            "SUBDIR\\.ENV.LOCAL",
            ".git/config",
            ".cortex/rules.yml",
            "_cortex/decisions/d1.md",
            "_genesis/constitution.yaml",
            ".agents/a.rs",
            ".agent/a.rs",
            "_agents/a.rs",
            "_agent/a.rs",
            ".claude/hook.sh",
            ".cursor/rules.mdc",
            ".opencode/cfg.json",
            ".pi/cfg.json",
            ".gemini/ext.json",
            ".ssh/id_ed25519",
            ".aws/config",
            ".gnupg/secring.gpg",
            ".kube/config",
            ".docker/config.json",
            ".azure/profile.json",
            ".container-use/env.json",
            "certs/server.pem",
            "tls/private.KEY",
            "certs/bundle.p12",
            "certs/bundle.pfx",
            "certs/store.jks",
            "keys/id_rsa",
            "keys/id_ed25519.pub",
            ".netrc",
            ".npmrc",
            ".pypirc",
            "config/credentials",
            "credentials.toml",
            "nested/ws_cap.token",
            "nested/snapshot.key",
            "nested/grants.key",
            "sub\\dek_keyring.json",
        ] {
            assert!(
                is_sensitive_scip_document_path(sensitive),
                "expected sensitive path classification for `{sensitive}`"
            );
        }

        for normal in [
            "src/lib.rs",
            "crates/cortex-cli/src/ipc.rs",
            "docs/architecture-and-internals.md",
        ] {
            assert!(
                !is_sensitive_scip_document_path(normal),
                "normal source path must NOT be classified sensitive: `{normal}`"
            );
        }
    }

    #[test]
    fn truncate_doc_summary_utf8_respects_byte_budget_word_boundary_and_multibyte_utf8() {
        assert_eq!(truncate_doc_summary_utf8("short doc", 200), "short doc");

        let tr_text = "Güvenlik sınırlarını koruyan çğıİöşü açıklaması ve protokol bütünlüğü denetimi.";
        let cut = truncate_doc_summary_utf8(tr_text, 40);
        assert!(cut.len() <= 40);
        assert!(cut.ends_with("..."));
        assert!(!cut.contains("açıklamas..."));

        let tiny = truncate_doc_summary_utf8("çğı", 3);
        assert!(tiny.len() <= 3);
    }

    #[test]
    fn extract_code_search_tokens_is_language_agnostic_prioritizes_code_and_gates_prose_prefix() {
        // Long content words (`>= 6` chars) outrank 5-char and 4-char filler words language-agnostically.
        let (t1, prefix1) = extract_code_search_tokens("do we have still dogfood bugs");
        assert_eq!(t1, vec!["dogfood", "still", "have", "bugs", "do", "we"]);
        assert!(
            !prefix1,
            "multi-word prose without code-shaped tokens must disable prefix wildcards"
        );

        let (t2, prefix2) = extract_code_search_tokens("for now i want to continue locally");
        assert_eq!(t2, vec!["continue", "locally", "want", "for", "now", "to"]);
        assert!(!prefix2);

        // Non-English prose (Turkish) receives identical structural treatment (zero static lexicons)
        // and retains all 7 words (no premature 6-token cliff).
        let (t_tr, prefix_tr) =
            extract_code_search_tokens("bu konuda simdi yerel olarak devam edelim");
        assert_eq!(t_tr.len(), 7);
        assert_eq!(t_tr[0], "konuda");
        assert!(!prefix_tr);

        // Long prose prompt preserves tail domain keywords (`security`, `hallucination`,
        // `intervention`, `antigravity`, `hooks`) instead of dropping everything after word 6 (`Wave 1 / DF-B`).
        let long_prompt = "i want you do understand the cortex codebase. mean while we are experiencing cortex itself using it. mostly i am using antigravity ecosystem for hooks intervention and security concerns and hallucination accuracy measurement";
        let (t_long, prefix_long) = extract_code_search_tokens(long_prompt);
        assert!(!prefix_long);
        assert!(t_long.len() <= MAX_SCIP_QUERY_TOKENS);
        for expected in ["hallucination", "intervention", "antigravity", "security", "accuracy"] {
            assert!(
                t_long.iter().any(|tok| tok == expected),
                "expected tail domain token `{expected}` in {t_long:?}"
            );
        }
        assert!(
            !t_long.iter().any(|tok| tok == "mean" || tok == "want"),
            "4-char filler words must not crowd out long domain keywords: {t_long:?}"
        );

        // Short explicit code queries (`< 4` words) retain prefix wildcards for `>= 4`-char tokens
        // while keeping 2-3 char tokens (`rcu`, `db`, `io`) available for exact FTS5 match.
        let (t_short, prefix_short) = extract_code_search_tokens("rcu db");
        assert_eq!(t_short, vec!["rcu", "db"]);
        assert!(prefix_short);

        let (t3, prefix3) = extract_code_search_tokens("go ipc rcu db sql scip");
        assert_eq!(t3, vec!["scip", "go", "ipc", "rcu", "db", "sql"]);
        assert!(
            !prefix3,
            "6 plain words without code-shaped syntax use exact tokens (no prefix explosion)"
        );

        let (t4, prefix4) =
            extract_code_search_tokens("check why execute_macos_seatbelt_scip failed in exec.rs");
        assert_eq!(t4[0], "execute_macos_seatbelt_scip");
        assert_eq!(t4[1], "exec");
        assert!(prefix4, "code-shaped token enables prefix wildcards");

        let (t5, prefix5) = extract_code_search_tokens("for_namespace do_work");
        assert_eq!(t5, vec!["for_namespace", "do_work"]);
        assert!(prefix5);

        // `query_has_code_shaped_token` covers `_`, `::`, `/`, digits, dotted paths/extensions,
        // and mixed-case `CamelCase`, while NOT firing on plain or ALL-CAPS conversational prose.
        for code_q in [
            "execute_macos_seatbelt_scip",
            "std::vec::Vec",
            "crates/cortex-cli/src/exec.rs",
            "check exec.rs.",
            "RcuIndex",
            "verifySession",
            "doc08",
            "req.query",
            ".env",
        ] {
            assert!(
                query_has_code_shaped_token(code_q),
                "expected code-shaped detection for `{code_q}`"
            );
        }
        for prose_q in [
            "ok thanks",
            "OK THANKS",
            "do we have still dogfood bugs",
            "for now i want to continue locally.",
            "tamam tesekkurler harika oldu",
            "e.g. continue locally",
        ] {
            assert!(
                !query_has_code_shaped_token(prose_q),
                "plain prose must NOT trigger code-shaped detection: `{prose_q}`"
            );
        }
    }

    #[test]
    fn stdlib_noise_filter_compact_relations_and_socratic_anchor_handle_backtick_generics() {
        for noisy in [
            "TYPE_REF -> <external>::rust-analyzer cargo core 1.100.0 option/Option#None.",
            "CALLS -> <external>::rust-analyzer cargo alloc https://github.com/rust-lang/rust/library/alloc vec/impl#[`Vec<T, A>`]push().",
            "CALLS -> <external>::rust-analyzer cargo std 1.100.0 fs/read_to_string().",
            "CALLS -> <external>::std::vec::Vec",
            "TYPE_REF -> <external>::core/option/Option#",
            "TYPE_REF -> <external>::typescript/lib/lib.es2022.d.ts::Array#",
            "CALLS -> <external>::scip-python python stdlib 3.12 builtins/len().",
            "CALLS -> <external>::builtin/append().",
        ] {
            assert!(
                is_noisy_stdlib_external_relation(noisy),
                "expected stdlib noise filter to match `{noisy}`"
            );
        }

        for keep in [
            "CALLS -> crates/cortex-core/src/db.rs::rust-analyzer cargo cortex-core 3.11.2 db/SqlitePool#acquire().",
            "IMPLEMENTS -> <external>::sqlx::query_as",
            "CALLS -> <external>::rust-analyzer cargo rusqlite 0.32.0 Connection#prepare().",
            "CALLS -> <external>::ext/call().",
            "CALLS -> crates/cortex-core/src/std_helper.rs::std/my_local_fn().",
        ] {
            assert!(
                !is_noisy_stdlib_external_relation(keep),
                "signal relation must NOT be filtered: `{keep}`"
            );
        }

        let mixed = vec![
            "CALLS -> <external>::rust-analyzer cargo alloc https://github.com/rust-lang/rust/library/alloc vec/impl#[`Vec<T, A>`]push().".to_string(),
            "IMPLEMENTS -> <external>::sqlx::query_as".to_string(),
            "CALLS -> crates/cortex-cli/src/scip_runner/exec.rs::rust-analyzer cargo cortex-cli 3.11.2 scip_runner/vec/impl#[`Vec<T, A>`]len().".to_string(),
            "CALLS -> crates/cortex-core/src/db.rs::rust-analyzer cargo cortex-core 3.11.2 db/SqlitePool#acquire().".to_string(),
        ];

        let compact = format_compact_scip_relations(&mixed, 3, 200);
        assert!(compact.starts_with("relations: "));
        assert!(
            compact.contains("impl::[`Vec<T, A>`]len()"),
            "backticked generic with spaces must stay intact: {compact}"
        );
        assert!(!compact.contains("A>`]len") || compact.contains("Vec<T, A>"));
        assert!(!compact.contains("rust-lang/rust/library/alloc"));
        let ws_pos = compact.find("db/SqlitePool::acquire()").expect("ws rel");
        let ext_pos = compact.find("sqlx::query_as").expect("ext rel");
        assert!(
            ws_pos < ext_pos,
            "workspace relations must precede non-stdlib external relations: {compact}"
        );

        // Only stdlib relations -> empty string.
        let stdlib_only = vec![
            "TYPE_REF -> <external>::rust-analyzer cargo core 1.100.0 option/Option#None.".to_string(),
        ];
        assert!(format_compact_scip_relations(&stdlib_only, 3, 160).is_empty());

        let sym = CodeContextSymbolHit {
            file_path: "crates/cortex-core/src/rcu.rs".to_string(),
            symbol: "rust-analyzer cargo cortex-core 3.11.2 rcu/RcuIndex#".to_string(),
            kind: "Struct".to_string(),
            display_name: "RcuIndex".to_string(),
            doc_summary: None,
            outgoing_relations: mixed,
        };
        let anchor = format_socratic_code_anchor(&sym);
        assert!(anchor.starts_with("RcuIndex (Struct) @ crates/cortex-core/src/rcu.rs -> ["));
        assert!(!anchor.contains("rust-lang/rust/library/alloc"));
        assert!(anchor.contains("db/SqlitePool::acquire()"));
    }

    #[test]
    fn cross_language_stdlib_filter_drops_go_ts_py_stdlib_and_preserves_third_party_and_workspace() {
        for noisy in [
            "CALLS -> <external>::scip-go gomod github.com/golang/go go1.23.4 fmt/Println().",
            "TYPE_REF -> <external>::scip-go gomod std go1.23.4 context/Context#",
            "CALLS -> <external>::builtin/append().",
            "TYPE_REF -> <external>::scip-typescript npm typescript 5.6.3 lib/`lib.es5.d.ts`/Promise#",
            "CALLS -> <external>::scip-python python stdlib 3.12 builtins/len().",
        ] {
            assert!(
                is_noisy_stdlib_external_relation(noisy),
                "expected cross-language stdlib filter to drop `{noisy}`"
            );
        }

        for keep in [
            "TYPE_REF -> <external>::scip-go gomod github.com/jackc/pgx/v5 v5.7.0 pgx/Conn#",
            "CALLS -> <external>::scip-go gomod golang.org/x/sync v0.10.0 errgroup/Group#Go().",
            "CALLS -> internal/server/handler.go::scip-go gomod github.com/golang/go go1.23.4 handler/Serve().",
            "CALLS -> <external>::scip-typescript npm zod 3.23.8 `index.d.ts`/z/object().",
            "CALLS -> <external>::scip-python python requests 2.32.3 requests/api/get().",
        ] {
            assert!(
                !is_noisy_stdlib_external_relation(keep),
                "third-party or in-workspace relation must NOT be filtered: `{keep}`"
            );
        }

        let go_mixed = vec![
            "CALLS -> <external>::scip-go gomod github.com/golang/go go1.23.4 fmt/Println().".to_string(),
            "TYPE_REF -> <external>::scip-go gomod std go1.23.4 context/Context#".to_string(),
            "TYPE_REF -> <external>::scip-go gomod github.com/jackc/pgx/v5 v5.7.0 pgx/Conn#".to_string(),
            "CALLS -> <external>::scip-go gomod golang.org/x/sync v0.10.0 errgroup/Group#Go().".to_string(),
        ];
        assert_eq!(
            format_compact_scip_relations(&go_mixed, 3, 200),
            "relations: TYPE_REF pgx/Conn, CALLS errgroup/Group::Go()"
        );

        let ts_py_mixed = vec![
            "TYPE_REF -> <external>::scip-typescript npm typescript 5.6.3 lib/`lib.es5.d.ts`/Promise#".to_string(),
            "CALLS -> <external>::scip-typescript npm zod 3.23.8 `index.d.ts`/z/object().".to_string(),
            "CALLS -> <external>::scip-python python stdlib 3.12 builtins/len().".to_string(),
            "CALLS -> <external>::scip-python python requests 2.32.3 requests/api/get().".to_string(),
        ];
        assert_eq!(
            format_compact_scip_relations(&ts_py_mixed, 3, 200),
            "relations: CALLS z/object(), CALLS api/get()"
        );
    }

    #[test]
    fn test_symbol_exclusion_and_multiword_prose_distinct_token_coherence_are_language_agnostic() {
        for (fp, sym) in [
            ("tests/adr0013_scip_egress_sensitivity.rs", "rust-analyzer cargo app 0.1.0 fn()."),
            ("crates/cortex-cli/tests/v311_dogfood.rs", "rust-analyzer cargo cli 0.1.0 df02c()."),
            ("crates/cortex-cli/src/scip_runner/tests.rs", "rust-analyzer cargo cli 0.1.0 t()."),
            ("pkg/auth/login_test.go", "scip-go gomod app . auth/TestLogin()."),
            ("src/ui/button.test.tsx", "scip-typescript npm app 1.0 `button.test.tsx`/t()."),
            ("src/ui/button.spec.ts", "scip-typescript npm app 1.0 `button.spec.ts`/t()."),
            (
                "crates/cortex-core/src/scip_prune.rs",
                "rust-analyzer cargo cortex-core 3.11.2 scip_prune/tests/unit_case().",
            ),
            (
                "crates/cortex-cli/src/commands/adr_site_cmd/mod.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 commands/adr_site_cmd/h11_tests/h11_solo_mode_allows_verified_sqlite().",
            ),
            (
                "crates/cortex-cli/src/harnesses/patch_shell_scan/governance_bypass.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 harnesses/patch_shell_scan/governance_bypass/policy_isolation_tests/blocks_policy().",
            ),
        ] {
            assert!(
                is_test_scip_symbol(fp, sym),
                "expected test symbol classification for ({fp}, {sym})"
            );
        }
        for (fp, sym) in [
            ("crates/cortex-core/src/attestation.rs", "rust-analyzer cargo cortex-core 3.11.2 attestation/verify()."),
            ("crates/cortex-cli/src/scip_runner/exec.rs", "rust-analyzer cargo cortex-cli 3.11.2 scip_runner/exec/execute_macos_seatbelt_scip()."),
            ("crates/cortex-cli/src/harnesses/antigravity.rs", "rust-analyzer cargo cortex-cli 3.12.0 harnesses/antigravity/run_hook_agy_self_test()."),
        ] {
            assert!(
                !is_test_scip_symbol(fp, sym),
                "production symbol must NOT be classified as test: ({fp}, {sym})"
            );
        }

        // Ubiquitous workspace path prefix (`cortex`, `crates`, `src`) must NOT combine with a
        // single incidental English word (`mean`) to pass multi-word coherence (`Wave 1 / DF-B`).
        let ubiq: HashSet<String> = ["crates", "cortex", "src", "rs"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        let cortex_mean_spec = analyze_code_search_query("understand cortex codebase mean while", &[]);
        assert!(
            !cortex_mean_spec.candidate_passes_with_ubiquitous(
                "crates/cortex-core/src/tensor.rs",
                "rust-analyzer cargo cortex-core 3.12.0 tensor/attention_masked_mean_pool().",
                "attention_masked_mean_pool",
                &ubiq,
            ),
            "ubiquitous repo prefix `cortex` + single word `mean` must NOT pass coherence"
        );

        // Pure multi-word prose excludes test symbols and single incidental sub-word matches.
        let dogfood_spec = analyze_code_search_query("do we have still dogfood bugs", &[]);
        assert!(dogfood_spec.is_multiword_non_code_prose);
        assert!(!dogfood_spec.allow_test_symbols);
        assert!(!dogfood_spec.candidate_passes(
            "crates/cortex-cli/tests/v311_dogfood.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 v311_dogfood/df02c_dogfood_bugs_do_not_false_fire().",
            "df02c_dogfood_bugs_do_not_false_fire",
        ));
        assert!(!dogfood_spec.candidate_passes(
            "crates/cortex-cli/src/router.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 router/route_args_have_auth_guard().",
            "route_args_have_auth_guard",
        ));

        // Explicit test query or code-shaped test symbol name allows the test symbol.
        let explicit_test = analyze_code_search_query("test dogfood bugs", &[]);
        assert!(explicit_test.allow_test_symbols);
        assert!(explicit_test.candidate_passes(
            "crates/cortex-cli/tests/v311_dogfood.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 v311_dogfood/df02c_dogfood_bugs_do_not_false_fire().",
            "df02c_dogfood_bugs_do_not_false_fire",
        ));
        let direct_code_test = analyze_code_search_query("df02c_dogfood_bugs_do_not_false_fire", &[]);
        assert!(direct_code_test.candidate_passes(
            "crates/cortex-cli/tests/v311_dogfood.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 v311_dogfood/df02c_dogfood_bugs_do_not_false_fire().",
            "df02c_dogfood_bugs_do_not_false_fire",
        ));

        // Multi-word technical prose matching >= 2 distinct segments passes (snake_case & CamelCase).
        let seatbelt_spec = analyze_code_search_query("macos seatbelt", &[]);
        assert!(seatbelt_spec.is_multiword_non_code_prose);
        assert!(seatbelt_spec.candidate_passes(
            "crates/cortex-cli/src/scip_runner/exec.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 scip_runner/exec/execute_macos_seatbelt_scip().",
            "execute_macos_seatbelt_scip",
        ));
        assert!(!seatbelt_spec.candidate_passes(
            "crates/cortex-cli/src/scip_runner/exec.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 scip_runner/exec/detect_macos_version().",
            "detect_macos_version",
        ));

        // Hyphenated package/CLI tokens (`ast-grep`) stay code-shaped (Case A).
        assert!(query_has_code_shaped_token("ast-grep postgres"));

        // `Wave 4 / DF-N`: Standalone numeric tokens (`"15"`, `"2026"`) are NOT code identifiers
        // and MUST NOT bypass test-file exclusion to leak `security_15_...` integration tests.
        let df_n_spec = analyze_code_search_query(
            "okey, i verified with another session for these adrs and splited the adr 15 to the two adrs",
            &[],
        );
        assert!(df_n_spec.is_multiword_non_code_prose);
        assert!(!df_n_spec.allow_test_symbols);
        assert!(
            !df_n_spec.candidate_passes(
                "crates/cortex-cli/tests/ep01_ipc_and_cli_integration.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 security_15_and_61_subagent_child_env_spoofing_and_shutdown_denied().",
                "security_15_and_61_subagent_child_env_spoofing_and_shutdown_denied",
            ),
            "DF-N: standalone numeric token `15` must not leak integration test symbols"
        );
        // Alphanumeric code tokens with digits (`sha256`, `ADR-0015`, `f16`) still stay code-shaped.
        assert!(query_has_code_shaped_token("verify sha256 digest"));
        assert!(query_has_code_shaped_token("check ADR-0015 routing"));
        assert!(!query_has_code_shaped_token("split adr 15 into two"));
        let ast_spec = analyze_code_search_query("ast-grep postgres", &[]);
        assert!(!ast_spec.is_multiword_non_code_prose);
    }
}
