//! Language-agnostic SCIP search query analysis, test-symbol filtering, and multi-token coherence
//! scoring (`ADR-0008`: zero static stop-word lexicons; `P1.1` / `DF-Q4` / `DF-Q12`).

#![forbid(unsafe_code)]

use std::collections::HashSet;

pub(crate) fn trim_code_word_core(raw_word: &str) -> &str {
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
pub(crate) fn is_code_shaped_raw_word(raw_word: &str) -> bool {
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

pub(crate) fn strip_scip_symbol_prefix(sym: &str) -> &str {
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

/// Returns `true` ONLY when `raw_query` explicitly names a code-shaped test file, test directory,
/// or test module path (e.g. `tests/foo.rs`, `peer_process/tests.rs`, `auth.spec.ts`,
/// `mod_a::tests::bar`, or trailing test module `peer_process::tests` / `adr_site_cmd::h11_tests`)
/// — never flipping `allow_test_symbols = true` globally on casual prose like
/// `"add unit tests for formatting durations"` (`Step 5`, `ADR-0008` zero static lexicons).
/// Exact test symbol names (e.g. `df02c_dogfood_bugs_do_not_false_fire`) continue to pass via
/// `direct_code_match` inside [`CodeSearchQuerySpec::candidate_passes_with_ubiquitous`].
fn query_mentions_test_intent(raw_query: &str) -> bool {
    raw_query.split_whitespace().any(|raw_word| {
        if !is_code_shaped_raw_word(raw_word) {
            return false;
        }
        let core = trim_code_word_core(raw_word);
        if core.is_empty() {
            return false;
        }
        if is_test_scip_symbol(core, core) {
            return true;
        }
        // Also recognize bare trailing test module paths (`peer_process::tests`,
        // `adr_site_cmd::h11_tests`, `foo::__tests__`), while keeping `*_test` excluded so
        // production helpers like `antigravity::run_hook_agy_self_test` stay false (`Step 5` Nit #1).
        if core.contains("::") || core.contains('/') {
            let last = core
                .rsplit([':', '/'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if last == "tests"
                || last == "test"
                || last == "__tests__"
                || last.ends_with("_tests")
            {
                return true;
            }
        }
        false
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

/// Count distinct query tokens matching alphanumeric / CamelCase segments of
/// `(display_name, file_path, stripped_symbol)`, excluding ubiquitous workspace path prefixes
/// (`Wave 1 / DF-B`). When a query already contains `>= 2` tokens of length `>= 4`, ignores 3-char
/// filler words (e.g. `"for"`, `"and"`, `"bir"`, `"und"`) language-agnostically (`DF-Q12`).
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

    let long_tok_count = tokens.iter().filter(|t| t.chars().count() >= 4).count();
    let min_tok_len = if long_tok_count >= 2 { 4usize } else { 3usize };

    let mut matched_total = 0usize;
    let mut matched_symbol = 0usize;
    for tok in tokens {
        let char_len = tok.chars().count();
        if char_len < min_tok_len {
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

/// Maximum number of specificity-ranked query tokens passed to SCIP FTS5 (`Wave 1 / DF-B`).
pub(crate) const MAX_SCIP_QUERY_TOKENS: usize = 16;

/// Parsed language-agnostic SCIP search query specification (`ADR-0008`: zero static lexicons).
pub(crate) struct CodeSearchQuerySpec {
    pub(crate) tokens: Vec<String>,
    pub(crate) primary_code_tokens: Vec<String>,
    pub(crate) allow_prefix: bool,
    pub(crate) is_multiword_non_code_prose: bool,
    pub(crate) allow_test_symbols: bool,
    raw_trimmed: String,
    code_shaped_cores: Vec<String>,
}

impl CodeSearchQuerySpec {
    pub(crate) fn needs_candidate_overfetch(&self) -> bool {
        !self.allow_test_symbols || self.is_multiword_non_code_prose
    }

    /// Evaluate whether a candidate SCIP symbol passes language-agnostic test-exclusion and
    /// multi-word prose multi-token coherence filters (`Wave 1 / DF-B`, `P1.1` / `DF-Q4`).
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
            // `DF-Q4`: require exact match against display_name, file path/name, or stripped symbol
            // (never arbitrary substring `.contains()`) so `PreInvocation` never leaks
            // `preinvocation_dedup_edge_cases_...` from test suites.
            let disp_lower = display_name.to_ascii_lowercase();
            let fp_lower = file_path.trim().replace('\\', "/").to_ascii_lowercase();
            let fp_fname = fp_lower.rsplit('/').next().unwrap_or(fp_lower.as_str());
            let sym_clean = strip_scip_symbol_prefix(symbol)
                .trim_end_matches(['.', '#', '(', ')'])
                .to_ascii_lowercase();
            let direct_code_match = self.code_shaped_cores.iter().any(|core| {
                let c = core.trim_end_matches(['.', '#', '(', ')']);
                c.chars().count() >= 4
                    && c.chars().any(|ch| ch.is_ascii_alphabetic())
                    && (disp_lower == c
                        || fp_lower == c
                        || fp_fname == c
                        || fp_lower.ends_with(&format!("/{c}"))
                        || sym_clean == c)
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
    let long_prose_content_count = ranked.iter().filter(|(tier, _, _, _)| *tier <= 2).count();
    let has_specific_code_token = ranked.iter().any(|(tier, _, _, _)| *tier <= 1);
    let max_tier = if is_prose_only && long_prose_content_count >= 5 {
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

#[cfg(test)]
pub(crate) fn extract_code_search_tokens(raw_query: &str) -> (Vec<String>, bool) {
    let spec = analyze_code_search_query(raw_query, &[]);
    (spec.tokens, spec.allow_prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p11_df_q4_and_df_q12_block_substring_test_leaks_and_3char_preposition_noise() {
        // DF-Q4: `PreInvocation` must NOT leak `preinvocation_dedup_edge_cases_...` from test files!
        let spec_pre = analyze_code_search_query("How does PreInvocation format decisions?", &[]);
        assert!(
            !spec_pre.candidate_passes(
                "crates/cortex-cli/src/harnesses/tests/stateless_and_stop.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 harnesses/tests/stateless_and_stop/preinvocation_dedup_edge_cases_and_truncation_guards().",
                "preinvocation_dedup_edge_cases_and_truncation_guards",
            ),
            "DF-Q4: CamelCase substring must NOT override test-symbol exclusion"
        );
        // Exact test symbol name still passes!
        let spec_exact = analyze_code_search_query(
            "inspect preinvocation_dedup_edge_cases_and_truncation_guards",
            &[],
        );
        assert!(spec_exact.candidate_passes(
            "crates/cortex-cli/src/harnesses/tests/stateless_and_stop.rs",
            "rust-analyzer cargo cortex-cli 3.12.0 harnesses/tests/stateless_and_stop/preinvocation_dedup_edge_cases_and_truncation_guards().",
            "preinvocation_dedup_edge_cases_and_truncation_guards",
        ));

        // DF-Q12: 15-word meta prompt must NOT match `verify_webauthn_for_origins` on `verify` + `for`!
        let meta_spec = analyze_code_search_query(
            "step by step make adversarial plan for each Priority and verify it. also keep update if you catch new dogfoods.",
            &[],
        );
        assert!(
            !meta_spec.tokens.iter().any(|t| t == "for"),
            "3-char preposition must be dropped on long prose prompts: {:?}",
            meta_spec.tokens
        );
        assert!(
            !meta_spec.candidate_passes(
                "crates/cortex-cli/src/ui/webauthn.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 ui/webauthn/verify_webauthn_for_origins().",
                "verify_webauthn_for_origins",
            ),
            "DF-Q12: verify + 3-char 'for' must NOT pass multi-word coherence"
        );
    }
}
