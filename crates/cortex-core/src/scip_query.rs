//! Language-agnostic SCIP search query analysis, test-symbol filtering, and multi-token coherence
//! scoring (`ADR-0008`: zero static stop-word lexicons; `P1.1` / `DF-Q4` / `DF-Q12`).

#![forbid(unsafe_code)]

use crate::scip_prune::strip_scip_symbol_prefix;
use std::collections::HashSet;

pub(crate) fn trim_code_word_core(raw_word: &str) -> &str {
    raw_word
        .trim_matches(|c: char| {
            !c.is_alphanumeric() && c != '_' && c != ':' && c != '.' && c != '/'
        })
        .trim_end_matches('.')
}

fn is_hyphen_code_core(core: &str) -> bool {
    let Some((lhs, rhs)) = core.split_once('-') else {
        return false;
    };
    lhs.chars().count() >= 2
        && rhs.chars().count() >= 2
        && lhs.chars().all(|c| c.is_alphanumeric() || c == '_')
        && rhs
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

fn is_dotted_code_core(core: &str) -> bool {
    if let Some(rest) = core.strip_prefix('.')
        && rest.chars().count() >= 2
        && rest
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
    {
        return true;
    }
    let Some((lhs, rhs)) = core.split_once('.') else {
        return false;
    };
    !lhs.is_empty()
        && !rhs.is_empty()
        && (lhs.chars().count() >= 2 || rhs.chars().count() >= 2)
        && lhs.chars().all(|c| c.is_alphanumeric() || c == '_')
        && rhs
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '.')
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
        || is_hyphen_code_core(core)
        || is_dotted_code_core(core)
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

fn is_test_segment(seg: &str) -> bool {
    matches!(seg, "tests" | "test" | "__tests__")
        || seg.ends_with("_tests")
        || seg.ends_with("_test")
        || seg.ends_with(".test")
        || seg.ends_with(".spec")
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
    if fname
        .rsplit_once('.')
        .is_some_and(|(stem, _)| is_test_segment(stem))
    {
        return true;
    }
    let sym_low = symbol.to_ascii_lowercase();
    if sym_low.contains("/tests/") || sym_low.contains("::tests::") {
        return true;
    }
    let stripped = strip_scip_symbol_prefix(symbol).to_ascii_lowercase();
    let segs: Vec<&str> = stripped
        .split('/')
        .flat_map(|part| part.split("::"))
        .map(|sub| sub.trim_matches(|c: char| c == '`' || c.is_whitespace()))
        .filter(|clean| !clean.is_empty())
        .collect();
    segs.len() >= 2
        && segs[..segs.len() - 1]
            .iter()
            .any(|&seg| is_test_segment(seg))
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
            if matches!(last.as_str(), "tests" | "test" | "__tests__") || last.ends_with("_tests") {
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

fn candidate_segments(
    file_path: &str,
    sym_stripped: &str,
    display_name: &str,
    ubiquitous_path_tokens: &HashSet<String>,
) -> (Vec<String>, Vec<String>) {
    let mut symbol_segments = Vec::new();
    push_alnum_and_camel_segments(display_name, &mut symbol_segments);
    push_alnum_and_camel_segments(sym_stripped, &mut symbol_segments);
    let mut path_segments = Vec::new();
    push_alnum_and_camel_segments(file_path, &mut path_segments);
    if !ubiquitous_path_tokens.is_empty() {
        path_segments.retain(|seg| !ubiquitous_path_tokens.contains(seg));
    }
    (symbol_segments, path_segments)
}

fn parts_meet_coherence<'a>(
    parts: impl Iterator<Item = &'a str>,
    symbol_segments: &[String],
    path_segments: &[String],
    ubiquitous_path_tokens: &HashSet<String>,
) -> bool {
    let (mut sym_m, mut tot_m) = (0usize, 0usize);
    for part in parts {
        if part.chars().count() < 2 || ubiquitous_path_tokens.contains(part) {
            continue;
        }
        if symbol_segments.iter().any(|seg| seg == part) {
            sym_m += 1;
            tot_m += 1;
        } else if path_segments.iter().any(|seg| seg == part) {
            tot_m += 1;
        }
    }
    tot_m >= 2 && sym_m >= 1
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
    let (symbol_segments, path_segments) = candidate_segments(
        file_path,
        strip_scip_symbol_prefix(symbol),
        display_name,
        ubiquitous_path_tokens,
    );
    let long_tok_count = tokens.iter().filter(|t| t.chars().count() >= 4).count();
    let min_tok_len = if long_tok_count >= 2 { 4usize } else { 3usize };
    let (mut matched_total, mut matched_symbol) = (0usize, 0usize);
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
        if symbol_segments.iter().any(matches_seg) {
            matched_symbol += 1;
            matched_total += 1;
        } else if !ubiquitous_path_tokens.contains(tok) && path_segments.iter().any(matches_seg) {
            matched_total += 1;
        }
    }
    (matched_total, matched_symbol)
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

/// Minimum whitespace word count above which a prompt is treated as a long prose essay where
/// bare unpunctuated `CamelCase` words (e.g. `OpenCode`, `GitHub`) do not bypass multi-token
/// coherence (`DF-314-03a`, language-agnostic per `ADR-0008`).
const LONG_PROSE_ESSAY_MIN_WORDS: usize = 32;

fn normalize_path_core(path_core: &str) -> String {
    path_core
        .trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_start_matches('/')
        .trim_end_matches('/')
        .to_ascii_lowercase()
}

fn ends_with_path_segment(haystack: &str, needle: &str) -> bool {
    haystack == needle
        || haystack
            .strip_suffix(needle)
            .is_some_and(|prefix| prefix.ends_with('/'))
}

/// Zero-allocation boundary check for a pre-normalized `norm_core` against `file_path_lower`
/// (exact, suffix, prefix, directory segment, or extensionless module suffix).
fn normalized_path_core_matches(norm_core: &str, file_path_lower: &str) -> bool {
    if norm_core.is_empty() {
        return false;
    }
    if ends_with_path_segment(file_path_lower, norm_core)
        || file_path_lower
            .strip_prefix(norm_core)
            .is_some_and(|rest| rest.starts_with('/'))
        || file_path_lower.match_indices('/').any(|(slash_idx, _)| {
            file_path_lower[slash_idx + 1..]
                .strip_prefix(norm_core)
                .is_some_and(|rest| rest.starts_with('/'))
        })
    {
        return true;
    }
    !norm_core.contains('.')
        && file_path_lower
            .rsplit_once('.')
            .is_some_and(|(no_ext, _)| ends_with_path_segment(no_ext, norm_core))
}

fn path_core_matches_file_path(path_core: &str, file_path_lower: &str) -> bool {
    normalized_path_core_matches(&normalize_path_core(path_core), file_path_lower)
}

fn push_unique_str(out: &mut Vec<String>, val: String) {
    if !val.is_empty() && !out.contains(&val) {
        out.push(val);
    }
}

/// Parsed language-agnostic SCIP search query specification (`ADR-0008`: zero static lexicons).
pub(crate) struct CodeSearchQuerySpec {
    pub(crate) tokens: Vec<String>,
    pub(crate) primary_code_tokens: Vec<String>,
    pub(crate) allow_prefix: bool,
    pub(crate) is_multiword_non_code_prose: bool,
    pub(crate) is_mixed_long_prompt: bool,
    pub(crate) allow_test_symbols: bool,
    ws_word_count: usize,
    raw_trimmed: String,
    code_shaped_cores: Vec<String>,
    prose_coherence_tokens: Vec<String>,
    explicit_code_idents: Vec<String>,
    camel_code_idents: Vec<String>,
    path_cores: Vec<String>,
    slash_path_token_groups: Vec<(String, Vec<String>)>,
    non_slash_path_tokens: HashSet<String>,
    hyphen_compounds: Vec<(String, Vec<String>)>,
}

impl CodeSearchQuerySpec {
    pub(crate) fn needs_candidate_overfetch(&self) -> bool {
        !self.allow_test_symbols
            || self.is_multiword_non_code_prose
            || self.is_mixed_long_prompt
            || !self.slash_path_token_groups.is_empty()
    }

    /// Returns `true` when `tok` may use FTS5 prefix wildcard / `LIKE` expansion (`DF-314-03a`).
    /// Never enables prefix expansion on `tier >= 2` pure-prose words or `tier = 1` hyphen/path
    /// segments in `ws_word_count >= 4` prompts (`"track"` must never expand to `"tracked_*"`).
    pub(crate) fn token_allows_prefix(&self, tok: &str) -> bool {
        if self.ws_word_count < 4 {
            self.allow_prefix
        } else {
            self.primary_code_tokens.iter().any(|t| t == tok)
        }
    }

    /// Identify query sub-tokens originating exclusively from slash-delimited paths that match
    /// ZERO indexed files in `indexed_paths_lower` (`DF-314-03a`).
    pub(crate) fn unindexed_slash_only_tokens(
        &self,
        indexed_paths_lower: &[String],
    ) -> HashSet<String> {
        if indexed_paths_lower.is_empty() || self.slash_path_token_groups.is_empty() {
            return HashSet::new();
        }
        let mut drop_set = HashSet::new();
        for (norm_core, path_toks) in &self.slash_path_token_groups {
            if norm_core.is_empty()
                || !indexed_paths_lower
                    .iter()
                    .any(|fp| normalized_path_core_matches(norm_core, fp))
            {
                drop_set.extend(
                    path_toks
                        .iter()
                        .filter(|tok| !self.non_slash_path_tokens.contains(tok.as_str()))
                        .cloned(),
                );
            }
        }
        drop_set
    }

    fn passes_prose_coherence(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
        ubiquitous_path_tokens: &HashSet<String>,
    ) -> bool {
        let prose_prefix = self.ws_word_count < 4 && self.allow_prefix;
        let (matched_total, matched_symbol) = count_distinct_matched_query_tokens_with_ubiquitous(
            file_path,
            symbol,
            display_name,
            &self.prose_coherence_tokens,
            prose_prefix,
            ubiquitous_path_tokens,
        );
        if self.ws_word_count >= LONG_PROSE_ESSAY_MIN_WORDS {
            matched_total >= 3 && matched_symbol >= 2
        } else {
            matched_total >= 2 && matched_symbol >= 1
        }
    }

    fn matches_code_shaped_candidate(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
        ubiquitous_path_tokens: &HashSet<String>,
    ) -> bool {
        let disp_lower = display_name.to_ascii_lowercase();
        let fp_lower = file_path.trim().replace('\\', "/").to_ascii_lowercase();
        let sym_stripped = strip_scip_symbol_prefix(symbol);
        let sym_clean = sym_stripped
            .trim_end_matches(['.', '#', '(', ')'])
            .to_ascii_lowercase();
        let sym_leaf = sym_clean
            .rsplit(['/', '#', ':'])
            .find(|s| !s.is_empty())
            .unwrap_or(sym_clean.as_str());
        let (symbol_segments, path_segments) = candidate_segments(
            file_path,
            sym_stripped,
            display_name,
            ubiquitous_path_tokens,
        );

        // 1. Explicit punctuated code identifiers (`_`, `::`, or alphanumeric+digit).
        for ident in &self.explicit_code_idents {
            if ident.contains("::") {
                let sym_colon = sym_clean.replace(['/', '#'], "::");
                if sym_colon == *ident
                    || sym_colon
                        .strip_suffix(ident.as_str())
                        .is_some_and(|p| p.ends_with("::"))
                {
                    return true;
                }
                if let Some((prefix, last)) = ident.rsplit_once("::")
                    && last.chars().count() >= 4
                    && (disp_lower == last || sym_leaf == last)
                    && prefix.rsplit("::").next().is_some_and(|p| {
                        p.len() >= 2 && (sym_colon.contains(p) || fp_lower.contains(p))
                    })
                {
                    return true;
                }
            } else if ident.contains('_') {
                if disp_lower == *ident
                    || sym_leaf == ident.as_str()
                    || (ident.chars().count() >= 5
                        && (disp_lower.starts_with(ident.as_str())
                            || sym_leaf.starts_with(ident.as_str())))
                {
                    return true;
                }
                let parts: Vec<&str> = ident
                    .split('_')
                    .filter(|p| p.chars().count() >= 2)
                    .collect();
                if parts.len() >= 2
                    && parts
                        .iter()
                        .all(|&p| symbol_segments.iter().any(|seg| seg.as_str() == p))
                {
                    return true;
                }
            } else if ident.chars().count() >= 3
                && (disp_lower == *ident
                    || sym_leaf == ident.as_str()
                    || disp_lower.contains(ident.as_str())
                    || symbol_segments.iter().any(|seg| seg == ident))
            {
                return true;
            }
        }

        // 2. Bare `CamelCase` identifiers (populated only when `ws_word_count < 32`).
        for ident in &self.camel_code_idents {
            if disp_lower == *ident || sym_leaf == ident.as_str() {
                return true;
            }
            if ident.chars().count() >= 5
                && disp_lower.contains(ident.as_str())
                && self.prose_coherence_tokens.iter().any(|tok| {
                    tok != ident
                        && tok.chars().count() >= 4
                        && !ubiquitous_path_tokens.contains(tok)
                        && (symbol_segments.iter().any(|seg| seg == tok)
                            || path_segments.iter().any(|seg| seg == tok))
                })
            {
                return true;
            }
        }

        // 3. Indexed file/directory paths and dotted member expressions (`exec.rs`, `req.query`).
        for core in &self.path_cores {
            if path_core_matches_file_path(core, &fp_lower) {
                return true;
            }
            if !core.contains('/')
                && core.contains('.')
                && parts_meet_coherence(
                    core.split('.'),
                    &symbol_segments,
                    &path_segments,
                    ubiquitous_path_tokens,
                )
            {
                return true;
            }
        }

        // 4. Hyphenated compounds (`ast-grep`, `ADR-0015`): compound or >= 2 non-ubiquitous parts.
        for (core, parts) in &self.hyphen_compounds {
            let underscored = core.replace('-', "_");
            let joined = core.replace('-', "");
            let direct = [core.as_str(), underscored.as_str(), joined.as_str()]
                .into_iter()
                .any(|v| disp_lower == v || sym_leaf == v);
            if direct
                || (underscored.chars().count() >= 5
                    && (disp_lower.contains(&underscored) || sym_leaf.contains(&underscored)))
                || parts_meet_coherence(
                    parts.iter().map(String::as_str),
                    &symbol_segments,
                    &path_segments,
                    ubiquitous_path_tokens,
                )
            {
                return true;
            }
        }

        false
    }

    /// Evaluate whether a candidate SCIP symbol passes language-agnostic test-exclusion,
    /// mixed-prompt code-token/path coherence (`DF-314-03a`), and multi-word prose coherence.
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
            // `DF-Q4`: require exact match against display_name, file path/name, or stripped symbol.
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
                        || fp_fname == c
                        || ends_with_path_segment(&fp_lower, c)
                        || sym_clean == c)
            });
            if !direct_code_match {
                return false;
            }
        }
        if self.is_multiword_non_code_prose || self.is_mixed_long_prompt {
            return display_name.eq_ignore_ascii_case(&self.raw_trimmed)
                || (self.is_mixed_long_prompt
                    && self.matches_code_shaped_candidate(
                        file_path,
                        symbol,
                        display_name,
                        ubiquitous_path_tokens,
                    ))
                || self.passes_prose_coherence(
                    file_path,
                    symbol,
                    display_name,
                    ubiquitous_path_tokens,
                );
        }
        if !self.slash_path_token_groups.is_empty()
            && self.explicit_code_idents.is_empty()
            && self.camel_code_idents.is_empty()
        {
            let fp_lower = file_path.trim().replace('\\', "/").to_ascii_lowercase();
            return self
                .path_cores
                .iter()
                .any(|core| path_core_matches_file_path(core, &fp_lower));
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn candidate_passes(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
    ) -> bool {
        let empty = HashSet::new();
        self.candidate_passes_with_ubiquitous(file_path, symbol, display_name, &empty)
    }
}

/// Analyze `raw_query` + normalized `active_paths` into a [`CodeSearchQuerySpec`].
pub(crate) fn analyze_code_search_query(
    raw_query: &str,
    norm_active_paths: &[String],
) -> CodeSearchQuerySpec {
    let ws_words: Vec<&str> = raw_query.split_whitespace().collect();
    let ws_word_count = ws_words.len();
    let is_long_prose_essay = ws_word_count >= LONG_PROSE_ESSAY_MIN_WORDS;

    let mut has_code_shaped_word = false;
    let mut code_shaped_cores = Vec::new();
    let mut explicit_code_idents = Vec::new();
    let mut camel_code_idents = Vec::new();
    let mut path_cores = Vec::new();
    let mut slash_path_token_groups = Vec::new();
    let mut non_slash_path_tokens = HashSet::new();
    let mut hyphen_compounds = Vec::new();
    let mut ranked: Vec<(u8, usize, usize, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut tok_idx = 0usize;

    for raw_word in ws_words {
        let word_is_code = is_code_shaped_raw_word(raw_word);
        let core = trim_code_word_core(raw_word);
        let core_lower = core.to_ascii_lowercase();
        let is_code_core = word_is_code && !core.is_empty();
        let is_double_colon = is_code_core && core.contains("::");
        let is_slash_path = is_code_core && !is_double_colon && core.contains('/');
        let is_path_like =
            is_slash_path || (is_code_core && !is_double_colon && is_dotted_code_core(core));
        let is_hyphen_only = is_code_core
            && !is_double_colon
            && !is_path_like
            && !core.contains('_')
            && is_hyphen_code_core(core);

        if is_code_core {
            has_code_shaped_word = true;
            code_shaped_cores.push(core_lower.clone());
            if is_double_colon {
                push_unique_str(&mut explicit_code_idents, core_lower.clone());
            } else if is_path_like {
                push_unique_str(&mut path_cores, core_lower.clone());
            } else if is_hyphen_only {
                let parts: Vec<String> = core_lower
                    .split('-')
                    .filter(|p| p.chars().count() >= 2)
                    .map(ToOwned::to_owned)
                    .collect();
                if parts.len() >= 2 {
                    hyphen_compounds.push((core_lower.clone(), parts));
                }
            }
        }

        let mut slash_word_tokens = Vec::new();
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
            if is_slash_path {
                slash_word_tokens.push(lower.clone());
            } else {
                non_slash_path_tokens.insert(lower.clone());
            }
            let has_underscore = raw.contains('_');
            let has_alpha_digit = raw.chars().any(|c| c.is_ascii_digit())
                && raw.chars().any(|c| c.is_ascii_alphabetic());
            let is_camel =
                raw.chars().any(char::is_lowercase) && raw.chars().skip(1).any(char::is_uppercase);
            if !is_path_like {
                if has_underscore || has_alpha_digit {
                    push_unique_str(&mut explicit_code_idents, lower.clone());
                } else if is_camel && !is_double_colon && !is_hyphen_only && !is_long_prose_essay {
                    push_unique_str(&mut camel_code_idents, lower.clone());
                }
            }
            if !seen.insert(lower.clone()) {
                continue;
            }
            let is_direct_code = !is_path_like
                && (has_underscore
                    || has_alpha_digit
                    || (is_camel && (!is_long_prose_essay || is_double_colon)));
            let is_demoted_essay_camel = is_long_prose_essay
                && is_camel
                && !is_double_colon
                && !is_path_like
                && !is_hyphen_only;
            let char_len = lower.chars().count();
            let (tier, rev_len) = if is_direct_code {
                (0u8, 0usize)
            } else if word_is_code && !is_demoted_essay_camel && char_len >= 3 {
                (1u8, 0usize)
            } else {
                match char_len {
                    6.. => (2u8, 12usize.saturating_sub(char_len.min(12))),
                    5 => (3u8, 0usize),
                    4 => (4u8, 0usize),
                    _ => (5u8, 0usize),
                }
            };
            ranked.push((tier, rev_len, idx, lower));
        }

        if is_slash_path && !slash_word_tokens.is_empty() {
            slash_path_token_groups.push((normalize_path_core(core), slash_word_tokens));
        }
    }

    let is_prose_only = ws_word_count >= 4 && !has_code_shaped_word;
    ranked.sort_by_key(|(tier, rev_len, idx, _)| (*tier, *rev_len, *idx));
    let long_prose_content_count = ranked.iter().filter(|(tier, _, _, _)| *tier <= 2).count();
    let has_specific_code_token = ranked.iter().any(|(tier, _, _, _)| *tier <= 1);
    let max_tier = if is_prose_only && long_prose_content_count >= 5 {
        3u8
    } else if has_code_shaped_word && has_specific_code_token {
        if ws_word_count >= 4 { 3u8 } else { 2u8 }
    } else {
        5u8
    };
    let primary_code_tokens: Vec<String> = ranked
        .iter()
        .filter(|(tier, _, _, _)| *tier == 0)
        .take(MAX_SCIP_QUERY_TOKENS)
        .map(|(_, _, _, tok)| tok.clone())
        .collect();
    let tokens: Vec<String> = ranked
        .into_iter()
        .filter(|(tier, _, _, _)| *tier <= max_tier)
        .take(MAX_SCIP_QUERY_TOKENS)
        .map(|(_, _, _, tok)| tok)
        .collect();
    let allow_prefix = ws_word_count < 4 || !primary_code_tokens.is_empty();
    let prose_coherence_tokens: Vec<String> = tokens
        .iter()
        .filter(|t| non_slash_path_tokens.contains(t.as_str()))
        .cloned()
        .collect();
    let allow_test_symbols = norm_active_paths.iter().any(|p| is_test_scip_symbol(p, ""))
        || query_mentions_test_intent(raw_query);

    CodeSearchQuerySpec {
        tokens,
        primary_code_tokens,
        allow_prefix,
        is_multiword_non_code_prose: ws_word_count >= 2
            && !has_code_shaped_word
            && norm_active_paths.is_empty(),
        is_mixed_long_prompt: ws_word_count >= 4 && has_code_shaped_word,
        allow_test_symbols,
        ws_word_count,
        raw_trimmed: raw_query.trim().to_string(),
        code_shaped_cores,
        prose_coherence_tokens,
        explicit_code_idents,
        camel_code_idents,
        path_cores,
        slash_path_token_groups,
        non_slash_path_tokens,
        hyphen_compounds,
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

    #[test]
    fn df314_03a_mixed_prose_hyphen_path_and_essay_preserve_coherence_and_real_code_recall() {
        let ubiq: HashSet<String> = ["crates", "cortex", "src", "rs", "cli"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();

        // Live Prompt 1: `'cortex-os'` in conversational prose must NOT leak unrelated symbols.
        let p1 = analyze_code_search_query(
            "i'm the owner and contributor of this project 'cortex-os' already, do i need to use contributor flag in some point?",
            &[],
        );
        assert!(p1.is_mixed_long_prompt);
        assert!(!p1.token_allows_prefix("already"));
        assert!(!p1.token_allows_prefix("project"));
        assert!(!p1.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/serve/session_dedup.rs",
            "rust-analyzer cargo cortex-cli 3.14.1 serve/session_dedup/SkipReason#AlreadyEmittedForSession.",
            "AlreadyEmittedForSession",
            &ubiq,
        ));
        assert!(!p1.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/scip_runner/dirs.rs",
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/ProjectMarkerKind#",
            "ProjectMarkerKind",
            &ubiq,
        ));
        assert!(!p1.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/scip_runner/dirs.rs",
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/detect_project_marker().",
            "detect_project_marker",
            &ubiq,
        ));

        // Live Prompt 3: `target/track-dogfoods` must NOT prefix-expand `"track"` or `"detailed"`.
        let p3 = analyze_code_search_query(
            "create a folder and detailed document inside of target/track-dogfoods",
            &[],
        );
        assert!(p3.is_mixed_long_prompt);
        assert!(!p3.token_allows_prefix("track"));
        assert!(!p3.token_allows_prefix("detailed"));
        assert!(!p3.token_allows_prefix("target"));
        assert!(!p3.candidate_passes_with_ubiquitous(
            "crates/cortex-core/src/scip_cache.rs",
            "rust-analyzer cargo cortex-core 3.14.1 scip_cache/TRACKED_LOCKFILES.",
            "TRACKED_LOCKFILES",
            &ubiq,
        ));
        assert!(!p3.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/neural_embed/mod.rs",
            "rust-analyzer cargo cortex-cli 3.14.1 neural_embed/resolve_workspace_embedder_detailed().",
            "resolve_workspace_embedder_detailed",
            &ubiq,
        ));

        // Live Prompt 4: `@target/track-dogfoods/DOGFOOD_TRACKER.md` must NOT leak `target`/`track` symbols.
        let p4 = analyze_code_search_query(
            "@target/track-dogfoods/DOGFOOD_TRACKER.md if you find any dogfood add here pls",
            &[],
        );
        assert!(p4.is_mixed_long_prompt);
        assert!(p4.primary_code_tokens.is_empty());
        assert!(!p4.token_allows_prefix("target"));
        assert!(!p4.token_allows_prefix("track"));
        assert!(!p4.candidate_passes_with_ubiquitous(
            "crates/cortex-core/src/tensor.rs",
            "rust-analyzer cargo cortex-core 3.14.1 tensor/TargetQuantBackend#",
            "TargetQuantBackend",
            &ubiq,
        ));
        assert!(!p4.candidate_passes_with_ubiquitous(
            "crates/cortex-core/src/scip_cache.rs",
            "rust-analyzer cargo cortex-core 3.14.1 scip_cache/TRACKED_LOCKFILES.",
            "TRACKED_LOCKFILES",
            &ubiq,
        ));

        // Live Prompt 5: long external review essay mentioning `"AGENTS.md"`, `"cortex-cli"`,
        // `"#![forbid(unsafe_code)]"`, and `"OpenCode"` must NOT leak `opencode.rs` symbols.
        let p5 = analyze_code_search_query(
            "A colleague shared this architectural review about local developer tooling and I want your candid perspective. \
             They argue that static instruction files like AGENTS.md drift over time, that packaging rules inside cortex-cli \
             adds friction for solo builders, that enforcing #![forbid(unsafe_code)] matters less than ergonomics, and that \
             multi-harness support across editors like OpenCode complicates maintenance without proving clear value. \
             What do you think about this opinion?",
            &[],
        );
        assert!(p5.is_mixed_long_prompt);
        assert!(
            !p5.primary_code_tokens.iter().any(|t| t == "opencode"),
            "bare CamelCase brand mention in long prose essay must not hijack primary_code_tokens: {:?}",
            p5.primary_code_tokens
        );
        for (sym, disp) in [
            (
                "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/",
                "opencode",
            ),
            (
                "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/verify_opencode_layout().",
                "verify_opencode_layout",
            ),
            (
                "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/opencode_config_json().",
                "opencode_config_json",
            ),
            (
                "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/opencode_plugin_ts().",
                "opencode_plugin_ts",
            ),
            (
                "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/effective_opencode_workspace().",
                "effective_opencode_workspace",
            ),
            (
                "rust-analyzer cargo cortex-cli 3.14.1 harnesses/opencode/format_opencode_stop_output().",
                "format_opencode_stop_output",
            ),
        ] {
            assert!(
                !p5.candidate_passes_with_ubiquitous(
                    "crates/cortex-cli/src/harnesses/opencode.rs",
                    sym,
                    disp,
                    &ubiq,
                ),
                "long review essay must NOT leak `{disp}`"
            );
        }

        // Positive real code queries preserve 100% recall!
        let rcu_q = analyze_code_search_query("how does cortex-core handle RcuIndex", &[]);
        assert!(rcu_q.token_allows_prefix("rcuindex"));
        assert!(!rcu_q.token_allows_prefix("handle"));
        assert!(rcu_q.candidate_passes_with_ubiquitous(
            "crates/cortex-core/src/rcu.rs",
            "rust-analyzer cargo cortex-core 3.14.1 rcu/RcuIndex#",
            "RcuIndex",
            &ubiq,
        ));

        let drift_q =
            analyze_code_search_query("check crates/cortex-cli/src/upgrade/drift.rs", &[]);
        assert!(drift_q.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/upgrade/drift.rs",
            "rust-analyzer cargo cortex-cli 3.14.1 upgrade/drift/run_doc10_template_drift_check().",
            "run_doc10_template_drift_check",
            &ubiq,
        ));
        assert!(!drift_q.candidate_passes_with_ubiquitous(
            "services/grpc/limiter.go",
            "scip-go gomod services 1.0.0 grpc/CheckTenantQuota().",
            "CheckTenantQuota",
            &ubiq,
        ));

        let doc10_q = analyze_code_search_query("run_doc10_template_drift_check", &[]);
        assert!(doc10_q.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/upgrade/drift.rs",
            "rust-analyzer cargo cortex-cli 3.14.1 upgrade/drift/run_doc10_template_drift_check().",
            "run_doc10_template_drift_check",
            &ubiq,
        ));

        // Mixed prompt with hyphenated compound still passes real prose coherence AND compound matches.
        let mixed_prose =
            analyze_code_search_query("in cortex-os how does macos seatbelt work", &[]);
        assert!(mixed_prose.candidate_passes_with_ubiquitous(
            "crates/cortex-cli/src/scip_runner/exec.rs",
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/exec/execute_macos_seatbelt_scip().",
            "execute_macos_seatbelt_scip",
            &ubiq,
        ));

        let ast_grep_q = analyze_code_search_query("how does ast-grep scan sql rules", &[]);
        assert!(ast_grep_q.candidate_passes_with_ubiquitous(
            "crates/cortex-core/src/ast_synthesis.rs",
            "rust-analyzer cargo cortex-core 3.14.1 ast_synthesis/run_ast_grep_scan().",
            "run_ast_grep_scan",
            &ubiq,
        ));
    }

    #[test]
    fn df314_03b_synthetic_rust_slice_impl_filter_rejects_duplicates_and_keeps_real_items() {
        use crate::scip_prune::is_synthetic_rust_slice_impl_symbol;
        assert!(is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/impl#[ProjectMarkerKind]",
            "[ProjectMarkerKind]",
            "TypeAlias",
        ));
        assert!(is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo cortex-cli 3.14.1 serve/impl#[CortexCoreBackend]",
            "[CortexCoreBackend]",
            "TypeAlias",
        ));
        assert!(is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/impl#[ProjectMarkerKind]",
            "",
            "",
        ));
        assert!(is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo app 0.1.0 mod/synthetic#",
            "[ProjectMarkerKind]",
            "TypeAlias",
        ));

        // Real types, methods inside generic `impl` blocks, and real `TypeAlias`es stay intact.
        assert!(!is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/ProjectMarkerKind#",
            "ProjectMarkerKind",
            "Enum",
        ));
        assert!(!is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/vec/impl#[`Vec<T, A>`]len().",
            "len",
            "Method",
        ));
        assert!(!is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/vec/impl#[`Vec<T, A>`]Item#",
            "Item",
            "TypeAlias",
        ));
        assert!(!is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo app 0.1.0 mod/ByteSlice#",
            "ByteSlice",
            "TypeAlias",
        ));
    }

    #[test]
    fn smell_fix_8_zero_alloc_path_boundary_matching_and_overlapping_segments() {
        // Exact, prefix, suffix, middle segment, overlapping middle segment, and extensionless suffix.
        assert!(path_core_matches_file_path(
            "src/auth/jwt.rs",
            "src/auth/jwt.rs"
        ));
        assert!(path_core_matches_file_path(
            "./src\\auth/jwt.rs/",
            "crates/app/src/auth/jwt.rs"
        ));
        assert!(path_core_matches_file_path(
            "crates/app",
            "crates/app/src/lib.rs"
        ));
        assert!(path_core_matches_file_path(
            "src/auth",
            "crates/app/src/auth/jwt.rs"
        ));
        assert!(path_core_matches_file_path("a/a", "ba/a/a/y.rs"));
        assert!(path_core_matches_file_path(
            "src/auth/jwt",
            "crates/app/src/auth/jwt.rs"
        ));

        // Non-boundary substring collisions MUST stay false.
        assert!(!path_core_matches_file_path(
            "auth/jwt.rs",
            "crates/oauth/jwt.rs"
        ));
        assert!(!path_core_matches_file_path(
            "src/auth",
            "crates/src/auth_v2/jwt.rs"
        ));
        assert!(!path_core_matches_file_path(
            "src/auth.rs",
            "src/auth.rs.bak"
        ));
        assert!(!path_core_matches_file_path("", "src/lib.rs"));

        // `unindexed_slash_only_tokens` drops unindexed slash path tokens while preserving indexed ones.
        let indexed = vec!["crates/cortex-core/src/scip_query.rs".to_string()];
        let spec = analyze_code_search_query(
            "check target/track-dogfoods/DOGFOOD.md and crates/cortex-core/src/scip_query.rs",
            &[],
        );
        let dropped = spec.unindexed_slash_only_tokens(&indexed);
        assert!(dropped.contains("target") && dropped.contains("dogfoods"));
        assert!(!dropped.contains("scip_query"));
    }
}
