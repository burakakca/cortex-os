//! Language-agnostic SCIP candidate segment extraction, multi-token coherence scoring, and
//! corpus-DF ubiquitous workspace/brand token guarding (`ADR-0008`).

#![forbid(unsafe_code)]

use super::classify::{
    ends_with_path_segment, extract_atomic_identifier_segments, normalized_path_core_matches,
    path_core_matches_file_path, push_alnum_and_camel_segments, strip_impl_type_prefix,
};
use super::{CodeSearchQuerySpec, LONG_PROSE_ESSAY_MIN_WORDS, is_test_scip_symbol};
use crate::scip_prune::strip_scip_symbol_prefix;
use std::collections::HashSet;

/// Extract alphanumeric / CamelCase segments strictly from the symbol's own leaf identity
/// (`display_name` and `sym_leaf`, excluding module/directory path segments).
pub(super) fn symbol_leaf_segments(display_name: &str, sym_leaf: &str) -> Vec<String> {
    let mut segs = Vec::new();
    push_alnum_and_camel_segments(strip_impl_type_prefix(display_name), &mut segs);
    push_alnum_and_camel_segments(strip_impl_type_prefix(sym_leaf), &mut segs);
    segs
}

/// Extract deduplicated atomic identifier segments from `display_name` (excluding ubiquitous
/// path tokens and omitting concatenated CamelCase whole words when split into sub-parts).
fn own_identifier_segments(
    display_name: &str,
    ubiquitous_path_tokens: &HashSet<String>,
) -> Vec<String> {
    extract_atomic_identifier_segments(display_name, 2)
        .into_iter()
        .filter(|seg| !ubiquitous_path_tokens.contains(seg))
        .collect()
}

#[inline]
fn seg_matches_query_token_raw(seg: &str, tok: &str, use_prefix: bool) -> bool {
    if seg == tok {
        return true;
    }
    if use_prefix && seg.starts_with(tok) {
        return true;
    }
    // Bounded inflection matching on non-ubiquitous identifier stems (query `rendering` -> symbol
    // `render`, query `handlers` -> symbol `handle`) without admitting query `track` -> symbol
    // `tracked`.
    let seg_len = seg.chars().count();
    let tok_len = tok.chars().count();
    seg_len >= 5 && tok_len > seg_len && tok_len <= seg_len + 4 && tok.starts_with(seg)
}

#[inline]
fn seg_matches_query_token(seg: &str, tok: &str, use_prefix: bool) -> bool {
    if seg_matches_query_token_raw(seg, tok, use_prefix) {
        return true;
    }
    if seg.is_ascii() && tok.is_ascii() {
        return false;
    }
    let mut seg_fold = String::with_capacity(seg.len());
    let mut tok_fold = String::with_capacity(tok.len());
    crate::util::fold_diacritics_for_fts_into(seg, &mut seg_fold);
    crate::util::fold_diacritics_for_fts_into(tok, &mut tok_fold);
    !seg_fold.is_empty()
        && !tok_fold.is_empty()
        && seg_matches_query_token_raw(&seg_fold, &tok_fold, use_prefix)
}

pub(super) fn candidate_segments(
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
    let (mut sym_matched, mut total_matched) = (0usize, 0usize);
    for part in parts {
        if part.chars().count() < 2 || ubiquitous_path_tokens.contains(part) {
            continue;
        }
        if symbol_segments.iter().any(|seg| seg == part) {
            sym_matched += 1;
            total_matched += 1;
        } else if path_segments.iter().any(|seg| seg == part) {
            total_matched += 1;
        }
    }
    total_matched >= 2 && sym_matched >= 1
}

fn dotted_parts_meet_coherence(
    core: &str,
    display_name: &str,
    sym_leaf: &str,
    query_has_camel_member: bool,
    symbol_segments: &[String],
    path_segments: &[String],
    ubiquitous_path_tokens: &HashSet<String>,
) -> bool {
    let raw_parts: Vec<&str> = core
        .trim_start_matches('.')
        .split('.')
        .filter(|part| !part.is_empty())
        .collect();
    let Some(&leading_stem) = raw_parts.first() else {
        return false;
    };
    if raw_parts.len() >= 2 {
        let last = raw_parts[raw_parts.len() - 1];
        let prev = raw_parts[raw_parts.len() - 2];
        let disp_leaf = strip_impl_type_prefix(display_name);
        let sym_leaf_clean = strip_impl_type_prefix(sym_leaf);
        // Exact compound method/member call on an arbitrary local receiver (`c.verify_policy_lock_nofollow`,
        // `app.handle_admin_overview`, `svc.settleInvoice`): admit directly when the query's own
        // trailing member is a compound `snake_case` (`>= 6` chars) or lowercase-starting
        // `camelCase` method name (never fires for lowercase filenames like `cortex.sqlite` or
        // short generic names like `foo.open` / `foo.Config` / `foo.BarBaz`).
        let is_compound_member =
            (last.contains('_') && last.chars().count() >= 6) || query_has_camel_member;
        if is_compound_member
            && (crate::util::lower_token(disp_leaf) == last || sym_leaf_clean == last)
        {
            return true;
        }
        // Chained member call recovery (`req.body.parse` -> `Body#parse()`, `self.pool.acquire` ->
        // `SqlitePool#acquire()`): allow when the final segment exact-matches `display_name`/`sym_leaf`
        // AND the penultimate segment matches a symbol or non-ubiquitous path segment.
        if last.chars().count() >= 3
            && prev.chars().count() >= 2
            && (crate::util::lower_token(display_name) == last || sym_leaf == last)
            && (symbol_segments.iter().any(|seg| seg == prev)
                || path_segments.iter().any(|seg| seg == prev))
        {
            return true;
        }
    }
    // Fail closed on 1-char leading stems (`a.lock.json`): never promote `"lock"` to leading stem.
    if leading_stem.chars().count() < 2 {
        return false;
    }
    // Require leading stem (`policy` in `policy.lock.json`, `cortex` in `cortex.lock.json`) to
    // match the candidate (for ubiquitous stems, require an explicit symbol-segment match so
    // `cortex.lock.json` cannot leak `EMBEDDED_TOOLCHAINS_LOCK_JSON` via `lock`+`json` alone).
    let stem_matches = if ubiquitous_path_tokens.contains(leading_stem) {
        symbol_segments.iter().any(|seg| seg == leading_stem)
    } else {
        symbol_segments.iter().any(|seg| seg == leading_stem)
            || path_segments.iter().any(|seg| seg == leading_stem)
    };
    if !stem_matches {
        return false;
    }
    parts_meet_coherence(
        raw_parts.into_iter(),
        symbol_segments,
        path_segments,
        ubiquitous_path_tokens,
    )
}

/// Count distinct query tokens matching alphanumeric / CamelCase segments of
/// `(display_name, file_path, stripped_symbol)`, returning `(matched_total, matched_symbol,
/// matched_specific_symbol)`.
///
/// `matched_specific_symbol` counts symbol-segment matches where neither the candidate segment nor
/// the query token belongs to `ubiquitous_symbol_tokens`, preventing generic cross-cutting verbs
/// or inflection variants (`handlers` -> `handle`) from passing prose coherence without a specific
/// domain anchor.
pub(crate) fn count_distinct_matched_query_tokens_with_symbol_df(
    file_path: &str,
    symbol: &str,
    display_name: &str,
    tokens: &[String],
    allow_prefix: bool,
    ubiquitous_path_tokens: &HashSet<String>,
    ubiquitous_symbol_tokens: &HashSet<String>,
) -> (usize, usize, usize) {
    let (symbol_segments, path_segments) = candidate_segments(
        file_path,
        strip_scip_symbol_prefix(symbol),
        display_name,
        ubiquitous_path_tokens,
    );
    let long_tok_count = tokens.iter().filter(|tok| tok.chars().count() >= 4).count();
    let min_tok_len = if long_tok_count >= 2 { 4usize } else { 3usize };
    let (mut matched_total, mut matched_symbol, mut matched_specific_symbol) = (0usize, 0usize, 0usize);
    for tok in tokens {
        let char_len = tok.chars().count();
        if char_len < min_tok_len || ubiquitous_path_tokens.contains(tok) {
            continue;
        }
        let use_prefix = allow_prefix && char_len >= 4;
        let mut hit_sym = false;
        let mut hit_specific_sym = false;
        let tok_is_ubiq_sym = ubiquitous_symbol_tokens.contains(tok.as_str());
        for seg in &symbol_segments {
            if ubiquitous_path_tokens.contains(seg.as_str()) {
                continue;
            }
            if seg_matches_query_token(seg.as_str(), tok.as_str(), use_prefix) {
                hit_sym = true;
                if !tok_is_ubiq_sym && !ubiquitous_symbol_tokens.contains(seg.as_str()) {
                    hit_specific_sym = true;
                    break;
                }
            }
        }
        if hit_sym {
            matched_symbol += 1;
            matched_total += 1;
            if hit_specific_sym {
                matched_specific_symbol += 1;
            }
        } else if path_segments
            .iter()
            .any(|seg| seg_matches_query_token(seg.as_str(), tok.as_str(), use_prefix))
        {
            matched_total += 1;
        }
    }
    (matched_total, matched_symbol, matched_specific_symbol)
}

#[cfg(test)]
pub(crate) fn count_distinct_matched_query_tokens_with_ubiquitous(
    file_path: &str,
    symbol: &str,
    display_name: &str,
    tokens: &[String],
    allow_prefix: bool,
    ubiquitous_path_tokens: &HashSet<String>,
) -> (usize, usize) {
    let empty = HashSet::new();
    let (total, sym, _) = count_distinct_matched_query_tokens_with_symbol_df(
        file_path,
        symbol,
        display_name,
        tokens,
        allow_prefix,
        ubiquitous_path_tokens,
        &empty,
    );
    (total, sym)
}

impl CodeSearchQuerySpec {
    pub(crate) fn needs_candidate_overfetch(&self) -> bool {
        !self.allow_test_symbols
            || self.is_multiword_non_code_prose
            || self.is_mixed_long_prompt
            || !self.slash_path_token_groups.is_empty()
            || self.has_multidot_path
    }

    /// Returns `true` when `tok` may use FTS5 prefix wildcard / `LIKE` expansion (`DF-314-03a`).
    /// Never enables prefix expansion on `tier >= 2` pure-prose words or `tier = 1` hyphen/path
    /// segments in `ws_word_count >= 4` prompts (`"track"` must never expand to `"tracked_*"`).
    pub(crate) fn token_allows_prefix(&self, tok: &str) -> bool {
        if self.ws_word_count < 4 {
            self.allow_prefix
        } else {
            self.primary_code_tokens
                .iter()
                .any(|primary| primary == tok)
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
                    .any(|file_path| normalized_path_core_matches(norm_core, file_path))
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

    pub(crate) fn passes_prose_coherence_with_symbol_df(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
        ubiquitous_path_tokens: &HashSet<String>,
        ubiquitous_symbol_tokens: &HashSet<String>,
    ) -> bool {
        let prose_prefix = self.ws_word_count < 4 && self.allow_prefix;
        let (matched_total, matched_symbol, matched_specific_symbol) =
            count_distinct_matched_query_tokens_with_symbol_df(
                file_path,
                symbol,
                display_name,
                &self.prose_coherence_tokens,
                prose_prefix,
                ubiquitous_path_tokens,
                ubiquitous_symbol_tokens,
            );
        let enforce_specific = !ubiquitous_symbol_tokens.is_empty();
        if self.ws_word_count >= LONG_PROSE_ESSAY_MIN_WORDS {
            matched_total >= 3
                && matched_symbol >= 2
                && (!enforce_specific || matched_specific_symbol >= 2)
        } else if self.ws_word_count >= 8 {
            if matched_total >= 3
                && matched_symbol >= 1
                && (!enforce_specific || matched_specific_symbol >= 1)
            {
                return true;
            }
            if matched_total >= 2 && matched_symbol >= 1 {
                let own_segs = own_identifier_segments(display_name, ubiquitous_path_tokens);
                let long_tok_count = self
                    .non_slash_path_tokens
                    .iter()
                    .filter(|tok| tok.chars().count() >= 4)
                    .count();
                let min_tok_len = if long_tok_count >= 2 { 4usize } else { 3usize };
                let matchable_segs: Vec<&String> = own_segs
                    .iter()
                    .filter(|seg| seg.chars().count() >= min_tok_len)
                    .collect();
                if !matchable_segs.is_empty() {
                    let mut own_matched = 0usize;
                    let mut own_specific_matched = 0usize;
                    for seg in &matchable_segs {
                        let seg_is_ubiq_sym = ubiquitous_symbol_tokens.contains(seg.as_str());
                        let mut seg_hit = false;
                        let mut seg_specific_hit = false;
                        for tok in &self.non_slash_path_tokens {
                            if tok.chars().count() < min_tok_len
                                || ubiquitous_path_tokens.contains(tok)
                            {
                                continue;
                            }
                            if seg_matches_query_token(seg.as_str(), tok.as_str(), false) {
                                seg_hit = true;
                                if !seg_is_ubiq_sym && !ubiquitous_symbol_tokens.contains(tok) {
                                    seg_specific_hit = true;
                                    break;
                                }
                            }
                        }
                        if seg_hit {
                            own_matched += 1;
                            if seg_specific_hit {
                                own_specific_matched += 1;
                            }
                        }
                    }
                    return own_matched >= 2
                        && own_matched * 2 > matchable_segs.len()
                        && (!enforce_specific || own_specific_matched >= 1);
                }
            }
            false
        } else if self.ws_word_count >= 4 {
            matched_total >= 2
                && matched_symbol >= 1
                && (!enforce_specific || matched_specific_symbol >= 1)
        } else {
            if matched_total < 2 || matched_symbol < 1 {
                return false;
            }
            if !enforce_specific || matched_specific_symbol >= 1 {
                return true;
            }
            // Short (< 4 words) targeted prose (e.g. "parse path"): allow exact full-own-identifier
            // coverage so `parse_path` still matches while unrelated longer symbols abstain.
            let own_segs = own_identifier_segments(display_name, ubiquitous_path_tokens);
            let long_tok_count = self
                .prose_coherence_tokens
                .iter()
                .filter(|tok| tok.chars().count() >= 4)
                .count();
            let min_tok_len = if long_tok_count >= 2 { 4usize } else { 3usize };
            let matchable_segs: Vec<&String> = own_segs
                .iter()
                .filter(|seg| seg.chars().count() >= min_tok_len)
                .collect();
            if matchable_segs.len() < 2 {
                return false;
            }
            matchable_segs.iter().all(|seg| {
                self.prose_coherence_tokens.iter().any(|tok| {
                    tok.chars().count() >= min_tok_len
                        && !ubiquitous_path_tokens.contains(tok)
                        && seg_matches_query_token(seg.as_str(), tok.as_str(), prose_prefix)
                })
            })
        }
    }

    fn matches_code_shaped_candidate(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
        ubiquitous_path_tokens: &HashSet<String>,
    ) -> bool {
        let disp_lower = crate::util::lower_token(display_name);
        let fp_lower = crate::util::lower_token(&file_path.trim().replace('\\', "/"));
        let sym_stripped = strip_scip_symbol_prefix(symbol);
        let sym_clean = crate::util::lower_token(sym_stripped.trim_end_matches(['.', '#', '(', ')']));
        let sym_leaf = sym_clean
            .rsplit(['/', '#', ':'])
            .find(|seg| !seg.is_empty())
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
                        .is_some_and(|prefix| prefix.ends_with("::"))
                {
                    return true;
                }
                if let Some((prefix, last)) = ident.rsplit_once("::")
                    && last.chars().count() >= 4
                    && (disp_lower == last || sym_leaf == last)
                    && prefix.rsplit("::").next().is_some_and(|parent| {
                        parent.len() >= 2
                            && (sym_colon.contains(parent) || fp_lower.contains(parent))
                    })
                {
                    return true;
                }
            } else if ident.contains('_') {
                let disp_leaf_lower = strip_impl_type_prefix(&disp_lower);
                let sym_leaf_clean = strip_impl_type_prefix(sym_leaf);
                if disp_lower == *ident
                    || disp_leaf_lower == ident.as_str()
                    || sym_leaf == ident.as_str()
                    || sym_leaf_clean == ident.as_str()
                    || sym_clean
                        .split(['/', '#', ':'])
                        .any(|seg| seg == ident.as_str())
                    || (ident.chars().count() >= 5
                        && (disp_leaf_lower.starts_with(ident.as_str())
                            || sym_leaf_clean.starts_with(ident.as_str())))
                {
                    return true;
                }
                let parts: Vec<&str> = ident
                    .split('_')
                    .filter(|part| part.chars().count() >= 2)
                    .collect();
                if parts.len() >= 2 {
                    let leaf_segs = symbol_leaf_segments(display_name, sym_leaf);
                    if parts
                        .iter()
                        .all(|&part| leaf_segs.iter().any(|seg| seg.as_str() == part))
                    {
                        return true;
                    }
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
                && !ubiquitous_path_tokens.contains(ident)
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
                && !core.contains('\\')
                && core.contains('.')
                && dotted_parts_meet_coherence(
                    core,
                    display_name,
                    sym_leaf,
                    self.camel_dotted_members.contains(core),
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
                .any(|variant| disp_lower == variant || sym_leaf == variant);
            if direct
                || (underscored.chars().count() >= 5
                    && parts
                        .iter()
                        .any(|part| !ubiquitous_path_tokens.contains(part))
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

    /// Test-symbol exclusion check: permits test symbols only when the query explicitly signals
    /// test intent or directly names a test symbol/file via a code-shaped token.
    pub(crate) fn passes_test_symbol_guard(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
    ) -> bool {
        if !is_test_scip_symbol(file_path, symbol) || self.allow_test_symbols {
            return true;
        }
        if self.code_shaped_cores.is_empty() {
            return false;
        }
        let disp_lower = crate::util::lower_token(display_name);
        let fp_lower = crate::util::lower_token(&file_path.trim().replace('\\', "/"));
        let fp_fname = fp_lower.rsplit('/').next().unwrap_or(fp_lower.as_str());
        let sym_clean = crate::util::lower_token(
            strip_scip_symbol_prefix(symbol).trim_end_matches(['.', '#', '(', ')']),
        );
        self.code_shaped_cores.iter().any(|core| {
            let clean_core = core.trim_end_matches(['.', '#', '(', ')']);
            clean_core.chars().count() >= 4
                && clean_core.chars().any(|ch| ch.is_ascii_alphabetic())
                && (disp_lower == clean_core
                    || fp_fname == clean_core
                    || ends_with_path_segment(&fp_lower, clean_core)
                    || sym_clean == clean_core)
        })
    }

    /// Strict display-name-only prose coherence check used when an unindexed structural code
    /// identifier missed exact lookup: scores strictly against `own_identifier_segments`
    /// (excluding module/file path segments) over non-primary query prose tokens without prefix
    /// expansion, requiring `>= 2` distinct non-ubiquitous atomic identifier segment matches.
    pub(crate) fn passes_strict_unindexed_prose_coherence(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
        ubiquitous_path_tokens: &HashSet<String>,
        ubiquitous_symbol_tokens: &HashSet<String>,
    ) -> bool {
        if is_test_scip_symbol(file_path, symbol) && !self.allow_test_symbols {
            return false;
        }
        let own_segs = own_identifier_segments(display_name, ubiquitous_path_tokens);
        if own_segs.len() < 2 {
            return false;
        }
        let prose_tokens: Vec<&str> = self
            .prose_coherence_tokens
            .iter()
            .filter(|tok| {
                !self.primary_code_tokens.iter().any(|p| p == *tok)
                    && !ubiquitous_path_tokens.contains(tok.as_str())
            })
            .map(String::as_str)
            .collect();
        if prose_tokens.len() < 2 {
            return false;
        }
        let long_tok_count = prose_tokens
            .iter()
            .filter(|tok| tok.chars().count() >= 4)
            .count();
        let min_tok_len = if long_tok_count >= 2 { 4usize } else { 3usize };
        let (mut matched_own, mut matched_specific_own) = (0usize, 0usize);
        let mut matched_specific_tok_indices: HashSet<usize> = HashSet::new();
        for seg in &own_segs {
            let seg_is_ubiq_sym = ubiquitous_symbol_tokens.contains(seg.as_str());
            let mut hit = false;
            let mut hit_specific = false;
            for (tok_idx, &tok) in prose_tokens.iter().enumerate() {
                if tok.chars().count() < min_tok_len {
                    continue;
                }
                if seg_matches_query_token(seg.as_str(), tok, false) {
                    hit = true;
                    if !seg_is_ubiq_sym && !ubiquitous_symbol_tokens.contains(tok) {
                        hit_specific = true;
                        matched_specific_tok_indices.insert(tok_idx);
                    }
                }
            }
            if hit {
                matched_own += 1;
                if hit_specific {
                    matched_specific_own += 1;
                }
            }
        }
        matched_own >= 2
            && matched_specific_own >= 2
            && matched_specific_tok_indices.len() >= 2
    }

    /// Evaluate whether a candidate SCIP symbol passes language-agnostic test-exclusion,
    /// mixed-prompt code-token/path coherence, and multi-word prose coherence using both
    /// workspace path-segment DF and symbol-token DF.
    pub(crate) fn candidate_passes_with_stats(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
        ubiquitous_path_tokens: &HashSet<String>,
        ubiquitous_symbol_tokens: &HashSet<String>,
    ) -> bool {
        if !self.passes_test_symbol_guard(file_path, symbol, display_name) {
            return false;
        }
        if self.is_multiword_non_code_prose || self.is_mixed_long_prompt {
            let exact_disp_match = crate::util::lower_token(display_name)
                == crate::util::lower_token(&self.raw_trimmed);
            return exact_disp_match
                || (self.is_mixed_long_prompt
                    && self.matches_code_shaped_candidate(
                        file_path,
                        symbol,
                        display_name,
                        ubiquitous_path_tokens,
                    ))
                || self.passes_prose_coherence_with_symbol_df(
                    file_path,
                    symbol,
                    display_name,
                    ubiquitous_path_tokens,
                    ubiquitous_symbol_tokens,
                );
        }
        if !self.slash_path_token_groups.is_empty()
            && self.explicit_code_idents.is_empty()
            && self.camel_code_idents.is_empty()
        {
            let fp_lower = crate::util::lower_token(&file_path.trim().replace('\\', "/"));
            return self
                .path_cores
                .iter()
                .any(|core| path_core_matches_file_path(core, &fp_lower));
        }
        if self.has_multidot_path {
            let exact_disp_match = crate::util::lower_token(display_name)
                == crate::util::lower_token(&self.raw_trimmed);
            return exact_disp_match
                || self.matches_code_shaped_candidate(
                    file_path,
                    symbol,
                    display_name,
                    ubiquitous_path_tokens,
                )
                || self.passes_prose_coherence_with_symbol_df(
                    file_path,
                    symbol,
                    display_name,
                    ubiquitous_path_tokens,
                    ubiquitous_symbol_tokens,
                );
        }
        true
    }

    #[cfg(test)]
    pub(crate) fn candidate_passes_with_ubiquitous(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
        ubiquitous_path_tokens: &HashSet<String>,
    ) -> bool {
        let empty = HashSet::new();
        self.candidate_passes_with_stats(
            file_path,
            symbol,
            display_name,
            ubiquitous_path_tokens,
            &empty,
        )
    }

    #[cfg(test)]
    pub(crate) fn candidate_passes(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
    ) -> bool {
        let empty = HashSet::new();
        self.candidate_passes_with_stats(file_path, symbol, display_name, &empty, &empty)
    }
}
