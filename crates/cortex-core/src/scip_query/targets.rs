//! Explicit SCIP target detection, unambiguous corpus-derived file-path matching, secondary
//! prose topic extraction, and matched explicit target counting (`DF-317-04`, `ADR-0008`: zero
//! static stop-word lexicons).

#![forbid(unsafe_code)]

use super::analyze::analyze_code_search_query;
use super::classify::{
    normalize_path_core, normalized_path_core_matches, path_core_matches_file_path,
    push_alnum_and_camel_segments, strip_impl_type_prefix, trim_code_word_core,
};
use super::coherence::{
    candidate_segments, count_distinct_matched_query_tokens_with_symbol_df, symbol_leaf_segments,
};
use super::{
    CodeSearchQuerySpec, LONG_PROSE_ESSAY_MIN_WORDS, MAX_SCIP_QUERY_TOKENS, is_test_scip_symbol,
};
use crate::scip_prune::strip_scip_symbol_prefix;
use std::collections::HashSet;

const MAX_FILES_PER_PATH_TARGET: usize = 3;
const MAX_FILES_PER_BARE_BASENAME_TARGET: usize = 1;

struct NormalizedTargetSymbol<'a> {
    file_path: &'a str,
    symbol: &'a str,
    display_name: &'a str,
    fp_lower: String,
    disp_lower: String,
    sym_clean: String,
    sym_leaf: String,
}

impl<'a> NormalizedTargetSymbol<'a> {
    fn from_tuple((file_path, symbol, display_name): (&'a str, &'a str, &'a str)) -> Self {
        let (sym_clean, sym_leaf) = normalize_symbol_leaf(symbol);
        Self {
            file_path,
            symbol,
            display_name,
            fp_lower: crate::util::lower_token(&file_path.trim().replace('\\', "/")),
            disp_lower: crate::util::lower_token(display_name.trim()),
            sym_clean,
            sym_leaf,
        }
    }

    fn matches_explicit_ident(&self, ident: &str) -> bool {
        if ident.contains("::") {
            let sym_colon = self.sym_clean.replace(['/', '#'], "::");
            if sym_colon == ident
                || sym_colon
                    .strip_suffix(ident)
                    .is_some_and(|prefix| prefix.ends_with("::"))
            {
                return true;
            }
            return ident.rsplit_once("::").is_some_and(|(prefix, last)| {
                last.chars().count() >= 4
                    && (self.disp_lower == last || self.sym_leaf == last)
                    && prefix.rsplit("::").next().is_some_and(|parent| {
                        parent.len() >= 2
                            && (sym_colon.contains(parent) || self.fp_lower.contains(parent))
                    })
            });
        }

        if ident.contains('_') {
            let disp_leaf_lower = strip_impl_type_prefix(&self.disp_lower);
            let sym_leaf_clean = strip_impl_type_prefix(&self.sym_leaf);
            if self.disp_lower == ident
                || disp_leaf_lower == ident
                || self.sym_leaf == ident
                || sym_leaf_clean == ident
                || self.sym_clean.split(['/', '#', ':']).any(|seg| seg == ident)
                || (ident.chars().count() >= 5
                    && (disp_leaf_lower.starts_with(ident) || sym_leaf_clean.starts_with(ident)))
            {
                return true;
            }
            let parts: Vec<&str> = ident
                .split('_')
                .filter(|part| part.chars().count() >= 2)
                .collect();
            if parts.len() >= 2 {
                let leaf_segs = symbol_leaf_segments(self.display_name, &self.sym_leaf);
                return parts
                    .iter()
                    .all(|&part| leaf_segs.iter().any(|seg| seg.as_str() == part));
            }
            return false;
        }

        if ident.chars().count() >= 3 {
            if self.disp_lower == ident || self.sym_leaf == ident || self.disp_lower.contains(ident)
            {
                return true;
            }
            let empty = HashSet::new();
            let (symbol_segments, _) = candidate_segments(
                self.file_path,
                strip_scip_symbol_prefix(self.symbol),
                self.display_name,
                &empty,
            );
            return symbol_segments.iter().any(|seg| seg == ident);
        }

        false
    }
}

fn normalize_symbol_leaf(symbol: &str) -> (String, String) {
    let sym_clean = crate::util::lower_token(
        strip_scip_symbol_prefix(symbol).trim_end_matches(['.', '#', '(', ')']),
    );
    let sym_leaf = sym_clean
        .rsplit(['/', '#', ':'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(sym_clean.as_str())
        .to_string();
    (sym_clean, sym_leaf)
}

fn impl_type_prefix_contains(name_lower: &str, parent: &str) -> bool {
    name_lower
        .strip_prefix("impl#[")
        .or_else(|| name_lower.strip_prefix('['))
        .and_then(|rest| rest.split_once(']'))
        .is_some_and(|(ty, _)| ty.contains(parent))
}

fn is_all_caps_non_path_word(core: &str) -> bool {
    core.len() >= 3
        && !core.contains('/')
        && !core.contains('.')
        && !core.contains("::")
        && core.bytes().any(|byte| byte.is_ascii_uppercase())
        && core
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

impl CodeSearchQuerySpec {
    pub(crate) fn is_only_double_colon_segment(&self, needle: &str, include_last: bool) -> bool {
        let in_qualified = self.explicit_code_idents.iter().any(|qualified| {
            qualified.contains("::")
                && qualified.rsplit_once("::").is_some_and(|(prefix, last)| {
                    (include_last && last == needle)
                        || (last != needle && prefix.split("::").any(|seg| seg == needle))
                })
        });
        let raw_nfc = crate::util::nfc_cow(&self.raw_trimmed);
        in_qualified
            && !raw_nfc.split_whitespace().any(|raw_word| {
                let core = trim_code_word_core(raw_word);
                !core.contains("::") && !core.contains('/') && crate::util::lower_token(core) == needle
            })
    }

    /// Returns `true` ONLY when `raw_query` explicitly names `(symbol, display_name)` via exact
    /// query match, explicit code identifier (`_`, `::`, alnum+digit), `CamelCase` identifier,
    /// trailing compound dotted member call (`obj.verify_policy_lock`, `svc.settleInvoice`), or
    /// case-sensitive ALL-CAPS non-path word (`len >= 3`), matching both raw and `[Type]`-stripped
    /// inherent-impl display names. Never treats a bare file-path stem as naming a `Module`.
    pub(crate) fn explicitly_names_symbol(&self, symbol: &str, display_name: &str) -> bool {
        let disp_trimmed = display_name.trim();
        if disp_trimmed.is_empty() {
            return false;
        }
        let disp_leaf_trimmed = strip_impl_type_prefix(disp_trimmed);
        let disp_lower = crate::util::lower_token(disp_trimmed);
        let disp_leaf_lower = strip_impl_type_prefix(&disp_lower);
        let raw_lower = crate::util::lower_token(&self.raw_trimmed);
        if disp_lower == raw_lower || disp_leaf_lower == raw_lower {
            return true;
        }
        let (sym_clean, sym_leaf) = normalize_symbol_leaf(symbol);
        let sym_leaf_clean = strip_impl_type_prefix(&sym_leaf);
        let exact_leaf_matches = |needle: &str| {
            disp_lower == needle
                || disp_leaf_lower == needle
                || sym_leaf == needle
                || sym_leaf_clean == needle
        };

        for ident in &self.explicit_code_idents {
            if ident.contains("::") {
                if disp_lower == *ident
                    || disp_lower
                        .strip_suffix(ident.as_str())
                        .is_some_and(|prefix| prefix.ends_with("::"))
                {
                    return true;
                }
                let sym_colon = sym_clean.replace(['/', '#'], "::");
                if sym_colon == *ident
                    || sym_colon
                        .strip_suffix(ident.as_str())
                        .is_some_and(|prefix| prefix.ends_with("::"))
                {
                    return true;
                }
                let sym_parent_prefix = sym_colon.rsplit_once("::").map(|(p, _)| p).unwrap_or("");
                if let Some((prefix, last)) = ident.rsplit_once("::")
                    && !last.is_empty()
                    && exact_leaf_matches(last)
                    && prefix.rsplit("::").next().is_some_and(|parent| {
                        parent.len() >= 2
                            && (sym_parent_prefix.contains(parent)
                                || impl_type_prefix_contains(&disp_lower, parent)
                                || impl_type_prefix_contains(&sym_leaf, parent))
                    })
                {
                    return true;
                }
            } else if !self.is_only_double_colon_segment(ident, false)
                && exact_leaf_matches(ident.as_str())
            {
                return true;
            }
        }

        if self
            .camel_code_idents
            .iter()
            .any(|ident| exact_leaf_matches(ident.as_str()))
        {
            return true;
        }

        for core in &self.path_cores {
            if !core.contains('/')
                && !core.contains('\\')
                && let Some((_, last)) = core.rsplit_once('.')
            {
                let is_compound = (last.contains('_') && last.chars().count() >= 6)
                    || self.camel_dotted_members.contains(core);
                if is_compound && exact_leaf_matches(last) {
                    return true;
                }
            }
        }

        self.raw_trimmed.split_whitespace().any(|raw_word| {
            let core = trim_code_word_core(raw_word);
            is_all_caps_non_path_word(core)
                && (core == disp_trimmed || core == disp_leaf_trimmed)
        })
    }

    /// Extract deduplicated `(parent, leaf)` segment pairs from `::`-qualified identifiers so
    /// FTS5 can run tight `("parent") AND ("leaf")` queries without drowning in unrelated leaves.
    pub(crate) fn double_colon_parent_leaf_pairs(&self) -> Vec<(&str, &str)> {
        let mut out = Vec::new();
        for ident in &self.explicit_code_idents {
            if let Some((prefix, last)) = ident.rsplit_once("::") {
                let parent = prefix.rsplit("::").next().unwrap_or("");
                if parent.chars().count() >= 2
                    && last.chars().count() >= 2
                    && parent.chars().any(char::is_alphanumeric)
                    && last.chars().any(char::is_alphanumeric)
                    && !out.contains(&(parent, last))
                {
                    out.push((parent, last));
                }
            }
        }
        out
    }

    /// Collect extra exact-symbol FTS tokens not in `primary_code_tokens` for strict explicit
    /// symbol lookups: `::`-qualified leaves (e.g. `db::acquire`, `Pool::acquire`), case-sensitive
    /// ALL-CAPS non-path constants (e.g. `TIMEOUT`), and trailing compound dotted member calls
    /// (e.g. `obj.verify_policy_lock`, `svc.settleInvoice`).
    pub(crate) fn extra_explicit_symbol_tokens(&self) -> Vec<String> {
        let mut out = Vec::new();
        for ident in &self.explicit_code_idents {
            if let Some((_, last)) = ident.rsplit_once("::")
                && last.chars().count() >= 2
                && last.chars().any(char::is_alphanumeric)
            {
                let lower = last.to_string();
                if !self.primary_code_tokens.contains(&lower) && !out.contains(&lower) {
                    out.push(lower);
                }
            }
        }
        for raw_word in self.raw_trimmed.split_whitespace() {
            let core = trim_code_word_core(raw_word);
            if is_all_caps_non_path_word(core) {
                let lower = crate::util::lower_token(core);
                if !self.primary_code_tokens.contains(&lower) && !out.contains(&lower) {
                    out.push(lower);
                }
            }
        }
        for core in &self.path_cores {
            if !core.contains('/')
                && !core.contains('\\')
                && let Some((_, last)) = core.rsplit_once('.')
            {
                let is_compound = (last.contains('_') && last.chars().count() >= 6)
                    || self.camel_dotted_members.contains(core);
                if is_compound {
                    let lower = crate::util::lower_token(last);
                    if !self.primary_code_tokens.contains(&lower) && !out.contains(&lower) {
                        out.push(lower);
                    }
                }
            }
        }
        out
    }

    /// Resolve explicit `path_cores` from the query against the corpus's `indexed_paths_lower`
    /// (`ADR-0008` corpus-derived): ignores unindexed paths, caps slash-qualified paths to `<= 3`
    /// files, and requires bare single-segment basenames to match strictly `1` indexed file.
    pub(crate) fn unambiguous_indexed_path_targets(
        &self,
        indexed_paths_lower: &[String],
    ) -> Vec<(String, Vec<String>)> {
        if indexed_paths_lower.is_empty() || self.path_cores.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for core in self.path_cores.iter().take(MAX_SCIP_QUERY_TOKENS) {
            let norm_core = normalize_path_core(core);
            if norm_core.is_empty() {
                continue;
            }
            let max_matches = if norm_core.contains('/') {
                MAX_FILES_PER_PATH_TARGET
            } else {
                MAX_FILES_PER_BARE_BASENAME_TARGET
            };
            let mut matched: Vec<String> = indexed_paths_lower
                .iter()
                .filter(|path| normalized_path_core_matches(&norm_core, path))
                .take(max_matches + 1)
                .cloned()
                .collect();
            if matched.is_empty() {
                continue;
            }
            if norm_core.contains('/') {
                matched.truncate(MAX_FILES_PER_PATH_TARGET);
            } else if matched.len() > MAX_FILES_PER_BARE_BASENAME_TARGET {
                continue;
            }
            if !out.iter().any(|(_, existing)| existing == &matched) {
                out.push((norm_core, matched));
            }
        }
        out
    }

    /// Resolve strictly unambiguous file-leaf matches for prose-path `BoostOnly` augmentation:
    /// bare single-segment basenames (`lib.rs`, `mod.rs`) must match strictly `1` indexed file,
    /// while slash-qualified suffixes (`serve/rpc_handlers.rs`) allow `1..=3` indexed files.
    /// Rejects trailing-slash directory cores, directory prefixes, and ambiguous matches.
    pub(crate) fn unambiguous_indexed_file_leaf_targets(
        &self,
        indexed_paths_lower: &[String],
    ) -> Vec<(String, Vec<String>)> {
        if indexed_paths_lower.is_empty() || self.path_cores.is_empty() {
            return Vec::new();
        }
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for core in self.path_cores.iter().take(MAX_SCIP_QUERY_TOKENS) {
            let raw_trimmed = core.trim();
            if raw_trimmed.ends_with('/') || raw_trimmed.ends_with('\\') {
                continue;
            }
            let norm_core = normalize_path_core(raw_trimmed);
            if norm_core.is_empty() {
                continue;
            }
            let max_matches = if norm_core.contains('/') {
                MAX_FILES_PER_PATH_TARGET
            } else {
                MAX_FILES_PER_BARE_BASENAME_TARGET
            };
            let matched: Vec<String> = indexed_paths_lower
                .iter()
                .filter(|path| super::classify::ends_with_path_segment(path, &norm_core))
                .take(max_matches + 1)
                .cloned()
                .collect();
            if matched.is_empty() || matched.len() > max_matches {
                continue;
            }
            if !out.iter().any(|(_, existing)| existing == &matched) {
                out.push((norm_core, matched));
            }
        }
        out
    }

    /// Extract secondary prose tokens (`char_len >= 4`) remaining in `fts_tokens` after excluding
    /// `primary_fts_tokens` (and their snake/camel sub-parts), tokens exclusive to already-covered
    /// `path_cores`, and parts of `hyphen_compounds` matching a covered file path (`DF-317-04`).
    pub(crate) fn secondary_prose_tokens(
        &self,
        primary_fts_tokens: &[String],
        covered_files_lower: &HashSet<String>,
        fts_tokens: &[String],
    ) -> Vec<String> {
        let mut primary_excluded: HashSet<String> = HashSet::new();
        for ptok in primary_fts_tokens {
            primary_excluded.insert(ptok.clone());
            primary_excluded.extend(
                ptok.split('_')
                    .filter(|part| part.chars().count() >= 2)
                    .map(ToOwned::to_owned),
            );
        }
        let raw_nfc = crate::util::nfc_cow(&self.raw_trimmed);
        for raw_word in raw_nfc.split_whitespace() {
            for sub in raw_word.split(|ch: char| !crate::util::is_unicode_token_char(ch, true)) {
                if !sub.is_empty() {
                    let sub_low = crate::util::lower_token(sub);
                    if primary_fts_tokens.contains(&sub_low) {
                        let mut segs = Vec::new();
                        push_alnum_and_camel_segments(sub, &mut segs);
                        primary_excluded.extend(segs);
                    }
                }
            }
        }

        let mut covered_cores: HashSet<String> = HashSet::new();
        let mut covered_only_tokens: HashSet<String> = HashSet::new();
        for core in &self.path_cores {
            let norm_core = normalize_path_core(core);
            if !norm_core.is_empty()
                && covered_files_lower
                    .iter()
                    .any(|fp| normalized_path_core_matches(&norm_core, fp))
            {
                covered_cores.insert(norm_core.clone());
                covered_only_tokens.extend(
                    norm_core
                        .split(|ch: char| !crate::util::is_unicode_token_char(ch, true))
                        .filter(|sub| sub.chars().count() >= 2)
                        .map(ToOwned::to_owned),
                );
                let mut segs = Vec::new();
                push_alnum_and_camel_segments(&norm_core, &mut segs);
                covered_only_tokens.extend(segs);
            }
        }
        for (core, parts) in &self.hyphen_compounds {
            if covered_files_lower
                .iter()
                .any(|fp| path_core_matches_file_path(core, fp))
            {
                covered_cores.insert(core.clone());
                covered_only_tokens.extend(parts.iter().cloned());
            }
        }

        let mut non_covered_tokens: HashSet<String> = HashSet::new();
        let raw_nfc = crate::util::nfc_cow(&self.raw_trimmed);
        for raw_word in raw_nfc.split_whitespace() {
            let core_lower = crate::util::lower_token(trim_code_word_core(raw_word));
            let norm_core = normalize_path_core(&core_lower);
            if covered_cores.contains(&norm_core) || covered_cores.contains(&core_lower) {
                continue;
            }
            for sub in raw_word.split(|ch: char| !crate::util::is_unicode_token_char(ch, true)) {
                let lower = crate::util::lower_token(sub);
                if lower.chars().count() >= 2 {
                    non_covered_tokens.insert(lower);
                }
            }
        }

        fts_tokens
            .iter()
            .filter(|tok| {
                tok.chars().count() >= 4
                    && self.non_slash_path_tokens.contains(tok.as_str())
                    && !primary_excluded.contains(tok.as_str())
                    && !(covered_only_tokens.contains(tok.as_str())
                        && !non_covered_tokens.contains(tok.as_str()))
            })
            .cloned()
            .collect()
    }

    /// Returns `true` when `raw_query` explicitly qualifies `display_name` with a `::` parent
    /// segment (`SqlitePool::search_revoked_decisions_strict`) that matches a delimiter-bounded
    /// parent segment of `symbol` (excluding the trailing leaf segment itself).
    pub(crate) fn matches_explicit_qualified_parent(
        &self,
        symbol: &str,
        display_name: &str,
    ) -> bool {
        let disp_trimmed = display_name.trim();
        let disp_leaf = crate::util::lower_token(
            disp_trimmed.rsplit(']').next().unwrap_or(disp_trimmed),
        );
        let sym_colon = crate::util::lower_token(
            &strip_scip_symbol_prefix(symbol)
                .trim_end_matches(['.', '#', '(', ')'])
                .replace(['/', '#'], "::"),
        );
        self.explicit_code_idents.iter().any(|ident| {
            let Some((prefix, last)) = ident.rsplit_once("::") else {
                return false;
            };
            if last.chars().count() < 3 {
                return false;
            }
            let sym_parent_part = if let Some(p) = sym_colon.strip_suffix(&format!("::{last}")) {
                Some(p)
            } else if let Some(p) = sym_colon.strip_suffix(&format!("]{last}")) {
                Some(p)
            } else if disp_leaf == last {
                sym_colon
                    .rsplit_once([':', ']'])
                    .map(|(p, _)| p)
            } else {
                None
            };
            let Some(sym_parent_part) = sym_parent_part else {
                return false;
            };
            prefix.rsplit("::").next().is_some_and(|parent| {
                parent.len() >= 2
                    && sym_parent_part
                        .split([':', '[', ']', '`', '<', '>', ',', ' '])
                        .any(|seg| seg == parent)
            })
        })
    }

    /// Returns `true` when `file_path` matches any explicit `path_core` cited in `raw_query`.
    pub(crate) fn matches_explicit_path(&self, file_path: &str) -> bool {
        let fp_lower = crate::util::lower_token(&file_path.trim().replace('\\', "/"));
        self.path_cores
            .iter()
            .any(|core| path_core_matches_file_path(core, &fp_lower))
    }

    /// Strict non-prefix secondary-topic prose coherence check enforcing both workspace path-DF
    /// and symbol-token DF specific-anchor gating.
    pub(crate) fn passes_secondary_prose_coherence_with_symbol_df(
        &self,
        file_path: &str,
        symbol: &str,
        display_name: &str,
        secondary_tokens: &[String],
        ubiquitous_path_tokens: &HashSet<String>,
        ubiquitous_symbol_tokens: &HashSet<String>,
    ) -> bool {
        if secondary_tokens.len() < 2
            || (is_test_scip_symbol(file_path, symbol) && !self.allow_test_symbols)
        {
            return false;
        }
        let (matched_total, matched_symbol, matched_specific_symbol) =
            count_distinct_matched_query_tokens_with_symbol_df(
                file_path,
                symbol,
                display_name,
                secondary_tokens,
                false,
                ubiquitous_path_tokens,
                ubiquitous_symbol_tokens,
            );
        let enforce_specific = !ubiquitous_symbol_tokens.is_empty();
        if self.ws_word_count >= LONG_PROSE_ESSAY_MIN_WORDS {
            matched_total >= 3
                && matched_symbol >= 2
                && (!enforce_specific || matched_specific_symbol >= 2)
        } else {
            matched_total >= 2
                && matched_symbol >= 1
                && (!enforce_specific || matched_specific_symbol >= 1)
        }
    }
}

/// Count distinct explicit SCIP targets named in `raw_query` (`explicit_code_idents`,
/// `camel_code_idents`, case-sensitive ALL-CAPS symbol names, and `path_cores` deduplicated
/// against files already covered by explicit idents) that match `>= 1` symbol in `symbols`
/// (`(file_path, symbol, display_name)` tuples) (`DF-317-04`).
pub fn count_matched_explicit_scip_targets(
    raw_query: &str,
    symbols: &[(&str, &str, &str)],
) -> usize {
    if raw_query.trim().is_empty() || symbols.is_empty() {
        return 0;
    }
    let spec = analyze_code_search_query(raw_query, &[]);
    let normalized: Vec<NormalizedTargetSymbol<'_>> = symbols
        .iter()
        .copied()
        .map(NormalizedTargetSymbol::from_tuple)
        .collect();

    let mut matched_targets = 0usize;
    let mut ident_covered_files: HashSet<String> = HashSet::new();

    for ident in &spec.explicit_code_idents {
        if !ident.contains("::") && spec.is_only_double_colon_segment(ident, true) {
            continue;
        }
        let mut any_match = false;
        for sym in &normalized {
            if sym.matches_explicit_ident(ident) {
                any_match = true;
                ident_covered_files.insert(sym.fp_lower.clone());
            }
        }
        if any_match {
            matched_targets += 1;
        }
    }

    for ident in &spec.camel_code_idents {
        let mut any_match = false;
        for sym in &normalized {
            if sym.disp_lower == *ident
                || sym.sym_leaf == *ident
                || (ident.chars().count() >= 5 && sym.disp_lower.contains(ident.as_str()))
            {
                any_match = true;
                ident_covered_files.insert(sym.fp_lower.clone());
            }
        }
        if any_match {
            matched_targets += 1;
        }
    }

    let mut seen_all_caps: HashSet<String> = HashSet::new();
    for raw_word in spec.raw_trimmed.split_whitespace() {
        let core = trim_code_word_core(raw_word);
        if core.contains('_')
            || !is_all_caps_non_path_word(core)
            || !seen_all_caps.insert(core.to_string())
        {
            continue;
        }
        let mut any_match = false;
        for sym in &normalized {
            if sym.display_name.trim() == core {
                any_match = true;
                ident_covered_files.insert(sym.fp_lower.clone());
            }
        }
        if any_match {
            matched_targets += 1;
        }
    }

    let mut path_covered_files: HashSet<String> = HashSet::new();
    for core in &spec.path_cores {
        let norm_core = normalize_path_core(core);
        if norm_core.is_empty() {
            continue;
        }
        let matched_files: Vec<&str> = normalized
            .iter()
            .filter(|sym| normalized_path_core_matches(&norm_core, &sym.fp_lower))
            .map(|sym| sym.fp_lower.as_str())
            .collect();
        if matched_files.is_empty() {
            continue;
        }
        let already_covered = matched_files
            .iter()
            .any(|fp| ident_covered_files.contains(*fp) || path_covered_files.contains(*fp));
        if !already_covered {
            matched_targets += 1;
            for fp in matched_files {
                path_covered_files.insert(fp.to_string());
            }
        }
    }

    matched_targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn df317_04_explicitly_names_symbol_and_unambiguous_paths_and_target_counts() {
        let file_spec =
            analyze_code_search_query("check crates/cortex-core/src/scip_query.rs", &[]);
        assert!(!file_spec.explicitly_names_symbol(
            "rust-analyzer cargo cortex-core 3.17.0 scip_query/",
            "scip_query",
        ));
        assert!(!file_spec.explicitly_names_symbol(
            "rust-analyzer cargo cortex-core 3.17.0 scip_query/MAX_SCIP_QUERY_TOKENS.",
            "MAX_SCIP_QUERY_TOKENS",
        ));

        let const_spec = analyze_code_search_query(
            "what is MAX_SCIP_QUERY_TOKENS in crates/cortex-core/src/scip_query.rs",
            &[],
        );
        assert!(const_spec.explicitly_names_symbol(
            "rust-analyzer cargo cortex-core 3.17.0 scip_query/MAX_SCIP_QUERY_TOKENS.",
            "MAX_SCIP_QUERY_TOKENS",
        ));
        assert!(!const_spec.explicitly_names_symbol(
            "rust-analyzer cargo cortex-core 3.17.0 scip_query/",
            "scip_query",
        ));

        let all_caps_spec =
            analyze_code_search_query("what is TIMEOUT in crates/app/src/config.rs", &[]);
        assert!(all_caps_spec.explicitly_names_symbol("app/config/TIMEOUT.", "TIMEOUT"));
        let lower_spec =
            analyze_code_search_query("what is timeout in crates/app/src/config.rs", &[]);
        assert!(!lower_spec.explicitly_names_symbol("app/config/TIMEOUT.", "TIMEOUT"));

        let indexed: Vec<String> = [
            "crates/a/src/mod.rs",
            "crates/b/src/mod.rs",
            "crates/c/src/mod.rs",
            "crates/d/src/mod.rs",
            "crates/cortex-core/src/bpe_budget.rs",
            "crates/cortex-cli/src/xml_envelope.rs",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
        let multi_path_spec = analyze_code_search_query(
            "check mod.rs, target/missing.md, crates/cortex-core/src/bpe_budget.rs, and xml_envelope.rs",
            &[],
        );
        let targets = multi_path_spec.unambiguous_indexed_path_targets(&indexed);
        assert_eq!(
            targets.len(),
            2,
            "must ignore ambiguous mod.rs and unindexed path: {targets:?}"
        );
        assert_eq!(targets[0].1, vec!["crates/cortex-core/src/bpe_budget.rs"]);
        assert_eq!(targets[1].1, vec!["crates/cortex-cli/src/xml_envelope.rs"]);

        let three_syms = [
            (
                "crates/cortex-core/src/bpe_budget.rs",
                "rust-analyzer cargo cortex-core 3.17.0 bpe_budget/distill_stage2_body_bytes_detailed().",
                "distill_stage2_body_bytes_detailed",
            ),
            (
                "crates/cortex-cli/src/xml_envelope.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 xml_envelope/render_cortex_context_xml_with_report().",
                "render_cortex_context_xml_with_report",
            ),
            (
                "crates/cortex-cli/src/scip_runner/exec.rs",
                "rust-analyzer cargo cortex-cli 3.17.0 scip_runner/exec/execute_macos_seatbelt_scip().",
                "execute_macos_seatbelt_scip",
            ),
        ];
        assert_eq!(
            count_matched_explicit_scip_targets(
                "check crates/cortex-core/src/bpe_budget.rs, crates/cortex-cli/src/xml_envelope.rs, and execute_macos_seatbelt_scip",
                &three_syms,
            ),
            3
        );
        assert_eq!(
            count_matched_explicit_scip_targets(
                "debug execute_macos_seatbelt_scip in crates/cortex-cli/src/scip_runner/exec.rs",
                &three_syms,
            ),
            1
        );
    }

    #[test]
    fn bare_basename_requires_single_match_while_slash_suffix_allows_up_to_three_and_edge_paths_normalize() {
        let indexed: Vec<String> = [
            "crates/cortex-core/src/lib.rs",
            "crates/cortex-cli/src/lib.rs",
            "crates/cortex-core/src/serve/mod.rs",
            "crates/cortex-cli/src/serve/mod.rs",
            "crates/cortex-core/src/retrieval.rs",
            "bin/serve",
        ]
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();

        // Bare `lib.rs` matching 2 crates MUST be skipped in BOTH leaf and path target resolvers.
        let bare_two = analyze_code_search_query("inspect lib.rs in the workspace", &[]);
        assert!(
            bare_two.unambiguous_indexed_file_leaf_targets(&indexed).is_empty(),
            "bare basename matching 2 files must be skipped"
        );
        assert!(
            bare_two.unambiguous_indexed_path_targets(&indexed).is_empty(),
            "bare basename matching 2 files must be skipped in path targets"
        );

        // Unique bare basename (`retrieval.rs`) matches strictly 1 file.
        let bare_one = analyze_code_search_query("inspect retrieval.rs and /./retrieval.rs", &[]);
        let leaf_one = bare_one.unambiguous_indexed_file_leaf_targets(&indexed);
        assert_eq!(leaf_one.len(), 1);
        assert_eq!(leaf_one[0].1, vec!["crates/cortex-core/src/retrieval.rs"]);

        // Slash-qualified suffix (`serve/mod.rs` and Windows `serve\mod.rs`) still allows 1..=3.
        for q in ["inspect serve/mod.rs", "inspect serve\\mod.rs"] {
            let spec = analyze_code_search_query(q, &[]);
            let leaf = spec.unambiguous_indexed_file_leaf_targets(&indexed);
            assert_eq!(leaf.len(), 1, "expected slash/backslash suffix match for `{q}`: {leaf:?}");
            assert_eq!(leaf[0].1.len(), 2);
        }

        // Trailing-slash directory syntax (`src/serve/`) must not match extensionless file `bin/serve`.
        let trailing_dir = analyze_code_search_query("inspect src/serve/ directory", &[]);
        assert!(
            trailing_dir
                .unambiguous_indexed_file_leaf_targets(&indexed)
                .is_empty(),
            "trailing-slash directory core must be skipped by leaf resolver"
        );
    }
}
