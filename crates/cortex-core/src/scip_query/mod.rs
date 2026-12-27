//! Language-agnostic SCIP search query analysis, test-symbol filtering, and multi-token coherence
//! scoring (`ADR-0008`: zero static stop-word lexicons; `P1.1` / `DF-Q4` / `DF-Q12` / `DF-317-03`).

#![forbid(unsafe_code)]

mod analyze;
mod classify;
mod coherence;
mod targets;
#[cfg(test)]
mod tests;

use std::collections::HashSet;

pub(crate) use analyze::analyze_code_search_query;
#[cfg(test)]
pub(crate) use analyze::extract_code_search_tokens;
#[cfg(test)]
pub(crate) use classify::extract_display_name_tokens_for_df;
pub(crate) use classify::{
    extract_path_segments_for_df, for_each_display_name_token_for_df, is_code_shaped_raw_word,
    is_test_scip_symbol, query_has_code_shaped_token, query_has_strong_non_hyphen_code_token,
    trim_code_word_core,
};
#[cfg(test)]
pub(crate) use coherence::count_distinct_matched_query_tokens_with_ubiquitous;
pub use targets::count_matched_explicit_scip_targets;

/// Maximum number of specificity-ranked query tokens passed to SCIP FTS5 (`Wave 1 / DF-B`).
pub(crate) const MAX_SCIP_QUERY_TOKENS: usize = 16;

/// Minimum whitespace word count above which a prompt is treated as a long prose essay where
/// bare unpunctuated `CamelCase` words (e.g. `OpenCode`, `GitHub`) do not bypass multi-token
/// coherence (`DF-314-03a`, language-agnostic per `ADR-0008`).
pub(crate) const LONG_PROSE_ESSAY_MIN_WORDS: usize = 32;

/// Parsed language-agnostic SCIP search query specification (`ADR-0008`: zero static lexicons).
pub(crate) struct CodeSearchQuerySpec {
    pub(crate) tokens: Vec<String>,
    pub(crate) primary_code_tokens: Vec<String>,
    pub(crate) allow_prefix: bool,
    pub(crate) is_multiword_non_code_prose: bool,
    pub(crate) is_mixed_long_prompt: bool,
    pub(crate) has_structural_code_ident: bool,
    pub(crate) allow_test_symbols: bool,
    pub(crate) ws_word_count: usize,
    pub(super) raw_trimmed: String,
    pub(crate) code_shaped_cores: Vec<String>,
    pub(super) prose_coherence_tokens: Vec<String>,
    pub(crate) explicit_code_idents: Vec<String>,
    pub(crate) camel_code_idents: Vec<String>,
    pub(crate) path_cores: Vec<String>,
    pub(super) camel_dotted_members: HashSet<String>,
    pub(super) slash_path_token_groups: Vec<(String, Vec<String>)>,
    pub(super) has_multidot_path: bool,
    pub(super) non_slash_path_tokens: HashSet<String>,
    pub(super) hyphen_compounds: Vec<(String, Vec<String>)>,
}
