//! Language-agnostic SCIP search query tokenization, specificity ranking, and `CodeSearchQuerySpec`
//! construction (`ADR-0008`: zero static stop-word lexicons; `Wave 1 / DF-B`, `DF-314-03a`).

#![forbid(unsafe_code)]

use super::classify::{
    is_backslash_path_core, is_dotted_code_core, is_hyphen_code_core, is_structural_camel_ident,
    is_structural_double_colon_ident, normalize_path_core, query_mentions_test_intent,
};
use super::{
    CodeSearchQuerySpec, LONG_PROSE_ESSAY_MIN_WORDS, MAX_SCIP_QUERY_TOKENS,
    is_code_shaped_raw_word, is_test_scip_symbol, trim_code_word_core,
};
use std::collections::HashSet;

fn push_unique_str(out: &mut Vec<String>, val: String) {
    if !val.is_empty() && !out.contains(&val) {
        out.push(val);
    }
}

struct WordCodeShape {
    word_is_code: bool,
    is_code_core: bool,
    is_double_colon: bool,
    is_slash_path: bool,
    is_path_like: bool,
    is_multi_dot_path: bool,
    is_hyphen_only: bool,
}

fn classify_word_code_shape(raw_word: &str, core: &str, core_lower: &str) -> WordCodeShape {
    let word_is_code = is_code_shaped_raw_word(raw_word);
    let is_code_core = word_is_code && !core.is_empty();
    let is_double_colon = is_code_core && core.contains("::");
    let is_slash_path =
        is_code_core && !is_double_colon && (core.contains('/') || is_backslash_path_core(core));
    let is_path_like =
        is_slash_path || (is_code_core && !is_double_colon && is_dotted_code_core(core));
    // Multi-dot non-slash tokens with an alphabetic final segment (`policy.lock.json`,
    // `POLICY.LOCK.JSON`, `self.pool.exec` — excluding pure numeric versions like `v3.19.10`):
    // keep only the leading stem in `non_slash_path_tokens` so shared filename tails never
    // leak into prose coherence or secondary-prose expansion while remaining searchable in FTS.
    let is_multi_dot_path = is_path_like
        && !is_slash_path
        && core_lower.trim_start_matches('.').matches('.').count() >= 2
        && core_lower
            .rsplit_once('.')
            .is_some_and(|(_, tail)| tail.bytes().any(|b| b.is_ascii_alphabetic()));
    let is_hyphen_only = is_code_core
        && !is_double_colon
        && !is_path_like
        && !core.contains('_')
        && is_hyphen_code_core(core);
    WordCodeShape {
        word_is_code,
        is_code_core,
        is_double_colon,
        is_slash_path,
        is_path_like,
        is_multi_dot_path,
        is_hyphen_only,
    }
}

struct SubTokenClassification {
    tier: u8,
    rev_len: usize,
    is_explicit_ident: bool,
    is_camel_ident: bool,
    is_structural_ident: bool,
}

fn classify_sub_token(
    raw: &str,
    lower: &str,
    shape: &WordCodeShape,
    is_long_prose_essay: bool,
) -> SubTokenClassification {
    let has_underscore = raw.contains('_');
    let has_alpha_digit = raw.chars().any(|ch| ch.is_ascii_digit())
        && raw.chars().any(|ch| ch.is_ascii_alphabetic());
    let is_camel =
        raw.chars().any(char::is_lowercase) && raw.chars().skip(1).any(char::is_uppercase);
    let is_explicit_ident = !shape.is_path_like && (has_underscore || has_alpha_digit);
    let is_camel_ident = !shape.is_path_like
        && !is_explicit_ident
        && is_camel
        && !shape.is_double_colon
        && !shape.is_hyphen_only
        && !is_long_prose_essay;
    let is_structural_camel = !shape.is_path_like
        && !shape.is_double_colon
        && !shape.is_hyphen_only
        && !is_long_prose_essay
        && is_camel
        && is_structural_camel_ident(raw);
    let is_structural_ident = !shape.is_path_like
        && ((has_underscore && raw.chars().any(char::is_alphabetic)) || is_structural_camel);
    let is_direct_code = !shape.is_path_like
        && (has_underscore
            || has_alpha_digit
            || (is_camel && (!is_long_prose_essay || shape.is_double_colon)));
    let is_demoted_essay_camel = is_long_prose_essay
        && is_camel
        && !shape.is_double_colon
        && !shape.is_path_like
        && !shape.is_hyphen_only;
    let char_len = lower.chars().count();
    let (tier, rev_len) = if is_direct_code {
        (0u8, 0usize)
    } else if shape.word_is_code && !is_demoted_essay_camel && char_len >= 3 {
        (1u8, 0usize)
    } else {
        match char_len {
            6.. => (2u8, 12usize.saturating_sub(char_len.min(12))),
            5 => (3u8, 0usize),
            4 => (4u8, 0usize),
            _ => (5u8, 0usize),
        }
    };
    SubTokenClassification {
        tier,
        rev_len,
        is_explicit_ident,
        is_camel_ident,
        is_structural_ident,
    }
}

/// Analyze `raw_query` + normalized `active_paths` into a [`CodeSearchQuerySpec`].
pub(crate) fn analyze_code_search_query(
    raw_query: &str,
    norm_active_paths: &[String],
) -> CodeSearchQuerySpec {
    let query_nfc = crate::util::nfc_cow(raw_query);
    let ws_words: Vec<&str> = query_nfc.split_whitespace().collect();
    let ws_word_count = ws_words.len();
    let is_long_prose_essay = ws_word_count >= LONG_PROSE_ESSAY_MIN_WORDS;

    let mut has_code_shaped_word = false;
    let mut has_structural_code_ident = false;
    let mut code_shaped_cores = Vec::new();
    let mut explicit_code_idents = Vec::new();
    let mut camel_code_idents = Vec::new();
    let mut path_cores = Vec::new();
    let mut camel_dotted_members = HashSet::new();
    let mut slash_path_token_groups = Vec::new();
    let mut has_multidot_path = false;
    let mut non_slash_path_tokens = HashSet::new();
    let mut hyphen_compounds = Vec::new();
    let mut ranked: Vec<(u8, usize, usize, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut tok_idx = 0usize;

    for raw_word in ws_words {
        let core = trim_code_word_core(raw_word);
        let core_lower = crate::util::lower_token(core);
        let shape = classify_word_code_shape(raw_word, core, &core_lower);

        if shape.is_code_core {
            has_code_shaped_word = true;
            code_shaped_cores.push(core_lower.clone());
            if shape.is_double_colon {
                push_unique_str(&mut explicit_code_idents, core_lower.clone());
                has_structural_code_ident |= is_structural_double_colon_ident(core);
            } else if shape.is_path_like {
                push_unique_str(&mut path_cores, core_lower.clone());
                has_multidot_path |= shape.is_multi_dot_path;
                if !shape.is_slash_path
                    && let Some((_, last_raw)) = core.rsplit_once('.')
                    && last_raw.chars().count() >= 6
                    && last_raw.chars().next().is_some_and(|c| c.is_ascii_lowercase())
                    && last_raw.chars().any(|c| c.is_ascii_uppercase())
                {
                    camel_dotted_members.insert(core_lower.clone());
                }
            } else if shape.is_hyphen_only {
                let parts: Vec<String> = core_lower
                    .split('-')
                    .filter(|part| part.chars().count() >= 2)
                    .map(ToOwned::to_owned)
                    .collect();
                if parts.len() >= 2 {
                    hyphen_compounds.push((core_lower.clone(), parts));
                }
            }
        }

        let mut slash_word_tokens = Vec::new();
        for (cur_seg_pos, raw) in raw_word
            .split(|ch: char| !crate::util::is_unicode_token_char(ch, true))
            .filter(|seg| !seg.is_empty())
            .enumerate()
        {
            let idx = tok_idx;
            tok_idx += 1;
            let lower = crate::util::lower_token(raw);
            if lower.chars().count() < 2 {
                continue;
            }
            if shape.is_slash_path {
                slash_word_tokens.push(lower.clone());
            } else if !shape.is_multi_dot_path || cur_seg_pos == 0 {
                non_slash_path_tokens.insert(lower.clone());
            }
            let cls = classify_sub_token(raw, &lower, &shape, is_long_prose_essay);
            if cls.is_explicit_ident {
                push_unique_str(&mut explicit_code_idents, lower.clone());
            } else if cls.is_camel_ident {
                push_unique_str(&mut camel_code_idents, lower.clone());
            }
            has_structural_code_ident |= cls.is_structural_ident;
            if seen.insert(lower.clone()) {
                ranked.push((cls.tier, cls.rev_len, idx, lower));
            }
        }

        if shape.is_slash_path && !slash_word_tokens.is_empty() {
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
        .filter(|tok| non_slash_path_tokens.contains(tok.as_str()))
        .cloned()
        .collect();
    let allow_test_symbols = norm_active_paths
        .iter()
        .any(|path| is_test_scip_symbol(path, ""))
        || query_mentions_test_intent(raw_query);

    CodeSearchQuerySpec {
        tokens,
        primary_code_tokens,
        allow_prefix,
        is_multiword_non_code_prose: ws_word_count >= 2
            && !has_code_shaped_word
            && norm_active_paths.is_empty(),
        is_mixed_long_prompt: ws_word_count >= 4 && has_code_shaped_word,
        has_structural_code_ident,
        allow_test_symbols,
        ws_word_count,
        raw_trimmed: raw_query.trim().to_string(),
        code_shaped_cores,
        prose_coherence_tokens,
        explicit_code_idents,
        camel_code_idents,
        path_cores,
        camel_dotted_members,
        slash_path_token_groups,
        has_multidot_path,
        non_slash_path_tokens,
        hyphen_compounds,
    }
}

#[cfg(test)]
pub(crate) fn extract_code_search_tokens(raw_query: &str) -> (Vec<String>, bool) {
    let spec = analyze_code_search_query(raw_query, &[]);
    (spec.tokens, spec.allow_prefix)
}
