//! Language-agnostic (`ADR-0008`: zero static stop-word lists) corpus-IDF, multi-token coherence,
//! and neural secondary cosine floor over FTS5 recall candidates (`Wave 2 / DF-L`, `P1.2` / `DF-Q11`).

#![forbid(unsafe_code)]

use super::FtsSearchHit;
use crate::rcu::ActiveSnapshot;
use crate::rcu::topk::snapshot_cosine_for_uid;
use std::collections::{HashMap, HashSet};

/// Secondary semantic cosine floor applied to FTS-only hits under neural E5 (`DF-Q11`, `Step 5`),
/// calibrated at `0.835` (closing the `0.820..0.838` E5-small software-adjacent OOD gap while
/// staying below `RECALL_NEURAL_E5_MIN_COSINE = 0.84`) and bypassed when the query explicitly cites
/// a node UID or matches a discriminative directly code-shaped token.
pub(super) const RECALL_NEURAL_FTS_SECONDARY_COSINE: f32 = 0.835;

/// Secondary neural E5 semantic cosine floor applied to FTS-matched `DEPRECATED`
/// (`revoked_decisions`) candidates (`DF-Q20a`), aligned with `RECALL_NEURAL_E5_MIN_COSINE`
/// (`0.84`) so same-repo background collisions (`0.80..0.837` under E5-small) never leak while
/// explicit UID citations and code-shaped title matches bypass cleanly.
pub(super) const RECALL_NEURAL_REVOKED_MIN_COSINE: f32 = 0.84;

/// Minimum normalized corpus IDF (`0.0..=1.0`) for a directly code-shaped token to qualify for
/// single-token bypasses of the neural secondary cosine floor (`0.835`) and `long_prose_query`
/// gating when `total_docs >= 6` (language-agnostic per `ADR-0008`). Prevents semi-ubiquitous
/// repo identifiers (`POLICY_TAMPER_DETECTED`, `_genesis`, `O_NOFOLLOW`, `20–40%` DF) from
/// admitting unrelated ADRs while keeping genuinely specific identifiers (`<= ~15%` DF) eligible.
const RARE_CODE_MIN_NORM_IDF: f64 = 0.48;

/// Scale-invariant normalized corpus IDF in `[0.0, 1.0]`: `ln((N + 1) / (df + 0.5)) / ln(N + 1)`.
#[inline]
pub(crate) fn normalized_corpus_idf(doc_freq: usize, total_docs: usize) -> f64 {
    if total_docs == 0 {
        return 1.0;
    }
    let denom = ((total_docs as f64) + 1.0).ln().max(1e-6);
    let raw = (((total_docs as f64) + 1.0) / ((doc_freq as f64) + 0.5)).ln();
    (raw / denom).clamp(0.0, 1.0)
}

/// Returns `true` when `raw` (`>= 4` chars) is a genuine code/technical identifier eligible for
/// revoked-title semantic bypass (`_`, `::`, path-like `/`, multi-char dotted code/filename,
/// alnum+digit, adjacent `CamelCase`, or ALL-CAPS hyphenated identifier like `CORTEX-OS`),
/// excluding lowercase or Title-Case hyphenated prose (`multi-developer`, `Multi-Developer`,
/// `Read-Only`, `drift-lock`), dotted abbreviations (`e.g.`, `i.e.`, `U.S.`), and prose slash
/// pairs (`read/write`, `and/or`).
fn is_revoked_title_bypass_code_word(raw: &str) -> bool {
    if raw.chars().count() < 4 || raw.chars().filter(|c| c.is_alphanumeric()).count() < 2 {
        return false;
    }
    if let Some(after_dot) = raw.strip_prefix('.')
        && after_dot.chars().next().is_some_and(char::is_alphabetic)
        && after_dot
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
        && after_dot
            .split('.')
            .any(|seg| seg.chars().count() >= 2 && seg.chars().any(char::is_alphanumeric))
    {
        return true;
    }
    if raw.contains('_') || raw.contains("::") {
        return true;
    }
    if raw.contains('/') {
        let slash_count = raw.bytes().filter(|&b| b == b'/').count();
        let has_path_signal =
            slash_count >= 2 || raw.contains('.') || raw.chars().any(|c| c.is_ascii_digit());
        if has_path_signal {
            return true;
        }
    }
    let chars: Vec<char> = raw.chars().collect();
    if chars.iter().any(|c| c.is_alphabetic())
        && chars
            .windows(3)
            .any(|w| w[1] == '.' && w[0].is_alphanumeric() && w[2].is_alphanumeric())
    {
        // Require at least one alphabetic char (blocks pure decimals `0.84`, `2026.12`) AND at
        // least one `.`-segment of `>= 2` identifier/hyphen chars (blocks `e.g.`, `i.e.`, `U.S.`
        // while keeping `policy.lock.json`, `serve.rs`, `my-app.c`, `v1.1`).
        let has_long_dot_seg = raw.split('.').any(|seg| {
            seg.chars().count() >= 2
                && seg.chars().any(char::is_alphanumeric)
                && seg
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
        });
        if has_long_dot_seg {
            return true;
        }
    }
    let has_digit = chars.iter().any(|c| c.is_ascii_digit());
    let has_alpha = chars.iter().any(|c| c.is_ascii_alphabetic());
    if has_digit && has_alpha {
        return true;
    }
    // Adjacent lowercase->uppercase transition only: `-` must never bridge Title-Case hyphenated
    // prose like `Multi-Developer` or `Read-Only` into CamelCase.
    if chars
        .windows(2)
        .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
    {
        return true;
    }
    raw.contains('-')
        && chars.iter().any(|c| c.is_ascii_uppercase())
        && chars
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '-')
}

/// Case-insensitive Unicode-normalized boundary match of a code/path token inside a revoked
/// decision's title, excluding identifier AND path/qualifier continuations (`.`, `/`, `:`) so
/// `"lock.json"` cannot match inside `"policy.lock.json"` and `"libc"` cannot match `"libc::getuid"`,
/// while allowing heading colons (`"PolicyControls: ..."`) and trailing sentence periods
/// (`"Legacy policy.lock.json."`).
fn title_contains_code_token_on_boundaries(title: &str, code_word_norm: &str) -> bool {
    if code_word_norm.chars().count() < 3 {
        return false;
    }
    let title_norm = crate::util::normalize_unicode_lower(title);
    let tbytes = title_norm.as_bytes();
    let mut search_start = 0usize;
    let is_left_cont = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':');
    while let Some(rel) = title_norm[search_start..].find(code_word_norm) {
        let start = search_start + rel;
        let end = start + code_word_norm.len();
        let left_ok = start == 0
            || !title_norm[..start]
                .chars()
                .next_back()
                .is_some_and(is_left_cont);
        let mut right_chars = title_norm[end..].chars();
        let right_ok = match right_chars.next() {
            None => true,
            Some(':') => !right_chars
                .next()
                .is_some_and(|n| n == ':' || n.is_alphanumeric() || n == '_'),
            Some('.') => !right_chars
                .next()
                .is_some_and(|n| n == '.' || n.is_alphanumeric() || n == '_'),
            Some(c) => !(c.is_alphanumeric() || matches!(c, '_' | '-' | '/')),
        };
        if left_ok && right_ok {
            return true;
        }
        search_start = start + 1;
        while search_start < tbytes.len() && !title_norm.is_char_boundary(search_start) {
            search_start += 1;
        }
    }
    false
}

pub(super) fn filter_revoked_rows_by_semantics(
    raw_query: &str,
    embedder: &dyn crate::tensor::Embedder,
    query_vec: &[f32],
    revoked_rows: Vec<crate::schema::NodeRecord>,
    cache: Option<&super::QueryLruCache>,
) -> Vec<crate::schema::NodeRecord> {
    if !embedder.is_neural_e5() || raw_query.trim().is_empty() || revoked_rows.is_empty() {
        return revoked_rows;
    }
    let code_words: Vec<String> = raw_query
        .split_whitespace()
        .map(|w| {
            // Preserve leading `.` for dotfiles (`.env`) while trimming sentence-ending `.` and
            // surrounding wrappers (`PolicyControls`., `(PolicyControls).`, `[CORTEX-OS]`).
            w.trim_start_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '{' | '}' | '*' | ',' | ':' | ';' | '"' | '\'' | '`'
                        | '!' | '?'
                )
            })
            .trim_end_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '[' | ']' | '{' | '}' | '*' | ',' | ':' | ';' | '"' | '\'' | '`'
                        | '!' | '?' | '.'
                )
            })
        })
        .filter(|w| is_revoked_title_bypass_code_word(w))
        .map(crate::util::normalize_unicode_lower)
        .collect();

    revoked_rows
        .into_iter()
        .filter(|r| {
            if query_explicitly_mentions_uid(raw_query, &r.uid) {
                return true;
            }
            if !code_words.is_empty()
                && code_words
                    .iter()
                    .any(|cw| title_contains_code_token_on_boundaries(&r.title, cw))
            {
                return true;
            }
            let sim = if let Some(lru) = cache {
                let doc_vec = lru.get_or_embed_revoked_passage(r, embedder, query_vec.len());
                crate::tensor::cosine_similarity(query_vec, &doc_vec)
            } else {
                let doc_vec = embedder.embed_passage(&r.title, &r.body);
                crate::tensor::cosine_similarity(query_vec, &doc_vec)
            };
            sim >= RECALL_NEURAL_REVOKED_MIN_COSINE
        })
        .collect()
}

/// Lowercase `tok` into `buf` with Unicode-aware semantics (preserving context-dependent Greek
/// `Final_Sigma` `Σ -> ς` and normalizing Turkish `'İ'` (`U+0130`) cleanly to `'i'` without
/// stray combining dot `U+0307` while avoiding per-token heap allocations).
#[inline]
pub(crate) fn lower_token_into(tok: &str, buf: &mut String) {
    buf.clear();
    if !tok.contains('Σ') {
        for ch in tok.chars() {
            if ch == '\u{0130}' {
                buf.push('i');
                continue;
            }
            for lc in ch.to_lowercase() {
                buf.push(lc);
            }
        }
    } else if !tok.contains('\u{0130}') {
        buf.push_str(&tok.to_lowercase());
    } else {
        buf.push_str(&tok.replace('\u{0130}', "i").to_lowercase());
    }
}

/// Returns `true` when `raw_query` explicitly cites `uid` on non-identifier token boundaries
/// (case-insensitive, preventing `"ADR-10"` from falsely matching `"ADR-1"`).
pub(crate) fn query_explicitly_mentions_uid(raw_query: &str, uid: &str) -> bool {
    let uid_low = uid.trim().to_ascii_lowercase();
    if uid_low.len() < 3 {
        return false;
    }
    let query_low = raw_query.to_ascii_lowercase();
    let qbytes = query_low.as_bytes();
    let mut search_start = 0usize;
    while let Some(rel) = query_low[search_start..].find(&uid_low) {
        let start = search_start + rel;
        let end = start + uid_low.len();
        let left_ok = start == 0
            || !query_low[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-');
        let right_ok = end == qbytes.len()
            || !query_low[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '-');
        if left_ok && right_ok {
            return true;
        }
        search_start = start + 1;
        while search_start < qbytes.len() && !query_low.is_char_boundary(search_start) {
            search_start += 1;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(super) fn filter_fts_hits_by_corpus_idf_and_semantics(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    raw_query: &str,
    is_neural_e5: bool,
    query_vec: &[f32],
    vec_uid_set: &HashSet<&str>,
    fts_hits: Vec<FtsSearchHit>,
) -> Vec<FtsSearchHit> {
    if fts_hits.is_empty() {
        return fts_hits;
    }

    let mut query_tokens: Vec<String> = Vec::new();
    let mut code_query_tokens: HashSet<String> = HashSet::new();
    let mut acronym_query_tokens: HashSet<String> = HashSet::new();
    for raw_word in raw_query.split_whitespace() {
        for tok in raw_word.split(|c: char| !c.is_alphanumeric() && c != '_') {
            let char_len = tok.chars().count();
            if char_len < 3 {
                continue;
            }
            let upper = tok.to_ascii_uppercase();
            if matches!(upper.as_str(), "AND" | "OR" | "NOT" | "NEAR") {
                continue;
            }
            // Only mark tokens that are THEMSELVES directly code-shaped (`_`, CamelCase, or
            // alnum+digit) so hyphenated English (`human-readable`) or generic path segments
            // (`src/time/format.rs`, `src/utils/helper.rs`) never bypass the neural cosine floor
            // or long-prose gating (`Step 5` Round-2 B3-1).
            let tok_is_direct_code = tok.contains('_')
                || (tok.chars().any(|c| c.is_ascii_digit())
                    && tok.chars().any(|c| c.is_ascii_alphabetic()))
                || (tok.chars().any(char::is_lowercase)
                    && tok.chars().skip(1).any(char::is_uppercase));
            let tok_is_acronym = (3..=6).contains(&char_len)
                && tok.chars().any(|c| c.is_ascii_uppercase())
                && tok
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
            let mut low_buf = String::with_capacity(tok.len());
            lower_token_into(tok, &mut low_buf);
            let low = low_buf;
            if tok_is_direct_code {
                code_query_tokens.insert(low.clone());
            }
            if tok_is_acronym {
                acronym_query_tokens.insert(low.clone());
            }
            if !query_tokens.contains(&low) {
                query_tokens.push(low);
            }
        }
    }
    if query_tokens.len() < 2 {
        return fts_hits;
    }

    let live_nodes = super::collect_live_namespace_nodes(snap, namespace, effective_egress);
    let total_docs = live_nodes.len();

    let query_token_set: HashSet<&str> = query_tokens.iter().map(String::as_str).collect();
    let mut df: HashMap<&str, usize> = HashMap::with_capacity(query_tokens.len());
    let mut lower_buf = String::with_capacity(64);
    let mut matched_in_doc: HashSet<&str> = HashSet::with_capacity(query_tokens.len());
    for node in &live_nodes {
        matched_in_doc.clear();
        for tok in node
            .title
            .split(|c: char| !c.is_alphanumeric() && c != '_')
            .chain(node.body.split(|c: char| !c.is_alphanumeric() && c != '_'))
        {
            if tok.chars().count() < 3 {
                continue;
            }
            lower_token_into(tok, &mut lower_buf);
            if let Some(&qt) = query_token_set.get(lower_buf.as_str())
                && matched_in_doc.insert(qt)
                && matched_in_doc.len() == query_token_set.len()
            {
                break;
            }
        }
        for &qt in &matched_in_doc {
            *df.entry(qt).or_insert(0) += 1;
        }
    }

    // Tightened corpus-DF ceiling (`<= 40%` for code/long `>= 6`-char tokens, `<= 30%` for short
    // 4..=5-char prose tokens when `total_docs >= 6`, `< 60%` for 4..5 docs, and ALL-CAPS acronym
    // guard at len 3) so generic short words (`time`, `tests`, `unit`, `src`, `add`) never defeat
    // OOD abstention (`P1.2` / `DF-Q11` / `Step 5` Round 2).
    let discriminative: HashSet<&str> = query_tokens
        .iter()
        .filter(|qt| {
            let doc_freq = df.get(qt.as_str()).copied().unwrap_or(0);
            let char_len = qt.chars().count();
            let is_code = code_query_tokens.contains(qt.as_str());
            let is_acronym = acronym_query_tokens.contains(qt.as_str());
            let rare_enough = if total_docs >= 6 {
                if is_code || char_len >= 6 {
                    doc_freq * 5 <= total_docs * 2
                } else {
                    doc_freq * 10 <= total_docs * 3
                }
            } else if total_docs >= 4 {
                doc_freq * 5 < total_docs * 3
            } else {
                true
            };
            let len_ok = char_len >= 4
                || is_code
                || (char_len == 3 && is_acronym && (total_docs < 4 || doc_freq * 4 <= total_docs));
            rare_enough && len_ok
        })
        .map(String::as_str)
        .collect();

    let len4_query_tokens: Vec<&str> = query_tokens
        .iter()
        .filter(|qt| qt.chars().count() >= 4)
        .map(String::as_str)
        .collect();
    let total_len4_query = len4_query_tokens.len();

    if discriminative.is_empty() && total_len4_query < 2 {
        return Vec::new();
    }

    let ultra_rare_long_set: HashSet<&str> = if total_docs >= 6 {
        discriminative
            .iter()
            .copied()
            .filter(|qt| {
                qt.chars().count() >= 7 && df.get(qt).copied().unwrap_or(0) * 5 <= total_docs
            })
            .collect()
    } else {
        HashSet::new()
    };

    let long_prose_query = query_tokens.len() >= 6;
    let mut title_matched: HashSet<&str> = HashSet::with_capacity(query_tokens.len());
    let mut h3_matched: HashSet<&str> = HashSet::with_capacity(query_tokens.len());
    let mut body_matched: HashMap<&str, usize> = HashMap::with_capacity(query_tokens.len());
    let mut line_ultra_rare: HashSet<&str> = HashSet::with_capacity(ultra_rare_long_set.len());
    let mut tok_buf = String::with_capacity(64);
    struct ScoredFtsHit {
        hit: FtsSearchHit,
        explicit_uid: bool,
        homogeneous_majority: bool,
        ultra_rare_same_line_pair: bool,
        rare_code_matches: usize,
        disc_title_matches: usize,
        dominant_heading_disc_matches: usize,
        disc_matches: usize,
        hit_max_idf: f64,
        weighted_idf_score: f64,
    }

    let mut scored: Vec<ScoredFtsHit> = Vec::with_capacity(fts_hits.len());
    for hit in fts_hits {
        let explicit_uid = query_explicitly_mentions_uid(raw_query, &hit.node.uid);

        title_matched.clear();
        h3_matched.clear();
        body_matched.clear();
        for tok in hit
            .node
            .title
            .split(|c: char| !c.is_alphanumeric() && c != '_')
        {
            if tok.chars().count() < 3 {
                continue;
            }
            lower_token_into(tok, &mut tok_buf);
            if let Some(&qt) = query_token_set.get(tok_buf.as_str())
                && title_matched.insert(qt)
                && title_matched.len() == query_token_set.len()
            {
                break;
            }
        }

        // Single fenced-code-block-aware pass over `hit.node.body`:
        // 1. Collects `### ` headings inside `## Decision` into `h3_matched` (ignoring fenced
        //    code blocks, `## Context`, `## Alternatives Considered`, and `## Steelman Coverage`).
        // 2. Counts per-token occurrences in `body_matched` (for `dominant_heading_disc_matches`).
        // 3. Detects co-occurrence of >= 2 distinct ultra-rare (`<= 20%` DF, len >= 7) query
        //    tokens on the same non-table, non-fenced, non-metadata prose line.
        let mut in_decision = false;
        let mut in_steelman = false;
        let mut fence_state: Option<(u8, usize)> = None;
        let mut ultra_rare_same_line_pair = false;
        for line in hit.node.body.lines() {
            let trimmed = line.trim();
            let first_b = trimmed.as_bytes().first().copied();
            if let Some((f_char, f_len)) = fence_state {
                if first_b == Some(f_char) {
                    let run = trimmed.bytes().take_while(|&b| b == f_char).count();
                    if run >= f_len && trimmed[run..].trim().is_empty() {
                        fence_state = None;
                    }
                }
            } else if matches!(first_b, Some(b'`') | Some(b'~')) {
                let f_char = first_b.unwrap();
                let run = trimmed.bytes().take_while(|&b| b == f_char).count();
                if run >= 3 && (f_char == b'~' || !trimmed[run..].contains('`')) {
                    fence_state = Some((f_char, run));
                }
            }

            let in_fence = fence_state.is_some();
            if !in_fence && let Some(h2) = trimmed.strip_prefix("## ") {
                let h2_t = h2.trim();
                in_decision = h2_t.eq_ignore_ascii_case("decision");
                in_steelman = h2_t.eq_ignore_ascii_case("steelman coverage");
            }
            if in_steelman {
                continue;
            }
            let is_decision_h3 = !in_fence && in_decision && trimmed.starts_with("### ");
            let check_same_line_ultra_rare = !ultra_rare_same_line_pair
                && ultra_rare_long_set.len() >= 2
                && !in_fence
                && !trimmed.starts_with('|')
                && !trimmed.starts_with("path_globs:")
                && !trimmed.starts_with("risk_tags:")
                && !trimmed.contains("Scope boundary:");
            if check_same_line_ultra_rare {
                line_ultra_rare.clear();
            }

            for tok in line.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if tok.chars().count() < 3 {
                    continue;
                }
                lower_token_into(tok, &mut tok_buf);
                if let Some(&qt) = query_token_set.get(tok_buf.as_str()) {
                    *body_matched.entry(qt).or_insert(0) += 1;
                    if is_decision_h3 {
                        h3_matched.insert(qt);
                    }
                    if check_same_line_ultra_rare && ultra_rare_long_set.contains(qt) {
                        line_ultra_rare.insert(qt);
                        if line_ultra_rare.len() >= 2 {
                            ultra_rare_same_line_pair = true;
                        }
                    }
                }
            }
        }

        let mut disc_matches = 0usize;
        let mut disc_title_matches = 0usize;
        let mut specific_title_disc_matches = 0usize;
        let mut dominant_heading_disc_matches = 0usize;
        let mut long_title_disc_matches = 0usize;
        let mut rare_code_matches = 0usize;
        let mut raw_idf_sum = 0.0f64;
        let mut hit_max_idf = 0.0f64;
        let mut weighted_idf_score = 0.0f64;
        for qt_owned in &query_tokens {
            let qt = qt_owned.as_str();
            if !discriminative.contains(qt) {
                continue;
            }
            let in_primary_title = title_matched.contains(qt);
            let in_any_heading = in_primary_title || h3_matched.contains(qt);
            let body_tf = body_matched.get(qt).copied().unwrap_or(0);
            if in_any_heading || body_tf > 0 {
                let tok_df = df.get(qt).copied().unwrap_or(0);
                let tok_len = qt.chars().count();
                let is_code_tok = code_query_tokens.contains(qt);
                let is_acronym_tok = acronym_query_tokens.contains(qt);
                let is_specific = tok_len >= 5 || is_code_tok || is_acronym_tok;
                let tok_norm_idf = normalized_corpus_idf(tok_df, total_docs);
                let is_rare_code = is_code_tok
                    && (total_docs < 4
                        || (total_docs < 6 && tok_df <= 1)
                        || (total_docs >= 6 && tok_norm_idf >= RARE_CODE_MIN_NORM_IDF));
                disc_matches += 1;
                if in_primary_title {
                    disc_title_matches += 1;
                    if is_specific {
                        specific_title_disc_matches += 1;
                    }
                    if tok_len >= 7 && tok_df * 4 <= total_docs {
                        long_title_disc_matches += 1;
                    }
                }
                let is_dominant_heading = in_any_heading && is_specific && body_tf >= 10;
                if is_dominant_heading {
                    dominant_heading_disc_matches += 1;
                }
                if is_rare_code {
                    rare_code_matches += 1;
                }
                raw_idf_sum += tok_norm_idf;
                if tok_norm_idf > hit_max_idf {
                    hit_max_idf = tok_norm_idf;
                }
                let role_mult = if in_primary_title {
                    1.50
                } else if is_rare_code {
                    1.35
                } else if is_dominant_heading {
                    1.25
                } else {
                    1.0
                };
                let tf_factor = 1.0 + 0.20 * (body_tf.clamp(1, 16) as f64).ln();
                weighted_idf_score += tok_norm_idf * role_mult * tf_factor;
            }
        }

        // Neural secondary cosine floor on FTS-only hits: only genuinely rare code tokens
        // (`rare_code_matches > 0`) bypass `0.835`, so semi-ubiquitous workspace identifiers
        // (`POLICY_TAMPER_DETECTED`, `_genesis`, `O_NOFOLLOW`) cannot flood unrelated ADRs past
        // semantic gating.
        if is_neural_e5
            && !explicit_uid
            && rare_code_matches == 0
            && !vec_uid_set.contains(hit.node.uid.as_str())
            && let Some(sim) = snapshot_cosine_for_uid(snap, query_vec, namespace, &hit.node.uid)
            && sim < RECALL_NEURAL_FTS_SECONDARY_COSINE
        {
            continue;
        }

        let homogeneous_majority_match = if discriminative.is_empty() && total_len4_query >= 2 {
            let len4_matches = len4_query_tokens
                .iter()
                .filter(|&&qt| title_matched.contains(qt) || body_matched.contains_key(qt))
                .count();
            let len4_title_matches = len4_query_tokens
                .iter()
                .filter(|&&qt| title_matched.contains(qt))
                .count();
            let has_long_or_code_match = len4_query_tokens.iter().any(|&qt| {
                (qt.chars().count() >= 7 || code_query_tokens.contains(qt))
                    && (title_matched.contains(qt) || body_matched.contains_key(qt))
            });
            len4_matches >= 2
                && len4_matches * 2 >= total_len4_query
                && has_long_or_code_match
                && (len4_title_matches >= 2
                    || (len4_title_matches >= 1 && len4_matches == total_len4_query))
        } else {
            false
        };
        let admitted = if explicit_uid || homogeneous_majority_match {
            true
        } else if query_tokens.len() == 2 {
            disc_matches >= 2 || disc_title_matches >= 1 || rare_code_matches >= 1
        } else if long_prose_query {
            rare_code_matches >= 1
                || (disc_matches >= 3
                    && (total_docs < 6 || hit_max_idf >= 0.45 || raw_idf_sum >= 1.35))
                || (specific_title_disc_matches >= 1 && disc_matches >= 2)
                || dominant_heading_disc_matches >= 1
                || long_title_disc_matches >= 1
                || ultra_rare_same_line_pair
        } else if total_docs < 4 {
            let matched_len4 = len4_query_tokens
                .iter()
                .filter(|&&qt| {
                    title_matched.contains(qt)
                        || h3_matched.contains(qt)
                        || body_matched.contains_key(qt)
                })
                .count();
            rare_code_matches >= 1 || disc_title_matches >= 1 || matched_len4 >= 2
        } else if total_docs >= 6 {
            rare_code_matches >= 1
                || disc_title_matches >= 1
                || disc_matches >= 2
                || (disc_matches >= 1 && hit_max_idf >= RARE_CODE_MIN_NORM_IDF)
        } else {
            disc_matches >= 1
        };
        if admitted {
            scored.push(ScoredFtsHit {
                hit,
                explicit_uid,
                homogeneous_majority: homogeneous_majority_match,
                ultra_rare_same_line_pair,
                rare_code_matches,
                disc_title_matches,
                dominant_heading_disc_matches,
                disc_matches,
                hit_max_idf,
                weighted_idf_score,
            });
        }
    }

    // Relative-to-top-hit corpus-IDF tail pruning + IDF-prioritized re-ranking: drops
    // generic-collision tail ADRs (stopping later-turn session-dedup bleed & keeping them out of
    // `fts_uid_set` / 2-hop graph seeds) while capping the floor at `1.60` and preserving
    // `ultra_rare_same_line_pair` / strong multi-token body hits so secondary multi-ADR targets are
    // never evicted by an unusually high-scoring ADR #1.
    if total_docs >= 6 && scored.len() >= 2 {
        let best_idf_score = scored
            .iter()
            .map(|s| s.weighted_idf_score)
            .fold(0.0f64, f64::max);
        if best_idf_score >= 1.50 {
            let floor = (best_idf_score * 0.35).min(1.60);
            scored.retain(|s| {
                s.explicit_uid
                    || s.homogeneous_majority
                    || s.ultra_rare_same_line_pair
                    || s.rare_code_matches > 0
                    || s.disc_title_matches > 0
                    || s.dominant_heading_disc_matches > 0
                    || (s.hit_max_idf >= 0.70 && s.disc_matches >= 2)
                    || s.weighted_idf_score >= floor
            });
        }
        scored.sort_by(|a, b| {
            b.explicit_uid
                .cmp(&a.explicit_uid)
                .then_with(|| b.weighted_idf_score.total_cmp(&a.weighted_idf_score))
                .then_with(|| a.hit.bm25_score.total_cmp(&b.hit.bm25_score))
                .then_with(|| a.hit.node.uid.cmp(&b.hit.node.uid))
        });
    }

    scored.into_iter().map(|s| s.hit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rcu::IndexedNode;
    use crate::schema::{
        EpistemicStatus, NodeRecord, NodeType, Reversibility, Sensitivity, StageStatus,
    };
    use crate::tensor::Embedder;

    struct StubNeuralEmbedder;
    impl Embedder for StubNeuralEmbedder {
        fn model_id(&self) -> &str {
            "stub-neural-e5"
        }
        fn is_neural_e5(&self) -> bool {
            true
        }
        fn embed_query(&self, _query: &str) -> Vec<f32> {
            vec![1.0, 0.0, 0.0, 0.0]
        }
        fn embed_passage(&self, title: &str, _body: &str) -> Vec<f32> {
            if title.contains("Memcached") {
                vec![0.95, 0.31225, 0.0, 0.0]
            } else {
                vec![0.50, 0.866025, 0.0, 0.0]
            }
        }
    }

    fn mk_revoked(uid: &str, title: &str, body: &str) -> NodeRecord {
        NodeRecord {
            rowid_id: 1,
            uid: uid.to_string(),
            namespace: "ws:test".to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Deprecated,
            sensitivity: Sensitivity::Public,
            model_id: "stub-neural-e5".to_string(),
            rev_seq: 1,
            wal_seq: 1,
            valid_from: "2026-12-01".to_string(),
            valid_until: None,
            origin_trace_id: None,
            review_horizon_days: 180,
            change_reason: None,
            created_at: "2026-12-01T00:00:00Z".to_string(),
            updated_at: "2026-12-01T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn df_q20a_neural_revoked_semantic_floor_filters_unrelated_fts_noise_and_preserves_uid_and_relevant()
     {
        let emb = StubNeuralEmbedder;
        let qv = emb.embed_query("ignored");
        let rows = vec![
            mk_revoked(
                "DEC-49AF277CBD37",
                "CORTEX-OS Umbrella Drift Policy",
                "Avoid bundling unrelated axes; debounced false positives excluded.",
            ),
            mk_revoked(
                "DEC-MEMCACHED-01",
                "Legacy Memcached Session Ring",
                "Revoked shared Memcached session ring.",
            ),
        ];

        // Unrelated SCIP status query with `debounced=false` must drop DEC-49AF277CBD37 while keeping high-cosine match.
        let filtered = filter_revoked_rows_by_semantics(
            "cortex scip: OK (symbols=115806, debounced=false) tell me about DF-Q2",
            &emb,
            &qv,
            rows.clone(),
            None,
        );
        let uids: Vec<&str> = filtered.iter().map(|r| r.uid.as_str()).collect();
        assert_eq!(uids, vec!["DEC-MEMCACHED-01"]);

        // Explicit UID mention bypasses the neural cosine floor.
        let uid_cited = filter_revoked_rows_by_semantics(
            "Explain why DEC-49AF277CBD37 was deprecated",
            &emb,
            &qv,
            rows.clone(),
            None,
        );
        assert!(uid_cited.iter().any(|r| r.uid == "DEC-49AF277CBD37"));

        // Code-shaped token matching `title` (`CORTEX-OS`) bypasses the neural cosine floor.
        let code_title = filter_revoked_rows_by_semantics(
            "Inspect CORTEX-OS policy history",
            &emb,
            &qv,
            rows,
            None,
        );
        assert!(code_title.iter().any(|r| r.uid == "DEC-49AF277CBD37"));
    }

    #[test]
    fn step2_revoked_embedding_cache_eliminates_repeat_embeds_and_isolates_tenant_model_and_body_mutations()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingNeuralEmbedder {
            model: &'static str,
            passage_calls: AtomicUsize,
        }
        impl Embedder for CountingNeuralEmbedder {
            fn model_id(&self) -> &str {
                self.model
            }
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn embed_query(&self, _query: &str) -> Vec<f32> {
                vec![1.0, 0.0, 0.0, 0.0]
            }
            fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
                self.passage_calls.fetch_add(1, Ordering::Relaxed);
                if title.contains("Memcached") || body.contains("mutated-match") {
                    vec![0.95, 0.31225, 0.0, 0.0]
                } else {
                    vec![0.50, 0.866025, 0.0, 0.0]
                }
            }
        }

        let cache = super::super::QueryLruCache::new(32);
        let emb_v1 = CountingNeuralEmbedder {
            model: "e5-v1",
            passage_calls: AtomicUsize::new(0),
        };
        let qv = emb_v1.embed_query("q");
        let r1 = mk_revoked("DEC-REV-1", "Umbrella Policy", "First body");
        let r2 = mk_revoked("DEC-REV-2", "Legacy Memcached Ring", "Second body");

        // 1. Cold pass embeds both revoked rows (2 calls).
        let out1 = filter_revoked_rows_by_semantics(
            "first unrelated prompt",
            &emb_v1,
            &qv,
            vec![r1.clone(), r2.clone()],
            Some(&cache),
        );
        assert_eq!(out1.len(), 1);
        assert_eq!(emb_v1.passage_calls.load(Ordering::Relaxed), 2);

        // 2. Different query with same revoked rows hits cache (0 new passage embeds!).
        let out2 = filter_revoked_rows_by_semantics(
            "second completely different prompt",
            &emb_v1,
            &qv,
            vec![r1.clone(), r2.clone()],
            Some(&cache),
        );
        assert_eq!(out2.len(), 1);
        assert_eq!(emb_v1.passage_calls.load(Ordering::Relaxed), 2);

        // 3. Raw SQL body mutation with unchanged rev_seq/wal_seq invalidates via content_hash!
        let mut r1_mut = r1.clone();
        r1_mut.body = "mutated-match body".to_string();
        let out3 = filter_revoked_rows_by_semantics(
            "third prompt",
            &emb_v1,
            &qv,
            vec![r1_mut],
            Some(&cache),
        );
        assert_eq!(out3.len(), 1, "mutated body must re-embed and match");
        assert_eq!(emb_v1.passage_calls.load(Ordering::Relaxed), 3);

        // 4. Different namespace isolates cache entries cleanly.
        let mut r1_other_ns = r1.clone();
        r1_other_ns.namespace = "ws:other".to_string();
        let _ = filter_revoked_rows_by_semantics(
            "fourth prompt",
            &emb_v1,
            &qv,
            vec![r1_other_ns],
            Some(&cache),
        );
        assert_eq!(emb_v1.passage_calls.load(Ordering::Relaxed), 4);

        // 5. Different model_id isolates cache entries cleanly.
        let emb_v2 = CountingNeuralEmbedder {
            model: "e5-v2",
            passage_calls: AtomicUsize::new(0),
        };
        let _ = filter_revoked_rows_by_semantics(
            "fifth prompt",
            &emb_v2,
            &qv,
            vec![r1.clone()],
            Some(&cache),
        );
        assert_eq!(emb_v2.passage_calls.load(Ordering::Relaxed), 1);

        // 6. Length-prefixed content hash distinguishes NUL-shifted title/body splits.
        let mut r_nul_a = r1.clone();
        r_nul_a.title = "a\0b".to_string();
        r_nul_a.body = "c".to_string();
        let mut r_nul_b = r1;
        r_nul_b.title = "a".to_string();
        r_nul_b.body = "b\0c".to_string();
        let _ = filter_revoked_rows_by_semantics(
            "nul split a",
            &emb_v2,
            &qv,
            vec![r_nul_a, r_nul_b],
            Some(&cache),
        );
        assert_eq!(
            emb_v2.passage_calls.load(Ordering::Relaxed),
            3,
            "length-prefixed content hash must not collide on embedded NUL boundaries"
        );

        // 7. Greek Final_Sigma (`Σ -> ς`) lowercasing parity with `str::to_lowercase()`.
        let mut buf = String::new();
        lower_token_into("ΛΟΓΟΣ", &mut buf);
        assert_eq!(buf, "ΛΟΓΟΣ".to_lowercase());
        assert_eq!(buf, "λογος");
    }

    fn mk_indexed_node(rowid_id: i64, uid: &str, ns: &str, title: &str, body: &str) -> IndexedNode {
        IndexedNode {
            rowid_id,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Rule,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Public,
            model_id: "stub-neural-e5".to_string(),
            wal_seq: rowid_id.max(1) as u64,
            valid_from: "2026-12-01".to_string(),
            review_horizon_days: 180,
        }
    }

    fn unit_vec_with_cos(cos: f32) -> Vec<f32> {
        let mut v = vec![0.0f32; crate::tensor::E5_HIDDEN_SIZE];
        v[0] = cos;
        v[1] = (1.0f32 - cos * cos).max(0.0).sqrt();
        v
    }

    #[test]
    fn df314_23_cold_start_1_to_3_docs_blocks_ood_and_enforces_neural_floor_while_keeping_valid_recall()
     {
        use crate::rcu::RcuIndex;

        let ns = "ws:df314-23-cold";
        let qv = unit_vec_with_cos(1.0);
        let empty_vec_uids: HashSet<&str> = HashSet::new();

        let seed_nodes = [
            (
                "RULE-MIGRATE",
                "Database Migration Safety",
                "Never drop columns without a verified rollback script or calling run_migration_raw safely.",
                0.72f32, // below 0.835 neural secondary floor
            ),
            (
                "RULE-TLS-PIN",
                "Mutual TLS Pinning",
                "Verify certificate rotation windows before accepting upstream traffic.",
                0.91f32, // above 0.835 neural secondary floor
            ),
            (
                "RULE-QUEUE-CAP",
                "Bounded Worker Queue",
                "Cap background job queues to avoid memory exhaustion during traffic spikes.",
                0.70f32,
            ),
        ];

        for doc_count in 1..=3usize {
            let rcu = RcuIndex::new("stub-neural-e5");
            for (idx, (uid, title, body, cos)) in seed_nodes.iter().take(doc_count).enumerate() {
                let node = mk_indexed_node((idx + 1) as i64, uid, ns, title, body);
                rcu.upsert_node(None, node, unit_vec_with_cos(*cos), "2026-12-06T00:00:00Z")
                    .expect("upsert cold-start node");
            }
            let snap = rcu.load_snapshot();
            let migrate_hit = FtsSearchHit {
                node: mk_indexed_node(1, seed_nodes[0].0, ns, seed_nodes[0].1, seed_nodes[0].2),
                bm25_score: -1.5,
            };

            // 1. Cold-start 3-, 4-, 5-, and 6-word OOD prompts with single-word OR body hit (`script`)
            //    MUST abstain even under non-neural deterministic mode (`DF-314-23`, zero static lexicons).
            for ood_prompt in [
                "check script output",
                "please review script formatting",
                "help debug this bash script",
                "can you help debug this random bash script today",
            ] {
                let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                    &snap,
                    ns,
                    "cloud_llm",
                    ood_prompt,
                    false,
                    &qv,
                    &empty_vec_uids,
                    vec![migrate_hit.clone()],
                );
                assert!(
                    kept.is_empty(),
                    "doc_count={doc_count}: single-word OR OOD prompt `{ood_prompt}` must abstain, got {:?}",
                    kept.iter().map(|h| &h.node.uid).collect::<Vec<_>>()
                );
            }

            // 2. Valid non-neural cold-start recalls survive via explicit UID, code token, title match,
            //    or >= 2 distinct >= 4-char body tokens.
            for valid_prompt in [
                "explain RULE-MIGRATE rationale",
                "calling run_migration_raw directly",
                "check migration guidelines",
                "verify rollback script columns",
            ] {
                let kept = filter_fts_hits_by_corpus_idf_and_semantics(
                    &snap,
                    ns,
                    "cloud_llm",
                    valid_prompt,
                    false,
                    &qv,
                    &empty_vec_uids,
                    vec![migrate_hit.clone()],
                );
                assert_eq!(
                    kept.len(),
                    1,
                    "doc_count={doc_count}: valid recall `{valid_prompt}` must survive"
                );
            }

            // 3. Under neural E5 (`is_neural_e5 == true`), cold-start < 4 docs ALWAYS enforces the
            //    0.835 secondary cosine floor on FTS-only hits (even with title / >=2-token overlap),
            //    while explicit UID and code tokens still bypass cleanly.
            let neural_blocked = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap,
                ns,
                "cloud_llm",
                "verify rollback script columns",
                true,
                &qv,
                &empty_vec_uids,
                vec![migrate_hit.clone()],
            );
            assert!(
                neural_blocked.is_empty(),
                "doc_count={doc_count}: neural secondary cosine floor (0.835) must reject 0.72 FTS-only hit"
            );

            let neural_uid_bypass = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap,
                ns,
                "cloud_llm",
                "explain RULE-MIGRATE details",
                true,
                &qv,
                &empty_vec_uids,
                vec![migrate_hit.clone()],
            );
            assert_eq!(neural_uid_bypass.len(), 1);

            let neural_code_bypass = filter_fts_hits_by_corpus_idf_and_semantics(
                &snap,
                ns,
                "cloud_llm",
                "inspect run_migration_raw helper",
                true,
                &qv,
                &empty_vec_uids,
                vec![migrate_hit],
            );
            assert_eq!(neural_code_bypass.len(), 1);

            if doc_count >= 2 {
                let tls_hit = FtsSearchHit {
                    node: mk_indexed_node(2, seed_nodes[1].0, ns, seed_nodes[1].1, seed_nodes[1].2),
                    bm25_score: -1.2,
                };
                let neural_high_cos = filter_fts_hits_by_corpus_idf_and_semantics(
                    &snap,
                    ns,
                    "cloud_llm",
                    "certificate rotation windows",
                    true,
                    &qv,
                    &empty_vec_uids,
                    vec![tls_hit],
                );
                assert_eq!(
                    neural_high_cos.len(),
                    1,
                    "doc_count={doc_count}: high-cosine (0.91 >= 0.835) FTS hit must survive"
                );
            }
        }
    }

    #[test]
    fn df314_23_full_live_namespace_df_aggregates_deterministically_beyond_256_docs() {
        use crate::rcu::RcuIndex;

        let ns = "ws:df314-23-full-df";
        let rcu = RcuIndex::new("stub-neural-e5");
        let unit = unit_vec_with_cos(0.95);

        // Seed 270 live nodes (> legacy 256-doc cap). Place `"workflow"` in 102 of the first 256
        // docs (102/256 = 39.84% <= 40% ceiling) PLUS all 14 remaining docs 256..270 (total
        // 116/270 = 42.96% > 40% ceiling). Full-namespace DF must classify `"workflow"` as
        // non-discriminative deterministically instead of truncating at 256.
        let mut target_node = None;
        for i in 0..270usize {
            let has_workflow = !(102..256).contains(&i);
            let body = if has_workflow {
                format!("Standard workflow checklist item {i} for workspace verification.")
            } else {
                format!("Isolated storage invariant {i} for schema integrity.")
            };
            let node = mk_indexed_node(
                (i + 1) as i64,
                &format!("NODE-{i:03}"),
                ns,
                &format!("Policy Entry {i}"),
                &body,
            );
            if i == 0 {
                target_node = Some(node.clone());
            }
            rcu.upsert_node(None, node, unit.clone(), "2026-12-06T00:00:00Z")
                .expect("upsert node");
        }
        rcu.compact(None).expect("compact 270 nodes");
        let snap = rcu.load_snapshot();

        // 1. FTS filter sees full 270-doc DF: `"workflow"` (116/270 = 42.96% > 40%) is rejected.
        let hit = FtsSearchHit {
            node: target_node.expect("target node"),
            bm25_score: -1.0,
        };
        let empty_vec_uids: HashSet<&str> = HashSet::new();
        let filtered = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            "workflow random unmatched",
            false,
            &unit,
            &empty_vec_uids,
            vec![hit],
        );
        assert!(
            filtered.is_empty(),
            "DF-314-23: full-corpus DF (116/270 > 40%) must filter ubiquitous token beyond 256 docs"
        );

        // 2. Normative rescue corpus DF also counts all 270 live nodes deterministically.
        let ctx = super::super::normative_rescue::build_normative_rescue_corpus_df(
            &snap,
            ns,
            "cloud_llm",
            "workflow checklist",
        );
        assert_eq!(ctx.total_docs, 270);
        assert_eq!(ctx.corpus_df.get("workflow").copied(), Some(116));
    }

    #[test]
    fn fix4b_semi_ubiquitous_code_token_cannot_bypass_long_prose_or_neural_floor_and_idf_reranks() {
        let rcu = crate::rcu::RcuIndex::new("stub-neural-e5");
        let ns = "ns-fix4b";
        let unit = unit_vec_with_cos(1.0);
        let low_sim_vec = unit_vec_with_cos(0.0);
        let high_sim_vec = unit_vec_with_cos(0.92);
        let mut nodes = Vec::new();
        // 20 live nodes:
        // - NODE-000: primary target matching title (`Constitution Hot Sync Digest Rollout Gate`)
        //   + rare code `sync_workspace_constitution_with_digest` -> high weighted_idf_score > 5.0
        //   so uncapped `best * 0.35 > 1.75` and capped `floor = 1.60` are genuinely exercised!
        // - NODE-001..005: 5 other nodes (total 6/20 = 30%, norm_idf = 0.385 < 0.48) with POLICY_TAMPER_DETECTED.
        // - NODE-006: mediocre body-only tail hub matching `rollout` (df=4/20 -> 0.506 >= 0.45) +
        //   `constitution` (df=6/20 -> 0.385) + `digests` (df=6/20 -> 0.385): `hit_max_idf = 0.506 >= 0.45`,
        //   so it PASSES long_prose_query admission (`weighted_idf_score = 1.276`), enters `scored`,
        //   and is genuinely pruned strictly by the relative tail-pruning block (`1.276 < floor = 1.60`)!
        // - NODE-007: secondary legitimate ADR matching title `Rollout` + `digests` (survives via
        //   title match, given better simulated BM25 `-4.5` to verify IDF re-ranking behind NODE-000).
        // - NODE-008: stealth multi-ADR body match (`Turkish` + `English` on the exact same line,
        //   df = 1/20 -> `ultra_rare_same_line_pair = true`, `weighted_idf_score = 1.734`) that MUST
        //   survive even when NODE-000 scores `> 5.5` (where uncapped `best * 0.35 > 1.92 > 1.734`).
        for i in 0..20usize {
            let (title, body, emb) = match i {
                0 => (
                    "Constitution Hot Sync Digest Rollout Gate".to_string(),
                    "Runs sync_workspace_constitution_with_digest and verifies POLICY_TAMPER_DETECTED on mismatch. Handles constitution digests rollout gate.".to_string(),
                    unit.clone(),
                ),
                1..=5 => (
                    format!("Unrelated Governance Control {i}"),
                    format!("Mentions POLICY_TAMPER_DETECTED once alongside generic policy check {i}."),
                    low_sim_vec.clone(),
                ),
                6 => (
                    "Broad Workspace Hub".to_string(),
                    "Mentions constitution digests rollout in passing without rare identifiers.".to_string(),
                    high_sim_vec.clone(),
                ),
                7 => (
                    "Rollout Digest Verification".to_string(),
                    "Verifies constitution rollout digests deterministically.".to_string(),
                    high_sim_vec.clone(),
                ),
                8 => (
                    "Multilingual Extraction Architecture".to_string(),
                    "Applies universal structural prefiltering across Turkish and English prose without lexicons.".to_string(),
                    high_sim_vec.clone(),
                ),
                9 => (
                    "Background Notes 9".to_string(),
                    "Reference notes on constitution digests rollout 9.".to_string(),
                    low_sim_vec.clone(),
                ),
                10..=11 => (
                    format!("Background Notes {i}"),
                    format!("Reference notes on constitution digests {i}."),
                    low_sim_vec.clone(),
                ),
                _ => (
                    format!("Storage Invariant {i}"),
                    format!("Isolated persistence guarantee {i}."),
                    low_sim_vec.clone(),
                ),
            };
            let node = mk_indexed_node((i + 1) as i64, &format!("NODE-{i:03}"), ns, &title, &body);
            nodes.push(node.clone());
            rcu.upsert_node(None, node, emb, "2026-12-11T00:00:00Z")
                .expect("upsert");
        }
        rcu.compact(None).expect("compact");
        let snap = rcu.load_snapshot();

        let query = "investigate constitution digests rollout gate sync_workspace_constitution_with_digest POLICY_TAMPER_DETECTED";
        let empty_vec_uids: HashSet<&str> = HashSet::new();

        // Sanity proof: NODE-006 passes admission on its own (enters `scored` at ~1.28), proving
        // its removal below happens strictly inside the relative tail-pruning block!
        let solo_tail = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            query,
            true,
            &unit,
            &empty_vec_uids,
            vec![FtsSearchHit {
                node: nodes[6].clone(),
                bm25_score: -4.0,
            }],
        );
        assert_eq!(
            solo_tail.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["NODE-006"],
            "NODE-006 must pass admission on its own so the combined run truly exercises tail-pruning"
        );

        let fts_hits = vec![
            FtsSearchHit {
                node: nodes[1].clone(),
                bm25_score: -5.0,
            },
            FtsSearchHit {
                node: nodes[7].clone(),
                bm25_score: -4.5,
            },
            FtsSearchHit {
                node: nodes[6].clone(),
                bm25_score: -4.0,
            },
            FtsSearchHit {
                node: nodes[0].clone(),
                bm25_score: -1.0,
            },
        ];
        let kept_neural = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            query,
            true,
            &unit,
            &empty_vec_uids,
            fts_hits.clone(),
        );
        assert_eq!(
            kept_neural.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["NODE-000", "NODE-007"],
            "NODE-001 & tail-noise NODE-006 must be pruned and NODE-000 must IDF-outrank NODE-007 despite worse BM25"
        );

        let kept_det = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            query,
            false,
            &unit,
            &empty_vec_uids,
            fts_hits,
        );
        assert_eq!(
            kept_det.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["NODE-000", "NODE-007"],
            "deterministic mode must also prune NODE-001/NODE-006 and IDF-rerank NODE-000 ahead of NODE-007"
        );

        // 2. Multi-ADR stealth query: NODE-000 scores > 5.5 (uncapped `best * 0.35 > 1.92 > 1.734`),
        //    proving the `1.60` floor cap + `ultra_rare_same_line_pair` guard genuinely save NODE-008!
        let dual_query = "constitution hot sync digest digests rollout gate sync_workspace_constitution_with_digest Turkish English";
        let dual_hits = vec![
            FtsSearchHit {
                node: nodes[0].clone(),
                bm25_score: -6.0,
            },
            FtsSearchHit {
                node: nodes[8].clone(),
                bm25_score: -2.0,
            },
        ];
        let kept_dual = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            ns,
            "cloud_llm",
            dual_query,
            true,
            &unit,
            &empty_vec_uids,
            dual_hits,
        );
        assert_eq!(
            kept_dual.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["NODE-000", "NODE-008"],
            "secondary stealth ADR (ultra_rare_same_line_pair) must survive tail-pruning against >5.5 top hit"
        );
    }

    #[test]
    fn fix4d_revoked_title_bypass_rejects_hyphenated_prose_and_keeps_allcaps_code() {
        for rejected in [
            "multi-developer",
            "Multi-Developer",
            "Read-Only",
            "Drift-Lock",
            "Fail-Closed",
            "e.g.",
            "i.e.",
            "U.S.",
            "0.84",
            "2026.12",
            "read/write",
            "and/or",
        ] {
            assert!(
                !is_revoked_title_bypass_code_word(rejected),
                "`{rejected}` must NOT qualify as revoked title-bypass code word"
            );
        }
        for rejected in [
            "____",
            "::::",
            "....",
            ".123",
            ".e.g",
        ] {
            assert!(
                !is_revoked_title_bypass_code_word(rejected),
                "`{rejected}` must NOT qualify as revoked title-bypass code word"
            );
        }
        for accepted in [
            "CORTEX-OS",
            "DOC-07",
            ".env",
            ".gitignore",
            ".env.local",
            "my-app.c",
            "policy.lock.json",
            "serve.rs",
            "v1.1",
            "PolicyControls",
            "guardian_watch",
            "crates/cortex-cli/src/serve.rs",
        ] {
            assert!(
                is_revoked_title_bypass_code_word(accepted),
                "`{accepted}` MUST qualify as revoked title-bypass code word"
            );
        }
        assert!(!title_contains_code_token_on_boundaries(
            "Verify policy.lock.json controls",
            "lock.json"
        ));
        assert!(!title_contains_code_token_on_boundaries(
            "Verify libc::getuid guard",
            "libc"
        ));
        assert!(title_contains_code_token_on_boundaries(
            "Verify policy.lock.json controls",
            "policy.lock.json"
        ));
        // Heading `:` and sentence-ending `.` must be valid right boundaries.
        assert!(title_contains_code_token_on_boundaries(
            "ADR-0003: Enforcement vs. Personal ZPD",
            "adr-0003"
        ));
        assert!(title_contains_code_token_on_boundaries(
            "PolicyControls: Governance Enforcement",
            "policycontrols"
        ));
        assert!(title_contains_code_token_on_boundaries(
            "Legacy policy.lock.json.",
            "policy.lock.json"
        ));

        let embedder = StubNeuralEmbedder;
        let qv = embedder.embed_query("query");
        let revoked = vec![NodeRecord {
            rowid_id: 1,
            uid: "DEC-HYPHEN".to_string(),
            namespace: "ns".to_string(),
            node_type: NodeType::Decision,
            title: "Multi-developer PolicyControls: governance enforcement".to_string(),
            body: "Unrelated legacy draft.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Deprecated,
            sensitivity: Sensitivity::Public,
            model_id: "stub-neural-e5".to_string(),
            rev_seq: 1,
            wal_seq: 1,
            valid_from: "2026-01-01T00:00:00Z".to_string(),
            valid_until: None,
            origin_trace_id: None,
            review_horizon_days: 90,
            change_reason: None,
            created_at: "2026-01-01T00:00:00Z".to_string(),
            updated_at: "2026-01-01T00:00:00Z".to_string(),
        }];
        for prose_q in [
            "check multi-developer workflow",
            "Check Multi-Developer workflow",
        ] {
            let kept = filter_revoked_rows_by_semantics(
                prose_q,
                &embedder,
                &qv,
                revoked.clone(),
                None,
            );
            assert!(
                kept.is_empty(),
                "hyphenated prose `{prose_q}` must not bypass revoked neural cosine floor"
            );
        }
        // Trailing `?`, sentence-ending `` `PolicyControls`. ``, and `(PolicyControls).` must match.
        for code_q in [
            "Did we deprecate PolicyControls?",
            "Did we deprecate `PolicyControls`.",
            "See (PolicyControls).",
        ] {
            let kept_code = filter_revoked_rows_by_semantics(
                code_q,
                &embedder,
                &qv,
                revoked.clone(),
                None,
            );
            assert_eq!(kept_code.len(), 1, "code query `{code_q}` must match title");
        }

        // Mixed Greek Final_Sigma + Turkish dotted capital İ lowers cleanly without stray U+0307.
        let mut lbuf = String::new();
        lower_token_into("İstanbul", &mut lbuf);
        assert_eq!(lbuf, "istanbul");
        lower_token_into("ΛΟΓΟΣ_İPTAL", &mut lbuf);
        assert_eq!(lbuf, "λογος_iptal");

        // Dotfile `.env` triggers revoked-title bypass under neural E5.
        let mut dotfile_revoked = revoked.clone();
        dotfile_revoked[0].title = "Block .env reads in sandbox".to_string();
        assert_eq!(
            filter_revoked_rows_by_semantics(
                "Can agents read .env files?",
                &embedder,
                &qv,
                dotfile_revoked,
                None,
            )
            .len(),
            1
        );

        // Explicit UID citation still computes weighted_idf_score so weak collateral FTS noise is pruned.
        let mut nodes = Vec::new();
        for i in 0..8usize {
            let (uid, title, body) = match i {
                0 => (
                    "ADR-0006",
                    "StatelessZeroDb runtime isolation",
                    "Enforce StatelessZeroDb neural isolation and quarantine policy checks.",
                ),
                1 => (
                    "ADR-COLLATERAL",
                    "Unrelated Billing Architecture",
                    "General billing policy checks with one mention of quarantine.",
                ),
                _ => (
                    "ADR-FILLER",
                    "Workspace Policy Standard",
                    "Routine workspace policy checks for governance compliance.",
                ),
            };
            let uid_s = if i >= 2 { format!("ADR-FILLER-{i}") } else { uid.to_string() };
            nodes.push(IndexedNode {
                rowid_id: (i + 1) as i64,
                uid: uid_s,
                namespace: "ns".to_string(),
                node_type: NodeType::Decision,
                title: title.to_string(),
                body: body.to_string(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Sensitivity::Public,
                model_id: "det".to_string(),
                wal_seq: (i + 1) as u64,
                valid_from: "2026-01-01T00:00:00Z".to_string(),
                review_horizon_days: 180,
            });
        }
        let rcu = crate::rcu::RcuIndex::new("det");
        for n in &nodes {
            rcu.upsert_node(None, n.clone(), vec![0.0; 384], "2026-01-01T00:00:00Z")
                .expect("upsert");
        }
        rcu.compact(None).expect("compact");
        let snap = rcu.load_snapshot();
        let mk_fts = |n: &IndexedNode, bm25: f64| FtsSearchHit {
            node: n.clone(),
            bm25_score: bm25,
        };
        let raw_hits = vec![mk_fts(&nodes[0], -5.0), mk_fts(&nodes[1], -1.0)];
        let pruned = filter_fts_hits_by_corpus_idf_and_semantics(
            &snap,
            "ns",
            "cloud_llm",
            "How does ADR-0006 enforce StatelessZeroDb neural isolation quarantine?",
            false,
            &[0.0; 384],
            &HashSet::new(),
            raw_hits,
        );
        assert_eq!(
            pruned.iter().map(|h| h.node.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-0006"],
            "explicit UID hit must still anchor tail-pruning against weak collateral body noise"
        );
    }
}
