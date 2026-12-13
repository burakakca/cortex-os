//! Language-agnostic (`ADR-0008`: zero static stop-word lexicons) FTS tokenization,
//! scale-invariant DF-ratio predicates, Unicode-exact lowercase normalization, and
//! revoked-title code-word boundary matching.

#![forbid(unsafe_code)]

/// Sanitize raw user/agent search input into a safe FTS5 query string (§3.4).
/// Strips FTS5 syntax/operator hazards (`AND`, `OR`, `NOT`, `NEAR`, `()`, `:`, `-`, `+`, `*`, `^`),
/// quotes remaining alphanumeric/`_` tokens, and joins them with `" OR "`.
/// Returns `None` when no valid search tokens remain so the caller skips SQL `MATCH` completely.
pub fn sanitize_fts5_query(raw: &str) -> Option<String> {
    let mut quoted_tokens: Vec<String> = Vec::new();
    let mut current = String::new();

    for ch in raw.chars() {
        if ch.is_alphanumeric() || ch == '_' {
            current.push(ch);
        } else if !current.is_empty() {
            let upper = current.to_ascii_uppercase();
            if !matches!(upper.as_str(), "AND" | "OR" | "NOT" | "NEAR") {
                let escaped = current.replace('"', "\"\"");
                quoted_tokens.push(format!("\"{escaped}\""));
            }
            current.clear();
        }
    }

    if !current.is_empty() {
        let upper = current.to_ascii_uppercase();
        if !matches!(upper.as_str(), "AND" | "OR" | "NOT" | "NEAR") {
            let escaped = current.replace('"', "\"\"");
            quoted_tokens.push(format!("\"{escaped}\""));
        }
    }

    if quoted_tokens.is_empty() {
        None
    } else {
        Some(quoted_tokens.join(" OR "))
    }
}

/// Scale-invariant corpus-DF rarity check (`<= 25%` of active docs).
#[inline]
pub(crate) fn is_rare_df(doc_freq: usize, total_docs: usize) -> bool {
    doc_freq * 4 <= total_docs
}

/// Scale-invariant corpus-DF ultra-rarity check (`<= 10%` of active docs, or `<= 1` doc on
/// small corpora with `>= 6` active docs).
#[inline]
pub(crate) fn is_ultra_rare_df(doc_freq: usize, total_docs: usize) -> bool {
    doc_freq * 10 <= total_docs || (total_docs >= 6 && doc_freq <= 1)
}

/// Normalized corpus IDF in `[0.0, 1.0]`: `ln((N + 1) / (df + 0.5)) / ln(N + 1)`.
#[inline]
pub(crate) fn normalized_corpus_idf(doc_freq: usize, total_docs: usize) -> f64 {
    if total_docs == 0 {
        return 1.0;
    }
    let denom = ((total_docs as f64) + 1.0).ln().max(1e-6);
    let raw = (((total_docs as f64) + 1.0) / ((doc_freq as f64) + 0.5)).ln();
    (raw / denom).clamp(0.0, 1.0)
}

/// Returns `true` when `raw` is a bare `3..=6`-char ASCII ALL-CAPS acronym/identifier
/// (`JWT`, `TLS`, `SQL`, `KMS`, `ZPD`, `RCU`, `SCIP`) excluding FTS5 boolean operators.
pub(super) fn is_bare_all_caps_acronym(raw: &str) -> bool {
    let char_len = raw.chars().count();
    (3..=6).contains(&char_len)
        && raw.chars().any(|c| c.is_ascii_uppercase())
        && raw
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        && !matches!(raw, "AND" | "OR" | "NOT" | "NEAR")
}

/// Returns `true` when `raw` is a genuine code/technical identifier eligible for revoked-title
/// semantic bypass (`_`, `::`, path-like `/`, multi-char dotted code/filename, alnum+digit,
/// `CamelCase`, acronym-`CamelCase` like `HTTPServer`/`SQLite`, ALL-CAPS hyphenated identifier
/// like `CORTEX-OS`, or `3..=6`-char ALL-CAPS technical acronym like `JWT`/`TLS`/`SQL`/`SCIP`),
/// excluding lowercase or Title-Case hyphenated prose (`multi-developer`, `Multi-Developer`,
/// `Read-Only`, `drift-lock`), dotted abbreviations (`e.g.`, `i.e.`, `U.S.`), plurals (`ADRs`),
/// and prose slash pairs (`read/write`, `and/or`).
pub(super) fn is_revoked_title_bypass_code_word(raw: &str) -> bool {
    let char_len = raw.chars().count();
    if char_len < 3 || raw.chars().filter(|c| c.is_alphanumeric()).count() < 2 {
        return false;
    }
    if is_bare_all_caps_acronym(raw) {
        return true;
    }
    let chars: Vec<char> = raw.chars().collect();
    if char_len < 4 {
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
    if chars.iter().any(|c| c.is_alphabetic())
        && chars
            .windows(3)
            .any(|w| w[1] == '.' && w[0].is_alphanumeric() && w[2].is_alphanumeric())
    {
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
    if chars
        .windows(2)
        .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
    {
        return true;
    }
    let lower_count = chars.iter().filter(|c| c.is_ascii_lowercase()).count();
    if char_len >= 5
        && lower_count >= 2
        && chars
            .windows(3)
            .any(|w| w[0].is_ascii_uppercase() && w[1].is_ascii_uppercase() && w[2].is_ascii_lowercase())
    {
        return true;
    }
    raw.contains('-')
        && chars.iter().any(|c| c.is_ascii_uppercase())
        && chars
            .iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '-')
}

/// Boundary match of a code/path/acronym token inside a revoked decision's title, excluding
/// identifier AND path/qualifier continuations (`.`, `/`, `:`) so `"lock.json"` cannot match
/// inside `"policy.lock.json"` and `"libc"` cannot match `"libc::getuid"`, while allowing heading
/// colons (`"PolicyControls: ..."`) and trailing sentence periods (`"Legacy policy.lock.json."`).
/// When `case_sensitive` is `true` (used for bare `3..=6`-char ALL-CAPS acronyms), matches exact
/// casing so emphasized English words (`MUST`, `NEVER`, `ONLY`) cannot match lowercase prose
/// (`must`, `Never`, `only`) while technical acronyms (`JWT`, `SQL`, `TLS`) still match titles.
pub(super) fn title_contains_code_token_on_boundaries_cased(
    title: &str,
    code_word: &str,
    case_sensitive: bool,
) -> bool {
    if code_word.chars().count() < 3 {
        return false;
    }
    let lowered;
    let haystack = if case_sensitive {
        title
    } else {
        lowered = crate::util::normalize_unicode_lower(title);
        lowered.as_str()
    };
    let hbytes = haystack.as_bytes();
    let mut search_start = 0usize;
    let is_left_cont = |c: char| c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | ':');
    while let Some(rel) = haystack[search_start..].find(code_word) {
        let start = search_start + rel;
        let end = start + code_word.len();
        let left_ok = start == 0
            || !haystack[..start]
                .chars()
                .next_back()
                .is_some_and(is_left_cont);
        let mut right_chars = haystack[end..].chars();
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
        while search_start < hbytes.len() && !haystack.is_char_boundary(search_start) {
            search_start += 1;
        }
    }
    false
}

#[cfg(test)]
pub(super) fn title_contains_code_token_on_boundaries(title: &str, code_word_norm: &str) -> bool {
    title_contains_code_token_on_boundaries_cased(title, code_word_norm, false)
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

/// Scan `text` for FTS tokens, preserving leading dotfiles (`.env`, `.ssh`, `.gemini`, `.agents`),
/// standard `>= 3`-char identifier/word runs, and `2..=4`-digit numeric tokens (`78`, `404`).
/// Calls `emit(normalized_tok, is_direct_code, is_acronym, is_pure_num)`. Return `false` from
/// `emit` to stop early.
pub(crate) fn for_each_fts_token(
    text: &str,
    is_query: bool,
    buf: &mut String,
    mut emit: impl FnMut(&str, bool, bool, bool) -> bool,
) {
    let bytes = text.as_bytes();
    let mut start: Option<usize> = None;
    let flush = |start_idx: usize,
                 end_idx: usize,
                 buf: &mut String,
                 emit: &mut dyn FnMut(&str, bool, bool, bool) -> bool|
     -> bool {
        let tok = &text[start_idx..end_idx];
        let char_len = tok.chars().count();
        let is_dotfile = start_idx > 0
            && bytes[start_idx - 1] == b'.'
            && char_len >= 3
            && tok.chars().next().is_some_and(char::is_alphabetic)
            && text[..start_idx - 1].chars().next_back().is_none_or(|c| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '/' | '\\' | '~' | '*' | '(' | '[' | '{' | '`' | '\'' | '"' | ',' | ';'
                            | ':' | '=' | '<'
                    )
            });
        if is_dotfile {
            lower_token_into(tok, buf);
            buf.insert(0, '.');
            if !emit(buf.as_str(), true, false, false) {
                return false;
            }
            if !is_query {
                let plain = &buf[1..];
                if !emit(plain, false, false, false) {
                    return false;
                }
            }
            return true;
        }
        let is_pure_num =
            (2..=4).contains(&char_len) && tok.bytes().all(|b| b.is_ascii_digit());
        if char_len < 3 && !is_pure_num {
            return true;
        }
        if tok.len() <= 4
            && (tok.eq_ignore_ascii_case("and")
                || tok.eq_ignore_ascii_case("or")
                || tok.eq_ignore_ascii_case("not")
                || tok.eq_ignore_ascii_case("near"))
        {
            return true;
        }
        let is_direct_code = if is_query {
            char_len >= 3
                && (tok.contains('_')
                    || (tok.chars().any(|c| c.is_ascii_digit())
                        && tok.chars().any(|c| c.is_ascii_alphabetic()))
                    || (tok.chars().any(char::is_lowercase)
                        && tok.chars().skip(1).any(char::is_uppercase)))
        } else {
            false
        };
        let is_acronym = if is_query {
            (3..=6).contains(&char_len)
                && tok.chars().any(|c| c.is_ascii_uppercase())
                && tok
                    .chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
        } else {
            false
        };
        lower_token_into(tok, buf);
        emit(buf.as_str(), is_direct_code, is_acronym, is_pure_num)
    };

    for (idx, ch) in text.char_indices() {
        let is_tok = ch.is_alphanumeric() || ch == '_';
        match (start, is_tok) {
            (None, true) => start = Some(idx),
            (Some(s), false) => {
                start = None;
                if !flush(s, idx, buf, &mut emit) {
                    return;
                }
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        let _ = flush(s, text.len(), buf, &mut emit);
    }
}
