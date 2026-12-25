//! Language-agnostic (`ADR-0008`: zero static stop-word lexicons) FTS tokenization,
//! scale-invariant DF-ratio predicates, Unicode-exact lowercase normalization, and
//! revoked-title code-word boundary matching.

#![forbid(unsafe_code)]

const MAX_COMPOUND_SNAKE_SUBTOKENS: usize = 12;
const MAX_COMPOUND_SNAKE_SEGMENTS: usize = 128;
const MAX_FTS5_QUERY_TERMS: usize = 64;
const PRIMARY_FTS5_TERM_RESERVE: usize = 48;
const MAX_SANITIZE_RAW_TOKENS: usize = 512;

#[inline]
fn is_fts5_boolean_operator(tok: &str) -> bool {
    tok.len() <= 4
        && (tok.eq_ignore_ascii_case("and")
            || tok.eq_ignore_ascii_case("or")
            || tok.eq_ignore_ascii_case("not")
            || tok.eq_ignore_ascii_case("near"))
}

/// Strip redundant combining dot above (`U+0307`) immediately after lowercase `'i'` (produced by
/// `.to_lowercase()` on Turkish `'İ'`) so non-precomposable `i\u{0307}` stays pure alphabetic.
fn clean_dotted_i_into(raw: &str, out: &mut String) {
    out.clear();
    if raw.is_ascii() {
        out.push_str(raw);
        return;
    }
    out.reserve(raw.len());
    let mut prev_was_i = false;
    for ch in raw.chars() {
        if ch == '\u{0307}' && prev_was_i {
            prev_was_i = false;
            continue;
        }
        out.push(ch);
        prev_was_i = ch == 'i';
    }
}

/// Extract bounded, specificity-ordered alphabetic sub-tokens (`>= 4` chars) from compound
/// `snake_case` identifiers containing at least `3` non-empty `_`-delimited segments.
///
/// Sorts surviving sub-segments by descending character length (tie-breaking by first occurrence)
/// before applying [`MAX_COMPOUND_SNAKE_SUBTOKENS`] so long domain stems are never truncated out
/// of deeply prefixed test or symbol names.
pub(crate) fn extract_compound_snake_subtokens(raw_tok: &str) -> Vec<String> {
    if !raw_tok.contains('_') {
        return Vec::new();
    }
    let mut non_empty_segments = 0usize;
    let mut candidates: Vec<(usize, usize, String)> = Vec::new();
    let mut seen_folded: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut fold_buf = String::with_capacity(32);
    for (pos, seg) in raw_tok.split('_').enumerate() {
        if seg.is_empty() {
            continue;
        }
        non_empty_segments += 1;
        if non_empty_segments > MAX_COMPOUND_SNAKE_SEGMENTS {
            break;
        }
        let char_len = seg.chars().count();
        if char_len < 4 || is_fts5_boolean_operator(seg) || !seg.chars().all(char::is_alphabetic) {
            continue;
        }
        crate::util::fold_diacritics_for_fts_into(seg, &mut fold_buf);
        if fold_buf.is_empty() || !seen_folded.insert(fold_buf.clone()) {
            continue;
        }
        candidates.push((pos, char_len, seg.to_string()));
    }
    if non_empty_segments < 3 || candidates.is_empty() {
        return Vec::new();
    }
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    candidates.truncate(MAX_COMPOUND_SNAKE_SUBTOKENS);
    candidates.into_iter().map(|(_, _, seg)| seg).collect()
}

fn format_fts5_term(tok: &str, allow_prefix: bool) -> String {
    let escaped = tok.replace('"', "\"\"");
    if allow_prefix
        && !tok.contains('_')
        && tok.chars().count() >= 6
        && tok.chars().all(char::is_alphabetic)
    {
        format!("\"{escaped}\"*")
    } else {
        format!("\"{escaped}\"")
    }
}

/// Sanitize raw user/agent search input into a safe FTS5 query string.
/// Normalizes non-ASCII input to Unicode NFC before tokenizing, keeps non-precomposable combining
/// marks attached to their base word, strips FTS5 syntax/operator hazards (`AND`, `OR`, `NOT`,
/// `NEAR`, `()`, `:`, `-`, `+`, `*`, `^`), emits bounded `>= 4`-char alphabetic sub-tokens for
/// `>= 3`-segment `snake_case` identifiers, applies safe quoted prefix matching (`"tok"*`)
/// strictly on `>= 6`-char purely alphabetic terms, preserves SQLite `unicode61`-distinct Turkish
/// dotless-`ı` (`U+0131`) alongside its `'i'`-folded companion, enforces a global term cap, and
/// joins terms with `" OR "`.
/// Returns `None` when no valid search tokens remain so the caller skips SQL `MATCH` completely.
pub fn sanitize_fts5_query(raw: &str) -> Option<String> {
    let nfc = crate::util::nfc_cow(raw);
    let mut primary_terms: Vec<(String, String)> = Vec::new();
    let mut sub_terms: Vec<(usize, usize, String, String)> = Vec::new();
    let mut seen_primary: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen_sub: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut key_buf = String::with_capacity(64);
    let mut fold_buf = String::with_capacity(64);
    let mut clean_buf = String::with_capacity(64);
    let mut current = String::new();
    let mut raw_tokens_scanned = 0usize;

    let enqueue_sub = |sub: &str,
                           allow_prefix: bool,
                           sub_terms: &mut Vec<(usize, usize, String, String)>,
                           seen_sub: &mut std::collections::HashSet<String>,
                           key_buf: &mut String| {
        crate::util::fold_diacritics_sqlite_key_into(sub, key_buf);
        if !key_buf.is_empty() && seen_sub.insert(key_buf.clone()) {
            let order_idx = sub_terms.len();
            let char_len = sub.chars().count();
            let formatted = format_fts5_term(sub, allow_prefix);
            sub_terms.push((char_len, order_idx, key_buf.clone(), formatted));
        }
    };

    let mut push_raw_token = |raw_tok: &str| {
        clean_dotted_i_into(raw_tok, &mut clean_buf);
        let tok = clean_buf.as_str();
        if tok.is_empty() || is_fts5_boolean_operator(tok) {
            return;
        }
        crate::util::fold_diacritics_sqlite_key_into(tok, &mut key_buf);
        if !key_buf.is_empty() && seen_primary.insert(key_buf.clone()) {
            let formatted = format_fts5_term(tok, !tok.contains('_'));
            primary_terms.push((key_buf.clone(), formatted));
        }
        // SQLite `unicode61 remove_diacritics 2` keeps Turkish dotless `ı` (`U+0131`) distinct
        // from `'i'`; enqueue its `'i'`-folded companion so Turkish queries also match ASCII docs.
        if tok.contains('\u{0131}') {
            crate::util::fold_diacritics_for_fts_into(tok, &mut fold_buf);
            if !fold_buf.is_empty() && !is_fts5_boolean_operator(&fold_buf) {
                enqueue_sub(
                    &fold_buf,
                    !fold_buf.contains('_'),
                    &mut sub_terms,
                    &mut seen_sub,
                    &mut key_buf,
                );
            }
        }
        if tok.contains('_') {
            for sub in extract_compound_snake_subtokens(tok) {
                enqueue_sub(&sub, true, &mut sub_terms, &mut seen_sub, &mut key_buf);
                if sub.contains('\u{0131}') {
                    crate::util::fold_diacritics_for_fts_into(&sub, &mut fold_buf);
                    if !fold_buf.is_empty() && !is_fts5_boolean_operator(&fold_buf) {
                        enqueue_sub(
                            &fold_buf,
                            true,
                            &mut sub_terms,
                            &mut seen_sub,
                            &mut key_buf,
                        );
                    }
                }
            }
        }
    };

    for ch in nfc.chars() {
        if ch.is_alphanumeric()
            || ch == '_'
            || (!current.is_empty() && crate::util::is_combining_mark(ch))
        {
            current.push(ch);
        } else if !current.is_empty() {
            raw_tokens_scanned += 1;
            push_raw_token(&current);
            current.clear();
            if raw_tokens_scanned >= MAX_SANITIZE_RAW_TOKENS {
                break;
            }
        }
    }
    if !current.is_empty() && raw_tokens_scanned < MAX_SANITIZE_RAW_TOKENS {
        push_raw_token(&current);
    }

    if primary_terms.is_empty() && sub_terms.is_empty() {
        return None;
    }

    sub_terms.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut final_terms: Vec<String> = Vec::with_capacity(MAX_FTS5_QUERY_TERMS);
    let mut emitted_keys: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(MAX_FTS5_QUERY_TERMS);

    let primary_head = primary_terms.len().min(PRIMARY_FTS5_TERM_RESERVE);
    for (key, term) in &primary_terms[..primary_head] {
        if emitted_keys.insert(key.clone()) {
            final_terms.push(term.clone());
        }
    }
    for (_, _, key, term) in &sub_terms {
        if final_terms.len() >= MAX_FTS5_QUERY_TERMS {
            break;
        }
        if emitted_keys.insert(key.clone()) {
            final_terms.push(term.clone());
        }
    }
    for (key, term) in &primary_terms[primary_head..] {
        if final_terms.len() >= MAX_FTS5_QUERY_TERMS {
            break;
        }
        if emitted_keys.insert(key.clone()) {
            final_terms.push(term.clone());
        }
    }

    if final_terms.is_empty() {
        None
    } else {
        Some(final_terms.join(" OR "))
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
    crate::util::lower_token_into(tok, buf);
}

/// Returns `true` when `raw_query` explicitly cites `uid` on non-identifier token boundaries
/// (case-insensitive, preventing `"ADR-10"` from falsely matching `"ADR-1"`).
pub fn query_explicitly_mentions_uid(raw_query: &str, uid: &str) -> bool {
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
    for_each_fts_token_cased(
        text,
        is_query,
        buf,
        |low, _raw, is_code, is_acronym, is_pure_num| emit(low, is_code, is_acronym, is_pure_num),
    );
}

#[inline]
fn is_dotfile_boundary_punct(b: u8) -> bool {
    matches!(
        b,
        b'/' | b'\\' | b'~' | b'*' | b'(' | b'[' | b'{' | b'`' | b'\'' | b'"' | b',' | b';' | b':'
            | b'=' | b'<'
    )
}

#[inline]
fn is_ascii_dotfile_boundary(b: u8) -> bool {
    b.is_ascii_whitespace() || b == 0x0b || is_dotfile_boundary_punct(b)
}

#[inline]
fn flush_fts_token_ascii(
    text: &str,
    start_idx: usize,
    end_idx: usize,
    is_query: bool,
    buf: &mut String,
    emit: &mut impl FnMut(&str, &str, bool, bool, bool) -> bool,
) -> bool {
    let bytes = text.as_bytes();
    let tok = &text[start_idx..end_idx];
    let char_len = end_idx - start_idx;
    let is_dotfile = start_idx > 0
        && bytes[start_idx - 1] == b'.'
        && char_len >= 3
        && bytes[start_idx].is_ascii_alphabetic()
        && (start_idx < 2 || is_ascii_dotfile_boundary(bytes[start_idx - 2]));
    if is_dotfile {
        buf.clear();
        buf.reserve(char_len + 1);
        buf.push('.');
        buf.push_str(tok);
        buf.make_ascii_lowercase();
        if !emit(buf.as_str(), tok, true, false, false) {
            return false;
        }
        if !is_query && !emit(&buf[1..], tok, false, false, false) {
            return false;
        }
        return true;
    }
    if char_len < 2 {
        return true;
    }
    let is_pure_num =
        (2..=4).contains(&char_len) && bytes[start_idx..end_idx].iter().all(u8::is_ascii_digit);
    if char_len < 3 && !is_pure_num {
        return true;
    }
    if is_fts5_boolean_operator(tok) {
        return true;
    }
    buf.clear();
    buf.push_str(tok);
    buf.make_ascii_lowercase();
    let (is_direct_code, is_acronym) = if is_query {
        let slice = &bytes[start_idx..end_idx];
        let mut has_under = false;
        let mut has_digit = false;
        let mut has_alpha = false;
        let mut has_lower = false;
        let mut has_tail_upper = false;
        let mut has_upper = false;
        let mut all_upper_or_digit = true;
        for (i, &b) in slice.iter().enumerate() {
            if b == b'_' {
                has_under = true;
                all_upper_or_digit = false;
            } else if b.is_ascii_digit() {
                has_digit = true;
            } else if b.is_ascii_uppercase() {
                has_alpha = true;
                has_upper = true;
                if i > 0 {
                    has_tail_upper = true;
                }
            } else if b.is_ascii_lowercase() {
                has_alpha = true;
                has_lower = true;
                all_upper_or_digit = false;
            } else {
                all_upper_or_digit = false;
            }
        }
        let direct_code = char_len >= 3
            && (has_under || (has_digit && has_alpha) || (has_lower && has_tail_upper));
        let acronym = (3..=6).contains(&char_len) && has_upper && all_upper_or_digit;
        (direct_code, acronym)
    } else {
        (false, false)
    };
    emit(buf.as_str(), tok, is_direct_code, is_acronym, is_pure_num)
}

fn for_each_fts_token_cased_ascii(
    text: &str,
    is_query: bool,
    buf: &mut String,
    emit: &mut impl FnMut(&str, &str, bool, bool, bool) -> bool,
) {
    let bytes = text.as_bytes();
    let mut start: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        let is_tok = b.is_ascii_alphanumeric() || b == b'_';
        match (start, is_tok) {
            (None, true) => start = Some(idx),
            (Some(s), false) => {
                start = None;
                if !flush_fts_token_ascii(text, s, idx, is_query, buf, emit) {
                    return;
                }
            }
            _ => {}
        }
    }
    if let Some(s) = start {
        let _ = flush_fts_token_ascii(text, s, bytes.len(), is_query, buf, emit);
    }
}

/// Variant of [`for_each_fts_token`] that also yields the original cased slice (`raw_tok`) so
/// query-side token analysis can inspect `CamelCase` word boundaries before lowercasing.
pub(crate) fn for_each_fts_token_cased(
    text: &str,
    is_query: bool,
    buf: &mut String,
    mut emit: impl FnMut(&str, &str, bool, bool, bool) -> bool,
) {
    if text.is_ascii() {
        for_each_fts_token_cased_ascii(text, is_query, buf, &mut emit);
        return;
    }
    let nfc = crate::util::nfc_cow(text);
    let text = nfc.as_ref();
    let bytes = text.as_bytes();
    let mut start: Option<usize> = None;
    let flush = |start_idx: usize,
                 end_idx: usize,
                 buf: &mut String,
                 emit: &mut dyn FnMut(&str, &str, bool, bool, bool) -> bool|
     -> bool {
        let tok = &text[start_idx..end_idx];
        lower_token_into(tok, buf);
        let char_len = buf.chars().count();
        let is_dotfile = start_idx > 0
            && bytes[start_idx - 1] == b'.'
            && char_len >= 3
            && tok.chars().next().is_some_and(char::is_alphabetic)
            && text[..start_idx - 1].chars().next_back().is_none_or(|c| {
                c.is_whitespace() || (c.is_ascii() && is_dotfile_boundary_punct(c as u8))
            });
        if is_dotfile {
            buf.insert(0, '.');
            if !emit(buf.as_str(), tok, true, false, false) {
                return false;
            }
            if !is_query {
                let plain = &buf[1..];
                if !emit(plain, tok, false, false, false) {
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
        if is_fts5_boolean_operator(buf.as_str()) {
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
        emit(buf.as_str(), tok, is_direct_code, is_acronym, is_pure_num)
    };

    for (idx, ch) in text.char_indices() {
        let is_tok = ch.is_alphanumeric()
            || ch == '_'
            || (start.is_some() && crate::util::is_combining_mark(ch));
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
