//! Language-agnostic code-word syntax classification, test-symbol detection, and lexical/path
//! boundary matching helpers (`ADR-0008`: zero static stop-word lexicons).

#![forbid(unsafe_code)]

use crate::scip_prune::strip_scip_symbol_prefix;
use std::collections::HashSet;

pub(crate) fn trim_code_word_core(raw_word: &str) -> &str {
    let mut s = raw_word.trim_matches(|ch: char| {
        !ch.is_alphanumeric() && ch != '_' && ch != ':' && ch != '.' && ch != '/' && ch != '\\'
    });
    // Strip single trailing/leading prose colons (e.g. `policy.lock.json:` or `(policy.lock.json):`)
    // without disturbing `::` qualifiers, then re-trim outer punctuation and trailing `.`.
    loop {
        let prev = s;
        if s.ends_with(':') && !s.ends_with("::") {
            s = &s[..s.len() - 1];
        }
        if s.starts_with(':') && !s.starts_with("::") {
            s = &s[1..];
        }
        s = s
            .trim_matches(|ch: char| {
                !ch.is_alphanumeric()
                    && ch != '_'
                    && ch != ':'
                    && ch != '.'
                    && ch != '/'
                    && ch != '\\'
            })
            .trim_end_matches('.');
        if s == prev {
            break;
        }
    }
    s
}

/// Returns `true` when `core` is a Windows-style backslash-separated relative path containing at
/// least two non-empty path segments (excluding leading escape sequences like `\n`).
pub(super) fn is_backslash_path_core(core: &str) -> bool {
    if !core.contains('\\') || core.starts_with('\\') {
        return false;
    }
    let mut non_empty = 0usize;
    for seg in core.split('\\') {
        if seg.is_empty() {
            continue;
        }
        if !seg
            .chars()
            .all(|ch| ch.is_alphanumeric() || matches!(ch, '_' | '-' | '.'))
        {
            return false;
        }
        non_empty += 1;
    }
    non_empty >= 2
}

pub(super) fn is_hyphen_code_core(core: &str) -> bool {
    let Some((lhs, rhs)) = core.split_once('-') else {
        return false;
    };
    lhs.chars().count() >= 2
        && rhs.chars().count() >= 2
        && lhs.chars().all(|ch| ch.is_alphanumeric() || ch == '_')
        && rhs
            .chars()
            .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '-')
}

pub(super) fn is_dotted_code_core(core: &str) -> bool {
    if let Some(rest) = core.strip_prefix('.')
        && rest.chars().count() >= 2
        && rest
            .chars()
            .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '.')
    {
        return true;
    }
    let Some((lhs, rhs)) = core.split_once('.') else {
        return false;
    };
    !lhs.is_empty()
        && !rhs.is_empty()
        && (lhs.chars().count() >= 2 || rhs.chars().count() >= 2)
        && lhs.chars().all(|ch| ch.is_alphanumeric() || ch == '_')
        && rhs
            .chars()
            .all(|ch| ch.is_alphanumeric() || ch == '_' || ch == '.')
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
        || is_backslash_path_core(core)
        || (core.chars().any(|ch| ch.is_ascii_digit())
            && core.chars().any(|ch| ch.is_ascii_alphabetic()))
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

fn is_cli_long_flag_raw_word(raw_word: &str) -> bool {
    let mut s = raw_word;
    loop {
        let next = s
            .trim_matches(|ch: char| {
                matches!(
                    ch,
                    '(' | ')' | '[' | ']' | '{' | '}' | '`' | '"' | '\'' | ',' | ';' | '?' | '!'
                        | ':'
                )
            })
            .trim_end_matches('.');
        if next.len() == s.len() {
            break;
        }
        s = next;
    }
    let Some(rest) = s.strip_prefix("--") else {
        return false;
    };
    let (flag_name, val_opt) = match rest.split_once('=') {
        Some((name, val)) => (name, Some(val)),
        None => (rest, None),
    };
    let mut chars = flag_name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let valid_name = first.is_ascii_alphabetic()
        && flag_name.chars().count() >= 2
        && !flag_name.contains("--")
        && !flag_name.ends_with('-')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'));
    if !valid_name {
        return false;
    }
    match val_opt {
        None => true,
        Some(val) => {
            !val.is_empty()
                && val.chars().any(char::is_alphanumeric)
                && val.chars().all(|ch| {
                    ch.is_ascii_alphanumeric()
                        || matches!(ch, '-' | '_' | '.' | '/' | ':' | '@' | '+' | '~')
                })
        }
    }
}

fn is_strong_slash_path_core(core: &str) -> bool {
    core.contains('/')
        && (core.matches('/').count() >= 2
            || core.contains('.')
            || core.contains('_')
            || core.chars().any(|ch| ch.is_ascii_digit())
            || core.starts_with('/')
            || core.ends_with('/'))
}

/// Returns `true` when `raw_word` carries strong non-hyphen code syntax (`_`, `::`, file paths,
/// CLI `--flag`s, alphanumeric+digit identifiers, alphabetic dotted code tokens without `..`, or
/// mixed-case `CamelCase`), excluding pure-alphabetic hyphenated prose (`step-by-step`,
/// `follow-up`), bare numeric decimals (`3.14`), bare punctuation (`/` / `_` / `::`), and prose
/// slash pairs (`and/or`).
pub(crate) fn is_strong_non_hyphen_code_word(raw_word: &str) -> bool {
    if is_cli_long_flag_raw_word(raw_word) {
        return true;
    }
    let core = trim_code_word_core(raw_word);
    if core.is_empty() || !core.chars().any(char::is_alphanumeric) {
        return false;
    }
    if core.contains('_')
        || core.contains("::")
        || is_strong_slash_path_core(core)
        || is_backslash_path_core(core)
        || (core.chars().any(|ch| ch.is_ascii_digit())
            && core.chars().any(|ch| ch.is_ascii_alphabetic()))
        || (is_dotted_code_core(core)
            && core.chars().any(char::is_alphabetic)
            && !core.contains(".."))
    {
        return true;
    }
    core.chars().any(char::is_lowercase) && core.chars().skip(1).any(char::is_uppercase)
}

/// Returns `true` when any whitespace-delimited token in `raw_query` satisfies
/// [`is_strong_non_hyphen_code_word`].
pub(crate) fn query_has_strong_non_hyphen_code_token(raw_query: &str) -> bool {
    raw_query
        .split_whitespace()
        .any(is_strong_non_hyphen_code_word)
}

/// Count internal `lowercase -> Uppercase` code-point transitions inside `raw`, skipping
/// non-precomposable Unicode combining marks (`Mn`/`Mc`/`Me`) and internal ASCII digits without
/// resetting `prev_lower` (so `Sha256Verifier` and `Ed25519Keypair` register a case hump).
pub(super) fn count_lower_to_upper_transitions(raw: &str) -> usize {
    let mut transitions = 0usize;
    let mut prev_lower = false;
    for ch in raw.chars() {
        if crate::util::is_combining_mark(ch) || ch.is_ascii_digit() {
            continue;
        }
        if prev_lower && ch.is_uppercase() {
            transitions += 1;
        }
        prev_lower = ch.is_lowercase();
    }
    transitions
}

/// Returns `true` when `raw` is a structural multi-hump or long `CamelCase` code identifier:
/// `>= 2` internal `lower -> Upper` transitions (e.g. `PolicyLockVerifier`, `PolicyLockV2Verifier`)
/// OR `1` transition with `>= 12` non-combining chars (e.g. `MaintainersLookup`, `PreInvocation`,
/// `Sha256Verifier`, `settleInvoice`), excluding shorter brand/platform names (`GitHub`, `SQLite`,
/// `OpenCode`, `TypeScript`, `PostgreSQL`, `OAuth`, `OAuth2`, `macOS`).
pub(super) fn is_structural_camel_ident(raw: &str) -> bool {
    let transitions = count_lower_to_upper_transitions(raw);
    let non_combining_len = raw
        .chars()
        .filter(|&ch| !crate::util::is_combining_mark(ch))
        .count();
    transitions >= 2 || (transitions == 1 && non_combining_len >= 12)
}

/// Returns `true` when `core` is a `::`-qualified code identifier with at least two
/// alphanumeric segments (e.g. `SqlitePool::acquire`, `crate::util::commit_shas_match`).
pub(super) fn is_structural_double_colon_ident(core: &str) -> bool {
    core.contains("::")
        && core
            .split("::")
            .filter(|seg| seg.chars().any(char::is_alphanumeric))
            .count()
            >= 2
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
        .map(|sub| sub.trim_matches(|ch: char| ch == '`' || ch.is_whitespace()))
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
/// `direct_code_match` inside [`super::CodeSearchQuerySpec::candidate_passes_with_ubiquitous`].
pub(super) fn query_mentions_test_intent(raw_query: &str) -> bool {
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
        if core.contains("::") || core.contains('/') || core.contains('\\') {
            let last = core
                .rsplit([':', '/', '\\'])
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

pub(super) fn push_alnum_and_camel_segments(text: &str, out: &mut Vec<String>) {
    let nfc = crate::util::nfc_cow(text);
    for raw_seg in nfc.split(|ch: char| !crate::util::is_unicode_token_char(ch, false)) {
        let lower_full = crate::util::lower_token(raw_seg);
        if lower_full.chars().count() < 2 {
            continue;
        }
        out.push(lower_full);
        if raw_seg.chars().any(char::is_lowercase) && raw_seg.chars().any(char::is_uppercase) {
            let chars: Vec<char> = raw_seg.chars().collect();
            let mut start = 0usize;
            for idx in 1..chars.len() {
                let prev = chars[idx - 1];
                let cur = chars[idx];
                let next_lower = chars.get(idx + 1).is_some_and(|ch| ch.is_lowercase());
                let boundary = (prev.is_lowercase() && cur.is_uppercase())
                    || (prev.is_uppercase() && cur.is_uppercase() && next_lower)
                    || (prev.is_ascii_digit() != cur.is_ascii_digit());
                if boundary {
                    let sub: String = chars[start..idx].iter().collect();
                    let lower_sub = crate::util::lower_token(&sub);
                    if lower_sub.chars().count() >= 2 {
                        out.push(lower_sub);
                    }
                    start = idx;
                }
            }
            let tail: String = chars[start..].iter().collect();
            let lower_tail = crate::util::lower_token(&tail);
            if lower_tail.chars().count() >= 2 {
                out.push(lower_tail);
            }
        }
    }
}

/// Strip any leading derived `[Type]` / `[Type][Trait]` prefix from a SCIP display name or leaf.
pub(super) fn strip_impl_type_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with('[')
        && let Some(rest) = trimmed.rsplit(']').next()
        && !rest.trim().is_empty()
    {
        return rest.trim();
    }
    trimmed
}

/// Extract deduplicated lowercase atomic identifier segments from `display_name` (splitting on
/// non-alphanumeric separators, `CamelCase`, acronyms, and alpha/digit boundaries while omitting
/// concatenated whole `CamelCase` words when split into sub-parts).
pub(super) fn extract_atomic_identifier_segments(
    display_name: &str,
    min_chars: usize,
) -> Vec<String> {
    let stripped_nfc = crate::util::nfc_cow(strip_impl_type_prefix(display_name));
    let mut out: Vec<String> = Vec::new();
    let mut push_unique = |val: String| {
        if val.chars().count() >= min_chars && !out.iter().any(|existing| existing == &val) {
            out.push(val);
        }
    };
    for raw_seg in stripped_nfc.split(|ch: char| !crate::util::is_unicode_token_char(ch, false)) {
        if raw_seg.chars().count() < min_chars {
            continue;
        }
        if raw_seg.chars().any(char::is_lowercase) && raw_seg.chars().any(char::is_uppercase) {
            let chars: Vec<char> = raw_seg.chars().collect();
            let mut start = 0usize;
            let mut split_any = false;
            for idx in 1..chars.len() {
                let prev = chars[idx - 1];
                let cur = chars[idx];
                let next_lower = chars.get(idx + 1).is_some_and(|ch| ch.is_lowercase());
                let boundary = (prev.is_lowercase() && cur.is_uppercase())
                    || (prev.is_uppercase() && cur.is_uppercase() && next_lower)
                    || (prev.is_ascii_digit() != cur.is_ascii_digit());
                if boundary {
                    split_any = true;
                    let sub: String = chars[start..idx].iter().collect();
                    push_unique(crate::util::lower_token(&sub));
                    start = idx;
                }
            }
            if split_any {
                let tail: String = chars[start..].iter().collect();
                push_unique(crate::util::lower_token(&tail));
            } else {
                push_unique(crate::util::lower_token(raw_seg));
            }
        } else {
            push_unique(crate::util::lower_token(raw_seg));
        }
    }
    out
}

/// Extract deduplicated `>= 3`-char atomic identifier tokens from a SCIP `display_name` for
/// workspace symbol-token DF estimation (stripping any derived `[Type]` impl prefix first).
#[cfg(test)]
pub(crate) fn extract_display_name_tokens_for_df(display_name: &str) -> Vec<String> {
    extract_atomic_identifier_segments(display_name, 3)
}

/// Stream lowercase `>= 3`-char atomic identifier tokens from `display_name` into `f` using
/// caller-owned scratch buffers to avoid per-row heap allocations on ASCII identifiers while
/// preserving exact `str::to_lowercase()` SpecialCasing semantics for non-ASCII segments.
///
/// Emitted tokens may repeat within a single `display_name`; callers interning tokens should
/// deduplicate per symbol row.
pub(crate) fn for_each_display_name_token_for_df<F>(
    display_name: &str,
    chars_buf: &mut Vec<(usize, char)>,
    lower_buf: &mut String,
    mut f: F,
) where
    F: FnMut(&str),
{
    const MIN_CHARS: usize = 3;
    let stripped_nfc = crate::util::nfc_cow(strip_impl_type_prefix(display_name));
    for raw_seg in stripped_nfc.split(|ch: char| !crate::util::is_unicode_token_char(ch, false)) {
        if raw_seg.is_ascii() {
            let bytes = raw_seg.as_bytes();
            if bytes.len() < MIN_CHARS {
                continue;
            }
            let mut has_lower = false;
            let mut has_upper = false;
            for &b in bytes {
                if b.is_ascii_lowercase() {
                    has_lower = true;
                } else if b.is_ascii_uppercase() {
                    has_upper = true;
                }
            }
            if !has_upper {
                f(raw_seg);
                continue;
            }
            if has_lower {
                let mut start = 0usize;
                for idx in 1..bytes.len() {
                    let prev = bytes[idx - 1];
                    let cur = bytes[idx];
                    let next_lower = bytes.get(idx + 1).is_some_and(u8::is_ascii_lowercase);
                    let boundary = (prev.is_ascii_lowercase() && cur.is_ascii_uppercase())
                        || (prev.is_ascii_uppercase() && cur.is_ascii_uppercase() && next_lower)
                        || (prev.is_ascii_digit() != cur.is_ascii_digit());
                    if boundary {
                        if idx - start >= MIN_CHARS {
                            lower_buf.clear();
                            lower_buf.push_str(&raw_seg[start..idx]);
                            lower_buf.make_ascii_lowercase();
                            f(lower_buf.as_str());
                        }
                        start = idx;
                    }
                }
                if bytes.len() - start >= MIN_CHARS {
                    lower_buf.clear();
                    lower_buf.push_str(&raw_seg[start..]);
                    lower_buf.make_ascii_lowercase();
                    f(lower_buf.as_str());
                }
            } else {
                lower_buf.clear();
                lower_buf.push_str(raw_seg);
                lower_buf.make_ascii_lowercase();
                f(lower_buf.as_str());
            }
            continue;
        }

        chars_buf.clear();
        chars_buf.extend(raw_seg.char_indices());
        if chars_buf.len() < MIN_CHARS {
            continue;
        }
        let has_lower = chars_buf.iter().any(|(_, ch)| ch.is_lowercase());
        let has_upper = chars_buf.iter().any(|(_, ch)| ch.is_uppercase());
        let mut emit_unicode = |sub: &str| {
            crate::util::lower_token_into(sub, lower_buf);
            if lower_buf.chars().count() >= MIN_CHARS {
                f(lower_buf.as_str());
            }
        };
        if has_lower && has_upper {
            let mut start = 0usize;
            for idx in 1..chars_buf.len() {
                let prev = chars_buf[idx - 1].1;
                let cur = chars_buf[idx].1;
                let next_lower = chars_buf
                    .get(idx + 1)
                    .is_some_and(|(_, ch)| ch.is_lowercase());
                let boundary = (prev.is_lowercase() && cur.is_uppercase())
                    || (prev.is_uppercase() && cur.is_uppercase() && next_lower)
                    || (prev.is_ascii_digit() != cur.is_ascii_digit());
                if boundary {
                    emit_unicode(&raw_seg[chars_buf[start].0..chars_buf[idx].0]);
                    start = idx;
                }
            }
            emit_unicode(&raw_seg[chars_buf[start].0..]);
        } else {
            emit_unicode(raw_seg);
        }
    }
}

/// Extract normalized lowercase alphanumeric/CamelCase segments from a file path for workspace-wide
/// ubiquitous path-prefix estimation.
pub(crate) fn extract_path_segments_for_df(file_path: &str) -> HashSet<String> {
    let mut segs = Vec::new();
    push_alnum_and_camel_segments(file_path, &mut segs);
    segs.into_iter().collect()
}

pub(super) fn normalize_path_core(path_core: &str) -> String {
    let mut norm = path_core.trim().replace('\\', "/");
    loop {
        let stripped = norm.trim_start_matches('/').trim_start_matches("./");
        if stripped.len() == norm.len() {
            break;
        }
        norm = stripped.to_string();
    }
    crate::util::lower_token(norm.trim_end_matches('/'))
}

pub(super) fn ends_with_path_segment(haystack: &str, needle: &str) -> bool {
    haystack == needle
        || haystack
            .strip_suffix(needle)
            .is_some_and(|prefix| prefix.ends_with('/'))
}

/// Zero-allocation boundary check for a pre-normalized `norm_core` against `file_path_lower`
/// (exact, suffix, prefix, directory segment, or extensionless module suffix).
pub(super) fn normalized_path_core_matches(norm_core: &str, file_path_lower: &str) -> bool {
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

pub(super) fn path_core_matches_file_path(path_core: &str, file_path_lower: &str) -> bool {
    normalized_path_core_matches(&normalize_path_core(path_core), file_path_lower)
}
