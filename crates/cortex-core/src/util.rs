//! Shared pure micro-utilities deduplicated across `cortex-core`, `cortex-admin`, and
//! `cortex-cli` (`DC-5`).

#![forbid(unsafe_code)]

use serde_json::Value;
use std::borrow::Cow;
use std::collections::BTreeMap;

/// Return `input` borrowed unchanged when purely ASCII, or Unicode NFC-normalized otherwise.
#[inline]
pub fn nfc_cow(input: &str) -> Cow<'_, str> {
    if input.is_ascii() {
        Cow::Borrowed(input)
    } else {
        use unicode_normalization::UnicodeNormalization;
        Cow::Owned(input.nfc().collect())
    }
}

/// Return `true` when `ch` is a Unicode combining mark (`Mn`/`Mc`/`Me`), so tokenizers keep
/// non-precomposable NFC combining sequences (such as lowercase Turkish `i\u{0307}` or Indic
/// vowel signs) attached to their base word instead of shattering mid-token.
#[inline]
pub(crate) fn is_combining_mark(ch: char) -> bool {
    !ch.is_ascii() && unicode_normalization::char::is_combining_mark(ch)
}

/// Return `true` when `ch` continues a Unicode identifier/word token without shattering
/// non-precomposable combining marks (`Mn`/`Mc`/`Me`).
#[inline]
pub(crate) fn is_unicode_token_char(ch: char, allow_underscore: bool) -> bool {
    ch.is_alphanumeric() || is_combining_mark(ch) || (allow_underscore && ch == '_')
}

/// Lowercase `tok` into `buf` with Unicode-aware semantics (preserving context-dependent Greek
/// `Final_Sigma` `Σ -> ς` and normalizing Turkish `'İ'` (`U+0130`) cleanly to `'i'` without
/// stray combining dot `U+0307` while avoiding per-token heap allocations).
#[inline]
pub(crate) fn lower_token_into(tok: &str, buf: &mut String) {
    buf.clear();
    if tok.is_ascii() {
        buf.push_str(tok);
        buf.make_ascii_lowercase();
        return;
    }
    let nfc = nfc_cow(tok);
    if !nfc.contains('Σ') {
        let mut prev_was_i = false;
        for ch in nfc.chars() {
            if ch == '\u{0307}' && prev_was_i {
                prev_was_i = false;
                continue;
            }
            if ch == '\u{0130}' {
                buf.push('i');
                prev_was_i = true;
                continue;
            }
            for lc in ch.to_lowercase() {
                if lc == '\u{0307}' && prev_was_i {
                    prev_was_i = false;
                    continue;
                }
                buf.push(lc);
                prev_was_i = lc == 'i';
            }
        }
    } else {
        let lowered = if !nfc.contains('\u{0130}') {
            nfc.to_lowercase()
        } else {
            nfc.replace('\u{0130}', "i").to_lowercase()
        };
        let mut prev_was_i = false;
        for ch in lowered.chars() {
            if ch == '\u{0307}' && prev_was_i {
                prev_was_i = false;
                continue;
            }
            buf.push(ch);
            prev_was_i = ch == 'i';
        }
    }
}

/// Convenience allocating wrapper around [`lower_token_into`].
#[inline]
pub fn lower_token(tok: &str) -> String {
    let mut out = String::with_capacity(tok.len());
    lower_token_into(tok, &mut out);
    out
}

#[inline]
fn is_latin_diacritic_base(ch: char) -> bool {
    ch.is_ascii_alphabetic() || matches!(ch as u32, 0x00C0..=0x024F | 0x1E00..=0x1EFF)
}

fn fold_diacritics_inner(token: &str, fold_dotless_i: bool, out: &mut String) {
    out.clear();
    if token.is_ascii() {
        out.push_str(token);
        out.make_ascii_lowercase();
        return;
    }
    use unicode_normalization::UnicodeNormalization;
    use unicode_normalization::char::canonical_combining_class;

    let mut stripped = String::with_capacity(token.len());
    let mut last_base_is_latin = false;
    for ch in token.nfd() {
        if canonical_combining_class(ch) == 0 {
            last_base_is_latin = is_latin_diacritic_base(ch);
            stripped.push(ch);
            continue;
        }
        if last_base_is_latin && matches!(ch as u32, 0x0300..=0x036F) {
            continue;
        }
        stripped.push(ch);
    }
    let recomposed: String = stripped.nfc().collect();
    let lowered = if recomposed.contains('Σ') {
        recomposed.replace('\u{0130}', "i").to_lowercase()
    } else {
        let mut tmp = String::with_capacity(recomposed.len());
        for ch in recomposed.chars() {
            if ch == '\u{0130}' {
                tmp.push('i');
                continue;
            }
            for lc in ch.to_lowercase() {
                tmp.push(lc);
            }
        }
        tmp
    };
    let mut prev_was_i = false;
    for ch in lowered.chars() {
        if ch == '\u{0307}' && prev_was_i {
            prev_was_i = false;
            continue;
        }
        let mapped = if fold_dotless_i && ch == '\u{0131}' {
            'i'
        } else {
            ch
        };
        out.push(mapped);
        prev_was_i = mapped == 'i';
    }
}

/// Fold a single token into a lowercase, Latin-diacritic-insensitive key aligned with SQLite FTS5
/// `unicode61 remove_diacritics 2` plus Turkish dotless-`ı` (`U+0131` -> `'i'`).
///
/// Strips combining diacritical marks (`U+0300..=U+036F`) strictly after Latin base characters and
/// recomposes to Unicode NFC so Japanese Dakuten/Handakuten (`U+3099`/`U+309A`), Korean Hangul
/// syllables, Cyrillic, Greek, Indic, Arabic, and Hebrew scripts remain intact while preserving
/// Greek `Final_Sigma` (`Σ -> ς`) and normalizing Turkish `'İ'` / `'i\u{0307}'`.
pub fn fold_diacritics_for_fts_into(token: &str, out: &mut String) {
    fold_diacritics_inner(token, true, out);
}

/// Fold a single token into a key matching SQLite FTS5 `unicode61 remove_diacritics 2`
/// equivalence (strips Latin combining diacritics and normalizes `'İ'` / `'i\u{0307}'`, while
/// keeping Turkish dotless-`ı` `U+0131` distinct from `'i'` so FTS5 deduplication never drops a
/// distinct indexed token).
pub(crate) fn fold_diacritics_sqlite_key_into(token: &str, out: &mut String) {
    fold_diacritics_inner(token, false, out);
}

/// Normalize arbitrary Unicode text into a language-agnostic canonical lowercase form:
/// 1. Full Unicode NFC composition,
/// 2. Standard Unicode `.to_lowercase()` without Turkish `'I' -> 'ı'` corruption, normalizing
///    `'İ'` (`U+0130`) and `'i' + '\u{0307}'` cleanly to `'i'` while preserving diacritics, and
/// 3. Collapsing Unicode whitespace runs into single ASCII spaces (trimming leading/trailing space).
pub fn normalize_unicode_lower(input: &str) -> String {
    let nfc = nfc_cow(input);
    let mut out = String::with_capacity(nfc.len());
    let mut pending_space = false;
    let mut prev_was_i = false;
    for ch in nfc.chars() {
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            prev_was_i = false;
            continue;
        }
        if ch == '\u{0307}' && prev_was_i {
            prev_was_i = false;
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        if ch == '\u{0130}' {
            out.push('i');
            prev_was_i = true;
            continue;
        }
        for lc in ch.to_lowercase() {
            if lc == '\u{0307}' && prev_was_i {
                continue;
            }
            out.push(lc);
            prev_was_i = lc == 'i';
        }
    }
    out
}

/// Return the longest valid UTF-8 prefix of `s` whose byte length is `<= max_bytes`.
#[inline]
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Return `s` unchanged when `s.len() <= max_bytes`, or a valid UTF-8 prefix truncated to at most
/// `max_bytes` bytes followed by `"..."`.
pub fn truncate_utf8_bytes_ellipsis(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        s.to_string()
    } else {
        format!("{}...", truncate_utf8_bytes(s, max_bytes))
    }
}

/// Normalize whitespace and truncate `raw` to at most `max_chars` Unicode scalar values on a
/// clean UTF-8 word boundary with trailing `"..."` when truncated (`DF-02c`, `DF-03`).
#[inline]
pub fn truncate_utf8_word_boundary(raw: &str, max_chars: usize) -> String {
    crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(raw, max_chars)
}

/// Strip a case-insensitive `file://` or `file://localhost/` URI prefix from a trimmed path string.
pub fn strip_file_uri_prefix(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"file://"))
    {
        let rest = &trimmed[7..];
        if rest
            .as_bytes()
            .get(..10)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"localhost/"))
        {
            &rest[9..]
        } else {
            rest
        }
    } else {
        trimmed
    }
}

/// Format Unix epoch seconds into canonical UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_iso8601_from_unix_secs(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400) as u32;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Parse an ASCII-digit-only slice (`0-9`, rejecting leading `+`/`-`) into `u32`.
fn parse_ascii_digits_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

/// Validate civil calendar date `(year, month, day)` and return days since `1970-01-01`.
fn civil_date_to_epoch_days(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || day < 1 {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day > max_day {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

fn parse_validated_ymd_and_days(trimmed: &str) -> Option<(&str, i64)> {
    let b = trimmed.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    if b.len() > 10 {
        if b.len() < 19
            || !matches!(b[10], b'T' | b't' | b' ')
            || b[13] != b':'
            || b[16] != b':'
        {
            return None;
        }
        let hour = parse_ascii_digits_u32(&b[11..13])?;
        let minute = parse_ascii_digits_u32(&b[14..16])?;
        let second = parse_ascii_digits_u32(&b[17..19])?;
        if hour > 23 || minute > 59 || second > 59 {
            return None;
        }
    }
    let year = i64::from(parse_ascii_digits_u32(&b[0..4])?);
    let month = parse_ascii_digits_u32(&b[5..7])?;
    let day = parse_ascii_digits_u32(&b[8..10])?;
    let days = civil_date_to_epoch_days(year, month, day)?;
    Some((trimmed.get(0..10)?, days))
}

/// Extract a validated `YYYY-MM-DD` date prefix from an ISO-8601 date or timestamp string.
pub fn extract_iso_ymd_date(iso: &str) -> Option<&str> {
    parse_validated_ymd_and_days(iso.trim()).map(|(ymd, _)| ymd)
}

/// Parse an ISO-8601 date or timestamp prefix (`YYYY-MM-DD[...]`) into exact days since `1970-01-01`.
pub fn parse_iso_epoch_days(iso: &str) -> Option<i64> {
    parse_validated_ymd_and_days(iso.trim()).map(|(_, days)| days)
}

/// Parse an ISO-8601 UTC date (`YYYY-MM-DD`) or timestamp (`YYYY-MM-DDTHH:MM:SS[.fff...]Z`)
/// into a canonical `(unix_secs, nanos)` sort key, avoiding lexicographic inversion between
/// fractional and whole-second timestamps. Non-UTC offsets and invalid calendar dates return `None`.
pub fn parse_canonical_utc_sort_key(iso: &str) -> Option<(i64, u32)> {
    let trimmed = iso.trim();
    let (_, days) = parse_validated_ymd_and_days(trimmed)?;
    let b = trimmed.as_bytes();
    if b.len() == 10 {
        return Some((days.checked_mul(86_400)?, 0));
    }
    let hour = parse_ascii_digits_u32(&b[11..13])?;
    let minute = parse_ascii_digits_u32(&b[14..16])?;
    let second = parse_ascii_digits_u32(&b[17..19])?;
    let mut nanos = 0u32;
    let rest = trimmed.get(19..)?;
    let tz = if let Some(frac_rest) = rest.strip_prefix('.') {
        let frac_len = frac_rest.bytes().take_while(u8::is_ascii_digit).count();
        if frac_len == 0 {
            return None;
        }
        let mut scale = 100_000_000u32;
        for ch in frac_rest.as_bytes()[..frac_len].iter().copied() {
            if scale == 0 {
                break;
            }
            nanos += u32::from(ch - b'0') * scale;
            scale /= 10;
        }
        &frac_rest[frac_len..]
    } else {
        rest
    };
    if !matches!(tz, "" | "Z" | "z" | "+00:00" | "-00:00") {
        return None;
    }
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?;
    Some((secs, nanos))
}

/// Parse an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff...]Z`) into `(unix_secs, nanos)`.
pub fn parse_iso8601_unix_secs_and_nanos(iso: &str) -> Option<(i64, u32)> {
    let b = iso.as_bytes();
    if b.len() < 19
        || b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let year: i64 = iso.get(0..4)?.parse().ok()?;
    let month: u32 = iso.get(5..7)?.parse().ok()?;
    let day: u32 = iso.get(8..10)?.parse().ok()?;
    let hour: u32 = iso.get(11..13)?.parse().ok()?;
    let minute: u32 = iso.get(14..16)?.parse().ok()?;
    let second: u32 = iso.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 } as u64;
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second))?;
    let mut nanos = 0u32;
    if let Some(rest) = iso.get(19..)
        && let Some(frac_rest) = rest.strip_prefix('.')
    {
        let mut scale = 100_000_000u32;
        for ch in frac_rest.bytes().take_while(u8::is_ascii_digit) {
            if scale == 0 {
                break;
            }
            nanos += u32::from(ch - b'0') * scale;
            scale /= 10;
        }
    }
    Some((secs, nanos))
}

/// Return a UTC ISO-8601 timestamp guaranteed to sort strictly greater than `floor_iso` both
/// chronologically and lexicographically (required by SQLite `trg_nodes_monotonic_valid_from`).
pub fn next_monotonic_iso(floor_iso: &str, candidate_iso: &str) -> String {
    let floor_parsed = parse_iso8601_unix_secs_and_nanos(floor_iso);
    let cand_parsed = parse_iso8601_unix_secs_and_nanos(candidate_iso);
    let chronologically_gt = match (floor_parsed, cand_parsed) {
        (Some(f), Some(c)) => c > f,
        _ => true,
    };
    if chronologically_gt && candidate_iso > floor_iso {
        return candidate_iso.to_string();
    }
    if let Some((secs, _)) = floor_parsed
        && let Some(next_secs) = secs.checked_add(1)
    {
        let bumped = format_utc_iso8601_from_unix_secs(next_secs);
        if bumped.as_str() > floor_iso {
            return bumped;
        }
    }
    format!("{floor_iso}Z")
}

/// Deterministically serialize a `serde_json::Value` into `out` with object keys sorted in
/// ascending lexicographical (`BTreeMap`) order for reproducible hashing.
pub fn write_canonical_json_bytes(val: &Value, out: &mut Vec<u8>) {
    match val {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => out.extend_from_slice(n.to_string().as_bytes()),
        Value::String(s) => {
            if let Ok(encoded) = serde_json::to_vec(s) {
                out.extend_from_slice(&encoded);
            }
        }
        Value::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_json_bytes(item, out);
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push(b'{');
            for (idx, (k, v)) in sorted.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                if let Ok(key_encoded) = serde_json::to_vec(k) {
                    out.extend_from_slice(&key_encoded);
                }
                out.push(b':');
                write_canonical_json_bytes(v, out);
            }
            out.push(b'}');
        }
    }
}

/// Return `true` when `token` (without its trailing `.`) is a technical prose abbreviation
/// (`vs.`, `etc.`, `cf.`, `approx.`, or a structural dotted pair such as `e.g.`, `i.e.`, `u.s.`)
/// whose trailing period should not terminate a sentence. Deliberately omits unit symbols (`ms`)
/// and honorifics (`mr`, `ms`, `dr`, `st`) so sentences ending in `500 ms.` split cleanly.
pub(crate) fn is_technical_sentence_abbreviation(token: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if matches!(lower.as_str(), "vs" | "etc" | "cf" | "approx") {
        return true;
    }
    let b = lower.as_bytes();
    b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b'.' && b[2].is_ascii_alphabetic()
}

/// Return `true` iff `b` is a valid HTTP/1.1 token character (`tchar`, RFC 9110 §5.6.2).
#[inline]
pub fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Return `true` when `value` is non-empty and consists strictly of ASCII hexadecimal digits.
#[inline]
pub fn is_ascii_hex(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Compare two Git commit SHAs strictly as case-insensitive ASCII hex digests (`7..=64` hex
/// characters), permitting abbreviated prefixes of at least `7` hex characters. Non-hex sentinels
/// (such as `"working-tree"`) or out-of-range lengths always return `false`.
pub fn commit_shas_match(indexed_sha: &str, head_sha: &str) -> bool {
    let indexed = indexed_sha.trim();
    let head = head_sha.trim();
    if !(7..=64).contains(&indexed.len())
        || !(7..=64).contains(&head.len())
        || !is_ascii_hex(indexed)
        || !is_ascii_hex(head)
    {
        return false;
    }
    let shared_len = indexed.len().min(head.len());
    indexed.as_bytes()[..shared_len].eq_ignore_ascii_case(&head.as_bytes()[..shared_len])
}

/// Normalize an optional workspace `HEAD` commit SHA into canonical lowercase ASCII hex
/// (`7..=64` hex digits). Empty, whitespace-only, out-of-range, or non-hex values normalize to
/// `None` so cache keys and SCIP freshness checks stay strictly coherent and fail open.
pub(crate) fn normalize_workspace_head_sha(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    ((7..=64).contains(&trimmed.len()) && is_ascii_hex(trimmed))
        .then(|| trimmed.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn util_helpers_preserve_utf8_uri_iso_and_canonical_json_invariants() {
        assert_eq!(truncate_utf8_bytes("ğüşı", 3), "ğ");
        assert_eq!(truncate_utf8_bytes_ellipsis("ğüşı", 3), "ğ...");
        assert_eq!(
            truncate_utf8_word_boundary("Refactor ci-check AST pipeline", 14),
            "Refactor..."
        );
        assert_eq!(strip_file_uri_prefix("FILE://localhost/tmp/a"), "/tmp/a");
        assert_eq!(strip_file_uri_prefix("file:///tmp/b"), "/tmp/b");
        assert_eq!(
            next_monotonic_iso("2026-02-28T23:59:59Z", "2026-02-28T23:59:59Z"),
            "2026-03-01T00:00:00Z"
        );
        let mut a = Vec::new();
        let mut b = Vec::new();
        write_canonical_json_bytes(&json!({"z": 1, "a": [true, null]}), &mut a);
        write_canonical_json_bytes(&json!({"a": [true, null], "z": 1}), &mut b);
        assert_eq!(a, b);
        assert_eq!(String::from_utf8(a).unwrap(), r#"{"a":[true,null],"z":1}"#);
        assert!(is_http_tchar(b'X'));
        assert!(is_http_tchar(b'-'));
        assert!(!is_http_tchar(b' '));
        assert!(!is_http_tchar(b':'));
    }

    #[test]
    fn normalize_unicode_lower_preserves_ascii_i_handles_nfd_and_collapses_whitespace() {
        assert_eq!(normalize_unicode_lower("PII"), "pii");
        assert_eq!(normalize_unicode_lower("SQLite"), "sqlite");
        assert_eq!(normalize_unicode_lower("OIDC"), "oidc");
        assert_eq!(normalize_unicode_lower("IAM"), "iam");
        assert_eq!(normalize_unicode_lower("CI/CD"), "ci/cd");
        assert!(!normalize_unicode_lower("PII SQLite OIDC IAM CI/CD").contains('ı'));

        // NFD `I + U+0307` and precomposed `İ` (`U+0130`) normalize identically without stray U+0307.
        assert_eq!(normalize_unicode_lower("I\u{0307}"), "i");
        assert_eq!(normalize_unicode_lower("\u{0130}"), "i");
        assert_eq!(normalize_unicode_lower("i\u{0307}"), "i");
        assert_eq!(
            normalize_unicode_lower("I\u{0307}stanbul"),
            normalize_unicode_lower("İstanbul")
        );
        assert_eq!(normalize_unicode_lower("I\u{0307}ptal"), "iptal");

        // Common NFD diacritics compose to NFC and lowercase cleanly; dotless lowercase `ı` stays `ı`.
        assert_eq!(normalize_unicode_lower("CAFE\u{0301}"), "café");
        assert_eq!(normalize_unicode_lower("O\u{0308}nbellek"), "önbellek");
        assert_eq!(normalize_unicode_lower("S\u{0327}ema"), "şema");
        assert_eq!(normalize_unicode_lower("yazılım"), "yazılım");

        // Whitespace collapsing and multilingual scripts.
        assert_eq!(
            normalize_unicode_lower("  Never\tuse\n  RAW   SQL  "),
            "never use raw sql"
        );
        assert_eq!(normalize_unicode_lower("   \t\n  "), "");
        assert_eq!(normalize_unicode_lower("日本語 と 한국어"), "日本語 と 한국어");
    }

    #[test]
    fn full_unicode_nfc_and_fts_diacritic_folding_preserve_scripts_and_match_ascii() {
        // Full Unicode NFC parity across macOS APFS NFD scripts.
        assert_eq!(
            normalize_unicode_lower("か\u{3099}っこう"),
            normalize_unicode_lower("がっこう")
        );
        assert_eq!(
            normalize_unicode_lower("\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF}"),
            "한글"
        );
        assert_eq!(
            normalize_unicode_lower("tie\u{0302}\u{0301}ng"),
            normalize_unicode_lower("tiếng")
        );
        assert_eq!(
            normalize_unicode_lower("и\u{0306} е\u{0308}"),
            normalize_unicode_lower("й ё")
        );
        assert_eq!(
            normalize_unicode_lower("λο\u{0301}γος"),
            normalize_unicode_lower("λόγος")
        );

        let fold = |s: &str| {
            let mut buf = String::new();
            fold_diacritics_for_fts_into(s, &mut buf);
            buf
        };

        // Turkish, German, French, Spanish, Vietnamese Latin diacritics + dotless `ı`.
        assert_eq!(fold("güvensiz"), "guvensiz");
        assert_eq!(fold("içinde"), "icinde");
        assert_eq!(fold("şifre"), "sifre");
        assert_eq!(fold("düğüm"), "dugum");
        assert_eq!(fold("yazılım"), "yazilim");
        assert_eq!(fold("İstanbul"), "istanbul");
        assert_eq!(fold("I\u{0307}stanbul"), "istanbul");
        assert_eq!(fold("i\u{0307}ptal"), "iptal");
        assert_eq!(fold("Önbellek"), "onbellek");
        assert_eq!(fold("O\u{0308}nbellek"), "onbellek");
        assert_eq!(fold("über"), "uber");
        assert_eq!(fold("résumé"), "resume");
        assert_eq!(fold("configuración"), "configuracion");
        assert_eq!(fold("tiếng"), "tieng");
        assert_eq!(fold("tie\u{0302}\u{0301}ng"), "tieng");

        // Non-Latin scripts stay intact: Japanese Dakuten is never stripped and Hangul stays NFC.
        assert_eq!(fold("がっこう"), "がっこう");
        assert_eq!(fold("か\u{3099}っこう"), "がっこう");
        assert_ne!(fold("がっこう"), fold("かっこう"));
        assert_eq!(fold("\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF}"), "한글");
        assert_eq!(fold("한글").chars().count(), 2);
        assert_eq!(fold("мой"), "мой");
        assert_ne!(fold("мой"), fold("мои"));
        assert_eq!(fold("ΛΟΓΟΣ"), "λογος");
        assert_eq!(fold("ΛΟΓΟΣ_İPTAL"), "λογος_iptal");
    }

    #[test]
    fn canonical_utc_sort_key_and_iso_ymd_handle_mixed_precision_leap_years_and_malformed() {
        assert_eq!(extract_iso_ymd_date("2026-12-15"), Some("2026-12-15"));
        assert_eq!(
            extract_iso_ymd_date("2026-12-15T10:30:00.123Z"),
            Some("2026-12-15")
        );
        assert_eq!(extract_iso_ymd_date("2024-02-29"), Some("2024-02-29"));
        assert_eq!(extract_iso_ymd_date("2000-02-29"), Some("2000-02-29"));
        assert_eq!(extract_iso_ymd_date("1900-02-29"), None);
        assert_eq!(extract_iso_ymd_date("2026-02-29"), None);
        assert_eq!(extract_iso_ymd_date("2026-12-15garbage"), None);
        assert_eq!(extract_iso_ymd_date("2026-12-15T"), None);
        assert_eq!(extract_iso_ymd_date("2026-12-15Tgarbage"), None);
        assert_eq!(extract_iso_ymd_date("-001-01-01"), None);
        assert_eq!(extract_iso_ymd_date("+026-+1-+1"), None);
        assert_eq!(extract_iso_ymd_date("2026-+1-+5"), None);
        assert_eq!(extract_iso_ymd_date("  2026-12-15T09:30:00+03:00  "), Some("2026-12-15"));
        assert_eq!(extract_iso_ymd_date("not-a-date"), None);

        let d_only = parse_canonical_utc_sort_key("2026-12-15").unwrap();
        let t_whole = parse_canonical_utc_sort_key("2026-12-15T10:00:00Z").unwrap();
        let t_frac = parse_canonical_utc_sort_key("2026-12-15T10:00:00.500Z").unwrap();
        let t_later = parse_canonical_utc_sort_key("2026-12-15T16:00:00+00:00").unwrap();
        assert!(d_only < t_whole);
        assert!(t_whole < t_frac);
        assert!(t_frac < t_later);
        assert_eq!(parse_canonical_utc_sort_key("2026-01-01T+1:+2:+3Z"), None);
        assert_eq!(parse_canonical_utc_sort_key("-001-01-01T00:00:00Z"), None);
        assert_eq!(parse_canonical_utc_sort_key("2026-12-15T10:00:00+03:00"), None);
        assert_eq!(parse_canonical_utc_sort_key("2026-12-15T10:00:00.Z"), None);
        assert_eq!(parse_canonical_utc_sort_key("2026-02-30T10:00:00Z"), None);
    }

    #[test]
    fn commit_shas_match_and_normalize_workspace_head_sha_enforce_strict_hex_rules() {
        let sha1_a = "A1B2C3D4E5F60718293a4b5c6d7e8f9012345678";
        let sha1_b = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678";
        let sha256_a = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert!(commit_shas_match(sha1_a, sha1_b));
        assert!(commit_shas_match("a1b2c3d", sha1_a));
        assert!(commit_shas_match(sha1_a, "A1B2C3D"));
        assert!(commit_shas_match(sha256_a, &sha256_a.to_ascii_uppercase()));
        assert!(!commit_shas_match("a1b2c3", sha1_a));
        assert!(!commit_shas_match("a", "a"));
        assert!(!commit_shas_match("deadbe", "deadbe"));
        let over_64 = "a".repeat(65);
        assert!(!commit_shas_match(&over_64, &over_64));
        assert!(!commit_shas_match(&over_64, sha1_a));
        assert!(!commit_shas_match("working-tree", sha1_a));
        assert!(!commit_shas_match("working-tree", "working-tree"));
        assert!(!commit_shas_match("", sha1_a));
        assert!(!commit_shas_match("not-hex-value", sha1_a));

        assert_eq!(
            normalize_workspace_head_sha(Some(&format!("  {sha1_a}  "))),
            Some(sha1_b.to_string())
        );
        assert_eq!(
            normalize_workspace_head_sha(Some("A1B2C3D")),
            Some("a1b2c3d".to_string())
        );
        assert_eq!(normalize_workspace_head_sha(None), None);
        assert_eq!(normalize_workspace_head_sha(Some("   ")), None);
        assert_eq!(normalize_workspace_head_sha(Some("a1b2c3")), None);
        assert_eq!(normalize_workspace_head_sha(Some(&over_64)), None);
        assert_eq!(normalize_workspace_head_sha(Some("working-tree")), None);
        assert_eq!(normalize_workspace_head_sha(Some("zzzzzzz")), None);
    }
}
