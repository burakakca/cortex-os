//! Language-agnostic structural line filtering, YAML frontmatter detection, Markdown list-marker
//! stripping, and authorized bracketed UID prefix matching for U-Gate v2 (`ADR-0008` §1,
//! `ADR-0015` §1, `ADR-0030` §2; zero static natural-language lexicons).

#![forbid(unsafe_code)]

const MAX_YAML_FRONTMATTER_LINES: usize = 128;
const MAX_METADATA_KEY_BYTES: usize = 48;
const MAX_UID_TOKEN_BYTES: usize = 64;

/// Return `true` when `trimmed` is a CommonMark ATX Markdown heading (`#{1,6}` followed by ASCII
/// space or tab), leaving Rust attributes (`#![...]`), numbered references (`#1`), and hashtags
/// (`#tag`) untouched.
pub(crate) fn is_markdown_atx_heading(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    let hashes = bytes.iter().take_while(|&&b| b == b'#').count();
    (1..=6).contains(&hashes)
        && bytes
            .get(hashes)
            .is_some_and(|&b| b == b' ' || b == b'\t')
}

/// Return `true` when `trimmed` is a standalone colon-terminated header or label (ending in ASCII
/// `':'` or fullwidth `'：'`, optionally followed by Markdown emphasis closers `*` or `_`),
/// preserving prose sentences that carry a clause after an inline colon.
pub(crate) fn is_colon_terminated_label(trimmed: &str) -> bool {
    let mut s = trimmed.trim();
    loop {
        let next = s.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '*' | '_'));
        if next.len() == s.len() {
            break;
        }
        s = next;
    }
    !s.is_empty() && (s.ends_with(':') || s.ends_with('：'))
}

fn is_valid_metadata_key(key: &str, lowercase_only: bool) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_METADATA_KEY_BYTES {
        return false;
    }
    let first_ok = if lowercase_only {
        bytes[0].is_ascii_lowercase()
    } else {
        bytes[0].is_ascii_alphabetic()
    };
    first_ok
        && bytes[1..]
            .iter()
            .all(|&b| {
                if lowercase_only {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                } else {
                    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
                }
            })
}

fn is_structured_ascii_token(raw_tok: &str) -> bool {
    let tok = raw_tok.trim_matches(|c: char| matches!(c, '"' | '\''));
    if tok.is_empty() || !tok.is_ascii() {
        return false;
    }
    if matches!(tok, "true" | "false" | "null" | "~") {
        return true;
    }
    let bytes = tok.as_bytes();
    if bytes[0].is_ascii_digit()
        || (bytes.len() >= 2 && bytes[0] == b'v' && bytes[1].is_ascii_digit())
    {
        return true;
    }
    let no_trail_dot = tok.strip_suffix('.').unwrap_or(tok);
    if tok.contains('/')
        || tok.contains('*')
        || (no_trail_dot.contains('.')
            && no_trail_dot.bytes().any(|b| b.is_ascii_alphanumeric()))
    {
        return true;
    }
    let has_digit = bytes.iter().any(u8::is_ascii_digit);
    let has_upper = bytes.iter().any(u8::is_ascii_uppercase);
    let has_lower = bytes.iter().any(u8::is_ascii_lowercase);
    let has_underscore = bytes.contains(&b'_');
    let has_hyphen = bytes.contains(&b'-');
    let is_ident_like = bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if !is_ident_like {
        return false;
    }
    has_underscore || (has_upper && (has_digit || (has_hyphen && !has_lower)))
}

fn value_is_structured_ascii_metadata(val: &str) -> bool {
    if val.is_empty() || !val.is_ascii() {
        return false;
    }
    let inner = val
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(val)
        .trim();
    if inner.is_empty() {
        return false;
    }
    let mut count = 0usize;
    for tok in inner.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';')) {
        if tok.is_empty() {
            continue;
        }
        if !is_structured_ascii_token(tok) {
            return false;
        }
        count += 1;
    }
    count > 0
}

/// Return `true` when `trimmed` is a standalone structured ASCII metadata line (`key: value`) whose
/// value consists strictly of structured ASCII identifiers, literals, dates, or paths/globs (e.g.
/// `amends: ADR-0004; ADR-0005`, `epistemic_status: HUMAN_VERIFIED`, `valid_from: 2026-12-22`).
/// Preserves natural-language prefixed standing rules in all scripts (`Note: Always ...`,
/// `error_handling: Never ...`, `Rule: 本番環境では常にv2.0...`).
pub(crate) fn is_structured_metadata_line(trimmed: &str) -> bool {
    let Some((raw_key, rest)) = trimmed.split_once(':') else {
        return false;
    };
    if rest.starts_with(':') || rest.starts_with("//") {
        return false;
    }
    if !rest.starts_with([' ', '\t']) {
        return false;
    }
    let key = raw_key.trim();
    if !is_valid_metadata_key(key, false) {
        return false;
    }
    value_is_structured_ascii_metadata(rest.trim())
}

/// Return `true` when `trimmed` is structural non-prose (Markdown ATX heading, colon-terminated
/// label/header, or structured ASCII metadata line).
pub(crate) fn is_structural_non_prose_line(trimmed: &str) -> bool {
    !trimmed.is_empty()
        && (is_markdown_atx_heading(trimmed)
            || is_colon_terminated_label(trimmed)
            || is_structured_metadata_line(trimmed))
}

fn parse_yaml_frontmatter_key_line(trimmed: &str) -> Option<&str> {
    let (raw_key, rest) = trimmed.split_once(':')?;
    if rest.starts_with(':') || rest.starts_with("//") {
        return None;
    }
    if !rest.is_empty() && !rest.starts_with([' ', '\t']) {
        return None;
    }
    if !is_valid_metadata_key(raw_key, true) {
        return None;
    }
    Some(rest.trim())
}

/// Detect a bounded YAML frontmatter block (`---` ... `---`, `<= 127` interior lines / `128`
/// lines inclusive of the closing `---`) starting at `lines[start]`. Requires lowercase YAML keys,
/// permits `- ...` list entries strictly under a preceding empty-value YAML key, and requires
/// either `>= 2` YAML keys or `1` YAML key with an empty or structured-ASCII value so prose
/// between Markdown horizontal rules is never stripped.
pub(crate) fn detect_yaml_frontmatter_end(lines: &[&str], start: usize) -> Option<usize> {
    if lines.get(start).map(|l| l.trim()) != Some("---") {
        return None;
    }
    let max_end = (start + 1 + MAX_YAML_FRONTMATTER_LINES).min(lines.len());
    let mut key_count = 0usize;
    let mut single_key_structured = false;
    let mut in_list_under_empty_key = false;

    for (idx, &raw_line) in lines.iter().enumerate().take(max_end).skip(start + 1) {
        let trimmed = raw_line.trim();
        if trimmed == "---" {
            return (key_count >= 2 || (key_count == 1 && single_key_structured)).then_some(idx);
        }
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_indented = raw_line.starts_with([' ', '\t']);
        if is_indented {
            if let Some(after_dash) = trimmed.strip_prefix('-')
                && (after_dash.is_empty() || after_dash.starts_with([' ', '\t']))
            {
                if !in_list_under_empty_key {
                    return None;
                }
                continue;
            }
            if key_count > 0 && parse_yaml_frontmatter_key_line(trimmed).is_some() {
                continue;
            }
            return None;
        }
        if let Some(after_dash) = trimmed.strip_prefix('-')
            && (after_dash.is_empty() || after_dash.starts_with([' ', '\t']))
        {
            if !in_list_under_empty_key {
                return None;
            }
            continue;
        }
        let val = parse_yaml_frontmatter_key_line(trimmed)?;
        key_count += 1;
        if val.is_empty() {
            in_list_under_empty_key = true;
            single_key_structured = true;
        } else {
            in_list_under_empty_key = false;
            single_key_structured = value_is_structured_ascii_metadata(val);
        }
    }
    None
}

fn strip_unordered_bullet(s: &str) -> Option<&str> {
    let mut chars = s.chars();
    let first = chars.next()?;
    if !matches!(first, '-' | '*' | '+' | '•' | '◦' | '▪') {
        return None;
    }
    let rest = chars.as_str();
    let after_ws = rest.strip_prefix([' ', '\t'])?;
    let trimmed = after_ws.trim_start_matches([' ', '\t']);
    let after_checkbox = trimmed
        .strip_prefix("[ ]")
        .or_else(|| trimmed.strip_prefix("[x]"))
        .or_else(|| trimmed.strip_prefix("[X]"))
        .and_then(|r| r.strip_prefix([' ', '\t']))
        .map(|r| r.trim_start_matches([' ', '\t']));
    Some(after_checkbox.unwrap_or(trimmed))
}

fn strip_ordered_list_marker(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let digits = bytes.iter().take_while(|&&b| b.is_ascii_digit()).count();
    if !(1..=3).contains(&digits) {
        return None;
    }
    let delim = *bytes.get(digits)?;
    if !matches!(delim, b'.' | b')') {
        return None;
    }
    let rest = &s[digits + 1..];
    let after_ws = rest.strip_prefix([' ', '\t'])?;
    Some(after_ws.trim_start_matches([' ', '\t']))
}

/// Strip leading Markdown blockquote (`> `) and at most one list marker (unordered bullet with
/// optional task checkbox, or line-leading `1. ` / `1) ` ordered marker) while preserving signed
/// numbers (`-5`), pointer syntax (`*ptr`), bold openers (`**...**`), and ordered numbers inside
/// bulleted text (`- 10. ...`). Returns `(stripped, had_blockquote)`.
pub(crate) fn strip_leading_markdown_prefix(line: &str) -> (&str, bool) {
    let mut s = line.trim_start_matches([' ', '\t']);
    let mut had_blockquote = false;
    while let Some(after_gt) = s.strip_prefix('>') {
        if after_gt.is_empty() || after_gt.starts_with([' ', '\t']) {
            had_blockquote = true;
            s = after_gt.trim_start_matches([' ', '\t']);
        } else {
            break;
        }
    }
    if let Some(after_bullet) = strip_unordered_bullet(s) {
        return (after_bullet, had_blockquote);
    }
    if let Some(after_num) = strip_ordered_list_marker(s) {
        return (after_num, had_blockquote);
    }
    (s, had_blockquote)
}

fn is_bracketed_uid_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    (2..=MAX_UID_TOKEN_BYTES).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes.contains(&b'-')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Parse an optional leading bracketed governance UID prefix (`[AX-001]: ...`, `[AX-001] ...`,
/// `[AX-001]：...`, `**[AX-001]:** ...`, `**[AX-001]**: ...`, `**[AX-001]：**...`, or
/// `**[AX-001]** ...`, optionally preceded by a Markdown list/blockquote prefix). Returns
/// `Some((uid_token, remainder))` when syntax matches and `remainder` is non-empty.
pub(crate) fn strip_leading_bracketed_uid_prefix(text: &str) -> Option<(&str, &str)> {
    let (s, _) = strip_leading_markdown_prefix(text.trim_start());
    let (has_open_bold, after_bold) = match s.strip_prefix("**") {
        Some(rest) => (true, rest),
        None => (false, s),
    };
    let after_open = after_bold.strip_prefix('[')?;
    let close_idx = after_open.find(']')?;
    let uid_tok = &after_open[..close_idx];
    if !is_bracketed_uid_token(uid_tok) {
        return None;
    }
    let after_close = &after_open[close_idx + 1..];
    let (after_delim, require_ws) = if has_open_bold {
        if let Some(rest) = after_close
            .strip_prefix("：**")
            .or_else(|| after_close.strip_prefix("**："))
        {
            (rest, false)
        } else {
            let rest = after_close
                .strip_prefix(":**")
                .or_else(|| after_close.strip_prefix("**:"))
                .or_else(|| after_close.strip_prefix("**"))?;
            (rest, true)
        }
    } else if let Some(rest) = after_close.strip_prefix('：') {
        (rest, false)
    } else if let Some(rest) = after_close.strip_prefix(':') {
        (rest, true)
    } else {
        (after_close, true)
    };
    if require_ws && !after_delim.starts_with(char::is_whitespace) {
        return None;
    }
    let remainder = after_delim.trim();
    (!remainder.is_empty()).then_some((uid_tok, remainder))
}

/// Authorize a parsed bracketed UID tag strictly against `target_uid` (`ADR-0015` §1):
/// accepts only an exact case-insensitive match to the live candidate's `uid` (covering numbered
/// UIDs like `AX-001`, hex UIDs like `RULE-C77718D8B48C` and `ADR-20261219-BF757B`, and digitless
/// custom UIDs like `RULE-PROD-HANDLERS`), while unconditionally rejecting unrelated semantic,
/// negation, scope, or unit tags (`[anti-pattern]:`, `[anti-pattern-1]:`, `[timeout-5s]:`,
/// `[non-prod]:`, `[v1-only]:`, `[not-v2]:`).
#[inline]
pub(crate) fn is_authorized_uid_prefix_for_target(tag_uid: &str, target_uid: &str) -> bool {
    tag_uid.eq_ignore_ascii_case(target_uid)
}
