//! Language-agnostic CLI telemetry, file:line diagnostic, and column-aligned key-value table
//! filters for passive U-Gate v2 (`ADR-20261223-DC0E2E` zero static natural-language lexicons,
//! `#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use super::prefilter_structural::{
    MAX_METADATA_KEY_BYTES, is_bare_kv_assignment, is_pipe_kv_telemetry_line,
    is_structured_ascii_scalar, is_structured_ascii_token, is_structured_metadata_line,
    is_valid_metadata_key,
};

const MAX_PADDED_CLI_TABLE_LINES: usize = 64;

fn is_valid_path_segment_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'@' | b'+')
}

fn is_valid_dotfile_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    (2..=24).contains(&rest.len())
        && rest.bytes().any(|b| b.is_ascii_alphabetic())
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_valid_bare_filename(name: &str) -> bool {
    if is_valid_dotfile_name(name) {
        return true;
    }
    let Some((stem, ext)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.is_empty()
        || stem.starts_with('.')
        || stem.ends_with('.')
        || stem.contains("..")
        || !stem.bytes().any(|b| b.is_ascii_alphabetic())
        || !stem
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return false;
    }
    (1..=6).contains(&ext.len())
        && ext.as_bytes()[0].is_ascii_alphabetic()
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn is_line_number_digits(s: &str) -> bool {
    (1..=7).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

/// Return `true` when `raw_tok` is a compiler or linter `path:line` / `path:line:col` location
/// token (optionally ending with `:`), rejecting URLs (`http://...`), IPv4 sockets
/// (`127.0.0.1:8080`), version literals (`v2.0:5`, `HTTP/2:443`, `TLS/1.2:443`), bare hostnames
/// with long suffixes (`api.internal:8443`), and trailing-slash directories (`foo/:12`).
pub(super) fn is_path_line_diagnostic_token(raw_tok: &str) -> bool {
    if raw_tok.len() < 4 || !raw_tok.is_ascii() || raw_tok.contains("://") {
        return false;
    }
    let body = raw_tok.strip_suffix(':').unwrap_or(raw_tok);
    let Some((prefix1, d1)) = body.rsplit_once(':') else {
        return false;
    };
    if !is_line_number_digits(d1) {
        return false;
    }
    let path_part = match prefix1.rsplit_once(':') {
        Some((prefix2, d2)) if !prefix2.is_empty() && is_line_number_digits(d2) => prefix2,
        _ => prefix1,
    };
    if path_part.is_empty()
        || path_part.ends_with('/')
        || !path_part.bytes().all(is_valid_path_segment_byte)
    {
        return false;
    }
    if path_part.contains('/') {
        let last_seg = path_part.rsplit('/').next().unwrap_or("");
        !last_seg.is_empty()
            && last_seg != "."
            && last_seg != ".."
            && last_seg.bytes().any(|b| b.is_ascii_alphabetic())
    } else {
        is_valid_bare_filename(path_part)
    }
}

/// Return `true` when `trimmed` is a standalone file:line diagnostic line
/// (`docs/README.md:1: ...`, `policy.lock.json:12:5: ...`, `.dockerignore:1: ...`,
/// `Cargo.toml:1: [SSOT] ...`) or a compiler location pointer (`--> src/lib.rs:42:10`).
/// Bare single-colon `name.ext:N:` lines without `/`, `:col`, or dotfile prefix require a
/// bracketed diagnostic code (`[CODE]`) so `<host>:<port>: <standing rule>` never false-drops
/// in any language.
pub(super) fn is_path_line_diagnostic_line(trimmed: &str) -> bool {
    if let Some(rest) = trimmed.strip_prefix("--> ") {
        return rest
            .split_whitespace()
            .next()
            .is_some_and(is_path_line_diagnostic_token);
    }
    let Some(ws_idx) = trimmed.find(char::is_whitespace) else {
        return false;
    };
    let first = &trimmed[..ws_idx];
    let rest = trimmed[ws_idx..].trim_start();
    if rest.is_empty() || !first.ends_with(':') || !is_path_line_diagnostic_token(first) {
        return false;
    }
    let body = &first[..first.len() - 1];
    if body.contains('/') || body.matches(':').count() >= 2 || body.starts_with('.') {
        return true;
    }
    rest.is_ascii() && rest.starts_with('[')
}

pub(super) fn has_interior_camel_transition(s: &str) -> bool {
    s.as_bytes()
        .windows(2)
        .any(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
}

fn is_optional_paren_qualifier(tok: &str) -> bool {
    tok.strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .is_some_and(|inner| {
            (1..=16).contains(&inner.len())
                && inner
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        })
}

pub(super) fn is_valid_telemetry_label_key(key: &str, allow_amp_slash: bool) -> bool {
    if key.is_empty() || key.len() > MAX_METADATA_KEY_BYTES || !key.is_ascii() {
        return false;
    }
    let mut words = key.split_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    if !is_valid_metadata_key(first, false) {
        return false;
    }
    let mut count = 1usize;
    for w in words {
        count += 1;
        if count > 4 {
            return false;
        }
        let ok = is_valid_metadata_key(w, false)
            || is_optional_paren_qualifier(w)
            || (allow_amp_slash && matches!(w, "&" | "/"));
        if !ok {
            return false;
        }
    }
    true
}

fn unwrap_single_bracket_pair(raw: &str) -> &str {
    let trimmed = raw.trim_end_matches([',', ';']);
    trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .or_else(|| trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .unwrap_or(trimmed)
}

fn value_is_padded_structured_ascii_metadata(val: &str) -> bool {
    if val.is_empty() || !val.is_ascii() {
        return false;
    }
    let mut count = 0usize;
    for raw_tok in val.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';')) {
        if raw_tok.is_empty() {
            continue;
        }
        let tok = unwrap_single_bracket_pair(raw_tok);
        if tok.is_empty() || !is_structured_ascii_token(tok) {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn is_dotted_semver(raw_tok: &str) -> bool {
    let tok = unwrap_single_bracket_pair(raw_tok);
    let core = tok.strip_prefix('v').unwrap_or(tok);
    let base = core.split_once('-').map_or(core, |(b, _)| b);
    let mut parts = base.split('.');
    let Some(maj) = parts.next() else {
        return false;
    };
    let Some(min) = parts.next() else {
        return false;
    };
    let Some(pat) = parts.next() else {
        return false;
    };
    parts.next().is_none()
        && [maj, min, pat]
            .iter()
            .all(|p| (1..=5).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_multi_underscore_int_kv(raw_tok: &str) -> bool {
    let tok = unwrap_single_bracket_pair(raw_tok);
    let Some((k, v)) = tok.split_once('=') else {
        return false;
    };
    !v.is_empty()
        && k.matches('_').count() >= 2
        && is_valid_metadata_key(k, false)
        && v.bytes().all(|b| b.is_ascii_digit())
}

fn value_is_semver_with_machine_count_kv(val: &str) -> bool {
    if !value_is_padded_structured_ascii_metadata(val) {
        return false;
    }
    let mut saw_semver = false;
    let mut saw_count_kv = false;
    for tok in val.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';')) {
        if tok.is_empty() {
            continue;
        }
        saw_semver |= is_dotted_semver(tok);
        saw_count_kv |= is_multi_underscore_int_kv(tok);
    }
    saw_semver && saw_count_kv
}

fn is_all_caps_status_token(tok: &str) -> bool {
    (2..=12).contains(&tok.len())
        && tok.as_bytes()[0].is_ascii_uppercase()
        && tok
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'_')
}

struct StatsBreakdown {
    prefix_tokens: usize,
    inner_kv: usize,
    inner_num: usize,
    has_percent: bool,
}

fn parse_telemetry_stats_breakdown(val: &str) -> Option<StatsBreakdown> {
    if val.is_empty() || !val.is_ascii() || val.ends_with(['.', '!', '?']) {
        return None;
    }
    let mut stack: Vec<char> = Vec::new();
    let mut first_group_start: Option<usize> = None;
    let mut bracket_groups = 0usize;
    let mut inner = String::new();
    for (idx, ch) in val.char_indices() {
        match ch {
            '(' | '[' => {
                if stack.is_empty() {
                    if first_group_start.is_none() {
                        first_group_start = Some(idx);
                    }
                    bracket_groups += 1;
                    inner.push(' ');
                }
                stack.push(if ch == '(' { ')' } else { ']' });
            }
            ')' | ']' => {
                if stack.pop() != Some(ch) {
                    return None;
                }
                if stack.is_empty() {
                    inner.push(' ');
                }
            }
            _ if !stack.is_empty() => inner.push(ch),
            _ if first_group_start.is_some() && !ch.is_whitespace() => return None,
            _ => {}
        }
    }
    if !stack.is_empty() || bracket_groups == 0 {
        return None;
    }
    let prefix = val[..first_group_start?].trim();
    let tokens: Vec<&str> = prefix.split_whitespace().collect();
    if tokens.is_empty() || tokens.len() > 4 {
        return None;
    }
    let first = tokens[0].trim_end_matches([',', ';']);
    if first.is_empty() || first.ends_with(['.', '!', '?']) {
        return None;
    }
    let first_ok = is_structured_ascii_scalar(first)
        || is_bare_kv_assignment(first)
        || (tokens.len() == 1 && is_all_caps_status_token(first));
    if !first_ok {
        return None;
    }
    if !tokens[1..].iter().all(|raw| {
        let t = raw.trim_end_matches([',', ';']);
        !t.is_empty() && !t.ends_with(['.', '!', '?']) && (is_bare_kv_assignment(t) || t.len() <= 16)
    }) {
        return None;
    }
    let mut inner_kv = 0usize;
    let mut inner_num = 0usize;
    for raw in inner.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';')) {
        let tok = raw.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ':' | ','));
        if tok.is_empty() {
            continue;
        }
        if is_bare_kv_assignment(tok) {
            inner_kv += 1;
        } else if tok.as_bytes()[0].is_ascii_digit() {
            inner_num += 1;
        }
    }
    Some(StatsBreakdown {
        prefix_tokens: tokens.len(),
        inner_kv,
        inner_num,
        has_percent: inner.contains('%'),
    })
}

/// Return `true` when `trimmed` is a structured CLI telemetry line (padded `Label:   <stats>`,
/// unpadded lowercase `[tool-name]: OK (<metrics>)`, unpadded PascalCase `<HookName>: <count>
/// <unit> (<dense metrics>)`, or space-collapsed `<Label>: <semver> (<a_b_c>=<int>)`), while
/// preserving natural-language rules prefixed with plain words (`Policy:`, `Rule:`, `Note:`) or
/// protocol names (`gRPC:`, `mTLS:`, `PostgreSQL:`, `Rate-limit:`).
pub(super) fn is_cli_telemetry_stats_line(trimmed: &str) -> bool {
    let Some((raw_key, rest)) = trimmed.split_once(':') else {
        return false;
    };
    if rest.starts_with(':') || rest.starts_with("//") || !rest.starts_with([' ', '\t']) {
        return false;
    }
    let key = raw_key.trim();
    let val = rest.trim();
    if key.is_empty() || val.is_empty() || !key.is_ascii() || !val.is_ascii() {
        return false;
    }
    let is_padded = raw_key.ends_with("  ")
        || raw_key.ends_with('\t')
        || rest.starts_with("  ")
        || rest.starts_with('\t');
    if is_padded && is_valid_telemetry_label_key(key, false) {
        return value_is_padded_structured_ascii_metadata(val)
            || parse_telemetry_stats_breakdown(val)
                .is_some_and(|b| b.inner_kv >= 1 || b.inner_num >= 2);
    }
    if is_valid_metadata_key(key, true) && (key.contains('-') || key.contains('_')) {
        return parse_telemetry_stats_breakdown(val)
            .is_some_and(|b| b.inner_num >= 2 || b.has_percent);
    }
    if key.as_bytes()[0].is_ascii_uppercase()
        && is_valid_metadata_key(key, false)
        && has_interior_camel_transition(key)
    {
        return parse_telemetry_stats_breakdown(val).is_some_and(|b| {
            b.prefix_tokens <= 2 && (b.has_percent || b.inner_kv + b.inner_num >= 3)
        });
    }
    !is_padded
        && key.split_whitespace().count() <= 2
        && is_valid_telemetry_label_key(key, false)
        && value_is_semver_with_machine_count_kv(val)
}

fn has_paren_code_or_number(val: &str) -> bool {
    let mut cur = val;
    while let Some(open) = cur.find(['(', '[']) {
        let close_ch = if cur.as_bytes()[open] == b'(' { ')' } else { ']' };
        let after = &cur[open + 1..];
        let Some(rel_close) = after.find(close_ch) else {
            return false;
        };
        let inside = after[..rel_close].trim();
        let is_short_upper_code = (2..=8).contains(&inside.len())
            && inside.as_bytes()[0].is_ascii_uppercase()
            && inside.bytes().any(|b| b.is_ascii_digit())
            && inside
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        let has_digit_tok = inside
            .split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
            .any(|t| t.as_bytes().first().is_some_and(u8::is_ascii_digit));
        if is_short_upper_code || has_digit_tok {
            return true;
        }
        cur = &after[rel_close + 1..];
    }
    false
}

fn value_has_telemetry_signal(lead: &str, val: &str) -> bool {
    if is_structured_metadata_line(lead)
        || is_pipe_kv_telemetry_line(lead)
        || is_cli_telemetry_stats_line(lead)
        || value_is_padded_structured_ascii_metadata(val)
    {
        return true;
    }
    let mut total_toks = 0usize;
    let mut structured_toks = 0usize;
    let mut has_kv = false;
    for raw in val.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';')) {
        let tok = raw.trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']' | ':'));
        if tok.is_empty() {
            continue;
        }
        total_toks += 1;
        if is_bare_kv_assignment(tok) {
            has_kv = true;
            structured_toks += 1;
        } else if is_structured_ascii_scalar(tok) {
            structured_toks += 1;
        }
    }
    if has_kv || (total_toks >= 2 && structured_toks.saturating_mul(2) >= total_toks) {
        return true;
    }
    let first = val
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches(|c: char| matches!(c, '(' | ')' | '[' | ']'));
    let starts_num_or_ver = !first.is_empty()
        && (first.as_bytes()[0].is_ascii_digit()
            || (first.len() >= 2
                && first.as_bytes()[0] == b'v'
                && first.as_bytes()[1].is_ascii_digit()));
    starts_num_or_ver
        && (val.contains('%') || val.contains(" | ") || has_paren_code_or_number(val))
}

fn strip_blockquote_depth(raw: &str) -> (usize, &str) {
    let mut s = raw.trim_start_matches([' ', '\t']);
    let mut depth = 0usize;
    while let Some(after) = s.strip_prefix('>') {
        if after.is_empty() || after.starts_with([' ', '\t']) {
            depth += 1;
            s = after.trim_start_matches([' ', '\t']);
        } else {
            break;
        }
    }
    (depth, s)
}

fn visual_col_with_tabs(s: &str) -> usize {
    let mut col = 0usize;
    for b in s.bytes() {
        if b == b'\t' {
            col = (col / 8 + 1) * 8;
        } else {
            col += 1;
        }
    }
    col
}

struct AlignedCliRow {
    quote_depth: usize,
    colon_col: usize,
    val_col: usize,
    pre_padded: bool,
    post_padded: bool,
    has_signal: bool,
}

fn parse_aligned_cli_table_row(raw_line: &str) -> Option<AlignedCliRow> {
    let (quote_depth, lead) = strip_blockquote_depth(raw_line);
    if lead.is_empty() || !lead.is_ascii() || lead.contains("```") || lead.contains("~~~") {
        return None;
    }
    let colon_idx = lead.find(':')?;
    let raw_key = &lead[..colon_idx];
    let rest = &lead[colon_idx + 1..];
    if rest.starts_with(':') || rest.starts_with("//") || !rest.starts_with([' ', '\t']) {
        return None;
    }
    let key = raw_key.trim();
    let val = rest.trim();
    if val.is_empty() || !is_valid_telemetry_label_key(key, true) {
        return None;
    }
    let already_structural = is_structured_metadata_line(lead)
        || is_pipe_kv_telemetry_line(lead)
        || is_cli_telemetry_stats_line(lead);
    if val.ends_with(['.', '!', '?']) && !already_structural {
        return None;
    }
    let colon_col = visual_col_with_tabs(raw_key);
    let ws_len = rest
        .bytes()
        .take_while(|&b| matches!(b, b' ' | b'\t'))
        .count();
    let val_col = visual_col_with_tabs(&lead[..colon_idx + 1 + ws_len]);
    let pre_padded = raw_key.ends_with("  ") || raw_key.ends_with('\t');
    let post_padded = rest.starts_with("  ") || rest.starts_with('\t');
    let has_signal = already_structural || value_has_telemetry_signal(lead, val);
    Some(AlignedCliRow {
        quote_depth,
        colon_col,
        val_col,
        pre_padded,
        post_padded,
        has_signal,
    })
}

/// Detect a bounded contiguous column-aligned CLI key-value summary table (`2..=64` lines,
/// supporting space/tab padding and uniform `> ` blockquotes) where the aligned axis matches the
/// padded colon side, zero rows contain code fences or prose sentence terminators, trailing
/// non-telemetry rows are trimmed so adjacent standing rules are never swallowed, and at least
/// `2` rows (`>= 50%`) carry structural telemetry signals.
pub(crate) fn detect_padded_cli_table_end(lines: &[&str], start: usize) -> Option<usize> {
    let r0 = parse_aligned_cli_table_row(lines.get(start)?)?;
    if !r0.has_signal {
        return None;
    }
    let mut rows = vec![r0];
    let mut align_colon = true;
    let mut align_val = true;
    let max_end = (start + MAX_PADDED_CLI_TABLE_LINES).min(lines.len());
    for &line in lines.iter().take(max_end).skip(start + 1) {
        let Some(row) = parse_aligned_cli_table_row(line) else {
            break;
        };
        if row.quote_depth != rows[0].quote_depth {
            break;
        }
        let next_colon =
            align_colon && row.colon_col == rows[0].colon_col && row.val_col == rows[0].val_col;
        let next_val = align_val && row.val_col == rows[0].val_col;
        if !next_colon && !next_val {
            break;
        }
        align_colon = next_colon;
        align_val = next_val;
        rows.push(row);
    }
    while rows.len() > 1 && !rows.last().is_some_and(|r| r.has_signal) {
        rows.pop();
    }
    let run_len = rows.len();
    let final_align_colon = rows
        .iter()
        .all(|r| r.colon_col == rows[0].colon_col && r.val_col == rows[0].val_col);
    let final_align_val = rows.iter().all(|r| r.val_col == rows[0].val_col);
    let pre_padded = rows.iter().filter(|r| r.pre_padded).count();
    let post_padded = rows.iter().filter(|r| r.post_padded).count();
    let telemetry_count = rows.iter().filter(|r| r.has_signal).count();
    let axis_valid = (final_align_colon && pre_padded >= 1) || (final_align_val && post_padded >= 1);
    (run_len >= 2
        && axis_valid
        && telemetry_count >= 2
        && telemetry_count.saturating_mul(2) >= run_len)
        .then_some(start + run_len - 1)
}
