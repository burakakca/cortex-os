//! Comment-aware inline AST/policy suppression scanner (`EXIT 79` CI / `EXIT 80` orchestrate).
//!
//! Recognizes single-line (`//`, `#`, `--`) and nested/multi-line (`/* ... */`, `<!-- ... -->`)
//! comments while sparing quoted string literals, CLI flags, and known URI schemes, and resolves
//! `-U0` multi-line block-comment context from Git `<head_ref>` blobs (capped at `4 MiB`).

#![forbid(unsafe_code)]

use crate::orchestrate_core::is_markdown_prose_path;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};

const TOK_CORTEX: &str = concat!("cortex", "-ignore");
const TOK_AST_GREP: &str = concat!("ast-grep", "-ignore");
const MAX_HEAD_BLOB_BYTES: usize = 4 * 1024 * 1024;
const KNOWN_URI_SCHEMES: &[&[u8]] = &[
    b"http", b"https", b"file", b"ws", b"wss", b"ftp", b"ftps", b"ssh", b"git", b"s3", b"gs",
    b"postgres", b"postgresql", b"mysql", b"redis", b"mongodb", b"amqp", b"ldap", b"ldaps",
    b"grpc", b"oci", b"docker",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddedSuppressionLine {
    pub file_path: String,
    pub added_line: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ScanLanguage {
    #[default]
    Generic,
    Go,
    JsTs,
    Rust,
    CStyle,
    Python,
    HashComment,
    SqlDash,
}

impl ScanLanguage {
    /// Derive scanner language rules from a file path extension or basename (case-insensitive) (`H3`, `DF-314-38`).
    pub fn from_path(path: &str) -> Self {
        let trimmed = path.trim();
        let p = Path::new(trimmed);
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("go") => Self::Go,
            Some("js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx") => Self::JsTs,
            Some("rs") => Self::Rust,
            Some("c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" | "java" | "cs") => Self::CStyle,
            Some("py" | "pyi") => Self::Python,
            Some(
                "sh" | "bash" | "zsh" | "yml" | "yaml" | "toml" | "rb" | "pl" | "r" | "ps1" | "mk",
            ) => Self::HashComment,
            Some("sql" | "lua" | "hs") => Self::SqlDash,
            _ => {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_ascii_lowercase);
                if matches!(name.as_deref(), Some("makefile" | "dockerfile"))
                    || name
                        .as_deref()
                        .is_some_and(|n| n.starts_with("dockerfile.") || n.starts_with("makefile."))
                {
                    Self::HashComment
                } else {
                    Self::Generic
                }
            }
        }
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct BlockCommentState {
    slash_depth: usize,
    in_html: bool,
    raw_hashes: Option<usize>,
    in_triple_dq: bool,
    in_triple_sq: bool,
    in_backtick: bool,
    template_brace_depths: Vec<usize>,
}

fn has_suppression_token_lower(lower: &str) -> bool {
    lower.contains(TOK_CORTEX) || lower.contains(TOK_AST_GREP)
}

fn parse_unified_hunk_header(line: &str) -> Option<(usize, usize, usize)> {
    let range = |s: &str| match s.split_once(',') {
        Some((a, b)) => Some((a.parse().ok()?, b.parse().ok()?)),
        None => Some((s.parse().ok()?, 1)),
    };
    let rest = line.strip_prefix("@@ -")?;
    let (old_s, new_s) = rest[..rest.find(" @@")?].split_once(" +")?;
    let (ns, nc) = range(new_s)?;
    Some((range(old_s)?.1, ns, nc))
}

fn is_uri_delim(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'`' | b'(' | b'[' | b'{' | b'<' | b'=' | b',' | b';')
}

fn has_known_uri_scheme_at_colon(bytes: &[u8], colon: usize) -> bool {
    if colon == 0 || bytes[colon] != b':' { return false; }
    let s = bytes[..colon].iter().rposition(|b| !b.is_ascii_alphanumeric()).map_or(0, |i| i + 1);
    (s == 0 || (s == 1 && bytes[0] == b'+') || is_uri_delim(bytes[s - 1]))
        && KNOWN_URI_SCHEMES.contains(&&bytes[s..colon])
}

fn token_has_known_uri_prefix(bytes: &[u8], pos: usize) -> bool {
    let s = bytes[..pos].iter().rposition(|&b| is_uri_delim(b)).map_or(0, |i| i + 1);
    (s..pos.saturating_sub(2)).any(|k| &bytes[k..k + 3] == b"://" && has_known_uri_scheme_at_colon(bytes, k))
}

fn is_url_slash_slash(bytes: &[u8], pos: usize) -> bool {
    if pos > 0 && has_known_uri_scheme_at_colon(bytes, pos - 1) {
        let Some(&next) = bytes.get(pos + 2) else { return false };
        if next.is_ascii_whitespace()
            || matches!(next, b'"' | b'\'' | b'`' | b')' | b']' | b'}' | b';' | b',')
        {
            return false;
        }
        let rest = &bytes[pos + 2..];
        let tok_end = rest
            .iter()
            .position(|&b| {
                b.is_ascii_whitespace()
                    || matches!(b, b'"' | b'\'' | b'`' | b')' | b']' | b'}' | b';' | b',')
            })
            .unwrap_or(rest.len());
        let tok = &rest[..tok_end];
        if tok.starts_with(TOK_CORTEX.as_bytes()) || tok.starts_with(TOK_AST_GREP.as_bytes()) {
            return false;
        }
        return tok.iter().any(|&b| matches!(b, b'.' | b'/' | b':'));
    }
    token_has_known_uri_prefix(bytes, pos)
}

fn has_unescaped_quote(slice: &[u8], quote: u8) -> bool {
    let mut i = 0;
    while i < slice.len() {
        if slice[i] == b'\\' && i + 1 < slice.len() { i += 2; }
        else if slice[i] == quote { return true; }
        else { i += 1; }
    }
    false
}

fn has_triple_quote_on_line(slice: &[u8], q: u8) -> bool {
    let pat = [q, q, q];
    let mut i = 0;
    while i < slice.len() {
        if slice[i] == b'\\' && i + 1 < slice.len() { i += 2; }
        else if slice[i..].starts_with(&pat) { return true; }
        else { i += 1; }
    }
    false
}

fn is_html_numeric_entity_hash(bytes: &[u8], pos: usize) -> bool {
    if pos == 0 || bytes[pos - 1] != b'&' { return false; }
    let rest = &bytes[pos + 1..];
    if let Some(hex) = rest.strip_prefix(b"x").or_else(|| rest.strip_prefix(b"X")) {
        let len = hex.iter().take_while(|b| b.is_ascii_hexdigit()).count();
        len > 0 && hex.get(len) == Some(&b';')
    } else {
        let len = rest.iter().take_while(|b| b.is_ascii_digit()).count();
        len > 0 && rest.get(len) == Some(&b';')
    }
}

fn is_line_comment_start(bytes: &[u8], pos: usize, lang: ScanLanguage) -> bool {
    let allow_slash = matches!(
        lang,
        ScanLanguage::Rust
            | ScanLanguage::JsTs
            | ScanLanguage::Go
            | ScanLanguage::CStyle
            | ScanLanguage::Generic
    );
    if allow_slash && bytes[pos..].starts_with(b"//") && !is_url_slash_slash(bytes, pos) {
        return true;
    }
    let allow_hash = matches!(
        lang,
        ScanLanguage::Python | ScanLanguage::HashComment | ScanLanguage::Generic
    );
    if allow_hash
        && bytes[pos] == b'#'
        && !token_has_known_uri_prefix(bytes, pos)
        && !is_html_numeric_entity_hash(bytes, pos)
        && !(pos >= 2 && bytes[pos - 2] == b'$' && bytes[pos - 1] == b'{')
    {
        return true;
    }
    let allow_dash = matches!(lang, ScanLanguage::SqlDash | ScanLanguage::Generic);
    if allow_dash && bytes[pos..].starts_with(b"--") {
        let trimmed = bytes[..pos].strip_prefix(b"+").unwrap_or(&bytes[..pos]).trim_ascii();
        let prefix_ok = pos == 0 || (pos == 1 && bytes[0] == b'+') || bytes[pos - 1].is_ascii_whitespace()
            || matches!(bytes[pos - 1], b';' | b')' | b']' | b'}' | b',' | b'\'' | b'"' | b'`');
        return trimmed.is_empty() || trimmed.ends_with(b";")
            || (prefix_ok && bytes.get(pos + 2).is_some_and(|c| c.is_ascii_whitespace() || *c == b'-'));
    }
    false
}

pub(crate) fn parse_rust_raw_string_open(bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos > 0 && (bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_') { return None; }
    let r_idx = if bytes.get(pos) == Some(&b'r') { pos }
        else if matches!(bytes.get(pos), Some(b'b' | b'c')) && bytes.get(pos + 1) == Some(&b'r') { pos + 1 }
        else { return None; };
    let mut k = 0usize;
    while bytes.get(r_idx + 1 + k) == Some(&b'#') { k += 1; }
    if bytes.get(r_idx + 1 + k) != Some(&b'"') { return None; }
    Some((k, r_idx + 2 + k))
}

pub(crate) fn find_rust_raw_string_close(bytes: &[u8], from: usize, k: usize) -> Option<usize> {
    let mut p = from;
    while p < bytes.len() {
        if bytes[p] == b'"' && bytes.get(p + 1..p + 1 + k).is_some_and(|s| s.iter().all(|&c| c == b'#')) {
            return Some(p + 1 + k);
        }
        p += 1;
    }
    None
}

fn ends_with_ident(prev: &[u8], kw: &[u8]) -> bool {
    prev.ends_with(kw)
        && (prev.len() == kw.len()
            || !(prev[prev.len() - kw.len() - 1].is_ascii_alphanumeric()
                || prev[prev.len() - kw.len() - 1] == b'_'))
}

pub(crate) fn is_rust_lifetime_start(bytes: &[u8], pos: usize) -> bool {
    if bytes.get(pos) != Some(&b'\'') || !bytes.get(pos + 1).is_some_and(|c| c.is_ascii_lowercase() || *c == b'_') {
        return false;
    }
    let mut j = pos + 2;
    while bytes.get(j).is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_') { j += 1; }
    if bytes.get(j) == Some(&b'\'') { return false; }
    let prev = bytes[..pos].trim_ascii_end();
    prev.ends_with(b"<") || prev.ends_with(b"&") || prev.ends_with(b"+")
        || &bytes[pos + 1..j] == b"static"
        || ends_with_ident(prev, b"break")
        || ends_with_ident(prev, b"continue")
        || ends_with_ident(prev, b"where")
        || matches!(bytes.get(j), Some(b'>' | b'+' | b')'))
        || (prev.ends_with(b",") && matches!(bytes.get(j), Some(b',' | b'>' | b':' | b'+' | b')')))
        || (bytes.get(j) == Some(&b':')
            && (prev.is_empty()
                || matches!(prev.last(), Some(b';' | b'{' | b'(' | b'}'))
                || ends_with_ident(prev, b"where")))
}

fn ends_with_js_regex_keyword(prev: &[u8]) -> bool {
    [
        b"return".as_slice(),
        b"case".as_slice(),
        b"throw".as_slice(),
        b"in".as_slice(),
        b"of".as_slice(),
        b"typeof".as_slice(),
        b"void".as_slice(),
        b"delete".as_slice(),
        b"new".as_slice(),
        b"yield".as_slice(),
        b"await".as_slice(),
        b"do".as_slice(),
        b"else".as_slice(),
        b"export".as_slice(),
        b"default".as_slice(),
    ]
    .into_iter()
    .any(|kw| ends_with_ident(prev, kw))
}

fn is_keyword_controlled_close_paren(prev: &[u8]) -> bool {
    if prev.last() != Some(&b')') {
        return false;
    }
    let mut depth = 0usize;
    let mut i = prev.len();
    let mut quote: Option<u8> = None;
    while i > 0 {
        i -= 1;
        let b = prev[i];
        if let Some(q) = quote {
            if b == q {
                let mut bs = 0usize;
                let mut k = i;
                while k > 0 && prev[k - 1] == b'\\' {
                    bs += 1;
                    k -= 1;
                }
                if bs.is_multiple_of(2) {
                    quote = None;
                }
            }
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            quote = Some(b);
        } else if b == b')' {
            depth += 1;
        } else if b == b'(' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                let before = prev[..i].trim_ascii_end();
                return ends_with_ident(before, b"if")
                    || ends_with_ident(before, b"while")
                    || ends_with_ident(before, b"for")
                    || ends_with_ident(before, b"with");
            }
        }
    }
    false
}

fn is_js_regex_prefix(bytes: &[u8], slash_pos: usize) -> bool {
    let mut prev = bytes[..slash_pos].trim_ascii_end();
    if prev == b"+" {
        return true;
    }
    if prev.starts_with(b"+") {
        prev = prev[1..].trim_ascii_start();
    }
    if prev.is_empty() {
        return true;
    }
    // Postfix `++` and `--` cannot precede a regex literal (`a++ / 2; // <suppression-directive>`).
    if prev.ends_with(b"++") || prev.ends_with(b"--") {
        return false;
    }
    // Distinguish TS postfix non-null assertion `expr!` (division follows) from prefix `!`.
    if prev.last() == Some(&b'!') {
        let before_bang = prev[..prev.len() - 1].trim_ascii_end();
        if before_bang.is_empty() {
            return true;
        }
        if before_bang.last() == Some(&b')') {
            return is_keyword_controlled_close_paren(before_bang);
        }
        if matches!(before_bang.last(), Some(b']' | b'"' | b'\'' | b'`')) {
            return false;
        }
        if before_bang
            .last()
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(*b, b'_' | b'$'))
        {
            return ends_with_js_regex_keyword(before_bang);
        }
        return true;
    }
    // Keyword-controlled condition `)` (`if (ok) /regex/`, `while (c) /regex/`, etc.).
    if prev.last() == Some(&b')') {
        return is_keyword_controlled_close_paren(prev);
    }
    if matches!(
        prev.last(),
        Some(
            b'=' | b'(' | b',' | b':' | b'[' | b'&' | b'|' | b'?'
                | b'{' | b'}' | b';' | b'~' | b'^' | b'+' | b'-' | b'*'
                | b'%' | b'<' | b'>'
        )
    ) {
        return true;
    }
    ends_with_js_regex_keyword(prev)
}

/// Scan a JS/TS `/regex/flags` literal (handling `\` escapes and `[...]` character classes
/// where `/` does not terminate the regex) and return the byte offset immediately after it (`H3`).
fn scan_js_regex_literal(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'/')
        || bytes[start..].starts_with(b"//")
        || bytes[start..].starts_with(b"/*")
    {
        return None;
    }
    let mut j = start + 1;
    let mut in_class = false;
    while j < bytes.len() {
        let ch = bytes[j];
        if ch == b'\\' {
            if j + 1 < bytes.len() {
                j += 2;
                continue;
            }
            return None;
        }
        if in_class {
            if ch == b']' {
                in_class = false;
            }
            j += 1;
        } else if ch == b'[' {
            in_class = true;
            j += 1;
        } else if ch == b'/' {
            j += 1;
            while j < bytes.len() && bytes[j].is_ascii_alphabetic() {
                j += 1;
            }
            return Some(j);
        } else {
            j += 1;
        }
    }
    None
}

enum ActiveDelimStep {
    Advanced(usize),
    BreakLine,
    NotInDelim,
}

struct LineScanCursor {
    st: BlockCommentState,
    in_dq: bool,
    in_sq: bool,
    hit: bool,
}

fn step_active_delimited_state(
    b: &[u8],
    i: usize,
    targets: &[usize],
    cur: &mut LineScanCursor,
    lang: ScanLanguage,
) -> ActiveDelimStep {
    let allow_nested_slash_block = matches!(lang, ScanLanguage::Rust | ScanLanguage::Generic);
    let js_template = lang == ScanLanguage::JsTs;
    let backtick_is_raw_go = lang == ScanLanguage::Go;

    if cur.st.slash_depth > 0 {
        if allow_nested_slash_block && b[i..].starts_with(b"/*") {
            cur.st.slash_depth += 1;
            return ActiveDelimStep::Advanced(i + 2);
        }
        if b[i..].starts_with(b"*/") {
            cur.st.slash_depth = if allow_nested_slash_block {
                cur.st.slash_depth.saturating_sub(1)
            } else {
                0
            };
            return ActiveDelimStep::Advanced(i + 2);
        }
        cur.hit |= targets.contains(&i);
        return ActiveDelimStep::Advanced(i + 1);
    }
    if cur.st.in_html {
        if b[i..].starts_with(b"-->") {
            cur.st.in_html = false;
            return ActiveDelimStep::Advanced(i + 3);
        }
        cur.hit |= targets.contains(&i);
        return ActiveDelimStep::Advanced(i + 1);
    }
    if let Some(k) = cur.st.raw_hashes {
        return match find_rust_raw_string_close(b, i, k) {
            Some(next_i) => {
                cur.st.raw_hashes = None;
                ActiveDelimStep::Advanced(next_i)
            }
            None => ActiveDelimStep::BreakLine,
        };
    }
    if cur.st.in_triple_dq {
        return if b[i] == b'\\' && i + 1 < b.len() {
            ActiveDelimStep::Advanced(i + 2)
        } else if b[i..].starts_with(b"\"\"\"") {
            cur.st.in_triple_dq = false;
            ActiveDelimStep::Advanced(i + 3)
        } else {
            ActiveDelimStep::Advanced(i + 1)
        };
    }
    if cur.st.in_triple_sq {
        return if b[i] == b'\\' && i + 1 < b.len() {
            ActiveDelimStep::Advanced(i + 2)
        } else if b[i..].starts_with(b"'''") {
            cur.st.in_triple_sq = false;
            ActiveDelimStep::Advanced(i + 3)
        } else {
            ActiveDelimStep::Advanced(i + 1)
        };
    }
    if cur.st.in_backtick {
        if !backtick_is_raw_go && b[i] == b'\\' && i + 1 < b.len() {
            return ActiveDelimStep::Advanced(i + 2);
        }
        if js_template && b[i..].starts_with(b"${") {
            cur.st.in_backtick = false;
            cur.st.template_brace_depths.push(0);
            return ActiveDelimStep::Advanced(i + 2);
        }
        if b[i] == b'`' {
            cur.st.in_backtick = false;
        }
        return ActiveDelimStep::Advanced(i + 1);
    }
    if cur.in_dq || cur.in_sq {
        let q = if cur.in_dq { b'"' } else { b'\'' };
        if b[i] == b'\\' && i + 1 < b.len() {
            return ActiveDelimStep::Advanced(i + 2);
        }
        if b[i] == q {
            cur.in_dq = false;
            cur.in_sq = false;
        }
        return ActiveDelimStep::Advanced(i + 1);
    }
    ActiveDelimStep::NotInDelim
}

fn scan_line_lower_with_lookahead_lang(
    line_lower: &str,
    st: BlockCommentState,
    rest_lower: Option<&str>,
    lang: ScanLanguage,
) -> (BlockCommentState, bool) {
    let mut targets = Vec::new();
    if has_suppression_token_lower(line_lower) {
        for tok in [TOK_CORTEX, TOK_AST_GREP] {
            targets.extend(line_lower.match_indices(tok).map(|(idx, _)| idx));
        }
    }
    let b = line_lower.as_bytes();
    let allow_rust_raw = matches!(lang, ScanLanguage::Rust | ScanLanguage::Generic);
    let allow_rust_lifetime = matches!(lang, ScanLanguage::Rust | ScanLanguage::Generic);
    let allow_triple_quotes = matches!(lang, ScanLanguage::Python | ScanLanguage::Generic);
    let allow_js_regex = lang == ScanLanguage::JsTs;
    let js_template = lang == ScanLanguage::JsTs;
    let backtick_is_raw_go = lang == ScanLanguage::Go;
    let allow_slash_block = !matches!(lang, ScanLanguage::Python | ScanLanguage::HashComment);

    let mut cur = LineScanCursor {
        st,
        in_dq: false,
        in_sq: false,
        hit: false,
    };
    let mut i = 0usize;
    while i < b.len() {
        match step_active_delimited_state(b, i, &targets, &mut cur, lang) {
            ActiveDelimStep::Advanced(next_i) => {
                i = next_i;
                continue;
            }
            ActiveDelimStep::BreakLine => break,
            ActiveDelimStep::NotInDelim => {}
        }
        if allow_rust_raw
            && let Some((k, body_start)) = parse_rust_raw_string_open(b, i)
        {
            if let Some(next_i) = find_rust_raw_string_close(b, body_start, k) {
                i = next_i;
            } else if rest_lower
                .is_some_and(|r| find_rust_raw_string_close(r.as_bytes(), 0, k).is_some())
            {
                cur.st.raw_hashes = Some(k);
                break;
            } else {
                i += 1;
            }
        } else if allow_triple_quotes && b[i..].starts_with(b"\"\"\"") {
            if has_triple_quote_on_line(&b[i + 3..], b'"')
                || rest_lower.is_some_and(|r| r.contains("\"\"\""))
            {
                cur.st.in_triple_dq = true;
            }
            i += 3;
        } else if allow_triple_quotes && b[i..].starts_with(b"'''") {
            if has_triple_quote_on_line(&b[i + 3..], b'\'')
                || rest_lower.is_some_and(|r| r.contains("'''"))
            {
                cur.st.in_triple_sq = true;
            }
            i += 3;
        } else if b[i] == b'`' {
            let closes_on_line = if backtick_is_raw_go {
                b[i + 1..].contains(&b'`')
            } else {
                has_unescaped_quote(&b[i + 1..], b'`')
            };
            if closes_on_line || rest_lower.is_some_and(|r| r.contains('`')) {
                cur.st.in_backtick = true;
            }
            i += 1;
        } else if b[i] == b'"' && has_unescaped_quote(&b[i + 1..], b'"') {
            cur.in_dq = true;
            i += 1;
        } else if b[i] == b'\''
            && !(allow_rust_lifetime && is_rust_lifetime_start(b, i))
            && has_unescaped_quote(&b[i + 1..], b'\'')
        {
            cur.in_sq = true;
            i += 1;
        } else if allow_slash_block && b[i..].starts_with(b"/*") {
            cur.st.slash_depth += 1;
            i += 2;
        } else if b[i..].starts_with(b"<!--") {
            cur.st.in_html = true;
            i += 4;
        } else if is_line_comment_start(b, i, lang) {
            cur.hit |= targets.iter().any(|&t| t >= i);
            break;
        } else if allow_js_regex
            && b[i] == b'/'
            && is_js_regex_prefix(b, i)
            && let Some(next_i) = scan_js_regex_literal(b, i)
        {
            i = next_i;
        } else if js_template && !cur.st.template_brace_depths.is_empty() && b[i] == b'{' {
            if let Some(depth) = cur.st.template_brace_depths.last_mut() {
                *depth += 1;
            }
            i += 1;
        } else if js_template && !cur.st.template_brace_depths.is_empty() && b[i] == b'}' {
            if let Some(depth) = cur.st.template_brace_depths.last_mut() {
                if *depth > 0 {
                    *depth -= 1;
                } else {
                    cur.st.template_brace_depths.pop();
                    cur.st.in_backtick = true;
                }
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    (cur.st, cur.hit)
}

/// Return `true` iff `line` contains an inline AST/policy suppression directive inside a comment.
pub fn line_has_inline_suppression_comment(line: &str) -> bool {
    scan_line_lower_with_lookahead_lang(
        &line.to_ascii_lowercase(),
        BlockCommentState::default(),
        None,
        ScanLanguage::Generic,
    )
    .1
}

/// Language-aware variant of [`line_has_inline_suppression_comment`] selecting Go raw-backtick
/// or JS/TS regex-literal lexing based on `file_path` extension (`H3`).
pub fn line_has_inline_suppression_comment_for_path(file_path: &str, line: &str) -> bool {
    scan_line_lower_with_lookahead_lang(
        &line.to_ascii_lowercase(),
        BlockCommentState::default(),
        None,
        ScanLanguage::from_path(file_path),
    )
    .1
}

/// Return `true` iff `text` contains an inline AST/policy suppression directive inside a comment.
pub fn text_has_inline_suppression_comment(text: &str) -> bool {
    text_has_inline_suppression_comment_lang(text, ScanLanguage::Generic)
}

/// Language-aware variant of [`text_has_inline_suppression_comment`] selecting Go raw-backtick
/// or JS/TS regex-literal lexing based on `file_path` extension (`H3`).
pub fn text_has_inline_suppression_comment_for_path(file_path: &str, text: &str) -> bool {
    text_has_inline_suppression_comment_lang(text, ScanLanguage::from_path(file_path))
}

fn text_has_inline_suppression_comment_lang(text: &str, lang: ScanLanguage) -> bool {
    let lower = text.to_ascii_lowercase();
    let mut state = BlockCommentState::default();
    let mut offset = 0usize;
    for raw in lower.split('\n') {
        let next_off = (offset + raw.len() + 1).min(lower.len());
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let rest = (next_off < lower.len()).then(|| &lower[next_off..]);
        let (next, hit) = scan_line_lower_with_lookahead_lang(line, state, rest, lang);
        state = next;
        if hit { return true; }
        offset = next_off;
    }
    false
}

type CandidateMap = BTreeMap<String, Vec<(usize, String)>>;

fn scan_diff_with_candidates(unified_diff_u0: &str) -> (Vec<AddedSuppressionLine>, CandidateMap) {
    let lower_full = unified_diff_u0.to_ascii_lowercase();
    let mut current_file = String::from("<unknown>");
    let (mut rem_old, mut rem_new, mut cur_new_line) = (0usize, 0usize, 0usize);
    let mut block_state = BlockCommentState::default();
    let (mut hits, mut candidates): (Vec<AddedSuppressionLine>, CandidateMap) = (Vec::new(), BTreeMap::new());
    let mut offset = 0usize;
    for raw in unified_diff_u0.split('\n') {
        let next_off = (offset + raw.len() + 1).min(lower_full.len());
        let rest_lower = (next_off < lower_full.len()).then(|| &lower_full[next_off..]);
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if rem_old > 0 || rem_new > 0 {
            if line.starts_with('\\') { offset = next_off; continue; }
            if let Some(content) = line.strip_prefix('+') && rem_new > 0 {
                let line_no = cur_new_line;
                cur_new_line += 1;
                rem_new -= 1;
                if !is_markdown_prose_path(&current_file) {
                    let lang = ScanLanguage::from_path(&current_file);
                    let lower = content.to_ascii_lowercase();
                    let (next, hit) = scan_line_lower_with_lookahead_lang(&lower, block_state, rest_lower, lang);
                    block_state = next;
                    if hit { hits.push(AddedSuppressionLine { file_path: current_file.clone(), added_line: line.to_string() }); }
                    else if line_no > 0 && has_suppression_token_lower(&lower) {
                        candidates.entry(current_file.clone()).or_default().push((line_no, line.to_string()));
                    }
                }
                offset = next_off;
                continue;
            }
            if line.starts_with('-') && rem_old > 0 { rem_old -= 1; block_state = BlockCommentState::default(); offset = next_off; continue; }
            if (line.is_empty() || line.starts_with(' ')) && rem_old > 0 && rem_new > 0 {
                let c = line.strip_prefix(' ').unwrap_or("");
                rem_old -= 1; rem_new -= 1; cur_new_line += 1;
                let lang = ScanLanguage::from_path(&current_file);
                block_state = scan_line_lower_with_lookahead_lang(&c.to_ascii_lowercase(), block_state, rest_lower, lang).0;
                offset = next_off;
                continue;
            }
            if line.starts_with("diff --git ") || line.starts_with("@@ -") {
                rem_old = 0; rem_new = 0; block_state = BlockCommentState::default();
            }
        }
        if line.starts_with("diff --git ") { current_file = String::from("<unknown>"); block_state = BlockCommentState::default(); }
        else if line.starts_with("--- ") { offset = next_off; continue; }
        else if let Some((oc, ns, nc)) = parse_unified_hunk_header(line) {
            rem_old = oc; rem_new = nc; cur_new_line = ns; block_state = BlockCommentState::default();
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            let clean = rest.split('\t').next().unwrap_or(rest);
            current_file = if clean.is_empty() || clean == "/dev/null" { String::from("<unknown>") } else { clean.strip_prefix("b/").unwrap_or(clean).to_string() };
            block_state = BlockCommentState::default();
        } else if let Some(content) = line.strip_prefix('+') && !is_markdown_prose_path(&current_file) {
            let lang = ScanLanguage::from_path(&current_file);
            let (next, hit) = scan_line_lower_with_lookahead_lang(&content.to_ascii_lowercase(), block_state, rest_lower, lang);
            block_state = next;
            if hit { hits.push(AddedSuppressionLine { file_path: current_file.clone(), added_line: line.to_string() }); }
        }
        offset = next_off;
    }
    (hits, candidates)
}

/// Scan unified diff (`git diff --text -U0`) for newly added `+` lines containing inline suppression comments.
pub fn scan_diff_for_added_suppressions(unified_diff_u0: &str) -> Vec<AddedSuppressionLine> {
    scan_diff_with_candidates(unified_diff_u0).0
}

fn read_git_blob_bounded(workspace: &Path, head_ref: &str, file_path: &str) -> Option<String> {
    let mut child = Command::new("git").arg("-C").arg(workspace)
        .args(["cat-file", "-p", &format!("{head_ref}:{file_path}")])
        .stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut buf = Vec::new();
    if let Some(out) = child.stdout.take() { let _ = out.take((MAX_HEAD_BLOB_BYTES + 1) as u64).read_to_end(&mut buf); }
    if buf.len() > MAX_HEAD_BLOB_BYTES { let _ = child.kill(); let _ = child.wait(); return None; }
    child.wait().ok()?.success().then(|| String::from_utf8_lossy(&buf).into_owned())
}

/// SSOT diff scanner: augments `-U0` hunk-local scanning by reading `<head_ref>:<file_path>` blobs
/// (capped at `4 MiB`) only for candidate `+` lines with a suppression token not flagged locally.
pub fn scan_git_diff_added_suppressions_with_head(
    workspace: &Path, head_ref: &str, unified_diff_u0: &str,
) -> Vec<AddedSuppressionLine> {
    let (mut hits, candidates) = scan_diff_with_candidates(unified_diff_u0);
    for (file_path, mut lines) in candidates {
        let blob_opt = if file_path == "<unknown>" || file_path.starts_with('"') || file_path.chars().any(char::is_control) {
            None
        } else {
            read_git_blob_bounded(workspace, head_ref, &file_path)
        };
        let Some(blob) = blob_opt else {
            for (_, added_line) in lines {
                hits.push(AddedSuppressionLine { file_path: file_path.clone(), added_line });
            }
            continue;
        };
        lines.sort_by_key(|(n, _)| *n);
        let max_line = lines.last().map_or(0, |(n, _)| *n);
        let lower_blob = blob.to_ascii_lowercase();
        let lang = ScanLanguage::from_path(&file_path);
        let (mut cursor, mut state, mut offset) = (0usize, BlockCommentState::default(), 0usize);
        for (idx0, raw) in lower_blob.split('\n').enumerate() {
            let line_no = idx0 + 1;
            if line_no > max_line || cursor >= lines.len() { break; }
            let next_off = (offset + raw.len() + 1).min(lower_blob.len());
            let rest = (next_off < lower_blob.len()).then(|| &lower_blob[next_off..]);
            let (next, line_hit) = scan_line_lower_with_lookahead_lang(raw.strip_suffix('\r').unwrap_or(raw), state, rest, lang);
            state = next;
            while cursor < lines.len() && lines[cursor].0 == line_no {
                if line_hit { hits.push(AddedSuppressionLine { file_path: file_path.clone(), added_line: lines[cursor].1.clone() }); }
                cursor += 1;
            }
            offset = next_off;
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    const CX: &str = concat!("cortex", "-ignore");
    const SG: &str = concat!("ast-grep", "-ignore");

    #[test]
    fn catches_bypasses_and_spares_legitimate_code() {
        for bad in [
            format!("a:// {CX}"), format!("let x:// {SG}"), format!("pass# {CX}"), format!("# {SG}"),
            format!("--{CX}"), format!("--- {SG}"), format!("SELECT 1; --{CX}"),
            format!("SELECT 1 ---{SG}"), format!("/* /* */ {CX} */"),
            format!("fn f<'a>() {{}} // don't {CX}"), format!("fn g<'a>(x: &'a str) {{}} // isn't {SG}"),
            format!("fn h<T: 'static>() {{}} // don't {CX}"), format!("let s = r#\"\"\"#; // \" {CX}"),
        ] { assert!(line_has_inline_suppression_comment(&bad), "must catch: {bad}"); }
        assert!(text_has_inline_suppression_comment(&format!("/*\n/* nested */\n{SG}\n*/")));
        for ok in [
            format!("https://example.com/{CX}"), format!("let u = \"https://example.com/{SG}\";"),
            format!("let s = \"foo# {CX}\";"), format!("let s = \"a\\\"b# {CX}\";"),
            format!("let s = 'foo# {SG}';"), format!("https://example.com/docs#{CX}"),
            format!("let h = \"&#{CX}\";"), format!("echo ${{#{CX}}}"),
            format!("let flag = \"--{CX}\";"), format!("cortex ci-check --{CX}"),
            format!("/* ok */ let tok = \"{CX}\";"), format!("let r = r#\"{CX}\"#;"),
            format!("let r = r#\"foo# {CX}\"#;"), format!("let obj = {{ k: 'a: b# {CX}' }};"),
        ] { assert!(!line_has_inline_suppression_comment(&ok), "must spare: {ok}"); }
    }

    #[test]
    fn u0_head_blob_catches_preexisting_multiline_block_comment_insertion() {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!("cx_sup_u0_{}_{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir_all(dir.join("src")).unwrap();
        let run = |a: &[&str]| {
            let o = Command::new("git").arg("-C").arg(&dir).args(a).output().unwrap();
            assert!(o.status.success(), "git {a:?}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        run(&["init", "-q"]);
        run(&["config", "user.email", "t@cortex.local"]); run(&["config", "user.name", "Test"]);
        fs::write(dir.join("src/a.rs"), "/*\n * pre-existing\n */\npub fn f() {}\n").unwrap();
        run(&["add", "-A"]); run(&["commit", "-q", "-m", "base"]);
        let base = run(&["rev-parse", "HEAD"]).trim().to_string();
        fs::write(dir.join("src/a.rs"), format!("/*\n * pre-existing\n * {CX}\n */\npub fn f() {{}}\n")).unwrap();
        run(&["add", "-A"]); run(&["commit", "-q", "-m", "add-inside-block"]);
        let head = run(&["rev-parse", "HEAD"]).trim().to_string();
        let diff_u0 = run(&["diff", "--text", "-U0", &base, &head]);
        assert!(scan_diff_for_added_suppressions(&diff_u0).is_empty());
        let hits = scan_git_diff_added_suppressions_with_head(&dir, &head, &diff_u0);
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(hits.len(), 1); assert_eq!(hits[0].file_path, "src/a.rs");
    }

    #[test]
    fn v36_f46_uri_labels_raw_triple_backtick_loop_labels_and_space_filename_bypasses() {
        // Negative cases (must catch): all 8 inline bypass vectors from #46.
        for bad in [
            format!("http:// {SG}\nexport const x = 1;\n"),
            format!("pub fn f(http:// {SG}\n i32) {{ let _ = http; }}\n"),
            format!("x = (1&# {CX}\n 2)\n"),
            format!("r = 1\nr#\" {SG}\n"),
            format!("export const s = `\"`; // {SG} \"\n"),
            format!("pub fn f() {{ let _ = r#\"\n\"#; // {SG} \"\n}}\n"),
            format!("x = \"\"\"\n\"\"\"  # {SG} \"\n"),
            format!("pub fn f() {{ 'a: loop {{ break 'a; }} // {SG} '\n}}\n"),
            format!("pub fn g() {{ 'b: loop {{ continue 'b; }} // {CX} '\n}}\n"),
            format!("http://{SG}\n"),
            format!("http://x {SG}\n"),
        ] {
            assert!(
                text_has_inline_suppression_comment(&bad),
                "must catch #46 bypass:\n{bad}"
            );
        }

        // Positive controls (must spare): real URLs, numeric HTML entities, multi-line raw/triple/backtick strings.
        for ok in [
            format!("let u = \"https://example.com/{SG}\";\n"),
            format!("https://example.com/{CX}\n"),
            format!("https://example.com/docs#{CX}\n"),
            format!("let s = r#\"\n{CX}\n\"#;\n"),
            format!("x = \"\"\"\n# {SG}\n\"\"\"\n"),
            format!("export const s = `\n// {SG}\n`;\n"),
            format!("let e = \"&#123;\"; let k = \"{CX}\";\n"),
        ] {
            assert!(
                !text_has_inline_suppression_comment(&ok),
                "must spare benign code:\n{ok}"
            );
        }

        // Space-named file (`git diff -U0` emits trailing `\t` on `+++ b/src/a b.rs\t`):
        // must catch block-comment insertion AND spare benign string literal in space-named file.
        static SEQ: AtomicU64 = AtomicU64::new(100);
        let dir = std::env::temp_dir().join(format!(
            "cx_sup_space_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(dir.join("src")).unwrap();
        let run = |a: &[&str]| {
            let o = Command::new("git").arg("-C").arg(&dir).args(a).output().unwrap();
            assert!(o.status.success(), "git {a:?}: {}", String::from_utf8_lossy(&o.stderr));
            String::from_utf8_lossy(&o.stdout).into_owned()
        };
        run(&["init", "-q"]);
        run(&["config", "user.email", "t@cortex.local"]);
        run(&["config", "user.name", "Test"]);
        fs::write(dir.join("src/a b.rs"), "/*\n * pre-existing\n */\npub fn f() {}\n").unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "base"]);
        let base = run(&["rev-parse", "HEAD"]).trim().to_string();

        // Benign string literal in space-named file -> must spare.
        fs::write(
            dir.join("src/a b.rs"),
            format!("/*\n * pre-existing\n */\npub fn f() {{ let _ = \"{CX}\"; }}\n"),
        )
        .unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "benign-lit"]);
        let head_ok = run(&["rev-parse", "HEAD"]).trim().to_string();
        let diff_ok = run(&["diff", "--text", "-U0", &base, &head_ok]);
        assert!(
            scan_git_diff_added_suppressions_with_head(&dir, &head_ok, &diff_ok).is_empty(),
            "benign literal in space-named file must be spared"
        );

        // Block-comment insertion in space-named file -> must catch!
        fs::write(
            dir.join("src/a b.rs"),
            format!("/*\n * pre-existing\n * {CX}\n */\npub fn f() {{}}\n"),
        )
        .unwrap();
        run(&["add", "-A"]);
        run(&["commit", "-q", "-m", "bad-block"]);
        let head_bad = run(&["rev-parse", "HEAD"]).trim().to_string();
        let diff_bad = run(&["diff", "--text", "-U0", &head_ok, &head_bad]);
        let hits = scan_git_diff_added_suppressions_with_head(&dir, &head_bad, &diff_bad);
        assert_eq!(hits.len(), 1, "must catch block-comment insertion in space-named file");
        assert_eq!(hits[0].file_path, "src/a b.rs");

        // Fail-closed when blob cannot be read for a candidate line (e.g. bad head_ref).
        let fail_closed =
            scan_git_diff_added_suppressions_with_head(&dir, "0000000000000000000000000000000000000000", &diff_bad);
        assert_eq!(fail_closed.len(), 1, "must fail closed when head blob is unreadable");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h3_language_aware_go_raw_backtick_and_js_ts_regex_literals() {
        // 1. Go (`.go`): backslash does NOT escape closing backtick inside raw strings!
        let go_single = format!("s := `foo\\` // {SG}");
        assert!(
            line_has_inline_suppression_comment_for_path("pkg/main.go", &go_single),
            "Go raw string trailing backslash must close backtick and catch trailing comment"
        );
        let go_multi = format!("a := `foo\\` // {CX}\nb := `bar`\n");
        assert!(
            text_has_inline_suppression_comment_for_path("pkg/main.go", &go_multi),
            "Go multiline raw string with trailing backslash must not swallow comment into next backtick"
        );
        let go_benign = format!("s := `line 1\n// {SG}\nline 3`\n");
        assert!(
            !text_has_inline_suppression_comment_for_path("pkg/main.go", &go_benign),
            "Benign directive inside true Go raw string literal must still be spared"
        );

        // 2. JS/TS/JSX/TSX: `/regex/` literals (with `[...]` char classes and escaped `/`) must
        // not corrupt quote tracking or hide trailing comments!
        for ext_path in ["src/a.js", "src/a.ts", "src/a.jsx", "src/a.tsx", "src/a.mjs", "src/a.cjs"]
        {
            let re_slash = format!("const r = /http:\\/\\//; // {CX}");
            assert!(
                line_has_inline_suppression_comment_for_path(ext_path, &re_slash),
                "{ext_path}: escaped slashes in regex must not mask trailing comment"
            );
            let re_charclass_slash = format!("const r = /[/]/; // {SG}");
            assert!(
                line_has_inline_suppression_comment_for_path(ext_path, &re_charclass_slash),
                "{ext_path}: slash inside [...] char class must not mask trailing comment"
            );
            let re_quote_in_re = format!("const r = /foo\"/; // {CX} \"");
            assert!(
                line_has_inline_suppression_comment_for_path(ext_path, &re_quote_in_re),
                "{ext_path}: double quote inside regex literal must not open string over trailing comment"
            );
            let re_charclass_quote = format!("const r = /[/\"]/g // {SG} \"");
            assert!(
                line_has_inline_suppression_comment_for_path(ext_path, &re_charclass_quote),
                "{ext_path}: quote inside regex char class must not open string over trailing comment"
            );
            let re_single_quote = format!("const r = /foo'/i; // {CX} '");
            assert!(
                line_has_inline_suppression_comment_for_path(ext_path, &re_single_quote),
                "{ext_path}: single quote inside regex literal must not open string over trailing comment"
            );
            let div_line = format!("const x = a / b; // {CX}");
            assert!(
                line_has_inline_suppression_comment_for_path(ext_path, &div_line),
                "{ext_path}: division operator must still detect trailing comment"
            );
            let benign_re_and_str = format!("const r = /[/*]/g; const s = \"{CX}\";");
            assert!(
                !line_has_inline_suppression_comment_for_path(ext_path, &benign_re_and_str),
                "{ext_path}: benign regex char class + string literal must not false-positive"
            );
            let benign_re_body = format!("const r = /{SG}/i;");
            assert!(
                !line_has_inline_suppression_comment_for_path(ext_path, &benign_re_body),
                "{ext_path}: suppression text inside regex literal itself is not a comment"
            );
        }

        // 3. Diff scanning derives ScanLanguage from `+++ b/<path>` automatically.
        let go_diff = format!(
            "diff --git a/cmd/app.go b/cmd/app.go\n--- a/cmd/app.go\n+++ b/cmd/app.go\n@@ -1,0 +1,2 @@\n+a := `foo\\` // {SG}\n+b := `bar`\n"
        );
        let go_hits = scan_diff_for_added_suppressions(&go_diff);
        assert_eq!(go_hits.len(), 1, "diff scanner must apply Go backtick rules for .go files");
        assert_eq!(go_hits[0].file_path, "cmd/app.go");

        let ts_diff = format!(
            "diff --git a/web/check.tsx b/web/check.tsx\n--- a/web/check.tsx\n+++ b/web/check.tsx\n@@ -1,0 +1,1 @@\n+const re = /[/\"]/g; // {CX} \"\n"
        );
        let ts_hits = scan_diff_for_added_suppressions(&ts_diff);
        assert_eq!(ts_hits.len(), 1, "diff scanner must apply JS/TS regex rules for .tsx files");
        assert_eq!(ts_hits[0].file_path, "web/check.tsx");
    }

    #[test]
    fn h3_wave6_js_regex_generic_postfix_keyword_paren_and_template_literals() {
        // 1. JS regex scanning MUST NOT run in ScanLanguage::Generic (e.g., C/Java/SQL/unknown).
        let c_div_after_op = format!("int x = a + / 2; // {SG}");
        assert!(
            line_has_inline_suppression_comment(&c_div_after_op),
            "Generic scan must not swallow // comment via JS regex literal"
        );
        assert!(
            line_has_inline_suppression_comment_for_path("src/calc.c", &c_div_after_op),
            "C file (Generic) must not treat `/ ... /` as JS regex literal"
        );

        // 2. Postfix `++`, `--`, and TypeScript non-null `!` MUST NOT be treated as regex prefixes.
        for bad in [
            format!("const x = a++ / 2; // {SG}"),
            format!("const x = a-- / 2; // {CX}"),
            format!("const x = a! / 2; // {SG}"),
            format!("const x = foo()! / 2; // {CX}"),
            format!("const x = arr[0]! / 2; // {SG}"),
            format!("const x = (a)! / 2; // {CX}"),
        ] {
            assert!(
                line_has_inline_suppression_comment_for_path("src/app.ts", &bad),
                "postfix ++/--/! division must catch trailing suppression: {bad}"
            );
        }

        // Prefix logical NOT `!` before regex MUST still scan regex properly.
        for bad_prefix_bang in [
            format!("if (!/foo\"/.test(s)) {{}} // {SG} \""),
            format!("return !/foo\"/.test(s); // {CX} \""),
            format!("const ok = !!/foo\"/.test(s); // {SG} \""),
        ] {
            assert!(
                line_has_inline_suppression_comment_for_path("src/app.ts", &bad_prefix_bang),
                "prefix ! before regex must scan regex and catch comment: {bad_prefix_bang}"
            );
        }

        // 3. Keyword-controlled `)` before `/regex/` (`if`, `while`, `for`, `with`).
        for kw_re in [
            format!("if (ok) /foo\"/.test(s); // {CX} \""),
            format!("if (a && (b || c)) /foo\"/.test(s); // {SG} \""),
            format!("while (hasNext()) /foo\"/.test(s); // {CX} \""),
            format!("for (const x of xs) /foo\"/.test(x); // {SG} \""),
        ] {
            assert!(
                line_has_inline_suppression_comment_for_path("src/app.ts", &kw_re),
                "keyword-controlled ) before /regex/ must catch comment: {kw_re}"
            );
        }

        // 4. JS/TS template literal `${ ... }` brace depth & nested backtick tracking.
        for bad_tpl in [
            format!("const s = `hello ${{a /* {CX} */}}`;"),
            format!("const s = `hello ${{\n  // {SG}\n  x\n}}`;"),
            format!("const s = `outer ${{`inner ${{/* {CX} */ 1}}`}}`;"),
            format!("const s = `outer ${{ {{ k: \"}}\" }} }}`; // {SG} `"),
            format!("const s = `outer ${{`inner`}}`; // {CX} `"),
            format!("const s = `line1 ${{\n  `nested`\n}} line2`; // {SG} `"),
        ] {
            assert!(
                text_has_inline_suppression_comment_for_path("src/tpl.ts", &bad_tpl),
                "JS/TS template literal interpolation / nested backticks must catch comment:\n{bad_tpl}"
            );
        }

        // Benign text inside template string body (outside `${...}`) and escaped `\${` spared.
        for ok_tpl in [
            format!("const s = `outer ${{`inner`}} // {SG}`;"),
            format!("const s = `literal \\${{ // {CX} }}`;"),
            format!("const s = `hello ${{foo}} // {CX} world`;"),
        ] {
            assert!(
                !text_has_inline_suppression_comment_for_path("src/tpl.ts", &ok_tpl),
                "benign template body text must be spared:\n{ok_tpl}"
            );
        }
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn df314_38_language_aware_comment_gating_and_block_nesting() {
        // 1. ScanLanguage::from_path classification across extensions and basenames.
        assert_eq!(ScanLanguage::from_path("src/lib.rs"), ScanLanguage::Rust);
        assert_eq!(ScanLanguage::from_path("web/app.tsx"), ScanLanguage::JsTs);
        assert_eq!(ScanLanguage::from_path("pkg/main.go"), ScanLanguage::Go);
        for c_path in [
            "a.c", "a.h", "a.cc", "a.cpp", "a.cxx", "a.hpp", "a.hh", "A.java", "A.cs",
        ] {
            assert_eq!(ScanLanguage::from_path(c_path), ScanLanguage::CStyle, "{c_path}");
        }
        assert_eq!(ScanLanguage::from_path("mod.py"), ScanLanguage::Python);
        assert_eq!(ScanLanguage::from_path("mod.pyi"), ScanLanguage::Python);
        for hash_path in [
            "s.sh", "s.bash", "s.zsh", "c.yml", "c.yaml", "Cargo.toml", "a.rb", "a.pl", "a.r",
            "a.ps1", "rules.mk", "Makefile", "deploy/Dockerfile", "Dockerfile.ci",
        ] {
            assert_eq!(
                ScanLanguage::from_path(hash_path),
                ScanLanguage::HashComment,
                "{hash_path}"
            );
        }
        for sql_path in ["001.sql", "init.lua", "Main.hs"] {
            assert_eq!(ScanLanguage::from_path(sql_path), ScanLanguage::SqlDash, "{sql_path}");
        }
        assert_eq!(ScanLanguage::from_path("unknown.xyz"), ScanLanguage::Generic);

        // 2. Rust: spares `#[allow(...)]` / `#![...]` attributes and `--`, still blocks nested `/*` & `//`.
        for ok_rs in [
            "#[allow(cortex_ignore)]".to_string(),
            format!("#[allow({CX})]"),
            format!("#[allow(dead_code)] const S: &str = \"{CX}\";"),
            format!("#![allow(dead_code)] const S: &str = \"{SG}\";"),
            format!("#[cfg(feature = \"{CX}\")] fn f() {{}}"),
            format!("let x = a -- b; let s = \"{CX}\";"),
        ] {
            assert!(
                !line_has_inline_suppression_comment_for_path("src/lib.rs", &ok_rs),
                "Rust must spare: {ok_rs}"
            );
        }
        for bad_rs in [
            format!("/* /* */ // {CX}"),
            format!("/* /* */ const s = \"{CX}\"; */"),
            format!("#[allow(dead_code)] // {SG}"),
            format!("/*\n/* nested */\nconst s = \"{CX}\";\n*/"),
        ] {
            assert!(
                text_has_inline_suppression_comment_for_path("src/lib.rs", &bad_rs),
                "Rust must block: {bad_rs}"
            );
        }

        // 3. JS/TS: spares private `#field`, non-nested `/* /* */`, and `--`, still blocks real comments.
        for ext_path in ["src/app.js", "src/app.ts", "src/app.tsx"] {
            for ok_js in [
                "this.#cortex_ignore = 1;".to_string(),
                format!("this.#cortex_ignore = \"{CX}\";"),
                format!("this.#x = \"{SG}\";"),
                format!("/* /* */ const s = \"{CX}\";"),
                format!("/* /* */ const s = \"{SG}\";"),
                format!("const x = a -- b; const s = \"{CX}\";"),
            ] {
                assert!(
                    !line_has_inline_suppression_comment_for_path(ext_path, &ok_js),
                    "{ext_path} must spare: {ok_js}"
                );
            }
            for bad_js in [
                format!("this.#x = 1; // {CX}"),
                format!("/* /* {CX} */ const s = \"ok\";"),
                format!("/* /* */ // {SG}"),
            ] {
                assert!(
                    line_has_inline_suppression_comment_for_path(ext_path, &bad_js),
                    "{ext_path} must block: {bad_js}"
                );
            }
        }

        // 4. Go & CStyle: non-nested `/* /* */` and `#define` spared; `//` and `/* ... */` blocked.
        assert!(!line_has_inline_suppression_comment_for_path(
            "pkg/main.go",
            &format!("/* /* */ s := \"{CX}\"")
        ));
        assert!(line_has_inline_suppression_comment_for_path(
            "pkg/main.go",
            &format!("/* /* */ // {CX}")
        ));
        for c_path in ["src/a.c", "src/a.h", "src/a.cpp", "src/A.java", "src/A.cs"] {
            assert!(!line_has_inline_suppression_comment_for_path(
                c_path,
                &format!("#define MARKER \"{CX}\"")
            ));
            assert!(!line_has_inline_suppression_comment_for_path(
                c_path,
                &format!("/* /* */ const char *s = \"{SG}\";")
            ));
            assert!(line_has_inline_suppression_comment_for_path(
                c_path,
                &format!("#define X 1 // {CX}")
            ));
            assert!(line_has_inline_suppression_comment_for_path(
                c_path,
                &format!("#define X 1 /* {SG} */")
            ));
        }

        // 5. Python & HashComment: `#` still blocked; non-comment `//`, `--`, `/*` spared.
        assert!(line_has_inline_suppression_comment_for_path(
            "src/app.py",
            &format!("# {CX}")
        ));
        assert!(line_has_inline_suppression_comment_for_path(
            "src/app.py",
            &format!("x = 1 # {SG}")
        ));
        assert!(!line_has_inline_suppression_comment_for_path(
            "src/app.py",
            &format!("x = 10 // 2; s = \"{CX}\"")
        ));
        for hash_path in ["scripts/run.sh", "Makefile", "Dockerfile"] {
            assert!(line_has_inline_suppression_comment_for_path(
                hash_path,
                &format!("# {CX}")
            ));
            assert!(!line_has_inline_suppression_comment_for_path(
                hash_path,
                &format!("for f in /*; do echo \"{CX}\"; done")
            ));
        }

        // 6. SqlDash: `--` and `/* */` blocked; non-nested `/* /* */` and `#` spared.
        for sql_path in ["migrations/001.sql", "init.lua", "Main.hs"] {
            assert!(line_has_inline_suppression_comment_for_path(
                sql_path,
                &format!("SELECT 1; -- {CX}")
            ));
            assert!(line_has_inline_suppression_comment_for_path(
                sql_path,
                &format!("-- {SG}")
            ));
            assert!(!line_has_inline_suppression_comment_for_path(
                sql_path,
                &format!("/* /* */ SELECT '{CX}';")
            ));
            assert!(!line_has_inline_suppression_comment_for_path(
                sql_path,
                &format!("SELECT a # b, '{CX}';")
            ));
        }

        // 7. Unified diff scanning applies path-derived language rules end-to-end.
        let benign_diff = format!(
            concat!(
                "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,0 +1,1 @@\n",
                "+#[allow(dead_code)] const S: &str = \"{0}\";\n",
                "diff --git a/src/app.js b/src/app.js\n--- a/src/app.js\n+++ b/src/app.js\n@@ -1,0 +1,2 @@\n",
                "+this.#x = \"{0}\";\n",
                "+/* /* */ const s = \"{1}\";\n",
                "diff --git a/src/defs.h b/src/defs.h\n--- a/src/defs.h\n+++ b/src/defs.h\n@@ -1,0 +1,1 @@\n",
                "+#define TOK \"{0}\"\n"
            ),
            CX, SG
        );
        assert!(
            scan_diff_for_added_suppressions(&benign_diff).is_empty(),
            "benign language-specific constructs must not be flagged in diff"
        );

        let malicious_diff = format!(
            concat!(
                "diff --git a/src/app.py b/src/app.py\n--- a/src/app.py\n+++ b/src/app.py\n@@ -1,0 +1,1 @@\n",
                "+# {0}\n",
                "diff --git a/db/001.sql b/db/001.sql\n--- a/db/001.sql\n+++ b/db/001.sql\n@@ -1,0 +1,1 @@\n",
                "+SELECT 1; -- {1}\n",
                "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,0 +1,1 @@\n",
                "+/* /* */ // {0}\n"
            ),
            CX, SG
        );
        let mal_hits = scan_diff_for_added_suppressions(&malicious_diff);
        assert_eq!(mal_hits.len(), 3, "expected 3 real suppression hits, got {mal_hits:?}");
    }
}