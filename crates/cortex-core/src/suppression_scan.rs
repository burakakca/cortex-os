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

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct BlockCommentState {
    slash_depth: usize,
    in_html: bool,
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
    (pos > 0 && has_known_uri_scheme_at_colon(bytes, pos - 1)) || token_has_known_uri_prefix(bytes, pos)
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

fn is_rust_raw_string_hash(bytes: &[u8], pos: usize) -> bool {
    let l = bytes[..pos].iter().rposition(|&c| c != b'#').map_or(0, |i| i + 1);
    if l == 0 || bytes[l - 1] != b'r' { return false; }
    let p = l - 1 - usize::from(l >= 2 && matches!(bytes[l - 2], b'b' | b'c'));
    (p == 0 || !(bytes[p - 1].is_ascii_alphanumeric() || bytes[p - 1] == b'_'))
        && bytes[pos + 1..].iter().find(|&&c| c != b'#') == Some(&b'"')
}

fn is_line_comment_start(bytes: &[u8], pos: usize) -> bool {
    if bytes[pos..].starts_with(b"//") && !is_url_slash_slash(bytes, pos) { return true; }
    if bytes[pos] == b'#'
        && !token_has_known_uri_prefix(bytes, pos)
        && !(pos > 0 && bytes[pos - 1] == b'&')
        && !(pos >= 2 && bytes[pos - 2] == b'$' && bytes[pos - 1] == b'{')
        && !is_rust_raw_string_hash(bytes, pos)
    { return true; }
    if bytes[pos..].starts_with(b"--") {
        let trimmed = bytes[..pos].strip_prefix(b"+").unwrap_or(&bytes[..pos]).trim_ascii();
        let prefix_ok = pos == 0 || (pos == 1 && bytes[0] == b'+') || bytes[pos - 1].is_ascii_whitespace()
            || matches!(bytes[pos - 1], b';' | b')' | b']' | b'}' | b',' | b'\'' | b'"' | b'`');
        return trimmed.is_empty() || trimmed.ends_with(b";")
            || (prefix_ok && bytes.get(pos + 2).is_some_and(|c| c.is_ascii_whitespace() || *c == b'-'));
    }
    false
}

fn parse_rust_raw_string_end(bytes: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && (bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_') { return None; }
    let r_idx = if bytes.get(pos) == Some(&b'r') { pos }
        else if matches!(bytes.get(pos), Some(b'b' | b'c')) && bytes.get(pos + 1) == Some(&b'r') { pos + 1 }
        else { return None; };
    let mut k = 0usize;
    while bytes.get(r_idx + 1 + k) == Some(&b'#') { k += 1; }
    if bytes.get(r_idx + 1 + k) != Some(&b'"') { return None; }
    let mut p = r_idx + 2 + k;
    while p < bytes.len() {
        if bytes[p] == b'"' && bytes.get(p + 1..p + 1 + k).is_some_and(|s| s.iter().all(|&c| c == b'#')) {
            return Some(p + 1 + k);
        }
        p += 1;
    }
    None
}

fn is_rust_lifetime_start(bytes: &[u8], pos: usize) -> bool {
    if bytes.get(pos) != Some(&b'\'') || !bytes.get(pos + 1).is_some_and(|c| c.is_ascii_lowercase() || *c == b'_') {
        return false;
    }
    let mut j = pos + 2;
    while bytes.get(j).is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_') { j += 1; }
    if bytes.get(j) == Some(&b'\'') { return false; }
    let prev = bytes[..pos].trim_ascii_end();
    prev.ends_with(b"<") || prev.ends_with(b"&") || prev.ends_with(b"+")
        || &bytes[pos + 1..j] == b"static"
        || matches!(bytes.get(j), Some(b'>' | b'+' | b')'))
        || (bytes.get(j) == Some(&b':') && (prev.is_empty() || matches!(prev.last(), Some(b';' | b'{' | b'('))))
}

fn scan_line_lower(line_lower: &str, mut st: BlockCommentState) -> (BlockCommentState, bool) {
    let mut targets = Vec::new();
    if has_suppression_token_lower(line_lower) {
        for tok in [TOK_CORTEX, TOK_AST_GREP] {
            targets.extend(line_lower.match_indices(tok).map(|(idx, _)| idx));
        }
    }
    let b = line_lower.as_bytes();
    let (mut in_dq, mut in_sq, mut hit, mut i) = (false, false, false, 0usize);
    while i < b.len() {
        if st.slash_depth > 0 {
            if b[i..].starts_with(b"/*") { st.slash_depth += 1; i += 2; }
            else if b[i..].starts_with(b"*/") { st.slash_depth = st.slash_depth.saturating_sub(1); i += 2; }
            else { hit |= targets.contains(&i); i += 1; }
        } else if st.in_html {
            if b[i..].starts_with(b"-->") { st.in_html = false; i += 3; }
            else { hit |= targets.contains(&i); i += 1; }
        } else if in_dq || in_sq {
            let q = if in_dq { b'"' } else { b'\'' };
            if b[i] == b'\\' && i + 1 < b.len() { i += 2; }
            else { if b[i] == q { in_dq = false; in_sq = false; } i += 1; }
        } else if let Some(next_i) = parse_rust_raw_string_end(b, i) { i = next_i; }
        else if b[i] == b'"' && has_unescaped_quote(&b[i + 1..], b'"') { in_dq = true; i += 1; }
        else if b[i] == b'\'' && !is_rust_lifetime_start(b, i) && has_unescaped_quote(&b[i + 1..], b'\'') { in_sq = true; i += 1; }
        else if b[i..].starts_with(b"/*") { st.slash_depth += 1; i += 2; }
        else if b[i..].starts_with(b"<!--") { st.in_html = true; i += 4; }
        else if is_line_comment_start(b, i) { hit |= targets.iter().any(|&t| t >= i); break; }
        else { i += 1; }
    }
    (st, hit)
}

/// Return `true` iff `line` contains an inline AST/policy suppression directive inside a comment.
pub fn line_has_inline_suppression_comment(line: &str) -> bool {
    scan_line_lower(&line.to_ascii_lowercase(), BlockCommentState::default()).1
}

/// Return `true` iff `text` contains an inline AST/policy suppression directive inside a comment.
pub fn text_has_inline_suppression_comment(text: &str) -> bool {
    let mut state = BlockCommentState::default();
    for raw in text.lines() {
        let (next, hit) = scan_line_lower(&raw.strip_suffix('\r').unwrap_or(raw).to_ascii_lowercase(), state);
        state = next;
        if hit { return true; }
    }
    false
}

type CandidateMap = BTreeMap<String, Vec<(usize, String)>>;

fn scan_diff_with_candidates(unified_diff_u0: &str) -> (Vec<AddedSuppressionLine>, CandidateMap) {
    let mut current_file = String::from("<unknown>");
    let (mut rem_old, mut rem_new, mut cur_new_line) = (0usize, 0usize, 0usize);
    let mut block_state = BlockCommentState::default();
    let (mut hits, mut candidates): (Vec<AddedSuppressionLine>, CandidateMap) = (Vec::new(), BTreeMap::new());
    for raw in unified_diff_u0.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if rem_old > 0 || rem_new > 0 {
            if line.starts_with('\\') { continue; }
            if let Some(content) = line.strip_prefix('+') && rem_new > 0 {
                let line_no = cur_new_line;
                cur_new_line += 1;
                rem_new -= 1;
                if !is_markdown_prose_path(&current_file) {
                    let lower = content.to_ascii_lowercase();
                    let (next, hit) = scan_line_lower(&lower, block_state);
                    block_state = next;
                    if hit { hits.push(AddedSuppressionLine { file_path: current_file.clone(), added_line: line.to_string() }); }
                    else if line_no > 0 && has_suppression_token_lower(&lower) {
                        candidates.entry(current_file.clone()).or_default().push((line_no, line.to_string()));
                    }
                }
                continue;
            }
            if line.starts_with('-') && rem_old > 0 { rem_old -= 1; block_state = BlockCommentState::default(); continue; }
            if let Some(c) = line.strip_prefix(' ') && rem_old > 0 && rem_new > 0 {
                rem_old -= 1; rem_new -= 1; cur_new_line += 1;
                block_state = scan_line_lower(&c.to_ascii_lowercase(), block_state).0;
                continue;
            }
            if line.starts_with("diff --git ") || line.starts_with("@@ -") {
                rem_old = 0; rem_new = 0; block_state = BlockCommentState::default();
            }
        }
        if line.starts_with("diff --git ") { current_file = String::from("<unknown>"); block_state = BlockCommentState::default(); }
        else if line.starts_with("--- ") { continue; }
        else if let Some((oc, ns, nc)) = parse_unified_hunk_header(line) {
            rem_old = oc; rem_new = nc; cur_new_line = ns; block_state = BlockCommentState::default();
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            current_file = if rest.is_empty() || rest == "/dev/null" { String::from("<unknown>") } else { rest.strip_prefix("b/").unwrap_or(rest).to_string() };
            block_state = BlockCommentState::default();
        } else if let Some(content) = line.strip_prefix('+') && !is_markdown_prose_path(&current_file) {
            let (next, hit) = scan_line_lower(&content.to_ascii_lowercase(), block_state);
            block_state = next;
            if hit { hits.push(AddedSuppressionLine { file_path: current_file.clone(), added_line: line.to_string() }); }
        }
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
        if file_path == "<unknown>" || file_path.starts_with('"') || file_path.chars().any(char::is_control) { continue; }
        let Some(blob) = read_git_blob_bounded(workspace, head_ref, &file_path) else { continue; };
        lines.sort_by_key(|(n, _)| *n);
        let max_line = lines.last().map_or(0, |(n, _)| *n);
        let (mut cursor, mut state) = (0usize, BlockCommentState::default());
        for (idx0, raw) in blob.lines().enumerate() {
            let line_no = idx0 + 1;
            if line_no > max_line || cursor >= lines.len() { break; }
            let (next, line_hit) = scan_line_lower(&raw.strip_suffix('\r').unwrap_or(raw).to_ascii_lowercase(), state);
            state = next;
            while cursor < lines.len() && lines[cursor].0 == line_no {
                if line_hit { hits.push(AddedSuppressionLine { file_path: file_path.clone(), added_line: lines[cursor].1.clone() }); }
                cursor += 1;
            }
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
}