//! POSIX `namei`-style component-by-component symlink and `..` path resolution primitives.
//!
//! Enforces Seraph's Sprint 2 Hygiene Gate: raw ancestor symlinks preceding `..` segments
//! (`d1/d2/sym_plugins/../hooks.json`) are rejected BEFORE any lexical `..` folding.

#![forbid(unsafe_code)]

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// Maximum path segment depth accepted before failing closed (`O(d)` DoS protection).
pub(crate) const MAX_PATH_SEGMENT_DEPTH: usize = 256;

pub(crate) fn strip_path_prefix<'a>(abs: &'a str, base: &str) -> Option<&'a str> {
    if base == "/" {
        abs.strip_prefix('/')
    } else {
        abs.strip_prefix(base).and_then(|rest| rest.strip_prefix('/'))
    }
}

pub(crate) fn normalized_home_roots(home: &Path) -> Vec<String> {
    let mut roots = Vec::with_capacity(2);
    let lex = normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/"));
    if !lex.is_empty() {
        roots.push(lex);
    }
    if let Ok(canon) = fs::canonicalize(home) {
        let c = normalize_lexical_abs(&canon.to_string_lossy().replace('\\', "/"));
        if !c.is_empty() && !roots.contains(&c) {
            roots.push(c);
        }
    }
    roots
}

pub(crate) fn normalize_lexical_abs(raw_abs: &str) -> String {
    let mut stack: Vec<&str> = Vec::new();
    for part in raw_abs.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            p => stack.push(p),
        }
    }
    if stack.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", stack.join("/"))
    }
}

pub(crate) fn normalize_lexical_rel(raw_rel: &str) -> Option<Vec<String>> {
    let mut stack: Vec<String> = Vec::new();
    let mut seen = 0usize;
    for part in raw_rel.split('/') {
        if matches!(part, "" | ".") {
            continue;
        }
        seen += 1;
        if seen > MAX_PATH_SEGMENT_DEPTH {
            return None;
        }
        if part == ".." {
            stack.pop()?;
        } else {
            stack.push(part.to_string());
        }
    }
    Some(stack)
}

/// Resolve an absolute path component-by-component like POSIX `namei` in a single `O(d)` walk down
/// until the first `ENOENT`, resolving existing symlinks BEFORE subsequent `..` segments while
/// preserving non-existent trailing segments. Fails closed (`None`) if depth exceeds
/// `MAX_PATH_SEGMENT_DEPTH` or on broken symlinks / permission errors.
pub(crate) fn resolve_kernel_abs_preserving_tail(raw_abs: &str) -> Option<String> {
    let mut cur = PathBuf::from("/");
    let mut tail: Vec<String> = Vec::new();
    let mut missing = false;
    let mut seg_count = 0usize;

    for part in raw_abs.split('/') {
        if matches!(part, "" | ".") {
            continue;
        }
        seg_count += 1;
        if seg_count > MAX_PATH_SEGMENT_DEPTH {
            return None;
        }
        if part == ".." {
            if !tail.is_empty() {
                tail.pop();
                if tail.is_empty() {
                    missing = false;
                }
            } else if !cur.pop() {
                cur = PathBuf::from("/");
            }
            continue;
        }
        if missing {
            tail.push(part.to_string());
            continue;
        }
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    cur = fs::canonicalize(&cur).ok()?;
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                cur.pop();
                missing = true;
                tail.push(part.to_string());
            }
            Err(_) => return None,
        }
    }

    if cur != Path::new("/")
        && let Ok(canon) = fs::canonicalize(&cur)
    {
        cur = canon;
    }
    for seg in tail {
        cur.push(seg);
    }
    Some(normalize_lexical_abs(&cur.to_string_lossy().replace('\\', "/")))
}

/// Walk raw segments BEFORE any lexical `..` folding.
pub(crate) fn rejects_raw_ancestor_symlinks_before_dotdot(
    workspace_root: &Path,
    ws_canon_opt: Option<&Path>,
    raw_rel: &str,
) -> bool {
    let mut cur = workspace_root.to_path_buf();
    let mut depth_from_ws = 0usize;
    let mut saw_ancestor_symlink = false;
    let mut seen = 0usize;

    for part in raw_rel.split('/') {
        if matches!(part, "" | ".") {
            continue;
        }
        seen += 1;
        if seen > MAX_PATH_SEGMENT_DEPTH {
            return true;
        }
        if part == ".." {
            if saw_ancestor_symlink || depth_from_ws == 0 || !cur.pop() {
                return true;
            }
            depth_from_ws -= 1;
            continue;
        }
        cur.push(part);
        depth_from_ws += 1;
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            saw_ancestor_symlink = true;
            let (Ok(canon), Some(ws_canon)) = (fs::canonicalize(&cur), ws_canon_opt) else {
                return true;
            };
            if !canon.starts_with(ws_canon) {
                return true;
            }
        }
    }
    false
}

pub(crate) fn check_rel_with_ancestors<F>(
    workspace_root: &Path,
    ws_canon_opt: Option<&Path>,
    segs: Vec<String>,
    depth: usize,
    is_protected_fn: &F,
) -> bool
where
    F: Fn(&[&str]) -> bool,
{
    if depth > 4 || segs.len() > MAX_PATH_SEGMENT_DEPTH {
        return true;
    }
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    if is_protected_fn(&refs) {
        return true;
    }
    let mut cur = workspace_root.to_path_buf();
    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            let (Ok(canon), Some(ws_canon)) = (fs::canonicalize(&cur), ws_canon_opt) else {
                return true;
            };
            let Ok(resolved_rel) = canon.strip_prefix(ws_canon) else {
                return true;
            };
            let mut combined: Vec<String> = resolved_rel
                .components()
                .filter_map(|c| match c {
                    Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect();
            combined.extend(segs[idx + 1..].iter().cloned());
            if check_rel_with_ancestors(ws_canon, Some(ws_canon), combined, depth + 1, is_protected_fn)
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn extract_abs_workspace_rel<'a>(
    norm: &str,
    abs_lex: &str,
    abs_canon: Option<&str>,
    workspace_root: &'a Path,
    ws_lex: &str,
    ws_canon_path: Option<&Path>,
    ws_canon: Option<&str>,
) -> Option<(&'a Path, String)> {
    let ws_raw_clean = workspace_root
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    let ws_raw_base = if ws_raw_clean.is_empty() { "/" } else { ws_raw_clean.as_str() };
    let raw_rel_opt = strip_path_prefix(norm, ws_raw_base)
        .or_else(|| ws_canon.and_then(|wc| strip_path_prefix(norm, wc)));
    if let Some(raw_rel) = raw_rel_opt
        && rejects_raw_ancestor_symlinks_before_dotdot(workspace_root, ws_canon_path, raw_rel)
    {
        return None;
    }

    if abs_lex == ws_lex {
        return Some((workspace_root, String::new()));
    }
    if let Some(rest) = strip_path_prefix(abs_lex, ws_lex) {
        return Some((workspace_root, rest.to_string()));
    }
    if let Some(wc) = ws_canon {
        if abs_lex == wc {
            return Some((workspace_root, String::new()));
        }
        if let Some(rest) = strip_path_prefix(abs_lex, wc)
            .or_else(|| abs_canon.and_then(|ac| strip_path_prefix(ac, wc)))
        {
            return Some((workspace_root, rest.to_string()));
        }
    }
    None
}
