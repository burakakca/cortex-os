//! POSIX `namei`-style component-by-component symlink and `..` path resolution primitives.
//!
//! Enforces Seraph's Sprint 2 Hygiene Gate: raw ancestor symlinks preceding `..` segments
//! (`d1/d2/sym_plugins/../hooks.json`) are rejected BEFORE any lexical `..` folding.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Component, Path, PathBuf};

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
    for part in raw_rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                stack.pop()?;
            }
            p => stack.push(p.to_string()),
        }
    }
    Some(stack)
}

/// Resolve an absolute path component-by-component like POSIX `namei`, resolving existing
/// symlinks BEFORE subsequent `..` segments while preserving non-existent trailing segments.
pub(crate) fn resolve_kernel_abs_preserving_tail(raw_abs: &str) -> Option<String> {
    let mut cur = PathBuf::from("/");
    for part in raw_abs.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if !cur.pop() {
                    cur = PathBuf::from("/");
                }
            }
            seg => {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        cur = fs::canonicalize(&cur).ok()?;
                    }
                } else if cur.exists() {
                    if let Ok(canon) = fs::canonicalize(&cur) {
                        cur = canon;
                    }
                }
            }
        }
    }
    let mut probe = cur.clone();
    let mut tail: Vec<String> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(&probe) {
            let mut full = canon;
            for seg in tail.iter().rev() {
                full.push(seg);
            }
            return Some(normalize_lexical_abs(
                &full.to_string_lossy().replace('\\', "/"),
            ));
        }
        let Some(name) = probe.file_name() else {
            break;
        };
        tail.push(name.to_string_lossy().into_owned());
        if !probe.pop() {
            break;
        }
    }
    Some(normalize_lexical_abs(
        &cur.to_string_lossy().replace('\\', "/"),
    ))
}

/// Walk raw segments BEFORE any lexical `..` folding.
pub(crate) fn rejects_raw_ancestor_symlinks_before_dotdot(
    workspace_root: &Path,
    raw_rel: &str,
) -> bool {
    let ws_canon_opt = fs::canonicalize(workspace_root).ok();
    let mut cur = workspace_root.to_path_buf();
    let mut depth_from_ws: usize = 0;
    let mut saw_ancestor_symlink = false;

    for part in raw_rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if saw_ancestor_symlink || depth_from_ws == 0 || !cur.pop() {
                    return true;
                }
                depth_from_ws -= 1;
            }
            seg => {
                cur.push(seg);
                depth_from_ws += 1;
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        saw_ancestor_symlink = true;
                        let Ok(canon) = fs::canonicalize(&cur) else {
                            return true;
                        };
                        let Some(ws_canon) = ws_canon_opt.as_ref() else {
                            return true;
                        };
                        if !canon.starts_with(ws_canon) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

pub(crate) fn check_rel_with_ancestors<F>(
    workspace_root: &Path,
    segs: Vec<String>,
    depth: usize,
    is_protected_fn: &F,
) -> bool
where
    F: Fn(&[&str]) -> bool,
{
    if depth > 4 {
        return true;
    }
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    if is_protected_fn(&refs) {
        return true;
    }
    let mut cur = workspace_root.to_path_buf();
    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        if let Ok(meta) = fs::symlink_metadata(&cur) {
            if meta.file_type().is_symlink() {
                let Ok(canon) = fs::canonicalize(&cur) else {
                    return true;
                };
                let Ok(ws_canon) = fs::canonicalize(workspace_root) else {
                    return true;
                };
                let Ok(resolved_rel) = canon.strip_prefix(&ws_canon) else {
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
                if check_rel_with_ancestors(&ws_canon, combined, depth + 1, is_protected_fn) {
                    return true;
                }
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
    ws_canon: Option<&str>,
) -> Option<(&'a Path, String)> {
    let ws_raw_clean = workspace_root
        .to_string_lossy()
        .replace('\\', "/")
        .trim_end_matches('/')
        .to_string();
    let ws_raw_prefix = format!("{ws_raw_clean}/");
    if let Some(raw_rel) = norm.strip_prefix(&ws_raw_prefix) {
        if rejects_raw_ancestor_symlinks_before_dotdot(workspace_root, raw_rel) {
            return None;
        }
    } else if let Some(wc) = ws_canon {
        let wc_prefix = if wc == "/" {
            "/".to_string()
        } else {
            format!("{wc}/")
        };
        if let Some(raw_rel) = norm.strip_prefix(&wc_prefix) {
            if rejects_raw_ancestor_symlinks_before_dotdot(workspace_root, raw_rel) {
                return None;
            }
        }
    }

    let ws_lex_prefix = if ws_lex == "/" {
        "/".to_string()
    } else {
        format!("{ws_lex}/")
    };
    if abs_lex == ws_lex {
        return Some((workspace_root, String::new()));
    }
    if let Some(rest) = abs_lex.strip_prefix(&ws_lex_prefix) {
        return Some((workspace_root, rest.to_string()));
    }
    if let Some(wc) = ws_canon {
        let wc_prefix = if wc == "/" {
            "/".to_string()
        } else {
            format!("{wc}/")
        };
        if abs_lex == wc {
            return Some((workspace_root, String::new()));
        }
        if let Some(rest) = abs_lex.strip_prefix(&wc_prefix) {
            return Some((workspace_root, rest.to_string()));
        }
        if let Some(ac) = abs_canon {
            if let Some(rest) = ac.strip_prefix(&wc_prefix) {
                return Some((workspace_root, rest.to_string()));
            }
        }
    }
    None
}
