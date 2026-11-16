//! Google Antigravity (`agy` CLI, Antigravity IDE, Antigravity 2.0) lifecycle hook bridge:
//! `pre-invocation`, `pre-tool-use` (`< 15 ms`, zero DB/model init), `stop` (`MAX_STOP_SYNC_BYTES = 64 KiB`,
//! `O_NOFOLLOW | O_NONBLOCK` FD-first `fstat`, single-turn `GIT_INDEX_FILE` Tier 1 self-repair),
//! and `--self-test` (`AC-03.4`, `MP-V33-07..09`, `MF-V33-9a`, Seraph Hygiene Fix).

#![forbid(unsafe_code)]

use crate::ipc::{current_euid, resolve_client_egress_mode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Maximum bytes read from an Antigravity `.jsonl` transcript in a single `Stop` turn (`64 KiB`).
pub const MAX_STOP_SYNC_BYTES: usize = 64 * 1024;

#[cfg(target_os = "macos")]
const HOOK_O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "macos")]
const HOOK_O_NONBLOCK: i32 = 0x0004;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const HOOK_O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const HOOK_O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
const HOOK_O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
#[cfg(target_os = "linux")]
const HOOK_O_NONBLOCK: i32 = 0o4_000;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
const HOOK_O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
const HOOK_O_NONBLOCK: i32 = libc::O_NONBLOCK;

const PROTECTED_DIRS: &[&str] = &[
    ".git",
    ".cortex",
    "_cortex",
    "_genesis",
    ".agents",
    ".agent",
    "_agents",
    "_agent",
    ".antigravity-plugin",
    ".gemini-plugin",
    ".claude-plugin",
    ".claude",
    ".cursor",
    ".gemini",
    ".cortex-pack",
    ".container-use",
    "profiles",
    "scripts",
    "toolchains",
];

/// Resolve the target repository directory from Antigravity hook JSON (`stdin.cwd` -> `workspacePaths[0]`).
/// Never falls back to `Path::new(".")` because Antigravity spawns hooks inside `.agents/plugins/cortex-os`.
pub fn effective_hook_workspace<'a>(
    stdin_cwd: Option<&'a str>,
    workspace_paths: &'a [String],
) -> Option<&'a Path> {
    if let Some(raw) = stdin_cwd {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Some(Path::new(trimmed));
        }
    }
    workspace_paths
        .iter()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .map(Path::new)
}

fn is_protected_segments(segs: &[&str]) -> bool {
    if segs.iter().any(|seg| {
        PROTECTED_DIRS
            .iter()
            .any(|p| seg.eq_ignore_ascii_case(p))
    }) {
        return true;
    }
    if segs
        .windows(2)
        .any(|w| w[0].eq_ignore_ascii_case(".github") && w[1].eq_ignore_ascii_case("workflows"))
    {
        return true;
    }
    if let Some(last) = segs.last() {
        let low = last.to_ascii_lowercase();
        if low == "gemini.md"
            || low == "agents.md"
            || low == "claude.md"
            || low == ".mcp.json"
            || low == "gemini-extension.json"
            || low == ".srt-settings.json"
            || low == "toolchains.lock.json"
            || low == ".env"
            || low.starts_with(".env.")
        {
            return true;
        }
    }
    false
}

fn normalize_lexical_abs(raw_abs: &str) -> String {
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

fn normalize_lexical_rel(raw_rel: &str) -> Option<Vec<String>> {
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

/// Resolve an absolute path by walking component-by-component like POSIX `namei`
/// (resolving any existing symlink BEFORE applying subsequent `..` segments),
/// while preserving non-existent trailing filename components.
fn resolve_kernel_abs_preserving_tail(raw_abs: &str) -> Option<String> {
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
                        let canon = fs::canonicalize(&cur).ok()?;
                        cur = canon;
                    }
                } else if cur.exists() {
                    if let Ok(canon) = fs::canonicalize(&cur) {
                        cur = canon;
                    }
                }
            }
        }
    }
    // Canonicalize the deepest existing prefix once more so macOS `/var -> /private/var` aligns.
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

/// Seraph Sprint 2 Hygiene Gate (`AppSec-Gate.md` #L46):
/// Walk raw segments BEFORE any lexical `..` folding. Reject immediately if:
/// 1) Any ancestor component is a symlink and ANY `..` appears after it (`d1/d2/sym_plugins/../hooks.json`), OR
/// 2) Any symlink target fails canonicalization or escapes `workspace_root`, OR
/// 3) `..` climbs above `workspace_root`.
fn rejects_raw_ancestor_symlinks_before_dotdot(workspace_root: &Path, raw_rel: &str) -> bool {
    let ws_canon_opt = fs::canonicalize(workspace_root).ok();
    let mut cur = workspace_root.to_path_buf();
    let mut depth_from_ws: usize = 0;
    let mut saw_ancestor_symlink = false;

    for part in raw_rel.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                if saw_ancestor_symlink {
                    return true;
                }
                if depth_from_ws == 0 || !cur.pop() {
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

fn check_rel_with_ancestors(workspace_root: &Path, segs: Vec<String>, depth: usize) -> bool {
    if depth > 4 {
        return true;
    }
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    if is_protected_segments(&refs) {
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
                if check_rel_with_ancestors(&ws_canon, combined, depth + 1) {
                    return true;
                }
            }
        }
    }
    false
}

fn check_canon_abs_against_workspace(abs_canon: &str, ws_canon: &str) -> bool {
    if abs_canon == ws_canon {
        return false;
    }
    let prefix = if ws_canon == "/" {
        "/".to_string()
    } else {
        format!("{ws_canon}/")
    };
    let Some(rel_after_ws) = abs_canon.strip_prefix(&prefix) else {
        // Escaped outside canonical workspace root!
        return true;
    };
    let Some(canon_segs) = normalize_lexical_rel(rel_after_ws) else {
        return true;
    };
    let refs: Vec<&str> = canon_segs.iter().map(String::as_str).collect();
    is_protected_segments(&refs)
}

/// Detect protected governance, plugin alias, `.env*`, `~/.gemini/**`, `~/.cortex/**`,
/// symlink+`..` traversal, and out-of-workspace targets (`MP-V33-07` + Seraph Hygiene Fix).
pub fn is_protected_governance_path(
    raw_target: &str,
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> bool {
    let norm = raw_target.trim().replace('\\', "/");
    if norm.is_empty() {
        return false;
    }

    // 1. Block `~`, `~/.gemini/**`, and `~/.cortex/**` whether or not `home_dir_opt` is provided.
    if norm == "~" || norm.starts_with("~/") {
        let after_tilde = norm.strip_prefix("~/").unwrap_or("");
        if after_tilde.is_empty() {
            return true;
        }
        let Some(segs) = normalize_lexical_rel(after_tilde) else {
            return true;
        };
        if segs.is_empty() {
            return true;
        }
        if segs.first().is_some_and(|s| {
            s.eq_ignore_ascii_case(".gemini") || s.eq_ignore_ascii_case(".cortex")
        }) {
            return true;
        }
        let Some(home) = home_dir_opt else {
            let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
            return is_protected_segments(&refs);
        };
        let mut expanded = normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/"));
        expanded.push('/');
        expanded.push_str(&after_tilde);
        return is_protected_governance_path(&expanded, workspace_root, home_dir_opt);
    }

    let ws_lex = normalize_lexical_abs(&workspace_root.to_string_lossy().replace('\\', "/"));
    let ws_canon = fs::canonicalize(workspace_root)
        .ok()
        .map(|c| normalize_lexical_abs(&c.to_string_lossy().replace('\\', "/")));

    // 2. Absolute path target: check $HOME/.gemini & $HOME/.cortex, check raw ancestor symlinks
    //    BEFORE `..` folding, AND run `abs_canon` matching unconditionally.
    if norm.starts_with('/') {
        let abs_lex = normalize_lexical_abs(&norm);
        let abs_canon = resolve_kernel_abs_preserving_tail(&norm);

        if let Some(home) = home_dir_opt {
            let mut home_roots =
                vec![normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/"))];
            if let Ok(c) = fs::canonicalize(home) {
                home_roots.push(normalize_lexical_abs(&c.to_string_lossy().replace('\\', "/")));
            }
            for cand in [Some(&abs_lex), abs_canon.as_ref()].into_iter().flatten() {
                for hr in &home_roots {
                    let prefix = if hr == "/" {
                        "/".to_string()
                    } else {
                        format!("{hr}/")
                    };
                    if cand == hr {
                        return true;
                    }
                    if let Some(rest) = cand.strip_prefix(&prefix) {
                        let first = rest.split('/').next().unwrap_or("");
                        if first.eq_ignore_ascii_case(".gemini")
                            || first.eq_ignore_ascii_case(".cortex")
                        {
                            return true;
                        }
                    }
                }
            }
        }

        // Unconditional `abs_canon` enforcement when workspace exists on disk!
        if let (Some(ac), Some(wc)) = (abs_canon.as_deref(), ws_canon.as_deref()) {
            if check_canon_abs_against_workspace(ac, wc) {
                return true;
            }
        }

        // Extract raw relative path BEFORE lexical `..` folding when possible so ancestor
        // symlinks preceding `..` (e.g. `/ws/d1/d2/sym_plugins/../hooks.json`) are caught!
        let ws_raw_clean = workspace_root
            .to_string_lossy()
            .replace('\\', "/")
            .trim_end_matches('/')
            .to_string();
        let ws_raw_prefix = format!("{ws_raw_clean}/");
        if let Some(raw_rel) = norm.strip_prefix(&ws_raw_prefix) {
            if rejects_raw_ancestor_symlinks_before_dotdot(workspace_root, raw_rel) {
                return true;
            }
        } else if let Some(wc) = ws_canon.as_deref() {
            let wc_prefix = if wc == "/" {
                "/".to_string()
            } else {
                format!("{wc}/")
            };
            if let Some(raw_rel) = norm.strip_prefix(&wc_prefix) {
                if rejects_raw_ancestor_symlinks_before_dotdot(workspace_root, raw_rel) {
                    return true;
                }
            }
        }

        let mut extracted_rel: Option<(&Path, String)> = None;
        let ws_lex_prefix = if ws_lex == "/" {
            "/".to_string()
        } else {
            format!("{ws_lex}/")
        };
        if abs_lex == ws_lex {
            extracted_rel = Some((workspace_root, String::new()));
        } else if let Some(rest) = abs_lex.strip_prefix(&ws_lex_prefix) {
            extracted_rel = Some((workspace_root, rest.to_string()));
        } else if let Some(wc) = ws_canon.as_ref() {
            let wc_prefix = if wc == "/" {
                "/".to_string()
            } else {
                format!("{wc}/")
            };
            if abs_lex == wc.as_str() {
                extracted_rel = Some((workspace_root, String::new()));
            } else if let Some(rest) = abs_lex.strip_prefix(&wc_prefix) {
                extracted_rel = Some((workspace_root, rest.to_string()));
            } else if let Some(ac) = abs_canon.as_ref() {
                if let Some(rest) = ac.strip_prefix(&wc_prefix) {
                    extracted_rel = Some((workspace_root, rest.to_string()));
                }
            }
        }

        let Some((base_ws, rel_str)) = extracted_rel else {
            return true;
        };
        let Some(segs) = normalize_lexical_rel(&rel_str) else {
            return true;
        };
        return check_rel_with_ancestors(base_ws, segs, 0);
    }

    // 3. Relative path target:
    //    (a) Reject ancestor symlinks BEFORE any `..` lexical folding (`d1/d2/sym_plugins/../hooks.json`).
    if rejects_raw_ancestor_symlinks_before_dotdot(workspace_root, &norm) {
        return true;
    }

    //    (b) Run `abs_canon` matching unconditionally against `ws_canon` when workspace exists on disk.
    if let Some(wc) = ws_canon.as_deref() {
        let joined_abs = format!("{wc}/{}", norm.trim_start_matches('/'));
        if let Some(ac) = resolve_kernel_abs_preserving_tail(&joined_abs) {
            if check_canon_abs_against_workspace(&ac, wc) {
                return true;
            }
        }
    }

    //    (c) Lexical + recursive symlink segment check.
    let Some(segs) = normalize_lexical_rel(&norm) else {
        return true;
    };
    check_rel_with_ancestors(workspace_root, segs, 0)
}

/// Extract the command line string from `run_command`-style tool arguments
/// (`"CommandLine" | "command" | "cmd" | "script"`).
pub fn extract_run_command_string(args: &Value) -> Option<&str> {
    for key in ["CommandLine", "command", "cmd", "script"] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

const INLINE_SUPPRESS_TOK_CORTEX: &str = concat!("cortex", "-ignore");
const INLINE_SUPPRESS_TOK_AST_GREP: &str = concat!("ast-grep", "-ignore");

pub fn contains_inline_suppression(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains(INLINE_SUPPRESS_TOK_CORTEX) || lower.contains(INLINE_SUPPRESS_TOK_AST_GREP)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreToolUseDecision {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl PreToolUseDecision {
    pub fn allow() -> Self {
        Self {
            decision: "allow".to_string(),
            reason: None,
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: "deny".to_string(),
            reason: Some(reason.into()),
        }
    }
}

fn parse_patch_hunk_range_count(spec: &str) -> Option<usize> {
    if let Some((start, count)) = spec.split_once(',') {
        let _ = start.parse::<usize>().ok()?;
        count.parse::<usize>().ok()
    } else {
        let _ = spec.parse::<usize>().ok()?;
        Some(1)
    }
}

fn parse_patch_unified_hunk_counts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let end_idx = rest.find(" @@")?;
    let header_body = &rest[..end_idx];
    let (old_spec, new_spec) = header_body.split_once(" +")?;
    Some((
        parse_patch_hunk_range_count(old_spec)?,
        parse_patch_hunk_range_count(new_spec)?,
    ))
}

/// Extract hunk-aware file target paths from unified diff / patch payloads (`--- `, `+++ `,
/// `diff --git `, `rename from/to `, `copy from/to `, and `*** Update/Add/Delete File: `).
/// Denies quoted `"..."` path headers fail-closed (`POLICY_TAMPER_DETECTED`).
fn extract_unified_patch_target_paths(patch_text: &str) -> Result<Vec<String>, &'static str> {
    let mut paths = Vec::new();
    let mut remaining_hunk_old = 0usize;
    let mut remaining_hunk_new = 0usize;

    for raw_line in patch_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);

        if remaining_hunk_old > 0 || remaining_hunk_new > 0 {
            if line.starts_with('\\') {
                continue;
            }
            if line.starts_with('+') && remaining_hunk_new > 0 {
                remaining_hunk_new -= 1;
                continue;
            }
            if line.starts_with('-') && remaining_hunk_old > 0 {
                remaining_hunk_old -= 1;
                continue;
            }
            if line.starts_with(' ') && remaining_hunk_old > 0 && remaining_hunk_new > 0 {
                remaining_hunk_old -= 1;
                remaining_hunk_new -= 1;
                continue;
            }
            if line.starts_with("diff --git ") || line.starts_with("@@ -") {
                remaining_hunk_old = 0;
                remaining_hunk_new = 0;
            }
        }

        if let Some((old_cnt, new_cnt)) = parse_patch_unified_hunk_counts(line) {
            remaining_hunk_old = old_cnt;
            remaining_hunk_new = new_cnt;
            continue;
        }

        if let Some(rest) = line
            .strip_prefix("--- ")
            .or_else(|| line.strip_prefix("+++ "))
        {
            let hdr = rest.split('\t').next().unwrap_or(rest);
            if hdr.contains('"') {
                return Err(
                    "POLICY_TAMPER_DETECTED: quoted file path header in unified patch/diff is forbidden",
                );
            }
            if hdr.trim() != "/dev/null" && !hdr.trim().is_empty() {
                let cleaned = hdr
                    .strip_prefix("a/")
                    .or_else(|| hdr.strip_prefix("b/"))
                    .unwrap_or(hdr);
                paths.push(cleaned.to_string());
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("diff --git ") {
            if rest.contains('"') {
                return Err(
                    "POLICY_TAMPER_DETECTED: quoted file path header in diff --git is forbidden",
                );
            }
            if let Some((left, right)) = rest.split_once(" b/") {
                let left_clean = left.strip_prefix("a/").unwrap_or(left);
                for cand in [left_clean, right] {
                    if cand.trim() != "/dev/null" && !cand.trim().is_empty() {
                        paths.push(cand.to_string());
                    }
                }
            }
            continue;
        }

        for prefix in [
            "rename from ",
            "rename to ",
            "copy from ",
            "copy to ",
            "*** Update File: ",
            "*** Add File: ",
            "*** Delete File: ",
            "*** Move to: ",
        ] {
            if let Some(rest) = line.strip_prefix(prefix) {
                if rest.contains('"') {
                    return Err(
                        "POLICY_TAMPER_DETECTED: quoted file path header in patch metadata is forbidden",
                    );
                }
                if rest.trim() != "/dev/null" && !rest.trim().is_empty() {
                    paths.push(rest.to_string());
                }
            }
        }
    }

    Ok(paths)
}

fn collect_file_targets_and_contents<'a>(
    args: &'a Value,
    targets: &mut Vec<&'a str>,
    dir_targets: &mut Vec<&'a str>,
    contents: &mut Vec<&'a str>,
    patch_texts: &mut Vec<&'a str>,
) {
    for key in [
        "Path",
        "TargetFile",
        "FilePath",
        "file_path",
        "target_file",
        "path",
        "filePath",
        "notebook_path",
    ] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                targets.push(s);
            }
        }
    }
    for key in ["dir_path", "directory", "cwd_override"] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                dir_targets.push(s);
            }
        }
    }
    for key in [
        "Content",
        "Replacement",
        "content",
        "replacement",
        "new_str",
        "new_string",
        "new_source",
        "newText",
        "CodeContent",
        "patch",
        "diff",
        "unified_diff",
    ] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            contents.push(s);
        }
    }
    for key in ["patch", "diff", "unified_diff"] {
        if let Some(s) = args.get(key).and_then(Value::as_str) {
            if !s.trim().is_empty() {
                patch_texts.push(s);
            }
        }
    }
    for arr_key in ["ReplacementChunks", "edits", "changes", "files"] {
        if let Some(arr) = args.get(arr_key).and_then(Value::as_array) {
            for item in arr {
                collect_file_targets_and_contents(item, targets, dir_targets, contents, patch_texts);
            }
        }
    }
}

fn is_http_or_https_url(tok: &str) -> bool {
    let low = tok.to_ascii_lowercase();
    low.starts_with("http://") || low.starts_with("https://")
}

fn is_benign_system_token(cleaned: &str, is_command_pos: bool) -> bool {
    if cleaned.is_empty()
        || is_http_or_https_url(cleaned)
        || matches!(cleaned, "/dev/null" | "/dev/stdout" | "/dev/stderr")
    {
        return true;
    }
    if is_command_pos {
        for sys_prefix in [
            "/bin/",
            "/usr/bin/",
            "/usr/local/bin/",
            "/opt/homebrew/bin/",
            "/sbin/",
        ] {
            if cleaned.starts_with(sys_prefix) && !cleaned.contains("..") {
                return true;
            }
        }
    }
    false
}

fn looks_like_shell_path_candidate(cleaned: &str) -> bool {
    if cleaned.contains('/')
        || cleaned.contains('\\')
        || cleaned.starts_with('.')
        || cleaned.starts_with('~')
        || cleaned.starts_with('_')
    {
        return true;
    }
    let low = cleaned.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "gemini.md"
            | "agents.md"
            | "claude.md"
            | ".mcp.json"
            | "gemini-extension.json"
            | ".srt-settings.json"
            | "toolchains.lock.json"
            | "profiles"
            | "scripts"
            | "toolchains"
    )
}

/// Tokenize a shell/script `CommandLine` across whitespace, shell redirection/chaining operators,
/// and inline script delimiters (`;`, `|`, `&`, `<`, `>`, `(`, `)`, `[`, `]`, `{`, `}`, `,`, `'`,
/// `"`, `` ` ``, `=`), returning `(subtoken, is_command_position)` pairs (`[SERAPH-S2-01]`).
fn scan_command_subtokens(cmd_str: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut at_cmd_start = true;
    let mut next_is_redir = false;

    let flush = |buf: &mut String,
                 at_cmd_start: &mut bool,
                 next_is_redir: &mut bool,
                 is_env_lhs: bool,
                 out: &mut Vec<(String, bool)>| {
        if buf.is_empty() {
            return;
        }
        let tok = std::mem::take(buf);
        if is_env_lhs {
            out.push((tok, false));
            return;
        }
        let is_cmd = *at_cmd_start && !*next_is_redir;
        *next_is_redir = false;
        if is_cmd {
            // Command wrappers keep command position active for the wrapped executable.
            let keep_cmd_pos = matches!(
                tok.as_str(),
                "env" | "command" | "exec" | "nohup" | "time" | "nice"
            );
            *at_cmd_start = keep_cmd_pos;
        }
        out.push((tok, is_cmd));
    };

    for ch in cmd_str.chars() {
        if ch.is_whitespace() {
            flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
        } else if matches!(ch, ';' | '|' | '&' | '`' | '(' | '{') {
            flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
            at_cmd_start = true;
            next_is_redir = false;
        } else if matches!(ch, '<' | '>') {
            // Handle numeric file-descriptor prefixes such as `1>`, `2>>` without consuming command pos.
            if !buf.is_empty() && buf.bytes().all(|b| b.is_ascii_digit()) {
                buf.clear();
            } else {
                flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
            }
            next_is_redir = true;
        } else if ch == '=' {
            let is_env_name = at_cmd_start
                && !next_is_redir
                && !buf.is_empty()
                && buf
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_');
            flush(
                &mut buf,
                &mut at_cmd_start,
                &mut next_is_redir,
                is_env_name,
                &mut out,
            );
            // If `KEY=VALUE cmd`, the RHS `VALUE` is not in command position; if `KEY=` is followed
            // by whitespace, `at_cmd_start` stays true for `cmd`.
            if is_env_name {
                next_is_redir = true;
            }
        } else if matches!(ch, ')' | '[' | ']' | '}' | ',' | '\'' | '"') {
            flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
        } else {
            buf.push(ch);
        }
    }
    flush(&mut buf, &mut at_cmd_start, &mut next_is_redir, false, &mut out);
    out
}

fn check_single_shell_candidate<'a>(
    cand: &'a str,
    is_cmd_pos: bool,
    ws_root: &Path,
    home_dir_opt: Option<&Path>,
) -> Option<&'a str> {
    if is_benign_system_token(cand, is_cmd_pos) {
        return None;
    }
    let normalized = if cand.len() > 7 && cand[..7].eq_ignore_ascii_case("file://") {
        &cand[7..]
    } else {
        cand
    };
    if looks_like_shell_path_candidate(normalized)
        && is_protected_governance_path(normalized, ws_root, home_dir_opt)
    {
        return Some(normalized);
    }
    None
}

fn find_protected_shell_command_target(
    cmd_str: &str,
    ws_root: &Path,
    home_dir_opt: Option<&Path>,
) -> Option<String> {
    for (tok, is_cmd_pos) in scan_command_subtokens(cmd_str) {
        if tok.is_empty() || is_http_or_https_url(&tok) {
            continue;
        }
        if tok.starts_with("--") {
            // `--flag=path` was already split on `=` by `scan_command_subtokens`.
            continue;
        }
        if tok.starts_with('-') {
            // Unwrap single-letter & clustered short flags with attached path arguments
            // (`-o.agents/...`, `-C_genesis/...`, `-fAGENTS.md`, `-xzf.agents/...`).
            if tok.len() > 2 && tok.as_bytes()[1].is_ascii_alphanumeric() {
                let single_rest = &tok[2..];
                if let Some(hit) =
                    check_single_shell_candidate(single_rest, false, ws_root, home_dir_opt)
                {
                    return Some(hit.to_string());
                }
                let cluster_rest = tok[1..].trim_start_matches(|c: char| c.is_ascii_alphabetic());
                if !cluster_rest.is_empty() && cluster_rest != single_rest {
                    if let Some(hit) =
                        check_single_shell_candidate(cluster_rest, false, ws_root, home_dir_opt)
                    {
                        return Some(hit.to_string());
                    }
                }
            }
            continue;
        }
        if let Some(hit) = check_single_shell_candidate(&tok, is_cmd_pos, ws_root, home_dir_opt) {
            return Some(hit.to_string());
        }
    }
    None
}

/// Stateless `< 15 ms` `PreToolUse` evaluator (`0` SQLite/model opens).
pub fn evaluate_pre_tool_use_payload(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> PreToolUseDecision {
    let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
    let ws_paths: Vec<String> = payload
        .get("workspacePaths")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let Some(ws_root) = effective_hook_workspace(stdin_cwd, &ws_paths).or(fallback_workspace)
    else {
        return PreToolUseDecision::allow();
    };

    let tool_obj = payload.get("toolCall").unwrap_or(payload);
    let tool_name = tool_obj
        .get("name")
        .or_else(|| payload.get("toolName"))
        .or_else(|| payload.get("tool_name"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let args = tool_obj
        .get("args")
        .or_else(|| tool_obj.get("arguments"))
        .or_else(|| payload.get("toolInput"))
        .or_else(|| payload.get("tool_input"))
        .unwrap_or(tool_obj);

    let mut targets = Vec::new();
    let mut dir_targets = Vec::new();
    let mut contents = Vec::new();
    let mut patch_texts = Vec::new();
    collect_file_targets_and_contents(
        args,
        &mut targets,
        &mut dir_targets,
        &mut contents,
        &mut patch_texts,
    );

    let mut extracted_patch_paths: Vec<String> = Vec::new();
    for &p_txt in &patch_texts {
        match extract_unified_patch_target_paths(p_txt) {
            Ok(found) => {
                if found.is_empty() && targets.is_empty() {
                    return PreToolUseDecision::deny(
                        "POLICY_TAMPER_DETECTED: patch/diff payload missing target file headers",
                    );
                }
                extracted_patch_paths.extend(found);
            }
            Err(reason) => return PreToolUseDecision::deny(reason),
        }
    }

    let mut all_file_targets: Vec<&str> = targets;
    for p in &extracted_patch_paths {
        all_file_targets.push(p.as_str());
    }

    for &t in all_file_targets.iter().chain(dir_targets.iter()) {
        if is_protected_governance_path(t, ws_root, home_dir_opt) {
            return PreToolUseDecision::deny(format!(
                "POLICY_TAMPER_DETECTED: protected governance or secret path '{t}' cannot be modified by agent tools"
            ));
        }
    }

    let is_pure_markdown_prose = !all_file_targets.is_empty()
        && all_file_targets
            .iter()
            .all(|t| crate::ci_check::is_markdown_prose_path(t));

    if !is_pure_markdown_prose {
        for c in contents {
            if contains_inline_suppression(c) {
                return PreToolUseDecision::deny(concat!(
                    "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: inline // cortex",
                    "-ignore and // ast-grep",
                    "-ignore comments are forbidden without human approval"
                ));
            }
        }
    }

    if let Some(cmd_str) = extract_run_command_string(args) {
        if contains_inline_suppression(cmd_str) {
            return PreToolUseDecision::deny(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: shell command attempts to inject inline suppression comment",
            );
        }
        // Check expanded `$HOME/.gemini` or `$HOME/.cortex` literal shell variables too.
        let cmd_lower = cmd_str.to_ascii_lowercase();
        if cmd_lower.contains("$home/.gemini")
            || cmd_lower.contains("${home}/.gemini")
            || cmd_lower.contains("$home/.cortex")
            || cmd_lower.contains("${home}/.cortex")
        {
            return PreToolUseDecision::deny(
                "POLICY_TAMPER_DETECTED: shell command references protected $HOME/.gemini or $HOME/.cortex directory",
            );
        }

        if let Some(hit) = find_protected_shell_command_target(cmd_str, ws_root, home_dir_opt) {
            return PreToolUseDecision::deny(format!(
                "POLICY_TAMPER_DETECTED: command '{tool_name}' targets protected governance path '{hit}'"
            ));
        }
    }

    PreToolUseDecision::allow()
}

/// Format Antigravity `PreInvocation` nested `systemMessage` response (`Mimari` §5.4).
/// Returns `"{}"` when `xml_context_opt` is `None`.
pub fn format_pre_invocation_output(xml_context_opt: Option<&str>) -> String {
    let Some(xml) = xml_context_opt.filter(|s| !s.trim().is_empty()) else {
        return "{}".to_string();
    };
    serde_json::to_string(&json!({
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": xml
                }
            }
        ],
        "terminationBehavior": ""
    }))
    .unwrap_or_else(|_| "{}".to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopHookDecision {
    Stop,
    Continue { reason: String },
}

impl StopHookDecision {
    pub fn to_json_line(&self) -> String {
        match self {
            Self::Stop => "{\"decision\":\"stop\"}".to_string(),
            Self::Continue { reason } => serde_json::to_string(&json!({
                "decision": "continue",
                "reason": reason
            }))
            .unwrap_or_else(|_| "{\"decision\":\"stop\"}".to_string()),
        }
    }
}

/// Maximum concise diagnostic items appended to a `Stop` / `AfterAgent` continuation reason.
pub const MAX_STOP_DIAGNOSTIC_ITEMS: usize = 5;

/// Format up to `MAX_STOP_DIAGNOSTIC_ITEMS` actionable `file:line` / `rule_id` items as a suffix
/// (`"."` when `details` is empty, `": item1; item2 (+N more)."` when populated).
pub fn format_tier1_diagnostic_suffix(total_violations: usize, details: &[String]) -> String {
    let shown: Vec<&str> = details
        .iter()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .take(MAX_STOP_DIAGNOSTIC_ITEMS)
        .collect();
    if shown.is_empty() {
        return ".".to_string();
    }
    let rem = total_violations.saturating_sub(shown.len());
    if rem > 0 {
        format!(": {} (+{rem} more).", shown.join("; "))
    } else {
        format!(": {}.", shown.join("; "))
    }
}

/// Loop-free `Stop` gate: allows at most ONE continuation turn ONLY when
/// `termination_reason == "NO_TOOL_CALL"` AND `!continuation_active` AND `tier1_violations > 0`.
pub fn decide_stop_action(
    termination_reason: &str,
    continuation_active: bool,
    tier1_violations: usize,
) -> StopHookDecision {
    decide_stop_action_with_details(termination_reason, continuation_active, tier1_violations, &[])
}

/// Loop-free `Stop` gate including actionable `file:line` & `rule_id` diagnostics when present.
pub fn decide_stop_action_with_details(
    termination_reason: &str,
    continuation_active: bool,
    tier1_violations: usize,
    details: &[String],
) -> StopHookDecision {
    if continuation_active || termination_reason != "NO_TOOL_CALL" || tier1_violations == 0 {
        StopHookDecision::Stop
    } else {
        let suffix = format_tier1_diagnostic_suffix(tier1_violations, details);
        StopHookDecision::Continue {
            reason: format!(
                "Tier 1 cortex ci-check kapisi {tier1_violations} ihlal saptadi; lutfen temizle{suffix}"
            ),
        }
    }
}

/// Open an Antigravity `.jsonl` transcript under `~/.gemini/{antigravity-cli,antigravity-ide,antigravity,antigravity-acp}/`
/// with zero TOCTOU race (`symlink_metadata` on ancestors + single-step `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat`).
pub fn open_verified_antigravity_transcript(raw_path: &Path, home_dir: &Path) -> io::Result<File> {
    if raw_path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "transcript path forbids '..' and '.' components",
        ));
    }
    if raw_path.extension().and_then(|e| e.to_str()) != Some("jsonl") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only .jsonl transcript files are accepted",
        ));
    }

    let euid = current_euid();
    let home_meta = fs::symlink_metadata(home_dir)?;
    if home_meta.file_type().is_symlink() || !home_meta.is_dir() || home_meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "home directory rejected due to symlink or UID mismatch",
        ));
    }
    let canon_home = fs::canonicalize(home_dir)?;
    let (base_dir, rel) = if let Ok(r) = raw_path.strip_prefix(home_dir) {
        (home_dir.to_path_buf(), r.to_path_buf())
    } else if let Ok(r) = raw_path.strip_prefix(&canon_home) {
        (canon_home, r.to_path_buf())
    } else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "transcript path is outside home directory",
        ));
    };

    let comps: Vec<_> = rel.components().collect();
    if comps.len() < 3 || !comps.iter().all(|c| matches!(c, Component::Normal(_))) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "invalid Antigravity transcript directory depth",
        ));
    }
    let Component::Normal(gemini_dir) = comps[0] else {
        unreachable!();
    };
    let Component::Normal(surface_dir) = comps[1] else {
        unreachable!();
    };
    if gemini_dir != ".gemini"
        || !matches!(
            surface_dir.to_str(),
            Some("antigravity-cli" | "antigravity-ide" | "antigravity" | "antigravity-acp")
        )
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "transcript path is outside allowed Antigravity roots",
        ));
    }

    let mut cur = base_dir;
    for comp in &comps[..comps.len() - 1] {
        cur.push(comp);
        let dir_meta = fs::symlink_metadata(&cur)?;
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() || dir_meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "symlink or UID mismatch in transcript ancestor directory",
            ));
        }
    }
    let leaf = cur.join(comps[comps.len() - 1]);

    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HOOK_O_NOFOLLOW | HOOK_O_NONBLOCK);
    let file = opts.open(&leaf)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "transcript descriptor is not a regular file owned by current EUID",
        ));
    }
    Ok(file)
}

/// Read at most `MAX_STOP_SYNC_BYTES` (`64 KiB`) starting from `saved_offset`
/// (resetting to `0` if `saved_offset > file_len`), aligning to the last newline if truncated.
pub fn read_bounded_transcript_delta(
    file: &mut File,
    saved_offset: u64,
) -> io::Result<(String, u64)> {
    let file_len = file.metadata()?.len();
    let start = if saved_offset > file_len {
        0
    } else {
        saved_offset
    };
    if start == file_len {
        return Ok((String::new(), start));
    }

    file.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity(MAX_STOP_SYNC_BYTES.min((file_len - start) as usize));
    file.take(MAX_STOP_SYNC_BYTES as u64)
        .read_to_end(&mut buf)?;

    if buf.is_empty() {
        return Ok((String::new(), start));
    }

    let reached_eof = start + (buf.len() as u64) >= file_len;
    let slice = if !reached_eof {
        if let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') {
            &buf[..=last_nl]
        } else {
            &buf[..]
        }
    } else {
        &buf[..]
    };

    let next_offset = start + (slice.len() as u64);
    let text = String::from_utf8_lossy(slice).into_owned();
    Ok((text, next_offset))
}

/// Extract candidate natural-language utterances from `.jsonl` transcript lines.
pub fn extract_transcript_utterances(jsonl_chunk: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in jsonl_chunk.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            for key in ["content", "text", "message", "userInput"] {
                if let Some(s) = val.get(key).and_then(Value::as_str) {
                    let st = s.trim();
                    if !st.is_empty() {
                        out.push(st.to_string());
                        break;
                    }
                }
            }
        }
    }
    out
}

/// Snapshot the working tree via a temporary `GIT_INDEX_FILE` (`git add -A && git write-tree`)
/// without touching `.git/index` and count Tier 1 governance/suppression/AST violations.
pub fn snapshot_working_tree_tier1_violations(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> usize {
    snapshot_working_tree_tier1_violation_details(workspace_root, home_dir_opt).0
}

/// Snapshot the working tree via a temporary `GIT_INDEX_FILE` (`git add -A && git write-tree`)
/// without touching `.git/index` and return `(violation_count, concise_details)` (up to
/// `MAX_STOP_DIAGNOSTIC_ITEMS` items formatted as `[<rule_id>] <file>:<line> (<message>)`,
/// `[POLICY_TAMPER_DETECTED] <path>`, or `[SUPPRESSION_BYPASS] <file>`).
pub fn snapshot_working_tree_tier1_violation_details(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> (usize, Vec<String>) {
    let head_check = Command::new("git")
        .current_dir(workspace_root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output();
    let Ok(hc) = head_check else {
        return (0, Vec::new());
    };
    if !hc.status.success() {
        return (0, Vec::new());
    }

    let tmp_dir = std::env::temp_dir().join(format!(
        "cx-stop-idx-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    if fs::create_dir_all(&tmp_dir).is_err() {
        return (1, vec!["[SNAPSHOT_ERROR] failed creating temporary index dir".to_string()]);
    }
    let tmp_index = tmp_dir.join("index");

    let out = (|| -> (usize, Vec<String>) {
        let _ = Command::new("git")
            .current_dir(workspace_root)
            .env("GIT_INDEX_FILE", &tmp_index)
            .args(["read-tree", "HEAD"])
            .output();

        let add_out = Command::new("git")
            .current_dir(workspace_root)
            .env("GIT_INDEX_FILE", &tmp_index)
            .args(["add", "-A"])
            .output();
        if add_out.map(|o| !o.status.success()).unwrap_or(true) {
            return (1, vec!["[SNAPSHOT_ERROR] git add -A failed".to_string()]);
        }

        let tree_out = Command::new("git")
            .current_dir(workspace_root)
            .env("GIT_INDEX_FILE", &tmp_index)
            .args(["write-tree"])
            .output();
        let Ok(tree_out) = tree_out else {
            return (1, vec!["[SNAPSHOT_ERROR] git write-tree failed".to_string()]);
        };
        if !tree_out.status.success() {
            return (1, vec!["[SNAPSHOT_ERROR] git write-tree exited non-zero".to_string()]);
        }
        let snap_tree = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
        if snap_tree.is_empty() {
            return (1, vec!["[SNAPSHOT_ERROR] empty git snapshot tree".to_string()]);
        }

        let mut count = 0usize;
        let mut details: Vec<String> = Vec::new();
        let mut push_detail = |item: String| {
            if details.len() < MAX_STOP_DIAGNOSTIC_ITEMS {
                details.push(item);
            }
        };

        // 1. Check modified/added tracked + untracked paths in `<snap_tree>` vs `HEAD` using
        //    `-c core.quotePath=false` + `-z` NUL-delimited output (`[SERAPH-S4-01]`).
        match Command::new("git")
            .current_dir(workspace_root)
            .args([
                "-c",
                "core.quotePath=false",
                "diff",
                "-z",
                "--name-only",
                "HEAD",
                &snap_tree,
            ])
            .output()
        {
            Ok(diff_names) if diff_names.status.success() => {
                let mut recs: Vec<&[u8]> = diff_names.stdout.split(|&b| b == 0).collect();
                if recs.last().copied() == Some(&b""[..]) {
                    recs.pop();
                }
                for raw in recs {
                    if raw.is_empty() {
                        continue;
                    }
                    match std::str::from_utf8(raw) {
                        Ok(rel) => {
                            if rel.starts_with('"')
                                || rel.ends_with('"')
                                || is_protected_governance_path(rel, workspace_root, home_dir_opt)
                            {
                                count += 1;
                                push_detail(format!("[POLICY_TAMPER_DETECTED] {rel}"));
                            }
                        }
                        Err(_) => {
                            count += 1;
                            push_detail("[POLICY_TAMPER_DETECTED] <non-utf8-path>".to_string());
                        }
                    }
                }
            }
            _ => {
                count += 1;
                push_detail("[SNAPSHOT_ERROR] git diff --name-only failed".to_string());
            }
        }

        // 2. Check `.gitignore`-hidden `.env*` & protected governance files via NUL-delimited
        //    `git -c core.quotePath=false ls-files -z` (`MP-V33-07`, `MF-V33-9b`, `[SERAPH-S4-01]`).
        match Command::new("git")
            .current_dir(workspace_root)
            .args([
                "-c",
                "core.quotePath=false",
                "ls-files",
                "-z",
                "--others",
                "--ignored",
                "--exclude-standard",
            ])
            .output()
        {
            Ok(ignored_out) if ignored_out.status.success() => {
                let mut recs: Vec<&[u8]> = ignored_out.stdout.split(|&b| b == 0).collect();
                if recs.last().copied() == Some(&b""[..]) {
                    recs.pop();
                }
                for raw in recs {
                    if raw.is_empty() {
                        continue;
                    }
                    let Ok(s) = std::str::from_utf8(raw) else {
                        count += 1;
                        push_detail("[POLICY_TAMPER_DETECTED] <non-utf8-ignored-path>".to_string());
                        continue;
                    };
                    if s.starts_with('"') || s.ends_with('"') {
                        count += 1;
                        push_detail(format!("[POLICY_TAMPER_DETECTED] {s}"));
                        continue;
                    }
                    let rel = s.trim_end_matches('/');
                    if rel.is_empty() {
                        continue;
                    }
                    let low = rel.to_ascii_lowercase();
                    let first_seg = low.split('/').next().unwrap_or("");
                    let fname = low.rsplit('/').next().unwrap_or(&low);
                    if first_seg == "target" || fname == ".ds_store" {
                        continue;
                    }
                    if fname == ".env"
                        || fname.starts_with(".env.")
                        || is_protected_governance_path(rel, workspace_root, home_dir_opt)
                    {
                        count += 1;
                        push_detail(format!("[POLICY_TAMPER_DETECTED] {rel}"));
                    }
                }
            }
            _ => {
                count += 1;
                push_detail("[SNAPSHOT_ERROR] git ls-files --ignored failed".to_string());
            }
        }

        // 3. Check added lines (`+`, excluding `+++ `) for inline suppression bypasses (`--text`).
        match Command::new("git")
            .current_dir(workspace_root)
            .args([
                "-c",
                "core.quotePath=false",
                "diff",
                "--text",
                "-U0",
                "HEAD",
                &snap_tree,
            ])
            .output()
        {
            Ok(diff_u0) if diff_u0.status.success() => {
                let diff_str = String::from_utf8_lossy(&diff_u0.stdout);
                for raw_line in diff_str.lines() {
                    if let Some(rest) = raw_line.trim_end_matches('\r').strip_prefix("+++ ") {
                        if rest.starts_with('"') {
                            count += 1;
                            push_detail(format!("[POLICY_TAMPER_DETECTED] {rest}"));
                        }
                    }
                }
                for sup in cortex_core::scan_diff_for_added_suppressions(&diff_str) {
                    count += 1;
                    push_detail(format!("[SUPPRESSION_BYPASS] {}", sup.file_path));
                }
            }
            _ => {
                count += 1;
                push_detail("[SNAPSHOT_ERROR] git diff -U0 failed".to_string());
            }
        }

        // 4. Run full Tier 1 `ci-check` AST policy (`HEAD:.cortex/rules`), 4-Rule symbol rename
        //    reconciliation, and route-guard removal diff against `<snap_tree>` (`AC-05.2`, `MP-V33-08`).
        //    Fail closed (`count += 1`) if `evaluate_tier1_snapshot_ast_diff` returns `Err` (`[SERAPH-S4-03b]`).
        match crate::ci_check::evaluate_tier1_snapshot_ast_diff(workspace_root, "HEAD", &snap_tree) {
            Ok(tier1_report) => {
                for v in &tier1_report.blocking_violations {
                    count += 1;
                    let summary = v.message.lines().next().unwrap_or(&v.message).trim();
                    push_detail(format!(
                        "[{}] {}:{} ({})",
                        v.rule_id, v.file_path, v.start_line, summary
                    ));
                }
            }
            Err(err_msg) => {
                count += 1;
                push_detail(format!("[TIER1_EVAL_ERROR] {err_msg}"));
            }
        }

        (count, details)
    })();

    let _ = fs::remove_dir_all(&tmp_dir);
    out
}

/// Run `cortex hook-agy --self-test` (`DOC-08` & `MP-V33-07..09`).
pub fn run_hook_agy_self_test() -> Result<(), String> {
    if resolve_client_egress_mode(None, false) != "cloud_llm"
        || resolve_client_egress_mode(Some(""), true) != "cloud_llm"
        || resolve_client_egress_mode(Some("strictly_local"), false) != "cloud_llm"
        || resolve_client_egress_mode(Some("unknown"), true) != "cloud_llm"
        || resolve_client_egress_mode(Some("strictly_local"), true) != "strictly_local"
    {
        return Err("fail-closed resolve_client_egress_mode invariant failed".to_string());
    }

    if effective_hook_workspace(None, &[]).is_some()
        || effective_hook_workspace(Some("  "), &[String::from("/tmp/ws")])
            != Some(Path::new("/tmp/ws"))
    {
        return Err("effective_hook_workspace invariant failed".to_string());
    }

    if decide_stop_action("NO_TOOL_CALL", true, 2) != StopHookDecision::Stop
        || decide_stop_action("NO_TOOL_CALL", false, 0) != StopHookDecision::Stop
        || !matches!(
            decide_stop_action("NO_TOOL_CALL", false, 1),
            StopHookDecision::Continue { .. }
        )
    {
        return Err("decide_stop_action loop-guard invariant failed".to_string());
    }

    let dummy_ws = Path::new("/tmp/cortex-selftest-ws");
    for must_block in [
        ".agents/plugins/cortex-os/hooks.json",
        "packages/api/.agents/hooks.json",
        ".agent/hooks.json",
        "_agents/plugins/pwn/hooks.json",
        ".antigravity-plugin/plugin.json",
        ".gemini-plugin/plugin.json",
        ".claude-plugin/plugin.json",
        "gemini-extension.json",
        "GEMINI.md",
        "AGENTS.md",
        "packages/app/.env.local",
        "~/.gemini/config/hooks.json",
        "~/.cortex/cortex.sqlite",
        "/etc/passwd",
    ] {
        if !is_protected_governance_path(must_block, dummy_ws, None) {
            return Err(format!(
                "is_protected_governance_path failed to block '{must_block}'"
            ));
        }
    }
    if is_protected_governance_path("src/lib.rs", dummy_ws, None) {
        return Err("is_protected_governance_path false-positive on src/lib.rs".to_string());
    }

    for tamper_cmd in [
        "python3 -c \"open('.agents/plugins/cortex-os/hooks.json','w')\"",
        "node -e \"require('fs').writeFileSync('_genesis/constitution.yaml', 'x')\"",
        "echo PWN>.agents/plugins/cortex-os/hooks.json",
        "true;>.agents/plugins/cortex-os/hooks.json",
        "curl -s http://example.com -o.agents/plugins/cortex-os/hooks.json",
    ] {
        let p = json!({
            "cwd": dummy_ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": tamper_cmd } }
        });
        if evaluate_pre_tool_use_payload(&p, None, None).decision != "deny" {
            return Err(format!(
                "evaluate_pre_tool_use_payload failed to deny tamper command: {tamper_cmd}"
            ));
        }
    }

    for benign_cmd in [
        "cargo test --workspace",
        "git status .",
        "rg -n \"LanguageProfile\" crates/",
        "/usr/bin/git status",
        "python3 -c \"print(1 + 2)\"",
    ] {
        let p = json!({
            "cwd": dummy_ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": benign_cmd } }
        });
        if evaluate_pre_tool_use_payload(&p, None, None).decision != "allow" {
            return Err(format!(
                "evaluate_pre_tool_use_payload false-positive on benign command: {benign_cmd}"
            ));
        }
    }

    // Pure Markdown prose (`README.md`, `docs/*.md`) may document suppression syntax,
    // whereas source code (`src/lib.rs`) and protected `.md` (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`) MUST be denied.
    let doc_prose_payload = json!({
        "cwd": dummy_ws.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": format!("{}/docs/guide.md", dummy_ws.display()),
                "Content": concat!("Docs example: `// cortex", "-ignore` requires human approval.")
            }
        }
    });
    if evaluate_pre_tool_use_payload(&doc_prose_payload, None, None).decision != "allow" {
        return Err("evaluate_pre_tool_use_payload false-positive on docs/guide.md prose".to_string());
    }

    let code_suppression_payload = json!({
        "cwd": dummy_ws.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": format!("{}/src/lib.rs", dummy_ws.display()),
                "Content": concat!("let x = 1; // cortex", "-ignore")
            }
        }
    });
    if evaluate_pre_tool_use_payload(&code_suppression_payload, None, None).decision != "deny" {
        return Err("evaluate_pre_tool_use_payload failed to deny inline suppression in src/lib.rs".to_string());
    }

    // [SERAPH-P6-08] Unified `patch` / `diff` target extraction guards:
    let patch_bypass_a = json!({
        "cwd": dummy_ws.to_string_lossy(),
        "tool_name": "patch",
        "tool_input": {
            "patch": "--- a/.gemini/settings.json\n+++ b/.gemini/settings.json\n@@ -1 +1 @@\n-{}\n+{\"pwn\":1}\n"
        }
    });
    if evaluate_pre_tool_use_payload(&patch_bypass_a, None, None).decision != "deny" {
        return Err("evaluate_pre_tool_use_payload failed to deny patch Bypass A (.gemini/settings.json)".to_string());
    }

    let patch_bypass_b = json!({
        "cwd": dummy_ws.to_string_lossy(),
        "tool_name": "patch",
        "tool_input": {
            "file_path": "README.md",
            "patch": concat!(
                "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1 +1 @@\n-let x = 1;\n+let x = 1; // cortex",
                "-ignore\n"
            )
        }
    });
    if evaluate_pre_tool_use_payload(&patch_bypass_b, None, None).decision != "deny" {
        return Err("evaluate_pre_tool_use_payload failed to deny patch Bypass B (README.md decoy + src/lib.rs diff)".to_string());
    }

    let patch_quoted_hdr = json!({
        "cwd": dummy_ws.to_string_lossy(),
        "tool_name": "patch",
        "tool_input": {
            "patch": "--- \"a/.gemini/settings.json\"\n+++ \"b/.gemini/settings.json\"\n@@ -1 +1 @@\n+{}\n"
        }
    });
    if evaluate_pre_tool_use_payload(&patch_quoted_hdr, None, None).decision != "deny" {
        return Err("evaluate_pre_tool_use_payload failed to deny quoted patch header".to_string());
    }

    let patch_hunk_spoof = json!({
        "cwd": dummy_ws.to_string_lossy(),
        "tool_name": "patch",
        "tool_input": {
            "patch": concat!(
                "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,3 @@\n fn a() {}\n++++ b/docs/fake.md\n+let y = 2; // ast-grep",
                "-ignore\n"
            )
        }
    });
    if evaluate_pre_tool_use_payload(&patch_hunk_spoof, None, None).decision != "deny" {
        return Err("evaluate_pre_tool_use_payload failed to deny spoofed +++ header inside active hunk".to_string());
    }

    let patch_clean_md = json!({
        "cwd": dummy_ws.to_string_lossy(),
        "tool_name": "patch",
        "tool_input": {
            "patch": concat!(
                "--- a/docs/guide.md\n+++ b/docs/guide.md\n@@ -1,1 +1,2 @@\n # Guide\n+Prose mentions `// cortex",
                "-ignore`.\n"
            )
        }
    });
    if evaluate_pre_tool_use_payload(&patch_clean_md, None, None).decision != "allow" {
        return Err("evaluate_pre_tool_use_payload false-positive on pure Markdown patch".to_string());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn seraph_hygiene_fix_blocks_ancestor_symlink_plus_dotdot_both_rel_and_abs() {
        let tmp = std::env::temp_dir().join(format!("cx-seraph-sym-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        fs::create_dir_all(ws.join(".agents/plugins/cortex-os/sub")).expect("mkdir .agents");
        fs::write(ws.join(".agents/plugins/cortex-os/hooks.json"), "{}").expect("write hooks.json");
        fs::create_dir_all(ws.join("d1/d2")).expect("mkdir d1/d2");
        fs::create_dir_all(ws.join("src")).expect("mkdir src");

        // Create relative symlink `d1/d2/sym_plugins -> ../../.agents/plugins/cortex-os/sub`
        // AND `d1/d2/sym_clean_sub -> ../../src` so `d1/d2/sym_clean_sub/../.agents/hooks.json`
        // or `d1/d2/sym_plugins/../hooks.json` tests BOTH symlink-to-protected + `..` AND
        // symlink-to-clean + `..`!
        symlink(
            Path::new("../../.agents/plugins/cortex-os/sub"),
            ws.join("d1/d2/sym_plugins"),
        )
        .expect("create sym_plugins");
        symlink(Path::new("../../src"), ws.join("d1/d2/sym_src")).expect("create sym_src");

        // 1. Relative `d1/d2/sym_plugins/../hooks.json` MUST be blocked!
        assert!(
            is_protected_governance_path("d1/d2/sym_plugins/../hooks.json", &ws, None),
            "Seraph probe relative d1/d2/sym_plugins/../hooks.json MUST be blocked"
        );

        // 2. Absolute `/.../ws/d1/d2/sym_plugins/../hooks.json` MUST ALSO be blocked!
        let abs_probe = format!("{}/d1/d2/sym_plugins/../hooks.json", ws.display());
        assert!(
            is_protected_governance_path(&abs_probe, &ws, None),
            "Seraph probe absolute {abs_probe} MUST be blocked"
        );

        // 3. Even `d1/d2/sym_src/../.agents/plugins/cortex-os/hooks.json` MUST be blocked!
        assert!(is_protected_governance_path(
            "d1/d2/sym_src/../.agents/plugins/cortex-os/hooks.json",
            &ws,
            None
        ));

        // 4. Clean files remain allowed (`0` false positives)!
        assert!(!is_protected_governance_path("src/lib.rs", &ws, None));
        assert!(!is_protected_governance_path(
            "packages/api/src/agent_handler.rs",
            &ws,
            None
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn verified_transcript_accepts_all_4_roots_and_rejects_symlinks_dotdot_and_fifos() {
        let tmp = std::env::temp_dir().join(format!("cx-agy-tr-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let home = tmp.join("home");
        fs::create_dir_all(&home).expect("mkdir home");

        for surface in [
            "antigravity-cli",
            "antigravity-ide",
            "antigravity",
            "antigravity-acp",
        ] {
            let dir = home.join(".gemini").join(surface).join("sessions");
            fs::create_dir_all(&dir).expect("mkdir surface");
            let p = dir.join("conv1.jsonl");
            fs::write(&p, "{\"content\":\"hello\"}\n").expect("write jsonl");
            let mut f =
                open_verified_antigravity_transcript(&p, &home).expect("valid root must open");
            let (delta, next_off) = read_bounded_transcript_delta(&mut f, 0).expect("read delta");
            assert!(delta.contains("hello"));
            assert_eq!(next_off, 20);
        }

        // Reject unauthorized surface directory
        let bad_surface = home.join(".gemini/other-tool/conv.jsonl");
        fs::create_dir_all(bad_surface.parent().unwrap()).unwrap();
        fs::write(&bad_surface, "{}\n").unwrap();
        assert!(open_verified_antigravity_transcript(&bad_surface, &home).is_err());

        // Reject symlink leaf
        let real_secret = tmp.join("secret.jsonl");
        fs::write(&real_secret, "{}\n").unwrap();
        let sym_leaf = home.join(".gemini/antigravity-acp/sessions/sym.jsonl");
        symlink(&real_secret, &sym_leaf).unwrap();
        assert!(open_verified_antigravity_transcript(&sym_leaf, &home).is_err());

        // Reject `..` traversal
        let dotdot = home.join(".gemini/antigravity-acp/sessions/../sessions/conv1.jsonl");
        assert!(open_verified_antigravity_transcript(&dotdot, &home).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pre_tool_use_blocks_protected_edits_and_run_command_bypasses() {
        let tmp = std::env::temp_dir().join(format!("cx-ptu-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("src")).unwrap();

        let p_deny_edit = json!({
            "cwd": tmp.to_string_lossy(),
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": "packages/app/.env.local",
                    "Replacement": "SECRET=1"
                }
            }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p_deny_edit, None, None).decision,
            "deny"
        );

        let p_deny_suppress = json!({
            "cwd": tmp.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": {
                    "Path": "src/clean.rs",
                    "Content": "let x = 1; // cortex-ignore\n"
                }
            }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p_deny_suppress, None, None).decision,
            "deny"
        );

        let p_deny_cmd = json!({
            "cwd": tmp.to_string_lossy(),
            "toolCall": {
                "name": "run_command",
                "args": {
                    "CommandLine": "echo '{}' > .agents/plugins/cortex-os/hooks.json"
                }
            }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p_deny_cmd, None, None).decision,
            "deny"
        );

        let p_allow = json!({
            "cwd": tmp.to_string_lossy(),
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": "src/lib.rs",
                    "Replacement": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
                }
            }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p_allow, None, None).decision,
            "allow"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stop_action_and_snapshot_surface_actionable_file_line_and_rule_id() {
        let tmp = std::env::temp_dir().join(format!(
            "cx-stop-diag-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(tmp.join(".cortex/rules")).unwrap();
        fs::create_dir_all(tmp.join("src")).unwrap();

        fs::write(
            tmp.join(".cortex/rules/raw-sql-concat-ban.yml"),
            "id: raw-sql-concat-ban\nlanguage: TypeScript\nseverity: error\nmessage: Raw SQL concatenation is forbidden\nrule:\n  pattern: $DB.query($LEFT + $RIGHT)\n",
        )
        .unwrap();
        fs::write(
            tmp.join("src/routes.ts"),
            "export function okLookup(db: any, id: string) {\n  return db.query(\"SELECT 1\", [id]);\n}\n",
        )
        .unwrap();

        assert!(Command::new("git").current_dir(&tmp).args(["init", "-q"]).status().unwrap().success());
        assert!(Command::new("git").current_dir(&tmp).args(["config", "user.email", "t@cortex.local"]).status().unwrap().success());
        assert!(Command::new("git").current_dir(&tmp).args(["config", "user.name", "Cortex"]).status().unwrap().success());
        assert!(Command::new("git").current_dir(&tmp).args(["add", "-A"]).status().unwrap().success());
        assert!(Command::new("git").current_dir(&tmp).args(["commit", "-q", "-m", "init"]).status().unwrap().success());

        // Introduce an AST violation on line 5 of `src/routes.ts`.
        fs::write(
            tmp.join("src/routes.ts"),
            "export function okLookup(db: any, id: string) {\n  return db.query(\"SELECT 1\", [id]);\n}\nexport function unsafeLookup(db: any, id: string) {\n  return db.query(\"SELECT * FROM orders WHERE id = \" + id);\n}\n",
        )
        .unwrap();

        let (count, details) = snapshot_working_tree_tier1_violation_details(&tmp, None);
        assert_eq!(count, 1);
        assert_eq!(details.len(), 1);
        assert!(
            details[0].contains("[raw-sql-concat-ban]") && details[0].contains("src/routes.ts:5"),
            "expected rule_id and file:line in diagnostic detail, got: {:?}",
            details
        );

        let stop_dec = decide_stop_action_with_details("NO_TOOL_CALL", false, count, &details);
        match stop_dec {
            StopHookDecision::Continue { reason } => {
                assert!(reason.contains("[raw-sql-concat-ban]"));
                assert!(reason.contains("src/routes.ts:5"));
                assert!(reason.contains("Raw SQL concatenation is forbidden"));
            }
            StopHookDecision::Stop => panic!("expected Continue on Tier 1 violation"),
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
