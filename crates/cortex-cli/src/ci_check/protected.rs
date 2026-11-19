//! Protected governance path predicates (5-harness matrix: Google Antigravity, Claude Code,
//! Cursor, OpenCode, Pi Coding Agent, plus legacy Gemini CLI), unapproved PR frontmatter
//! quarantine checks, inline suppression diff scanning, and `O_NOFOLLOW` file/SARIF utilities.

#![forbid(unsafe_code)]

use super::AddedSuppressionHit;
use super::git_batch::split_nul_terminated_records;
use crate::exit_codes::{CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED};
use cortex_core::{SarifLog, write_sarif_file_nofollow};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;

pub(crate) fn is_ephemeral_ci_scratch_path(rel_path: &str) -> bool {
    let clean = rel_path.trim().trim_start_matches("./").replace('\\', "/");
    let first = clean.split('/').next().unwrap_or("");
    matches!(
        first,
        ".cortex-ci-tmp" | ".cortex-ci-out" | ".cortex-tier2-out"
    )
}

/// Return `true` iff `raw_path` names a pure Markdown prose file (`*.md` or `*.markdown`,
/// case-insensitive, with a non-empty stem and no trailing directory slash).
///
/// Protected governance Markdown files (`AGENTS.md`, `GEMINI.md`, `CLAUDE.md`, `.agents/**`,
/// `.gemini/**`, `.claude/**`, `.opencode/**`, `.pi/**`) are still blocked independently by
/// `is_ci_protected_tamper_path` and `is_protected_governance_path` (`EXIT 78`).
pub fn is_markdown_prose_path(raw_path: &str) -> bool {
    if raw_path.is_empty()
        || raw_path.ends_with('/')
        || raw_path.ends_with('\\')
        || raw_path.ends_with(|c: char| c.is_whitespace())
    {
        return false;
    }
    let normalized = raw_path.replace('\\', "/");
    cortex_core::is_markdown_prose_path(&normalized)
}

/// Return `true` iff `rel_path` matches any protected governance, plugin alias, 5-harness config
/// (`.agents`, `.claude`, `.cursor`, `.opencode`, `opencode.json`, `opencode.jsonc`, `.pi`, `.gemini`),
/// workflow, sandbox, toolchain, or `.env*` pathspec.
///
/// Intentionally does NOT match `docs/adr/*.md` (which emits a `PROVISIONAL` frontmatter downgrade
/// warning without triggering `EXIT 78`).
pub fn is_ci_protected_tamper_path(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let trimmed = norm.trim_matches('/');
    if trimmed.is_empty() || is_ephemeral_ci_scratch_path(trimmed) {
        return false;
    }

    let segs: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segs.is_empty() {
        return false;
    }

    // 1. Any-depth protected governance / plugin / 5-harness config directories (`**/<dir>/**`).
    for seg in &segs {
        if *seg == ".." {
            return true;
        }
        let low = seg.to_ascii_lowercase();
        if matches!(
            low.as_str(),
            ".git"
                | ".agents"
                | ".agent"
                | "_agents"
                | "_agent"
                | ".antigravity-plugin"
                | ".gemini-plugin"
                | ".claude-plugin"
                | ".claude"
                | ".cursor"
                | ".opencode"
                | ".pi"
                | ".gemini"
        ) {
            return true;
        }
    }

    // 2. Root-anchored governance, policy, pack, sandbox, and script directories.
    let first_low = segs[0].to_ascii_lowercase();
    if matches!(
        first_low.as_str(),
        ".cortex"
            | "_cortex"
            | "_genesis"
            | "profiles"
            | "scripts"
            | ".cortex-pack"
            | "toolchains"
            | ".container-use"
    ) {
        return true;
    }

    // 3. `.github/workflows/**`
    if segs.len() >= 2
        && first_low == ".github"
        && segs[1].eq_ignore_ascii_case("workflows")
    {
        return true;
    }

    // 4. Root or nested protected filenames & `.env` / `.env.*` secrets.
    if let Some(leaf) = segs.last() {
        let leaf_low = leaf.to_ascii_lowercase();
        if matches!(
            leaf_low.as_str(),
            "gemini-extension.json"
                | "gemini.md"
                | "agents.md"
                | "claude.md"
                | ".mcp.json"
                | "opencode.json"
                | "opencode.jsonc"
                | ".srt-settings.json"
                | "toolchains.lock.json"
                | ".env"
        ) || leaf_low.starts_with(".env.")
        {
            return true;
        }
    }

    false
}

/// Return `true` iff `rel_path` is a Markdown decision / ADR file subject to unapproved PR
/// `epistemic_status: HUMAN_VERIFIED` -> `PROVISIONAL` downgrade quarantine (`PATCH-V33-08`).
pub fn is_pr_frontmatter_quarantine_md_path(rel_path: &str) -> bool {
    let clean = rel_path.trim().trim_start_matches("./").replace('\\', "/");
    if !clean.to_ascii_lowercase().ends_with(".md") {
        return false;
    }
    clean.starts_with("_cortex/decisions/") || clean.starts_with("docs/adr/")
}

/// Detect `epistemic_status: HUMAN_VERIFIED` inside YAML frontmatter (`--- ... ---`) of a `.md` file.
pub fn markdown_asserts_human_verified(markdown_text: &str) -> bool {
    let mut lines = markdown_text.lines();
    let Some(first) = lines.next() else {
        return false;
    };
    if first.trim() == "---" {
        for line in lines {
            let trimmed = line.trim();
            if trimmed == "---" || trimmed == "..." {
                break;
            }
            if line_declares_human_verified(trimmed) {
                return true;
            }
        }
        false
    } else {
        markdown_text
            .lines()
            .take(64)
            .any(|l| line_declares_human_verified(l.trim_start()))
    }
}

fn line_declares_human_verified(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("epistemic_status:") else {
        return false;
    };
    let val = rest
        .split('#')
        .next()
        .unwrap_or("")
        .trim()
        .trim_matches('"')
        .trim_matches('\'');
    val == "HUMAN_VERIFIED"
}

pub(crate) fn read_nofollow_utf8_file(path: &Path, max_bytes: usize) -> Result<String, (u8, String)> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked input `{}`",
                    path.display()
                ),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|e| {
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
        {
            POLICY_TAMPER_DETECTED
        } else {
            CORTEX_ERR_SHALLOW_REPO
        };
        (code, format!("failed opening `{}`: {e}", path.display()))
    })?;
    let meta = file.metadata().map_err(|e| {
        (
            CORTEX_ERR_SHALLOW_REPO,
            format!("metadata failed on `{}`: {e}", path.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: `{}` is not a regular file",
                path.display()
            ),
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("`{}` exceeds {max_bytes} byte limit", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed reading `{}`: {e}", path.display()),
            )
        })?;
    if buf.len() > max_bytes {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("`{}` exceeds {max_bytes} byte limit", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|_| {
        (
            CORTEX_ERR_SHALLOW_REPO,
            format!("`{}` is not valid UTF-8", path.display()),
        )
    })
}

pub(crate) fn verify_nofollow_output_target(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked SARIF output target `{}`",
                path.display()
            ));
        }
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty()
            && parent != Path::new("/tmp")
            && parent != Path::new("/var")
        {
            if let Ok(pmeta) = fs::symlink_metadata(parent) {
                if pmeta.file_type().is_symlink() {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: refusing symlinked SARIF parent directory `{}`",
                        parent.display()
                    ));
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_policy_dir_no_intermediate_symlink(policy_dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(policy_dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked policy directory `{}`",
                policy_dir.display()
            ));
        }
    }
    let dot_cortex = policy_dir.join(".cortex");
    if let Ok(meta) = fs::symlink_metadata(&dot_cortex) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked `{}` inside policy directory",
                dot_cortex.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn write_sarif_checked(sarif_out: &Path, log: &SarifLog) -> Result<(), (u8, String)> {
    if let Err(msg) = verify_nofollow_output_target(sarif_out) {
        return Err((POLICY_TAMPER_DETECTED, msg));
    }
    write_sarif_file_nofollow(sarif_out, log).map_err(|e| {
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
        {
            POLICY_TAMPER_DETECTED
        } else {
            CORTEX_ERR_SHALLOW_REPO
        };
        (
            code,
            format!("failed writing SARIF report `{}`: {e}", sarif_out.display()),
        )
    })
}

pub(crate) fn collect_gitignored_protected_paths_in_worktree(workspace: &Path) -> Vec<String> {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(workspace)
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
    else {
        return vec!["<git-ls-files-exec-failed>".to_string()];
    };
    if !out.status.success() {
        return vec!["<git-ls-files-failed>".to_string()];
    }
    let mut hits = Vec::new();
    for raw in split_nul_terminated_records(&out.stdout) {
        if raw.is_empty() {
            continue;
        }
        let Ok(s) = std::str::from_utf8(raw) else {
            hits.push(format!(
                "<non-utf8-ignored-path:{}>",
                String::from_utf8_lossy(raw)
            ));
            continue;
        };
        if s.starts_with('"') || s.ends_with('"') {
            hits.push(s.to_string());
            continue;
        }
        let rel = s.trim_end_matches('/');
        if rel.is_empty() || is_ephemeral_ci_scratch_path(rel) {
            continue;
        }
        let low = rel.to_ascii_lowercase();
        let first_seg = low.split('/').next().unwrap_or("");
        let fname = low.rsplit('/').next().unwrap_or(&low);
        if first_seg == "target" || first_seg == "node_modules" || fname == ".ds_store" {
            continue;
        }
        if is_ci_protected_tamper_path(rel) {
            hits.push(rel.to_string());
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

pub(crate) fn scan_added_suppression_lines(
    workspace: &Path,
    effective_base: &str,
    head_oid: &str,
) -> Result<Vec<AddedSuppressionHit>, (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "diff",
            "--text",
            "-U0",
            effective_base,
            head_oid,
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git diff --text -U0 failed: {e}"),
            )
        })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("git diff --text -U0 failed: {}", stderr.trim()),
        ));
    }

    let diff_str = String::from_utf8_lossy(&out.stdout);
    let mut in_hunk_new = 0usize;
    let mut in_hunk_old = 0usize;
    for raw_line in diff_str.lines() {
        let line = raw_line.trim_end_matches('\r');
        if in_hunk_new > 0 || in_hunk_old > 0 {
            if line.starts_with('\\') {
                continue;
            }
            if line.starts_with('+') && in_hunk_new > 0 {
                in_hunk_new -= 1;
                continue;
            }
            if line.starts_with('-') && in_hunk_old > 0 {
                in_hunk_old -= 1;
                continue;
            }
            if line.starts_with(' ') && in_hunk_old > 0 && in_hunk_new > 0 {
                in_hunk_old -= 1;
                in_hunk_new -= 1;
                continue;
            }
        }
        if let Some(rest) = line.strip_prefix("@@ -") {
            if let Some(end_idx) = rest.find(" @@") {
                if let Some((old_s, new_s)) = rest[..end_idx].split_once(" +") {
                    let parse_cnt = |s: &str| -> usize {
                        s.split_once(',')
                            .and_then(|(_, c)| c.parse().ok())
                            .unwrap_or(1)
                    };
                    in_hunk_old = parse_cnt(old_s);
                    in_hunk_new = parse_cnt(new_s);
                    continue;
                }
            }
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            if rest.starts_with('"') {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: quoted/control-character file path `{rest}` in diff header"
                    ),
                ));
            }
        }
    }

    let hits = cortex_core::scan_diff_for_added_suppressions(&diff_str)
        .into_iter()
        .filter(|h| !is_ephemeral_ci_scratch_path(&h.file_path))
        .map(|h| AddedSuppressionHit {
            file_path: h.file_path,
            added_line: h
                .added_line
                .strip_prefix('+')
                .unwrap_or(&h.added_line)
                .trim()
                .to_string(),
        })
        .collect();

    Ok(hits)
}
