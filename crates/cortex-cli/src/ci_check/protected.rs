//! Protected governance path predicates (5-harness matrix: Google Antigravity, Claude Code,
//! Cursor, OpenCode, Pi Coding Agent, plus legacy Gemini CLI), unapproved PR frontmatter
//! quarantine checks, inline suppression diff scanning, and `O_NOFOLLOW` file/SARIF utilities.

#![forbid(unsafe_code)]

use super::{AddedSuppressionHit, MAX_CI_SOURCE_BLOB_BYTES};
use super::git_batch::{GitBatchBlobReader, GitTreeBlobOutcome, split_nul_terminated_records};
use crate::exit_codes::{CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED};
use cortex_core::fs_safe::read_to_string_nofollow;
use cortex_core::{CiPathClassification, RepoPathPolicy, SarifLog, write_sarif_file_nofollow};
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

pub(crate) fn is_ephemeral_ci_scratch_path(rel_path: &str) -> bool {
    cortex_core::governance_paths::is_ephemeral_ci_scratch_path(rel_path)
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
/// workflow, sandbox, toolchain, `policy.lock.json`, or `.env*` pathspec.
///
/// Delegates directly to `cortex_core::governance_paths::is_ci_protected_tamper_path` (SSOT).
/// Intentionally does NOT match `docs/adr/*.md` (which emits a `PROVISIONAL` frontmatter downgrade
/// warning without triggering `EXIT 78`).
pub fn is_ci_protected_tamper_path(rel_path: &str) -> bool {
    cortex_core::governance_paths::is_ci_protected_tamper_path(rel_path)
}

/// Policy-aware CI tamper classifier (`ADR-0011` §3): distinguishes `HardTamper` (`EXIT 78`),
/// `CustomTier2aAudit` (SARIF `level = "note"` when `ci_block_custom_tier2a == false`), and `Allowed`.
pub fn is_ci_protected_tamper_path_with_policy(
    rel_path: &str,
    policy: &RepoPathPolicy,
) -> CiPathClassification {
    cortex_core::governance_paths::is_ci_protected_tamper_path_with_policy(rel_path, policy)
}

/// Return `true` iff `rel_path` is a Markdown decision / ADR file subject to unapproved PR
/// `epistemic_status: HUMAN_VERIFIED` -> `PROVISIONAL` downgrade quarantine (`PATCH-V33-08`).
///
/// Delegates directly to `cortex_core::governance_paths::is_pr_frontmatter_quarantine_md_path` (SSOT).
pub fn is_pr_frontmatter_quarantine_md_path(rel_path: &str) -> bool {
    cortex_core::governance_paths::is_pr_frontmatter_quarantine_md_path(rel_path)
}

/// Detect elevated `epistemic_status` (`HUMAN_VERIFIED` or `CONSTITUTIONAL`) inside YAML
/// frontmatter of a `.md` file using `cortex_core::parse_markdown_adr` (SSOT parity with
/// `md_sync` / `yaml_lite`). Fails closed (`true`) when frontmatter fails to parse.
pub fn markdown_asserts_human_verified(markdown_text: &str) -> bool {
    match cortex_core::parse_markdown_adr(markdown_text) {
        Ok(parsed) => matches!(
            parsed.frontmatter.epistemic_status,
            Some(
                cortex_core::EpistemicStatus::HumanVerified
                    | cortex_core::EpistemicStatus::Constitutional
            )
        ),
        Err(_) => true,
    }
}

pub(crate) fn read_nofollow_utf8_file(path: &Path, max_bytes: usize) -> Result<String, (u8, String)> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked input `{}`",
                path.display()
            ),
        ));
    }
    read_to_string_nofollow(path, max_bytes).map_err(|e| {
        let msg = e.to_string();
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
            || msg.contains("non-regular")
        {
            POLICY_TAMPER_DETECTED
        } else {
            CORTEX_ERR_SHALLOW_REPO
        };
        if code == POLICY_TAMPER_DETECTED {
            (
                code,
                format!("POLICY_TAMPER_DETECTED: `{}`: {e}", path.display()),
            )
        } else {
            (code, format!("failed reading `{}`: {e}", path.display()))
        }
    })
}

pub(crate) fn verify_nofollow_output_target(path: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlinked SARIF output target `{}`",
            path.display()
        ));
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && parent != Path::new("/tmp")
        && parent != Path::new("/var")
        && let Ok(pmeta) = fs::symlink_metadata(parent)
        && pmeta.file_type().is_symlink()
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlinked SARIF parent directory `{}`",
            parent.display()
        ));
    }
    Ok(())
}

pub(crate) fn verify_policy_dir_no_intermediate_symlink(policy_dir: &Path) -> Result<(), String> {
    match fs::symlink_metadata(policy_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "explicit `--policy-dir` `{}` does not exist",
                policy_dir.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "failed inspecting `--policy-dir` `{}`: {e}",
                policy_dir.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked policy directory `{}`",
                    policy_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "explicit `--policy-dir` `{}` is not a directory",
                    policy_dir.display()
                ));
            }
        }
    }
    let dot_cortex = policy_dir.join(".cortex");
    match fs::symlink_metadata(&dot_cortex) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked `{}` inside policy directory",
                dot_cortex.display()
            ));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(format!(
                "failed inspecting `{}` inside policy directory: {e}",
                dot_cortex.display()
            ));
        }
        _ => {}
    }
    let nested_rules = dot_cortex.join("rules");
    match fs::symlink_metadata(&nested_rules) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked `{}` inside policy directory",
                nested_rules.display()
            ));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(format!(
                "policy path `{}` is not a directory",
                nested_rules.display()
            ));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(format!(
                "failed inspecting `{}` inside policy directory: {e}",
                nested_rules.display()
            ));
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn write_sarif_checked(
    sarif_out: &Path,
    workspace: &Path,
    log: &SarifLog,
) -> Result<(), (u8, String)> {
    if sarif_out.to_string_lossy().trim_start().starts_with('~') {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: refusing tilde-prefixed SARIF output path `{}`",
                sarif_out.display()
            ),
        ));
    }
    if let Err((_exit, msg)) =
        crate::commands::common::validate_safe_cli_output_path(sarif_out, Some(workspace))
    {
        let code = if msg.contains("POLICY_TAMPER_DETECTED") {
            POLICY_TAMPER_DETECTED
        } else {
            CORTEX_ERR_SHALLOW_REPO
        };
        return Err((code, msg));
    }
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

pub(crate) fn collect_gitignored_protected_paths_in_worktree_with_policy(
    workspace: &Path,
    policy: &RepoPathPolicy,
) -> (Vec<String>, Vec<String>) {
    let prune_target = !crate::harnesses::stop_policy::policy_protects_root_dir(policy, "target");
    let prune_node_modules =
        !crate::harnesses::stop_policy::policy_protects_root_dir(policy, "node_modules");
    let mut pruned_dirs: Vec<&str> = Vec::with_capacity(2);
    if prune_target {
        pruned_dirs.push("target");
    }
    if prune_node_modules {
        pruned_dirs.push("node_modules");
    }
    let Ok(out) = crate::harnesses::stop_policy::run_git_ls_files_ignored_pruned_raw(
        workspace,
        &pruned_dirs,
    ) else {
        return (vec!["<git-ls-files-exec-failed>".to_string()], Vec::new());
    };
    if !out.status.success() {
        return (vec!["<git-ls-files-failed>".to_string()], Vec::new());
    }
    let mut hard_hits = Vec::new();
    let mut audit_hits = Vec::new();
    for raw in split_nul_terminated_records(&out.stdout) {
        if raw.is_empty() {
            continue;
        }
        let Ok(s) = std::str::from_utf8(raw) else {
            hard_hits.push(format!(
                "<non-utf8-ignored-path:{}>",
                String::from_utf8_lossy(raw)
            ));
            continue;
        };
        if s.starts_with('"') || s.ends_with('"') {
            hard_hits.push(s.to_string());
            continue;
        }
        let rel = s.trim_end_matches('/');
        if rel.is_empty() || is_ephemeral_ci_scratch_path(rel) {
            continue;
        }
        let exact_first_seg = rel.split('/').next().unwrap_or("");
        let low = rel.to_ascii_lowercase();
        let fname = low.rsplit('/').next().unwrap_or(&low);
        if fname == ".ds_store" {
            continue;
        }
        let is_real_pruned_root = |root: &str, enabled: bool| {
            enabled
                && exact_first_seg == root
                && rel.contains('/')
                && fs::symlink_metadata(workspace.join(root))
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
        };
        if is_real_pruned_root("target", prune_target)
            || is_real_pruned_root("node_modules", prune_node_modules)
        {
            continue;
        }
        if (rel == "target" || rel == "node_modules")
            && fs::symlink_metadata(workspace.join(rel))
                .is_ok_and(|m| m.file_type().is_symlink())
        {
            let ctx = crate::harnesses::path_policy::PathContext::new_with_policy(
                workspace,
                None,
                policy.clone(),
            );
            if crate::harnesses::path_policy::is_protected_governance_path_ctx(rel, &ctx) {
                hard_hits.push(rel.to_string());
                continue;
            }
        }
        match is_ci_protected_tamper_path_with_policy(rel, policy) {
            CiPathClassification::HardTamper => hard_hits.push(rel.to_string()),
            CiPathClassification::CustomTier2aAudit => audit_hits.push(rel.to_string()),
            CiPathClassification::Allowed => {}
        }
    }
    hard_hits.sort();
    hard_hits.dedup();
    audit_hits.sort();
    audit_hits.dedup();
    (hard_hits, audit_hits)
}

#[allow(dead_code)]
pub(crate) fn collect_gitignored_protected_paths_in_worktree(workspace: &Path) -> Vec<String> {
    collect_gitignored_protected_paths_in_worktree_with_policy(workspace, &RepoPathPolicy::empty()).0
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
        if let Some(rest) = line.strip_prefix("@@ -")
            && let Some(end_idx) = rest.find(" @@")
            && let Some((old_s, new_s)) = rest[..end_idx].split_once(" +")
        {
            let parse_cnt = |s: &str| -> usize {
                s.split_once(',')
                    .and_then(|(_, c)| c.parse().ok())
                    .unwrap_or(1)
            };
            in_hunk_old = parse_cnt(old_s);
            in_hunk_new = parse_cnt(new_s);
            continue;
        }
        if let Some(rest) = line.strip_prefix("+++ ")
            && rest.starts_with('"')
        {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: quoted/control-character file path `{rest}` in diff header"
                ),
            ));
        }
    }

    let hits = cortex_core::scan_git_diff_added_suppressions_with_head(
        workspace, head_oid, &diff_str,
    )
        .into_iter()
        .filter(|h| {
            !crate::harnesses::guard_core::is_suppression_exempt_non_code_path(
                &h.file_path,
                workspace,
            )
        })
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

pub(super) fn format_suppression_bypass_error(
    hits: &[AddedSuppressionHit],
    lock_forbids: bool,
    suppression_approved: bool,
    unapproved_prefix: &str,
) -> String {
    let preview: Vec<String> = hits
        .iter()
        .take(5)
        .map(|h| format!("{}: +{}", h.file_path, h.added_line))
        .collect();
    if lock_forbids && suppression_approved {
        format!(
            "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: policy.lock.json sets `allow_inline_suppressions: false`, rejecting `--suppression-approved` bypass on: [{}]",
            preview.join("; ")
        )
    } else {
        format!("{unapproved_prefix}: [{}]", preview.join("; "))
    }
}

fn quarantine_warning_for_markdown(rel: &str, md_blob: Option<&str>) -> Option<String> {
    match md_blob {
        Some(blob) if markdown_asserts_human_verified(blob) => Some(format!(
            "PROVISIONAL_QUARANTINE: External PR frontmatter `epistemic_status: HUMAN_VERIFIED` in `{rel}` downgraded to `PROVISIONAL` quarantine"
        )),
        Some(_) => None,
        None => Some(format!(
            "PROVISIONAL_QUARANTINE: Non-regular or unscannable ADR/decision markdown `{rel}` forced into `PROVISIONAL` quarantine"
        )),
    }
}

pub(super) fn collect_unborn_quarantine_warnings(
    workspace: &Path,
    worktree_files: &[String],
) -> Vec<String> {
    worktree_files
        .iter()
        .filter(|rel| is_pr_frontmatter_quarantine_md_path(rel))
        .filter_map(|rel| {
            let blob = read_nofollow_utf8_file(&workspace.join(rel), MAX_CI_SOURCE_BLOB_BYTES).ok();
            quarantine_warning_for_markdown(rel, blob.as_deref())
        })
        .collect()
}

pub(super) fn scan_unborn_worktree_suppressions(
    workspace: &Path,
    worktree_files: &[String],
) -> Vec<AddedSuppressionHit> {
    let mut suppression_hits = Vec::new();
    for rel in worktree_files {
        if crate::harnesses::guard_core::is_suppression_exempt_non_code_path(rel, workspace) {
            continue;
        }
        if let Ok(src) = read_nofollow_utf8_file(&workspace.join(rel), MAX_CI_SOURCE_BLOB_BYTES)
            && cortex_core::suppression_scan::text_has_inline_suppression_comment_for_path(
                rel, &src,
            )
        {
            let before = suppression_hits.len();
            for raw_line in src.lines() {
                if cortex_core::suppression_scan::line_has_inline_suppression_comment_for_path(
                    rel, raw_line,
                ) {
                    suppression_hits.push(AddedSuppressionHit {
                        file_path: rel.clone(),
                        added_line: raw_line.trim().to_string(),
                    });
                }
            }
            if suppression_hits.len() == before {
                let tok_cx = concat!("cortex", "-ignore");
                let tok_ag = concat!("ast-grep", "-ignore");
                let matched_line = src
                    .lines()
                    .find(|l| {
                        let lo = l.to_ascii_lowercase();
                        lo.contains(tok_cx) || lo.contains(tok_ag)
                    })
                    .unwrap_or("<multiline block-comment suppression>")
                    .trim()
                    .to_string();
                suppression_hits.push(AddedSuppressionHit {
                    file_path: rel.clone(),
                    added_line: matched_line,
                });
            }
        }
    }
    suppression_hits
}

pub(super) fn collect_diff_quarantine_warnings(
    batch_reader: &mut GitBatchBlobReader,
    head_oid: &str,
    changed_head_paths: &BTreeSet<String>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    for head_path in changed_head_paths {
        if !is_pr_frontmatter_quarantine_md_path(head_path) {
            continue;
        }
        let warn = match batch_reader.inspect_blob(head_oid, head_path, MAX_CI_SOURCE_BLOB_BYTES) {
            GitTreeBlobOutcome::RegularUtf8(md_blob) => {
                quarantine_warning_for_markdown(head_path, Some(&md_blob))
            }
            GitTreeBlobOutcome::Missing => None,
            _ => quarantine_warning_for_markdown(head_path, None),
        };
        if let Some(w) = warn {
            warnings.push(w);
        }
    }
    warnings
}

pub(super) fn classify_diff_tamper_paths(
    touched_paths: &BTreeSet<String>,
    base_repo_policy: &RepoPathPolicy,
    tampered: &mut BTreeSet<String>,
) -> BTreeSet<String> {
    let mut custom_tier2a_audit = BTreeSet::new();
    for p in touched_paths {
        match is_ci_protected_tamper_path_with_policy(p, base_repo_policy) {
            CiPathClassification::HardTamper => {
                tampered.insert(p.clone());
            }
            CiPathClassification::CustomTier2aAudit => {
                custom_tier2a_audit.insert(p.clone());
            }
            CiPathClassification::Allowed => {}
        }
    }
    custom_tier2a_audit
}
