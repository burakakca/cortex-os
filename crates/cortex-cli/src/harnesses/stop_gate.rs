//! Loop-free `Stop` / `AfterAgent` working-tree `GIT_INDEX_FILE` Tier 1 self-repair snapshot gate.
//!
//! Captures tracked + untracked modifications without mutating `.git/index`, scans `.gitignore`-hidden
//! `.env*` & governance paths (`-z` NUL-delimited, `core.quotePath=false`), checks added `+` lines for
//! inline suppressions, and evaluates `HEAD:.cortex/rules` AST/route-guard diffs.

#![forbid(unsafe_code)]

use crate::commands::common::resolve_workspace_namespace;
use crate::grants::{
    check_non_subagent_for_grant_use, classify_target_for_workspace, current_unix_secs,
    has_valid_stop_receipt_or_grant, verify_private_dir_strict,
};
use crate::harnesses::guard_core::{
    is_protected_governance_path, is_suppression_exempt_non_code_path,
    resolve_effective_cortex_home, resolve_git_head_oid,
};
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Command;

/// Maximum concise diagnostic items appended to a `Stop` / `AfterAgent` continuation reason.
pub const MAX_STOP_DIAGNOSTIC_ITEMS: usize = 5;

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

/// Loop-free `Stop` gate including actionable `file:line` & `rule_id` diagnostics in English.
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
                "CORTEX-OS Tier 1 cortex ci-check gate detected {tier1_violations} working-tree violation(s); remediate all issues without inline suppressions before stopping{suffix}"
            ),
        }
    }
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
/// without touching `.git/index` and return `(violation_count, concise_details)`.
pub fn snapshot_working_tree_tier1_violation_details(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> (usize, Vec<String>) {
    snapshot_working_tree_tier1_violation_details_with_session(workspace_root, home_dir_opt, None)
}

/// Return `true` iff a non-quoted, non-symlink Tier-2 workspace path is authorized by an active
/// `FsWrite` grant or `HEAD`-bound MAC'd write/once receipt (`ADR-0002`, `TM-25`).
/// Unconditionally returns `false` for Tier-1, Tier-0, symlinks, subagents, or tampered/absent stores.
fn is_tier2_stop_exempt(
    workspace_root: &Path,
    rel: &str,
    head_oid: &str,
    session_id: Option<&str>,
    home_dir_opt: Option<&Path>,
) -> bool {
    if rel.is_empty() || rel.starts_with('"') || rel.ends_with('"') {
        return false;
    }
    if fs::symlink_metadata(workspace_root.join(rel)).is_ok_and(|m| m.file_type().is_symlink()) {
        return false;
    }
    if check_non_subagent_for_grant_use().is_err() {
        return false;
    }
    let Ok(cortex_home) = resolve_effective_cortex_home(home_dir_opt) else {
        return false;
    };
    let grants_dir = cortex_home.join("grants");
    if !matches!(verify_private_dir_strict(&grants_dir), Ok(true)) {
        return false;
    }
    let Ok(classified) =
        classify_target_for_workspace(rel, workspace_root, home_dir_opt, Some(&cortex_home))
    else {
        return false;
    };
    if classified.saw_symlink || !classified.tier.is_grantable() {
        return false;
    }
    let workspace_ns = resolve_workspace_namespace(workspace_root, None);
    let now_unix = current_unix_secs();
    has_valid_stop_receipt_or_grant(
        &grants_dir,
        workspace_root,
        &workspace_ns,
        rel,
        head_oid,
        session_id,
        home_dir_opt,
        Some(&cortex_home),
        now_unix,
    )
}

/// Session-aware variant of [`snapshot_working_tree_tier1_violation_details`] capturing the
/// resolved `HEAD` OID and verified top-level `session_id` for Phase 1C grant/receipt checks.
pub fn snapshot_working_tree_tier1_violation_details_with_session(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    session_id: Option<&str>,
) -> (usize, Vec<String>) {
    let Some(head_oid) = resolve_git_head_oid(workspace_root) else {
        return (0, Vec::new());
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "cx-stop-idx-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    if fs::create_dir_all(&tmp_dir).is_err() {
        return (
            1,
            vec!["[SNAPSHOT_ERROR] failed creating temporary index dir".to_string()],
        );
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
            return (
                1,
                vec!["[SNAPSHOT_ERROR] git write-tree exited non-zero".to_string()],
            );
        }
        let snap_tree = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
        if snap_tree.is_empty() {
            return (
                1,
                vec!["[SNAPSHOT_ERROR] empty git snapshot tree".to_string()],
            );
        }

        let mut count = 0usize;
        let mut details: Vec<String> = Vec::new();
        let mut push_detail = |item: String| {
            if details.len() < MAX_STOP_DIAGNOSTIC_ITEMS {
                details.push(item);
            }
        };

        // 1. Modified/added tracked + untracked paths in `<snap_tree>` vs `HEAD`.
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
                            let is_quoted = rel.starts_with('"') || rel.ends_with('"');
                            if is_quoted
                                || (is_protected_governance_path(rel, workspace_root, home_dir_opt)
                                    && !is_tier2_stop_exempt(
                                        workspace_root,
                                        rel,
                                        &head_oid,
                                        session_id,
                                        home_dir_opt,
                                    ))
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

        // 2. `.gitignore`-hidden `.env*` & protected governance files.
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
                    if (fname == ".env"
                        || (fname.starts_with(".env.")
                            && !cortex_core::is_env_template_filename(fname))
                        || is_protected_governance_path(rel, workspace_root, home_dir_opt))
                        && !is_tier2_stop_exempt(
                            workspace_root,
                            rel,
                            &head_oid,
                            session_id,
                            home_dir_opt,
                        )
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

        // 3. Added `+` lines for inline suppression bypasses.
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
                    if let Some(rest) = raw_line.trim_end_matches('\r').strip_prefix("+++ ")
                        && rest.starts_with('"')
                    {
                        count += 1;
                        push_detail(format!("[POLICY_TAMPER_DETECTED] {rest}"));
                    }
                }
                for sup in cortex_core::scan_git_diff_added_suppressions_with_head(
                    workspace_root, &snap_tree, &diff_str,
                ) {
                    if is_suppression_exempt_non_code_path(&sup.file_path, workspace_root) {
                        continue;
                    }
                    count += 1;
                    push_detail(format!("[SUPPRESSION_BYPASS] {}", sup.file_path));
                }
            }
            _ => {
                count += 1;
                push_detail("[SNAPSHOT_ERROR] git diff -U0 failed".to_string());
            }
        }

        // 4. Full Tier 1 `ci-check` AST policy & 4-Rule rename diff against `<snap_tree>`.
        match crate::ci_check::evaluate_tier1_snapshot_ast_diff(workspace_root, "HEAD", &snap_tree) {
            Ok(tier1_report) => {
                if tier1_report.fanout_limit_reached {
                    count += 1;
                    push_detail("[TIER1_FANOUT_LIMIT] route-guard AST diff exceeded max_fanout_files limit".to_string());
                }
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