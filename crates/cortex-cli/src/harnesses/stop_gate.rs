//! Loop-free `Stop` / `AfterAgent` working-tree `GIT_INDEX_FILE` Tier 1 self-repair snapshot gate.
//!
//! Captures tracked + untracked modifications without mutating `.git/index`, scans `.gitignore`-hidden
//! `.env*` & governance paths (`-z` NUL-delimited, `core.quotePath=false`) with immutable per-session
//! pre-existing ignored baselines (`M9`), handles unborn `HEAD` fail-closed against Git's empty tree,
//! isolates temporary indexes inside `0700` exclusive CSPRNG directories, checks added `+` lines for
//! inline suppressions, and evaluates `HEAD:.cortex/rules` AST/route-guard diffs.

#![forbid(unsafe_code)]

use crate::grants::{
    classify_target_for_workspace_with_policy, current_unix_secs,
    has_valid_stop_receipt_or_grant_with_policy, is_current_process_allowed_for_stop_receipts,
    verify_private_dir_strict,
};
use crate::harnesses::guard_core::resolve_effective_cortex_home_with_override;
use crate::harnesses::path_policy::{is_suppression_exempt_non_code_path_ctx, PathContext};
pub(crate) use crate::harnesses::stop_index::create_private_stop_index_dir;
use crate::harnesses::stop_index::{
    RepoHeadState, ScopedPrivateStopDir, build_stop_snapshot_tree, detect_repo_head_state,
};
pub use crate::harnesses::stop_gate_diag::{
    CORTEX_MERGE_SIDECAR_SUFFIX, MAX_STOP_DIAGNOSTIC_ITEMS, StopHookDecision, Tier1StopScanResult,
    decide_stop_action, decide_stop_action_for_scan, decide_stop_action_with_details,
    format_tier1_diagnostic_suffix, format_tier1_stop_reason,
    format_tier1_stop_reason_from_details, is_stop_protected_or_merge_sidecar,
    is_tamper_diagnostic_item, record_stop_ignored_baseline_if_absent,
    record_stop_ignored_baseline_if_absent_with_cortex_home, split_stop_violation_counts,
    strip_cortex_merge_sidecar_suffix,
};
use crate::harnesses::stop_gate_diag::{
    is_unchanged_from_stop_baseline, load_verified_stop_ignored_baseline,
};
use crate::harnesses::stop_policy::{
    is_step2_ignored_protected_candidate_ctx, is_stop_protected_or_merge_sidecar_ctx,
    load_stop_strictest_repo_path_policy_with_reader, run_git_ls_files_ignored_for_stop,
};
pub use crate::harnesses::stop_policy::{
    is_stop_protected_or_merge_sidecar_with_policy, load_stop_strictest_repo_path_policy,
};
use cortex_core::RepoPathPolicy;
use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

/// Canonical Git empty-tree SHA-1 OID used to diff unborn-`HEAD` repositories (`M9`).
const GIT_EMPTY_TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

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

// ============================================================================
// Tier-2 Stop Receipt/Grant Exemption & Full Snapshot Evaluator
// ============================================================================

/// Return `true` iff a non-quoted, non-symlink Tier-2 workspace path is authorized by an active
/// `FsWrite` grant or `HEAD`-bound MAC'd write/once receipt (`ADR-0002`, `TM-25`, `ADR-0027`).
/// Unconditionally returns `false` for Tier-1, Tier-0, `*.cortex-merge` sidecars, symlinks,
/// subagents, unverified orphans, or tampered/absent stores.
#[allow(clippy::too_many_arguments)]
fn is_tier2_stop_exempt(
    workspace_root: &Path,
    rel: &str,
    head_oid: &str,
    session_id: Option<&str>,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    policy: &RepoPathPolicy,
) -> bool {
    if rel.is_empty()
        || rel.starts_with('"')
        || rel.ends_with('"')
        || strip_cortex_merge_sidecar_suffix(rel).is_some()
    {
        return false;
    }
    if fs::symlink_metadata(workspace_root.join(rel)).is_ok_and(|m| m.file_type().is_symlink()) {
        return false;
    }
    let Ok(cortex_home) =
        resolve_effective_cortex_home_with_override(home_dir_opt, cortex_home_override)
    else {
        return false;
    };
    let grants_dir = cortex_home.join("grants");
    if !matches!(verify_private_dir_strict(&grants_dir), Ok(true)) {
        return false;
    }
    let Ok((_canon_root, token_path)) =
        cortex_core::ipc_auth::resolve_cortex_git_token_path(workspace_root)
    else {
        return false;
    };
    let Ok(workspace_ns) =
        crate::ipc::resolve_logical_workspace_namespace(workspace_root, &token_path)
    else {
        return false;
    };
    let now_unix = current_unix_secs();
    if !is_current_process_allowed_for_stop_receipts(&grants_dir, &workspace_ns, now_unix) {
        return false;
    }
    let Ok(classified) = classify_target_for_workspace_with_policy(
        rel,
        workspace_root,
        home_dir_opt,
        Some(&cortex_home),
        policy,
    ) else {
        return false;
    };
    if classified.saw_symlink || !classified.tier.is_grantable() {
        return false;
    }
    has_valid_stop_receipt_or_grant_with_policy(
        &grants_dir,
        workspace_root,
        &workspace_ns,
        rel,
        head_oid,
        session_id,
        home_dir_opt,
        Some(&cortex_home),
        now_unix,
        policy,
    )
}

/// Structured working-tree Tier-1 scan returning explicit tamper vs. non-tamper violation counts
/// alongside bounded diagnostic items (never letting 5 tamper hits crowd out a non-tamper hit).
pub fn snapshot_working_tree_tier1_scan(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    session_id: Option<&str>,
) -> Tier1StopScanResult {
    snapshot_working_tree_tier1_scan_inner(workspace_root, home_dir_opt, None, session_id)
}

/// Explicit-`cortex_home` variant of [`snapshot_working_tree_tier1_scan`] for hermetic tests.
pub fn snapshot_working_tree_tier1_scan_with_cortex_home(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    session_id: Option<&str>,
) -> Tier1StopScanResult {
    snapshot_working_tree_tier1_scan_inner(
        workspace_root,
        home_dir_opt,
        cortex_home_override,
        session_id,
    )
}

/// Session-aware variant of [`snapshot_working_tree_tier1_violation_details`] capturing the
/// resolved `HEAD` OID (or empty-tree OID on unborn `HEAD`), immutable per-session gitignored
/// baseline (`M9`), and verified top-level `session_id` for Phase 1C grant/receipt checks.
pub fn snapshot_working_tree_tier1_violation_details_with_session(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    session_id: Option<&str>,
) -> (usize, Vec<String>) {
    let scan =
        snapshot_working_tree_tier1_scan_inner(workspace_root, home_dir_opt, None, session_id);
    (scan.total_violations, scan.details)
}

#[cfg(test)]
pub(crate) fn snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    session_id: Option<&str>,
) -> (usize, Vec<String>) {
    let scan = snapshot_working_tree_tier1_scan_inner(
        workspace_root,
        home_dir_opt,
        cortex_home_override,
        session_id,
    );
    (scan.total_violations, scan.details)
}

fn non_tamper_error_scan(msg: impl Into<String>) -> Tier1StopScanResult {
    Tier1StopScanResult {
        total_violations: 1,
        tamper_violations: 0,
        non_tamper_violations: 1,
        details: vec![msg.into()],
    }
}

enum Step3SuppressionScanOutcome {
    CleanOrFindings {
        quoted_headers: Vec<String>,
        suppression_paths: Vec<String>,
    },
    Failed,
}

fn path_has_git_quote_trigger_char(path: &str) -> bool {
    path.chars().any(|c| c.is_control() || c == '"' || c == '\\')
}

/// Fail-closed gate allowing dirty-tree `git diff --text -U0` to be skipped only when the diff
/// entry list succeeded and every changed path is either deleted or an immutable regular-file
/// blob (`100644`/`100755`) inside `snap_tree` matching a non-code exempt path free of Git-quoting
/// control/quote/backslash characters. Inspecting `snap_tree` modes via `shared_batch` eliminates
/// live-disk TOCTOU and rejects `120000` symlinks even under `core.symlinks=false`.
fn can_skip_step3_suppression_diff(
    shared_batch: &mut crate::ci_check::GitBatchBlobReader,
    snap_tree: &str,
    path_ctx: &PathContext<'_>,
    step1_diff_entries: Option<&[crate::ci_check::git_batch::DiffFileEntry]>,
) -> bool {
    let Some(entries) = step1_diff_entries else {
        return false;
    };
    let mut non_deleted_paths: Vec<&str> = Vec::new();
    for entry in entries {
        if path_has_git_quote_trigger_char(&entry.path) {
            return false;
        }
        match &entry.kind {
            crate::ci_check::git_batch::DiffFileKind::Deleted => {}
            crate::ci_check::git_batch::DiffFileKind::Renamed { old_path } => {
                if path_has_git_quote_trigger_char(old_path)
                    || !is_suppression_exempt_non_code_path_ctx(&entry.path, path_ctx)
                {
                    return false;
                }
                non_deleted_paths.push(entry.path.as_str());
            }
            crate::ci_check::git_batch::DiffFileKind::Added
            | crate::ci_check::git_batch::DiffFileKind::Modified => {
                if !is_suppression_exempt_non_code_path_ctx(&entry.path, path_ctx) {
                    return false;
                }
                non_deleted_paths.push(entry.path.as_str());
            }
        }
    }
    if non_deleted_paths.is_empty() {
        return true;
    }
    if shared_batch
        .ensure_scoped_tree_index(snap_tree, &non_deleted_paths)
        .is_err()
    {
        return false;
    }
    non_deleted_paths.iter().all(|rel| {
        shared_batch
            .lookup_entry(snap_tree, rel)
            .ok()
            .flatten()
            .is_some_and(|meta| {
                meta.kind == "blob" && matches!(meta.mode.as_str(), "100644" | "100755")
            })
    })
}

fn run_step3_suppression_scan(
    workspace_root: &Path,
    path_ctx: &PathContext<'_>,
    base_tree_ref: &str,
    snap_tree: &str,
) -> Step3SuppressionScanOutcome {
    match Command::new("git")
        .current_dir(workspace_root)
        .args([
            "-c",
            "core.quotePath=false",
            "-c",
            "diff.noprefix=false",
            "-c",
            "diff.mnemonicPrefix=false",
            "diff",
            "--no-ext-diff",
            "--text",
            "-U0",
            base_tree_ref,
            snap_tree,
        ])
        .output()
    {
        Ok(diff_u0) if diff_u0.status.success() => {
            let diff_str = String::from_utf8_lossy(&diff_u0.stdout);
            let mut quoted_headers = Vec::new();
            for raw_line in diff_str.lines() {
                if let Some(rest) = raw_line.trim_end_matches('\r').strip_prefix("+++ ")
                    && rest.starts_with('"')
                {
                    quoted_headers.push(rest.to_string());
                }
            }
            let mut suppression_paths = Vec::new();
            for sup in cortex_core::scan_git_diff_added_suppressions_with_head(
                workspace_root,
                snap_tree,
                &diff_str,
            ) {
                if is_suppression_exempt_non_code_path_ctx(&sup.file_path, path_ctx) {
                    continue;
                }
                suppression_paths.push(sup.file_path);
            }
            Step3SuppressionScanOutcome::CleanOrFindings {
                quoted_headers,
                suppression_paths,
            }
        }
        _ => Step3SuppressionScanOutcome::Failed,
    }
}

fn snapshot_working_tree_tier1_scan_inner(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    session_id: Option<&str>,
) -> Tier1StopScanResult {
    let (has_committed_head, base_tree_ref, head_oid, head_tree_oid, git_index_path) =
        match detect_repo_head_state(workspace_root) {
            RepoHeadState::Commit(info) => (
                true,
                "HEAD",
                info.head_oid,
                info.head_tree_oid,
                info.git_index_path,
            ),
            RepoHeadState::Unborn => (
                false,
                GIT_EMPTY_TREE_OID,
                GIT_EMPTY_TREE_OID.to_string(),
                None,
                None,
            ),
            RepoHeadState::NonGitClean => return Tier1StopScanResult::default(),
            RepoHeadState::FailClosed(msg) => return non_tamper_error_scan(msg),
        };

    let mut shared_batch = crate::ci_check::GitBatchBlobReader::new_scoped(workspace_root);
    if has_committed_head {
        let _ = shared_batch.ensure_scoped_tree_index(
            &head_oid,
            &[
                ".cortex",
                ".cortex/rules",
                ".cortex-pack",
                cortex_core::POLICY_LOCK_FILENAME,
                "_genesis",
                "_genesis/constitution.yaml",
            ],
        );
    }
    let (strictest_policy, head_lock_opt) = match load_stop_strictest_repo_path_policy_with_reader(
        workspace_root,
        has_committed_head,
        &head_oid,
        &mut shared_batch,
    ) {
        Ok(pair) => pair,
        Err(err_msg) => {
            let clean = err_msg
                .strip_prefix("POLICY_TAMPER_DETECTED: ")
                .unwrap_or(&err_msg);
            return Tier1StopScanResult {
                total_violations: 1,
                tamper_violations: 1,
                non_tamper_violations: 0,
                details: vec![format!(
                    "[POLICY_TAMPER_DETECTED] policy.lock.json ({clean})"
                )],
            };
        }
    };
    let path_ctx = PathContext::new_with_policy(workspace_root, home_dir_opt, strictest_policy);

    let Ok(tmp_dir) = create_private_stop_index_dir() else {
        return non_tamper_error_scan(
            "[SNAPSHOT_ERROR] failed creating private 0700 temporary index dir",
        );
    };
    let tmp_dir_guard = ScopedPrivateStopDir(tmp_dir);
    let tmp_index = tmp_dir_guard.0.join("index");

    let out = (|| -> Tier1StopScanResult {
        // Overlap read-only `.gitignore` enumeration + baseline loading against temporary
        // `GIT_INDEX_FILE` tree materialization and changed-path diff collection, falling back
        // sequentially without panicking if thread creation fails (e.g. `EAGAIN`).
        let run_ignored_scan = || {
            let ls_res = run_git_ls_files_ignored_for_stop(workspace_root, &path_ctx.policy);
            let baseline = load_verified_stop_ignored_baseline(
                workspace_root,
                home_dir_opt,
                cortex_home_override,
                session_id,
            );
            (ls_res, baseline)
        };
        let run_snap_and_diff = || match build_stop_snapshot_tree(
            workspace_root,
            &tmp_index,
            has_committed_head,
            &head_oid,
            git_index_path.as_deref(),
        ) {
            Ok(snap_tree) => {
                let is_clean_tree = head_tree_oid.as_deref() == Some(snap_tree.as_str());
                let diff_res = if is_clean_tree {
                    None
                } else {
                    let diff_base = if has_committed_head {
                        head_oid.as_str()
                    } else {
                        base_tree_ref
                    };
                    Some(crate::ci_check::git_batch::collect_diff_entries_and_renames(
                        workspace_root,
                        diff_base,
                        &snap_tree,
                        None,
                    ))
                };
                Ok((snap_tree, is_clean_tree, diff_res))
            }
            Err(msg) => Err(msg),
        };
        let (snap_and_diff, (ignored_scan_res, ignored_baseline)) = std::thread::scope(|scope| {
            match std::thread::Builder::new()
                .name("cortex-stop-ignored".to_string())
                .spawn_scoped(scope, run_ignored_scan)
            {
                Ok(ignored_handle) => {
                    let snap_and_diff = run_snap_and_diff();
                    let ignored_res = ignored_handle.join().unwrap_or_else(|_| {
                        (Err(io::Error::other("ignored scan thread panicked")), None)
                    });
                    (snap_and_diff, ignored_res)
                }
                Err(_) => (run_snap_and_diff(), run_ignored_scan()),
            }
        });

        let (snap_tree, is_clean_tree, step1_diff_res) = match snap_and_diff {
            Ok(tuple) => tuple,
            Err(msg) => return non_tamper_error_scan(msg),
        };

        let mut tamper_violations = 0usize;
        let mut non_tamper_violations = 0usize;
        let mut details: Vec<String> = Vec::new();
        let record_tamper =
            |tamper_violations: &mut usize, details: &mut Vec<String>, item: String| {
                *tamper_violations += 1;
                if details.len() < MAX_STOP_DIAGNOSTIC_ITEMS {
                    details.push(item);
                }
            };
        let record_non_tamper = |non_tamper_violations: &mut usize,
                                 details: &mut Vec<String>,
                                 item: String| {
            *non_tamper_violations += 1;
            if details.len() < MAX_STOP_DIAGNOSTIC_ITEMS {
                details.push(item);
            } else {
                let tamper_slots = details
                    .iter()
                    .filter(|d| is_tamper_diagnostic_item(d))
                    .count();
                if tamper_slots >= 2
                    && let Some(pos) = details.iter().rposition(|d| is_tamper_diagnostic_item(d))
                {
                    details[pos] = item;
                }
            }
        };

        // 1. Modified/added/deleted/renamed tracked + untracked paths in `<snap_tree>` vs `HEAD`.
        // Inspects BOTH `old_path` and `new_path` on renames (`ADR-0010` §2.4) and reuses the
        // parsed diff entries during Tier-1 AST scanning so only a single `git diff` subprocess runs on dirty trees.
        let mut step1_diff_entries: Option<Vec<crate::ci_check::git_batch::DiffFileEntry>> = None;
        if let Some(diff_res) = step1_diff_res {
            match diff_res {
                Ok((entries, _)) => {
                    let mut check_rel = |rel: &str| {
                        let is_quoted = rel.starts_with('"') || rel.ends_with('"');
                        let is_merge_sidecar = strip_cortex_merge_sidecar_suffix(rel).is_some();
                        if is_quoted
                            || (is_stop_protected_or_merge_sidecar_ctx(rel, &path_ctx)
                                && (is_merge_sidecar
                                    || !is_tier2_stop_exempt(
                                        workspace_root,
                                        rel,
                                        &head_oid,
                                        session_id,
                                        home_dir_opt,
                                        cortex_home_override,
                                        &path_ctx.policy,
                                    )))
                        {
                            record_tamper(
                                &mut tamper_violations,
                                &mut details,
                                format!("[POLICY_TAMPER_DETECTED] {rel}"),
                            );
                        }
                    };
                    for entry in &entries {
                        if let crate::ci_check::git_batch::DiffFileKind::Renamed { old_path } =
                            &entry.kind
                        {
                            check_rel(old_path);
                        }
                        check_rel(&entry.path);
                    }
                    step1_diff_entries = Some(entries);
                }
                Err((code, msg)) => {
                    if code == crate::exit_codes::POLICY_TAMPER_DETECTED
                        || msg.contains("POLICY_TAMPER_DETECTED")
                    {
                        record_tamper(
                            &mut tamper_violations,
                            &mut details,
                            format!("[POLICY_TAMPER_DETECTED] {msg}"),
                        );
                    } else {
                        record_non_tamper(
                            &mut non_tamper_violations,
                            &mut details,
                            format!("[SNAPSHOT_ERROR] {msg}"),
                        );
                    }
                }
            }
        }

        // 2. `.gitignore`-hidden `.env*`, protected governance files & `*.cortex-merge` sidecars.
        match ignored_scan_res {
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
                        record_tamper(
                            &mut tamper_violations,
                            &mut details,
                            "[POLICY_TAMPER_DETECTED] <non-utf8-ignored-path>".to_string(),
                        );
                        continue;
                    };
                    if s.starts_with('"') || s.ends_with('"') {
                        record_tamper(
                            &mut tamper_violations,
                            &mut details,
                            format!("[POLICY_TAMPER_DETECTED] {s}"),
                        );
                        continue;
                    }
                    let rel = s.trim_end_matches('/');
                    if rel.is_empty() {
                        continue;
                    }
                    let is_merge_sidecar = strip_cortex_merge_sidecar_suffix(rel).is_some();
                    if is_step2_ignored_protected_candidate_ctx(rel, &path_ctx)
                        && !is_unchanged_from_stop_baseline(
                            ignored_baseline.as_ref(),
                            workspace_root,
                            rel,
                        )
                        && (is_merge_sidecar
                            || !is_tier2_stop_exempt(
                                workspace_root,
                                rel,
                                &head_oid,
                                session_id,
                                home_dir_opt,
                                cortex_home_override,
                                &path_ctx.policy,
                            ))
                    {
                        record_tamper(
                            &mut tamper_violations,
                            &mut details,
                            format!("[POLICY_TAMPER_DETECTED] {rel}"),
                        );
                    }
                }
            }
            _ => {
                record_non_tamper(
                    &mut non_tamper_violations,
                    &mut details,
                    "[SNAPSHOT_ERROR] git ls-files --ignored failed".to_string(),
                );
            }
        }

        // Added `+` line inline suppression scan and Tier-1 AST/route-guard diff against
        // `<snap_tree>`. On dirty trees where both run, overlap them across disjoint resources via
        // fallible `Builder::spawn_scoped` and apply diagnostics strictly sequentially post-join.
        let run_step3 = !is_clean_tree
            && !can_skip_step3_suppression_diff(
                &mut shared_batch,
                &snap_tree,
                &path_ctx,
                step1_diff_entries.as_deref(),
            );
        let pinned_diff_base = if has_committed_head {
            head_oid.as_str()
        } else {
            base_tree_ref
        };
        let run_tier1_eval = |shared_batch: &mut crate::ci_check::GitBatchBlobReader| {
            if let Some(base_tree_oid) = head_tree_oid.as_deref() {
                crate::ci_check::tier1::evaluate_tier1_snapshot_ast_diff_with_context(
                    workspace_root,
                    shared_batch,
                    &head_oid,
                    base_tree_oid,
                    &snap_tree,
                    Some(head_lock_opt.as_ref()),
                    step1_diff_entries.as_deref(),
                )
            } else {
                crate::ci_check::evaluate_tier1_snapshot_ast_diff(
                    workspace_root,
                    pinned_diff_base,
                    &snap_tree,
                )
            }
        };

        let (step3_outcome, tier1_res_opt) = if run_step3 && has_committed_head {
            std::thread::scope(|scope| {
                match std::thread::Builder::new()
                    .name("cortex-stop-suppress".to_string())
                    .spawn_scoped(scope, || {
                        run_step3_suppression_scan(
                            workspace_root,
                            &path_ctx,
                            pinned_diff_base,
                            &snap_tree,
                        )
                    }) {
                    Ok(s3_handle) => {
                        let t1_res = run_tier1_eval(&mut shared_batch);
                        let s3_out = s3_handle
                            .join()
                            .unwrap_or(Step3SuppressionScanOutcome::Failed);
                        (Some(s3_out), Some(t1_res))
                    }
                    Err(_) => {
                        let s3_out = run_step3_suppression_scan(
                            workspace_root,
                            &path_ctx,
                            pinned_diff_base,
                            &snap_tree,
                        );
                        let t1_res = run_tier1_eval(&mut shared_batch);
                        (Some(s3_out), Some(t1_res))
                    }
                }
            })
        } else {
            let s3_out = run_step3.then(|| {
                run_step3_suppression_scan(
                    workspace_root,
                    &path_ctx,
                    pinned_diff_base,
                    &snap_tree,
                )
            });
            let t1_res = has_committed_head.then(|| run_tier1_eval(&mut shared_batch));
            (s3_out, t1_res)
        };

        if let Some(s3_out) = step3_outcome {
            match s3_out {
                Step3SuppressionScanOutcome::CleanOrFindings {
                    quoted_headers,
                    suppression_paths,
                } => {
                    for rest in quoted_headers {
                        record_tamper(
                            &mut tamper_violations,
                            &mut details,
                            format!("[POLICY_TAMPER_DETECTED] {rest}"),
                        );
                    }
                    for file_path in suppression_paths {
                        record_non_tamper(
                            &mut non_tamper_violations,
                            &mut details,
                            format!("[SUPPRESSION_BYPASS] {file_path}"),
                        );
                    }
                }
                Step3SuppressionScanOutcome::Failed => {
                    record_non_tamper(
                        &mut non_tamper_violations,
                        &mut details,
                        "[SNAPSHOT_ERROR] git diff -U0 failed".to_string(),
                    );
                }
            }
        }

        if let Some(tier1_res) = tier1_res_opt {
            match tier1_res {
                Ok(tier1_report) => {
                    if tier1_report.fanout_limit_reached {
                        record_non_tamper(
                            &mut non_tamper_violations,
                            &mut details,
                            "[TIER1_FANOUT_LIMIT] route-guard AST diff exceeded max_fanout_files limit"
                                .to_string(),
                        );
                    }
                    for v in &tier1_report.blocking_violations {
                        if crate::ci_check::severity_rank_fail_closed(&v.severity) < 3 {
                            continue;
                        }
                        let summary = v.message.lines().next().unwrap_or(&v.message).trim();
                        record_non_tamper(
                            &mut non_tamper_violations,
                            &mut details,
                            format!(
                                "[{}] {}:{} ({})",
                                v.rule_id, v.file_path, v.start_line, summary
                            ),
                        );
                    }
                }
                Err(err_msg) => {
                    if err_msg.contains("POLICY_TAMPER_DETECTED") {
                        let clean = err_msg
                            .strip_prefix("POLICY_TAMPER_DETECTED: ")
                            .unwrap_or(&err_msg);
                        record_tamper(
                            &mut tamper_violations,
                            &mut details,
                            format!("[POLICY_TAMPER_DETECTED] {clean}"),
                        );
                    } else {
                        record_non_tamper(
                            &mut non_tamper_violations,
                            &mut details,
                            format!("[TIER1_EVAL_ERROR] {err_msg}"),
                        );
                    }
                }
            }
        }

        Tier1StopScanResult {
            total_violations: tamper_violations.saturating_add(non_tamper_violations),
            tamper_violations,
            non_tamper_violations,
            details,
        }
    })();

    drop(tmp_dir_guard);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci_check::git_batch::{DiffFileEntry, DiffFileKind};
    use std::os::unix::fs::symlink;

    #[test]
    fn can_skip_step3_suppression_diff_fails_closed_on_symlinks_code_and_quote_chars() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-stop-step3-skip-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("docs")).unwrap();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join("docs/subdir.md")).unwrap();
        fs::write(root.join("docs/subdir.md/nested.txt"), "nested\n").unwrap();
        fs::write(root.join("docs/notes.md"), "hello\n").unwrap();
        fs::write(root.join("src/lib.rs"), "pub fn f() {}\n").unwrap();
        symlink(root.join("src/lib.rs"), root.join("docs/link_to_code.md")).unwrap();
        symlink(root.join("docs/notes.md"), root.join("docs/link_to_md.md")).unwrap();
        symlink(root.join("docs/missing.md"), root.join("docs/broken.md")).unwrap();

        let git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&root)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@cortex.local"]);
        git(&["config", "user.name", "Cortex Test"]);
        git(&["add", "-A"]);
        let snap_tree = git(&["write-tree"]);

        let ctx = PathContext::new(&root, None);
        let mk = |path: &str, kind: DiffFileKind| DiffFileEntry {
            path: path.to_string(),
            kind,
        };
        let mut batch = crate::ci_check::GitBatchBlobReader::new_scoped(&root);

        // Missing diff entry list must fail closed.
        assert!(!can_skip_step3_suppression_diff(
            &mut batch,
            &snap_tree,
            &ctx,
            None
        ));

        // Regular exempt non-code files and deleted entries may safely skip (even after live
        // workspace file mutates, proving `snap_tree` object mode is authoritative).
        assert!(can_skip_step3_suppression_diff(
            &mut batch,
            &snap_tree,
            &ctx,
            Some(&[
                mk("docs/notes.md", DiffFileKind::Modified),
                mk("src/removed.rs", DiffFileKind::Deleted),
            ])
        ));

        // Regular code file or rename targeting code must NOT skip; rename targeting regular prose may skip.
        assert!(!can_skip_step3_suppression_diff(
            &mut batch,
            &snap_tree,
            &ctx,
            Some(&[mk("src/lib.rs", DiffFileKind::Modified)])
        ));
        assert!(!can_skip_step3_suppression_diff(
            &mut batch,
            &snap_tree,
            &ctx,
            Some(&[mk(
                "src/lib.rs",
                DiffFileKind::Renamed {
                    old_path: "docs/notes.md".to_string(),
                },
            )])
        ));
        assert!(can_skip_step3_suppression_diff(
            &mut batch,
            &snap_tree,
            &ctx,
            Some(&[mk(
                "docs/notes.md",
                DiffFileKind::Renamed {
                    old_path: "src/lib.rs".to_string(),
                },
            )])
        ));

        // Symlinks (mode 120000 in snap_tree — including Added, Modified type-change T, or
        // core.symlinks=false), broken symlinks, trailing whitespace, and directories with `.md`
        // extension must NOT skip.
        for bad in [
            mk("docs/link_to_code.md", DiffFileKind::Added),
            mk("docs/link_to_code.md", DiffFileKind::Modified),
            mk("docs/link_to_md.md", DiffFileKind::Added),
            mk("docs/broken.md", DiffFileKind::Added),
            mk("docs/subdir.md", DiffFileKind::Added),
            mk("docs/notes.md ", DiffFileKind::Added),
        ] {
            assert!(
                !can_skip_step3_suppression_diff(
                    &mut batch,
                    &snap_tree,
                    &ctx,
                    Some(std::slice::from_ref(&bad))
                ),
                "non-regular or trailing-whitespace path {bad:?} must fail closed"
            );
        }

        // Control chars, double quotes, and backslashes in path or rename old_path must NOT skip.
        for weird in [
            mk("docs/bad\"quote.md", DiffFileKind::Deleted),
            mk("docs/bad\\slash.md", DiffFileKind::Deleted),
            mk("docs/bad\tctrl.md", DiffFileKind::Deleted),
            mk(
                "docs/notes.md",
                DiffFileKind::Renamed {
                    old_path: "docs/old\"name.md".to_string(),
                },
            ),
            mk(
                "docs/notes.md",
                DiffFileKind::Renamed {
                    old_path: "docs/old\\name.md".to_string(),
                },
            ),
        ] {
            assert!(
                !can_skip_step3_suppression_diff(
                    &mut batch,
                    &snap_tree,
                    &ctx,
                    Some(std::slice::from_ref(&weird))
                ),
                "quote-trigger path {weird:?} must fail closed"
            );
        }

        // Simulate `core.symlinks=false`: replace on-disk symlink with a regular file while
        // `snap_tree` still records mode `120000` -> MUST still fail closed!
        fs::remove_file(root.join("docs/link_to_code.md")).unwrap();
        fs::write(root.join("docs/link_to_code.md"), "plain text on disk\n").unwrap();
        let mut fresh_batch = crate::ci_check::GitBatchBlobReader::new_scoped(&root);
        assert!(
            !can_skip_step3_suppression_diff(
                &mut fresh_batch,
                &snap_tree,
                &ctx,
                Some(&[mk("docs/link_to_code.md", DiffFileKind::Modified)])
            ),
            "mode 120000 in snap_tree must fail closed even when disk file is a regular file"
        );

        // Non-default git diff config (`diff.noprefix=true`, `diff.mnemonicPrefix=true`,
        // `diff.external=false`) must NOT blind suppression detection in `run_step3_suppression_scan`.
        git(&["commit", "-q", "-m", "init"]);
        let base_oid = git(&["rev-parse", "HEAD"]);
        git(&["config", "diff.noprefix", "true"]);
        git(&["config", "diff.mnemonicPrefix", "true"]);
        git(&["config", "diff.external", "false"]);
        fs::write(
            root.join("src/lib.rs"),
            "pub fn f() {\n    // cortex-ignore\n}\n",
        )
        .unwrap();
        git(&["add", "src/lib.rs"]);
        let dirty_tree = git(&["write-tree"]);
        match run_step3_suppression_scan(&root, &ctx, &base_oid, &dirty_tree) {
            Step3SuppressionScanOutcome::CleanOrFindings {
                suppression_paths, ..
            } => {
                assert_eq!(
                    suppression_paths,
                    vec!["src/lib.rs".to_string()],
                    "non-default git diff config must never hide added inline suppressions"
                );
            }
            Step3SuppressionScanOutcome::Failed => {
                panic!("run_step3_suppression_scan must succeed under custom diff.external/noprefix config");
            }
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_stop_scan_preserves_deterministic_step_ordering_and_zero_ast_fast_path() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-stop-conc-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("repo");
        let chome = root.join("cortex-home");
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();

        let git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&ws)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "test@example.com"]);
        git(&["config", "user.name", "Test"]);
        fs::write(ws.join(".gitignore"), ".env\n.env.*\n").unwrap();
        fs::write(ws.join("AGENTS.md"), "# Agent Rules\n").unwrap();
        fs::write(
            ws.join(".cortex/rules/no-unwrap.yaml"),
            "id: no-unwrap\nlanguage: Rust\nseverity: error\nmessage: Avoid unwrap\nrule:\n  pattern: $X.unwrap()\n",
        )
        .unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn clean() -> i32 { 1 }\n").unwrap();
        fs::write(ws.join("README.md"), "# Repo\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "init"]);

        // Pre-existing gitignored `.env` recorded in immutable session baseline must stay exempt
        // during concurrent ignored-file scanning while newly created `.env.local` is caught.
        fs::write(ws.join(".env"), "PREEXISTING=1\n").unwrap();
        record_stop_ignored_baseline_if_absent_with_cortex_home(
            &ws,
            None,
            Some(&chome),
            Some("sess-conc-1"),
        );

        // 1. Clean tree with only baseline-recorded `.env`: 0 violations.
        let clean = snapshot_working_tree_tier1_scan_with_cortex_home(
            &ws,
            None,
            Some(&chome),
            Some("sess-conc-1"),
        );
        assert_eq!(clean.total_violations, 0, "{clean:?}");

        // 2. Dirty docs-only tree (zero AST files, exempt `.md` containing inline comment text):
        //    suppression-diff skip and zero-AST fast path engage cleanly with 0 violations.
        fs::write(ws.join("README.md"), "# Repo\n// cortex-ignore example\n").unwrap();
        let docs_only = snapshot_working_tree_tier1_scan_with_cortex_home(
            &ws,
            None,
            Some(&chome),
            Some("sess-conc-1"),
        );
        assert_eq!(docs_only.total_violations, 0, "{docs_only:?}");

        // 3. Concurrent violations across tracked tamper (`AGENTS.md`), newly added ignored
        //    `.env.local`, inline suppression, and Tier-1 AST violation must all be detected in
        //    deterministic order: tracked tamper -> ignored tamper -> suppression -> AST rule.
        fs::write(ws.join("AGENTS.md"), "# Tampered\n").unwrap();
        fs::write(ws.join(".env.local"), "SECRET=1\n").unwrap();
        fs::write(
            ws.join("src/lib.rs"),
            "pub fn bad(x: Option<i32>) -> i32 {\n    // cortex-ignore\n    x.unwrap()\n}\n",
        )
        .unwrap();
        let combined = snapshot_working_tree_tier1_scan_with_cortex_home(
            &ws,
            None,
            Some(&chome),
            Some("sess-conc-1"),
        );
        assert_eq!(combined.tamper_violations, 2, "{combined:?}");
        assert!(combined.non_tamper_violations >= 2, "{combined:?}");
        assert_eq!(combined.details.len(), 4, "{combined:?}");
        assert!(
            combined.details[0].contains("[POLICY_TAMPER_DETECTED]")
                && combined.details[0].contains("AGENTS.md"),
            "tracked tamper must appear first: {:?}",
            combined.details
        );
        assert!(
            combined.details[1].contains("[POLICY_TAMPER_DETECTED]")
                && combined.details[1].contains(".env.local"),
            "newly added ignored tamper must appear second (without baseline .env): {:?}",
            combined.details
        );
        assert!(
            combined.details[2].contains("[SUPPRESSION_BYPASS]"),
            "suppression bypass must appear before AST violation: {:?}",
            combined.details
        );
        assert!(
            combined.details[3].contains("[no-unwrap]"),
            "AST violation must appear last: {:?}",
            combined.details
        );

        // 4. MAX_STOP_DIAGNOSTIC_ITEMS eviction under concurrent scans: adding 4 more ignored
        //    `.env.*` tampers (6 total tampers) must still preserve both non-tamper findings by
        //    displacing trailing tamper slots deterministically.
        for suffix in ["a", "b", "c", "d"] {
            fs::write(ws.join(format!(".env.{suffix}")), "S=1\n").unwrap();
        }
        let evicted = snapshot_working_tree_tier1_scan_with_cortex_home(
            &ws,
            None,
            Some(&chome),
            Some("sess-conc-1"),
        );
        assert_eq!(evicted.tamper_violations, 6, "{evicted:?}");
        assert!(evicted.non_tamper_violations >= 2, "{evicted:?}");
        assert_eq!(evicted.details.len(), MAX_STOP_DIAGNOSTIC_ITEMS, "{evicted:?}");
        assert!(
            evicted.details.iter().any(|d| d.contains("[SUPPRESSION_BYPASS]")),
            "suppression hit must survive tamper eviction: {:?}",
            evicted.details
        );
        assert!(
            evicted.details.iter().any(|d| d.contains("[no-unwrap]")),
            "AST hit must survive tamper eviction: {:?}",
            evicted.details
        );

        let _ = fs::remove_dir_all(&root);
    }
}
