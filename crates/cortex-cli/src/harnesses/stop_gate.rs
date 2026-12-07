//! Loop-free `Stop` / `AfterAgent` working-tree `GIT_INDEX_FILE` Tier 1 self-repair snapshot gate.
//!
//! Captures tracked + untracked modifications without mutating `.git/index`, scans `.gitignore`-hidden
//! `.env*` & governance paths (`-z` NUL-delimited, `core.quotePath=false`) with immutable per-session
//! pre-existing ignored baselines (`M9`), handles unborn `HEAD` fail-closed against Git's empty tree,
//! isolates temporary indexes inside `0700` exclusive CSPRNG directories, checks added `+` lines for
//! inline suppressions, and evaluates `HEAD:.cortex/rules` AST/route-guard diffs.

#![forbid(unsafe_code)]

use crate::commands::common::resolve_workspace_namespace;
use crate::grants::{
    classify_target_for_workspace_with_policy, current_unix_secs,
    has_valid_stop_receipt_or_grant_with_policy, is_current_process_allowed_for_stop_receipts,
    verify_private_dir_strict,
};
use crate::harnesses::guard_core::{
    is_suppression_exempt_non_code_path, resolve_effective_cortex_home_with_override,
    resolve_git_head_oid,
};
use crate::harnesses::path_policy::PathContext;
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
    run_git_ls_files_ignored_for_stop, seed_stop_temp_index_from_git_index,
};
pub use crate::harnesses::stop_policy::{
    is_stop_protected_or_merge_sidecar_with_policy, load_stop_strictest_repo_path_policy,
};
use crate::ipc::current_euid;
use cortex_core::RepoPathPolicy;
use std::fs::{self, DirBuilder};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// Canonical Git empty-tree SHA-1 OID used to diff unborn-`HEAD` repositories (`M9`).
const GIT_EMPTY_TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Top-level workspace markers indicating a governed repository even if `.git` was removed (`M9`).
const GOVERNED_WORKSPACE_MARKERS: &[&str] = &[
    ".cortex",
    "_genesis",
    ".agents",
    ".claude",
    ".cursor",
    ".opencode",
    ".pi",
    ".gemini",
    "AGENTS.md",
    "CLAUDE.md",
    "GEMINI.md",
    "policy.lock.json",
];

static STOP_IDX_SEQ: AtomicU64 = AtomicU64::new(1);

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
// Private `0700` Exclusive Temp Index Directory (`M9`)
// ============================================================================

struct ScopedPrivateStopDir(PathBuf);

impl Drop for ScopedPrivateStopDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Create an exclusive `0700` scratch directory in `$TMPDIR` using a 128-bit CSPRNG nonce and
/// non-recursive `DirBuilder::mode(0o700).create` (atomic `EEXIST` retry), then verify non-symlink
/// directory ownership (`uid == euid`) and strict `0700` mode (`M9`).
pub(crate) fn create_private_stop_index_dir() -> io::Result<PathBuf> {
    let base = std::env::temp_dir();
    let euid = current_euid();
    for _ in 0..8 {
        let nonce = cortex_core::retrieval::generate_csprng_nonce_hex()
            .map_err(|e| io::Error::other(format!("CSPRNG nonce failed: {e}")))?;
        let seq = STOP_IDX_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("cx-stop-idx-{}-{nonce}-{seq}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&dir)?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != euid
                {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "temporary stop index directory failed ownership/type check",
                    ));
                }
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
                let verified = fs::symlink_metadata(&dir)?;
                if verified.file_type().is_symlink()
                    || !verified.file_type().is_dir()
                    || verified.uid() != euid
                    || (verified.mode() & 0o077) != 0
                {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "temporary stop index directory failed 0700 permission verification",
                    ));
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed allocating unique private 0700 stop index directory",
    ))
}

// ============================================================================
// Unborn `HEAD` / Corrupt-Repo Detection (`M9`)
// ============================================================================

struct CommittedHeadInfo {
    head_oid: String,
    head_tree_oid: Option<String>,
    git_index_path: Option<PathBuf>,
}

enum RepoHeadState {
    Commit(CommittedHeadInfo),
    Unborn,
    NonGitClean,
    FailClosed(String),
}

fn is_valid_git_oid_hex(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn workspace_has_governance_markers(workspace_root: &Path) -> bool {
    GOVERNED_WORKSPACE_MARKERS
        .iter()
        .any(|marker| fs::symlink_metadata(workspace_root.join(marker)).is_ok())
}

fn detect_repo_head_state(workspace_root: &Path) -> RepoHeadState {
    if let Ok(out) = Command::new("git")
        .current_dir(workspace_root)
        .args([
            "rev-parse",
            "HEAD^{commit}",
            "HEAD^{tree}",
            "--git-path",
            "index",
        ])
        .output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        let mut lines = text.lines();
        if let (Some(head_oid), Some(head_tree_oid), Some(raw_index_path), None) = (
            lines.next().map(str::trim),
            lines.next().map(str::trim),
            lines.next().map(str::trim),
            lines.next(),
        ) && is_valid_git_oid_hex(head_oid)
            && is_valid_git_oid_hex(head_tree_oid)
        {
            let git_index_path = (!raw_index_path.is_empty()).then(|| {
                let p = Path::new(raw_index_path);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    workspace_root.join(p)
                }
            });
            return RepoHeadState::Commit(CommittedHeadInfo {
                head_oid: head_oid.to_string(),
                head_tree_oid: Some(head_tree_oid.to_string()),
                git_index_path,
            });
        }
        if let Some(head_oid) = resolve_git_head_oid(workspace_root) {
            return RepoHeadState::Commit(CommittedHeadInfo {
                head_oid,
                head_tree_oid: None,
                git_index_path: None,
            });
        }
    }

    let inside_worktree = Command::new("git")
        .current_dir(workspace_root)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .ok()
        .is_some_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true");
    if inside_worktree {
        return RepoHeadState::Unborn;
    }

    if fs::symlink_metadata(workspace_root.join(".git")).is_ok() {
        return RepoHeadState::FailClosed(
            "[SNAPSHOT_ERROR] corrupt or unreadable .git repository".to_string(),
        );
    }
    if workspace_has_governance_markers(workspace_root) {
        return RepoHeadState::FailClosed(
            "[SNAPSHOT_ERROR] governed workspace missing git repository/HEAD".to_string(),
        );
    }
    RepoHeadState::NonGitClean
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
    let workspace_ns = resolve_workspace_namespace(workspace_root, None);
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

fn run_add_and_write_tree(workspace_root: &Path, tmp_index: &Path) -> Result<String, &'static str> {
    let add_out = Command::new("git")
        .current_dir(workspace_root)
        .env("GIT_INDEX_FILE", tmp_index)
        .args(["add", "-A"])
        .output();
    if add_out.map(|o| !o.status.success()).unwrap_or(true) {
        return Err("[SNAPSHOT_ERROR] git add -A failed");
    }
    let tree_out = Command::new("git")
        .current_dir(workspace_root)
        .env("GIT_INDEX_FILE", tmp_index)
        .args(["write-tree"])
        .output()
        .map_err(|_| "[SNAPSHOT_ERROR] git write-tree failed")?;
    if !tree_out.status.success() {
        return Err("[SNAPSHOT_ERROR] git write-tree exited non-zero");
    }
    let snap_tree = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
    if snap_tree.is_empty() {
        return Err("[SNAPSHOT_ERROR] empty git snapshot tree");
    }
    Ok(snap_tree)
}

fn build_stop_snapshot_tree(
    workspace_root: &Path,
    tmp_index: &Path,
    has_committed_head: bool,
    head_oid: &str,
    git_index_path: Option<&Path>,
) -> Result<String, &'static str> {
    if has_committed_head
        && git_index_path
            .is_some_and(|src| seed_stop_temp_index_from_git_index(src, tmp_index, head_oid.len()))
    {
        if let Ok(tree) = run_add_and_write_tree(workspace_root, tmp_index) {
            return Ok(tree);
        }
        let _ = fs::remove_file(tmp_index);
    }
    if has_committed_head {
        let _ = Command::new("git")
            .current_dir(workspace_root)
            .env("GIT_INDEX_FILE", tmp_index)
            .args(["read-tree", "HEAD"])
            .output();
    }
    run_add_and_write_tree(workspace_root, tmp_index)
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

    let strictest_policy =
        match load_stop_strictest_repo_path_policy(workspace_root, has_committed_head) {
            Ok(p) => p,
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

    let ignored_baseline = load_verified_stop_ignored_baseline(
        workspace_root,
        home_dir_opt,
        cortex_home_override,
        session_id,
    );

    let out = (|| -> Tier1StopScanResult {
        let snap_tree = match build_stop_snapshot_tree(
            workspace_root,
            &tmp_index,
            has_committed_head,
            &head_oid,
            git_index_path.as_deref(),
        ) {
            Ok(tree) => tree,
            Err(msg) => return non_tamper_error_scan(msg),
        };
        let is_clean_tree = head_tree_oid.as_deref() == Some(snap_tree.as_str());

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

        // 1. Modified/added/deleted tracked + untracked paths in `<snap_tree>` vs `HEAD` (or empty tree).
        // `--no-renames` guarantees `git mv` of a protected file emits the deleted protected source path.
        // Skipped on clean tracked trees (`snap_tree == HEAD^{tree}`) where the diff is empty (`DF-314-42`).
        if !is_clean_tree {
            match Command::new("git")
                .current_dir(workspace_root)
                .args([
                    "-c",
                    "core.quotePath=false",
                    "diff",
                    "-z",
                    "--no-renames",
                    "--name-only",
                    base_tree_ref,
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
                                let is_merge_sidecar =
                                    strip_cortex_merge_sidecar_suffix(rel).is_some();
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
                            }
                            Err(_) => {
                                record_tamper(
                                    &mut tamper_violations,
                                    &mut details,
                                    "[POLICY_TAMPER_DETECTED] <non-utf8-path>".to_string(),
                                );
                            }
                        }
                    }
                }
                _ => {
                    record_non_tamper(
                        &mut non_tamper_violations,
                        &mut details,
                        "[SNAPSHOT_ERROR] git diff --no-renames --name-only failed".to_string(),
                    );
                }
            }
        }

        // 2. `.gitignore`-hidden `.env*`, protected governance files & `*.cortex-merge` sidecars.
        match run_git_ls_files_ignored_for_stop(workspace_root, &path_ctx.policy) {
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

        // 3. Added `+` lines for inline suppression bypasses (keep rename detection active so
        // `git mv` of a normal source file never re-flags pre-existing lines as new additions).
        // Skipped on clean tracked trees (`snap_tree == HEAD^{tree}`) where the diff is empty (`DF-314-42`).
        if !is_clean_tree {
            match Command::new("git")
                .current_dir(workspace_root)
                .args([
                    "-c",
                    "core.quotePath=false",
                    "diff",
                    "--text",
                    "-U0",
                    base_tree_ref,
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
                            record_tamper(
                                &mut tamper_violations,
                                &mut details,
                                format!("[POLICY_TAMPER_DETECTED] {rest}"),
                            );
                        }
                    }
                    for sup in cortex_core::scan_git_diff_added_suppressions_with_head(
                        workspace_root,
                        &snap_tree,
                        &diff_str,
                    ) {
                        if is_suppression_exempt_non_code_path(&sup.file_path, workspace_root) {
                            continue;
                        }
                        record_non_tamper(
                            &mut non_tamper_violations,
                            &mut details,
                            format!("[SUPPRESSION_BYPASS] {}", sup.file_path),
                        );
                    }
                }
                _ => {
                    record_non_tamper(
                        &mut non_tamper_violations,
                        &mut details,
                        "[SNAPSHOT_ERROR] git diff -U0 failed".to_string(),
                    );
                }
            }
        }

        // 4. Full Tier 1 `ci-check` AST policy & 4-Rule rename diff against `<snap_tree>`.
        // Skipped only on unborn `HEAD` where no committed `HEAD:.cortex/rules` exist yet
        // (working-tree `.cortex/rules` mutations are already blocked by step 1 above).
        if has_committed_head {
            match crate::ci_check::evaluate_tier1_snapshot_ast_diff(
                workspace_root,
                "HEAD",
                &snap_tree,
            ) {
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
