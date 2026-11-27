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
    check_non_subagent_for_grant_use, classify_target_for_workspace, current_unix_secs,
    has_valid_stop_receipt_or_grant, verify_private_dir_strict,
};
use crate::harnesses::guard_core::{
    is_protected_governance_path, is_suppression_exempt_non_code_path,
    resolve_effective_cortex_home_with_override, resolve_git_head_oid,
};
use crate::ipc::current_euid;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum concise diagnostic items appended to a `Stop` / `AfterAgent` continuation reason.
pub const MAX_STOP_DIAGNOSTIC_ITEMS: usize = 5;

/// Canonical Git empty-tree SHA-1 OID used to diff unborn-`HEAD` repositories (`M9`).
const GIT_EMPTY_TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Maximum file size fingerprinted in an immutable per-session ignored-file baseline (4 MiB).
const MAX_STOP_BASELINE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum serialized baseline JSON size loaded on `Stop` (512 KiB).
const MAX_STOP_BASELINE_JSON_BYTES: u64 = 512 * 1024;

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
// Immutable Per-Session Gitignored Protected-File Baseline (`M9`)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct StopIgnoredFileEntry {
    blake3_hex: String,
    len: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StopIgnoredBaseline {
    workspace_canonical: String,
    session_id: String,
    files: BTreeMap<String, StopIgnoredFileEntry>,
}

fn is_step2_ignored_protected_candidate(
    rel: &str,
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> bool {
    let low = rel.to_ascii_lowercase();
    let first_seg = low.split('/').next().unwrap_or("");
    let fname = low.rsplit('/').next().unwrap_or(&low);
    if first_seg == "target" || fname == ".ds_store" {
        return false;
    }
    fname == ".env"
        || (fname.starts_with(".env.") && !cortex_core::is_env_template_filename(fname))
        || is_protected_governance_path(rel, workspace_root, home_dir_opt)
}

fn fingerprint_regular_file_nofollow(full_path: &Path) -> Option<StopIgnoredFileEntry> {
    let meta = fs::symlink_metadata(full_path).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    if meta.len() > MAX_STOP_BASELINE_FILE_BYTES {
        return None;
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(full_path)
        .ok()?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    let mut limited = Read::take(f, MAX_STOP_BASELINE_FILE_BYTES + 1);
    limited.read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > MAX_STOP_BASELINE_FILE_BYTES {
        return None;
    }
    Some(StopIgnoredFileEntry {
        blake3_hex: blake3::hash(&buf).to_hex().to_string(),
        len: buf.len() as u64,
    })
}

fn ensure_private_dir_0700(dir: &Path) -> bool {
    match verify_private_dir_strict(dir) {
        Ok(true) => return true,
        Ok(false) => {
            if fs::symlink_metadata(dir).is_ok() {
                return false;
            }
        }
        Err(_) => return false,
    }
    if DirBuilder::new().mode(0o700).create(dir).is_err() && !dir.is_dir() {
        return false;
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    matches!(verify_private_dir_strict(dir), Ok(true))
}

fn resolve_stop_baseline_path(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    session_id: &str,
    create_dirs: bool,
) -> Option<(PathBuf, String)> {
    let sid = session_id.trim();
    if sid.is_empty()
        || sid.len() > 512
        || sid.chars().any(|c| c.is_control() || matches!(c, '*' | '?' | '/' | '\\'))
    {
        return None;
    }
    let cortex_home =
        resolve_effective_cortex_home_with_override(home_dir_opt, cortex_home_override).ok()?;
    let run_dir = cortex_home.join("run");
    let baselines_dir = run_dir.join("stop-baselines");
    if create_dirs {
        if !ensure_private_dir_0700(&cortex_home)
            || !ensure_private_dir_0700(&run_dir)
            || !ensure_private_dir_0700(&baselines_dir)
        {
            return None;
        }
    } else if !matches!(verify_private_dir_strict(&baselines_dir), Ok(true)) {
        return None;
    }
    let ws_canon = fs::canonicalize(workspace_root)
        .unwrap_or_else(|_| workspace_root.to_path_buf())
        .to_string_lossy()
        .into_owned();
    let mut h = blake3::Hasher::new();
    h.update(ws_canon.as_bytes());
    h.update(b"\0");
    h.update(sid.as_bytes());
    let key = &h.finalize().to_hex()[..32];
    Some((baselines_dir.join(format!("{key}.json")), ws_canon))
}

/// Capture an immutable-once-per-session BLAKE3 baseline of pre-existing `.gitignore`-hidden
/// `.env*` & protected files before the session's first tool call (`M9`).
///
/// Uses atomic `O_CREAT | O_EXCL | O_NOFOLLOW` (`0600`) so subsequent turns in the same session
/// never overwrite the initial baseline — newly created or modified `.env*` files are always caught
/// at `Stop`, while pre-existing unmodified developer `.env.local` files produce `0` false positives.
pub fn record_stop_ignored_baseline_if_absent(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    session_id: Option<&str>,
) {
    record_stop_ignored_baseline_if_absent_inner(workspace_root, home_dir_opt, None, session_id);
}

#[cfg(test)]
pub(crate) fn record_stop_ignored_baseline_if_absent_with_cortex_home(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    session_id: Option<&str>,
) {
    record_stop_ignored_baseline_if_absent_inner(
        workspace_root,
        home_dir_opt,
        cortex_home_override,
        session_id,
    );
}

fn record_stop_ignored_baseline_if_absent_inner(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    session_id: Option<&str>,
) {
    let Some(sid) = session_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    let Some((baseline_path, ws_canon)) =
        resolve_stop_baseline_path(workspace_root, home_dir_opt, cortex_home_override, sid, true)
    else {
        return;
    };
    if fs::symlink_metadata(&baseline_path).is_ok() {
        return;
    }

    let Ok(ignored_out) = Command::new("git")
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
    else {
        return;
    };
    if !ignored_out.status.success() {
        return;
    }

    let mut files = BTreeMap::new();
    for raw in ignored_out.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let Ok(s) = std::str::from_utf8(raw) else {
            continue;
        };
        if s.starts_with('"') || s.ends_with('"') {
            continue;
        }
        let rel = s.trim_end_matches('/');
        if rel.is_empty() || !is_step2_ignored_protected_candidate(rel, workspace_root, home_dir_opt)
        {
            continue;
        }
        if let Some(fp) = fingerprint_regular_file_nofollow(&workspace_root.join(rel)) {
            files.insert(rel.to_string(), fp);
        }
    }

    let baseline = StopIgnoredBaseline {
        workspace_canonical: ws_canon,
        session_id: sid.to_string(),
        files,
    };
    let Ok(payload) = serde_json::to_vec(&baseline) else {
        return;
    };
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&baseline_path)
    {
        let _ = f.write_all(&payload);
    }
}

fn load_verified_stop_ignored_baseline(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    session_id: Option<&str>,
) -> Option<StopIgnoredBaseline> {
    let sid = session_id.map(str::trim).filter(|s| !s.is_empty())?;
    let (baseline_path, ws_canon) =
        resolve_stop_baseline_path(workspace_root, home_dir_opt, cortex_home_override, sid, false)?;
    let meta = fs::symlink_metadata(&baseline_path).ok()?;
    let euid = current_euid();
    if meta.file_type().is_symlink()
        || !meta.file_type().is_file()
        || meta.uid() != euid
        || (meta.mode() & 0o077) != 0
        || meta.len() > MAX_STOP_BASELINE_JSON_BYTES
    {
        return None;
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&baseline_path)
        .ok()?;
    let mut bytes = Vec::new();
    Read::take(f, MAX_STOP_BASELINE_JSON_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if (bytes.len() as u64) > MAX_STOP_BASELINE_JSON_BYTES {
        return None;
    }
    let parsed: StopIgnoredBaseline = serde_json::from_slice(&bytes).ok()?;
    if parsed.workspace_canonical != ws_canon || parsed.session_id != sid {
        return None;
    }
    Some(parsed)
}

fn is_unchanged_from_stop_baseline(
    baseline: Option<&StopIgnoredBaseline>,
    workspace_root: &Path,
    rel: &str,
) -> bool {
    let Some(base) = baseline else {
        return false;
    };
    let Some(expected) = base.files.get(rel) else {
        return false;
    };
    let Some(current) = fingerprint_regular_file_nofollow(&workspace_root.join(rel)) else {
        return false;
    };
    current == *expected
}

// ============================================================================
// Unborn `HEAD` / Corrupt-Repo Detection (`M9`)
// ============================================================================

enum RepoHeadState {
    Commit(String),
    Unborn,
    NonGitClean,
    FailClosed(String),
}

fn workspace_has_governance_markers(workspace_root: &Path) -> bool {
    GOVERNED_WORKSPACE_MARKERS
        .iter()
        .any(|marker| fs::symlink_metadata(workspace_root.join(marker)).is_ok())
}

fn detect_repo_head_state(workspace_root: &Path) -> RepoHeadState {
    if let Some(head_oid) = resolve_git_head_oid(workspace_root) {
        return RepoHeadState::Commit(head_oid);
    }

    let inside_worktree = Command::new("git")
        .current_dir(workspace_root)
        .args(["rev-parse", "--is-inside-work-tree"])
        .output()
        .ok()
        .is_some_and(|o| {
            o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true"
        });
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
/// `FsWrite` grant or `HEAD`-bound MAC'd write/once receipt (`ADR-0002`, `TM-25`).
/// Unconditionally returns `false` for Tier-1, Tier-0, symlinks, subagents, or tampered/absent stores.
fn is_tier2_stop_exempt(
    workspace_root: &Path,
    rel: &str,
    head_oid: &str,
    session_id: Option<&str>,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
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
    let Ok(cortex_home) =
        resolve_effective_cortex_home_with_override(home_dir_opt, cortex_home_override)
    else {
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
/// resolved `HEAD` OID (or empty-tree OID on unborn `HEAD`), immutable per-session gitignored
/// baseline (`M9`), and verified top-level `session_id` for Phase 1C grant/receipt checks.
pub fn snapshot_working_tree_tier1_violation_details_with_session(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    session_id: Option<&str>,
) -> (usize, Vec<String>) {
    snapshot_working_tree_tier1_violation_details_inner(workspace_root, home_dir_opt, None, session_id)
}

#[cfg(test)]
pub(crate) fn snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    session_id: Option<&str>,
) -> (usize, Vec<String>) {
    snapshot_working_tree_tier1_violation_details_inner(
        workspace_root,
        home_dir_opt,
        cortex_home_override,
        session_id,
    )
}

fn snapshot_working_tree_tier1_violation_details_inner(
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
    session_id: Option<&str>,
) -> (usize, Vec<String>) {
    let (has_committed_head, base_tree_ref, head_oid) = match detect_repo_head_state(workspace_root)
    {
        RepoHeadState::Commit(oid) => (true, "HEAD", oid),
        RepoHeadState::Unborn => (false, GIT_EMPTY_TREE_OID, GIT_EMPTY_TREE_OID.to_string()),
        RepoHeadState::NonGitClean => return (0, Vec::new()),
        RepoHeadState::FailClosed(msg) => return (1, vec![msg]),
    };

    let Ok(tmp_dir) = create_private_stop_index_dir() else {
        return (
            1,
            vec!["[SNAPSHOT_ERROR] failed creating private 0700 temporary index dir".to_string()],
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

    let out = (|| -> (usize, Vec<String>) {
        if has_committed_head {
            let _ = Command::new("git")
                .current_dir(workspace_root)
                .env("GIT_INDEX_FILE", &tmp_index)
                .args(["read-tree", "HEAD"])
                .output();
        }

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

        // 1. Modified/added tracked + untracked paths in `<snap_tree>` vs `HEAD` (or empty tree).
        match Command::new("git")
            .current_dir(workspace_root)
            .args([
                "-c",
                "core.quotePath=false",
                "diff",
                "-z",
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
                            if is_quoted
                                || (is_protected_governance_path(rel, workspace_root, home_dir_opt)
                                    && !is_tier2_stop_exempt(
                                        workspace_root,
                                        rel,
                                        &head_oid,
                                        session_id,
                                        home_dir_opt,
                                        cortex_home_override,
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

        // 2. `.gitignore`-hidden `.env*` & protected governance files (respecting immutable baseline).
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
                    if is_step2_ignored_protected_candidate(rel, workspace_root, home_dir_opt)
                        && !is_unchanged_from_stop_baseline(
                            ignored_baseline.as_ref(),
                            workspace_root,
                            rel,
                        )
                        && !is_tier2_stop_exempt(
                            workspace_root,
                            rel,
                            &head_oid,
                            session_id,
                            home_dir_opt,
                            cortex_home_override,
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
                        count += 1;
                        push_detail(format!("[POLICY_TAMPER_DETECTED] {rest}"));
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
                        count += 1;
                        push_detail(
                            "[TIER1_FANOUT_LIMIT] route-guard AST diff exceeded max_fanout_files limit"
                                .to_string(),
                        );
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
        }

        (count, details)
    })();

    drop(tmp_dir_guard);
    out
}
