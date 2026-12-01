//! `Stop` / `AfterAgent` diagnostic formatting and immutable per-session gitignored baseline (`M9`).

#![forbid(unsafe_code)]

use crate::grants::verify_private_dir_strict;
use crate::harnesses::guard_core::{
    is_protected_governance_path, resolve_effective_cortex_home_with_override,
};
use crate::ipc::current_euid;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Maximum concise diagnostic items appended to a `Stop` / `AfterAgent` continuation reason.
pub const MAX_STOP_DIAGNOSTIC_ITEMS: usize = 5;

/// Sidecar suffix written by `cortex upgrade` on 3-way merge conflicts (`ADR-0001`, `ADR-0010`).
pub const CORTEX_MERGE_SIDECAR_SUFFIX: &str = ".cortex-merge";

/// Structured breakdown of a working-tree Tier-1 `Stop` scan separating `[POLICY_TAMPER_DETECTED]`
/// hits from agent-remediable AST/suppression/snapshot issues (`ADR-0010`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tier1StopScanResult {
    pub total_violations: usize,
    pub tamper_violations: usize,
    pub non_tamper_violations: usize,
    pub details: Vec<String>,
}

/// Strip an ASCII case-insensitive `.cortex-merge` sidecar suffix from `rel`, returning the
/// underlying target path when non-empty and not ending in a directory separator (`ADR-0010`).
pub fn strip_cortex_merge_sidecar_suffix(rel: &str) -> Option<&str> {
    let suffix_len = CORTEX_MERGE_SIDECAR_SUFFIX.len();
    if rel.len() <= suffix_len {
        return None;
    }
    let split_at = rel.len() - suffix_len;
    if !rel.is_char_boundary(split_at) {
        return None;
    }
    let (base, tail) = rel.split_at(split_at);
    if tail.eq_ignore_ascii_case(CORTEX_MERGE_SIDECAR_SUFFIX)
        && !base.is_empty()
        && !base.ends_with('/')
        && !base.ends_with('\\')
    {
        Some(base)
    } else {
        None
    }
}

fn is_protected_governance_rel_path(rel: &str) -> bool {
    let norm = rel.replace('\\', "/");
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() {
        return false;
    }
    cortex_core::governance_paths::is_protected_rel_segments(&segs)
}

/// Return `true` iff `rel` is a protected governance path OR an ASCII case-insensitive
/// `*.cortex-merge` sidecar whose stripped base path is protected (`ADR-0010`).
pub fn is_stop_protected_or_merge_sidecar(rel: &str) -> bool {
    if is_protected_governance_rel_path(rel) {
        return true;
    }
    let mut cur = rel;
    while let Some(stripped) = strip_cortex_merge_sidecar_suffix(cur) {
        if is_protected_governance_rel_path(stripped) {
            return true;
        }
        cur = stripped;
    }
    false
}

/// Workspace-aware counterpart of [`is_stop_protected_or_merge_sidecar`] preserving symlink and
/// canonical-path inspection via [`is_protected_governance_path`].
pub(crate) fn is_stop_protected_or_merge_sidecar_in_ws(
    rel: &str,
    workspace_root: &Path,
    home_dir_opt: Option<&Path>,
) -> bool {
    if is_protected_governance_path(rel, workspace_root, home_dir_opt)
        || is_stop_protected_or_merge_sidecar(rel)
    {
        return true;
    }
    let mut cur = rel;
    while let Some(stripped) = strip_cortex_merge_sidecar_suffix(cur) {
        if is_protected_governance_path(stripped, workspace_root, home_dir_opt) {
            return true;
        }
        cur = stripped;
    }
    false
}

/// Return `true` iff a Stop-gate diagnostic entry represents a `[POLICY_TAMPER_DETECTED]` hit.
pub fn is_tamper_diagnostic_item(detail: &str) -> bool {
    detail.trim_start().starts_with("[POLICY_TAMPER_DETECTED]")
}

/// Partition `(total_violations, details)` into `(tamper_violations, non_tamper_violations)`.
///
/// Because [`crate::harnesses::stop_gate::snapshot_working_tree_tier1_scan`] guarantees that
/// non-tamper hits are never crowded out of `details` by `MAX_STOP_DIAGNOSTIC_ITEMS` tamper hits,
/// this cleanly distinguishes pure-tamper, mixed, and pure-non-tamper diffs across all 6 harnesses.
pub fn split_stop_violation_counts(total_violations: usize, details: &[String]) -> (usize, usize) {
    if total_violations == 0 {
        return (0, 0);
    }
    let non_empty: Vec<&str> = details
        .iter()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .collect();
    if non_empty.is_empty() {
        return (0, total_violations);
    }
    let tamper_in_details = non_empty.iter().filter(|d| is_tamper_diagnostic_item(d)).count();
    let non_tamper_in_details = non_empty.len() - tamper_in_details;
    if tamper_in_details > 0 && non_tamper_in_details == 0 {
        (total_violations, 0)
    } else if tamper_in_details == 0 {
        (0, total_violations)
    } else {
        let non_tamper = non_tamper_in_details.max(1);
        let tamper = total_violations
            .saturating_sub(non_tamper)
            .max(tamper_in_details);
        let adjusted_non_tamper = total_violations.saturating_sub(tamper).max(non_tamper);
        (tamper, adjusted_non_tamper)
    }
}

/// Unified 6-harness `Stop` / `AfterAgent` continuation reason formatter (`ADR-0010`).
///
/// - Pure `[POLICY_TAMPER_DETECTED]` diffs (`tamper_violations > 0 && non_tamper_violations == 0`):
///   instructs the agent **NOT** to edit protected files and to ask the human operator to commit
///   `/dev/tty` patches or `cortex upgrade` outputs (and remove any `*.cortex-merge` sidecars).
/// - Mixed diffs (`tamper_violations > 0 && non_tamper_violations > 0`): directs the agent to fix
///   only non-tamper code/suppression issues while explicitly warning NOT to edit tamper paths.
/// - Pure non-tamper diffs (`tamper_violations == 0 && non_tamper_violations > 0`): directs the
///   agent to remediate all code/suppression issues without inline suppressions.
pub fn format_tier1_stop_reason(
    tamper_violations: usize,
    non_tamper_violations: usize,
    details: &[String],
) -> String {
    let total_violations = tamper_violations.saturating_add(non_tamper_violations);
    let suffix = format_tier1_diagnostic_suffix(total_violations, details);
    if tamper_violations > 0 && non_tamper_violations == 0 {
        format!(
            "CORTEX-OS Tier 1 Governance Gate detected {tamper_violations} uncommitted protected governance/upgrade path(s); do NOT edit these files — ask the human operator to commit their `/dev/tty` patch or `cortex upgrade` changes (and remove any `*.cortex-merge` sidecars){suffix}"
        )
    } else if tamper_violations > 0 && non_tamper_violations > 0 {
        format!(
            "CORTEX-OS Tier 1 cortex ci-check gate detected {total_violations} working-tree violation(s) (including both code/suppression and protected-path tamper items); remediate the non-tamper code/suppression issues without inline suppressions, and do NOT edit any `[POLICY_TAMPER_DETECTED]` files — ask the human operator to commit `/dev/tty` patches or remove `*.cortex-merge` sidecars{suffix}"
        )
    } else {
        format!(
            "CORTEX-OS Tier 1 cortex ci-check gate detected {total_violations} working-tree violation(s); remediate all code/suppression issues without inline suppressions before stopping{suffix}"
        )
    }
}

/// Convenience wrapper deriving `(tamper_violations, non_tamper_violations)` from
/// `(total_violations, details)` for all 6 harness `Stop` / `AfterAgent` formatters.
pub fn format_tier1_stop_reason_from_details(total_violations: usize, details: &[String]) -> String {
    let (tamper, non_tamper) = split_stop_violation_counts(total_violations, details);
    format_tier1_stop_reason(tamper, non_tamper, details)
}

/// Maximum file size fingerprinted in an immutable per-session ignored-file baseline (4 MiB).
const MAX_STOP_BASELINE_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum serialized baseline JSON size loaded on `Stop` (512 KiB).
const MAX_STOP_BASELINE_JSON_BYTES: u64 = 512 * 1024;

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
        StopHookDecision::Continue {
            reason: format_tier1_stop_reason_from_details(tier1_violations, details),
        }
    }
}

/// Loop-free `Stop` gate accepting an explicit [`Tier1StopScanResult`].
pub fn decide_stop_action_for_scan(
    termination_reason: &str,
    continuation_active: bool,
    scan: &Tier1StopScanResult,
) -> StopHookDecision {
    if continuation_active || termination_reason != "NO_TOOL_CALL" || scan.total_violations == 0 {
        StopHookDecision::Stop
    } else {
        StopHookDecision::Continue {
            reason: format_tier1_stop_reason(
                scan.tamper_violations,
                scan.non_tamper_violations,
                &scan.details,
            ),
        }
    }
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
pub(crate) struct StopIgnoredBaseline {
    workspace_canonical: String,
    session_id: String,
    files: BTreeMap<String, StopIgnoredFileEntry>,
}

pub(crate) fn is_step2_ignored_protected_candidate(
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
        || is_stop_protected_or_merge_sidecar_in_ws(rel, workspace_root, home_dir_opt)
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

/// Explicit-`cortex_home` variant of [`record_stop_ignored_baseline_if_absent`] for hermetic tests.
pub fn record_stop_ignored_baseline_if_absent_with_cortex_home(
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

pub(crate) fn load_verified_stop_ignored_baseline(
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

pub(crate) fn is_unchanged_from_stop_baseline(
    baseline: Option<&StopIgnoredBaseline>,
    workspace_root: &Path,
    rel: &str,
) -> bool {
    // Unresolved `*.cortex-merge` sidecars of protected files are never silently baselined away.
    if strip_cortex_merge_sidecar_suffix(rel).is_some() {
        return false;
    }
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
