//! `Stop` / `AfterAgent` `HEAD ∪ worktree` [`RepoPathPolicy::strictest_union`] loader and
//! policy-aware protected/merge-sidecar/ignored-baseline predicates (`ADR-0011` §3).

#![forbid(unsafe_code)]

use crate::ci_check::{GitBatchBlobReader, GitTreeBlobOutcome};
use crate::harnesses::guard_core::resolve_git_head_oid;
use crate::harnesses::path_policy::{PathContext, is_protected_governance_path_ctx};
use crate::harnesses::stop_gate_diag::strip_cortex_merge_sidecar_suffix;
use cortex_core::policy_ratchet::{
    MAX_POLICY_LOCK_BYTES, POLICY_LOCK_FILENAME, load_verified_repo_path_policy_fast,
    verify_policy_lock_str_canonical,
};
use cortex_core::RepoPathPolicy;
use std::path::Path;

/// Load `HEAD:policy.lock.json` (via [`GitBatchBlobReader`] when `has_committed_head`) AND
/// working-tree `policy.lock.json` (via [`load_verified_repo_path_policy_fast`]), failing closed
/// on EITHER error (including corrupt/symlinked worktree lockfiles on unborn `HEAD`).
///
/// When `has_committed_head` is `true`, returns `head_pol.strictest_union(&wt_pol)` so an
/// uncommitted worktree relaxation can NEVER weaken `HEAD`'s locks or defaults, while newly added
/// worktree locks still take effect. On unborn `HEAD`, returns the verified worktree policy.
pub fn load_stop_strictest_repo_path_policy(
    workspace_root: &Path,
    has_committed_head: bool,
) -> Result<RepoPathPolicy, String> {
    let wt_pol = load_verified_repo_path_policy_fast(workspace_root)?;
    if !has_committed_head {
        return Ok(wt_pol);
    }
    let mut reader = GitBatchBlobReader::new(workspace_root);
    let head_pol = match reader.inspect_blob("HEAD", POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
        GitTreeBlobOutcome::Missing => RepoPathPolicy::empty(),
        GitTreeBlobOutcome::RegularUtf8(raw) => {
            let lock = verify_policy_lock_str_canonical(&raw)?;
            RepoPathPolicy::from_controls(&lock.effective_controls)?
        }
        GitTreeBlobOutcome::Symlink { target } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: committed HEAD:{POLICY_LOCK_FILENAME} is a symlink (-> {target})"
            ));
        }
        GitTreeBlobOutcome::NonRegularObject { mode, kind } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: committed HEAD:{POLICY_LOCK_FILENAME} is non-regular ({mode} {kind})"
            ));
        }
        GitTreeBlobOutcome::Oversize { size_bytes } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: committed HEAD:{POLICY_LOCK_FILENAME} exceeds size cap ({size_bytes} bytes)"
            ));
        }
        GitTreeBlobOutcome::InvalidUtf8 { size_bytes } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: committed HEAD:{POLICY_LOCK_FILENAME} is not valid UTF-8 ({size_bytes} bytes)"
            ));
        }
        GitTreeBlobOutcome::GitError { reason } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: failed reading HEAD:{POLICY_LOCK_FILENAME}: {reason}"
            ));
        }
    };
    Ok(head_pol.strictest_union(&wt_pol))
}

/// Load the verified `Stop` [`RepoPathPolicy`] when capturing the per-session ignored-file
/// baseline before the first tool call (`hooks.rs` / `hooks_ext.rs`). Returns `None` on tampered
/// lockfiles so a degraded empty baseline is never recorded.
pub(crate) fn load_stop_policy_for_baseline(workspace_root: &Path) -> Option<RepoPathPolicy> {
    let has_committed_head = resolve_git_head_oid(workspace_root).is_some();
    load_stop_strictest_repo_path_policy(workspace_root, has_committed_head).ok()
}

fn is_protected_governance_rel_path_with_policy(rel: &str, policy: &RepoPathPolicy) -> bool {
    let norm = rel.replace('\\', "/");
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() {
        return false;
    }
    cortex_core::governance_paths::is_protected_rel_segments_with_policy(&segs, policy)
}

/// Policy-aware counterpart of [`crate::harnesses::stop_gate_diag::is_stop_protected_or_merge_sidecar`]:
/// returns `true` iff `rel` is protected under `policy` OR is an ASCII case-insensitive
/// `*.cortex-merge` sidecar whose stripped base path is protected under `policy` (`ADR-0010`, `ADR-0011`).
pub fn is_stop_protected_or_merge_sidecar_with_policy(rel: &str, policy: &RepoPathPolicy) -> bool {
    if is_protected_governance_rel_path_with_policy(rel, policy) {
        return true;
    }
    let mut cur = rel;
    while let Some(stripped) = strip_cortex_merge_sidecar_suffix(cur) {
        if is_protected_governance_rel_path_with_policy(stripped, policy) {
            return true;
        }
        cur = stripped;
    }
    false
}

/// Workspace- and policy-aware `Stop` Step 1 protected/merge-sidecar check reusing a single
/// pre-verified [`PathContext`] (preserving symlink/canonical inspection and Tier-0 manifest checks).
pub(crate) fn is_stop_protected_or_merge_sidecar_ctx(rel: &str, ctx: &PathContext<'_>) -> bool {
    if is_protected_governance_path_ctx(rel, ctx)
        || is_stop_protected_or_merge_sidecar_with_policy(rel, &ctx.policy)
    {
        return true;
    }
    let mut cur = rel;
    while let Some(stripped) = strip_cortex_merge_sidecar_suffix(cur) {
        if is_protected_governance_path_ctx(stripped, ctx) {
            return true;
        }
        cur = stripped;
    }
    false
}

/// Workspace- and policy-aware `Stop` Step 2 `.gitignore`-hidden candidate check (also used by
/// `record_stop_ignored_baseline_if_absent_inner` so pre-existing gitignored files under custom
/// protected globs enter the immutable per-session baseline).
pub(crate) fn is_step2_ignored_protected_candidate_ctx(rel: &str, ctx: &PathContext<'_>) -> bool {
    let low = rel.to_ascii_lowercase();
    let first_seg = low.split('/').next().unwrap_or("");
    let fname = low.rsplit('/').next().unwrap_or(&low);
    if first_seg == "target" || fname == ".ds_store" {
        return false;
    }
    fname == ".env"
        || (fname.starts_with(".env.") && !cortex_core::is_env_template_filename(fname))
        || is_stop_protected_or_merge_sidecar_ctx(rel, ctx)
}
