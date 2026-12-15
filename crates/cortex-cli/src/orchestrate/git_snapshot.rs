//! Dirty + Untracked Working Tree Snapshotting (`GIT_INDEX_FILE` without mutating `.git/index`)
//! and Pre-Run `.gitignore`-Ignored Protected File Baseline Verification (`QA-Gate` `#L107`).

#![forbid(unsafe_code)]

use crate::ci_check::{GitBatchBlobReader, GitTreeBlobOutcome};
use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED,
};
use crate::ipc::{constant_time_eq, current_euid};
use crate::toolchain::sha256_file;
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::{
    MAX_POLICY_LOCK_BYTES, POLICY_LOCK_FILENAME, RepoPathPolicy,
    is_orchestrate_protected_path_with_policy, resolve_policy_lock_union_egress_strictly_local,
    verify_policy_lock_nofollow, verify_policy_lock_str_canonical,
};
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static ORCH_IDX_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempIndexFile {
    dir: PathBuf,
    path: PathBuf,
}

fn create_private_orch_index_dir() -> Result<PathBuf, (u8, String)> {
    let base = std::env::temp_dir();
    let euid = current_euid();
    for _ in 0..8 {
        let nonce = generate_csprng_nonce_128().map_err(|e| {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed generating CSPRNG nonce for temporary GIT_INDEX_FILE dir: {e}"),
            )
        })?;
        let seq = ORCH_IDX_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("cx-orch-idx-{}-{nonce}-{seq}", std::process::id()));
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&dir).map_err(|e| {
                    let _ = fs::remove_dir_all(&dir);
                    (
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        format!("failed inspecting temporary GIT_INDEX_FILE dir: {e}"),
                    )
                })?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != euid
                {
                    let _ = fs::remove_dir_all(&dir);
                    return Err((
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        "temporary GIT_INDEX_FILE directory failed ownership/type check"
                            .to_string(),
                    ));
                }
                if let Err(e) = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)) {
                    let _ = fs::remove_dir_all(&dir);
                    return Err((
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        format!("failed setting 0700 on temporary GIT_INDEX_FILE dir: {e}"),
                    ));
                }
                let verified = fs::symlink_metadata(&dir).map_err(|e| {
                    let _ = fs::remove_dir_all(&dir);
                    (
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        format!("failed verifying temporary GIT_INDEX_FILE dir: {e}"),
                    )
                })?;
                if verified.file_type().is_symlink()
                    || !verified.file_type().is_dir()
                    || verified.uid() != euid
                    || (verified.mode() & 0o077) != 0
                {
                    let _ = fs::remove_dir_all(&dir);
                    return Err((
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        "temporary GIT_INDEX_FILE directory failed strict 0700 verification"
                            .to_string(),
                    ));
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err((
                    CORTEX_ERR_SANDBOX_UNAVAILABLE,
                    format!("failed creating private 0700 GIT_INDEX_FILE dir: {e}"),
                ));
            }
        }
    }
    Err((
        CORTEX_ERR_SANDBOX_UNAVAILABLE,
        "failed allocating unique private 0700 GIT_INDEX_FILE directory".to_string(),
    ))
}

impl ScopedTempIndexFile {
    fn prepare_from_workspace(workspace: &Path) -> Result<Self, (u8, String)> {
        let dir = create_private_orch_index_dir()?;
        let idx_path = dir.join("index");

        if let Some(git_index) = resolve_git_index_file(workspace)
            && let Ok(meta) = fs::symlink_metadata(&git_index)
            && meta.file_type().is_file()
        {
            let bytes = fs::read(&git_index).map_err(|e| {
                let _ = fs::remove_dir_all(&dir);
                (
                    CORTEX_ERR_SHALLOW_REPO,
                    format!("failed reading git index `{}`: {e}", git_index.display()),
                )
            })?;
            let mut opts = OpenOptions::new();
            opts.write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW);
            let mut f = opts.open(&idx_path).map_err(|e| {
                let _ = fs::remove_dir_all(&dir);
                (
                    CORTEX_ERR_SANDBOX_UNAVAILABLE,
                    format!("failed creating temporary GIT_INDEX_FILE: {e}"),
                )
            })?;
            f.write_all(&bytes).map_err(|e| {
                let _ = fs::remove_dir_all(&dir);
                (
                    CORTEX_ERR_SANDBOX_UNAVAILABLE,
                    format!("failed seeding temporary GIT_INDEX_FILE: {e}"),
                )
            })?;
        }

        Ok(Self { dir, path: idx_path })
    }
}

impl Drop for ScopedTempIndexFile {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn resolve_git_index_file(workspace: &Path) -> Option<PathBuf> {
    let dot_git = workspace.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git.join("index"));
    }
    if dot_git.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let rest = raw.trim().strip_prefix("gitdir:")?.trim();
        let gpath = Path::new(rest);
        let resolved = if gpath.is_absolute() {
            gpath.to_path_buf()
        } else {
            workspace.join(gpath)
        };
        return Some(resolved.join("index"));
    }
    None
}

pub(crate) fn resolve_git_meta_dir_nofollow(
    workspace: &Path,
    flag: &str,
) -> Result<PathBuf, (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["rev-parse", flag])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git rev-parse {flag} failed in `{}`: {e}", workspace.display()),
            )
        })?;
    if !out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "git rev-parse {flag} failed in `{}`: {}",
                workspace.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if raw.is_empty() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("git rev-parse {flag} returned empty path"),
        ));
    }
    let candidate = if Path::new(&raw).is_absolute() {
        PathBuf::from(&raw)
    } else {
        workspace.join(&raw)
    };
    let meta = fs::symlink_metadata(&candidate).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: failed inspecting git metadata directory `{}`: {e}",
                candidate.display()
            ),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: git metadata path `{}` must be a real non-symlink directory",
                candidate.display()
            ),
        ));
    }
    fs::canonicalize(&candidate).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: failed canonicalizing git metadata path `{}`: {e}",
                candidate.display()
            ),
        )
    })
}

pub(crate) fn check_not_shallow_workspace(workspace: &Path) -> Result<(), (u8, String)> {
    let dot_git = workspace.join(".git");
    if dot_git.join("shallow").exists() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            "CORTEX_ERR_SHALLOW_REPO: shallow repository (.git/shallow) rejected in cortex orchestrate; run `git fetch --unshallow`".to_string(),
        ));
    }
    if let Ok(git_dir) = resolve_git_meta_dir_nofollow(workspace, "--git-dir")
        && git_dir.join("shallow").exists()
    {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            "CORTEX_ERR_SHALLOW_REPO: shallow linked worktree rejected".to_string(),
        ));
    }
    if let Ok(common_dir) = resolve_git_meta_dir_nofollow(workspace, "--git-common-dir")
        && common_dir.join("shallow").exists()
    {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            "CORTEX_ERR_SHALLOW_REPO: shallow common git directory rejected".to_string(),
        ));
    }
    Ok(())
}

pub(crate) fn resolve_task_base_oid(
    workspace: &Path,
    base_opt: Option<&str>,
) -> Result<String, (u8, String)> {
    let spec = base_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("HEAD");
    if spec.starts_with('-') || spec.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("invalid `--base` revision `{spec}`"),
        ));
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["rev-parse", "--verify", "--quiet", &format!("{spec}^{{commit}}")])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git rev-parse failed in `{}`: {e}", workspace.display()),
            )
        })?;
    if !out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "CORTEX_ERR_SHALLOW_REPO: unable to resolve `--base` commit `{spec}` in `{}`",
                workspace.display()
            ),
        ));
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if oid.is_empty() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("empty commit OID for `{spec}`"),
        ));
    }
    Ok(oid)
}

fn split_nul_paths(stdout: &[u8]) -> Result<Vec<String>, (u8, String)> {
    let mut out = Vec::new();
    for part in stdout.split(|&b| b == 0) {
        if part.is_empty() {
            continue;
        }
        let s = std::str::from_utf8(part).map_err(|_| {
            (
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: non-UTF-8 path encountered in workspace scan".to_string(),
            )
        })?;
        if s.starts_with('"') || s.bytes().any(|b| b == b'\n' || b == b'\r') {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: malformed path `{s}` in workspace scan"),
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

/// Verified `task_base_oid ∪ workspace` policy union (`ADR-0011` §3, `ADR-0026` §3).
pub(crate) struct OrchestratePolicyUnion {
    pub(crate) repo_path_policy: RepoPathPolicy,
    pub(crate) strictly_local: bool,
}

/// Load and verify BOTH `task_base_oid:policy.lock.json` and `<workspace>/policy.lock.json`
/// (`verify_policy_lock_nofollow`, never discarding `parent_controls_floor`), computing both
/// the strictest custom path-policy union (`ADR-0011`) and the fail-closed `strictly_local`
/// egress union (`ADR-0026` §3). Fails closed (`EXIT 78`) on any symlink, tamper, invalid glob,
/// or non-canonical/untrimmed `egress_mode`.
pub(crate) fn load_orchestrate_policy_union(
    workspace: &Path,
    task_base_oid: &str,
) -> Result<OrchestratePolicyUnion, (u8, String)> {
    let mut batch = GitBatchBlobReader::new(workspace);
    let base_lock =
        match batch.inspect_blob(task_base_oid, POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
            GitTreeBlobOutcome::RegularUtf8(raw) => Some(
                verify_policy_lock_str_canonical(&raw).map_err(|m| (POLICY_TAMPER_DETECTED, m))?,
            ),
            GitTreeBlobOutcome::Missing => None,
            other => {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: `{task_base_oid}:{POLICY_LOCK_FILENAME}` invalid ({other:?})"
                    ),
                ));
            }
        };
    let caller_lock =
        verify_policy_lock_nofollow(workspace).map_err(|m| (POLICY_TAMPER_DETECTED, m))?;
    let strictly_local =
        resolve_policy_lock_union_egress_strictly_local(base_lock.as_ref(), caller_lock.as_ref())
            .map_err(|m| (POLICY_TAMPER_DETECTED, m))?;
    let base_pol = match base_lock.as_ref() {
        Some(lock) => RepoPathPolicy::from_controls(&lock.effective_controls)
            .map_err(|m| (POLICY_TAMPER_DETECTED, m))?,
        None => RepoPathPolicy::empty(),
    };
    let caller_pol = match caller_lock.as_ref() {
        Some(lock) => RepoPathPolicy::from_controls(&lock.effective_controls)
            .map_err(|m| (POLICY_TAMPER_DETECTED, m))?,
        None => RepoPathPolicy::empty(),
    };
    Ok(OrchestratePolicyUnion {
        repo_path_policy: base_pol.strictest_union(&caller_pol),
        strictly_local,
    })
}

/// Load verified `task_base_oid:policy.lock.json ∪ worktree` [`RepoPathPolicy`] (`ADR-0011` §3).
pub(crate) fn load_orchestrate_repo_path_policy(
    workspace: &Path,
    task_base_oid: &str,
) -> Result<RepoPathPolicy, (u8, String)> {
    load_orchestrate_policy_union(workspace, task_base_oid).map(|union| union.repo_path_policy)
}

/// Inspect all paths touched between `task_base_oid` and `snap_tree_oid` (`--no-renames` so both
/// old and new rename endpoints appear) and return any path protected for subagents under `policy`
/// (always blocking `.github/**`, built-in Tier-1/2B, and custom Tier-1/Tier-2A).
pub(crate) fn collect_diff_orchestrate_protected_paths(
    workspace: &Path,
    task_base_oid: &str,
    snap_tree_oid: &str,
    policy: &RepoPathPolicy,
) -> Result<Vec<String>, (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-only",
            "--no-renames",
            "-z",
            task_base_oid,
            snap_tree_oid,
        ])
        .output()
        .map_err(|e| (CORTEX_ERR_SHALLOW_REPO, format!("git diff --name-only failed: {e}")))?;
    if !out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "git diff --name-only failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    let mut hits: Vec<String> = split_nul_paths(&out.stdout)?
        .into_iter()
        .filter(|rel| is_orchestrate_protected_path_with_policy(rel, policy))
        .collect();
    hits.sort();
    hits.dedup();
    Ok(hits)
}

pub(crate) fn collect_ignored_protected_digests_with_policy(
    workspace: &Path,
    policy: &RepoPathPolicy,
) -> Result<BTreeMap<String, String>, (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "ls-files",
            "-z",
            "--others",
            "-i",
            "--exclude-standard",
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git ls-files --ignored failed: {e}"),
            )
        })?;
    if !out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "git ls-files --ignored failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }

    let mut digests = BTreeMap::new();
    for rel in split_nul_paths(&out.stdout)? {
        let clean = rel.trim_end_matches('/').to_string();
        if !is_orchestrate_protected_path_with_policy(&clean, policy) {
            continue;
        }
        let full = workspace.join(&clean);
        record_protected_entry_digests_with_prefix(workspace, "", &full, &mut digests)?;
    }

    let dot_git = workspace.join(".git");
    if let Ok(dot_meta) = fs::symlink_metadata(&dot_git) {
        if dot_meta.file_type().is_symlink() {
            return Err((
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: symlink detected at `.git`".to_string(),
            ));
        }
        if dot_meta.file_type().is_file() {
            let sha = sha256_file(&dot_git).map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed hashing `.git` file: {e}"),
                )
            })?;
            digests.insert(".git".to_string(), sha);
        }
    }

    const GIT_PROTECTED_ENTRIES: &[&str] = &[
        "config",
        "config.worktree",
        "HEAD",
        "commondir",
        "gitdir",
        "packed-refs",
        "info/exclude",
        "info/attributes",
        "info/grafts",
        "hooks",
    ];

    let canon_git_dir = resolve_git_meta_dir_nofollow(workspace, "--git-dir")?;
    for meta_rel in GIT_PROTECTED_ENTRIES {
        let target = canon_git_dir.join(meta_rel);
        if fs::symlink_metadata(&target).is_ok() {
            record_protected_entry_digests_with_prefix(
                &canon_git_dir,
                ".git-dir",
                &target,
                &mut digests,
            )?;
        }
    }

    let canon_common_dir = resolve_git_meta_dir_nofollow(workspace, "--git-common-dir")?;
    if canon_common_dir != canon_git_dir {
        for meta_rel in GIT_PROTECTED_ENTRIES {
            let target = canon_common_dir.join(meta_rel);
            if fs::symlink_metadata(&target).is_ok() {
                record_protected_entry_digests_with_prefix(
                    &canon_common_dir,
                    ".git-common-dir",
                    &target,
                    &mut digests,
                )?;
            }
        }
    }

    super::srt_tmpdir::collect_ephemeral_scratch_digests_into(workspace, &mut digests)?;
    Ok(digests)
}

#[allow(dead_code)]
pub(crate) fn collect_ignored_protected_digests(
    workspace: &Path,
) -> Result<BTreeMap<String, String>, (u8, String)> {
    collect_ignored_protected_digests_with_policy(workspace, &RepoPathPolicy::empty())
}

fn record_protected_entry_digests_with_prefix(
    base_dir: &Path,
    logical_prefix: &str,
    target: &Path,
    digests: &mut BTreeMap<String, String>,
) -> Result<(), (u8, String)> {
    let meta = match fs::symlink_metadata(target) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: failed inspecting `{}`: {e}",
                    target.display()
                ),
            ))
        }
        Ok(m) => m,
    };
    let sub_rel = target
        .strip_prefix(base_dir)
        .unwrap_or(target)
        .to_string_lossy()
        .replace('\\', "/");
    let rel = if logical_prefix.is_empty() {
        sub_rel
    } else {
        format!("{logical_prefix}/{sub_rel}")
    };

    if meta.file_type().is_symlink() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: symlink detected at protected path `{rel}`"),
        ));
    }
    if meta.file_type().is_file() {
        let sha = sha256_file(target).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: failed hashing `{rel}`: {e}"),
            )
        })?;
        digests.insert(rel, sha);
    } else if meta.file_type().is_dir() {
        let entries = fs::read_dir(target).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: failed reading `{rel}`: {e}"),
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: directory entry error in `{rel}`: {e}"),
                )
            })?;
            record_protected_entry_digests_with_prefix(
                base_dir,
                logical_prefix,
                &entry.path(),
                digests,
            )?;
        }
    } else {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: non-regular protected entry `{rel}`"),
        ));
    }
    Ok(())
}

pub(crate) fn diff_ignored_baseline(
    baseline: &BTreeMap<String, String>,
    current: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut tampered = Vec::new();
    for (path, base_sha) in baseline {
        match current.get(path) {
            None => tampered.push(format!("{path} (deleted)")),
            Some(cur_sha) if !constant_time_eq(base_sha.as_bytes(), cur_sha.as_bytes()) => {
                tampered.push(format!("{path} (modified)"));
            }
            Some(_) => {}
        }
    }
    for path in current.keys() {
        if !baseline.contains_key(path) {
            tampered.push(format!("{path} (created)"));
        }
    }
    tampered
}

pub(crate) fn verify_no_symlinks_on_untracked_or_modified_protected_paths_with_policy(
    workspace: &Path,
    policy: &RepoPathPolicy,
) -> Result<(), (u8, String)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "-c",
            "core.quotePath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "-uall",
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("git status -z failed: {e}"),
            )
        })?;
    if !out.status.success() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: git status -z exited non-zero ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    for token in out.stdout.split(|&b| b == 0) {
        if token.len() < 4 {
            continue;
        }
        if let Ok(s) = std::str::from_utf8(token) {
            let candidate = if s.len() > 3 && s.as_bytes().get(2) == Some(&b' ') {
                &s[3..]
            } else {
                s
            };
            if is_orchestrate_protected_path_with_policy(candidate, policy) {
                let full = workspace.join(candidate);
                if let Ok(meta) = fs::symlink_metadata(&full)
                    && meta.file_type().is_symlink()
                {
                    return Err((
                        POLICY_TAMPER_DETECTED,
                        format!(
                            "POLICY_TAMPER_DETECTED: symlink created at protected path `{candidate}`"
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

#[allow(dead_code)]
pub(crate) fn verify_no_symlinks_on_untracked_or_modified_protected_paths(
    workspace: &Path,
) -> Result<(), (u8, String)> {
    verify_no_symlinks_on_untracked_or_modified_protected_paths_with_policy(
        workspace,
        &RepoPathPolicy::empty(),
    )
}

/// Snapshot tracked modifications + untracked files into a Git tree OID without touching `.git/index`.
pub fn snapshot_working_tree_to_oid(workspace: &Path) -> Result<String, (u8, String)> {
    let temp_idx = ScopedTempIndexFile::prepare_from_workspace(workspace)?;

    let add_out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .env("GIT_INDEX_FILE", &temp_idx.path)
        .args([
            "add",
            "-A",
            "--",
            ".",
            ":!.cortex-ci-tmp/**",
            ":!.cortex-ci-out/**",
            ":!.cortex-tier2-out/**",
        ])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("GIT_INDEX_FILE git add -A failed: {e}"),
            )
        })?;
    if !add_out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "GIT_INDEX_FILE git add -A failed: {}",
                String::from_utf8_lossy(&add_out.stderr).trim()
            ),
        ));
    }

    let tree_out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .env("GIT_INDEX_FILE", &temp_idx.path)
        .arg("write-tree")
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("GIT_INDEX_FILE git write-tree failed: {e}"),
            )
        })?;
    if !tree_out.status.success() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "GIT_INDEX_FILE git write-tree failed: {}",
                String::from_utf8_lossy(&tree_out.stderr).trim()
            ),
        ));
    }

    let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();
    if tree_oid.is_empty() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            "git write-tree returned empty OID".to_string(),
        ));
    }
    Ok(tree_oid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m9_scoped_temp_index_uses_private_0700_dir_and_cleans_up_on_drop() {
        let ws = std::env::temp_dir().join(format!("cx-orch-snap-ws-{}", std::process::id()));
        let _ = fs::remove_dir_all(&ws);
        fs::create_dir_all(ws.join(".git")).expect("mkdir .git");
        fs::write(ws.join(".git/index"), b"fake-idx").expect("write fake index");

        let dir_path;
        {
            let scoped =
                ScopedTempIndexFile::prepare_from_workspace(&ws).expect("prepare scoped index");
            dir_path = scoped.dir.clone();
            assert_ne!(
                scoped.path.parent(),
                Some(std::env::temp_dir().as_path()),
                "temp GIT_INDEX_FILE must live inside a private subdir, not flat /tmp"
            );
            assert_eq!(scoped.path.parent(), Some(dir_path.as_path()));
            let dmeta = fs::symlink_metadata(&dir_path).expect("dir meta");
            assert!(dmeta.file_type().is_dir() && !dmeta.file_type().is_symlink());
            assert_eq!(dmeta.uid(), current_euid());
            assert_eq!(dmeta.mode() & 0o777, 0o700);
            let fmeta = fs::symlink_metadata(&scoped.path).expect("index meta");
            assert!(fmeta.file_type().is_file() && !fmeta.file_type().is_symlink());
            assert_eq!(fmeta.mode() & 0o777, 0o600);
        }
        assert!(
            fs::symlink_metadata(&dir_path).is_err(),
            "private 0700 index directory must be removed on Drop"
        );
        let _ = fs::remove_dir_all(&ws);
    }
}
