//! RAII Isolated Detached Git Worktree Lifecycle Manager (`P1-DEVFLOW`, `orchestrate --isolate-worktree`).
//!
//! Guarantees:
//! 1. **Zero Worktree Collisions:** Spawns a detached linked worktree under `std::env::temp_dir()`
//!    via `git -C <repo_root> worktree add --detach <temp_dir> <base_ref>`.
//! 2. **Symlink Tamper Guard (`EXIT 78`):** Verifies via `symlink_metadata` (`lstat`) that neither
//!    the repository root, the created worktree directory, nor its `.git` link file is a symlink.
//! 3. **Deterministic RAII Cleanup (`0` Stale Worktrees):** [`IsolatedWorktreeGuard::cleanup`] and
//!    [`Drop`] execute `git -C <main_repo_root> worktree remove --force <worktree_path>` followed by
//!    `git -C <main_repo_root> worktree prune`.

#![forbid(unsafe_code)]

use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED,
};
use crate::xml_envelope::generate_csprng_nonce_128;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static WORKTREE_SEQ: AtomicU64 = AtomicU64::new(1);

/// RAII guard owning a detached linked Git worktree for isolated parallel `cortex orchestrate` runs.
#[derive(Debug)]
pub struct IsolatedWorktreeGuard {
    pub main_repo_root: PathBuf,
    pub worktree_path: PathBuf,
    pub active: bool,
}

fn sanitize_trace_token(trace_id: &str) -> String {
    let filtered: String = trace_id
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if filtered.is_empty() {
        "trace".to_string()
    } else {
        filtered
    }
}

fn force_remove_and_prune(main_repo_root: &Path, worktree_path: &Path) {
    let _ = Command::new("git")
        .arg("-C")
        .arg(main_repo_root)
        .args(["worktree", "remove", "--force"])
        .arg(worktree_path)
        .output();
    if fs::symlink_metadata(worktree_path).is_ok() {
        let _ = fs::remove_dir_all(worktree_path);
        let _ = fs::remove_file(worktree_path);
    }
    let _ = Command::new("git")
        .arg("-C")
        .arg(main_repo_root)
        .args(["worktree", "prune"])
        .output();
}

impl IsolatedWorktreeGuard {
    /// Create a detached linked Git worktree at `<temp_dir>/cortex-wt-<trace_id>-<pid>-<nonce>`
    /// checked out at `base_ref`.
    pub fn create(
        repo_root: &Path,
        base_ref: &str,
        trace_id: &str,
    ) -> Result<Self, (u8, String)> {
        let root_meta = fs::symlink_metadata(repo_root).map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed inspecting repository root `{}`: {e}", repo_root.display()),
            )
        })?;
        if root_meta.file_type().is_symlink() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: repository root `{}` must not be a symlink",
                    repo_root.display()
                ),
            ));
        }
        if !root_meta.file_type().is_dir() {
            return Err((
                CORTEX_ERR_SHALLOW_REPO,
                format!("repository root `{}` is not a directory", repo_root.display()),
            ));
        }

        let main_repo_root = fs::canonicalize(repo_root).map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!(
                    "failed canonicalizing repository root `{}`: {e}",
                    repo_root.display()
                ),
            )
        })?;

        let clean_base = {
            let trimmed = base_ref.trim();
            if trimmed.is_empty() {
                "HEAD"
            } else {
                trimmed
            }
        };
        if clean_base.starts_with('-')
            || clean_base
                .bytes()
                .any(|b| b == 0 || b == b'\n' || b == b'\r')
        {
            return Err((
                CORTEX_ERR_SHALLOW_REPO,
                format!("invalid `--base` reference `{clean_base}` for isolated worktree"),
            ));
        }

        let raw_tmp = std::env::temp_dir();
        let base_tmp = fs::canonicalize(&raw_tmp).unwrap_or(raw_tmp);
        let nonce = generate_csprng_nonce_128().unwrap_or_else(|_| {
            format!(
                "{:016x}{:016x}",
                std::process::id() as u64,
                WORKTREE_SEQ.fetch_add(1, Ordering::Relaxed)
            )
        });
        let seq = WORKTREE_SEQ.fetch_add(1, Ordering::Relaxed);
        let trace_tok = sanitize_trace_token(trace_id);
        let dir_name = format!(
            "cortex-wt-{}-{}-{}-{}",
            trace_tok,
            std::process::id(),
            seq,
            &nonce[..12]
        );
        let worktree_path = base_tmp.join(dir_name);

        if let Ok(existing_meta) = fs::symlink_metadata(&worktree_path) {
            if existing_meta.file_type().is_symlink() {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: pre-existing symlink at worktree target `{}`",
                        worktree_path.display()
                    ),
                ));
            }
            let _ = fs::remove_dir_all(&worktree_path);
        }

        let add_out = Command::new("git")
            .arg("-C")
            .arg(&main_repo_root)
            .args(["worktree", "add", "--detach"])
            .arg(&worktree_path)
            .arg(clean_base)
            .output()
            .map_err(|e| {
                (
                    CORTEX_ERR_SANDBOX_UNAVAILABLE,
                    format!("failed spawning `git worktree add`: {e}"),
                )
            })?;

        if !add_out.status.success() {
            force_remove_and_prune(&main_repo_root, &worktree_path);
            return Err((
                CORTEX_ERR_SHALLOW_REPO,
                format!(
                    "git worktree add --detach failed for base `{clean_base}`: {}",
                    String::from_utf8_lossy(&add_out.stderr).trim()
                ),
            ));
        }

        // Verify zero symlink tampering on the created worktree directory and its `.git` file.
        let wt_meta = match fs::symlink_metadata(&worktree_path) {
            Ok(m) => m,
            Err(e) => {
                force_remove_and_prune(&main_repo_root, &worktree_path);
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: failed inspecting worktree `{}`: {e}",
                        worktree_path.display()
                    ),
                ));
            }
        };
        if wt_meta.file_type().is_symlink() || !wt_meta.file_type().is_dir() {
            force_remove_and_prune(&main_repo_root, &worktree_path);
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: isolated worktree `{}` is not a real directory",
                    worktree_path.display()
                ),
            ));
        }

        let dot_git_path = worktree_path.join(".git");
        let dot_git_meta = match fs::symlink_metadata(&dot_git_path) {
            Ok(m) => m,
            Err(e) => {
                force_remove_and_prune(&main_repo_root, &worktree_path);
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: missing `.git` metadata in worktree `{}`: {e}",
                        worktree_path.display()
                    ),
                ));
            }
        };
        if dot_git_meta.file_type().is_symlink() {
            force_remove_and_prune(&main_repo_root, &worktree_path);
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: worktree `.git` at `{}` must not be a symlink",
                    dot_git_path.display()
                ),
            ));
        }

        Ok(Self {
            main_repo_root,
            worktree_path,
            active: true,
        })
    }

    /// Path to the isolated detached Git worktree directory.
    #[inline]
    pub fn worktree_path(&self) -> &Path {
        &self.worktree_path
    }

    /// Path to the main repository root that owns the linked worktree.
    #[inline]
    pub fn main_repo_root(&self) -> &Path {
        &self.main_repo_root
    }

    /// Return `true` if the isolated worktree has not yet been cleaned up.
    #[inline]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Explicitly remove the detached worktree (`git worktree remove --force`) and prune
    /// stale worktree administrative entries (`git worktree prune`). Idempotent.
    pub fn cleanup(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        force_remove_and_prune(&self.main_repo_root, &self.worktree_path);
    }
}

impl Drop for IsolatedWorktreeGuard {
    fn drop(&mut self) {
        self.cleanup();
    }
}
