//! Canonical SCIP Directory Quartet, Project Manifest Detection, and `O_NOFOLLOW` Lockfile
//! Digest (`AC-04.2`, `#70`).

#![forbid(unsafe_code)]

use super::assets::{is_regular_file_nofollow, remove_tree_nofollow};
use cortex_core::ensure_workspace_scip_cache_dirs;
use cortex_core::scip_cache::{
    MAX_SCIP_LOCKFILE_BYTES, SCIP_LOCKFILE_DIGEST_DOMAIN,
    compute_workspace_lockfile_digest as core_compute_workspace_lockfile_digest,
};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(crate) const MAX_LOCKFILE_BYTES: usize = MAX_SCIP_LOCKFILE_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectMarkerKind {
    Cargo,
    TypeScript,
    Python,
    Go,
}

impl ProjectMarkerKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "rust-cargo",
            Self::TypeScript => "typescript",
            Self::Python => "python",
            Self::Go => "go",
        }
    }

    /// Canonical ecosystem-managed SCIP indexer binary name for this project marker (`ADR-0012`).
    pub const fn indexer_binary(self) -> &'static str {
        match self {
            Self::Cargo => "rust-analyzer",
            Self::TypeScript => "scip-typescript",
            Self::Python => "scip-python",
            Self::Go => "scip-go",
        }
    }

    /// Single-line ecosystem installation command for this project's SCIP indexer (`ADR-0012`).
    pub const fn ecosystem_install_hint(self) -> &'static str {
        match self {
            Self::Cargo => "rustup component add rust-analyzer",
            Self::TypeScript => "npm install -g @sourcegraph/scip-typescript",
            Self::Python => "npm install -g @sourcegraph/scip-python",
            Self::Go => "go install github.com/sourcegraph/scip-go/cmd/scip-go@latest",
        }
    }

    /// Resolve a known SCIP indexer binary name back to its canonical `ProjectMarkerKind`.
    pub fn from_indexer_binary(name: &str) -> Option<Self> {
        match name {
            "rust-analyzer" => Some(Self::Cargo),
            "scip-typescript" => Some(Self::TypeScript),
            "scip-python" => Some(Self::Python),
            "scip-go" => Some(Self::Go),
            _ => None,
        }
    }
}

/// Auto-detect supported project manifest (`Cargo.toml`, `tsconfig.json`, `pyproject.toml`, `go.mod`).
pub fn detect_project_marker(worktree: &Path) -> Option<ProjectMarkerKind> {
    if is_regular_file_nofollow(&worktree.join("Cargo.toml")) {
        Some(ProjectMarkerKind::Cargo)
    } else if is_regular_file_nofollow(&worktree.join("tsconfig.json")) {
        Some(ProjectMarkerKind::TypeScript)
    } else if is_regular_file_nofollow(&worktree.join("pyproject.toml")) {
        Some(ProjectMarkerKind::Python)
    } else if is_regular_file_nofollow(&worktree.join("go.mod")) {
        Some(ProjectMarkerKind::Go)
    } else {
        None
    }
}

/// Build the default indexer shell command writing `index.scip` into `scip_out_path`.
pub fn default_indexer_shell_cmd(marker: ProjectMarkerKind, scip_out_path: &Path) -> String {
    let quoted_out = shell_single_quote(&scip_out_path.to_string_lossy());
    match marker {
        ProjectMarkerKind::Cargo => format!("rust-analyzer scip . --output {quoted_out}"),
        ProjectMarkerKind::TypeScript => format!("scip-typescript index --output {quoted_out}"),
        ProjectMarkerKind::Python => format!("scip-python index . --output {quoted_out}"),
        ProjectMarkerKind::Go => format!("scip-go --output {quoted_out}"),
    }
}

fn shell_single_quote(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('\'');
    for ch in raw.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Deterministic 32-hex workspace hash used for `~/.cortex/scip-{worktrees,cache,tmp}/<ws_hash>`.
pub fn compute_workspace_scip_hash(canon_workspace: &Path) -> String {
    cortex_core::compute_workspace_scip_hash(canon_workspace)
}

/// Compute combined `blake3` digest over workspace lockfiles strictly via `O_NOFOLLOW` (`#70`),
/// delegating to `cortex_core::scip_cache::compute_workspace_lockfile_digest` (`CORTEX_LOCKFILES_V33\0`).
pub fn compute_workspace_lockfile_digest(canon_workspace: &Path) -> String {
    core_compute_workspace_lockfile_digest(canon_workspace)
        .unwrap_or_else(|_| blake3::hash(SCIP_LOCKFILE_DIGEST_DOMAIN).to_hex().to_string())
}

/// Canonicalized directory quartet passed to OS sandboxes (`-D HOME`, `-D SCIP_WORKTREE_DIR`,
/// `-D SCIP_TARGET_DIR`, `-D SCIP_TMP_DIR`).
#[derive(Debug, Clone)]
pub struct CanonicalScipDirs {
    pub ws_hash: String,
    pub canon_workspace: PathBuf,
    pub canon_home: PathBuf,
    pub canon_worktree: PathBuf,
    pub canon_target: PathBuf,
    pub canon_tmp: PathBuf,
    pub scip_output_path: PathBuf,
}

impl CanonicalScipDirs {
    pub fn prepare(
        workspace_root: &Path,
        cortex_home: &Path,
        home_dir: &Path,
    ) -> io::Result<Self> {
        let canon_workspace = fs::canonicalize(workspace_root)?;
        match fs::symlink_metadata(home_dir) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlinked HOME '{}'", home_dir.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().recursive(true).mode(0o700).create(home_dir)?;
            }
            Err(e) => return Err(e),
        }
        let canon_home = fs::canonicalize(home_dir)?;

        match fs::symlink_metadata(cortex_home) {
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlink or non-dir CORTEX_HOME '{}'", cortex_home.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new().recursive(true).mode(0o700).create(cortex_home)?;
            }
            Err(e) => return Err(e),
        }
        let canon_cortex_home = fs::canonicalize(cortex_home)?;

        let cache_root = canon_cortex_home.join("scip-cache");
        let cache_paths = ensure_workspace_scip_cache_dirs(&cache_root, &canon_workspace)?;
        let ws_hash = cache_paths.ws_hash;
        let worktrees_parent = canon_cortex_home.join("scip-worktrees");
        let tmp_parent = canon_cortex_home.join("scip-tmp");
        for parent in [&worktrees_parent, &tmp_parent] {
            match fs::symlink_metadata(parent) {
                Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing symlink or non-directory SCIP parent '{}'", parent.display()),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::DirBuilder::new().mode(0o700).create(parent)?;
                }
                Err(e) => return Err(e),
            }
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }

        let worktree_raw = worktrees_parent.join(&ws_hash);
        let target_raw = cache_paths.target_dir;
        let nonce = crate::xml_envelope::generate_csprng_nonce_128()
            .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
        let tmp_raw = tmp_parent.join(format!("{ws_hash}-{}", &nonce[..12]));

        for dir in [&worktree_raw, &target_raw, &tmp_raw] {
            match fs::symlink_metadata(dir) {
                Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
                    remove_tree_nofollow(dir)?;
                    fs::DirBuilder::new().mode(0o700).create(dir)?;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
                }
                Err(e) => return Err(e),
            }
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }

        let canon_worktree = fs::canonicalize(&worktree_raw)?;
        let canon_target = fs::canonicalize(&target_raw)?;
        let canon_tmp = fs::canonicalize(&tmp_raw)?;
        for cdir in [&canon_worktree, &canon_target, &canon_tmp] {
            if !cdir.starts_with(&canon_cortex_home) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "SCIP directory '{}' escaped CORTEX_HOME '{}'",
                        cdir.display(),
                        canon_cortex_home.display()
                    ),
                ));
            }
        }
        let scip_output_path = canon_tmp.join("index.scip");

        Ok(Self {
            ws_hash,
            canon_workspace,
            canon_home,
            canon_worktree,
            canon_target,
            canon_tmp,
            scip_output_path,
        })
    }

    pub fn cleanup_ephemeral_tmp(&self) {
        let _ = remove_tree_nofollow(&self.canon_tmp);
    }
}
