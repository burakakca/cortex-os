//! Daemon-mediated secret-protected SCIP OS sandbox runner (`AC-04.2`, `MP-V33-04`, §4.1–4.2, §6.2).
//!
//! Responsibilities:
//! 1. Resolve `HOME`, `SCIP_WORKTREE_DIR`, `SCIP_TARGET_DIR`, and per-invocation `SCIP_TMP_DIR`
//!    via `std::fs::canonicalize()` BEFORE spawning `/usr/bin/sandbox-exec` (closing macOS
//!    `/tmp` -> `/private/tmp` and `/var` -> `/private/var` symlink mismatches).
//! 2. Stage an isolated shadow worktree under `~/.cortex/scip-worktrees/<ws_hash>` without
//!    following symlinks or touching the developer's repository `target/` directory.
//! 3. Enforce per-workspace `singleflight` deduplication + `10s` debounce window.
//! 4. Enforce fail-closed sandbox gates (`CORTEX_ERR_SANDBOX_UNAVAILABLE = 77` on workstation
//!    when sandbox is unavailable or `--ci-ephemeral` is requested outside `CI=true --offline`,
//!    `XNU_NESTED_SEATBELT = 71` when nested inside an outer Seatbelt profile, and
//!    `CORTEX_ERR_NO_PROJECT_MARKER = 65` when no supported project manifest exists).
//! 5. Pass `NODE_OPTIONS` (`8192` on `>= 16 GiB` hosts, `4096` on smaller runners), `CARGO_TARGET_DIR`,
//!    and `CARGO_NET_OFFLINE` strictly via child `Command::env` with a `180s` execution timeout.

#![forbid(unsafe_code)]

use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::{RunScipRequest, RunScipResponse, current_euid};
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::{
    CortexEngine, check_lockfiles_changed, ensure_workspace_scip_cache_dirs,
    prune_scip_cache_with_limits, record_cached_lockfiles_digest, scan_directory_bytes,
    validate_scip_relative_path,
};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const DEFAULT_SCIP_TIMEOUT: Duration = Duration::from_secs(180);
pub const DEFAULT_DEBOUNCE_WINDOW: Duration = Duration::from_secs(10);
const SIXTEEN_GIB_BYTES: u64 = 16 * 1024 * 1024 * 1024;

/// Embedded canonical macOS XNU Seatbelt SCIP sandbox profile (`MP-V33-01` / `SERAPH-S3-01`).
/// Security sandbox profiles are NEVER resolved from `workspace_root` or `current_dir()`.
pub const EMBEDDED_MACOS_SEATBELT_PROFILE: &str =
    include_str!("../../../profiles/scip-macos-seatbelt.sb");

/// Embedded canonical Linux `bwrap` + `fuse-overlayfs` SCIP sandbox wrapper (`MP-V33-01` / `SERAPH-S3-01`).
/// Security sandbox scripts are NEVER resolved from `workspace_root` or `current_dir()`.
pub const EMBEDDED_LINUX_SANDBOX_SCRIPT: &str =
    include_str!("../../../scripts/cortex-scip-linux-sandbox.sh");

fn is_regular_file_nofollow(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .unwrap_or(false)
}

/// Materialize `BLAKE3`-verified `0600`/`0700` `O_NOFOLLOW` copies of the embedded macOS Seatbelt
/// profile and Linux `bwrap` sandbox script inside trusted `0700` `<cortex_home>/sandbox/`.
pub fn materialize_trusted_sandbox_assets(cortex_home: &Path) -> io::Result<(PathBuf, PathBuf)> {
    match fs::symlink_metadata(cortex_home) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlinked CORTEX_HOME directory '{}'",
                    cortex_home.display()
                ),
            ));
        }
        Ok(m) if !m.file_type().is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("CORTEX_HOME '{}' is not a directory", cortex_home.display()),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(cortex_home)?;
        }
        Err(e) => return Err(e),
    }

    let canon_cortex_home = fs::canonicalize(cortex_home)?;
    let sandbox_dir = canon_cortex_home.join("sandbox");
    match fs::symlink_metadata(&sandbox_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "refusing symlinked sandbox asset directory '{}'",
                    sandbox_dir.display()
                ),
            ));
        }
        Ok(m) if !m.file_type().is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "sandbox asset path '{}' is not a directory",
                    sandbox_dir.display()
                ),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(&sandbox_dir)?;
        }
        Err(e) => return Err(e),
    }
    fs::set_permissions(&sandbox_dir, fs::Permissions::from_mode(0o700))?;
    let sb_meta = fs::symlink_metadata(&sandbox_dir)?;
    let euid = current_euid();
    if sb_meta.uid() != euid || (sb_meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "trusted sandbox asset directory '{}' failed UID or 0700 mode check",
                sandbox_dir.display()
            ),
        ));
    }
    let canon_sandbox_dir = fs::canonicalize(&sandbox_dir)?;
    if !canon_sandbox_dir.starts_with(&canon_cortex_home) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "sandbox asset directory '{}' escaped CORTEX_HOME '{}'",
                canon_sandbox_dir.display(),
                canon_cortex_home.display()
            ),
        ));
    }

    let seatbelt_path = write_and_verify_trusted_asset_nofollow(
        &canon_sandbox_dir,
        "scip-macos-seatbelt.sb",
        EMBEDDED_MACOS_SEATBELT_PROFILE.as_bytes(),
        0o600,
    )?;
    let linux_script_path = write_and_verify_trusted_asset_nofollow(
        &canon_sandbox_dir,
        "cortex-scip-linux-sandbox.sh",
        EMBEDDED_LINUX_SANDBOX_SCRIPT.as_bytes(),
        0o700,
    )?;
    Ok((seatbelt_path, linux_script_path))
}

fn write_and_verify_trusted_asset_nofollow(
    dir: &Path,
    filename: &str,
    expected_bytes: &[u8],
    mode: u32,
) -> io::Result<PathBuf> {
    let euid = current_euid();
    let expected_hash = blake3::hash(expected_bytes);
    let target_path = dir.join(filename);

    // Fast path: if an untampered regular non-symlink file owned by euid with `0o077 == 0` already exists, verify BLAKE3.
    if let Ok(meta) = fs::symlink_metadata(&target_path) {
        if !meta.file_type().is_symlink()
            && meta.file_type().is_file()
            && meta.uid() == euid
            && (meta.mode() & 0o777) == mode
            && meta.len() == expected_bytes.len() as u64
        {
            if let Ok(actual) = read_nofollow_bytes_exact_cap(&target_path, expected_bytes.len()) {
                let actual_hash = blake3::hash(&actual);
                if constant_time_eq(actual_hash.as_bytes(), expected_hash.as_bytes()) {
                    return Ok(target_path);
                }
            }
        }
        remove_tree_nofollow(&target_path)?;
    }

    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let tmp_path = dir.join(format!(".tmp-{filename}-{}-{}", std::process::id(), &nonce[..12]));
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(expected_bytes)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
    }
    if let Err(e) = fs::rename(&tmp_path, &target_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }

    let v_meta = fs::symlink_metadata(&target_path)?;
    if v_meta.file_type().is_symlink()
        || !v_meta.file_type().is_file()
        || v_meta.uid() != euid
        || (v_meta.mode() & 0o077) != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "materialized sandbox asset '{}' failed post-write metadata verification",
                target_path.display()
            ),
        ));
    }
    let verified_bytes = read_nofollow_bytes_exact_cap(&target_path, expected_bytes.len())?;
    let verified_hash = blake3::hash(&verified_bytes);
    if !constant_time_eq(verified_hash.as_bytes(), expected_hash.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "materialized sandbox asset '{}' failed BLAKE3 digest verification",
                target_path.display()
            ),
        ));
    }
    Ok(target_path)
}

fn read_nofollow_bytes_exact_cap(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut f = opts.open(path)?;
    let m = f.metadata()?;
    if !m.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing non-regular file",
        ));
    }
    let mut buf = Vec::with_capacity(max_bytes);
    (&mut f).take((max_bytes as u64) + 1).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file exceeds expected cap",
        ));
    }
    Ok(buf)
}

/// Verify that `file_path` is a regular non-symlink file, contains zero intermediate symlink
/// directory components under `allowed_root`, and canonicalizes strictly within `allowed_root`.
pub fn verify_scip_regular_file_within_root(
    file_path: &Path,
    allowed_root: &Path,
) -> io::Result<PathBuf> {
    let canon_root = fs::canonicalize(allowed_root)?;
    let leaf_meta = fs::symlink_metadata(file_path)?;
    if leaf_meta.file_type().is_symlink() || !leaf_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "refusing symlink or non-regular SCIP file '{}'",
                file_path.display()
            ),
        ));
    }

    if let Ok(rel) = file_path.strip_prefix(&canon_root) {
        let mut cur = canon_root.clone();
        for comp in rel.components() {
            cur.push(comp);
            let m = fs::symlink_metadata(&cur)?;
            if m.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlink component '{}' along SCIP file path",
                        cur.display()
                    ),
                ));
            }
        }
    } else if let Ok(rel) = file_path.strip_prefix(allowed_root) {
        let mut cur = allowed_root.to_path_buf();
        for comp in rel.components() {
            cur.push(comp);
            let m = fs::symlink_metadata(&cur)?;
            if m.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlink component '{}' along SCIP file path",
                        cur.display()
                    ),
                ));
            }
        }
    }

    let canon_file = fs::canonicalize(file_path)?;
    let canon_meta = fs::symlink_metadata(&canon_file)?;
    if canon_meta.file_type().is_symlink() || !canon_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "canonical SCIP path '{}' is not a regular file",
                canon_file.display()
            ),
        ));
    }
    if !canon_file.starts_with(&canon_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "SCIP file '{}' escapes allowed root '{}' (resolved '{}')",
                file_path.display(),
                canon_root.display(),
                canon_file.display()
            ),
        ));
    }
    Ok(canon_file)
}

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

/// Detect physical host memory without `unsafe` and return the canonical `NODE_OPTIONS` heap cap.
pub fn recommended_node_options() -> &'static str {
    match detect_host_total_memory_bytes() {
        Some(bytes) if bytes < SIXTEEN_GIB_BYTES => "--max-old-space-size=4096",
        _ => "--max-old-space-size=8192",
    }
}

pub fn detect_host_total_memory_bytes() -> Option<u64> {
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("/usr/sbin/sysctl")
            .args(["-n", "hw.memsize"])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        text.trim().parse::<u64>().ok()
    }
    #[cfg(target_os = "linux")]
    {
        let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb_str = rest.split_whitespace().next()?;
                let kb = kb_str.parse::<u64>().ok()?;
                return Some(kb.saturating_mul(1024));
            }
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        None
    }
}

/// Deterministic 32-hex workspace hash used for `~/.cortex/scip-{worktrees,cache,tmp}/<ws_hash>`.
pub fn compute_workspace_scip_hash(canon_workspace: &Path) -> String {
    cortex_core::compute_workspace_scip_hash(canon_workspace)
}

/// Compute combined `blake3` digest over workspace lockfiles (`Cargo.lock`, `pnpm-lock.yaml`,
/// `package-lock.json`, `yarn.lock`, `poetry.lock`, `uv.lock`, `go.sum`) so heavy dependency
/// directories (`node_modules`) are refreshed only when lockfiles actually change.
pub fn compute_workspace_lockfile_digest(canon_workspace: &Path) -> String {
    const LOCKFILES: [&str; 7] = [
        "Cargo.lock",
        "pnpm-lock.yaml",
        "package-lock.json",
        "yarn.lock",
        "poetry.lock",
        "uv.lock",
        "go.sum",
    ];
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-lockfile-key-v3.3:");
    for rel in LOCKFILES {
        let candidate = canon_workspace.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&candidate) {
            if meta.file_type().is_file() && meta.len() <= 32 * 1024 * 1024 {
                if let Ok(bytes) = fs::read(&candidate) {
                    hasher.update(rel.as_bytes());
                    hasher.update(&[0u8]);
                    hasher.update(&bytes);
                    hasher.update(&[0xFFu8]);
                }
            }
        }
    }
    hasher.finalize().to_hex().to_string()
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
    /// Create per-workspace SCIP directories and resolve EVERY path via `std::fs::canonicalize()`
    /// BEFORE any OS sandbox invocation. Each invocation gets an isolated `canon_tmp` so concurrent
    /// `base.scip` and `head.scip` runs never share temporary or output directories.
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
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(home_dir)?;
            }
            Err(e) => return Err(e),
        }
        let canon_home = fs::canonicalize(home_dir)?;

        match fs::symlink_metadata(cortex_home) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlinked CORTEX_HOME '{}'", cortex_home.display()),
                ));
            }
            Ok(m) if !m.file_type().is_dir() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("CORTEX_HOME '{}' is not a directory", cortex_home.display()),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(cortex_home)?;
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
                        format!(
                            "refusing symlink or non-directory SCIP parent '{}'",
                            parent.display()
                        ),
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
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(dir)?;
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

    /// Clean up the ephemeral per-invocation `SCIP_TMP_DIR` after `index.scip` has been ingested.
    pub fn cleanup_ephemeral_tmp(&self) {
        let _ = remove_tree_nofollow(&self.canon_tmp);
    }
}

/// Remove a file, symlink, or directory tree without EVER traversing symlinks (`SERAPH-S3-02`).
fn remove_tree_nofollow(target: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(target) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return fs::remove_file(target);
    }
    for entry_res in fs::read_dir(target)? {
        let entry = entry_res?;
        remove_tree_nofollow(&entry.path())?;
    }
    fs::remove_dir(target)
}

/// Ensure `dst_dir` inside `canon_worktree_root` is a real `0700` directory, replacing any
/// symlink, FIFO, or regular file planted during a prior sandboxed SCIP invocation (`SERAPH-S3-02`).
fn ensure_worktree_subdir_nofollow(dst_dir: &Path, canon_worktree_root: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dst_dir) {
        Ok(m) if m.file_type().is_symlink() => {
            fs::remove_file(dst_dir)?;
            fs::DirBuilder::new().mode(0o700).create(dst_dir)?;
        }
        Ok(m) if !m.file_type().is_dir() => {
            fs::remove_file(dst_dir)?;
            fs::DirBuilder::new().mode(0o700).create(dst_dir)?;
        }
        Ok(_) => {
            let _ = fs::set_permissions(dst_dir, fs::Permissions::from_mode(0o700));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(dst_dir)?;
        }
        Err(e) => return Err(e),
    }
    let canon_dst = fs::canonicalize(dst_dir)?;
    if !canon_dst.starts_with(canon_worktree_root) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "shadow worktree directory '{}' escaped root '{}' (resolved '{}')",
                dst_dir.display(),
                canon_worktree_root.display(),
                canon_dst.display()
            ),
        ));
    }
    Ok(())
}

/// Synchronize workspace source files into `canon_worktree` without following symlinks and
/// without touching developer `target/` or governance directories.
/// `node_modules` is cloned (`cp -cR` on macOS APFS) only when the lockfile digest changes.
pub fn stage_shadow_worktree(
    canon_workspace: &Path,
    canon_worktree: &Path,
) -> io::Result<usize> {
    if let Ok(m) = fs::symlink_metadata(canon_worktree) {
        if m.file_type().is_symlink() || !m.file_type().is_dir() {
            remove_tree_nofollow(canon_worktree)?;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(canon_worktree)?;
        }
    } else {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(canon_worktree)?;
    }
    let canon_worktree_root = fs::canonicalize(canon_worktree)?;

    let lock_digest = compute_workspace_lockfile_digest(canon_workspace);
    let stamp_path = canon_worktree_root.join(".cortex-lockfile.blake3");
    if let Ok(m) = fs::symlink_metadata(&stamp_path) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            remove_tree_nofollow(&stamp_path)?;
        }
    }
    let prev_digest = read_nofollow_bytes_exact_cap(&stamp_path, 256)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default();
    let lock_changed = prev_digest.trim() != lock_digest.as_str();

    let mut copied_files = 0usize;
    sync_dir_nofollow(
        canon_workspace,
        &canon_worktree_root,
        &canon_worktree_root,
        true,
        lock_changed,
        &mut copied_files,
    )?;

    if let Ok(m) = fs::symlink_metadata(&stamp_path) {
        if m.file_type().is_symlink() || !m.file_type().is_file() {
            remove_tree_nofollow(&stamp_path)?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    if let Ok(mut f) = opts.open(&stamp_path) {
        let _ = f.write_all(lock_digest.as_bytes());
    }
    Ok(copied_files)
}

fn sync_dir_nofollow(
    src_dir: &Path,
    dst_dir: &Path,
    canon_worktree_root: &Path,
    is_root: bool,
    refresh_node_modules: bool,
    copied_files: &mut usize,
) -> io::Result<()> {
    ensure_worktree_subdir_nofollow(dst_dir, canon_worktree_root)?;

    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();

        // Never copy VCS internals, build caches, or agent governance folders into SCIP shadow tree.
        if matches!(
            name.as_ref(),
            ".git"
                | "target"
                | ".cortex"
                | ".cortex-tier2-out"
                | ".agents"
                | ".agent"
                | "_agents"
                | "_agent"
                | ".claude"
                | ".cursor"
                | ".cortex-lockfile.blake3"
        ) {
            continue;
        }
        if is_root && name.starts_with(".env") {
            continue;
        }
        if name == ".env" || name.starts_with(".env.") {
            continue;
        }

        let src_path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&src_path) else {
            continue;
        };
        // Refuse symlinks so host staging can never dereference external files (`~/.ssh`, etc.).
        if meta.file_type().is_symlink() {
            continue;
        }

        let dst_path = dst_dir.join(&name_os);
        if name == "node_modules" && meta.is_dir() {
            let dst_is_real_dir = fs::symlink_metadata(&dst_path)
                .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
                .unwrap_or(false);
            if refresh_node_modules || !dst_is_real_dir {
                let _ = clone_or_copy_vendor_dir(&src_path, &dst_path, canon_worktree_root);
            } else {
                let _ = scrub_escaping_symlinks_in_tree(&dst_path, canon_worktree_root);
            }
            continue;
        }

        if meta.is_dir() {
            sync_dir_nofollow(
                &src_path,
                &dst_path,
                canon_worktree_root,
                false,
                refresh_node_modules,
                copied_files,
            )?;
        } else if meta.is_file() && meta.len() <= 32 * 1024 * 1024 {
            if let Ok(dm) = fs::symlink_metadata(&dst_path) {
                if dm.file_type().is_symlink() || !dm.file_type().is_file() {
                    remove_tree_nofollow(&dst_path)?;
                }
            }
            copy_regular_file_nofollow(&src_path, &dst_path, meta.permissions().mode())?;
            *copied_files += 1;
        }
    }
    Ok(())
}

fn clone_or_copy_vendor_dir(
    src: &Path,
    dst: &Path,
    canon_worktree_root: &Path,
) -> io::Result<()> {
    remove_tree_nofollow(dst)?;
    #[cfg(target_os = "macos")]
    {
        if let Ok(status) = Command::new("/bin/cp")
            .arg("-cR")
            .arg(src)
            .arg(dst)
            .status()
        {
            if status.success() {
                scrub_escaping_symlinks_in_tree(dst, canon_worktree_root)?;
                return Ok(());
            }
        }
    }
    let mut dummy = 0usize;
    sync_dir_nofollow(src, dst, canon_worktree_root, false, false, &mut dummy)
}

/// Walk a cloned vendor tree (`node_modules`) strictly via `fs::symlink_metadata` and delete any
/// symlink that is absolute, dangling, or canonicalizes outside `canon_worktree_root` (`SERAPH-S3-02`).
fn scrub_escaping_symlinks_in_tree(dir: &Path, canon_worktree_root: &Path) -> io::Result<()> {
    let meta = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return remove_tree_nofollow(dir);
    }
    let canon_dir = fs::canonicalize(dir)?;
    if !canon_dir.starts_with(canon_worktree_root) {
        return remove_tree_nofollow(dir);
    }

    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let entry_path = entry.path();
        let Ok(em) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        let ft = em.file_type();
        if ft.is_symlink() {
            let allow_internal = match fs::read_link(&entry_path) {
                Ok(link_target) if !link_target.is_absolute() => fs::canonicalize(&entry_path)
                    .map(|canon_target| canon_target.starts_with(canon_worktree_root))
                    .unwrap_or(false),
                _ => false,
            };
            if !allow_internal {
                fs::remove_file(&entry_path)?;
            }
        } else if ft.is_dir() {
            scrub_escaping_symlinks_in_tree(&entry_path, canon_worktree_root)?;
        } else if !ft.is_file() {
            let _ = fs::remove_file(&entry_path);
        }
    }
    Ok(())
}

fn copy_regular_file_nofollow(src: &Path, dst: &Path, src_mode: u32) -> io::Result<()> {
    let mut r_opts = OpenOptions::new();
    r_opts
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut reader = r_opts.open(src)?;
    let r_meta = reader.metadata()?;
    if !r_meta.file_type().is_file() {
        return Ok(());
    }

    let mode = if (src_mode & 0o111) != 0 { 0o700 } else { 0o600 };
    let mut w_opts = OpenOptions::new();
    w_opts
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW);
    let mut writer = w_opts.open(dst)?;
    io::copy(&mut reader, &mut writer)?;
    Ok(())
}

#[derive(Debug, Clone)]
pub struct SandboxExecParams {
    pub dirs: CanonicalScipDirs,
    pub seatbelt_profile_path: PathBuf,
    pub linux_sandbox_script_path: PathBuf,
    pub custom_cmd: Option<String>,
    pub offline: bool,
    pub ci_ephemeral: bool,
    pub ci_env_is_true: bool,
    pub timeout: Duration,
}

#[derive(Debug, Clone)]
pub struct SandboxExecOutcome {
    pub exit_code: u8,
    pub canonical_error: Option<CanonicalExitCode>,
    pub stdout: String,
    pub stderr: String,
    pub node_options: String,
    pub scip_output_path: PathBuf,
}

/// Validate `--ci-ephemeral` fail-closed rules before invoking any OS sandbox (`MF-R2-2`).
pub fn enforce_ci_ephemeral_gate(
    ci_ephemeral: bool,
    offline: bool,
    ci_env_is_true: bool,
) -> Result<(), (CanonicalExitCode, String)> {
    if ci_ephemeral && !ci_env_is_true {
        return Err((
            CanonicalExitCode::SandboxUnavailable,
            "CORTEX_ERR_SANDBOX_UNAVAILABLE: --ci-ephemeral is strictly forbidden outside CI=true; run 'cortex doctor' on developer workstations.".to_string(),
        ));
    }
    if ci_ephemeral && !offline {
        return Err((
            CanonicalExitCode::SandboxUnavailable,
            "CORTEX_ERR_SANDBOX_UNAVAILABLE: --ci-ephemeral requires --offline to guarantee zero network access.".to_string(),
        ));
    }
    Ok(())
}

/// Execute SCIP indexing inside the platform-native secret-protected OS sandbox.
pub fn execute_platform_sandboxed_scip(params: &SandboxExecParams) -> SandboxExecOutcome {
    if let Err((code, msg)) = enforce_ci_ephemeral_gate(
        params.ci_ephemeral,
        params.offline,
        params.ci_env_is_true,
    ) {
        return SandboxExecOutcome {
            exit_code: code.code(),
            canonical_error: Some(code),
            stdout: String::new(),
            stderr: msg,
            node_options: recommended_node_options().to_string(),
            scip_output_path: params.dirs.scip_output_path.clone(),
        };
    }

    #[cfg(target_os = "macos")]
    {
        execute_macos_seatbelt_scip(params)
    }
    #[cfg(target_os = "linux")]
    {
        execute_linux_sandbox_scip(params)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        SandboxExecOutcome {
            exit_code: CanonicalExitCode::SandboxUnavailable.code(),
            canonical_error: Some(CanonicalExitCode::SandboxUnavailable),
            stdout: String::new(),
            stderr: "CORTEX_ERR_SANDBOX_UNAVAILABLE: unsupported operating system for SCIP sandbox"
                .to_string(),
            node_options: recommended_node_options().to_string(),
            scip_output_path: params.dirs.scip_output_path.clone(),
        }
    }
}

/// Execute `/usr/bin/sandbox-exec -f profiles/scip-macos-seatbelt.sb` with canonicalized `-D`
/// directory parameters (`HOME`, `SCIP_WORKTREE_DIR`, `SCIP_TARGET_DIR`, `SCIP_TMP_DIR`).
pub fn execute_macos_seatbelt_scip(params: &SandboxExecParams) -> SandboxExecOutcome {
    let node_options = recommended_node_options().to_string();
    let sandbox_bin = Path::new("/usr/bin/sandbox-exec");
    if !sandbox_bin.is_file() {
        let code = CanonicalExitCode::SandboxUnavailable;
        return SandboxExecOutcome {
            exit_code: code.code(),
            canonical_error: Some(code),
            stdout: String::new(),
            stderr: "CORTEX_ERR_SANDBOX_UNAVAILABLE: /usr/bin/sandbox-exec is missing on this macOS host".to_string(),
            node_options,
            scip_output_path: params.dirs.scip_output_path.clone(),
        };
    }

    let canon_profile = match fs::canonicalize(&params.seatbelt_profile_path) {
        Ok(p) if p.is_file() => p,
        Ok(p) => {
            let code = CanonicalExitCode::SandboxUnavailable;
            return SandboxExecOutcome {
                exit_code: code.code(),
                canonical_error: Some(code),
                stdout: String::new(),
                stderr: format!(
                    "CORTEX_ERR_SANDBOX_UNAVAILABLE: Seatbelt profile is not a regular file: {}",
                    p.display()
                ),
                node_options,
                scip_output_path: params.dirs.scip_output_path.clone(),
            };
        }
        Err(e) => {
            let code = CanonicalExitCode::SandboxUnavailable;
            return SandboxExecOutcome {
                exit_code: code.code(),
                canonical_error: Some(code),
                stdout: String::new(),
                stderr: format!(
                    "CORTEX_ERR_SANDBOX_UNAVAILABLE: Seatbelt profile '{}' cannot be canonicalized: {e}",
                    params.seatbelt_profile_path.display()
                ),
                node_options,
                scip_output_path: params.dirs.scip_output_path.clone(),
            };
        }
    };

    let run_cmd = match params.custom_cmd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(custom) => custom.to_string(),
        None => match detect_project_marker(&params.dirs.canon_worktree) {
            Some(marker) => default_indexer_shell_cmd(marker, &params.dirs.scip_output_path),
            None => {
                let code = CanonicalExitCode::NoProjectMarker;
                return SandboxExecOutcome {
                    exit_code: code.code(),
                    canonical_error: Some(code),
                    stdout: String::new(),
                    stderr: format!(
                        "{}: no Cargo.toml, tsconfig.json, pyproject.toml, or go.mod in {}",
                        code.symbol(),
                        params.dirs.canon_worktree.display()
                    ),
                    node_options,
                    scip_output_path: params.dirs.scip_output_path.clone(),
                };
            }
        },
    };

    let toolchains_dir = params.dirs.canon_home.join(".cortex").join("toolchains");
    let inherited_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin:/usr/sbin:/sbin".to_string());
    let augmented_path = build_toolchains_path(&toolchains_dir, &inherited_path);

    let d_home = format!("HOME={}", params.dirs.canon_home.display());
    let d_worktree = format!("SCIP_WORKTREE_DIR={}", params.dirs.canon_worktree.display());
    let d_target = format!("SCIP_TARGET_DIR={}", params.dirs.canon_target.display());
    let d_tmp = format!("SCIP_TMP_DIR={}", params.dirs.canon_tmp.display());

    let mut cmd = Command::new(sandbox_bin);
    cmd.arg("-f")
        .arg(&canon_profile)
        .arg("-D")
        .arg(&d_home)
        .arg("-D")
        .arg(&d_worktree)
        .arg("-D")
        .arg(&d_target)
        .arg("-D")
        .arg(&d_tmp)
        .arg("/bin/sh")
        .arg("-c")
        .arg(&run_cmd)
        .current_dir(&params.dirs.canon_worktree)
        .env("HOME", &params.dirs.canon_home)
        .env("SCIP_WORKTREE_DIR", &params.dirs.canon_worktree)
        .env("SCIP_TARGET_DIR", &params.dirs.canon_target)
        .env("SCIP_TMP_DIR", &params.dirs.canon_tmp)
        .env("SCIP_OUT_FILE", &params.dirs.scip_output_path)
        .env("CARGO_TARGET_DIR", &params.dirs.canon_target)
        .env("TMPDIR", &params.dirs.canon_tmp)
        .env("NODE_OPTIONS", &node_options)
        .env(
            "CARGO_NET_OFFLINE",
            if params.offline { "true" } else { "false" },
        )
        .env("PATH", &augmented_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    run_command_with_timeout(
        cmd,
        params.timeout,
        node_options,
        params.dirs.scip_output_path.clone(),
    )
}

/// Execute `scripts/cortex-scip-linux-sandbox.sh` (`bwrap` + `OverlayFS` / `fuse-overlayfs` / `CI=true` `--ci-ephemeral`).
pub fn execute_linux_sandbox_scip(params: &SandboxExecParams) -> SandboxExecOutcome {
    let node_options = recommended_node_options().to_string();
    if let Err((code, msg)) = enforce_ci_ephemeral_gate(
        params.ci_ephemeral,
        params.offline,
        params.ci_env_is_true,
    ) {
        return SandboxExecOutcome {
            exit_code: code.code(),
            canonical_error: Some(code),
            stdout: String::new(),
            stderr: msg,
            node_options,
            scip_output_path: params.dirs.scip_output_path.clone(),
        };
    }

    let canon_script = match fs::canonicalize(&params.linux_sandbox_script_path) {
        Ok(p) if p.is_file() => p,
        _ => {
            let code = CanonicalExitCode::SandboxUnavailable;
            return SandboxExecOutcome {
                exit_code: code.code(),
                canonical_error: Some(code),
                stdout: String::new(),
                stderr: format!(
                    "CORTEX_ERR_SANDBOX_UNAVAILABLE: Linux sandbox script missing: {}",
                    params.linux_sandbox_script_path.display()
                ),
                node_options,
                scip_output_path: params.dirs.scip_output_path.clone(),
            };
        }
    };

    let mut cmd = Command::new("/bin/bash");
    cmd.arg(&canon_script)
        .arg("--worktree")
        .arg(&params.dirs.canon_worktree)
        .arg("--scip-out")
        .arg(&params.dirs.scip_output_path)
        .arg("--target-cache")
        .arg(&params.dirs.canon_target);

    if params.offline {
        cmd.arg("--offline");
    }
    if params.ci_ephemeral {
        cmd.arg("--ci-ephemeral");
    }
    if let Some(custom) = params
        .custom_cmd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        cmd.arg("--cmd").arg(custom);
    }

    cmd.current_dir(&params.dirs.canon_worktree)
        .env("HOME", &params.dirs.canon_home)
        .env("TMPDIR", &params.dirs.canon_tmp)
        .env("NODE_OPTIONS", &node_options)
        .env("CI", if params.ci_env_is_true { "true" } else { "false" })
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    run_command_with_timeout(
        cmd,
        params.timeout,
        node_options,
        params.dirs.scip_output_path.clone(),
    )
}

fn build_toolchains_path(toolchains_dir: &Path, inherited_path: &str) -> String {
    let mut parts = Vec::new();
    if toolchains_dir.is_dir() {
        parts.push(toolchains_dir.to_string_lossy().into_owned());
        if let Ok(entries) = fs::read_dir(toolchains_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() {
                    parts.push(p.to_string_lossy().into_owned());
                    if let Ok(ver_entries) = fs::read_dir(&p) {
                        for ver_entry in ver_entries.flatten() {
                            let vp = ver_entry.path();
                            if vp.is_dir() {
                                parts.push(vp.to_string_lossy().into_owned());
                                let bin_sub = vp.join("bin");
                                if bin_sub.is_dir() {
                                    parts.push(bin_sub.to_string_lossy().into_owned());
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    parts.push(inherited_path.to_string());
    parts.join(":")
}

fn map_raw_exit_code(raw: i32, stderr: &str) -> (u8, Option<CanonicalExitCode>) {
    match raw {
        0 => (EXIT_OK, None),
        64 => (64, Some(CanonicalExitCode::ShallowRepoOrUsage)),
        65 => (65, Some(CanonicalExitCode::NoProjectMarker)),
        71 => (71, Some(CanonicalExitCode::XnuNestedSeatbelt)),
        74 => (74, Some(CanonicalExitCode::ChecksumMismatch)),
        76 => (76, Some(CanonicalExitCode::IpcProtocolError)),
        77 => (77, Some(CanonicalExitCode::SandboxUnavailable)),
        78 => (78, Some(CanonicalExitCode::PolicyTamperDetected)),
        79 => (79, Some(CanonicalExitCode::SuppressionBypassRequiresApproval)),
        80 => (80, Some(CanonicalExitCode::HitlBypassReview)),
        81 => (81, Some(CanonicalExitCode::NeedsHumanIntervention)),
        other => {
            if stderr.contains("sandbox_apply: Operation not permitted") {
                (71, Some(CanonicalExitCode::XnuNestedSeatbelt))
            } else {
                let clamped = if (1..=255).contains(&other) {
                    other as u8
                } else {
                    1
                };
                (clamped, None)
            }
        }
    }
}

fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
    node_options: String,
    scip_output_path: PathBuf,
) -> SandboxExecOutcome {
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let code = CanonicalExitCode::SandboxUnavailable;
            return SandboxExecOutcome {
                exit_code: code.code(),
                canonical_error: Some(code),
                stdout: String::new(),
                stderr: format!("failed spawning SCIP sandbox process: {e}"),
                node_options,
                scip_output_path,
            };
        }
    };

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut p) = stdout_pipe.take() {
            let _ = (&mut p).take(2 * 1024 * 1024).read_to_string(&mut s);
        }
        s
    });
    let err_handle = thread::spawn(move || {
        let mut s = String::new();
        if let Some(mut p) = stderr_pipe.take() {
            let _ = (&mut p).take(2 * 1024 * 1024).read_to_string(&mut s);
        }
        s
    });

    let started = Instant::now();
    let status_opt = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let mut stderr = err_handle.join().unwrap_or_default();

    let Some(status) = status_opt else {
        let code = CanonicalExitCode::SandboxUnavailable;
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(&format!(
            "SCIP indexer timed out after {}s and was terminated",
            timeout.as_secs()
        ));
        return SandboxExecOutcome {
            exit_code: code.code(),
            canonical_error: Some(code),
            stdout,
            stderr,
            node_options,
            scip_output_path,
        };
    };

    let raw_code = status.code().unwrap_or(1);
    let (exit_code, mut canonical_error) = map_raw_exit_code(raw_code, &stderr);
    if canonical_error == Some(CanonicalExitCode::XnuNestedSeatbelt) {
        if !stderr.is_empty() && !stderr.ends_with('\n') {
            stderr.push('\n');
        }
        stderr.push_str(
            "XNU_NESTED_SEATBELT (EXIT:71): nested /usr/bin/sandbox-exec is blocked inside a sandboxed agent shell; invoke `cortex scip index` via unsandboxed `launchd` `cortex serve` over 0600 UDS.",
        );
    } else if canonical_error.is_none() && exit_code != EXIT_OK && stderr.contains("CORTEX_ERR_SANDBOX_UNAVAILABLE") {
        canonical_error = Some(CanonicalExitCode::SandboxUnavailable);
    }

    SandboxExecOutcome {
        exit_code,
        canonical_error,
        stdout,
        stderr,
        node_options,
        scip_output_path,
    }
}

#[derive(Debug, Clone)]
struct FlightEntry<T: Clone> {
    in_flight: bool,
    last_completed: Option<(Instant, T)>,
}

/// Per-workspace `singleflight` + `10s` debounce coordinator (`§4.1`, `§6.2`, `AC-04.2`).
pub struct WorkspaceScipCoordinator<T: Clone + Send + 'static> {
    debounce_window: Duration,
    table: Mutex<HashMap<PathBuf, FlightEntry<T>>>,
    cvar: Condvar,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlightResolution {
    ExecutedLeader,
    DeduplicatedSingleflight,
    DebouncedCached,
}

impl<T: Clone + Send + 'static> WorkspaceScipCoordinator<T> {
    pub fn new(debounce_window: Duration) -> Self {
        Self {
            debounce_window,
            table: Mutex::new(HashMap::new()),
            cvar: Condvar::new(),
        }
    }

    /// Execute `leader_fn` at most once concurrently per `canon_workspace` (`singleflight`),
    /// and reuse the last successful output within `debounce_window` unless `force` is `true`.
    pub fn execute_or_coalesce<F>(
        &self,
        canon_workspace: &Path,
        force: bool,
        should_cache: fn(&T) -> bool,
        leader_fn: F,
    ) -> Result<(T, FlightResolution), String>
    where
        F: FnOnce() -> Result<T, String>,
    {
        let key = canon_workspace.to_path_buf();
        let mut map = self
            .table
            .lock()
            .map_err(|_| "SCIP singleflight mutex poisoned".to_string())?;

        // 1. If a run for this workspace is already in flight, coalesce onto it (`singleflight`).
        if map.get(&key).is_some_and(|e| e.in_flight) {
            let prev_ts = map
                .get(&key)
                .and_then(|e| e.last_completed.as_ref().map(|(t, _)| *t));
            while map.get(&key).is_some_and(|e| e.in_flight) {
                map = self
                    .cvar
                    .wait(map)
                    .map_err(|_| "SCIP singleflight condvar poisoned".to_string())?;
            }
            if let Some((done_at, val)) = map.get(&key).and_then(|e| e.last_completed.clone()) {
                if prev_ts != Some(done_at) {
                    return Ok((val, FlightResolution::DeduplicatedSingleflight));
                }
            }
        }

        // 2. If not `force` and a cached completion is within `debounce_window`, return immediately.
        if !force {
            if let Some((done_at, val)) = map.get(&key).and_then(|e| e.last_completed.clone()) {
                if done_at.elapsed() < self.debounce_window {
                    return Ok((val, FlightResolution::DebouncedCached));
                }
            }
        }

        // 3. Become the singleflight leader for `key`.
        map.entry(key.clone())
            .and_modify(|e| e.in_flight = true)
            .or_insert(FlightEntry {
                in_flight: true,
                last_completed: None,
            });
        drop(map);

        let result = leader_fn();

        let mut map_after = self
            .table
            .lock()
            .map_err(|_| "SCIP singleflight mutex poisoned".to_string())?;
        if let Some(entry) = map_after.get_mut(&key) {
            entry.in_flight = false;
            if let Ok(ref ok_val) = result {
                if should_cache(ok_val) {
                    entry.last_completed = Some((Instant::now(), ok_val.clone()));
                }
            }
        }
        self.cvar.notify_all();
        drop(map_after);

        result.map(|v| (v, FlightResolution::ExecutedLeader))
    }
}

/// Resolve `HEAD` commit SHA in `workspace_root` (falling back to `"working-tree"` if unborn).
pub fn resolve_git_head_sha(workspace_root: &Path) -> String {
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["rev-parse", "HEAD"])
        .output()
    {
        if out.status.success() {
            let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !sha.is_empty() {
                return sha;
            }
        }
    }
    "working-tree".to_string()
}

pub struct ScipPipelineContext<'a> {
    pub engine: &'a CortexEngine,
    pub namespace: &'a str,
    pub sensitivity: cortex_core::Sensitivity,
    pub workspace_root: &'a Path,
    pub home_dir: &'a Path,
    pub cortex_home: &'a Path,
    pub seatbelt_profile_path: &'a Path,
    pub linux_sandbox_script_path: &'a Path,
    pub cache_watermarks: (u64, u64),
    pub coordinator: &'a WorkspaceScipCoordinator<RunScipResponse>,
    pub now_iso: &'a str,
    pub ci_env_is_true: bool,
    pub timeout: Duration,
}

/// Execute the full `AC-04.2` SCIP broker pipeline:
/// `singleflight` + `10s` debounce -> `8–10 GiB` LRU prune -> canonicalized shadow worktree ->
/// secret-protected OS sandbox (`Seatbelt` / `bwrap`) -> `validate_scip_relative_path` ingestion
/// into `cortex_code.sqlite`.
pub fn run_full_scip_pipeline(
    ctx: &ScipPipelineContext<'_>,
    req: &RunScipRequest,
) -> Result<RunScipResponse, String> {
    let canon_workspace = fs::canonicalize(ctx.workspace_root).map_err(|e| {
        format!(
            "failed canonicalizing workspace {}: {e}",
            ctx.workspace_root.display()
        )
    })?;

    let (mut resp, resolution) = ctx.coordinator.execute_or_coalesce(
        &canon_workspace,
        req.force,
        |r| r.exit_code == EXIT_OK,
        || execute_scip_leader(ctx, &canon_workspace, req),
    )?;

    match resolution {
        FlightResolution::ExecutedLeader => {}
        FlightResolution::DeduplicatedSingleflight => {
            resp.deduplicated_singleflight = true;
            resp.debounced_cached = false;
        }
        FlightResolution::DebouncedCached => {
            resp.debounced_cached = true;
            resp.deduplicated_singleflight = false;
        }
    }
    Ok(resp)
}

fn execute_scip_leader(
    ctx: &ScipPipelineContext<'_>,
    canon_workspace: &Path,
    req: &RunScipRequest,
) -> Result<RunScipResponse, String> {
    if let Err((code, msg)) =
        enforce_ci_ephemeral_gate(req.ci_ephemeral, req.offline, ctx.ci_env_is_true)
    {
        return Ok(RunScipResponse {
            status: "sandbox_unavailable".to_string(),
            exit_code: code.code(),
            deduplicated_singleflight: false,
            debounced_cached: false,
            ingested_symbols: 0,
            ingested_relations: 0,
            evicted_cache_entries: 0,
            cache_bytes_after: 0,
            node_options: recommended_node_options().to_string(),
            worktree_dir: String::new(),
            target_dir: String::new(),
            message: msg,
        });
    }

    let cache_root = ctx.cortex_home.join("scip-cache");
    let cache_paths = ensure_workspace_scip_cache_dirs(&cache_root, canon_workspace)
        .map_err(|e| format!("failed preparing SCIP cache dirs: {e}"))?;

    let (high_wm, target_wm) = ctx.cache_watermarks;
    let prune_report =
        prune_scip_cache_with_limits(&cache_root, high_wm, target_wm, Some(&cache_paths.ws_hash))
            .map_err(|e| format!("SCIP LRU cache prune failed: {e}"))?;

    let commit_sha = resolve_git_head_sha(canon_workspace);

    // Direct workspace-relative SCIP fixture / artifact ingestion (`validate_scip_relative_path`).
    if let Some(rel_scip) = req
        .scip_relative_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_scip_relative_path(rel_scip)
            .map_err(|e| format!("PermissionDenied: invalid scip_relative_path '{rel_scip}': {e}"))?;
        let full_scip_path = canon_workspace.join(rel_scip);
        let verified_scip_path =
            verify_scip_regular_file_within_root(&full_scip_path, canon_workspace)
                .map_err(|e| format!("PermissionDenied: {e}"))?;
        let summary = ctx
            .engine
            .ingest_scip_file_for_namespace(
                ctx.namespace,
                ctx.sensitivity,
                &verified_scip_path,
                &commit_sha,
                ctx.now_iso,
            )
            .map_err(|e| format!("SCIP ingestion failed: {e}"))?;
        let cache_bytes_after =
            scan_directory_bytes(&cache_root).unwrap_or(prune_report.final_bytes);

        return Ok(RunScipResponse {
            status: "ok".to_string(),
            exit_code: EXIT_OK,
            deduplicated_singleflight: false,
            debounced_cached: false,
            ingested_symbols: summary.symbols_upserted,
            ingested_relations: summary.relationships_upserted,
            evicted_cache_entries: prune_report.evicted_ws_hashes.len(),
            cache_bytes_after,
            node_options: recommended_node_options().to_string(),
            worktree_dir: canon_workspace.to_string_lossy().into_owned(),
            target_dir: cache_paths.target_dir.to_string_lossy().into_owned(),
            message: format!(
                "ingested {} document(s), {} symbol(s), {} relation(s) from {}",
                summary.documents_ingested,
                summary.symbols_upserted,
                summary.relationships_upserted,
                rel_scip
            ),
        });
    }

    let dirs = CanonicalScipDirs::prepare(canon_workspace, ctx.cortex_home, ctx.home_dir)
        .map_err(|e| format!("failed canonicalizing SCIP directories: {e}"))?;

    let (lock_changed, lock_digest) =
        check_lockfiles_changed(canon_workspace, &cache_paths.ws_cache_dir)
            .unwrap_or_else(|_| (true, compute_workspace_lockfile_digest(canon_workspace)));

    let mut copied_files = 0usize;
    sync_dir_nofollow(
        canon_workspace,
        &dirs.canon_worktree,
        &dirs.canon_worktree,
        true,
        lock_changed,
        &mut copied_files,
    )
    .map_err(|e| format!("shadow worktree staging failed: {e}"))?;
    let _ = record_cached_lockfiles_digest(&cache_paths.ws_cache_dir, &lock_digest);

    let outcome = execute_platform_sandboxed_scip(&SandboxExecParams {
        dirs: dirs.clone(),
        seatbelt_profile_path: ctx.seatbelt_profile_path.to_path_buf(),
        linux_sandbox_script_path: ctx.linux_sandbox_script_path.to_path_buf(),
        custom_cmd: req.custom_cmd.clone(),
        offline: req.offline,
        ci_ephemeral: req.ci_ephemeral,
        ci_env_is_true: ctx.ci_env_is_true,
        timeout: ctx.timeout,
    });

    if outcome.exit_code != EXIT_OK {
        dirs.cleanup_ephemeral_tmp();
        let cache_bytes_after =
            scan_directory_bytes(&cache_root).unwrap_or(prune_report.final_bytes);
        let msg = if outcome.stderr.trim().is_empty() {
            outcome.stdout.trim().to_string()
        } else {
            outcome.stderr.trim().to_string()
        };
        return Ok(RunScipResponse {
            status: "sandbox_failed".to_string(),
            exit_code: outcome.exit_code,
            deduplicated_singleflight: false,
            debounced_cached: false,
            ingested_symbols: 0,
            ingested_relations: 0,
            evicted_cache_entries: prune_report.evicted_ws_hashes.len(),
            cache_bytes_after,
            node_options: outcome.node_options,
            worktree_dir: dirs.canon_worktree.to_string_lossy().into_owned(),
            target_dir: dirs.canon_target.to_string_lossy().into_owned(),
            message: msg,
        });
    }

    let mut ingested_symbols = 0usize;
    let mut ingested_relations = 0usize;
    match fs::symlink_metadata(&outcome.scip_output_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            dirs.cleanup_ephemeral_tmp();
        }
        Err(e) => {
            dirs.cleanup_ephemeral_tmp();
            return Err(format!("SCIP output metadata error: {e}"));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                dirs.cleanup_ephemeral_tmp();
                return Err(
                    "PermissionDenied: refusing symlink or non-regular sandboxed SCIP output"
                        .to_string(),
                );
            }
            let verified_out = match verify_scip_regular_file_within_root(
                &outcome.scip_output_path,
                &dirs.canon_tmp,
            ) {
                Ok(p) => p,
                Err(e) => {
                    dirs.cleanup_ephemeral_tmp();
                    return Err(format!("PermissionDenied: {e}"));
                }
            };
            let ingest_res = ctx
                .engine
                .ingest_scip_file_for_namespace(
                    ctx.namespace,
                    ctx.sensitivity,
                    &verified_out,
                    &commit_sha,
                    ctx.now_iso,
                );
            dirs.cleanup_ephemeral_tmp();
            let summary = ingest_res.map_err(|e| format!("SCIP output ingestion rejected: {e}"))?;
            ingested_symbols = summary.symbols_upserted;
            ingested_relations = summary.relationships_upserted;
        }
    }

    let cache_bytes_after = scan_directory_bytes(&cache_root).unwrap_or(prune_report.final_bytes);
    Ok(RunScipResponse {
        status: "ok".to_string(),
        exit_code: EXIT_OK,
        deduplicated_singleflight: false,
        debounced_cached: false,
        ingested_symbols,
        ingested_relations,
        evicted_cache_entries: prune_report.evicted_ws_hashes.len(),
        cache_bytes_after,
        node_options: outcome.node_options,
        worktree_dir: dirs.canon_worktree.to_string_lossy().into_owned(),
        target_dir: dirs.canon_target.to_string_lossy().into_owned(),
        message: format!(
            "SCIP sandbox completed (staged_files={copied_files}, symbols={ingested_symbols}, relations={ingested_relations})"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn ci_ephemeral_gate_enforces_ci_and_offline_fail_closed() {
        let err_workstation = enforce_ci_ephemeral_gate(true, true, false).unwrap_err();
        assert_eq!(err_workstation.0, CanonicalExitCode::SandboxUnavailable);
        assert_eq!(err_workstation.0.code(), 77);

        let err_online = enforce_ci_ephemeral_gate(true, false, true).unwrap_err();
        assert_eq!(err_online.0, CanonicalExitCode::SandboxUnavailable);
        assert_eq!(err_online.0.code(), 77);

        assert!(enforce_ci_ephemeral_gate(true, true, true).is_ok());
        assert!(enforce_ci_ephemeral_gate(false, false, false).is_ok());
    }

    #[test]
    fn singleflight_and_debounce_coalesce_concurrent_and_rapid_calls() {
        let coord = Arc::new(WorkspaceScipCoordinator::<usize>::new(Duration::from_secs(10)));
        let runs = Arc::new(AtomicUsize::new(0));
        let ws = PathBuf::from("/tmp/cx3-singleflight-ws");

        let mut handles = Vec::new();
        for _ in 0..4 {
            let c = Arc::clone(&coord);
            let r = Arc::clone(&runs);
            let w = ws.clone();
            handles.push(thread::spawn(move || {
                c.execute_or_coalesce(&w, false, |_| true, move || {
                    thread::sleep(Duration::from_millis(60));
                    Ok(r.fetch_add(1, Ordering::SeqCst) + 1)
                })
                .unwrap()
            }));
        }

        let mut leader_count = 0usize;
        let mut coalesced_count = 0usize;
        for h in handles {
            let (val, res) = h.join().unwrap();
            assert_eq!(val, 1);
            match res {
                FlightResolution::ExecutedLeader => leader_count += 1,
                FlightResolution::DeduplicatedSingleflight | FlightResolution::DebouncedCached => {
                    coalesced_count += 1
                }
            }
        }
        assert_eq!(leader_count, 1);
        assert_eq!(coalesced_count, 3);
        assert_eq!(runs.load(Ordering::SeqCst), 1);

        // Follow-up within 10s without `force` hits debounce cache (`runs` stays 1).
        let (val2, res2) = coord
            .execute_or_coalesce(&ws, false, |_| true, || Ok(99))
            .unwrap();
        assert_eq!(val2, 1);
        assert_eq!(res2, FlightResolution::DebouncedCached);

        // `force = true` bypasses debounce (`runs` advances to 2).
        let (val3, res3) = coord
            .execute_or_coalesce(&ws, true, |_| true, || {
                Ok(runs.fetch_add(1, Ordering::SeqCst) + 1)
            })
            .unwrap();
        assert_eq!(val3, 2);
        assert_eq!(res3, FlightResolution::ExecutedLeader);
    }
}
