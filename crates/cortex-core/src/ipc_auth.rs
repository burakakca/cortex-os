//! Hardened Git capability token path resolution, SCIP relative path validation,
//! fail-closed egress mode selection, and `HELLO` handshake verification (`AC-01.4`).

use crate::schema::CORTEX_SCHEMA_VERSION;
use crate::tensor::active_quant_profile_id;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const MAX_GITFILE_BYTES: usize = 4096;
const MAX_GITCONFIG_BYTES: usize = 65536;
const MAX_TOKEN_FILE_BYTES: usize = 256;

fn current_euid() -> u32 {
    // SAFETY: POSIX `geteuid(2)` is thread-safe, takes no arguments, and cannot fail.
    unsafe { libc::geteuid() }
}

fn read_regular_nofollow_bounded(path: &Path, max_bytes: usize) -> io::Result<String> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "refusing non-regular git metadata file (FIFO/socket/device)",
        ));
    }
    if meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "git metadata file exceeds size limit",
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "git metadata read exceeded size limit",
        ));
    }
    String::from_utf8(buf)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 git metadata file"))
}

fn parse_core_worktree(cfg_raw: &str) -> Option<&str> {
    let mut in_core = false;
    for raw_line in cfg_raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            in_core = sec.eq_ignore_ascii_case("core");
            continue;
        }
        if in_core {
            if let Some(val) = line
                .strip_prefix("worktree")
                .and_then(|rest| rest.trim_start().strip_prefix('='))
            {
                let trimmed = val.trim();
                let unquoted = trimmed
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(trimmed);
                return Some(unquoted);
            }
        }
    }
    None
}

fn verify_submodule_binding(repo_root: &Path, canon_git_dir: &Path) -> io::Result<()> {
    let is_nested_under_ancestor = repo_root.ancestors().skip(1).any(|anc| {
        let anc_dot_git = anc.join(".git");
        let Ok(anc_meta) = fs::symlink_metadata(&anc_dot_git) else {
            return false;
        };
        if anc_meta.file_type().is_symlink() || !anc_meta.is_dir() {
            return false;
        }
        match fs::canonicalize(anc_dot_git.join("modules")) {
            Ok(canon_mods) => {
                canon_git_dir.starts_with(&canon_mods) && canon_git_dir != canon_mods
            }
            Err(_) => false,
        }
    });
    if !is_nested_under_ancestor {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cross-repo gitdir redirection rejected (outside ancestor .git/modules)",
        ));
    }

    let cfg_path = canon_git_dir.join("config");
    let cfg_meta = fs::symlink_metadata(&cfg_path).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "missing gitdir back-pointer and submodule config",
        )
    })?;
    if cfg_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "submodule config must not be a symlink",
        ));
    }
    let cfg_raw = read_regular_nofollow_bounded(&cfg_path, MAX_GITCONFIG_BYTES)?;
    let wt_raw = parse_core_worktree(&cfg_raw).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unanchored gitdir redirection rejected (missing [core].worktree)",
        )
    })?;
    let wt_path = Path::new(wt_raw);
    let wt_joined = if wt_path.is_absolute() {
        wt_path.to_path_buf()
    } else {
        canon_git_dir.join(wt_path)
    };
    if fs::canonicalize(wt_joined)? != repo_root {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "cross-repo submodule worktree mismatch rejected",
        ));
    }
    Ok(())
}

/// Internal resolver parameterized by `expected_euid` so unit tests can deterministically
/// exercise UID mismatch rejection without root privileges.
pub fn resolve_cortex_git_token_path_with_euid(
    start_dir: &Path,
    expected_euid: u32,
) -> io::Result<(PathBuf, PathBuf)> {
    let start_meta = fs::symlink_metadata(start_dir)?;
    if !start_meta.is_dir() && !start_meta.file_type().is_symlink() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "start_dir must resolve to a directory",
        ));
    }
    let mut cursor = fs::canonicalize(start_dir)?;

    loop {
        let dot_git = cursor.join(".git");
        match fs::symlink_metadata(&dot_git) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !cursor.pop() {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "no .git directory or gitfile found while walking ancestors",
                    ));
                }
                continue;
            }
            Err(e) => return Err(e),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        ".git entry must not be a symlink",
                    ));
                }

                let common_git_dir = if meta.is_dir() {
                    fs::canonicalize(&dot_git)?
                } else if meta.is_file() {
                    let raw = read_regular_nofollow_bounded(&dot_git, MAX_GITFILE_BYTES)?;
                    let target_raw = raw
                        .lines()
                        .next()
                        .and_then(|l| l.strip_prefix("gitdir:"))
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            io::Error::new(io::ErrorKind::InvalidData, "invalid .git gitdir line")
                        })?;
                    let candidate = if Path::new(target_raw).is_absolute() {
                        PathBuf::from(target_raw)
                    } else {
                        cursor.join(target_raw)
                    };
                    let canon_git_dir = fs::canonicalize(&candidate)?;
                    let expected_dot_git = fs::canonicalize(&dot_git)?;

                    let back_pointer = canon_git_dir.join("gitdir");
                    match fs::symlink_metadata(&back_pointer) {
                        Ok(bp_meta) => {
                            if bp_meta.file_type().is_symlink() {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "gitdir back-pointer symlink rejected",
                                ));
                            }
                            let back_raw =
                                read_regular_nofollow_bounded(&back_pointer, MAX_GITFILE_BYTES)?;
                            let bp_path = Path::new(back_raw.trim());
                            let resolved_bp = if bp_path.is_absolute() {
                                bp_path.to_path_buf()
                            } else {
                                canon_git_dir.join(bp_path)
                            };
                            if fs::canonicalize(resolved_bp)? != expected_dot_git {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "cross-repo gitdir redirection rejected (back-pointer mismatch)",
                                ));
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            verify_submodule_binding(&cursor, &canon_git_dir)?;
                        }
                        Err(e) => return Err(e),
                    }

                    let commondir_file = canon_git_dir.join("commondir");
                    match fs::symlink_metadata(&commondir_file) {
                        Ok(cm_meta) => {
                            if cm_meta.file_type().is_symlink() {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "commondir symlink rejected",
                                ));
                            }
                            let rel =
                                read_regular_nofollow_bounded(&commondir_file, MAX_GITFILE_BYTES)?;
                            let rel_path = Path::new(rel.trim());
                            let joined = if rel_path.is_absolute() {
                                rel_path.to_path_buf()
                            } else {
                                canon_git_dir.join(rel_path)
                            };
                            let resolved_common = fs::canonicalize(joined)?;
                            if !canon_git_dir.starts_with(&resolved_common) {
                                return Err(io::Error::new(
                                    io::ErrorKind::PermissionDenied,
                                    "cross-repo commondir redirection rejected",
                                ));
                            }
                            resolved_common
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => canon_git_dir,
                        Err(e) => return Err(e),
                    }
                } else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "non-regular .git entry rejected without parent traversal",
                    ));
                };

                if fs::metadata(&common_git_dir)?.uid() != expected_euid {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "common git directory is not owned by current user UID",
                    ));
                }

                return Ok((cursor, common_git_dir.join("cortex").join("ws_cap.token")));
            }
        }
    }
}

/// Resolve `(canonical_repo_root, ws_cap_token_path)` across main repos, subdirectories,
/// linked `git worktree`s (`commondir`), and genuine `.git/modules/...` submodules.
pub fn resolve_cortex_git_token_path(start_dir: &Path) -> io::Result<(PathBuf, PathBuf)> {
    resolve_cortex_git_token_path_with_euid(start_dir, current_euid())
}

/// Reject traversal (`..`), absolute paths, NUL, backslashes (`\`), and `> 1024`-byte paths
/// to match `cortex_code.sqlite` (`scip_symbols.file_path` CHECK constraints) 1:1.
pub fn validate_scip_relative_path(raw_rel_path: &str) -> Result<PathBuf, &'static str> {
    if raw_rel_path.is_empty()
        || raw_rel_path.len() > 1024
        || raw_rel_path.contains('\0')
        || raw_rel_path.contains('\\')
    {
        return Err("SCIP path empty, >1024 bytes, or contains NUL/backslash");
    }
    let p = Path::new(raw_rel_path);
    if p.is_absolute() {
        return Err("SCIP relative_path must not be absolute");
    }
    for comp in p.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err("SCIP relative_path traversal (..) rejected");
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(p.to_path_buf())
}

/// Fail-closed client `egress_mode` resolver (§5.3 & §5.4).
/// Defaults to `"cloud_llm"` whenever unset, empty, unrecognized, or `local_endpoint_verified == false`.
#[inline]
pub fn resolve_client_egress_mode(
    env_val: Option<&str>,
    local_endpoint_verified: bool,
) -> &'static str {
    match env_val.map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("strictly_local") && local_endpoint_verified => {
            "strictly_local"
        }
        _ => "cloud_llm",
    }
}

/// Constant-time byte slice equality check for capability tokens and MACs.
#[inline]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Read random bytes from OS `/dev/urandom` using `O_NOFOLLOW`.
pub fn fill_os_csprng_bytes(out: &mut [u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.read(true).custom_flags(libc::O_NOFOLLOW);
    let mut urandom = opts.open("/dev/urandom")?;
    urandom.read_exact(out)
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Read an existing `0600` `ws_cap.token` safely (`O_NOFOLLOW | O_NONBLOCK` + UID check).
pub fn read_ws_cap_token(token_path: &Path) -> io::Result<String> {
    let euid = current_euid();
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(token_path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws_cap.token must be a regular file",
        ));
    }
    if meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ws_cap.token UID mismatch",
        ));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "ws_cap.token must have 0600 permissions",
        ));
    }
    if meta.len() > MAX_TOKEN_FILE_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws_cap.token exceeds max length",
        ));
    }
    let mut raw = String::new();
    file.read_to_string(&mut raw)?;
    let trimmed = raw.trim();
    if trimmed.len() < 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws_cap.token must be >= 64 hex characters (32 bytes)",
        ));
    }
    Ok(trimmed.to_string())
}

/// Resolve `(canonical_repo_root, token_path)` and provision `<commondir>/cortex/ws_cap.token` (`0600`)
/// with a 32-byte (`64`-hex) OS CSPRNG capability token if not yet created.
pub fn ensure_ws_cap_token(start_dir: &Path) -> io::Result<(PathBuf, PathBuf, String)> {
    let (repo_root, token_path) = resolve_cortex_git_token_path(start_dir)?;
    if let Ok(existing) = read_ws_cap_token(&token_path) {
        return Ok((repo_root, token_path, existing));
    }

    let cortex_dir = token_path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "ws_cap.token missing parent")
    })?;
    if let Ok(dir_meta) = fs::symlink_metadata(cortex_dir) {
        if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                ".git/cortex must be a real directory",
            ));
        }
    } else {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(cortex_dir)?;
    }
    fs::set_permissions(cortex_dir, fs::Permissions::from_mode(0o700))?;

    let mut rand_bytes = [0u8; 32];
    fill_os_csprng_bytes(&mut rand_bytes)?;
    let hex_token = encode_hex_lower(&rand_bytes);

    let tmp_path = cortex_dir.join(format!("ws_cap.token.tmp.{}", std::process::id()));
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(hex_token.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &token_path)?;
    if let Ok(dir_f) = File::open(cortex_dir) {
        let _ = dir_f.sync_all();
    }

    let verified = read_ws_cap_token(&token_path)?;
    Ok((repo_root, token_path, verified))
}

/// Canonical `HELLO` handshake frame sent by MCP/CLI/hook clients over `0600` UDS (§5.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloHandshake {
    pub version: String,
    pub build_hash: String,
    pub schema_version: String,
    pub model_id: String,
    pub canonical_workspace_root: String,
    pub ws_cap_token: String,
    pub egress_mode: Option<String>,
    pub origin_trace_id: Option<String>,
}

/// Verified session context returned after `HELLO` validation succeeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSession {
    pub canonical_workspace_root: PathBuf,
    pub effective_egress_mode: &'static str,
    pub origin_trace_id: Option<String>,
}

impl VerifiedSession {
    /// Subagent sessions carrying `origin_trace_id` are forbidden from invoking `cortex_teach_rule`.
    pub fn can_teach_rule(&self) -> bool {
        self.origin_trace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
    }
}

/// Server-side `HELLO` handshake verifier enforcing exact protocol invariants and fail-closed `"cloud_llm"`.
pub fn verify_hello_handshake(
    hello: &HelloHandshake,
    expected_version: &str,
    expected_build_hash: &str,
    local_endpoint_verified: bool,
) -> io::Result<VerifiedSession> {
    if hello.version != expected_version {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "HELLO version mismatch: got {}, expected {}",
                hello.version, expected_version
            ),
        ));
    }
    if !constant_time_eq(hello.build_hash.as_bytes(), expected_build_hash.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HELLO build_hash mismatch",
        ));
    }
    if hello.schema_version != CORTEX_SCHEMA_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "HELLO schema_version mismatch: got {}, expected {}",
                hello.schema_version, CORTEX_SCHEMA_VERSION
            ),
        ));
    }
    let expected_model = active_quant_profile_id();
    if hello.model_id != expected_model {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "HELLO model_id mismatch: got {}, expected {}",
                hello.model_id, expected_model
            ),
        ));
    }

    let ws_path = Path::new(&hello.canonical_workspace_root);
    let (resolved_root, token_path) = resolve_cortex_git_token_path(ws_path)?;
    if resolved_root != ws_path {
        let canon_input = fs::canonicalize(ws_path)?;
        if resolved_root != canon_input {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HELLO canonical_workspace_root does not match resolved repository root",
            ));
        }
    }

    let disk_token = read_ws_cap_token(&token_path)?;
    if !constant_time_eq(hello.ws_cap_token.trim().as_bytes(), disk_token.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "HELLO ws_cap_token verification failed",
        ));
    }

    let effective_egress_mode =
        resolve_client_egress_mode(hello.egress_mode.as_deref(), local_endpoint_verified);

    Ok(VerifiedSession {
        canonical_workspace_root: resolved_root,
        effective_egress_mode,
        origin_trace_id: hello
            .origin_trace_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
    })
}
