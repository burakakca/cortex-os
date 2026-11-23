//! Shared workspace, `$CORTEX_HOME`, logical namespace (`D5`), `CortexEngine`, and `O_NOFOLLOW`
//! file/stdin helpers for `cortex` CLI command handlers.

#![forbid(unsafe_code)]

use crate::exit_codes::CanonicalExitCode;
use crate::ipc::{
    ensure_ws_cap_token_at_path, normalize_constitution_project_namespace,
    workspace_namespace_from_token_path,
};
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use cortex_core::{Constitution, CortexEngine};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub fn resolve_workspace_or_cwd(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit {
        Some(p) => Ok(p),
        None => std::env::current_dir().map_err(|e| format!("failed to read current_dir: {e}")),
    }
}

pub fn resolve_home_dir_opt() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

pub fn resolve_cortex_home_dir() -> PathBuf {
    if let Some(ch) = std::env::var_os("CORTEX_HOME") {
        if !ch.is_empty() {
            return PathBuf::from(ch);
        }
    }
    if let Some(home) = resolve_home_dir_opt() {
        return home.join(".cortex");
    }
    PathBuf::from("/tmp/.cortex")
}

pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

pub fn check_not_shallow_repo(workspace: &Path) -> Result<(), CanonicalExitCode> {
    if workspace.join(".git").join("shallow").exists() {
        eprintln!(
            "{}: shallow repository detected (.git/shallow present); run `git fetch --unshallow`",
            CanonicalExitCode::ShallowRepoOrUsage.symbol()
        );
        return Err(CanonicalExitCode::ShallowRepoOrUsage);
    }
    Ok(())
}

/// Resolve logical workspace namespace honoring `constitution.project_id` (`D5`) if present,
/// otherwise `<common_git_dir>/cortex/ws_cap.token` (`ws:<blake3>`), or canonical path digest.
pub fn resolve_workspace_namespace(workspace: &Path, explicit_ns: Option<&str>) -> String {
    if let Some(ns) = explicit_ns.map(str::trim).filter(|s| !s.is_empty()) {
        return ns.to_string();
    }
    if let Ok((doc, true)) = Constitution::load_from_workspace(workspace) {
        if let Some(ref pid) = doc.project_id {
            if let Some(logical) = normalize_constitution_project_namespace(pid) {
                return logical;
            }
        }
    }
    if let Ok((_canon_root, token_path)) = resolve_cortex_git_token_path(workspace) {
        let _ = ensure_ws_cap_token_at_path(&token_path);
        if let Ok(bound) = workspace_namespace_from_token_path(&token_path) {
            return bound;
        }
    }
    let canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-ws-fallback-v3.3:");
    hasher.update(canon.to_string_lossy().as_bytes());
    let hex = hasher.finalize().to_hex();
    format!("ws:{}", &hex.as_str()[..32])
}

pub fn resolve_cortex_db_path(explicit_db: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit_db {
        Some(p) => {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = ensure_private_dir(parent);
                }
            }
            Ok(p)
        }
        None => {
            let home = resolve_cortex_home_dir();
            ensure_private_dir(&home)
                .map_err(|e| format!("failed creating {}: {e}", home.display()))?;
            Ok(home.join("cortex.sqlite"))
        }
    }
}

pub fn open_local_cli_engine(explicit_db: Option<PathBuf>) -> Result<CortexEngine, String> {
    open_local_cli_engine_with_code_db(explicit_db, None)
}

pub fn open_local_cli_engine_with_code_db(
    explicit_db: Option<PathBuf>,
    explicit_code_db: Option<PathBuf>,
) -> Result<CortexEngine, String> {
    let db_path = resolve_cortex_db_path(explicit_db)?;
    let parent_dir = db_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_cortex_home_dir);
    let code_db_path = match explicit_code_db {
        Some(cp) => {
            if let Some(parent) = cp.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = ensure_private_dir(parent);
                }
            }
            cp
        }
        None => parent_dir.join("cortex_code.sqlite"),
    };
    let snap_path = parent_dir.join("snapshot.bin");
    let snap_key_path = parent_dir.join("snapshot.key");

    CortexEngine::open(
        &db_path,
        Some(&code_db_path),
        Some(&snap_path),
        Some(&snap_key_path),
        4,
    )
    .map_err(|e| format!("failed opening CortexEngine at {}: {e}", db_path.display()))
}

pub fn read_nofollow_utf8_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("metadata failed on {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{} exceeds maximum size {} bytes",
            path.display(),
            max_bytes
        ));
    }
    let mut s = String::new();
    (&mut f)
        .take(max_bytes + 1)
        .read_to_string(&mut s)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    Ok(s)
}

pub fn read_nofollow_utf8_with_tamper_code(
    path: &Path,
    max_bytes: u64,
) -> Result<String, (ExitCode, String)> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err((
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked input `{}`",
                path.display()
            ),
        ));
    }
    read_nofollow_utf8_bounded(path, max_bytes).map_err(|e| {
        if e.contains("Symbolic link loop")
            || e.contains("Too many levels of symbolic links")
            || e.contains("not a regular file")
            || e.contains("Permission denied")
        {
            (
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!("POLICY_TAMPER_DETECTED: {e}"),
            )
        } else {
            (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), e)
        }
    })
}

pub const MAX_HOOK_STDIN_BYTES: usize = 512 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum StdinJsonRead {
    Ok(Value),
    Empty,
    OversizedOrMalformed(String),
}

pub fn parse_bounded_stdin_json(mut reader: impl Read) -> StdinJsonRead {
    let mut buf = Vec::new();
    if let Err(e) = reader
        .by_ref()
        .take((MAX_HOOK_STDIN_BYTES as u64) + 1)
        .read_to_end(&mut buf)
    {
        return StdinJsonRead::OversizedOrMalformed(format!("failed reading hook stdin: {e}"));
    }
    if buf.len() > MAX_HOOK_STDIN_BYTES {
        return StdinJsonRead::OversizedOrMalformed(format!(
            "hook stdin payload exceeded {MAX_HOOK_STDIN_BYTES}-byte limit"
        ));
    }
    let Ok(raw) = String::from_utf8(buf) else {
        return StdinJsonRead::OversizedOrMalformed(
            "hook stdin payload is not valid UTF-8".to_string(),
        );
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return StdinJsonRead::Empty;
    }
    match serde_json::from_str::<Value>(trimmed) {
        Ok(v) => StdinJsonRead::Ok(v),
        Err(e) => StdinJsonRead::OversizedOrMalformed(format!("malformed hook stdin JSON: {e}")),
    }
}

pub fn read_stdin_json_checked() -> StdinJsonRead {
    parse_bounded_stdin_json(io::stdin())
}

pub fn read_stdin_json_value() -> Value {
    match read_stdin_json_checked() {
        StdinJsonRead::Ok(v) => v,
        StdinJsonRead::Empty | StdinJsonRead::OversizedOrMalformed(_) => json!({}),
    }
}