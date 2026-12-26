//! Shared `O_NOFOLLOW` bounded file reads, JSON CLI error rendering, and bounded hook stdin
//! parsing helpers re-exported from [`super::common`].

#![forbid(unsafe_code)]

use crate::exit_codes::CanonicalExitCode;
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::ExitCode;

pub(super) fn validate_explicit_sqlite_path(path: &Path, label: &str) -> Result<(), String> {
    let raw = path.to_string_lossy();
    if path.as_os_str().is_empty()
        || raw.contains('\0')
        || raw.eq_ignore_ascii_case(":memory:")
        || path.file_name().is_none()
    {
        return Err(format!(
            "invalid {label} path `{}`: must be a regular file path",
            path.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked {label} path `{}`",
                path.display()
            ));
        }
        if meta.is_dir() {
            return Err(format!(
                "invalid {label} path `{}`: path is a directory",
                path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing non-regular {label} path `{}`",
                path.display()
            ));
        }
    }
    Ok(())
}

pub(crate) fn check_sqlite_sidecars_not_symlinks(db_path: &Path) -> Result<(), String> {
    let base = db_path.as_os_str().to_os_string();
    for suffix in ["-wal", "-shm"] {
        let mut s = base.clone();
        s.push(suffix);
        let sidecar = std::path::PathBuf::from(s);
        match fs::symlink_metadata(&sidecar) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: SQLite sidecar `{}` is a symlink",
                    sidecar.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: failed inspecting SQLite sidecar `{}`: {e}",
                    sidecar.display()
                ));
            }
        }
    }
    Ok(())
}

pub(crate) fn emit_cli_json_error(
    exit_code: CanonicalExitCode,
    error_code: Option<&str>,
    message: &str,
) {
    crate::fmt::emit_cli_json_error(exit_code, error_code, message);
}

pub fn read_nofollow_utf8_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    cortex_core::fs_safe::read_to_string_nofollow(path, max_bytes as usize)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))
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
            || e.contains("non-regular")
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
