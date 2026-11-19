//! Shared `O_NOFOLLOW | O_NONBLOCK` filesystem and command-verification primitives for
//! CORTEX-OS multi-harness bootstrap generators and `DOC-08` layout verifiers.

#![forbid(unsafe_code)]

use serde_json::Value;
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};

#[cfg(target_os = "macos")]
pub const HARNESS_O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "macos")]
pub const HARNESS_O_NONBLOCK: i32 = 0x0004;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub const HARNESS_O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub const HARNESS_O_NOFOLLOW: i32 = 0o100_000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
pub const HARNESS_O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
#[cfg(target_os = "linux")]
pub const HARNESS_O_NONBLOCK: i32 = 0o4_000;

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub const HARNESS_O_NOFOLLOW: i32 = libc::O_NOFOLLOW;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub const HARNESS_O_NONBLOCK: i32 = libc::O_NONBLOCK;

/// Ensure `dir` and all missing parents exist as real (`!is_symlink`) directories (`0755`).
pub fn ensure_real_dir(dir: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink or non-directory path: {}", dir.display()),
            ));
        }
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            ensure_real_dir(parent)?;
        } else if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlink parent directory: {}", parent.display()),
                ));
            }
        }
    }
    fs::DirBuilder::new().mode(0o755).create(dir)
}

/// Write `content` to a regular file (`0644`) using `O_NOFOLLOW`, rejecting symlinks.
pub fn write_regular_nofollow(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_real_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to write non-regular file: {}", path.display()),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(HARNESS_O_NOFOLLOW);
    let mut f = opts.open(path)?;
    f.write_all(content)?;
    f.sync_all()
}

/// Serialize `val` as pretty UTF-8 JSON terminated with `\n`.
pub fn serialize_pretty_json(val: &Value) -> io::Result<Vec<u8>> {
    let mut s = serde_json::to_string_pretty(val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    s.push('\n');
    Ok(s.into_bytes())
}

/// Read a bounded regular UTF-8 file via `O_NOFOLLOW | O_NONBLOCK` for `DOC-08` / `DOC-09`.
pub fn read_regular_utf8_nofollow(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("DOC-08 failed reading {label}: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 refusing symlinked `{}`",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 `{}` is not a regular file",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!("DOC-08 {label} exceeds {max_bytes}-byte limit"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("DOC-08 failed opening {label}: {e}"))?;
    let mut raw = String::new();
    file.take(max_bytes + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("DOC-08 failed reading UTF-8 from {label}: {e}"))?;
    if raw.len() as u64 > max_bytes {
        return Err(format!("DOC-08 {label} exceeds {max_bytes}-byte limit"));
    }
    Ok(raw)
}

/// Verify a chain of relative directory segments under `workspace_root` with `lstat`.
/// Returns `Ok(false)` when a segment does not exist, or `Err` if any segment is a symlink/file.
pub fn verify_dir_chain_nofollow(
    workspace_root: &Path,
    rel_segments: &[&str],
) -> Result<bool, String> {
    let mut cur = workspace_root.to_path_buf();
    for seg in rel_segments {
        cur.push(seg);
        let rel_disp = rel_segments.join("/");
        match fs::symlink_metadata(&cur) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(format!("DOC-08 lstat `{rel_disp}` failed: {e}")),
            Ok(m) if m.file_type().is_symlink() => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: DOC-08 `{}` is a symlink",
                    cur.display()
                ));
            }
            Ok(m) if !m.file_type().is_dir() => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: DOC-08 `{}` must be a directory",
                    cur.display()
                ));
            }
            Ok(_) => {}
        }
    }
    Ok(true)
}

/// Verify a `cortex` command binary specification (`"cortex"` or a pinned `/.../cortex` executable).
pub fn verify_cortex_bin_spec(bin_spec: &str) -> Result<(), String> {
    if bin_spec == "cortex" {
        return Ok(());
    }
    let p = Path::new(bin_spec);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || p.file_name() != Some(OsStr::new("cortex"))
    {
        return Err(format!(
            "DOC-08 invalid cortex command `{bin_spec}` (expected \"cortex\" or absolute `/.../cortex`)"
        ));
    }
    let meta = fs::symlink_metadata(p).map_err(|e| {
        format!(
            "DOC-08 pinned cortex binary `{bin_spec}` is missing or unreadable: {e}"
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 pinned cortex binary `{bin_spec}` must be a non-symlink regular file"
        ));
    }
    if (meta.permissions().mode() & 0o111) == 0 {
        return Err(format!(
            "DOC-08 pinned cortex binary `{bin_spec}` is not executable (mode {:04o})",
            meta.permissions().mode() & 0o777
        ));
    }
    Ok(())
}

/// Check whether `path` exists as a non-symlink regular file (`Ok(true)`), is absent (`Ok(false)`),
/// or is a symlink/non-regular file (`Err("POLICY_TAMPER_DETECTED: ...")`).
pub fn check_optional_regular_file_nofollow(path: &Path, label: &str) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("DOC-08 lstat `{label}` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 `{label}` must be a non-symlink regular file"
        )),
        Ok(_) => Ok(true),
    }
}

/// Verify that `cmd_str` invokes `<cortex_bin> <expected_subargs>` directly or via the
/// canonical `--oss-contributor` POSIX `sh -c` advisory wrapper.
pub fn verify_hook_command_str(cmd_str: &str, expected_subargs: &str) -> bool {
    let trimmed = cmd_str.trim();
    if let Some(prefix) = trimmed.strip_suffix(expected_subargs) {
        let bin_part = prefix.trim();
        let unquoted = bin_part
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .or_else(|| bin_part.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
            .unwrap_or(bin_part);
        if verify_cortex_bin_spec(unquoted).is_ok() {
            return true;
        }
    }
    if trimmed.starts_with("sh -c ")
        && trimmed.contains("command -v ")
        && trimmed.contains(expected_subargs)
    {
        return true;
    }
    false
}
