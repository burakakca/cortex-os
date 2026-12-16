//! Shared `O_NOFOLLOW | O_NONBLOCK` filesystem and command-verification primitives for
//! CORTEX-OS multi-harness bootstrap generators and `DOC-08` layout verifiers.

#![forbid(unsafe_code)]

use cortex_core::fs_safe::{
    create_dir_mode_nofollow, read_to_string_nofollow,
    verify_dir_chain_nofollow as core_verify_dir_chain_nofollow, write_atomic_nofollow_mode,
};
use serde_json::Value;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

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

/// Ensure `dir` and EVERY ancestor component exist as real (`!is_symlink`) directories (`0755`),
/// rejecting symlinked ancestors BEFORE creating or modifying any nested directory (`#59`).
pub fn ensure_real_dir(dir: &Path) -> io::Result<()> {
    create_dir_mode_nofollow(dir, 0o755)
}

/// Atomically write `content` to a regular file (`0644`) via a CSPRNG temp file (`create_new`,
/// `O_NOFOLLOW | O_NONBLOCK`) + `fs::rename`, verifying every parent ancestor first (`#59`).
pub fn write_regular_nofollow(path: &Path, content: &[u8]) -> io::Result<()> {
    write_atomic_nofollow_mode(path, content, 0o644, 0o755)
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
    read_to_string_nofollow(path, max_bytes as usize)
        .map_err(|e| format!("DOC-08 failed reading {label}: {e}"))
}

/// Verify a chain of relative directory segments under `workspace_root` with `lstat`.
/// Returns `Ok(false)` when a segment does not exist, or `Err` if any segment is a symlink/file.
pub fn verify_dir_chain_nofollow(
    workspace_root: &Path,
    rel_segments: &[&str],
) -> Result<bool, String> {
    match core_verify_dir_chain_nofollow(workspace_root, rel_segments) {
        Ok(Some(_)) => Ok(true),
        Ok(None) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            Err(format!("POLICY_TAMPER_DETECTED: DOC-08 {e}"))
        }
        Err(e) => Err(format!(
            "DOC-08 lstat `{}` failed: {e}",
            rel_segments.join("/")
        )),
    }
}

#[inline]
fn is_forbidden_bin_spec_char(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
        || matches!(
            c,
            '\'' | '"'
                | ';'
                | '|'
                | '&'
                | '$'
                | '`'
                | '('
                | ')'
                | '<'
                | '>'
                | '\\'
                | '*'
                | '?'
                | '['
                | ']'
                | '{'
                | '}'
                | '#'
                | '~'
                | '!'
        )
}

/// Exempt standard OS root symlinks on macOS (`/tmp`, `/var`, `/etc`) and standard Linux
/// usrmerge root symlinks (`/bin -> usr/bin`, `/sbin -> usr/sbin`) while rejecting all other
/// symlinks along a pinned executable path (`ADR-0018` §2).
fn is_allowed_os_root_bin_symlink(cur: &Path) -> bool {
    if cfg!(target_os = "macos")
        && matches!(cur.to_str(), Some("/tmp" | "/var" | "/etc"))
    {
        return true;
    }
    if cfg!(target_os = "linux")
        && matches!(cur.to_str(), Some("/bin" | "/sbin"))
        && let Ok(target) = fs::read_link(cur)
    {
        let t = target.to_string_lossy();
        let expected = if cur == Path::new("/bin") {
            "usr/bin"
        } else {
            "usr/sbin"
        };
        if t == expected || t == format!("/{expected}") {
            return true;
        }
    }
    false
}

/// Walk every ancestor component of absolute executable path `p` with `lstat`, rejecting any
/// symlink outside [`is_allowed_os_root_bin_symlink`].
pub(crate) fn verify_no_symlink_chain_for_bin(p: &Path, bin_spec: &str) -> Result<(), String> {
    let mut cur = PathBuf::new();
    let comps: Vec<Component<'_>> = p.components().collect();
    for (idx, comp) in comps.iter().enumerate() {
        cur.push(comp);
        if matches!(comp, Component::RootDir) {
            continue;
        }
        let is_leaf = idx + 1 == comps.len();
        let meta = fs::symlink_metadata(&cur).map_err(|e| {
            format!("DOC-08 pinned cortex binary `{bin_spec}` is missing or unreadable: {e}")
        })?;
        if meta.file_type().is_symlink() {
            if !is_leaf && is_allowed_os_root_bin_symlink(&cur) {
                continue;
            }
            return Err(format!(
                "POLICY_TAMPER_DETECTED: DOC-08 pinned cortex binary `{bin_spec}` traverses symlink `{}`",
                cur.display()
            ));
        }
        if !is_leaf && !meta.file_type().is_dir() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: DOC-08 pinned cortex binary `{bin_spec}` has non-directory ancestor `{}`",
                cur.display()
            ));
        }
    }
    Ok(())
}

/// Verify a `cortex` command binary specification (`"cortex"` or a pinned `/.../cortex` executable),
/// enforcing full non-symlink ancestor/leaf checks, non-world-writable permissions, extended
/// shell/glob/control/bidi rejection, and (when `workspace_root` is provided) canonical
/// non-workspace containment (`ADR-0018` §2).
pub fn verify_cortex_bin_spec_for_workspace(
    bin_spec: &str,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    if bin_spec == "cortex" {
        return Ok(());
    }
    if bin_spec.is_empty() || bin_spec.chars().any(is_forbidden_bin_spec_char) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 pinned cortex binary `{bin_spec}` contains forbidden shell/glob/control/bidi characters"
        ));
    }
    let p = Path::new(bin_spec);
    if !p.is_absolute()
        || p.components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        || p.file_name() != Some(OsStr::new("cortex"))
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 invalid cortex command `{bin_spec}` (expected \"cortex\" or absolute `/.../cortex`)"
        ));
    }
    verify_no_symlink_chain_for_bin(p, bin_spec)?;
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
    let mode = meta.permissions().mode();
    if (mode & 0o111) == 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 pinned cortex binary `{bin_spec}` is not executable (mode {:04o})",
            mode & 0o777
        ));
    }
    if (mode & 0o002) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 pinned cortex binary `{bin_spec}` is world-writable (mode {:04o})",
            mode & 0o777
        ));
    }
    if let Some(ws) = workspace_root {
        let bin_canon = fs::canonicalize(p).map_err(|e| {
            format!("POLICY_TAMPER_DETECTED: failed canonicalizing pinned cortex binary `{bin_spec}`: {e}")
        })?;
        let ws_canon = fs::canonicalize(ws).map_err(|e| {
            format!(
                "POLICY_TAMPER_DETECTED: failed canonicalizing workspace `{}` during pin_bin containment check: {e}",
                ws.display()
            )
        })?;
        if bin_canon.starts_with(&ws_canon) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: DOC-08 pinned cortex binary `{bin_spec}` must not reside inside workspace `{}`",
                ws_canon.display()
            ));
        }
    }
    Ok(())
}

/// Verify a `cortex` command binary specification (`"cortex"` or a pinned `/.../cortex` executable).
pub fn verify_cortex_bin_spec(bin_spec: &str) -> Result<(), String> {
    verify_cortex_bin_spec_for_workspace(bin_spec, None)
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
/// canonical `--oss-contributor` POSIX `sh -c` advisory wrapper, optionally enforcing
/// non-workspace containment against `workspace_root` (`ADR-0018` §2).
pub fn verify_hook_command_str_for_workspace(
    cmd_str: &str,
    expected_subargs: &str,
    workspace_root: Option<&Path>,
) -> bool {
    let trimmed = cmd_str.trim();
    if let Some(prefix) = trimmed.strip_suffix(expected_subargs) {
        let bin_part = prefix.trim();
        let unquoted = bin_part
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .or_else(|| bin_part.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
            .unwrap_or(bin_part);
        if verify_cortex_bin_spec_for_workspace(unquoted, workspace_root).is_ok() {
            return true;
        }
    }
    // Strict `--oss-contributor` template emitted by `BootstrapOptions::format_hook_command`:
    // sh -c 'if command -v <bin> >/dev/null 2>&1; then exec <bin> <expected_subargs>; fi; printf "%s\n" '\''<json>'\'''
    if let Some(rest) = trimmed.strip_prefix("sh -c 'if command -v ")
        && let Some((bin_spec, after_mid)) = rest.split_once(" >/dev/null 2>&1; then exec ")
    {
        let has_shell_meta = bin_spec.chars().any(is_forbidden_bin_spec_char);
        let exec_prefix = format!("{bin_spec} {expected_subargs}; fi; printf \"%s\\n\" '\\''");
        if !has_shell_meta
            && verify_cortex_bin_spec_for_workspace(bin_spec, workspace_root).is_ok()
            && let Some(json_tail) = after_mid.strip_prefix(&exec_prefix)
            && let Some(fallback_json) = json_tail.strip_suffix("'\\'''")
            && !fallback_json.contains(['\'', '`', '$', ';', '\n', '\r'])
            && serde_json::from_str::<Value>(fallback_json).is_ok()
        {
            return true;
        }
    }
    false
}

/// Extract the parsed fallback JSON value from a canonical `--oss-contributor` hook wrapper,
/// returning `None` when `cmd_str` is a direct binary invocation or malformed.
pub fn extract_oss_hook_fallback_json(cmd_str: &str, expected_subargs: &str) -> Option<Value> {
    let trimmed = cmd_str.trim();
    let rest = trimmed.strip_prefix("sh -c 'if command -v ")?;
    let (bin_spec, after_mid) = rest.split_once(" >/dev/null 2>&1; then exec ")?;
    let exec_prefix = format!("{bin_spec} {expected_subargs}; fi; printf \"%s\\n\" '\\''");
    let json_tail = after_mid.strip_prefix(&exec_prefix)?;
    let fallback_json = json_tail.strip_suffix("'\\'''")?;
    serde_json::from_str::<Value>(fallback_json).ok()
}

/// Verify that `cmd_str` invokes `<cortex_bin> <expected_subargs>` directly or via the
/// canonical `--oss-contributor` POSIX `sh -c` advisory wrapper.
pub fn verify_hook_command_str(cmd_str: &str, expected_subargs: &str) -> bool {
    verify_hook_command_str_for_workspace(cmd_str, expected_subargs, None)
}
