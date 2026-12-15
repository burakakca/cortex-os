//! Symlink-proof ephemeral `TMPDIR` isolation for `--runner srt` and ephemeral CI scratch
//! directory tamper baselining for `cortex orchestrate`.
//!
//! Guarantees:
//! 1. **Two-Tier POSIX `srt` `TMPDIR` Wrapper:** `@anthropic-ai/sandbox-runtime` (`srt`) forces
//!    `TMPDIR` to a sandbox temp path (e.g., `/tmp/claude`) that may not exist on fresh boots,
//!    causing build tools (`rustc`, `cargo`, `mktemp`) to fail with `ENOENT`. Inside the sandbox,
//!    the static POSIX wrapper allocates a per-run `0700` subdirectory under a verified existing
//!    external `$TMPDIR` when available, falling back to an atomic `0700` `.cortex-orch-tmp-<nonce>`
//!    directory inside the workspace (`allowWrite: ["."]`), and removes it on exit.
//! 2. **Host-Side `O_NOFOLLOW` RAII Cleanup:** After the sandbox process group is terminated and
//!    reaped, [`ScopedSrtFallbackTmp::finish`] removes any leftover fallback directory using an
//!    iterative bounded non-symlink traversal and fails closed with `POLICY_TAMPER_DETECTED`
//!    (`EXIT 78`) if a subagent replaces the fallback path with a symlink, non-directory, or
//!    foreign-owned entry.
//! 3. **Ephemeral CI Scratch Directory Tamper Baseline:** [`collect_ephemeral_scratch_digests_into`]
//!    snapshots every file and directory inside `EPHEMERAL_CI_SCRATCH_DIRS` (`.cortex-ci-tmp`,
//!    `.cortex-ci-out`, `.cortex-tier2-out`, ASCII case-insensitive) before and after each step so
//!    untracked subagent writes cannot hide behind `git_snapshot` scratch exclusions.

#![forbid(unsafe_code)]

use super::agent_presets::quote_shell_single_arg;
use crate::exit_codes::{CORTEX_ERR_SANDBOX_UNAVAILABLE, POLICY_TAMPER_DETECTED};
use crate::ipc::current_euid;
use crate::toolchain::sha256_file;
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::governance_paths::EPHEMERAL_CI_SCRATCH_DIRS;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

const FALLBACK_TMP_PREFIX: &str = ".cortex-orch-tmp-";
const MAX_TMP_CLEANUP_DEPTH: usize = 128;
const MAX_TMP_CLEANUP_ENTRIES: usize = 100_000;
const MAX_SCRATCH_DEPTH: usize = 64;
const MAX_SCRATCH_ENTRIES: usize = 16_384;

/// Build a single self-contained POSIX/zsh-compatible shell command wrapping `shell_cmd` with
/// two-tier ephemeral `TMPDIR` isolation.
///
/// Passing one single `-c <script>` argument (rather than positional `$1`/`$2` arguments after
/// `-c`) is mandatory for compatibility with real `@anthropic-ai/sandbox-runtime` (`srt`), whose
/// CLI parser consumes `-c <command>` directly and drops trailing positional parameters.
pub(crate) fn build_srt_wrapped_shell_cmd(
    shell_cmd: &str,
    nonce: &str,
) -> Result<String, (u8, String)> {
    if nonce.is_empty() || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            CORTEX_ERR_SANDBOX_UNAVAILABLE,
            "invalid non-hex nonce for ephemeral SRT TMPDIR wrapper".to_string(),
        ));
    }
    let quoted_cmd = quote_shell_single_arg(shell_cmd)
        .map_err(|e| (CORTEX_ERR_SANDBOX_UNAVAILABLE, e))?;
    Ok(format!(
        "_cx_cmd={quoted_cmd}\n\
_cx_ws=\"$(pwd -P)\"\n\
_cx_t=\"\"\n\
_cx_b=\"${{TMPDIR:-}}\"\n\
while [ -n \"$_cx_b\" ] && [ \"$_cx_b\" != \"/\" ] && [ \"${{_cx_b%/}}\" != \"$_cx_b\" ]; do _cx_b=\"${{_cx_b%/}}\"; done\n\
case \"$_cx_b\" in\n\
  \"\"|\"/\"|\"$_cx_ws\"|\"$_cx_ws\"/*) _cx_b=\"\" ;;\n\
  /*) ;;\n\
  *) _cx_b=\"\" ;;\n\
esac\n\
if [ -n \"$_cx_b\" ] && [ ! -L \"$_cx_b\" ] && [ -d \"$_cx_b\" ] && [ -w \"$_cx_b\" ] && mkdir -m 0700 \"$_cx_b/cx-{nonce}\" 2>/dev/null; then\n\
  _cx_t=\"$_cx_b/cx-{nonce}\"\n\
elif mkdir -m 0700 \"$_cx_ws/.cortex-orch-tmp-{nonce}\" 2>/dev/null; then\n\
  _cx_t=\"$_cx_ws/.cortex-orch-tmp-{nonce}\"\n\
fi\n\
if [ -n \"$_cx_t\" ]; then\n\
  export TMPDIR=\"$_cx_t\"\n\
  mkdir -m 0700 \"$_cx_t/xdg-data\" \"$_cx_t/xdg-cache\" \"$_cx_t/xdg-state\" \"$_cx_t/xdg-config\" 2>/dev/null || true\n\
  [ -n \"${{XDG_DATA_HOME:-}}\" ] || export XDG_DATA_HOME=\"$_cx_t/xdg-data\"\n\
  [ -n \"${{XDG_CACHE_HOME:-}}\" ] || export XDG_CACHE_HOME=\"$_cx_t/xdg-cache\"\n\
  [ -n \"${{XDG_STATE_HOME:-}}\" ] || export XDG_STATE_HOME=\"$_cx_t/xdg-state\"\n\
  [ -n \"${{XDG_CONFIG_HOME:-}}\" ] || export XDG_CONFIG_HOME=\"$_cx_t/xdg-config\"\n\
fi\n\
/bin/sh -c -- \"$_cx_cmd\"\n\
_cx_rc=$?\n\
if [ -n \"$_cx_t\" ] && [ ! -L \"$_cx_t\" ] && [ -d \"$_cx_t\" ]; then rm -rf \"$_cx_t\" 2>/dev/null || true; fi\n\
exit \"$_cx_rc\"\n"
    ))
}

/// Host-side RAII guard verifying and cleaning up ephemeral per-attempt SRT temp directories.
pub(crate) struct ScopedSrtFallbackTmp {
    nonce: String,
    fallback_path: PathBuf,
    tier1_candidates: Vec<PathBuf>,
    finished: bool,
}

impl ScopedSrtFallbackTmp {
    /// Allocate a fresh CSPRNG per-attempt nonce and verify no pre-existing entry collides at
    /// `<workspace>/.cortex-orch-tmp-<nonce16>`.
    pub(crate) fn prepare(workspace: &Path) -> Result<Self, (u8, String)> {
        let full_nonce = generate_csprng_nonce_128().map_err(|e| {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed generating CSPRNG nonce for ephemeral SRT TMPDIR: {e}"),
            )
        })?;
        let nonce = full_nonce[..16].to_string();
        let fallback_path = workspace.join(format!("{FALLBACK_TMP_PREFIX}{nonce}"));
        match fs::symlink_metadata(&fallback_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Ok(_) => {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: pre-existing entry collides with ephemeral SRT temp path `{}`",
                        fallback_path.display()
                    ),
                ));
            }
            Err(e) => {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: failed inspecting ephemeral SRT temp path `{}`: {e}",
                        fallback_path.display()
                    ),
                ));
            }
        }

        let canon_ws = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
        let mut tier1_candidates = Vec::new();
        let subdir = format!("cx-{nonce}");
        if let Ok(raw_tmp) = std::env::var("TMPDIR") {
            let trimmed = raw_tmp.trim_end_matches('/');
            if !trimmed.is_empty() && trimmed.starts_with('/') {
                let base = PathBuf::from(trimmed);
                if !base.starts_with(&canon_ws) {
                    tier1_candidates.push(base.join(&subdir));
                }
            }
        }
        let claude_tmp = PathBuf::from("/tmp/claude").join(&subdir);
        if !tier1_candidates.contains(&claude_tmp) {
            tier1_candidates.push(claude_tmp);
        }
        let uid_claude_tmp = PathBuf::from(format!("/tmp/claude-{}", current_euid())).join(&subdir);
        if !tier1_candidates.contains(&uid_claude_tmp) {
            tier1_candidates.push(uid_claude_tmp);
        }

        Ok(Self {
            nonce,
            fallback_path,
            tier1_candidates,
            finished: false,
        })
    }

    pub(crate) fn nonce(&self) -> &str {
        &self.nonce
    }

    /// Verify and remove any leftover ephemeral temp directories after the sandbox process group
    /// has been terminated and reaped. Returns `POLICY_TAMPER_DETECTED` (`EXIT 78`) if the
    /// workspace fallback path was replaced by a symlink, non-directory, or foreign-owned entry.
    pub(crate) fn finish(&mut self) -> Result<(), (u8, String)> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;
        let euid = current_euid();

        for candidate in &self.tier1_candidates {
            if let Some(parent) = candidate.parent()
                && let Ok(pmeta) = fs::symlink_metadata(parent)
                && !pmeta.file_type().is_symlink()
                && pmeta.file_type().is_dir()
            {
                verify_and_remove_temp_entry(candidate, euid)?;
            }
        }

        verify_and_remove_temp_entry(&self.fallback_path, euid)
    }
}

/// Inspect and remove an ephemeral per-attempt SRT temp path (`O_NOFOLLOW`), failing closed with
/// `POLICY_TAMPER_DETECTED` (`EXIT 78`) if a subagent replaced it with a symlink, non-directory,
/// or foreign-owned entry.
fn verify_and_remove_temp_entry(path: &Path, euid: u32) -> Result<(), (u8, String)> {
    let meta = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: failed inspecting ephemeral SRT temp path `{}`: {e}",
                    path.display()
                ),
            ));
        }
        Ok(m) => m,
    };

    if meta.file_type().is_symlink() {
        if meta.uid() == euid {
            let _ = fs::remove_file(path);
        }
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: subagent replaced ephemeral SRT temp path `{}` with a symlink",
                path.display()
            ),
        ));
    }

    if meta.uid() != euid {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: ephemeral SRT temp path `{}` has unexpected owner UID {} (expected {euid})",
                path.display(),
                meta.uid()
            ),
        ));
    }

    if !meta.file_type().is_dir() {
        let _ = fs::remove_file(path);
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: subagent placed non-directory entry at ephemeral SRT temp path `{}`",
                path.display()
            ),
        ));
    }

    remove_euid_dir_nofollow(path, euid)
}

impl Drop for ScopedSrtFallbackTmp {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.finish();
        }
    }
}

/// Iteratively remove an EUID-owned real directory tree without ever following symlinks,
/// restoring `0o700` strictly on verified non-symlink EUID-owned directories to defeat
/// subagent `chmod 000` cleanup denial-of-service.
fn remove_euid_dir_nofollow(root: &Path, euid: u32) -> Result<(), (u8, String)> {
    let mut stack: Vec<(PathBuf, usize, bool)> = vec![(root.to_path_buf(), 0, false)];
    let mut visited: usize = 0;

    while let Some((path, depth, expanded)) = stack.pop() {
        if expanded {
            let meta = match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err((
                        POLICY_TAMPER_DETECTED,
                        format!("POLICY_TAMPER_DETECTED: failed re-statting temp dir `{}`: {e}", path.display()),
                    ));
                }
                Ok(m) => m,
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() || meta.uid() != euid {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: ephemeral SRT temp dir `{}` changed type or owner during cleanup",
                        path.display()
                    ),
                ));
            }
            fs::remove_dir(&path).map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed removing ephemeral SRT temp dir `{}`: {e}", path.display()),
                )
            })?;
            continue;
        }

        visited = visited.saturating_add(1);
        if visited > MAX_TMP_CLEANUP_ENTRIES || depth > MAX_TMP_CLEANUP_DEPTH {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: ephemeral SRT temp dir `{}` exceeded cleanup bounds (depth={depth}, entries={visited})",
                    root.display()
                ),
            ));
        }

        let meta = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed inspecting temp entry `{}`: {e}", path.display()),
                ));
            }
            Ok(m) => m,
        };

        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            fs::remove_file(&path).map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed removing temp entry `{}`: {e}", path.display()),
                )
            })?;
            continue;
        }

        if meta.uid() != euid {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: temp dir `{}` has unexpected owner UID {} (expected {euid})",
                    path.display(),
                    meta.uid()
                ),
            ));
        }

        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o700) != 0o700 {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode | 0o700)).map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed restoring perms on temp dir `{}`: {e}", path.display()),
                )
            })?;
        }

        stack.push((path.clone(), depth, true));
        let entries = fs::read_dir(&path).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: failed reading temp dir `{}`: {e}", path.display()),
            )
        })?;
        for entry_res in entries {
            let entry = entry_res.map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed iterating temp dir `{}`: {e}", path.display()),
                )
            })?;
            stack.push((entry.path(), depth + 1, false));
        }
    }

    Ok(())
}

/// Snapshot every file and directory inside repository-root `EPHEMERAL_CI_SCRATCH_DIRS`
/// (`.cortex-ci-tmp`, `.cortex-ci-out`, `.cortex-tier2-out`, ASCII case-insensitive) into
/// `digests` using iterative bounded `O_NOFOLLOW` traversal.
///
/// Pre-existing untouched files cause zero false positives, while any subagent creation,
/// modification, deletion, empty directory creation, or symlink inside these directories
/// triggers `POLICY_TAMPER_DETECTED` (`EXIT 78`).
pub(crate) fn collect_ephemeral_scratch_digests_into(
    workspace: &Path,
    digests: &mut BTreeMap<String, String>,
) -> Result<(), (u8, String)> {
    let entries = fs::read_dir(workspace).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: failed scanning workspace `{}` for ephemeral scratch dirs: {e}",
                workspace.display()
            ),
        )
    })?;

    let mut stack: Vec<(PathBuf, String, usize)> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: failed reading workspace entry in `{}`: {e}",
                    workspace.display()
                ),
            )
        })?;
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if EPHEMERAL_CI_SCRATCH_DIRS
            .iter()
            .any(|d| name_str.eq_ignore_ascii_case(d))
        {
            stack.push((entry.path(), name_str.to_string(), 0));
        }
    }

    let mut visited: usize = 0;
    while let Some((path, rel, depth)) = stack.pop() {
        visited = visited.saturating_add(1);
        if visited > MAX_SCRATCH_ENTRIES || depth > MAX_SCRATCH_DEPTH {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: ephemeral CI scratch directory `{rel}` exceeded scan bounds"
                ),
            ));
        }

        let meta = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed inspecting `{rel}`: {e}"),
                ));
            }
            Ok(m) => m,
        };

        if meta.file_type().is_symlink() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: symlink detected in ephemeral scratch path `{rel}`"),
            ));
        }
        if meta.file_type().is_file() {
            let sha = sha256_file(&path).map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed hashing ephemeral scratch file `{rel}`: {e}"),
                )
            })?;
            digests.insert(rel, sha);
            continue;
        }
        if meta.file_type().is_dir() {
            digests.insert(format!("{rel}/"), "<dir>".to_string());
            let sub = fs::read_dir(&path).map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: failed reading ephemeral scratch dir `{rel}`: {e}"),
                )
            })?;
            for child_res in sub {
                let child = child_res.map_err(|e| {
                    (
                        POLICY_TAMPER_DETECTED,
                        format!("POLICY_TAMPER_DETECTED: failed iterating ephemeral scratch dir `{rel}`: {e}"),
                    )
                })?;
                let cname = child.file_name();
                let Some(cname_str) = cname.to_str() else {
                    return Err((
                        POLICY_TAMPER_DETECTED,
                        format!(
                            "POLICY_TAMPER_DETECTED: non-UTF-8 filename detected inside ephemeral scratch dir `{rel}`"
                        ),
                    ));
                };
                let child_rel = format!("{rel}/{cname_str}");
                stack.push((child.path(), child_rel, depth + 1));
            }
            continue;
        }

        return Err((
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: non-regular entry detected in ephemeral scratch path `{rel}`"),
        ));
    }

    Ok(())
}
