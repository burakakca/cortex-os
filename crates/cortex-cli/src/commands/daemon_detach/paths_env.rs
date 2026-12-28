//! Flag validation, path absolutization, FD-based `0700` owned directory enforcement,
//! scrubbed environment construction, `0600` `O_NOFOLLOW` log opening, and preflight checks
//! for `cortex serve --detach` / `--stop`.

#![forbid(unsafe_code)]

use super::super::service_lifecycle::verify_socket_path_safe;
use crate::cli::ServeArgs;
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::neural_embed::resolve_embedder_selection_mode_from_raw;
use cortex_core::fs_safe::{create_dir_mode_nofollow, verify_no_symlink_chain_full};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const MAX_TTY_SUMMARY_CHARS: usize = 256;

/// Explicit allowlist of safe environment keys forwarded from the caller into a detached
/// `cortex serve` process. Deliberately excludes `CORTEX_ORIGIN_TRACE_ID`, `CORTEX_EGRESS_MODE`,
/// dynamic linker overrides (`DYLD_*`, `LD_*`), proxy variables, and API credentials.
const DETACHED_SAFE_ENV_KEYS: &[&str] = &[
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "CORTEX_EMBEDDER",
    "CORTEX_NEURAL_MODEL_DIR",
    "RAYON_NUM_THREADS",
    "CORTEX_DISABLE_LOCAL_METRICS",
    "CORTEX_LOCAL_METRICS",
];

/// Fail-closed CLI flag validation for `cortex serve` detached/stop modes.
pub fn validate_serve_mode_flags(args: &ServeArgs) -> Result<(), String> {
    if args.workers == Some(0) {
        return Err("`--workers` must be >= 1".to_string());
    }
    if args.detach && args.stop {
        return Err("`--detach` and `--stop` are mutually exclusive".to_string());
    }
    if args.replace && !args.detach {
        return Err("`--replace` requires `--detach`".to_string());
    }
    if args.json && !args.detach && !args.stop {
        return Err("`--json` requires `--detach` or `--stop`".to_string());
    }
    if args.detach && (args.launchd_socket.is_some() || args.systemd_notify) {
        return Err(
            "`--detach` cannot be combined with `--launchd-socket` or `--systemd-notify`"
                .to_string(),
        );
    }
    if args.stop
        && (args.launchd_socket.is_some()
            || args.systemd_notify
            || args.db.is_some()
            || args.code_db.is_some()
            || args.workers.is_some()
            || args.compute_threads.is_some()
            || args.verify_local_endpoint)
    {
        return Err(
            "`--stop` only accepts `--socket` and `--json` (cannot combine with daemon startup options)"
                .to_string(),
        );
    }
    Ok(())
}

/// Sanitize a string before displaying it on `/dev/tty` in a HITL confirmation prompt so ANSI
/// escape sequences, control characters, and Unicode bidi/invisible characters cannot spoof the
/// prompt.
pub fn sanitize_tty_summary(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_TTY_SUMMARY_CHARS));
    for ch in raw.chars() {
        if out.chars().count() >= MAX_TTY_SUMMARY_CHARS {
            out.push_str("...");
            break;
        }
        if ch.is_control()
            || matches!(
                ch,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
            )
        {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    if out.is_empty() {
        "default daemon socket".to_string()
    } else {
        out
    }
}

/// Convert `path` into a normalized absolute path relative to `cwd` without touching the
/// filesystem, rejecting empty paths, NUL bytes, and `..` traversal components.
pub fn absolutize_cli_path_no_parent_dir(path: &Path, cwd: &Path) -> Result<PathBuf, String> {
    if path.as_os_str().is_empty() {
        return Err("POLICY_TAMPER_DETECTED: path must not be empty".to_string());
    }
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err("POLICY_TAMPER_DETECTED: path must not contain NUL bytes".to_string());
    }
    if !cwd.is_absolute() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: base working directory `{}` must be absolute",
            cwd.display()
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: path `{}` must not contain `..` traversal",
            path.display()
        ));
    }
    let combined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in combined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: path `{}` must not contain `..` traversal",
                    path.display()
                ));
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    if !normalized.is_absolute() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: resolved path `{}` is not absolute",
            normalized.display()
        ));
    }
    Ok(normalized)
}

pub(super) fn is_world_shared_tmp_root(dir: &Path) -> bool {
    matches!(
        dir.to_str(),
        Some("/" | "/tmp" | "/private/tmp" | "/var/tmp" | "/private/var/tmp" | "/dev/shm")
    )
}

/// Ensure `dir` exists as a non-symlink, non-sticky, EUID-owned `0700` directory via
/// `O_DIRECTORY | O_NOFOLLOW` descriptor `fstat` and `fchmod` (zero path-swap TOCTOU).
pub(super) fn ensure_owned_private_dir_0700(dir: &Path, label: &str) -> Result<(), String> {
    if dir.as_os_str().is_empty() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {label} directory must not be empty"
        ));
    }
    if is_world_shared_tmp_root(dir) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing {label} inside world-shared directory `{}`; use an owner-only subdirectory",
            dir.display()
        ));
    }
    verify_no_symlink_chain_full(dir)?;
    create_dir_mode_nofollow(dir, 0o700).map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: failed creating 0700 {label} directory `{}`: {e}",
            dir.display()
        )
    })?;
    let euid = crate::ipc::current_euid();
    let dir_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | HARNESS_O_NOFOLLOW)
        .open(dir)
        .map_err(|e| {
            format!(
                "POLICY_TAMPER_DETECTED: failed opening {label} directory `{}` with O_DIRECTORY|O_NOFOLLOW: {e}",
                dir.display()
            )
        })?;
    let meta = dir_fd.metadata().map_err(|e| {
        format!(
            "failed stating {label} directory `{}`: {e}",
            dir.display()
        )
    })?;
    if !meta.is_dir() || meta.uid() != euid || (meta.mode() & 0o1000) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {label} directory `{}` is unsafe (is_dir={}, uid={}, mode={:o})",
            dir.display(),
            meta.is_dir(),
            meta.uid(),
            meta.mode() & 0o7777
        ));
    }
    if (meta.mode() & 0o7777) != 0o700 {
        dir_fd
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| {
                format!(
                    "POLICY_TAMPER_DETECTED: failed fchmod 0700 on {label} directory `{}`: {e}",
                    dir.display()
                )
            })?;
        let verified = dir_fd.metadata().map_err(|e| {
            format!(
                "failed re-stating {label} directory `{}`: {e}",
                dir.display()
            )
        })?;
        if !verified.is_dir() || verified.uid() != euid || (verified.mode() & 0o7777) != 0o700 {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: {label} directory `{}` failed 0700 ownership verification",
                dir.display()
            ));
        }
    }
    Ok(())
}

pub(super) fn ensure_private_parent_dir_0700(file_path: &Path, label: &str) -> Result<(), String> {
    let Some(parent) = file_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {label} `{}` must have a non-empty parent directory",
            file_path.display()
        ));
    };
    ensure_owned_private_dir_0700(parent, label)
}

/// Build the strictly scrubbed environment for a detached `cortex serve` child process,
/// absolutizing path-valued variables against `cwd` so changing the child's working directory to
/// `cortex_home` never shifts relative paths.
pub fn build_scrubbed_detached_env(
    cortex_home: &Path,
    socket_path: &Path,
    cwd: &Path,
    parent_env: &[(OsString, OsString)],
) -> Result<Vec<(OsString, OsString)>, String> {
    let mut env_out: Vec<(OsString, OsString)> = Vec::new();
    for &key in DETACHED_SAFE_ENV_KEYS {
        if let Some((_, val)) = parent_env
            .iter()
            .rev()
            .find(|(k, v)| k == OsStr::new(key) && !v.is_empty())
        {
            match key {
                "CORTEX_EMBEDDER" => {
                    let raw = val.to_string_lossy();
                    resolve_embedder_selection_mode_from_raw(None, Some(raw.as_ref()))?;
                    env_out.push((OsString::from(key), val.clone()));
                }
                "CORTEX_NEURAL_MODEL_DIR" => {
                    let abs = absolutize_cli_path_no_parent_dir(Path::new(val), cwd)?;
                    verify_no_symlink_chain_full(&abs)?;
                    env_out.push((OsString::from(key), abs.into_os_string()));
                }
                "HOME" | "TMPDIR" => {
                    let abs = absolutize_cli_path_no_parent_dir(Path::new(val), cwd)?;
                    env_out.push((OsString::from(key), abs.into_os_string()));
                }
                _ => {
                    env_out.push((OsString::from(key), val.clone()));
                }
            }
        }
    }
    env_out.push((
        OsString::from("CORTEX_HOME"),
        cortex_home.as_os_str().to_os_string(),
    ));
    env_out.push((
        OsString::from("CORTEX_SOCKET_PATH"),
        socket_path.as_os_str().to_os_string(),
    ));
    Ok(env_out)
}

/// Build the exact foreground `cortex serve ...` argv for the detached child process using
/// pre-absolutized paths, never forwarding `--detach`, `--stop`, `--replace`, `--json`,
/// `--launchd-socket`, or `--systemd-notify`.
pub fn build_detached_child_args(
    args: &ServeArgs,
    socket_path: &Path,
    abs_db: Option<&Path>,
    abs_code_db: Option<&Path>,
) -> Vec<OsString> {
    let workers = args.workers.unwrap_or(2);
    let mut out = vec![
        OsString::from("serve"),
        OsString::from("--socket"),
        socket_path.as_os_str().to_os_string(),
        OsString::from("--workers"),
        OsString::from(workers.to_string()),
    ];
    if let Some(db) = abs_db {
        out.push(OsString::from("--db"));
        out.push(db.as_os_str().to_os_string());
    }
    if let Some(code_db) = abs_code_db {
        out.push(OsString::from("--code-db"));
        out.push(code_db.as_os_str().to_os_string());
    }
    if let Some(threads) = args.compute_threads {
        out.push(OsString::from("--compute-threads"));
        out.push(OsString::from(threads.to_string()));
    }
    if args.verify_local_endpoint {
        out.push(OsString::from("--verify-local-endpoint"));
    }
    out
}

/// Open a regular `0600` append-only log file via `O_NOFOLLOW | O_NONBLOCK`, rejecting any
/// symlinked ancestor/leaf component, hardlink (`nlink != 1`), foreign UID, or non-regular target.
pub fn open_private_log_file_nofollow(path: &Path) -> Result<File, String> {
    verify_no_symlink_chain_full(path)?;
    ensure_private_parent_dir_0700(path, "log file")?;
    let euid = crate::ipc::current_euid();
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
        .mode(0o600)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked log file `{}`",
                    path.display()
                )
            } else {
                format!("failed opening private log file `{}`: {e}", path.display())
            }
        })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("failed stating log file `{}`: {e}", path.display()))?;
    if !meta.is_file() || meta.uid() != euid || meta.nlink() != 1 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing unsafe log target `{}` (is_file={}, uid={}, nlink={})",
            path.display(),
            meta.is_file(),
            meta.uid(),
            meta.nlink()
        ));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("failed tightening log permissions `{}`: {e}", path.display()))?;
    Ok(file)
}

fn preflight_check_existing_private_dir(dir: &Path, label: &str, euid: u32) -> Result<(), String> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || meta.uid() != euid
                || (meta.mode() & 0o1000) != 0
            {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: unsafe pre-existing {label} directory `{}` (is_dir={}, uid={}, mode={:o})",
                    dir.display(),
                    meta.is_dir(),
                    meta.uid(),
                    meta.mode() & 0o7777
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "POLICY_TAMPER_DETECTED: failed inspecting {label} directory `{}`: {e}",
            dir.display()
        )),
    }
}

/// Non-mutating preflight verifying all detached spawn target paths (absolutization, symlink
/// chains, parent directory ownership/sticky/type safety, and any pre-existing log targets)
/// BEFORE `--replace` stops an active daemon.
pub fn preflight_validate_detach_paths(
    args: &ServeArgs,
    cortex_home: &Path,
    socket_path: &Path,
    cwd: &Path,
) -> Result<(PathBuf, PathBuf, Option<PathBuf>, Option<PathBuf>), String> {
    let abs_home = absolutize_cli_path_no_parent_dir(cortex_home, cwd)?;
    let abs_sock = absolutize_cli_path_no_parent_dir(socket_path, cwd)?;
    let abs_db = args
        .db
        .as_deref()
        .map(|p| absolutize_cli_path_no_parent_dir(p, cwd))
        .transpose()?;
    let abs_code_db = args
        .code_db
        .as_deref()
        .map(|p| absolutize_cli_path_no_parent_dir(p, cwd))
        .transpose()?;

    let euid = crate::ipc::current_euid();
    if is_world_shared_tmp_root(&abs_home) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing world-shared cortex home `{}`",
            abs_home.display()
        ));
    }
    verify_no_symlink_chain_full(&abs_home)?;
    preflight_check_existing_private_dir(&abs_home, "cortex home", euid)?;
    verify_socket_path_safe(&abs_sock)?;
    let Some(sock_parent) = abs_sock.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: daemon socket `{}` must have a non-empty parent directory",
            abs_sock.display()
        ));
    };
    if is_world_shared_tmp_root(sock_parent) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing daemon socket `{}` directly inside world-shared directory `{}`",
            abs_sock.display(),
            sock_parent.display()
        ));
    }
    verify_no_symlink_chain_full(sock_parent)?;
    preflight_check_existing_private_dir(sock_parent, "daemon socket parent", euid)?;

    for (label, opt_path) in [("database path", &abs_db), ("code database path", &abs_code_db)] {
        if let Some(p) = opt_path {
            verify_no_symlink_chain_full(p)?;
            let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty()) else {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: {label} `{}` must have a non-empty parent directory",
                    p.display()
                ));
            };
            if is_world_shared_tmp_root(parent) {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing {label} `{}` directly inside world-shared directory `{}`",
                    p.display(),
                    parent.display()
                ));
            }
            verify_no_symlink_chain_full(parent)?;
            preflight_check_existing_private_dir(parent, label, euid)?;
        }
    }

    let run_dir = abs_home.join("run");
    verify_no_symlink_chain_full(&run_dir)?;
    preflight_check_existing_private_dir(&run_dir, "run", euid)?;
    for log_name in ["serve.stdout.log", "serve.stderr.log"] {
        let log_path = run_dir.join(log_name);
        verify_no_symlink_chain_full(&log_path)?;
        match fs::symlink_metadata(&log_path) {
            Ok(meta)
                if meta.file_type().is_symlink()
                    || !meta.is_file()
                    || meta.uid() != euid
                    || meta.nlink() != 1 =>
            {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing unsafe pre-existing log target `{}`",
                    log_path.display()
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: failed inspecting log target `{}`: {e}",
                    log_path.display()
                ));
            }
        }
    }

    Ok((abs_home, abs_sock, abs_db, abs_code_db))
}
