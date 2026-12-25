//! Concurrent WAL-safe read-only SQLite opener (`O_NOFOLLOW`/EUID/sidecar-safe).

#![forbid(unsafe_code)]

use super::workspace_files::{is_os_sandbox_eperm_io, is_os_sandbox_eperm_msg};
use rusqlite::{Connection, OpenFlags};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

#[derive(Debug)]
pub enum OpenRoOutcome {
    Opened(Connection),
    Absent,
    SandboxRestricted(String),
    Unreadable(String),
    Tamper(String),
}

#[derive(Debug)]
pub(crate) enum OpenRoBoundedOutcome {
    Outcome(OpenRoOutcome),
    TimedOut(String),
    Busy(String),
}

fn encode_sqlite_immutable_uri(abs_path: &Path) -> Result<String, String> {
    let bytes = abs_path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.contains(&0) {
        return Err("empty or NUL-containing SQLite path".to_string());
    }
    let leading = bytes.iter().take_while(|&&b| b == b'/').count();
    let mut uri = String::from(if leading > 0 { "file:///" } else { "file:" });
    for &b in &bytes[leading..] {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            uri.push(b as char);
        } else {
            let _ = write!(uri, "%{b:02X}");
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

enum SidecarCheckError {
    SandboxRestricted(String),
    Unreadable(String),
    Tamper(String),
}

impl From<SidecarCheckError> for OpenRoOutcome {
    fn from(err: SidecarCheckError) -> Self {
        match err {
            SidecarCheckError::SandboxRestricted(m) => Self::SandboxRestricted(m),
            SidecarCheckError::Unreadable(m) => Self::Unreadable(m),
            SidecarCheckError::Tamper(m) => Self::Tamper(m),
        }
    }
}

fn inspect_sqlite_sidecar(path: &Path, expected_euid: u32) -> Result<bool, SidecarCheckError> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) if is_os_sandbox_eperm_io(&e) => Err(SidecarCheckError::SandboxRestricted(format!(
            "sandbox EPERM inspecting `{}`: {e}",
            path.display()
        ))),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => Err(SidecarCheckError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
            path.display()
        ))),
        Err(e) => Err(SidecarCheckError::Unreadable(format!(
            "failed inspecting `{}`: {e}",
            path.display()
        ))),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(SidecarCheckError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: `{}` must be a regular non-symlink file",
                    path.display()
                )));
            }
            if meta.uid() != expected_euid {
                return Err(SidecarCheckError::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
                    path.display(),
                    meta.uid()
                )));
            }
            Ok(true)
        }
    }
}

/// Open a SQLite database strictly read-only without `SqlitePool`, preventing WAL corruption
/// and controlling sidecar creation.
///
/// - Rejects symlinked DB parent directory, DB leaf, `-wal`, and `-shm` files, `ELOOP`,
///   non-regular files, and foreign EUID ownership (`OpenRoOutcome::Tamper`), while tolerating
///   parent OS/mount symlinks strictly above the resolved DB parent directory.
/// - Routes OS sandbox `EPERM` cleanly to `OpenRoOutcome::SandboxRestricted`.
/// - Uses `?mode=ro&immutable=1` (`0` sidecars) strictly when BOTH `<db>-wal` and `<db>-shm`
///   are absent on disk.
/// - When `<db>-wal` (even `0` bytes) or `<db>-shm` exists: opens `SQLITE_OPEN_READ_ONLY` +
///   `PRAGMA query_only = ON` when `allow_shm_create` is `true` OR `<db>-shm` already exists;
///   otherwise returns `OpenRoOutcome::Unreadable` with strictly `0` files created.
pub fn open_sqlite_readonly_wal_safe(
    db_path: &Path,
    expected_euid: u32,
    allow_shm_create: bool,
) -> OpenRoOutcome {
    match open_sqlite_readonly_wal_safe_bounded(db_path, expected_euid, allow_shm_create, None) {
        OpenRoBoundedOutcome::Outcome(out) => out,
        OpenRoBoundedOutcome::TimedOut(msg) | OpenRoBoundedOutcome::Busy(msg) => {
            OpenRoOutcome::Unreadable(msg)
        }
    }
}

/// Deadline-bounded variant of [`open_sqlite_readonly_wal_safe`] that checks `deadline_opt`
/// before opening and installs [`crate::db::code_search_store::SqliteDeadlineGuard`] around the
/// initial read-snapshot probe so an external exclusive lock fails fast instead of stalling 5000ms.
pub(crate) fn open_sqlite_readonly_wal_safe_bounded(
    db_path: &Path,
    expected_euid: u32,
    allow_shm_create: bool,
    deadline_opt: Option<std::time::Instant>,
) -> OpenRoBoundedOutcome {
    if deadline_opt.is_some_and(|dl| std::time::Instant::now() >= dl) {
        return OpenRoBoundedOutcome::TimedOut(
            "SCIP read-only open skipped: deadline already expired".to_string(),
        );
    }
    if db_path.as_os_str().is_empty()
        || db_path.as_os_str().as_bytes().contains(&0)
        || db_path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Tamper(format!(
            "POLICY_TAMPER_DETECTED: unsafe SQLite path `{}`",
            db_path.display()
        )));
    }
    let abs_db = if db_path.is_absolute() {
        db_path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(db_path),
            Err(e) => {
                return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Unreadable(format!(
                    "failed resolving cwd: {e}"
                )));
            }
        }
    };

    // Reject symlinked DB parent directory (allowing OS/mount symlinks strictly above it).
    if let Some(parent) = abs_db.parent()
        && !parent.as_os_str().is_empty()
    {
        match fs::symlink_metadata(parent) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Absent);
            }
            Err(e) if is_os_sandbox_eperm_io(&e) => {
                return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::SandboxRestricted(format!(
                    "sandbox EPERM inspecting `{}`: {e}",
                    parent.display()
                )));
            }
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
                return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                    parent.display()
                )));
            }
            Err(e) => {
                return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Unreadable(format!(
                    "failed inspecting `{}`: {e}",
                    parent.display()
                )));
            }
            Ok(pm) => {
                let is_allowed_os_root =
                    pm.file_type().is_symlink() && crate::fs_safe::is_macos_os_root_symlink(parent);
                if (!is_allowed_os_root && pm.file_type().is_symlink())
                    || (!is_allowed_os_root && !pm.is_dir())
                    || (is_allowed_os_root && !parent.is_dir())
                {
                    return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Tamper(format!(
                        "POLICY_TAMPER_DETECTED: SQLite parent `{}` must be a real non-symlink directory",
                        parent.display()
                    )));
                }
            }
        }
    }

    match fs::symlink_metadata(&abs_db) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Absent);
        }
        Err(e) if is_os_sandbox_eperm_io(&e) => {
            return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::SandboxRestricted(format!(
                "sandbox EPERM inspecting `{}`: {e}",
                abs_db.display()
            )));
        }
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Tamper(format!(
                "POLICY_TAMPER_DETECTED: symlink loop at `{}`",
                abs_db.display()
            )));
        }
        Err(e) => {
            return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Unreadable(format!(
                "failed inspecting `{}`: {e}",
                abs_db.display()
            )));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: `{}` must be a regular non-symlink file",
                    abs_db.display()
                )));
            }
            if meta.uid() != expected_euid {
                return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Tamper(format!(
                    "POLICY_TAMPER_DETECTED: EUID mismatch on `{}` (expected {expected_euid}, got {})",
                    abs_db.display(),
                    meta.uid()
                )));
            }
        }
    }

    let mut wal_os = OsString::from(abs_db.as_os_str());
    wal_os.push("-wal");
    let wal_exists = match inspect_sqlite_sidecar(Path::new(&wal_os), expected_euid) {
        Ok(exists) => exists,
        Err(err) => return OpenRoBoundedOutcome::Outcome(err.into()),
    };

    let mut shm_os = OsString::from(abs_db.as_os_str());
    shm_os.push("-shm");
    let shm_exists = match inspect_sqlite_sidecar(Path::new(&shm_os), expected_euid) {
        Ok(exists) => exists,
        Err(err) => return OpenRoBoundedOutcome::Outcome(err.into()),
    };

    let opened = if !wal_exists && !shm_exists {
        let uri = match encode_sqlite_immutable_uri(&abs_db) {
            Ok(u) => u,
            Err(e) => return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Unreadable(e)),
        };
        Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    } else {
        if !allow_shm_create && !shm_exists {
            return OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Unreadable(
                "WAL sidecar present without -shm; run `cortex adr health` to inspect live WAL state"
                    .to_string(),
            ));
        }
        Connection::open_with_flags(
            &abs_db,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    };

    let conn = match opened {
        Ok(c) => c,
        Err(e) => {
            if crate::db::code_search_store::is_sqlite_interrupted(&e) {
                return OpenRoBoundedOutcome::TimedOut(format!(
                    "opening `{}` interrupted by deadline: {e}",
                    abs_db.display()
                ));
            }
            if crate::db::code_search_store::is_sqlite_busy_or_locked(&e) {
                return OpenRoBoundedOutcome::Busy(format!(
                    "opening `{}` blocked by busy lock: {e}",
                    abs_db.display()
                ));
            }
            let msg = e.to_string();
            return OpenRoBoundedOutcome::Outcome(if is_os_sandbox_eperm_msg(&msg) {
                OpenRoOutcome::SandboxRestricted(format!(
                    "sandbox EPERM opening `{}` read-only: {msg}",
                    abs_db.display()
                ))
            } else {
                OpenRoOutcome::Unreadable(format!(
                    "failed opening `{}` read-only: {msg}",
                    abs_db.display()
                ))
            });
        }
    };

    if let Err(e) = conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;") {
        let msg = e.to_string();
        return OpenRoBoundedOutcome::Outcome(if is_os_sandbox_eperm_msg(&msg) {
            OpenRoOutcome::SandboxRestricted(msg)
        } else {
            OpenRoOutcome::Unreadable(format!("failed configuring read-only SQLite: {msg}"))
        });
    }

    // Force SQLite to acquire its read snapshot under `SqliteDeadlineGuard` when bounded so
    // external exclusive locks fail fast instead of stalling 5000 ms on `PRAGMA busy_timeout`.
    let probe_res = {
        let _guard =
            crate::db::code_search_store::SqliteDeadlineGuard::install(&conn, deadline_opt);
        conn.query_row("SELECT count(*) FROM sqlite_master WHERE 1 = 0", [], |r| {
            r.get::<_, i64>(0)
        })
    };
    if let Err(e) = probe_res {
        if crate::db::code_search_store::is_sqlite_interrupted(&e) {
            return OpenRoBoundedOutcome::TimedOut(format!(
                "read-only SQLite schema probe interrupted by deadline: {e}"
            ));
        }
        if crate::db::code_search_store::is_sqlite_busy_or_locked(&e) {
            return OpenRoBoundedOutcome::Busy(format!(
                "read-only SQLite schema probe blocked by busy lock: {e}"
            ));
        }
        let msg = e.to_string();
        return OpenRoBoundedOutcome::Outcome(if is_os_sandbox_eperm_msg(&msg) {
            OpenRoOutcome::SandboxRestricted(msg)
        } else {
            OpenRoOutcome::Unreadable(format!("failed reading SQLite schema header: {msg}"))
        });
    }

    OpenRoBoundedOutcome::Outcome(OpenRoOutcome::Opened(conn))
}
