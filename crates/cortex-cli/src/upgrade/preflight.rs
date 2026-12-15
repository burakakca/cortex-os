//! Strictly read-only preflight checks (`scan_pending_provisional_adrs_nofollow`,
//! `ensure_daemon_socket_not_listening`, read-only SQLite migration inspection, and
//! protected-path commit guidance) for `cortex upgrade` (`ADR-0001`, `ADR-0018`).

#![forbid(unsafe_code)]

use crate::upgrade::read_regular_bytes_nofollow;
use crate::upgrade::types::{PendingProvisionalAdr, UpgradeError};
use cortex_core::adr_registry::AdrLockfile;
use cortex_core::db::migrations::{PendingMigrationInfo, pending_migrations};
use cortex_core::is_ci_protected_tamper_path;
use rusqlite::{Connection, OpenFlags};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

const MAX_ADR_SCAN_BYTES: u64 = 512 * 1024;

/// Strictly read-only, `O_NOFOLLOW` scan of `docs/adr/*.md` and `_cortex/decisions/*.md` for
/// unsealed `PROVISIONAL` ADRs (files with `epistemic_status: PROVISIONAL` or missing
/// `stamped_blake3`/`body_blake3`). Never fails CI or mutates disk.
pub fn scan_pending_provisional_adrs_nofollow(workspace_root: &Path) -> Vec<PendingProvisionalAdr> {
    let locked_decision_files: BTreeSet<String> =
        AdrLockfile::load_nofollow(&workspace_root.join("_cortex").join("adr.lock"))
            .ok()
            .flatten()
            .map(|lock| {
                lock.entries
                    .values()
                    .map(|entry| entry.file_name.to_ascii_lowercase())
                    .collect()
            })
            .unwrap_or_default();
    let mut found = Vec::new();
    for dir_segs in [&["docs", "adr"][..], &["_cortex", "decisions"][..]] {
        if !matches!(
            crate::harnesses::io_safe::verify_dir_chain_nofollow(workspace_root, dir_segs),
            Ok(true)
        ) {
            continue;
        }
        let dir_rel = dir_segs.join("/");
        let dir_path = workspace_root.join(&dir_rel);
        let Ok(rd) = fs::read_dir(&dir_path) else {
            continue;
        };
        let mut names: Vec<String> = rd
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.to_ascii_lowercase().ends_with(".md"))
            .filter(|n| {
                let low = n.to_ascii_lowercase();
                low != "readme.md" && low != "index.md"
            })
            .collect();
        names.sort();

        for name in names {
            let rel = format!("{dir_rel}/{name}");
            let full = dir_path.join(&name);
            let Ok(bytes) = read_regular_bytes_nofollow(&full, MAX_ADR_SCAN_BYTES) else {
                continue;
            };
            let Ok(raw) = String::from_utf8(bytes) else {
                continue;
            };

            let reason_opt = match crate::adr::split_markdown_frontmatter(&raw) {
                (None, _) => Some("missing YAML frontmatter (unsealed)".to_string()),
                (Some(fm_raw), _body) => match serde_yaml::from_str::<serde_yaml::Mapping>(fm_raw) {
                    Err(_) => Some("unparseable YAML frontmatter (unsealed)".to_string()),
                    Ok(map) => {
                        let status = map
                            .get(serde_yaml::Value::String("epistemic_status".to_string()))
                            .and_then(serde_yaml::Value::as_str)
                            .map(str::trim)
                            .unwrap_or("");
                        let has_stamp = ["stamped_blake3", "body_blake3"].iter().any(|k| {
                            map.get(serde_yaml::Value::String((*k).to_string()))
                                .and_then(serde_yaml::Value::as_str)
                                .map(str::trim)
                                .is_some_and(|v| !v.is_empty())
                        });
                        if status.is_empty() || status.eq_ignore_ascii_case("PROVISIONAL") {
                            Some("epistemic_status=PROVISIONAL".to_string())
                        } else if !has_stamp {
                            Some("missing stamped_blake3/body_blake3".to_string())
                        } else {
                            None
                        }
                    }
                },
            };

            if let Some(reason) = reason_opt {
                let is_locked_quarantine = dir_segs == ["_cortex", "decisions"]
                    && locked_decision_files.contains(&name.to_ascii_lowercase());
                let remediation = if is_locked_quarantine {
                    format!(
                        "generate a repo-local UID via `cortex adr new-id`, copy and adapt `{rel}` into `docs/adr/ADR-XXXX-<slug>.md` (e.g. `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md`), keep `{rel}` intact in `_cortex/adr.lock`, then run `git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged`"
                    )
                } else {
                    format!(
                        "git add {rel} && cortex adr stamp --staged && git commit -m \"docs(adr): seal {name}\""
                    )
                };
                found.push(PendingProvisionalAdr {
                    remediation,
                    path: rel,
                    reason,
                });
            }
        }
    }
    found
}

/// Return `Ok(())` iff no active `cortex serve` daemon is currently accepting connections on `socket_path`.
pub fn ensure_daemon_socket_not_listening(socket_path: &Path) -> Result<(), UpgradeError> {
    match fs::symlink_metadata(socket_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(UpgradeError::UsageOrIo(format!(
            "failed inspecting daemon socket `{}`: {e}",
            socket_path.display()
        ))),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(UpgradeError::PolicyTamper(format!(
                    "POLICY_TAMPER_DETECTED: daemon socket `{}` is a symlink",
                    socket_path.display()
                )));
            }
            if !meta.file_type().is_socket() {
                return Err(UpgradeError::PolicyTamper(format!(
                    "POLICY_TAMPER_DETECTED: daemon socket `{}` is not a Unix socket",
                    socket_path.display()
                )));
            }
            match UnixStream::connect(socket_path) {
                Ok(stream) => {
                    drop(stream);
                    Err(UpgradeError::DaemonActive(format!(
                        "cortex serve daemon is actively listening on `{}`; stop the daemon before running `cortex upgrade`",
                        socket_path.display()
                    )))
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                    ) =>
                {
                    Ok(())
                }
                Err(e) => Err(UpgradeError::DaemonActive(format!(
                    "cannot confirm daemon socket `{}` is idle ({e}); stop `cortex serve` and remove stale socket before running `cortex upgrade`",
                    socket_path.display()
                ))),
            }
        }
    }
}

fn build_sqlite_readonly_immutable_uri(db_path: &Path) -> Result<String, UpgradeError> {
    let abs: PathBuf = if db_path.is_absolute() {
        db_path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                UpgradeError::UsageOrIo(format!("failed resolving cwd for SQLite URI: {e}"))
            })?
            .join(db_path)
    };
    let mut uri = String::from("file:");
    for &b in abs.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
            uri.push(b as char);
        } else {
            uri.push_str(&format!("%{b:02X}"));
        }
    }
    uri.push_str("?mode=ro&immutable=1");
    Ok(uri)
}

/// Inspect pending additive SQLite migrations strictly read-only (`SQLITE_OPEN_READ_ONLY` +
/// `PRAGMA query_only = ON`) without creating WAL/SHM sidecars (`ADR-0018` §5).
///
/// When `<db_path>-wal` does not exist on disk, opens via `file:<encoded>?mode=ro&immutable=1`
/// so SQLite never materializes `-wal`/`-shm` sidecars even for `journal_mode = WAL` databases.
/// When `<db_path>-wal` is present, falls back to standard `SQLITE_OPEN_READ_ONLY` so uncommitted
/// WAL frames remain visible.
pub(super) fn inspect_pending_db_migrations_readonly(
    db_path: &Path,
) -> Result<Vec<PendingMigrationInfo>, UpgradeError> {
    let meta = match fs::symlink_metadata(db_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(UpgradeError::UsageOrIo(format!(
                "failed stating SQLite database `{}`: {e}",
                db_path.display()
            )));
        }
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(UpgradeError::PolicyTamper(format!(
            "POLICY_TAMPER_DETECTED: SQLite database `{}` must be a regular non-symlink file",
            db_path.display()
        )));
    }
    let mut wal_os = OsString::from(db_path.as_os_str());
    wal_os.push("-wal");
    let wal_exists = !matches!(
        fs::symlink_metadata(Path::new(&wal_os)),
        Err(e) if e.kind() == io::ErrorKind::NotFound
    );
    let conn = if !wal_exists {
        let uri = build_sqlite_readonly_immutable_uri(db_path)?;
        Connection::open_with_flags(
            &uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    } else {
        Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    }
    .map_err(|e| {
        UpgradeError::UsageOrIo(format!(
            "failed opening SQLite database `{}` read-only: {e}",
            db_path.display()
        ))
    })?;
    conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;")
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed configuring read-only SQLite: {e}")))?;
    pending_migrations(&conn)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed inspecting pending SQLite migrations: {e}")))
}

/// Build the exact `git add <paths> && git commit -m ...` command for modified protected paths
/// so the agent `Stop` hook will not raise `POLICY_TAMPER_DETECTED` (`ADR-0001`).
pub fn format_git_commit_guidance(
    modified_paths: &[String],
    from_version: &str,
    to_version: &str,
) -> String {
    let mut protected: Vec<String> = modified_paths
        .iter()
        .filter(|p| is_ci_protected_tamper_path(p))
        .cloned()
        .collect();
    protected.sort();
    protected.dedup();
    if protected.is_empty() {
        return String::new();
    }
    let quoted: Vec<String> = protected
        .iter()
        .map(|p| {
            if p.contains(' ') {
                format!("'{p}'")
            } else {
                p.clone()
            }
        })
        .collect();
    format!(
        "git add {} && git commit -m \"chore(cortex): upgrade managed templates ({from_version} -> {to_version})\"",
        quoted.join(" ")
    )
}
