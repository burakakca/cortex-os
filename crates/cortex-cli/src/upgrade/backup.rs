//! Verified atomic backup & rollback for `cortex upgrade` (`ADR-0001`, `AX-001`).
//!
//! Creates `0700` backup directories under `.cortex/backups/<from>-to-<to>-<ts>/`, copies and
//! fsyncs every managed file, performs online SQLite backup via `rusqlite::backup::Backup` with
//! an explicit `busy_timeout`, writes `backup-manifest.json` with SHA-256 digests, and verifies
//! every hash before any workspace file is modified or restored.

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::constant_time_eq;
use crate::serve::monotonic_iso8601_utc;
use crate::toolchain::{is_valid_pinned_sha256, sha256_file};
use crate::upgrade::manifest::{MANIFEST_REL_PATH, validate_manifest_rel_path};
use crate::upgrade::{
    ensure_private_dir_nofollow, read_regular_bytes_nofollow, write_file_nofollow_mode,
};
use cortex_core::sha256_hex;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const BACKUPS_REL_DIR: &str = ".cortex/backups";
pub const BACKUP_MANIFEST_FILENAME: &str = "backup-manifest.json";
const MAX_BACKUP_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_MANAGED_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupFileEntry {
    pub sha256: String,
    pub mode: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDbEntry {
    pub source_path: String,
    pub backup_rel_path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupManifest {
    pub backup_schema: u32,
    pub backup_id: String,
    pub from_version: String,
    pub to_version: String,
    pub created_at: String,
    pub files: BTreeMap<String, BackupFileEntry>,
    pub databases: BTreeMap<String, BackupDbEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReport {
    pub backup_id: String,
    pub backup_dir: PathBuf,
    pub restored_files: Vec<String>,
    pub restored_databases: Vec<String>,
}

fn sanitize_version_for_dir(ver: &str) -> String {
    ver.chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .collect()
}

fn compact_timestamp_for_dir(iso: &str) -> String {
    // Convert `2026-11-24T13:14:11.123456789Z` -> `20261124T131411123456Z` (safe dir segment).
    let digits: String = iso
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if digits.is_empty() {
        format!("pid{}", std::process::id())
    } else {
        digits
    }
}

/// Validate that `backup_id` is a single safe directory name (zero `/`, `..`, NUL).
pub fn validate_backup_id(backup_id: &str) -> Result<(), String> {
    if backup_id.is_empty()
        || backup_id.contains('/')
        || backup_id.contains('\\')
        || backup_id.contains('\0')
        || backup_id == "."
        || backup_id == ".."
        || backup_id.contains("..")
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: invalid backup_id `{backup_id}`"
        ));
    }
    Ok(())
}

/// Perform an online SQLite backup of `src_db` to `dst_db` (`0600`) using `rusqlite::backup::Backup`
/// with an explicit `busy_timeout = 5000`, then fsync and return its SHA-256 digest.
pub fn backup_sqlite_online(src_db: &Path, dst_db: &Path) -> io::Result<String> {
    let src_meta = fs::symlink_metadata(src_db)?;
    if src_meta.file_type().is_symlink() || !src_meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink/non-regular SQLite database `{}`",
                src_db.display()
            ),
        ));
    }
    if let Some(parent) = dst_db.parent() {
        ensure_private_dir_nofollow(parent)?;
    }

    let src_conn = Connection::open_with_flags(
        src_db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| io::Error::other(format!("failed opening source SQLite `{}`: {e}", src_db.display())))?;
    src_conn
        .execute_batch("PRAGMA busy_timeout = 5000;")
        .map_err(|e| io::Error::other(format!("failed setting busy_timeout on source SQLite: {e}")))?;

    // Pre-create the backup DB file exclusively with mode `0600` (`O_NOFOLLOW`) so it is never
    // world-readable even transiently (`local_only` rows protection per ADR-0001).
    let nonce = crate::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let tmp_dst = dst_db
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(format!(".sqlite-backup-{}.tmp", &nonce[..16]));
    {
        let _ = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
            .open(&tmp_dst)?;
    }

    let backup_res = (|| -> io::Result<()> {
        let mut dst_conn = Connection::open_with_flags(
            &tmp_dst,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| io::Error::other(format!("failed opening backup SQLite target: {e}")))?;
        dst_conn
            .execute_batch("PRAGMA busy_timeout = 5000;")
            .map_err(|e| io::Error::other(format!("failed setting busy_timeout on backup SQLite: {e}")))?;
        let backup = rusqlite::backup::Backup::new(&src_conn, &mut dst_conn)
            .map_err(|e| io::Error::other(format!("SQLite online backup init failed: {e}")))?;
        backup
            .run_to_completion(64, Duration::from_millis(10), None)
            .map_err(|e| io::Error::other(format!("SQLite online backup step failed: {e}")))?;
        Ok(())
    })();

    if let Err(e) = backup_res {
        let _ = fs::remove_file(&tmp_dst);
        return Err(e);
    }

    fs::set_permissions(&tmp_dst, fs::Permissions::from_mode(0o600))?;
    if let Ok(f) = File::open(&tmp_dst) {
        let _ = f.sync_all();
    }
    fs::rename(&tmp_dst, dst_db)?;
    sha256_file(dst_db)
}

/// Create a verified `0700` backup under `.cortex/backups/<from>-to-<to>-<ts>/` covering
/// `managed_rel_paths` (plus `.cortex/managed.lock.json` if present) and optional SQLite DBs.
pub fn create_verified_backup(
    workspace_root: &Path,
    from_version: &str,
    to_version: &str,
    managed_rel_paths: &[String],
    db_sources: &[(&str, PathBuf)],
) -> io::Result<(PathBuf, BackupManifest)> {
    let backups_root = workspace_root.join(BACKUPS_REL_DIR);
    ensure_private_dir_nofollow(&backups_root)?;

    let created_at = monotonic_iso8601_utc();
    let backup_id = format!(
        "{}-to-{}-{}",
        sanitize_version_for_dir(from_version),
        sanitize_version_for_dir(to_version),
        compact_timestamp_for_dir(&created_at)
    );
    let backup_dir = backups_root.join(&backup_id);
    ensure_private_dir_nofollow(&backup_dir)?;

    let mut files = BTreeMap::new();
    let mut all_paths: Vec<String> = managed_rel_paths.to_vec();
    if !all_paths.iter().any(|p| p == MANIFEST_REL_PATH) {
        all_paths.push(MANIFEST_REL_PATH.to_string());
    }

    for rel in &all_paths {
        validate_manifest_rel_path(rel)
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
        let src = workspace_root.join(rel);
        let meta = match fs::symlink_metadata(&src) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(m) => m,
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing to back up non-regular path `{}`",
                    src.display()
                ),
            ));
        }
        let orig_mode = meta.permissions().mode() & 0o777;
        let bytes = read_regular_bytes_nofollow(&src, MAX_MANAGED_FILE_BYTES)?;
        let digest = sha256_hex(&bytes);
        let dst = backup_dir.join("files").join(rel);
        if let Some(parent) = dst.parent() {
            ensure_private_dir_nofollow(parent)?;
        }
        write_file_nofollow_mode(&dst, &bytes, 0o600)?;
        files.insert(
            rel.clone(),
            BackupFileEntry {
                sha256: digest,
                mode: orig_mode,
            },
        );
    }

    let mut databases = BTreeMap::new();
    for (db_name, src_db) in db_sources {
        if fs::symlink_metadata(src_db).is_err() {
            continue;
        }
        let backup_rel_path = format!("db/{db_name}");
        let dst_db = backup_dir.join(&backup_rel_path);
        let digest = backup_sqlite_online(src_db, &dst_db)?;
        databases.insert(
            (*db_name).to_string(),
            BackupDbEntry {
                source_path: src_db.to_string_lossy().to_string(),
                backup_rel_path,
                sha256: digest,
            },
        );
    }

    let manifest = BackupManifest {
        backup_schema: 1,
        backup_id,
        from_version: from_version.to_string(),
        to_version: to_version.to_string(),
        created_at,
        files,
        databases,
    };

    let mut manifest_bytes = serde_json::to_string_pretty(&manifest)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    manifest_bytes.push('\n');
    write_file_nofollow_mode(
        &backup_dir.join(BACKUP_MANIFEST_FILENAME),
        manifest_bytes.as_bytes(),
        0o600,
    )?;

    // Mandatory post-write verification before first workspace mutation (`ADR-0001`).
    let verified = verify_backup_dir(&backup_dir)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    Ok((backup_dir, verified))
}

/// Strictly verify `backup-manifest.json` and EVERY backed-up file and SQLite database SHA-256
/// digest inside `backup_dir` (`O_NOFOLLOW`, constant-time digest comparison).
pub fn verify_backup_dir(backup_dir: &Path) -> Result<BackupManifest, String> {
    let dir_meta = fs::symlink_metadata(backup_dir)
        .map_err(|e| format!("failed stating backup directory `{}`: {e}", backup_dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: backup directory `{}` is not a real directory",
            backup_dir.display()
        ));
    }
    if (dir_meta.permissions().mode() & 0o077) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: backup directory `{}` must have mode 0700 (found {:04o})",
            backup_dir.display(),
            dir_meta.permissions().mode() & 0o777
        ));
    }

    let manifest_path = backup_dir.join(BACKUP_MANIFEST_FILENAME);
    let m_meta = fs::symlink_metadata(&manifest_path)
        .map_err(|e| format!("missing `{}`: {e}", manifest_path.display()))?;
    if m_meta.file_type().is_symlink() || !m_meta.file_type().is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` must be a regular non-symlink file",
            manifest_path.display()
        ));
    }
    if m_meta.len() > MAX_BACKUP_MANIFEST_BYTES {
        return Err("POLICY_TAMPER_DETECTED: backup-manifest.json exceeds size cap".to_string());
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let f = opts
        .open(&manifest_path)
        .map_err(|e| format!("failed opening backup-manifest.json: {e}"))?;
    let mut raw = String::new();
    f.take(MAX_BACKUP_MANIFEST_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("failed reading backup-manifest.json: {e}"))?;
    let manifest: BackupManifest = serde_json::from_str(&raw)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: invalid backup-manifest.json: {e}"))?;
    if manifest.backup_schema != 1 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: unsupported backup_schema {}",
            manifest.backup_schema
        ));
    }
    validate_backup_id(&manifest.backup_id)?;

    for (rel, entry) in &manifest.files {
        validate_manifest_rel_path(rel)?;
        if !is_valid_pinned_sha256(&entry.sha256) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: invalid backup SHA-256 for `{rel}`"
            ));
        }
        let backed_file = backup_dir.join("files").join(rel);
        let bytes = read_regular_bytes_nofollow(&backed_file, MAX_MANAGED_FILE_BYTES)
            .map_err(|e| format!("backup file `{rel}` missing or unreadable: {e}"))?;
        let actual = sha256_hex(&bytes);
        if !constant_time_eq(actual.as_bytes(), entry.sha256.to_ascii_lowercase().as_bytes()) {
            return Err(format!(
                "CHECKSUM_MISMATCH: backup file `{rel}` failed SHA-256 verification (expected={}, actual={})",
                entry.sha256, actual
            ));
        }
    }

    for (db_name, db_entry) in &manifest.databases {
        validate_manifest_rel_path(&db_entry.backup_rel_path)?;
        if !is_valid_pinned_sha256(&db_entry.sha256) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: invalid backup SHA-256 for database `{db_name}`"
            ));
        }
        let backed_db = backup_dir.join(&db_entry.backup_rel_path);
        let db_meta = fs::symlink_metadata(&backed_db)
            .map_err(|e| format!("backup database `{db_name}` missing: {e}"))?;
        if db_meta.file_type().is_symlink() || !db_meta.file_type().is_file() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: backup database `{db_name}` is not a regular file"
            ));
        }
        let actual = sha256_file(&backed_db)
            .map_err(|e| format!("failed hashing backup database `{db_name}`: {e}"))?;
        if !constant_time_eq(actual.as_bytes(), db_entry.sha256.to_ascii_lowercase().as_bytes()) {
            return Err(format!(
                "CHECKSUM_MISMATCH: backup database `{db_name}` failed SHA-256 verification (expected={}, actual={})",
                db_entry.sha256, actual
            ));
        }
    }

    Ok(manifest)
}

/// List backup IDs under `.cortex/backups/` sorted newest-first by `created_at` (fallback: dir name).
pub fn list_backup_ids(workspace_root: &Path) -> io::Result<Vec<String>> {
    let root = workspace_root.join(BACKUPS_REL_DIR);
    let meta = match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("POLICY_TAMPER_DETECTED: `{}` must be a real directory", root.display()),
        ));
    }
    let mut found: Vec<(String, String)> = Vec::new();
    for entry in fs::read_dir(&root)?.flatten() {
        let p = entry.path();
        if fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
            let name = entry.file_name().to_string_lossy().to_string();
            let sort_key = fs::read_to_string(p.join(BACKUP_MANIFEST_FILENAME))
                .ok()
                .and_then(|raw| serde_json::from_str::<BackupManifest>(&raw).ok())
                .map(|m| m.created_at)
                .unwrap_or_else(|| name.clone());
            found.push((sort_key, name));
        }
    }
    found.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    Ok(found.into_iter().map(|(_, name)| name).collect())
}

/// Verify backup SHA-256 hashes first, then atomically restore all backed-up files and SQLite DBs.
pub fn restore_verified_backup(
    workspace_root: &Path,
    backup_id_opt: Option<&str>,
    db_override: Option<&Path>,
) -> Result<RollbackReport, String> {
    let chosen_id = match backup_id_opt.map(str::trim).filter(|s| !s.is_empty() && *s != "latest") {
        Some(explicit) => {
            validate_backup_id(explicit)?;
            explicit.to_string()
        }
        None => {
            let ids = list_backup_ids(workspace_root)
                .map_err(|e| format!("failed listing backups: {e}"))?;
            ids.into_iter()
                .next()
                .ok_or_else(|| "no backups found under `.cortex/backups/`".to_string())?
        }
    };

    let backup_dir = workspace_root.join(BACKUPS_REL_DIR).join(&chosen_id);
    // 1. Verify EVERY hash BEFORE modifying a single file!
    let manifest = verify_backup_dir(&backup_dir)?;

    // 2. Restore managed files atomically via `O_NOFOLLOW` + rename with original modes.
    let mut restored_files = Vec::new();
    for (rel, entry) in &manifest.files {
        let backed = backup_dir.join("files").join(rel);
        let bytes = read_regular_bytes_nofollow(&backed, MAX_MANAGED_FILE_BYTES)
            .map_err(|e| format!("failed reading verified backup file `{rel}`: {e}"))?;
        let target = workspace_root.join(rel);
        let mode = if entry.mode == 0 { 0o644 } else { entry.mode & 0o777 };
        write_file_nofollow_mode(&target, &bytes, mode)
            .map_err(|e| format!("failed restoring `{rel}`: {e}"))?;
        restored_files.push(rel.clone());
    }

    // 3. Restore SQLite databases atomically (stage + fsync + rename, removing stale WAL/SHM).
    let mut restored_databases = Vec::new();
    for (db_name, db_entry) in &manifest.databases {
        let backed_db = backup_dir.join(&db_entry.backup_rel_path);
        let target_db = if db_name == "cortex.sqlite"
            && let Some(ov) = db_override
        {
            ov.to_path_buf()
        } else {
            PathBuf::from(&db_entry.source_path)
        };
        if let Ok(meta) = fs::symlink_metadata(&target_db)
            && (meta.file_type().is_symlink() || !meta.file_type().is_file())
        {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing to overwrite non-regular DB path `{}`",
                target_db.display()
            ));
        }
        let parent = target_db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| format!("invalid target DB path `{}`", target_db.display()))?;
        ensure_private_dir_nofollow(parent)
            .map_err(|e| format!("failed verifying DB parent `{}`: {e}", parent.display()))?;

        let nonce = crate::xml_envelope::generate_csprng_nonce_128()
            .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
        let staged_db = parent.join(format!(".cortex-restore-{}.tmp", &nonce[..16]));
        let copy_res = (|| -> io::Result<()> {
            let mut src = OpenOptions::new()
                .read(true)
                .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
                .open(&backed_db)?;
            let mut dst = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
                .open(&staged_db)?;
            io::copy(&mut src, &mut dst)?;
            dst.set_permissions(fs::Permissions::from_mode(0o600))?;
            dst.sync_all()?;
            Ok(())
        })();
        if let Err(e) = copy_res {
            let _ = fs::remove_file(&staged_db);
            return Err(format!("failed staging SQLite restore for `{db_name}`: {e}"));
        }
        // Clear stale WAL/SHM sidecars before atomic rename (daemon is verified stopped).
        for suffix in ["-wal", "-shm"] {
            let sidecar = PathBuf::from(format!("{}{}", target_db.display(), suffix));
            if fs::symlink_metadata(&sidecar).is_ok_and(|m| m.file_type().is_file()) {
                let _ = fs::remove_file(&sidecar);
            }
        }
        if let Err(e) = fs::rename(&staged_db, &target_db) {
            let _ = fs::remove_file(&staged_db);
            return Err(format!("failed renaming restored DB `{db_name}`: {e}"));
        }
        restored_databases.push(db_name.clone());
    }

    Ok(RollbackReport {
        backup_id: manifest.backup_id,
        backup_dir,
        restored_files,
        restored_databases,
    })
}

/// Check that `.cortex/backups` (when present) is a real directory owned by EUID with mode `0700`.
pub fn verify_backups_dir_security(workspace_root: &Path, euid: u32) -> Result<(), String> {
    let root = workspace_root.join(BACKUPS_REL_DIR);
    let meta = match fs::symlink_metadata(&root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("failed stating `.cortex/backups`: {e}")),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(
            "POLICY_TAMPER_DETECTED: `.cortex/backups` must be a real directory (not a symlink)"
                .to_string(),
        );
    }
    let mode = meta.permissions().mode() & 0o777;
    if meta.uid() != euid || (mode & 0o077) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `.cortex/backups` must be mode 0700 owned by UID {euid} (found mode={mode:04o}, uid={})",
            meta.uid()
        ));
    }
    Ok(())
}
