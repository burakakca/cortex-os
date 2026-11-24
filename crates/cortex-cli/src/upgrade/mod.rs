//! Non-destructive `cortex upgrade` subsystem (`ADR-0001`):
//! workspace ownership manifest (`.cortex/managed.lock.json`), embedded SSOT template catalog &
//! historical (`3.5.0`) hash table, 3-way merge & key-level constitution merge, verified `0700`
//! backups with online SQLite backup, crash-safe journal, rollback, and read-only drift summary.

#![forbid(unsafe_code)]

pub mod backup;
pub mod catalog;
pub mod engine;
pub mod journal;
pub mod manifest;
pub mod merge;

pub use backup::{
    BACKUP_MANIFEST_FILENAME, BACKUPS_REL_DIR, BackupDbEntry, BackupFileEntry, BackupManifest,
    RollbackReport, backup_sqlite_online, create_verified_backup, list_backup_ids,
    restore_verified_backup, validate_backup_id, verify_backup_dir, verify_backups_dir_security,
};
pub use catalog::{
    CanonicalTemplate, ExtraHistoricalBases, HISTORICAL_V350_HASHES, HISTORICAL_V360_HASHES,
    HistoricalTemplateRecord, build_workspace_template_catalog, discover_user_data_paths,
    historical_template_records, historical_v350_hash_for, is_explicit_user_data_path,
    match_historical_template, workspace_has_any_cortex_templates,
};
pub use engine::{
    AdoptEntryReport, AdoptReport, HumanApproval, MergeFileWritten, PendingProvisionalAdr,
    PlanEntry, UpgradeApplyReport, UpgradeClass, UpgradeError, UpgradeOptions, UpgradePlan,
    WorkspaceDriftStatus, adopt_workspace_plan, adopt_workspace_verified, apply_upgrade_verified,
    ensure_daemon_socket_not_listening, format_git_commit_guidance, plan_upgrade,
    quick_drift_notice_line, rollback_upgrade_verified, scan_pending_provisional_adrs_nofollow,
    summarize_workspace_drift,
};
pub use journal::{
    JOURNAL_REL_PATH, JournalState, STAGING_REL_DIR, UpgradeJournal, cleanup_staged_payload,
    compute_upgrade_id, load_journal_nofollow, save_journal_nofollow,
};
pub use manifest::{
    MANIFEST_REL_PATH, MANIFEST_SCHEMA_VERSION, MAX_MANIFEST_BYTES, ManagedEntry,
    ManagedLockManifest, ManagedMode, ManifestError, SemverDelta, classify_semver_delta,
    load_manifest_nofollow, parse_semver, validate_manifest_rel_path, write_manifest_nofollow,
};
pub use merge::{
    ConstitutionMergeResult, ThreeWayMergeResult, constitution_managed_keys_hash,
    format_no_base_conflict_preview, merge_constitution_yaml_keys, three_way_merge,
};

use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, ensure_real_dir};
use crate::xml_envelope::generate_csprng_nonce_128;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Ensure `dir` exists with verified non-symlink ancestors and private `0700` leaf permissions.
pub(crate) fn ensure_private_dir_nofollow(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_real_dir(parent)?;
    }
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            let created = fs::symlink_metadata(dir)?;
            if created.file_type().is_symlink() || !created.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("created private directory failed verification: {}", dir.display()),
                ));
            }
            Ok(())
        }
        Err(e) => Err(e),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("POLICY_TAMPER_DETECTED: `{}` must be a real directory", dir.display()),
                ));
            }
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        }
    }
}

/// Read bounded regular file bytes via `O_NOFOLLOW | O_NONBLOCK`, rejecting symlinks/non-regulars.
pub(crate) fn read_regular_bytes_nofollow(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing symlink or non-regular file: {}", path.display()),
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file `{}` exceeds {max_bytes}-byte cap", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let f = opts.open(path)?;
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    f.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file `{}` exceeds {max_bytes}-byte cap", path.display()),
        ));
    }
    Ok(buf)
}

/// Atomically write `content` to a regular file with explicit `mode` via CSPRNG `create_new`
/// `O_NOFOLLOW | O_NONBLOCK`, `sync_all`, and `fs::rename`, verifying every ancestor directory.
pub(crate) fn write_file_nofollow_mode(path: &Path, content: &[u8], mode: u32) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if parent != Path::new(".") {
        ensure_real_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("POLICY_TAMPER_DETECTED: refusing non-regular target `{}`", path.display()),
        ));
    }
    let nonce = generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let tmp_path = parent.join(format!(
        ".cortex-upg-{}-{}.tmp",
        std::process::id(),
        &nonce[..16]
    ));
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let write_res = opts.open(&tmp_path).and_then(|mut f| {
        f.write_all(content)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()
    });
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("POLICY_TAMPER_DETECTED: refusing non-regular target `{}`", path.display()),
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}
