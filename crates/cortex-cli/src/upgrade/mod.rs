//! Non-destructive `cortex upgrade` subsystem (`ADR-0001`):
//! workspace ownership manifest (`.cortex/managed.lock.json`), embedded SSOT template catalog &
//! historical (`3.5.0`, `3.6.0`, `3.7.0`) hash tables, 3-way merge & key-level constitution merge,
//! out-of-tree verified `0700` backups under `$CORTEX_HOME/upgrades/<ws_stem>/` with online SQLite
//! backup, crash-safe journal, backward-compatible rollback, and read-only drift summary.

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
    resolve_backup_dir, restore_verified_backup, validate_backup_id, verify_backup_dir,
    verify_backups_dir_security,
};
pub use catalog::{
    CanonicalTemplate, ExtraHistoricalBases, HISTORICAL_V350_HASHES, HISTORICAL_V360_HASHES,
    HISTORICAL_V370_HASHES, HistoricalTemplateRecord, build_workspace_template_catalog,
    discover_user_data_paths, historical_template_records, historical_v350_hash_for,
    is_explicit_user_data_path, match_historical_template, workspace_has_any_cortex_templates,
};
pub use engine::{
    AdoptEntryReport, AdoptReport, HumanApproval, MergeFileWritten, PendingProvisionalAdr,
    PlanEntry, UpgradeApplyReport, UpgradeClass, UpgradeError, UpgradeOptions, UpgradePlan,
    WorkspaceDriftStatus, adopt_workspace_plan, adopt_workspace_verified, apply_upgrade_verified,
    ensure_daemon_socket_not_listening, format_git_commit_guidance, plan_upgrade,
    quick_drift_notice_line, rollback_upgrade_verified, scan_pending_provisional_adrs_nofollow,
    summarize_workspace_drift, summarize_workspace_drift_with_cortex_home,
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

use crate::grants::workspace_ns_file_stem;
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, ensure_real_dir};
use crate::ipc::{current_euid, workspace_namespace_from_token_path};
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Subdirectory under `$CORTEX_HOME` holding per-workspace out-of-tree upgrade backups and staging.
pub const UPGRADES_DIRNAME: &str = "upgrades";
/// Subdirectory under `<upgrade_state_dir>` storing verified backup snapshots.
pub const UPGRADE_BACKUPS_SUBDIR: &str = "backups";
/// Subdirectory under `<upgrade_state_dir>` storing staging payload files and `journal.json`.
pub const UPGRADE_STAGING_SUBDIR: &str = "staging";
/// Filename of the crash-safe upgrade journal inside `<upgrade_state_dir>/staging/`.
pub const UPGRADE_JOURNAL_FILENAME: &str = "journal.json";

/// Derive the canonical lowercase-hex workspace stem (`ws_stem`) identically to `grants/store.rs`,
/// strictly read-only (never writes `<common_git_dir>/cortex/ws_cap.token` or anything in the repo).
///
/// Resolves via `common_git_dir` so subdirectories and linked git worktrees map to the exact same
/// upgrade state scope key.
pub fn resolve_upgrade_workspace_stem(workspace_root: &Path) -> String {
    let ws_ns = if let Ok((_canon_root, token_path)) = resolve_cortex_git_token_path(workspace_root)
        && let Ok(bound) = workspace_namespace_from_token_path(&token_path)
    {
        bound
    } else {
        let canon =
            fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"cortex-ws-fallback-v3.3:");
        hasher.update(canon.to_string_lossy().as_bytes());
        let hex = hasher.finalize().to_hex();
        format!("ws:{}", &hex.as_str()[..32])
    };
    workspace_ns_file_stem(&ws_ns)
}

/// Resolve the private per-workspace out-of-tree upgrade state directory:
/// `<cortex_home>/upgrades/<ws_stem>/` (`0700`, `O_NOFOLLOW`, EUID-owned).
pub fn resolve_upgrade_state_dir(cortex_home: &Path, workspace_root: &Path) -> PathBuf {
    cortex_home
        .join(UPGRADES_DIRNAME)
        .join(resolve_upgrade_workspace_stem(workspace_root))
}

/// Resolve `<cortex_home>/upgrades/<ws_stem>/backups`.
pub fn resolve_upgrade_backups_dir(cortex_home: &Path, workspace_root: &Path) -> PathBuf {
    resolve_upgrade_state_dir(cortex_home, workspace_root).join(UPGRADE_BACKUPS_SUBDIR)
}

/// Resolve `<cortex_home>/upgrades/<ws_stem>/staging`.
pub fn resolve_upgrade_staging_dir(cortex_home: &Path, workspace_root: &Path) -> PathBuf {
    resolve_upgrade_state_dir(cortex_home, workspace_root).join(UPGRADE_STAGING_SUBDIR)
}

/// Resolve `<cortex_home>/upgrades/<ws_stem>/staging/journal.json`.
pub fn resolve_upgrade_journal_path(cortex_home: &Path, workspace_root: &Path) -> PathBuf {
    resolve_upgrade_staging_dir(cortex_home, workspace_root).join(UPGRADE_JOURNAL_FILENAME)
}

/// Strictly verify an optional private directory (`!symlink`, `is_dir`, `uid == euid`, `0700`).
/// Returns `Ok(false)` when absent and `Err("POLICY_TAMPER_DETECTED: ...")` on any security failure.
pub(crate) fn verify_optional_private_dir_strict(
    dir: &Path,
    euid: u32,
    label: &str,
) -> Result<bool, String> {
    let meta = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("failed stating `{label}` ({}): {e}", dir.display())),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{label}` ({}) must be a real directory (not a symlink)",
            dir.display()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if meta.uid() != euid || (mode & 0o077) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{label}` ({}) must be mode 0700 owned by UID {euid} (found mode={mode:04o}, uid={})",
            dir.display(),
            meta.uid()
        ));
    }
    Ok(true)
}

/// Ensure a single leaf directory exists as a real `0700` EUID-owned non-symlink directory,
/// failing closed (`PermissionDenied`) if an existing directory is symlinked, foreign-owned, or
/// has group/world permissions.
pub(crate) fn ensure_strict_private_dir(dir: &Path) -> io::Result<()> {
    let euid = current_euid();
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
            let created = fs::symlink_metadata(dir)?;
            if created.file_type().is_symlink()
                || !created.is_dir()
                || created.uid() != euid
                || (created.permissions().mode() & 0o077) != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "POLICY_TAMPER_DETECTED: created private directory failed verification: {}",
                        dir.display()
                    ),
                ));
            }
            Ok(())
        }
        Err(e) => Err(e),
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            if meta.file_type().is_symlink()
                || !meta.is_dir()
                || meta.uid() != euid
                || (mode & 0o077) != 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "POLICY_TAMPER_DETECTED: `{}` must be a real mode 0700 directory owned by UID {euid} (found mode={mode:04o}, uid={})",
                        dir.display(),
                        meta.uid()
                    ),
                ));
            }
            Ok(())
        }
    }
}

/// Ensure `<cortex_home>`, `<cortex_home>/upgrades`, and `<cortex_home>/upgrades/<ws_stem>` exist
/// with verified non-symlink ancestors, EUID ownership, and strict `0700` permissions on the
/// `upgrades/` and `<ws_stem>/` directories.
pub(crate) fn ensure_upgrade_state_dir_nofollow(
    cortex_home: &Path,
    workspace_root: &Path,
) -> io::Result<PathBuf> {
    let euid = current_euid();
    if let Some(parent) = cortex_home.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_real_dir(parent)?;
    }
    match fs::symlink_metadata(cortex_home) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(cortex_home)?;
            fs::set_permissions(cortex_home, fs::Permissions::from_mode(0o700))?;
            let created = fs::symlink_metadata(cortex_home)?;
            if created.file_type().is_symlink() || !created.is_dir() || created.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "POLICY_TAMPER_DETECTED: created cortex_home failed verification: {}",
                        cortex_home.display()
                    ),
                ));
            }
        }
        Err(e) => return Err(e),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "POLICY_TAMPER_DETECTED: cortex_home `{}` must be a real directory owned by UID {euid}",
                        cortex_home.display()
                    ),
                ));
            }
        }
    }

    let upgrades_root = cortex_home.join(UPGRADES_DIRNAME);
    ensure_strict_private_dir(&upgrades_root)?;
    let state_dir = upgrades_root.join(resolve_upgrade_workspace_stem(workspace_root));
    ensure_strict_private_dir(&state_dir)?;
    Ok(state_dir)
}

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
