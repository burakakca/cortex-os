//! Safe out-of-tree backup retention & `O_NOFOLLOW` recursive tree removal (`Wave 2` Phase 5).
//!
//! Security & recovery invariants:
//! - Operates strictly on `$CORTEX_HOME/upgrades/<ws_stem>/backups/` — NEVER inspects, modifies,
//!   or touches legacy in-repo `<workspace>/.cortex/backups/`.
//! - Retains at least the newest [`MAX_RETAINED_BACKUPS`] (`5`) verified backups PLUS any pinned
//!   `current_backup_id` and any active incomplete `journal.backup_id`.
//! - Only prunes directories passing [`validate_backup_id`], `!is_symlink && is_dir`, EUID
//!   ownership, and valid `backup-manifest.json` presence.
//! - Uses custom [`remove_tree_nofollow`] with `O_NOFOLLOW | O_NONBLOCK`, EUID verification,
//!   bounded depth, and fail-closed `POLICY_TAMPER_DETECTED` refusal on any symlink or special file.

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::current_euid;
use crate::upgrade::backup::{
    BACKUP_MANIFEST_FILENAME, BackupManifest, validate_backup_id, verify_backups_dir_security,
};
use crate::upgrade::journal::{JournalState, load_journal_nofollow};
use crate::upgrade::{read_regular_bytes_nofollow, resolve_upgrade_backups_dir};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Number of newest out-of-tree backup snapshots retained per workspace (`Wave 2` Phase 5).
pub const MAX_RETAINED_BACKUPS: usize = 5;

const MAX_MANIFEST_READ_BYTES: u64 = 2 * 1024 * 1024;
const MAX_REMOVE_TREE_DEPTH: usize = 16;

/// Summary of out-of-tree backup retention pruning.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupRetentionReport {
    pub retained: Vec<String>,
    pub pruned: Vec<String>,
}

/// Recursively remove a private directory tree strictly without following symlinks (`O_NOFOLLOW`),
/// verifying `uid == expected_euid` on every directory and file and failing closed with
/// `POLICY_TAMPER_DETECTED` on any symlink, foreign owner, special file, or excessive depth.
pub fn remove_tree_nofollow(dir: &Path, expected_euid: u32) -> Result<(), String> {
    if dir.as_os_str().is_empty()
        || dir == Path::new("/")
        || dir == Path::new(".")
        || dir
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("POLICY_TAMPER_DETECTED: refusing remove_tree_nofollow on root/empty/traversal path".to_string());
    }
    remove_tree_nofollow_inner(dir, expected_euid, 0)
}

fn verify_open_dir_nofollow(dir: &Path, expected_euid: u32) -> Result<(), String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
        .open(dir)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink directory `{}` during backup pruning",
                    dir.display()
                )
            } else {
                format!("failed opening directory `{}` with O_NOFOLLOW: {e}", dir.display())
            }
        })?;
    let fd_meta = f
        .metadata()
        .map_err(|e| format!("failed fstat on directory `{}`: {e}", dir.display()))?;
    if !fd_meta.is_dir() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` is not a real directory",
            dir.display()
        ));
    }
    if fd_meta.uid() != expected_euid {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: directory `{}` owned by UID {} (expected {expected_euid})",
            dir.display(),
            fd_meta.uid()
        ));
    }
    Ok(())
}

fn verify_open_regular_file_nofollow(file: &Path, expected_euid: u32) -> Result<(), String> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK)
        .open(file)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlink file `{}` during backup pruning",
                    file.display()
                )
            } else {
                format!("failed opening file `{}` with O_NOFOLLOW: {e}", file.display())
            }
        })?;
    let fd_meta = f
        .metadata()
        .map_err(|e| format!("failed fstat on file `{}`: {e}", file.display()))?;
    if !fd_meta.is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` is not a regular file",
            file.display()
        ));
    }
    if fd_meta.uid() != expected_euid {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: file `{}` owned by UID {} (expected {expected_euid})",
            file.display(),
            fd_meta.uid()
        ));
    }
    Ok(())
}

fn remove_tree_nofollow_inner(dir: &Path, expected_euid: u32, depth: usize) -> Result<(), String> {
    if depth > MAX_REMOVE_TREE_DEPTH {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: backup tree exceeds max depth ({MAX_REMOVE_TREE_DEPTH}) at `{}`",
            dir.display()
        ));
    }
    let meta = match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("failed stating `{}`: {e}", dir.display())),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink or non-directory `{}` during backup pruning",
            dir.display()
        ));
    }
    if meta.uid() != expected_euid {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing foreign-owned directory `{}` (uid={}, expected={expected_euid})",
            dir.display(),
            meta.uid()
        ));
    }
    verify_open_dir_nofollow(dir, expected_euid)?;

    let rd = fs::read_dir(dir)
        .map_err(|e| format!("failed reading directory `{}`: {e}", dir.display()))?;
    for entry_res in rd {
        let entry = entry_res
            .map_err(|e| format!("failed reading entry in `{}`: {e}", dir.display()))?;
        let child = dir.join(entry.file_name());
        let cm = fs::symlink_metadata(&child)
            .map_err(|e| format!("failed stating `{}`: {e}", child.display()))?;
        if cm.file_type().is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlink `{}` inside backup tree",
                child.display()
            ));
        }
        if cm.uid() != expected_euid {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing foreign-owned entry `{}` (uid={}, expected={expected_euid})",
                child.display(),
                cm.uid()
            ));
        }
        if cm.is_dir() {
            remove_tree_nofollow_inner(&child, expected_euid, depth + 1)?;
        } else if cm.file_type().is_file() {
            verify_open_regular_file_nofollow(&child, expected_euid)?;
            fs::remove_file(&child)
                .map_err(|e| format!("failed removing backup file `{}`: {e}", child.display()))?;
        } else {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing special file `{}` inside backup tree",
                child.display()
            ));
        }
    }

    fs::remove_dir(dir)
        .map_err(|e| format!("failed removing backup directory `{}`: {e}", dir.display()))
}

/// Prune old out-of-tree backups under `$CORTEX_HOME/upgrades/<ws_stem>/backups/` beyond
/// `max_retained` (typically [`MAX_RETAINED_BACKUPS`] = `5`), ALWAYS preserving
/// `current_backup_id` and any active incomplete `journal.backup_id`.
///
/// NEVER reads, modifies, or deletes legacy `<workspace>/.cortex/backups/`.
pub fn prune_out_of_tree_backups_safe(
    workspace_root: &Path,
    cortex_home: &Path,
    current_backup_id: Option<&str>,
    max_retained: usize,
) -> Result<BackupRetentionReport, String> {
    let euid = current_euid();
    verify_backups_dir_security(workspace_root, Some(cortex_home), euid)?;

    let backups_root = resolve_upgrade_backups_dir(cortex_home, workspace_root);
    match fs::symlink_metadata(&backups_root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(BackupRetentionReport::default()),
        Err(e) => {
            return Err(format!(
                "failed stating out-of-tree backups dir `{}`: {e}",
                backups_root.display()
            ));
        }
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: backups dir `{}` must be a real directory",
                backups_root.display()
            ));
        }
        Ok(_) => {}
    }

    let mut pinned: BTreeSet<String> = BTreeSet::new();
    if let Some(cur) = current_backup_id {
        validate_backup_id(cur)?;
        pinned.insert(cur.to_string());
    }
    let active_journal = load_journal_nofollow(workspace_root, cortex_home).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied || e.to_string().contains("POLICY_TAMPER_DETECTED") {
            format!("POLICY_TAMPER_DETECTED: refusing backup pruning with unsafe journal: {e}")
        } else {
            format!("refusing backup pruning with unreadable/corrupt upgrade journal: {e}")
        }
    })?;
    if let Some(j) = active_journal
        && j.state != JournalState::Completed
        && j.state != JournalState::RolledBack
    {
        pinned.insert(j.backup_id);
    }

    let rd = fs::read_dir(&backups_root)
        .map_err(|e| format!("failed listing backups dir `{}`: {e}", backups_root.display()))?;
    let mut candidates: Vec<(String, String, PathBuf)> = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if validate_backup_id(&name).is_err() {
            continue;
        }
        let dir = backups_root.join(&name);
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
            continue;
        }
        let manifest_path = dir.join(BACKUP_MANIFEST_FILENAME);
        let Ok(bytes) = read_regular_bytes_nofollow(&manifest_path, MAX_MANIFEST_READ_BYTES) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<BackupManifest>(&bytes) else {
            continue;
        };
        if manifest.backup_schema != 1 || manifest.backup_id != name {
            continue;
        }
        candidates.push((manifest.created_at, name, dir));
    }

    // Sort newest-first by `created_at` (tie-break descending by `backup_id`).
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    let mut report = BackupRetentionReport::default();
    let mut retained_window = 0usize;
    for (_created_at, backup_id, backup_dir) in candidates {
        let is_pinned = pinned.contains(&backup_id);
        if is_pinned || retained_window < max_retained {
            report.retained.push(backup_id);
            if retained_window < max_retained {
                retained_window += 1;
            }
        } else {
            remove_tree_nofollow(&backup_dir, euid)?;
            report.pruned.push(backup_id);
        }
    }

    Ok(report)
}
