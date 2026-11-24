//! Crash-safe upgrade staging journal (`.cortex/upgrade-staging/journal.json`) with
//! deterministic idempotency key `upgrade_id = sha256(from, to, manifest_hash)` (`ADR-0001`).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::serve::monotonic_iso8601_utc;
use crate::upgrade::{ensure_private_dir_nofollow, write_file_nofollow_mode};
use cortex_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const STAGING_REL_DIR: &str = ".cortex/upgrade-staging";
pub const JOURNAL_REL_PATH: &str = ".cortex/upgrade-staging/journal.json";
const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JournalState {
    BackupVerified,
    Staged,
    FilesApplied,
    DbMigrated,
    Completed,
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeJournal {
    pub upgrade_id: String,
    pub from_version: String,
    pub to_version: String,
    pub manifest_hash: String,
    pub backup_id: String,
    pub state: JournalState,
    pub applied_files: BTreeMap<String, String>,
    pub merge_files: Vec<String>,
    pub db_migrated: bool,
    pub started_at: String,
    pub updated_at: String,
}

/// Compute the deterministic idempotency key `upgrade_id = sha256(from, to, manifest_hash)`.
pub fn compute_upgrade_id(from_version: &str, to_version: &str, manifest_hash: &str) -> String {
    let payload = format!("{from_version}\0{to_version}\0{manifest_hash}");
    sha256_hex(payload.as_bytes())
}

impl UpgradeJournal {
    pub fn new(
        from_version: impl Into<String>,
        to_version: impl Into<String>,
        manifest_hash: impl Into<String>,
        backup_id: impl Into<String>,
    ) -> Self {
        let from_version = from_version.into();
        let to_version = to_version.into();
        let manifest_hash = manifest_hash.into();
        let upgrade_id = compute_upgrade_id(&from_version, &to_version, &manifest_hash);
        let now = monotonic_iso8601_utc();
        Self {
            upgrade_id,
            from_version,
            to_version,
            manifest_hash,
            backup_id: backup_id.into(),
            state: JournalState::BackupVerified,
            applied_files: BTreeMap::new(),
            merge_files: Vec::new(),
            db_migrated: false,
            started_at: now.clone(),
            updated_at: now,
        }
    }

    pub fn transition(&mut self, state: JournalState) {
        self.state = state;
        self.updated_at = monotonic_iso8601_utc();
    }
}

/// Read an existing staging journal via `O_NOFOLLOW`, returning `Ok(None)` when absent.
pub fn load_journal_nofollow(workspace_root: &Path) -> io::Result<Option<UpgradeJournal>> {
    let path = workspace_root.join(JOURNAL_REL_PATH);
    let meta = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("POLICY_TAMPER_DETECTED: `{}` must be a regular file", path.display()),
        ));
    }
    if meta.len() > MAX_JOURNAL_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "upgrade journal exceeds 1 MiB limit",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let f = opts.open(&path)?;
    let mut raw = String::new();
    f.take(MAX_JOURNAL_BYTES + 1).read_to_string(&mut raw)?;
    let journal: UpgradeJournal = serde_json::from_str(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("invalid journal JSON: {e}")))?;
    Ok(Some(journal))
}

/// Atomically persist `.cortex/upgrade-staging/journal.json` (`0700` dir, `0600` file).
pub fn save_journal_nofollow(workspace_root: &Path, journal: &UpgradeJournal) -> io::Result<PathBuf> {
    let staging_dir = workspace_root.join(STAGING_REL_DIR);
    ensure_private_dir_nofollow(&staging_dir)?;
    let mut body = serde_json::to_string_pretty(journal)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    body.push('\n');
    let path = workspace_root.join(JOURNAL_REL_PATH);
    write_file_nofollow_mode(&path, body.as_bytes(), 0o600)?;
    Ok(path)
}

/// Remove staged payload files under `.cortex/upgrade-staging/files` after completion.
pub fn cleanup_staged_payload(workspace_root: &Path) {
    let staged_files = workspace_root.join(STAGING_REL_DIR).join("files");
    if fs::symlink_metadata(&staged_files).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        let _ = fs::remove_dir_all(&staged_files);
    }
}
