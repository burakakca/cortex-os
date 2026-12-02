//! Crash-safe upgrade staging journal (`$CORTEX_HOME/upgrades/<ws_stem>/staging/journal.json`)
//! with deterministic idempotency key `upgrade_id = sha256(from, to, manifest_hash)` (`ADR-0001`).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::ipc::current_euid;
use crate::serve::monotonic_iso8601_utc;
use crate::upgrade::{
    UPGRADE_STAGING_SUBDIR, ensure_strict_private_dir, ensure_upgrade_state_dir_nofollow,
    resolve_upgrade_journal_path, resolve_upgrade_staging_dir, resolve_upgrade_state_dir,
    verify_optional_private_dir_strict, write_file_nofollow_mode,
};
use cortex_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Legacy in-repo staging directory (v3.6.0–v3.7.0). `v3.7.1+` stages out-of-tree under
/// `$CORTEX_HOME/upgrades/<ws_stem>/staging/`.
pub const STAGING_REL_DIR: &str = ".cortex/upgrade-staging";
/// Legacy in-repo journal path (v3.6.0–v3.7.0).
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
    /// `true` iff Step 1 created verified online SQLite backups (`ADR-0018` §5).
    /// Defaults to `false` fail-closed when deserializing pre-`ADR-0018` `v3.13.0` journals.
    #[serde(default)]
    pub db_backed_up: bool,
    pub started_at: String,
    pub updated_at: String,
}

/// Compute the deterministic idempotency key `upgrade_id = sha256(from, to, manifest_hash)`.
pub fn compute_upgrade_id(from_version: &str, to_version: &str, manifest_hash: &str) -> String {
    let payload = format!("{from_version}\0{to_version}\0{manifest_hash}");
    sha256_hex(payload.as_bytes())
}

/// Compute the profile-bound idempotency key (`ADR-0018` §3): preserves the exact legacy
/// `compute_upgrade_id` digest for default (`lean=false, oss=false`) profiles while binding
/// non-default `bootstrap_profile` choices so crashing mid-upgrade under `--profile lean`
/// cannot silently resume under default templates.
pub fn compute_upgrade_id_with_profile(
    from_version: &str,
    to_version: &str,
    manifest_hash: &str,
    profile: Option<crate::upgrade::manifest::BootstrapProfileRecord>,
) -> String {
    match profile {
        Some(p) if p.lean_profile || p.oss_contributor => {
            let payload = format!(
                "{from_version}\0{to_version}\0{manifest_hash}\0lean={}\0oss={}",
                p.lean_profile, p.oss_contributor
            );
            sha256_hex(payload.as_bytes())
        }
        _ => compute_upgrade_id(from_version, to_version, manifest_hash),
    }
}

impl UpgradeJournal {
    pub fn new(
        from_version: impl Into<String>,
        to_version: impl Into<String>,
        manifest_hash: impl Into<String>,
        backup_id: impl Into<String>,
    ) -> Self {
        Self::new_with_id(from_version, to_version, manifest_hash, backup_id, None, false)
    }

    pub fn new_with_id(
        from_version: impl Into<String>,
        to_version: impl Into<String>,
        manifest_hash: impl Into<String>,
        backup_id: impl Into<String>,
        upgrade_id_override: Option<String>,
        db_backed_up: bool,
    ) -> Self {
        let from_version = from_version.into();
        let to_version = to_version.into();
        let manifest_hash = manifest_hash.into();
        let upgrade_id = upgrade_id_override
            .unwrap_or_else(|| compute_upgrade_id(&from_version, &to_version, &manifest_hash));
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
            db_backed_up,
            started_at: now.clone(),
            updated_at: now,
        }
    }

    pub fn transition(&mut self, state: JournalState) {
        self.state = state;
        self.updated_at = monotonic_iso8601_utc();
    }
}

/// Read an existing staging journal from `<cortex_home>/upgrades/<ws_stem>/staging/journal.json`
/// via `O_NOFOLLOW`, returning `Ok(None)` when absent.
pub fn load_journal_nofollow(
    workspace_root: &Path,
    cortex_home: &Path,
) -> io::Result<Option<UpgradeJournal>> {
    let euid = current_euid();
    let state_dir = resolve_upgrade_state_dir(cortex_home, workspace_root);
    let staging_dir = resolve_upgrade_staging_dir(cortex_home, workspace_root);
    if let Some(upgrades_root) = state_dir.parent() {
        verify_optional_private_dir_strict(upgrades_root, euid, "$CORTEX_HOME/upgrades")
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    }
    verify_optional_private_dir_strict(&state_dir, euid, "$CORTEX_HOME/upgrades/<ws>")
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    verify_optional_private_dir_strict(&staging_dir, euid, "$CORTEX_HOME/upgrades/<ws>/staging")
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;

    let path = resolve_upgrade_journal_path(cortex_home, workspace_root);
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

/// Atomically persist `<cortex_home>/upgrades/<ws_stem>/staging/journal.json`
/// (`0700` dirs, `0600` file, `O_NOFOLLOW`).
pub fn save_journal_nofollow(
    workspace_root: &Path,
    cortex_home: &Path,
    journal: &UpgradeJournal,
) -> io::Result<PathBuf> {
    let state_dir = ensure_upgrade_state_dir_nofollow(cortex_home, workspace_root)?;
    let staging_dir = state_dir.join(UPGRADE_STAGING_SUBDIR);
    ensure_strict_private_dir(&staging_dir)?;
    let mut body = serde_json::to_string_pretty(journal)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    body.push('\n');
    let path = resolve_upgrade_journal_path(cortex_home, workspace_root);
    write_file_nofollow_mode(&path, body.as_bytes(), 0o600)?;
    Ok(path)
}

/// Remove staged payload files under `<cortex_home>/upgrades/<ws_stem>/staging/files`
/// after completion or rollback.
pub fn cleanup_staged_payload(workspace_root: &Path, cortex_home: &Path) {
    let staged_files = resolve_upgrade_staging_dir(cortex_home, workspace_root).join("files");
    if fs::symlink_metadata(&staged_files).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        let _ = fs::remove_dir_all(&staged_files);
    }
}
