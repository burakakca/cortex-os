//! Core data structures, options, error taxonomy, and report DTOs for `cortex upgrade`
//! (`ADR-0001`, `ADR-0018`).

#![forbid(unsafe_code)]

use crate::exit_codes::CanonicalExitCode;
use crate::harnesses::BootstrapOptions;
use crate::ipc::resolve_default_socket_path;
use crate::upgrade::catalog::{CanonicalTemplate, ExtraHistoricalBases};
use crate::upgrade::local_prefs::UpgradeProfileOverrides;
use crate::upgrade::manifest::{ManagedMode, SemverDelta};
use cortex_core::db::migrations::PendingMigrationInfo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Classification of every workspace item evaluated by `cortex upgrade --dry-run` (`ADR-0001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UpgradeClass {
    SafeTemplateUpdate,
    AdditiveSchemaMigration,
    UserDataPreserved,
    ConflictNeedsMerge,
}

impl UpgradeClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SafeTemplateUpdate => "SAFE_TEMPLATE_UPDATE",
            Self::AdditiveSchemaMigration => "ADDITIVE_SCHEMA_MIGRATION",
            Self::UserDataPreserved => "USER_DATA_PRESERVED",
            Self::ConflictNeedsMerge => "CONFLICT_NEEDS_MERGE",
        }
    }
}

/// Proof of interactive human approval required by mutating upgrade/adopt/rollback operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanApproval {
    pub channel: String,
}

impl HumanApproval {
    pub fn verified_tty(channel: impl Into<String>) -> Self {
        Self {
            channel: channel.into(),
        }
    }
}

/// Configuration for `plan_upgrade`, `apply_upgrade_verified`, `adopt_workspace_verified`,
/// `resolve_merge_verified`, and `rollback_upgrade_verified`.
#[derive(Debug, Clone)]
pub struct UpgradeOptions {
    pub workspace: PathBuf,
    pub cortex_home: PathBuf,
    pub db_override: Option<PathBuf>,
    pub socket_override: Option<PathBuf>,
    pub confirm_major: Option<String>,
    pub skip_db: bool,
    /// Explicitly force online SQLite backups even when `pending_migrations` is empty (`ADR-0018` §5).
    pub force_backup_db: bool,
    pub bootstrap_options: BootstrapOptions,
    /// Optional explicit CLI profile/pin-bin overrides (`ADR-0018` §2).
    pub profile_overrides: UpgradeProfileOverrides,
    /// Optional target binary version override (defaults to `CORTEX_CLI_VERSION`).
    pub target_version_override: Option<String>,
    /// Optional template catalog override for deterministic library tests.
    pub catalog_override: Option<BTreeMap<String, CanonicalTemplate>>,
    /// Extra historical `(version, sha256, optional_base_text)` entries keyed by `rel_path`.
    pub extra_historical_bases: ExtraHistoricalBases,
    /// Optional additional deprecated managed relative paths for deterministic library/RT tests.
    pub deprecated_paths_override: Option<Vec<String>>,
}

impl UpgradeOptions {
    pub fn new(workspace: PathBuf, cortex_home: PathBuf) -> Self {
        Self {
            workspace,
            cortex_home,
            db_override: None,
            socket_override: None,
            confirm_major: None,
            skip_db: false,
            force_backup_db: false,
            bootstrap_options: BootstrapOptions::default(),
            profile_overrides: UpgradeProfileOverrides::default(),
            target_version_override: None,
            catalog_override: None,
            extra_historical_bases: BTreeMap::new(),
            deprecated_paths_override: None,
        }
    }

    pub fn effective_target_version(&self) -> String {
        self.target_version_override
            .clone()
            .unwrap_or_else(|| crate::CORTEX_CLI_VERSION.to_string())
    }

    pub fn effective_db_path(&self) -> PathBuf {
        self.db_override
            .clone()
            .unwrap_or_else(|| self.cortex_home.join("cortex.sqlite"))
    }

    pub fn effective_code_db_path(&self) -> PathBuf {
        self.effective_db_path()
            .parent()
            .map(|p| p.join("cortex_code.sqlite"))
            .unwrap_or_else(|| self.cortex_home.join("cortex_code.sqlite"))
    }

    pub fn effective_socket_path(&self) -> PathBuf {
        if let Some(ref s) = self.socket_override {
            return s.clone();
        }
        if std::env::var_os("CORTEX_SOCKET_PATH").is_some() {
            return resolve_default_socket_path();
        }
        self.cortex_home.join("run/daemon.sock")
    }
}

/// Structured error type with canonical exit-code mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeError {
    PolicyTamper(String),
    ChecksumMismatch(String),
    DaemonActive(String),
    BinaryOlderThanWorkspace(String),
    MajorConfirmationRequired(String),
    MissingManifest(String),
    JournalConflict(String),
    UsageOrIo(String),
}

impl UpgradeError {
    pub const fn exit_code(&self) -> CanonicalExitCode {
        match self {
            Self::PolicyTamper(_) => CanonicalExitCode::PolicyTamperDetected,
            Self::ChecksumMismatch(_) => CanonicalExitCode::ChecksumMismatch,
            Self::DaemonActive(_) => CanonicalExitCode::IpcProtocolError,
            Self::BinaryOlderThanWorkspace(_)
            | Self::MajorConfirmationRequired(_)
            | Self::MissingManifest(_)
            | Self::JournalConflict(_)
            | Self::UsageOrIo(_) => CanonicalExitCode::ShallowRepoOrUsage,
        }
    }
}

impl std::fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PolicyTamper(m)
            | Self::ChecksumMismatch(m)
            | Self::DaemonActive(m)
            | Self::BinaryOlderThanWorkspace(m)
            | Self::MajorConfirmationRequired(m)
            | Self::MissingManifest(m)
            | Self::JournalConflict(m)
            | Self::UsageOrIo(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for UpgradeError {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanEntry {
    pub path: String,
    pub classification: UpgradeClass,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<ManagedMode>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradePlan {
    pub from_version: String,
    pub to_version: String,
    pub semver_delta: SemverDelta,
    pub manifest_present: bool,
    pub manifest_hash: String,
    pub upgrade_id: String,
    pub up_to_date_managed_files: usize,
    pub entries: Vec<PlanEntry>,
    pub pending_migrations: Vec<PendingMigrationInfo>,
    pub requires_major_confirmation: bool,
    pub recommendation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeFileWritten {
    pub original_path: String,
    pub merge_path: String,
    pub had_conflict_markers: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeApplyReport {
    pub upgrade_id: String,
    pub from_version: String,
    pub to_version: String,
    pub semver_delta: SemverDelta,
    pub backup_id: String,
    pub backup_dir: PathBuf,
    pub updated_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_files: Vec<String>,
    pub merge_files: Vec<MergeFileWritten>,
    pub preserved_user_data: Vec<String>,
    pub applied_migrations: Vec<PendingMigrationInfo>,
    pub manifest_path: PathBuf,
    pub resumed_from_journal: bool,
    pub modified_protected_paths: Vec<String>,
    pub git_commit_guidance: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pruned_backups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptEntryReport {
    pub path: String,
    pub managed_version: String,
    pub mode: ManagedMode,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdoptReport {
    pub dry_run: bool,
    pub cortex_version: String,
    pub manifest_path: PathBuf,
    pub adopted_entries: Vec<AdoptEntryReport>,
    pub preserved_user_data: Vec<String>,
    pub git_commit_guidance: Option<String>,
}

/// An unsealed `PROVISIONAL` ADR discovered in `docs/adr/*.md` or `_cortex/decisions/*.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingProvisionalAdr {
    pub path: String,
    pub reason: String,
    pub remediation: String,
}
