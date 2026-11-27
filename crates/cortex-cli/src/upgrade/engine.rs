//! Core non-destructive `cortex upgrade` planner, AX-001 6-step apply pipeline, `--adopt`,
//! `--rollback`, and read-only drift summary (`ADR-0001`).

#![forbid(unsafe_code)]

use crate::exit_codes::CanonicalExitCode;
use crate::harnesses::BootstrapOptions;
use crate::ipc::{constant_time_eq, current_euid, resolve_default_socket_path};
use crate::upgrade::backup::{
    BackupManifest, RollbackReport, create_verified_backup, resolve_backup_dir,
    restore_verified_backup, verify_backups_dir_security,
    verify_policy_lock_for_upgrade_or_resume,
};
use crate::upgrade::catalog::{
    CanonicalTemplate, ExtraHistoricalBases, build_workspace_template_catalog,
    discover_user_data_paths, historical_v350_hash_for, is_explicit_user_data_path,
    match_historical_template, workspace_has_any_cortex_templates,
};
use crate::upgrade::journal::{
    JournalState, UpgradeJournal, cleanup_staged_payload, compute_upgrade_id,
    load_journal_nofollow, save_journal_nofollow,
};
use crate::upgrade::manifest::{
    MANIFEST_REL_PATH, ManagedEntry, ManagedLockManifest, ManagedMode, ManifestError, SemverDelta,
    classify_semver_delta, load_manifest_nofollow, write_manifest_nofollow,
};
use crate::upgrade::merge::{
    ConstitutionMergeResult, constitution_managed_keys_hash, format_no_base_conflict_preview,
    merge_constitution_yaml_keys, three_way_merge,
};
use crate::upgrade::{
    UPGRADE_STAGING_SUBDIR, ensure_strict_private_dir, ensure_upgrade_state_dir_nofollow,
    read_regular_bytes_nofollow, resolve_upgrade_backups_dir, write_file_nofollow_mode,
};
use cortex_core::db::migrations::{
    PendingMigrationInfo, apply_pending_migrations, pending_migrations,
};
use cortex_core::{UpgradePolicyLockState, is_ci_protected_tamper_path, sha256_hex};
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

const MAX_MANAGED_READ_BYTES: u64 = 8 * 1024 * 1024;

/// Return `true` iff `rel_path` is a workspace artifact whose digest is sealed by `policy.lock.json`
/// (`_genesis/constitution.yaml`, `_genesis/maintainers.toml`, `.cortex/rules/**/*.{yml,yaml}`,
/// or `.cortex-pack/**/*.pack`).
fn is_policy_lock_sealed_path(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let trimmed = norm.trim_start_matches("./");
    trimmed == "_genesis/constitution.yaml"
        || trimmed == "_genesis/maintainers.toml"
        || (trimmed.starts_with(".cortex/rules/")
            && (trimmed.ends_with(".yml") || trimmed.ends_with(".yaml")))
        || (trimmed.starts_with(".cortex-pack/") && trimmed.ends_with(".pack"))
}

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
/// and `rollback_upgrade_verified`.
#[derive(Debug, Clone)]
pub struct UpgradeOptions {
    pub workspace: PathBuf,
    pub cortex_home: PathBuf,
    pub db_override: Option<PathBuf>,
    pub socket_override: Option<PathBuf>,
    pub confirm_major: Option<String>,
    pub skip_db: bool,
    pub bootstrap_options: BootstrapOptions,
    /// Optional target binary version override (defaults to `CORTEX_CLI_VERSION`).
    pub target_version_override: Option<String>,
    /// Optional template catalog override for deterministic library tests.
    pub catalog_override: Option<BTreeMap<String, CanonicalTemplate>>,
    /// Extra historical `(version, sha256, optional_base_text)` entries keyed by `rel_path`.
    pub extra_historical_bases: ExtraHistoricalBases,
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
            bootstrap_options: BootstrapOptions::default(),
            target_version_override: None,
            catalog_override: None,
            extra_historical_bases: BTreeMap::new(),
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
    pub merge_files: Vec<MergeFileWritten>,
    pub preserved_user_data: Vec<String>,
    pub applied_migrations: Vec<PendingMigrationInfo>,
    pub manifest_path: PathBuf,
    pub resumed_from_journal: bool,
    pub modified_protected_paths: Vec<String>,
    pub git_commit_guidance: String,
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

const MAX_ADR_SCAN_BYTES: u64 = 512 * 1024;

/// Strictly read-only, `O_NOFOLLOW` scan of `docs/adr/*.md` and `_cortex/decisions/*.md` for
/// unsealed `PROVISIONAL` ADRs (files with `epistemic_status: PROVISIONAL` or missing
/// `stamped_blake3`/`body_blake3`). Never fails CI or mutates disk.
pub fn scan_pending_provisional_adrs_nofollow(workspace_root: &Path) -> Vec<PendingProvisionalAdr> {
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
                found.push(PendingProvisionalAdr {
                    remediation: format!(
                        "git add {rel} && cortex adr stamp --staged && git commit -m \"docs(adr): seal {name}\""
                    ),
                    path: rel,
                    reason,
                });
            }
        }
    }
    found
}

/// Read-only workspace drift status shared across `DOC-10`, `cortex status`, and `PreInvocation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WorkspaceDriftStatus {
    UpToDate {
        version: String,
        managed_count: usize,
    },
    NotCortexWorkspace,
    LegacyUnmanaged {
        binary_version: String,
        remediation: String,
    },
    Drifted {
        from_version: String,
        to_version: String,
        semver_delta: SemverDelta,
        drifted_files: Vec<String>,
        remediation: String,
    },
    TamperedOrMalformed {
        detail: String,
    },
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

fn inspect_pending_db_migrations_readonly(db_path: &Path) -> Result<Vec<PendingMigrationInfo>, UpgradeError> {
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
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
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

fn resolve_catalog(
    opts: &UpgradeOptions,
    manifest: Option<&ManagedLockManifest>,
) -> BTreeMap<String, CanonicalTemplate> {
    if let Some(ref custom) = opts.catalog_override {
        return custom.clone();
    }
    build_workspace_template_catalog(&opts.workspace, manifest, &opts.bootstrap_options)
}

fn read_on_disk_template_hash(
    workspace_root: &Path,
    rel_path: &str,
    mode: ManagedMode,
) -> Result<Option<(Vec<u8>, String)>, UpgradeError> {
    let full = workspace_root.join(rel_path);
    match fs::symlink_metadata(&full) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(UpgradeError::UsageOrIo(format!(
                "failed stating `{rel_path}`: {e}"
            )));
        }
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
            return Err(UpgradeError::PolicyTamper(format!(
                "POLICY_TAMPER_DETECTED: managed path `{rel_path}` must be a regular non-symlink file"
            )));
        }
        Ok(_) => {}
    }
    let bytes = read_regular_bytes_nofollow(&full, MAX_MANAGED_READ_BYTES).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(format!("POLICY_TAMPER_DETECTED: {e}"))
        } else {
            UpgradeError::UsageOrIo(format!("failed reading `{rel_path}`: {e}"))
        }
    })?;
    let digest = match mode {
        ManagedMode::FullTemplate => sha256_hex(&bytes),
        ManagedMode::KeyManagedConstitution => {
            let text = String::from_utf8_lossy(&bytes);
            match constitution_managed_keys_hash(&text) {
                Ok(h) => h,
                Err(_) => sha256_hex(&bytes),
            }
        }
    };
    Ok(Some((bytes, digest)))
}

/// Strictly read-only upgrade planner (`cortex upgrade --dry-run`). Writes ZERO files.
pub fn plan_upgrade(opts: &UpgradeOptions) -> Result<UpgradePlan, UpgradeError> {
    let manifest_opt = load_manifest_nofollow(&opts.workspace).map_err(|e| match e {
        ManifestError::TamperedOrMalformed(msg) => UpgradeError::PolicyTamper(msg),
        ManifestError::Io(msg) => UpgradeError::UsageOrIo(msg),
    })?;
    verify_backups_dir_security(&opts.workspace, Some(&opts.cortex_home), current_euid())
        .map_err(UpgradeError::PolicyTamper)?;

    let to_version = opts.effective_target_version();
    let catalog = resolve_catalog(opts, manifest_opt.as_ref());

    let (from_version, manifest_hash, manifest_present) = match manifest_opt.as_ref() {
        Some(m) => (m.min_managed_version(), m.canonical_sha256(), true),
        None => {
            // Detect whether any files match historical v3.5.0 hashes.
            let mut detected: Option<String> = None;
            for (rel, tpl) in &catalog {
                if let Some((_, on_disk_hash)) =
                    read_on_disk_template_hash(&opts.workspace, rel, tpl.mode)?
                    && let Some((hist_ver, _)) =
                        match_historical_template(rel, &on_disk_hash, &opts.extra_historical_bases)
                {
                    detected = Some(hist_ver);
                    break;
                }
            }
            (
                detected.unwrap_or_else(|| "0.0.0".to_string()),
                sha256_hex(b"unmanaged"),
                false,
            )
        }
    };

    let semver_delta = if let Some(ref m) = manifest_opt {
        let max_v = m.max_managed_version();
        if classify_semver_delta(&max_v, &to_version) == Some(SemverDelta::Downgrade) {
            SemverDelta::Downgrade
        } else {
            classify_semver_delta(&from_version, &to_version).unwrap_or(SemverDelta::UpToDate)
        }
    } else if from_version == "0.0.0" {
        SemverDelta::Minor
    } else {
        classify_semver_delta(&from_version, &to_version).unwrap_or(SemverDelta::Minor)
    };

    let mut entries = Vec::new();
    let mut up_to_date_managed_files = 0usize;

    for (rel, tpl) in &catalog {
        if is_explicit_user_data_path(rel) {
            entries.push(PlanEntry {
                path: rel.clone(),
                classification: UpgradeClass::UserDataPreserved,
                detail: "explicit user data boundary (never overwritten)".to_string(),
                mode: None,
            });
            continue;
        }

        let recorded_entry = manifest_opt.as_ref().and_then(|m| m.entries.get(rel));
        let on_disk_opt = read_on_disk_template_hash(&opts.workspace, rel, tpl.mode)?;

        match (on_disk_opt, recorded_entry) {
            (None, _) => {
                entries.push(PlanEntry {
                    path: rel.clone(),
                    classification: UpgradeClass::SafeTemplateUpdate,
                    detail: "missing managed template will be materialized".to_string(),
                    mode: Some(tpl.mode),
                });
            }
            (Some((bytes, on_disk_hash)), recorded) => {
                if tpl.mode == ManagedMode::KeyManagedConstitution {
                    // User axioms & fields are ALWAYS preserved; check if managed keys need update.
                    let text = String::from_utf8_lossy(&bytes);
                    let target_text = String::from_utf8_lossy(&tpl.content);
                    match merge_constitution_yaml_keys(&text, &target_text, &to_version) {
                        ConstitutionMergeResult::Merged { changed: false, .. } => {
                            up_to_date_managed_files += 1;
                            entries.push(PlanEntry {
                                path: rel.clone(),
                                classification: UpgradeClass::UserDataPreserved,
                                detail: "constitution user axioms preserved; managed keys up to date"
                                    .to_string(),
                                mode: Some(ManagedMode::KeyManagedConstitution),
                            });
                        }
                        ConstitutionMergeResult::Merged { changed: true, .. } => {
                            entries.push(PlanEntry {
                                path: rel.clone(),
                                classification: UpgradeClass::SafeTemplateUpdate,
                                detail: "key-level constitution schema update (user axioms preserved verbatim)"
                                    .to_string(),
                                mode: Some(ManagedMode::KeyManagedConstitution),
                            });
                        }
                        ConstitutionMergeResult::Conflict { reason, .. } => {
                            entries.push(PlanEntry {
                                path: rel.clone(),
                                classification: UpgradeClass::ConflictNeedsMerge,
                                detail: format!("constitution requires manual merge: {reason}"),
                                mode: Some(ManagedMode::KeyManagedConstitution),
                            });
                        }
                    }
                    continue;
                }

                if constant_time_eq(on_disk_hash.as_bytes(), tpl.template_hash.as_bytes()) {
                    up_to_date_managed_files += 1;
                    continue;
                }

                let matches_recorded = recorded.is_some_and(|e| {
                    constant_time_eq(on_disk_hash.as_bytes(), e.template_hash.to_ascii_lowercase().as_bytes())
                });
                let matches_historical = match_historical_template(
                    rel,
                    &on_disk_hash,
                    &opts.extra_historical_bases,
                )
                .is_some();

                if matches_recorded || matches_historical {
                    entries.push(PlanEntry {
                        path: rel.clone(),
                        classification: UpgradeClass::SafeTemplateUpdate,
                        detail: "on-disk file matches pristine recorded/historical template hash"
                            .to_string(),
                        mode: Some(tpl.mode),
                    });
                } else {
                    entries.push(PlanEntry {
                        path: rel.clone(),
                        classification: UpgradeClass::ConflictNeedsMerge,
                        detail: format!(
                            "local edits detected; 3-way merge preview will be written to `{rel}.cortex-merge` (original preserved)"
                        ),
                        mode: Some(tpl.mode),
                    });
                }
            }
        }
    }

    // Explicitly surface discovered User Data paths as `USER_DATA_PRESERVED`.
    for user_rel in discover_user_data_paths(&opts.workspace) {
        if !entries.iter().any(|e| e.path == user_rel) {
            entries.push(PlanEntry {
                path: user_rel,
                classification: UpgradeClass::UserDataPreserved,
                detail: "user-owned governance/ADR/rule data (never overwritten)".to_string(),
                mode: None,
            });
        }
    }

    // Inspect `policy.lock.json` (both legacy v1.0 -> v1.1 upgrade, v1.1 re-seal when Step 4
    // updates any lock-sealed artifact, and crash-resume between Step 4 and Step 4b (`H10`)).
    let (lock_state_opt, needs_resume_reseal) =
        verify_policy_lock_for_upgrade_or_resume(&opts.workspace, &opts.cortex_home)
            .map_err(UpgradeError::PolicyTamper)?;
    match lock_state_opt {
        Some(UpgradePolicyLockState::LegacyV1(_)) => {
            entries.push(PlanEntry {
                path: cortex_core::POLICY_LOCK_FILENAME.to_string(),
                classification: UpgradeClass::AdditiveSchemaMigration,
                detail: "legacy policy.lock.json schema_version 1.0 -> 1.1 upgrade (adds maintainers_blake3 + packs_blake3; effective_controls preserved verbatim)".to_string(),
                mode: None,
            });
        }
        Some(UpgradePolicyLockState::CurrentV1_1(_)) => {
            let will_modify_sealed = needs_resume_reseal
                || entries.iter().any(|e| {
                    e.classification == UpgradeClass::SafeTemplateUpdate
                        && is_policy_lock_sealed_path(&e.path)
                });
            if will_modify_sealed {
                entries.push(PlanEntry {
                    path: cortex_core::POLICY_LOCK_FILENAME.to_string(),
                    classification: UpgradeClass::AdditiveSchemaMigration,
                    detail: "policy.lock.json v1.1 re-seal after managed policy artifact update (effective_controls and hierarchy preserved monotonically)".to_string(),
                    mode: None,
                });
            }
        }
        None => {}
    }

    // Inspect pending additive SQLite migrations (strictly read-only).
    let pending_migs = if opts.skip_db {
        Vec::new()
    } else {
        inspect_pending_db_migrations_readonly(&opts.effective_db_path())?
    };
    if !pending_migs.is_empty() {
        let names: Vec<String> = pending_migs
            .iter()
            .map(|m| format!("{:03}_{}", m.version, m.name))
            .collect();
        entries.push(PlanEntry {
            path: opts.effective_db_path().to_string_lossy().to_string(),
            classification: UpgradeClass::AdditiveSchemaMigration,
            detail: format!("pending additive SQLite migrations: {}", names.join(", ")),
            mode: None,
        });
    } else if opts.effective_db_path().is_file() {
        entries.push(PlanEntry {
            path: opts.effective_db_path().to_string_lossy().to_string(),
            classification: UpgradeClass::UserDataPreserved,
            detail: "SQLite user memory preserved; schema migrations up to date".to_string(),
            mode: None,
        });
    }

    let upgrade_id = compute_upgrade_id(&from_version, &to_version, &manifest_hash);
    let requires_major_confirmation = semver_delta == SemverDelta::Major;
    let recommendation = if semver_delta == SemverDelta::Downgrade {
        format!(
            "Workspace is managed by newer Cortex v{from_version} (running binary is v{to_version}); upgrade your binary before running `cortex upgrade`."
        )
    } else if !manifest_present {
        "Workspace lacks `.cortex/managed.lock.json`; run `cortex upgrade --adopt` first (or `cortex upgrade --adopt --dry-run` to preview).".to_string()
    } else if requires_major_confirmation {
        format!(
            "Major upgrade ({from_version} -> {to_version}) requires explicit confirmation (`--confirm-major {to_version}` or interactive target version input)."
        )
    } else if entries.iter().any(|e| {
        matches!(
            e.classification,
            UpgradeClass::SafeTemplateUpdate
                | UpgradeClass::AdditiveSchemaMigration
                | UpgradeClass::ConflictNeedsMerge
        )
    }) {
        "Run `cortex upgrade` from an interactive human terminal to apply updates with verified backup and rollback support.".to_string()
    } else if matches!(
        semver_delta,
        SemverDelta::Patch | SemverDelta::Minor | SemverDelta::Major
    ) {
        format!(
            "All managed templates already match v{to_version}; run `cortex upgrade` from an interactive human terminal to converge `.cortex/managed.lock.json` (`{from_version} -> {to_version}`) so `DOC-10` reports up to date."
        )
    } else {
        "Workspace templates and SQLite schema are up to date.".to_string()
    };

    Ok(UpgradePlan {
        from_version,
        to_version,
        semver_delta,
        manifest_present,
        manifest_hash,
        upgrade_id,
        up_to_date_managed_files,
        entries,
        pending_migrations: pending_migs,
        requires_major_confirmation,
        recommendation,
    })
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

/// Execute the full AX-001 6-step non-destructive upgrade apply pipeline with a verified
/// [`HumanApproval`] token.
pub fn apply_upgrade_verified(
    opts: &UpgradeOptions,
    _approval: HumanApproval,
) -> Result<UpgradeApplyReport, UpgradeError> {
    // 0. Refuse apply while `cortex serve` UDS socket is actively listening.
    ensure_daemon_socket_not_listening(&opts.effective_socket_path())?;

    let plan = plan_upgrade(opts)?;
    if plan.semver_delta == SemverDelta::Downgrade {
        return Err(UpgradeError::BinaryOlderThanWorkspace(format!(
            "workspace managed_version `{}` is newer than running binary `{}`; upgrade your binary instead of downgrading",
            plan.from_version, plan.to_version
        )));
    }
    if plan.requires_major_confirmation
        && opts.confirm_major.as_deref() != Some(plan.to_version.as_str())
    {
        return Err(UpgradeError::MajorConfirmationRequired(format!(
            "major upgrade ({} -> {}) requires explicit confirmation `--confirm-major {}`",
            plan.from_version, plan.to_version, plan.to_version
        )));
    }

    let existing_manifest = load_manifest_nofollow(&opts.workspace).map_err(|e| match e {
        ManifestError::TamperedOrMalformed(msg) => UpgradeError::PolicyTamper(msg),
        ManifestError::Io(msg) => UpgradeError::UsageOrIo(msg),
    })?;
    let catalog = resolve_catalog(opts, existing_manifest.as_ref());

    // Check existing staging journal for crash-safe idempotent replay vs conflicting in-flight run.
    let existing_journal = load_journal_nofollow(&opts.workspace, &opts.cortex_home).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(e.to_string())
        } else {
            UpgradeError::UsageOrIo(format!("failed loading upgrade journal: {e}"))
        }
    })?;

    let mut resumed_from_journal = false;
    let (backup_dir, backup_id, mut journal) = match existing_journal {
        Some(prev)
            if prev.state != JournalState::Completed
                && prev.state != JournalState::RolledBack =>
        {
            if prev.upgrade_id != plan.upgrade_id {
                return Err(UpgradeError::JournalConflict(format!(
                    "an incomplete upgrade journal (upgrade_id={}, backup_id={}) is already active; run `cortex upgrade --rollback {}` first",
                    &prev.upgrade_id[..12.min(prev.upgrade_id.len())],
                    prev.backup_id,
                    prev.backup_id
                )));
            }
            resumed_from_journal = true;
            let bdir = resolve_backup_dir(&opts.workspace, &opts.cortex_home, &prev.backup_id)
                .unwrap_or_else(|_| {
                    resolve_upgrade_backups_dir(&opts.cortex_home, &opts.workspace)
                        .join(&prev.backup_id)
                });
            let bid = prev.backup_id.clone();
            (bdir, bid, prev)
        }
        _ => {
            // Step (1): Verified atomic backup out-of-tree under
            // `<cortex_home>/upgrades/<ws_stem>/backups/<from>-to-<to>-<ts>/` (`0700`).
            let mut managed_paths: Vec<String> = catalog.keys().cloned().collect();
            if fs::symlink_metadata(opts.workspace.join(cortex_core::POLICY_LOCK_FILENAME)).is_ok()
            {
                managed_paths.push(cortex_core::POLICY_LOCK_FILENAME.to_string());
            }
            let mut db_sources: Vec<(&str, PathBuf)> = Vec::new();
            if !opts.skip_db {
                let main_db = opts.effective_db_path();
                if main_db.is_file() {
                    db_sources.push(("cortex.sqlite", main_db));
                }
                let code_db = opts.effective_code_db_path();
                if code_db.is_file() {
                    db_sources.push(("cortex_code.sqlite", code_db));
                }
            }
            let (bdir, bmanifest): (PathBuf, BackupManifest) = create_verified_backup(
                &opts.workspace,
                &opts.cortex_home,
                &plan.from_version,
                &plan.to_version,
                &managed_paths,
                &db_sources,
            )
            .map_err(|e| {
                if e.kind() == io::ErrorKind::PermissionDenied {
                    UpgradeError::PolicyTamper(e.to_string())
                } else {
                    UpgradeError::UsageOrIo(format!("verified backup failed: {e}"))
                }
            })?;

            // Step (2): Initialize `<cortex_home>/upgrades/<ws_stem>/staging/journal.json`.
            let j = UpgradeJournal::new(
                &plan.from_version,
                &plan.to_version,
                &plan.manifest_hash,
                &bmanifest.backup_id,
            );
            save_journal_nofollow(&opts.workspace, &opts.cortex_home, &j)
                .map_err(|e| UpgradeError::UsageOrIo(format!("failed saving upgrade journal: {e}")))?;
            (bdir, bmanifest.backup_id, j)
        }
    };

    // Step (3): Stage updates + key-level merge for constitution + 3-way merge for edited templates.
    let state_dir = ensure_upgrade_state_dir_nofollow(&opts.cortex_home, &opts.workspace).map_err(
        |e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                UpgradeError::PolicyTamper(e.to_string())
            } else {
                UpgradeError::UsageOrIo(format!("failed preparing upgrade state dir: {e}"))
            }
        },
    )?;
    let staging_dir = state_dir.join(UPGRADE_STAGING_SUBDIR);
    ensure_strict_private_dir(&staging_dir).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(e.to_string())
        } else {
            UpgradeError::UsageOrIo(format!("failed preparing staging dir: {e}"))
        }
    })?;
    let staging_files_root = staging_dir.join("files");
    ensure_strict_private_dir(&staging_files_root).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            UpgradeError::PolicyTamper(e.to_string())
        } else {
            UpgradeError::UsageOrIo(format!("failed creating staging files dir: {e}"))
        }
    })?;

    struct StagedWrite {
        rel_path: String,
        staged_path: PathBuf,
        content: Vec<u8>,
        file_mode: u32,
        target_sha256: String,
    }

    let mut staged_writes: Vec<StagedWrite> = Vec::new();
    let mut merge_files: Vec<MergeFileWritten> = Vec::new();
    let mut preserved_user_data: Vec<String> = discover_user_data_paths(&opts.workspace);
    let mut next_manifest = existing_manifest
        .clone()
        .unwrap_or_else(|| ManagedLockManifest::new(&plan.to_version));
    next_manifest.cortex_version = plan.to_version.clone();

    for entry in &plan.entries {
        match entry.classification {
            UpgradeClass::SafeTemplateUpdate => {
                let Some(tpl) = catalog.get(&entry.path) else {
                    continue;
                };
                if tpl.mode == ManagedMode::KeyManagedConstitution {
                    let on_disk_opt =
                        read_on_disk_template_hash(&opts.workspace, &entry.path, tpl.mode)?;
                    let merged_bytes = match on_disk_opt {
                        Some((bytes, _)) => {
                            let existing_str = String::from_utf8_lossy(&bytes);
                            let target_str = String::from_utf8_lossy(&tpl.content);
                            match merge_constitution_yaml_keys(
                                &existing_str,
                                &target_str,
                                &plan.to_version,
                            ) {
                                ConstitutionMergeResult::Merged { content, .. } => {
                                    content.into_bytes()
                                }
                                ConstitutionMergeResult::Conflict { merge_preview, .. } => {
                                    let merge_rel = format!("{}.cortex-merge", entry.path);
                                    write_file_nofollow_mode(
                                        &opts.workspace.join(&merge_rel),
                                        merge_preview.as_bytes(),
                                        0o644,
                                    )
                                    .map_err(|e| {
                                        UpgradeError::UsageOrIo(format!(
                                            "failed writing `{merge_rel}`: {e}"
                                        ))
                                    })?;
                                    merge_files.push(MergeFileWritten {
                                        original_path: entry.path.clone(),
                                        merge_path: merge_rel,
                                        had_conflict_markers: true,
                                    });
                                    continue;
                                }
                            }
                        }
                        None => tpl.content.clone(),
                    };
                    let staged_path = staging_files_root.join(&entry.path);
                    write_file_nofollow_mode(&staged_path, &merged_bytes, tpl.file_mode)
                        .map_err(|e| UpgradeError::UsageOrIo(format!("staging failed: {e}")))?;
                    staged_writes.push(StagedWrite {
                        rel_path: entry.path.clone(),
                        staged_path,
                        target_sha256: sha256_hex(&merged_bytes),
                        content: merged_bytes,
                        file_mode: tpl.file_mode,
                    });
                    next_manifest.entries.insert(
                        entry.path.clone(),
                        ManagedEntry {
                            managed_version: plan.to_version.clone(),
                            template_hash: tpl.template_hash.clone(),
                            mode: ManagedMode::KeyManagedConstitution,
                        },
                    );
                } else {
                    // Idempotent replay: skip if on-disk file already matches target SHA-256.
                    let already_target = read_on_disk_template_hash(
                        &opts.workspace,
                        &entry.path,
                        ManagedMode::FullTemplate,
                    )?
                    .is_some_and(|(_, h)| constant_time_eq(h.as_bytes(), tpl.template_hash.as_bytes()));

                    if !already_target {
                        let staged_path = staging_files_root.join(&entry.path);
                        write_file_nofollow_mode(&staged_path, &tpl.content, tpl.file_mode)
                            .map_err(|e| UpgradeError::UsageOrIo(format!("staging failed: {e}")))?;
                        staged_writes.push(StagedWrite {
                            rel_path: entry.path.clone(),
                            staged_path,
                            content: tpl.content.clone(),
                            file_mode: tpl.file_mode,
                            target_sha256: tpl.template_hash.clone(),
                        });
                    }
                    next_manifest.entries.insert(
                        entry.path.clone(),
                        ManagedEntry {
                            managed_version: plan.to_version.clone(),
                            template_hash: tpl.template_hash.clone(),
                            mode: ManagedMode::FullTemplate,
                        },
                    );
                }
            }
            UpgradeClass::ConflictNeedsMerge => {
                // NEVER overwrite user-edited original file; write 3-way merge output to `<file>.cortex-merge`.
                let Some(tpl) = catalog.get(&entry.path) else {
                    continue;
                };
                let on_disk_bytes = read_regular_bytes_nofollow(
                    &opts.workspace.join(&entry.path),
                    MAX_MANAGED_READ_BYTES,
                )
                .map_err(|e| UpgradeError::UsageOrIo(format!("failed reading `{}`: {e}", entry.path)))?;
                let ours = String::from_utf8_lossy(&on_disk_bytes);
                let theirs = String::from_utf8_lossy(&tpl.content);

                // Look up 3-way merge base via recorded manifest `template_hash` in embedded history.
                let recorded_hash = existing_manifest
                    .as_ref()
                    .and_then(|m| m.entries.get(&entry.path))
                    .map(|e| e.template_hash.as_str());
                let base_opt = recorded_hash.and_then(|rh| {
                    match_historical_template(&entry.path, rh, &opts.extra_historical_bases)
                        .and_then(|(_, b)| b)
                });

                let (merge_output, had_conflicts) = match base_opt {
                    Some(base) => {
                        let res = three_way_merge(&base, &ours, &theirs, &plan.to_version);
                        let conflicts = res.has_conflicts();
                        (res.content().to_string(), conflicts)
                    }
                    None => (
                        format_no_base_conflict_preview(&ours, &theirs, &plan.to_version),
                        true,
                    ),
                };

                let merge_rel = format!("{}.cortex-merge", entry.path);
                write_file_nofollow_mode(
                    &opts.workspace.join(&merge_rel),
                    merge_output.as_bytes(),
                    0o644,
                )
                .map_err(|e| UpgradeError::UsageOrIo(format!("failed writing `{merge_rel}`: {e}")))?;

                merge_files.push(MergeFileWritten {
                    original_path: entry.path.clone(),
                    merge_path: merge_rel.clone(),
                    had_conflict_markers: had_conflicts,
                });
                journal.merge_files.push(merge_rel);
                // Keep existing manifest entry intact until user reconciles the merge.
            }
            UpgradeClass::UserDataPreserved => {
                if !preserved_user_data.contains(&entry.path) {
                    preserved_user_data.push(entry.path.clone());
                }
                if entry.mode == Some(ManagedMode::KeyManagedConstitution)
                    && let Some(tpl) = catalog.get(&entry.path)
                {
                    next_manifest.entries.insert(
                        entry.path.clone(),
                        ManagedEntry {
                            managed_version: plan.to_version.clone(),
                            template_hash: tpl.template_hash.clone(),
                            mode: ManagedMode::KeyManagedConstitution,
                        },
                    );
                }
            }
            UpgradeClass::AdditiveSchemaMigration => {}
        }
    }

    // Converge EVERY catalog entry whose on-disk hash already equals `tpl.template_hash`
    // (unchanged up-to-date templates across releases AND `KeyManagedConstitution` with
    // `changed == false`) so `ManagedEntry.managed_version` advances to `to_version` and
    // `DOC-10` (`manifest.min_managed_version()`) immediately converges cleanly.
    for (rel, tpl) in &catalog {
        if is_explicit_user_data_path(rel)
            || merge_files.iter().any(|m| m.original_path == *rel)
        {
            continue;
        }
        if read_on_disk_template_hash(&opts.workspace, rel, tpl.mode)?
            .is_some_and(|(_, h)| constant_time_eq(h.as_bytes(), tpl.template_hash.as_bytes()))
        {
            next_manifest.entries.insert(
                rel.clone(),
                ManagedEntry {
                    managed_version: plan.to_version.clone(),
                    template_hash: tpl.template_hash.clone(),
                    mode: tpl.mode,
                },
            );
        }
    }

    journal.transition(JournalState::Staged);
    save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed saving staged journal: {e}")))?;

    let (pre_upgrade_policy_lock, resumed_pre_4b_lock) =
        verify_policy_lock_for_upgrade_or_resume(&opts.workspace, &opts.cortex_home)
            .map_err(UpgradeError::PolicyTamper)?;

    // Step (4): Atomic rename of staged files into workspace targets (`O_NOFOLLOW`).
    let mut updated_files = Vec::new();
    for sw in &staged_writes {
        let dest = opts.workspace.join(&sw.rel_path);
        // Write atomically via sibling temp + rename to guarantee same-filesystem atomicity and
        // `O_NOFOLLOW` ancestor validation, then remove staging copy.
        write_file_nofollow_mode(&dest, &sw.content, sw.file_mode)
            .map_err(|e| UpgradeError::UsageOrIo(format!("failed applying `{}`: {e}", sw.rel_path)))?;
        let _ = fs::remove_file(&sw.staged_path);
        journal
            .applied_files
            .insert(sw.rel_path.clone(), sw.target_sha256.clone());
        updated_files.push(sw.rel_path.clone());
    }
    // Step (4b): Non-destructive `policy.lock.json` upgrade/re-seal (`H10`, `ADR-0003`):
    let modified_lock_sealed_artifact = resumed_pre_4b_lock
        || updated_files
            .iter()
            .any(|rel| is_policy_lock_sealed_path(rel));
    let lock_to_reseal = match pre_upgrade_policy_lock {
        Some(UpgradePolicyLockState::LegacyV1(lock)) => Some(lock),
        Some(UpgradePolicyLockState::CurrentV1_1(lock)) if modified_lock_sealed_artifact => {
            Some(lock)
        }
        Some(UpgradePolicyLockState::CurrentV1_1(_)) | None => None,
    };
    if let Some(existing_lock) = lock_to_reseal {
        if resumed_pre_4b_lock || updated_files.iter().any(|p| p == "_genesis/constitution.yaml") {
            let (merged_const, _) = cortex_core::Constitution::load_from_workspace(&opts.workspace)
                .map_err(|e| {
                    UpgradeError::PolicyTamper(format!(
                        "POLICY_TAMPER_DETECTED: failed reloading merged `_genesis/constitution.yaml`: {e}"
                    ))
                })?;
            let axiom_violations = cortex_core::check_required_axioms(
                &existing_lock.effective_controls,
                &merged_const,
            );
            if !axiom_violations.is_empty() {
                return Err(UpgradeError::PolicyTamper(format!(
                    "POLICY_TAMPER_DETECTED: merged constitution violates locked required axioms: {}",
                    axiom_violations.join("; ")
                )));
            }
        }
        let preserved_controls = cortex_core::merge_policy_ratchet(
            &existing_lock.effective_controls,
            &existing_lock.effective_controls,
        )
        .map_err(|v| {
            UpgradeError::PolicyTamper(format!("POLICY_RATCHET_VIOLATION: {}", v.join("; ")))
        })?;
        let resealed_lock = cortex_core::compute_policy_lock(
            &opts.workspace,
            &preserved_controls,
            &existing_lock.hierarchy,
        )
        .map_err(UpgradeError::PolicyTamper)?;
        cortex_core::write_policy_lock_nofollow(&opts.workspace, &resealed_lock)
            .map_err(|e| UpgradeError::UsageOrIo(format!("failed upgrading policy.lock.json: {e}")))?;
        let lock_bytes = read_regular_bytes_nofollow(
            &opts.workspace.join(cortex_core::POLICY_LOCK_FILENAME),
            cortex_core::MAX_POLICY_LOCK_BYTES as u64,
        )
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed hashing upgraded policy.lock.json: {e}")))?;
        journal.applied_files.insert(
            cortex_core::POLICY_LOCK_FILENAME.to_string(),
            sha256_hex(&lock_bytes),
        );
        updated_files.push(cortex_core::POLICY_LOCK_FILENAME.to_string());
    }

    journal.transition(JournalState::FilesApplied);
    save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed updating journal after file apply: {e}")))?;

    // Step (5): Additive SQLite migrations in a single `BEGIN IMMEDIATE` transaction.
    let mut applied_migrations = Vec::new();
    if !opts.skip_db && !journal.db_migrated {
        let db_path = opts.effective_db_path();
        if db_path.is_file() {
            let conn = Connection::open_with_flags(
                &db_path,
                OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| {
                UpgradeError::UsageOrIo(format!(
                    "failed opening `{}` for additive migrations: {e}",
                    db_path.display()
                ))
            })?;
            applied_migrations = apply_pending_migrations(&conn).map_err(|e| {
                UpgradeError::UsageOrIo(format!("additive SQLite migration failed: {e}"))
            })?;
        }
        journal.db_migrated = true;
        journal.transition(JournalState::DbMigrated);
        save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal)
            .map_err(|e| UpgradeError::UsageOrIo(format!("failed updating journal after DB migrate: {e}")))?;
    }

    // Step (6): Rewrite `.cortex/managed.lock.json` LAST, mark journal Completed, clean staging.
    let manifest_path = write_manifest_nofollow(&opts.workspace, &next_manifest)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed writing manifest: {e}")))?;

    journal.transition(JournalState::Completed);
    save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed finalizing journal: {e}")))?;
    cleanup_staged_payload(&opts.workspace, &opts.cortex_home);

    let mut modified_protected_paths: Vec<String> = updated_files
        .iter()
        .filter(|p| is_ci_protected_tamper_path(p))
        .cloned()
        .collect();
    modified_protected_paths.push(MANIFEST_REL_PATH.to_string());
    modified_protected_paths.sort();
    modified_protected_paths.dedup();
    let git_commit_guidance =
        format_git_commit_guidance(&modified_protected_paths, &plan.from_version, &plan.to_version);

    Ok(UpgradeApplyReport {
        upgrade_id: journal.upgrade_id,
        from_version: plan.from_version,
        to_version: plan.to_version,
        semver_delta: plan.semver_delta,
        backup_id,
        backup_dir,
        updated_files,
        merge_files,
        preserved_user_data,
        applied_migrations,
        manifest_path,
        resumed_from_journal,
        modified_protected_paths,
        git_commit_guidance,
    })
}

/// Preview or execute `--adopt` for a legacy workspace lacking `.cortex/managed.lock.json`.
///
/// Matches each existing managed file against current canonical templates and the embedded
/// historical (`3.5.0`) template hash table:
/// - Pristine match at current binary version -> recorded at `current_version`.
/// - Pristine match at `3.5.0` -> recorded at `3.5.0` with its exact `3.5.0` hash so a follow-up
///   `cortex upgrade` classifies it cleanly as `SAFE_TEMPLATE_UPDATE`.
/// - Locally customized managed file -> recorded with the expected `3.5.0` (or canonical) hash so
///   a follow-up `cortex upgrade` classifies it as `CONFLICT_NEEDS_MERGE` and NEVER overwrites edits.
pub fn adopt_workspace_plan(opts: &UpgradeOptions) -> Result<(ManagedLockManifest, AdoptReport), UpgradeError> {
    let existing = load_manifest_nofollow(&opts.workspace).map_err(|e| match e {
        ManifestError::TamperedOrMalformed(msg) => UpgradeError::PolicyTamper(msg),
        ManifestError::Io(msg) => UpgradeError::UsageOrIo(msg),
    })?;
    let current_ver = opts.effective_target_version();
    let catalog = resolve_catalog(opts, existing.as_ref());
    let mut manifest = ManagedLockManifest::new(&current_ver);
    let mut adopted_entries = Vec::new();

    for (rel, tpl) in &catalog {
        if is_explicit_user_data_path(rel) {
            continue;
        }
        let Some((_, on_disk_hash)) = read_on_disk_template_hash(&opts.workspace, rel, tpl.mode)? else {
            continue;
        };

        let (managed_version, recorded_hash, status) = if tpl.mode == ManagedMode::KeyManagedConstitution {
            (
                current_ver.clone(),
                on_disk_hash,
                "adopted_key_managed_constitution".to_string(),
            )
        } else if constant_time_eq(on_disk_hash.as_bytes(), tpl.template_hash.as_bytes()) {
            (
                current_ver.clone(),
                tpl.template_hash.clone(),
                "adopted_current_pristine".to_string(),
            )
        } else if let Some((hist_ver, _)) =
            match_historical_template(rel, &on_disk_hash, &opts.extra_historical_bases)
        {
            (
                hist_ver.clone(),
                on_disk_hash,
                format!("adopted_historical_pristine({hist_ver})"),
            )
        } else {
            // Locally customized file: anchor expected hash to v3.5.0 (if known) or current
            // canonical template so `cortex upgrade` always preserves the customization.
            let anchor_hash = historical_v350_hash_for(rel)
                .unwrap_or_else(|| tpl.template_hash.clone());
            let anchor_ver = if historical_v350_hash_for(rel).is_some() {
                "3.5.0".to_string()
            } else {
                current_ver.clone()
            };
            (
                anchor_ver,
                anchor_hash,
                "adopted_customized_needs_merge".to_string(),
            )
        };

        manifest.entries.insert(
            rel.clone(),
            ManagedEntry {
                managed_version: managed_version.clone(),
                template_hash: recorded_hash,
                mode: tpl.mode,
            },
        );
        adopted_entries.push(AdoptEntryReport {
            path: rel.clone(),
            managed_version,
            mode: tpl.mode,
            status,
        });
    }

    let preserved_user_data = discover_user_data_paths(&opts.workspace);
    let manifest_path = opts.workspace.join(MANIFEST_REL_PATH);
    let report = AdoptReport {
        dry_run: true,
        cortex_version: current_ver,
        manifest_path,
        adopted_entries,
        preserved_user_data,
        git_commit_guidance: None,
    };
    Ok((manifest, report))
}

/// Write `.cortex/managed.lock.json` via `--adopt` after human approval.
pub fn adopt_workspace_verified(
    opts: &UpgradeOptions,
    _approval: HumanApproval,
) -> Result<AdoptReport, UpgradeError> {
    let (manifest, mut report) = adopt_workspace_plan(opts)?;
    let manifest_path = write_manifest_nofollow(&opts.workspace, &manifest)
        .map_err(|e| UpgradeError::UsageOrIo(format!("failed writing manifest: {e}")))?;
    report.dry_run = false;
    report.manifest_path = manifest_path;
    let guidance = format_git_commit_guidance(
        &[MANIFEST_REL_PATH.to_string()],
        &manifest.min_managed_version(),
        &manifest.cortex_version,
    );
    report.git_commit_guidance = Some(guidance);
    Ok(report)
}

/// Verify backup manifest SHA-256 digests and atomically roll back files + SQLite DBs.
pub fn rollback_upgrade_verified(
    opts: &UpgradeOptions,
    backup_id: Option<&str>,
    _approval: HumanApproval,
) -> Result<RollbackReport, UpgradeError> {
    ensure_daemon_socket_not_listening(&opts.effective_socket_path())?;
    let report = restore_verified_backup(
        &opts.workspace,
        &opts.cortex_home,
        backup_id,
        opts.db_override.as_deref(),
    )
    .map_err(|msg| {
        if msg.contains("POLICY_TAMPER_DETECTED") {
            UpgradeError::PolicyTamper(msg)
        } else if msg.contains("CHECKSUM_MISMATCH") {
            UpgradeError::ChecksumMismatch(msg)
        } else {
            UpgradeError::UsageOrIo(msg)
        }
    })?;
    if let Ok(Some(mut journal)) = load_journal_nofollow(&opts.workspace, &opts.cortex_home) {
        journal.transition(JournalState::RolledBack);
        let _ = save_journal_nofollow(&opts.workspace, &opts.cortex_home, &journal);
        cleanup_staged_payload(&opts.workspace, &opts.cortex_home);
    }
    Ok(report)
}

/// Strictly read-only workspace template drift assessment (`0` writes, `0` heavy init)
/// shared by `DOC-10`, `cortex status`, and the `PreInvocation` passive drift notice.
pub fn summarize_workspace_drift(
    workspace_root: &Path,
    binary_version_override: Option<&str>,
) -> WorkspaceDriftStatus {
    summarize_workspace_drift_with_cortex_home(workspace_root, None, binary_version_override)
}

/// Strictly read-only workspace template drift assessment that also audits the out-of-tree
/// `<cortex_home>/upgrades/<ws_stem>/backups` directory (and legacy `.cortex/backups` if present).
pub fn summarize_workspace_drift_with_cortex_home(
    workspace_root: &Path,
    cortex_home: Option<&Path>,
    binary_version_override: Option<&str>,
) -> WorkspaceDriftStatus {
    let binary_version = binary_version_override
        .unwrap_or(crate::CORTEX_CLI_VERSION)
        .to_string();

    if let Err(msg) = verify_backups_dir_security(workspace_root, cortex_home, current_euid()) {
        return WorkspaceDriftStatus::TamperedOrMalformed { detail: msg };
    }

    let manifest = match load_manifest_nofollow(workspace_root) {
        Ok(Some(m)) => m,
        Ok(None) => {
            if workspace_has_any_cortex_templates(workspace_root) {
                return WorkspaceDriftStatus::LegacyUnmanaged {
                    binary_version,
                    remediation: "Run `cortex upgrade --adopt --dry-run` to adopt managed workspace templates into `.cortex/managed.lock.json`".to_string(),
                };
            }
            return WorkspaceDriftStatus::NotCortexWorkspace;
        }
        Err(ManifestError::TamperedOrMalformed(msg)) | Err(ManifestError::Io(msg)) => {
            return WorkspaceDriftStatus::TamperedOrMalformed { detail: msg };
        }
    };

    let min_ver = manifest.min_managed_version();
    let max_ver = manifest.max_managed_version();
    let delta = if classify_semver_delta(&max_ver, &binary_version) == Some(SemverDelta::Downgrade) {
        SemverDelta::Downgrade
    } else {
        classify_semver_delta(&min_ver, &binary_version).unwrap_or(SemverDelta::UpToDate)
    };

    let mut drifted_files = Vec::new();
    for (rel, entry) in &manifest.entries {
        match read_on_disk_template_hash(workspace_root, rel, entry.mode) {
            Ok(Some((_, on_disk_hash))) => {
                if !constant_time_eq(
                    on_disk_hash.as_bytes(),
                    entry.template_hash.to_ascii_lowercase().as_bytes(),
                ) {
                    drifted_files.push(rel.clone());
                }
            }
            Ok(None) => {
                drifted_files.push(format!("{rel}(missing)"));
            }
            Err(UpgradeError::PolicyTamper(msg)) => {
                return WorkspaceDriftStatus::TamperedOrMalformed { detail: msg };
            }
            Err(_) => {
                drifted_files.push(format!("{rel}(unreadable)"));
            }
        }
    }

    if delta == SemverDelta::Downgrade {
        return WorkspaceDriftStatus::Drifted {
            from_version: max_ver.clone(),
            to_version: binary_version.clone(),
            semver_delta: SemverDelta::Downgrade,
            drifted_files,
            remediation: format!(
                "Workspace requires Cortex >= {max_ver} (running {binary_version}); upgrade your binary"
            ),
        };
    }

    if delta != SemverDelta::UpToDate || !drifted_files.is_empty() {
        return WorkspaceDriftStatus::Drifted {
            from_version: min_ver,
            to_version: binary_version,
            semver_delta: delta,
            drifted_files,
            remediation: "Run `cortex upgrade --dry-run` to preview non-destructive template updates".to_string(),
        };
    }

    WorkspaceDriftStatus::UpToDate {
        version: binary_version,
        managed_count: manifest.entries.len(),
    }
}

/// Concise single-line passive drift notice for `PreInvocation` hooks (`None` when up-to-date
/// or non-Cortex workspace; never blocks).
pub fn quick_drift_notice_line(workspace_root: &Path) -> Option<String> {
    match summarize_workspace_drift(workspace_root, None) {
        WorkspaceDriftStatus::UpToDate { .. } | WorkspaceDriftStatus::NotCortexWorkspace => None,
        WorkspaceDriftStatus::LegacyUnmanaged { binary_version, .. } => Some(format!(
            "[CORTEX-OS NOTICE: workspace templates are unmanaged (binary v{binary_version}) — run `cortex upgrade --adopt --dry-run`]"
        )),
        WorkspaceDriftStatus::Drifted {
            from_version,
            to_version,
            semver_delta: SemverDelta::Downgrade,
            ..
        } => Some(format!(
            "[CORTEX-OS NOTICE: workspace templates target v{from_version} > running binary v{to_version} — upgrade your cortex binary]"
        )),
        WorkspaceDriftStatus::Drifted {
            from_version,
            to_version,
            semver_delta,
            drifted_files,
            ..
        } => Some(format!(
            "[CORTEX-OS NOTICE: workspace template drift detected ({} {} -> {}, drifted_files={}) — run `cortex upgrade --dry-run`]",
            semver_delta.as_str(),
            from_version,
            to_version,
            drifted_files.len()
        )),
        WorkspaceDriftStatus::TamperedOrMalformed { .. } => Some(
            "[CORTEX-OS NOTICE: `.cortex/managed.lock.json` failed integrity check — run `cortex doctor`]"
                .to_string(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template,
        verify_policy_lock_nofollow,
    };

    #[derive(Serialize)]
    struct TestLegacyV1Payload<'a> {
        schema_version: &'a str,
        effective_controls: &'a PolicyControls,
        hierarchy: &'a [String],
        constitution_blake3: &'a Option<String>,
        rules_blake3: &'a BTreeMap<String, String>,
    }

    fn write_legacy_v1_policy_lock(
        ws: &Path,
        controls: &PolicyControls,
        hierarchy: &[String],
        constitution_bytes: &[u8],
    ) -> String {
        let constitution_blake3 = Some(blake3::hash(constitution_bytes).to_hex().to_string());
        let rules_blake3: BTreeMap<String, String> = BTreeMap::new();
        let canonical = serde_json::to_vec(&TestLegacyV1Payload {
            schema_version: "1.0",
            effective_controls: controls,
            hierarchy,
            constitution_blake3: &constitution_blake3,
            rules_blake3: &rules_blake3,
        })
        .expect("serialize canonical v1 payload");
        let lock_blake3 = blake3::hash(&canonical).to_hex().to_string();
        let lock_json = serde_json::json!({
            "schema_version": "1.0",
            "effective_controls": controls,
            "hierarchy": hierarchy,
            "constitution_blake3": constitution_blake3,
            "rules_blake3": rules_blake3,
            "lock_blake3": lock_blake3,
        });
        let raw = format!(
            "{}\n",
            serde_json::to_string_pretty(&lock_json).expect("pretty json")
        );
        fs::write(ws.join(cortex_core::POLICY_LOCK_FILENAME), &raw).expect("write v1 lock");
        raw
    }

    #[test]
    fn legacy_policy_lock_v1_plan_apply_and_rollback_preserves_controls() {
        let root = std::env::temp_dir().join(format!(
            "cx-upgrade-v1-lock-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join(".cortex")).unwrap();
        fs::create_dir_all(ws.join(".cortex-pack")).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let constitution =
            build_constitution_from_template(PolicyTemplateKind::Strict, Some("team/payments"));
        constitution.write_to_workspace_nofollow(&ws).unwrap();
        let constitution_bytes = fs::read(ws.join("_genesis/constitution.yaml")).unwrap();
        fs::write(ws.join("_genesis/maintainers.toml"), "quorum_one_way_door = 2\n").unwrap();
        fs::write(
            ws.join(".cortex-pack/custom.pack"),
            "{\"id\":\"custom\"}\n",
        )
        .unwrap();

        // Seed a minimal managed manifest at 3.7.0 so `plan_upgrade` and `apply_upgrade_verified`
        // run cleanly against a single synthetic catalog entry + legacy v1.0 policy.lock.json.
        let mut manifest = ManagedLockManifest::new("3.7.0");
        let tpl_old = b"managed-v1\n";
        let tpl_new = b"managed-v2\n";
        fs::write(ws.join("AGENTS.md"), tpl_old).unwrap();
        manifest.entries.insert(
            "AGENTS.md".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: sha256_hex(tpl_old),
                mode: ManagedMode::FullTemplate,
            },
        );
        write_manifest_nofollow(&ws, &manifest).unwrap();

        let controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        let hierarchy = vec!["org:balanced".to_string(), "repo:strict".to_string()];
        let v1_raw = write_legacy_v1_policy_lock(&ws, &controls, &hierarchy, &constitution_bytes);

        let mut catalog = BTreeMap::new();
        catalog.insert(
            "AGENTS.md".to_string(),
            CanonicalTemplate {
                rel_path: "AGENTS.md".to_string(),
                mode: ManagedMode::FullTemplate,
                file_mode: 0o644,
                content: tpl_new.to_vec(),
                template_hash: sha256_hex(tpl_new),
            },
        );

        let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
        opts.skip_db = true;
        opts.target_version_override = Some("3.7.1".to_string());
        opts.catalog_override = Some(catalog);
        opts.socket_override = Some(root.join("missing.sock"));

        // 1. `plan_upgrade` surfaces legacy policy.lock.json as `AdditiveSchemaMigration`.
        let plan = plan_upgrade(&opts).expect("plan_upgrade v1 lock");
        let lock_entry = plan
            .entries
            .iter()
            .find(|e| e.path == cortex_core::POLICY_LOCK_FILENAME)
            .expect("policy.lock.json plan entry");
        assert_eq!(lock_entry.classification, UpgradeClass::AdditiveSchemaMigration);
        assert_eq!(
            lock_entry.detail,
            "legacy policy.lock.json schema_version 1.0 -> 1.1 upgrade (adds maintainers_blake3 + packs_blake3; effective_controls preserved verbatim)"
        );
        assert_eq!(lock_entry.mode, None);

        // 2. `apply_upgrade_verified` upgrades policy.lock.json to v1.1, preserves controls/hierarchy,
        //    and surfaces `policy.lock.json` in `updated_files`, `modified_protected_paths`, and `git_commit_guidance`.
        let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("unit-test"))
            .expect("apply_upgrade_verified");
        assert!(
            report
                .updated_files
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert!(
            report
                .modified_protected_paths
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert!(report.git_commit_guidance.contains(cortex_core::POLICY_LOCK_FILENAME));

        let verified = verify_policy_lock_nofollow(&ws)
            .expect("verify upgraded v1.1 policy.lock.json")
            .expect("lock present");
        assert_eq!(verified.schema_version, "1.1");
        assert_eq!(verified.effective_controls, controls);
        assert_eq!(verified.hierarchy, hierarchy);
        assert!(verified.maintainers_blake3.is_some());
        assert!(verified.packs_blake3.contains_key("custom.pack"));

        // 3. Re-planning after upgrade does NOT re-emit a policy.lock.json migration entry.
        let post_plan = plan_upgrade(&opts).expect("post-upgrade plan");
        assert!(
            !post_plan
                .entries
                .iter()
                .any(|e| e.path == cortex_core::POLICY_LOCK_FILENAME)
        );

        // 4. Verified rollback restores the exact original v1.0 `policy.lock.json`.
        let _rb = rollback_upgrade_verified(
            &opts,
            Some(&report.backup_id),
            HumanApproval::verified_tty("unit-test"),
        )
        .expect("rollback restores v1.0 lock");
        assert_eq!(
            fs::read_to_string(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap(),
            v1_raw
        );

        // 5. Tampered legacy v1.0 `policy.lock.json` fails closed in `plan_upgrade`.
        fs::write(
            ws.join(cortex_core::POLICY_LOCK_FILENAME),
            v1_raw.replace("\"repo:strict\"", "\"repo:relaxed\""),
        )
        .unwrap();
        let err = plan_upgrade(&opts).expect_err("tampered v1.0 lock must fail closed");
        assert!(matches!(err, UpgradeError::PolicyTamper(_)));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h10_v1_1_policy_lock_reseals_on_constitution_merge_passes_doc13_and_rolls_back_byte_identically() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-upgrade-h10-v11-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join(".cortex")).unwrap();
        fs::create_dir_all(ws.join(".cortex-pack")).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let mut constitution =
            build_constitution_from_template(PolicyTemplateKind::Strict, Some("team/payments"));
        constitution.axioms.push(cortex_core::ConstitutionAxiom {
            id: "AX-CUSTOM-99".to_string(),
            statement: "Never relax cryptographic sealing during workspace upgrades.".to_string(),
            reversibility: cortex_core::Reversibility::OneWayDoor,
            weight: 0.99,
            review_horizon_days: 90,
        });
        constitution.write_to_workspace_nofollow(&ws).unwrap();
        let pre_constitution_bytes = fs::read(ws.join("_genesis/constitution.yaml")).unwrap();

        // Seed valid maintainers.toml + .cortex-pack so DOC-13 validates everything end-to-end.
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            "version = \"1\"\nquorum_one_way_door = 2\nquorum_two_way_door = 1\n",
        )
        .unwrap();
        fs::write(ws.join(".cortex-pack/custom.pack"), "{\"id\":\"custom\"}\n").unwrap();

        let controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        let hierarchy = vec!["org:balanced".to_string(), "repo:strict".to_string()];
        let initial_lock = cortex_core::compute_policy_lock(&ws, &controls, &hierarchy)
            .expect("compute initial v1.1 lock");
        cortex_core::write_policy_lock_nofollow(&ws, &initial_lock)
            .expect("write initial v1.1 lock");
        let pre_lock_bytes = fs::read(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap();
        let pre_constitution_blake3 = initial_lock.constitution_blake3.clone();

        // Seed `.cortex/managed.lock.json` at v3.7.0 tracking `_genesis/constitution.yaml` & `AGENTS.md`.
        let tpl_old = b"agents-v1\n";
        let tpl_new = b"agents-v2\n";
        fs::write(ws.join("AGENTS.md"), tpl_old).unwrap();
        let mut manifest = ManagedLockManifest::new("3.7.0");
        manifest.entries.insert(
            "AGENTS.md".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: sha256_hex(tpl_old),
                mode: ManagedMode::FullTemplate,
            },
        );
        manifest.entries.insert(
            "_genesis/constitution.yaml".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: constitution_managed_keys_hash(
                    &String::from_utf8_lossy(&pre_constitution_bytes),
                )
                .unwrap(),
                mode: ManagedMode::KeyManagedConstitution,
            },
        );
        write_manifest_nofollow(&ws, &manifest).unwrap();

        // Target catalog bumps `_genesis/constitution.yaml` schema `version` to `"3.4"` and adds a new key.
        let target_constitution = "\
version: \"3.4\"
identity:
  profile: \"Default\"
  primary_language: \"en\"
  preserve_english_terms: true
schema_feature_flag: \"enabled\"
axioms: []
";
        let mut catalog = BTreeMap::new();
        catalog.insert(
            "AGENTS.md".to_string(),
            CanonicalTemplate {
                rel_path: "AGENTS.md".to_string(),
                mode: ManagedMode::FullTemplate,
                file_mode: 0o644,
                content: tpl_new.to_vec(),
                template_hash: sha256_hex(tpl_new),
            },
        );
        catalog.insert(
            "_genesis/constitution.yaml".to_string(),
            CanonicalTemplate {
                rel_path: "_genesis/constitution.yaml".to_string(),
                mode: ManagedMode::KeyManagedConstitution,
                file_mode: 0o644,
                content: target_constitution.as_bytes().to_vec(),
                template_hash: constitution_managed_keys_hash(target_constitution).unwrap(),
            },
        );

        let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
        opts.skip_db = true;
        opts.target_version_override = Some("3.8.0".to_string());
        opts.catalog_override = Some(catalog);
        opts.socket_override = Some(root.join("missing.sock"));

        // 1. `plan_upgrade` classifies `_genesis/constitution.yaml` as SafeTemplateUpdate AND
        //    `policy.lock.json` as AdditiveSchemaMigration (v1.1 re-seal).
        let plan = plan_upgrade(&opts).expect("plan v1.1 constitution upgrade");
        assert!(plan.entries.iter().any(|e| {
            e.path == "_genesis/constitution.yaml"
                && e.classification == UpgradeClass::SafeTemplateUpdate
        }));
        assert!(plan.entries.iter().any(|e| {
            e.path == cortex_core::POLICY_LOCK_FILENAME
                && e.classification == UpgradeClass::AdditiveSchemaMigration
        }));

        // 2. `apply_upgrade_verified` merges constitution preserving user axioms, backs up pre-upgrade
        //    `policy.lock.json` out-of-tree, and re-seals `policy.lock.json` as v1.1 monotonically.
        let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("unit-test"))
            .expect("apply v1.1 upgrade");
        assert!(report.updated_files.iter().any(|p| p == "_genesis/constitution.yaml"));
        assert!(
            report
                .updated_files
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert!(
            report
                .modified_protected_paths
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert!(report.git_commit_guidance.contains(cortex_core::POLICY_LOCK_FILENAME));
        assert!(report.backup_dir.join("files").join(cortex_core::POLICY_LOCK_FILENAME).is_file());
        assert!(report.backup_dir.join("files/_genesis/constitution.yaml").is_file());

        let merged_const_raw = fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap();
        assert!(merged_const_raw.contains("3.4"));
        assert!(merged_const_raw.contains("schema_feature_flag"));
        assert!(merged_const_raw.contains("AX-CUSTOM-99"));
        assert!(merged_const_raw.contains("team/payments"));

        let journal = load_journal_nofollow(&ws, &ch)
            .expect("load journal")
            .expect("journal exists");
        assert!(journal.applied_files.contains_key(cortex_core::POLICY_LOCK_FILENAME));

        // 3. `verify_policy_lock_nofollow` and `DOC-13` BOTH PASS with preserved controls & new digest!
        let resealed = verify_policy_lock_nofollow(&ws)
            .expect("verify resealed v1.1 policy.lock.json")
            .expect("lock present");
        assert_eq!(resealed.schema_version, "1.1");
        assert_eq!(resealed.effective_controls, controls);
        assert_eq!(resealed.hierarchy, hierarchy);
        assert_ne!(resealed.constitution_blake3, pre_constitution_blake3);
        assert_eq!(resealed.maintainers_blake3, initial_lock.maintainers_blake3);
        assert_eq!(resealed.packs_blake3, initial_lock.packs_blake3);

        let doc_report = crate::doctor::execute_doctor_checks(&crate::doctor::DoctorOptions {
            workspace: ws.clone(),
            cortex_home: ch.clone(),
            socket_override: Some(root.join("missing.sock")),
            heavy_inits: 0,
        });
        let doc13 = doc_report
            .checks
            .iter()
            .find(|c| c.id == "DOC-13")
            .expect("DOC-13 check present");
        assert_eq!(doc13.status, "ok", "DOC-13 failed after v1.1 reseal: {doc13:?}");

        // 4. Re-planning after upgrade emits NO policy.lock.json migration entry.
        let post_plan = plan_upgrade(&opts).expect("post-upgrade plan");
        assert!(
            !post_plan
                .entries
                .iter()
                .any(|e| e.path == cortex_core::POLICY_LOCK_FILENAME)
        );

        // 5. `--rollback` restores BYTE-IDENTICAL pre-upgrade `_genesis/constitution.yaml` & `policy.lock.json`.
        let rb = rollback_upgrade_verified(
            &opts,
            Some(&report.backup_id),
            HumanApproval::verified_tty("unit-test"),
        )
        .expect("rollback v1.1 upgrade");
        assert!(rb.restored_files.iter().any(|p| p == "_genesis/constitution.yaml"));
        assert!(
            rb.restored_files
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert_eq!(
            fs::read(ws.join("_genesis/constitution.yaml")).unwrap(),
            pre_constitution_bytes
        );
        assert_eq!(
            fs::read(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap(),
            pre_lock_bytes
        );
        let rolled_back_lock = verify_policy_lock_nofollow(&ws)
            .expect("verify rolled-back v1.1 policy.lock.json")
            .expect("lock present");
        assert_eq!(rolled_back_lock, initial_lock);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn h10_v1_1_policy_lock_untouched_when_only_non_sealed_template_updates() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!("cx-upgrade-h10-noop-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let ch = root.join("ch");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let constitution =
            build_constitution_from_template(PolicyTemplateKind::Balanced, Some("team/core"));
        constitution.write_to_workspace_nofollow(&ws).unwrap();
        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let lock = cortex_core::compute_policy_lock(&ws, &controls, &["repo:balanced".to_string()])
            .unwrap();
        cortex_core::write_policy_lock_nofollow(&ws, &lock).unwrap();
        let pre_lock_bytes = fs::read(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap();

        let tpl_old = b"agents-old\n";
        let tpl_new = b"agents-new\n";
        fs::write(ws.join("AGENTS.md"), tpl_old).unwrap();
        let mut manifest = ManagedLockManifest::new("3.7.0");
        manifest.entries.insert(
            "AGENTS.md".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: sha256_hex(tpl_old),
                mode: ManagedMode::FullTemplate,
            },
        );
        write_manifest_nofollow(&ws, &manifest).unwrap();

        let mut catalog = BTreeMap::new();
        catalog.insert(
            "AGENTS.md".to_string(),
            CanonicalTemplate {
                rel_path: "AGENTS.md".to_string(),
                mode: ManagedMode::FullTemplate,
                file_mode: 0o644,
                content: tpl_new.to_vec(),
                template_hash: sha256_hex(tpl_new),
            },
        );

        let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
        opts.skip_db = true;
        opts.target_version_override = Some("3.7.1".to_string());
        opts.catalog_override = Some(catalog);
        opts.socket_override = Some(root.join("missing.sock"));

        let plan = plan_upgrade(&opts).expect("plan non-sealed update");
        assert!(
            !plan
                .entries
                .iter()
                .any(|e| e.path == cortex_core::POLICY_LOCK_FILENAME)
        );
        let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("unit-test"))
            .expect("apply non-sealed update");
        assert!(
            !report
                .updated_files
                .iter()
                .any(|p| p == cortex_core::POLICY_LOCK_FILENAME)
        );
        assert_eq!(
            fs::read(ws.join(cortex_core::POLICY_LOCK_FILENAME)).unwrap(),
            pre_lock_bytes
        );
        assert!(verify_policy_lock_nofollow(&ws).unwrap().is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn wave6_h10_crash_resume_between_step4_and_step4b_reseals_policy_lock() {
        use cortex_core::{
            PolicyControls, PolicyTemplateKind, build_constitution_from_template,
            compute_policy_lock, verify_policy_lock_nofollow, write_policy_lock_nofollow,
        };

        let root = std::env::temp_dir().join(format!("cx-upg-h10-resume-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let ws = root.join("ws");
        let ch = root.join("cortex_home");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join(".cortex")).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let old_const = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("h10"));
        old_const.write_to_workspace_nofollow(&ws).unwrap();
        let old_const_yaml = fs::read_to_string(ws.join("_genesis/constitution.yaml")).unwrap();
        let lock = compute_policy_lock(
            &ws,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .unwrap();
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        let mut new_const = old_const.clone();
        new_const.version = "3.8".to_string();
        let new_const_yaml = new_const.to_yaml_string();

        let mut manifest = ManagedLockManifest::new("3.7.0");
        manifest.entries.insert(
            "_genesis/constitution.yaml".to_string(),
            ManagedEntry {
                managed_version: "3.7.0".to_string(),
                template_hash: constitution_managed_keys_hash(&old_const_yaml).unwrap(),
                mode: ManagedMode::KeyManagedConstitution,
            },
        );
        write_manifest_nofollow(&ws, &manifest).unwrap();

        let mut catalog = BTreeMap::new();
        catalog.insert(
            "_genesis/constitution.yaml".to_string(),
            CanonicalTemplate {
                rel_path: "_genesis/constitution.yaml".to_string(),
                mode: ManagedMode::KeyManagedConstitution,
                file_mode: 0o644,
                content: new_const_yaml.as_bytes().to_vec(),
                template_hash: constitution_managed_keys_hash(&new_const_yaml).unwrap(),
            },
        );

        let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
        opts.skip_db = true;
        opts.target_version_override = Some("3.8.0".to_string());
        opts.catalog_override = Some(catalog);
        opts.socket_override = Some(root.join("missing.sock"));

        // Simulate Step (1)-(2) backup + Staged journal, then Step (4) writing new constitution
        // followed by a crash BEFORE Step (4b) re-seals `policy.lock.json`!
        let plan_before = plan_upgrade(&opts).expect("plan pre-crash");
        let managed = vec![
            "_genesis/constitution.yaml".to_string(),
            cortex_core::POLICY_LOCK_FILENAME.to_string(),
        ];
        let (_bdir, bman) =
            create_verified_backup(&ws, &ch, &plan_before.from_version, &plan_before.to_version, &managed, &[])
                .expect("backup");
        let mut j = UpgradeJournal::new(
            &plan_before.from_version,
            &plan_before.to_version,
            &plan_before.manifest_hash,
            &bman.backup_id,
        );
        j.transition(JournalState::Staged);
        save_journal_nofollow(&ws, &ch, &j).expect("save staged journal");

        // Crash site: constitution updated on disk, policy.lock.json still has pre-Step-4 digest!
        fs::write(ws.join("_genesis/constitution.yaml"), &new_const_yaml).unwrap();
        assert!(
            verify_policy_lock_nofollow(&ws).is_err(),
            "sanity: pre-Step-4b lock is drifted against updated constitution"
        );

        // Resume MUST succeed cleanly and re-seal `policy.lock.json`!
        let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("resume-test"))
            .expect("H10 crash-resume between Step 4 and Step 4b must succeed");
        assert!(report.resumed_from_journal);
        assert!(
            verify_policy_lock_nofollow(&ws).unwrap().is_some(),
            "policy.lock.json must be cleanly re-sealed after crash-resume"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
