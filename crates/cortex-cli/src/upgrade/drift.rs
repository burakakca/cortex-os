//! Strictly read-only workspace template drift assessment (`DOC-10`, `cortex status`, and
//! `PreInvocation` passive drift notices; `0` writes, `0` heavy init; `ADR-0001`).

#![forbid(unsafe_code)]

use crate::ipc::{constant_time_eq, current_euid};
use crate::upgrade::backup::verify_backups_dir_security;
use crate::upgrade::catalog::workspace_has_any_cortex_templates;
use crate::upgrade::engine::{UpgradeError, read_on_disk_template_hash};
use crate::upgrade::manifest::{
    ManifestError, SemverDelta, classify_semver_delta, load_manifest_nofollow,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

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
