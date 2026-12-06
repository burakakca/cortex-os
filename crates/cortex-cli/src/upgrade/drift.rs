//! Strictly read-only workspace template drift assessment (`DOC-10`, `cortex status`, and
//! `PreInvocation` passive drift notices; `0` writes, `0` heavy init; `ADR-0001`, `ADR-0018`).
//!
//! Splits fast hash-only drift checks (`quick_drift_notice_line` for `< 15 ms` `PreInvocation`
//! hot path) from full Category B/C security-validated audits (`DOC-10` and `cortex status`).

#![forbid(unsafe_code)]

use crate::harnesses::git_hooks::{
    CANONICAL_MANAGED_GIT_HOOKS, LocalGitHookState, inspect_local_git_hook_nofollow,
};
use crate::ipc::{constant_time_eq, current_euid};
use crate::upgrade::backup::verify_backups_dir_security;
use crate::upgrade::catalog::workspace_has_any_cortex_templates;
use crate::upgrade::engine::{UpgradeError, read_on_disk_template_hash};
use crate::upgrade::local_prefs::load_local_prefs_nofollow;
use crate::upgrade::manifest::{
    ManifestError, SemverDelta, classify_semver_delta, is_workstation_local_git_hook_path,
    load_manifest_nofollow,
};
use crate::upgrade::validators::{
    CustomizationCategory, classify_customization_category, validate_customized_managed_bytes,
};
use cortex_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::Path;

/// Read-only workspace drift status shared across `DOC-10`, `cortex status`, and `PreInvocation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WorkspaceDriftStatus {
    UpToDate {
        version: String,
        managed_count: usize,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        customized_files: Vec<String>,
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
/// with full Category B/C customization security validation.
pub fn summarize_workspace_drift(
    workspace_root: &Path,
    binary_version_override: Option<&str>,
) -> WorkspaceDriftStatus {
    summarize_workspace_drift_with_cortex_home(workspace_root, None, binary_version_override)
}

/// Fast hash-only drift assessment for the `< 15 ms` `PreInvocation` hot path (zero YAML/JSON/
/// `DOC-09` parsing; `ADR-0018` §3).
pub fn summarize_workspace_drift_fast_hash_only(
    workspace_root: &Path,
    binary_version_override: Option<&str>,
) -> WorkspaceDriftStatus {
    summarize_workspace_drift_inner(workspace_root, None, binary_version_override, false)
}

/// Strictly read-only workspace template drift assessment that audits out-of-tree
/// `<cortex_home>/upgrades/<ws_stem>/{backups,staging,bases,local_prefs.json}` and runs full
/// Category B/C pure-buffer security validators on active `customization` entries (`ADR-0018` §3).
pub fn summarize_workspace_drift_with_cortex_home(
    workspace_root: &Path,
    cortex_home: Option<&Path>,
    binary_version_override: Option<&str>,
) -> WorkspaceDriftStatus {
    summarize_workspace_drift_inner(workspace_root, cortex_home, binary_version_override, true)
}

fn summarize_workspace_drift_inner(
    workspace_root: &Path,
    cortex_home: Option<&Path>,
    binary_version_override: Option<&str>,
    run_full_security_validators: bool,
) -> WorkspaceDriftStatus {
    let binary_version = binary_version_override
        .unwrap_or(crate::CORTEX_CLI_VERSION)
        .to_string();

    if let Err(msg) = verify_backups_dir_security(workspace_root, cortex_home, current_euid()) {
        return WorkspaceDriftStatus::TamperedOrMalformed { detail: msg };
    }
    if run_full_security_validators
        && let Some(ch) = cortex_home
        && let Err(msg) = load_local_prefs_nofollow(workspace_root, ch)
    {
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
    let mut customized_files = Vec::new();

    for (rel, entry) in &manifest.entries {
        if run_full_security_validators
            && entry.customization.is_some()
            && classify_customization_category(rel) == CustomizationCategory::CategoryA
        {
            return WorkspaceDriftStatus::TamperedOrMalformed {
                detail: format!(
                    "POLICY_TAMPER_DETECTED: Category A path `{rel}` cannot carry a `customization` record in `.cortex/managed.lock.json`"
                ),
            };
        }
        if is_workstation_local_git_hook_path(rel) {
            match inspect_local_git_hook_nofollow(workspace_root, rel) {
                Ok(LocalGitHookState::Absent | LocalGitHookState::Foreign { .. }) => continue,
                Ok(LocalGitHookState::Managed { bytes, .. }) => {
                    let on_disk_hash = sha256_hex(&bytes);
                    let expected_hash = CANONICAL_MANAGED_GIT_HOOKS
                        .iter()
                        .find(|(p, _)| *p == rel.as_str())
                        .map(|(_, body)| sha256_hex(body.as_bytes()))
                        .unwrap_or_else(|| entry.template_hash.clone());
                    if !constant_time_eq(on_disk_hash.as_bytes(), expected_hash.as_bytes()) {
                        drifted_files.push(rel.clone());
                    }
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    return WorkspaceDriftStatus::TamperedOrMalformed {
                        detail: e.to_string(),
                    };
                }
                Err(_) => {
                    drifted_files.push(format!("{rel}(unreadable)"));
                    continue;
                }
            }
        }
        match read_on_disk_template_hash(workspace_root, rel, entry.mode) {
            Ok(Some((bytes, on_disk_hash))) => {
                if constant_time_eq(
                    on_disk_hash.as_bytes(),
                    entry.template_hash.as_bytes(),
                ) {
                    continue;
                }
                if let Some(ref cust) = entry.customization
                    && constant_time_eq(on_disk_hash.as_bytes(), cust.local_hash.as_bytes())
                {
                    if run_full_security_validators
                        && let Err(verr) = validate_customized_managed_bytes(
                            rel,
                            &bytes,
                            Some(workspace_root),
                            cortex_home,
                        )
                    {
                        return WorkspaceDriftStatus::TamperedOrMalformed {
                            detail: format!(
                                "customized managed file `{rel}` failed security audit: {}",
                                verr.into_message()
                            ),
                        };
                    }
                    customized_files.push(rel.clone());
                    continue;
                }
                drifted_files.push(rel.clone());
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

    // Inspect workstation-local canonical Git hooks directly on disk (`ADR-0023` §2–§4)
    // even when `.git/hooks/*` is excluded from `.cortex/managed.lock.json`.
    for &(hook_rel, canonical_body) in CANONICAL_MANAGED_GIT_HOOKS {
        if manifest.entries.contains_key(hook_rel) {
            continue;
        }
        match inspect_local_git_hook_nofollow(workspace_root, hook_rel) {
            Ok(LocalGitHookState::Absent | LocalGitHookState::Foreign { .. }) => {}
            Ok(LocalGitHookState::Managed { bytes, .. }) => {
                let on_disk_hash = sha256_hex(&bytes);
                let canonical_hash = sha256_hex(canonical_body.as_bytes());
                if !constant_time_eq(on_disk_hash.as_bytes(), canonical_hash.as_bytes()) {
                    drifted_files.push(hook_rel.to_string());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return WorkspaceDriftStatus::TamperedOrMalformed {
                    detail: e.to_string(),
                };
            }
            Err(_) => {
                drifted_files.push(format!("{hook_rel}(unreadable)"));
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
        customized_files,
    }
}

/// Concise single-line passive drift notice for `PreInvocation` hooks (`None` when up-to-date
/// or non-Cortex workspace; never blocks; fast hash-only per `ADR-0018` §3).
pub fn quick_drift_notice_line(workspace_root: &Path) -> Option<String> {
    match summarize_workspace_drift_fast_hash_only(workspace_root, None) {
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
