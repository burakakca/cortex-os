//! Workspace ownership manifest (`.cortex/managed.lock.json`) schema, `O_NOFOLLOW` I/O,
//! and SemVer delta classification (`ADR-0001`).

#![forbid(unsafe_code)]

pub use crate::upgrade::manifest_io::{
    collect_verified_customized_paths_nofollow, ensure_manifest_allows_write_for_current_cli,
    load_manifest_nofollow, record_generated_managed_files_nofollow,
    record_generated_managed_files_with_profile_nofollow,
    record_generated_managed_files_with_profile_preserving_nofollow, write_manifest_nofollow,
};
use crate::upgrade::validators::{
    CustomizationCategory, classify_customization_category, is_policy_lock_sealed_path_norm,
};
use cortex_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Component, Path};

/// Relative workspace path for the committed ownership manifest (`ADR-0001`).
pub const MANIFEST_REL_PATH: &str = ".cortex/managed.lock.json";
/// Current schema version of `.cortex/managed.lock.json`.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Hard upper bound on `.cortex/managed.lock.json` file size (1 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// Ownership mode for a managed workspace path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ManagedMode {
    /// Entire file is generated from an embedded canonical Cortex template.
    FullTemplate,
    /// Mixed file (`_genesis/constitution.yaml`) where only Cortex-managed schema keys
    /// are tracked while user axioms, identity, and expertise entries are preserved verbatim.
    KeyManagedConstitution,
}

/// Strict untrimmed lowercase 64-character SHA-256 hex validator (`^[0-9a-f]{64}$`; `ADR-0018` §1).
#[inline]
pub fn is_strict_lowercase_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Workspace-portable boolean bootstrap profile persisted in `.cortex/managed.lock.json`
/// (`ADR-0018` §1 — NEVER stores host-local executable paths such as `pin_bin`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapProfileRecord {
    #[serde(default)]
    pub lean_profile: bool,
    #[serde(default)]
    pub oss_contributor: bool,
}

/// Reconciled local customization metadata anchored against `ManagedEntry.template_hash`
/// (`ADR-0018` §1 — `template_hash` ALWAYS remains the upstream canonical base SHA-256).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomizationRecord {
    pub local_hash: String,
    pub acknowledged_version: String,
}

/// Single entry recorded in `.cortex/managed.lock.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedEntry {
    pub managed_version: String,
    pub template_hash: String,
    pub mode: ManagedMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub customization: Option<CustomizationRecord>,
}

/// Workspace ownership manifest serialized at `.cortex/managed.lock.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedLockManifest {
    pub manifest_schema: u32,
    pub cortex_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_profile: Option<BootstrapProfileRecord>,
    pub entries: BTreeMap<String, ManagedEntry>,
}

/// SemVer delta between workspace `managed_version` and running binary `cortex_version`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SemverDelta {
    Major,
    Minor,
    Patch,
    UpToDate,
    Downgrade,
}

impl SemverDelta {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Major => "major",
            Self::Minor => "minor",
            Self::Patch => "patch",
            Self::UpToDate => "up_to_date",
            Self::Downgrade => "downgrade",
        }
    }
}

/// Failure loading or validating `.cortex/managed.lock.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// Symlink, non-regular file, traversal path, invalid schema, or malformed JSON (`EXIT 78`).
    TamperedOrMalformed(String),
    /// Unexpected I/O error other than `NotFound`.
    Io(String),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TamperedOrMalformed(msg) | Self::Io(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for ManifestError {}

/// Parse a `MAJOR.MINOR.PATCH` SemVer string (ignoring optional `-prerelease` / `+build` suffix).
pub fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let core = raw
        .trim()
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Classify SemVer delta from `workspace_ver` to `target_binary_ver`.
pub fn classify_semver_delta(workspace_ver: &str, target_binary_ver: &str) -> Option<SemverDelta> {
    let from = parse_semver(workspace_ver)?;
    let to = parse_semver(target_binary_ver)?;
    if to == from {
        Some(SemverDelta::UpToDate)
    } else if to < from {
        Some(SemverDelta::Downgrade)
    } else if to.0 > from.0 {
        Some(SemverDelta::Major)
    } else if to.1 > from.1 {
        Some(SemverDelta::Minor)
    } else {
        Some(SemverDelta::Patch)
    }
}

/// Single source of truth for untracked, workstation-local Git hook paths excluded from
/// Git-tracked `.cortex/managed.lock.json` (`ADR-0023` §1).
pub(crate) fn is_workstation_local_git_hook_path(rel: &str) -> bool {
    let norm = rel.trim().replace('\\', "/");
    let mut trimmed = norm.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    let low = trimmed.to_ascii_lowercase();
    low.strip_prefix(".git/hooks/")
        .is_some_and(|rest| !rest.is_empty())
}

/// Validate a manifest relative path (strictly POSIX relative, zero `..`, zero absolute/NUL).
pub fn validate_manifest_rel_path(rel_path: &str) -> Result<(), String> {
    if rel_path.is_empty()
        || rel_path.contains('\0')
        || rel_path.contains('\\')
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains("//")
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: invalid manifest relative path `{rel_path}`"
        ));
    }
    let p = Path::new(rel_path);
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            _ => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: forbidden path component in manifest entry `{rel_path}`"
                ));
            }
        }
    }
    Ok(())
}

impl ManagedLockManifest {
    pub fn new(cortex_version: impl Into<String>) -> Self {
        Self {
            manifest_schema: MANIFEST_SCHEMA_VERSION,
            cortex_version: cortex_version.into(),
            bootstrap_profile: None,
            entries: BTreeMap::new(),
        }
    }

    /// Validate schema version, SemVer strings, relative paths, strict lowercase SHA-256 digests,
    /// and `ADR-0018` §1/§3 `customization` category locks.
    pub fn validate(&self) -> Result<(), String> {
        if self.manifest_schema != MANIFEST_SCHEMA_VERSION {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: unsupported managed.lock.json manifest_schema {} (expected {MANIFEST_SCHEMA_VERSION})",
                self.manifest_schema
            ));
        }
        if parse_semver(&self.cortex_version).is_none() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: invalid cortex_version `{}` in managed.lock.json",
                self.cortex_version
            ));
        }
        for (rel_path, entry) in &self.entries {
            validate_manifest_rel_path(rel_path)?;
            if parse_semver(&entry.managed_version).is_none() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: invalid managed_version `{}` for `{rel_path}`",
                    entry.managed_version
                ));
            }
            if !is_strict_lowercase_sha256(&entry.template_hash) {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: invalid SHA-256 template_hash `{}` for `{rel_path}` (must be strict lowercase 64-hex)",
                    entry.template_hash
                ));
            }
            if let Some(ref cust) = entry.customization {
                if !is_strict_lowercase_sha256(&cust.local_hash) {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: invalid customization.local_hash `{}` for `{rel_path}` (must be strict lowercase 64-hex)",
                        cust.local_hash
                    ));
                }
                if parse_semver(&cust.acknowledged_version).is_none() {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: invalid customization.acknowledged_version `{}` for `{rel_path}`",
                        cust.acknowledged_version
                    ));
                }
                if entry.mode == ManagedMode::KeyManagedConstitution
                    || is_policy_lock_sealed_path_norm(rel_path)
                    || classify_customization_category(rel_path) == CustomizationCategory::CategoryA
                {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: customization is forbidden on Category A / sealed managed path `{rel_path}`"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Return the minimum `managed_version` across all entries (or `cortex_version` if empty).
    pub fn min_managed_version(&self) -> String {
        self.entries
            .values()
            .filter_map(|e| parse_semver(&e.managed_version).map(|sv| (sv, e.managed_version.as_str())))
            .min_by_key(|(sv, _)| *sv)
            .map(|(_, v)| v.to_string())
            .unwrap_or_else(|| self.cortex_version.clone())
    }

    /// Return the maximum `managed_version` across all entries (or `cortex_version` if empty).
    pub fn max_managed_version(&self) -> String {
        self.entries
            .values()
            .filter_map(|e| parse_semver(&e.managed_version).map(|sv| (sv, e.managed_version.as_str())))
            .max_by_key(|(sv, _)| *sv)
            .map(|(_, v)| v.to_string())
            .unwrap_or_else(|| self.cortex_version.clone())
    }

    /// Canonical SHA-256 digest of the manifest (used as an input to `upgrade_id`).
    pub fn canonical_sha256(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        sha256_hex(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn semver_delta_classification_covers_all_cases() {
        assert_eq!(classify_semver_delta("3.5.0", "3.5.0"), Some(SemverDelta::UpToDate));
        assert_eq!(classify_semver_delta("3.5.0", "3.5.1"), Some(SemverDelta::Patch));
        assert_eq!(classify_semver_delta("3.5.0", "3.6.0"), Some(SemverDelta::Minor));
        assert_eq!(classify_semver_delta("3.5.0", "4.0.0"), Some(SemverDelta::Major));
        assert_eq!(classify_semver_delta("3.6.0", "3.5.0"), Some(SemverDelta::Downgrade));
        assert_eq!(classify_semver_delta("bad", "3.5.0"), None);
    }

    #[test]
    fn manifest_round_trip_and_tamper_rejection() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let tmp = std::env::temp_dir().join(format!("cx-manifest-{}", &nonce[..12]));
        fs::create_dir_all(&tmp).expect("mkdir");

        assert_eq!(load_manifest_nofollow(&tmp).unwrap(), None);

        let mut m = ManagedLockManifest::new("3.6.0");
        m.entries.insert(
            "profiles/.srt-settings.json".to_string(),
            ManagedEntry {
                managed_version: "3.5.0".to_string(),
                template_hash: sha256_hex(b"hello"),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
        write_manifest_nofollow(&tmp, &m).expect("write manifest");
        let loaded = load_manifest_nofollow(&tmp).expect("load").expect("some");
        assert_eq!(loaded, m);
        assert_eq!(loaded.min_managed_version(), "3.5.0");

        // Malformed JSON triggers TamperedOrMalformed
        fs::write(tmp.join(MANIFEST_REL_PATH), "{not-json").unwrap();
        assert!(matches!(
            load_manifest_nofollow(&tmp),
            Err(ManifestError::TamperedOrMalformed(_))
        ));

        // Symlink triggers TamperedOrMalformed
        let outside = tmp.join("outside.json");
        fs::write(&outside, "{}").unwrap();
        fs::remove_file(tmp.join(MANIFEST_REL_PATH)).unwrap();
        std::os::unix::fs::symlink(&outside, tmp.join(MANIFEST_REL_PATH)).unwrap();
        assert!(matches!(
            load_manifest_nofollow(&tmp),
            Err(ManifestError::TamperedOrMalformed(_))
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn is_workstation_local_git_hook_path_matches_normalized_hook_paths_only() {
        assert!(is_workstation_local_git_hook_path(".git/hooks/pre-commit"));
        assert!(is_workstation_local_git_hook_path(".git/hooks/pre-push"));
        assert!(is_workstation_local_git_hook_path("./.git/hooks/pre-commit"));
        assert!(is_workstation_local_git_hook_path("././.git/hooks/post-checkout"));
        assert!(is_workstation_local_git_hook_path(".GIT/Hooks/Pre-Commit"));
        assert!(is_workstation_local_git_hook_path(".git\\hooks\\pre-push"));
        assert!(!is_workstation_local_git_hook_path(".git/hooks/"));
        assert!(!is_workstation_local_git_hook_path("/.git/hooks/pre-commit"));
        assert!(!is_workstation_local_git_hook_path("subdir/.git/hooks/pre-commit"));
        assert!(!is_workstation_local_git_hook_path(".agents/plugins/cortex-os/hooks.json"));
    }

    #[test]
    fn record_generated_managed_files_skips_user_data_git_hooks_and_outside_paths() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-rec-manifest-{}", &nonce[..12]));
        let ws = base.join("ws");
        let outside = base.join("outside.yaml");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::create_dir_all(ws.join(".git/hooks")).unwrap();
        fs::write(&outside, "version: \"3.3\"\n").unwrap();
        fs::write(ws.join("docs/adr/ADR-0001.md"), "# user adr\n").unwrap();
        fs::write(ws.join(".cortex/rules/custom.yml"), "id: user\n").unwrap();
        fs::write(ws.join(".git/hooks/pre-commit"), "#!/bin/sh\necho user-hook\n").unwrap();
        fs::write(
            ws.join(".git/hooks/pre-push"),
            crate::harnesses::git_hooks::PRE_PUSH_SCRIPT,
        )
        .unwrap();

        let none = record_generated_managed_files_nofollow(
            &ws,
            &[
                outside,
                ws.join("docs/adr/ADR-0001.md"),
                ws.join(".cortex/rules/custom.yml"),
                ws.join(".git/hooks/pre-commit"),
                ws.join(".git/hooks/pre-push"),
            ],
        )
        .expect("skip user/git-hook/outside files");
        assert!(none.is_none());
        assert!(!ws.join(MANIFEST_REL_PATH).exists());

        let _ = fs::remove_dir_all(&base);
    }
}
