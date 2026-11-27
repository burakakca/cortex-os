//! Workspace ownership manifest (`.cortex/managed.lock.json`) schema, `O_NOFOLLOW` I/O,
//! and SemVer delta classification (`ADR-0001`).

#![forbid(unsafe_code)]

use crate::harnesses::git_hooks::MANAGED_HOOK_MARKER;
use crate::harnesses::io_safe::{
    HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, verify_dir_chain_nofollow, write_regular_nofollow,
};
use crate::toolchain::is_valid_pinned_sha256;
use crate::upgrade::catalog::is_explicit_user_data_path;
use crate::upgrade::merge::constitution_managed_keys_hash;
use crate::upgrade::read_regular_bytes_nofollow;
use cortex_core::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};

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

/// Single entry recorded in `.cortex/managed.lock.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedEntry {
    pub managed_version: String,
    pub template_hash: String,
    pub mode: ManagedMode,
}

/// Workspace ownership manifest serialized at `.cortex/managed.lock.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedLockManifest {
    pub manifest_schema: u32,
    pub cortex_version: String,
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
            entries: BTreeMap::new(),
        }
    }

    /// Validate schema version, SemVer strings, relative paths, and SHA-256 digests.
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
            if !is_valid_pinned_sha256(&entry.template_hash) {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: invalid SHA-256 template_hash `{}` for `{rel_path}`",
                    entry.template_hash
                ));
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

/// Strictly read-only `O_NOFOLLOW` loader for `.cortex/managed.lock.json`.
///
/// Returns `Ok(None)` when `.cortex` or `managed.lock.json` does not exist.
/// Returns `Err(ManifestError::TamperedOrMalformed(..))` if `.cortex` or `managed.lock.json` is
/// symlinked, non-regular, oversized, malformed JSON, or fails schema validation (`EXIT 78`).
pub fn load_manifest_nofollow(
    workspace_root: &Path,
) -> Result<Option<ManagedLockManifest>, ManifestError> {
    match verify_dir_chain_nofollow(workspace_root, &[".cortex"]) {
        Ok(false) => return Ok(None),
        Ok(true) => {}
        Err(msg) => return Err(ManifestError::TamperedOrMalformed(msg)),
    }

    let manifest_path = workspace_root.join(MANIFEST_REL_PATH);
    let meta = match fs::symlink_metadata(&manifest_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ManifestError::Io(format!(
                "failed stating `{MANIFEST_REL_PATH}`: {e}"
            )));
        }
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(ManifestError::TamperedOrMalformed(format!(
            "POLICY_TAMPER_DETECTED: `{}` must be a regular non-symlink file",
            manifest_path.display()
        )));
    }
    if meta.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TamperedOrMalformed(format!(
            "POLICY_TAMPER_DETECTED: `{MANIFEST_REL_PATH}` exceeds {MAX_MANIFEST_BYTES}-byte limit"
        )));
    }

    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let file = opts.open(&manifest_path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            ManifestError::TamperedOrMalformed(format!(
                "POLICY_TAMPER_DETECTED: `{MANIFEST_REL_PATH}` is a symlink (ELOOP)"
            ))
        } else {
            ManifestError::Io(format!("failed opening `{MANIFEST_REL_PATH}`: {e}"))
        }
    })?;
    let mut raw = String::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| {
            ManifestError::TamperedOrMalformed(format!(
                "POLICY_TAMPER_DETECTED: `{MANIFEST_REL_PATH}` is not valid UTF-8: {e}"
            ))
        })?;
    if raw.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TamperedOrMalformed(format!(
            "POLICY_TAMPER_DETECTED: `{MANIFEST_REL_PATH}` exceeds {MAX_MANIFEST_BYTES}-byte limit"
        )));
    }

    let manifest: ManagedLockManifest = serde_json::from_str(&raw).map_err(|e| {
        ManifestError::TamperedOrMalformed(format!(
            "POLICY_TAMPER_DETECTED: malformed `{MANIFEST_REL_PATH}` JSON: {e}"
        ))
    })?;
    manifest
        .validate()
        .map_err(ManifestError::TamperedOrMalformed)?;
    Ok(Some(manifest))
}

/// Atomically write `.cortex/managed.lock.json` via `O_NOFOLLOW` + fsync + rename.
pub fn write_manifest_nofollow(
    workspace_root: &Path,
    manifest: &ManagedLockManifest,
) -> io::Result<PathBuf> {
    manifest
        .validate()
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    let mut rendered = serde_json::to_string_pretty(manifest)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    rendered.push('\n');
    let path = workspace_root.join(MANIFEST_REL_PATH);
    write_regular_nofollow(&path, rendered.as_bytes())?;
    Ok(path)
}

const MAX_RECORDED_MANAGED_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn workspace_rel_posix(workspace_root: &Path, path: &Path) -> Option<String> {
    let rel_path = if let Ok(r) = path.strip_prefix(workspace_root) {
        r.to_path_buf()
    } else {
        let ws_canon = fs::canonicalize(workspace_root).ok()?;
        let parent = path.parent()?;
        let fname = path.file_name()?;
        let p_canon = fs::canonicalize(parent).ok()?.join(fname);
        p_canon.strip_prefix(&ws_canon).ok()?.to_path_buf()
    };
    let raw = rel_path.to_string_lossy().replace('\\', "/");
    let trimmed = raw.trim_start_matches("./");
    if validate_manifest_rel_path(trimmed).is_ok() {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Upsert newly generated Cortex-managed files into `<workspace_root>/.cortex/managed.lock.json`
/// via [`write_manifest_nofollow`] (`ADR-0001`, `M8`).
///
/// - Preserves all existing entries in `.cortex/managed.lock.json` (failing closed with
///   `PermissionDenied` if the existing manifest is symlinked, tampered, or malformed).
/// - Never records paths outside `workspace_root`, explicit user-data paths
///   (`is_explicit_user_data_path`), `.cortex/managed.lock.json` itself, or non-CORTEX `.git/hooks/*`.
/// - Records `_genesis/constitution.yaml` with [`ManagedMode::KeyManagedConstitution`]
///   (`constitution_managed_keys_hash`) and all other generated templates with
///   [`ManagedMode::FullTemplate`] (`sha256_hex`).
/// - Returns `Ok(None)` without touching disk when `written_paths` yields zero managed workspace files.
pub fn record_generated_managed_files_nofollow(
    workspace_root: &Path,
    written_paths: &[PathBuf],
) -> io::Result<Option<PathBuf>> {
    let mut updates: Vec<(String, ManagedMode, String)> = Vec::new();
    for path in written_paths {
        let Some(rel) = workspace_rel_posix(workspace_root, path) else {
            continue;
        };
        if rel == MANIFEST_REL_PATH || is_explicit_user_data_path(&rel) {
            continue;
        }
        let full = workspace_root.join(&rel);
        let bytes = read_regular_bytes_nofollow(&full, MAX_RECORDED_MANAGED_FILE_BYTES)?;
        if rel.starts_with(".git/hooks/")
            && !String::from_utf8_lossy(&bytes).contains(MANAGED_HOOK_MARKER)
        {
            continue;
        }
        let (mode, template_hash) = if rel == "_genesis/constitution.yaml" {
            let text = String::from_utf8_lossy(&bytes);
            let h = constitution_managed_keys_hash(&text)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
            (ManagedMode::KeyManagedConstitution, h)
        } else {
            (ManagedMode::FullTemplate, sha256_hex(&bytes))
        };
        updates.push((rel, mode, template_hash));
    }

    if updates.is_empty() {
        return Ok(None);
    }

    let mut manifest = match load_manifest_nofollow(workspace_root) {
        Ok(Some(existing)) => existing,
        Ok(None) => ManagedLockManifest::new(crate::CORTEX_CLI_VERSION),
        Err(ManifestError::TamperedOrMalformed(msg)) => {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        }
        Err(ManifestError::Io(msg)) => return Err(io::Error::other(msg)),
    };
    manifest.cortex_version = crate::CORTEX_CLI_VERSION.to_string();
    for (rel, mode, template_hash) in updates {
        manifest.entries.insert(
            rel,
            ManagedEntry {
                managed_version: crate::CORTEX_CLI_VERSION.to_string(),
                template_hash,
                mode,
            },
        );
    }

    write_manifest_nofollow(workspace_root, &manifest).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn record_generated_managed_files_skips_user_data_and_outside_paths() {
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

        let none = record_generated_managed_files_nofollow(
            &ws,
            &[
                outside,
                ws.join("docs/adr/ADR-0001.md"),
                ws.join(".cortex/rules/custom.yml"),
                ws.join(".git/hooks/pre-commit"),
            ],
        )
        .expect("skip user/outside files");
        assert!(none.is_none());
        assert!(!ws.join(MANIFEST_REL_PATH).exists());

        let _ = fs::remove_dir_all(&base);
    }
}
