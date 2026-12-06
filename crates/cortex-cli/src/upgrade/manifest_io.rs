//! Strict `O_NOFOLLOW` persistence, scoped raw-JSON forbidden-key screening, and generated-file
//! upsert helpers for `.cortex/managed.lock.json` (`ADR-0001`, `ADR-0018` §1).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{
    HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, verify_dir_chain_nofollow, write_regular_nofollow,
};
use crate::upgrade::catalog::is_explicit_user_data_path;
use crate::upgrade::manifest::{
    BootstrapProfileRecord, MANIFEST_REL_PATH, MAX_MANIFEST_BYTES, ManagedEntry,
    ManagedLockManifest, ManagedMode, ManifestError, SemverDelta, classify_semver_delta,
    is_workstation_local_git_hook_path, validate_manifest_rel_path,
};
use crate::upgrade::merge::constitution_managed_keys_hash;
use crate::upgrade::read_regular_bytes_nofollow;
use crate::upgrade::validators::{CustomizationCategory, classify_customization_category};
use cortex_core::sha256_hex;
use serde_json::Value as JsonValue;
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAX_RECORDED_MANAGED_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn normalize_schema_key(k: &str) -> String {
    k.chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Scoped raw-JSON pre-inspection rejecting forbidden executable schema keys (`pinbin`,
/// `cortexbin`, `executable`, `binary`) anywhere in `.cortex/managed.lock.json` schema objects
/// while skipping ONLY the root `entries` map's file-path keys (`ADR-0018` §1).
fn reject_forbidden_manifest_schema_keys(
    val: &JsonValue,
    depth: usize,
    is_entries_map: bool,
) -> Result<(), String> {
    match val {
        JsonValue::Object(map) => {
            for (k, v) in map {
                if !is_entries_map {
                    let norm = normalize_schema_key(k);
                    if matches!(norm.as_str(), "pinbin" | "cortexbin" | "executable" | "binary") {
                        return Err(format!(
                            "POLICY_TAMPER_DETECTED: forbidden executable key `{k}` in `{MANIFEST_REL_PATH}` (host-local pin_bin must never be committed)"
                        ));
                    }
                    let child_is_entries = depth == 0 && k == "entries";
                    reject_forbidden_manifest_schema_keys(v, depth + 1, child_is_entries)?;
                } else {
                    // Direct keys of root `entries` are workspace relative file paths; inspect each value object.
                    reject_forbidden_manifest_schema_keys(v, depth + 1, false)?;
                }
            }
            Ok(())
        }
        JsonValue::Array(arr) => {
            for item in arr {
                reject_forbidden_manifest_schema_keys(item, depth + 1, false)?;
            }
            Ok(())
        }
        _ => Ok(()),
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

    let raw_val: JsonValue = serde_json::from_str(&raw).map_err(|e| {
        ManifestError::TamperedOrMalformed(format!(
            "POLICY_TAMPER_DETECTED: malformed `{MANIFEST_REL_PATH}` JSON: {e}"
        ))
    })?;
    reject_forbidden_manifest_schema_keys(&raw_val, 0, false)
        .map_err(ManifestError::TamperedOrMalformed)?;
    let manifest: ManagedLockManifest = serde_json::from_value(raw_val).map_err(|e| {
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

/// Pre-write downgrade and tamper preflight guard (`ADR-0018` §1): call BEFORE mutating any
/// workspace managed templates (`bootstrap`, `init --template`, `calibrate`) so an older binary
/// never overwrites files in a newer-version workspace before failing closed.
pub fn ensure_manifest_allows_write_for_current_cli(workspace_root: &Path) -> io::Result<()> {
    match load_manifest_nofollow(workspace_root) {
        Ok(Some(existing)) => {
            let max_entry_v = existing.max_managed_version();
            for candidate in [max_entry_v.as_str(), existing.cortex_version.as_str()] {
                if classify_semver_delta(candidate, crate::CORTEX_CLI_VERSION)
                    == Some(SemverDelta::Downgrade)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "POLICY_TAMPER_DETECTED: workspace `.cortex/managed.lock.json` targets newer Cortex v{candidate} > running binary v{}; upgrade your binary before mutating managed templates",
                            crate::CORTEX_CLI_VERSION
                        ),
                    ));
                }
            }
            Ok(())
        }
        Ok(None) => Ok(()),
        Err(ManifestError::TamperedOrMalformed(msg)) => {
            Err(io::Error::new(io::ErrorKind::PermissionDenied, msg))
        }
        Err(ManifestError::Io(msg)) => Err(io::Error::other(msg)),
    }
}

/// Collect workspace-relative paths of valid Category B/C customized entries in
/// `.cortex/managed.lock.json` whose current on-disk regular file (`O_NOFOLLOW`) matches
/// `customization.local_hash`.
///
/// Used by `cortex bootstrap` (when `!opts.force`) to avoid overwriting reconciled team
/// customizations on disk or clobbering their `customization` metadata in `managed.lock.json`.
/// Fails closed with `PermissionDenied` on tampered/symlinked manifests or symlinked targets;
/// on-disk hash mismatches or missing files are NOT preserved so re-bootstrap refreshes safely.
pub fn collect_verified_customized_paths_nofollow(
    workspace_root: &Path,
) -> io::Result<HashSet<String>> {
    let manifest = match load_manifest_nofollow(workspace_root) {
        Ok(Some(m)) => m,
        Ok(None) => return Ok(HashSet::new()),
        Err(ManifestError::TamperedOrMalformed(msg)) => {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        }
        Err(ManifestError::Io(msg)) => return Err(io::Error::other(msg)),
    };

    let mut preserved = HashSet::new();
    for (rel_path, entry) in &manifest.entries {
        let Some(ref cust) = entry.customization else {
            continue;
        };
        if entry.mode != ManagedMode::FullTemplate
            || !matches!(
                classify_customization_category(rel_path),
                CustomizationCategory::CategoryB | CustomizationCategory::CategoryC
            )
        {
            continue;
        }
        let parts: Vec<&str> = rel_path.split('/').collect();
        if parts.len() > 1 {
            let parent_dirs = &parts[..parts.len() - 1];
            if !verify_dir_chain_nofollow(workspace_root, parent_dirs)
                .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?
            {
                continue;
            }
        }
        let full = workspace_root.join(rel_path);
        match fs::symlink_metadata(&full) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
            Ok(m) if m.file_type().is_symlink() || !m.file_type().is_file() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "POLICY_TAMPER_DETECTED: managed path `{rel_path}` must be a regular non-symlink file"
                    ),
                ));
            }
            Ok(_) => {}
        }
        let bytes = read_regular_bytes_nofollow(&full, MAX_RECORDED_MANAGED_FILE_BYTES)?;
        let disk_hash = sha256_hex(&bytes);
        if crate::ipc::constant_time_eq(disk_hash.as_bytes(), cust.local_hash.as_bytes()) {
            preserved.insert(rel_path.clone());
        }
    }
    Ok(preserved)
}

/// Upsert newly generated Cortex-managed files into `<workspace_root>/.cortex/managed.lock.json`
/// via [`write_manifest_nofollow`] (`ADR-0001`, `M8`, `ADR-0018` §1), explicitly keeping any
/// reconciled `preserved_paths` entries (including `customization` metadata) untouched.
///
/// - Enforces fail-closed `SemverDelta::Downgrade` refusal against existing `manifest.max_managed_version()`.
/// - Preserves existing `bootstrap_profile` (when `bootstrap_profile` is `None`), untouched
///   `customization` entries on files not in `written_paths`, and all `preserved_paths`.
pub fn record_generated_managed_files_with_profile_preserving_nofollow(
    workspace_root: &Path,
    written_paths: &[PathBuf],
    bootstrap_profile: Option<BootstrapProfileRecord>,
    preserved_paths: &HashSet<String>,
) -> io::Result<Option<PathBuf>> {
    let mut updates: Vec<(String, ManagedMode, String)> = Vec::new();
    for path in written_paths {
        let Some(rel) = workspace_rel_posix(workspace_root, path) else {
            continue;
        };
        if rel == MANIFEST_REL_PATH
            || is_explicit_user_data_path(&rel)
            || is_workstation_local_git_hook_path(&rel)
            || preserved_paths.contains(&rel)
        {
            continue;
        }
        let full = workspace_root.join(&rel);
        let bytes = read_regular_bytes_nofollow(&full, MAX_RECORDED_MANAGED_FILE_BYTES)?;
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

    if updates.is_empty() && (preserved_paths.is_empty() || bootstrap_profile.is_none()) {
        return Ok(None);
    }

    let existing_opt = match load_manifest_nofollow(workspace_root) {
        Ok(Some(existing)) => {
            let max_v = existing.max_managed_version();
            for candidate in [max_v.as_str(), existing.cortex_version.as_str()] {
                if classify_semver_delta(candidate, crate::CORTEX_CLI_VERSION)
                    == Some(SemverDelta::Downgrade)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "POLICY_TAMPER_DETECTED: workspace `.cortex/managed.lock.json` targets newer Cortex v{candidate} > running binary v{}; upgrade your binary before mutating managed templates",
                            crate::CORTEX_CLI_VERSION
                        ),
                    ));
                }
            }
            Some(existing)
        }
        Ok(None) if updates.is_empty() => return Ok(None),
        Ok(None) => None,
        Err(ManifestError::TamperedOrMalformed(msg)) => {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        }
        Err(ManifestError::Io(msg)) => return Err(io::Error::other(msg)),
    };
    let mut manifest = existing_opt
        .clone()
        .unwrap_or_else(|| ManagedLockManifest::new(crate::CORTEX_CLI_VERSION));
    manifest.cortex_version = crate::CORTEX_CLI_VERSION.to_string();
    if let Some(profile) = bootstrap_profile {
        manifest.bootstrap_profile = Some(profile);
    }
    for (rel, mode, template_hash) in updates {
        manifest.entries.insert(
            rel,
            ManagedEntry {
                managed_version: crate::CORTEX_CLI_VERSION.to_string(),
                template_hash,
                mode,
                customization: None,
            },
        );
    }

    if existing_opt.as_ref() == Some(&manifest) {
        return Ok(Some(workspace_root.join(MANIFEST_REL_PATH)));
    }
    write_manifest_nofollow(workspace_root, &manifest).map(Some)
}

/// Upsert newly generated Cortex-managed files into `<workspace_root>/.cortex/managed.lock.json`
/// via [`write_manifest_nofollow`] (`ADR-0001`, `M8`, `ADR-0018` §1).
///
/// - Enforces fail-closed `SemverDelta::Downgrade` refusal against existing `manifest.max_managed_version()`.
/// - Preserves existing `bootstrap_profile` (when `bootstrap_profile` is `None`) and untouched
///   `customization` entries on files not in `written_paths`.
pub fn record_generated_managed_files_with_profile_nofollow(
    workspace_root: &Path,
    written_paths: &[PathBuf],
    bootstrap_profile: Option<BootstrapProfileRecord>,
) -> io::Result<Option<PathBuf>> {
    record_generated_managed_files_with_profile_preserving_nofollow(
        workspace_root,
        written_paths,
        bootstrap_profile,
        &HashSet::new(),
    )
}

/// Upsert newly generated Cortex-managed files into `<workspace_root>/.cortex/managed.lock.json`
/// while preserving any existing `bootstrap_profile` (`ADR-0001`, `M8`, `ADR-0018` §1).
pub fn record_generated_managed_files_nofollow(
    workspace_root: &Path,
    written_paths: &[PathBuf],
) -> io::Result<Option<PathBuf>> {
    record_generated_managed_files_with_profile_nofollow(workspace_root, written_paths, None)
}
