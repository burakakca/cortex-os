//! Workstation-scoped out-of-tree upgrade preferences
//! (`$CORTEX_HOME/upgrades/<ws_stem>/local_prefs.json`) and effective `BootstrapOptions`
//! resolution (`ADR-0018` §2).

#![forbid(unsafe_code)]

pub use crate::upgrade::profile_infer::infer_bootstrap_profile_from_workspace;

use crate::harnesses::BootstrapOptions;
use crate::harnesses::io_safe::{
    HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, verify_cortex_bin_spec_for_workspace,
};
use crate::ipc::current_euid;
use crate::upgrade::manifest::{BootstrapProfileRecord, ManagedLockManifest};
use crate::upgrade::{
    ensure_upgrade_state_dir_nofollow, resolve_upgrade_state_dir,
    verify_optional_private_dir_strict, write_file_nofollow_mode,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Filename for host-local upgrade preferences stored out-of-tree under
/// `$CORTEX_HOME/upgrades/<ws_stem>/local_prefs.json` (`0600`, `O_NOFOLLOW`, EUID-owned).
pub const LOCAL_PREFS_FILENAME: &str = "local_prefs.json";
/// Current schema version for `local_prefs.json`.
pub const LOCAL_PREFS_SCHEMA_VERSION: u32 = 1;
const MAX_LOCAL_PREFS_BYTES: u64 = 64 * 1024;

/// Host-local workstation preferences (never committed to Git; `ADR-0018` §2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalUpgradePrefs {
    pub prefs_schema: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_bin: Option<String>,
}

impl Default for LocalUpgradePrefs {
    fn default() -> Self {
        Self {
            prefs_schema: LOCAL_PREFS_SCHEMA_VERSION,
            pin_bin: None,
        }
    }
}

/// Optional explicit CLI overrides passed to `cortex upgrade` / `--resolve` / `--adopt`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpgradeProfileOverrides {
    pub lean_profile: Option<bool>,
    pub oss_contributor: Option<bool>,
    /// `Some(Some(path))` = set/use pinned bin; `Some(None)` = explicitly `--no-pin-bin`;
    /// `None` = inherit from out-of-tree `local_prefs.json`.
    pub pin_bin: Option<Option<PathBuf>>,
}

/// Resolve `$CORTEX_HOME/upgrades/<ws_stem>/local_prefs.json`.
pub fn resolve_local_prefs_path(cortex_home: &Path, workspace_root: &Path) -> PathBuf {
    resolve_upgrade_state_dir(cortex_home, workspace_root).join(LOCAL_PREFS_FILENAME)
}

/// Strictly audit `$CORTEX_HOME/upgrades/<ws_stem>` (`0700`, EUID, non-symlink) and
/// `local_prefs.json` (`0600`, EUID, regular non-symlink file) when present (`ADR-0018` §2).
pub fn verify_local_prefs_file_security(
    cortex_home: &Path,
    workspace_root: &Path,
    expected_euid: u32,
) -> Result<(), String> {
    let upgrades_root = cortex_home.join(crate::upgrade::UPGRADES_DIRNAME);
    let _ = verify_optional_private_dir_strict(
        &upgrades_root,
        expected_euid,
        "$CORTEX_HOME/upgrades",
    )?;
    let state_dir = resolve_upgrade_state_dir(cortex_home, workspace_root);
    let _ = verify_optional_private_dir_strict(
        &state_dir,
        expected_euid,
        "$CORTEX_HOME/upgrades/<ws>",
    )?;
    let path = state_dir.join(LOCAL_PREFS_FILENAME);
    let meta = match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: failed inspecting `{}`: {e}",
                path.display()
            ));
        }
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` must be a regular non-symlink file",
            path.display()
        ));
    }
    if meta.uid() != expected_euid {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` owner uid {} != expected euid {}",
            path.display(),
            meta.uid(),
            expected_euid
        ));
    }
    let perm = meta.permissions().mode() & 0o777;
    if (perm & 0o077) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` has insecure permissions {:04o} (must be 0600)",
            path.display(),
            perm
        ));
    }
    Ok(())
}

/// Strictly read-only `O_NOFOLLOW` loader for `$CORTEX_HOME/upgrades/<ws_stem>/local_prefs.json`.
///
/// Audits parent `0700` state dir, opens via `O_NOFOLLOW | O_NONBLOCK`, re-verifies ownership,
/// `0600` mode, regular file type, and byte cap via `fstat` on the opened descriptor (zero
/// stat->open TOCTOU), validates JSON schema, and verifies stored `pin_bin` against
/// [`verify_cortex_bin_spec_for_workspace`], failing closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`).
pub fn load_local_prefs_nofollow(
    workspace_root: &Path,
    cortex_home: &Path,
) -> Result<Option<LocalUpgradePrefs>, String> {
    let expected_euid = current_euid();
    verify_local_prefs_file_security(cortex_home, workspace_root, expected_euid)?;
    let path = resolve_local_prefs_path(cortex_home, workspace_root);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: failed stating `{}`: {e}",
                path.display()
            ));
        }
        Ok(_) => {}
    }

    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let file = opts.open(&path).map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: failed opening `{}` via O_NOFOLLOW: {e}",
            path.display()
        )
    })?;
    // Re-verify opened fd via `fstat` (eliminating lstat -> open TOCTOU).
    let fd_meta = file.metadata().map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: failed fstat on `{}`: {e}",
            path.display()
        )
    })?;
    if !fd_meta.file_type().is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` is not a regular file",
            path.display()
        ));
    }
    if fd_meta.uid() != expected_euid {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` fd owner uid {} != expected euid {}",
            path.display(),
            fd_meta.uid(),
            expected_euid
        ));
    }
    let fd_perm = fd_meta.permissions().mode() & 0o777;
    if (fd_perm & 0o077) != 0 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` fd has insecure permissions {:04o} (must be 0600)",
            path.display(),
            fd_perm
        ));
    }
    if fd_meta.len() > MAX_LOCAL_PREFS_BYTES {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` exceeds {MAX_LOCAL_PREFS_BYTES}-byte limit",
            path.display()
        ));
    }

    let mut raw = String::new();
    file.take(MAX_LOCAL_PREFS_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| {
            format!(
                "POLICY_TAMPER_DETECTED: `{}` is not valid UTF-8: {e}",
                path.display()
            )
        })?;
    if raw.len() as u64 > MAX_LOCAL_PREFS_BYTES {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{}` exceeds {MAX_LOCAL_PREFS_BYTES}-byte limit",
            path.display()
        ));
    }
    let prefs: LocalUpgradePrefs = serde_json::from_str(&raw).map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: malformed `{}` JSON: {e}",
            path.display()
        )
    })?;
    if prefs.prefs_schema != LOCAL_PREFS_SCHEMA_VERSION {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: unsupported local_prefs.json prefs_schema {} (expected {LOCAL_PREFS_SCHEMA_VERSION})",
            prefs.prefs_schema
        ));
    }
    if let Some(ref bin) = prefs.pin_bin {
        verify_cortex_bin_spec_for_workspace(bin, Some(workspace_root)).map_err(|msg| {
            if msg.contains("POLICY_TAMPER_DETECTED") {
                msg
            } else {
                format!("POLICY_TAMPER_DETECTED: invalid stored local_prefs.json pin_bin: {msg}")
            }
        })?;
    }
    Ok(Some(prefs))
}

/// Atomically persist host-local `pin_bin` preference under
/// `$CORTEX_HOME/upgrades/<ws_stem>/local_prefs.json` (`0600`, `O_NOFOLLOW`).
pub fn write_local_prefs_nofollow(
    workspace_root: &Path,
    cortex_home: &Path,
    pin_bin: Option<&Path>,
) -> Result<PathBuf, String> {
    let pin_str = match pin_bin {
        Some(p) => {
            let s = p.to_str().ok_or_else(|| {
                "POLICY_TAMPER_DETECTED: --pin-bin path must be valid UTF-8".to_string()
            })?;
            verify_cortex_bin_spec_for_workspace(s, Some(workspace_root)).map_err(|msg| {
                if msg.contains("POLICY_TAMPER_DETECTED") {
                    msg
                } else {
                    format!("POLICY_TAMPER_DETECTED: {msg}")
                }
            })?;
            Some(s.to_string())
        }
        None => None,
    };
    let state_dir = ensure_upgrade_state_dir_nofollow(cortex_home, workspace_root)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed preparing upgrade state dir: {e}"))?;
    let path = state_dir.join(LOCAL_PREFS_FILENAME);
    let prefs = LocalUpgradePrefs {
        prefs_schema: LOCAL_PREFS_SCHEMA_VERSION,
        pin_bin: pin_str,
    };
    let mut rendered = serde_json::to_string_pretty(&prefs)
        .map_err(|e| format!("failed serializing local_prefs.json: {e}"))?;
    rendered.push('\n');
    write_file_nofollow_mode(&path, rendered.as_bytes(), 0o600)
        .map_err(|e| format!("failed writing `{}`: {e}", path.display()))?;
    Ok(path)
}

/// Resolve the effective [`BootstrapOptions`] and committed [`BootstrapProfileRecord`] for
/// `plan_upgrade`, `apply_upgrade_verified`, `--adopt`, and `--resolve` (`ADR-0018` §2).
pub fn resolve_effective_bootstrap_options(
    workspace_root: &Path,
    cortex_home: Option<&Path>,
    existing_manifest: Option<&ManagedLockManifest>,
    base_opts: &BootstrapOptions,
    overrides: &UpgradeProfileOverrides,
) -> Result<(BootstrapOptions, BootstrapProfileRecord), String> {
    let effective_pin: Option<PathBuf> = match &overrides.pin_bin {
        Some(Some(explicit)) => {
            let s = explicit.to_str().ok_or_else(|| {
                "POLICY_TAMPER_DETECTED: --pin-bin path must be valid UTF-8".to_string()
            })?;
            verify_cortex_bin_spec_for_workspace(s, Some(workspace_root))?;
            Some(explicit.clone())
        }
        Some(None) => None,
        None => {
            if let Some(ref p) = base_opts.pin_bin {
                let s = p.to_str().ok_or_else(|| {
                    "POLICY_TAMPER_DETECTED: --pin-bin path must be valid UTF-8".to_string()
                })?;
                verify_cortex_bin_spec_for_workspace(s, Some(workspace_root))?;
                Some(p.clone())
            } else if let Some(ch) = cortex_home {
                match load_local_prefs_nofollow(workspace_root, ch)? {
                    Some(prefs) => prefs.pin_bin.map(PathBuf::from),
                    None => None,
                }
            } else {
                None
            }
        }
    };

    let base_profile = if let Some(rec) = existing_manifest.and_then(|m| m.bootstrap_profile) {
        rec
    } else if base_opts.lean_profile || base_opts.oss_contributor {
        BootstrapProfileRecord {
            lean_profile: base_opts.lean_profile,
            oss_contributor: base_opts.oss_contributor,
        }
    } else {
        infer_bootstrap_profile_from_workspace(workspace_root, effective_pin.as_deref())
    };

    let effective_profile = BootstrapProfileRecord {
        lean_profile: overrides.lean_profile.unwrap_or(base_profile.lean_profile),
        oss_contributor: overrides
            .oss_contributor
            .unwrap_or(base_profile.oss_contributor),
    };

    let resolved_opts = BootstrapOptions {
        pin_bin: effective_pin,
        oss_contributor: effective_profile.oss_contributor,
        lean_profile: effective_profile.lean_profile,
        install_git_hooks: base_opts.install_git_hooks,
        force_git_hooks: base_opts.force_git_hooks,
        force: base_opts.force,
    };
    Ok((resolved_opts, effective_profile))
}
