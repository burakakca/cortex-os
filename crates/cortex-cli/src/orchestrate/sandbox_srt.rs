//! Immutable `0400` `srt` (`profiles/.srt-settings.json`) Sandbox Staging Outside Worktree & `/tmp`
//! with 5-Harness Policy Protection (`D12`, `D13`, `EP-06`, `AC-06.1`).

#![forbid(unsafe_code)]

pub use super::srt_profile::CANONICAL_SRT_SETTINGS_JSON;

use super::agent_presets::OrchestrateAgentHarness;
use super::srt_profile::{
    apply_staged_srt_network_policy, augment_git_base_srt_settings_with_5_harness_paths,
    inject_dynamic_cortex_home_deny_read,
};
use crate::doctor::{SrtAllowedDomainsMode, validate_srt_settings_json_str_with_mode};
use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED,
};
use crate::ipc::{constant_time_eq, current_euid};
use crate::toolchain::{sha256_file, sha256_hex};
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::RepoPathPolicy;
use cortex_core::fs_safe::read_to_string_nofollow;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) struct StagedReadOnlyFile {
    pub(crate) path: PathBuf,
    pub(crate) expected_sha256: String,
}

impl StagedReadOnlyFile {
    pub(crate) fn stage_0400_in_run_dir(
        run_dir: &Path,
        prefix: &str,
        bytes: &[u8],
    ) -> Result<Self, (u8, String)> {
        let euid = current_euid();
        ensure_private_run_dir_0700(run_dir, euid)?;

        let nonce = generate_csprng_nonce_128()
            .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
        let file_path = run_dir.join(format!("{prefix}-{}.json", &nonce[..16]));
        if fs::symlink_metadata(&file_path).is_ok() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: staged settings collision at `{}`",
                    file_path.display()
                ),
            ));
        }

        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&file_path).map_err(|e| {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!(
                    "failed creating staged settings `{}`: {e}",
                    file_path.display()
                ),
            )
        })?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&file_path);
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!(
                    "failed writing staged settings `{}`: {e}",
                    file_path.display()
                ),
            ));
        }
        drop(f);

        if let Err(e) = fs::set_permissions(&file_path, fs::Permissions::from_mode(0o400)) {
            let _ = fs::remove_file(&file_path);
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed locking 0400 on `{}`: {e}", file_path.display()),
            ));
        }

        let staged = Self {
            path: file_path,
            expected_sha256: sha256_hex(bytes),
        };
        staged.verify_intact_0400()?;
        Ok(staged)
    }

    pub(crate) fn verify_intact_0400(&self) -> Result<(), (u8, String)> {
        let euid = current_euid();
        let meta = fs::symlink_metadata(&self.path).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: staged 0400 settings disappeared `{}`: {e}",
                    self.path.display()
                ),
            )
        })?;
        let mode = meta.permissions().mode() & 0o777;
        if meta.file_type().is_symlink()
            || !meta.file_type().is_file()
            || meta.uid() != euid
            || mode != 0o400
        {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: staged settings `{}` tampered (mode={mode:04o}, uid={}, expected_uid={euid})",
                    self.path.display(),
                    meta.uid()
                ),
            ));
        }
        let actual_sha = sha256_file(&self.path).map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: failed hashing staged settings `{}`: {e}",
                    self.path.display()
                ),
            )
        })?;
        if !constant_time_eq(self.expected_sha256.as_bytes(), actual_sha.as_bytes()) {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: staged settings SHA-256 mismatch (expected={}, actual={actual_sha})",
                    self.expected_sha256
                ),
            ));
        }
        Ok(())
    }
}

impl Drop for StagedReadOnlyFile {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && !meta.file_type().is_symlink()
        {
            let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
        }
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) fn ensure_private_run_dir_0700(
    run_dir: &Path,
    expected_uid: u32,
) -> Result<(), (u8, String)> {
    if let Some(parent) = run_dir.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|e| {
                    (
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        format!("failed creating cortex home `{}`: {e}", parent.display()),
                    )
                })?;
        } else if let Ok(pmeta) = fs::symlink_metadata(parent)
            && pmeta.file_type().is_symlink()
        {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: cortex home `{}` is a symlink",
                    parent.display()
                ),
            ));
        }
    }

    match fs::symlink_metadata(run_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(run_dir)
                .map_err(|ce| {
                    (
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        format!("failed creating `{}`: {ce}", run_dir.display()),
                    )
                })?;
        }
        Err(e) => {
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed inspecting `{}`: {e}", run_dir.display()),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink()
                || !meta.file_type().is_dir()
                || meta.uid() != expected_uid
            {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: run directory `{}` must be a real directory owned by UID {expected_uid}",
                        run_dir.display()
                    ),
                ));
            }
        }
    }

    fs::set_permissions(run_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
        (
            CORTEX_ERR_SANDBOX_UNAVAILABLE,
            format!("failed setting 0700 on `{}`: {e}", run_dir.display()),
        )
    })
}

pub(crate) fn read_regular_nofollow_utf8(
    path: &Path,
    max_bytes: u64,
) -> Result<String, (u8, String)> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        (
            CORTEX_ERR_SHALLOW_REPO,
            format!("failed inspecting `{}`: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular settings file `{}`",
                path.display()
            ),
        ));
    }
    read_to_string_nofollow(path, max_bytes as usize).map_err(|e| {
        let msg = e.to_string();
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
            || msg.contains("non-regular")
        {
            POLICY_TAMPER_DETECTED
        } else {
            CORTEX_ERR_SHALLOW_REPO
        };
        (code, format!("failed reading `{}`: {e}", path.display()))
    })
}

/// Parameters governing ephemeral `0400` SRT profile staging (`ADR-0011`, `ADR-0026`).
#[derive(Debug, Clone, Copy)]
pub struct SrtStagingConfig<'a> {
    pub workspace: &'a Path,
    pub task_base_oid: &'a str,
    pub explicit_override: Option<&'a Path>,
    pub cortex_home: &'a Path,
    pub policy: &'a RepoPathPolicy,
    pub resolved_agent: Option<OrchestrateAgentHarness>,
    pub strictly_local: bool,
    pub force_zero_egress: bool,
}

/// Validated ephemeral `0400` SRT settings bytes plus the effective staged `allowedDomains`.
#[derive(Debug, Clone)]
pub struct StagedSrtSettingsResult {
    pub bytes: Vec<u8>,
    pub staged_allowed_domains: Vec<String>,
}

/// Build and validate staged `.srt-settings.json` bytes according to `ADR-0026` §2.3 & §3:
/// 1. `strictly_local` (or `force_zero_egress` for `--test-cmd`) always forces `allowedDomains: []`
///    and rejects non-empty explicit `--srt-settings` overrides (`EXIT 78`).
/// 2. Explicit `--srt-settings` validates against `ExplicitOverrideCuratedSubset` (`EXIT 78`),
///    and if combined with `--agent` / `preset:` verifies it is a subset of that runner's curated
///    hosts (`EXIT 64` otherwise).
/// 3. Without `--srt-settings`, a resolved harness unconditionally replaces base `allowedDomains`
///    with strictly that runner's curated hosts.
/// 4. Without `--srt-settings` and without a resolved harness, retains validated base
///    `allowedDomains` (`[]` on canonical templates, N-1 `["api.anthropic.com"]` on un-upgraded).
/// 5. Unconditionally normalizes staged `deniedDomains` to `[]` for real `srt` compatibility,
///    injects dynamic `cortex_home` + custom `policy` `denyWrite`, and re-validates fail-closed.
pub fn build_staged_srt_settings(
    cfg: &SrtStagingConfig<'_>,
) -> Result<StagedSrtSettingsResult, (u8, String)> {
    let raw_json = if let Some(override_path) = cfg.explicit_override {
        let raw = read_regular_nofollow_utf8(override_path, 256 * 1024)?;
        validate_srt_settings_json_str_with_mode(
            &raw,
            SrtAllowedDomainsMode::ExplicitOverrideCuratedSubset,
        )
        .map_err(|e| {
            (
                POLICY_TAMPER_DETECTED,
                format!("POLICY_TAMPER_DETECTED: invalid `--srt-settings` policy: {e}"),
            )
        })?;
        raw
    } else {
        let spec = format!("{}:profiles/.srt-settings.json", cfg.task_base_oid);
        let show = Command::new("git")
            .arg("-C")
            .arg(cfg.workspace)
            .args(["show", &spec])
            .output()
            .ok();
        let raw = if let Some(out) = show.filter(|o| o.status.success()) {
            let from_git = String::from_utf8(out.stdout).map_err(|_| {
                (
                    POLICY_TAMPER_DETECTED,
                    "POLICY_TAMPER_DETECTED: non-UTF-8 `profiles/.srt-settings.json` in task_base"
                        .to_string(),
                )
            })?;
            augment_git_base_srt_settings_with_5_harness_paths(&from_git)
        } else {
            CANONICAL_SRT_SETTINGS_JSON.to_string()
        };
        validate_srt_settings_json_str_with_mode(&raw, SrtAllowedDomainsMode::StaticTrackable)
            .map_err(|e| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: invalid `.srt-settings.json` policy: {e}"),
                )
            })?;
        raw
    };

    let (normalized_json, staged_allowed_domains, final_mode) = apply_staged_srt_network_policy(
        &raw_json,
        cfg.explicit_override.is_some(),
        cfg.resolved_agent,
        cfg.strictly_local,
        cfg.force_zero_egress,
    )?;
    let with_home = inject_dynamic_cortex_home_deny_read(&normalized_json, cfg.cortex_home)?;
    let final_json = if cfg.policy.has_custom_protected_paths() {
        inject_custom_policy_deny_write(&with_home, cfg.policy)?
    } else {
        with_home
    };

    validate_srt_settings_json_str_with_mode(&final_json, final_mode).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: invalid staged `.srt-settings.json` policy: {e}"),
        )
    })?;
    let final_val: serde_json::Value = serde_json::from_str(&final_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: failed re-parsing staged `.srt-settings.json`: {e}"),
        )
    })?;
    if !final_val
        .pointer("/network/deniedDomains")
        .and_then(serde_json::Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            "POLICY_TAMPER_DETECTED: staged `.srt-settings.json` must normalize `network.deniedDomains` to `[]`"
                .to_string(),
        ));
    }

    Ok(StagedSrtSettingsResult {
        bytes: final_json.into_bytes(),
        staged_allowed_domains,
    })
}

#[cfg(test)]
pub(crate) fn load_trusted_srt_settings_bytes(
    workspace: &Path,
    task_base_oid: &str,
    explicit_override: Option<&Path>,
    cortex_home: &Path,
) -> Result<Vec<u8>, (u8, String)> {
    let empty_policy = RepoPathPolicy::empty();
    build_staged_srt_settings(&SrtStagingConfig {
        workspace,
        task_base_oid,
        explicit_override,
        cortex_home,
        policy: &empty_policy,
        resolved_agent: None,
        strictly_local: false,
        force_zero_egress: false,
    })
    .map(|staged| staged.bytes)
}

/// Inject verified custom `protected_paths_tier1` and `protected_paths_tier2a` patterns from
/// `policy.lock.json` into staged SRT `filesystem.denyWrite` as OS-level defense-in-depth (`ADR-0011` §3).
pub fn inject_custom_policy_deny_write(
    raw_json: &str,
    policy: &RepoPathPolicy,
) -> Result<String, (u8, String)> {
    if !policy.has_custom_protected_paths() {
        return Ok(raw_json.to_string());
    }
    let mut val: serde_json::Value = serde_json::from_str(raw_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: invalid `.srt-settings.json` JSON: {e}"),
        )
    })?;
    let arr = val
        .pointer_mut("/filesystem/denyWrite")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| {
            (
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: `.srt-settings.json` missing `/filesystem/denyWrite` array"
                    .to_string(),
            )
        })?;
    for pat in policy
        .protected_paths_tier1()
        .iter()
        .chain(policy.protected_paths_tier2a())
    {
        if !arr.iter().any(|v| v.as_str() == Some(pat.as_str())) {
            arr.push(serde_json::Value::String(pat.clone()));
        }
        if let Some(root_dir) = pat.strip_suffix("/**")
            && !root_dir.is_empty()
            && !root_dir.contains('*')
            && !arr.iter().any(|v| v.as_str() == Some(root_dir))
        {
            arr.push(serde_json::Value::String(root_dir.to_string()));
        }
    }
    serde_json::to_string_pretty(&val).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: failed serializing staged `.srt-settings.json`: {e}"),
        )
    })
}

pub fn load_trusted_srt_settings_bytes_with_policy(
    workspace: &Path,
    task_base_oid: &str,
    explicit_override: Option<&Path>,
    cortex_home: &Path,
    policy: &RepoPathPolicy,
) -> Result<Vec<u8>, (u8, String)> {
    build_staged_srt_settings(&SrtStagingConfig {
        workspace,
        task_base_oid,
        explicit_override,
        cortex_home,
        policy,
        resolved_agent: None,
        strictly_local: false,
        force_zero_egress: false,
    })
    .map(|staged| staged.bytes)
}
