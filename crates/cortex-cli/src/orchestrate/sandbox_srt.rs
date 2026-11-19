//! Immutable `0400` `srt` (`profiles/.srt-settings.json`) Sandbox Staging Outside Worktree & `/tmp`
//! with 5-Harness Policy Protection (`D12`, `D13`, `EP-06`, `AC-06.1`).

#![forbid(unsafe_code)]

use crate::doctor::validate_srt_settings_json_str;
use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED,
};
use crate::ipc::{constant_time_eq, current_euid};
use crate::toolchain::{sha256_file, sha256_hex};
use crate::xml_envelope::generate_csprng_nonce_128;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Embedded canonical `profiles/.srt-settings.json` (`DevOps` §4.3, `D12`, `D13`) protecting all
/// 5 first-class agent harnesses (`.agents`, `.claude`, `.cursor`, `.opencode`, `opencode.json`,
/// `opencode.jsonc`, `.pi`, plus `.gemini`, `~/.config/opencode`, and `~/.pi`).
pub const CANONICAL_SRT_SETTINGS_JSON: &str = r#"{
  "network": {
    "allowedDomains": [
      "api.anthropic.com"
    ],
    "deniedDomains": [
      "*"
    ]
  },
  "filesystem": {
    "denyRead": [
      "~/.ssh",
      "~/.aws",
      "~/.gnupg",
      "~/.kube",
      "~/.git-credentials",
      "~/.netrc",
      "~/.npmrc",
      "~/.pypirc",
      "~/.docker",
      "~/.azure",
      "~/.config/gh",
      "~/.config/gcloud",
      "~/Library/Keychains",
      "~/Library/Application Support/gcloud",
      "~/.gemini",
      "~/.config/opencode",
      "~/.pi",
      "~/.cortex/cortex.sqlite",
      "~/.cortex/cortex.sqlite-wal",
      "~/.cortex/snapshot.key",
      "~/.cortex/run"
    ],
    "allowWrite": [
      "."
    ],
    "denyWrite": [
      ".git",
      ".git/**",
      ".cortex/rules",
      ".cortex/rules/**",
      "_cortex/decisions",
      "_cortex/decisions/**",
      "_genesis",
      "_genesis/**",
      "~/.gemini",
      "~/.gemini/**",
      "~/.config/opencode",
      "~/.config/opencode/**",
      "~/.pi",
      "~/.pi/**",
      ".gemini",
      ".gemini/**",
      "**/.gemini",
      "**/.gemini/**",
      ".agents",
      ".agents/**",
      "**/.agents",
      "**/.agents/**",
      ".agent",
      ".agent/**",
      "**/.agent",
      "**/.agent/**",
      "_agents",
      "_agents/**",
      "**/_agents",
      "**/_agents/**",
      "_agent",
      "_agent/**",
      "**/_agent",
      "**/_agent/**",
      ".antigravity-plugin",
      ".antigravity-plugin/**",
      "**/.antigravity-plugin",
      "**/.antigravity-plugin/**",
      ".gemini-plugin",
      ".gemini-plugin/**",
      "**/.gemini-plugin",
      "**/.gemini-plugin/**",
      ".claude-plugin",
      ".claude-plugin/**",
      "**/.claude-plugin",
      "**/.claude-plugin/**",
      "gemini-extension.json",
      "**/gemini-extension.json",
      "GEMINI.md",
      "**/GEMINI.md",
      "AGENTS.md",
      "**/AGENTS.md",
      "CLAUDE.md",
      "**/CLAUDE.md",
      ".mcp.json",
      "**/.mcp.json",
      ".claude",
      ".claude/**",
      "**/.claude",
      "**/.claude/**",
      ".cursor",
      ".cursor/**",
      "**/.cursor",
      "**/.cursor/**",
      ".opencode",
      ".opencode/**",
      "**/.opencode",
      "**/.opencode/**",
      "opencode.json",
      "**/opencode.json",
      "opencode.jsonc",
      "**/opencode.jsonc",
      ".pi",
      ".pi/**",
      "**/.pi",
      "**/.pi/**",
      ".github",
      ".github/workflows",
      ".github/workflows/**",
      ".srt-settings.json",
      "**/.srt-settings.json",
      "profiles",
      "profiles/**",
      "scripts",
      "scripts/**",
      ".cortex-pack",
      ".cortex-pack/**",
      "toolchains",
      "toolchains/**",
      "toolchains.lock.json",
      "**/toolchains.lock.json",
      ".container-use",
      ".container-use/**",
      ".env",
      ".env.*",
      "**/.env",
      "**/.env.*"
    ]
  }
}
"#;

const HARNESS_V34_ADDITIVE_DENY_READ: &[&str] = &["~/.config/opencode", "~/.pi"];

const HARNESS_V34_ADDITIVE_DENY_WRITE: &[&str] = &[
    "~/.config/opencode",
    "~/.config/opencode/**",
    "~/.pi",
    "~/.pi/**",
    "CLAUDE.md",
    "**/CLAUDE.md",
    ".mcp.json",
    "**/.mcp.json",
    ".opencode",
    ".opencode/**",
    "**/.opencode",
    "**/.opencode/**",
    "opencode.json",
    "**/opencode.json",
    "opencode.jsonc",
    "**/opencode.jsonc",
    ".pi",
    ".pi/**",
    "**/.pi",
    "**/.pi/**",
];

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
                format!("failed creating staged settings `{}`: {e}", file_path.display()),
            )
        })?;
        if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&file_path);
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("failed writing staged settings `{}`: {e}", file_path.display()),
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
        if let Ok(meta) = fs::symlink_metadata(&self.path) {
            if !meta.file_type().is_symlink() {
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600));
            }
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
        } else if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err((
                    POLICY_TAMPER_DETECTED,
                    format!(
                        "POLICY_TAMPER_DETECTED: cortex home `{}` is a symlink",
                        parent.display()
                    ),
                ));
            }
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
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("failed opening `{}`: {e}", path.display()),
        )
    })?;
    let mut s = String::new();
    file.take(max_bytes + 1)
        .read_to_string(&mut s)
        .map_err(|e| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("failed reading `{}`: {e}", path.display()),
            )
        })?;
    if s.len() as u64 > max_bytes {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("`{}` exceeds {max_bytes}-byte limit", path.display()),
        ));
    }
    Ok(s)
}

/// Upgrade a valid pre-5-harness `profiles/.srt-settings.json` from `<task_base>` with the
/// additive `.opencode` / `opencode.json` / `opencode.jsonc` / `.pi` protections when needed.
fn augment_git_base_srt_settings_with_5_harness_paths(raw_json: &str) -> String {
    let Ok(mut val) = serde_json::from_str::<Value>(raw_json) else {
        return raw_json.to_string();
    };
    let has_base_ssh = val
        .pointer("/filesystem/denyRead")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("~/.ssh")));
    let has_base_git = val
        .pointer("/filesystem/denyWrite")
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(".git")));
    if !has_base_ssh || !has_base_git {
        return raw_json.to_string();
    }

    if let Some(deny_read) = val
        .pointer_mut("/filesystem/denyRead")
        .and_then(Value::as_array_mut)
    {
        for entry in HARNESS_V34_ADDITIVE_DENY_READ {
            if !deny_read.iter().any(|v| v.as_str() == Some(*entry)) {
                deny_read.push(Value::String((*entry).to_string()));
            }
        }
    }
    if let Some(deny_write) = val
        .pointer_mut("/filesystem/denyWrite")
        .and_then(Value::as_array_mut)
    {
        for entry in HARNESS_V34_ADDITIVE_DENY_WRITE {
            if !deny_write.iter().any(|v| v.as_str() == Some(*entry)) {
                deny_write.push(Value::String((*entry).to_string()));
            }
        }
    }
    serde_json::to_string_pretty(&val).unwrap_or_else(|_| raw_json.to_string())
}

pub(crate) fn load_trusted_srt_settings_bytes(
    workspace: &Path,
    task_base_oid: &str,
    explicit_override: Option<&Path>,
) -> Result<Vec<u8>, (u8, String)> {
    let raw_json = if let Some(override_path) = explicit_override {
        read_regular_nofollow_utf8(override_path, 256 * 1024)?
    } else {
        let spec = format!("{task_base_oid}:profiles/.srt-settings.json");
        let show = Command::new("git")
            .arg("-C")
            .arg(workspace)
            .args(["show", &spec])
            .output()
            .ok();
        if let Some(out) = show.filter(|o| o.status.success()) {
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
        }
    };

    validate_srt_settings_json_str(&raw_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: invalid `.srt-settings.json` policy: {e}"),
        )
    })?;

    Ok(raw_json.into_bytes())
}
