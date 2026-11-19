//! `DOC-07` subagent isolation profile validators (`profiles/.srt-settings.json` and
//! `.container-use/environment.json`) shared with `cortex orchestrate`.

#![forbid(unsafe_code)]

use crate::doctor::{DoctorCheckResult, DoctorOptions};
use crate::exit_codes::CanonicalExitCode;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Canonical `denyRead` secret paths required in `profiles/.srt-settings.json` (`DOC-07`).
const REQUIRED_SRT_DENY_READ: &[&str] = &[
    "~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.git-credentials", "~/.netrc",
    "~/.npmrc", "~/.pypirc", "~/.docker", "~/.azure", "~/.config/gh", "~/.config/gcloud",
    "~/Library/Keychains", "~/Library/Application Support/gcloud", "~/.gemini",
    "~/.cortex/cortex.sqlite", "~/.cortex/cortex.sqlite-wal",
    "~/.cortex/snapshot.key", "~/.cortex/run",
];

/// Canonical `denyWrite` governance/plugin/sandbox/script/toolchain/`.env*` paths required in
/// `profiles/.srt-settings.json` (`DOC-07`).
const REQUIRED_SRT_DENY_WRITE: &[&str] = &[
    ".git", ".git/**", ".cortex/rules", ".cortex/rules/**",
    "_cortex/decisions", "_cortex/decisions/**", "_genesis", "_genesis/**",
    "~/.gemini", "~/.gemini/**", ".gemini", ".gemini/**", "**/.gemini", "**/.gemini/**",
    ".agents", ".agents/**", "**/.agents", "**/.agents/**",
    ".agent", ".agent/**", "**/.agent", "**/.agent/**",
    "_agents", "_agents/**", "**/_agents", "**/_agents/**",
    "_agent", "_agent/**", "**/_agent", "**/_agent/**",
    ".antigravity-plugin", ".antigravity-plugin/**", "**/.antigravity-plugin", "**/.antigravity-plugin/**",
    ".gemini-plugin", ".gemini-plugin/**", "**/.gemini-plugin", "**/.gemini-plugin/**",
    ".claude-plugin", ".claude-plugin/**", "**/.claude-plugin", "**/.claude-plugin/**",
    "gemini-extension.json", "**/gemini-extension.json",
    "GEMINI.md", "**/GEMINI.md", "AGENTS.md", "**/AGENTS.md",
    ".claude", ".claude/**", "**/.claude", "**/.claude/**",
    ".cursor", ".cursor/**", "**/.cursor", "**/.cursor/**",
    ".github", ".github/workflows", ".github/workflows/**",
    ".srt-settings.json", "**/.srt-settings.json",
    "profiles", "profiles/**", "scripts", "scripts/**",
    ".cortex-pack", ".cortex-pack/**", "toolchains", "toolchains/**",
    "toolchains.lock.json", "**/toolchains.lock.json",
    ".container-use", ".container-use/**",
    ".env", ".env.*", "**/.env", "**/.env.*",
];

/// Validate `profiles/.srt-settings.json` JSON structure (`DOC-07` & `cortex orchestrate`).
pub fn validate_srt_settings_json_str(raw: &str) -> Result<usize, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid .srt-settings.json JSON: {e}"))?;
    let allowed_domains = val
        .pointer("/network/allowedDomains")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `network.allowedDomains` array".to_string())?;
    if allowed_domains.len() > 1
        || !allowed_domains
            .iter()
            .all(|v| v.as_str() == Some("api.anthropic.com"))
    {
        return Err(
            ".srt-settings.json `network.allowedDomains` must be `[]` or `[\"api.anthropic.com\"]`"
                .to_string(),
        );
    }

    let denied_domains = val
        .pointer("/network/deniedDomains")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `network.deniedDomains` array".to_string())?;
    if !denied_domains.iter().any(|v| v.as_str() == Some("*")) {
        return Err(
            ".srt-settings.json `network.deniedDomains` must include wildcard \"*\"".to_string(),
        );
    }

    for ptr in ["/allowUnixSockets", "/network/allowUnixSockets"] {
        if let Some(v) = val.pointer(ptr) {
            if !v.as_array().is_some_and(Vec::is_empty) {
                return Err(format!(".srt-settings.json `{ptr}` must be `[]` when specified"));
            }
        }
    }
    for ptr in [
        "/allowAllUnixSockets",
        "/network/allowAllUnixSockets",
        "/allowLocalBinding",
        "/network/allowLocalBinding",
        "/enableWeakerNestedSandbox",
        "/filesystem/enableWeakerNestedSandbox",
    ] {
        if let Some(v) = val.pointer(ptr) {
            if v != &Value::Bool(false) {
                return Err(format!(".srt-settings.json `{ptr}` must be `false` (weakened sandbox forbidden)"));
            }
        }
    }

    let allow_write = val
        .pointer("/filesystem/allowWrite")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `filesystem.allowWrite` array".to_string())?;
    if allow_write.len() != 1 || allow_write[0].as_str() != Some(".") {
        return Err(".srt-settings.json `filesystem.allowWrite` must equal `[\".\"]`".to_string());
    }

    let deny_read = val
        .pointer("/filesystem/denyRead")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `filesystem.denyRead` array".to_string())?;
    for req in REQUIRED_SRT_DENY_READ {
        if !deny_read.iter().any(|v| v.as_str() == Some(*req)) {
            return Err(format!(".srt-settings.json `filesystem.denyRead` missing required entry `{req}`"));
        }
    }

    let deny_write = val
        .pointer("/filesystem/denyWrite")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `filesystem.denyWrite` array".to_string())?;
    for req in REQUIRED_SRT_DENY_WRITE {
        if !deny_write.iter().any(|v| v.as_str() == Some(*req)) {
            return Err(format!(".srt-settings.json `filesystem.denyWrite` missing protected entry `{req}`"));
        }
    }

    Ok(deny_read.len())
}

/// Validate `.container-use/environment.json` structure (`DOC-07` & `cortex orchestrate`).
pub fn validate_container_use_env_json_str(raw: &str) -> Result<(), String> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| format!("invalid .container-use/environment.json JSON: {e}"))?;
    if val.get("workdir").and_then(Value::as_str) != Some("/workdir") {
        return Err(
            ".container-use/environment.json `workdir` must equal \"/workdir\"".to_string(),
        );
    }
    let setup_cmds = val
        .get("setup_commands")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ".container-use/environment.json missing `setup_commands` array".to_string()
        })?;
    let setup_joined = setup_cmds
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    if !setup_joined.contains("1000") || !setup_joined.contains("agent") {
        return Err(
            ".container-use/environment.json `setup_commands` must provision non-root UID 1000 `agent`"
                .to_string(),
        );
    }

    let install_cmds = val
        .get("install_commands")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            ".container-use/environment.json missing `install_commands` array".to_string()
        })?;
    let install_joined = install_cmds
        .iter()
        .filter_map(Value::as_str)
        .collect::<Vec<_>>()
        .join("\n");
    if !install_joined.contains("chmod 0755 /workdir")
        || !install_joined.contains("/home/agent/.gemini")
        || !install_joined.contains("0500")
    {
        return Err(
            ".container-use/environment.json `install_commands` must lock `/workdir` (`0755 root:root`) and `/home/agent/.gemini` (`0500`)"
                .to_string(),
        );
    }
    for required_lock_token in [
        "'.gemini'",
        "GEMINI.md",
        "AGENTS.md",
        "CLAUDE.md",
        ".cortex-pack",
        "*.cortex-pack",
        "toolchains.lock.json",
    ] {
        if !install_joined.contains(required_lock_token) {
            return Err(format!(
                ".container-use/environment.json `install_commands` missing read-only lock coverage for `{required_lock_token}`"
            ));
        }
    }
    Ok(())
}

pub(crate) fn read_regular_nofollow_bounded(
    path: &Path,
    max_bytes: u64,
) -> Result<String, (CanonicalExitCode, String)> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        (
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("lstat `{}` failed: {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlink or non-regular file `{}`",
                path.display()
            ),
        ));
    }
    if meta.len() > max_bytes {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("`{}` exceeds {max_bytes}-byte limit", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|e| {
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
        {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        (code, format!("open `{}` failed: {e}", path.display()))
    })?;
    let mut out = String::new();
    file.take(max_bytes + 1)
        .read_to_string(&mut out)
        .map_err(|e| {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("read `{}` failed: {e}", path.display()),
            )
        })?;
    Ok(out)
}

pub(crate) fn run_doc07_isolation_check(
    opts: &DoctorOptions,
    has_srt_bin: bool,
    has_cu_bin: bool,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> DoctorCheckResult {
    let mut ok = true;
    let mut parts = Vec::new();
    let mut remediation = None;
    let mut record = |code: CanonicalExitCode, msg: String| {
        if first_failure.is_none() {
            *first_failure = Some((code, msg));
        }
    };

    let srt_profile_path = opts.workspace.join("profiles/.srt-settings.json");
    if fs::symlink_metadata(&srt_profile_path).is_ok() {
        match read_regular_nofollow_bounded(&srt_profile_path, 256 * 1024) {
            Ok(raw) => match validate_srt_settings_json_str(&raw) {
                Ok(n) => parts.push(format!("srt_profile=verified(denyRead={n})")),
                Err(err) => {
                    ok = false;
                    let msg = format!("POLICY_TAMPER_DETECTED: DOC-07 {err}");
                    parts.push(msg.clone());
                    remediation = Some("Restore canonical `profiles/.srt-settings.json`".to_string());
                    record(CanonicalExitCode::PolicyTamperDetected, msg);
                }
            },
            Err((code, msg)) => {
                ok = false;
                parts.push(msg.clone());
                remediation = Some("Restore regular non-symlink `profiles/.srt-settings.json`".to_string());
                record(code, msg);
            }
        }
    } else {
        parts.push("srt_profile=embedded_fallback".to_string());
    }

    let cu_env_path = opts.workspace.join(".container-use/environment.json");
    if fs::symlink_metadata(&cu_env_path).is_ok() {
        match read_regular_nofollow_bounded(&cu_env_path, 256 * 1024) {
            Ok(raw) => match validate_container_use_env_json_str(&raw) {
                Ok(()) => parts.push("container_use_env=verified(uid=1000,workdir=0755)".to_string()),
                Err(err) => {
                    ok = false;
                    let msg = format!("POLICY_TAMPER_DETECTED: DOC-07 {err}");
                    parts.push(msg.clone());
                    remediation = Some("Restore canonical `.container-use/environment.json`".to_string());
                    record(CanonicalExitCode::PolicyTamperDetected, msg);
                }
            },
            Err((code, msg)) => {
                ok = false;
                parts.push(msg.clone());
                remediation = Some("Restore regular non-symlink `.container-use/environment.json`".to_string());
                record(code, msg);
            }
        }
    } else {
        parts.push("container_use_env=absent".to_string());
    }

    parts.push(format!("runners(srt={has_srt_bin},container_use={has_cu_bin})"));
    DoctorCheckResult {
        id: "DOC-07".to_string(),
        title: "Subagent Isolation Profiles (srt & container-use)".to_string(),
        status: if ok { "ok" } else { "failed" }.to_string(),
        detail: parts.join("; "),
        remediation,
    }
}
