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
    "~/Library/Keychains", "~/Library/Application Support/gcloud",
    "~/.gemini", "~/.config/opencode", "~/.pi",
    "~/.cortex/cortex.sqlite", "~/.cortex/cortex.sqlite-wal",
    "~/.cortex/snapshot.key", "~/.cortex/run",
    ".git/cortex", ".git/cortex/**", "**/.git/cortex/**", "**/.git/cortex/ws_cap.token",
];

/// Canonical `denyWrite` governance/plugin/sandbox/script/toolchain/`.env*` paths required in
/// `profiles/.srt-settings.json` (`DOC-07`, 5-harness matrix + `policy.lock.json` + nested `.cortex`).
const REQUIRED_SRT_DENY_WRITE: &[&str] = &[
    ".git", ".git/**",
    ".cortex", ".cortex/**", "**/.cortex", "**/.cortex/**",
    ".cortex/rules", ".cortex/rules/**",
    "_cortex/decisions", "_cortex/decisions/**", "_genesis", "_genesis/**",
    "~/.gemini", "~/.gemini/**", ".gemini", ".gemini/**", "**/.gemini", "**/.gemini/**",
    "~/.config/opencode", "~/.config/opencode/**", "~/.pi", "~/.pi/**",
    ".agents", ".agents/**", "**/.agents", "**/.agents/**",
    ".agent", ".agent/**", "**/.agent", "**/.agent/**",
    "_agents", "_agents/**", "**/_agents", "**/_agents/**",
    "_agent", "_agent/**", "**/_agent", "**/_agent/**",
    ".antigravity-plugin", ".antigravity-plugin/**", "**/.antigravity-plugin", "**/.antigravity-plugin/**",
    ".gemini-plugin", ".gemini-plugin/**", "**/.gemini-plugin", "**/.gemini-plugin/**",
    ".claude-plugin", ".claude-plugin/**", "**/.claude-plugin", "**/.claude-plugin/**",
    "gemini-extension.json", "**/gemini-extension.json",
    "GEMINI.md", "**/GEMINI.md", "AGENTS.md", "**/AGENTS.md",
    "CLAUDE.md", "**/CLAUDE.md", ".mcp.json", "**/.mcp.json",
    ".claude", ".claude/**", "**/.claude", "**/.claude/**",
    ".cursor", ".cursor/**", "**/.cursor", "**/.cursor/**",
    ".opencode", ".opencode/**", "**/.opencode", "**/.opencode/**",
    "opencode.json", "**/opencode.json", "opencode.jsonc", "**/opencode.jsonc",
    ".pi", ".pi/**", "**/.pi", "**/.pi/**",
    ".github", ".github/workflows", ".github/workflows/**",
    ".srt-settings.json", "**/.srt-settings.json",
    "profiles", "profiles/**", "scripts", "scripts/**",
    ".cortex-pack", ".cortex-pack/**", "toolchains", "toolchains/**",
    "toolchains.lock.json", "**/toolchains.lock.json",
    "policy.lock.json", "**/policy.lock.json",
    ".container-use", ".container-use/**",
    ".env", ".env.*", "**/.env", "**/.env.*",
];

const REQUIRED_CONTAINER_CHOWN_EXCLUSIONS: &[&str] = &[
    "'.git'", "'.cortex'", "'_cortex'", "'_genesis'",
    "'.agents'", "'.claude'", "'.cursor'", "'.opencode'",
    "'opencode.json'", "'opencode.jsonc'", "'.pi'", "'.gemini'",
    "'GEMINI.md'", "'AGENTS.md'", "'CLAUDE.md'", "'.mcp.json'",
    "'.cortex-pack'", "'*.cortex-pack'",
    "'toolchains.lock.json'", "'policy.lock.json'", "'.env*'",
];

const REQUIRED_CONTAINER_RO_LOCK_PATHS: &[&str] = &[
    ".git", ".cortex", "_cortex/decisions", "_genesis",
    ".agents", ".claude", ".cursor", ".opencode",
    "opencode.json", "opencode.jsonc", ".pi", ".gemini",
    "GEMINI.md", "AGENTS.md", "CLAUDE.md", ".mcp.json",
    ".cortex-pack", "*.cortex-pack",
    "toolchains.lock.json", "policy.lock.json", ".env",
];

const REQUIRED_CONTAINER_HOME_LOCKS: &[&str] = &[
    "/home/agent/.gemini",
    "/home/agent/.config/opencode",
    "/home/agent/.pi",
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
        if let Some(v) = val.pointer(ptr)
            && !v.as_array().is_some_and(Vec::is_empty)
        {
            return Err(format!(".srt-settings.json `{ptr}` must be `[]` when specified"));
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
        if let Some(v) = val.pointer(ptr)
            && v != &Value::Bool(false)
        {
            return Err(format!(
                ".srt-settings.json `{ptr}` must be `false` (weakened sandbox forbidden)"
            ));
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
            return Err(format!(
                ".srt-settings.json `filesystem.denyRead` missing required entry `{req}`"
            ));
        }
    }

    let deny_write = val
        .pointer("/filesystem/denyWrite")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `filesystem.denyWrite` array".to_string())?;
    for req in REQUIRED_SRT_DENY_WRITE {
        if !deny_write.iter().any(|v| v.as_str() == Some(*req)) {
            return Err(format!(
                ".srt-settings.json `filesystem.denyWrite` missing protected entry `{req}`"
            ));
        }
    }

    Ok(deny_read.len())
}

/// Strip unquoted POSIX `#` comments from each line of a shell command string so commented-out
/// commands can never satisfy `.container-use/environment.json` structural validation (`#66`).
fn strip_shell_comments(cmd: &str) -> String {
    let mut kept = Vec::new();
    for line in cmd.lines() {
        let mut out = String::new();
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut prev_sep = true;
        for ch in line.chars() {
            if escaped {
                out.push(ch);
                escaped = false;
                prev_sep = false;
                continue;
            }
            if ch == '\\' && !in_single {
                out.push(ch);
                escaped = true;
                prev_sep = false;
                continue;
            }
            if ch == '\'' && !in_double {
                in_single = !in_single;
                out.push(ch);
                prev_sep = false;
                continue;
            }
            if ch == '"' && !in_single {
                in_double = !in_double;
                out.push(ch);
                prev_sep = false;
                continue;
            }
            if ch == '#' && !in_single && !in_double && prev_sep {
                break;
            }
            prev_sep = ch.is_ascii_whitespace() || matches!(ch, ';' | '&' | '|' | '(');
            out.push(ch);
        }
        let trimmed = out.trim();
        if !trimmed.is_empty() {
            kept.push(trimmed.to_string());
        }
    }
    kept.join("\n")
}

fn parse_active_command_array(val: &Value, field: &str) -> Result<Vec<String>, String> {
    let arr = val
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| format!(".container-use/environment.json missing `{field}` array"))?;
    if arr.is_empty() {
        return Err(format!(".container-use/environment.json `{field}` must not be empty"));
    }
    let mut active = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let raw = item.as_str().ok_or_else(|| {
            format!(".container-use/environment.json `{field}[{idx}]` must be a string")
        })?;
        let cleaned = strip_shell_comments(raw);
        if cleaned.is_empty() {
            return Err(format!(
                ".container-use/environment.json `{field}[{idx}]` is empty or comment-only"
            ));
        }
        active.push(cleaned);
    }
    Ok(active)
}

/// Structurally validate `.container-use/environment.json` (`DOC-07` & `cortex orchestrate`, `#66`).
pub fn validate_container_use_env_json_str(raw: &str) -> Result<(), String> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| format!("invalid .container-use/environment.json JSON: {e}"))?;
    if val.get("workdir").and_then(Value::as_str) != Some("/workdir") {
        return Err(
            ".container-use/environment.json `workdir` must equal \"/workdir\"".to_string(),
        );
    }

    let setup_active = parse_active_command_array(&val, "setup_commands")?;
    let provisions_agent = setup_active.iter().any(|cmd| {
        (cmd.contains("adduser") || cmd.contains("useradd"))
            && cmd.contains("1000")
            && cmd.contains("agent")
    });
    if !provisions_agent {
        return Err(
            ".container-use/environment.json active `setup_commands` must provision non-root UID 1000 `agent`"
                .to_string(),
        );
    }

    let install_active = parse_active_command_array(&val, "install_commands")?;
    if !install_active
        .iter()
        .any(|c| c.contains("chown root:root /workdir") && c.contains("chmod 0755 /workdir"))
    {
        return Err(
            ".container-use/environment.json active `install_commands` must execute `chown root:root /workdir` and `chmod 0755 /workdir`"
                .to_string(),
        );
    }

    for home_dir in REQUIRED_CONTAINER_HOME_LOCKS {
        let locked = install_active
            .iter()
            .any(|c| c.contains(home_dir) && c.contains("root:root") && c.contains("0500"));
        if !locked {
            return Err(format!(
                ".container-use/environment.json active `install_commands` must lock `{home_dir}` (`root:root`, `0500`)"
            ));
        }
    }

    let chown_agent_cmd = install_active
        .iter()
        .find(|c| c.contains("find /workdir") && c.contains("chown -Rh agent:agent"))
        .ok_or_else(|| {
            ".container-use/environment.json active `install_commands` missing guarded `find /workdir ... chown -Rh agent:agent` step"
                .to_string()
        })?;
    for req_excl in REQUIRED_CONTAINER_CHOWN_EXCLUSIONS {
        let needle = format!("! -name {req_excl}");
        if !chown_agent_cmd.contains(&needle) {
            return Err(format!(
                ".container-use/environment.json `chown -Rh agent:agent` missing exclusion `{needle}`"
            ));
        }
    }

    let ro_lock_cmds: Vec<&str> = install_active
        .iter()
        .map(String::as_str)
        .filter(|c| c.contains("chown -Rh root:root") && c.contains("chmod -R a-w"))
        .collect();
    if ro_lock_cmds.is_empty() {
        return Err(
            ".container-use/environment.json active `install_commands` missing `chown -Rh root:root` + `chmod -R a-w` lock step"
                .to_string(),
        );
    }
    let ro_joined = ro_lock_cmds.join("\n");
    for req_path in REQUIRED_CONTAINER_RO_LOCK_PATHS {
        if !ro_joined.contains(req_path) {
            return Err(format!(
                ".container-use/environment.json active read-only lock commands missing `{req_path}`"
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
