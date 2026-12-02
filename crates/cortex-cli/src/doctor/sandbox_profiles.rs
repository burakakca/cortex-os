//! `DOC-07` subagent isolation profile validators (`profiles/.srt-settings.json` and
//! `.container-use/environment.json`) shared with `cortex orchestrate`.

#![forbid(unsafe_code)]

use crate::doctor::{DoctorCheckResult, DoctorOptions};
use crate::exit_codes::CanonicalExitCode;
use crate::orchestrate::{CANONICAL_CONTAINER_USE_ENV_JSON, CANONICAL_SRT_SETTINGS_JSON};
use cortex_core::fs_safe::read_to_string_nofollow;
use serde_json::Value;
use std::fs;
use std::io;
use std::path::Path;

/// Canonical `denyRead` secret paths required in `profiles/.srt-settings.json` (`DOC-07`).
const REQUIRED_SRT_DENY_READ: &[&str] = &[
    "~/.ssh", "~/.aws", "~/.gnupg", "~/.kube", "~/.git-credentials", "~/.netrc",
    "~/.npmrc", "~/.pypirc", "~/.docker", "~/.azure", "~/.config/gh", "~/.config/gcloud",
    "~/Library/Keychains", "~/Library/Application Support/gcloud",
    "~/.gemini", "~/.config/opencode", "~/.pi",
    "~/.cortex", "~/.cortex/**",
    "~/.cortex/cortex.sqlite", "~/.cortex/cortex.sqlite-wal",
    "~/.cortex/snapshot.key", "~/.cortex/run",
    ".git/cortex", ".git/cortex/**", "**/.git/cortex/**", "**/.git/cortex/ws_cap.token",
    ".env", ".env.*", "**/.env", "**/.env.*",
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
    ".github/workflows/cortex-ci.yml", "cortex-ci.yml", "**/cortex-ci.yml",
    "profiles/.srt-settings.json", ".srt-settings.json", "**/.srt-settings.json",
    "profiles/scip-macos-seatbelt.sb", "scip-macos-seatbelt.sb", "**/scip-macos-seatbelt.sb",
    "scripts/cortex-scip-linux-sandbox.sh", "cortex-scip-linux-sandbox.sh", "**/cortex-scip-linux-sandbox.sh",
    "scripts/cortex-orchestrate-guard.sh", "cortex-orchestrate-guard.sh", "**/cortex-orchestrate-guard.sh",
    "scripts/cortex-toolchain-install.sh", "cortex-toolchain-install.sh", "**/cortex-toolchain-install.sh",
    ".cortex-pack", ".cortex-pack/**",
    "toolchains.lock.json", "**/toolchains.lock.json",
    "policy.lock.json", "**/policy.lock.json",
    ".container-use", ".container-use/**",
    ".env", ".env.*", "**/.env", "**/.env.*",
];

/// Validate `profiles/.srt-settings.json` JSON structure (`DOC-07` & `cortex orchestrate`),
/// including a strict schema key allowlist rejecting unknown sandbox-escape keys (`ADR-0018` §3).
pub fn validate_srt_settings_json_str(raw: &str) -> Result<usize, String> {
    let val: Value =
        serde_json::from_str(raw).map_err(|e| format!("invalid .srt-settings.json JSON: {e}"))?;
    let root_obj = val
        .as_object()
        .ok_or_else(|| ".srt-settings.json root must be a JSON object".to_string())?;
    for key in root_obj.keys() {
        if !matches!(
            key.as_str(),
            "network"
                | "filesystem"
                | "allowUnixSockets"
                | "allowAllUnixSockets"
                | "allowLocalBinding"
                | "enableWeakerNestedSandbox"
        ) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: .srt-settings.json contains forbidden unknown root key `{key}`"
            ));
        }
    }
    if let Some(net_obj) = val.get("network").and_then(Value::as_object) {
        for key in net_obj.keys() {
            if !matches!(
                key.as_str(),
                "allowedDomains"
                    | "deniedDomains"
                    | "allowUnixSockets"
                    | "allowAllUnixSockets"
                    | "allowLocalBinding"
            ) {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: .srt-settings.json contains forbidden unknown `network.{key}` key"
                ));
            }
        }
    }
    if let Some(fs_obj) = val.get("filesystem").and_then(Value::as_object) {
        for key in fs_obj.keys() {
            if !matches!(
                key.as_str(),
                "denyRead" | "allowWrite" | "denyWrite" | "enableWeakerNestedSandbox"
            ) {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: .srt-settings.json contains forbidden unknown `filesystem.{key}` key"
                ));
            }
        }
    }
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

    // Fail closed if profile drifted behind `CANONICAL_SRT_SETTINGS_JSON` (`DOC-07` drift lock).
    if let Ok(canonical) = serde_json::from_str::<Value>(CANONICAL_SRT_SETTINGS_JSON) {
        if let Some(canon_read) = canonical
            .pointer("/filesystem/denyRead")
            .and_then(Value::as_array)
        {
            for req in canon_read.iter().filter_map(Value::as_str) {
                if !deny_read.iter().any(|v| v.as_str() == Some(req)) {
                    return Err(format!(
                        ".srt-settings.json `filesystem.denyRead` drifted from canonical: missing `{req}`"
                    ));
                }
            }
        }
        if let Some(canon_write) = canonical
            .pointer("/filesystem/denyWrite")
            .and_then(Value::as_array)
        {
            for req in canon_write.iter().filter_map(Value::as_str) {
                if !deny_write.iter().any(|v| v.as_str() == Some(req)) {
                    return Err(format!(
                        ".srt-settings.json `filesystem.denyWrite` drifted from canonical: missing `{req}`"
                    ));
                }
            }
        }
    }

    Ok(deny_read.len())
}

/// Strip unquoted POSIX `#` comments from a shell command string while carrying single/double
/// quote state across newlines so multiline quoted strings cannot spoof comments (`#66`,
/// `ADR-0018` §3).
pub(crate) fn strip_shell_comments(cmd: &str) -> String {
    let mut kept = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    for line in cmd.lines() {
        let mut out = String::new();
        let mut escaped = false;
        let mut prev_sep = !in_single && !in_double;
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
            prev_sep = !in_single
                && !in_double
                && (ch.is_ascii_whitespace() || matches!(ch, ';' | '&' | '|' | '('));
            out.push(ch);
        }
        let trimmed = out.trim();
        if !trimmed.is_empty() {
            kept.push(trimmed.to_string());
        }
    }
    kept.join("\n")
}

const CANONICAL_CONTAINER_SETUP_ALLOWLIST: &[&str] = &[
    "apk add --no-cache git ca-certificates nodejs npm",
    "id -u agent >/dev/null 2>&1 || adduser -D -u 1000 agent",
    "id -u agent >/dev/null 2>&1 || useradd -m -u 1000 agent",
];

const CANONICAL_CONTAINER_AGENT_PROVISION_ALLOWLIST: &[&str] = &[
    "id -u agent >/dev/null 2>&1 || adduser -D -u 1000 agent",
    "id -u agent >/dev/null 2>&1 || useradd -m -u 1000 agent",
];

fn parse_exact_command_array(val: &Value, field: &str) -> Result<Vec<String>, String> {
    let arr = val
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| format!(".container-use/environment.json missing `{field}` array"))?;
    if arr.is_empty() {
        return Err(format!(".container-use/environment.json `{field}` must not be empty"));
    }
    let mut cmds = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let raw = item.as_str().ok_or_else(|| {
            format!(".container-use/environment.json `{field}[{idx}]` must be a string")
        })?;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
            return Err(format!(
                ".container-use/environment.json `{field}[{idx}]` must be a single non-empty command line"
            ));
        }
        let cleaned = strip_shell_comments(trimmed);
        if cleaned != trimmed {
            return Err(format!(
                ".container-use/environment.json `{field}[{idx}]` contains forbidden shell comments"
            ));
        }
        cmds.push(trimmed.to_string());
    }
    Ok(cmds)
}

/// Structurally validate `.container-use/environment.json` (`DOC-07` & `cortex orchestrate`, `#66`)
/// using an exact canonical command allowlist (blocking `false &&` short-circuits, comment
/// smuggling, and trailing `chown`/`chmod` permission relaxation).
pub fn validate_container_use_env_json_str(raw: &str) -> Result<(), String> {
    let val: Value = serde_json::from_str(raw)
        .map_err(|e| format!("invalid .container-use/environment.json JSON: {e}"))?;
    let canonical: Value = serde_json::from_str(CANONICAL_CONTAINER_USE_ENV_JSON)
        .map_err(|e| format!("internal canonical container-use JSON error: {e}"))?;

    if val.get("workdir").and_then(Value::as_str) != Some("/workdir") {
        return Err(
            ".container-use/environment.json `workdir` must equal \"/workdir\"".to_string(),
        );
    }

    let setup_cmds = parse_exact_command_array(&val, "setup_commands")?;
    for (idx, cmd) in setup_cmds.iter().enumerate() {
        if !CANONICAL_CONTAINER_SETUP_ALLOWLIST.contains(&cmd.as_str()) {
            return Err(format!(
                ".container-use/environment.json `setup_commands[{idx}]` is not in the canonical allowlist"
            ));
        }
    }
    if !setup_cmds
        .iter()
        .any(|c| CANONICAL_CONTAINER_AGENT_PROVISION_ALLOWLIST.contains(&c.as_str()))
    {
        return Err(
            ".container-use/environment.json `setup_commands` must include canonical non-root UID 1000 `agent` provisioning"
                .to_string(),
        );
    }

    let install_cmds = parse_exact_command_array(&val, "install_commands")?;
    let canonical_install_cmds = parse_exact_command_array(&canonical, "install_commands")?;
    if install_cmds != canonical_install_cmds {
        return Err(format!(
            ".container-use/environment.json `install_commands` must exactly match canonical lockdown sequence (expected {} commands, got {})",
            canonical_install_cmds.len(),
            install_cmds.len()
        ));
    }

    let env_arr = val
        .get("env")
        .and_then(Value::as_array)
        .ok_or_else(|| ".container-use/environment.json missing `env` array".to_string())?;
    for required_env in ["CORTEX_SUBAGENT_HARNESS=container-use", "HOME=/home/agent"] {
        if !env_arr.iter().any(|v| v.as_str() == Some(required_env)) {
            return Err(format!(
                ".container-use/environment.json `env` missing required entry `{required_env}`"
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
    read_to_string_nofollow(path, max_bytes as usize).map_err(|e| {
        let code = if e.raw_os_error() == Some(libc::ELOOP)
            || e.kind() == io::ErrorKind::PermissionDenied
            || e.to_string().contains("non-regular")
        {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        (code, format!("read `{}` failed: {e}", path.display()))
    })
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_ws(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cortex_doc07_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("profiles")).unwrap();
        fs::create_dir_all(dir.join(".container-use")).unwrap();
        dir
    }

    #[test]
    fn container_use_validator_blocks_short_circuit_and_trailing_chown_bypasses() {
        // Positive: canonical container-use environment passes.
        validate_container_use_env_json_str(CANONICAL_CONTAINER_USE_ENV_JSON)
            .expect("canonical container-use env must validate");

        // Negative 1: `false &&` short-circuit wrapper around canonical install commands must fail.
        let mut short_circuit: Value =
            serde_json::from_str(CANONICAL_CONTAINER_USE_ENV_JSON).unwrap();
        let cmds = short_circuit["install_commands"].as_array_mut().unwrap();
        for c in cmds.iter_mut() {
            let orig = c.as_str().unwrap().to_string();
            *c = Value::String(format!("false && {orig}"));
        }
        assert!(
            validate_container_use_env_json_str(&short_circuit.to_string()).is_err(),
            "false && short-circuit bypass must fail closed"
        );

        // Negative 2: trailing `chown -R agent:agent` / `chmod` relaxation must fail.
        let mut trailing_chown: Value =
            serde_json::from_str(CANONICAL_CONTAINER_USE_ENV_JSON).unwrap();
        trailing_chown["install_commands"]
            .as_array_mut()
            .unwrap()
            .push(Value::String(
                "chown -R agent:agent /workdir /home/agent && chmod -R u+rwX /workdir".to_string(),
            ));
        assert!(
            validate_container_use_env_json_str(&trailing_chown.to_string()).is_err(),
            "trailing chown relaxation must fail closed"
        );

        // Negative 3: extra unallowlisted setup command must fail.
        let mut extra_setup: Value =
            serde_json::from_str(CANONICAL_CONTAINER_USE_ENV_JSON).unwrap();
        extra_setup["setup_commands"]
            .as_array_mut()
            .unwrap()
            .push(Value::String("chmod 0777 /workdir".to_string()));
        assert!(
            validate_container_use_env_json_str(&extra_setup.to_string()).is_err(),
            "unallowlisted setup command must fail closed"
        );

        // Negative 4: dropping the `000` secret lock step for `.env*` / `.git/cortex` must fail.
        let mut dropped_000: Value =
            serde_json::from_str(CANONICAL_CONTAINER_USE_ENV_JSON).unwrap();
        dropped_000["install_commands"]
            .as_array_mut()
            .unwrap()
            .retain(|v| !v.as_str().is_some_and(|s| s.contains("chmod -R 000")));
        assert!(
            validate_container_use_env_json_str(&dropped_000.to_string()).is_err(),
            "omitting chmod -R 000 secret lockdown must fail closed"
        );
    }

    #[test]
    fn srt_validator_and_staging_enforce_dotenv_cortex_home_and_dynamic_cortex_home() {
        // Positive: canonical SRT settings validate and include `.env*` and `~/.cortex/**`.
        validate_srt_settings_json_str(CANONICAL_SRT_SETTINGS_JSON)
            .expect("canonical srt settings must validate");

        // Negative: stripping `.env` or `~/.cortex/**` fails closed.
        for strip_entry in [".env", ".env.*", "**/.env", "**/.env.*", "~/.cortex", "~/.cortex/**"] {
            let mut v: Value = serde_json::from_str(CANONICAL_SRT_SETTINGS_JSON).unwrap();
            v["filesystem"]["denyRead"]
                .as_array_mut()
                .unwrap()
                .retain(|x| x.as_str() != Some(strip_entry));
            assert!(
                validate_srt_settings_json_str(&v.to_string()).is_err(),
                "stripping `{strip_entry}` from denyRead must fail closed"
            );
        }

        // Positive: dynamic `--cortex-home` injection adds custom cortex_home + /** to denyRead.
        let tmp = temp_ws("dyn-ch");
        let custom_ch = tmp.join("custom-cortex-home");
        fs::create_dir_all(&custom_ch).unwrap();
        let staged_bytes = crate::orchestrate::sandbox_srt::load_trusted_srt_settings_bytes(
            &tmp,
            "HEAD",
            None,
            &custom_ch,
        )
        .expect("load_trusted_srt_settings_bytes should succeed with canonical fallback");
        let staged_val: Value = serde_json::from_slice(&staged_bytes).unwrap();
        let deny_read: Vec<&str> = staged_val["filesystem"]["denyRead"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let canon_ch = fs::canonicalize(&custom_ch).unwrap();
        let canon_ch_str = canon_ch.to_string_lossy();
        let canon_ch_glob = format!("{canon_ch_str}/**");
        assert!(deny_read.contains(&canon_ch_str.as_ref()), "missing custom cortex_home: {deny_read:?}");
        assert!(deny_read.contains(&canon_ch_glob.as_str()), "missing custom cortex_home/**: {deny_read:?}");
        assert!(deny_read.contains(&".env"));
        assert!(deny_read.contains(&"~/.cortex/**"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn doc07_isolation_check_fails_on_drift_and_passes_on_canonical_profiles() {
        let ws = temp_ws("drift");
        let ch = ws.join("ch");
        fs::create_dir_all(&ch).unwrap();
        let opts = DoctorOptions {
            workspace: ws.clone(),
            cortex_home: ch,
            socket_override: None,
            heavy_inits: 0,
        };

        // Positive: canonical profiles pass DOC-07.
        fs::write(ws.join("profiles/.srt-settings.json"), CANONICAL_SRT_SETTINGS_JSON).unwrap();
        fs::write(ws.join(".container-use/environment.json"), CANONICAL_CONTAINER_USE_ENV_JSON).unwrap();
        let mut first_fail = None;
        let res_ok = run_doc07_isolation_check(&opts, true, true, &mut first_fail);
        assert_eq!(res_ok.status, "ok", "canonical profiles must pass DOC-07: {res_ok:?}");
        assert!(first_fail.is_none());

        // Negative: drifted `profiles/.srt-settings.json` (missing `.env`) fails DOC-07 with EXIT 78.
        let mut drifted_srt: Value = serde_json::from_str(CANONICAL_SRT_SETTINGS_JSON).unwrap();
        drifted_srt["filesystem"]["denyRead"]
            .as_array_mut()
            .unwrap()
            .retain(|v| v.as_str() != Some(".env"));
        fs::write(ws.join("profiles/.srt-settings.json"), drifted_srt.to_string()).unwrap();
        let mut first_fail_drift = None;
        let res_drift = run_doc07_isolation_check(&opts, true, true, &mut first_fail_drift);
        assert_eq!(res_drift.status, "failed");
        assert_eq!(
            first_fail_drift.map(|(c, _)| c),
            Some(CanonicalExitCode::PolicyTamperDetected)
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn repo_on_disk_srt_settings_matches_canonical_constant() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let on_disk = fs::read_to_string(repo_root.join("profiles/.srt-settings.json"))
            .expect("read profiles/.srt-settings.json");
        let on_disk_val: Value =
            serde_json::from_str(&on_disk).expect("parse on-disk profiles/.srt-settings.json");
        let canonical_val: Value = serde_json::from_str(CANONICAL_SRT_SETTINGS_JSON)
            .expect("parse CANONICAL_SRT_SETTINGS_JSON");
        assert_eq!(
            on_disk_val, canonical_val,
            "profiles/.srt-settings.json drifted from CANONICAL_SRT_SETTINGS_JSON (apply target/v36/protected/profiles-srt-settings.json.patch)"
        );
    }

    #[test]
    fn repo_on_disk_container_use_env_matches_canonical_constant() {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let on_disk = fs::read_to_string(repo_root.join(".container-use/environment.json"))
            .expect("read .container-use/environment.json");
        let on_disk_val: Value =
            serde_json::from_str(&on_disk).expect("parse on-disk .container-use/environment.json");
        let canonical_val: Value = serde_json::from_str(CANONICAL_CONTAINER_USE_ENV_JSON)
            .expect("parse CANONICAL_CONTAINER_USE_ENV_JSON");
        assert_eq!(
            on_disk_val, canonical_val,
            ".container-use/environment.json drifted from CANONICAL_CONTAINER_USE_ENV_JSON (apply target/v36/protected/container-use-environment.json.patch)"
        );
    }
}
