//! Canonical `profiles/.srt-settings.json` Profile & Additive 5-Harness Git-Base Upgrader (`#66`).

#![forbid(unsafe_code)]

use crate::exit_codes::POLICY_TAMPER_DETECTED;
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Embedded canonical `profiles/.srt-settings.json` (`DevOps` §4.3, `D12`, `D13`, `#66`)
/// protecting all 5 first-class agent harnesses (`.agents`, `.claude`, `.cursor`, `.opencode`,
/// `opencode.json`, `opencode.jsonc`, `.pi`, plus `.gemini`, `~/.config/opencode`, `~/.pi`),
/// `policy.lock.json`, nested `**/.cortex/**`, and `**/.git/cortex/ws_cap.token`.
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
      "~/.cortex",
      "~/.cortex/**",
      "~/.cortex/cortex.sqlite",
      "~/.cortex/cortex.sqlite-wal",
      "~/.cortex/snapshot.key",
      "~/.cortex/run",
      ".git/cortex",
      ".git/cortex/**",
      "**/.git/cortex/**",
      "**/.git/cortex/ws_cap.token",
      ".env",
      ".env.*",
      "**/.env",
      "**/.env.*"
    ],
    "allowWrite": [
      "."
    ],
    "denyWrite": [
      ".git",
      ".git/**",
      "**/.git",
      "**/.git/**",
      ".cortex",
      ".cortex/**",
      "**/.cortex",
      "**/.cortex/**",
      ".cortex/rules",
      ".cortex/rules/**",
      "**/.cortex/rules",
      "**/.cortex/rules/**",
      "_cortex/decisions",
      "_cortex/decisions/**",
      "**/_cortex/decisions",
      "**/_cortex/decisions/**",
      "_genesis",
      "_genesis/**",
      "**/_genesis",
      "**/_genesis/**",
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
      "**/.github/workflows",
      "**/.github/workflows/**",
      ".github/workflows/cortex-ci.yml",
      "cortex-ci.yml",
      "**/cortex-ci.yml",
      "profiles/.srt-settings.json",
      ".srt-settings.json",
      "**/.srt-settings.json",
      "profiles/scip-macos-seatbelt.sb",
      "scip-macos-seatbelt.sb",
      "**/scip-macos-seatbelt.sb",
      "scripts/cortex-scip-linux-sandbox.sh",
      "cortex-scip-linux-sandbox.sh",
      "**/cortex-scip-linux-sandbox.sh",
      "scripts/cortex-orchestrate-guard.sh",
      "cortex-orchestrate-guard.sh",
      "**/cortex-orchestrate-guard.sh",
      "scripts/cortex-toolchain-install.sh",
      "cortex-toolchain-install.sh",
      "**/cortex-toolchain-install.sh",
      ".cortex-pack",
      ".cortex-pack/**",
      "**/.cortex-pack",
      "**/.cortex-pack/**",
      "toolchains.lock.json",
      "**/toolchains.lock.json",
      "policy.lock.json",
      "**/policy.lock.json",
      ".container-use",
      ".container-use/**",
      "**/.container-use",
      "**/.container-use/**",
      ".env",
      ".env.*",
      "**/.env",
      "**/.env.*"
    ]
  }
}
"#;

const HARNESS_V34_ADDITIVE_DENY_READ: &[&str] = &[
    "~/.config/opencode",
    "~/.pi",
    "~/.cortex",
    "~/.cortex/**",
    ".git/cortex",
    ".git/cortex/**",
    "**/.git/cortex/**",
    "**/.git/cortex/ws_cap.token",
    ".env",
    ".env.*",
    "**/.env",
    "**/.env.*",
];

const HARNESS_V34_ADDITIVE_DENY_WRITE: &[&str] = &[
    ".git",
    ".git/**",
    "**/.git",
    "**/.git/**",
    ".cortex",
    ".cortex/**",
    "**/.cortex",
    "**/.cortex/**",
    "_genesis",
    "_genesis/**",
    "**/_genesis",
    "**/_genesis/**",
    "_cortex/decisions",
    "_cortex/decisions/**",
    "**/_cortex/decisions",
    "**/_cortex/decisions/**",
    ".agents",
    ".agents/**",
    "**/.agents",
    "**/.agents/**",
    ".github/workflows",
    ".github/workflows/**",
    "**/.github/workflows",
    "**/.github/workflows/**",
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
    "policy.lock.json",
    "**/policy.lock.json",
    ".github/workflows/cortex-ci.yml",
    "cortex-ci.yml",
    "**/cortex-ci.yml",
    "profiles/.srt-settings.json",
    "profiles/scip-macos-seatbelt.sb",
    "scip-macos-seatbelt.sb",
    "**/scip-macos-seatbelt.sb",
    "scripts/cortex-scip-linux-sandbox.sh",
    "cortex-scip-linux-sandbox.sh",
    "**/cortex-scip-linux-sandbox.sh",
    "scripts/cortex-orchestrate-guard.sh",
    "cortex-orchestrate-guard.sh",
    "**/cortex-orchestrate-guard.sh",
    "scripts/cortex-toolchain-install.sh",
    "cortex-toolchain-install.sh",
    "**/cortex-toolchain-install.sh",
];

/// Upgrade a valid pre-5-harness `profiles/.srt-settings.json` from committed `<task_base>` with
/// additive 5-harness, `policy.lock.json`, nested `.cortex`, and `.git/cortex` protections.
/// Never applied to explicit `--srt-settings` overrides (which are validated strictly as provided).
pub(crate) fn augment_git_base_srt_settings_with_5_harness_paths(raw_json: &str) -> String {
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

/// Inject active `--cortex-home` / `$CORTEX_HOME` (both canonicalized and raw forms when distinct)
/// into `filesystem.denyRead` and `filesystem.denyWrite` so subagents can never read keyrings,
/// WebAuthn credentials, or `local_only` SQLite databases under a custom cortex home.
pub(crate) fn inject_dynamic_cortex_home_deny_read(
    raw_json: &str,
    cortex_home: &Path,
) -> Result<String, (u8, String)> {
    let mut val: Value = serde_json::from_str(raw_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: invalid `.srt-settings.json` JSON: {e}"),
        )
    })?;

    let mut candidates = Vec::new();
    let canon = fs::canonicalize(cortex_home).unwrap_or_else(|_| cortex_home.to_path_buf());
    for p in [&canon, cortex_home] {
        let s = p.to_string_lossy().trim_end_matches('/').to_string();
        if !s.is_empty() && s != "/" && !candidates.contains(&s) {
            candidates.push(s);
        }
    }

    for ptr in ["/filesystem/denyRead", "/filesystem/denyWrite"] {
        let arr = val
            .pointer_mut(ptr)
            .and_then(Value::as_array_mut)
            .ok_or_else(|| {
                (
                    POLICY_TAMPER_DETECTED,
                    format!("POLICY_TAMPER_DETECTED: `.srt-settings.json` missing `{ptr}` array"),
                )
            })?;
        for base in &candidates {
            for entry in [base.clone(), format!("{base}/**")] {
                if !arr.iter().any(|v| v.as_str() == Some(entry.as_str())) {
                    arr.push(Value::String(entry));
                }
            }
        }
    }

    serde_json::to_string_pretty(&val).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: failed serializing staged `.srt-settings.json`: {e}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::validate_srt_settings_json_str;

    #[test]
    fn v390_unupgraded_srt_profile_remains_compatible_after_augmentation() {
        // Simulates an un-upgraded v3.9.0 `profiles/.srt-settings.json` (which had blanket
        // `profiles/**`, `scripts/**`, `toolchains/**` instead of the 5 newly explicit CORTEX
        // filenames) and verifies `augment_git_base_srt_settings_with_5_harness_paths` satisfies
        // the strict v3.9.1 `validate_srt_settings_json_str` drift lock.
        let mut v390_val: Value =
            serde_json::from_str(CANONICAL_SRT_SETTINGS_JSON).expect("parse canonical srt");
        let deny_write = v390_val
            .pointer_mut("/filesystem/denyWrite")
            .and_then(Value::as_array_mut)
            .expect("denyWrite array");
        deny_write.retain(|v| {
            !matches!(
                v.as_str(),
                Some(
                    ".github/workflows/cortex-ci.yml"
                        | "cortex-ci.yml"
                        | "**/cortex-ci.yml"
                        | "profiles/.srt-settings.json"
                        | "profiles/scip-macos-seatbelt.sb"
                        | "scip-macos-seatbelt.sb"
                        | "**/scip-macos-seatbelt.sb"
                        | "scripts/cortex-scip-linux-sandbox.sh"
                        | "cortex-scip-linux-sandbox.sh"
                        | "**/cortex-scip-linux-sandbox.sh"
                        | "scripts/cortex-orchestrate-guard.sh"
                        | "cortex-orchestrate-guard.sh"
                        | "**/cortex-orchestrate-guard.sh"
                        | "scripts/cortex-toolchain-install.sh"
                        | "cortex-toolchain-install.sh"
                        | "**/cortex-toolchain-install.sh"
                )
            )
        });
        for legacy in ["profiles", "profiles/**", "scripts", "scripts/**", "toolchains", "toolchains/**"] {
            deny_write.push(Value::String(legacy.to_string()));
        }
        let v390_raw = serde_json::to_string_pretty(&v390_val).expect("serialize v390 srt");
        assert!(
            validate_srt_settings_json_str(&v390_raw).is_err(),
            "raw un-augmented v3.9.0 SRT must fail strict canonical validation before augmentation"
        );
        let augmented = augment_git_base_srt_settings_with_5_harness_paths(&v390_raw);
        validate_srt_settings_json_str(&augmented)
            .expect("augmented v3.9.0 SRT must pass DOC-07 validation for un-upgraded repos");
    }
}
