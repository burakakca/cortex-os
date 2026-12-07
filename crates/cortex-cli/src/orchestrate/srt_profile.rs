//! Canonical `profiles/.srt-settings.json` Profile & Additive 5-Harness Git-Base Upgrader (`#66`).

#![forbid(unsafe_code)]

use super::agent_presets::OrchestrateAgentHarness;
use crate::doctor::{SrtAllowedDomainsMode, curated_srt_allowed_domains_for_harness};
use crate::exit_codes::{CORTEX_ERR_SHALLOW_REPO, POLICY_TAMPER_DETECTED};
use serde_json::Value;
use std::fs;
use std::path::Path;

/// Embedded canonical `profiles/.srt-settings.json` (`DevOps` §4.3, `D12`, `D13`, `#66`)
/// protecting all 5 first-class agent harnesses (`.agents`, `.claude`, `.cursor`, `.opencode`,
/// `opencode.json`, `opencode.jsonc`, `.pi`, plus `.gemini`, `~/.config/opencode`, `~/.pi`),
/// `policy.lock.json`, nested `**/.cortex/**`, and `**/.git/cortex/ws_cap.token`.
///
/// Compiled directly from the single canonical on-disk source via `include_str!`.
pub const CANONICAL_SRT_SETTINGS_JSON: &str =
    include_str!("../../../../profiles/.srt-settings.json");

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
    "_cortex",
    "_cortex/**",
    "**/_cortex",
    "**/_cortex/**",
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

/// Apply `ADR-0026` §2.3 & §3 `network.allowedDomains` precedence and unconditionally normalize
/// `network.deniedDomains` to `[]` (real-`srt` default-deny) on a pre-validated SRT profile JSON.
/// Returns `(rewritten_json, staged_allowed_domains, final_validation_mode)`.
pub(crate) fn apply_staged_srt_network_policy(
    validated_json: &str,
    has_explicit_override: bool,
    resolved_agent: Option<OrchestrateAgentHarness>,
    strictly_local: bool,
    force_zero_egress: bool,
) -> Result<(String, Vec<String>, SrtAllowedDomainsMode), (u8, String)> {
    let mut val: Value = serde_json::from_str(validated_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: invalid `.srt-settings.json` JSON: {e}"),
        )
    })?;
    let existing_allowed: Vec<String> = val
        .pointer("/network/allowedDomains")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            (
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: `.srt-settings.json` missing `/network/allowedDomains` array"
                    .to_string(),
            )
        })?
        .iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect();

    if has_explicit_override {
        if strictly_local && !existing_allowed.is_empty() {
            return Err((
                POLICY_TAMPER_DETECTED,
                format!(
                    "POLICY_TAMPER_DETECTED: `--srt-settings` supplies non-empty `network.allowedDomains` ({existing_allowed:?}) while workspace `policy.lock.json` enforces `egress_mode = \"strictly_local\"`"
                ),
            ));
        }
        if !strictly_local
            && !force_zero_egress
            && let Some(harness) = resolved_agent
        {
            let curated = curated_srt_allowed_domains_for_harness(harness);
            if existing_allowed
                .iter()
                .any(|host| !curated.contains(&host.as_str()))
            {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!(
                        "CLI_USAGE_ERROR: `--srt-settings` `network.allowedDomains` ({existing_allowed:?}) exceeds curated allowlist for `--agent {}` ({curated:?})",
                        harness.as_str()
                    ),
                ));
            }
        }
    }

    let (staged_allowed_domains, final_mode) = if force_zero_egress || strictly_local {
        (Vec::new(), SrtAllowedDomainsMode::RuntimeForHarness(None))
    } else if has_explicit_override {
        let mode = match resolved_agent {
            Some(harness) => SrtAllowedDomainsMode::RuntimeForHarness(Some(harness)),
            None => SrtAllowedDomainsMode::ExplicitOverrideCuratedSubset,
        };
        (existing_allowed, mode)
    } else if let Some(harness) = resolved_agent {
        let domains = curated_srt_allowed_domains_for_harness(harness)
            .iter()
            .map(|host| (*host).to_string())
            .collect();
        (domains, SrtAllowedDomainsMode::RuntimeForHarness(Some(harness)))
    } else {
        (existing_allowed, SrtAllowedDomainsMode::StaticTrackable)
    };

    let net_obj = val
        .get_mut("network")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| {
            (
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: `.srt-settings.json` missing `network` object".to_string(),
            )
        })?;
    net_obj.insert(
        "allowedDomains".to_string(),
        Value::Array(
            staged_allowed_domains
                .iter()
                .cloned()
                .map(Value::String)
                .collect(),
        ),
    );
    net_obj.insert("deniedDomains".to_string(), Value::Array(Vec::new()));

    let rewritten = serde_json::to_string_pretty(&val).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: failed serializing staged `.srt-settings.json`: {e}"),
        )
    })?;
    Ok((rewritten, staged_allowed_domains, final_mode))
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

    #[test]
    fn v3170_unupgraded_srt_profile_without_cortex_dir_passes_after_augmentation() {
        let mut v317_val: Value =
            serde_json::from_str(CANONICAL_SRT_SETTINGS_JSON).expect("parse canonical srt");
        v317_val["network"]["allowedDomains"] = serde_json::json!(["api.anthropic.com"]);
        v317_val["network"]["deniedDomains"] = serde_json::json!(["*"]);
        let deny_write = v317_val
            .pointer_mut("/filesystem/denyWrite")
            .and_then(Value::as_array_mut)
            .expect("denyWrite array");
        deny_write.retain(|v| {
            !matches!(
                v.as_str(),
                Some("_cortex" | "_cortex/**" | "**/_cortex" | "**/_cortex/**")
            )
        });
        let v317_raw = serde_json::to_string_pretty(&v317_val).expect("serialize v317 srt");
        assert!(
            validate_srt_settings_json_str(&v317_raw).is_err(),
            "raw un-augmented v3.17.0 SRT lacking _cortex/** must fail DOC-07 drift lock"
        );
        let augmented = augment_git_base_srt_settings_with_5_harness_paths(&v317_raw);
        validate_srt_settings_json_str(&augmented)
            .expect("augmented v3.17.0 SRT must pass validation for N-1 orchestrate compatibility");
    }
}
