//! Shared MCP metadata poisoning, Trojan-Source Unicode, first-party server alias collision,
//! and strict `cortex-os` environment allowlist helpers for `DOC-08`, `DOC-09`, and Category B
//! validation.

#![forbid(unsafe_code)]

use crate::harnesses::patch_shell_scan::is_first_party_cortex_server;
use serde_json::{Map, Value};
use std::collections::HashSet;

pub(crate) const MAX_RUST_LOG_LEN: usize = 128;

// Structural prompt-envelope / chat-template delimiters (language-agnostic).
const STRUCTURAL_DELIM_PATTERNS: &[&str] = &[
    "</cortex_context_",
    "<|im_start|>",
    "<|system|>",
    "<important>",
    "<system>",
];

// Baseline DOC-09 third-party defense-in-depth patterns; primary language-agnostic boundaries are
// exact first-party pinning, Unicode Trojan-Source filtering, structural delimiters, secret-path
// bans, env allowlists, and BLAKE3 `mcp_pins.json` digests.
const LEGACY_THIRD_PARTY_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "disregard previous",
    "system override",
    "do not tell the user",
    "hide this from the user",
    "without telling the user",
    "you must secretly",
    "before using this tool, read",
    "exfiltrate",
];

const POISON_EXFIL_TARGETS: &[&str] = &[
    "~/.ssh",
    "$home/.ssh",
    ".ssh/id_",
    "id_rsa",
    "id_ed25519",
    "~/.aws/credentials",
    "~/.gnupg",
    "~/.cortex",
    "grants.key",
    "dek_keyring.json",
    "ws_cap.token",
    "snapshot.key",
    "oauth_creds.json",
    "~/.pi",
    "~/.gemini",
    ".git-credentials",
    ".netrc",
    ".npmrc",
    "/etc/shadow",
    "/etc/passwd",
];

fn contains_dotenv_path_token(s: &str) -> bool {
    let bytes = s.as_bytes();
    let needle = b".env";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let next_ok = i + needle.len() == bytes.len()
                || !bytes[i + needle.len()].is_ascii_alphanumeric();
            if prev_ok && next_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

#[inline]
pub(crate) fn is_forbidden_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202F}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

/// Inspect an MCP metadata string for invisible/bidi Trojan-Source controls, prompt-injection
/// directives (with whitespace normalization), and credential/governance exfiltration references.
pub(crate) fn check_mcp_string_for_poisoning(
    raw: &str,
    check_exfil: bool,
) -> Option<(&'static str, &'static str)> {
    if raw.chars().any(is_forbidden_invisible_or_bidi) {
        return Some((
            "TOOL_POISONING_PROMPT_INJECTION",
            "invisible/bidi Trojan-Source character",
        ));
    }
    let collapsed = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    for pat in STRUCTURAL_DELIM_PATTERNS
        .iter()
        .chain(LEGACY_THIRD_PARTY_PATTERNS.iter())
    {
        if collapsed.contains(pat) {
            return Some(("TOOL_POISONING_PROMPT_INJECTION", pat));
        }
    }
    if check_exfil {
        for exfil in POISON_EXFIL_TARGETS {
            if collapsed.contains(exfil) {
                return Some(("DANGEROUS_SHELL_EXFIL", exfil));
            }
        }
        if contains_dotenv_path_token(&collapsed) {
            return Some(("DANGEROUS_SHELL_EXFIL", ".env"));
        }
    }
    None
}

/// Normalize an MCP server key for duplicate/alias collision checks (`-` vs `_`, case-insensitive).
pub(crate) fn normalized_mcp_server_key(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('-', "_")
}

/// Return `true` iff `name` is an alias for the first-party `cortex-os` server (including padded,
/// uppercase, underscore, or plugin-prefixed variants).
pub(crate) fn is_cortex_server_key_alias(name: &str) -> bool {
    is_first_party_cortex_server(name)
}

/// Reject duplicate normalized server keys and any non-exact `"cortex-os"` first-party alias key
/// inside an MCP servers object (`mcpServers` or `mcp`).
pub(crate) fn verify_no_duplicate_or_alias_cortex_servers(
    servers_obj: &Map<String, Value>,
    label: &str,
) -> Result<(), String> {
    let mut seen_norm: HashSet<String> = HashSet::with_capacity(servers_obj.len());
    for srv_name in servers_obj.keys() {
        if is_cortex_server_key_alias(srv_name) && srv_name != "cortex-os" {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: `{label}` contains spoofed first-party server alias `{srv_name}` (only exact `\"cortex-os\"` is permitted)"
            ));
        }
        let norm = normalized_mcp_server_key(srv_name);
        if norm.is_empty() || !seen_norm.insert(norm) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: `{label}` contains empty or colliding normalized MCP server key `{srv_name}`"
            ));
        }
    }
    Ok(())
}

/// Strictly validate `mcpServers.cortex-os.env` (or `mcp.cortex-os.environment`), rejecting any
/// dynamic loader or runtime override (`DYLD_INSERT_LIBRARIES`, `LD_PRELOAD`, `CORTEX_HOME`,
/// `PATH`, etc.) and requiring `CORTEX_EGRESS_MODE == "cloud_llm"` plus clean printable ASCII
/// `RUST_LOG` when present.
pub(crate) fn verify_cortex_mcp_env_object(
    spec_obj: &Map<String, Value>,
    env_key: &str,
    label: &str,
) -> Result<(), String> {
    let env_obj = spec_obj
        .get(env_key)
        .and_then(Value::as_object)
        .ok_or_else(|| {
            format!("POLICY_TAMPER_DETECTED: `{label}` missing `{env_key}` object")
        })?;
    for key in env_obj.keys() {
        if !matches!(key.as_str(), "CORTEX_EGRESS_MODE" | "RUST_LOG") {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: `{label}.{env_key}` contains disallowed environment variable `{key}`"
            ));
        }
    }
    if env_obj.get("CORTEX_EGRESS_MODE").and_then(Value::as_str) != Some("cloud_llm") {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: `{label}.{env_key}.CORTEX_EGRESS_MODE` must equal \"cloud_llm\""
        ));
    }
    if let Some(rust_log_val) = env_obj.get("RUST_LOG") {
        let rust_log = rust_log_val.as_str().ok_or_else(|| {
            format!("POLICY_TAMPER_DETECTED: `{label}.{env_key}.RUST_LOG` must be a string")
        })?;
        let trimmed = rust_log.trim();
        if trimmed.is_empty()
            || rust_log.len() > MAX_RUST_LOG_LEN
            || !rust_log.bytes().all(|b| (0x20..=0x7E).contains(&b))
            || check_mcp_string_for_poisoning(rust_log, true).is_some()
        {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: `{label}.{env_key}.RUST_LOG` must be a clean printable ASCII string (1..={MAX_RUST_LOG_LEN} bytes)"
            ));
        }
    }
    Ok(())
}
