//! Closed Curated Per-Runner SRT Network Egress Allowlist & Strict Parser-Differential
//! Hostname Validator (`ADR-0026` §1).
//!
//! Shared between `DOC-07` (`doctor/sandbox_profiles.rs`) and `cortex orchestrate --runner srt`
//! (`orchestrate/sandbox_srt.rs`) so static tracked profiles and ephemeral `0400` staged
//! settings share a single closed exact-FQDN registry.

#![forbid(unsafe_code)]

use crate::orchestrate::OrchestrateAgentHarness;
use serde_json::Value;
use std::collections::BTreeSet;
use std::net::IpAddr;

/// Hard forward upper bound on curated SRT `network.allowedDomains` entries (`ADR-0026` §1).
pub const MAX_CURATED_SRT_ALLOWED_DOMAINS: usize = 16;

/// Legacy N-1 static `profiles/.srt-settings.json` single-host allowance (`ADR-0026` §1.2).
pub const LEGACY_STATIC_SRT_ALLOWED_DOMAINS: &[&str] = &["api.anthropic.com"];

/// Curated minimal API hostnames for Claude Code (`claude`, `claude-code`).
pub const CLAUDE_CURATED_SRT_ALLOWED_DOMAINS: &[&str] = &["api.anthropic.com"];

/// Curated minimal API hostnames for Google Antigravity (`agy`, `antigravity`).
pub const AGY_CURATED_SRT_ALLOWED_DOMAINS: &[&str] = &[
    "generativelanguage.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "oauth2.googleapis.com",
];

/// Curated minimal API hostnames for OpenAI Codex (`codex`).
pub const CODEX_CURATED_SRT_ALLOWED_DOMAINS: &[&str] = &["api.openai.com"];

/// Curated minimal API hostnames for OpenCode (`opencode`; `ADR-0026` §1, `ADR-0031` §1).
pub const OPENCODE_CURATED_SRT_ALLOWED_DOMAINS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
    "opencode.ai",
    "openrouter.ai",
];

/// Curated minimal API hostnames for Pi Coding Agent (`pi`).
pub const PI_CURATED_SRT_ALLOWED_DOMAINS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "generativelanguage.googleapis.com",
];

/// Closed 8-host union across all five supported harnesses (`<= MAX_CURATED_SRT_ALLOWED_DOMAINS`).
pub const CURATED_SRT_ALLOWED_DOMAINS: &[&str] = &[
    "api.anthropic.com",
    "api.openai.com",
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "oauth2.googleapis.com",
    "opencode.ai",
    "openrouter.ai",
];

/// Split static-vs-runtime `network.allowedDomains` validation mode (`ADR-0026` §1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrtAllowedDomainsMode {
    /// Static tracked `profiles/.srt-settings.json` (`DOC-07` & `task_base` Git blob):
    /// permits strictly `[]` or N-1 `["api.anthropic.com"]` — never the 8-host union.
    StaticTrackable,
    /// Ephemeral `0400` staged runtime settings for a single resolved runner (`Some(harness)`),
    /// or zero-egress `[]` (`None`, used for `strictly_local` and `--test-cmd`).
    RuntimeForHarness(Option<OrchestrateAgentHarness>),
    /// Explicit `--srt-settings <PATH>` override: permits a deduplicated subset of
    /// [`CURATED_SRT_ALLOWED_DOMAINS`] (further bounded by `--agent` and `strictly_local`).
    ExplicitOverrideCuratedSubset,
}

/// Return the exact minimal curated API hostname slice for `harness` (`ADR-0026` §1).
pub const fn curated_srt_allowed_domains_for_harness(
    harness: OrchestrateAgentHarness,
) -> &'static [&'static str] {
    match harness {
        OrchestrateAgentHarness::Claude => CLAUDE_CURATED_SRT_ALLOWED_DOMAINS,
        OrchestrateAgentHarness::Agy => AGY_CURATED_SRT_ALLOWED_DOMAINS,
        OrchestrateAgentHarness::Codex => CODEX_CURATED_SRT_ALLOWED_DOMAINS,
        OrchestrateAgentHarness::OpenCode => OPENCODE_CURATED_SRT_ALLOWED_DOMAINS,
        OrchestrateAgentHarness::Pi => PI_CURATED_SRT_ALLOWED_DOMAINS,
    }
}

/// Return the permitted host set for `mode`.
pub const fn permitted_srt_allowed_domains(mode: SrtAllowedDomainsMode) -> &'static [&'static str] {
    match mode {
        SrtAllowedDomainsMode::StaticTrackable => LEGACY_STATIC_SRT_ALLOWED_DOMAINS,
        SrtAllowedDomainsMode::RuntimeForHarness(Some(harness)) => {
            curated_srt_allowed_domains_for_harness(harness)
        }
        SrtAllowedDomainsMode::RuntimeForHarness(None) => &[],
        SrtAllowedDomainsMode::ExplicitOverrideCuratedSubset => CURATED_SRT_ALLOWED_DOMAINS,
    }
}

/// Validate exact lowercase ASCII RFC-1123 FQDN syntax with parser-differential hardening
/// (`ADR-0026` §1.1). Rejects uppercase, trailing/leading/empty dots, wildcards, IPv4/IPv6
/// literals, `localhost`/`*.local`/`*.internal`, URL schemes/ports/paths, whitespace, control
/// characters, and percent-encoded characters.
pub fn validate_srt_fqdn_syntax(raw: &str) -> Result<(), String> {
    if raw.is_empty() || raw.len() > 253 {
        return Err(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host must be 1..=253 bytes"
                .to_string(),
        );
    }
    if raw.bytes().any(|byte| byte <= 0x20 || byte >= 0x7f) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{}` contains forbidden whitespace, control, or non-ASCII bytes",
            raw.escape_debug()
        ));
    }
    if raw.contains('%') {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{raw}` contains forbidden percent-encoding"
        ));
    }
    if raw.contains(['*', '?']) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{raw}` contains forbidden wildcard"
        ));
    }
    if raw.contains([':', '/', '@', '#', '[', ']']) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{raw}` contains forbidden URL scheme, port, path, or bracket delimiter"
        ));
    }
    if raw.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{raw}` must be exact lowercase ASCII"
        ));
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{raw}` must not have leading, trailing, or empty dot labels"
        ));
    }
    if raw.parse::<IpAddr>().is_ok() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` IP literal `{raw}` is forbidden"
        ));
    }
    if raw == "localhost"
        || raw.ends_with(".localhost")
        || raw.ends_with(".local")
        || raw.ends_with(".internal")
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` local/internal host `{raw}` is forbidden"
        ));
    }

    let labels: Vec<&str> = raw.split('.').collect();
    if labels.len() < 2 {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{raw}` must be a multi-label FQDN"
        ));
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{raw}` violates RFC-1123 lowercase label syntax"
            ));
        }
    }
    let tld = labels.last().copied().unwrap_or("");
    if !tld.bytes().any(|byte| byte.is_ascii_lowercase()) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{raw}` has forbidden numeric TLD"
        ));
    }
    Ok(())
}

/// Validate a single JSON element of `network.allowedDomains` against `permitted` (`ADR-0026` §1.1).
pub fn validate_srt_domain_entry<'a>(
    item: &'a Value,
    permitted: &[&str],
) -> Result<&'a str, String> {
    let Some(raw) = item.as_str() else {
        return Err(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` entries must be JSON strings"
                .to_string(),
        );
    };
    validate_srt_fqdn_syntax(raw)?;
    if !permitted.contains(&raw) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` host `{raw}` is not in the permitted curated allowlist ({permitted:?})"
        ));
    }
    Ok(raw)
}

/// Validate the full `network.allowedDomains` JSON array under `mode` (`ADR-0026` §1.1–§1.2).
pub fn validate_srt_allowed_domains(
    allowed_domains: &[Value],
    mode: SrtAllowedDomainsMode,
) -> Result<Vec<String>, String> {
    if allowed_domains.len() > MAX_CURATED_SRT_ALLOWED_DOMAINS {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` count ({}) exceeds hard ceiling ({MAX_CURATED_SRT_ALLOWED_DOMAINS})",
            allowed_domains.len()
        ));
    }
    let permitted = permitted_srt_allowed_domains(mode);
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut validated = Vec::with_capacity(allowed_domains.len());
    for item in allowed_domains {
        let host = validate_srt_domain_entry(item, permitted)?;
        if !seen.insert(host) {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: .srt-settings.json `network.allowedDomains` contains duplicate host `{host}`"
            ));
        }
        validated.push(host.to_string());
    }
    Ok(validated)
}

/// Validate `network.deniedDomains` (`ADR-0026` §1.3): permits strictly `[]` (real-`srt`
/// default-deny) OR legacy N-1 `["*"]`, failing closed on any other or extra entries.
pub fn validate_srt_denied_domains(denied_domains: &[Value]) -> Result<(), String> {
    match denied_domains {
        [] => Ok(()),
        [only] if only.as_str() == Some("*") => Ok(()),
        _ => Err(
            "POLICY_TAMPER_DETECTED: .srt-settings.json `network.deniedDomains` must be `[]` (default-deny) or legacy N-1 `[\"*\"]`"
                .to_string(),
        ),
    }
}

/// Validate strict `.srt-settings.json` key allowlists, `network.allowedDomains` /
/// `network.deniedDomains`, and forbidden sandbox-weakening controls (`ADR-0018` §3, `ADR-0026` §1).
pub(crate) fn validate_srt_schema_and_network_policy(
    val: &Value,
    mode: SrtAllowedDomainsMode,
) -> Result<(), String> {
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
    validate_srt_allowed_domains(allowed_domains, mode)?;

    let denied_domains = val
        .pointer("/network/deniedDomains")
        .and_then(Value::as_array)
        .ok_or_else(|| ".srt-settings.json missing `network.deniedDomains` array".to_string())?;
    validate_srt_denied_domains(denied_domains)?;

    for ptr in ["/allowUnixSockets", "/network/allowUnixSockets"] {
        if let Some(entry) = val.pointer(ptr)
            && !entry.as_array().is_some_and(Vec::is_empty)
        {
            return Err(format!(
                ".srt-settings.json `{ptr}` must be `[]` when specified"
            ));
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
        if let Some(entry) = val.pointer(ptr)
            && entry != &Value::Bool(false)
        {
            return Err(format!(
                ".srt-settings.json `{ptr}` must be `false` (weakened sandbox forbidden)"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn curated_registry_invariants_match_adr0026_and_adr0031_exact_eight_host_union() {
        assert_eq!(CURATED_SRT_ALLOWED_DOMAINS.len(), 8);
        assert!(CURATED_SRT_ALLOWED_DOMAINS.len() <= MAX_CURATED_SRT_ALLOWED_DOMAINS);
        assert!(OPENCODE_CURATED_SRT_ALLOWED_DOMAINS.contains(&"opencode.ai"));

        let mut union = BTreeSet::new();
        for harness in [
            OrchestrateAgentHarness::Claude,
            OrchestrateAgentHarness::Agy,
            OrchestrateAgentHarness::Codex,
            OrchestrateAgentHarness::OpenCode,
            OrchestrateAgentHarness::Pi,
        ] {
            let hosts = curated_srt_allowed_domains_for_harness(harness);
            assert!(!hosts.is_empty());
            for host in hosts {
                validate_srt_fqdn_syntax(host)
                    .unwrap_or_else(|err| panic!("curated host `{host}` failed syntax: {err}"));
                assert!(
                    CURATED_SRT_ALLOWED_DOMAINS.contains(host),
                    "host `{host}` missing from CURATED_SRT_ALLOWED_DOMAINS"
                );
                union.insert(*host);
            }
        }
        let expected: BTreeSet<&str> = CURATED_SRT_ALLOWED_DOMAINS.iter().copied().collect();
        assert_eq!(union, expected);
    }

    #[test]
    fn parser_differential_rejects_every_malformed_or_unapproved_domain() {
        let bad_entries: Vec<Value> = vec![
            json!(null),
            json!(123),
            json!(true),
            json!({}),
            json!([]),
            json!(""),
            json!("API.OPENAI.COM"),
            json!("Api.Anthropic.Com"),
            json!("api.openai.com."),
            json!(".api.openai.com"),
            json!("api..openai.com"),
            json!("*"),
            json!("*.openai.com"),
            json!("*.googleapis.com"),
            json!("127.0.0.1"),
            json!("169.254.169.254"),
            json!("::1"),
            json!("[::1]"),
            json!("localhost"),
            json!("api.localhost"),
            json!("printer.local"),
            json!("metadata.google.internal"),
            json!("https://api.openai.com"),
            json!("api.openai.com:443"),
            json!("api.openai.com/v1/chat"),
            json!(" api.openai.com"),
            json!("api.openai.com "),
            json!("api.openai.com\n"),
            json!("api.%6fpenai.com"),
            json!("evil.example.com"),
            json!("opncd.ai"),
            json!("api.opencode.ai"),
            json!("models.dev"),
            json!("*.opencode.ai"),
        ];
        for bad in bad_entries {
            let err = match validate_srt_allowed_domains(
                std::slice::from_ref(&bad),
                SrtAllowedDomainsMode::ExplicitOverrideCuratedSubset,
            ) {
                Err(err) => err,
                Ok(ok) => panic!("must reject `{bad}`, got {ok:?}"),
            };
            assert!(err.contains("POLICY_TAMPER_DETECTED"), "{bad} -> {err}");
        }

        let dup_err = validate_srt_allowed_domains(
            &[json!("api.openai.com"), json!("api.openai.com")],
            SrtAllowedDomainsMode::ExplicitOverrideCuratedSubset,
        )
        .expect_err("duplicates must fail closed");
        assert!(dup_err.contains("duplicate"), "{dup_err}");
    }

    #[test]
    fn split_static_runtime_override_modes_and_denied_domains_enforce_exact_bounds() {
        // StaticTrackable: strictly [] or ["api.anthropic.com"], never 8-host union or opencode.ai/api.openai.com.
        assert_eq!(
            validate_srt_allowed_domains(&[], SrtAllowedDomainsMode::StaticTrackable),
            Ok(Vec::new())
        );
        assert_eq!(
            validate_srt_allowed_domains(
                &[json!("api.anthropic.com")],
                SrtAllowedDomainsMode::StaticTrackable
            ),
            Ok(vec!["api.anthropic.com".to_string()])
        );
        assert!(
            validate_srt_allowed_domains(
                &[json!("api.openai.com")],
                SrtAllowedDomainsMode::StaticTrackable
            )
            .is_err()
        );
        assert!(
            validate_srt_allowed_domains(
                &[json!("opencode.ai")],
                SrtAllowedDomainsMode::StaticTrackable
            )
            .is_err()
        );
        let all_eight: Vec<Value> = CURATED_SRT_ALLOWED_DOMAINS
            .iter()
            .map(|host| json!(host))
            .collect();
        assert!(
            validate_srt_allowed_domains(&all_eight, SrtAllowedDomainsMode::StaticTrackable)
                .is_err()
        );
        assert_eq!(
            validate_srt_allowed_domains(
                &all_eight,
                SrtAllowedDomainsMode::ExplicitOverrideCuratedSubset
            )
            .map(|hosts| hosts.len()),
            Ok(8)
        );

        // RuntimeForHarness(None): strictly [].
        assert_eq!(
            validate_srt_allowed_domains(&[], SrtAllowedDomainsMode::RuntimeForHarness(None)),
            Ok(Vec::new())
        );
        assert!(
            validate_srt_allowed_domains(
                &[json!("api.anthropic.com")],
                SrtAllowedDomainsMode::RuntimeForHarness(None)
            )
            .is_err()
        );

        // RuntimeForHarness(Some(Codex)): accepts api.openai.com, rejects api.anthropic.com.
        assert_eq!(
            validate_srt_allowed_domains(
                &[json!("api.openai.com")],
                SrtAllowedDomainsMode::RuntimeForHarness(Some(OrchestrateAgentHarness::Codex))
            ),
            Ok(vec!["api.openai.com".to_string()])
        );
        assert!(
            validate_srt_allowed_domains(
                &[json!("api.anthropic.com")],
                SrtAllowedDomainsMode::RuntimeForHarness(Some(OrchestrateAgentHarness::Codex))
            )
            .is_err()
        );

        // deniedDomains: strictly [] or ["*"].
        assert!(validate_srt_denied_domains(&[]).is_ok());
        assert!(validate_srt_denied_domains(&[json!("*")]).is_ok());
        for bad_denied in [
            vec![json!("*"), json!("foo.com")],
            vec![json!("*"), json!("*")],
            vec![json!("evil.com")],
            vec![json!(" * ")],
            vec![json!(null)],
            vec![json!(123)],
        ] {
            let err = match validate_srt_denied_domains(&bad_denied) {
                Err(err) => err,
                Ok(()) => panic!("must reject deniedDomains {bad_denied:?}"),
            };
            assert!(err.contains("POLICY_TAMPER_DETECTED"), "{err}");
        }
    }
}
