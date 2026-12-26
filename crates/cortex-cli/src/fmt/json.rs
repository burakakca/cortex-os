//! Additive CLI JSON serialization and standardized error envelope helpers.
//!
//! Stdout `--json` payloads serialize as pretty JSON on interactive terminals and compact
//! single-line JSON when piped or captured by AI harnesses, strictly without ANSI escapes.

#![forbid(unsafe_code)]

use super::OutputMode;
use crate::exit_codes::CanonicalExitCode;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::process::ExitCode;

/// Serialize `value` as pretty JSON when `pretty == true` or compact single-line JSON otherwise.
pub fn format_json_for_mode<T: Serialize + ?Sized>(
    value: &T,
    pretty: bool,
) -> Result<String, serde_json::Error> {
    if pretty {
        serde_json::to_string_pretty(value)
    } else {
        serde_json::to_string(value)
    }
}

/// Serialize `value` for CLI `stdout` (pretty on TTY unless plain, compact single-line when piped).
pub fn format_json_stdout<T: Serialize + ?Sized>(value: &T) -> Result<String, serde_json::Error> {
    format_json_for_mode(value, OutputMode::detect_stdout().pretty_json())
}

/// Print a serialized CLI `--json` payload to `stdout` (pretty on TTY, compact when piped).
pub fn print_json<T: Serialize + ?Sized>(value: &T) {
    match format_json_stdout(value) {
        Ok(rendered) => println!("{rendered}"),
        Err(e) => eprintln!("failed serializing CLI JSON output: {e}"),
    }
}

fn default_error_code_for_exit(exit_code: CanonicalExitCode, message: &str) -> &'static str {
    if exit_code == CanonicalExitCode::ShallowRepoOrUsage {
        let lower = message.to_ascii_lowercase();
        if lower.contains("shallow") || message.contains("CORTEX_ERR_SHALLOW_REPO") {
            "CORTEX_ERR_SHALLOW_REPO"
        } else {
            "CLI_USAGE_ERROR"
        }
    } else {
        exit_code.symbol()
    }
}

fn infer_cli_handoff_metadata(
    exit_code: CanonicalExitCode,
    code_str: &str,
    message: &str,
) -> Option<(bool, &'static str, Option<String>)> {
    if exit_code != CanonicalExitCode::PolicyTamperDetected {
        return None;
    }
    let lower = message.to_ascii_lowercase();
    let is_grant_store_tamper = message.contains("GRANT_STORE_TAMPERED")
        || message.contains("GRANT_ROLLBACK_DETECTED")
        || message.contains("grants.key");
    let is_non_grantable_tier2b_dir = message.contains("single exact canonical file ONLY")
        || (message.contains("TIER2_SENSITIVE_BREAK_GLASS")
            && !message.contains("ACCESS_GRANT_REQUIRED")
            && !message.contains("cortex_request_access")
            && code_str != "ACCESS_GRANT_REQUIRED");
    let blocked_by = if message.contains("SelfCorroborationForbidden")
        || message.contains("CORTEX_ORIGIN_TRACE_ID")
        || lower.contains("subagent session")
        || lower.contains("quarantined subagent")
    {
        "subagent_quarantine"
    } else if message.contains("TTY_REQUIRED")
        || lower.contains("controlling tty")
        || lower.contains("interactive `/dev/tty`")
        || lower.contains("physical `/dev/tty`")
        || lower.contains("no controlling terminal")
        || (lower.contains("/dev/tty") && (lower.contains("unavailable") || lower.contains("failed opening")))
    {
        "no_controlling_tty"
    } else if is_grant_store_tamper || is_non_grantable_tier2b_dir {
        "policy_tamper"
    } else if message.contains("ACCESS_GRANT_REQUIRED")
        || message.contains("TIER2_GRANTABLE")
        || message.contains("TIER2_SENSITIVE_BREAK_GLASS")
        || code_str == "ACCESS_GRANT_REQUIRED"
    {
        "tier2_grant_required"
    } else {
        "policy_tamper"
    };

    let recommended = extract_recommended_human_command(blocked_by, message);
    Some((true, blocked_by, recommended))
}

fn extract_recommended_human_command(blocked_by: &str, message: &str) -> Option<String> {
    if blocked_by == "tier2_grant_required" {
        return Some(if message.contains("TIER2_SENSITIVE_BREAK_GLASS") {
            "cortex grant approve <REQUEST_ID> --ack-secret-risk".to_string()
        } else {
            "cortex grant approve <REQUEST_ID>".to_string()
        });
    }
    if blocked_by == "subagent_quarantine" {
        // Strip optional outer `POLICY_TAMPER_DETECTED:` prefix and dispatch strictly via anchored
        // prefixes so untrusted `CORTEX_ORIGIN_TRACE_ID` or ancestor metadata can never spoof
        // another branch or fall through to substring heuristics.
        let body = message
            .trim()
            .strip_prefix("POLICY_TAMPER_DETECTED:")
            .map(str::trim)
            .unwrap_or(message.trim());
        for unverified_prefix in [
            "SelfCorroborationForbidden: unable to verify non-subagent ancestry for `",
            "SelfCorroborationForbidden: unable to verify clean process ancestry for `",
        ] {
            if let Some(rest) = body.strip_prefix(unverified_prefix)
                && let Some((cmd, _)) = rest.split_once('`')
            {
                return crate::cli::retired::canonicalize_human_command_for_handoff(cmd);
            }
        }
        if body.starts_with("SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID=")
            && let Some((_, rest)) = body.rsplit_once(") cannot invoke `")
            && let Some((cmd, suffix)) = rest.split_once('`')
            && matches!(suffix.trim(), "" | ".")
        {
            return crate::cli::retired::canonicalize_human_command_for_handoff(cmd);
        }
        return None;
    }
    if message.contains("TIER0_MANAGED_TEMPLATE") || message.contains("managed.lock.json") {
        return Some("cortex upgrade".to_string());
    }
    if message.contains("policy.lock.json") {
        return Some("cortex policy verify".to_string());
    }
    if message.contains("GRANT_STORE_TAMPERED")
        || message.contains("GRANT_ROLLBACK_DETECTED")
        || message.contains("grants.key")
    {
        return Some("cortex doctor --only governance".to_string());
    }
    None
}

/// Build the additive CLI JSON error envelope while preserving command-specific extra fields.
pub fn build_cli_json_error_value(
    exit_code: CanonicalExitCode,
    error_code: Option<&str>,
    message: &str,
    extra_fields: Option<Map<String, Value>>,
) -> Value {
    let code_str = error_code
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_error_code_for_exit(exit_code, message));
    let mut obj = Map::new();
    obj.insert("ok".to_string(), Value::Bool(false));
    obj.insert("status".to_string(), Value::String("error".to_string()));
    obj.insert("exit_code".to_string(), json!(exit_code.code()));
    obj.insert(
        "error_code".to_string(),
        Value::String(code_str.to_string()),
    );
    obj.insert("message".to_string(), Value::String(message.to_string()));
    if let Some((requires_tty, blocked_by, recommended)) =
        infer_cli_handoff_metadata(exit_code, code_str, message)
    {
        obj.insert("requires_human_tty".to_string(), Value::Bool(requires_tty));
        obj.insert(
            "blocked_by".to_string(),
            Value::String(blocked_by.to_string()),
        );
        if let Some(cmd) = recommended {
            obj.insert("recommended_human_command".to_string(), Value::String(cmd));
        }
    }
    if let Some(extra) = extra_fields {
        for (k, v) in extra {
            if !obj.contains_key(&k) {
                obj.insert(k, v);
            }
        }
    }
    Value::Object(obj)
}

/// Emit a standardized JSON error payload to `stdout`.
pub fn emit_cli_json_error(
    exit_code: CanonicalExitCode,
    error_code: Option<&str>,
    message: &str,
) {
    emit_cli_json_error_with_fields(exit_code, error_code, message, None);
}

/// Emit a standardized JSON error payload merged with command-specific extra keys to `stdout`.
pub fn emit_cli_json_error_with_fields(
    exit_code: CanonicalExitCode,
    error_code: Option<&str>,
    message: &str,
    extra_fields: Option<Map<String, Value>>,
) {
    let payload = build_cli_json_error_value(exit_code, error_code, message, extra_fields);
    print_json(&payload);
}

/// Emit a CLI error in either standardized `--json` mode (`stdout`) or plain text (`stderr`).
///
/// When `mirror_stderr_on_json` is `true`, also echoes `message` to `stderr` so callers or tests
/// expecting error diagnostics on `stderr` remain unaffected while harnesses parse `stdout` JSON.
pub fn emit_cli_error(
    emit_json: bool,
    exit_code: CanonicalExitCode,
    error_code: Option<&str>,
    message: &str,
    mirror_stderr_on_json: bool,
) -> ExitCode {
    if emit_json {
        emit_cli_json_error(exit_code, error_code, message);
        if mirror_stderr_on_json {
            eprintln!("{message}");
        }
    } else {
        eprintln!("{message}");
    }
    ExitCode::from(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_formatting_switches_between_compact_and_pretty_without_ansi() {
        let val = json!({"ok": true, "count": 2});
        let compact = format_json_for_mode(&val, false).expect("compact json");
        assert!(!compact.contains('\n'));
        assert!(!compact.contains('\x1b'));

        let pretty = format_json_for_mode(&val, true).expect("pretty json");
        assert!(pretty.contains('\n'));
        assert!(!pretty.contains('\x1b'));
        assert_eq!(
            serde_json::from_str::<Value>(&compact).unwrap(),
            serde_json::from_str::<Value>(&pretty).unwrap()
        );
    }

    #[test]
    fn error_envelope_includes_standard_keys_and_preserves_additive_extras() {
        let mut extra = Map::new();
        extra.insert("error".to_string(), json!("ADR_LINT_VIOLATION"));
        extra.insert("reports".to_string(), json!([{"file": "docs/adr/A.md"}]));
        let val = build_cli_json_error_value(
            CanonicalExitCode::CiViolation,
            Some("ADR_LINT_VIOLATION"),
            "blocked by ADR lint",
            Some(extra),
        );
        assert_eq!(val["ok"], json!(false));
        assert_eq!(val["status"], json!("error"));
        assert_eq!(val["exit_code"], json!(1));
        assert_eq!(val["error_code"], json!("ADR_LINT_VIOLATION"));
        assert_eq!(val["message"], json!("blocked by ADR lint"));
        assert_eq!(val["error"], json!("ADR_LINT_VIOLATION"));
        assert!(val["reports"].is_array());
    }

    #[test]
    fn error_envelope_falls_back_to_canonical_symbol_and_usage_distinction() {
        let val = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("   "),
            "tamper",
            None,
        );
        assert_eq!(val["exit_code"], json!(78));
        assert_eq!(val["error_code"], json!("POLICY_TAMPER_DETECTED"));

        let usage = build_cli_json_error_value(
            CanonicalExitCode::ShallowRepoOrUsage,
            None,
            "invalid flag combination",
            None,
        );
        assert_eq!(usage["exit_code"], json!(64));
        assert_eq!(usage["error_code"], json!("CLI_USAGE_ERROR"));

        let shallow = build_cli_json_error_value(
            CanonicalExitCode::ShallowRepoOrUsage,
            None,
            "shallow repository detected (.git/shallow present)",
            None,
        );
        assert_eq!(shallow["error_code"], json!("CORTEX_ERR_SHALLOW_REPO"));

        // Extra fields must never overwrite canonical envelope keys.
        let mut hostile = Map::new();
        hostile.insert("ok".to_string(), json!(true));
        hostile.insert("hint".to_string(), json!("retry"));
        let safe = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            None,
            "blocked",
            Some(hostile),
        );
        assert_eq!(safe["ok"], json!(false));
        assert_eq!(safe["hint"], json!("retry"));
        assert_eq!(safe["requires_human_tty"], json!(true));
        assert_eq!(safe["blocked_by"], json!("policy_tamper"));
    }

    #[test]
    fn error_envelope_emits_structured_handoff_fields_by_denial_category() {
        let subagent = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            "POLICY_TAMPER_DETECTED: SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID=t1) cannot invoke `cortex inbox`.",
            None,
        );
        assert_eq!(subagent["requires_human_tty"], json!(true));
        assert_eq!(subagent["blocked_by"], json!("subagent_quarantine"));
        assert_eq!(subagent["recommended_human_command"], json!("cortex inbox"));

        let no_tty = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            None,
            "POLICY_TAMPER_DETECTED: interactive `/dev/tty` unavailable for approval PIN",
            None,
        );
        assert_eq!(no_tty["requires_human_tty"], json!(true));
        assert_eq!(no_tty["blocked_by"], json!("no_controlling_tty"));
        assert!(no_tty.get("recommended_human_command").is_none());

        let tampered_grants = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            None,
            "POLICY_TAMPER_DETECTED: TIER2_GRANTABLE (GRANT_STORE_TAMPERED: bad MAC)",
            None,
        );
        assert_eq!(tampered_grants["blocked_by"], json!("policy_tamper"));
        assert_eq!(
            tampered_grants["recommended_human_command"],
            json!("cortex doctor --only governance")
        );

        let dir_denied = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            None,
            "POLICY_TAMPER_DETECTED: TIER2_SENSITIVE_BREAK_GLASS: break-glass grants are single exact canonical file ONLY",
            None,
        );
        assert_eq!(dir_denied["blocked_by"], json!("policy_tamper"));
        assert!(dir_denied.get("recommended_human_command").is_none());

        let grant = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("ACCESS_GRANT_REQUIRED"),
            "POLICY_TAMPER_DETECTED: TIER2_GRANTABLE (ACCESS_GRANT_REQUIRED)",
            None,
        );
        assert_eq!(grant["requires_human_tty"], json!(true));
        assert_eq!(grant["blocked_by"], json!("tier2_grant_required"));
        assert_eq!(
            grant["recommended_human_command"],
            json!("cortex grant approve <REQUEST_ID>")
        );

        let usage = build_cli_json_error_value(
            CanonicalExitCode::ShallowRepoOrUsage,
            None,
            "bad flag",
            None,
        );
        assert!(usage.get("blocked_by").is_none());
        assert!(usage.get("requires_human_tty").is_none());
    }

    #[test]
    fn error_envelope_canonicalizes_retired_commands_and_blocks_trace_or_ancestry_spoofing() {
        let trace_spoof = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            "POLICY_TAMPER_DETECTED: SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID=t) cannot invoke `cortex approve` () cannot invoke `cortex bootstrap`.",
            None,
        );
        assert_eq!(trace_spoof["blocked_by"], json!("subagent_quarantine"));
        assert_eq!(
            trace_spoof["recommended_human_command"],
            json!("cortex init --target <harness>")
        );

        let unverified_spoof = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            "POLICY_TAMPER_DETECTED: SelfCorroborationForbidden: unable to verify non-subagent ancestry for `cortex adr revoke` (comm=cannot invoke `cortex approve`).",
            None,
        );
        assert_eq!(unverified_spoof["blocked_by"], json!("subagent_quarantine"));
        assert_eq!(
            unverified_spoof["recommended_human_command"],
            json!("cortex adr review <UID> --deprecate")
        );

        let unverified_synth = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            "POLICY_TAMPER_DETECTED: SelfCorroborationForbidden: unable to verify non-subagent ancestry for `cortex critic --synthesize-rule` (orphan).",
            None,
        );
        assert_eq!(
            unverified_synth["recommended_human_command"],
            json!("cortex synthesize-rule --bundle <PATH>")
        );

        let arbitrary = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            "POLICY_TAMPER_DETECTED: SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID=x) cannot invoke `cortex approve MUT-1 --evil`.",
            None,
        );
        assert!(arbitrary.get("recommended_human_command").is_none());

        // Cross-branch trace spoofing: `CORTEX_ORIGIN_TRACE_ID` embedding the `Unverified` marker
        // or substring triggers (`policy.lock.json`, `TIER0_MANAGED_TEMPLATE`) must never hijack
        // `recommended_human_command`.
        let cross_branch_spoof = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            "SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID=unable to verify non-subagent ancestry for `cortex policy reseal`) cannot invoke `cortex bootstrap`.",
            None,
        );
        assert_eq!(
            cross_branch_spoof["blocked_by"],
            json!("subagent_quarantine")
        );
        assert_eq!(
            cross_branch_spoof["recommended_human_command"],
            json!("cortex init --target <harness>")
        );

        let trace_substring_spoof = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            "SelfCorroborationForbidden: subagent session (CORTEX_ORIGIN_TRACE_ID=policy.lock.json) cannot invoke `cortex hook-agy`.",
            None,
        );
        assert!(trace_substring_spoof
            .get("recommended_human_command")
            .is_none());

        // Tier-C `unable to verify clean process ancestry` must also stay anchored ahead of reason.
        let clean_ancestry_spoof = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            "SelfCorroborationForbidden: unable to verify clean process ancestry for `cortex bootstrap` (comm=) cannot invoke `cortex approve`).",
            None,
        );
        assert_eq!(
            clean_ancestry_spoof["recommended_human_command"],
            json!("cortex init --target <harness>")
        );

        // Non-subagent `policy_tamper` messages reflecting untrusted text must never trigger
        // subagent command extraction.
        let non_subagent = build_cli_json_error_value(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            "POLICY_TAMPER_DETECTED: invalid file name `) cannot invoke `cortex approve``",
            None,
        );
        assert_eq!(non_subagent["blocked_by"], json!("policy_tamper"));
        assert!(non_subagent.get("recommended_human_command").is_none());
    }
}
