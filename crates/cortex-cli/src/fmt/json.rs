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
    }
}
