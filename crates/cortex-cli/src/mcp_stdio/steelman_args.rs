//! Strict argument validation, peer-ancestry gating, and symmetric JSON-RPC error mapping
//! for `cortex_steelman_challenge` (including optional `draft_adr_path`).

#![forbid(unsafe_code)]

use super::dispatch::{parse_bounded_rel_paths_arg, validate_allowed_argument_keys};
use super::framing::jsonrpc_err;
use super::{JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_PERMISSION_DENIED};
use crate::ipc::SteelmanRequest;
use crate::ipc::peer_process::{PeerAncestryTier, is_reserved_internal_trace_prefix};
use cortex_core::exocortex_steelman_draft::DraftAdrError;
use serde_json::{Value, json};

const STEELMAN_ALLOWED_KEYS: &[&str] = &[
    "decision_summary",
    "reversibility",
    "namespace",
    "changed_files",
    "draft_adr_path",
];

/// Gate `draft_adr_path` reads against peer ancestry and reserved internal trace prefixes
/// identically in daemon dispatch and offline stateless fallback (`ADR-20261223-4A6AF8`).
pub(crate) fn check_draft_peer_ancestry_allowed(
    tier: &PeerAncestryTier,
    effective_trace: Option<&str>,
) -> Result<(), String> {
    if effective_trace.is_some_and(is_reserved_internal_trace_prefix) {
        return Err(
            "PERMISSION_DENIED: draft_adr_path is forbidden for reserved internal trace sessions"
                .to_string(),
        );
    }
    match tier {
        PeerAncestryTier::Unverified { reason } => Err(format!(
            "PERMISSION_DENIED: draft_adr_path is forbidden for unverified peer sessions ({reason})"
        )),
        PeerAncestryTier::QuarantinedSubagent { trace_id }
            if is_reserved_internal_trace_prefix(trace_id) =>
        {
            Err(
                "PERMISSION_DENIED: draft_adr_path is forbidden for reserved internal trace sessions"
                    .to_string(),
            )
        }
        PeerAncestryTier::VerifiedHumanParent
        | PeerAncestryTier::CleanEnvOrphan { .. }
        | PeerAncestryTier::QuarantinedSubagent { .. } => Ok(()),
    }
}

/// Strictly parse MCP `cortex_steelman_challenge` arguments, forwarding `draft_adr_path`
/// verbatim without silent trimming or backslash normalization so Stage 1 fails closed cleanly.
pub(crate) fn parse_steelman_call_args(args: &Value) -> Result<SteelmanRequest, String> {
    validate_allowed_argument_keys(args, STEELMAN_ALLOWED_KEYS, "cortex_steelman_challenge")?;
    let Some(decision_summary) = args.get("decision_summary").and_then(Value::as_str) else {
        return Err("cortex_steelman_challenge requires `decision_summary`".to_string());
    };
    let Some(reversibility_str) = args.get("reversibility").and_then(Value::as_str) else {
        return Err(
            "cortex_steelman_challenge requires string `reversibility` (`one_way_door` or `two_way_door`)"
                .to_string(),
        );
    };
    if !matches!(reversibility_str, "one_way_door" | "two_way_door") {
        return Err(format!(
            "cortex_steelman_challenge invalid `reversibility` `{reversibility_str}` (expected `one_way_door` or `two_way_door`)"
        ));
    }
    let namespace = match args.get("namespace") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err("cortex_steelman_challenge `namespace` must be a string".to_string());
        }
    };
    let changed_files = parse_bounded_rel_paths_arg(args, "changed_files", 64)?;
    let draft_adr_path = match args.get("draft_adr_path") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => {
            return Err("cortex_steelman_challenge `draft_adr_path` must be a string".to_string());
        }
    };
    Ok(SteelmanRequest {
        decision_summary: decision_summary.to_string(),
        reversibility: reversibility_str.to_string(),
        namespace,
        changed_files,
        draft_adr_path,
    })
}

/// Map a confined `DraftAdrError` to the canonical JSON-RPC error frame shared identically
/// between online daemon responses and offline stateless fallback.
pub(crate) fn map_draft_adr_error_to_jsonrpc(
    id: Value,
    err: DraftAdrError,
    offline_stateless: bool,
) -> Value {
    let (jsonrpc_code, data_code, message) = match err {
        DraftAdrError::InvalidParams(m) => (JSONRPC_INVALID_PARAMS, "INVALID_PARAMS", m),
        DraftAdrError::LintFailed(m) => (JSONRPC_INVALID_PARAMS, "ADR_LINT_FAILED", m),
        DraftAdrError::EgressDenied(m) => (JSONRPC_PERMISSION_DENIED, "POLICY_EGRESS_DENIED", m),
        DraftAdrError::PolicyTamper(m) => {
            (JSONRPC_PERMISSION_DENIED, "POLICY_TAMPER_DETECTED", m)
        }
    };
    let data = if offline_stateless {
        json!({ "code": data_code, "offline_stateless": true })
    } else {
        json!({ "code": data_code })
    };
    jsonrpc_err(id, jsonrpc_code, message, Some(data))
}

fn find_anchored_code<'a>(msg: &str, codes: &'a [&'a str]) -> Option<&'a str> {
    codes
        .iter()
        .copied()
        .find(|code| msg.contains(&format!("({code})")))
}

fn find_unanchored_code<'a>(msg: &str, codes: &'a [&'a str]) -> Option<&'a str> {
    codes.iter().copied().find(|code| msg.contains(code))
}

const PERMISSION_CODES: &[&str] = &[
    "POLICY_TAMPER_DETECTED",
    "POLICY_EGRESS_DENIED",
    "NAMESPACE_BOLA_DENIED",
    "PERMISSION_DENIED",
];
const INVALID_PARAMS_CODES: &[&str] = &["ADR_LINT_FAILED", "INVALID_PARAMS", "INVALID_REQUEST"];
const INTERNAL_CODES: &[&str] = &["RECALL_BACKEND_ERROR", "TimedOut"];

/// Map a UDS `steelman_challenge` error string to symmetric JSON-RPC error codes and
/// structured `error.data.code` matching offline fallback 1:1.
pub(crate) fn steelman_uds_error_to_jsonrpc(id: Value, msg: &str) -> Value {
    // Pass 1: Match authoritative anchored `(<CODE>)` tags across all classes first so body
    // diagnostics mentioning another code token cannot override the authoritative UDS status.
    if let Some(code) = find_anchored_code(msg, PERMISSION_CODES) {
        return jsonrpc_err(
            id,
            JSONRPC_PERMISSION_DENIED,
            format!("cortex_steelman_challenge failed: {msg}"),
            Some(json!({ "code": code })),
        );
    }
    if let Some(code) = find_anchored_code(msg, INVALID_PARAMS_CODES) {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_PARAMS,
            format!("cortex_steelman_challenge failed: {msg}"),
            Some(json!({ "code": code })),
        );
    }
    if let Some(code) = find_anchored_code(msg, INTERNAL_CODES) {
        return jsonrpc_err(
            id,
            JSONRPC_INTERNAL_ERROR,
            format!("cortex_steelman_challenge failed: {msg}"),
            Some(json!({ "code": code })),
        );
    }
    // Pass 2: Unanchored fallback for transport/wrapper strings without parenthesized code tags.
    if let Some(code) = find_unanchored_code(msg, PERMISSION_CODES) {
        return jsonrpc_err(
            id,
            JSONRPC_PERMISSION_DENIED,
            format!("cortex_steelman_challenge failed: {msg}"),
            Some(json!({ "code": code })),
        );
    }
    if let Some(code) = find_unanchored_code(msg, INVALID_PARAMS_CODES) {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_PARAMS,
            format!("cortex_steelman_challenge failed: {msg}"),
            Some(json!({ "code": code })),
        );
    }
    let code = find_unanchored_code(msg, INTERNAL_CODES).unwrap_or("InternalError");
    jsonrpc_err(
        id,
        JSONRPC_INTERNAL_ERROR,
        format!("cortex_steelman_challenge failed: {msg}"),
        Some(json!({ "code": code })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchored_invalid_params_beats_body_mention_of_permission_denied() {
        let resp = steelman_uds_error_to_jsonrpc(
            json!(1),
            "steelman_challenge failed (INVALID_PARAMS): draft mentions PERMISSION_DENIED",
        );
        assert_eq!(resp["error"]["code"], json!(JSONRPC_INVALID_PARAMS));
        assert_eq!(resp["error"]["data"]["code"], json!("INVALID_PARAMS"));
    }
}
