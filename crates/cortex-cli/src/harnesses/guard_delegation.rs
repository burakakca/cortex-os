//! `ADR-0019` (amending `ADR-0014` §1 & `ADR-0017` §3–§4, preserving `ADR-0011` §3 & `ADR-0017`
//! §1–§2): Execution-plane delegation boundary retiring natural-language prose scanning on
//! Antigravity delegation/scheduling tools while preserving strict harness scoping, `policy.lock.json`
//! tamper-lock parity (with closed-world read-only `research` diagnostics), strict printable-ASCII
//! `define_subagent` anti-shadowing, universal normalized alias-conflict rejection, unexpected
//! execution/sandbox-escalation key rejection, and pure structural JSON depth/node bounds.

#![forbid(unsafe_code)]

use crate::harnesses::HarnessId;
use crate::harnesses::guard_core::PreToolUseDecision;
use crate::harnesses::guard_core_denials::deny_tier1_invariant;
use crate::harnesses::guard_policy::deny_tampered_policy_lock;
use serde_json::{Map, Value};
use std::collections::HashSet;

const MAX_PROMPT_WALK_DEPTH: usize = 6;
const MAX_DELEGATION_JSON_NODES: usize = 256;
const MAX_SUBAGENT_NAME_BYTES: usize = 64;

/// Reserved built-in Antigravity subagent identifiers that MUST NOT be shadowed via `define_subagent`.
const RESERVED_BUILTIN_SUBAGENTS: &[&str] = &["research", "self", "browser", "image-generator"];

pub(crate) fn is_delegation_or_schedule_tool_name(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "invoke_subagent" | "define_subagent" | "send_message" | "schedule" | "swarm"
    )
}

fn normalize_schema_key(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '_')
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// `ADR-0019` §2.3: Unexpected execution-bearing or sandbox-escalation keys that MUST fail
/// closed on Antigravity delegation/scheduling tools rather than blindly returning `allow`.
fn is_forbidden_delegation_exec_key(raw: &str) -> bool {
    let norm: String = raw
        .trim()
        .chars()
        .filter(|&c| c != '_' && c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        norm.as_str(),
        "command" | "commandline" | "script" | "scriptpath" | "bypasssandbox"
    )
}

fn deny_invalid_delegation_args(tool_name: &str, detail: &str) -> PreToolUseDecision {
    deny_tier1_invariant("guard.delegation.invalid-args", tool_name, detail)
}

fn deny_conflicting_delegation_args(tool_name: &str, detail: &str) -> PreToolUseDecision {
    deny_tier1_invariant("guard.delegation.conflicting-args", tool_name, detail)
}

fn deny_reserved_subagent_name(raw_name: &str) -> PreToolUseDecision {
    deny_tier1_invariant(
        "guard.delegation.reserved-subagent-name",
        raw_name,
        "cannot redefine or shadow a reserved built-in subagent identifier",
    )
}

/// `ADR-0017` §2 & `ADR-0019` §2.2: Strict printable-ASCII, duplicate-alias-checked reserved-name
/// anti-shadowing guard for `define_subagent`.
fn validate_define_subagent_name(
    args: &Value,
    has_explicit_args: bool,
) -> Option<PreToolUseDecision> {
    if !has_explicit_args {
        return Some(deny_invalid_delegation_args(
            "define_subagent",
            "requires an explicit structured JSON arguments object",
        ));
    }
    let Some(map) = args.as_object() else {
        return Some(deny_invalid_delegation_args(
            "define_subagent",
            "requires a JSON object arguments payload",
        ));
    };

    let name_entries: Vec<(&String, &Value)> = map
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("name"))
        .collect();
    if name_entries.is_empty() {
        return Some(deny_invalid_delegation_args(
            "define_subagent",
            "requires an explicit string `Name` field",
        ));
    }
    if name_entries.len() > 1 {
        return Some(deny_conflicting_delegation_args(
            "define_subagent",
            "contains duplicate case-variant `name` keys",
        ));
    }
    let Some(raw_name) = name_entries[0].1.as_str() else {
        return Some(deny_invalid_delegation_args(
            "define_subagent",
            "`Name` must be a printable ASCII string",
        ));
    };
    if raw_name.is_empty()
        || raw_name.len() > MAX_SUBAGENT_NAME_BYTES
        || !raw_name.is_ascii()
        || raw_name.bytes().any(|b| b < 0x20 || b == 0x7f)
        || raw_name.trim().is_empty()
    {
        return Some(deny_invalid_delegation_args(
            "define_subagent",
            "`Name` must be a non-empty printable ASCII identifier (<= 64 bytes, no control/non-ASCII chars)",
        ));
    }
    let canonical = raw_name.trim().to_ascii_lowercase().replace('_', "-");
    if RESERVED_BUILTIN_SUBAGENTS.contains(&canonical.as_str()) {
        return Some(deny_reserved_subagent_name(raw_name.trim()));
    }
    None
}

/// `ADR-0017` §3.3 & `ADR-0019` §2.3: Reject duplicate normalized top-level alias keys
/// (ASCII-lowercase with `_` stripped, e.g., `"TypeName"` alongside `"type_name"`) across
/// all five delegation/scheduling tools.
fn check_delegation_alias_conflicts(
    tool_name: &str,
    map: &Map<String, Value>,
) -> Option<PreToolUseDecision> {
    let mut seen: HashSet<String> = HashSet::with_capacity(map.len());
    for key in map.keys() {
        let norm = normalize_schema_key(key);
        if !seen.insert(norm) {
            return Some(deny_conflicting_delegation_args(
                tool_name,
                "contains conflicting duplicate alias keys",
            ));
        }
    }
    None
}

/// `ADR-0017` §3 & `ADR-0019` §1–§2: Closed-world 5-key schema allowlist verifying built-in
/// read-only Antigravity `invoke_subagent(TypeName="research", Workspace="inherit")` calls,
/// used strictly for `policy.lock.json` tamper-lock diagnostics.
fn is_verified_antigravity_readonly_research(
    harness_opt: Option<HarnessId>,
    has_explicit_args: bool,
    map: &Map<String, Value>,
) -> bool {
    if harness_opt != Some(HarnessId::Antigravity) || !has_explicit_args {
        return false;
    }
    let mut typename_ok = false;
    let mut prompt_ok = false;
    let mut workspace_ok = true;

    for (raw_key, val) in map {
        match normalize_schema_key(raw_key).as_str() {
            "typename" => {
                if val.as_str() != Some("research") {
                    return false;
                }
                typename_ok = true;
            }
            "workspace" => match val {
                Value::Null => {}
                Value::String(s) if s == "inherit" => {}
                _ => {
                    workspace_ok = false;
                }
            },
            "prompt" => {
                if !val.is_string() {
                    return false;
                }
                prompt_ok = true;
            }
            "role" => {
                if !val.is_string() {
                    return false;
                }
            }
            "model" => {
                if !val.is_string() && !val.is_null() {
                    return false;
                }
            }
            // Closed-world (`additionalProperties: false`): any unknown key fails closed!
            _ => return false,
        }
    }
    typename_ok && prompt_ok && workspace_ok
}

enum DelegationStructureError {
    BoundsExceeded,
    ForbiddenExecKey(String),
}

/// `ADR-0019` §2.3: Pure structural JSON bounds walker enforcing maximum nesting depth
/// (`MAX_PROMPT_WALK_DEPTH = 6`), total JSON node count (`MAX_DELEGATION_JSON_NODES = 256`),
/// and rejection of unexpected execution-bearing or sandbox-escalation object keys — without
/// scanning natural-language string values.
fn walk_delegation_json_structure(
    val: &Value,
    depth: usize,
    nodes: &mut usize,
) -> Result<(), DelegationStructureError> {
    if depth > MAX_PROMPT_WALK_DEPTH {
        return Err(DelegationStructureError::BoundsExceeded);
    }
    *nodes += 1;
    if *nodes > MAX_DELEGATION_JSON_NODES {
        return Err(DelegationStructureError::BoundsExceeded);
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                walk_delegation_json_structure(item, depth + 1, nodes)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if is_forbidden_delegation_exec_key(k) {
                    return Err(DelegationStructureError::ForbiddenExecKey(k.clone()));
                }
                walk_delegation_json_structure(v, depth + 1, nodes)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => Ok(()),
    }
}

fn check_delegation_json_structure(tool_name: &str, args: &Value) -> Option<PreToolUseDecision> {
    let mut nodes = 0usize;
    match walk_delegation_json_structure(args, 0, &mut nodes) {
        Ok(()) => None,
        Err(DelegationStructureError::BoundsExceeded) => Some(deny_invalid_delegation_args(
            tool_name,
            "arguments exceed maximum delegation JSON depth or node-count cap",
        )),
        Err(DelegationStructureError::ForbiddenExecKey(key)) => {
            Some(deny_invalid_delegation_args(
                tool_name,
                &format!("contains unexpected execution or sandbox-escalation key `{key}`"),
            ))
        }
    }
}

/// `ADR-0019` (amending `ADR-0014` §1 & `ADR-0017` §3–§4): Evaluate delegation/scheduling tools
/// (`invoke_subagent`, `define_subagent`, `send_message`, `schedule`, `swarm`).
///
/// - Under `Some(HarnessId::Antigravity)`: retires natural-language prose scanning while enforcing
///   explicit JSON object arguments, `define_subagent` reserved-name anti-shadowing, universal
///   normalized top-level alias-conflict rejection across all 5 tools, unexpected execution/sandbox
///   key rejection, pure structural JSON depth/node bounds (`depth <= 6`, `nodes <= 256`), and
///   `policy.lock.json` tamper-lock fail-closed enforcement (keeping strictly verified read-only
///   `invoke_subagent(TypeName="research", Workspace="inherit")` open for diagnostics). Returns
///   `Some(decision)` so prose never false-triggers file/suppression/shell heuristics.
/// - Under every other harness (`Claude`, `Cursor`, `OpenCode`, `Pi`, `GeminiLegacy`, `None`):
///   NEVER short-circuits `allow` and NEVER grants the `research` tamper-lock exemption; retires
///   delegation prose scanning while preserving structural `define_subagent` anti-shadowing and
///   alias-conflict denials, then unconditionally falls through (`None`) to standard `PreToolUse`
///   file, secret, suppression, shell, and `policy.lock.json` enforcement.
pub(crate) fn evaluate_delegation_or_schedule_tool(
    harness_opt: Option<HarnessId>,
    tool_name: &str,
    args: &Value,
    has_explicit_args: bool,
    tamper_error: Option<&str>,
) -> Option<PreToolUseDecision> {
    if !is_delegation_or_schedule_tool_name(tool_name) {
        return None;
    }
    let tool_low = tool_name.trim().to_ascii_lowercase();

    // Non-Antigravity harnesses (`ADR-0017` §1 & `ADR-0019` §1–§2): structural denials only; never allow!
    if harness_opt != Some(HarnessId::Antigravity) {
        if tool_low == "define_subagent"
            && let Some(deny) = validate_define_subagent_name(args, has_explicit_args)
        {
            return Some(deny);
        }
        if has_explicit_args
            && let Some(map) = args.as_object()
            && let Some(deny) = check_delegation_alias_conflicts(tool_name, map)
        {
            return Some(deny);
        }
        return None;
    }

    // Antigravity path (`ADR-0019` §1–§2): require explicit nested JSON object arguments.
    if !has_explicit_args || !args.is_object() {
        return Some(deny_invalid_delegation_args(
            tool_name,
            "requires an explicit structured JSON arguments object",
        ));
    }
    let map = args.as_object().expect("checked is_object");

    if tool_low == "define_subagent"
        && let Some(deny) = validate_define_subagent_name(args, has_explicit_args)
    {
        return Some(deny);
    }
    if let Some(deny) = check_delegation_alias_conflicts(tool_name, map) {
        return Some(deny);
    }
    if let Some(deny) = check_delegation_json_structure(tool_name, args) {
        return Some(deny);
    }
    if let Some(err) = tamper_error {
        let readonly_research_diag = tool_low == "invoke_subagent"
            && is_verified_antigravity_readonly_research(harness_opt, has_explicit_args, map);
        if !readonly_research_diag {
            return Some(deny_tampered_policy_lock(err));
        }
    }

    Some(PreToolUseDecision::allow())
}
