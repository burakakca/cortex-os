//! `ADR-0017` (amending `ADR-0014` §1, `ADR-0011` §3, `ADR-0005` §4): Harness-scoped stateless
//! `PreToolUse` delegation & scheduling evaluator, strict printable-ASCII `define_subagent`
//! reserved-name anti-shadowing, closed-world 5-key read-only `research` exemption, and bounded
//! universal string-leaf suppression/governance scanning.

#![forbid(unsafe_code)]

use crate::harnesses::HarnessId;
use crate::harnesses::guard_core::PreToolUseDecision;
use crate::harnesses::guard_core_denials::{deny_tier1_invariant, with_rule_prefix};
use crate::harnesses::guard_core_tools::deny_suppression;
use crate::harnesses::guard_policy::deny_tampered_policy_lock;
use crate::harnesses::patch_shell_scan::{
    contains_inline_suppression_comment, detect_delegation_prompt_governance_bypass,
};
use serde_json::{Map, Value};
use std::collections::HashSet;

const MAX_PROMPT_WALK_DEPTH: usize = 6;
const MAX_DELEGATION_STRING_LEAVES: usize = 256;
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

/// `ADR-0017` §2: Strict printable-ASCII, duplicate-alias-checked reserved-name anti-shadowing
/// guard for `define_subagent`.
fn validate_define_subagent_name(
    args: &Value,
    has_explicit_args: bool,
) -> Result<(), PreToolUseDecision> {
    if !has_explicit_args {
        return Err(deny_invalid_delegation_args(
            "define_subagent",
            "requires an explicit structured JSON arguments object",
        ));
    }
    let Some(map) = args.as_object() else {
        return Err(deny_invalid_delegation_args(
            "define_subagent",
            "requires a JSON object arguments payload",
        ));
    };

    let name_entries: Vec<(&String, &Value)> = map
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("name"))
        .collect();
    if name_entries.is_empty() {
        return Err(deny_invalid_delegation_args(
            "define_subagent",
            "requires an explicit string `Name` field",
        ));
    }
    if name_entries.len() > 1 {
        return Err(deny_conflicting_delegation_args(
            "define_subagent",
            "contains duplicate case-variant `name` keys",
        ));
    }
    let Some(raw_name) = name_entries[0].1.as_str() else {
        return Err(deny_invalid_delegation_args(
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
        return Err(deny_invalid_delegation_args(
            "define_subagent",
            "`Name` must be a non-empty printable ASCII identifier (<= 64 bytes, no control/non-ASCII chars)",
        ));
    }
    let canonical = raw_name.trim().to_ascii_lowercase().replace('_', "-");
    if RESERVED_BUILTIN_SUBAGENTS.contains(&canonical.as_str()) {
        return Err(deny_reserved_subagent_name(raw_name.trim()));
    }
    Ok(())
}

/// `ADR-0017` §3.3: Reject duplicate normalized top-level alias keys on any `invoke_subagent` call.
fn check_invoke_subagent_alias_conflicts(map: &Map<String, Value>) -> Option<PreToolUseDecision> {
    let mut seen: HashSet<String> = HashSet::with_capacity(map.len());
    for key in map.keys() {
        let norm = normalize_schema_key(key);
        if !seen.insert(norm) {
            return Some(deny_conflicting_delegation_args(
                "invoke_subagent",
                "contains conflicting duplicate alias keys",
            ));
        }
    }
    None
}

/// `ADR-0017` §3: Closed-world 5-key schema allowlist verifying built-in read-only Antigravity
/// `invoke_subagent(TypeName="research", Workspace="inherit")` calls.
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

fn collect_all_string_leaves<'a>(
    val: &'a Value,
    depth: usize,
    out: &mut Vec<&'a str>,
) -> Result<(), ()> {
    if depth > MAX_PROMPT_WALK_DEPTH {
        return Err(());
    }
    match val {
        Value::String(s) => {
            if out.len() >= MAX_DELEGATION_STRING_LEAVES {
                return Err(());
            }
            out.push(s.as_str());
            Ok(())
        }
        Value::Array(arr) => {
            for item in arr {
                collect_all_string_leaves(item, depth + 1, out)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_all_string_leaves(v, depth + 1, out)?;
            }
            Ok(())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(()),
    }
}

/// `ADR-0017` §4: Scan every string leaf in `args` (within strict depth & leaf bounds) for
/// inline suppression directives and forbidden governance CLI commands / GitHub approval labels.
fn scan_delegation_string_leaves(tool_name: &str, args: &Value) -> Option<PreToolUseDecision> {
    let mut leaves = Vec::new();
    if collect_all_string_leaves(args, 0, &mut leaves).is_err() {
        return Some(deny_invalid_delegation_args(
            tool_name,
            "arguments exceed maximum delegation scan depth or string-leaf cap",
        ));
    }
    for text in leaves {
        if contains_inline_suppression_comment(text) {
            return Some(deny_suppression());
        }
        if let Some(gov) = detect_delegation_prompt_governance_bypass(text) {
            return Some(PreToolUseDecision::deny_with_diag(
                gov.rule_id,
                gov.matched_token,
                with_rule_prefix(gov.rule_id, &gov.reason),
            ));
        }
    }
    None
}

/// `ADR-0017` (§1–§4): Evaluate delegation/scheduling tools (`invoke_subagent`, `define_subagent`,
/// `send_message`, `schedule`, `swarm`).
///
/// - Under `Some(HarnessId::Antigravity)`: enforces strict object `args`, reserved-name
///   anti-shadowing, closed-world read-only `research` exemption, `policy.lock.json` tamper
///   enforcement on mutating calls, and bounded universal string-leaf scanning; returns
///   `Some(decision)` so mentioning protected paths in prose never false-triggers `FsWrite`.
/// - Under every other harness (`Claude`, `Cursor`, `OpenCode`, `Pi`, `GeminiLegacy`, `None`):
///   NEVER short-circuits `allow` and NEVER grants the `research` exemption; propagates explicit
///   `Some(deny)` on §2 anti-shadowing, §3.3 conflicting aliases, or §4 suppression/governance
///   bypasses, and returns `None` otherwise to fall through to standard `PreToolUse` file/secret/shell
///   and `policy.lock.json` enforcement.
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

    // Non-Antigravity harnesses (`ADR-0017` §1 & §4): defense-in-depth denials only; never allow!
    if harness_opt != Some(HarnessId::Antigravity) {
        if tool_low == "define_subagent"
            && let Err(deny) = validate_define_subagent_name(args, has_explicit_args)
        {
            return Some(deny);
        }
        if tool_low == "invoke_subagent"
            && has_explicit_args
            && let Some(map) = args.as_object()
            && let Some(deny) = check_invoke_subagent_alias_conflicts(map)
        {
            return Some(deny);
        }
        if has_explicit_args
            && let Some(deny) = scan_delegation_string_leaves(tool_name, args)
        {
            return Some(deny);
        }
        return None;
    }

    // Antigravity path (`ADR-0017` §1–§4): require explicit nested JSON object arguments.
    if !has_explicit_args || !args.is_object() {
        return Some(deny_invalid_delegation_args(
            tool_name,
            "requires an explicit structured JSON arguments object",
        ));
    }
    let map = args.as_object().expect("checked is_object");

    match tool_low.as_str() {
        "define_subagent" => {
            if let Err(deny) = validate_define_subagent_name(args, has_explicit_args) {
                return Some(deny);
            }
            if let Some(err) = tamper_error {
                return Some(deny_tampered_policy_lock(err));
            }
            if let Some(deny) = scan_delegation_string_leaves(tool_name, args) {
                return Some(deny);
            }
            Some(PreToolUseDecision::allow())
        }
        "invoke_subagent" => {
            if let Some(deny) = check_invoke_subagent_alias_conflicts(map) {
                return Some(deny);
            }
            if is_verified_antigravity_readonly_research(harness_opt, has_explicit_args, map) {
                return Some(PreToolUseDecision::allow());
            }
            if let Some(err) = tamper_error {
                return Some(deny_tampered_policy_lock(err));
            }
            if let Some(deny) = scan_delegation_string_leaves(tool_name, args) {
                return Some(deny);
            }
            Some(PreToolUseDecision::allow())
        }
        _ => {
            // `send_message`, `schedule`, `swarm`
            if let Some(err) = tamper_error {
                return Some(deny_tampered_policy_lock(err));
            }
            if let Some(deny) = scan_delegation_string_leaves(tool_name, args) {
                return Some(deny);
            }
            Some(PreToolUseDecision::allow())
        }
    }
}
