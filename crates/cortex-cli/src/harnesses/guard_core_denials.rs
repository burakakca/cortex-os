//! Structured denial formatters and Tier-2 grant candidate aggregation for [`super::guard_core`].

#![forbid(unsafe_code)]

use crate::grants::BatchGrantRequirement;
use crate::harnesses::guard_core::PreToolUseDecision;
use super::patch_shell_scan::MUTATING_FORBIDDEN_CLI_PATHS;
use cortex_core::grants::{GrantCapability, GrantTier, eq_path_ci};

const MAX_MATCHED_TOKEN_CHARS: usize = 120;
const HIDDEN_PLUMBING_SUBCOMMANDS: &[&str] = &[
    "hook-agy",
    "hook-gemini",
    "hook-claude",
    "hook-cursor",
    "hook-opencode",
    "hook-pi",
    "mcp-stdio",
    "ingest-hook",
    "outbox",
];

fn human_callable_cortex_command(matched_token: Option<&str>) -> Option<String> {
    let raw = matched_token?.trim();
    let body = raw.strip_prefix("cortex ").unwrap_or(raw).trim();
    let parts: Vec<&str> = body.split_ascii_whitespace().collect();
    if parts.is_empty() {
        return None;
    }
    if HIDDEN_PLUMBING_SUBCOMMANDS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(parts[0]))
    {
        return None;
    }
    let matched = MUTATING_FORBIDDEN_CLI_PATHS.iter().find(|p| {
        p.len() == parts.len()
            && p.iter()
                .zip(parts.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })?;
    Some(format!("cortex {}", matched.join(" ")))
}

pub(crate) fn truncate_token(tok: &str) -> String {
    let mut chars = tok.chars();
    let prefix: String = chars.by_ref().take(MAX_MATCHED_TOKEN_CHARS).collect();
    if chars.next().is_some() {
        let short: String = prefix.chars().take(MAX_MATCHED_TOKEN_CHARS - 3).collect();
        format!("{short}...")
    } else {
        prefix
    }
}

/// Infer structured machine-actionable handoff metadata (`requires_human_tty`, `blocked_by`,
/// `recommended_human_command`) for `PreToolUse` denials without breaking harness schemas.
pub(crate) fn infer_pre_tool_handoff(
    rule_id: Option<&str>,
    matched_token: Option<&str>,
    reason: &str,
) -> (Option<bool>, Option<String>, Option<String>) {
    if reason.starts_with("SUPPRESSION_BYPASS_REQUIRES_APPROVAL")
        || rule_id == Some("guard.suppression.inline-comment")
    {
        return (None, None, None);
    }

    let lower = reason.to_ascii_lowercase();
    let is_grant_store_tamper = reason.contains("GRANT_STORE_TAMPERED")
        || reason.contains("GRANT_ROLLBACK_DETECTED")
        || reason.contains("grants.key");
    let is_non_grantable_tier2b_dir = reason.contains("single exact canonical file ONLY")
        || (reason.contains("TIER2_SENSITIVE_BREAK_GLASS")
            && !reason.contains("ACCESS_GRANT_REQUIRED")
            && !reason.contains("cortex_request_access"));
    let (blocked_by, recommended) = if reason.contains("SelfCorroborationForbidden")
        || reason.contains("CORTEX_ORIGIN_TRACE_ID")
        || lower.contains("subagent session")
        || lower.contains("quarantined subagent")
    {
        ("subagent_quarantine", None)
    } else if is_grant_store_tamper {
        ("policy_tamper", Some("cortex doctor --only governance".to_string()))
    } else if reason.contains("policy.lock.json") {
        ("policy_tamper", Some("cortex policy verify".to_string()))
    } else if is_non_grantable_tier2b_dir {
        ("policy_tamper", None)
    } else if reason.contains("TIER2_SENSITIVE_BREAK_GLASS") {
        (
            "tier2_grant_required",
            Some("cortex grant approve <REQUEST_ID> --ack-secret-risk".to_string()),
        )
    } else if reason.contains("TIER2_GRANTABLE") || reason.contains("ACCESS_GRANT_REQUIRED") {
        (
            "tier2_grant_required",
            Some("cortex grant approve <REQUEST_ID>".to_string()),
        )
    } else if reason.contains("TIER0_MANAGED_TEMPLATE") {
        ("policy_tamper", Some("cortex upgrade".to_string()))
    } else if rule_id == Some("guard.shell.governance-bypass") {
        ("policy_tamper", human_callable_cortex_command(matched_token))
    } else if lower.contains("/dev/tty") && lower.contains("unavailable") {
        ("no_controlling_tty", None)
    } else {
        ("policy_tamper", None)
    };

    (Some(true), Some(blocked_by.to_string()), recommended)
}

pub(crate) fn with_rule_prefix(rule_id: &str, reason: &str) -> String {
    if let Some(rest) = reason.strip_prefix("POLICY_TAMPER_DETECTED: ") {
        format!("POLICY_TAMPER_DETECTED: [rule={rule_id}] {rest}")
    } else if let Some(rest) = reason.strip_prefix("SUPPRESSION_BYPASS_REQUIRES_APPROVAL: ") {
        format!("SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule={rule_id}] {rest}")
    } else {
        format!("[rule={rule_id}] {reason}")
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Tier2Candidate {
    pub(crate) req: BatchGrantRequirement,
    pub(crate) rule_id: &'static str,
    pub(crate) matched_token: String,
    pub(crate) tier: GrantTier,
    pub(crate) capability: GrantCapability,
}

pub(crate) fn push_tier2_candidate(
    candidates: &mut Vec<Tier2Candidate>,
    req: BatchGrantRequirement,
    rule_id: &'static str,
    matched_token: String,
    tier: GrantTier,
    capability: GrantCapability,
) {
    if let BatchGrantRequirement::Path {
        ref canonical_path, ..
    } = req
        && let Some(existing) = candidates.iter_mut().find(|c| {
            matches!(
                &c.req,
                BatchGrantRequirement::Path { canonical_path: p, .. } if eq_path_ci(p, canonical_path)
            )
        })
    {
        if capability == GrantCapability::FsWrite && existing.capability == GrantCapability::FsRead
        {
            existing.capability = GrantCapability::FsWrite;
            if let BatchGrantRequirement::Path {
                capability: ref mut cap,
                ..
            } = existing.req
            {
                *cap = GrantCapability::FsWrite;
            }
            existing.rule_id = rule_id;
            existing.matched_token = matched_token;
        }
        return;
    }
    if let BatchGrantRequirement::GitLocal { action } = req
        && candidates.iter().any(|c| {
            matches!(&c.req, BatchGrantRequirement::GitLocal { action: a } if *a == action)
        })
    {
        return;
    }
    candidates.push(Tier2Candidate {
        req,
        rule_id,
        matched_token,
        tier,
        capability,
    });
}

pub(crate) fn deny_tier1_invariant(
    rule_id: &'static str,
    matched_token: &str,
    detail: &str,
) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    PreToolUseDecision::deny_with_diag(
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule={rule_id}] TIER1_CORTEX_INVARIANT (NON_GRANTABLE_INVARIANT): '{shown}' {detail}. Do NOT attempt shell, script, or symlink workarounds; stop and ask the human user to run the required command in their terminal."
        ),
    )
}

pub(crate) fn deny_tier0_managed(
    rule_id: &'static str,
    matched_token: &str,
    verb: &str,
) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    PreToolUseDecision::deny_with_diag(
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule={rule_id}] TIER0_MANAGED_TEMPLATE (MANAGED_BY_CORTEX_UPGRADE): '{shown}' is owned by .cortex/managed.lock.json and cannot be {verb} or granted. Do NOT attempt workarounds; ask the human user to run `cortex upgrade` in their terminal."
        ),
    )
}

pub(crate) fn deny_tier2b_dir(rule_id: &'static str, matched_token: &str) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    PreToolUseDecision::deny_with_diag(
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule={rule_id}] TIER2_SENSITIVE_BREAK_GLASS: '{shown}' is a sensitive secret/persistence directory; break-glass grants are single exact canonical file ONLY. Do NOT attempt workarounds; ask the human user in their terminal."
        ),
    )
}

pub(crate) fn deny_tier2b_file(
    rule_id: &'static str,
    matched_token: &str,
    read_only: bool,
) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    let verb = if read_only { "read" } else { "modified or executed" };
    PreToolUseDecision::deny_with_diag(
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule={rule_id}] TIER2_SENSITIVE_BREAK_GLASS: '{shown}' is a sensitive secret/persistence file denied by default and cannot be {verb} without break-glass approval (WARNING: cloud_llm egress may expose read contents to remote LLM providers). Call MCP tool `cortex_request_access` for single-file ephemeral break-glass approval (requires human `/dev/tty` `--ack-secret-risk` + PIN + verbatim path). Do NOT attempt workarounds."
        ),
    )
}

pub(crate) fn deny_tier2a_required(
    rule_id: &'static str,
    matched_token: &str,
    capability: GrantCapability,
) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    let cap_str = capability.as_str();
    PreToolUseDecision::deny_with_diag(
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule={rule_id}] TIER2_GRANTABLE (ACCESS_GRANT_REQUIRED): '{shown}' requires an active `{cap_str}` grant. Call MCP tool `cortex_request_access` and ask the human user to run `cortex grant approve <REQUEST_ID> ...` in their terminal. Do NOT attempt workarounds."
        ),
    )
}

pub(crate) fn deny_tier2_batch_failure(
    candidates: &[Tier2Candidate],
    code: &str,
    reason: &str,
) -> PreToolUseDecision {
    let chosen = if code == "TIER2_SENSITIVE_BREAK_GLASS" {
        candidates
            .iter()
            .find(|c| c.tier == GrantTier::Tier2SensitiveBreakGlass)
            .or_else(|| candidates.first())
    } else {
        candidates
            .iter()
            .find(|c| match &c.req {
                BatchGrantRequirement::Path { canonical_path, .. } => {
                    reason.contains(canonical_path)
                }
                BatchGrantRequirement::GitLocal { action } => {
                    reason.contains(&format!("git_local:{}", action.as_str()))
                }
            })
            .or_else(|| candidates.first())
    };
    let Some(cand) = chosen else {
        return PreToolUseDecision::deny(format!(
            "POLICY_TAMPER_DETECTED: {code}: {reason}. Do NOT attempt workarounds."
        ));
    };

    if code == "TIER2_SENSITIVE_BREAK_GLASS" {
        return deny_tier2b_file(
            cand.rule_id,
            &cand.matched_token,
            cand.capability == GrantCapability::FsRead,
        );
    }
    if code == "ACCESS_GRANT_REQUIRED" {
        return deny_tier2a_required(cand.rule_id, &cand.matched_token, cand.capability);
    }

    let tier_marker = match cand.tier {
        GrantTier::Tier2SensitiveBreakGlass => "TIER2_SENSITIVE_BREAK_GLASS",
        GrantTier::Tier2Grantable => "TIER2_GRANTABLE",
        GrantTier::Tier0ManagedTemplate => "TIER0_MANAGED_TEMPLATE",
        GrantTier::Tier1CortexInvariant | GrantTier::NormalWorkspace => "TIER1_CORTEX_INVARIANT",
    };
    let clean_reason = reason
        .strip_prefix("POLICY_TAMPER_DETECTED: ")
        .unwrap_or(reason);
    PreToolUseDecision::deny_with_diag(
        cand.rule_id,
        Some(cand.matched_token.clone()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule={}] {tier_marker} ({code}): {clean_reason}. Do NOT attempt workarounds; ask the human user to verify grants in their terminal.",
            cand.rule_id
        ),
    )
}
