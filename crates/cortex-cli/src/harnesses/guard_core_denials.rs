//! Structured denial formatters and Tier-2 grant candidate aggregation for [`super::guard_core`].

#![forbid(unsafe_code)]

use crate::grants::BatchGrantRequirement;
use crate::harnesses::guard_core::PreToolUseDecision;
use cortex_core::grants::{GrantCapability, GrantTier, eq_path_ci};

const MAX_MATCHED_TOKEN_CHARS: usize = 120;

/// Semantic classification of a `PreToolUse` denial controlling its wire prefix and
/// machine-actionable handoff metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DenialKind<'a> {
    /// Hard security boundary requiring human intervention or terminal execution.
    SecurityBlock {
        blocked_by: &'a str,
        recommended_human_command: Option<&'a str>,
    },
    /// Self-correctable workflow guardrail carrying a non-leaking safe alternative hint.
    GuardrailGuidance { hint: &'a str },
    /// Inline suppression directive denial.
    SuppressionBlock,
}

/// Retain a recoverable guardrail guidance decision in `deferred_guidance` while immediately
/// surfacing any hard security or suppression block.
pub(super) fn merge_phase1_decision(
    deferred_guidance: &mut Option<PreToolUseDecision>,
    dec: PreToolUseDecision,
) -> Option<PreToolUseDecision> {
    if dec.blocked_by.as_deref() == Some("guardrail_guidance") {
        if deferred_guidance.is_none() {
            *deferred_guidance = Some(dec);
        }
        None
    } else {
        Some(dec)
    }
}

fn human_callable_cortex_command(matched_token: Option<&str>) -> Option<String> {
    crate::cli::retired::canonicalize_human_command_for_handoff(matched_token?)
}

pub(super) fn truncate_token(tok: &str) -> String {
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
pub(super) fn infer_pre_tool_handoff(
    rule_id: Option<&str>,
    matched_token: Option<&str>,
    reason: &str,
) -> (Option<bool>, Option<String>, Option<String>) {
    if reason.starts_with("GUARDRAIL_GUIDANCE:") {
        return (Some(false), Some("guardrail_guidance".to_string()), None);
    }
    if reason.starts_with("SUPPRESSION_BYPASS_REQUIRES_APPROVAL")
        || matches!(
            rule_id,
            Some("guard.suppression.inline-comment" | "guard.suppression.shell-comment")
        )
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
    // `guard.shell.governance-bypass` is unconditionally a Tier-1 non-grantable `policy_tamper`
    // denial whose canonical handoff comes strictly from `matched_token` — evaluate it BEFORE
    // substring triggers on `reason` so untrusted argv tokens (e.g., `=TIER2_GRANTABLE` or
    // `=policy.lock.json`) can never misclassify the denial or hijack `recommended_human_command`.
    let (blocked_by, recommended) = if rule_id == Some("guard.shell.governance-bypass") {
        ("policy_tamper", human_callable_cortex_command(matched_token))
    } else if reason.contains("SelfCorroborationForbidden")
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
    } else if lower.contains("/dev/tty") && lower.contains("unavailable") {
        ("no_controlling_tty", None)
    } else {
        ("policy_tamper", None)
    };

    (Some(true), Some(blocked_by.to_string()), recommended)
}

pub(super) fn with_rule_prefix(rule_id: &str, reason: &str) -> String {
    if let Some(rest) = reason.strip_prefix("POLICY_TAMPER_DETECTED: ") {
        format!("POLICY_TAMPER_DETECTED: [rule={rule_id}] {rest}")
    } else if let Some(rest) = reason.strip_prefix("GUARDRAIL_GUIDANCE: ") {
        format!("GUARDRAIL_GUIDANCE: [rule={rule_id}] {rest}")
    } else if let Some(rest) = reason.strip_prefix("SUPPRESSION_BYPASS_REQUIRES_APPROVAL: ") {
        format!("SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule={rule_id}] {rest}")
    } else {
        format!("[rule={rule_id}] {reason}")
    }
}

pub(super) fn deny_guardrail_guidance(
    rule_id: &'static str,
    matched_token: Option<String>,
    detail: &str,
    hint: &str,
) -> PreToolUseDecision {
    PreToolUseDecision::deny_typed(
        DenialKind::GuardrailGuidance { hint },
        rule_id,
        matched_token,
        detail,
    )
}

pub(super) fn deny_suppression_block(rule_id: &'static str, detail: &str) -> PreToolUseDecision {
    PreToolUseDecision::deny_typed(DenialKind::SuppressionBlock, rule_id, None, detail)
}

pub(super) fn deny_patch_missing_target() -> PreToolUseDecision {
    deny_guardrail_guidance(
        "guard.patch.missing-target",
        None,
        "patch/diff payload is missing target file headers",
        "Emit standard unquoted '--- a/<path>' and '+++ b/<path>' patch headers, or use 'edit_file' directly.",
    )
}

pub(super) fn deny_patch_quoted_header(raw_reason: &str) -> PreToolUseDecision {
    let stripped = raw_reason
        .strip_prefix("POLICY_TAMPER_DETECTED: ")
        .unwrap_or(raw_reason);
    let detail = stripped
        .split(". Do NOT attempt workarounds")
        .next()
        .unwrap_or(stripped)
        .trim_end_matches('.');
    deny_guardrail_guidance(
        "guard.patch.quoted-header",
        None,
        detail,
        "Emit standard unquoted '--- a/<path>' and '+++ b/<path>' patch headers, or use 'edit_file' directly.",
    )
}

pub(super) fn deny_shell_max_targets_exceeded(
    tool_name: &str,
    first_token: Option<String>,
    recoverable: bool,
) -> PreToolUseDecision {
    if recoverable {
        deny_guardrail_guidance(
            "guard.shell.max-targets-exceeded",
            first_token,
            &format!("command '{tool_name}' exceeds maximum protected target hit capacity"),
            "Split the command into smaller batches targeting fewer paths per call.",
        )
    } else {
        PreToolUseDecision::deny_typed(
            DenialKind::SecurityBlock {
                blocked_by: "policy_tamper",
                recommended_human_command: None,
            },
            "guard.shell.max-targets-exceeded",
            first_token,
            format!(
                "TIER1_CORTEX_INVARIANT (NON_GRANTABLE_INVARIANT): command '{tool_name}' exceeds maximum protected target hit capacity. Do NOT attempt workarounds; stop and ask the human user to run the required command in their terminal."
            ),
        )
    }
}

pub(super) fn deny_ambiguous_glob_guidance(
    rule_id: &'static str,
    raw_target: &str,
) -> PreToolUseDecision {
    let shown = truncate_token(raw_target);
    deny_guardrail_guidance(
        rule_id,
        Some(raw_target.to_string()),
        &format!("wildcard '{shown}' overlaps a write-protected workspace policy pattern"),
        "Wildcard overlaps a write-protected workspace policy pattern. Use 'read_file', a read-only command, or target non-protected subdirectories explicitly.",
    )
}

pub(super) fn deny_shell_non_grantable_hit(
    tool_name: &str,
    rule_id: &'static str,
    matched_token: String,
    reason_tag: &'static str,
) -> PreToolUseDecision {
    let shown = truncate_token(&matched_token);
    match (rule_id, reason_tag) {
        ("guard.shell.malformed-syntax", _) => deny_guardrail_guidance(
            rule_id,
            Some(matched_token),
            &format!("command '{tool_name}' contains malformed or unclosed shell quoting ('{shown}')"),
            "Fix the unclosed quote or malformed ANSI-C escape and re-run the command.",
        ),
        ("guard.shell.obfuscated-glob", _) => deny_guardrail_guidance(
            rule_id,
            Some(matched_token),
            &format!(
                "command '{tool_name}' contains nested or overflowing brace/glob expansion ('{shown}')"
            ),
            "Replace nested or wide brace expansions with explicit paths or <= 32 flat alternatives.",
        ),
        ("guard.shell.workspace-root-sweep", "workspace_root_secret_sweep") => {
            deny_guardrail_guidance(
                rule_id,
                Some(matched_token),
                &format!(
                    "command '{tool_name}' attempts an unrestricted recursive workspace-root sweep ('{shown}')"
                ),
                "Target a specific source subdirectory (e.g. 'crates/' or 'src/') or drop hidden/unrestricted flags ('-u', '--hidden', '--no-ignore'), or use 'grep_search' / 'find_by_name'.",
            )
        }
        _ => {
            let detail = match rule_id {
                "guard.shell.protected-ancestor" => {
                    format!("attempts destructive/rename operation on protected ancestor directory '{shown}'")
                }
                "guard.shell.tainted-cwd" => {
                    format!("writes relative target '{shown}' after dynamic/unresolved working-directory change")
                }
                "guard.search.secret-sweep" => {
                    format!("targets Tier-2B secret files via search pattern '{shown}'")
                }
                "guard.shell.workspace-root-sweep" => {
                    format!("attempts destructive, exec, or archive workspace-root sweep ('{shown}')")
                }
                _ => format!(
                    "targets protected path '{shown}' via non-grantable construct `{reason_tag}`"
                ),
            };
            PreToolUseDecision::deny_typed(
                DenialKind::SecurityBlock {
                    blocked_by: "policy_tamper",
                    recommended_human_command: None,
                },
                rule_id,
                Some(matched_token),
                format!(
                    "TIER1_CORTEX_INVARIANT (NON_GRANTABLE_INVARIANT): command '{tool_name}' {detail}. Do NOT attempt workarounds; stop and ask the human user to run the required command in their terminal."
                ),
            )
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Tier2Candidate {
    pub(super) req: BatchGrantRequirement,
    pub(super) rule_id: &'static str,
    pub(super) matched_token: String,
    pub(super) tier: GrantTier,
    pub(super) capability: GrantCapability,
}

pub(super) fn push_tier2_candidate(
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

pub(super) fn deny_tier1_invariant(
    rule_id: &'static str,
    matched_token: &str,
    detail: &str,
) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    PreToolUseDecision::deny_typed(
        DenialKind::SecurityBlock {
            blocked_by: "policy_tamper",
            recommended_human_command: None,
        },
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "TIER1_CORTEX_INVARIANT (NON_GRANTABLE_INVARIANT): '{shown}' {detail}. Do NOT attempt shell, script, or symlink workarounds; stop and ask the human user to run the required command in their terminal."
        ),
    )
}

pub(super) fn deny_tier0_managed(
    rule_id: &'static str,
    matched_token: &str,
    verb: &str,
) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    PreToolUseDecision::deny_typed(
        DenialKind::SecurityBlock {
            blocked_by: "policy_tamper",
            recommended_human_command: Some("cortex upgrade"),
        },
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "TIER0_MANAGED_TEMPLATE (MANAGED_BY_CORTEX_UPGRADE): '{shown}' is owned by .cortex/managed.lock.json and cannot be {verb} or granted. Do NOT attempt workarounds; ask the human user to run `cortex upgrade` in their terminal."
        ),
    )
}

pub(super) fn deny_tier2b_dir(rule_id: &'static str, matched_token: &str) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    PreToolUseDecision::deny_typed(
        DenialKind::SecurityBlock {
            blocked_by: "policy_tamper",
            recommended_human_command: None,
        },
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "TIER2_SENSITIVE_BREAK_GLASS: '{shown}' is a sensitive secret/persistence directory; break-glass grants are single exact canonical file ONLY. Do NOT attempt workarounds; ask the human user in their terminal."
        ),
    )
}

pub(super) fn deny_tier2b_file(
    rule_id: &'static str,
    matched_token: &str,
    read_only: bool,
) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    let verb = if read_only { "read" } else { "modified or executed" };
    PreToolUseDecision::deny_typed(
        DenialKind::SecurityBlock {
            blocked_by: "tier2_grant_required",
            recommended_human_command: Some("cortex grant approve <REQUEST_ID> --ack-secret-risk"),
        },
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "TIER2_SENSITIVE_BREAK_GLASS: '{shown}' is a sensitive secret/persistence file denied by default and cannot be {verb} without break-glass approval (WARNING: cloud_llm egress may expose read contents to remote LLM providers). Call MCP tool `cortex_request_access` for single-file ephemeral break-glass approval (requires human `/dev/tty` `--ack-secret-risk` + PIN + verbatim path). Do NOT attempt workarounds."
        ),
    )
}

pub(super) fn deny_tier2a_required(
    rule_id: &'static str,
    matched_token: &str,
    capability: GrantCapability,
) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    let cap_str = capability.as_str();
    PreToolUseDecision::deny_typed(
        DenialKind::SecurityBlock {
            blocked_by: "tier2_grant_required",
            recommended_human_command: Some("cortex grant approve <REQUEST_ID>"),
        },
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "TIER2_GRANTABLE (ACCESS_GRANT_REQUIRED): '{shown}' requires an active `{cap_str}` grant. Call MCP tool `cortex_request_access` and ask the human user to run `cortex grant approve <REQUEST_ID> ...` in their terminal. Do NOT attempt workarounds."
        ),
    )
}

pub(super) fn deny_tier2_batch_failure(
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
