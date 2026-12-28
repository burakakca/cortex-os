//! Core stateless 5-harness protected-path guard and `< 15 ms` `PreToolUse` payload evaluator
//! (`MP-V33-07`, `GAP-02`, `GAP-07`, `GAP-09`, Seraph Hygiene Fix).

#![forbid(unsafe_code)]

use crate::grants::{
    BatchGrantRequirement, GrantStoreError, canonical_workspace_root_str, collect_home_roots,
    resolve_strict_cortex_home_with_env,
};
use crate::harnesses::HarnessId;
use crate::harnesses::guard_core_denials::{
    DenialKind, Tier2Candidate, deny_ambiguous_glob_guidance, deny_patch_missing_target,
    deny_patch_quoted_header, deny_shell_max_targets_exceeded, deny_shell_non_grantable_hit,
    deny_suppression_block, deny_tier0_managed, deny_tier1_invariant, deny_tier2b_dir,
    merge_phase1_decision, push_tier2_candidate, truncate_token, with_rule_prefix,
};
use crate::harnesses::guard_phase2::{
    evaluate_tier2_grant_phase2, evaluate_tier2_grant_phase2_or_guidance,
};
use crate::harnesses::guard_core_tools::{
    evaluate_delegation_or_schedule_tool, evaluate_manage_task_tool,
    evaluate_read_only_search_sweep, evaluate_read_resource_tool, evaluate_run_workflow_tool,
};
use crate::harnesses::guard_policy::{
    apply_git_local_eval_outcome, classify_guard_target_for_capability, deny_tampered_policy_lock,
    load_guard_repo_path_policy,
};
pub use crate::harnesses::guard_policy::is_protected_governance_path_with_policy;
use crate::harnesses::harness_runtime_paths::{
    is_authorized_harness_runtime_target, is_suppression_exempt_runtime_artifact,
};
use crate::harnesses::patch_shell_scan::{
    INVALID_MCP_SERVER_SENTINEL, ScanIntent, collect_envelope_cwds,
    collect_file_targets_and_contents_with_cmds, detect_governance_bypass_parsed,
    evaluate_git_local_write_command_with_cwd, extract_shell_args_cwd,
    extract_top_level_mcp_server_name, extract_unified_patch_target_paths_for_ws,
    is_powershell_bin, is_relative_target_str, is_safe_ambiguous_ws_glob, parse_shell_command,
    parse_shell_command_ps, rebase_relative_targets_with_cwd,
    scan_shell_targets_and_checks_with_cwd,
};
pub use crate::harnesses::patch_shell_scan::{
    contains_inline_suppression, contains_inline_suppression_comment,
    detect_forbidden_governance_shell_bypass, extract_run_command_string,
    extract_unified_patch_target_paths, find_protected_shell_command_target,
    scan_command_subtokens,
};
use crate::harnesses::path_policy::{
    PathContext, is_allowed_read_only_skill_path_ctx, is_protected_ancestor_dir_ctx,
    is_protected_governance_path_ctx, is_secret_or_external_path_ctx,
    is_suppression_exempt_non_code_path_ctx,
};
pub use crate::harnesses::path_policy::{
    is_protected_governance_path, is_suppression_exempt_non_code_path,
};
use cortex_core::grants::{GrantCapability, GrantTier, validate_canonical_target_scope};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Extract `workspacePaths` string entries from a hook JSON payload.
pub(crate) fn extract_workspace_paths(payload: &Value) -> Vec<String> {
    payload
        .get("workspacePaths")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).map(ToOwned::to_owned).collect())
        .unwrap_or_default()
}

/// Resolve the target repository directory from Antigravity hook JSON (`stdin.cwd` -> `workspacePaths[0]`).
/// Never falls back to `Path::new(".")`.
pub fn effective_hook_workspace<'a>(
    stdin_cwd: Option<&'a str>,
    workspace_paths: &'a [String],
) -> Option<&'a Path> {
    stdin_cwd
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| workspace_paths.iter().map(|s| s.trim()).find(|s| !s.is_empty()))
        .map(Path::new)
}

/// Return `true` iff `tool_name` names a known read-only inspection tool across harnesses.
pub(crate) fn is_read_only_tool_name(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "read" | "read_file" | "read_many_files" | "view_file" | "view_file_outline"
            | "view_code_item" | "grep" | "grep_search" | "glob" | "find" | "find_by_name"
            | "ls" | "list" | "list_dir" | "list_directory"
    )
}

/// Verify that a `PreToolUse` / `BeforeTool` matcher accepts `*`/`.*` or covers every required
/// tool/pattern alternative separated by `|` (`DOC-08`), rejecting regex grouping/lookaround tricks.
pub(crate) fn matcher_covers_required(actual: &str, required: &[&str]) -> bool {
    let trimmed = actual.trim();
    if matches!(trimmed, "*" | ".*") {
        return true;
    }
    if trimmed.is_empty() {
        return false;
    }
    let alts: Vec<&str> = trimmed.split('|').collect();
    if alts.iter().any(|a| {
        a.is_empty()
            || !a
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'*' | b':'))
    }) {
        return false;
    }
    required.iter().all(|req| alts.contains(req))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreToolUseDecision {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_human_tty: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recommended_human_command: Option<String>,
}

impl PreToolUseDecision {
    pub fn allow() -> Self {
        Self {
            decision: "allow".to_string(),
            reason: None,
            rule_id: None,
            matched_token: None,
            requires_human_tty: None,
            blocked_by: None,
            recommended_human_command: None,
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        let reason_str = reason.into();
        let (requires_human_tty, blocked_by, recommended_human_command) =
            crate::harnesses::guard_core_denials::infer_pre_tool_handoff(None, None, &reason_str);
        Self {
            decision: "deny".to_string(),
            reason: Some(reason_str),
            rule_id: None,
            matched_token: None,
            requires_human_tty,
            blocked_by,
            recommended_human_command,
        }
    }

    pub fn deny_with_diag(
        rule_id: impl Into<String>,
        matched_token: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        let rule_str = rule_id.into();
        let reason_str = reason.into();
        let trunc_tok = matched_token.map(|t| truncate_token(&t));
        let (requires_human_tty, blocked_by, recommended_human_command) =
            crate::harnesses::guard_core_denials::infer_pre_tool_handoff(
                Some(rule_str.as_str()),
                trunc_tok.as_deref(),
                &reason_str,
            );
        Self {
            decision: "deny".to_string(),
            reason: Some(reason_str),
            rule_id: Some(rule_str),
            matched_token: trunc_tok,
            requires_human_tty,
            blocked_by,
            recommended_human_command,
        }
    }

    pub(super) fn deny_typed(
        kind: DenialKind<'_>,
        rule_id: impl Into<String>,
        matched_token: Option<String>,
        detail: impl AsRef<str>,
    ) -> Self {
        let rule_str = rule_id.into();
        let trunc_tok = matched_token.map(|t| truncate_token(&t));
        let raw_detail = detail.as_ref().trim();
        match kind {
            DenialKind::GuardrailGuidance { hint } => {
                let clean = raw_detail.trim_end_matches('.');
                Self {
                    decision: "deny".to_string(),
                    reason: Some(format!(
                        "GUARDRAIL_GUIDANCE: [rule={rule_str}] {clean}. Hint: {hint}"
                    )),
                    rule_id: Some(rule_str),
                    matched_token: trunc_tok,
                    requires_human_tty: Some(false),
                    blocked_by: Some("guardrail_guidance".to_string()),
                    recommended_human_command: None,
                }
            }
            DenialKind::SuppressionBlock => Self {
                decision: "deny".to_string(),
                reason: Some(format!(
                    "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule={rule_str}] {raw_detail}"
                )),
                rule_id: Some(rule_str),
                matched_token: trunc_tok,
                requires_human_tty: None,
                blocked_by: None,
                recommended_human_command: None,
            },
            DenialKind::SecurityBlock {
                blocked_by,
                recommended_human_command,
            } => Self {
                decision: "deny".to_string(),
                reason: Some(format!("POLICY_TAMPER_DETECTED: [rule={rule_str}] {raw_detail}")),
                rule_id: Some(rule_str),
                matched_token: trunc_tok,
                requires_human_tty: Some(true),
                blocked_by: Some(blocked_by.to_string()),
                recommended_human_command: recommended_human_command.map(ToOwned::to_owned),
            },
        }
    }
}

/// Shared workspace and host-root context for classifying protected `PreToolUse` targets.
struct TargetClassifyCtx<'a> {
    ctx: &'a PathContext<'a>,
    ws_canon: &'a str,
    home_roots: &'a [String],
    cortex_home_opt: Option<&'a Path>,
}

pub(crate) fn resolve_effective_cortex_home_with_override(
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
) -> Result<PathBuf, GrantStoreError> {
    if let Some(ch) = cortex_home_override {
        let home_env = std::env::var_os("HOME").map(PathBuf::from);
        let effective_home = home_dir_opt.or(home_env.as_deref());
        return resolve_strict_cortex_home_with_env(Some(ch), effective_home);
    }
    let ch_env = std::env::var_os("CORTEX_HOME").map(PathBuf::from);
    let home_env = std::env::var_os("HOME").map(PathBuf::from);
    let effective_home = home_dir_opt.or(home_env.as_deref());
    resolve_strict_cortex_home_with_env(ch_env.as_deref(), effective_home)
}

pub(crate) fn resolve_git_head_oid(workspace_root: &Path) -> Option<String> {
    let out = Command::new("git")
        .current_dir(workspace_root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let oid = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!oid.is_empty()).then_some(oid)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn classify_protected_candidate_pub(
    raw_target: &str,
    rule_id: &'static str,
    capability: GrantCapability,
    is_dir_target: bool,
    ctx: &PathContext<'_>,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    let tctx = TargetClassifyCtx {
        ctx,
        ws_canon,
        home_roots,
        cortex_home_opt,
    };
    classify_protected_candidate(
        raw_target,
        rule_id,
        capability,
        is_dir_target,
        false,
        &tctx,
        candidates,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_file_and_dir_phase1_pub(
    harness_opt: Option<HarnessId>,
    files: &[&str],
    dirs: &[&str],
    cwd_dirs: &[&str],
    tool_name: &str,
    payload: &Value,
    has_shell_cmd: bool,
    read_only_tool: bool,
    ctx: &PathContext<'_>,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    collect_file_and_dir_phase1(
        harness_opt,
        files,
        dirs,
        cwd_dirs,
        tool_name,
        payload,
        has_shell_cmd,
        read_only_tool,
        ctx,
        ws_canon,
        home_roots,
        cortex_home_opt,
        candidates,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_shell_command_phase1_pub(
    cmd_str: &str, tool_name: &str, ctx: &PathContext<'_>, shell_cwd_rel: Option<&[String]>,
    shell_cwd_tainted: bool, ws_canon: &str, home_roots: &[String], cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    collect_shell_command_phase1(
        cmd_str, tool_name, ctx, shell_cwd_rel, shell_cwd_tainted, ws_canon, home_roots,
        cortex_home_opt, candidates,
    )
}

fn classify_protected_candidate(
    raw_target: &str,
    rule_id: &'static str,
    capability: GrantCapability,
    is_dir_target: bool,
    allow_glob_guidance: bool,
    tctx: &TargetClassifyCtx<'_>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    let classified = match classify_guard_target_for_capability(
        raw_target,
        capability,
        tctx.ctx,
        tctx.cortex_home_opt,
    ) {
        Ok(c) => c,
        Err(msg) => {
            if allow_glob_guidance
                && rule_id == "guard.shell.protected-target"
                && is_safe_ambiguous_ws_glob(raw_target, tctx.ctx)
            {
                return Some(deny_ambiguous_glob_guidance(rule_id, raw_target));
            }
            let clean = msg.strip_prefix("POLICY_TAMPER_DETECTED: ").unwrap_or(&msg);
            return Some(deny_tier1_invariant(
                rule_id,
                raw_target,
                &format!("failed strict target classification ({clean})"),
            ));
        }
    };
    if classified.saw_symlink {
        return Some(deny_tier1_invariant(
            rule_id,
            raw_target,
            "contains a forbidden symlink component on a protected path",
        ));
    }

    let verb = if capability == GrantCapability::FsRead {
        "read"
    } else {
        "modified or executed"
    };
    match classified.tier {
        GrantTier::Tier1CortexInvariant => Some(deny_tier1_invariant(
            rule_id,
            raw_target,
            &format!("is a Tier-1 protected invariant and cannot be {verb}"),
        )),
        GrantTier::Tier0ManagedTemplate => Some(deny_tier0_managed(rule_id, raw_target, verb)),
        GrantTier::Tier2SensitiveBreakGlass => {
            if is_dir_target || classified.is_existing_dir {
                return Some(deny_tier2b_dir(rule_id, raw_target));
            }
            push_tier2_candidate(
                candidates,
                BatchGrantRequirement::Path {
                    canonical_path: classified.canonical_path,
                    workspace_rel_path: classified.workspace_rel_path,
                    tier: GrantTier::Tier2SensitiveBreakGlass,
                    capability,
                },
                rule_id,
                raw_target.to_string(),
                GrantTier::Tier2SensitiveBreakGlass,
                capability,
            );
            None
        }
        GrantTier::Tier2Grantable => {
            if let Err(msg) = validate_canonical_target_scope(
                GrantTier::Tier2Grantable,
                &classified.canonical_path,
                false,
                tctx.ws_canon,
                tctx.home_roots,
            ) {
                return Some(deny_tier1_invariant(
                    rule_id,
                    raw_target,
                    &format!("is outside grantable scope ({msg})"),
                ));
            }
            push_tier2_candidate(
                candidates,
                BatchGrantRequirement::Path {
                    canonical_path: classified.canonical_path,
                    workspace_rel_path: classified.workspace_rel_path,
                    tier: GrantTier::Tier2Grantable,
                    capability,
                },
                rule_id,
                raw_target.to_string(),
                GrantTier::Tier2Grantable,
                capability,
            );
            None
        }
        GrantTier::NormalWorkspace => {
            if allow_glob_guidance
                && rule_id == "guard.shell.protected-target"
                && is_safe_ambiguous_ws_glob(raw_target, tctx.ctx)
            {
                Some(deny_ambiguous_glob_guidance(rule_id, raw_target))
            } else {
                Some(deny_tier1_invariant(
                    rule_id,
                    raw_target,
                    "triggered protected-path policy and fails closed",
                ))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_file_and_dir_phase1(
    harness_opt: Option<HarnessId>,
    files: &[&str],
    dirs: &[&str],
    cwd_dirs: &[&str],
    tool_name: &str,
    payload: &Value,
    has_shell_cmd: bool,
    read_only_tool: bool,
    ctx: &PathContext<'_>,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    let flagged = |p: &str| {
        if read_only_tool {
            is_secret_or_external_path_ctx(p, ctx) && !is_allowed_read_only_skill_path_ctx(p, ctx)
        } else {
            is_protected_governance_path_ctx(p, ctx)
        }
    };
    let tctx = TargetClassifyCtx {
        ctx,
        ws_canon,
        home_roots,
        cortex_home_opt,
    };
    let cap = if read_only_tool { GrantCapability::FsRead } else { GrantCapability::FsWrite };
    let file_is_dir_target = matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "ls" | "list" | "list_dir" | "list_directory" | "glob" | "find" | "find_by_name" | "grep" | "grep_search"
    );

    for &t in files {
        if !has_shell_cmd
            && is_authorized_harness_runtime_target(
                harness_opt,
                t,
                tool_name,
                payload,
                read_only_tool,
                file_is_dir_target,
                ctx.home_dir,
            )
        {
            continue;
        }
        if !read_only_tool && !has_shell_cmd && is_protected_ancestor_dir_ctx(t, ctx) {
            return Some(deny_tier1_invariant(
                "guard.path.protected-ancestor",
                t,
                "is a protected ancestor directory hosting Tier-1/governance targets and cannot be modified, moved, or deleted",
            ));
        }
        if flagged(t)
            && let Some(dec) = classify_protected_candidate(
                t,
                "guard.path.protected-file",
                cap,
                false,
                false,
                &tctx,
                candidates,
            )
        {
            return Some(dec);
        }
    }
    for &d in dirs {
        if !has_shell_cmd
            && is_authorized_harness_runtime_target(
                harness_opt,
                d,
                tool_name,
                payload,
                read_only_tool,
                true,
                ctx.home_dir,
            )
        {
            continue;
        }
        if !read_only_tool && !has_shell_cmd && is_protected_ancestor_dir_ctx(d, ctx) {
            return Some(deny_tier1_invariant(
                "guard.path.protected-ancestor",
                d,
                "is a protected ancestor directory hosting Tier-1/governance targets and cannot be modified, moved, or deleted",
            ));
        }
        if flagged(d)
            && let Some(dec) = classify_protected_candidate(
                d,
                "guard.path.protected-dir",
                cap,
                true,
                false,
                &tctx,
                candidates,
            )
        {
            return Some(dec);
        }
    }
    for &d in cwd_dirs {
        if flagged(d)
            && let Some(dec) = classify_protected_candidate(
                d,
                "guard.path.protected-dir",
                cap,
                true,
                false,
                &tctx,
                candidates,
            )
        {
            return Some(dec);
        }
    }
    None
}

fn is_dedicated_ps_tool(tool_name: &str) -> bool {
    let low = tool_name.trim().to_ascii_lowercase();
    is_powershell_bin(&low) || low.contains("powershell") || low.ends_with("_pwsh")
}

#[allow(clippy::too_many_arguments)]
fn collect_shell_command_phase1(
    cmd_str: &str,
    tool_name: &str,
    ctx: &PathContext<'_>,
    initial_cwd_rel: Option<&[String]>,
    initial_cwd_tainted: bool,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    let parsed = if is_dedicated_ps_tool(tool_name) {
        parse_shell_command_ps(cmd_str)
    } else {
        parse_shell_command(cmd_str)
    };
    let scan = scan_shell_targets_and_checks_with_cwd(
        &parsed, ctx, initial_cwd_rel, initial_cwd_tainted,
    );
    if scan.suppression_hit {
        return Some(deny_suppression_block(
            "guard.suppression.shell-comment",
            "shell command attempts to inject an inline suppression comment. Do NOT attempt workarounds; fix the underlying code defect.",
        ));
    }
    if let Some(gov) = detect_governance_bypass_parsed(&parsed, cmd_str) {
        return Some(PreToolUseDecision::deny_with_diag(
            gov.rule_id,
            gov.matched_token,
            with_rule_prefix(gov.rule_id, &gov.reason),
        ));
    }
    if let Some(env_pat) = scan.home_env_hit {
        let shown = truncate_token(&env_pat);
        return Some(PreToolUseDecision::deny_typed(
            DenialKind::SecurityBlock {
                blocked_by: "policy_tamper",
                recommended_human_command: None,
            },
            "guard.shell.home-env-ref",
            Some(env_pat),
            format!("TIER1_CORTEX_INVARIANT: shell command references a protected $HOME governance or secret directory ('{shown}'). Do NOT attempt workarounds; ask the human user to run the command in their terminal."),
        ));
    }
    if scan.target_hits_overflow {
        let git_eval = evaluate_git_local_write_command_with_cwd(
            &parsed,
            ctx,
            initial_cwd_rel,
            initial_cwd_tainted,
        );
        let recoverable = !scan.overflow_saw_non_guidance_hit
            && !scan.target_hits.is_empty()
            && scan.target_hits.iter().all(|h| {
                h.allow_glob_guidance
                    && h.non_grantable_reason.is_none()
                    && h.rule_id == "guard.shell.protected-target"
                    && is_safe_ambiguous_ws_glob(&h.matched_token, ctx)
            })
            && git_eval.blocked.is_none()
            && git_eval.required_actions.is_empty()
            && git_eval.dirty_or_staged_tier2a_paths.is_empty();
        return Some(deny_shell_max_targets_exceeded(
            tool_name,
            scan.first_target_hit().map(|h| h.matched_token.clone()),
            recoverable,
        ));
    }
    let mut deferred_guidance: Option<PreToolUseDecision> = None;

    let tctx = TargetClassifyCtx {
        ctx,
        ws_canon,
        home_roots,
        cortex_home_opt,
    };
    for hit in scan.target_hits {
        if let Some(reason_tag) = hit.non_grantable_reason {
            let dec = deny_shell_non_grantable_hit(
                tool_name,
                hit.rule_id,
                hit.matched_token,
                reason_tag,
            );
            if let Some(hard) = merge_phase1_decision(&mut deferred_guidance, dec) {
                return Some(hard);
            }
            continue;
        }

        let cap = match hit.intent {
            ScanIntent::ReadOnly => GrantCapability::FsRead,
            ScanIntent::WriteOrExec => GrantCapability::FsWrite,
        };
        if let Some(dec) = classify_protected_candidate(
            &hit.matched_token,
            hit.rule_id,
            cap,
            hit.is_dir_target,
            hit.allow_glob_guidance,
            &tctx,
            candidates,
        ) && let Some(hard) = merge_phase1_decision(&mut deferred_guidance, dec)
        {
            return Some(hard);
        }
    }

    // Bounded `GitLocalWrite` evaluation (`ADR-0002`, `ADR-0011` §4, `ADR-0021`):
    // - Unsafe global flags, `GIT_*` env overrides, out-of-workspace `cwd`, destructive/remote/config/hook flags or subcommands -> Phase 1 DENY (0 grant consumption).
    // - Dirty/staged Tier-2A paths -> Phase 1C `FsWrite` batch conjunction; `GitLocalAction` grant required iff `git_local_write_policy == GrantRequired`.
    let git_eval = evaluate_git_local_write_command_with_cwd(
        &parsed,
        ctx,
        initial_cwd_rel,
        initial_cwd_tainted,
    );
    if let Some(dec) = apply_git_local_eval_outcome(
        git_eval,
        ctx,
        ws_canon,
        home_roots,
        cortex_home_opt,
        candidates,
    ) {
        return Some(dec);
    }
    deferred_guidance
}

/// Harness-scoped stateless `< 15 ms` two-phase multi-target `PreToolUse` evaluator (`H5`, `DF-01e`):
/// applies runtime-path exemptions strictly for the calling [`HarnessId`].
pub fn evaluate_pre_tool_use_for_harness(
    harness: HarnessId,
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> PreToolUseDecision {
    evaluate_pre_tool_use_inner(Some(harness), payload, fallback_workspace, home_dir_opt, None)
}

/// Stateless `< 15 ms` two-phase multi-target `PreToolUse` evaluator (`0` SQLite opens;
/// `0` disk grant-store I/O on normal workspace paths). Grants ZERO harness-specific runtime
/// exemptions when called without an explicit [`HarnessId`].
pub fn evaluate_pre_tool_use_payload(
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
) -> PreToolUseDecision {
    evaluate_pre_tool_use_inner(None, payload, fallback_workspace, home_dir_opt, None)
}

/// Test-only helper allowing explicit `cortex_home` isolation without mutating process env
/// under `#![forbid(unsafe_code)]`.
#[cfg(test)]
pub(crate) fn evaluate_pre_tool_use_with_cortex_home(
    harness_opt: Option<HarnessId>,
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
) -> PreToolUseDecision {
    evaluate_pre_tool_use_inner(
        harness_opt,
        payload,
        fallback_workspace,
        home_dir_opt,
        cortex_home_override,
    )
}

#[allow(clippy::too_many_arguments)]
fn payload_has_inline_suppression(
    harness_opt: Option<HarnessId>,
    tool_name: &str,
    payload: &Value,
    all_files: &[&str],
    contents: &[&str],
    patch_texts: &[&str],
    has_shell_cmd: bool,
    ctx: &PathContext<'_>,
) -> bool {
    let exempt = !all_files.is_empty()
        && all_files.iter().all(|t| {
            is_suppression_exempt_non_code_path_ctx(t, ctx)
                || (!has_shell_cmd
                    && is_suppression_exempt_runtime_artifact(
                        harness_opt,
                        t,
                        tool_name,
                        payload,
                        ctx.home_dir,
                    ))
        });
    !exempt
        && contents.iter().any(|c| {
            if all_files.is_empty() {
                contains_inline_suppression_comment(c)
            } else if patch_texts.contains(c) {
                !cortex_core::scan_diff_for_added_suppressions(c).is_empty()
                    || contains_inline_suppression_comment(c)
            } else {
                all_files.iter().any(|t| {
                    !is_suppression_exempt_non_code_path_ctx(t, ctx)
                        && cortex_core::suppression_scan::text_has_inline_suppression_comment_for_path(t, c)
                })
            }
        })
}

fn evaluate_pre_tool_use_inner(
    harness_opt: Option<HarnessId>,
    payload: &Value,
    fallback_workspace: Option<&Path>,
    home_dir_opt: Option<&Path>,
    cortex_home_override: Option<&Path>,
) -> PreToolUseDecision {
    let ws_paths = extract_workspace_paths(payload);
    let Some(ws_root) = effective_hook_workspace(payload.get("cwd").and_then(Value::as_str), &ws_paths).or(fallback_workspace) else {
        return PreToolUseDecision::allow();
    };
    let loaded_policy = load_guard_repo_path_policy(ws_root);
    let tool_obj = payload.get("toolCall").unwrap_or(payload);
    let tool_name = tool_obj.get("name").or_else(|| payload.get("toolName")).or_else(|| payload.get("tool_name")).and_then(Value::as_str).unwrap_or("");
    let explicit_args = tool_obj
        .get("args")
        .or_else(|| tool_obj.get("arguments"))
        .or_else(|| payload.get("toolInput"))
        .or_else(|| payload.get("tool_input"));
    let has_explicit_args = explicit_args.is_some();
    let args = explicit_args.unwrap_or(tool_obj);

    // ADR-0019 (amending ADR-0014 §1 & ADR-0017 §3–§4): Execution-plane delegation boundary with
    // reserved-name anti-shadowing, universal alias/exec-key/JSON-bounds structural checks,
    // tamper-lock parity (closed-world read-only research diagnostics), and non-Antigravity fallthrough.
    if let Some(dec) = evaluate_delegation_or_schedule_tool(
        harness_opt,
        tool_name,
        args,
        has_explicit_args,
        loaded_policy.tamper_error.as_deref(),
    ) {
        return dec;
    }

    let cortex_home_res =
        resolve_effective_cortex_home_with_override(home_dir_opt, cortex_home_override);
    let cortex_home_opt = cortex_home_res.as_ref().ok().map(PathBuf::as_path);
    let ws_canon = canonical_workspace_root_str(ws_root);
    let home_roots = collect_home_roots(home_dir_opt);

    // Specialized evaluators for `manage_task`, `read_resource`, and `run_workflow` / `Workflow`.
    let tool_low = tool_name.trim().to_ascii_lowercase();
    if matches!(tool_low.as_str(), "manage_task" | "read_resource" | "run_workflow" | "workflow") {
        let is_ro_special = tool_low == "read_resource";
        if !is_ro_special
            && let Some(ref policy_err) = loaded_policy.tamper_error
        {
            return deny_tampered_policy_lock(policy_err);
        }
        let ctx = PathContext::new_with_policy(ws_root, home_dir_opt, loaded_policy.policy);
        let mut candidates: Vec<Tier2Candidate> = Vec::new();
        let phase1 = if tool_low == "manage_task" {
            evaluate_manage_task_tool(
                tool_name, args, &ctx, &ws_canon, &home_roots, cortex_home_opt, &mut candidates,
            )
        } else if tool_low == "read_resource" {
            evaluate_read_resource_tool(
                tool_name, args, &ctx, &ws_canon, &home_roots, cortex_home_opt, &mut candidates,
            )
        } else {
            evaluate_run_workflow_tool(
                harness_opt, tool_name, payload, args, &ctx, &ws_canon, &home_roots, cortex_home_opt,
                &mut candidates,
            )
        };
        if let Some(dec) = phase1 {
            if dec.blocked_by.as_deref() == Some("guardrail_guidance") {
                return evaluate_tier2_grant_phase2_or_guidance(
                    ws_root,
                    payload,
                    &cortex_home_res,
                    &candidates,
                    Some(dec),
                );
            }
            return dec;
        }
        return evaluate_tier2_grant_phase2(
            ws_root,
            payload,
            &cortex_home_res,
            &candidates,
        );
    }

    let (mut targets, mut dir_targets, mut cwd_targets, mut contents, mut patch_texts, mut shell_cmds) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mcp_server_name = match extract_top_level_mcp_server_name(payload, Some(ws_root)) {
        Ok(srv) => srv,
        Err(()) => Some(INVALID_MCP_SERVER_SENTINEL),
    };
    let is_top_level_payload = std::ptr::eq(args, payload);
    let is_before_mcp_event = payload
        .get("hook_event_name")
        .or_else(|| payload.get("hookEventName"))
        .and_then(Value::as_str)
        .is_some_and(|e| e.eq_ignore_ascii_case("beforeMCPExecution"));
    let require_verified_server =
        matches!(harness_opt, Some(HarnessId::Cursor | HarnessId::Pi)) || is_before_mcp_event;
    let first_party_ro_mcp = collect_file_targets_and_contents_with_cmds(
        tool_name, args, mcp_server_name, is_top_level_payload,
        harness_opt == Some(HarnessId::Claude), require_verified_server,
        &mut targets, &mut dir_targets, &mut cwd_targets, &mut contents, &mut patch_texts,
        &mut shell_cmds, &loaded_policy.policy,
    );

    let mut deferred_guidance: Option<PreToolUseDecision> = None;
    let mut extracted_patch_paths = Vec::new();
    for &p_txt in &patch_texts {
        match extract_unified_patch_target_paths_for_ws(p_txt, ws_root) {
            Ok(found) if found.is_empty() && targets.is_empty() => {
                let _ = merge_phase1_decision(&mut deferred_guidance, deny_patch_missing_target());
            }
            Ok(found) => extracted_patch_paths.extend(found),
            Err(reason) => {
                let _ = merge_phase1_decision(&mut deferred_guidance, deny_patch_quoted_header(reason));
            }
        }
    }

    let mut all_files: Vec<&str> = targets;
    all_files.extend(extracted_patch_paths.iter().map(String::as_str));

    let has_shell_cmd = !shell_cmds.is_empty();
    let read_only = (is_read_only_tool_name(tool_name) || first_party_ro_mcp) && !has_shell_cmd && patch_texts.is_empty() && contents.is_empty();
    if !read_only
        && let Some(ref policy_err) = loaded_policy.tamper_error
    {
        return deny_tampered_policy_lock(policy_err);
    }
    let ctx = PathContext::new_with_policy(ws_root, home_dir_opt, loaded_policy.policy);

    if payload_has_inline_suppression(
        harness_opt,
        tool_name,
        payload,
        &all_files,
        &contents,
        &patch_texts,
        has_shell_cmd,
        &ctx,
    ) {
        return deny_suppression_block(
            "guard.suppression.inline-comment",
            concat!(
                "inline // cortex-",
                "ignore and // ast-grep-",
                "ignore comments are forbidden without human approval. Do NOT attempt workarounds; fix the underlying code defect or ask the human user for review."
            ),
        );
    }

    // Phase 1B: Multi-target classification across ALL files, dir_targets, search sweeps, and shell commands.
    let mut candidates: Vec<Tier2Candidate> = Vec::new();

    let has_rel_target = all_files.iter().any(|t| is_relative_target_str(t))
        || dir_targets.iter().any(|d| is_relative_target_str(d));
    if !is_top_level_payload {
        let include_soft_envelope =
            has_shell_cmd || has_rel_target || (all_files.is_empty() && dir_targets.is_empty());
        collect_envelope_cwds(payload, include_soft_envelope, &mut cwd_targets);
    }
    let cwd_info = extract_shell_args_cwd(payload, args, is_top_level_payload, &ctx);
    if cwd_info.tainted
        && cwd_info.rel.is_none()
        && (!all_files.is_empty() || !dir_targets.is_empty())
        && (!cwd_info.envelope_only || has_rel_target)
    {
        return deny_tier1_invariant(
            "guard.path.tainted-cwd",
            tool_name,
            "unresolved, broken-symlink, or conflicting working directory cannot be trusted for file operations",
        );
    }
    let rebased_files: Vec<String> = cwd_info
        .rel
        .as_deref()
        .map(|rel| rebase_relative_targets_with_cwd(&all_files, rel))
        .unwrap_or_default();
    let rebased_dirs: Vec<String> = cwd_info
        .rel
        .as_deref()
        .map(|rel| rebase_relative_targets_with_cwd(&dir_targets, rel))
        .unwrap_or_default();
    all_files.extend(rebased_files.iter().map(String::as_str));
    dir_targets.extend(rebased_dirs.iter().map(String::as_str));

    if let Some(dec) = collect_file_and_dir_phase1(
        harness_opt,
        &all_files,
        &dir_targets,
        &cwd_targets,
        tool_name,
        payload,
        has_shell_cmd,
        read_only,
        &ctx,
        &ws_canon,
        &home_roots,
        cortex_home_opt,
        &mut candidates,
    ) {
        return dec;
    }

    if read_only
        && !has_shell_cmd
        && let Some(dec) = evaluate_read_only_search_sweep(tool_name, args, &ctx)
        && let Some(hard) = merge_phase1_decision(&mut deferred_guidance, dec)
    {
        return hard;
    }

    for cmd_str in &shell_cmds {
        if let Some(dec) = collect_shell_command_phase1(
            cmd_str,
            tool_name,
            &ctx,
            cwd_info.rel.as_deref(),
            cwd_info.tainted,
            &ws_canon,
            &home_roots,
            cortex_home_opt,
            &mut candidates,
        ) && let Some(hard) = merge_phase1_decision(&mut deferred_guidance, dec)
        {
            return hard;
        }
    }

    evaluate_tier2_grant_phase2_or_guidance(
        ws_root,
        payload,
        &cortex_home_res,
        &candidates,
        deferred_guidance,
    )
}