//! Core stateless 5-harness protected-path guard and `< 15 ms` `PreToolUse` payload evaluator
//! (`MP-V33-07`, `GAP-02`, `GAP-07`, `GAP-09`, Seraph Hygiene Fix).

#![forbid(unsafe_code)]

use crate::commands::common::resolve_workspace_namespace;
use crate::commands::hooks_common::extract_verified_hook_session_id;
use crate::grants::{
    BatchGrantDecision, BatchGrantRequirement, GrantStoreError, canonical_workspace_root_str,
    check_and_consume_grants_for_batch, check_non_subagent_for_grant_use,
    classify_target_for_workspace, collect_home_roots, current_unix_secs,
    resolve_strict_cortex_home_with_env, verify_private_dir_strict,
};
use crate::harnesses::HarnessId;
use crate::harnesses::harness_runtime_paths::{
    is_authorized_harness_runtime_target, is_suppression_exempt_runtime_artifact,
};
use crate::harnesses::patch_shell_scan::{
    ScanIntent, collect_file_targets_and_contents_with_cmds, detect_governance_bypass_parsed,
    evaluate_git_local_write_command, extract_unified_patch_target_paths_for_ws,
    parse_shell_command, scan_shell_targets_and_checks,
};
pub use crate::harnesses::patch_shell_scan::{
    contains_inline_suppression, contains_inline_suppression_comment,
    detect_forbidden_governance_shell_bypass, extract_run_command_string,
    extract_unified_patch_target_paths, find_protected_shell_command_target,
    scan_command_subtokens,
};
use crate::harnesses::path_policy::{
    PathContext, is_allowed_read_only_skill_path_ctx, is_protected_governance_path_ctx,
    is_secret_or_external_path_ctx, is_suppression_exempt_non_code_path_ctx,
};
pub use crate::harnesses::path_policy::{
    is_protected_governance_path, is_suppression_exempt_non_code_path,
};
use cortex_core::grants::{
    GrantCapability, GrantTier, eq_path_ci, validate_canonical_target_scope,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_MATCHED_TOKEN_CHARS: usize = 120;

fn truncate_token(tok: &str) -> String {
    let mut chars = tok.chars();
    let prefix: String = chars.by_ref().take(MAX_MATCHED_TOKEN_CHARS).collect();
    if chars.next().is_some() {
        let short: String = prefix.chars().take(MAX_MATCHED_TOKEN_CHARS - 3).collect();
        format!("{short}...")
    } else {
        prefix
    }
}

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
/// tool/pattern alternative separated by `|` (`DOC-08`).
pub(crate) fn matcher_covers_required(actual: &str, required: &[&str]) -> bool {
    let trimmed = actual.trim();
    if matches!(trimmed, "*" | ".*") {
        return true;
    }
    if trimmed.is_empty() {
        return false;
    }
    let alts: Vec<&str> = trimmed.split('|').collect();
    if alts.iter().any(|a| a.is_empty()) {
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
}

impl PreToolUseDecision {
    pub fn allow() -> Self {
        Self { decision: "allow".to_string(), reason: None, rule_id: None, matched_token: None }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self { decision: "deny".to_string(), reason: Some(reason.into()), rule_id: None, matched_token: None }
    }

    pub fn deny_with_diag(
        rule_id: impl Into<String>,
        matched_token: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            decision: "deny".to_string(),
            reason: Some(reason.into()),
            rule_id: Some(rule_id.into()),
            matched_token: matched_token.map(|t| truncate_token(&t)),
        }
    }
}

fn with_rule_prefix(rule_id: &str, reason: &str) -> String {
    if let Some(rest) = reason.strip_prefix("POLICY_TAMPER_DETECTED: ") {
        format!("POLICY_TAMPER_DETECTED: [rule={rule_id}] {rest}")
    } else if let Some(rest) = reason.strip_prefix("SUPPRESSION_BYPASS_REQUIRES_APPROVAL: ") {
        format!("SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule={rule_id}] {rest}")
    } else {
        format!("[rule={rule_id}] {reason}")
    }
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

#[derive(Debug, Clone)]
struct Tier2Candidate {
    req: BatchGrantRequirement,
    rule_id: &'static str,
    matched_token: String,
    tier: GrantTier,
    capability: GrantCapability,
}

fn push_tier2_candidate(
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
        if capability == GrantCapability::FsWrite && existing.capability == GrantCapability::FsRead {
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

fn deny_tier1_invariant(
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

fn deny_tier0_managed(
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

fn deny_tier2b_dir(rule_id: &'static str, matched_token: &str) -> PreToolUseDecision {
    let shown = truncate_token(matched_token);
    PreToolUseDecision::deny_with_diag(
        rule_id,
        Some(matched_token.to_string()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule={rule_id}] TIER2_SENSITIVE_BREAK_GLASS: '{shown}' is a sensitive secret/persistence directory; break-glass grants are single exact canonical file ONLY. Do NOT attempt workarounds; ask the human user in their terminal."
        ),
    )
}

fn deny_tier2b_file(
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

fn deny_tier2a_required(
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

fn deny_tier2_batch_failure(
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
                BatchGrantRequirement::Path { canonical_path, .. } => reason.contains(canonical_path),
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
    let clean_reason = reason.strip_prefix("POLICY_TAMPER_DETECTED: ").unwrap_or(reason);
    PreToolUseDecision::deny_with_diag(
        cand.rule_id,
        Some(cand.matched_token.clone()),
        format!(
            "POLICY_TAMPER_DETECTED: [rule={}] {tier_marker} ({code}): {clean_reason}. Do NOT attempt workarounds; ask the human user to verify grants in their terminal.",
            cand.rule_id
        ),
    )
}

#[allow(clippy::too_many_arguments)]
fn classify_protected_candidate(
    raw_target: &str,
    rule_id: &'static str,
    capability: GrantCapability,
    is_dir_target: bool,
    ws_root: &Path,
    ws_canon: &str,
    home_dir_opt: Option<&Path>,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    let classified = match classify_target_for_workspace(
        raw_target,
        ws_root,
        home_dir_opt,
        cortex_home_opt,
    ) {
        Ok(c) => c,
        Err(msg) => {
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
                ws_canon,
                home_roots,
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
        GrantTier::NormalWorkspace => Some(deny_tier1_invariant(
            rule_id,
            raw_target,
            "triggered protected-path policy and fails closed",
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_file_and_dir_phase1(
    harness_opt: Option<HarnessId>,
    files: &[&str],
    dirs: &[&str],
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
        if flagged(t)
            && let Some(dec) = classify_protected_candidate(
                t,
                "guard.path.protected-file",
                cap,
                false,
                ctx.ws_root,
                ws_canon,
                ctx.home_dir,
                home_roots,
                cortex_home_opt,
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
        if flagged(d)
            && let Some(dec) = classify_protected_candidate(
                d,
                "guard.path.protected-dir",
                cap,
                true,
                ctx.ws_root,
                ws_canon,
                ctx.home_dir,
                home_roots,
                cortex_home_opt,
                candidates,
            )
        {
            return Some(dec);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn collect_shell_command_phase1(
    cmd_str: &str,
    tool_name: &str,
    ctx: &PathContext<'_>,
    ws_canon: &str,
    home_roots: &[String],
    cortex_home_opt: Option<&Path>,
    candidates: &mut Vec<Tier2Candidate>,
) -> Option<PreToolUseDecision> {
    let parsed = parse_shell_command(cmd_str);
    let scan = scan_shell_targets_and_checks(&parsed, ctx);
    if scan.suppression_hit {
        return Some(PreToolUseDecision::deny_with_diag(
            "guard.suppression.shell-comment",
            None,
            "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule=guard.suppression.shell-comment] shell command attempts to inject an inline suppression comment. Do NOT attempt workarounds; fix the underlying code defect.",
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
        return Some(PreToolUseDecision::deny_with_diag(
            "guard.shell.home-env-ref",
            Some(env_pat),
            format!("POLICY_TAMPER_DETECTED: [rule=guard.shell.home-env-ref] TIER1_CORTEX_INVARIANT: shell command references a protected $HOME governance or secret directory ('{shown}'). Do NOT attempt workarounds; ask the human user to run the command in their terminal."),
        ));
    }
    if scan.target_hits_overflow {
        return Some(PreToolUseDecision::deny_with_diag(
            "guard.shell.max-targets-exceeded",
            scan.first_target_hit().map(|h| h.matched_token.clone()),
            format!("POLICY_TAMPER_DETECTED: [rule=guard.shell.max-targets-exceeded] TIER1_CORTEX_INVARIANT: command '{tool_name}' exceeds maximum protected target hit capacity. Do NOT attempt workarounds; stop and ask the human user to run the required command in their terminal."),
        ));
    }

    for hit in scan.target_hits {
        let shown = truncate_token(&hit.matched_token);
        if let Some(reason_tag) = hit.non_grantable_reason {
            let detail = match hit.rule_id {
                "guard.shell.malformed-syntax" => {
                    format!("contains malformed or unclosed shell quoting ('{shown}')")
                }
                "guard.shell.max-depth-exceeded" => {
                    "exceeds maximum nested shell scan depth".to_string()
                }
                "guard.shell.obfuscated-glob" => {
                    format!("contains obfuscated or overflowing brace/glob expansion ('{shown}')")
                }
                "guard.shell.workspace-root-sweep" => {
                    format!("attempts unrestricted recursive secret/workspace-root sweep ('{shown}')")
                }
                _ => format!(
                    "targets protected path '{shown}' via non-grantable construct `{reason_tag}`"
                ),
            };
            return Some(PreToolUseDecision::deny_with_diag(
                hit.rule_id,
                Some(hit.matched_token),
                format!(
                    "POLICY_TAMPER_DETECTED: [rule={}] TIER1_CORTEX_INVARIANT (NON_GRANTABLE_INVARIANT): command '{tool_name}' {detail}. Do NOT attempt workarounds; stop and ask the human user to run the required command in their terminal.",
                    hit.rule_id
                ),
            ));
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
            ctx.ws_root,
            ws_canon,
            ctx.home_dir,
            home_roots,
            cortex_home_opt,
            candidates,
        ) {
            return Some(dec);
        }
    }

    // Bounded `GitLocalWrite` evaluation (`ADR-0002`, `TM-15`):
    // - Unsafe global flags, `GIT_*` env overrides, destructive/remote/config/hook flags or subcommands -> Phase 1 DENY (0 grant consumption).
    // - Safe local write subcommands (`add`, `commit`, mutating `branch`, mutating `stash`) -> Phase 2 `GitLocalWrite` grant check.
    let git_eval = evaluate_git_local_write_command(&parsed, ctx);
    if let Some(blk) = git_eval.blocked {
        let shown = truncate_token(&blk.matched_token);
        return Some(PreToolUseDecision::deny_with_diag(
            blk.rule_id,
            Some(blk.matched_token),
            format!(
                "POLICY_TAMPER_DETECTED: [rule={}] TIER1_CORTEX_INVARIANT (NON_GRANTABLE_INVARIANT): '{}' {}. Do NOT attempt workarounds; ask the human user to run the command in their terminal.",
                blk.rule_id, shown, blk.reason
            ),
        ));
    }
    for action in git_eval.required_actions {
        push_tier2_candidate(
            candidates,
            BatchGrantRequirement::GitLocal { action },
            "guard.git.local-write",
            format!("git_local:{}", action.as_str()),
            GrantTier::Tier2Grantable,
            GrantCapability::GitLocalWrite,
        );
    }
    None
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
    let ctx = PathContext::new(ws_root, home_dir_opt);
    let tool_obj = payload.get("toolCall").unwrap_or(payload);
    let tool_name = tool_obj.get("name").or_else(|| payload.get("toolName")).or_else(|| payload.get("tool_name")).and_then(Value::as_str).unwrap_or("");
    let args = tool_obj.get("args").or_else(|| tool_obj.get("arguments")).or_else(|| payload.get("toolInput")).or_else(|| payload.get("tool_input")).unwrap_or(tool_obj);

    let (mut targets, mut dir_targets, mut contents, mut patch_texts, mut shell_cmds) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let first_party_ro_mcp = collect_file_targets_and_contents_with_cmds(
        tool_name, args, std::ptr::eq(args, payload),
        &mut targets, &mut dir_targets, &mut contents, &mut patch_texts, &mut shell_cmds,
    );

    let mut extracted_patch_paths = Vec::new();
    for &p_txt in &patch_texts {
        match extract_unified_patch_target_paths_for_ws(p_txt, ws_root) {
            Ok(found) if found.is_empty() && targets.is_empty() => {
                return PreToolUseDecision::deny_with_diag(
                    "guard.patch.missing-target",
                    None,
                    "POLICY_TAMPER_DETECTED: [rule=guard.patch.missing-target] patch/diff payload missing target file headers. Do NOT attempt workarounds; ask the human user to apply changes in their terminal.",
                );
            }
            Ok(found) => extracted_patch_paths.extend(found),
            Err(reason) => {
                return PreToolUseDecision::deny_with_diag(
                    "guard.patch.quoted-header",
                    None,
                    with_rule_prefix("guard.patch.quoted-header", reason),
                );
            }
        }
    }

    let mut all_files: Vec<&str> = targets;
    all_files.extend(extracted_patch_paths.iter().map(String::as_str));

    let has_shell_cmd = !shell_cmds.is_empty();
    let read_only = (is_read_only_tool_name(tool_name) || first_party_ro_mcp) && !has_shell_cmd && patch_texts.is_empty() && contents.is_empty();

    // Phase 1A: Language-aware inline suppression check (zero `--once` consumption on denial; `H3`).
    let exempt = !all_files.is_empty()
        && all_files.iter().all(|t| {
            is_suppression_exempt_non_code_path_ctx(t, &ctx)
                || (!has_shell_cmd
                    && is_suppression_exempt_runtime_artifact(
                        harness_opt,
                        t,
                        tool_name,
                        payload,
                        ctx.home_dir,
                    ))
        });
    let has_suppression = !exempt
        && contents.iter().any(|c| {
            if all_files.is_empty() {
                contains_inline_suppression_comment(c)
            } else if patch_texts.contains(c) {
                !cortex_core::scan_diff_for_added_suppressions(c).is_empty()
                    || contains_inline_suppression_comment(c)
            } else {
                all_files.iter().any(|t| {
                    !is_suppression_exempt_non_code_path_ctx(t, &ctx)
                        && cortex_core::suppression_scan::text_has_inline_suppression_comment_for_path(t, c)
                })
            }
        });
    if has_suppression {
        return PreToolUseDecision::deny_with_diag(
            "guard.suppression.inline-comment",
            None,
            concat!(
                "SUPPRESSION_BYPASS_REQUIRES_APPROVAL: [rule=guard.suppression.inline-comment] inline // cortex-",
                "ignore and // ast-grep-",
                "ignore comments are forbidden without human approval. Do NOT attempt workarounds; fix the underlying code defect or ask the human user for review."
            ),
        );
    }

    // Phase 1B: Multi-target classification across ALL files, dir_targets, and shell commands.
    let cortex_home_res =
        resolve_effective_cortex_home_with_override(home_dir_opt, cortex_home_override);
    let cortex_home_opt = cortex_home_res.as_ref().ok().map(PathBuf::as_path);
    let ws_canon = canonical_workspace_root_str(ws_root);
    let home_roots = collect_home_roots(home_dir_opt);
    let mut candidates: Vec<Tier2Candidate> = Vec::new();

    if let Some(dec) = collect_file_and_dir_phase1(
        harness_opt,
        &all_files,
        &dir_targets,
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

    for cmd_str in &shell_cmds {
        if let Some(dec) = collect_shell_command_phase1(
            cmd_str,
            tool_name,
            &ctx,
            &ws_canon,
            &home_roots,
            cortex_home_opt,
            &mut candidates,
        ) {
            return dec;
        }
    }

    // Phase 2: If zero Tier-2 candidates remain -> ALLOW (`0` grant-store I/O)!
    if candidates.is_empty() {
        return PreToolUseDecision::allow();
    }

    // Subagent quarantine (`TM-28`): subagents NEVER consume or inherit grants.
    if let Err(msg) = check_non_subagent_for_grant_use() {
        let first = &candidates[0];
        let clean = msg.strip_prefix("POLICY_TAMPER_DETECTED: ").unwrap_or(&msg);
        return PreToolUseDecision::deny_with_diag(
            first.rule_id,
            Some(first.matched_token.clone()),
            format!(
                "POLICY_TAMPER_DETECTED: [rule={}] TIER1_CORTEX_INVARIANT: {clean}. Subagents cannot use scoped access grants. Do NOT attempt workarounds.",
                first.rule_id
            ),
        );
    }

    // Fail-closed strict grant store directory check (never falls back to `/tmp/.cortex`).
    let grants_dir = match cortex_home_res {
        Ok(ch) => ch.join("grants"),
        Err(e) => {
            let first = &candidates[0];
            return PreToolUseDecision::deny_with_diag(
                first.rule_id,
                Some(first.matched_token.clone()),
                format!(
                    "POLICY_TAMPER_DETECTED: [rule={}] {}: {e}. Do NOT attempt workarounds.",
                    first.rule_id,
                    first.tier.denial_code()
                ),
            );
        }
    };

    match verify_private_dir_strict(&grants_dir) {
        Ok(false) => {
            // Fast path when no grants store exists yet: emit tier-accurate denial without touching git/ws_cap.
            let code = if candidates
                .iter()
                .any(|c| c.tier == GrantTier::Tier2SensitiveBreakGlass)
            {
                "TIER2_SENSITIVE_BREAK_GLASS"
            } else {
                "ACCESS_GRANT_REQUIRED"
            };
            return deny_tier2_batch_failure(&candidates, code, "no grant store initialized");
        }
        Err(e) => {
            let first = &candidates[0];
            return PreToolUseDecision::deny_with_diag(
                first.rule_id,
                Some(first.matched_token.clone()),
                format!(
                    "POLICY_TAMPER_DETECTED: [rule={}] {}: {e}. Do NOT attempt workarounds.",
                    first.rule_id,
                    first.tier.denial_code()
                ),
            );
        }
        Ok(true) => {}
    }

    let session_id = extract_verified_hook_session_id(payload);
    let workspace_ns = resolve_workspace_namespace(ws_root, None);
    let needs_head_oid = candidates.iter().any(|c| {
        matches!(
            &c.req,
            BatchGrantRequirement::Path {
                capability: GrantCapability::FsWrite,
                workspace_rel_path: Some(_),
                ..
            }
        )
    });
    let head_oid = if needs_head_oid {
        resolve_git_head_oid(ws_root)
    } else {
        None
    };

    let reqs: Vec<BatchGrantRequirement> = candidates.iter().map(|c| c.req.clone()).collect();
    let now_unix = current_unix_secs();

    match check_and_consume_grants_for_batch(
        &grants_dir,
        ws_root,
        &workspace_ns,
        session_id.as_deref(),
        head_oid.as_deref(),
        &reqs,
        now_unix,
    ) {
        BatchGrantDecision::Allowed { .. } => PreToolUseDecision::allow(),
        BatchGrantDecision::Denied { code, reason } => {
            deny_tier2_batch_failure(&candidates, &code, &reason)
        }
    }
}