//! Preflight Isolation Session Preparation & Hardened `--resume` Boundary Verification (`#64`).

#![forbid(unsafe_code)]

use super::checkpoint::{OrchestrateResumeCheckpoint, append_resume_hint_to_cmd};
use super::git_snapshot::{
    check_not_shallow_workspace, collect_ignored_protected_digests_with_policy,
    load_orchestrate_policy_union, resolve_task_base_oid,
};
use super::runners::{
    OrchestrateAgentHarness, OrchestrateRunnerKind, resolve_orchestrate_agent_cmd_and_harness,
};
use super::sandbox_container::stage_container_use_env_if_needed;
use super::sandbox_srt::{
    SrtStagingConfig, StagedReadOnlyFile, build_staged_srt_settings, ensure_private_run_dir_0700,
};
use super::worktree::IsolatedWorktreeGuard;
use super::{OrchestrateOptions, OrchestrateReport, generate_origin_trace_id};
use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode,
    NEEDS_HUMAN_INTERVENTION, POLICY_TAMPER_DETECTED,
};
use crate::ipc::current_euid;
use cortex_core::RepoPathPolicy;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub(crate) struct PreparedSandboxSession {
    pub(crate) max_attempts: u8,
    pub(crate) trace_id: String,
    pub(crate) runner_kind: OrchestrateRunnerKind,
    pub(crate) resolved_agent: Option<OrchestrateAgentHarness>,
    pub(crate) preset_task: Option<(OrchestrateAgentHarness, String)>,
    pub(crate) strictly_local: bool,
    pub(crate) disable_opencode_share: bool,
    pub(crate) effective_cmd: String,
    pub(crate) canon_workspace: PathBuf,
    pub(crate) task_base_oid: String,
    pub(crate) initial_orch_policy: RepoPathPolicy,
    pub(crate) staged_srt: StagedReadOnlyFile,
    pub(crate) staged_test_srt: Option<StagedReadOnlyFile>,
    pub(crate) staged_cu_env: Option<StagedReadOnlyFile>,
    pub(crate) ignored_baseline: BTreeMap<String, String>,
    pub(crate) ci_tier: u8,
    /// Intentional RAII `Drop` guard keeping the temporary detached git worktree alive for the
    /// duration of the prepared session and removing/pruning it automatically when dropped.
    #[allow(dead_code)]
    pub(crate) worktree_guard: Option<IsolatedWorktreeGuard>,
    pub(crate) resume_checkpoint: Option<OrchestrateResumeCheckpoint>,
}

pub(super) fn is_in_or_under_tmp(path: &Path) -> bool {
    if path.starts_with(Path::new("/tmp")) || path.starts_with(Path::new("/private/tmp")) {
        return true;
    }
    if let Ok(canon_tmp) = fs::canonicalize(Path::new("/tmp"))
        && path.starts_with(&canon_tmp)
    {
        return true;
    }
    false
}

pub(super) fn verify_run_dir_outside_workspace_and_tmp(
    canon_run_dir: &Path,
    canon_workspace: &Path,
) -> Result<(), (u8, String)> {
    if is_in_or_under_tmp(canon_workspace) {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: workspace `{}` must never reside in or under `/tmp` or `/private/tmp`",
                canon_workspace.display()
            ),
        ));
    }
    if canon_run_dir.starts_with(canon_workspace) || is_in_or_under_tmp(canon_run_dir) {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: staged run directory `{}` must reside outside worktree `{}` and never in or under `/tmp` or `/private/tmp`",
                canon_run_dir.display(),
                canon_workspace.display()
            ),
        ));
    }
    Ok(())
}

fn verify_existing_private_run_dir_0700(
    run_dir: &Path,
    expected_uid: u32,
) -> Result<PathBuf, (u8, String)> {
    if let Some(parent) = run_dir.parent()
        && let Ok(pmeta) = fs::symlink_metadata(parent)
        && (pmeta.file_type().is_symlink() || !pmeta.is_dir())
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: cortex home `{}` must be a real directory",
                parent.display()
            ),
        ));
    }
    let meta = fs::symlink_metadata(run_dir).map_err(|e| {
        (
            CORTEX_ERR_SHALLOW_REPO,
            format!("resume run directory `{}` unavailable: {e}", run_dir.display()),
        )
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != expected_uid || mode != 0o700
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            format!(
                "POLICY_TAMPER_DETECTED: resume run directory `{}` must be a real `0700` directory owned by UID {expected_uid} (found mode={mode:04o}, uid={})",
                run_dir.display(),
                meta.uid()
            ),
        ));
    }
    fs::canonicalize(run_dir).map_err(|e| {
        (
            CORTEX_ERR_SANDBOX_UNAVAILABLE,
            format!("failed canonicalizing `{}`: {e}", run_dir.display()),
        )
    })
}

fn validate_resume_checkpoint_binding(
    opts: &OrchestrateOptions,
    ckpt: &OrchestrateResumeCheckpoint,
    task_base_oid: &str,
    runner_kind: OrchestrateRunnerKind,
    resolved_agent: Option<OrchestrateAgentHarness>,
    max_attempts: u8,
) -> Result<(), (u8, &'static str, String)> {
    if let Ok(env_trace) = std::env::var("CORTEX_ORIGIN_TRACE_ID") {
        let trimmed = env_trace.trim();
        if !trimmed.is_empty() && trimmed != ckpt.trace_id {
            return Err((
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED",
                format!(
                    "POLICY_TAMPER_DETECTED: checkpoint trace_id `{}` does not match active `CORTEX_ORIGIN_TRACE_ID={trimmed}`",
                    ckpt.trace_id
                ),
            ));
        }
    }
    if let Some(explicit) = opts
        .origin_trace_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && explicit != ckpt.trace_id
    {
        return Err((
            POLICY_TAMPER_DETECTED,
            "POLICY_TAMPER_DETECTED",
            format!(
                "POLICY_TAMPER_DETECTED: checkpoint trace_id `{}` does not match `--origin-trace-id {explicit}`",
                ckpt.trace_id
            ),
        ));
    }
    if ckpt.task_base_oid != task_base_oid {
        return Err((
            POLICY_TAMPER_DETECTED,
            "POLICY_TAMPER_DETECTED",
            format!(
                "POLICY_TAMPER_DETECTED: checkpoint task_base_oid `{}` does not match current task_base `{task_base_oid}`",
                ckpt.task_base_oid
            ),
        ));
    }
    if ckpt.runner != runner_kind.as_str() {
        return Err((
            POLICY_TAMPER_DETECTED,
            "POLICY_TAMPER_DETECTED",
            format!(
                "POLICY_TAMPER_DETECTED: checkpoint runner `{}` does not match requested `--runner {}`",
                ckpt.runner,
                runner_kind.as_str()
            ),
        ));
    }
    if ckpt.agent != resolved_agent {
        let ckpt_agent = ckpt.agent.map_or("none", OrchestrateAgentHarness::as_str);
        let req_agent = resolved_agent.map_or("none", OrchestrateAgentHarness::as_str);
        return Err((
            POLICY_TAMPER_DETECTED,
            "POLICY_TAMPER_DETECTED",
            format!(
                "POLICY_TAMPER_DETECTED: checkpoint agent `{ckpt_agent}` does not match requested agent `{req_agent}`"
            ),
        ));
    }
    if ckpt.attempt >= max_attempts {
        return Err((
            NEEDS_HUMAN_INTERVENTION,
            "NEEDS_HUMAN_INTERVENTION",
            format!(
                "STATE=NEEDS_HUMAN_INTERVENTION origin_trace_id={} attempts={} reason=resume_retry_budget_exhausted (max_attempts={max_attempts})",
                ckpt.trace_id, ckpt.attempt
            ),
        ));
    }
    Ok(())
}

fn sym_for(code: u8, fallback: &'static str) -> &'static str {
    CanonicalExitCode::from_u8(code).map_or(fallback, CanonicalExitCode::symbol)
}

impl PreparedSandboxSession {
    #[allow(clippy::result_large_err)]
    pub(crate) fn prepare(opts: &OrchestrateOptions) -> Result<Self, OrchestrateReport> {
        Self::prepare_with_human_guard(
            opts,
            crate::ipc::peer_process::ensure_human_non_subagent_process,
        )
    }

    #[allow(clippy::result_large_err)]
    pub(super) fn prepare_with_human_guard<F>(
        opts: &OrchestrateOptions,
        ensure_human_guard: F,
    ) -> Result<Self, OrchestrateReport>
    where
        F: FnOnce(&str) -> Result<(), String>,
    {
        let max_attempts = 1u8.saturating_add(opts.max_retries);
        let prov = opts
            .resume_trace_id
            .clone()
            .or_else(|| opts.origin_trace_id.clone())
            .unwrap_or_else(|| "pending-trace".to_string());
        let fail = |runner: &str, trace: &str, base: &str, sha: &str, code: u8, state: &str, msg: String| {
            OrchestrateReport::fail(
                runner, trace.to_string(), base.to_string(), max_attempts, sha.to_string(),
                0, code, state, msg,
            )
        };

        // 1. Validate runner, agent/command, workspace, shallow repo, and base OID BEFORE checkpoint load (`#64`, `ADR-0026`).
        let runner_kind = OrchestrateRunnerKind::parse(&opts.runner)
            .map_err(|m| fail(&opts.runner, &prov, "", "", CORTEX_ERR_SHALLOW_REPO, "CLI_USAGE_ERROR", m))?;
        let rstr = runner_kind.as_str();
        let (mut effective_cmd, resolved_agent) =
            resolve_orchestrate_agent_cmd_and_harness(&opts.cmd, opts.agent.as_deref())
                .map_err(|m| fail(rstr, &prov, "", "", CORTEX_ERR_SHALLOW_REPO, "CLI_USAGE_ERROR", m))?;
        let mut canon_workspace = fs::canonicalize(&opts.workspace).map_err(|e| {
            fail(rstr, &prov, "", "", CORTEX_ERR_SHALLOW_REPO, "CLI_USAGE_ERROR", format!("failed canonicalizing workspace `{}`: {e}", opts.workspace.display()))
        })?;
        if is_in_or_under_tmp(&canon_workspace) {
            return Err(fail(
                rstr,
                &prov,
                "",
                "",
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED",
                format!(
                    "POLICY_TAMPER_DETECTED: workspace `{}` must never reside in or under `/tmp` or `/private/tmp`",
                    canon_workspace.display()
                ),
            ));
        }
        check_not_shallow_workspace(&canon_workspace)
            .map_err(|(c, m)| fail(rstr, &prov, "", "", c, "CORTEX_ERR_SHALLOW_REPO", m))?;
        let task_base_oid = resolve_task_base_oid(&canon_workspace, opts.base.as_deref())
            .map_err(|(c, m)| fail(rstr, &prov, "", "", c, "CORTEX_ERR_SHALLOW_REPO", m))?;

        // 2. Enforce human non-subagent process boundary on BOTH fresh and `--resume` paths (`M11`),
        //    and validate private `0700` run_dir boundaries BEFORE loading any checkpoint (`#64`).
        if let Err(msg) = ensure_human_guard("cortex orchestrate") {
            return Err(fail(
                rstr,
                "subagent-forbidden",
                &task_base_oid,
                "",
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED",
                msg,
            ));
        }
        let run_dir = opts.cortex_home.join("run");
        let euid = current_euid();
        let (canon_run_dir, trace_id, resume_checkpoint) = if let Some(ref rt_id) = opts.resume_trace_id {
            let crd = verify_existing_private_run_dir_0700(&run_dir, euid)
                .map_err(|(c, m)| fail(rstr, rt_id, &task_base_oid, "", c, sym_for(c, "RESUME_CHECKPOINT_ERROR"), m))?;
            verify_run_dir_outside_workspace_and_tmp(&crd, &canon_workspace)
                .map_err(|(c, m)| fail(rstr, rt_id, &task_base_oid, "", c, "POLICY_TAMPER_DETECTED", m))?;
            let ckpt = OrchestrateResumeCheckpoint::load_nofollow(&crd, rt_id)
                .map_err(|(c, m)| fail(rstr, rt_id, &task_base_oid, "", c, sym_for(c, "RESUME_CHECKPOINT_ERROR"), m))?;
            if let Err((c, st, m)) = validate_resume_checkpoint_binding(
                opts,
                &ckpt,
                &task_base_oid,
                runner_kind,
                resolved_agent,
                max_attempts,
            ) {
                let mut rep = fail(rstr, &ckpt.trace_id, &task_base_oid, "", c, st, m);
                rep.attempts_used = ckpt.attempt;
                return Err(rep);
            }
            let id = ckpt.trace_id.clone();
            (crd, id, Some(ckpt))
        } else {
            let id = generate_origin_trace_id(opts.origin_trace_id.as_deref())
                .map_err(|(c, m)| fail(rstr, "invalid-trace", &task_base_oid, "", c, "CLI_USAGE_ERROR", m))?;
            ensure_private_run_dir_0700(&run_dir, euid)
                .map_err(|(c, m)| fail(rstr, &id, &task_base_oid, "", c, "SANDBOX_SETUP_FAILED", m))?;
            let crd = fs::canonicalize(&run_dir).map_err(|e| {
                fail(rstr, &id, &task_base_oid, "", CORTEX_ERR_SANDBOX_UNAVAILABLE, "SANDBOX_SETUP_FAILED", format!("failed canonicalizing `{}`: {e}", run_dir.display()))
            })?;
            verify_run_dir_outside_workspace_and_tmp(&crd, &canon_workspace)
                .map_err(|(c, m)| fail(rstr, &id, &task_base_oid, "", c, "POLICY_TAMPER_DETECTED", m))?;
            (crd, id, None)
        };

        if let Some(sid) = resume_checkpoint.as_ref().and_then(|c| c.agent_session_id.as_deref()) {
            effective_cmd = append_resume_hint_to_cmd(&effective_cmd, sid);
        }

        // 2.5. Load verified `task_base ∪ caller_workspace` policy & `strictly_local` union
        //      BEFORE `--worktree` switches `canon_workspace` to a detached `task_base_oid`
        //      checkout so uncommitted local tightening is never bypassed (`ADR-0026` §3).
        let pre_worktree_policy = load_orchestrate_policy_union(&canon_workspace, &task_base_oid)
            .map_err(|(c, m)| fail(rstr, &trace_id, &task_base_oid, "", c, "POLICY_TAMPER_DETECTED", m))?;

        // 3. Optional isolated detached `git worktree` (re-verify run_dir outside worktree & `/tmp`).
        let worktree_guard = if opts.worktree {
            let guard = IsolatedWorktreeGuard::create(&canon_workspace, &task_base_oid, &trace_id)
                .map_err(|(c, m)| fail(rstr, &trace_id, &task_base_oid, "", c, sym_for(c, "WORKTREE_SETUP_FAILED"), m))?;
            canon_workspace = fs::canonicalize(&guard.worktree_path).map_err(|e| {
                fail(rstr, &trace_id, &task_base_oid, "", CORTEX_ERR_SANDBOX_UNAVAILABLE, "WORKTREE_SETUP_FAILED", format!("failed canonicalizing isolated worktree `{}`: {e}", guard.worktree_path.display()))
            })?;
            if canon_run_dir.starts_with(&canon_workspace) || is_in_or_under_tmp(&canon_run_dir) {
                return Err(fail(
                    rstr,
                    &trace_id,
                    &task_base_oid,
                    "",
                    POLICY_TAMPER_DETECTED,
                    "POLICY_TAMPER_DETECTED",
                    format!(
                        "POLICY_TAMPER_DETECTED: staged run directory `{}` must reside outside isolated worktree `{}` and never in or under `/tmp`",
                        canon_run_dir.display(),
                        canon_workspace.display()
                    ),
                ));
            }
            Some(guard)
        } else {
            None
        };

        // 4. Combine `task_base ∪ caller_workspace ∪ worktree` policy, stage immutable `0400`
        //    sandbox profiles (plus separate zero-egress `--test-cmd` profile for `--runner srt`),
        //    and record pre-run ignored baseline (`ADR-0011`, `ADR-0026`).
        let (orch_policy, strictly_local) = if worktree_guard.is_some() {
            let wt_policy = load_orchestrate_policy_union(&canon_workspace, &task_base_oid)
                .map_err(|(c, m)| fail(rstr, &trace_id, &task_base_oid, "", c, "POLICY_TAMPER_DETECTED", m))?;
            (
                pre_worktree_policy
                    .repo_path_policy
                    .strictest_union(&wt_policy.repo_path_policy),
                pre_worktree_policy.strictly_local || wt_policy.strictly_local,
            )
        } else {
            (
                pre_worktree_policy.repo_path_policy,
                pre_worktree_policy.strictly_local,
            )
        };
        let stage_err_state = |code: u8| {
            if code == CORTEX_ERR_SHALLOW_REPO {
                "CLI_USAGE_ERROR"
            } else {
                sym_for(code, "POLICY_TAMPER_DETECTED")
            }
        };
        let primary_srt = build_staged_srt_settings(&SrtStagingConfig {
            workspace: &canon_workspace,
            task_base_oid: &task_base_oid,
            explicit_override: opts.srt_settings_override.as_deref(),
            cortex_home: &opts.cortex_home,
            policy: &orch_policy,
            resolved_agent,
            strictly_local,
            force_zero_egress: false,
        })
        .map_err(|(c, m)| fail(rstr, &trace_id, &task_base_oid, "", c, stage_err_state(c), m))?;
        if runner_kind == OrchestrateRunnerKind::Srt
            && !strictly_local
            && opts.srt_settings_override.is_none()
            && resolved_agent.is_none()
            && primary_srt.staged_allowed_domains.is_empty()
        {
            eprintln!(
                "ADVISORY: `cortex orchestrate --runner srt` staged zero-egress `network.allowedDomains: []` because no `--agent`, `preset:<harness>:`, or `--srt-settings` was provided. Pass `--agent <agy|claude|codex|opencode|pi>` or `--cmd \"preset:<harness>:<task>\"` to allow curated LLM API egress."
            );
        }
        let disable_opencode_share = resolved_agent == Some(OrchestrateAgentHarness::OpenCode)
            || primary_srt
                .staged_allowed_domains
                .iter()
                .any(|h| h == "opencode.ai");
        let staged_srt = StagedReadOnlyFile::stage_0400_in_run_dir(
            &canon_run_dir,
            "cortex-srt-settings",
            &primary_srt.bytes,
        )
        .map_err(|(c, m)| fail(rstr, &trace_id, &task_base_oid, "", c, "SANDBOX_SETUP_FAILED", m))?;
        let staged_test_srt = if runner_kind == OrchestrateRunnerKind::Srt
            && opts.test_cmd.as_ref().is_some_and(|s| !s.trim().is_empty())
        {
            let test_srt = build_staged_srt_settings(&SrtStagingConfig {
                workspace: &canon_workspace,
                task_base_oid: &task_base_oid,
                explicit_override: opts.srt_settings_override.as_deref(),
                cortex_home: &opts.cortex_home,
                policy: &orch_policy,
                resolved_agent,
                strictly_local,
                force_zero_egress: true,
            })
            .map_err(|(c, m)| {
                fail(
                    rstr,
                    &trace_id,
                    &task_base_oid,
                    &staged_srt.expected_sha256,
                    c,
                    stage_err_state(c),
                    m,
                )
            })?;
            let staged_test = StagedReadOnlyFile::stage_0400_in_run_dir(
                &canon_run_dir,
                "cortex-srt-test-settings",
                &test_srt.bytes,
            )
            .map_err(|(c, m)| {
                fail(
                    rstr,
                    &trace_id,
                    &task_base_oid,
                    &staged_srt.expected_sha256,
                    c,
                    "SANDBOX_SETUP_FAILED",
                    m,
                )
            })?;
            Some(staged_test)
        } else {
            None
        };
        let staged_cu_env = stage_container_use_env_if_needed(runner_kind, &canon_workspace, &task_base_oid, &canon_run_dir)
            .map_err(|(c, m)| fail(rstr, &trace_id, &task_base_oid, &staged_srt.expected_sha256, c, "SANDBOX_SETUP_FAILED", m))?;
        let ignored_baseline = collect_ignored_protected_digests_with_policy(&canon_workspace, &orch_policy)
            .map_err(|(c, m)| fail(rstr, &trace_id, &task_base_oid, &staged_srt.expected_sha256, c, "POLICY_TAMPER_DETECTED", m))?;

        let ci_tier = if opts.base_scip.is_some() && opts.head_scip.is_some() { 2 } else { 1 };

        Ok(Self {
            max_attempts,
            trace_id,
            runner_kind,
            resolved_agent,
            preset_task: super::agent_presets::extract_preset_harness_and_task(&opts.cmd),
            strictly_local,
            disable_opencode_share,
            effective_cmd,
            canon_workspace,
            task_base_oid,
            initial_orch_policy: orch_policy,
            staged_srt,
            staged_test_srt,
            staged_cu_env,
            ignored_baseline,
            ci_tier,
            worktree_guard,
            resume_checkpoint,
        })
    }
}
