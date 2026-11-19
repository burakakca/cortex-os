//! Dagger `container-use` (`.container-use/environment.json`) Trusted Base Loader, `0400` Staging,
//! and Preflight Isolation Session Preparation (`EP-06`, `AC-06.1`).

#![forbid(unsafe_code)]

use super::git_snapshot::{
    check_not_shallow_workspace, collect_ignored_protected_digests, resolve_task_base_oid,
};
use super::runners::{OrchestrateRunnerKind, resolve_orchestrate_agent_cmd};
use super::sandbox_srt::{
    StagedReadOnlyFile, ensure_private_run_dir_0700, load_trusted_srt_settings_bytes,
    read_regular_nofollow_utf8,
};
use super::secret_proxy::{OrchestrateResumeCheckpoint, append_resume_hint_to_cmd};
use super::worktree::IsolatedWorktreeGuard;
use super::{OrchestrateOptions, OrchestrateReport, generate_origin_trace_id};
use crate::doctor::validate_container_use_env_json_str;
use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode,
    POLICY_TAMPER_DETECTED,
};
use crate::ipc::current_euid;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(crate) fn load_trusted_container_use_env_bytes(
    workspace: &Path,
    task_base_oid: &str,
) -> Result<Vec<u8>, (u8, String)> {
    let spec = format!("{task_base_oid}:.container-use/environment.json");
    let show = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["show", &spec])
        .output()
        .ok();
    let raw_json = if let Some(out) = show.filter(|o| o.status.success()) {
        String::from_utf8(out.stdout).map_err(|_| {
            (
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED: non-UTF-8 `.container-use/environment.json`".to_string(),
            )
        })?
    } else {
        let local_cu = workspace.join(".container-use/environment.json");
        if fs::symlink_metadata(&local_cu).is_ok() {
            read_regular_nofollow_utf8(&local_cu, 256 * 1024)?
        } else {
            return Err((
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                "CORTEX_ERR_SANDBOX_UNAVAILABLE: `.container-use/environment.json` missing in `--base` and workspace".to_string(),
            ));
        }
    };

    validate_container_use_env_json_str(&raw_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: {e}"),
        )
    })?;
    Ok(raw_json.into_bytes())
}

pub(crate) fn stage_container_use_env_if_needed(
    runner_kind: OrchestrateRunnerKind,
    workspace: &Path,
    task_base_oid: &str,
    canon_run_dir: &Path,
) -> Result<Option<StagedReadOnlyFile>, (u8, String)> {
    if runner_kind != OrchestrateRunnerKind::ContainerUse {
        return Ok(None);
    }
    let cu_bytes = load_trusted_container_use_env_bytes(workspace, task_base_oid)?;
    let staged =
        StagedReadOnlyFile::stage_0400_in_run_dir(canon_run_dir, "cortex-cu-env", &cu_bytes)?;
    Ok(Some(staged))
}

pub(crate) struct PreparedSandboxSession {
    pub(crate) max_attempts: u8,
    pub(crate) trace_id: String,
    pub(crate) runner_kind: OrchestrateRunnerKind,
    pub(crate) effective_cmd: String,
    pub(crate) canon_workspace: PathBuf,
    pub(crate) task_base_oid: String,
    pub(crate) staged_srt: StagedReadOnlyFile,
    pub(crate) staged_cu_env: Option<StagedReadOnlyFile>,
    pub(crate) ignored_baseline: BTreeMap<String, String>,
    pub(crate) ci_tier: u8,
    #[allow(dead_code)]
    pub(crate) worktree_guard: Option<IsolatedWorktreeGuard>,
    pub(crate) resume_checkpoint: Option<OrchestrateResumeCheckpoint>,
}

impl PreparedSandboxSession {
    pub(crate) fn prepare(opts: &OrchestrateOptions) -> Result<Self, OrchestrateReport> {
        let max_attempts = 1u8.saturating_add(opts.max_retries);
        let (trace_id, resume_checkpoint) = if let Some(ref rt_id) = opts.resume_trace_id {
            let ckpt = OrchestrateResumeCheckpoint::load_nofollow(
                &opts.cortex_home.join("run"),
                rt_id,
            )
            .map_err(|(code, msg)| {
                let sym = CanonicalExitCode::from_u8(code)
                    .map(CanonicalExitCode::symbol)
                    .unwrap_or("RESUME_CHECKPOINT_ERROR");
                OrchestrateReport::fail(
                    &opts.runner,
                    rt_id.clone(),
                    String::new(),
                    max_attempts,
                    String::new(),
                    0,
                    code,
                    sym,
                    msg,
                )
            })?;
            let id = ckpt.trace_id.clone();
            (id, Some(ckpt))
        } else {
            let id = generate_origin_trace_id(opts.origin_trace_id.as_deref()).map_err(
                |(code, msg)| {
                    OrchestrateReport::fail(
                        &opts.runner,
                        "invalid-trace".to_string(),
                        String::new(),
                        max_attempts,
                        String::new(),
                        0,
                        code,
                        "CLI_USAGE_ERROR",
                        msg,
                    )
                },
            )?;
            (id, None)
        };

        let runner_kind = OrchestrateRunnerKind::parse(&opts.runner).map_err(|msg| {
            OrchestrateReport::fail(
                &opts.runner,
                trace_id.clone(),
                String::new(),
                max_attempts,
                String::new(),
                0,
                CORTEX_ERR_SHALLOW_REPO,
                "CLI_USAGE_ERROR",
                msg,
            )
        })?;

        let mut effective_cmd = resolve_orchestrate_agent_cmd(&opts.cmd).map_err(|msg| {
            OrchestrateReport::fail(
                runner_kind.as_str(),
                trace_id.clone(),
                String::new(),
                max_attempts,
                String::new(),
                0,
                CORTEX_ERR_SHALLOW_REPO,
                "CLI_USAGE_ERROR",
                msg,
            )
        })?;
        if let Some(ref sid) = resume_checkpoint
            .as_ref()
            .and_then(|c| c.agent_session_id.as_deref())
        {
            effective_cmd = append_resume_hint_to_cmd(&effective_cmd, sid);
        }

        let mut canon_workspace = fs::canonicalize(&opts.workspace).map_err(|e| {
            OrchestrateReport::fail(
                runner_kind.as_str(),
                trace_id.clone(),
                String::new(),
                max_attempts,
                String::new(),
                0,
                CORTEX_ERR_SHALLOW_REPO,
                "CLI_USAGE_ERROR",
                format!(
                    "failed canonicalizing workspace `{}`: {e}",
                    opts.workspace.display()
                ),
            )
        })?;

        check_not_shallow_workspace(&canon_workspace).map_err(|(code, msg)| {
            OrchestrateReport::fail(
                runner_kind.as_str(),
                trace_id.clone(),
                String::new(),
                max_attempts,
                String::new(),
                0,
                code,
                "CORTEX_ERR_SHALLOW_REPO",
                msg,
            )
        })?;

        let task_base_oid = resolve_task_base_oid(&canon_workspace, opts.base.as_deref()).map_err(
            |(code, msg)| {
                OrchestrateReport::fail(
                    runner_kind.as_str(),
                    trace_id.clone(),
                    String::new(),
                    max_attempts,
                    String::new(),
                    0,
                    code,
                    "CORTEX_ERR_SHALLOW_REPO",
                    msg,
                )
            },
        )?;

        let worktree_guard = if opts.worktree {
            let guard =
                IsolatedWorktreeGuard::create(&canon_workspace, &task_base_oid, &trace_id).map_err(
                    |(code, msg)| {
                        let sym = CanonicalExitCode::from_u8(code)
                            .map(CanonicalExitCode::symbol)
                            .unwrap_or("WORKTREE_SETUP_FAILED");
                        OrchestrateReport::fail(
                            runner_kind.as_str(),
                            trace_id.clone(),
                            task_base_oid.clone(),
                            max_attempts,
                            String::new(),
                            0,
                            code,
                            sym,
                            msg,
                        )
                    },
                )?;
            canon_workspace = fs::canonicalize(&guard.worktree_path).map_err(|e| {
                OrchestrateReport::fail(
                    runner_kind.as_str(),
                    trace_id.clone(),
                    task_base_oid.clone(),
                    max_attempts,
                    String::new(),
                    0,
                    CORTEX_ERR_SANDBOX_UNAVAILABLE,
                    "WORKTREE_SETUP_FAILED",
                    format!(
                        "failed canonicalizing isolated worktree `{}`: {e}",
                        guard.worktree_path.display()
                    ),
                )
            })?;
            Some(guard)
        } else {
            None
        };

        let run_dir = opts.cortex_home.join("run");
        ensure_private_run_dir_0700(&run_dir, current_euid()).map_err(|(code, msg)| {
            OrchestrateReport::fail(
                runner_kind.as_str(),
                trace_id.clone(),
                task_base_oid.clone(),
                max_attempts,
                String::new(),
                0,
                code,
                "SANDBOX_SETUP_FAILED",
                msg,
            )
        })?;

        let canon_run_dir = fs::canonicalize(&run_dir).map_err(|e| {
            OrchestrateReport::fail(
                runner_kind.as_str(),
                trace_id.clone(),
                task_base_oid.clone(),
                max_attempts,
                String::new(),
                0,
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                "SANDBOX_SETUP_FAILED",
                format!("failed canonicalizing `{}`: {e}", run_dir.display()),
            )
        })?;

        if canon_run_dir.starts_with(&canon_workspace)
            || canon_run_dir == Path::new("/tmp")
            || canon_run_dir == Path::new("/private/tmp")
        {
            return Err(OrchestrateReport::fail(
                runner_kind.as_str(),
                trace_id,
                task_base_oid,
                max_attempts,
                String::new(),
                0,
                POLICY_TAMPER_DETECTED,
                "POLICY_TAMPER_DETECTED",
                format!(
                    "POLICY_TAMPER_DETECTED: staged `.srt-settings.json` directory `{}` must reside outside worktree `{}` and never directly in `/tmp`",
                    canon_run_dir.display(),
                    canon_workspace.display()
                ),
            ));
        }

        let srt_bytes = load_trusted_srt_settings_bytes(
            &canon_workspace,
            &task_base_oid,
            opts.srt_settings_override.as_deref(),
        )
        .map_err(|(code, msg)| {
            OrchestrateReport::fail(
                runner_kind.as_str(),
                trace_id.clone(),
                task_base_oid.clone(),
                max_attempts,
                String::new(),
                0,
                code,
                "POLICY_TAMPER_DETECTED",
                msg,
            )
        })?;

        let staged_srt = StagedReadOnlyFile::stage_0400_in_run_dir(
            &canon_run_dir,
            "cortex-srt-settings",
            &srt_bytes,
        )
        .map_err(|(code, msg)| {
            OrchestrateReport::fail(
                runner_kind.as_str(),
                trace_id.clone(),
                task_base_oid.clone(),
                max_attempts,
                String::new(),
                0,
                code,
                "SANDBOX_SETUP_FAILED",
                msg,
            )
        })?;

        let staged_cu_env = stage_container_use_env_if_needed(
            runner_kind,
            &canon_workspace,
            &task_base_oid,
            &canon_run_dir,
        )
        .map_err(|(code, msg)| {
            OrchestrateReport::fail(
                runner_kind.as_str(),
                trace_id.clone(),
                task_base_oid.clone(),
                max_attempts,
                staged_srt.expected_sha256.clone(),
                0,
                code,
                "SANDBOX_SETUP_FAILED",
                msg,
            )
        })?;

        let ignored_baseline = collect_ignored_protected_digests(&canon_workspace).map_err(
            |(code, msg)| {
                OrchestrateReport::fail(
                    runner_kind.as_str(),
                    trace_id.clone(),
                    task_base_oid.clone(),
                    max_attempts,
                    staged_srt.expected_sha256.clone(),
                    0,
                    code,
                    "POLICY_TAMPER_DETECTED",
                    msg,
                )
            },
        )?;

        let ci_tier = if opts.base_scip.is_some() && opts.head_scip.is_some() {
            2
        } else {
            1
        };

        Ok(Self {
            max_attempts,
            trace_id,
            runner_kind,
            effective_cmd,
            canon_workspace,
            task_base_oid,
            staged_srt,
            staged_cu_env,
            ignored_baseline,
            ci_tier,
            worktree_guard,
            resume_checkpoint,
        })
    }
}
