//! Bounded `1 + max_retries` Mechanical Repair Loop (`EXIT 81`), Default-On Secret Redaction
//! (`#17`), and Resumed Attempt-Budget Preservation (`#64`).

#![forbid(unsafe_code)]

use super::agent_presets::MAX_ORCHESTRATE_FEEDBACK_BYTES;
use super::barrier::LoopAttemptCtx;
use super::checkpoint::OrchestrateResumeCheckpoint;
use super::runners::{invoke_isolated_shell_cmd, truncate_utf8_bytes};
use super::sarif_repair::{format_sarif_repair_feedback_scoped, parse_sarif_findings_for_repair};
use super::secret_proxy::SecretEnvSanitizer;
use super::session_prepare::PreparedSandboxSession;
use super::{
    OrchestrateAttemptRecord, OrchestrateOptions, OrchestrateReport, format_ci_feedback,
    quarantine_subagent_candidates,
};
use crate::ci_check::policy_lock::env_egress_is_strictly_local;
use crate::exit_codes::{
    CORTEX_ERR_SANDBOX_UNAVAILABLE, CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode, EXIT_OK,
    NEEDS_HUMAN_INTERVENTION, POLICY_TAMPER_DETECTED,
};
use crate::xml_envelope::generate_csprng_nonce_128;

#[allow(clippy::result_large_err)]
pub(super) fn build_initial_sarif_feedback_with_env(
    opts: &OrchestrateOptions,
    session: &PreparedSandboxSession,
    secret_sanitizer: &SecretEnvSanitizer,
    env_strictly_local: bool,
) -> Result<String, OrchestrateReport> {
    let Some(ref sarif_path) = opts.from_sarif else {
        return Ok(String::new());
    };
    let findings = match parse_sarif_findings_for_repair(sarif_path) {
        Ok(f) => f,
        Err(msg) => {
            let code = if msg.contains("symlink") || msg.contains("POLICY_TAMPER") {
                POLICY_TAMPER_DETECTED
            } else {
                CORTEX_ERR_SHALLOW_REPO
            };
            return Err(OrchestrateReport::fail(
                session.runner_kind.as_str(),
                session.trace_id.clone(),
                session.task_base_oid.clone(),
                session.max_attempts,
                session.staged_srt.expected_sha256.clone(),
                0,
                code,
                "SARIF_REPAIR_INPUT_ERROR",
                secret_sanitizer.redact_secrets_in_text(&msg),
            ));
        }
    };
    let raw_sarif_feedback =
        format_sarif_repair_feedback_scoped(&findings, session.strictly_local || env_strictly_local);
    let redacted = secret_sanitizer.redact_secrets_in_text(&raw_sarif_feedback);
    Ok(truncate_utf8_bytes(&redacted, MAX_ORCHESTRATE_FEEDBACK_BYTES).to_string())
}

#[allow(clippy::result_large_err)]
pub(super) fn build_initial_sarif_feedback(
    opts: &OrchestrateOptions,
    session: &PreparedSandboxSession,
    secret_sanitizer: &SecretEnvSanitizer,
) -> Result<String, OrchestrateReport> {
    build_initial_sarif_feedback_with_env(
        opts,
        session,
        secret_sanitizer,
        env_egress_is_strictly_local(),
    )
}

pub(crate) fn run_orchestrate_repair_loop(opts: &OrchestrateOptions) -> OrchestrateReport {
    // Fail-closed ON (`#17`, `L14`): explicitly reject `--redact-secrets=false` with `EXIT 64`
    // rather than silently ignoring an attempt to disable secret redaction.
    if !opts.redact_secrets {
        let max_attempts = 1u8.saturating_add(opts.max_retries);
        let trace = opts
            .resume_trace_id
            .clone()
            .or_else(|| opts.origin_trace_id.clone())
            .unwrap_or_else(|| "redact-secrets-disabled".to_string());
        return OrchestrateReport::fail(
            &opts.runner,
            trace,
            opts.base.clone().unwrap_or_default(),
            max_attempts,
            String::new(),
            0,
            CORTEX_ERR_SHALLOW_REPO,
            "CLI_USAGE_ERROR",
            "CLI_USAGE_ERROR: `--redact-secrets=false` is forbidden; secret env stripping and output redaction are mandatory and fail-closed".to_string(),
        );
    }

    let session = match PreparedSandboxSession::prepare(opts) {
        Ok(s) => s,
        Err(report) => return report,
    };

    let secret_sanitizer = SecretEnvSanitizer::from_process_env(&opts.allow_secret_env);

    let ctx = LoopAttemptCtx {
        opts,
        canon_workspace: &session.canon_workspace,
        runner_kind: session.runner_kind,
        trace_id: &session.trace_id,
        task_base_oid: &session.task_base_oid,
        ci_tier: session.ci_tier,
        max_attempts: session.max_attempts,
        staged_srt: &session.staged_srt,
        staged_test_srt: session.staged_test_srt.as_ref(),
        staged_cu_env: session.staged_cu_env.as_ref(),
        initial_orch_policy: &session.initial_orch_policy,
        ignored_baseline: &session.ignored_baseline,
        secret_sanitizer: &secret_sanitizer,
        strictly_local: session.strictly_local || env_egress_is_strictly_local(),
    };

    let initial_sarif_feedback =
        match build_initial_sarif_feedback(opts, &session, &secret_sanitizer) {
            Ok(text) => text,
            Err(report) => return report,
        };

    let mut attempt_history = Vec::new();
    let resume_prev_feedback = session
        .resume_checkpoint
        .as_ref()
        .map(|c| c.last_feedback.as_str())
        .filter(|s| !s.trim().is_empty());
    let merged_feedback = match (resume_prev_feedback, !initial_sarif_feedback.is_empty()) {
        (Some(prev), true) => format!("{prev}\n{initial_sarif_feedback}"),
        (Some(prev), false) => prev.to_string(),
        (None, _) => initial_sarif_feedback.clone(),
    };
    let redacted_initial = secret_sanitizer.redact_secrets_in_text(&merged_feedback);
    let mut last_feedback =
        truncate_utf8_bytes(&redacted_initial, MAX_ORCHESTRATE_FEEDBACK_BYTES).to_string();

    let mut last_tree_oid: Option<String> = session
        .resume_checkpoint
        .as_ref()
        .and_then(|c| c.last_tree_oid.clone());

    // Preserve prior attempt counter across `--resume` so retry budgets never reset (`#64`).
    let start_attempt = session
        .resume_checkpoint
        .as_ref()
        .map_or(1u8, |c| c.attempt.saturating_add(1));

    for attempt in start_attempt..=session.max_attempts {
        if let Err(rep) = ctx.verify_staged_profiles(attempt, &last_tree_oid, &attempt_history) {
            return rep;
        }

        let attempt_cmd = if let Some((harness, ref base_task)) = session.preset_task
            && !last_feedback.trim().is_empty()
        {
            let full_nonce = match generate_csprng_nonce_128() {
                Ok(n) => n,
                Err(e) => {
                    return ctx.abort_simple(
                        "SANDBOX_UNAVAILABLE",
                        CORTEX_ERR_SANDBOX_UNAVAILABLE,
                        attempt,
                        last_tree_oid,
                        attempt_history,
                        format!("failed generating CSPRNG nonce for repair feedback framing: {e}"),
                    );
                }
            };
            let resume_sid = session
                .resume_checkpoint
                .as_ref()
                .and_then(|c| c.agent_session_id.as_deref());
            match harness.build_command_with_feedback(
                base_task,
                &last_feedback,
                attempt,
                &full_nonce[..16],
                resume_sid,
            ) {
                Ok(cmd) => cmd,
                Err(msg) => {
                    return ctx.abort_simple(
                        "CLI_USAGE_ERROR",
                        CORTEX_ERR_SHALLOW_REPO,
                        attempt,
                        last_tree_oid,
                        attempt_history,
                        msg,
                    );
                }
            }
        } else {
            session.effective_cmd.clone()
        };

        let sub_exec = match invoke_isolated_shell_cmd(
            session.runner_kind,
            &session.canon_workspace,
            &attempt_cmd,
            opts.srt_bin.as_deref(),
            opts.container_use_bin.as_deref(),
            &session.staged_srt.path,
            session.staged_cu_env.as_ref().map(|s| s.path.as_path()),
            &session.trace_id,
            attempt,
            &last_feedback,
            (!initial_sarif_feedback.is_empty()).then_some(initial_sarif_feedback.as_str()),
            Some(&secret_sanitizer),
            ctx.strictly_local,
            session.disable_opencode_share,
        ) {
            Ok(res) => res,
            Err((code, msg)) => {
                if code == POLICY_TAMPER_DETECTED {
                    return ctx.abort_tamper(
                        code,
                        attempt,
                        last_tree_oid,
                        vec![msg.clone()],
                        attempt_history,
                        msg,
                    );
                }
                let state_str = CanonicalExitCode::from_u8(code)
                    .map(|c| c.symbol().to_string())
                    .unwrap_or_else(|| "SANDBOX_UNAVAILABLE".to_string());
                return ctx.abort_simple(
                    &state_str,
                    code,
                    attempt,
                    last_tree_oid,
                    attempt_history,
                    msg,
                );
            }
        };

        let (mut snap_tree_oid, ci_report) = match ctx.verify_post_step_barrier_and_ci(
            attempt,
            sub_exec.exit_code,
            None,
            false,
            &mut last_tree_oid,
            &mut attempt_history,
        ) {
            Ok(pair) => pair,
            Err(abort_report) => return abort_report,
        };

        let mut effective_ci_exit_code = ci_report.exit_code;
        let mut mechanical_reasons = Vec::new();
        if sub_exec.exit_code != 0 {
            mechanical_reasons.push(format!(
                "subagent command exited with status {}: {}",
                sub_exec.exit_code, sub_exec.combined_output
            ));
        }
        if ci_report.exit_code != EXIT_OK {
            mechanical_reasons.push(format_ci_feedback(&ci_report, ctx.strictly_local));
        }

        let mut test_exit_opt = None;
        if mechanical_reasons.is_empty()
            && let Some(tcmd) = opts.test_cmd.as_ref().filter(|s| !s.trim().is_empty())
        {
            let test_srt_path = session
                .staged_test_srt
                .as_ref()
                .map_or(session.staged_srt.path.as_path(), |staged| staged.path.as_path());
            match invoke_isolated_shell_cmd(
                session.runner_kind,
                &session.canon_workspace,
                tcmd,
                opts.srt_bin.as_deref(),
                opts.container_use_bin.as_deref(),
                test_srt_path,
                session.staged_cu_env.as_ref().map(|s| s.path.as_path()),
                &session.trace_id,
                attempt,
                "",
                None,
                Some(&secret_sanitizer),
                ctx.strictly_local,
                session.disable_opencode_share,
            ) {
                Ok(tres) => {
                    test_exit_opt = Some(tres.exit_code);
                    if tres.exit_code != 0 {
                        mechanical_reasons.push(format!(
                            "test command exited with status {}: {}",
                            tres.exit_code, tres.combined_output
                        ));
                    }
                }
                Err((code, msg)) => {
                    if code == POLICY_TAMPER_DETECTED {
                        return ctx.abort_tamper(
                            code,
                            attempt,
                            Some(snap_tree_oid),
                            vec![msg.clone()],
                            attempt_history,
                            msg,
                        );
                    }
                    let state_str = CanonicalExitCode::from_u8(code)
                        .map(|c| c.symbol().to_string())
                        .unwrap_or_else(|| "SANDBOX_UNAVAILABLE".to_string());
                    return ctx.abort_simple(
                        &state_str,
                        code,
                        attempt,
                        Some(snap_tree_oid),
                        attempt_history,
                        msg,
                    );
                }
            }

            let (post_test_tree_oid, post_test_ci) = match ctx.verify_post_step_barrier_and_ci(
                attempt,
                sub_exec.exit_code,
                test_exit_opt,
                true,
                &mut last_tree_oid,
                &mut attempt_history,
            ) {
                Ok(pair) => pair,
                Err(abort_report) => return abort_report,
            };
            snap_tree_oid = post_test_tree_oid;
            effective_ci_exit_code = post_test_ci.exit_code;
            if post_test_ci.exit_code != EXIT_OK {
                mechanical_reasons.push(format!(
                    "post-test ci-check failed: {}",
                    format_ci_feedback(&post_test_ci, ctx.strictly_local)
                ));
            }
        }

        if mechanical_reasons.is_empty() {
            attempt_history.push(OrchestrateAttemptRecord {
                attempt,
                runner_exit_code: sub_exec.exit_code,
                snapshot_tree_oid: snap_tree_oid.clone(),
                ci_exit_code: EXIT_OK,
                test_exit_code: test_exit_opt,
                outcome: "VERIFIED_READY".to_string(),
                feedback_summary: "all mechanical and governance gates passed".to_string(),
            });

            let quarantined_uids = match quarantine_subagent_candidates(
                &session.canon_workspace,
                &opts.cortex_home,
                opts.db_path.as_deref(),
                &session.trace_id,
                &opts.candidate_utterances,
            ) {
                Ok(uids) => uids,
                Err((code, msg)) => {
                    return ctx.abort_simple(
                        "QUARANTINE_ERROR",
                        code,
                        attempt,
                        Some(snap_tree_oid),
                        attempt_history,
                        msg,
                    );
                }
            };
            return OrchestrateReport {
                state: "VERIFIED_READY".to_string(),
                exit_code: EXIT_OK,
                runner: session.runner_kind.as_str().to_string(),
                origin_trace_id: session.trace_id,
                epistemic_default: "PROVISIONAL".to_string(),
                task_base_oid: session.task_base_oid,
                final_tree_oid: Some(snap_tree_oid),
                attempts_used: attempt,
                max_attempts: session.max_attempts,
                staged_srt_settings_sha256: session.staged_srt.expected_sha256.clone(),
                ignored_baseline_count: session.ignored_baseline.len(),
                tampered_paths: Vec::new(),
                bypass_suppressions: Vec::new(),
                quarantined_node_uids: quarantined_uids,
                attempt_history,
                error_symbol: None,
                error_message: None,
            };
        }

        let redacted_next = secret_sanitizer.redact_secrets_in_text(&mechanical_reasons.join("\n"));
        last_feedback =
            truncate_utf8_bytes(&redacted_next, MAX_ORCHESTRATE_FEEDBACK_BYTES).to_string();
        let resume_ckpt = OrchestrateResumeCheckpoint {
            trace_id: session.trace_id.clone(),
            task_base_oid: session.task_base_oid.clone(),
            runner: session.runner_kind.as_str().to_string(),
            agent: session.resolved_agent,
            attempt,
            last_feedback: last_feedback.clone(),
            last_tree_oid: Some(snap_tree_oid.clone()),
            agent_session_id: session
                .resume_checkpoint
                .as_ref()
                .and_then(|c| c.agent_session_id.clone()),
            updated_at: crate::serve::monotonic_iso8601_utc(),
        };
        let _ = resume_ckpt.save_nofollow(&opts.cortex_home.join("run"));
        attempt_history.push(OrchestrateAttemptRecord {
            attempt,
            runner_exit_code: sub_exec.exit_code,
            snapshot_tree_oid: snap_tree_oid,
            ci_exit_code: effective_ci_exit_code,
            test_exit_code: test_exit_opt,
            outcome: "MECHANICAL_RETRY".to_string(),
            feedback_summary: last_feedback.clone(),
        });
    }

    let cb_msg = secret_sanitizer.redact_secrets_in_text(&format!(
        "STATE=NEEDS_HUMAN_INTERVENTION origin_trace_id={} attempts={} reason=max_retries_exceeded: {last_feedback}",
        session.trace_id, session.max_attempts
    ));
    ctx.abort_simple(
        "NEEDS_HUMAN_INTERVENTION",
        NEEDS_HUMAN_INTERVENTION,
        session.max_attempts,
        last_tree_oid,
        attempt_history,
        cb_msg,
    )
}
