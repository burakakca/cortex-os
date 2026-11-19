//! Bounded `1 + max_retries` Mechanical Repair Loop (`EXIT 81`), Zero-Retry Tamper (`EXIT 78`)
//! & Suppression Bypass (`EXIT 80`) Halts, and Post-Step Verification Barrier (`[SERAPH-S5-01]`).

#![forbid(unsafe_code)]

use super::git_snapshot::{
    collect_ignored_protected_digests, diff_ignored_baseline, snapshot_working_tree_to_oid,
    verify_no_symlinks_on_untracked_or_modified_protected_paths,
};
use super::runners::{OrchestrateRunnerKind, invoke_isolated_shell_cmd};
use super::sandbox_container::PreparedSandboxSession;
use super::sandbox_srt::StagedReadOnlyFile;
use super::sarif_repair::{format_sarif_repair_feedback, parse_sarif_findings_for_repair};
use super::secret_proxy::{OrchestrateResumeCheckpoint, SecretEnvSanitizer};
use super::{
    OrchestrateAttemptRecord, OrchestrateOptions, OrchestrateReport, format_ci_feedback,
    quarantine_subagent_candidates,
};
use crate::ci_check::{CiCheckOptions, CiCheckReport, execute_ci_check};
use crate::exit_codes::{
    CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode, EXIT_OK, HITL_BYPASS_REVIEW,
    NEEDS_HUMAN_INTERVENTION, POLICY_TAMPER_DETECTED, SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
};
use std::collections::BTreeMap;
use std::path::Path;

struct LoopAttemptCtx<'a> {
    opts: &'a OrchestrateOptions,
    canon_workspace: &'a Path,
    runner_kind: OrchestrateRunnerKind,
    trace_id: &'a str,
    task_base_oid: &'a str,
    ci_tier: u8,
    max_attempts: u8,
    staged_srt: &'a StagedReadOnlyFile,
    staged_cu_env: Option<&'a StagedReadOnlyFile>,
    ignored_baseline: &'a BTreeMap<String, String>,
}

impl LoopAttemptCtx<'_> {
    #[allow(clippy::too_many_arguments)]
    fn abort(
        &self,
        state: &str,
        exit_code: u8,
        attempt: u8,
        final_tree_oid: Option<String>,
        tampered_paths: Vec<String>,
        bypass_suppressions: Vec<String>,
        attempt_history: Vec<OrchestrateAttemptRecord>,
        error_symbol: Option<String>,
        error_message: String,
    ) -> OrchestrateReport {
        OrchestrateReport {
            state: state.to_string(),
            exit_code,
            runner: self.runner_kind.as_str().to_string(),
            origin_trace_id: self.trace_id.to_string(),
            epistemic_default: "PROVISIONAL".to_string(),
            task_base_oid: self.task_base_oid.to_string(),
            final_tree_oid,
            attempts_used: attempt,
            max_attempts: self.max_attempts,
            staged_srt_settings_sha256: self.staged_srt.expected_sha256.clone(),
            ignored_baseline_count: self.ignored_baseline.len(),
            tampered_paths,
            bypass_suppressions,
            quarantined_node_uids: Vec::new(),
            attempt_history,
            error_symbol,
            error_message: Some(error_message),
        }
    }

    fn abort_tamper(
        &self,
        exit_code: u8,
        attempt: u8,
        final_tree_oid: Option<String>,
        tampered_paths: Vec<String>,
        attempt_history: Vec<OrchestrateAttemptRecord>,
        msg: String,
    ) -> OrchestrateReport {
        let sym = Some(CanonicalExitCode::PolicyTamperDetected.symbol().to_string());
        self.abort(
            "POLICY_TAMPER_DETECTED",
            exit_code,
            attempt,
            final_tree_oid,
            tampered_paths,
            Vec::new(),
            attempt_history,
            sym,
            msg,
        )
    }

    fn abort_simple(
        &self,
        state: &str,
        exit_code: u8,
        attempt: u8,
        final_tree_oid: Option<String>,
        attempt_history: Vec<OrchestrateAttemptRecord>,
        msg: String,
    ) -> OrchestrateReport {
        let sym = CanonicalExitCode::from_u8(exit_code).map(|c| c.symbol().to_string());
        self.abort(
            state,
            exit_code,
            attempt,
            final_tree_oid,
            Vec::new(),
            Vec::new(),
            attempt_history,
            sym,
            msg,
        )
    }

    fn verify_staged_profiles(
        &self,
        attempt: u8,
        last_tree_oid: &Option<String>,
        attempt_history: &[OrchestrateAttemptRecord],
    ) -> Result<(), OrchestrateReport> {
        if let Err((code, msg)) = self.staged_srt.verify_intact_0400() {
            let paths = vec![self.staged_srt.path.display().to_string()];
            return Err(self.abort_tamper(code, attempt, last_tree_oid.clone(), paths, attempt_history.to_vec(), msg));
        }
        if let Some(cu_staged) = self.staged_cu_env {
            if let Err((code, msg)) = cu_staged.verify_intact_0400() {
                let paths = vec![cu_staged.path.display().to_string()];
                return Err(self.abort_tamper(code, attempt, last_tree_oid.clone(), paths, attempt_history.to_vec(), msg));
            }
        }
        Ok(())
    }

    fn verify_post_step_barrier_and_ci(
        &self,
        attempt: u8,
        sub_exit_code: i32,
        test_exit_opt: Option<i32>,
        is_post_test_phase: bool,
        last_tree_oid: &mut Option<String>,
        attempt_history: &mut Vec<OrchestrateAttemptRecord>,
    ) -> Result<(String, CiCheckReport), OrchestrateReport> {
        self.verify_staged_profiles(attempt, last_tree_oid, attempt_history)?;

        if let Err((code, msg)) =
            verify_no_symlinks_on_untracked_or_modified_protected_paths(self.canon_workspace)
        {
            return Err(self.abort_tamper(code, attempt, last_tree_oid.clone(), vec![msg.clone()], attempt_history.clone(), msg));
        }

        let current_ignored = match collect_ignored_protected_digests(self.canon_workspace) {
            Ok(c) => c,
            Err((code, msg)) => {
                return Err(self.abort_tamper(code, attempt, last_tree_oid.clone(), vec![msg.clone()], attempt_history.clone(), msg));
            }
        };
        let ignored_tampered = diff_ignored_baseline(self.ignored_baseline, &current_ignored);
        if !ignored_tampered.is_empty() {
            let phase_label = if is_post_test_phase {
                "protected gitignored/git files touched during `--test-cmd`"
            } else {
                "protected gitignored files touched"
            };
            let msg = format!(
                "POLICY_TAMPER_DETECTED (origin_trace_id={}): {phase_label}: {}",
                self.trace_id,
                ignored_tampered.join(", ")
            );
            return Err(self.abort_tamper(POLICY_TAMPER_DETECTED, attempt, last_tree_oid.clone(), ignored_tampered, attempt_history.clone(), msg));
        }

        let snap_tree_oid = match snapshot_working_tree_to_oid(self.canon_workspace) {
            Ok(t) => t,
            Err((code, msg)) => {
                return Err(self.abort_simple("SNAPSHOT_ERROR", code, attempt, last_tree_oid.clone(), attempt_history.clone(), msg));
            }
        };
        *last_tree_oid = Some(snap_tree_oid.clone());

        let ci_report = execute_ci_check(&CiCheckOptions {
            workspace: self.canon_workspace.to_path_buf(),
            tier: self.ci_tier,
            base: Some(self.task_base_oid.to_string()),
            head: None,
            head_tree: Some(snap_tree_oid.clone()),
            policy_dir: None,
            rename_map: None,
            base_scip: self.opts.base_scip.clone(),
            head_scip: self.opts.head_scip.clone(),
            no_ignore: true,
            policy_approved: false,
            suppression_approved: false,
            sarif_out: None,
            ci_ephemeral: false,
            offline: true,
            skip_worktree_ignored_probe: true,
            json: false,
            heavy_inits: 0,
            ..CiCheckOptions::default()
        });

        if ci_report.exit_code == POLICY_TAMPER_DETECTED {
            let msg = ci_report.error_message.clone().unwrap_or_else(|| {
                format!(
                    "POLICY_TAMPER_DETECTED (origin_trace_id={}): {:?}",
                    self.trace_id, ci_report.tampered_paths
                )
            });
            attempt_history.push(OrchestrateAttemptRecord {
                attempt,
                runner_exit_code: sub_exit_code,
                snapshot_tree_oid: snap_tree_oid.clone(),
                ci_exit_code: POLICY_TAMPER_DETECTED,
                test_exit_code: test_exit_opt,
                outcome: "POLICY_TAMPER_DETECTED".to_string(),
                feedback_summary: msg.clone(),
            });
            return Err(self.abort_tamper(POLICY_TAMPER_DETECTED, attempt, Some(snap_tree_oid), ci_report.tampered_paths, attempt_history.clone(), msg));
        }

        if ci_report.exit_code == SUPPRESSION_BYPASS_REQUIRES_APPROVAL
            || !ci_report.added_suppressions.is_empty()
        {
            let hits: Vec<String> = ci_report
                .added_suppressions
                .iter()
                .map(|h| format!("{}: {}", h.file_path, h.added_line))
                .collect();
            let phase = if is_post_test_phase {
                "inline suppression added during `--test-cmd`"
            } else {
                "newly added inline suppression comment"
            };
            let msg = format!(
                "STATE=HITL_BYPASS_REVIEW origin_trace_id={}: {phase} requires human review ({})",
                self.trace_id,
                hits.join(" | ")
            );
            attempt_history.push(OrchestrateAttemptRecord {
                attempt,
                runner_exit_code: sub_exit_code,
                snapshot_tree_oid: snap_tree_oid.clone(),
                ci_exit_code: HITL_BYPASS_REVIEW,
                test_exit_code: test_exit_opt,
                outcome: "HITL_BYPASS_REVIEW".to_string(),
                feedback_summary: msg.clone(),
            });
            let sym = Some(CanonicalExitCode::HitlBypassReview.symbol().to_string());
            return Err(self.abort("HITL_BYPASS_REVIEW", HITL_BYPASS_REVIEW, attempt, Some(snap_tree_oid), Vec::new(), hits, attempt_history.clone(), sym, msg));
        }

        if ci_report.exit_code == CORTEX_ERR_SHALLOW_REPO {
            let msg = ci_report
                .error_message
                .clone()
                .unwrap_or_else(|| "CORTEX_ERR_SHALLOW_REPO".to_string());
            return Err(self.abort_simple("CORTEX_ERR_SHALLOW_REPO", CORTEX_ERR_SHALLOW_REPO, attempt, Some(snap_tree_oid), attempt_history.clone(), msg));
        }

        Ok((snap_tree_oid, ci_report))
    }
}

pub(crate) fn run_orchestrate_repair_loop(opts: &OrchestrateOptions) -> OrchestrateReport {
    let session = match PreparedSandboxSession::prepare(opts) {
        Ok(s) => s,
        Err(report) => return report,
    };

    let ctx = LoopAttemptCtx {
        opts,
        canon_workspace: &session.canon_workspace,
        runner_kind: session.runner_kind,
        trace_id: &session.trace_id,
        task_base_oid: &session.task_base_oid,
        ci_tier: session.ci_tier,
        max_attempts: session.max_attempts,
        staged_srt: &session.staged_srt,
        staged_cu_env: session.staged_cu_env.as_ref(),
        ignored_baseline: &session.ignored_baseline,
    };

    let initial_sarif_feedback = if let Some(ref sarif_path) = opts.from_sarif {
        let findings = match parse_sarif_findings_for_repair(sarif_path) {
            Ok(f) => f,
            Err(msg) => {
                let code = if msg.contains("symlink") || msg.contains("POLICY_TAMPER") {
                    POLICY_TAMPER_DETECTED
                } else {
                    CORTEX_ERR_SHALLOW_REPO
                };
                return OrchestrateReport::fail(
                    session.runner_kind.as_str(),
                    session.trace_id.clone(),
                    session.task_base_oid.clone(),
                    session.max_attempts,
                    session.staged_srt.expected_sha256.clone(),
                    0,
                    code,
                    "SARIF_REPAIR_INPUT_ERROR",
                    msg,
                );
            }
        };
        format_sarif_repair_feedback(&findings)
    } else {
        String::new()
    };

    let secret_sanitizer = opts
        .redact_secrets
        .then(|| SecretEnvSanitizer::from_process_env(&opts.allow_secret_env));

    let mut attempt_history = Vec::new();
    let resume_prev_feedback = session
        .resume_checkpoint
        .as_ref()
        .map(|c| c.last_feedback.as_str())
        .filter(|s| !s.trim().is_empty());
    let mut last_feedback = match (resume_prev_feedback, !initial_sarif_feedback.is_empty()) {
        (Some(prev), true) => format!("{prev}\n{initial_sarif_feedback}"),
        (Some(prev), false) => prev.to_string(),
        (None, _) => initial_sarif_feedback.clone(),
    };
    let mut last_tree_oid: Option<String> = session
        .resume_checkpoint
        .as_ref()
        .and_then(|c| c.last_tree_oid.clone());

    for attempt in 1..=session.max_attempts {
        if let Err(rep) = ctx.verify_staged_profiles(attempt, &last_tree_oid, &attempt_history) {
            return rep;
        }

        let sub_exec = match invoke_isolated_shell_cmd(
            session.runner_kind,
            &session.canon_workspace,
            &session.effective_cmd,
            opts.srt_bin.as_deref(),
            opts.container_use_bin.as_deref(),
            &session.staged_srt.path,
            session.staged_cu_env.as_ref().map(|s| s.path.as_path()),
            &session.trace_id,
            attempt,
            &last_feedback,
            (!initial_sarif_feedback.is_empty()).then_some(initial_sarif_feedback.as_str()),
            secret_sanitizer.as_ref(),
        ) {
            Ok(res) => res,
            Err((code, msg)) => {
                let state_str = CanonicalExitCode::from_u8(code)
                    .map(|c| c.symbol().to_string())
                    .unwrap_or_else(|| "SANDBOX_UNAVAILABLE".to_string());
                return ctx.abort_simple(&state_str, code, attempt, last_tree_oid, attempt_history, msg);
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
            mechanical_reasons.push(format_ci_feedback(&ci_report));
        }

        let mut test_exit_opt = None;
        if mechanical_reasons.is_empty() {
            if let Some(ref tcmd) = opts.test_cmd.as_ref().filter(|s| !s.trim().is_empty()) {
                match invoke_isolated_shell_cmd(
                    session.runner_kind,
                    &session.canon_workspace,
                    tcmd,
                    opts.srt_bin.as_deref(),
                    opts.container_use_bin.as_deref(),
                    &session.staged_srt.path,
                    session.staged_cu_env.as_ref().map(|s| s.path.as_path()),
                    &session.trace_id,
                    attempt,
                    &last_feedback,
                    None,
                    secret_sanitizer.as_ref(),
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
                        return ctx.abort_simple("SANDBOX_UNAVAILABLE", code, attempt, Some(snap_tree_oid), attempt_history, msg);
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
                        format_ci_feedback(&post_test_ci)
                    ));
                }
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

            let quarantined_uids = match quarantine_subagent_candidates(&session.canon_workspace, &opts.cortex_home, opts.db_path.as_deref(), &session.trace_id, &opts.candidate_lang, &opts.candidate_utterances) {
                Ok(uids) => uids,
                Err((code, msg)) => return ctx.abort_simple("QUARANTINE_ERROR", code, attempt, Some(snap_tree_oid), attempt_history, msg),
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

        let joined_reasons = mechanical_reasons.join("\n");
        last_feedback = if let Some(ref sanitizer) = secret_sanitizer {
            sanitizer.redact_secrets_in_text(&joined_reasons)
        } else {
            joined_reasons
        };
        let resume_ckpt = OrchestrateResumeCheckpoint {
            trace_id: session.trace_id.clone(),
            task_base_oid: session.task_base_oid.clone(),
            runner: session.runner_kind.as_str().to_string(),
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

    let cb_msg = format!(
        "STATE=NEEDS_HUMAN_INTERVENTION origin_trace_id={} attempts={} reason=max_retries_exceeded: {last_feedback}",
        session.trace_id, session.max_attempts
    );
    ctx.abort_simple("NEEDS_HUMAN_INTERVENTION", NEEDS_HUMAN_INTERVENTION, session.max_attempts, last_tree_oid, attempt_history, cb_msg)
}
