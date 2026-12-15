//! Post-Step Verification Barrier & Zero-Retry Tamper/Suppression Halt Helpers (`[SERAPH-S5-01]`).

#![forbid(unsafe_code)]

use super::git_snapshot::{
    collect_diff_orchestrate_protected_paths, collect_ignored_protected_digests_with_policy,
    diff_ignored_baseline, load_orchestrate_repo_path_policy, snapshot_working_tree_to_oid,
    verify_no_symlinks_on_untracked_or_modified_protected_paths_with_policy,
};
use super::runners::OrchestrateRunnerKind;
use super::sandbox_srt::StagedReadOnlyFile;
use super::secret_proxy::SecretEnvSanitizer;
use super::{OrchestrateAttemptRecord, OrchestrateOptions, OrchestrateReport};
use crate::ci_check::{CiCheckOptions, CiCheckReport, execute_ci_check};
use crate::exit_codes::{
    CORTEX_ERR_SHALLOW_REPO, CanonicalExitCode, HITL_BYPASS_REVIEW, POLICY_TAMPER_DETECTED,
    SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
};
use cortex_core::RepoPathPolicy;
use std::collections::BTreeMap;
use std::path::Path;

pub(crate) struct LoopAttemptCtx<'a> {
    pub(crate) opts: &'a OrchestrateOptions,
    pub(crate) canon_workspace: &'a Path,
    pub(crate) runner_kind: OrchestrateRunnerKind,
    pub(crate) trace_id: &'a str,
    pub(crate) task_base_oid: &'a str,
    pub(crate) ci_tier: u8,
    pub(crate) max_attempts: u8,
    pub(crate) staged_srt: &'a StagedReadOnlyFile,
    pub(crate) staged_test_srt: Option<&'a StagedReadOnlyFile>,
    pub(crate) staged_cu_env: Option<&'a StagedReadOnlyFile>,
    pub(crate) initial_orch_policy: &'a RepoPathPolicy,
    pub(crate) ignored_baseline: &'a BTreeMap<String, String>,
    pub(crate) secret_sanitizer: &'a SecretEnvSanitizer,
}

impl LoopAttemptCtx<'_> {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn abort(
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
        let safe_msg = self.secret_sanitizer.redact_secrets_in_text(&error_message);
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
            error_message: Some(safe_msg),
        }
    }

    pub(crate) fn abort_tamper(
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

    pub(crate) fn abort_simple(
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

    #[allow(clippy::result_large_err)]
    pub(crate) fn verify_staged_profiles(
        &self,
        attempt: u8,
        last_tree_oid: &Option<String>,
        attempt_history: &[OrchestrateAttemptRecord],
    ) -> Result<(), OrchestrateReport> {
        if let Err((code, msg)) = self.staged_srt.verify_intact_0400() {
            let paths = vec![self.staged_srt.path.display().to_string()];
            return Err(self.abort_tamper(
                code,
                attempt,
                last_tree_oid.clone(),
                paths,
                attempt_history.to_vec(),
                msg,
            ));
        }
        if let Some(test_srt) = self.staged_test_srt
            && let Err((code, msg)) = test_srt.verify_intact_0400()
        {
            let paths = vec![test_srt.path.display().to_string()];
            return Err(self.abort_tamper(
                code,
                attempt,
                last_tree_oid.clone(),
                paths,
                attempt_history.to_vec(),
                msg,
            ));
        }
        if let Some(cu_staged) = self.staged_cu_env
            && let Err((code, msg)) = cu_staged.verify_intact_0400()
        {
            let paths = vec![cu_staged.path.display().to_string()];
            return Err(self.abort_tamper(
                code,
                attempt,
                last_tree_oid.clone(),
                paths,
                attempt_history.to_vec(),
                msg,
            ));
        }
        Ok(())
    }

    #[allow(clippy::result_large_err)]
    pub(crate) fn verify_post_step_barrier_and_ci(
        &self,
        attempt: u8,
        sub_exit_code: i32,
        test_exit_opt: Option<i32>,
        is_post_test_phase: bool,
        last_tree_oid: &mut Option<String>,
        attempt_history: &mut Vec<OrchestrateAttemptRecord>,
    ) -> Result<(String, CiCheckReport), OrchestrateReport> {
        self.verify_staged_profiles(attempt, last_tree_oid, attempt_history)?;

        let live_policy = match load_orchestrate_repo_path_policy(
            self.canon_workspace,
            self.task_base_oid,
        ) {
            Ok(p) => p,
            Err((code, msg)) => {
                return Err(self.abort_tamper(
                    code,
                    attempt,
                    last_tree_oid.clone(),
                    vec![cortex_core::POLICY_LOCK_FILENAME.to_string()],
                    attempt_history.clone(),
                    msg,
                ));
            }
        };
        let orch_policy = self.initial_orch_policy.strictest_union(&live_policy);

        if let Err((code, msg)) =
            verify_no_symlinks_on_untracked_or_modified_protected_paths_with_policy(
                self.canon_workspace,
                &orch_policy,
            )
        {
            return Err(self.abort_tamper(
                code,
                attempt,
                last_tree_oid.clone(),
                vec![msg.clone()],
                attempt_history.clone(),
                msg,
            ));
        }

        let current_ignored = match collect_ignored_protected_digests_with_policy(
            self.canon_workspace,
            &orch_policy,
        ) {
            Ok(c) => c,
            Err((code, msg)) => {
                return Err(self.abort_tamper(
                    code,
                    attempt,
                    last_tree_oid.clone(),
                    vec![msg.clone()],
                    attempt_history.clone(),
                    msg,
                ));
            }
        };
        let ignored_tampered = diff_ignored_baseline(self.ignored_baseline, &current_ignored);
        if !ignored_tampered.is_empty() {
            let phase_label = if is_post_test_phase {
                "protected gitignored/scratch/git files touched during `--test-cmd`"
            } else {
                "protected gitignored/scratch files touched"
            };
            let msg = format!(
                "POLICY_TAMPER_DETECTED (origin_trace_id={}): {phase_label}: {}",
                self.trace_id,
                ignored_tampered.join(", ")
            );
            return Err(self.abort_tamper(
                POLICY_TAMPER_DETECTED,
                attempt,
                last_tree_oid.clone(),
                ignored_tampered,
                attempt_history.clone(),
                msg,
            ));
        }

        let snap_tree_oid = match snapshot_working_tree_to_oid(self.canon_workspace) {
            Ok(t) => t,
            Err((code, msg)) => {
                return Err(self.abort_simple(
                    "SNAPSHOT_ERROR",
                    code,
                    attempt,
                    last_tree_oid.clone(),
                    attempt_history.clone(),
                    msg,
                ));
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
            let safe_msg = self.secret_sanitizer.redact_secrets_in_text(&msg);
            attempt_history.push(OrchestrateAttemptRecord {
                attempt,
                runner_exit_code: sub_exit_code,
                snapshot_tree_oid: snap_tree_oid.clone(),
                ci_exit_code: POLICY_TAMPER_DETECTED,
                test_exit_code: test_exit_opt,
                outcome: "POLICY_TAMPER_DETECTED".to_string(),
                feedback_summary: safe_msg.clone(),
            });
            return Err(self.abort_tamper(
                POLICY_TAMPER_DETECTED,
                attempt,
                Some(snap_tree_oid),
                ci_report.tampered_paths,
                attempt_history.clone(),
                safe_msg,
            ));
        }

        // Subagent quarantine (`ADR-0011` §3): subagents may NEVER modify custom `protected_paths_tier2a`
        // (even when `ci_block_custom_tier2a == false`) or `.github/**` (even if relaxed for human CI).
        let mut subagent_protected_hits = ci_report.custom_tier2a_audit_paths.clone();
        match collect_diff_orchestrate_protected_paths(
            self.canon_workspace,
            self.task_base_oid,
            &snap_tree_oid,
            &orch_policy,
        ) {
            Ok(extra) => {
                for p in extra {
                    if !subagent_protected_hits.contains(&p) {
                        subagent_protected_hits.push(p);
                    }
                }
            }
            Err((code, msg)) => {
                return Err(self.abort_simple(
                    "SNAPSHOT_ERROR",
                    code,
                    attempt,
                    Some(snap_tree_oid),
                    attempt_history.clone(),
                    msg,
                ));
            }
        }
        if !subagent_protected_hits.is_empty() {
            subagent_protected_hits.sort();
            let msg = format!(
                "POLICY_TAMPER_DETECTED (origin_trace_id={}): subagent modified protected orchestrate/custom-Tier-2A path(s): [{}]",
                self.trace_id,
                subagent_protected_hits.join(", ")
            );
            let safe_msg = self.secret_sanitizer.redact_secrets_in_text(&msg);
            attempt_history.push(OrchestrateAttemptRecord {
                attempt,
                runner_exit_code: sub_exit_code,
                snapshot_tree_oid: snap_tree_oid.clone(),
                ci_exit_code: POLICY_TAMPER_DETECTED,
                test_exit_code: test_exit_opt,
                outcome: "POLICY_TAMPER_DETECTED".to_string(),
                feedback_summary: safe_msg.clone(),
            });
            return Err(self.abort_tamper(
                POLICY_TAMPER_DETECTED,
                attempt,
                Some(snap_tree_oid),
                subagent_protected_hits,
                attempt_history.clone(),
                safe_msg,
            ));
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
            let msg = self.secret_sanitizer.redact_secrets_in_text(&format!(
                "STATE=HITL_BYPASS_REVIEW origin_trace_id={}: {phase} requires human review ({})",
                self.trace_id,
                hits.join(" | ")
            ));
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
            return Err(self.abort(
                "HITL_BYPASS_REVIEW",
                HITL_BYPASS_REVIEW,
                attempt,
                Some(snap_tree_oid),
                Vec::new(),
                hits,
                attempt_history.clone(),
                sym,
                msg,
            ));
        }

        if ci_report.exit_code == CORTEX_ERR_SHALLOW_REPO {
            let msg = ci_report
                .error_message
                .clone()
                .unwrap_or_else(|| "CORTEX_ERR_SHALLOW_REPO".to_string());
            return Err(self.abort_simple(
                "CORTEX_ERR_SHALLOW_REPO",
                CORTEX_ERR_SHALLOW_REPO,
                attempt,
                Some(snap_tree_oid),
                attempt_history.clone(),
                msg,
            ));
        }

        Ok((snap_tree_oid, ci_report))
    }
}
