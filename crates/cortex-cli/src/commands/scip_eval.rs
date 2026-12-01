//! `cortex ci-check`, `cortex orchestrate`, and `cortex eval` CLI handlers.

#![forbid(unsafe_code)]

pub use super::scip_critic_cmd::{run_critic_cli, run_scip_cli};

use super::common::{resolve_home_dir_opt, resolve_workspace_or_cwd};
use crate::ci_check::{execute_ci_check, CiCheckOptions};
use crate::cli::{CiCheckArgs, EvalArgs, OrchestrateArgs};
use crate::eval_cmd::run_full_evaluation_with_embedder_mode;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::orchestrate::{execute_orchestrate, OrchestrateOptions};
use crate::runtime_init::{verify_in_process_ast_engine, SubcommandLazyResource};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn resolve_strict_orchestrate_cortex_home(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(ch));
    }
    if let Some(home) = resolve_home_dir_opt() {
        return Ok(home.join(".cortex"));
    }
    Err("neither `--cortex-home`, `CORTEX_HOME`, nor `HOME` is set (refusing `/tmp` fallback)".to_string())
}

pub fn run_orchestrate_cli(args: OrchestrateArgs) -> ExitCode {
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex orchestrate")
    {
        if args.json {
            println!(
                "{}",
                serde_json::json!({
                    "state": "POLICY_TAMPER_DETECTED",
                    "exit_code": CanonicalExitCode::PolicyTamperDetected as u8,
                    "error_message": msg,
                })
            );
        }
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let cortex_home = match resolve_strict_orchestrate_cortex_home(args.cortex_home) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let report = execute_orchestrate(&OrchestrateOptions {
        workspace: ws,
        cortex_home,
        runner: args.runner,
        cmd: args.cmd,
        base: args.base,
        worktree: args.worktree,
        from_sarif: args.from_sarif,
        resume_trace_id: args.resume,
        redact_secrets: args.redact_secrets,
        allow_secret_env: args.allow_secret_env,
        base_scip: args.base_scip,
        head_scip: args.head_scip,
        max_retries: args.max_retries,
        test_cmd: args.test_cmd,
        srt_bin: args.srt_bin,
        container_use_bin: args.container_use_bin,
        srt_settings_override: args.srt_settings,
        origin_trace_id: args.origin_trace_id,
        db_path: args.db,
        candidate_utterances: args.candidate_utterances,
        candidate_lang: args.lang,
        json: args.json,
    });
    if args.json {
        if let Ok(s) = serde_json::to_string_pretty(&report) {
            println!("{s}");
        }
        if report.exit_code != EXIT_OK
            && let Some(ref msg) = report.error_message
        {
            eprintln!("{msg}");
        }
    } else if report.exit_code == EXIT_OK {
        println!(
            "STATE=VERIFIED_READY origin_trace_id={} attempts={} tree={}",
            report.origin_trace_id,
            report.attempts_used,
            report.final_tree_oid.as_deref().unwrap_or("none")
        );
    } else if let Some(ref msg) = report.error_message {
        eprintln!("{msg}");
    }
    ExitCode::from(report.exit_code)
}

pub fn run_ci_check_cli(args: CiCheckArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Err(err) = verify_in_process_ast_engine() {
        eprintln!("in-process AST engine error: {err}");
        return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
    }
    let report = execute_ci_check(&CiCheckOptions {
        workspace: ws,
        tier: args.tier,
        base: args.base,
        head: args.head,
        head_tree: args.head_tree,
        policy_dir: args.policy_dir,
        rename_map: args.rename_map,
        max_fanout_files: args.max_fanout_files,
        min_ast_nodes: args.min_ast_nodes,
        min_normalized_tokens: args.min_normalized_tokens,
        base_scip: args.base_scip,
        base_scip_shards: args.base_scip_shards,
        head_scip: args.head_scip,
        head_scip_shards: args.head_scip_shards,
        no_ignore: args.no_ignore,
        policy_approved: args.policy_approved,
        suppression_approved: args.suppression_approved,
        sarif_out: args.sarif_out,
        ci_ephemeral: args.ci_ephemeral,
        offline: args.offline,
        skip_worktree_ignored_probe: args.skip_worktree_ignored_probe,
        json: args.json,
        heavy_inits: heavy_gate.init_call_count(),
    });
    for warn in &report.policy_warnings {
        eprintln!("WARNING: {warn}");
    }
    for audit_path in &report.custom_tier2a_audit_paths {
        eprintln!("AUDIT [CORTEX-CUSTOM-TIER2A-AUDIT]: custom Tier-2A protected path modified: {audit_path}");
    }
    for warn in &report.provisional_quarantine_warnings {
        eprintln!("WARNING: {warn}");
    }
    for mv in &report.moved_symbol_candidates {
        eprintln!("WARNING: {}", mv.warning_message);
    }
    if args.json {
        if let Ok(s) = serde_json::to_string_pretty(&report) {
            println!("{s}");
        }
    } else if report.exit_code == EXIT_OK {
        println!(
            "cortex ci-check: OK (tier={}, rules={}, changed_files={}, exempted_renames={}, moved_candidates={}, heavy_inits={})",
            report.tier,
            report.rules_loaded,
            report.changed_files_count,
            report.tier1_exempted_legacy_count,
            report.moved_symbol_candidates.len(),
            report.heavy_inits
        );
    } else {
        if let Some(ref msg) = report.error_message {
            eprintln!("{msg}");
        }
        for v in &report.tier1_blocking_violations {
            eprintln!("  - [{} / {}] {}:{}:{}: {}", v.rule_id, v.severity, v.file_path, v.start_line, v.start_col, v.message);
        }
        for sv in &report.tier2_blocking_violations {
            eprintln!("  - [{} / {}] {}:{}: {}", sv.rule_id, sv.severity, sv.entrypoint_file, sv.entrypoint_line, sv.message);
        }
    }
    ExitCode::from(report.exit_code)
}

pub(crate) fn classify_runtime_artifact_exit_code(
    err: &str,
    default_code: CanonicalExitCode,
) -> CanonicalExitCode {
    if err.contains("CORTEX_ERR_CHECKSUM_MISMATCH") {
        CanonicalExitCode::ChecksumMismatch
    } else if err.contains("POLICY_TAMPER_DETECTED") {
        CanonicalExitCode::PolicyTamperDetected
    } else {
        default_code
    }
}

pub fn run_eval_cli(args: EvalArgs) -> ExitCode {
    let mode = match crate::neural_embed::resolve_embedder_selection_mode(args.embedder) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("cortex eval error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let pr_opt = (args.pr_corpus.exists() || fs::symlink_metadata(&args.pr_corpus).is_ok())
        .then_some(args.pr_corpus.as_path());
    match run_full_evaluation_with_embedder_mode(
        &args.ugate_corpus,
        &args.recall_corpus,
        pr_opt,
        mode,
    ) {
        Ok(report) => {
            if args.json {
                if let Ok(s) = serde_json::to_string_pretty(&report) {
                    println!("{s}");
                }
            } else {
                println!(
                    "cortex eval: embedder={} (model_id={}, p50={:.3}ms, p95={:.3}ms) | U-Gate(n={}, FP={:.2}%, FN={:.2}%) | Recall(n={}, MRR@5={:.4}, Recall@5={:.4}) -> {}",
                    report.embedder_kind,
                    report.model_id,
                    report.embed_latency_ms_p50,
                    report.embed_latency_ms_p95,
                    report.ugate.total_cases,
                    report.ugate.fp_rate * 100.0,
                    report.ugate.fn_rate * 100.0,
                    report.recall.total_queries,
                    report.recall.mrr_at_5,
                    report.recall.recall_at_5,
                    if report.all_gates_passed { "PASS" } else { "FAIL" }
                );
            }
            if report.all_gates_passed {
                ExitCode::from(EXIT_OK)
            } else {
                for f in &report.failures {
                    eprintln!("EVAL GATE FAILURE: {f}");
                }
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        }
        Err(e) => {
            eprintln!("cortex eval failed: {e}");
            ExitCode::from(classify_runtime_artifact_exit_code(
                &e,
                CanonicalExitCode::ShallowRepoOrUsage,
            ))
        }
    }
}
