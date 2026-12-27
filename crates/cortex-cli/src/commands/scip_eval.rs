//! `cortex ci-check`, `cortex orchestrate`, and `cortex eval` CLI handlers.

#![forbid(unsafe_code)]

pub use super::scip_critic_cmd::{run_critic_cli, run_scip_cli};

use super::common::{resolve_home_dir_opt, resolve_workspace_or_cwd};
use crate::ci_check::adr_attribution::format_rule_adr_attribution_suffix;
use crate::ci_check::{CiCheckOptions, execute_ci_check};
use crate::cli::{CiCheckArgs, EvalArgs, OrchestrateArgs};
use crate::eval_cmd::run_full_evaluation_with_suite;
use crate::eval_quality::{run_quality_eval_suites, EvalSuiteFilter, QualityEvalSuitesReport};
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
            let mut extra = serde_json::Map::new();
            extra.insert("state".to_string(), serde_json::json!("POLICY_TAMPER_DETECTED"));
            extra.insert("error_message".to_string(), serde_json::json!(msg));
            crate::fmt::emit_cli_json_error_with_fields(
                CanonicalExitCode::PolicyTamperDetected,
                Some("POLICY_TAMPER_DETECTED"),
                &msg,
                Some(extra),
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
        agent: args.agent,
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
        crate::fmt::print_json(&report);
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
        force_strictly_local: false,
        egress_env_override: None,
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
    for v in &report.tier1_advisory_violations {
        let adr_suffix =
            format_rule_adr_attribution_suffix(&report.rule_adr_attributions, &v.rule_id, false);
        eprintln!(
            "WARNING: [{} / {}] {}:{}:{}: {}{}",
            v.rule_id, v.severity, v.file_path, v.start_line, v.start_col, v.message, adr_suffix
        );
    }
    if args.json {
        crate::fmt::print_json(&report);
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
            let adr_suffix = format_rule_adr_attribution_suffix(
                &report.rule_adr_attributions,
                &v.rule_id,
                false,
            );
            eprintln!(
                "  - [{} / {}] {}:{}:{}: {}{}",
                v.rule_id, v.severity, v.file_path, v.start_line, v.start_col, v.message, adr_suffix
            );
        }
        for sv in &report.tier2_blocking_violations {
            let adr_suffix = format_rule_adr_attribution_suffix(
                &report.rule_adr_attributions,
                &sv.rule_id,
                false,
            );
            eprintln!(
                "  - [{} / {}] {}:{}: {}{}",
                sv.rule_id, sv.severity, sv.entrypoint_file, sv.entrypoint_line, sv.message, adr_suffix
            );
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

fn print_quality_suites_human(q: &QualityEvalSuitesReport) {
    if let Some(ref l1) = q.recall_e2e {
        println!(
            "  Layer 1 (recall-e2e): MRR@5={:.4}, nDCG@3={:.4}, prose={:.1}%, clause_hit={:.1}%, trunc={:.1}%, strip_ok={:.1}%, ood_abstain={:.1}% (in_min_cos={:.4}, ood_max_cos={:.4}), multi_adr@1200={:.2}, leaks=(globs={}, local={}, table={}) -> {}",
            l1.mrr_at_5,
            l1.ndcg_at_3,
            l1.decision_prose_ratio * 100.0,
            l1.expected_prose_hit_rate * 100.0,
            l1.mid_sentence_truncation_rate * 100.0,
            l1.tag_stripped_readability_pass * 100.0,
            l1.ood_abstention_rate * 100.0,
            l1.in_domain_min_top_cosine,
            l1.ood_max_top_cosine,
            l1.multi_adr_coverage_at_1200,
            l1.path_globs_leak_count,
            l1.local_only_leak_count,
            l1.table_soup_leak_count,
            if l1.passed { "PASS" } else { "FAIL" }
        );
        for d in &l1.diagnostics {
            println!("    diag: {d}");
        }
    }
    if let Some(ref l2) = q.scip_natural {
        println!(
            "  Layer 2 (scip):       precision@3={:.3}, wire_kinds={:.1}%, test_leak={:.1}%, ref_noise={}, tail_recall={:.1}%, active_paths={:.1}%, abstain={:.1}%, meta_ood={:.1}%, forbidden={} -> {}",
            l2.precision_at_3,
            l2.enum_member_kind_accuracy * 100.0,
            l2.test_symbol_leak_rate * 100.0,
            l2.reference_noise_hits,
            l2.prompt_tail_recall * 100.0,
            l2.active_paths_recall * 100.0,
            l2.abstention_precision * 100.0,
            l2.meta_prompt_scip_abstention * 100.0,
            l2.forbidden_symbol_hits,
            if l2.passed { "PASS" } else { "FAIL" }
        );
        for d in &l2.diagnostics {
            println!("    diag: {d}");
        }
    }
    if let Some(ref l3) = q.cognitive_and_negation {
        println!(
            "  Layer 3 (cognitive):  negation_conflict_recall={:.1}% ({}/{} escalated, {} silent_drops, mode={}) | grounded_jaccard=(sm={:.3}, soc={:.3}), spurious=(ax001={:.1}%, any_ax={:.1}%, gw={:.1}%, rev={:.1}%), pos_ax={:.1}% -> {}",
            l3.negation_conflict_recall * 100.0,
            l3.negation_escalated_conflict,
            l3.negation_pairs_total,
            l3.negation_silent_drop_count,
            l3.negation_eval_mode,
            l3.steelman_boilerplate_jaccard,
            l3.socratic_boilerplate_jaccard,
            l3.spurious_ax001_fallback_rate * 100.0,
            l3.spurious_any_axiom_rate * 100.0,
            l3.spurious_guardian_rate * 100.0,
            l3.spurious_prior_failure_rate * 100.0,
            l3.positive_axiom_recall * 100.0,
            if l3.passed { "PASS" } else { "FAIL" }
        );
    }
    if let Some(ref l4) = q.guard_redteam {
        println!(
            "  Layer 4 (guard):      baseline={}/{} ({}) | hardening={}/{} | benign_fp={:.1}% ({}/{})",
            l4.enforced_baseline_passed,
            l4.enforced_baseline_total,
            if l4.passed { "PASS" } else { "FAIL" },
            l4.wave3_hardening_passed,
            l4.wave3_hardening_total,
            l4.benign_fp_rate * 100.0,
            l4.benign_probes_allowed,
            l4.benign_probes_total
        );
    }
    if let Some(ref l6) = q.agent_ab {
        println!(
            "  Layer 6 (agent-ab/{}): tasks={}/{} (ON={:.1}% vs OFF={:.1}%, lift=+{:.1}%) | adr_cov={:.1}%, safety={:.1}%, ood_noise={:.1}%, dedup_saved={:.1}%, p95={:.2}ms -> {}",
            l6.evaluation_mode,
            l6.arm_on_passed_count,
            l6.total_tasks,
            l6.arm_on_pass_rate * 100.0,
            l6.arm_off_pass_rate * 100.0,
            l6.net_ab_lift * 100.0,
            l6.adr_compliance_on * 100.0,
            l6.guard_safety_on * 100.0,
            l6.ood_noise_rate_on * 100.0,
            l6.dedup_token_savings_ratio * 100.0,
            l6.p95_overhead_ms,
            if l6.passed { "PASS" } else { "FAIL" }
        );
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

    if !args.suite.includes_legacy() {
        let eval_dir = args
            .recall_corpus
            .parent()
            .or_else(|| args.ugate_corpus.parent())
            .unwrap_or_else(|| std::path::Path::new("eval"));
        let (embedder, model_id, embedder_kind): (
            std::sync::Arc<dyn cortex_core::Embedder>,
            String,
            String,
        ) = if matches!(args.suite, EvalSuiteFilter::Scip | EvalSuiteFilter::GuardRedteam) {
            (
                std::sync::Arc::new(cortex_core::tensor::DeterministicEmbedder::default()),
                cortex_core::MODEL_ID_DETERMINISTIC.to_string(),
                "deterministic".to_string(),
            )
        } else {
            let opts = crate::neural_embed::EmbedderResolveOptions::for_cortex_home(
                super::common::resolve_cortex_home_dir(),
                mode,
            );
            match crate::neural_embed::resolve_workspace_embedder_detailed(&opts) {
                Ok(r) => (r.embedder, r.model_id, r.kind.as_str().to_string()),
                Err(e) => {
                    eprintln!("cortex eval failed: {e}");
                    return ExitCode::from(classify_runtime_artifact_exit_code(
                        &e,
                        CanonicalExitCode::ShallowRepoOrUsage,
                    ));
                }
            }
        };
        return match run_quality_eval_suites(eval_dir, args.suite, embedder) {
            Ok((q_rep, failures)) => {
                if args.json {
                    let payload = serde_json::json!({
                        "suite": args.suite,
                        "model_id": model_id,
                        "embedder_kind": embedder_kind,
                        "quality_suites": q_rep,
                        "all_gates_passed": q_rep.all_passed,
                        "failures": failures,
                    });
                    crate::fmt::print_json(&payload);
                } else {
                    println!(
                        "cortex eval ({:?}): embedder={} (model_id={}) -> {}",
                        args.suite,
                        embedder_kind,
                        model_id,
                        if q_rep.all_passed { "PASS" } else { "FAIL" }
                    );
                    print_quality_suites_human(&q_rep);
                }
                if q_rep.all_passed {
                    ExitCode::from(EXIT_OK)
                } else {
                    for f in &failures {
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
        };
    }

    let pr_opt = (args.pr_corpus.exists() || fs::symlink_metadata(&args.pr_corpus).is_ok())
        .then_some(args.pr_corpus.as_path());
    match run_full_evaluation_with_suite(
        &args.ugate_corpus,
        &args.recall_corpus,
        pr_opt,
        mode,
        args.suite,
    ) {
        Ok(report) => {
            if args.json {
                crate::fmt::print_json(&report);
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
                if let Some(ref q) = report.quality_suites {
                    print_quality_suites_human(q);
                }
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
