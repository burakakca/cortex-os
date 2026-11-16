#![forbid(unsafe_code)]

use clap::Parser;
use cortex_cli::adr::stamp_staged_adr_files;
use cortex_cli::bootstrap::generate_bootstrap_packages;
use cortex_cli::calibrate::{
    build_constitution_from_choices, default_dilemma_choices, parse_dilemma_answers,
    prompt_interactive_dilemmas, write_constitution_yaml,
};
use cortex_cli::ci_check::{CiCheckOptions, execute_ci_check};
use cortex_cli::cli::{
    AdrSubcommand, ApproveArgs, BootstrapArgs, CalibrateArgs, CiCheckArgs, Cli, Commands,
    CriticArgs, DecideArgs, EvalArgs, HookAgyArgs, HookAgyEvent, HookClaudeArgs, HookClaudeEvent,
    HookCursorArgs, HookCursorEvent, HookGeminiArgs, HookGeminiEvent, IngestHookArgs, McpStdioArgs,
    OrchestrateArgs, RecallArgs, ScipArgs, ScipSubcommand, ServeArgs, StatusArgs,
    SynthesizeRuleArgs, ToolchainSubcommand,
};
use cortex_cli::doctor::{DoctorOptions, execute_doctor_checks};
use cortex_cli::eval_cmd::run_full_evaluation;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use cortex_cli::hook_agy::{
    decide_stop_action_with_details, effective_hook_workspace, evaluate_pre_tool_use_payload,
    extract_transcript_utterances, format_pre_invocation_output,
    open_verified_antigravity_transcript, read_bounded_transcript_delta, run_hook_agy_self_test,
    snapshot_working_tree_tier1_violation_details,
};
use cortex_cli::hook_claude::{
    effective_claude_workspace, evaluate_claude_pre_tool_use_json,
    format_claude_stop_output_with_details, format_user_prompt_submit_output,
    run_hook_claude_self_test,
};
use cortex_cli::hook_cursor::{
    effective_cursor_workspace, evaluate_cursor_before_shell_json, extract_cursor_workspace_roots,
    format_cursor_stop_output_with_details, run_hook_cursor_self_test,
};
use cortex_cli::hook_gemini::{
    decide_after_agent_action_with_details, effective_gemini_workspace,
    evaluate_before_tool_payload, format_before_agent_output, open_verified_gemini_transcript,
    run_hook_gemini_self_test,
};
use cortex_cli::ipc::{
    ensure_ws_cap_token_at_path, resolve_client_egress_mode, resolve_default_socket_path,
    workspace_namespace_from_token_path, ClientConnectOptions, IngestTranscriptRequest, IpcClient,
    RunScipRequest,
};
use cortex_cli::mcp_stdio::{run_mcp_stdio_loop, McpBridgeConfig};
use cortex_cli::orchestrate::{OrchestrateOptions, execute_orchestrate};
use cortex_cli::rule_synth_gate::{
    BlindSynthesisBundleEnvelope, DualAgentRuleBundle, collect_clean_corpus_files_nofollow,
    execute_blind_rule_synthesis_gate, validate_and_stage_rule_bundle,
};
use cortex_cli::runtime_init::{
    active_quant_profile_id, build_tokio_runtime, init_cortex_runtimes,
    verify_in_process_ast_engine, CommandInitPolicy, SubcommandLazyResource,
};
use cortex_cli::scip_runner::{
    DEFAULT_DEBOUNCE_WINDOW, DEFAULT_SCIP_TIMEOUT, ScipPipelineContext, WorkspaceScipCoordinator,
    materialize_trusted_sandbox_assets, resolve_git_head_sha, run_full_scip_pipeline,
    verify_scip_regular_file_within_root,
};
use cortex_cli::serve::{monotonic_iso8601_after, monotonic_iso8601_utc};
use cortex_core::ipc_auth::{
    ensure_ws_cap_token, resolve_cortex_git_token_path, validate_scip_relative_path,
};
use cortex_core::{
    BlindAdversarialTestSuite, CortexEngine, CriticFinding, CriticPackError, HumanDecideRequest,
    IndexedNode, IngestOrigin, NodeType, ProducerRuleDraft, Reversibility,
    SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES, Sensitivity,
    load_packs_from_dir_nofollow,
};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

fn resolve_workspace_or_cwd(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    match explicit {
        Some(p) => Ok(p),
        None => std::env::current_dir().map_err(|e| format!("failed to read current_dir: {e}")),
    }
}

fn resolve_home_dir_opt() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

fn resolve_cortex_home_dir() -> PathBuf {
    if let Some(ch) = std::env::var_os("CORTEX_HOME") {
        if !ch.is_empty() {
            return PathBuf::from(ch);
        }
    }
    if let Some(home) = resolve_home_dir_opt() {
        return home.join(".cortex");
    }
    PathBuf::from("/tmp/.cortex")
}

fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    if !dir.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

fn check_not_shallow_repo(workspace: &Path) -> Result<(), CanonicalExitCode> {
    if workspace.join(".git").join("shallow").exists() {
        eprintln!(
            "{}: shallow repository detected (.git/shallow present); run `git fetch --unshallow`",
            CanonicalExitCode::ShallowRepoOrUsage.symbol()
        );
        return Err(CanonicalExitCode::ShallowRepoOrUsage);
    }
    Ok(())
}

fn resolve_workspace_namespace(workspace: &Path, explicit_ns: Option<&str>) -> String {
    if let Some(ns) = explicit_ns.map(str::trim).filter(|s| !s.is_empty()) {
        return ns.to_string();
    }
    if let Ok((_canon_root, token_path)) = resolve_cortex_git_token_path(workspace) {
        let _ = ensure_ws_cap_token_at_path(&token_path);
        if let Ok(bound) = workspace_namespace_from_token_path(&token_path) {
            return bound;
        }
    }
    let canon = fs::canonicalize(workspace).unwrap_or_else(|_| workspace.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-ws-fallback-v3.3:");
    hasher.update(canon.to_string_lossy().as_bytes());
    let hex = hasher.finalize().to_hex();
    format!("ws:{}", &hex.as_str()[..32])
}

fn open_local_cli_engine(explicit_db: Option<PathBuf>) -> Result<CortexEngine, String> {
    open_local_cli_engine_with_code_db(explicit_db, None)
}

fn open_local_cli_engine_with_code_db(
    explicit_db: Option<PathBuf>,
    explicit_code_db: Option<PathBuf>,
) -> Result<CortexEngine, String> {
    let db_path = match explicit_db {
        Some(p) => {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = ensure_private_dir(parent);
                }
            }
            p
        }
        None => {
            let home = resolve_cortex_home_dir();
            ensure_private_dir(&home)
                .map_err(|e| format!("failed creating {}: {e}", home.display()))?;
            home.join("cortex.sqlite")
        }
    };
    let parent_dir = db_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_cortex_home_dir);
    let code_db_path = match explicit_code_db {
        Some(cp) => {
            if let Some(parent) = cp.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = ensure_private_dir(parent);
                }
            }
            cp
        }
        None => parent_dir.join("cortex_code.sqlite"),
    };
    let snap_path = parent_dir.join("snapshot.bin");
    let snap_key_path = parent_dir.join("snapshot.key");

    CortexEngine::open(
        &db_path,
        Some(&code_db_path),
        Some(&snap_path),
        Some(&snap_key_path),
        4,
    )
    .map_err(|e| format!("failed opening CortexEngine at {}: {e}", db_path.display()))
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let kind = e.kind();
            let _ = e.print();
            return match kind {
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => {
                    ExitCode::from(EXIT_OK)
                }
                _ => ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            };
        }
    };

    if cli.version {
        if cli.ast_grep {
            match verify_in_process_ast_engine() {
                Ok(matches) => {
                    println!(
                        "cortex {} (build={}, schema={}, profile={}, ast-grep-core=in-process-ok, smoke_matches={})",
                        cortex_cli::CORTEX_CLI_VERSION,
                        cortex_cli::CORTEX_BUILD_VERSION,
                        cortex_core::CORTEX_SCHEMA_VERSION,
                        active_quant_profile_id(),
                        matches
                    );
                    return ExitCode::from(EXIT_OK);
                }
                Err(err) => {
                    eprintln!("ast-grep in-process verification failed: {err}");
                    return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
                }
            }
        }
        println!(
            "cortex {} (build={}, schema={}, profile={})",
            cortex_cli::CORTEX_CLI_VERSION,
            cortex_cli::CORTEX_BUILD_VERSION,
            cortex_core::CORTEX_SCHEMA_VERSION,
            active_quant_profile_id()
        );
        return ExitCode::from(EXIT_OK);
    }

    let Some(command) = cli.command else {
        println!(
            "cortex {} (build={}, schema={}, profile={}) — run `cortex --help` for usage",
            cortex_cli::CORTEX_CLI_VERSION,
            cortex_cli::CORTEX_BUILD_VERSION,
            cortex_core::CORTEX_SCHEMA_VERSION,
            active_quant_profile_id()
        );
        return ExitCode::from(EXIT_OK);
    };

    let init_policy = command.init_policy();
    // Subcommand-gated lazy resource guard: stateless commands (`ci-check`, `doctor`,
    // `mcp-stdio`, `calibrate`, `adr`, `hook-agy pre-tool-use`) touch `0` models and `0` SQLite pools.
    let heavy_gate: SubcommandLazyResource<()> = SubcommandLazyResource::new(init_policy);

    match command {
        Commands::Doctor(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let ws = match resolve_workspace_or_cwd(args.workspace) {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            };
            let cortex_home = args.cortex_home.unwrap_or_else(resolve_cortex_home_dir);
            let report = execute_doctor_checks(&DoctorOptions {
                workspace: ws,
                cortex_home,
                socket_override: args.socket,
                heavy_inits: heavy_gate.init_call_count(),
            });
            if args.json {
                if let Ok(compact) = serde_json::to_string(&report) {
                    println!("{compact}");
                }
                if report.exit_code != EXIT_OK {
                    if let Some(ref msg) = report.error_message {
                        eprintln!("{msg}");
                    }
                }
            } else {
                for chk in &report.checks {
                    println!(
                        "[{}] {} ({}): {}",
                        chk.id, chk.title, chk.status, chk.detail
                    );
                    if let Some(ref rem) = chk.remediation {
                        eprintln!("  remediation: {rem}");
                    }
                }
                if report.exit_code == EXIT_OK {
                    println!(
                        "cortex doctor: OK (version={}, schema={}, profile={}, ast-grep={}, default_egress={}, doc08_agy_plugin={}, doc08_gemini_cli={}, heavy_inits={})",
                        report.version,
                        report.schema_version,
                        report.profile,
                        report.ast_grep,
                        report.fail_closed_egress,
                        report.doc08_antigravity_plugin,
                        report.doc08_gemini_cli,
                        report.heavy_inits
                    );
                } else if let Some(ref msg) = report.error_message {
                    eprintln!("cortex doctor: FAILED — {msg}");
                }
            }
            ExitCode::from(report.exit_code)
        }
        Commands::CiCheck(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            run_ci_check_cli(args, &heavy_gate)
        }
        Commands::SynthesizeRule(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            run_synthesize_rule_cli(args, &heavy_gate)
        }
        Commands::HookAgy(args) => run_hook_agy_cli(args, &heavy_gate),
        Commands::HookGemini(args) => run_hook_gemini_cli(args, &heavy_gate),
        Commands::HookClaude(args) => run_hook_claude_cli(args, &heavy_gate),
        Commands::HookCursor(args) => run_hook_cursor_cli(args, &heavy_gate),
        Commands::McpStdio(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            run_mcp_stdio_cli(args, &heavy_gate)
        }
        Commands::Calibrate(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            run_calibrate_cli(args)
        }
        Commands::Bootstrap(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_bootstrap_cli(args)
        }
        Commands::Decide(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_decide_cli(args)
        }
        Commands::Approve(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_approve_cli(args)
        }
        Commands::Adr(adr_args) => match adr_args.action {
            AdrSubcommand::Stamp {
                staged,
                workspace,
                db,
            } => run_adr_stamp_cli(staged, workspace, db),
        },
        Commands::IngestHook(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_ingest_hook_cli(args)
        }
        Commands::Eval(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_eval_cli(args)
        }
        Commands::Serve(args) => {
            if let Err(e) = heavy_gate.get_or_try_init(|| init_cortex_runtimes(args.workers)) {
                eprintln!("runtime initialization failed: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
            run_serve_cli(args)
        }
        Commands::Recall(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_recall_cli(args)
        }
        Commands::Status(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_status_cli(args)
        }
        Commands::Scip(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_scip_cli(args)
        }
        Commands::Critic(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_critic_cli(args)
        }
        Commands::Orchestrate(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            run_orchestrate_cli(args)
        }
        Commands::Toolchain(tc) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            match tc.action {
                ToolchainSubcommand::Install {
                    tool,
                    all,
                    lockfile,
                    platform,
                    archive,
                    dest_root,
                    json,
                } => {
                    let target_tools: Vec<String> = match (tool, all) {
                        (Some(t), false) => vec![t],
                        (None, true) => {
                            match cortex_cli::toolchain::load_toolchain_lockfile(&lockfile) {
                                Ok(lock) => lock.tools.keys().cloned().collect(),
                                Err(err) => {
                                    eprintln!("{err}");
                                    return ExitCode::from(err.exit_code());
                                }
                            }
                        }
                        _ => {
                            eprintln!(
                                "cortex toolchain install requires `<tool>` or `--all` (not both)"
                            );
                            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                        }
                    };
                    let mut receipts = Vec::new();
                    for t_name in target_tools {
                        let opts = cortex_cli::toolchain::ToolchainInstallOptions {
                            tool: t_name,
                            lockfile_path: lockfile.clone(),
                            platform_override: platform.clone(),
                            archive_override: archive.clone(),
                            dest_root_override: dest_root.clone(),
                        };
                        match cortex_cli::toolchain::install_toolchain_artifact(&opts) {
                            Ok(receipt) => receipts.push(receipt),
                            Err(err) => {
                                eprintln!("{err}");
                                return ExitCode::from(err.exit_code());
                            }
                        }
                    }
                    if json {
                        if receipts.len() == 1 {
                            if let Ok(s) = serde_json::to_string_pretty(&receipts[0]) {
                                println!("{s}");
                            }
                        } else if let Ok(s) = serde_json::to_string_pretty(&receipts) {
                            println!("{s}");
                        }
                    } else {
                        for receipt in &receipts {
                            println!(
                                "OK: Verified {} v{} ({}) sha256={} into {}",
                                receipt.tool,
                                receipt.version,
                                receipt.platform,
                                receipt.sha256,
                                receipt.installed_dir.display()
                            );
                        }
                    }
                    ExitCode::from(EXIT_OK)
                }
            }
        }
    }
}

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

fn run_orchestrate_cli(args: OrchestrateArgs) -> ExitCode {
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
        if report.exit_code != EXIT_OK {
            if let Some(ref msg) = report.error_message {
                eprintln!("{msg}");
            }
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

fn run_ci_check_cli(args: CiCheckArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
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

    let opts = CiCheckOptions {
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
        head_scip: args.head_scip,
        no_ignore: args.no_ignore,
        policy_approved: args.policy_approved,
        suppression_approved: args.suppression_approved,
        sarif_out: args.sarif_out,
        ci_ephemeral: args.ci_ephemeral,
        offline: args.offline,
        skip_worktree_ignored_probe: args.skip_worktree_ignored_probe,
        json: args.json,
        heavy_inits: heavy_gate.init_call_count(),
    };

    let report = execute_ci_check(&opts);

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
            eprintln!(
                "  - [{} / {}] {}:{}:{}: {}",
                v.rule_id, v.severity, v.file_path, v.start_line, v.start_col, v.message
            );
        }
        for sv in &report.tier2_blocking_violations {
            eprintln!(
                "  - [{} / {}] {}:{}: {}",
                sv.rule_id, sv.severity, sv.entrypoint_file, sv.entrypoint_line, sv.message
            );
        }
    }

    ExitCode::from(report.exit_code)
}

fn read_nofollow_utf8_with_tamper_code(path: &Path, max_bytes: u64) -> Result<String, (ExitCode, String)> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked input `{}`",
                    path.display()
                ),
            ));
        }
    }
    read_nofollow_utf8_bounded(path, max_bytes).map_err(|e| {
        if e.contains("Symbolic link loop")
            || e.contains("Too many levels of symbolic links")
            || e.contains("not a regular file")
            || e.contains("Permission denied")
        {
            (
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!("POLICY_TAMPER_DETECTED: {e}"),
            )
        } else {
            (ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage), e)
        }
    })
}

fn run_synthesize_rule_cli(
    args: SynthesizeRuleArgs,
    heavy_gate: &SubcommandLazyResource<()>,
) -> ExitCode {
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

    let bundle_path_opt = args.bundle.or(args.bundle_pos);
    let (draft, suite) = if let Some(ref bp) = bundle_path_opt {
        let raw = match read_nofollow_utf8_with_tamper_code(bp, 2 * 1024 * 1024) {
            Ok(s) => s,
            Err((code, msg)) => {
                eprintln!("cortex synthesize-rule bundle error: {msg}");
                return code;
            }
        };
        let env: BlindSynthesisBundleEnvelope = match serde_json::from_str(&raw) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("invalid synthesis bundle JSON: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        env.into_draft_and_suite(args.description.as_deref())
    } else {
        let Some(raw_rule_spec) = args.rule_yaml.as_deref() else {
            eprintln!(
                "cortex synthesize-rule requires either `--bundle <json>` or `--rule-yaml <file_or_yaml>`"
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        let candidate_path = Path::new(raw_rule_spec);
        let rule_yaml = if fs::symlink_metadata(candidate_path).is_ok() {
            match read_nofollow_utf8_with_tamper_code(candidate_path, 256 * 1024) {
                Ok(s) => s,
                Err((code, msg)) => {
                    eprintln!("cortex synthesize-rule --rule-yaml error: {msg}");
                    return code;
                }
            }
        } else {
            raw_rule_spec.to_string()
        };

        let draft = ProducerRuleDraft {
            producer_agent_id: args.generator_id.unwrap_or_default(),
            rule_yaml,
            blind_rule_description: args.description.unwrap_or_default(),
        };
        let suite = BlindAdversarialTestSuite {
            blind_tester_agent_id: args.tester_id.unwrap_or_default(),
            observed_description: None,
            must_catch: args.must_catch,
            must_pass: args.must_pass,
        };
        (draft, suite)
    };

    let clean_files = if let Some(ref clean_dir) = args.clean_dir {
        match collect_clean_corpus_files_nofollow(clean_dir) {
            Ok(files) => files,
            Err(msg) => {
                eprintln!("cortex synthesize-rule --clean-dir error: {msg}");
                return if msg.contains("POLICY_TAMPER_DETECTED") {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                };
            }
        }
    } else {
        Vec::new()
    };

    match execute_blind_rule_synthesis_gate(
        &ws,
        args.out_dir.as_deref(),
        args.no_stage,
        &draft,
        &suite,
        &clean_files,
    ) {
        Ok(report) => {
            if args.json {
                let mut val = serde_json::to_value(&report).unwrap_or_else(|_| json!({}));
                if let Some(obj) = val.as_object_mut() {
                    obj.insert("heavy_inits".to_string(), json!(heavy_gate.init_call_count()));
                }
                if let Ok(s) = serde_json::to_string_pretty(&val) {
                    println!("{s}");
                }
            } else if report.accepted {
                println!(
                    "cortex synthesize-rule: ACCEPTED rule='{}' (distinct_shapes={}, must_catch={}/{}, must_pass={}, clean_repo_files={}, staged={}, heavy_inits={})",
                    report.rule_id,
                    report.distinct_ast_shapes,
                    report.must_catch_matched,
                    report.total_must_catch,
                    report.must_pass_total,
                    report.repo_files_checked,
                    report.staged_rule_path.as_deref().unwrap_or("<no-stage>"),
                    heavy_gate.init_call_count()
                );
            } else {
                eprintln!(
                    "cortex synthesize-rule: REJECTED rule='{}': {}",
                    report.rule_id,
                    report.rejection_reasons.join("; ")
                );
            }
            if report.accepted {
                ExitCode::from(EXIT_OK)
            } else {
                ExitCode::from(EXIT_CI_VIOLATION)
            }
        }
        Err(msg) => {
            eprintln!("cortex synthesize-rule staging failed: {msg}");
            if msg.contains("POLICY_TAMPER_DETECTED") || msg.contains("symlink") {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else {
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        }
    }
}

fn run_scip_cli(args: ScipArgs) -> ExitCode {
    let (is_ingest_only, opts) = match args.action {
        Some(ScipSubcommand::Index(o)) => (false, o),
        Some(ScipSubcommand::Ingest(o)) => (true, o),
        None => (false, args.opts),
    };

    let ws = match resolve_workspace_or_cwd(opts.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Err(code) = check_not_shallow_repo(&ws) {
        return ExitCode::from(code);
    }

    if is_ingest_only {
        let Some(scip_file) = opts.scip_file.as_deref() else {
            eprintln!("cortex scip ingest requires `--scip-file <path>`");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        let canon_ws = match fs::canonicalize(&ws) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed canonicalizing workspace {}: {e}", ws.display());
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        let raw_scip = if scip_file.is_absolute() {
            scip_file.to_path_buf()
        } else {
            canon_ws.join(scip_file)
        };
        let target_scip = match verify_scip_regular_file_within_root(&raw_scip, &canon_ws) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!(
                    "{}: cortex scip ingest rejected '{}': {e}",
                    CanonicalExitCode::PolicyTamperDetected.symbol(),
                    raw_scip.display()
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            Err(e) => {
                eprintln!("cortex scip ingest failed: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        let engine = match open_local_cli_engine_with_code_db(None, opts.code_db) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let commit_sha = resolve_git_head_sha(&canon_ws);
        let now_iso = monotonic_iso8601_utc();
        return match engine.ingest_scip_file(&target_scip, &commit_sha, &now_iso) {
            Ok(summary) => {
                if opts.json {
                    if let Ok(s) = serde_json::to_string_pretty(&summary) {
                        println!("{s}");
                    }
                } else {
                    println!(
                        "cortex scip ingest: OK (docs={}, symbols={}, occurrences={}, relations={})",
                        summary.documents_ingested,
                        summary.symbols_upserted,
                        summary.occurrences_upserted,
                        summary.relationships_upserted
                    );
                }
                ExitCode::from(EXIT_OK)
            }
            Err(e) => {
                eprintln!("cortex scip ingest failed: {e}");
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        };
    }

    // Resolve optional `--scip-file` relative to canonical workspace root when present.
    let canon_ws = match fs::canonicalize(&ws) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed canonicalizing workspace {}: {e}", ws.display());
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let scip_relative_path = if let Some(sf) = opts.scip_file.as_deref() {
        let rel_str = if sf.is_absolute() {
            match sf.strip_prefix(&canon_ws) {
                Ok(rel) => rel.to_string_lossy().into_owned(),
                Err(_) => {
                    eprintln!(
                        "cortex scip: --scip-file {} must reside inside workspace {}",
                        sf.display(),
                        canon_ws.display()
                    );
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            }
        } else {
            sf.to_string_lossy().into_owned()
        };
        if let Err(e) = validate_scip_relative_path(&rel_str) {
            eprintln!("cortex scip: invalid relative path '{rel_str}': {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        Some(rel_str)
    } else {
        None
    };

    let rpc_req = RunScipRequest {
        force: opts.force,
        offline: opts.offline,
        ci_ephemeral: opts.ci_ephemeral,
        scip_relative_path,
        custom_cmd: opts.cmd,
        namespace: None,
    };

    if !opts.direct {
        let _ = ensure_ws_cap_token(&canon_ws);
        let rt = match build_tokio_runtime(2) {
            Ok(rt) => rt,
            Err(e) => {
                eprintln!("failed building tokio runtime: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let socket_path = opts.socket.unwrap_or_else(resolve_default_socket_path);
        let connect_opts = ClientConnectOptions {
            socket_path,
            workspace_dir: canon_ws,
            requested_egress_mode: std::env::var("CORTEX_EGRESS_MODE").ok(),
            local_endpoint_verified: false,
            origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
            timeout: Duration::from_secs(5),
        };

        let ipc_res = rt.block_on(async move {
            let mut client =
                IpcClient::connect_and_handshake(&connect_opts, resolve_cortex_git_token_path)
                    .await?;
            client.run_scip(rpc_req).await
        });

        return match ipc_res {
            Ok(resp) => {
                if opts.json {
                    if let Ok(s) = serde_json::to_string_pretty(&resp) {
                        println!("{s}");
                    }
                } else if resp.exit_code == EXIT_OK {
                    println!(
                        "cortex scip: OK (symbols={}, relations={}, singleflight={}, debounced={})",
                        resp.ingested_symbols,
                        resp.ingested_relations,
                        resp.deduplicated_singleflight,
                        resp.debounced_cached
                    );
                } else {
                    eprintln!("cortex scip failed (exit={}): {}", resp.exit_code, resp.message);
                }
                ExitCode::from(resp.exit_code)
            }
            Err(e) => {
                eprintln!("cortex scip UDS broker error: {e}");
                if e.kind() == io::ErrorKind::PermissionDenied {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::IpcProtocolError)
                }
            }
        };
    }

    // `--direct`: execute OS-sandboxed SCIP directly in-process (e.g. unsandboxed daemon / CI test).
    let Some(home_dir) = resolve_home_dir_opt() else {
        eprintln!("HOME environment variable is required for direct SCIP sandbox execution");
        return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
    };
    let cortex_home = opts.cortex_home.unwrap_or_else(resolve_cortex_home_dir);
    let engine = match open_local_cli_engine_with_code_db(None, opts.code_db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let (seatbelt_profile, linux_script) = match (opts.profile, opts.linux_sandbox_script) {
        (Some(sb), Some(lx)) => (sb, lx),
        (sb_opt, lx_opt) => match materialize_trusted_sandbox_assets(&cortex_home) {
            Ok((trusted_sb, trusted_lx)) => (
                sb_opt.unwrap_or(trusted_sb),
                lx_opt.unwrap_or(trusted_lx),
            ),
            Err(e) => {
                eprintln!(
                    "{}: failed materializing trusted sandbox assets in {}: {e}",
                    CanonicalExitCode::PolicyTamperDetected.symbol(),
                    cortex_home.display()
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        },
    };
    let coordinator = WorkspaceScipCoordinator::new(DEFAULT_DEBOUNCE_WINDOW);
    let now_iso = monotonic_iso8601_utc();
    let ci_env_is_true = std::env::var("CI")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let ctx = ScipPipelineContext {
        engine: &engine,
        workspace_root: &canon_ws,
        home_dir: &home_dir,
        cortex_home: &cortex_home,
        seatbelt_profile_path: &seatbelt_profile,
        linux_sandbox_script_path: &linux_script,
        cache_watermarks: (SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES),
        coordinator: &coordinator,
        now_iso: &now_iso,
        ci_env_is_true,
        timeout: DEFAULT_SCIP_TIMEOUT,
    };

    match run_full_scip_pipeline(&ctx, &rpc_req) {
        Ok(resp) => {
            if opts.json {
                if let Ok(s) = serde_json::to_string_pretty(&resp) {
                    println!("{s}");
                }
            } else if resp.exit_code == EXIT_OK {
                println!(
                    "cortex scip --direct: OK (symbols={}, relations={})",
                    resp.ingested_symbols, resp.ingested_relations
                );
            } else {
                eprintln!(
                    "cortex scip --direct failed (exit={}): {}",
                    resp.exit_code, resp.message
                );
            }
            ExitCode::from(resp.exit_code)
        }
        Err(e) => {
            eprintln!("cortex scip --direct error: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn read_nofollow_utf8_bounded(path: &Path, max_bytes: u64) -> Result<String, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("metadata failed on {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "{} exceeds maximum size {} bytes",
            path.display(),
            max_bytes
        ));
    }
    let mut s = String::new();
    (&mut f)
        .take(max_bytes + 1)
        .read_to_string(&mut s)
        .map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    Ok(s)
}

fn parse_raw_critic_candidates(raw_json: &str) -> Result<Vec<CriticFinding>, String> {
    let val: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid candidates JSON: {e}"))?;
    let arr_val = if val.is_array() {
        val
    } else if let Some(inner) = val.get("candidates").or_else(|| val.get("findings")) {
        inner.clone()
    } else {
        Value::Array(vec![val])
    };
    serde_json::from_value::<Vec<CriticFinding>>(arr_val)
        .map_err(|e| format!("invalid CriticFinding schema: {e}"))
}

fn resolve_default_packs_dir(ws: &Path) -> PathBuf {
    ws.join(".cortex-pack")
}

fn run_critic_cli(args: CriticArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Err(code) = check_not_shallow_repo(&ws) {
        return ExitCode::from(code);
    }

    if let Some(bundle_path) = args.synthesize_rule.as_deref() {
        let raw = match read_nofollow_utf8_bounded(bundle_path, 2 * 1024 * 1024) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cortex critic --synthesize-rule error: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        let bundle: DualAgentRuleBundle = match serde_json::from_str(&raw) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("invalid DualAgentRuleBundle JSON: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        return match validate_and_stage_rule_bundle(&ws, &bundle) {
            Ok(report) => {
                if args.json {
                    if let Ok(s) = serde_json::to_string_pretty(&report) {
                        println!("{s}");
                    }
                } else if report.accepted {
                    println!(
                        "cortex critic: dual-agent rule '{}' accepted and staged at {}",
                        report.rule_id,
                        report.staged_rule_path.as_deref().unwrap_or("<none>")
                    );
                } else {
                    eprintln!(
                        "cortex critic: dual-agent rule '{}' rejected: {}",
                        report.rule_id,
                        report.rejection_reasons.join("; ")
                    );
                }
                if report.accepted {
                    ExitCode::from(EXIT_OK)
                } else {
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                }
            }
            Err(e) => {
                eprintln!("cortex critic rule staging failed: {e}");
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            }
        };
    }

    let mut changed_files: Vec<String> = args
        .files
        .into_iter()
        .map(|f| f.trim().trim_start_matches("./").to_string())
        .filter(|f| !f.is_empty())
        .collect();

    let mut diff_text: Option<String> = None;
    if let Some(diff_arg) = args.diff.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let diff_path = Path::new(diff_arg);
        if diff_path.is_file() {
            match read_nofollow_utf8_bounded(diff_path, 4 * 1024 * 1024) {
                Ok(patch) => {
                    for line in patch.lines() {
                        if let Some(rest) = line.strip_prefix("+++ b/") {
                            let clean = rest.trim();
                            if !clean.is_empty() && clean != "/dev/null" {
                                changed_files.push(clean.to_string());
                            }
                        }
                    }
                    diff_text = Some(patch);
                }
                Err(e) => {
                    eprintln!("cortex critic --diff read error: {e}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            }
        } else {
            let names_out = std::process::Command::new("git")
                .arg("-C")
                .arg(&ws)
                .args(["diff", "--name-only", diff_arg])
                .output();
            match names_out {
                Ok(out) if out.status.success() => {
                    for line in String::from_utf8_lossy(&out.stdout).lines() {
                        let clean = line.trim();
                        if !clean.is_empty() {
                            changed_files.push(clean.to_string());
                        }
                    }
                }
                _ => {
                    eprintln!(
                        "{}: failed resolving git diff range '{diff_arg}'",
                        CanonicalExitCode::ShallowRepoOrUsage.symbol()
                    );
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            }
            if let Ok(patch_out) = std::process::Command::new("git")
                .arg("-C")
                .arg(&ws)
                .args(["diff", diff_arg])
                .output()
            {
                if patch_out.status.success() {
                    diff_text = Some(String::from_utf8_lossy(&patch_out.stdout).into_owned());
                }
            }
        }
    }
    changed_files.sort();
    changed_files.dedup();

    let packs_dir = args
        .packs_dir
        .unwrap_or_else(|| resolve_default_packs_dir(&ws));
    let packs = match load_packs_from_dir_nofollow(&packs_dir) {
        Ok(p) => p,
        Err(CriticPackError::DigestMismatch {
            pack_id,
            expected,
            actual,
        }) => {
            eprintln!(
                "{}: .cortex-pack '{}' BLAKE3 digest mismatch (expected={expected}, actual={actual})",
                CanonicalExitCode::PolicyTamperDetected.symbol(),
                pack_id
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Err(CriticPackError::Io(ref io_err))
            if io_err.kind() == io::ErrorKind::PermissionDenied =>
        {
            eprintln!(
                "{}: .cortex-pack access rejected ({}): {io_err}",
                CanonicalExitCode::PolicyTamperDetected.symbol(),
                packs_dir.display()
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Err(e) => {
            eprintln!("cortex critic pack load error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let external_candidates = if let Some(cand_spec) = args
        .candidates_json
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let raw_json = if cand_spec.starts_with('[') || cand_spec.starts_with('{') {
            cand_spec.to_string()
        } else {
            match read_nofollow_utf8_bounded(Path::new(cand_spec), 2 * 1024 * 1024) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("cortex critic --candidates-json read error: {e}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            }
        };
        match parse_raw_critic_candidates(&raw_json) {
            Ok(cands) => cands,
            Err(e) => {
                eprintln!("cortex critic --candidates-json parse error: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    } else {
        Vec::new()
    };

    let engine = match open_local_cli_engine_with_code_db(args.db, args.code_db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let _ = engine.reload_constitution_from_workspace(&ws);

    match engine.run_chess_critic(&packs, &changed_files, diff_text.as_deref(), external_candidates)
    {
        Ok(report) => {
            if args.json {
                if let Ok(s) = serde_json::to_string_pretty(&report) {
                    println!("{s}");
                }
            } else {
                let pack_ids: Vec<&str> = report
                    .selected_packs
                    .iter()
                    .map(|p| p.pack_id.as_str())
                    .collect();
                println!(
                    "cortex critic: routed_packs={:?} (<=2), 1hop_neighbors={}, accepted_findings={}, dropped_candidates={}",
                    pack_ids,
                    report.one_hop_neighbors.len(),
                    report.accepted_findings.len(),
                    report.dropped_count
                );
                for finding in &report.accepted_findings {
                    println!(
                        "  - [{} / conf={:.2}] Hop1: {} | Hop2: {} | Hop3: {} | Falsifiable if: {}",
                        finding.rule_id.as_deref().unwrap_or(&finding.pack_id),
                        finding.confidence,
                        finding.hop_1_trigger,
                        finding.hop_2_propagation,
                        finding.hop_3_blast_radius,
                        finding.falsifiable_if
                    );
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex critic failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn read_stdin_json_value() -> Value {
    let mut raw = String::new();
    if io::stdin().take(512 * 1024).read_to_string(&mut raw).is_err() {
        return json!({});
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        json!({})
    } else {
        serde_json::from_str(trimmed).unwrap_or_else(|_| json!({}))
    }
}

fn run_hook_agy_cli(args: HookAgyArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        if let Err(err) = run_hook_agy_self_test() {
            eprintln!("hook-agy self-test failed: {err}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        println!(
            "{{\"selfTest\":\"ok\",\"failClosedEgress\":\"cloud_llm\",\"heavyInits\":{}}}",
            heavy_gate.init_call_count()
        );
        return ExitCode::from(EXIT_OK);
    }

    match args.event {
        Some(HookAgyEvent::PreToolUse) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            let decision = evaluate_pre_tool_use_payload(&payload, None, home_dir.as_deref());
            if let Ok(line) = serde_json::to_string(&decision) {
                println!("{line}");
            } else {
                println!("{{\"decision\":\"allow\"}}");
            }
            ExitCode::from(EXIT_OK)
        }
        Some(HookAgyEvent::PreInvocation) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let ws_paths: Vec<String> = payload
                .get("workspacePaths")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            let Some(effective_ws) = effective_hook_workspace(stdin_cwd, &ws_paths) else {
                println!("{{}}");
                return ExitCode::from(EXIT_OK);
            };
            let query = payload
                .get("lastUserInput")
                .or_else(|| payload.get("prompt"))
                .or_else(|| payload.get("userInput"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if query.is_empty() {
                println!("{{}}");
                return ExitCode::from(EXIT_OK);
            }

            let Ok(rt) = build_tokio_runtime(1) else {
                println!("{{}}");
                return ExitCode::from(EXIT_OK);
            };

            let socket_path = args.socket.unwrap_or_else(resolve_default_socket_path);
            let env_egress = std::env::var("CORTEX_EGRESS_MODE").ok();
            let effective_egress = resolve_client_egress_mode(env_egress.as_deref(), false);
            let opts = ClientConnectOptions {
                socket_path,
                workspace_dir: effective_ws.to_path_buf(),
                requested_egress_mode: Some(effective_egress.to_string()),
                local_endpoint_verified: false,
                origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
                timeout: Duration::from_millis(500),
            };
            let query_owned = query.to_string();

            let recall_res = rt.block_on(async move {
                let mut client =
                    IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
                client.recall_context(query_owned, None, 2048).await
            });

            match recall_res {
                Ok(out)
                    if out.matched_nodes > 0
                        || out.revoked_count > 0
                        || out.code_symbols_count > 0 =>
                {
                    println!("{}", format_pre_invocation_output(Some(&out.xml_context)));
                }
                _ => {
                    println!("{{}}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Some(HookAgyEvent::Stop) => {
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let ws_paths: Vec<String> = payload
                .get("workspacePaths")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToOwned::to_owned)
                        .collect()
                })
                .unwrap_or_default();

            let effective_ws_opt =
                effective_hook_workspace(stdin_cwd, &ws_paths).map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();

            // 1. Bounded `64 KiB` verified transcript delta sync via `transcript_watermarks`.
            if let (Some(ws), Some(home)) = (effective_ws_opt.as_deref(), home_dir_opt.as_deref()) {
                if let Some(raw_tp) = payload
                    .get("transcriptPath")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let conv_id = payload
                        .get("conversationId")
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("agy-default-session");

                    let _ = sync_verified_transcript_turn(
                        ws,
                        home,
                        Path::new(raw_tp),
                        conv_id,
                        args.socket.clone(),
                        args.db.clone(),
                        std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
                    );
                }
            }

            // 2. Single-turn loop-free `GIT_INDEX_FILE` Tier 1 check on `NO_TOOL_CALL && !continuationActive`.
            let termination_reason = payload
                .get("terminationReason")
                .and_then(Value::as_str)
                .unwrap_or("");
            let continuation_active = payload
                .get("continuationActive")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let (violations, details) = if !continuation_active && termination_reason == "NO_TOOL_CALL" {
                if let Some(ws) = effective_ws_opt.as_deref() {
                    snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref())
                } else {
                    (0, Vec::new())
                }
            } else {
                (0, Vec::new())
            };

            let action = decide_stop_action_with_details(
                termination_reason,
                continuation_active,
                violations,
                &details,
            );
            println!("{}", action.to_json_line());
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!(
                "missing hook-agy event (`pre-invocation`, `pre-tool-use`, `stop`, or `--self-test`)"
            );
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn run_hook_gemini_cli(args: HookGeminiArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        if let Err(err) = run_hook_gemini_self_test() {
            eprintln!("hook-gemini self-test failed: {err}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        println!(
            "{{\"selfTest\":\"ok\",\"failClosedEgress\":\"cloud_llm\",\"heavyInits\":{}}}",
            heavy_gate.init_call_count()
        );
        return ExitCode::from(EXIT_OK);
    }

    match args.event {
        Some(HookGeminiEvent::BeforeTool) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            let decision = evaluate_before_tool_payload(&payload, None, home_dir.as_deref());
            if let Ok(line) = serde_json::to_string(&decision) {
                println!("{line}");
            } else {
                println!("{{\"decision\":\"allow\"}}");
            }
            ExitCode::from(EXIT_OK)
        }
        Some(HookGeminiEvent::BeforeAgent) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let Some(effective_ws) = effective_gemini_workspace(stdin_cwd) else {
                println!("{}", format_before_agent_output(None));
                return ExitCode::from(EXIT_OK);
            };

            let query = payload
                .get("prompt")
                .or_else(|| payload.get("lastUserInput"))
                .or_else(|| payload.get("userInput"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if query.is_empty() {
                println!("{}", format_before_agent_output(None));
                return ExitCode::from(EXIT_OK);
            }

            let Ok(rt) = build_tokio_runtime(1) else {
                println!("{}", format_before_agent_output(None));
                return ExitCode::from(EXIT_OK);
            };

            let socket_path = args.socket.unwrap_or_else(resolve_default_socket_path);
            let env_egress = std::env::var("CORTEX_EGRESS_MODE").ok();
            let effective_egress = resolve_client_egress_mode(env_egress.as_deref(), false);
            let opts = ClientConnectOptions {
                socket_path,
                workspace_dir: effective_ws.to_path_buf(),
                requested_egress_mode: Some(effective_egress.to_string()),
                local_endpoint_verified: false,
                origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
                timeout: Duration::from_millis(500),
            };
            let query_owned = query.to_string();

            let recall_res = rt.block_on(async move {
                let mut client =
                    IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
                client.recall_context(query_owned, None, 2048).await
            });

            match recall_res {
                Ok(out)
                    if out.matched_nodes > 0
                        || out.revoked_count > 0
                        || out.code_symbols_count > 0 =>
                {
                    println!("{}", format_before_agent_output(Some(&out.xml_context)));
                }
                _ => {
                    println!("{}", format_before_agent_output(None));
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Some(HookGeminiEvent::AfterAgent) => {
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let effective_ws_opt = effective_gemini_workspace(stdin_cwd).map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();

            // 1. Verified `~/.gemini/**` session `.json` / `.jsonl` delta sync via `transcript_watermarks`.
            if let (Some(ws), Some(home)) = (effective_ws_opt.as_deref(), home_dir_opt.as_deref()) {
                if let Some(raw_tp) = payload
                    .get("transcript_path")
                    .or_else(|| payload.get("transcriptPath"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    let session_id = payload
                        .get("session_id")
                        .or_else(|| payload.get("sessionId"))
                        .or_else(|| payload.get("conversationId"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or("gemini-default-session");

                    let _ = sync_verified_transcript_turn(
                        ws,
                        home,
                        Path::new(raw_tp),
                        session_id,
                        args.socket.clone(),
                        args.db.clone(),
                        std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
                    );
                }
            }

            // 2. Single-turn loop-free `GIT_INDEX_FILE` Tier 1 check when `!stop_hook_active && !continuationActive`.
            let stop_hook_active = payload
                .get("stop_hook_active")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let continuation_active = payload
                .get("continuationActive")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let (violations, details) = if !stop_hook_active && !continuation_active {
                if let Some(ws) = effective_ws_opt.as_deref() {
                    snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref())
                } else {
                    (0, Vec::new())
                }
            } else {
                (0, Vec::new())
            };

            let action = decide_after_agent_action_with_details(
                stop_hook_active,
                continuation_active,
                violations,
                &details,
            );
            println!("{}", action.to_json_line());
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!(
                "missing hook-gemini event (`before-agent`, `before-tool`, `after-agent`, or `--self-test`)"
            );
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn run_hook_claude_cli(args: HookClaudeArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        if let Err(err) = run_hook_claude_self_test() {
            eprintln!("hook-claude self-test failed: {err}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        println!(
            "{{\"selfTest\":\"ok\",\"failClosedEgress\":\"cloud_llm\",\"heavyInits\":{}}}",
            heavy_gate.init_call_count()
        );
        return ExitCode::from(EXIT_OK);
    }

    match args.event {
        Some(HookClaudeEvent::PreToolUse) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            let out = evaluate_claude_pre_tool_use_json(&payload, None, home_dir.as_deref());
            println!("{out}");
            ExitCode::from(EXIT_OK)
        }
        Some(HookClaudeEvent::UserPromptSubmit) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let Some(effective_ws) = effective_claude_workspace(stdin_cwd) else {
                println!("{}", format_user_prompt_submit_output(None));
                return ExitCode::from(EXIT_OK);
            };
            let query = payload
                .get("prompt")
                .or_else(|| payload.get("userInput"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim();
            if query.is_empty() {
                println!("{}", format_user_prompt_submit_output(None));
                return ExitCode::from(EXIT_OK);
            }
            let Ok(rt) = build_tokio_runtime(1) else {
                println!("{}", format_user_prompt_submit_output(None));
                return ExitCode::from(EXIT_OK);
            };
            let socket_path = args.socket.unwrap_or_else(resolve_default_socket_path);
            let env_egress = std::env::var("CORTEX_EGRESS_MODE").ok();
            let effective_egress = resolve_client_egress_mode(env_egress.as_deref(), false);
            let opts = ClientConnectOptions {
                socket_path,
                workspace_dir: effective_ws.to_path_buf(),
                requested_egress_mode: Some(effective_egress.to_string()),
                local_endpoint_verified: false,
                origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
                timeout: Duration::from_millis(500),
            };
            let query_owned = query.to_string();
            let recall_res = rt.block_on(async move {
                let mut client =
                    IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
                client.recall_context(query_owned, None, 2048).await
            });
            match recall_res {
                Ok(out)
                    if out.matched_nodes > 0
                        || out.revoked_count > 0
                        || out.code_symbols_count > 0 =>
                {
                    println!("{}", format_user_prompt_submit_output(Some(&out.xml_context)));
                }
                _ => {
                    println!("{}", format_user_prompt_submit_output(None));
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Some(HookClaudeEvent::Stop) => {
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let effective_ws_opt = effective_claude_workspace(stdin_cwd).map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();
            let stop_hook_active = payload
                .get("stop_hook_active")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let (violations, details) = if !stop_hook_active {
                if let Some(ws) = effective_ws_opt.as_deref() {
                    snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref())
                } else {
                    (0, Vec::new())
                }
            } else {
                (0, Vec::new())
            };

            println!(
                "{}",
                format_claude_stop_output_with_details(stop_hook_active, violations, &details)
            );
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!(
                "missing hook-claude event (`user-prompt-submit`, `pre-tool-use`, `stop`, or `--self-test`)"
            );
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn run_hook_cursor_cli(args: HookCursorArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    if args.self_test {
        if let Err(err) = run_hook_cursor_self_test() {
            eprintln!("hook-cursor self-test failed: {err}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        println!(
            "{{\"selfTest\":\"ok\",\"failClosedEgress\":\"cloud_llm\",\"heavyInits\":{}}}",
            heavy_gate.init_call_count()
        );
        return ExitCode::from(EXIT_OK);
    }

    match args.event {
        Some(HookCursorEvent::BeforeShell) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            let payload = read_stdin_json_value();
            let home_dir = resolve_home_dir_opt();
            let out = evaluate_cursor_before_shell_json(&payload, None, home_dir.as_deref());
            println!("{out}");
            ExitCode::from(EXIT_OK)
        }
        Some(HookCursorEvent::Stop) => {
            let payload = read_stdin_json_value();
            let stdin_cwd = payload.get("cwd").and_then(Value::as_str);
            let roots = extract_cursor_workspace_roots(&payload);
            let effective_ws_opt =
                effective_cursor_workspace(stdin_cwd, &roots).map(Path::to_path_buf);
            let home_dir_opt = resolve_home_dir_opt();
            let loop_count = payload
                .get("loop_count")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let stop_hook_active = payload
                .get("stop_hook_active")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let (violations, details) = if loop_count == 0 && !stop_hook_active {
                if let Some(ws) = effective_ws_opt.as_deref() {
                    snapshot_working_tree_tier1_violation_details(ws, home_dir_opt.as_deref())
                } else {
                    (0, Vec::new())
                }
            } else {
                (0, Vec::new())
            };

            println!(
                "{}",
                format_cursor_stop_output_with_details(
                    loop_count,
                    stop_hook_active,
                    violations,
                    &details
                )
            );
            ExitCode::from(EXIT_OK)
        }
        None => {
            eprintln!("missing hook-cursor event (`before-shell`, `stop`, or `--self-test`)");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn sync_verified_transcript_turn(
    workspace: &Path,
    home_dir: &Path,
    transcript_path: &Path,
    conversation_id: &str,
    explicit_socket: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    origin_trace_id: Option<String>,
) -> Result<(usize, u64), String> {
    let agy_file_opt = match open_verified_antigravity_transcript(transcript_path, home_dir) {
        Ok(f) => Some(f),
        Err(agy_err) => match open_verified_gemini_transcript(transcript_path, home_dir) {
            Ok(_f) => None,
            Err(gem_err) => {
                return Err(format!(
                    "transcript verification failed (agy: {agy_err}; gemini: {gem_err})"
                ));
            }
        },
    };

    // `[SMITH-S2-02]`: When `--db` is not forced, always try the live UDS daemon first
    // (`explicit_socket.unwrap_or_else(resolve_default_socket_path)`), letting the server perform
    // verified `open_verified_antigravity_transcript` + `transcript_watermarks` delta ingestion.
    // Fall back to direct `open_local_cli_engine(None)` only when the daemon socket is offline.
    if explicit_db.is_none() {
        let sock = explicit_socket.unwrap_or_else(resolve_default_socket_path);
        if let Ok(rt) = build_tokio_runtime(1) {
            let opts = ClientConnectOptions {
                socket_path: sock,
                workspace_dir: workspace.to_path_buf(),
                requested_egress_mode: Some("cloud_llm".to_string()),
                local_endpoint_verified: false,
                origin_trace_id: origin_trace_id.clone(),
                timeout: Duration::from_secs(2),
            };
            let req = IngestTranscriptRequest {
                conversation_id: conversation_id.to_string(),
                transcript_path: transcript_path.to_string_lossy().into_owned(),
                delta_text: String::new(),
                new_byte_offset: 0,
                content_prefix_blake3: String::new(),
                namespace: None,
            };
            let ipc_outcome = rt.block_on(async move {
                let mut client =
                    IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
                Ok::<_, std::io::Error>(client.ingest_transcript(req).await)
            });
            match ipc_outcome {
                Ok(Ok(resp)) => return Ok((resp.accepted_count, resp.watermarked_offset)),
                Ok(Err(rpc_err)) => return Err(rpc_err.to_string()),
                Err(_daemon_offline) => {}
            }
        }
    }

    let engine = open_local_cli_engine(explicit_db)?;
    let ns = resolve_workspace_namespace(workspace, None);
    let now_iso = monotonic_iso8601_utc();

    let Some(mut file) = agy_file_opt else {
        let sid_opt = Some(conversation_id).filter(|s| !s.trim().is_empty());
        let (delta, outcomes) = engine
            .ingest_gemini_transcript_incremental(
                transcript_path,
                Some(home_dir),
                sid_opt,
                &ns,
                Sensitivity::LocalOnly,
                origin_trace_id.as_deref(),
                &now_iso,
            )
            .map_err(|e| format!("Gemini transcript incremental ingest failed: {e}"))?;
        let accepted = outcomes
            .iter()
            .filter(|o| {
                !matches!(
                    o.route,
                    cortex_core::UGateRoute::DropNoise | cortex_core::UGateRoute::DropTentative
                )
            })
            .count();
        let _ = engine.persist_snapshot();
        return Ok((accepted, delta.next_watermark));
    };

    let saved_offset = {
        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("acquire failed: {e}"))?;
        cortex_core::db::get_transcript_watermark(&conn, conversation_id, &ns)
            .map_err(|e| format!("watermark lookup failed: {e}"))?
            .unwrap_or(0)
            .max(0) as u64
    };

    let (delta_text, next_offset) = read_bounded_transcript_delta(&mut file, saved_offset)
        .map_err(|e| format!("bounded transcript read failed: {e}"))?;

    let mut accepted = 0usize;
    for utt in extract_transcript_utterances(&delta_text) {
        let outcomes = engine
            .ingest_ugate_text_block(
                &ns,
                &utt,
                None,
                IngestOrigin::AutoIngestHook,
                Sensitivity::LocalOnly,
                origin_trace_id.as_deref(),
                &now_iso,
            )
            .map_err(|e| format!("U-Gate ingest failed: {e}"))?;
        accepted += outcomes
            .iter()
            .filter(|o| {
                !matches!(
                    o.route,
                    cortex_core::UGateRoute::DropNoise | cortex_core::UGateRoute::DropTentative
                )
            })
            .count();
    }

    {
        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("acquire failed: {e}"))?;
        cortex_core::db::upsert_transcript_watermark(
            &conn,
            conversation_id,
            &ns,
            &transcript_path.to_string_lossy(),
            next_offset as i64,
            &now_iso,
        )
        .map_err(|e| format!("watermark update failed: {e}"))?;
    }
    let _ = engine.persist_snapshot();
    Ok((accepted, next_offset))
}

fn run_mcp_stdio_cli(args: McpStdioArgs, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    debug_assert_eq!(heavy_gate.init_call_count(), 0);
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let rt = match build_tokio_runtime(1) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to build mcp-stdio tokio runtime: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let cfg = McpBridgeConfig {
        socket_path: args.socket.unwrap_or_else(resolve_default_socket_path),
        workspace_dir: ws,
        env_egress_mode: std::env::var("CORTEX_EGRESS_MODE").ok(),
        local_endpoint_verified: args.verify_local_endpoint,
        env_origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
        rpc_timeout: Duration::from_secs(5),
    };

    let res = rt.block_on(async move {
        let stdin = io::stdin();
        let stdout = io::stdout();
        run_mcp_stdio_loop(stdin.lock(), stdout.lock(), &cfg).await
    });

    debug_assert_eq!(heavy_gate.init_call_count(), 0);
    match res {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(e) => {
            eprintln!("cortex mcp-stdio error: {e}");
            ExitCode::from(CanonicalExitCode::IpcProtocolError)
        }
    }
}

fn run_calibrate_cli(args: CalibrateArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let choices = if let Some(raw_answers) = args.answers.as_deref() {
        match parse_dilemma_answers(raw_answers) {
            Ok(c) => c,
            Err(msg) => {
                eprintln!("cortex calibrate error: {msg}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    } else if args.defaults {
        default_dilemma_choices()
    } else {
        let stdin = io::stdin();
        let stdout = io::stdout();
        match prompt_interactive_dilemmas(&mut stdin.lock(), &mut stdout.lock()) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cortex calibrate interactive prompt failed: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    };

    let doc = build_constitution_from_choices(&choices);
    match write_constitution_yaml(&ws, &doc) {
        Ok(written_path) => {
            println!(
                "cortex calibrate: wrote {} (primary_language={}, axioms={})",
                written_path.display(),
                doc.identity.primary_language,
                doc.axioms.len()
            );
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex calibrate write failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn run_bootstrap_cli(args: BootstrapArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let report = match generate_bootstrap_packages(&ws, args.target) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cortex bootstrap failed: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    // If `--db` is explicitly supplied, also bootstrap `_genesis/constitution.yaml` and existing ADR dirs.
    let mut synced_nodes = 0usize;
    if args.db.is_some() {
        let engine = match open_local_cli_engine(args.db) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("cortex bootstrap DB open failed: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let _ = engine.reload_constitution_from_workspace(&ws);
        let ns = resolve_workspace_namespace(&ws, None);
        let now_iso = monotonic_iso8601_utc();
        if let Ok(n) = engine.sync_constitution_axioms(&ns, &now_iso) {
            synced_nodes += n;
        }
        for adr_rel in ["_cortex/decisions", "docs/adr"] {
            let dir = ws.join(adr_rel);
            if dir.is_dir() {
                if let Ok(items) = engine.sync_markdown_dir(&dir, &ns, &now_iso) {
                    synced_nodes += items.len();
                }
            }
        }
        let _ = engine.persist_snapshot();
    }

    println!(
        "cortex bootstrap: generated {} files for target {:?} (synced_nodes={})",
        report.written_files.len(),
        report.target,
        synced_nodes
    );
    ExitCode::from(EXIT_OK)
}

fn run_decide_cli(args: DecideArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let rev = match args.reversibility.parse::<Reversibility>() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("invalid --reversibility: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let sens = match args.sensitivity.parse::<Sensitivity>() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("invalid --sensitivity: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let ns = resolve_workspace_namespace(&ws, args.namespace.as_deref());
    let now_iso = monotonic_iso8601_utc();

    let req = HumanDecideRequest {
        uid_opt: args.uid.as_deref(),
        node_type: NodeType::Decision,
        title: &args.title,
        body: &args.body,
        reversibility: rev,
        sensitivity: Some(sens),
        namespace: &ns,
        now_iso: &now_iso,
        review_horizon_days: 180,
    };

    match engine.human_decide(&req) {
        Ok(rec) => {
            let _ = engine.persist_snapshot();
            if args.json {
                println!(
                    "{}",
                    json!({
                        "uid": rec.uid,
                        "namespace": rec.namespace,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "reversibility": rec.reversibility.as_str()
                    })
                );
            } else {
                println!(
                    "cortex decide: recorded {} ({}, namespace={})",
                    rec.uid,
                    rec.epistemic_status.as_str(),
                    rec.namespace
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex decide failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn run_approve_cli(args: ApproveArgs) -> ExitCode {
    let _ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let (target_uid, action_raw, existing_valid_from) = {
        let conn = match engine.cortex_pool().acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("failed acquiring DB connection: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let Some((t_uid, act)) = cortex_core::db::get_hitl_mutation_target_uid(&conn, &args.mutation_id)
            .ok()
            .flatten()
        else {
            eprintln!("cortex approve: unknown mutation_id '{}'", args.mutation_id);
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        let Some(existing) = cortex_core::db::get_node_by_uid(&conn, &t_uid)
            .ok()
            .flatten()
        else {
            eprintln!("cortex approve: target node '{t_uid}' not found");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        (t_uid, act, existing.valid_from)
    };

    let now_iso = monotonic_iso8601_after(&existing_valid_from);
    let reason = args.note.unwrap_or_else(|| {
        format!(
            "approved via cortex approve by {} ({})",
            args.reviewer, args.mutation_id
        )
    });

    let Ok(target_sens) = args.sensitivity.parse::<cortex_core::Sensitivity>() else {
        eprintln!("invalid --sensitivity: {}", args.sensitivity);
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };

    let result_rec = match action_raw.as_str() {
        "PROMOTE_TEACH_RULE" => {
            if target_sens == cortex_core::Sensitivity::LocalOnly {
                engine.approve_teach_rule(&args.mutation_id, &now_iso, &reason)
            } else {
                (|| -> rusqlite::Result<cortex_core::NodeRecord> {
                    let conn = engine.cortex_pool().acquire()?;
                    cortex_core::db::approve_hitl_mutation(&conn, &args.mutation_id, &now_iso)?;
                    let approved_exists: bool = conn.query_row(
                        "SELECT EXISTS(
                            SELECT 1
                            FROM nodes n
                            JOIN pending_hitl_mutations m
                              ON m.target_uid = n.uid
                             AND m.target_rev_seq = n.rev_seq
                            WHERE n.uid = ?1
                              AND n.epistemic_status = 'PROVISIONAL'
                              AND m.status = 'APPROVED'
                              AND m.requested_action = 'PROMOTE_TEACH_RULE'
                        )",
                        rusqlite::params![target_uid],
                        |r| r.get(0),
                    )?;
                    if !approved_exists {
                        return Err(rusqlite::Error::SqliteFailure(
                            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER),
                            Some(
                                "HITL_APPROVAL_REQUIRED: missing APPROVED PROMOTE_TEACH_RULE"
                                    .to_string(),
                            ),
                        ));
                    }
                    conn.execute(
                        "UPDATE nodes
                         SET epistemic_status = 'HUMAN_VERIFIED',
                             sensitivity = ?2,
                             valid_from = ?3,
                             change_reason = ?4,
                             updated_at = ?3
                         WHERE uid = ?1 AND epistemic_status = 'PROVISIONAL'",
                        rusqlite::params![target_uid, target_sens.as_str(), now_iso, reason],
                    )?;
                    let updated = cortex_core::db::get_node_by_uid(&conn, &target_uid)?
                        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
                    let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
                    engine.rcu().upsert_node(
                        Some(&conn),
                        IndexedNode::from_record(&updated),
                        vec,
                        &now_iso,
                    )?;
                    Ok(updated)
                })()
            }
        }
        "DEPRECATE" => (|| -> rusqlite::Result<cortex_core::NodeRecord> {
            let conn = engine.cortex_pool().acquire()?;
            cortex_core::db::approve_hitl_mutation(&conn, &args.mutation_id, &now_iso)?;
            let updated = cortex_core::db::deprecate_node(&conn, &target_uid, &now_iso, &reason)?;
            engine.rcu().mark_deprecated(
                Some(&conn),
                &updated.uid,
                updated.rowid_id,
                updated.wal_seq.max(0) as u64,
                &now_iso,
            )?;
            Ok(updated)
        })(),
        "MODIFY_CONSTITUTIONAL" => (|| -> rusqlite::Result<cortex_core::NodeRecord> {
            let conn = engine.cortex_pool().acquire()?;
            cortex_core::db::approve_hitl_mutation(&conn, &args.mutation_id, &now_iso)?;
            let updated = cortex_core::db::get_node_by_uid(&conn, &target_uid)?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
            engine.rcu().upsert_node(
                Some(&conn),
                IndexedNode::from_record(&updated),
                vec,
                &now_iso,
            )?;
            Ok(updated)
        })(),
        other => {
            eprintln!("cortex approve: unsupported HITL action '{other}'");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    match result_rec {
        Ok(rec) => {
            let _ = engine.persist_snapshot();
            if args.json {
                println!(
                    "{}",
                    json!({
                        "mutation_id": args.mutation_id,
                        "action": action_raw,
                        "uid": rec.uid,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "stage_status": rec.stage_status.as_str()
                    })
                );
            } else {
                println!(
                    "cortex approve: {} applied on {} -> epistemic={}, sensitivity={}, stage={}",
                    action_raw,
                    rec.uid,
                    rec.epistemic_status.as_str(),
                    rec.sensitivity.as_str(),
                    rec.stage_status.as_str()
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex approve failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn run_adr_stamp_cli(
    staged: bool,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
) -> ExitCode {
    if !staged {
        eprintln!("cortex adr stamp requires `--staged` (`cortex adr stamp --staged`)");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let now_iso = monotonic_iso8601_utc();
    match stamp_staged_adr_files(&ws, &now_iso) {
        Ok(report) => {
            if explicit_db.is_some() {
                let engine = match open_local_cli_engine(explicit_db) {
                    Ok(eng) => eng,
                    Err(e) => {
                        eprintln!("cortex adr stamp --db open failed: {e}");
                        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                    }
                };
                let ns = resolve_workspace_namespace(&ws, None);
                for item in &report.stamped {
                    let md_full_path = ws.join(&item.relative_path);
                    if let Err(e) = sync_and_approve_locally_stamped_adr(
                        &engine,
                        &md_full_path,
                        &item.uid,
                        &ns,
                        &now_iso,
                    ) {
                        eprintln!("cortex adr stamp --db sync failed for {}: {e}", item.uid);
                        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                    }
                }
                let _ = engine.persist_snapshot();
            }
            println!(
                "cortex adr stamp --staged: stamped {} ADR file(s)",
                report.stamped.len()
            );
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex adr stamp --staged aborted: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

/// `[SMITH-S2-03]` (`AC-02.3`): Synchronize a locally stamped ADR into `cortex.sqlite` + `RcuIndex`
/// and record/approve a local HITL mutation row for `uid` in `pending_hitl_mutations` so that
/// `sync_markdown_file_readonly` recognizes local human authorship (`HUMAN_VERIFIED`) while keeping
/// unapproved external PR `.md` files quarantined as `PROVISIONAL`.
fn sync_and_approve_locally_stamped_adr(
    engine: &CortexEngine,
    md_full_path: &Path,
    uid: &str,
    ns: &str,
    now_iso: &str,
) -> Result<(), String> {
    let existing_opt = {
        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("SQLite acquire failed: {e}"))?;
        cortex_core::db::get_node_by_uid(&conn, uid)
            .map_err(|e| format!("get_node_by_uid failed: {e}"))?
    };

    let sync_ts = match existing_opt.as_ref() {
        Some(existing) => monotonic_iso8601_after(&existing.valid_from),
        None => now_iso.to_string(),
    };

    let synced = engine
        .sync_markdown_file(md_full_path, ns, &sync_ts)
        .map_err(|e| format!("sync_markdown_file failed: {e}"))?;

    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128()
        .unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    let short_hex = &nonce[..12];

    if synced.node.epistemic_status == cortex_core::EpistemicStatus::Provisional {
        let promo_ts = monotonic_iso8601_after(&synced.node.valid_from);
        let mutation_id = format!("HITL-ADR-{short_hex}");
        {
            let conn = engine
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("SQLite acquire failed: {e}"))?;
            cortex_core::db::request_hitl_mutation(
                &conn,
                &mutation_id,
                &synced.node.uid,
                synced.node.rev_seq,
                cortex_core::HitlAction::PromoteTeachRule,
                "local_human_adr_stamp",
                "Local human developer stamped staged ADR via `cortex adr stamp --staged`",
                &promo_ts,
            )
            .map_err(|e| format!("request_hitl_mutation failed: {e}"))?;
        }
        engine
            .approve_teach_rule(
                &mutation_id,
                &promo_ts,
                "Approved via local `cortex adr stamp --staged`",
            )
            .map_err(|e| format!("approve_teach_rule failed: {e}"))?;
    } else {
        // Node already exists as `HUMAN_VERIFIED` or `CONSTITUTIONAL`: ensure `pending_hitl_mutations`
        // has an `APPROVED` row and apply any updated `title`/`body` from the newly stamped ADR.
        let raw_md = {
            use std::os::unix::fs::OpenOptionsExt;
            let mut opts = fs::OpenOptions::new();
            opts.read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let mut f = opts
                .open(md_full_path)
                .map_err(|e| format!("open ADR nofollow failed: {e}"))?;
            let mut s = String::new();
            (&mut f)
                .take(1024 * 1024)
                .read_to_string(&mut s)
                .map_err(|e| format!("read ADR failed: {e}"))?;
            s
        };
        let parsed = cortex_core::parse_markdown_adr(&raw_md)
            .map_err(|e| format!("parse_markdown_adr failed: {e}"))?;
        let new_body = if parsed.body.is_empty() {
            synced.node.body.clone()
        } else {
            parsed.body
        };
        let new_title = parsed
            .frontmatter
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| synced.node.title.clone());

        let conn = engine
            .cortex_pool()
            .acquire()
            .map_err(|e| format!("SQLite acquire failed: {e}"))?;
        let has_hitl = cortex_core::db::has_approved_hitl_for_uid(&conn, &synced.node.uid)
            .map_err(|e| format!("has_approved_hitl_for_uid failed: {e}"))?;
        let content_changed = synced.node.title != new_title || synced.node.body != new_body;

        if !has_hitl || content_changed {
            let mod_ts = monotonic_iso8601_after(&synced.node.valid_from);
            let mutation_id = format!("HITL-ADR-MOD-{short_hex}");
            cortex_core::db::request_hitl_mutation(
                &conn,
                &mutation_id,
                &synced.node.uid,
                synced.node.rev_seq,
                cortex_core::HitlAction::ModifyConstitutional,
                "local_human_adr_stamp",
                "Local human developer re-stamped staged ADR (`cortex adr stamp --staged`)",
                &mod_ts,
            )
            .map_err(|e| format!("request_hitl_mutation failed: {e}"))?;
            cortex_core::db::approve_hitl_mutation(&conn, &mutation_id, &mod_ts)
                .map_err(|e| format!("approve_hitl_mutation failed: {e}"))?;

            if content_changed {
                conn.execute(
                    "UPDATE nodes
                     SET title = ?2, body = ?3, valid_from = ?4, updated_at = ?4,
                         rev_seq = rev_seq + 1, change_reason = 'local_adr_stamp_refresh'
                     WHERE uid = ?1",
                    rusqlite::params![synced.node.uid, new_title, new_body, mod_ts],
                )
                .map_err(|e| format!("ADR node update failed: {e}"))?;
                if let Ok(Some(updated)) = cortex_core::db::get_node_by_uid(&conn, &synced.node.uid)
                {
                    let vec = cortex_core::Embedder::embed_passage(
                        &cortex_core::DeterministicEmbedder::default(),
                        &updated.title,
                        &updated.body,
                    );
                    let _ = engine.rcu().upsert_node(
                        Some(&conn),
                        IndexedNode::from_record(&updated),
                        vec,
                        &mod_ts,
                    );
                }
            }
        }
    }
    Ok(())
}

fn run_ingest_hook_cli(args: IngestHookArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    if let Some(tp) = args.transcript.as_deref() {
        let Some(home) = resolve_home_dir_opt() else {
            eprintln!("HOME environment variable is required for verified transcript ingestion");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        let conv_id = args
            .conversation_id
            .as_deref()
            .unwrap_or("cli-ingest-session");
        match sync_verified_transcript_turn(
            &ws,
            &home,
            tp,
            conv_id,
            args.socket,
            args.db,
            args.origin_trace_id,
        ) {
            Ok((accepted, offset)) => {
                if args.json {
                    println!(
                        "{}",
                        json!({
                            "mode": "transcript",
                            "accepted": accepted,
                            "watermarked_offset": offset
                        })
                    );
                } else {
                    println!(
                        "cortex ingest-hook: synced transcript (accepted={accepted}, offset={offset})"
                    );
                }
                return ExitCode::from(EXIT_OK);
            }
            Err(e) => {
                eprintln!("cortex ingest-hook transcript error: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        }
    }

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let _ = engine.reload_constitution_from_workspace(&ws);
    let ns = resolve_workspace_namespace(&ws, None);
    let now_iso = monotonic_iso8601_utc();

    if let Some(md_path) = args.md.as_deref() {
        let target = if md_path.is_absolute() {
            md_path.to_path_buf()
        } else {
            ws.join(md_path)
        };
        match engine.sync_markdown_file(&target, &ns, &now_iso) {
            Ok(res) => {
                let _ = engine.persist_snapshot();
                if args.json {
                    println!(
                        "{}",
                        json!({
                            "mode": "markdown_readonly",
                            "uid": res.node.uid,
                            "epistemic_status": res.node.epistemic_status.as_str(),
                            "downgraded_from_unapproved_claim": res.downgraded_to_provisional
                        })
                    );
                } else {
                    println!(
                        "cortex ingest-hook: synced {} -> {} (downgraded={})",
                        target.display(),
                        res.node.epistemic_status.as_str(),
                        res.downgraded_to_provisional
                    );
                }
                return ExitCode::from(EXIT_OK);
            }
            Err(e) => {
                eprintln!("cortex ingest-hook markdown sync failed: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    }

    if let Some(text) = args.text.as_deref() {
        match engine.ingest_ugate_text_block(
            &ns,
            text,
            Some(&args.lang),
            IngestOrigin::AutoIngestHook,
            Sensitivity::LocalOnly,
            args.origin_trace_id.as_deref(),
            &now_iso,
        ) {
            Ok(outcomes) => {
                let _ = engine.persist_snapshot();
                if args.json {
                    println!("{}", serde_json::to_string(&outcomes).unwrap_or_default());
                } else {
                    println!(
                        "cortex ingest-hook: processed {} proposition(s)",
                        outcomes.len()
                    );
                }
                return ExitCode::from(EXIT_OK);
            }
            Err(e) => {
                eprintln!("cortex ingest-hook text failed: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    }

    eprintln!("cortex ingest-hook requires one of `--text`, `--md`, or `--transcript`");
    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
}

fn run_eval_cli(args: EvalArgs) -> ExitCode {
    let pr_opt = if args.pr_corpus.exists() || fs::symlink_metadata(&args.pr_corpus).is_ok() {
        Some(args.pr_corpus.as_path())
    } else {
        None
    };
    match run_full_evaluation(&args.ugate_corpus, &args.recall_corpus, pr_opt) {
        Ok(report) => {
            if args.json {
                if let Ok(s) = serde_json::to_string_pretty(&report) {
                    println!("{s}");
                }
            } else {
                let pr_clause = match report.pr_benchmark.as_ref() {
                    Some(pr) => format!(
                        " | PilotPRs(n={}, teams={}, FP={:.2}%, FN={:.2}%, tamper={:.1}%, supp={:.1}%)",
                        pr.total_prs,
                        pr.distinct_teams,
                        pr.false_positive_rate * 100.0,
                        pr.false_negative_rate * 100.0,
                        pr.tamper_catch_rate * 100.0,
                        pr.suppression_catch_rate * 100.0,
                    ),
                    None => String::new(),
                };
                println!(
                    "cortex eval: U-Gate(n={}, FP={:.2}%, FN={:.2}%, NQ_Drop={:.2}%, stems={}/{}, routes={}/{}) | Recall(n={}, MRR@5={:.4}, dep_leak={:.2}, prov_leak={:.2}, egress_leak={:.2}, bola_leak={:.2}){} -> {}",
                    report.ugate.total_cases,
                    report.ugate.fp_rate * 100.0,
                    report.ugate.fn_rate * 100.0,
                    report.ugate.normative_question_drop_rate * 100.0,
                    report.ugate.stem_probes_passed,
                    report.ugate.stem_probes_total,
                    report.ugate.routing_pairs_passed,
                    report.ugate.routing_pairs_total,
                    report.recall.total_queries,
                    report.recall.mrr_at_5,
                    report.recall.deprecated_leakage,
                    report.recall.provisional_leakage,
                    report.recall.egress_leakage,
                    report.recall.bola_leakage,
                    pr_clause,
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
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn run_serve_cli(args: ServeArgs) -> ExitCode {
    let rt = match build_tokio_runtime(args.workers) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to build tokio runtime: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let cortex_home = resolve_cortex_home_dir();
    if let Err(e) = ensure_private_dir(&cortex_home) {
        eprintln!("failed to initialize {}: {e}", cortex_home.display());
        return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
    }

    let db_path = args
        .db
        .unwrap_or_else(|| cortex_home.join("cortex.sqlite"));
    let code_db_path = args
        .code_db
        .unwrap_or_else(|| cortex_home.join("cortex_code.sqlite"));
    let snapshot_path = db_path
        .parent()
        .map(|p| p.join("snapshot.bin"))
        .unwrap_or_else(|| cortex_home.join("snapshot.bin"));
    let snapshot_key_path = db_path
        .parent()
        .map(|p| p.join("snapshot.key"))
        .unwrap_or_else(|| cortex_home.join("snapshot.key"));

    let engine = match CortexEngine::open(
        &db_path,
        Some(&code_db_path),
        Some(&snapshot_path),
        Some(&snapshot_key_path),
        args.workers.max(4),
    ) {
        Ok(eng) => Arc::new(eng),
        Err(e) => {
            eprintln!("failed to open CortexEngine: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    if let Ok(cwd) = std::env::current_dir() {
        let _ = ensure_ws_cap_token(&cwd);
        let _ = engine.reload_constitution_from_workspace(&cwd);
    }

    let socket_path = args.socket.unwrap_or_else(resolve_default_socket_path);
    let cfg = cortex_cli::serve::DaemonConfig {
        socket_path,
        launchd_socket_name: args.launchd_socket,
        systemd_notify: args.systemd_notify,
        local_endpoint_verified: args.verify_local_endpoint,
        ..cortex_cli::serve::DaemonConfig::default()
    };

    let state = Arc::new(cortex_cli::serve::DaemonState::with_cortex_engine(
        cfg.clone(),
        engine,
    ));

    let res = rt.block_on(async move {
        let listener = cortex_cli::serve::acquire_daemon_listener(&cfg)?;
        let shutdown_flag = Arc::clone(&state.shutdown_flag);
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                shutdown_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        });
        cortex_cli::serve::serve_with_listener(listener, state).await
    });

    match res {
        Ok(()) => ExitCode::from(EXIT_OK),
        Err(e) => {
            eprintln!("cortex serve failed: {e}");
            ExitCode::from(CanonicalExitCode::IpcProtocolError)
        }
    }
}

fn run_recall_cli(args: RecallArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let rt = match build_tokio_runtime(2) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to build tokio runtime: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let socket_path = args.socket.unwrap_or_else(resolve_default_socket_path);
    let env_egress = std::env::var("CORTEX_EGRESS_MODE").ok();
    let opts = ClientConnectOptions {
        socket_path,
        workspace_dir: ws,
        requested_egress_mode: env_egress,
        local_endpoint_verified: args.verify_local_endpoint,
        origin_trace_id: std::env::var("CORTEX_ORIGIN_TRACE_ID").ok(),
        timeout: Duration::from_secs(5),
    };

    let res = rt.block_on(async move {
        let mut client =
            IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
        client
            .recall_context(args.query, args.namespace, args.token_budget)
            .await
    });

    match res {
        Ok(out) => {
            if args.json {
                match serde_json::to_string_pretty(&out) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("json serialization error: {e}");
                        return ExitCode::from(CanonicalExitCode::IpcProtocolError);
                    }
                }
            } else {
                println!("{}", out.xml_context);
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex recall error: {e}");
            ExitCode::from(CanonicalExitCode::IpcProtocolError)
        }
    }
}

fn run_status_cli(args: StatusArgs) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let rt = match build_tokio_runtime(2) {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("failed to build tokio runtime: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let socket_path = args.socket.unwrap_or_else(resolve_default_socket_path);
    let opts = ClientConnectOptions {
        socket_path,
        workspace_dir: ws,
        requested_egress_mode: std::env::var("CORTEX_EGRESS_MODE").ok(),
        local_endpoint_verified: false,
        origin_trace_id: None,
        timeout: Duration::from_secs(5),
    };

    let res = rt.block_on(async move {
        let mut client =
            IpcClient::connect_and_handshake(&opts, resolve_cortex_git_token_path).await?;
        client.status().await
    });

    match res {
        Ok(st) => {
            if args.json {
                if let Ok(s) = serde_json::to_string_pretty(&st) {
                    println!("{s}");
                }
            } else {
                println!(
                    "cortex serve: version={} build={} git_sha={} schema={} model={} egress={} namespace={} active_nodes={} uptime={}s",
                    st.version,
                    st.build_version,
                    st.git_sha,
                    st.schema_version,
                    st.model_id,
                    st.effective_egress_mode,
                    st.bound_namespace,
                    st.active_nodes,
                    st.uptime_secs
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex status error: {e}");
            ExitCode::from(CanonicalExitCode::IpcProtocolError)
        }
    }
}
