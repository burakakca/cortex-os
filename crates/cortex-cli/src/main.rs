use clap::Parser;
use cortex_cli::cli::{Cli, Commands, HookAgyEvent, ToolchainSubcommand};
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_cli::ipc::{
    resolve_client_egress_mode, resolve_default_socket_path, ClientConnectOptions, IpcClient,
};
use cortex_cli::runtime_init::{
    active_quant_profile_id, build_tokio_runtime, init_cortex_runtimes,
    verify_in_process_ast_engine, CommandInitPolicy, SubcommandLazyResource,
};
use cortex_core::ipc_auth::{ensure_ws_cap_token, resolve_cortex_git_token_path};
use cortex_core::CortexEngine;
use std::fs;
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

fn resolve_cortex_home_dir() -> PathBuf {
    if let Some(ch) = std::env::var_os("CORTEX_HOME") {
        if !ch.is_empty() {
            return PathBuf::from(ch);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home).join(".cortex");
        }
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
                        "cortex {} (profile={}, ast-grep-core=in-process-ok, smoke_matches={})",
                        env!("CARGO_PKG_VERSION"),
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
            "cortex {} ({})",
            env!("CARGO_PKG_VERSION"),
            active_quant_profile_id()
        );
        return ExitCode::from(EXIT_OK);
    }

    let Some(command) = cli.command else {
        println!(
            "cortex {} ({}) — run `cortex --help` for usage",
            env!("CARGO_PKG_VERSION"),
            active_quant_profile_id()
        );
        return ExitCode::from(EXIT_OK);
    };

    let init_policy = command.init_policy();
    // Subcommand-gated lazy resource guard: stateless commands (`ci-check`, `doctor`,
    // `hook-agy pre-tool-use`) never initialize heavy runtimes, models, or SQLite pools.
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
            if let Err(code) = check_not_shallow_repo(&ws) {
                return ExitCode::from(code);
            }
            if let Err(err) = verify_in_process_ast_engine() {
                eprintln!("DOC-02 failed: {err}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
            let default_egress = resolve_client_egress_mode(None, false);
            if args.json {
                println!(
                    "{{\"status\":\"ok\",\"profile\":\"{}\",\"ast_grep\":\"in_process\",\"fail_closed_egress\":\"{}\",\"heavy_inits\":{}}}",
                    active_quant_profile_id(),
                    default_egress,
                    heavy_gate.init_call_count()
                );
            } else {
                println!(
                    "cortex doctor: OK (profile={}, ast-grep=in-process, default_egress={}, heavy_inits={})",
                    active_quant_profile_id(),
                    default_egress,
                    heavy_gate.init_call_count()
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Commands::CiCheck(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            if args.tier != 1 && args.tier != 2 {
                eprintln!("invalid --tier {} (expected 1 or 2)", args.tier);
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            if let Ok(cwd) = std::env::current_dir() {
                if let Err(code) = check_not_shallow_repo(&cwd) {
                    return ExitCode::from(code);
                }
            }
            if let Err(err) = verify_in_process_ast_engine() {
                eprintln!("in-process AST engine error: {err}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
            println!(
                "cortex ci-check (Sprint 4 stub): tier={} stateless gate ready (heavy_inits={})",
                args.tier,
                heavy_gate.init_call_count()
            );
            ExitCode::from(EXIT_OK)
        }
        Commands::HookAgy(args) => {
            if args.self_test {
                let fallback = resolve_client_egress_mode(None, false);
                let unverified = resolve_client_egress_mode(Some("strictly_local"), false);
                if fallback != "cloud_llm" || unverified != "cloud_llm" {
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
                    println!("{{\"decision\":\"allow\"}}");
                    ExitCode::from(EXIT_OK)
                }
                Some(HookAgyEvent::PreInvocation) => {
                    println!("{{}}");
                    ExitCode::from(EXIT_OK)
                }
                Some(HookAgyEvent::Stop) => {
                    println!("{{\"decision\":\"stop\"}}");
                    ExitCode::from(EXIT_OK)
                }
                None => {
                    eprintln!("missing hook-agy event (`pre-invocation`, `pre-tool-use`, `stop`, or `--self-test`)");
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                }
            }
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
        Commands::McpStdio(_) => {
            println!("cortex mcp-stdio: Sprint 2 (`EP-03`) subcommand stub");
            ExitCode::from(EXIT_OK)
        }
        Commands::Calibrate(_) => {
            println!("cortex calibrate: Sprint 2 (`EP-03`) subcommand stub");
            ExitCode::from(EXIT_OK)
        }
        Commands::Bootstrap(_) => {
            println!("cortex bootstrap: Sprint 2 (`EP-03`) subcommand stub");
            ExitCode::from(EXIT_OK)
        }
        Commands::Decide(_) => {
            println!("cortex decide: Sprint 2 (`EP-03`) subcommand stub");
            ExitCode::from(EXIT_OK)
        }
        Commands::Approve(_) => {
            println!("cortex approve: Sprint 2 (`EP-03`) subcommand stub");
            ExitCode::from(EXIT_OK)
        }
        Commands::Orchestrate(_) => {
            println!("cortex orchestrate: Sprint 5 (`EP-06`) subcommand stub");
            ExitCode::from(EXIT_OK)
        }
        Commands::Toolchain(tc) => match tc.action {
            ToolchainSubcommand::Install { tool, lockfile } => {
                println!(
                    "cortex toolchain install: Sprint 3 (`EP-04`) stub (tool={}, lockfile={})",
                    tool,
                    lockfile.display()
                );
                ExitCode::from(EXIT_OK)
            }
        },
    }
}

fn run_serve_cli(args: cortex_cli::cli::ServeArgs) -> ExitCode {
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
    let snapshot_path = cortex_home.join("snapshot.bin");
    let snapshot_key_path = cortex_home.join("snapshot.key");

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

fn run_recall_cli(args: cortex_cli::cli::RecallArgs) -> ExitCode {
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

fn run_status_cli(args: cortex_cli::cli::StatusArgs) -> ExitCode {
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
                    "cortex serve: version={} schema={} model={} egress={} namespace={} active_nodes={} uptime={}s",
                    st.version,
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
