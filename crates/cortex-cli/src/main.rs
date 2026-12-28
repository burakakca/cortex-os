#![forbid(unsafe_code)]

use clap::Parser;
use cortex_cli::cli::help::{
    is_help_all_subcommand, render_all_grouped_root_help, render_root_help, root_help_scope,
};
use cortex_cli::cli::Cli;
use cortex_cli::commands::dispatch_command;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_cli::fmt::OutputMode;
use cortex_cli::runtime_init::{
    active_quant_profile_id, set_process_runtime_capability, verify_in_process_ast_engine,
    RuntimeCapabilityTier, SubcommandLazyResource,
};
use std::process::ExitCode;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let kind = e.kind();
            if kind == clap::error::ErrorKind::DisplayHelp
                && let Some(scope) = root_help_scope(std::env::args_os())
            {
                let mode = OutputMode::detect_stdout();
                print!("{}", render_root_help(&mode, scope));
                return ExitCode::from(EXIT_OK);
            }
            if matches!(
                kind,
                clap::error::ErrorKind::InvalidSubcommand | clap::error::ErrorKind::UnknownArgument
            ) && is_help_all_subcommand(std::env::args_os())
            {
                let mode = OutputMode::detect_stdout();
                print!("{}", render_all_grouped_root_help(&mode));
                return ExitCode::from(EXIT_OK);
            }
            let _ = e.print();
            return match kind {
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion => {
                    ExitCode::from(EXIT_OK)
                }
                _ => ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            };
        }
    };

    if cli.all {
        set_process_runtime_capability(RuntimeCapabilityTier::StatelessZeroDb);
        eprintln!("error: `--all` is only valid with `--help` (run `cortex --help --all`)");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if cli.version {
        set_process_runtime_capability(RuntimeCapabilityTier::StatelessZeroDb);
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
        set_process_runtime_capability(RuntimeCapabilityTier::StatelessZeroDb);
        println!(
            "cortex {} (build={}, schema={}, profile={}) — run `cortex --help` for usage",
            cortex_cli::CORTEX_CLI_VERSION,
            cortex_cli::CORTEX_BUILD_VERSION,
            cortex_core::CORTEX_SCHEMA_VERSION,
            active_quant_profile_id()
        );
        return ExitCode::from(EXIT_OK);
    };

    // 3-tier runtime capability guard (`ADR-0006` §2, `M2`):
    // - `StatelessZeroDb`: strictly 0 `SqlitePool` opens AND 0 ML model loads.
    // - `SqliteOnlyZeroModel`: SQLite allowed, strictly 0 ML model loads.
    // - `LazyStatefulAllowed`: full SQLite + lazy single-load neural embedding runtime.
    let heavy_gate: SubcommandLazyResource<()> = SubcommandLazyResource::new(command.init_policy());
    heavy_gate.activate_process_policy();
    dispatch_command(command, &heavy_gate)
}
