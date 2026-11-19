#![forbid(unsafe_code)]

use clap::Parser;
use cortex_cli::cli::Cli;
use cortex_cli::commands::dispatch_command;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_cli::runtime_init::{
    active_quant_profile_id, verify_in_process_ast_engine, SubcommandLazyResource,
};
use std::process::ExitCode;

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

    // Subcommand-gated lazy resource guard: stateless commands (`ci-check`, `doctor`,
    // `mcp-stdio`, `calibrate`, `adr stamp`, `rules lint`, pre-hooks) touch `0` models & `0` SQLite pools.
    let heavy_gate: SubcommandLazyResource<()> = SubcommandLazyResource::new(command.init_policy());
    dispatch_command(command, &heavy_gate)
}
