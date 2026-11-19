//! Modular command dispatchers keeping `main.rs` a `< 120` LOC thin entrypoint.

#![forbid(unsafe_code)]

pub mod adr_cmd;
pub mod adr_sync;
pub mod common;
pub mod daemon;
pub mod governance;
pub mod hooks;
pub mod hooks_ext;
pub mod init_cmd;
pub mod memory;
pub mod outbox_cmd;
pub mod rules_cmd;
pub mod scip_critic_cmd;
pub mod scip_eval;
pub mod synth_export_cmd;

use crate::cli::Commands;
use crate::exit_codes::CanonicalExitCode;
use crate::runtime_init::{init_cortex_runtimes, CommandInitPolicy, SubcommandLazyResource};
use std::process::ExitCode;

pub fn dispatch_command(command: Commands, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    match command {
        Commands::Doctor(args) => daemon::run_doctor_cli(args, heavy_gate),
        Commands::CiCheck(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            scip_eval::run_ci_check_cli(args, heavy_gate)
        }
        Commands::SynthesizeRule(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            rules_cmd::run_synthesize_rule_cli(args, heavy_gate)
        }
        Commands::Rules(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            rules_cmd::run_rules_cli(args)
        }
        Commands::ExportRule(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            rules_cmd::run_export_rule_cli(args)
        }
        Commands::HookAgy(args) => hooks::run_hook_agy_cli(args, heavy_gate),
        Commands::HookGemini(args) => hooks::run_hook_gemini_cli(args, heavy_gate),
        Commands::HookClaude(args) => hooks::run_hook_claude_cli(args, heavy_gate),
        Commands::HookCursor(args) => hooks::run_hook_cursor_cli(args, heavy_gate),
        Commands::HookOpenCode(args) => hooks::run_hook_opencode_cli(args, heavy_gate),
        Commands::HookPi(args) => hooks::run_hook_pi_cli(args, heavy_gate),
        Commands::McpStdio(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            daemon::run_mcp_stdio_cli(args, heavy_gate)
        }
        Commands::Init(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            init_cmd::run_init_cli(args)
        }
        Commands::Calibrate(args) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            governance::run_calibrate_cli(args)
        }
        Commands::Bootstrap(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            init_cmd::run_bootstrap_cli(args)
        }
        Commands::Decide(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            governance::run_decide_cli(args)
        }
        Commands::Approve(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            governance::run_approve_cli(args)
        }
        Commands::Adr(args) => {
            if heavy_gate.policy() == CommandInitPolicy::LazyStatefulAllowed {
                let _ = heavy_gate.get_or_try_init(|| Ok(()));
            }
            adr_cmd::run_adr_cli(args)
        }
        Commands::Outbox(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            outbox_cmd::run_outbox_cli(args)
        }
        Commands::Feedback(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            outbox_cmd::run_feedback_cli(args)
        }
        Commands::IngestHook(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            memory::run_ingest_hook_cli(args)
        }
        Commands::Eval(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            scip_eval::run_eval_cli(args)
        }
        Commands::Serve(args) => {
            if let Err(e) = heavy_gate.get_or_try_init(|| init_cortex_runtimes(args.workers)) {
                eprintln!("runtime initialization failed: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
            daemon::run_serve_cli(args)
        }
        Commands::Recall(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            daemon::run_recall_cli(args)
        }
        Commands::Status(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            daemon::run_status_cli(args)
        }
        Commands::Scip(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            scip_eval::run_scip_cli(args)
        }
        Commands::Critic(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            scip_eval::run_critic_cli(args)
        }
        Commands::Orchestrate(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            scip_eval::run_orchestrate_cli(args)
        }
        Commands::Toolchain(tc) => {
            debug_assert_eq!(heavy_gate.policy(), CommandInitPolicy::StatelessZeroModel);
            daemon::run_toolchain_cli(tc)
        }
    }
}
