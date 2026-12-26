//! Modular command dispatchers keeping `main.rs` a `< 120` LOC thin entrypoint.

#![forbid(unsafe_code)]

pub mod admin_cmd;
pub mod adr_amend;
pub mod adr_cmd;
pub mod adr_conflict_cmd;
mod adr_conflict_rbac;
pub mod adr_health_cmd;
pub mod adr_new_id;
pub mod adr_registry_cmd;
pub(crate) mod adr_review_card;
pub mod adr_review_cmd;
mod adr_review_commit;
pub(crate) mod adr_review_helpers;
mod adr_review_import;
pub(crate) mod adr_review_lifecycle_card;
pub mod adr_site_cmd;
mod adr_stamp_cmd;
pub(crate) mod adr_stamp_preflight;
pub mod adr_supersede_link;
pub mod adr_sync;
pub(crate) mod adr_sync_guard;
pub mod audit_pack_cmd;
pub mod common;
mod common_io;
pub mod consolidate_cmd;
pub(crate) mod consolidate_conflicts;
pub(crate) mod consolidate_display;
pub(crate) mod consolidate_shadow;
pub mod daemon;
pub mod daemon_detach;
pub mod governance;
pub mod hooks;
pub(crate) mod hooks_common;
pub mod hooks_ext;
pub(crate) mod hooks_payload;
pub(crate) mod hooks_stop;
pub mod inbox_cmd;
pub(crate) mod inbox_scan;
pub mod init_bootstrap;
pub mod init_cmd;
mod init_full_power;
pub mod lint_cmd;
mod lint_diff;
pub mod memory;
pub mod outbox_cmd;
pub mod pack_cmd;
pub(crate) mod pack_cmd_install;
pub(crate) mod pack_cmd_lifecycle;
pub(crate) mod pack_cmd_ops;
pub mod policy_cmd;
pub mod policy_cmd_ops;
pub(crate) mod prose_paths;
pub mod relay_cmd;
pub mod rules_cmd;
pub mod scip_critic_cmd;
pub mod scip_eval;
pub mod service_cmd;
pub mod service_lifecycle;
pub mod spec_cmd;
pub mod synth_export_cmd;
pub mod upgrade_cmd;
pub(crate) mod upgrade_dry_run;
pub(crate) mod upgrade_render;
pub mod upgrade_restart;

use crate::cli::{
    AuditSubcommand, Commands, DevcontainerSubcommand, RelaySubcommand, SpecSubcommand,
    StatsSubcommand, SyncSubcommand,
};
use crate::exit_codes::CanonicalExitCode;
use crate::runtime_init::{init_cortex_runtimes, CommandInitPolicy, SubcommandLazyResource};
use std::process::ExitCode;

fn dispatch_sync_subcommand(action: SyncSubcommand) -> ExitCode {
    match action {
        SyncSubcommand::Push {
            relay_url,
            project_id,
            token,
            workspace,
            db,
            keyring,
            key_id,
            uid,
            signer,
            sign_key,
            veto,
            json,
        } => relay_cmd::run_sync_push_cli_with_signing(
            relay_url,
            project_id,
            token,
            workspace,
            db,
            keyring,
            key_id,
            uid,
            json,
            relay_cmd::RelaySigningOptions {
                signer,
                sign_key,
                veto,
            },
        ),
        SyncSubcommand::Pull {
            relay_url,
            project_id,
            token,
            workspace,
            db,
            keyring,
            since,
            limit,
            json,
        } => relay_cmd::run_sync_pull_cli_impl(
            relay_url,
            project_id,
            token,
            workspace,
            db,
            keyring,
            since,
            limit,
            json,
        ),
        SyncSubcommand::Shred {
            relay_url,
            project_id,
            token,
            workspace,
            keyring,
            key_id,
            uid,
            signer,
            sign_key,
            veto,
            json,
        } => relay_cmd::run_sync_shred_cli_with_signing(
            relay_url,
            project_id,
            token,
            workspace,
            keyring,
            key_id,
            uid,
            json,
            relay_cmd::RelaySigningOptions {
                signer,
                sign_key,
                veto,
            },
        ),
    }
}

fn dispatch_audit_subcommand(action: AuditSubcommand) -> ExitCode {
    match action {
        AuditSubcommand::Verify { events_db, json } => {
            audit_pack_cmd::run_audit_verify_cli_impl(events_db, json)
        }
        AuditSubcommand::Export {
            out,
            events_db,
            limit,
            json,
        } => audit_pack_cmd::run_audit_export_cli_impl(out, events_db, limit, json),
        AuditSubcommand::Revisions {
            workspace,
            db,
            entity_id,
            limit,
            json,
        } => audit_pack_cmd::run_audit_revisions_cli_impl(workspace, db, entity_id, limit, json),
    }
}

fn assert_gate_policy(heavy_gate: &SubcommandLazyResource<()>, expected: CommandInitPolicy) {
    debug_assert_eq!(heavy_gate.policy(), expected);
}

fn ensure_lazy_gate(heavy_gate: &SubcommandLazyResource<()>, fallback_policy: Option<CommandInitPolicy>) {
    if heavy_gate.policy() == CommandInitPolicy::LazyStatefulAllowed {
        let _ = heavy_gate.get_or_try_init(|| Ok(()));
    } else if let Some(expected) = fallback_policy {
        debug_assert_eq!(heavy_gate.policy(), expected);
    }
}

fn dispatch_stats_subcommand(action: StatsSubcommand) -> ExitCode {
    match action {
        StatsSubcommand::Tokens {
            workspace,
            db,
            events_db,
            days,
            json,
        } => admin_cmd::run_stats_tokens_cli_impl(workspace, db, events_db, days, json),
        StatsSubcommand::Quality {
            days,
            metrics_file,
            since_current_build,
            json,
        } => admin_cmd::run_stats_quality_cli_impl(days, metrics_file, since_current_build, json),
    }
}

fn dispatch_relay_subcommand(action: RelaySubcommand) -> ExitCode {
    match action {
        RelaySubcommand::Serve {
            host,
            port,
            db,
            allow_non_loopback,
            tokens,
            token_file,
            json,
        } => relay_cmd::run_relay_serve_cli_impl(
            host,
            port,
            db,
            allow_non_loopback,
            tokens,
            token_file,
            json,
        ),
    }
}

pub fn dispatch_command(command: Commands, heavy_gate: &SubcommandLazyResource<()>) -> ExitCode {
    match command {
        Commands::Doctor(args) => daemon::run_doctor_cli(args, heavy_gate),
        Commands::Lint(args) => lint_cmd::run_lint_cli(args, heavy_gate),
        Commands::Inbox(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
            inbox_cmd::run_inbox_cli(args)
        }
        Commands::Upgrade(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
            upgrade_cmd::run_upgrade_cli(args)
        }
        Commands::Service(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
            service_cmd::run_service_cli(args)
        }
        Commands::CiCheck(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
            scip_eval::run_ci_check_cli(args, heavy_gate)
        }
        Commands::SynthesizeRule(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
            rules_cmd::run_synthesize_rule_cli(args, heavy_gate)
        }
        Commands::Rules(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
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
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
            daemon::run_mcp_stdio_cli(args, heavy_gate)
        }
        Commands::Init(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            let (template, parent_policy, write_lock) =
                (args.template.clone(), args.parent_policy.clone(), args.write_policy_lock);
            init_cmd::run_init_with_template(
                args, template.as_deref(), parent_policy.as_deref(), write_lock, None, None,
            )
        }
        Commands::Calibrate(args) => {
            ensure_lazy_gate(heavy_gate, Some(CommandInitPolicy::StatelessZeroDb));
            let opts = crate::calibrate::CalibrateOptions {
                personal: args.personal,
                project: args.project,
                force: args.force,
                reset_axioms: args.reset_axioms,
                cortex_home: args.cortex_home.clone(),
            };
            governance::run_calibrate_cli_with_options(args, opts)
        }
        Commands::Bootstrap(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
            init_cmd::run_bootstrap_cli(args)
        }
        Commands::Decide(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            let signing = governance::DecideSigningOptions {
                signer: args.signer.clone(),
                sign_key: args.sign_key.clone(),
                sig: args.sig.clone(),
                sig_file: args.sig_file.clone(),
            };
            governance::run_decide_cli_with_options(args, signing)
        }
        Commands::Approve(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            let q = args.quorum;
            governance::run_approve_cli_with_quorum(args, q)
        }
        Commands::Reject(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
            let signing = governance::RejectSigningOptions {
                signer: args.signer,
                sign_key: args.sign_key,
                sig: args.sig,
                sig_file: args.sig_file,
            };
            governance::run_reject_cli_with_options(
                args.mutation_id,
                args.reviewer,
                args.reason,
                args.workspace,
                args.db,
                args.json,
                signing,
            )
        }
        Commands::Grant(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
            crate::grants::run_grant_cli(args)
        }
        Commands::Policy(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
            policy_cmd::run_policy_cli(args)
        }
        Commands::Adr(args) => {
            ensure_lazy_gate(heavy_gate, None);
            adr_cmd::run_adr_cli(args)
        }
        Commands::Spec(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
            let SpecSubcommand::ToAdr {
                spec,
                uid,
                out_dir,
                path_globs,
                json,
            } = args.action;
            spec_cmd::run_spec_to_adr_cli_impl(spec, uid, out_dir, path_globs, json)
        }
        Commands::Devcontainer(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
            let DevcontainerSubcommand::Init {
                out_dir,
                dry_run,
                json,
            } = args.action;
            spec_cmd::run_devcontainer_init_cli_impl(out_dir, dry_run, json)
        }
        Commands::Tui(args) => {
            ensure_lazy_gate(heavy_gate, None);
            admin_cmd::run_tui_cli_impl(
                args.workspace,
                args.db,
                args.events_db,
                args.snapshot,
                args.days,
                args.json,
            )
        }
        Commands::Ui(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            admin_cmd::run_ui_cli_impl(
                args.host,
                args.port,
                args.workspace,
                args.db,
                args.events_db,
                args.webauthn_store,
            )
        }
        Commands::Stats(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
            dispatch_stats_subcommand(args.action)
        }
        Commands::Gc(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
            admin_cmd::run_gc_cli_impl(args.db, args.events_db, args.days, args.json)
        }
        Commands::Relay(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            dispatch_relay_subcommand(args.action)
        }
        Commands::Sync(args) => {
            ensure_lazy_gate(heavy_gate, Some(CommandInitPolicy::SqliteOnlyZeroModel));
            dispatch_sync_subcommand(args.action)
        }
        Commands::Audit(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
            dispatch_audit_subcommand(args.action)
        }
        Commands::Consolidate(args) => {
            ensure_lazy_gate(heavy_gate, Some(CommandInitPolicy::SqliteOnlyZeroModel));
            consolidate_cmd::run_consolidate_cli_args(args)
        }
        Commands::Outbox(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            outbox_cmd::run_outbox_cli(args)
        }
        Commands::Feedback(args) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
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
            if args.detach || args.stop || args.replace || args.json {
                assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
                return daemon_detach::run_serve_detach_or_stop_cli(args);
            }
            let compute_threads =
                crate::runtime_init::resolve_compute_thread_budget(args.compute_threads);
            if let Err(e) = heavy_gate.get_or_try_init(|| init_cortex_runtimes(compute_threads)) {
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
            assert_gate_policy(heavy_gate, CommandInitPolicy::SqliteOnlyZeroModel);
            scip_eval::run_scip_cli(args)
        }
        Commands::Critic(args) => {
            assert_gate_policy(heavy_gate, if args.synthesize_rule.is_some() { CommandInitPolicy::StatelessZeroDb } else { CommandInitPolicy::SqliteOnlyZeroModel });
            scip_eval::run_critic_cli(args)
        }
        Commands::Orchestrate(args) => {
            let _ = heavy_gate.get_or_try_init(|| Ok(()));
            scip_eval::run_orchestrate_cli(args)
        }
        Commands::Toolchain(tc) => {
            assert_gate_policy(heavy_gate, CommandInitPolicy::StatelessZeroDb);
            daemon::run_toolchain_cli(tc)
        }
    }
}
