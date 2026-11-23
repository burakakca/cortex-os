//! Human-in-the-loop governance commands (`calibrate`, `decide`, `approve`, `reject`) wired to
//! `/dev/tty` 4-digit CSPRNG human presence PIN (`GAP-02`, `D2`) and Ed25519 SSHSIG M-of-N quorum.

#![forbid(unsafe_code)]

pub mod approve;
mod approve_tx;
pub mod decide;
pub mod sig_verify;

pub use approve::{run_approve_cli, run_approve_cli_with_quorum};
pub use decide::run_decide_cli;

use super::common::{open_local_cli_engine, resolve_workspace_or_cwd};
use crate::calibrate::{
    build_constitution_from_choices, default_dilemma_choices, parse_dilemma_answers,
    prompt_interactive_dilemmas, write_constitution_yaml,
};
use crate::cli::CalibrateArgs;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::{verify_human_tty_presence_for_db, CORTEX_ORIGIN_TRACE_ENV};
use cortex_core::db::nodes::reject_hitl_mutation;
use serde_json::json;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

pub fn run_calibrate_cli(args: CalibrateArgs) -> ExitCode {
    if std::env::var_os(CORTEX_ORIGIN_TRACE_ENV)
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        eprintln!(
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is non-empty; subagent sessions cannot run `cortex calibrate`."
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    if let Err(msg) = verify_human_tty_presence_for_db(
        "cortex calibrate",
        &ws.display().to_string(),
        None,
        false,
    ) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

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
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("POLICY_TAMPER_DETECTED: cortex calibrate write failed: {e}");
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        }
        Err(e) => {
            eprintln!("cortex calibrate write failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

pub fn run_reject_cli_impl(
    mutation_id: String,
    reviewer: String,
    reason: String,
    workspace: Option<PathBuf>,
    db: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex reject",
        &mutation_id,
        db.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let mut_trimmed = mutation_id.trim();
    let rev_trimmed = reviewer.trim();
    let reason_trimmed = reason.trim();
    if mut_trimmed.is_empty() || rev_trimmed.is_empty() || reason_trimmed.is_empty() {
        eprintln!("cortex reject: `mutation_id`, `--reviewer`, and `--reason` must not be empty");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if let Err(e) = resolve_workspace_or_cwd(workspace) {
        eprintln!("{e}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let engine = match open_local_cli_engine(db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let conn = match engine.cortex_pool().acquire() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("failed acquiring DB connection: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let now_iso = monotonic_iso8601_utc();
    match reject_hitl_mutation(&conn, mut_trimmed, &now_iso, reason_trimmed) {
        Ok(true) => {
            if emit_json {
                println!(
                    "{}",
                    json!({
                        "status": "rejected",
                        "mutation_id": mut_trimmed,
                        "reviewer": rev_trimmed,
                        "reason": reason_trimmed,
                        "resolved_at": now_iso,
                        "verification_channel": verified_channel,
                    })
                );
            } else {
                println!(
                    "cortex reject: rejected {} by {} ({})",
                    mut_trimmed, rev_trimmed, reason_trimmed
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(false) => {
            eprintln!("cortex reject: mutation_id '{mut_trimmed}' not found or not PENDING");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
        Err(e) => {
            eprintln!("cortex reject failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}
