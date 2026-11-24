//! Direct human decision recording (`cortex decide`) gated on `/dev/tty` 4-digit CSPRNG PIN
//! and fail-closed `local_only` sensitivity default (`#40`).

#![forbid(unsafe_code)]

use super::{ensure_registry_has_active_maintainers, ensure_target_within_workspace};
use crate::cli::DecideArgs;
use crate::commands::common::{
    open_local_cli_engine, resolve_workspace_namespace, resolve_workspace_or_cwd,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use cortex_core::db::record_hitl_approval;
use cortex_core::{
    HumanDecideRequest, MaintainersRegistry, NodeType, Reversibility, Sensitivity,
};
use serde_json::json;
use std::process::ExitCode;

pub fn run_decide_cli(args: DecideArgs) -> ExitCode {
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex decide",
        &args.title,
        args.db.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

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

    // Fail closed on any `_genesis/maintainers.toml` tamper/parse error.
    let registry_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("POLICY_TAMPER_DETECTED: failed reading `_genesis/maintainers.toml`: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let trust_utc = monotonic_iso8601_utc();
    if let Err(msg) = ensure_registry_has_active_maintainers(registry_opt.as_ref(), &trust_utc) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if let Some(reg) = registry_opt.as_ref() {
        let required = reg.effective_quorum(rev == Reversibility::OneWayDoor, &trust_utc);
        if required > 1 {
            eprintln!(
                "QUORUM_REQUIRED: `_genesis/maintainers.toml` requires {required} maintainer approvals for this decision; `cortex decide` records a single unsigned approval. Stage it as an ADR and approve with maintainer SSHSIGs (`cortex approve --sig`)."
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    }

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let ns = resolve_workspace_namespace(&ws, args.namespace.as_deref());
    if let Err(msg) = ensure_target_within_workspace(&ws, &ns) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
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
            if let Ok(conn) = engine.cortex_pool().acquire() {
                let _ = record_hitl_approval(
                    &conn,
                    &format!("DECIDE-{}", rec.uid),
                    "local_human_tty",
                    &verified_channel,
                    None,
                    &now_iso,
                );
            }
            let _ = engine.persist_snapshot();
            if args.json {
                println!(
                    "{}",
                    json!({
                        "uid": rec.uid,
                        "namespace": rec.namespace,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "reversibility": rec.reversibility.as_str(),
                        "verification_channel": verified_channel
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
