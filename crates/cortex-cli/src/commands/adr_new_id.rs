//! Read-only collision-safe ADR UID generator (`cortex adr new-id`, `ADR-20261215-2C9408`).
//!
//! Strictly `StatelessZeroDb` (`0` SQLite opens, `0` embedding models, `0` filesystem writes).

#![forbid(unsafe_code)]

use super::adr_template::render_adr_template;
use super::common::resolve_workspace_or_cwd;
use crate::cli::AdrPresetArg;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_core::schema::Sensitivity;
use cortex_core::{
    AdrScanError, current_utc_yyyymmdd_and_iso_date, generate_collision_safe_adr_uid_with,
    scan_workspace_adr_uids_nofollow,
};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

fn emit_new_id_error(code: &str, message: &str, emit_json: bool, exit_code: CanonicalExitCode) -> ExitCode {
    if emit_json {
        let mut extra = serde_json::Map::new();
        extra.insert("error".to_string(), json!(code));
        crate::fmt::emit_cli_json_error_with_fields(exit_code, Some(code), message, Some(extra));
    } else {
        eprintln!("cortex adr new-id: {code}: {message}");
    }
    ExitCode::from(exit_code)
}

/// Execute `cortex adr new-id [--json] [--workspace <DIR>]` strictly read-only (`0` writes).
pub fn run_adr_new_id_cli(workspace: Option<PathBuf>, emit_json: bool) -> ExitCode {
    run_adr_new_id_cli_with_template(workspace, None, emit_json)
}

/// Execute `cortex adr new-id [--template standard|lightweight] [--json] [--workspace <DIR>]`
/// strictly read-only (`0` SQLite opens, `0` disk writes).
pub fn run_adr_new_id_cli_with_template(
    workspace: Option<PathBuf>,
    template: Option<AdrPresetArg>,
    emit_json: bool,
) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            return emit_new_id_error(
                "CLI_USAGE_ERROR",
                &e,
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
            );
        }
    };

    let occupied = match scan_workspace_adr_uids_nofollow(&ws) {
        Ok(set) => set,
        Err(AdrScanError::Tamper(msg)) => {
            return emit_new_id_error(
                "POLICY_TAMPER_DETECTED",
                &msg,
                emit_json,
                CanonicalExitCode::PolicyTamperDetected,
            );
        }
        Err(AdrScanError::LimitOrIo(msg)) => {
            return emit_new_id_error(
                "CLI_USAGE_ERROR",
                &msg,
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
            );
        }
    };

    let (yyyymmdd, date_utc) = current_utc_yyyymmdd_and_iso_date();
    let uid = match generate_collision_safe_adr_uid_with(&yyyymmdd, |cand| {
        Ok(occupied.contains(&cand.to_ascii_uppercase()))
    }) {
        Ok(u) => u,
        Err(msg) => {
            return emit_new_id_error(
                "CLI_USAGE_ERROR",
                &msg,
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
            );
        }
    };

    if let Some(preset) = template {
        let rendered = render_adr_template(
            &uid,
            "Decision Title",
            &date_utc,
            preset,
            Sensitivity::Shareable,
        );
        if emit_json {
            crate::fmt::print_json(&json!({
                "uid": uid,
                "date_utc": date_utc,
                "filename_prefix": uid,
                "preset": preset.as_str(),
                "template": rendered,
            }));
        } else {
            print!("{rendered}");
        }
    } else if emit_json {
        crate::fmt::print_json(&json!({
            "uid": uid,
            "date_utc": date_utc,
            "filename_prefix": uid,
        }));
    } else {
        println!("{uid}");
    }
    ExitCode::from(EXIT_OK)
}
