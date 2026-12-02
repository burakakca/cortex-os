//! Strictly read-only `--dry-run` CLI dispatcher for `cortex upgrade` (`--adopt`, `--rollback`,
//! `--restart-service`, and default upgrade planning; writes ZERO files).

#![forbid(unsafe_code)]

use super::common::resolve_home_dir_opt;
use super::service_cmd::ServicePlatform;
use super::upgrade_render::{emit_json_with_optional_restart, print_restart_plan_text};
use super::upgrade_restart::{
    classify_restart_plan_err, inspect_upgrade_restart_plan_with_refresh,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::upgrade::{
    UpgradeOptions, adopt_workspace_plan, list_backup_ids, plan_upgrade, resolve_backup_dir,
    resolve_upgrade_backups_dir, verify_backup_dir,
};
use serde_json::json;
use std::path::Path;
use std::process::ExitCode;

#[allow(clippy::too_many_arguments)]
pub(super) fn run_upgrade_dry_run_cli(
    opts: &UpgradeOptions,
    ws: &Path,
    adopt: bool,
    rollback: Option<&str>,
    restart_service: bool,
    refresh_service_unit: bool,
    json_out: bool,
) -> ExitCode {
    if adopt {
        return match adopt_workspace_plan(opts) {
            Ok((_manifest, report)) => {
                if json_out {
                    if let Ok(s) = serde_json::to_string_pretty(&report) {
                        println!("{s}");
                    }
                } else {
                    println!(
                        "cortex upgrade --adopt --dry-run (version={}, entries={}, preserved_user_data={})",
                        report.cortex_version,
                        report.adopted_entries.len(),
                        report.preserved_user_data.len()
                    );
                    for e in &report.adopted_entries {
                        println!(
                            "  [{}] {} ({:?}, {})",
                            e.status, e.path, e.mode, e.managed_version
                        );
                    }
                    for u in &report.preserved_user_data {
                        println!("  [USER_DATA_PRESERVED] {u}");
                    }
                }
                ExitCode::from(EXIT_OK)
            }
            Err(err) => {
                eprintln!("cortex upgrade --adopt --dry-run failed: {err}");
                ExitCode::from(err.exit_code())
            }
        };
    }

    let restart_plan_opt = if restart_service {
        let Some(home_dir) = resolve_home_dir_opt() else {
            eprintln!("cortex upgrade --restart-service: HOME environment variable is unset");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        match inspect_upgrade_restart_plan_with_refresh(
            ServicePlatform::current(),
            &home_dir,
            &opts.cortex_home,
            &opts.effective_socket_path(),
            ws,
            rollback.is_some(),
            None,
            refresh_service_unit,
        ) {
            Ok(rp) => Some(rp),
            Err(msg) => {
                eprintln!("cortex upgrade --restart-service --dry-run failed: {msg}");
                return ExitCode::from(classify_restart_plan_err(&msg));
            }
        }
    } else {
        None
    };

    if let Some(bid_raw) = rollback {
        let chosen = if bid_raw.is_empty() || bid_raw == "latest" {
            match list_backup_ids(&opts.workspace, &opts.cortex_home) {
                Ok(ids) => match ids.into_iter().next() {
                    Some(id) => id,
                    None => {
                        eprintln!(
                            "cortex upgrade --rollback --dry-run: no backups found under `{}` or legacy `.cortex/backups/`",
                            resolve_upgrade_backups_dir(&opts.cortex_home, &opts.workspace)
                                .display()
                        );
                        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                    }
                },
                Err(e) => {
                    eprintln!("cortex upgrade --rollback --dry-run failed: {e}");
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }
        } else {
            bid_raw.to_string()
        };
        let bdir = match resolve_backup_dir(&opts.workspace, &opts.cortex_home, &chosen) {
            Ok(dir) => dir,
            Err(msg) => {
                eprintln!("cortex upgrade --rollback --dry-run failed: {msg}");
                let code = if msg.contains("POLICY_TAMPER_DETECTED") {
                    CanonicalExitCode::PolicyTamperDetected
                } else {
                    CanonicalExitCode::ShallowRepoOrUsage
                };
                return ExitCode::from(code);
            }
        };
        return match verify_backup_dir(&bdir) {
            Ok(manifest) => {
                if json_out {
                    let base = json!({
                        "dry_run": true,
                        "action": "rollback",
                        "verified": true,
                        "backup": manifest,
                    });
                    let extra = restart_plan_opt
                        .as_ref()
                        .and_then(|rp| serde_json::to_value(rp).ok())
                        .map(|v| ("restart_service", v));
                    emit_json_with_optional_restart(&base, extra);
                } else {
                    println!(
                        "cortex upgrade --rollback --dry-run: backup `{}` verified (files={}, databases={})",
                        manifest.backup_id,
                        manifest.files.len(),
                        manifest.databases.len()
                    );
                    if let Some(ref rp) = restart_plan_opt {
                        print_restart_plan_text(rp);
                    }
                }
                ExitCode::from(EXIT_OK)
            }
            Err(msg) => {
                eprintln!("cortex upgrade --rollback --dry-run failed: {msg}");
                let code = if msg.contains("CHECKSUM_MISMATCH") {
                    CanonicalExitCode::ChecksumMismatch
                } else {
                    CanonicalExitCode::PolicyTamperDetected
                };
                ExitCode::from(code)
            }
        };
    }

    match plan_upgrade(opts) {
        Ok(plan) => {
            if json_out {
                let extra = restart_plan_opt
                    .as_ref()
                    .and_then(|rp| serde_json::to_value(rp).ok())
                    .map(|v| ("restart_service", v));
                emit_json_with_optional_restart(&plan, extra);
            } else {
                println!(
                    "cortex upgrade --dry-run: {} -> {} (delta={}, manifest_present={}, up_to_date={})",
                    plan.from_version,
                    plan.to_version,
                    plan.semver_delta.as_str(),
                    plan.manifest_present,
                    plan.up_to_date_managed_files
                );
                for item in &plan.entries {
                    println!(
                        "  [{}] {}: {}",
                        item.classification.as_str(),
                        item.path,
                        item.detail
                    );
                }
                println!("recommendation: {}", plan.recommendation);
                if let Some(ref rp) = restart_plan_opt {
                    print_restart_plan_text(rp);
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            eprintln!("cortex upgrade --dry-run failed: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}
