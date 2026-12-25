//! `cortex upgrade` CLI command handler (`ADR-0001`).
//!
//! Enforces `ensure_human_non_subagent_process("cortex upgrade")` unconditionally (`EXIT 78`) and
//! requires real `/dev/tty` human presence approval for any mutating apply, `--adopt`, or
//! `--rollback` invocation.

#![forbid(unsafe_code)]

use super::common::{resolve_cortex_home_dir, resolve_home_dir_opt, resolve_workspace_or_cwd};
use super::service_cmd::ServicePlatform;
use super::service_lifecycle::{is_service_unit_active, stop_installed_service_verified};
use super::upgrade_dry_run::run_upgrade_dry_run_cli;
use super::upgrade_render::{
    emit_json_with_optional_restart, format_commit_guidance_for_workspace,
    parse_resolve_mode_flags, print_apply_report_text, print_resolve_report,
    prompt_interactive_merge_resolutions_on_tty, resolve_pin_bin_upgrade_override,
};
use super::upgrade_restart::{
    classify_restart_plan_err, inspect_upgrade_restart_plan_with_refresh,
    maybe_restart_service_after_success,
};
pub use super::upgrade_restart::{
    UpgradeRestartPlan, inspect_upgrade_restart_plan, preflight_daemon_not_listening_before_tty,
    refresh_installed_service_units_verified, resolve_service_bin,
    should_restart_service_after_upgrade, validate_upgrade_restart_pre_pin,
    write_refreshed_service_units_nofollow,
};
use crate::cli::{BootstrapProfile, UpgradeArgs};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use crate::upgrade::{
    HumanApproval, ResolveMode, UpgradeOptions, adopt_workspace_verified,
    apply_upgrade_verified, ensure_daemon_socket_not_listening, plan_upgrade,
    resolve_merge_verified, rollback_upgrade_verified,
};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn prompt_major_version_on_tty(from_ver: &str, to_ver: &str) -> Result<String, String> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open("/dev/tty")
        .map_err(|e| format!("failed opening `/dev/tty` for major upgrade confirmation: {e}"))?;
    if !tty
        .metadata()
        .map_err(|e| format!("failed stating `/dev/tty`: {e}"))?
        .file_type()
        .is_char_device()
    {
        return Err("POLICY_TAMPER_DETECTED: `/dev/tty` is not a character device".to_string());
    }
    write!(
        tty,
        "[CORTEX-OS Major Upgrade Confirmation] Upgrading {from_ver} -> {to_ver}.\nType target version `{to_ver}` to confirm: "
    )
    .and_then(|()| tty.flush())
    .map_err(|e| format!("failed writing major confirmation prompt to /dev/tty: {e}"))?;
    let reader = BufReader::new(
        tty.try_clone()
            .map_err(|e| format!("failed cloning /dev/tty: {e}"))?,
    );
    let mut line = String::new();
    reader
        .take(64)
        .read_line(&mut line)
        .map_err(|e| format!("failed reading major confirmation from /dev/tty: {e}"))?;
    let typed = line.trim().to_string();
    if typed == to_ver {
        Ok(typed)
    } else {
        Err(format!(
            "major upgrade confirmation mismatch (expected `{to_ver}`, got `{typed}`)"
        ))
    }
}

fn validate_upgrade_cli_flags(args: &UpgradeArgs) -> Result<Option<ResolveMode>, ExitCode> {
    if args.adopt && args.rollback.is_some() {
        eprintln!("cortex upgrade: `--adopt` and `--rollback` cannot be combined");
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    if args.adopt && args.restart_service {
        eprintln!("cortex upgrade: `--adopt` and `--restart-service` cannot be combined");
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    if args.refresh_service_unit && !args.restart_service {
        eprintln!("cortex upgrade: `--refresh-service-unit` requires `--restart-service`");
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    if args.refresh_service_unit && (args.adopt || args.resolve.is_some()) {
        eprintln!("cortex upgrade: `--refresh-service-unit` cannot be combined with `--adopt` or `--resolve`");
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    if args.backup_db && args.skip_db {
        eprintln!("cortex upgrade: `--backup-db` and `--skip-db` cannot be combined");
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    let resolve_mode = match parse_resolve_mode_flags(
        args.resolve.is_some(),
        args.accept_local,
        args.accept_merged,
        args.accept_template,
    ) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("cortex upgrade: {msg}");
            return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        }
    };
    if args.resolve.is_some()
        && (args.adopt || args.rollback.is_some() || args.restart_service || args.dry_run)
    {
        eprintln!("cortex upgrade: `--resolve` cannot be combined with `--adopt`, `--rollback`, `--restart-service`, or `--dry-run`");
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    Ok(resolve_mode)
}

fn prepare_upgrade_restart_pre_pin(
    opts: &UpgradeOptions,
    ws: &Path,
    adopt: bool,
    is_rollback: bool,
    restart_service: bool,
    refresh_service_unit: bool,
) -> Result<(Option<PathBuf>, Option<UpgradeRestartPlan>), ExitCode> {
    if !adopt && restart_service {
        let Some(home_dir) = resolve_home_dir_opt() else {
            eprintln!("cortex upgrade --restart-service: HOME environment variable is unset");
            return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        };
        let sock = opts.effective_socket_path();
        let rp = match inspect_upgrade_restart_plan_with_refresh(
            ServicePlatform::current(),
            &home_dir,
            &opts.cortex_home,
            &sock,
            ws,
            is_rollback,
            None,
            refresh_service_unit,
        ) {
            Ok(rp) => rp,
            Err(msg) => {
                eprintln!("cortex upgrade --restart-service failed: {msg}");
                return Err(ExitCode::from(classify_restart_plan_err(&msg)));
            }
        };
        if let Err(err) = validate_upgrade_restart_pre_pin(&rp, &sock) {
            eprintln!("cortex upgrade --restart-service failed: {err}");
            return Err(ExitCode::from(err.exit_code()));
        }
        if let Some(ref warn) = rp.unit_bin_warning {
            eprintln!("warning: {warn}");
        }
        if let Some(ref code) = rp.hello_probe.mismatch_code {
            eprintln!(
                "note: live daemon HELLO reported `{code}`; `--restart-service` will stop and restart the service cleanly"
            );
        }
        return Ok((Some(home_dir), Some(rp)));
    }
    if !adopt
        && let Err(err) = preflight_daemon_not_listening_before_tty(opts)
    {
        let prefix = if is_rollback {
            "cortex upgrade --rollback failed"
        } else {
            "cortex upgrade failed"
        };
        eprintln!("{prefix}: {err}");
        return Err(ExitCode::from(err.exit_code()));
    }
    Ok((None, None))
}

fn run_upgrade_resolve_cli(
    opts: &UpgradeOptions,
    ws: &Path,
    rel_target: &str,
    mode: ResolveMode,
    json: bool,
) -> ExitCode {
    let target_summary = format!("{} (resolve {} -> {})", ws.display(), rel_target, mode.as_str());
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex upgrade",
        &target_summary,
        opts.db_override.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let approval = HumanApproval::verified_tty(verified_channel);
    match resolve_merge_verified(opts, rel_target, mode, approval) {
        Ok(report) => {
            print_resolve_report(ws, &report, json);
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            eprintln!("cortex upgrade --resolve failed: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}

fn run_upgrade_adopt_cli(
    opts: &UpgradeOptions,
    ws: &Path,
    approval: HumanApproval,
    json: bool,
) -> ExitCode {
    match adopt_workspace_verified(opts, approval) {
        Ok(report) => {
            if json {
                if let Ok(s) = serde_json::to_string_pretty(&report) {
                    println!("{s}");
                }
            } else {
                println!(
                    "cortex upgrade --adopt: wrote {} ({} managed entries, {} user data paths preserved)",
                    report.manifest_path.display(),
                    report.adopted_entries.len(),
                    report.preserved_user_data.len()
                );
                if let Some(ref git_cmd) = report.git_commit_guidance
                    && !git_cmd.is_empty()
                {
                    let adapted = format_commit_guidance_for_workspace(ws, git_cmd);
                    println!("next step (commit protected files so Stop hook stays clean):");
                    println!("  {adapted}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            eprintln!("cortex upgrade --adopt failed: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}

fn format_upgrade_action_desc(
    adopt: bool,
    is_rollback: bool,
    restart_service: bool,
    refresh_service_unit: bool,
) -> &'static str {
    if adopt {
        "adopt"
    } else if is_rollback && restart_service && refresh_service_unit {
        "rollback + restart service + refresh service unit"
    } else if is_rollback && restart_service {
        "rollback + restart service"
    } else if is_rollback {
        "rollback"
    } else if restart_service && refresh_service_unit {
        "apply + restart service + refresh service unit"
    } else if restart_service {
        "apply + restart service"
    } else {
        "apply"
    }
}

pub fn run_upgrade_cli(args: UpgradeArgs) -> ExitCode {
    // 1. ALWAYS block agent/subagent ancestry (`EXIT 78`), including `--dry-run`.
    if let Err(msg) = ensure_human_non_subagent_process("cortex upgrade") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let resolve_mode = match validate_upgrade_cli_flags(&args) {
        Ok(m) => m,
        Err(code) => return code,
    };

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let cortex_home = args.cortex_home.unwrap_or_else(resolve_cortex_home_dir);
    let mut opts = UpgradeOptions::new(ws.clone(), cortex_home);
    opts.db_override = args.db;
    opts.socket_override = args.socket;
    opts.confirm_major = args.confirm_major;
    opts.skip_db = args.skip_db;
    opts.force_backup_db = args.backup_db;
    opts.profile_overrides.lean_profile = args.profile.map(|p| p == BootstrapProfile::Lean);
    opts.profile_overrides.oss_contributor = if args.oss_contributor {
        Some(true)
    } else if args.no_oss_contributor {
        Some(false)
    } else {
        None
    };
    opts.profile_overrides.pin_bin =
        match resolve_pin_bin_upgrade_override(args.pin_bin, args.no_pin_bin) {
            Ok(p) => p,
            Err(msg) => {
                eprintln!("cortex upgrade: {msg}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };

    if let (Some(rel_target), Some(mode)) = (args.resolve.as_deref(), resolve_mode) {
        return run_upgrade_resolve_cli(&opts, &ws, rel_target, mode, args.json);
    }

    // 2. Strictly read-only `--dry-run` paths (writes ZERO files).
    if args.dry_run {
        return run_upgrade_dry_run_cli(
            &opts,
            &ws,
            args.adopt,
            args.rollback.as_deref(),
            args.restart_service,
            args.refresh_service_unit,
            args.json,
        );
    }

    // 2b. Fail-fast active-daemon / restart-service pre-PIN guard BEFORE `/dev/tty` 4-digit PIN.
    let (restart_home_dir, mutating_restart_plan) = match prepare_upgrade_restart_pre_pin(
        &opts,
        &ws,
        args.adopt,
        args.rollback.is_some(),
        args.restart_service,
        args.refresh_service_unit,
    ) {
        Ok(pair) => pair,
        Err(code) => return code,
    };

    // 3. Mutating modes (`apply`, `--adopt`, `--rollback`) STRICTLY require real `/dev/tty` approval (`EXIT 78`).
    let action_desc = format_upgrade_action_desc(
        args.adopt,
        args.rollback.is_some(),
        args.restart_service,
        args.refresh_service_unit,
    );
    let target_summary = format!("{} ({})", ws.display(), action_desc);
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex upgrade",
        &target_summary,
        opts.db_override.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let approval = HumanApproval::verified_tty(verified_channel);

    if args.adopt {
        return run_upgrade_adopt_cli(&opts, &ws, approval, args.json);
    }

    // 3b. Major upgrade confirmation MUST run BEFORE stopping a running OS service so aborting leaves daemon live.
    if args.rollback.is_none()
        && opts.confirm_major.is_none()
        && let Ok(preview) = plan_upgrade(&opts)
        && preview.requires_major_confirmation
    {
        match prompt_major_version_on_tty(&preview.from_version, &preview.to_version) {
            Ok(confirmed) => opts.confirm_major = Some(confirmed),
            Err(msg) => {
                eprintln!("cortex upgrade aborted: {msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        }
    }

    // 3c. Stop installed service cleanly (PIN-free after single upgrade+restart PIN above).
    let mut stopped_service = false;
    if let Some(ref rp) = mutating_restart_plan {
        let uid = crate::ipc::current_euid();
        let sock = opts.effective_socket_path();
        if rp.service_installed && (rp.daemon_listening || is_service_unit_active(rp.platform, uid))
        {
            if let Err(msg) =
                stop_installed_service_verified(rp.platform, &rp.unit_paths, &sock, Some(&ws), uid)
            {
                eprintln!("cortex upgrade --restart-service failed stopping service: {msg}");
                return ExitCode::from(if msg.contains("POLICY_TAMPER_DETECTED") {
                    CanonicalExitCode::PolicyTamperDetected
                } else {
                    CanonicalExitCode::IpcProtocolError
                });
            }
            if let Err(err) = ensure_daemon_socket_not_listening(&sock) {
                eprintln!(
                    "cortex upgrade --restart-service failed: daemon still active after stop: {err}"
                );
                return ExitCode::from(err.exit_code());
            }
            stopped_service = true;
        }
    }

    if let Some(ref bid_raw) = args.rollback {
        let bid_opt = if bid_raw.is_empty() || bid_raw == "latest" {
            None
        } else {
            Some(bid_raw.as_str())
        };
        return match rollback_upgrade_verified(&opts, bid_opt, approval) {
            Ok(report) => {
                let restart_json = maybe_restart_service_after_success(
                    stopped_service,
                    mutating_restart_plan.as_ref(),
                    restart_home_dir.as_deref(),
                    &opts.cortex_home,
                    &opts.effective_socket_path(),
                );
                let refresh_tampered = restart_json.as_ref().is_some_and(|rj| {
                    rj.get("refresh_error")
                        .and_then(|v| v.as_str())
                        .is_some_and(|s| s.contains("POLICY_TAMPER_DETECTED"))
                });
                if args.json {
                    emit_json_with_optional_restart(
                        &report,
                        restart_json.map(|v| ("service_restart", v)),
                    );
                } else {
                    println!(
                        "cortex upgrade --rollback: restored backup `{}` (files={}, databases={})",
                        report.backup_id,
                        report.restored_files.len(),
                        report.restored_databases.len()
                    );
                    if let Some(ref rj) = restart_json {
                        if rj.get("unit_refreshed").and_then(|v| v.as_bool()) == Some(true) {
                            println!(
                                "cortex service unit refresh: OK (bin={})",
                                rj.get("refreshed_bin")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("current")
                            );
                        }
                        if rj.get("started").and_then(|v| v.as_bool()) == Some(true) {
                            println!(
                                "cortex service restart: OK ({})",
                                rj.get("detail").and_then(|v| v.as_str()).unwrap_or("started")
                            );
                        }
                    }
                    let git_cmd = crate::upgrade::format_git_commit_guidance(
                        &report.restored_files,
                        "rollback",
                        &report.backup_id,
                    );
                    if !git_cmd.is_empty() {
                        let adapted = format_commit_guidance_for_workspace(&ws, &git_cmd);
                        println!("next step (commit restored protected files):");
                        println!("  {adapted}");
                    }
                }
                if refresh_tampered {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(EXIT_OK)
                }
            }
            Err(err) => {
                eprintln!("cortex upgrade --rollback failed: {err}");
                if stopped_service {
                    eprintln!(
                        "note: skipped restarting cortex service because rollback did not succeed; run `cortex service start` after resolving the error"
                    );
                }
                ExitCode::from(err.exit_code())
            }
        };
    }

    match apply_upgrade_verified(&opts, approval.clone()) {
        Ok(mut report) => {
            // Interactive `/dev/tty` conflict resolution runs BEFORE restarting OS service (`ADR-0018` §3).
            if !args.json && !report.merge_files.is_empty() {
                prompt_interactive_merge_resolutions_on_tty(&opts, &mut report, &approval);
            }
            let restart_json = maybe_restart_service_after_success(
                stopped_service,
                mutating_restart_plan.as_ref(),
                restart_home_dir.as_deref(),
                &opts.cortex_home,
                &opts.effective_socket_path(),
            );
            let refresh_tampered = restart_json.as_ref().is_some_and(|rj| {
                rj.get("refresh_error")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| s.contains("POLICY_TAMPER_DETECTED"))
            });
            if args.json {
                emit_json_with_optional_restart(
                    &report,
                    restart_json.map(|v| ("service_restart", v)),
                );
            } else {
                print_apply_report_text(&ws, &report, restart_json.as_ref());
            }
            if refresh_tampered {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else {
                ExitCode::from(EXIT_OK)
            }
        }
        Err(err) => {
            eprintln!("cortex upgrade failed: {err}");
            if stopped_service {
                eprintln!(
                    "note: skipped restarting cortex service because upgrade did not succeed; run `cortex service start` after resolving the error"
                );
            }
            ExitCode::from(err.exit_code())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::UpgradeError;
    use std::fs;
    use std::os::unix::net::UnixListener;

    #[test]
    fn df12_preflight_daemon_check_fails_fast_with_service_stop_remediation() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let root = std::env::temp_dir().join(format!(
            "cx-df12-{}-{}",
            std::process::id(),
            &nonce[..8]
        ));
        let ws = root.join("w");
        let ch = root.join("c");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::create_dir_all(&ch).expect("mkdir ch");

        let sock = ch.join("d.sock");
        let mut opts = UpgradeOptions::new(ws, ch);
        opts.socket_override = Some(sock.clone());

        // 1. Missing socket -> Ok(()).
        assert!(preflight_daemon_not_listening_before_tty(&opts).is_ok());

        // 2. Actively bound UDS socket -> DaemonActive with actionable `cortex service stop` remediation.
        let listener = UnixListener::bind(&sock).expect("bind test uds");
        let err = preflight_daemon_not_listening_before_tty(&opts)
            .expect_err("listening socket must fail fast before TTY PIN");
        assert!(
            matches!(err, UpgradeError::DaemonActive(_)),
            "expected DaemonActive, got {err:?}"
        );
        let msg = err.to_string();
        assert!(msg.contains("cortex service stop"), "msg={msg}");
        assert!(msg.contains("cortex upgrade"), "msg={msg}");
        assert!(msg.contains("cortex service start"), "msg={msg}");
        drop(listener);
        let _ = fs::remove_file(&sock);

        // 3. Symlinked socket path -> PolicyTamper (`EXIT 78`).
        let target = root.join("decoy");
        fs::write(&target, b"decoy").expect("write decoy");
        std::os::unix::fs::symlink(&target, &sock).expect("symlink sock");
        let sym_err = preflight_daemon_not_listening_before_tty(&opts)
            .expect_err("symlinked socket must fail closed");
        assert!(
            matches!(sym_err, UpgradeError::PolicyTamper(_)),
            "expected PolicyTamper, got {sym_err:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
