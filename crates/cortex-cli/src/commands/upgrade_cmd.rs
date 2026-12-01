//! `cortex upgrade` CLI command handler (`ADR-0001`).
//!
//! Enforces `ensure_human_non_subagent_process("cortex upgrade")` unconditionally (`EXIT 78`) and
//! requires real `/dev/tty` human presence approval for any mutating apply, `--adopt`, or
//! `--rollback` invocation.

#![forbid(unsafe_code)]

use super::common::{resolve_cortex_home_dir, resolve_workspace_or_cwd};
use crate::cli::UpgradeArgs;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use crate::upgrade::{
    HumanApproval, UpgradeError, UpgradeOptions, adopt_workspace_plan, adopt_workspace_verified,
    apply_upgrade_verified, ensure_daemon_socket_not_listening, list_backup_ids, plan_upgrade,
    resolve_backup_dir, rollback_upgrade_verified, verify_backup_dir,
};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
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

/// Fail-fast pre-TTY check verifying no live `cortex serve` daemon is listening on
/// `opts.effective_socket_path()` before prompting for the 4-digit `/dev/tty` PIN (`DF-12`).
///
/// The same check remains inside `apply_upgrade_verified` and `rollback_upgrade_verified` as
/// defense-in-depth.
pub fn preflight_daemon_not_listening_before_tty(
    opts: &UpgradeOptions,
) -> Result<(), UpgradeError> {
    let sock = opts.effective_socket_path();
    match ensure_daemon_socket_not_listening(&sock) {
        Ok(()) => Ok(()),
        Err(UpgradeError::DaemonActive(msg)) if msg.contains("actively listening") => {
            Err(UpgradeError::DaemonActive(format!(
                "cortex serve daemon is actively listening on `{}`; stop it first with `cortex service stop` (or stop `cortex serve`), run `cortex upgrade`, then run `cortex service start`.",
                sock.display()
            )))
        }
        Err(UpgradeError::DaemonActive(msg)) => Err(UpgradeError::DaemonActive(format!(
            "{msg}; stop it first with `cortex service stop` (or stop `cortex serve`), run `cortex upgrade`, then run `cortex service start`."
        ))),
        Err(other) => Err(other),
    }
}

pub fn run_upgrade_cli(args: UpgradeArgs) -> ExitCode {
    // 1. ALWAYS block agent/subagent ancestry (`EXIT 78`), including `--dry-run`.
    if let Err(msg) = ensure_human_non_subagent_process("cortex upgrade") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    if args.adopt && args.rollback.is_some() {
        eprintln!("cortex upgrade: `--adopt` and `--rollback` cannot be combined");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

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

    // 2. Strictly read-only `--dry-run` paths (writes ZERO files).
    if args.dry_run {
        if args.adopt {
            return match adopt_workspace_plan(&opts) {
                Ok((_manifest, report)) => {
                    if args.json {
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
                            println!("  [{}] {} ({:?}, {})", e.status, e.path, e.mode, e.managed_version);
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

        if let Some(ref bid_raw) = args.rollback {
            let chosen = if bid_raw.is_empty() || bid_raw == "latest" {
                match list_backup_ids(&opts.workspace, &opts.cortex_home) {
                    Ok(ids) => match ids.into_iter().next() {
                        Some(id) => id,
                        None => {
                            eprintln!(
                                "cortex upgrade --rollback --dry-run: no backups found under `{}` or legacy `.cortex/backups/`",
                                crate::upgrade::resolve_upgrade_backups_dir(
                                    &opts.cortex_home,
                                    &opts.workspace
                                )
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
                bid_raw.clone()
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
                    if args.json {
                        println!(
                            "{}",
                            json!({
                                "dry_run": true,
                                "action": "rollback",
                                "verified": true,
                                "backup": manifest,
                            })
                        );
                    } else {
                        println!(
                            "cortex upgrade --rollback --dry-run: backup `{}` verified (files={}, databases={})",
                            manifest.backup_id,
                            manifest.files.len(),
                            manifest.databases.len()
                        );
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

        return match plan_upgrade(&opts) {
            Ok(plan) => {
                if args.json {
                    if let Ok(s) = serde_json::to_string_pretty(&plan) {
                        println!("{s}");
                    }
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
                }
                ExitCode::from(EXIT_OK)
            }
            Err(err) => {
                eprintln!("cortex upgrade --dry-run failed: {err}");
                ExitCode::from(err.exit_code())
            }
        };
    }

    // 2b. Fail-fast active-daemon check BEFORE `/dev/tty` 4-digit PIN prompt (`DF-12`).
    //     Applies to mutating `apply` and `--rollback`; defense-in-depth stays in `upgrade/engine.rs`.
    if !args.adopt
        && let Err(err) = preflight_daemon_not_listening_before_tty(&opts)
    {
        let prefix = if args.rollback.is_some() {
            "cortex upgrade --rollback failed"
        } else {
            "cortex upgrade failed"
        };
        eprintln!("{prefix}: {err}");
        return ExitCode::from(err.exit_code());
    }

    // 3. Mutating modes (`apply`, `--adopt`, `--rollback`) STRICTLY require real `/dev/tty` approval (`EXIT 78`).
    let action_desc = if args.adopt {
        "adopt"
    } else if args.rollback.is_some() {
        "rollback"
    } else {
        "apply"
    };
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
        return match adopt_workspace_verified(&opts, approval) {
            Ok(report) => {
                if args.json {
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
                        println!("next step (commit protected files so Stop hook stays clean):");
                        println!("  {git_cmd}");
                    }
                }
                ExitCode::from(EXIT_OK)
            }
            Err(err) => {
                eprintln!("cortex upgrade --adopt failed: {err}");
                ExitCode::from(err.exit_code())
            }
        };
    }

    if let Some(ref bid_raw) = args.rollback {
        let bid_opt = if bid_raw.is_empty() || bid_raw == "latest" {
            None
        } else {
            Some(bid_raw.as_str())
        };
        return match rollback_upgrade_verified(&opts, bid_opt, approval) {
            Ok(report) => {
                if args.json {
                    if let Ok(s) = serde_json::to_string_pretty(&report) {
                        println!("{s}");
                    }
                } else {
                    println!(
                        "cortex upgrade --rollback: restored backup `{}` (files={}, databases={})",
                        report.backup_id,
                        report.restored_files.len(),
                        report.restored_databases.len()
                    );
                    let git_cmd = crate::upgrade::format_git_commit_guidance(
                        &report.restored_files,
                        "rollback",
                        &report.backup_id,
                    );
                    if !git_cmd.is_empty() {
                        println!("next step (commit restored protected files):");
                        println!("  {git_cmd}");
                    }
                }
                ExitCode::from(EXIT_OK)
            }
            Err(err) => {
                eprintln!("cortex upgrade --rollback failed: {err}");
                ExitCode::from(err.exit_code())
            }
        };
    }

    // Major upgrade: if `--confirm-major` was not supplied, prompt interactively on `/dev/tty`.
    if opts.confirm_major.is_none()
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

    match apply_upgrade_verified(&opts, approval) {
        Ok(report) => {
            if args.json {
                if let Ok(s) = serde_json::to_string_pretty(&report) {
                    println!("{s}");
                }
            } else {
                println!(
                    "cortex upgrade: OK ({} -> {}, delta={}, backup={}, updated={}, merge_files={}, migrations={})",
                    report.from_version,
                    report.to_version,
                    report.semver_delta.as_str(),
                    report.backup_id,
                    report.updated_files.len(),
                    report.merge_files.len(),
                    report.applied_migrations.len()
                );
                if !report.merge_files.is_empty() {
                    for mf in &report.merge_files {
                        println!(
                            "  [MERGE_REVIEW] {} -> {} (conflict_markers={})",
                            mf.original_path, mf.merge_path, mf.had_conflict_markers
                        );
                    }
                    let quoted_sidecars: Vec<String> = report
                        .merge_files
                        .iter()
                        .map(|mf| format!("'{}'", mf.merge_path.replace('\'', "'\\''")))
                        .collect();
                    println!(
                        "merge-sidecar cleanup (required before committing — uncommitted *.cortex-merge sidecars trigger Stop-hook POLICY_TAMPER_DETECTED):"
                    );
                    println!(
                        "  1. Review each [MERGE_REVIEW] sidecar and reconcile any local customizations into the target file."
                    );
                    println!("  2. Delete the sidecar file(s) once reconciled:");
                    println!("     rm -- {}", quoted_sidecars.join(" "));
                }
                if !report.git_commit_guidance.is_empty() {
                    println!("next step (commit modified protected paths so agent Stop hook stays clean):");
                    println!("  {}", report.git_commit_guidance);
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(err) => {
            eprintln!("cortex upgrade failed: {err}");
            ExitCode::from(err.exit_code())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
