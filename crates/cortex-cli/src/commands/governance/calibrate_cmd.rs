//! `cortex calibrate` CLI dispatcher (`ADR-0024` §4):
//! enforces the strict personal vs. project flag-conflict matrix, routes `--personal` directly
//! to the decoupled 5-question ZPD wizard / partial-flag updater without requiring Git or `cwd`,
//! and preserves the 12-dilemma repository calibration + optional `--db` sync path.

#![forbid(unsafe_code)]

use crate::calibrate::{
    CalibrateOptions, build_personal_profile_from_choices, default_dilemma_choices,
    parse_dilemma_answers, prompt_interactive_dilemmas, run_calibrate_with_options,
    write_personal_profile_yaml,
};
use crate::calibrate_personal::{
    PersonalCalibrateInput, resolve_personal_cortex_home_path, run_personal_calibrate_interactive,
    run_personal_calibrate_non_interactive,
};
use crate::cli::CalibrateArgs;
use crate::commands::common::{
    open_local_cli_engine, resolve_workspace_namespace, resolve_workspace_or_cwd,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use std::io;
use std::process::ExitCode;

fn has_personal_only_flags(args: &CalibrateArgs) -> bool {
    args.profile.is_some()
        || args.lang.is_some()
        || args.no_preserve_english_terms
        || !args.mastery.is_empty()
        || !args.growth.is_empty()
}

/// Validate the exact `ADR-0024` §4.1 flag-conflict matrix fail-closed (`CLI_USAGE_ERROR`).
pub fn validate_calibrate_flag_matrix(
    args: &CalibrateArgs,
    opts: &CalibrateOptions,
) -> Result<(), String> {
    let is_personal = args.personal || opts.personal;
    let is_project = args.project || opts.project;
    let is_force = args.force || opts.force;
    let is_reset_axioms = args.reset_axioms || opts.reset_axioms;
    let personal_flags = has_personal_only_flags(args);

    if is_personal {
        if is_project {
            return Err(
                "cannot combine `--personal` and `--project`; choose either `--personal` (writes `$CORTEX_HOME/profile.yaml`) or `--project` (writes `_genesis/constitution.yaml`)"
                    .to_string(),
            );
        }
        if is_force {
            return Err(
                "cannot combine `--personal` and `--force`; `--force` applies only to `--project` repository calibration"
                    .to_string(),
            );
        }
        if is_reset_axioms {
            return Err(
                "cannot combine `--personal` and `--reset-axioms`; `--personal` writes `$CORTEX_HOME/profile.yaml` without team `axioms` or `guardian_watch`"
                    .to_string(),
            );
        }
        if args.db.is_some() {
            return Err(
                "cannot combine `--personal` and `--db`; `--personal` writes `$CORTEX_HOME/profile.yaml` without touching SQLite"
                    .to_string(),
            );
        }
        if personal_flags && (args.answers.is_some() || args.defaults) {
            return Err(
                "cannot combine personal ZPD flags (`--profile`, `--lang`, `--no-preserve-english-terms`, `--mastery`, `--growth`) with `--answers` or `--defaults`"
                    .to_string(),
            );
        }
    } else if personal_flags {
        return Err(
            "personal ZPD flags (`--profile`, `--lang`, `--no-preserve-english-terms`, `--mastery`, `--growth`) require `--personal`"
                .to_string(),
        );
    }

    Ok(())
}

fn run_personal_calibrate_cli(args: CalibrateArgs, opts: CalibrateOptions) -> ExitCode {
    let explicit_home = opts.cortex_home.as_deref().or(args.cortex_home.as_deref());
    let cortex_home = match resolve_personal_cortex_home_path(explicit_home) {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("cortex calibrate error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let target_profile = cortex_home.join("profile.yaml");

    if let Err(msg) = verify_human_tty_presence_for_db(
        "cortex calibrate",
        &target_profile.display().to_string(),
        None,
        false,
    ) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let personal_input = PersonalCalibrateInput {
        profile: args.profile,
        lang: args.lang,
        no_preserve_english_terms: args.no_preserve_english_terms,
        mastery: args.mastery,
        growth: args.growth,
    };

    let outcome_res = if args.answers.is_some() || args.defaults {
        let choices = match args.answers.as_deref() {
            Some(raw_answers) => match parse_dilemma_answers(raw_answers) {
                Ok(c) => c,
                Err(msg) => {
                    eprintln!("cortex calibrate error: {msg}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            },
            None => default_dilemma_choices(),
        };
        let profile = build_personal_profile_from_choices(&choices);
        let primary_language = profile
            .identity
            .as_ref()
            .map(|id| id.primary_language.clone())
            .unwrap_or_else(|| "en".to_string());
        write_personal_profile_yaml(&cortex_home, &profile).map(|written_path| {
            crate::calibrate::CalibrateOutcome {
                written_path,
                is_personal: true,
                primary_language,
                axioms_count: 0,
                preserved_existing_axioms: false,
                preserved_existing_guardians: false,
            }
        })
    } else if personal_input.has_any_flag() {
        run_personal_calibrate_non_interactive(&cortex_home, &personal_input)
    } else {
        let stdin = io::stdin();
        let stdout = io::stdout();
        run_personal_calibrate_interactive(&cortex_home, &mut stdin.lock(), &mut stdout.lock())
    };

    match outcome_res {
        Ok(outcome) => {
            println!(
                "cortex calibrate: wrote personal profile {} (primary_language={})",
                outcome.written_path.display(),
                outcome.primary_language,
            );
            ExitCode::from(EXIT_OK)
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("POLICY_TAMPER_DETECTED: cortex calibrate write failed: {e}");
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        }
        Err(e) => {
            eprintln!("cortex calibrate error: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

pub fn run_calibrate_cli_with_options(args: CalibrateArgs, opts: CalibrateOptions) -> ExitCode {
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex calibrate")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if let Err(msg) = validate_calibrate_flag_matrix(&args, &opts) {
        eprintln!("cortex calibrate error: {msg}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if args.personal || opts.personal {
        return run_personal_calibrate_cli(args, opts);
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
        args.db.as_deref(),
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

    match run_calibrate_with_options(&ws, &choices, &opts) {
        Ok(outcome) => {
            println!(
                "cortex calibrate: wrote {} (primary_language={}, axioms={})",
                outcome.written_path.display(),
                outcome.primary_language,
                outcome.axioms_count
            );
            if outcome.preserved_existing_axioms || outcome.preserved_existing_guardians {
                let preserved = match (
                    outcome.preserved_existing_axioms,
                    outcome.preserved_existing_guardians,
                ) {
                    (true, true) => "axioms and guardian_watch",
                    (true, false) => "axioms",
                    (false, true) => "guardian_watch",
                    (false, false) => "",
                };
                eprintln!(
                    "cortex calibrate notice: preserved existing `{preserved}` from `_genesis/constitution.yaml`; pass `--reset-axioms` (with `--project --force` in team-governed repos) to replace them"
                );
            }
            let has_policy_lock =
                std::fs::symlink_metadata(ws.join(cortex_core::POLICY_LOCK_FILENAME)).is_ok();
            if has_policy_lock && (args.reset_axioms || opts.reset_axioms) {
                eprintln!(
                    "cortex calibrate notice: `policy.lock.json` is present; run `cortex policy reseal` to update the sealed constitution digest"
                );
            }
            if let Some(db_path) = args.db {
                match cortex_core::verify_policy_lock_nofollow(&ws) {
                    Err(lock_err) => {
                        eprintln!(
                            "cortex calibrate warning: skipping SQLite axiom sync because `policy.lock.json` verification failed ({lock_err}); run `cortex policy reseal` to reseal before syncing"
                        );
                    }
                    Ok(lock_opt) => {
                        let engine = match open_local_cli_engine(Some(db_path)) {
                            Ok(eng) => eng,
                            Err(e) => {
                                eprintln!("cortex calibrate DB open failed: {e}");
                                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
                            }
                        };
                        if let Err(e) = engine.reload_constitution_from_workspace(&ws) {
                            eprintln!("cortex calibrate failed reloading constitution: {e}");
                            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                        }
                        if let Some(ref lock) = lock_opt {
                            let violations = cortex_core::check_required_axioms(
                                &lock.effective_controls,
                                &engine.constitution(),
                            );
                            if !violations.is_empty() {
                                eprintln!(
                                    "cortex calibrate warning: skipping SQLite axiom sync because required axioms failed ({}); run `cortex policy reseal`",
                                    violations.join("; ")
                                );
                                return ExitCode::from(EXIT_OK);
                            }
                        }
                        let ns = resolve_workspace_namespace(&ws, None);
                        let now_iso = monotonic_iso8601_utc();
                        match engine.sync_constitution_axioms(&ns, &now_iso) {
                            Ok(synced) => {
                                let _ = engine.persist_snapshot();
                                println!(
                                    "cortex calibrate: synced {synced} constitutional axiom change(s) into SQLite (namespace={ns})"
                                );
                            }
                            Err(e) => {
                                eprintln!("cortex calibrate DB sync failed: {e}");
                                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
                            }
                        }
                    }
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn adr0024_flag_conflict_matrix_rejects_every_invalid_combination() {
        let invalid_cases = [
            // `--personal` with `--project`, `--force`, `--reset-axioms`, or `--db`
            CalibrateArgs {
                personal: true,
                project: true,
                ..CalibrateArgs::default()
            },
            CalibrateArgs {
                personal: true,
                force: true,
                ..CalibrateArgs::default()
            },
            CalibrateArgs {
                personal: true,
                reset_axioms: true,
                ..CalibrateArgs::default()
            },
            CalibrateArgs {
                personal: true,
                db: Some(PathBuf::from("/tmp/cortex.sqlite")),
                ..CalibrateArgs::default()
            },
            // Personal-only flags without `--personal`
            CalibrateArgs {
                profile: Some("Staff".into()),
                ..CalibrateArgs::default()
            },
            CalibrateArgs {
                lang: Some("tr".into()),
                ..CalibrateArgs::default()
            },
            CalibrateArgs {
                no_preserve_english_terms: true,
                ..CalibrateArgs::default()
            },
            CalibrateArgs {
                mastery: vec!["Rust".into()],
                ..CalibrateArgs::default()
            },
            CalibrateArgs {
                growth: vec!["eBPF".into()],
                ..CalibrateArgs::default()
            },
            // Personal-only flags with `--defaults` or `--answers`
            CalibrateArgs {
                personal: true,
                defaults: true,
                lang: Some("tr".into()),
                ..CalibrateArgs::default()
            },
            CalibrateArgs {
                personal: true,
                answers: Some("AAAAAAAAAAAA".into()),
                mastery: vec!["Rust".into()],
                ..CalibrateArgs::default()
            },
        ];

        for args in invalid_cases {
            let opts = CalibrateOptions {
                personal: args.personal,
                project: args.project,
                force: args.force,
                reset_axioms: args.reset_axioms,
                cortex_home: args.cortex_home.clone(),
            };
            assert!(
                validate_calibrate_flag_matrix(&args, &opts).is_err(),
                "expected conflict matrix rejection for {args:?}"
            );
            assert_eq!(
                run_calibrate_cli_with_options(args, opts),
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            );
        }

        // Valid combinations pass matrix validation.
        let valid_personal_flags = CalibrateArgs {
            personal: true,
            lang: Some("tr".into()),
            mastery: vec!["Rust:STAFF".into()],
            ..CalibrateArgs::default()
        };
        assert!(
            validate_calibrate_flag_matrix(
                &valid_personal_flags,
                &CalibrateOptions {
                    personal: true,
                    ..CalibrateOptions::default()
                }
            )
            .is_ok()
        );
    }
}
