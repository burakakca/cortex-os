//! `cortex calibrate` CLI dispatcher (`ADR-0024` §4):
//! enforces the strict personal vs. project flag-conflict matrix, routes `--personal` directly
//! to the decoupled 5-question ZPD wizard / partial-flag updater without requiring Git or `cwd`,
//! and preserves the 12-dilemma repository calibration + optional `--db` sync path.

#![forbid(unsafe_code)]

use crate::calibrate::{
    CalibrateOptions, build_personal_profile_from_choices, default_dilemma_choices,
    parse_dilemma_answers, preflight_project_calibrate, prompt_interactive_dilemmas,
    run_calibrate_with_options, write_personal_profile_yaml,
};
use crate::calibrate_personal::{
    PersonalCalibrateInput, resolve_personal_cortex_home_path, run_personal_calibrate_interactive,
    run_personal_calibrate_non_interactive, validate_personal_calibrate_input,
};
use crate::cli::CalibrateArgs;
use crate::commands::common::{
    open_local_cli_engine, resolve_workspace_namespace, resolve_workspace_or_cwd,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::{verify_human_pin_for_action, verify_human_tty_presence_for_db};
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

fn emit_calibrate_err(emit_json: bool, code: CanonicalExitCode, msg: &str) -> ExitCode {
    crate::fmt::emit_cli_error(emit_json, code, None, msg, true)
}

fn emit_calibrate_success(
    emit_json: bool,
    outcome: &crate::calibrate::CalibrateOutcome,
    db_synced: bool,
    synced_axioms: Option<usize>,
    namespace: Option<&str>,
    warnings: &[String],
) {
    if emit_json {
        crate::fmt::print_json(&serde_json::json!({
            "ok": true,
            "status": "ok",
            "mode": if outcome.is_personal { "personal" } else { "project" },
            "written_path": outcome.written_path.display().to_string(),
            "primary_language": outcome.primary_language,
            "axioms_count": outcome.axioms_count,
            "preserved_existing_axioms": outcome.preserved_existing_axioms,
            "preserved_existing_guardians": outcome.preserved_existing_guardians,
            "db_synced": db_synced,
            "synced_axioms": synced_axioms,
            "namespace": namespace,
            "warnings": warnings,
        }));
    } else if outcome.is_personal {
        println!(
            "cortex calibrate: wrote personal profile {} (primary_language={})",
            outcome.written_path.display(),
            outcome.primary_language,
        );
    } else {
        println!(
            "cortex calibrate: wrote {} (primary_language={}, axioms={})",
            outcome.written_path.display(),
            outcome.primary_language,
            outcome.axioms_count
        );
        if let (Some(synced), Some(ns)) = (synced_axioms, namespace) {
            println!(
                "cortex calibrate: synced {synced} constitutional axiom change(s) into SQLite (namespace={ns})"
            );
        }
    }
}

fn run_personal_calibrate_cli(args: CalibrateArgs, opts: CalibrateOptions) -> ExitCode {
    let emit_json = args.json;
    let explicit_home = opts.cortex_home.as_deref().or(args.cortex_home.as_deref());
    let cortex_home = match resolve_personal_cortex_home_path(explicit_home) {
        Ok(dir) => dir,
        Err(e) => {
            return emit_calibrate_err(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                &format!("cortex calibrate error: {e}"),
            );
        }
    };
    let target_profile = cortex_home.join("profile.yaml");

    let personal_input = PersonalCalibrateInput {
        profile: args.profile,
        lang: args.lang,
        no_preserve_english_terms: args.no_preserve_english_terms,
        mastery: args.mastery,
        growth: args.growth,
    };

    // Validate deterministic inputs strictly BEFORE prompting `/dev/tty` PIN.
    let pre_parsed_choices = match args.answers.as_deref() {
        Some(raw_answers) => match parse_dilemma_answers(raw_answers) {
            Ok(c) => Some(c),
            Err(msg) => {
                return emit_calibrate_err(
                    emit_json,
                    CanonicalExitCode::ShallowRepoOrUsage,
                    &format!("cortex calibrate error: {msg}"),
                );
            }
        },
        None if args.defaults => Some(default_dilemma_choices()),
        None => None,
    };
    if pre_parsed_choices.is_none()
        && let Err(msg) = validate_personal_calibrate_input(&personal_input)
    {
        return emit_calibrate_err(
            emit_json,
            CanonicalExitCode::ShallowRepoOrUsage,
            &format!("cortex calibrate error: {msg}"),
        );
    }

    // Preflight `$CORTEX_HOME` and existing `profile.yaml` (`O_NOFOLLOW` + YAML) strictly BEFORE PIN.
    if let Err(e) = cortex_core::PersonalProfile::load_for_cortex_home_nofollow(&cortex_home) {
        let (code, msg) = if e.kind() == io::ErrorKind::PermissionDenied {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: cortex calibrate preflight failed: {e}"),
            )
        } else {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("cortex calibrate error: {e}"),
            )
        };
        return emit_calibrate_err(emit_json, code, &msg);
    }

    if let Err(msg) =
        verify_human_pin_for_action("cortex calibrate", &target_profile.display().to_string())
    {
        return emit_calibrate_err(emit_json, CanonicalExitCode::PolicyTamperDetected, &msg);
    }

    let outcome_res = if let Some(choices) = pre_parsed_choices {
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
        if emit_json {
            let stderr = io::stderr();
            run_personal_calibrate_interactive(&cortex_home, &mut stdin.lock(), &mut stderr.lock())
        } else {
            let stdout = io::stdout();
            run_personal_calibrate_interactive(&cortex_home, &mut stdin.lock(), &mut stdout.lock())
        }
    };

    match outcome_res {
        Ok(outcome) => {
            emit_calibrate_success(emit_json, &outcome, false, None, None, &[]);
            ExitCode::from(EXIT_OK)
        }
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => emit_calibrate_err(
            emit_json,
            CanonicalExitCode::PolicyTamperDetected,
            &format!("POLICY_TAMPER_DETECTED: cortex calibrate write failed: {e}"),
        ),
        Err(e) => emit_calibrate_err(
            emit_json,
            CanonicalExitCode::ShallowRepoOrUsage,
            &format!("cortex calibrate error: {e}"),
        ),
    }
}

fn sync_calibrated_constitution_to_db(
    ws: &std::path::Path,
    db_path: std::path::PathBuf,
    emit_json: bool,
    warnings: &mut Vec<String>,
) -> Result<(bool, Option<usize>, Option<String>), ExitCode> {
    match cortex_core::verify_policy_lock_nofollow(ws) {
        Err(lock_err) => {
            let msg = format!(
                "cortex calibrate warning: skipping SQLite axiom sync because `policy.lock.json` verification failed ({lock_err}); run `cortex policy reseal` to reseal before syncing"
            );
            eprintln!("{msg}");
            warnings.push(msg);
            Ok((false, None, None))
        }
        Ok(lock_opt) => {
            let engine = open_local_cli_engine(Some(db_path)).map_err(|e| {
                emit_calibrate_err(
                    emit_json,
                    CanonicalExitCode::SandboxUnavailable,
                    &format!("cortex calibrate DB open failed: {e}"),
                )
            })?;
            engine.reload_constitution_from_workspace(ws).map_err(|e| {
                emit_calibrate_err(
                    emit_json,
                    CanonicalExitCode::ShallowRepoOrUsage,
                    &format!("cortex calibrate failed reloading constitution: {e}"),
                )
            })?;
            if let Some(ref lock) = lock_opt {
                let violations = cortex_core::check_required_axioms(
                    &lock.effective_controls,
                    &engine.constitution(),
                );
                if !violations.is_empty() {
                    let msg = format!(
                        "cortex calibrate warning: skipping SQLite axiom sync because required axioms failed ({}); run `cortex policy reseal`",
                        violations.join("; ")
                    );
                    eprintln!("{msg}");
                    warnings.push(msg);
                    return Ok((false, None, None));
                }
            }
            let ns = resolve_workspace_namespace(ws, None);
            let now_iso = monotonic_iso8601_utc();
            match engine.sync_constitution_axioms(&ns, &now_iso) {
                Ok(synced) => {
                    let _ = engine.persist_snapshot();
                    Ok((true, Some(synced), Some(ns)))
                }
                Err(e) => Err(emit_calibrate_err(
                    emit_json,
                    CanonicalExitCode::SandboxUnavailable,
                    &format!("cortex calibrate DB sync failed: {e}"),
                )),
            }
        }
    }
}

pub fn run_calibrate_cli_with_options(args: CalibrateArgs, opts: CalibrateOptions) -> ExitCode {
    let emit_json = args.json;
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex calibrate")
    {
        return emit_calibrate_err(emit_json, CanonicalExitCode::PolicyTamperDetected, &msg);
    }
    if let Err(msg) = validate_calibrate_flag_matrix(&args, &opts) {
        return emit_calibrate_err(
            emit_json,
            CanonicalExitCode::ShallowRepoOrUsage,
            &format!("cortex calibrate error: {msg}"),
        );
    }

    if args.personal || opts.personal {
        return run_personal_calibrate_cli(args, opts);
    }

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => return emit_calibrate_err(emit_json, CanonicalExitCode::ShallowRepoOrUsage, &e),
    };

    // Preflight team governance markers and deterministic `--answers` strictly BEFORE `/dev/tty` PIN.
    if let Err(e) = preflight_project_calibrate(&ws, &opts) {
        let (code, msg) = if e.kind() == io::ErrorKind::PermissionDenied {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: cortex calibrate write failed: {e}"),
            )
        } else {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("cortex calibrate write failed: {e}"),
            )
        };
        return emit_calibrate_err(emit_json, code, &msg);
    }
    let pre_parsed_choices = match args.answers.as_deref() {
        Some(raw_answers) => match parse_dilemma_answers(raw_answers) {
            Ok(c) => Some(c),
            Err(msg) => {
                return emit_calibrate_err(
                    emit_json,
                    CanonicalExitCode::ShallowRepoOrUsage,
                    &format!("cortex calibrate error: {msg}"),
                );
            }
        },
        None if args.defaults => Some(default_dilemma_choices()),
        None => None,
    };

    if let Err(msg) = verify_human_tty_presence_for_db(
        "cortex calibrate",
        &ws.display().to_string(),
        args.db.as_deref(),
        false,
    ) {
        return emit_calibrate_err(emit_json, CanonicalExitCode::PolicyTamperDetected, &msg);
    }

    let choices = if let Some(c) = pre_parsed_choices {
        c
    } else {
        let stdin = io::stdin();
        let prompt_res = if emit_json {
            let stderr = io::stderr();
            prompt_interactive_dilemmas(&mut stdin.lock(), &mut stderr.lock())
        } else {
            let stdout = io::stdout();
            prompt_interactive_dilemmas(&mut stdin.lock(), &mut stdout.lock())
        };
        match prompt_res {
            Ok(c) => c,
            Err(e) => {
                return emit_calibrate_err(
                    emit_json,
                    CanonicalExitCode::ShallowRepoOrUsage,
                    &format!("cortex calibrate interactive prompt failed: {e}"),
                );
            }
        }
    };

    let outcome = match run_calibrate_with_options(&ws, &choices, &opts) {
        Ok(o) => o,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return emit_calibrate_err(
                emit_json,
                CanonicalExitCode::PolicyTamperDetected,
                &format!("POLICY_TAMPER_DETECTED: cortex calibrate write failed: {e}"),
            );
        }
        Err(e) => {
            return emit_calibrate_err(
                emit_json,
                CanonicalExitCode::ShallowRepoOrUsage,
                &format!("cortex calibrate write failed: {e}"),
            );
        }
    };

    let mut warnings = Vec::new();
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
        let msg = format!(
            "cortex calibrate notice: preserved existing `{preserved}` from `_genesis/constitution.yaml`; pass `--reset-axioms` (with `--project --force` in team-governed repos) to replace them"
        );
        eprintln!("{msg}");
        warnings.push(msg);
    }
    let has_policy_lock =
        std::fs::symlink_metadata(ws.join(cortex_core::POLICY_LOCK_FILENAME)).is_ok();
    if has_policy_lock && (args.reset_axioms || opts.reset_axioms) {
        let msg = "cortex calibrate notice: `policy.lock.json` is present; run `cortex policy reseal` to update the sealed constitution digest".to_string();
        eprintln!("{msg}");
        warnings.push(msg);
    }

    let (db_synced, synced_axioms, namespace) = if let Some(db_path) = args.db {
        match sync_calibrated_constitution_to_db(&ws, db_path, emit_json, &mut warnings) {
            Ok(res) => res,
            Err(code) => return code,
        }
    } else {
        (false, None, None)
    };

    emit_calibrate_success(
        emit_json,
        &outcome,
        db_synced,
        synced_axioms,
        namespace.as_deref(),
        &warnings,
    );
    ExitCode::from(EXIT_OK)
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
