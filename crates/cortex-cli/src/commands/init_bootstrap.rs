//! Shared bootstrap preflight, execution, and `ADR-0018` profile-inheritance helpers
//! used by both `cortex bootstrap` and `cortex init --target`.

#![forbid(unsafe_code)]

use super::common::{
    open_local_cli_engine_in_cortex_home, resolve_cortex_home_dir, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::bootstrap::{
    BootstrapOptions, BootstrapReport, generate_bootstrap_packages_with_options_and_cortex_home,
};
use crate::cli::{BootstrapArgs, BootstrapProfile, BootstrapTarget};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::harnesses::git_hooks::preflight_managed_git_hooks_nofollow;
use crate::harnesses::io_safe::verify_dir_chain_nofollow;
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::monotonic_iso8601_utc;
use cortex_core::policy_ratchet::{check_required_axioms, verify_policy_lock_nofollow};
use cortex_core::Constitution;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Inputs collected from either `cortex bootstrap` or `cortex init --target`.
#[derive(Debug, Clone)]
pub(crate) struct BootstrapPlanInput {
    pub target: BootstrapTarget,
    pub cortex_home: Option<PathBuf>,
    pub profile: Option<BootstrapProfile>,
    pub pin_bin: Option<PathBuf>,
    pub no_pin_bin: bool,
    pub oss_contributor: bool,
    pub no_oss_contributor: bool,
    pub install_git_hooks: bool,
    pub force_git_hooks: bool,
    pub force: bool,
}

/// Validated, preflighted bootstrap plan ready for execution without partial-write surprises.
#[derive(Debug, Clone)]
pub(crate) struct PreparedBootstrapPlan {
    pub target: BootstrapTarget,
    pub cortex_home: PathBuf,
    pub options: BootstrapOptions,
    pub clear_pin_bin_pref: bool,
}

/// Resolve `--pin-bin` (`None`, bare `"auto"` -> canonical `current_exe()`, or explicit path).
pub fn resolve_pin_bin_arg(raw: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
    match raw {
        None => Ok(None),
        Some(p) if p.as_os_str() == "auto" => std::env::current_exe()
            .map(|exe| fs::canonicalize(&exe).unwrap_or(exe))
            .map(Some)
            .map_err(|e| format!("failed resolving current executable for `--pin-bin`: {e}")),
        Some(p) => Ok(Some(p)),
    }
}

/// Verify `policy.lock.json` (`O_NOFOLLOW`, `BLAKE3`, `required_axiom_ids`) before `bootstrap --db`
/// mutates workspace files or ingests workspace axioms/ADRs into SQLite.
pub(crate) fn verify_policy_lock_for_bootstrap_db(
    ws: &Path,
) -> Result<Option<cortex_core::PolicyLockfile>, (CanonicalExitCode, String)> {
    let lock_opt = verify_policy_lock_nofollow(ws)
        .map_err(|msg| (CanonicalExitCode::PolicyTamperDetected, msg))?;
    if let Some(ref lock) = lock_opt {
        let (repo_constitution, _) = Constitution::load_from_workspace(ws).map_err(|e| {
            if e.kind() == io::ErrorKind::PermissionDenied {
                (
                    CanonicalExitCode::PolicyTamperDetected,
                    format!("POLICY_TAMPER_DETECTED: {e}"),
                )
            } else {
                (
                    CanonicalExitCode::ShallowRepoOrUsage,
                    format!("cortex bootstrap failed reading constitution: {e}"),
                )
            }
        })?;
        let axiom_violations =
            check_required_axioms(&lock.effective_controls, &repo_constitution);
        if !axiom_violations.is_empty() {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {}", axiom_violations.join("; ")),
            ));
        }
    }
    Ok(lock_opt)
}

/// Symlink-safe check for whether `_genesis/constitution.yaml` exists as a regular file.
/// Fails closed (`EXIT 78`) if `_genesis` or `constitution.yaml` is a symlink or non-regular file.
pub(crate) fn workspace_has_constitution_nofollow(
    ws: &Path,
) -> Result<bool, (CanonicalExitCode, String)> {
    let has_genesis = match verify_dir_chain_nofollow(ws, &["_genesis"]) {
        Ok(present) => present,
        Err(msg) => {
            let formatted = if msg.starts_with("POLICY_TAMPER_DETECTED:") {
                msg
            } else {
                format!("POLICY_TAMPER_DETECTED: {msg}")
            };
            return Err((CanonicalExitCode::PolicyTamperDetected, formatted));
        }
    };
    if !has_genesis {
        return Ok(false);
    }
    let path = ws.join("_genesis").join("constitution.yaml");
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: `_genesis/constitution.yaml` must be a regular non-symlink file (`{}`)",
                path.display()
            ),
        )),
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!("POLICY_TAMPER_DETECTED: failed inspecting `_genesis/constitution.yaml`: {e}"),
        )),
    }
}

/// Validate all non-mutating bootstrap preconditions (manifest version/integrity, inherited
/// `ADR-0018` profile, `local_prefs.json`, `--pin-bin` path safety, and optional `--git-hooks`
/// repository layout) before mutating any workspace file or SQLite database.
pub(crate) fn prepare_bootstrap_plan(
    ws: &Path,
    input: BootstrapPlanInput,
    cmd_label: &str,
) -> Result<PreparedBootstrapPlan, (CanonicalExitCode, String)> {
    if input.pin_bin.is_some() && input.no_pin_bin {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("{cmd_label} error: `--pin-bin` and `--no-pin-bin` cannot be combined"),
        ));
    }
    if input.oss_contributor && input.no_oss_contributor {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!(
                "{cmd_label} error: graceful hook fallback enable and disable flags cannot be combined"
            ),
        ));
    }
    if input.force_git_hooks && !input.install_git_hooks {
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("{cmd_label} error: `--force-git-hooks` requires `--git-hooks`"),
        ));
    }

    if let Err(e) = crate::upgrade::manifest::ensure_manifest_allows_write_for_current_cli(ws) {
        if e.kind() == io::ErrorKind::PermissionDenied {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {cmd_label} failed: {e}"),
            ));
        }
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("{cmd_label} failed checking managed.lock.json: {e}"),
        ));
    }

    let cortex_home: PathBuf = input
        .cortex_home
        .unwrap_or_else(resolve_cortex_home_dir)
        .components()
        .collect();
    if let Err(msg) = cortex_core::fs_safe::verify_no_symlink_chain_full(&cortex_home) {
        let formatted = if msg.starts_with("POLICY_TAMPER_DETECTED:") {
            msg
        } else {
            format!("POLICY_TAMPER_DETECTED: {cmd_label} failed: {msg}")
        };
        return Err((CanonicalExitCode::PolicyTamperDetected, formatted));
    }
    if let Ok(meta) = fs::symlink_metadata(&cortex_home)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            format!(
                "POLICY_TAMPER_DETECTED: {cmd_label} refusing symlink or non-directory cortex_home `{}`",
                cortex_home.display()
            ),
        ));
    }
    let existing_local_prefs =
        match crate::upgrade::local_prefs::load_local_prefs_nofollow(ws, &cortex_home) {
            Ok(opt) => opt,
            Err(msg) => return Err((CanonicalExitCode::PolicyTamperDetected, msg)),
        };
    let explicit_pin_bin = resolve_pin_bin_arg(input.pin_bin)
        .map_err(|e| (CanonicalExitCode::ShallowRepoOrUsage, format!("{cmd_label} error: {e}")))?;
    let pin_bin = if input.no_pin_bin {
        None
    } else if explicit_pin_bin.is_some() {
        explicit_pin_bin
    } else {
        existing_local_prefs.and_then(|prefs| prefs.pin_bin.map(PathBuf::from))
    };

    if !input.force
        && let Err(e) = crate::upgrade::manifest::collect_verified_customized_paths_nofollow(ws)
    {
        if e.kind() == io::ErrorKind::PermissionDenied {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {cmd_label} failed: {e}"),
            ));
        }
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("{cmd_label} failed verifying customized managed paths: {e}"),
        ));
    }

    let inherited_profile = match crate::upgrade::manifest::load_manifest_nofollow(ws) {
        Ok(Some(m)) => m.bootstrap_profile,
        Ok(None) => None,
        Err(e) => {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {cmd_label} failed: {e}"),
            ));
        }
    };
    let lean_profile = match input.profile {
        Some(BootstrapProfile::Lean) => true,
        Some(BootstrapProfile::Default) => false,
        None => inherited_profile.is_some_and(|p| p.lean_profile),
    };
    let oss_contributor = if input.oss_contributor {
        true
    } else if input.no_oss_contributor {
        false
    } else {
        inherited_profile.is_some_and(|p| p.oss_contributor)
    };

    let options = BootstrapOptions {
        pin_bin,
        oss_contributor,
        lean_profile,
        install_git_hooks: input.install_git_hooks,
        force_git_hooks: input.force_git_hooks,
        force: input.force,
    };

    if let Err(e) = options.resolve_cortex_bin_string_for_workspace(Some(ws)) {
        if e.kind() == io::ErrorKind::PermissionDenied {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {cmd_label} failed: {e}"),
            ));
        }
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("{cmd_label} failed: {e}"),
        ));
    }

    if options.install_git_hooks
        && let Err(e) = preflight_managed_git_hooks_nofollow(ws, options.force_git_hooks)
    {
        if e.kind() == io::ErrorKind::PermissionDenied {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {cmd_label} failed: {e}"),
            ));
        }
        return Err((
            CanonicalExitCode::ShallowRepoOrUsage,
            format!("{cmd_label} failed: {e}"),
        ));
    }

    Ok(PreparedBootstrapPlan {
        target: input.target,
        cortex_home,
        options,
        clear_pin_bin_pref: input.no_pin_bin,
    })
}

/// Execute a validated bootstrap plan, persisting `managed.lock.json` profile metadata and
/// updating out-of-tree `local_prefs.json` (including clearing `pin_bin` on `--no-pin-bin`).
pub(crate) fn execute_bootstrap_plan(
    ws: &Path,
    plan: &PreparedBootstrapPlan,
    cmd_label: &str,
) -> Result<BootstrapReport, (CanonicalExitCode, String)> {
    if let Some(ref p) = plan.options.pin_bin {
        eprintln!(
            "note: --pin-bin ({}) is workstation-scoped and embeds an absolute host path in generated harness configs; shared team repos should omit --pin-bin (or pass --no-pin-bin) and use PATH-resolved \"cortex\"",
            p.display()
        );
    }

    let report = generate_bootstrap_packages_with_options_and_cortex_home(
        ws,
        plan.target,
        &plan.options,
        Some(&plan.cortex_home),
    )
    .map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {cmd_label} failed: {e}"),
            )
        } else {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("{cmd_label} failed: {e}"),
            )
        }
    })?;

    if plan.clear_pin_bin_pref
        && let Err(msg) =
            crate::upgrade::local_prefs::write_local_prefs_nofollow(ws, &plan.cortex_home, None)
    {
        return Err((CanonicalExitCode::PolicyTamperDetected, msg));
    }

    Ok(report)
}

fn emit_bootstrap_err(emit_json: bool, code: CanonicalExitCode, msg: &str) -> ExitCode {
    crate::fmt::emit_cli_error(emit_json, code, None, msg, true)
}

fn sync_bootstrap_db(
    ws: &Path,
    explicit_cortex_home: Option<&Path>,
    db_path: PathBuf,
    emit_json: bool,
) -> Result<usize, ExitCode> {
    if let Err((code, msg)) = verify_policy_lock_for_bootstrap_db(ws) {
        return Err(emit_bootstrap_err(emit_json, code, &msg));
    }
    let engine = open_local_cli_engine_in_cortex_home(explicit_cortex_home, Some(db_path), None)
        .map_err(|e| {
            emit_bootstrap_err(
                emit_json,
                CanonicalExitCode::SandboxUnavailable,
                &format!("cortex bootstrap DB open failed: {e}"),
            )
        })?;
    if let Err(e) = engine.reload_constitution_from_workspace(ws) {
        let (code, msg) = if e.kind() == io::ErrorKind::PermissionDenied {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!("POLICY_TAMPER_DETECTED: {e}"),
            )
        } else {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("cortex bootstrap failed reloading constitution: {e}"),
            )
        };
        return Err(emit_bootstrap_err(emit_json, code, &msg));
    }
    let ns = resolve_workspace_namespace(ws, None);
    let now_iso = monotonic_iso8601_utc();
    let mut synced_nodes = 0usize;
    if let Ok(n) = engine.sync_constitution_axioms(&ns, &now_iso) {
        synced_nodes += n;
    }
    let fallback_ch = explicit_cortex_home
        .is_none()
        .then(|| super::common::try_resolve_cortex_home_dir().ok())
        .flatten();
    let effective_ch = explicit_cortex_home.or(fallback_ch.as_deref());
    for adr_rel in ["_cortex/decisions", "docs/adr"] {
        let dir = ws.join(adr_rel);
        if dir.is_dir()
            && let Ok(items) = engine.sync_markdown_dir_with_home(&dir, &ns, &now_iso, effective_ch)
        {
            synced_nodes += items.len();
        }
    }
    let _ = engine.persist_snapshot();
    Ok(synced_nodes)
}

pub fn run_bootstrap_cli(args: BootstrapArgs) -> ExitCode {
    let emit_json = args.json;
    if let Err(msg) = ensure_human_non_subagent_process("cortex bootstrap") {
        return emit_bootstrap_err(emit_json, CanonicalExitCode::PolicyTamperDetected, &msg);
    }

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(w) => w,
        Err(e) => return emit_bootstrap_err(emit_json, CanonicalExitCode::ShallowRepoOrUsage, &e),
    };

    if args.db.is_some()
        && let Err((code, msg)) = verify_policy_lock_for_bootstrap_db(&ws)
    {
        return emit_bootstrap_err(emit_json, code, &msg);
    }

    let explicit_cortex_home = args.cortex_home.clone();
    let plan = match prepare_bootstrap_plan(
        &ws,
        BootstrapPlanInput {
            target: args.target,
            cortex_home: args.cortex_home,
            profile: args.profile,
            pin_bin: args.pin_bin,
            no_pin_bin: args.no_pin_bin,
            oss_contributor: args.oss_contributor,
            no_oss_contributor: args.no_oss_contributor,
            install_git_hooks: args.git_hooks,
            force_git_hooks: args.force_git_hooks,
            force: args.force,
        },
        "cortex bootstrap",
    ) {
        Ok(p) => p,
        Err((code, msg)) => return emit_bootstrap_err(emit_json, code, &msg),
    };

    let report = match execute_bootstrap_plan(&ws, &plan, "cortex bootstrap") {
        Ok(r) => r,
        Err((code, msg)) => return emit_bootstrap_err(emit_json, code, &msg),
    };

    let db_synced = args.db.is_some();
    let synced_nodes = if let Some(db_path) = args.db {
        match sync_bootstrap_db(&ws, explicit_cortex_home.as_deref(), db_path, emit_json) {
            Ok(n) => n,
            Err(code) => return code,
        }
    } else {
        0
    };

    if emit_json {
        let written_files: Vec<String> = report
            .written_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let mut warnings = Vec::new();
        if let Some(ref p) = plan.options.pin_bin {
            warnings.push(format!(
                "--pin-bin ({}) is workstation-scoped and embeds an absolute host path in generated harness configs",
                p.display()
            ));
        }
        crate::fmt::print_json(&serde_json::json!({
            "ok": true,
            "status": "ok",
            "target": report.target.as_str(),
            "files_written": written_files.len(),
            "written_files": written_files,
            "db_synced": db_synced,
            "synced_nodes": synced_nodes,
            "lean_profile": plan.options.lean_profile,
            "oss_contributor": plan.options.oss_contributor,
            "git_hooks_installed": plan.options.install_git_hooks,
            "pin_bin": plan.options.pin_bin.as_ref().map(|p| p.display().to_string()),
            "warnings": warnings,
        }));
    } else {
        println!(
            "cortex bootstrap: generated {} files for target {} (synced_nodes={})",
            report.written_files.len(),
            report.target.as_str(),
            synced_nodes
        );
    }
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::{Cli, Commands, InitArgs};
    use crate::commands::init_cmd::run_init_with_template;
    use clap::Parser;
    use cortex_core::policy_ratchet::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        verify_policy_lock_nofollow, write_policy_lock_nofollow,
    };
    use std::os::unix::fs::PermissionsExt;

    fn scratch_dir(label: &str) -> PathBuf {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let dir = std::env::temp_dir().join(format!("cortex-init-boot-{label}-{}", &nonce[..16]));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn make_isolated_cortex_home(base: &Path) -> PathBuf {
        let ch = base.join("cortex-home");
        fs::create_dir_all(&ch).expect("mkdir cortex-home");
        fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        ch
    }

    #[test]
    fn clap_enforces_init_target_and_contributor_conflicts() {
        assert!(Cli::try_parse_from(["cortex", "init", "--contributor", "--target", "claude"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "init", "--oss-contributor", "--target", "claude"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "init", "--graceful-hooks"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "init", "--profile", "lean"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "init", "--git-hooks"]).is_err());
        assert!(Cli::try_parse_from(["cortex", "init", "--target", "claude", "--force-git-hooks"]).is_err());
        assert!(
            Cli::try_parse_from(["cortex", "init", "--target", "claude", "--graceful-hooks", "--no-graceful-hooks"])
                .is_err()
        );
        let parsed = Cli::try_parse_from([
            "cortex",
            "init",
            "--target",
            "claude",
            "--profile",
            "lean",
            "--graceful-hooks",
            "--pin-bin",
        ])
        .expect("valid init --target invocation");
        match parsed.command {
            Some(Commands::Init(args)) => {
                assert_eq!(args.target, Some(BootstrapTarget::Claude));
                assert_eq!(args.profile, Some(BootstrapProfile::Lean));
                assert!(args.graceful_hooks);
                assert_eq!(args.pin_bin, Some(PathBuf::from("auto")));
            }
            other => panic!("expected Commands::Init, got {other:?}"),
        }
    }

    #[test]
    fn init_target_greenfield_and_brownfield_preserve_custom_constitution_and_pass_doc10() {
        let base = scratch_dir("green-brown");
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ch = make_isolated_cortex_home(&base);

        // 1. Greenfield: generates Balanced constitution, Claude harness, managed.lock.json, and DB in isolated cortex_home.
        let code = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                cortex_home: Some(ch.clone()),
                workspace: Some(ws.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(code, ExitCode::from(EXIT_OK));
        assert!(ws.join("_genesis/constitution.yaml").is_file());
        assert!(ws.join(".claude/settings.json").is_file());
        assert!(ws.join(".mcp.json").is_file());
        assert!(ch.join("cortex.sqlite").is_file());

        let mut fail = None;
        let doc10 = crate::doctor::run_doc10_template_drift_check(&ws, None, &mut fail);
        assert!(fail.is_none(), "unexpected DOC-10 failure: {fail:?}");
        assert_eq!(doc10.check.status, "ok", "DOC-10 detail: {}", doc10.check.detail);
        assert!(crate::bootstrap::verify_claude_code_layout(&ws).expect("DOC-08 claude"));

        // 2. Brownfield: custom `_genesis/constitution.yaml` is preserved verbatim on subsequent `init --target`.
        let custom_const = ws.join("_genesis/constitution.yaml");
        let orig = fs::read_to_string(&custom_const).unwrap();
        let edited = orig.replace("project_id: \"cortex-os\"", "project_id: \"custom-brownfield-app\"");
        let edited = if edited == orig {
            format!("{orig}\n# brownfield-custom-marker\n")
        } else {
            edited
        };
        fs::write(&custom_const, &edited).unwrap();

        let code2 = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Cursor),
                cortex_home: Some(ch.clone()),
                workspace: Some(ws.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(code2, ExitCode::from(EXIT_OK));
        assert_eq!(fs::read_to_string(&custom_const).unwrap(), edited);
        assert!(ws.join(".cursor/hooks.json").is_file());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn init_target_inherits_adr0018_profile_and_clears_pin_bin_on_no_pin_bin() {
        let base = scratch_dir("profile-inherit");
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap();
        let ch = make_isolated_cortex_home(&base);
        let bin_dir = base.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let raw_bin = bin_dir.join("cortex");
        fs::write(&raw_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&raw_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let pinned_bin = fs::canonicalize(&raw_bin).unwrap();
        let code1 = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                profile: Some(BootstrapProfile::Lean),
                graceful_hooks: true,
                pin_bin: Some(pinned_bin.clone()),
                cortex_home: Some(ch.clone()),
                workspace: Some(ws.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(code1, ExitCode::from(EXIT_OK));
        let m1 = crate::upgrade::manifest::load_manifest_nofollow(&ws)
            .unwrap()
            .expect("manifest");
        let p1 = m1.bootstrap_profile.expect("bootstrap_profile");
        assert!(p1.lean_profile);
        assert!(p1.oss_contributor);
        assert_eq!(
            crate::upgrade::local_prefs::load_local_prefs_nofollow(&ws, &ch)
                .unwrap()
                .and_then(|lp| lp.pin_bin)
                .as_deref(),
            Some(pinned_bin.to_str().unwrap())
        );

        // Follow-up `init --target cursor` without flags inherits lean + graceful_hooks + pin_bin.
        let code2 = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Cursor),
                cortex_home: Some(ch.clone()),
                workspace: Some(ws.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(code2, ExitCode::from(EXIT_OK));
        let m2 = crate::upgrade::manifest::load_manifest_nofollow(&ws)
            .unwrap()
            .expect("manifest");
        let p2 = m2.bootstrap_profile.expect("bootstrap_profile");
        assert!(p2.lean_profile);
        assert!(p2.oss_contributor);

        // `--no-graceful-hooks` + `--no-pin-bin` clears both cleanly and passes DOC-10.
        let code3 = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                no_graceful_hooks: true,
                no_pin_bin: true,
                cortex_home: Some(ch.clone()),
                workspace: Some(ws.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(code3, ExitCode::from(EXIT_OK));
        let m3 = crate::upgrade::manifest::load_manifest_nofollow(&ws)
            .unwrap()
            .expect("manifest");
        let p3 = m3.bootstrap_profile.expect("bootstrap_profile");
        assert!(p3.lean_profile);
        assert!(!p3.oss_contributor);
        assert!(
            crate::upgrade::local_prefs::load_local_prefs_nofollow(&ws, &ch)
                .unwrap()
                .and_then(|lp| lp.pin_bin)
                .is_none()
        );
        // Re-running cursor without flags now inherits the cleared `pin_bin = None` and `oss_contributor = false`.
        let code4 = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Cursor),
                cortex_home: Some(ch.clone()),
                workspace: Some(ws.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(code4, ExitCode::from(EXIT_OK));
        let mut fail = None;
        let doc10 = crate::doctor::run_doc10_template_drift_check(&ws, None, &mut fail);
        assert!(fail.is_none(), "unexpected DOC-10 failure after --no-pin-bin: {fail:?}");
        assert_eq!(doc10.check.status, "ok", "DOC-10 detail: {}", doc10.check.detail);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn init_target_preflights_fail_closed_with_zero_partial_writes() {
        let base = scratch_dir("preflight-zero-write");
        let ch = make_isolated_cortex_home(&base);

        // 1. Missing `.git` with `--git-hooks` fails BEFORE creating `_genesis/constitution.yaml` or DB.
        let ws_nogit = base.join("nogit");
        fs::create_dir_all(&ws_nogit).unwrap();
        let rc_nogit = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                git_hooks: true,
                cortex_home: Some(ch.clone()),
                workspace: Some(ws_nogit.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_nogit, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        assert!(!ws_nogit.join("_genesis/constitution.yaml").exists());
        assert!(!ws_nogit.join(".cortex/managed.lock.json").exists());
        assert!(!ch.join("cortex.sqlite").exists());

        // 2. Tampered `.cortex/managed.lock.json` fails closed (EXIT 78) before writing constitution.
        let ws_tamper = base.join("tamper");
        fs::create_dir_all(ws_tamper.join(".cortex")).unwrap();
        fs::write(ws_tamper.join(".cortex/managed.lock.json"), "{broken").unwrap();
        let rc_tamper = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                cortex_home: Some(ch.clone()),
                workspace: Some(ws_tamper.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_tamper, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(!ws_tamper.join("_genesis/constitution.yaml").exists());

        // 3. Symlinked `_genesis/constitution.yaml` fails closed (EXIT 78).
        let ws_sym = base.join("sym");
        fs::create_dir_all(ws_sym.join("_genesis")).unwrap();
        let outside = base.join("outside.yaml");
        fs::write(&outside, "version: \"3.3\"\n").unwrap();
        std::os::unix::fs::symlink(&outside, ws_sym.join("_genesis/constitution.yaml")).unwrap();
        let rc_sym = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                cortex_home: Some(ch.clone()),
                workspace: Some(ws_sym.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_sym, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        // 4. Existing `policy.lock.json` without `_genesis/constitution.yaml`:
        //    - without `--write-policy-lock` -> EXIT 78 (`ADR-0024` §3.3 clobber guard).
        //    - with `--write-policy-lock` against `minimal_solo_baseline` (quorum 1) -> preserves quorum 1!
        let ws_lock = base.join("lock");
        fs::create_dir_all(&ws_lock).unwrap();
        let solo_controls = PolicyControls::from_template(PolicyTemplateKind::Startup);
        assert_eq!(solo_controls.quorum_one_way_door, 1);
        let lock = compute_policy_lock(&ws_lock, &solo_controls, &["template:startup".to_string()])
            .expect("compute solo lock");
        write_policy_lock_nofollow(&ws_lock, &lock).expect("write solo lock");

        let rc_clobber = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                cortex_home: Some(ch.clone()),
                workspace: Some(ws_lock.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_clobber, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(!ws_lock.join("_genesis/constitution.yaml").exists());

        let rc_write_lock = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                cortex_home: Some(ch.clone()),
                workspace: Some(ws_lock.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            true,
            None,
            None,
        );
        assert_eq!(rc_write_lock, ExitCode::from(EXIT_OK));
        let verified_lock = verify_policy_lock_nofollow(&ws_lock)
            .expect("verify lock")
            .expect("lock present");
        assert_eq!(verified_lock.effective_controls.quorum_one_way_door, 1);

        // 5. Programmatic `--contributor` + `--target` fails cleanly (`EXIT 64`) with zero writes.
        let ws_contrib = base.join("contrib");
        fs::create_dir_all(&ws_contrib).unwrap();
        let rc_contrib = run_init_with_template(
            InitArgs {
                contributor: true,
                target: Some(BootstrapTarget::Claude),
                cortex_home: Some(ch),
                workspace: Some(ws_contrib.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_contrib, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        assert!(!ws_contrib.join("_genesis/constitution.yaml").exists());
        let _ = build_constitution_from_template(PolicyTemplateKind::Balanced, None);

        // 6. Invalid `--pin-bin` fails preflight (`EXIT 78`) with zero partial writes.
        let ws_badpin = base.join("badpin");
        fs::create_dir_all(&ws_badpin).unwrap();
        let rc_badpin = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                pin_bin: Some(PathBuf::from("/usr/local/bin/not-cortex")),
                cortex_home: Some(base.join("cortex-home")),
                workspace: Some(ws_badpin.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_badpin, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(!ws_badpin.join("_genesis/constitution.yaml").exists());

        // 7. Symlinked `_genesis` directory fails closed (`EXIT 78`) with zero writes.
        let ws_sym_dir = base.join("sym-genesis-dir");
        fs::create_dir_all(&ws_sym_dir).unwrap();
        let ext_dir = base.join("ext-genesis");
        fs::create_dir_all(&ext_dir).unwrap();
        std::os::unix::fs::symlink(&ext_dir, ws_sym_dir.join("_genesis")).unwrap();
        let rc_sym_dir = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                cortex_home: Some(base.join("cortex-home")),
                workspace: Some(ws_sym_dir.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_sym_dir, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(!ext_dir.join("constitution.yaml").exists());

        // 8. Tampered `local_prefs.json` under `--no-pin-bin` fails preflight (`EXIT 78`) with zero writes.
        let ws_badprefs = base.join("badprefs");
        fs::create_dir_all(&ws_badprefs).unwrap();
        let ch_badprefs = make_isolated_cortex_home(&base.join("ch-badprefs-wrap"));
        let prefs_path = crate::upgrade::local_prefs::resolve_local_prefs_path(&ch_badprefs, &ws_badprefs);
        fs::create_dir_all(prefs_path.parent().unwrap()).unwrap();
        fs::write(&prefs_path, "{broken-prefs").unwrap();
        let rc_badprefs = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                no_pin_bin: true,
                cortex_home: Some(ch_badprefs),
                workspace: Some(ws_badprefs.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_badprefs, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(!ws_badprefs.join("_genesis/constitution.yaml").exists());

        // 9. Forbidden `$CORTEX_HOME/profile.yaml` fails closed (`EXIT 78`) BEFORE writing constitution.
        let ws_badprof = base.join("badprof");
        fs::create_dir_all(&ws_badprof).unwrap();
        let ch_badprof = make_isolated_cortex_home(&base.join("ch-badprof-wrap"));
        fs::write(
            ch_badprof.join("profile.yaml"),
            "version: \"3.3\"\nexpertise_map:\n  guardian_watch:\n    - domain: \"Auth\"\n      sensitivity: \"LOW\"\n",
        )
        .unwrap();
        fs::set_permissions(ch_badprof.join("profile.yaml"), fs::Permissions::from_mode(0o600))
            .unwrap();
        let rc_badprof = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                cortex_home: Some(ch_badprof),
                workspace: Some(ws_badprof.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_badprof, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(!ws_badprof.join("_genesis/constitution.yaml").exists());

        // 10. Symlinked reconciled customized managed file fails preflight (`EXIT 78`) with zero constitution writes.
        let ws_sym_custom = base.join("sym-custom");
        fs::create_dir_all(&ws_sym_custom).unwrap();
        let ch_sym_custom = make_isolated_cortex_home(&base.join("ch-sym-custom-wrap"));
        assert_eq!(
            run_init_with_template(
                InitArgs {
                    target: Some(BootstrapTarget::Claude),
                    cortex_home: Some(ch_sym_custom.clone()),
                    workspace: Some(ws_sym_custom.clone()),
                    json: true,
                    ..InitArgs::default()
                },
                None,
                None,
                false,
                None,
                None,
            ),
            ExitCode::from(EXIT_OK)
        );
        let mut manifest = crate::upgrade::manifest::load_manifest_nofollow(&ws_sym_custom)
            .unwrap()
            .expect("manifest");
        let claude_md_entry = manifest
            .entries
            .get_mut(".claude/CLAUDE.md")
            .expect(".claude/CLAUDE.md entry");
        claude_md_entry.customization = Some(crate::upgrade::manifest::CustomizationRecord {
            local_hash: "0".repeat(64),
            acknowledged_version: crate::CORTEX_CLI_VERSION.to_string(),
        });
        crate::upgrade::manifest::write_manifest_nofollow(&ws_sym_custom, &manifest).unwrap();
        let claude_md = ws_sym_custom.join(".claude/CLAUDE.md");
        fs::remove_file(&claude_md).unwrap();
        let decoy = base.join("decoy.md");
        fs::write(&decoy, "# decoy\n").unwrap();
        std::os::unix::fs::symlink(&decoy, &claude_md).unwrap();
        fs::remove_file(ws_sym_custom.join("_genesis/constitution.yaml")).unwrap();
        let rc_sym_custom = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                cortex_home: Some(ch_sym_custom),
                workspace: Some(ws_sym_custom.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_sym_custom, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(!ws_sym_custom.join("_genesis/constitution.yaml").exists());

        // 11. Symlinked `$CORTEX_HOME/upgrades` (even when `<ws_stem>` is absent) fails preflight (`EXIT 78`) with zero writes.
        let ws_sym_upg = base.join("sym-upgrades");
        fs::create_dir_all(&ws_sym_upg).unwrap();
        let ch_sym_upg = make_isolated_cortex_home(&base.join("ch-sym-upg-wrap"));
        let ext_upg = base.join("ext-upgrades");
        fs::create_dir_all(&ext_upg).unwrap();
        std::os::unix::fs::symlink(&ext_upg, ch_sym_upg.join("upgrades")).unwrap();
        let rc_sym_upg = run_init_with_template(
            InitArgs {
                target: Some(BootstrapTarget::Claude),
                no_pin_bin: true,
                cortex_home: Some(ch_sym_upg),
                workspace: Some(ws_sym_upg.clone()),
                json: true,
                ..InitArgs::default()
            },
            None,
            None,
            false,
            None,
            None,
        );
        assert_eq!(rc_sym_upg, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(!ws_sym_upg.join("_genesis/constitution.yaml").exists());

        // 12. Trailing-slash symlinked `--cortex-home` fails preflight (`EXIT 78`) in `prepare_bootstrap_plan`.
        let ws_sym_ch = base.join("sym-ch-ws");
        fs::create_dir_all(&ws_sym_ch).unwrap();
        let real_ch = make_isolated_cortex_home(&base.join("real-ch-wrap"));
        let sym_ch = base.join("sym-ch-link");
        std::os::unix::fs::symlink(&real_ch, &sym_ch).unwrap();
        let trailing_slash_sym_ch = PathBuf::from(format!("{}/", sym_ch.display()));
        let err_trailing = prepare_bootstrap_plan(
            &ws_sym_ch,
            BootstrapPlanInput {
                target: BootstrapTarget::Claude,
                cortex_home: Some(trailing_slash_sym_ch),
                profile: None,
                pin_bin: None,
                no_pin_bin: false,
                oss_contributor: false,
                no_oss_contributor: false,
                install_git_hooks: false,
                force_git_hooks: false,
                force: false,
            },
            "cortex bootstrap",
        )
        .expect_err("trailing-slash symlinked cortex_home must fail closed");
        assert_eq!(err_trailing.0, CanonicalExitCode::PolicyTamperDetected);

        let _ = fs::remove_dir_all(&base);
    }
}
