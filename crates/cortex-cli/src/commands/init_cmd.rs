//! `cortex init` (including zero-friction `--contributor` / `--oss-contributor` read-only
//! workspace pre-sync) and `cortex bootstrap` (`--pin-bin`, `--oss-contributor`, `--profile`).

#![forbid(unsafe_code)]

use super::common::{
    check_not_shallow_repo, open_local_cli_engine, read_nofollow_utf8_with_tamper_code,
    resolve_workspace_namespace, resolve_workspace_or_cwd,
};
use crate::bootstrap::{generate_bootstrap_packages_with_options, BootstrapOptions};
use crate::cli::{BootstrapArgs, BootstrapProfile, InitArgs};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::CORTEX_ORIGIN_TRACE_ENV;
use cortex_core::ipc_auth::ensure_ws_cap_token;
use cortex_core::policy_ratchet::{
    PersonalProfile, PolicyControls, PolicyTemplateKind, build_constitution_from_template,
    compute_policy_lock, merge_personal_profile_into_constitution, merge_policy_ratchet,
    verify_policy_lock_nofollow, write_policy_lock_nofollow,
};
use cortex_core::{Constitution, MAX_CONSTITUTION_BYTES, MaintainersRegistry};
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn write_constitution_override_nofollow(out_path: &Path, doc: &Constitution) -> io::Result<()> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "constitution parent directory must not be a symlink",
                ));
            }
        } else {
            fs::DirBuilder::new().recursive(true).mode(0o755).create(parent)?;
        }
    }
    if let Ok(meta) = fs::symlink_metadata(out_path)
        && meta.file_type().is_symlink()
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "output constitution path must not be a symlink",
        ));
    }
    let content = doc.to_yaml_string();
    let parent = out_path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(".constitution.override.tmp.{}", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, out_path)
}

pub fn run_init_cli(args: InitArgs) -> ExitCode {
    run_init_with_template(args, None, None, false, None, None)
}

pub fn run_init_with_template(
    args: InitArgs,
    template_name: Option<&str>,
    parent_policy_path: Option<&Path>,
    write_policy_lock: bool,
    output_constitution_override: Option<&Path>,
    personal_profile_override: Option<&Path>,
) -> ExitCode {
    if std::env::var_os(CORTEX_ORIGIN_TRACE_ENV)
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        eprintln!(
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is set; subagents cannot invoke `cortex init`."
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
    if let Err(code) = check_not_shallow_repo(&ws) {
        return ExitCode::from(code);
    }

    let is_contributor = args.contributor || args.oss_contributor;
    let template_opt = match template_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_tpl) => match raw_tpl.parse::<PolicyTemplateKind>() {
            Ok(k) => Some(k),
            Err(msg) => {
                eprintln!("cortex init error: {msg}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        },
        None => None,
    };

    let mut hierarchy = Vec::new();
    let child_controls = template_opt
        .map(PolicyControls::from_template)
        .unwrap_or_default();
    let effective_controls = if let Some(parent_path) = parent_policy_path {
        let parent_controls = match PolicyControls::load_from_path_nofollow(parent_path) {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            Err(e) => {
                eprintln!("cortex init failed reading parent policy {}: {e}", parent_path.display());
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        hierarchy.push(format!("parent:{}", parent_path.display()));
        match merge_policy_ratchet(&parent_controls, &child_controls) {
            Ok(merged) => merged,
            Err(violations) => {
                eprintln!(
                    "POLICY_RATCHET_VIOLATION: child policy relaxes parent bounds: {}",
                    violations.join("; ")
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        }
    } else {
        child_controls
    };
    if let Some(kind) = template_opt {
        hierarchy.push(format!("template:{}", kind.as_str()));
    } else {
        hierarchy.push("repo:default".to_string());
    }

    if let Some(kind) = template_opt {
        let tpl_doc = build_constitution_from_template(kind, None);
        let write_res = if let Some(out_override) = output_constitution_override {
            write_constitution_override_nofollow(out_override, &tpl_doc).map(|()| out_override.to_path_buf())
        } else if !is_contributor {
            tpl_doc.write_to_workspace_nofollow(&ws)
        } else {
            Ok(PathBuf::new())
        };
        if let Err(e) = write_res {
            if e.kind() == io::ErrorKind::PermissionDenied {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            eprintln!("cortex init failed writing template constitution: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    }

    let (repo_constitution, constitution_on_disk) = if let Some(out_override) = output_constitution_override
        && out_override.exists()
    {
        match read_nofollow_utf8_with_tamper_code(out_override, MAX_CONSTITUTION_BYTES as u64) {
            Ok(raw) => match Constitution::from_yaml_str(&raw) {
                Ok(c) => (c, true),
                Err(msg) => {
                    eprintln!("cortex init invalid constitution override: {msg}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            },
            Err((code, msg)) => {
                eprintln!("{msg}");
                return code;
            }
        }
    } else {
        match Constitution::load_from_workspace(&ws) {
            Ok(res) => res,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            Err(e) => {
                eprintln!("cortex init failed reading constitution: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    };

    let personal_opt = match personal_profile_override {
        Some(pp_path) => match PersonalProfile::load_from_path_nofollow(pp_path) {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            Err(e) => {
                eprintln!("cortex init failed reading personal profile {}: {e}", pp_path.display());
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        },
        None => PersonalProfile::load_default_home_nofollow().ok().flatten(),
    };
    let personal_profile_loaded = personal_opt.is_some();
    let effective_constitution = match personal_opt {
        Some(ref prof) => merge_personal_profile_into_constitution(&repo_constitution, prof),
        None => repo_constitution,
    };

    if write_policy_lock {
        let lock = compute_policy_lock(&ws, &effective_controls, &hierarchy);
        if let Err(e) = write_policy_lock_nofollow(&ws, &lock) {
            if e.kind() == io::ErrorKind::PermissionDenied {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            eprintln!("cortex init failed writing policy.lock.json: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    } else if let Err(msg) = verify_policy_lock_nofollow(&ws) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let maintainers_count = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(Some(reg)) => reg.maintainers.len(),
        Ok(None) => 0,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("POLICY_TAMPER_DETECTED: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Err(e) => {
            eprintln!("cortex init failed reading maintainers.toml: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    if ws.join(".git").exists() {
        let _ = ensure_ws_cap_token(&ws);
    }

    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("cortex init DB open failed: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    engine.set_constitution(effective_constitution);
    let ns = resolve_workspace_namespace(&ws, None);
    let now_iso = monotonic_iso8601_utc();

    let mut synced_axioms = 0usize;
    if constitution_on_disk
        && let Ok(n) = engine.sync_constitution_axioms(&ns, &now_iso)
    {
        synced_axioms = n;
    }

    let mut synced_adrs = 0usize;
    for adr_rel in ["docs/adr", "_cortex/decisions"] {
        let dir = ws.join(adr_rel);
        if dir.is_dir()
            && let Ok(items) = engine.sync_markdown_dir(&dir, &ns, &now_iso)
        {
            synced_adrs += items.len();
        }
    }
    let _ = engine.persist_snapshot();

    let mode_str = if is_contributor { "oss_contributor" } else { "standard" };
    if args.json {
        println!(
            "{}",
            json!({
                "status": "ok",
                "mode": mode_str,
                "namespace": ns,
                "template": template_opt.map(|t| t.as_str()),
                "constitution_loaded": constitution_on_disk,
                "personal_profile_loaded": personal_profile_loaded,
                "policy_lock_written": write_policy_lock,
                "maintainers_loaded": maintainers_count,
                "synced_axioms": synced_axioms,
                "synced_adrs": synced_adrs,
            })
        );
    } else {
        println!(
            "cortex init: OK (mode={mode_str}, namespace={ns}, constitution_loaded={constitution_on_disk}, maintainers={maintainers_count}, synced_axioms={synced_axioms}, synced_adrs={synced_adrs})"
        );
    }
    ExitCode::from(EXIT_OK)
}

/// Resolve `--pin-bin` (`None`, bare `"auto"` -> canonical `current_exe()`, or explicit path).
pub fn resolve_pin_bin_arg(raw: Option<PathBuf>) -> Result<Option<PathBuf>, String> {
    match raw {
        None => Ok(None),
        Some(p) if p.as_os_str() == "auto" => std::env::current_exe()
            .map(|exe| std::fs::canonicalize(&exe).unwrap_or(exe))
            .map(Some)
            .map_err(|e| format!("failed resolving current executable for `--pin-bin`: {e}")),
        Some(p) => Ok(Some(p)),
    }
}

pub fn run_bootstrap_cli(args: BootstrapArgs) -> ExitCode {
    if std::env::var_os(CORTEX_ORIGIN_TRACE_ENV)
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        eprintln!(
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is set; subagents cannot invoke `cortex bootstrap`."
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

    let pin_bin = match resolve_pin_bin_arg(args.pin_bin) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cortex bootstrap error: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let boot_opts = BootstrapOptions {
        pin_bin,
        oss_contributor: args.oss_contributor,
        lean_profile: args.profile == BootstrapProfile::Lean,
        install_git_hooks: args.git_hooks,
        force_git_hooks: args.force_git_hooks,
    };

    let report = match generate_bootstrap_packages_with_options(&ws, args.target, &boot_opts) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("cortex bootstrap failed: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let mut synced_nodes = 0usize;
    if args.db.is_some() {
        let engine = match open_local_cli_engine(args.db) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("cortex bootstrap DB open failed: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let _ = engine.reload_constitution_from_workspace(&ws);
        let ns = resolve_workspace_namespace(&ws, None);
        let now_iso = monotonic_iso8601_utc();
        if let Ok(n) = engine.sync_constitution_axioms(&ns, &now_iso) {
            synced_nodes += n;
        }
        for adr_rel in ["_cortex/decisions", "docs/adr"] {
            let dir = ws.join(adr_rel);
            if dir.is_dir()
                && let Ok(items) = engine.sync_markdown_dir(&dir, &ns, &now_iso)
            {
                synced_nodes += items.len();
            }
        }
        let _ = engine.persist_snapshot();
    }

    println!(
        "cortex bootstrap: generated {} files for target {:?} (synced_nodes={})",
        report.written_files.len(),
        report.target,
        synced_nodes
    );
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::resolve_pin_bin_arg;
    use std::path::PathBuf;

    #[test]
    fn resolve_pin_bin_arg_handles_none_auto_and_explicit_path() {
        assert_eq!(resolve_pin_bin_arg(None).unwrap(), None);

        let auto_resolved = resolve_pin_bin_arg(Some(PathBuf::from("auto")))
            .expect("auto pin-bin resolution should succeed")
            .expect("auto mode should return Some path");
        assert!(
            auto_resolved.is_absolute(),
            "resolved executable path must be absolute: {}",
            auto_resolved.display()
        );

        let explicit = PathBuf::from("/usr/local/bin/cortex");
        assert_eq!(
            resolve_pin_bin_arg(Some(explicit.clone())).unwrap(),
            Some(explicit)
        );
    }
}
