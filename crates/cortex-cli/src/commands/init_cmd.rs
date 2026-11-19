//! `cortex init` (including zero-friction `--contributor` / `--oss-contributor` read-only
//! workspace pre-sync) and `cortex bootstrap` (`--pin-bin`, `--oss-contributor`, `--profile`).

#![forbid(unsafe_code)]

use super::common::{
    check_not_shallow_repo, open_local_cli_engine, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use crate::bootstrap::{generate_bootstrap_packages_with_options, BootstrapOptions};
use crate::cli::{BootstrapArgs, BootstrapProfile, InitArgs};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::CORTEX_ORIGIN_TRACE_ENV;
use cortex_core::ipc_auth::ensure_ws_cap_token;
use cortex_core::{Constitution, MaintainersRegistry};
use serde_json::json;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

pub fn run_init_cli(args: InitArgs) -> ExitCode {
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

    let (_constitution, constitution_on_disk) = match Constitution::load_from_workspace(&ws) {
        Ok(res) => res,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("POLICY_TAMPER_DETECTED: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Err(e) => {
            eprintln!("cortex init failed reading constitution: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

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

    // Read-only pre-sync into `$CORTEX_HOME/cortex.sqlite` (or `--db`) without modifying ANY
    // tracked or untracked workspace files (`git status` stays 100% clean).
    let engine = match open_local_cli_engine(args.db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("cortex init DB open failed: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let _ = engine.reload_constitution_from_workspace(&ws);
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

    let mode_str = if is_contributor {
        "oss_contributor"
    } else {
        "standard"
    };

    if args.json {
        println!(
            "{}",
            json!({
                "status": "ok",
                "mode": mode_str,
                "namespace": ns,
                "constitution_loaded": constitution_on_disk,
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
