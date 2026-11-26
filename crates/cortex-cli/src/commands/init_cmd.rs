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
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::monotonic_iso8601_utc;
use cortex_core::ipc_auth::ensure_ws_cap_token;
use cortex_core::policy_ratchet::{
    PersonalProfile, PolicyControls, PolicyTemplateKind, build_constitution_from_template,
    check_required_axioms, compute_policy_lock, merge_personal_profile_into_constitution,
    merge_policy_ratchet, verify_policy_lock_nofollow, write_policy_lock_nofollow,
};
use cortex_core::{Constitution, MAX_CONSTITUTION_BYTES, MaintainersRegistry};
use serde_json::json;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Write a constitution override via [`crate::harnesses::io_safe::write_regular_nofollow`]: every
/// ancestor is verified/created as a real directory (`ensure_real_dir`), then content is staged in a
/// CSPRNG `create_new` `O_NOFOLLOW | O_NONBLOCK` temp file and atomically renamed over `out_path`.
fn write_constitution_override_nofollow(out_path: &Path, doc: &Constitution) -> io::Result<()> {
    crate::harnesses::io_safe::write_regular_nofollow(out_path, doc.to_yaml_string().as_bytes())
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
    if let Err(msg) = ensure_human_non_subagent_process("cortex init") {
        eprintln!("{msg}");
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
        None => match PersonalProfile::load_default_home_nofollow() {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            Err(e) => {
                eprintln!("POLICY_TAMPER_DETECTED: invalid personal profile.yaml: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        },
    };
    let personal_profile_loaded = personal_opt.is_some();
    let effective_constitution = match personal_opt {
        Some(ref prof) => merge_personal_profile_into_constitution(&repo_constitution, prof),
        None => repo_constitution.clone(),
    };

    if write_policy_lock {
        let axiom_violations = check_required_axioms(&effective_controls, &repo_constitution);
        if !axiom_violations.is_empty() {
            eprintln!("POLICY_TAMPER_DETECTED: {}", axiom_violations.join("; "));
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        let lock = match compute_policy_lock(&ws, &effective_controls, &hierarchy) {
            Ok(l) => l,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        if let Err(e) = write_policy_lock_nofollow(&ws, &lock) {
            if e.kind() == io::ErrorKind::PermissionDenied {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            eprintln!("cortex init failed writing policy.lock.json: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    } else {
        match verify_policy_lock_nofollow(&ws) {
            Ok(Some(lock)) => {
                let axiom_violations =
                    check_required_axioms(&lock.effective_controls, &repo_constitution);
                if !axiom_violations.is_empty() {
                    eprintln!("POLICY_TAMPER_DETECTED: {}", axiom_violations.join("; "));
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }
            Ok(None) => {}
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        }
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
    if let Err(msg) = ensure_human_non_subagent_process("cortex bootstrap") {
        eprintln!("{msg}");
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
    use super::{resolve_pin_bin_arg, write_constitution_override_nofollow};
    use cortex_core::policy_ratchet::{PolicyTemplateKind, build_constitution_from_template};
    use std::fs;
    use std::io;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;

    fn scratch_dir(label: &str) -> PathBuf {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let dir = std::env::temp_dir().join(format!("cortex-init-override-{label}-{}", &nonce[..16]));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    #[test]
    fn constitution_override_writes_atomically_into_new_nested_dirs() {
        let ws = scratch_dir("ok");
        let out = ws.join("a").join("b").join("constitution.yaml");
        let doc = build_constitution_from_template(PolicyTemplateKind::Strict, None);
        write_constitution_override_nofollow(&out, &doc).expect("write override");
        assert_eq!(fs::read_to_string(&out).expect("read override"), doc.to_yaml_string());
        assert!(!fs::symlink_metadata(ws.join("a")).expect("meta").file_type().is_symlink());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn constitution_override_rejects_symlinked_ancestor() {
        let ws = scratch_dir("symlink");
        let outside = ws.join("outside");
        fs::create_dir_all(&outside).expect("outside dir");
        std::os::unix::fs::symlink(&outside, ws.join("link")).expect("symlink ancestor");
        let out = ws.join("link").join("nested").join("constitution.yaml");
        let doc = build_constitution_from_template(PolicyTemplateKind::Strict, None);

        let err = write_constitution_override_nofollow(&out, &doc)
            .expect_err("symlinked ancestor must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(!outside.join("nested").exists());
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn constitution_override_replaces_hardlinked_target_without_clobbering_victim() {
        let ws = scratch_dir("hardlink");
        let victim = ws.join("victim.txt");
        fs::write(&victim, "SENSITIVE").expect("victim");
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).expect("chmod victim");
        let out = ws.join("constitution.yaml");
        fs::hard_link(&victim, &out).expect("hardlink target");
        let doc = build_constitution_from_template(PolicyTemplateKind::Strict, None);

        write_constitution_override_nofollow(&out, &doc).expect("write override");
        assert_eq!(fs::read_to_string(&victim).expect("victim body"), "SENSITIVE");
        assert_eq!(fs::metadata(&victim).expect("victim meta").nlink(), 1);
        assert_eq!(fs::read_to_string(&out).expect("read override"), doc.to_yaml_string());
        let _ = fs::remove_dir_all(&ws);
    }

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
