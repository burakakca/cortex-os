//! `cortex init` (including zero-friction `--contributor` / `--oss-contributor` read-only
//! workspace pre-sync) and `cortex bootstrap` (`--pin-bin`, `--oss-contributor`, `--profile`).

#![forbid(unsafe_code)]

use super::common::{
    check_not_shallow_repo, open_local_cli_engine_in_cortex_home,
    read_nofollow_utf8_with_tamper_code, resolve_workspace_namespace, resolve_workspace_or_cwd,
};
pub use super::init_bootstrap::{resolve_pin_bin_arg, run_bootstrap_cli};
#[cfg(test)]
pub(crate) use super::init_bootstrap::verify_policy_lock_for_bootstrap_db;
use super::init_bootstrap::{
    BootstrapPlanInput, execute_bootstrap_plan, prepare_bootstrap_plan,
    workspace_has_constitution_nofollow,
};
use super::init_full_power::{
    Host, StartContext, SystemHost, format_tamper_error, prepare_generated_constitution_write,
    start as start_full_power, verify_policy_lock_unchanged_post_prompt,
};
use crate::cli::InitArgs;
use crate::cli::args_hooks::BootstrapTarget;
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::monotonic_iso8601_utc;
use cortex_core::ipc_auth::ensure_ws_cap_token;
use cortex_core::policy_ratchet::{
    ConstitutionPreset, ExternalHostPolicy, GitLocalWritePolicy, POLICY_LOCK_FILENAME,
    POLICY_LOCK_SCHEMA_VERSION, PersonalProfile, PolicyControls, PolicyTemplateKind,
    build_constitution_from_template, build_constitution_from_template_and_preset,
    check_required_axioms, compute_policy_lock_with_parent_floor,
    merge_personal_profile_into_constitution, merge_policy_ratchet, verify_policy_lock_nofollow,
    write_policy_lock_nofollow,
};
use cortex_core::{Constitution, MAX_CONSTITUTION_BYTES, MaintainersRegistry};
use serde_json::json;
use std::fs;
use std::io;
use std::path::Path;
use std::process::ExitCode;

/// Write a constitution override via [`crate::harnesses::io_safe::write_regular_nofollow`]: every
/// ancestor is verified/created as a real directory (`ensure_real_dir`), then content is staged in a
/// CSPRNG `create_new` `O_NOFOLLOW | O_NONBLOCK` temp file and atomically renamed over `out_path`.
fn write_constitution_override_nofollow(out_path: &Path, doc: &Constitution) -> io::Result<()> {
    crate::harnesses::io_safe::write_regular_nofollow(out_path, doc.to_yaml_string().as_bytes())
}

pub fn run_init_with_template(
    args: InitArgs,
    template_name: Option<&str>,
    parent_policy_path: Option<&Path>,
    write_policy_lock: bool,
    output_constitution_override: Option<&Path>,
    personal_profile_override: Option<&Path>,
) -> ExitCode {
    run_init_with_template_and_host(
        args,
        template_name,
        parent_policy_path,
        write_policy_lock,
        output_constitution_override,
        personal_profile_override,
        &mut SystemHost::default(),
    )
}

struct ResolvedInitControls {
    pre_prompt_lock_blake3: Option<String>,
    effective_controls: PolicyControls,
    hierarchy: Vec<String>,
    parent_controls_floor: Option<PolicyControls>,
}

struct InitControlsRequest<'a> {
    ws: &'a Path,
    write_policy_lock: bool,
    force_reset_policy: bool,
    effective_template_opt: Option<PolicyTemplateKind>,
    preset_opt: Option<ConstitutionPreset>,
    external_host_override: Option<ExternalHostPolicy>,
    git_local_write_override: Option<GitLocalWritePolicy>,
    parent_policy_path: Option<&'a Path>,
    output_constitution_override: Option<&'a Path>,
}

fn load_init_base_controls(
    req: &InitControlsRequest<'_>,
    preserved_lock_opt: Option<cortex_core::PolicyLockfile>,
) -> Result<(PolicyControls, Vec<String>, Option<PolicyControls>), ExitCode> {
    if let Some(existing) = preserved_lock_opt {
        let mut prior_controls = existing.effective_controls;
        let mut floor = existing.parent_controls_floor;
        if existing.schema_version.trim() != POLICY_LOCK_SCHEMA_VERSION {
            prior_controls.materialize_v1_3_defaults();
            if let Some(ref mut f) = floor {
                f.materialize_v1_3_defaults();
            }
        }
        let controls = if let Some(kind) = req.effective_template_opt {
            let mut candidate = PolicyControls::from_template_and_preset(kind, req.preset_opt);
            if let Some(next_host) = req.external_host_override {
                candidate.external_host_policy = Some(next_host);
            }
            if let Some(next_git) = req.git_local_write_override {
                candidate.git_local_write_policy = Some(next_git);
            }
            let ratcheted = match merge_policy_ratchet(&prior_controls, &candidate) {
                Ok(m) => m,
                Err(violations) => {
                    eprintln!(
                        "POLICY_RATCHET_VIOLATION: candidate policy relaxes existing `policy.lock.json` without `--force-reset-policy`: {}",
                        violations.join("; ")
                    );
                    return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
                }
            };
            if let Some(ref f) = floor
                && let Err(violations) = merge_policy_ratchet(f, &ratcheted)
            {
                eprintln!(
                    "POLICY_RATCHET_VIOLATION: candidate policy violates recorded `parent_controls_floor`: {}",
                    violations.join("; ")
                );
                return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
            ratcheted
        } else {
            let mut controls = prior_controls;
            if let Some(next_host) = req.external_host_override {
                let prev_host = controls.effective_external_host_policy();
                if next_host.rank() < prev_host.rank() {
                    eprintln!(
                        "POLICY_RATCHET_VIOLATION: `--external-host {}` relaxes preserved policy.lock.json `{}` without `--force-reset-policy`",
                        next_host.as_str(),
                        prev_host.as_str(),
                    );
                    return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
                }
                controls.external_host_policy = Some(next_host);
            }
            if let Some(next_git) = req.git_local_write_override {
                let prev_git = controls.effective_git_local_write_policy();
                if next_git.rank() < prev_git.rank() {
                    eprintln!(
                        "POLICY_RATCHET_VIOLATION: `--git-local-write {}` relaxes preserved policy.lock.json `{}` without `--force-reset-policy`",
                        next_git.as_str(),
                        prev_git.as_str(),
                    );
                    return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
                }
                controls.git_local_write_policy = Some(next_git);
            }
            controls
        };
        return Ok((controls, existing.hierarchy, floor));
    }

    let mut controls = if let Some(kind) = req.effective_template_opt {
        PolicyControls::from_template_and_preset(kind, req.preset_opt)
    } else if req.write_policy_lock {
        let disk_preset = load_init_constitution_from_disk(req.ws, req.output_constitution_override)?
            .0
            .preset;
        PolicyControls::from_template_and_preset(PolicyTemplateKind::Balanced, disk_preset)
    } else {
        PolicyControls::default()
    };
    if let Some(next_host) = req.external_host_override {
        controls.external_host_policy = Some(next_host);
    }
    if let Some(next_git) = req.git_local_write_override {
        controls.git_local_write_policy = Some(next_git);
    }
    Ok((controls, Vec::new(), None))
}

fn resolve_init_policy_controls(
    req: &InitControlsRequest<'_>,
) -> Result<ResolvedInitControls, ExitCode> {
    let preserved_lock_opt = if req.write_policy_lock && !req.force_reset_policy {
        match verify_policy_lock_nofollow(req.ws) {
            Ok(opt) => opt,
            Err(msg) => {
                eprintln!("{msg}");
                return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
        }
    } else {
        None
    };
    let pre_prompt_lock_blake3 = preserved_lock_opt.as_ref().map(|l| l.lock_blake3.clone());
    let (base_controls, mut base_hierarchy, existing_floor) =
        load_init_base_controls(req, preserved_lock_opt)?;

    let (effective_controls, mut hierarchy, parent_controls_floor) =
        if let Some(parent_path) = req.parent_policy_path {
            let parent_controls = match PolicyControls::load_from_path_nofollow(parent_path) {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    eprintln!("POLICY_TAMPER_DETECTED: {e}");
                    return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
                }
                Err(e) => {
                    eprintln!(
                        "cortex init failed reading parent policy {}: {e}",
                        parent_path.display()
                    );
                    return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
                }
            };
            let mut next_hierarchy = Vec::new();
            let parent_tag = format!("parent:{}", parent_path.display());
            if !base_hierarchy.iter().any(|h| h == &parent_tag) {
                next_hierarchy.push(parent_tag);
            }
            next_hierarchy.append(&mut base_hierarchy);
            let next_floor = match existing_floor {
                Some(prev) => match merge_policy_ratchet(&prev, &parent_controls) {
                    Ok(tighter) => tighter,
                    Err(violations) => {
                        eprintln!(
                            "POLICY_RATCHET_VIOLATION: `--parent-policy` relaxes recorded `parent_controls_floor`: {}",
                            violations.join("; ")
                        );
                        return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
                    }
                },
                None => parent_controls.clone(),
            };
            let merged = match merge_policy_ratchet(&next_floor, &base_controls) {
                Ok(m) => m,
                Err(violations) => {
                    eprintln!(
                        "POLICY_RATCHET_VIOLATION: child policy relaxes parent bounds: {}",
                        violations.join("; ")
                    );
                    return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
                }
            };
            (merged, next_hierarchy, Some(next_floor))
        } else {
            if let Some(ref floor) = existing_floor
                && let Err(violations) = merge_policy_ratchet(floor, &base_controls)
            {
                eprintln!(
                    "POLICY_RATCHET_VIOLATION: controls violate recorded `parent_controls_floor`: {}",
                    violations.join("; ")
                );
                return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
            (base_controls, base_hierarchy, existing_floor)
        };
    if let Some(kind) = req.effective_template_opt {
        let tag = format!("template:{}", kind.as_str());
        if !hierarchy.iter().any(|h| h == &tag) {
            hierarchy.push(tag);
        }
    }
    if let Some(preset) = req.preset_opt {
        let tag = format!("preset:{}", preset.as_str());
        if !hierarchy.iter().any(|h| h == &tag) {
            hierarchy.push(tag);
        }
    }
    if hierarchy.is_empty() {
        hierarchy.push("repo:default".to_string());
    }
    Ok(ResolvedInitControls {
        pre_prompt_lock_blake3,
        effective_controls,
        hierarchy,
        parent_controls_floor,
    })
}

fn load_init_constitution_from_disk(
    ws: &Path,
    output_constitution_override: Option<&Path>,
) -> Result<(Constitution, bool), ExitCode> {
    if let Some(out_override) = output_constitution_override
        && out_override.exists()
    {
        match read_nofollow_utf8_with_tamper_code(out_override, MAX_CONSTITUTION_BYTES as u64) {
            Ok(raw) => match Constitution::from_yaml_str(&raw) {
                Ok(c) => Ok((c, true)),
                Err(msg) => {
                    eprintln!("cortex init invalid constitution override: {msg}");
                    Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage))
                }
            },
            Err((code, msg)) => {
                eprintln!("{msg}");
                Err(code)
            }
        }
    } else {
        match Constitution::load_from_workspace(ws) {
            Ok(res) => Ok(res),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected))
            }
            Err(e) => {
                eprintln!("cortex init failed reading constitution: {e}");
                Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage))
            }
        }
    }
}

fn load_init_personal_profile(
    personal_profile_override: Option<&Path>,
    cortex_home: Option<&Path>,
) -> Result<Option<PersonalProfile>, ExitCode> {
    match personal_profile_override {
        Some(pp_path) => match PersonalProfile::load_from_path_nofollow(pp_path) {
            Ok(p) => Ok(p),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected))
            }
            Err(e) => {
                eprintln!(
                    "cortex init failed reading personal profile {}: {e}",
                    pp_path.display()
                );
                Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage))
            }
        },
        None => {
            let res = match cortex_home {
                Some(ch) => PersonalProfile::load_for_cortex_home_nofollow(ch),
                None => PersonalProfile::load_default_home_nofollow(),
            };
            match res {
                Ok(p) => Ok(p),
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                    eprintln!("POLICY_TAMPER_DETECTED: {e}");
                    Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected))
                }
                Err(e) => {
                    eprintln!("POLICY_TAMPER_DETECTED: invalid personal profile.yaml: {e}");
                    Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected))
                }
            }
        }
    }
}

struct InitConstitutionWriteReq<'a> {
    ws: &'a Path,
    kind: PolicyTemplateKind,
    preset_opt: Option<ConstitutionPreset>,
    auto_default_constitution: bool,
    write_policy_lock: bool,
    is_contributor: bool,
    output_constitution_override: Option<&'a Path>,
}

fn write_init_generated_constitution(
    req: &InitConstitutionWriteReq<'_>,
    full_power: Option<&mut super::init_full_power::Prepared>,
    generated_managed_paths: &mut Vec<std::path::PathBuf>,
) -> Result<(), ExitCode> {
    if req.output_constitution_override.is_none()
        && !req.is_contributor
        && let Err(e) =
            crate::upgrade::manifest::ensure_manifest_allows_write_for_current_cli(req.ws)
    {
        if e.kind() == io::ErrorKind::PermissionDenied {
            eprintln!("POLICY_TAMPER_DETECTED: {e}");
            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
        eprintln!("cortex init failed checking managed.lock.json: {e}");
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    let mut tpl_doc = match req.preset_opt {
        Some(preset) => build_constitution_from_template_and_preset(req.kind, preset, None),
        None if req.auto_default_constitution => Constitution::neutral_uncalibrated_fallback(),
        None => build_constitution_from_template(req.kind, None),
    };
    if let Err(msg) = prepare_generated_constitution_write(
        req.ws,
        &mut tpl_doc,
        full_power,
        req.write_policy_lock,
        req.is_contributor,
        req.output_constitution_override.is_some(),
        req.auto_default_constitution,
    ) {
        eprintln!("{}", format_tamper_error(&msg));
        return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }
    let write_res = if let Some(out_override) = req.output_constitution_override {
        write_constitution_override_nofollow(out_override, &tpl_doc)
            .map(|()| out_override.to_path_buf())
    } else if !req.is_contributor {
        tpl_doc.write_to_workspace_nofollow(req.ws)
    } else {
        Ok(std::path::PathBuf::new())
    };
    match write_res {
        Ok(written) => {
            if req.output_constitution_override.is_none()
                && !req.is_contributor
                && !written.as_os_str().is_empty()
            {
                generated_managed_paths.push(written);
            }
            Ok(())
        }
        Err(e) => {
            if e.kind() == io::ErrorKind::PermissionDenied {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
            eprintln!("cortex init failed writing template constitution: {e}");
            Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage))
        }
    }
}

struct InitLockFinalizeReq<'a> {
    ws: &'a Path,
    write_policy_lock: bool,
    effective_controls: &'a PolicyControls,
    hierarchy: &'a [String],
    parent_controls_floor: Option<&'a PolicyControls>,
    repo_constitution: &'a Constitution,
    has_lock_only_override: bool,
}

fn finalize_init_policy_lock(
    req: &InitLockFinalizeReq<'_>,
    full_power: Option<&mut super::init_full_power::Prepared>,
) -> Result<(ExternalHostPolicy, GitLocalWritePolicy), ExitCode> {
    if req.write_policy_lock {
        let axiom_violations = check_required_axioms(req.effective_controls, req.repo_constitution);
        if !axiom_violations.is_empty() {
            eprintln!("POLICY_TAMPER_DETECTED: {}", axiom_violations.join("; "));
            return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
        let lock = match compute_policy_lock_with_parent_floor(
            req.ws,
            req.effective_controls,
            req.hierarchy,
            req.parent_controls_floor,
        ) {
            Ok(l) => l,
            Err(msg) => {
                eprintln!("{msg}");
                return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
        };
        if let Err(e) = write_policy_lock_nofollow(req.ws, &lock) {
            if e.kind() == io::ErrorKind::PermissionDenied {
                eprintln!("POLICY_TAMPER_DETECTED: {e}");
                return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
            eprintln!("cortex init failed writing policy.lock.json: {e}");
            return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
        }
        if let Some(prepared) = full_power {
            prepared.commit();
        }
        return Ok((
            lock.effective_controls.effective_external_host_policy(),
            lock.effective_controls.effective_git_local_write_policy(),
        ));
    }

    if req.has_lock_only_override {
        eprintln!(
            "note: `--external-host` / `--git-local-write` require `--write-policy-lock` (or `/dev/tty` `cortex policy external-host` / `cortex policy git-local-write`) to persist into `policy.lock.json`."
        );
    }
    match verify_policy_lock_nofollow(req.ws) {
        Ok(Some(lock)) => {
            let axiom_violations =
                check_required_axioms(&lock.effective_controls, req.repo_constitution);
            if !axiom_violations.is_empty() {
                eprintln!("POLICY_TAMPER_DETECTED: {}", axiom_violations.join("; "));
                return Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
            }
            Ok((
                lock.effective_controls.effective_external_host_policy(),
                lock.effective_controls.effective_git_local_write_policy(),
            ))
        }
        Ok(None) => Ok((
            ExternalHostPolicy::HandsOff,
            GitLocalWritePolicy::WorkspaceAllowed,
        )),
        Err(msg) => {
            eprintln!("{msg}");
            Err(ExitCode::from(CanonicalExitCode::PolicyTamperDetected))
        }
    }
}

fn validate_init_cli_flags(args: &InitArgs) -> Result<(bool, bool), ExitCode> {
    let is_contributor = args.contributor || args.oss_contributor;
    let has_target_dependent_flags = args.profile.is_some()
        || args.git_hooks
        || args.force_git_hooks
        || args.graceful_hooks
        || args.no_graceful_hooks
        || args.pin_bin.is_some()
        || args.no_pin_bin;
    if is_contributor && (args.target.is_some() || has_target_dependent_flags) {
        eprintln!(
            "cortex init error: `--contributor` / `--oss-contributor` writes zero tracked workspace files and cannot be combined with `--target` or bootstrap flags"
        );
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    if args.target.is_none() && has_target_dependent_flags {
        eprintln!("cortex init error: bootstrap flags require `--target <HARNESS>`");
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    let legacy_gemini_target = matches!(
        args.target,
        Some(BootstrapTarget::Gemini | BootstrapTarget::GeminiLegacy)
    );
    if args.full_power && legacy_gemini_target {
        eprintln!(
            "cortex init error: `--full-power` is not available for the deprecated Legacy Gemini CLI target; use `--target antigravity` (or claude, cursor, opencode, pi, all)"
        );
        return Err(ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    }
    Ok((is_contributor, legacy_gemini_target))
}

/// [`run_init_with_template`] with an injectable Full-Power Setup [`Host`] (terminal, model
/// probe, installer) so every branch is testable without a TTY or network.
pub(crate) fn run_init_with_template_and_host(
    mut args: InitArgs,
    template_name: Option<&str>,
    parent_policy_path: Option<&Path>,
    write_policy_lock: bool,
    output_constitution_override: Option<&Path>,
    personal_profile_override: Option<&Path>,
    full_power_host: &mut dyn Host,
) -> ExitCode {
    if let Err(msg) = ensure_human_non_subagent_process("cortex init") {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let ws = match resolve_workspace_or_cwd(args.workspace.take()) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Err(code) = check_not_shallow_repo(&ws) {
        return ExitCode::from(code);
    }

    let (is_contributor, legacy_gemini_target) = match validate_init_cli_flags(&args) {
        Ok(flags) => flags,
        Err(code) => return code,
    };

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
    let preset_opt: Option<ConstitutionPreset> = args.preset.map(ConstitutionPreset::from);
    let mut auto_default_constitution = false;
    if args.target.is_some()
        && !is_contributor
        && output_constitution_override.is_none()
        && template_opt.is_none()
        && preset_opt.is_none()
    {
        match workspace_has_constitution_nofollow(&ws) {
            Ok(true) => {}
            Ok(false) => {
                auto_default_constitution = true;
            }
            Err((code, msg)) => {
                eprintln!("{msg}");
                return ExitCode::from(code);
            }
        }
    }
    let effective_template_opt: Option<PolicyTemplateKind> =
        template_opt.or_else(|| preset_opt.map(|_| PolicyTemplateKind::Balanced));
    let constitution_write_template_opt: Option<PolicyTemplateKind> = effective_template_opt
        .or_else(|| auto_default_constitution.then_some(PolicyTemplateKind::Balanced));
    let will_generate_constitution = constitution_write_template_opt.is_some();

    let external_host_override = args.external_host.map(ExternalHostPolicy::from);
    let git_local_write_override = args.git_local_write.map(GitLocalWritePolicy::from);

    if will_generate_constitution
        && !write_policy_lock
        && !is_contributor
        && output_constitution_override.is_none()
    {
        let lock_path = ws.join(POLICY_LOCK_FILENAME);
        match fs::symlink_metadata(&lock_path) {
            Ok(_) => {
                let trigger = if auto_default_constitution {
                    "`--target` (auto-default constitution)"
                } else {
                    "`--template`/`--preset`"
                };
                eprintln!(
                    "POLICY_TAMPER_DETECTED: refusing to mutate `_genesis/constitution.yaml` via {trigger} while `{POLICY_LOCK_FILENAME}` exists without `--write-policy-lock` (pass `--write-policy-lock` to monotonically update `{POLICY_LOCK_FILENAME}`)"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                eprintln!("POLICY_TAMPER_DETECTED: failed checking `{POLICY_LOCK_FILENAME}`: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        }
    }

    let ResolvedInitControls {
        pre_prompt_lock_blake3,
        effective_controls,
        hierarchy,
        parent_controls_floor,
    } = match resolve_init_policy_controls(&InitControlsRequest {
        ws: &ws,
        write_policy_lock,
        force_reset_policy: args.force_reset_policy,
        effective_template_opt,
        preset_opt,
        external_host_override,
        git_local_write_override,
        parent_policy_path,
        output_constitution_override,
    }) {
        Ok(resolved) => resolved,
        Err(code) => return code,
    };

    let personal_opt =
        match load_init_personal_profile(personal_profile_override, args.cortex_home.as_deref()) {
            Ok(p) => p,
            Err(code) => return code,
        };

    let bootstrap_plan = if let Some(target) = args.target {
        match prepare_bootstrap_plan(
            &ws,
            BootstrapPlanInput {
                target,
                cortex_home: args.cortex_home.clone(),
                profile: args.profile,
                pin_bin: args.pin_bin.clone(),
                no_pin_bin: args.no_pin_bin,
                oss_contributor: args.graceful_hooks,
                no_oss_contributor: args.no_graceful_hooks,
                install_git_hooks: args.git_hooks,
                force_git_hooks: args.force_git_hooks,
                force: false,
            },
            "cortex init",
        ) {
            Ok(plan) => Some(plan),
            Err((code, msg)) => {
                eprintln!("{msg}");
                return ExitCode::from(code);
            }
        }
    } else {
        None
    };

    let probe_home = args
        .cortex_home
        .clone()
        .or_else(|| super::common::try_resolve_cortex_home_dir().ok());
    let mut full_power = match start_full_power(
        &ws,
        StartContext {
            full_power: args.full_power,
            no_full_power: args.no_full_power,
            has_target: args.target.is_some(),
            json: args.json,
            contributor: is_contributor,
            legacy_gemini_target,
            custom_constitution_path: output_constitution_override.is_some(),
            generating: constitution_write_template_opt.is_some(),
            controls_egress: (write_policy_lock
                || effective_template_opt.is_some()
                || parent_policy_path.is_some())
            .then_some(effective_controls.egress_mode.as_str()),
            cortex_home: probe_home,
        },
        full_power_host,
    ) {
        Ok(prepared) => prepared,
        Err(msg) => {
            eprintln!("{}", format_tamper_error(&msg));
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    if let Err(msg) = verify_policy_lock_unchanged_post_prompt(
        &ws,
        pre_prompt_lock_blake3.as_deref(),
        write_policy_lock,
        args.force_reset_policy,
    ) {
        eprintln!("{}", format_tamper_error(&msg));
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let mut generated_managed_paths: Vec<std::path::PathBuf> = Vec::new();
    if let Some(kind) = constitution_write_template_opt
        && let Err(code) = write_init_generated_constitution(
            &InitConstitutionWriteReq {
                ws: &ws,
                kind,
                preset_opt,
                auto_default_constitution,
                write_policy_lock,
                is_contributor,
                output_constitution_override,
            },
            full_power.as_mut(),
            &mut generated_managed_paths,
        )
    {
        return code;
    }

    if let Some(prepared) = full_power.as_mut()
        && let Err(msg) = prepared.apply_existing()
    {
        eprintln!("{}", format_tamper_error(&msg));
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let (repo_constitution, constitution_on_disk) =
        match load_init_constitution_from_disk(&ws, output_constitution_override) {
            Ok(pair) => pair,
            Err(code) => return code,
        };

    let personal_profile_loaded = personal_opt.is_some();
    let effective_constitution = match personal_opt {
        Some(ref prof) => merge_personal_profile_into_constitution(&repo_constitution, prof),
        None => repo_constitution.clone(),
    };

    let (active_external_host, active_git_local_write) = match finalize_init_policy_lock(
        &InitLockFinalizeReq {
            ws: &ws,
            write_policy_lock,
            effective_controls: &effective_controls,
            hierarchy: &hierarchy,
            parent_controls_floor: parent_controls_floor.as_ref(),
            repo_constitution: &repo_constitution,
            has_lock_only_override: external_host_override.is_some()
                || git_local_write_override.is_some(),
        },
        full_power.as_mut(),
    ) {
        Ok(pair) => pair,
        Err(code) => return code,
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

    if !generated_managed_paths.is_empty()
        && let Err(e) = crate::upgrade::manifest::record_generated_managed_files_nofollow(
            &ws,
            &generated_managed_paths,
        )
    {
        if e.kind() == io::ErrorKind::PermissionDenied {
            eprintln!("POLICY_TAMPER_DETECTED: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        eprintln!("cortex init failed updating .cortex/managed.lock.json: {e}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if ws.join(".git").exists() {
        let _ = ensure_ws_cap_token(&ws);
    }

    let engine = match open_local_cli_engine_in_cortex_home(args.cortex_home.as_deref(), args.db, None) {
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
    let effective_ch = args
        .cortex_home
        .clone()
        .or_else(|| super::common::try_resolve_cortex_home_dir().ok());
    for adr_rel in ["docs/adr", "_cortex/decisions"] {
        let dir = ws.join(adr_rel);
        if dir.is_dir()
            && let Ok(items) = engine.sync_markdown_dir_with_home(&dir, &ns, &now_iso, effective_ch.as_deref())
        {
            synced_adrs += items.len();
        }
    }
    let _ = engine.persist_snapshot();
    drop(engine);

    let bootstrap_report = if let Some(ref plan) = bootstrap_plan {
        match execute_bootstrap_plan(&ws, plan, "cortex init") {
            Ok(rep) => Some(rep),
            Err((code, msg)) => {
                eprintln!("{msg}");
                return ExitCode::from(code);
            }
        }
    } else {
        None
    };
    if let Some(prepared) = full_power.as_mut() {
        prepared.commit();
        prepared.run_model_phase(full_power_host);
    }

    let has_policy_lock =
        write_policy_lock || fs::symlink_metadata(ws.join(POLICY_LOCK_FILENAME)).is_ok();
    let mode_str = if is_contributor { "oss_contributor" } else { "standard" };
    if args.json {
        let mut payload = json!({
            "status": "ok",
            "mode": mode_str,
            "namespace": ns,
            "template": effective_template_opt.map(|t| t.as_str()),
            "preset": preset_opt.map(|p| p.as_str()),
            "constitution_loaded": constitution_on_disk,
            "personal_profile_loaded": personal_profile_loaded,
            "policy_lock_written": write_policy_lock,
            "external_host_policy": active_external_host.as_str(),
            "git_local_write_policy": active_git_local_write.as_str(),
            "maintainers_loaded": maintainers_count,
            "synced_axioms": synced_axioms,
            "synced_adrs": synced_adrs,
        });
        if let (Some(rep), Some(obj)) = (bootstrap_report.as_ref(), payload.as_object_mut()) {
            obj.insert("bootstrap_target".to_string(), json!(rep.target.as_str()));
            obj.insert("bootstrap_files_written".to_string(), json!(rep.written_files.len()));
        }
        if let (Some(prepared), Some(obj)) = (full_power.as_ref(), payload.as_object_mut()) {
            obj.insert("full_power".to_string(), prepared.outcome.to_json());
        }
        crate::fmt::print_json(&payload);
    } else {
        println!(
            "cortex init: OK (mode={mode_str}, namespace={ns}, constitution_loaded={constitution_on_disk}, maintainers={maintainers_count}, synced_axioms={synced_axioms}, synced_adrs={synced_adrs}, external_host_policy={}, git_local_write_policy={})",
            active_external_host.as_str(),
            active_git_local_write.as_str(),
        );
        println!(
            "  posture: Tier 1 (CORTEX kernel/auth/OS trust) & Tier 2B (secrets) strictly enforced; Tier 3 external_host_policy={}; local Git git_local_write_policy={} (configurable at init time or via `/dev/tty` `cortex policy`)",
            active_external_host.as_str(),
            active_git_local_write.as_str(),
        );
        if !is_contributor {
            if preset_opt.is_none() && repo_constitution.preset.is_none() {
                let lock_flag = if has_policy_lock {
                    " --write-policy-lock"
                } else {
                    ""
                };
                println!(
                    "  presets: choose an archetype via `cortex init --preset <web-saas|systems-security|library-sdk|data-ml|minimal>{lock_flag}` or customize `_genesis/constitution.yaml`."
                );
            }
            println!(
                "  packs: browse opt-in built-in starter rule packs via `cortex rules pack list --builtin`."
            );
        }
        if let Some(ref rep) = bootstrap_report {
            println!(
                "  bootstrap: generated {} files for target `{}`",
                rep.written_files.len(),
                rep.target.as_str(),
            );
            println!(
                "  next: live hooks & offline fallback are active; run `cortex service install` for the background daemon or `cortex decide ...` to record a verified decision."
            );
        }
        if let Some(ref prepared) = full_power {
            for line in prepared.outcome.summary_lines() {
                println!("{line}");
            }
        }
    }
    ExitCode::from(EXIT_OK)
}

#[cfg(test)]
mod tests {
    use super::{
        resolve_pin_bin_arg, run_init_with_template, verify_policy_lock_for_bootstrap_db,
        write_constitution_override_nofollow,
    };
    use crate::cli::InitArgs;
    use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
    use cortex_core::policy_ratchet::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        verify_policy_lock_nofollow, write_policy_lock_nofollow,
    };
    use std::fs;
    use std::io;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;
    use std::process::ExitCode;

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

    #[test]
    fn m3_bootstrap_db_verifies_policy_lock_and_fails_closed_on_tamper() {
        let ws = scratch_dir("m3-lock");
        let constitution =
            build_constitution_from_template(PolicyTemplateKind::Balanced, Some("m3/test"));
        constitution
            .write_to_workspace_nofollow(&ws)
            .expect("write constitution");
        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        let lock = compute_policy_lock(&ws, &controls, &["template:balanced".to_string()])
            .expect("compute lock");
        write_policy_lock_nofollow(&ws, &lock).expect("write lock");

        // 1. Intact lockfile passes.
        assert!(verify_policy_lock_for_bootstrap_db(&ws).expect("intact").is_some());

        // 2. Tampered `_genesis/constitution.yaml` fails closed with EXIT 78.
        let const_path = ws.join("_genesis/constitution.yaml");
        let orig = fs::read_to_string(&const_path).unwrap();
        fs::write(&const_path, format!("{orig}\n# tampered\n")).unwrap();
        let err = verify_policy_lock_for_bootstrap_db(&ws).expect_err("drifted constitution fails");
        assert_eq!(err.0, CanonicalExitCode::PolicyTamperDetected);
        fs::write(&const_path, &orig).unwrap();

        // 3. Tampered `policy.lock.json` fails closed with EXIT 78.
        let lock_path = ws.join(cortex_core::POLICY_LOCK_FILENAME);
        let lock_orig = fs::read_to_string(&lock_path).unwrap();
        fs::write(&lock_path, lock_orig.replace("balanced", "startup")).unwrap();
        let err2 = verify_policy_lock_for_bootstrap_db(&ws).expect_err("tampered lock fails");
        assert_eq!(err2.0, CanonicalExitCode::PolicyTamperDetected);

        // 4. Sealed lockfile whose constitution omits a required axiom fails closed with EXIT 78.
        let mut missing_ax =
            build_constitution_from_template(PolicyTemplateKind::Balanced, Some("m3/test"));
        missing_ax.axioms.retain(|a| a.id != "AX-003");
        missing_ax.write_to_workspace_nofollow(&ws).unwrap();
        let sealed_missing =
            compute_policy_lock(&ws, &controls, &["template:balanced".to_string()]).unwrap();
        write_policy_lock_nofollow(&ws, &sealed_missing).unwrap();
        let err3 = verify_policy_lock_for_bootstrap_db(&ws).expect_err("missing required axiom fails");
        assert_eq!(err3.0, CanonicalExitCode::PolicyTamperDetected);

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn m8_init_with_template_writes_managed_lock_manifest_and_passes_doc10() {
        let base = scratch_dir("m8-init");
        let ws = base.join("ws");
        let contrib_ws = base.join("contrib_ws");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&contrib_ws).unwrap();
        let db = base.join("cortex.sqlite");
        let profile = base.join("profile.yaml");
        fs::write(&profile, "version: \"3.3\"\n").unwrap();

        let code = run_init_with_template(
            InitArgs {
                workspace: Some(ws.clone()),
                db: Some(db.clone()),
                json: true,
                ..InitArgs::default()
            },
            Some("strict"),
            None,
            true,
            None,
            Some(&profile),
        );
        assert_eq!(code, ExitCode::from(EXIT_OK));
        assert!(verify_policy_lock_nofollow(&ws).expect("lock ok").is_some());

        let manifest = crate::upgrade::manifest::load_manifest_nofollow(&ws)
            .expect("load manifest")
            .expect("managed.lock.json written by init --template");
        let entry = manifest
            .entries
            .get("_genesis/constitution.yaml")
            .expect("constitution entry present");
        assert_eq!(entry.mode, crate::upgrade::manifest::ManagedMode::KeyManagedConstitution);
        let mut fail = None;
        let doc10 = crate::doctor::run_doc10_template_drift_check(&ws, None, &mut fail);
        assert!(fail.is_none());
        assert_eq!(doc10.check.status, "ok", "DOC-10 detail: {}", doc10.check.detail);

        // Contributor mode writes ZERO workspace files (no `.cortex/managed.lock.json`).
        let contrib_code = run_init_with_template(
            InitArgs {
                contributor: true,
                workspace: Some(contrib_ws.clone()),
                db: Some(db),
                json: true,
                ..InitArgs::default()
            },
            Some("strict"),
            None,
            false,
            None,
            Some(&profile),
        );
        assert_eq!(contrib_code, ExitCode::from(EXIT_OK));
        assert!(
            !contrib_ws
                .join(crate::upgrade::manifest::MANIFEST_REL_PATH)
                .exists()
        );

        let _ = fs::remove_dir_all(&base);
    }
}
