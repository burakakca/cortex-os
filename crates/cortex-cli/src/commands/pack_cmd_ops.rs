//! Shared fail-closed helpers for `cortex rules pack` (`list`, `verify`, `install`, `uninstall`,
//! `sign`): `O_NOFOLLOW` manifest/key/output validation, `policy.lock.json` verification and
//! unified omitted-severity checks, custom-dir confinement, and structured `next_steps` rendering
//! (`ADR-0004`, `ADR-0025`).

#![forbid(unsafe_code)]

use crate::commands::common::{resolve_canonical_preserving_tail, resolve_workspace_or_cwd};
use crate::commands::upgrade_render::format_commit_guidance_for_workspace;
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION};
use crate::runtime_init::verify_in_process_ast_engine;
use cortex_core::fs_safe::{open_read_nofollow, read_to_string_nofollow};
use cortex_core::maintainers::MaintainersRegistry;
use cortex_core::rule_packs::{
    MAX_RULE_PACK_BYTES, PackInstallReceipt, PackUninstallReport, RulePackManifest,
    verify_no_symlink_chain,
};
use cortex_core::{
    INVALID_YAML_RULE_SEVERITY, PolicyLockfile, extract_yaml_rule_severities_from_str,
};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;
use std::{fs, io};

fn strip_repeated_tamper_prefix(msg: &str) -> &str {
    let mut clean = msg.trim_start();
    while let Some(rest) = clean.strip_prefix("POLICY_TAMPER_DETECTED:") {
        clean = rest.trim_start();
    }
    clean
}

pub(crate) fn emit_pack_tamper(label: &str, msg: &str, emit_json: bool) -> ExitCode {
    let clean = strip_repeated_tamper_prefix(msg);
    if emit_json {
        let mut extra = serde_json::Map::new();
        extra.insert("error".to_string(), json!("POLICY_TAMPER_DETECTED"));
        crate::fmt::emit_cli_json_error_with_fields(
            CanonicalExitCode::PolicyTamperDetected,
            Some("POLICY_TAMPER_DETECTED"),
            clean,
            Some(extra),
        );
    } else {
        eprintln!("{label}: POLICY_TAMPER_DETECTED: {clean}");
    }
    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
}

pub(crate) fn emit_pack_usage(label: &str, msg: &str, emit_json: bool) -> ExitCode {
    if emit_json {
        let mut extra = serde_json::Map::new();
        extra.insert("error".to_string(), json!("USAGE_ERROR"));
        crate::fmt::emit_cli_json_error_with_fields(
            CanonicalExitCode::ShallowRepoOrUsage,
            Some("USAGE_ERROR"),
            msg,
            Some(extra),
        );
    } else {
        eprintln!("{label}: {msg}");
    }
    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
}

pub(crate) fn emit_pack_invalid(label: &str, msg: &str, emit_json: bool) -> ExitCode {
    if emit_json {
        let mut extra = serde_json::Map::new();
        extra.insert("error".to_string(), json!("INVALID_RULE_PACK"));
        crate::fmt::emit_cli_json_error_with_fields(
            CanonicalExitCode::CiViolation,
            Some("INVALID_RULE_PACK"),
            msg,
            Some(extra),
        );
    } else {
        eprintln!("{label}: {msg}");
    }
    ExitCode::from(EXIT_CI_VIOLATION)
}

/// Verify the in-process AST engine, resolve workspace, strictly verify `policy.lock.json`
/// (`verify_policy_lock_nofollow` — never swallowed!) + required constitution axioms, and load
/// optional `_genesis/maintainers.toml` (`H18`, `ADR-0025`).
pub(crate) fn load_workspace_policy_and_maintainers(
    label: &str,
    workspace_opt: Option<PathBuf>,
    emit_json: bool,
) -> Result<(PathBuf, Option<MaintainersRegistry>, Option<PolicyLockfile>), ExitCode> {
    if let Err(err) = verify_in_process_ast_engine() {
        let msg = format!("in-process AST engine error: {err}");
        if emit_json {
            let mut extra = serde_json::Map::new();
            extra.insert("error".to_string(), json!("SANDBOX_UNAVAILABLE"));
            crate::fmt::emit_cli_json_error_with_fields(
                CanonicalExitCode::SandboxUnavailable,
                Some("SANDBOX_UNAVAILABLE"),
                &msg,
                Some(extra),
            );
        } else {
            eprintln!("{label}: {msg}");
        }
        return Err(ExitCode::from(CanonicalExitCode::SandboxUnavailable));
    }
    let ws = resolve_workspace_or_cwd(workspace_opt)
        .map_err(|e| emit_pack_usage(label, &e, emit_json))?;
    let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(None) => None,
        Ok(Some(lock)) => Some(lock),
        Err(msg) => return Err(emit_pack_tamper(label, &msg, emit_json)),
    };
    if let Some(ref lock) = policy_lock_opt {
        match cortex_core::Constitution::load_from_workspace(&ws) {
            Ok((constitution, _)) => {
                let ax_errs =
                    cortex_core::check_required_axioms(&lock.effective_controls, &constitution);
                if !ax_errs.is_empty() {
                    return Err(emit_pack_tamper(
                        label,
                        &format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")),
                        emit_json,
                    ));
                }
            }
            Err(e) => {
                return Err(emit_pack_tamper(
                    label,
                    &format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}"),
                    emit_json,
                ));
            }
        }
    }
    let maintainers_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(reg_opt) => reg_opt,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(emit_pack_tamper(label, &e.to_string(), emit_json));
        }
        Err(e) => {
            let msg = e.to_string();
            if emit_json {
                let mut extra = serde_json::Map::new();
                extra.insert("error".to_string(), json!("INVALID_MAINTAINERS_TOML"));
                crate::fmt::emit_cli_json_error_with_fields(
                    CanonicalExitCode::CiViolation,
                    Some("INVALID_MAINTAINERS_TOML"),
                    &msg,
                    Some(extra),
                );
            } else {
                eprintln!("{label}: invalid `_genesis/maintainers.toml`: {msg}");
            }
            return Err(ExitCode::from(EXIT_CI_VIOLATION));
        }
    };
    Ok((ws, maintainers_opt, policy_lock_opt))
}

/// Read raw YAML/JSON text from `pack_path` strictly via `verify_no_symlink_chain` and
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (`<= MAX_RULE_PACK_BYTES`).
pub(crate) fn read_pack_manifest_raw_nofollow(
    label: &str,
    pack_path: &Path,
    emit_json: bool,
) -> Result<String, ExitCode> {
    if let Err(msg) = verify_no_symlink_chain(pack_path) {
        return Err(emit_pack_tamper(label, &msg, emit_json));
    }
    match fs::symlink_metadata(pack_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(emit_pack_usage(
                label,
                &format!("rule pack not found: `{}`", pack_path.display()),
                emit_json,
            ));
        }
        Err(e) => {
            return Err(emit_pack_usage(
                label,
                &format!("cannot stat `{}`: {e}", pack_path.display()),
                emit_json,
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(emit_pack_tamper(
                    label,
                    &format!(
                        "POLICY_TAMPER_DETECTED: `{}` is not a regular non-symlink file",
                        pack_path.display()
                    ),
                    emit_json,
                ));
            }
        }
    }
    match read_to_string_nofollow(pack_path, MAX_RULE_PACK_BYTES) {
        Ok(raw) => Ok(raw),
        Err(e)
            if e.raw_os_error() == Some(libc::ELOOP)
                || e.kind() == io::ErrorKind::PermissionDenied
                || e.to_string().contains("non-regular") =>
        {
            Err(emit_pack_tamper(
                label,
                &format!(
                    "POLICY_TAMPER_DETECTED: cannot open `{}` safely: {e}",
                    pack_path.display()
                ),
                emit_json,
            ))
        }
        Err(e) => Err(emit_pack_invalid(
            label,
            &format!("cannot read rule pack `{}`: {e}", pack_path.display()),
            emit_json,
        )),
    }
}

/// Map a `parse_rule_pack_manifest_str` error to `EXIT 78` (for `POLICY_TAMPER_DETECTED`, e.g.
/// raw-key v1.0 smuggling or unknown `schema_version`) or `EXIT_CI_VIOLATION` (`INVALID_RULE_PACK`).
pub(crate) fn emit_pack_parse_error(label: &str, msg: &str, emit_json: bool) -> ExitCode {
    if msg.starts_with("POLICY_TAMPER_DETECTED") {
        emit_pack_tamper(label, msg, emit_json)
    } else {
        emit_pack_invalid(label, msg, emit_json)
    }
}

fn resolve_abs_preserving_tail(path: &Path) -> Option<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    resolve_canonical_preserving_tail(&abs)
}

/// Return `true` iff `candidate` resolves to the exact same canonical path as `canonical_default`.
pub(crate) fn paths_resolve_same_target(candidate: &Path, canonical_default: &Path) -> bool {
    let Some(lhs) = resolve_abs_preserving_tail(candidate) else {
        return false;
    };
    let Some(rhs) = resolve_abs_preserving_tail(canonical_default) else {
        return false;
    };
    lhs == rhs
}

/// Enforce locked `policy.lock.json` `effective_controls.rule_severities` against every YAML rule
/// in `pack` (including multi-doc `---` and `rules: [...]` sequences) using the single SSOT
/// `extract_yaml_rule_severities_from_str`, failing closed on `INVALID_YAML_RULE_SEVERITY`
/// (`ADR-0025` §2.4).
pub(crate) fn validate_pack_rules_against_locked_severities(
    lock: &PolicyLockfile,
    pack: &RulePackManifest,
) -> Result<(), String> {
    if lock.effective_controls.rule_severities.is_empty() {
        return Ok(());
    }
    for rule in &pack.rules {
        let extracted =
            extract_yaml_rule_severities_from_str(&rule.yaml, &rule.id).map_err(|e| {
                format!(
                    "POLICY_TAMPER_DETECTED: invalid rule YAML `{}`: {e}",
                    rule.id
                )
            })?;
        for (extracted_id, actual_sev) in extracted {
            if actual_sev == INVALID_YAML_RULE_SEVERITY {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: rule `{extracted_id}` specifies invalid empty or non-string `severity`"
                ));
            }
            if let Some(locked_sev) = lock.effective_controls.rule_severities.get(&extracted_id) {
                let mut single = BTreeMap::new();
                single.insert(extracted_id.clone(), actual_sev);
                let mut subset_controls = lock.effective_controls.clone();
                subset_controls.rule_severities.clear();
                subset_controls
                    .rule_severities
                    .insert(extracted_id, locked_sev.clone());
                let sev_errs = cortex_core::check_rule_severities(&subset_controls, &single);
                if !sev_errs.is_empty() {
                    return Err(format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")));
                }
            }
        }
    }
    Ok(())
}

/// Validate an Ed25519 SSH private key path via `verify_no_symlink_chain` + `O_NOFOLLOW | O_NONBLOCK`.
pub(crate) fn validate_signing_key_file_nofollow(
    sign_key: &Path,
) -> Result<(), (CanonicalExitCode, String)> {
    verify_no_symlink_chain(sign_key)
        .map_err(|msg| (CanonicalExitCode::PolicyTamperDetected, msg))?;
    match fs::symlink_metadata(sign_key) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("signing key not found: `{}`", sign_key.display()),
            ));
        }
        Err(e) => {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("cannot inspect signing key `{}`: {e}", sign_key.display()),
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err((
                    CanonicalExitCode::PolicyTamperDetected,
                    format!(
                        "POLICY_TAMPER_DETECTED: refusing symlink/non-regular signing key `{}`",
                        sign_key.display()
                    ),
                ));
            }
        }
    }
    let _file = open_read_nofollow(sign_key).map_err(|e| {
        if e.kind() == io::ErrorKind::PermissionDenied || e.raw_os_error() == Some(libc::ELOOP) {
            (
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: cannot open signing key `{}` safely: {e}",
                    sign_key.display()
                ),
            )
        } else {
            (
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("cannot open signing key `{}`: {e}", sign_key.display()),
            )
        }
    })?;
    Ok(())
}

/// Validate the output path for `cortex rules pack sign` against traversal (`..`), NUL bytes,
/// symlinks, and non-regular files (`ADR-0025` §3.2).
pub(crate) fn validate_sign_output_path_nofollow(out_path: &Path) -> Result<(), String> {
    if out_path.as_os_str().is_empty()
        || out_path.to_string_lossy().contains('\0')
        || out_path
            .components()
            .any(|comp| matches!(comp, Component::ParentDir))
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: unsafe output path `{}`",
            out_path.display()
        ));
    }
    verify_no_symlink_chain(out_path)?;
    if let Ok(meta) = fs::symlink_metadata(out_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink or non-regular output path `{}`",
            out_path.display()
        ));
    }
    Ok(())
}

fn quote_shell_arg(path: &str) -> String {
    if path.contains(' ') {
        format!("'{path}'")
    } else {
        path.to_string()
    }
}

/// Build structured operator `next_steps` for `cortex rules pack install` (`ADR-0025` §2.3–§2.4).
pub(crate) fn build_install_next_steps(
    ws: &Path,
    receipt: &PackInstallReceipt,
    policy_lock_reseal_required: bool,
    isolated_custom_dirs: bool,
) -> Vec<String> {
    if isolated_custom_dirs {
        return Vec::new();
    }
    let mut steps = Vec::new();
    if policy_lock_reseal_required {
        steps.push(
            "Run `cortex policy reseal` to update `policy.lock.json` with the newly installed rule and `.cortex-pack` digests."
                .to_string(),
        );
    }

    let mut commit_paths = Vec::new();
    for rule in &receipt.installed_rules {
        commit_paths.push(format!(".cortex/rules/{}", rule.rel_filename));
    }
    for adr in &receipt.installed_adrs {
        commit_paths.push(format!("_cortex/decisions/{}", adr.rel_filename));
    }
    if !receipt.installed_adrs.is_empty() {
        commit_paths.push("_cortex/adr.lock".to_string());
    }
    for critic_pack in &receipt.installed_critic_packs {
        commit_paths.push(format!(".cortex-pack/{}", critic_pack.rel_filename));
    }
    commit_paths.push(format!("_cortex/packs/{}.receipt.json", receipt.pack_id));
    commit_paths.push("_cortex/pack-receipt.json".to_string());
    if policy_lock_reseal_required {
        commit_paths.push("policy.lock.json".to_string());
    }
    commit_paths.sort();
    commit_paths.dedup();
    let quoted: Vec<String> = commit_paths.iter().map(|p| quote_shell_arg(p)).collect();
    let raw_git_cmd = format!(
        "git add -- {} && git commit -m \"chore(cortex): install rule pack {}@{}\"",
        quoted.join(" "),
        receipt.pack_id,
        receipt.version
    );
    let commit_cmd = format_commit_guidance_for_workspace(ws, &raw_git_cmd);
    steps.push(format!(
        "Commit Tier-1 pack artifacts so agent Stop hooks do not flag uncommitted writes: `{commit_cmd}`"
    ));

    if !receipt.installed_adrs.is_empty() {
        let example_uid = receipt
            .installed_adrs
            .first()
            .map(|a| a.id_or_uid.as_str())
            .unwrap_or("<UID>");
        steps.push(format!(
            "To promote a quarantined pack ADR (e.g. `_cortex/decisions/{example_uid}.md`), generate a repo-local UID via `cortex adr new-id`, copy and adapt it into `docs/adr/ADR-XXXX-<slug>.md` (e.g. `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md`), keep `_cortex/decisions/{example_uid}.md` intact in `_cortex/adr.lock`, and seal via `git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged`."
        ));
    }
    steps
}

/// Build structured operator `next_steps` for `cortex rules pack uninstall` (`ADR-0025` §2.4).
pub(crate) fn build_uninstall_next_steps(
    ws: &Path,
    report: &PackUninstallReport,
    policy_lock_reseal_required: bool,
) -> Vec<String> {
    let mut steps = Vec::new();
    if policy_lock_reseal_required {
        steps.push(
            "Run `cortex policy reseal` to update `policy.lock.json` after removing pack artifacts."
                .to_string(),
        );
    }

    let mut commit_paths = Vec::new();
    for fname in &report.removed_rules {
        commit_paths.push(format!(".cortex/rules/{fname}"));
    }
    for fname in &report.removed_adrs {
        commit_paths.push(format!("_cortex/decisions/{fname}"));
    }
    for fname in &report.removed_critic_packs {
        commit_paths.push(format!(".cortex-pack/{fname}"));
    }
    if report.adr_lock_updated || report.adr_lock_removed {
        commit_paths.push("_cortex/adr.lock".to_string());
    }
    commit_paths.push(format!("_cortex/packs/{}.receipt.json", report.pack_id));
    if report.legacy_receipt_updated || report.legacy_receipt_removed {
        commit_paths.push("_cortex/pack-receipt.json".to_string());
    }
    if policy_lock_reseal_required {
        commit_paths.push("policy.lock.json".to_string());
    }
    commit_paths.sort();
    commit_paths.dedup();
    let quoted: Vec<String> = commit_paths.iter().map(|p| quote_shell_arg(p)).collect();
    let raw_git_cmd = format!(
        "git add -A -- {} && git commit -m \"chore(cortex): uninstall rule pack {}\"",
        quoted.join(" "),
        report.pack_id
    );
    let commit_cmd = format_commit_guidance_for_workspace(ws, &raw_git_cmd);
    steps.push(format!(
        "Commit Tier-1 pack removals so agent Stop hooks stay clean: `{commit_cmd}`"
    ));
    steps
}
