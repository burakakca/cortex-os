//! Stateless (`StatelessZeroDb`) `cortex rules pack install` handler and compatibility wrappers
//! (`ADR-0004`, `ADR-0025`).

#![forbid(unsafe_code)]

use super::pack_cmd_ops::{
    build_install_next_steps, emit_pack_parse_error, emit_pack_tamper, emit_pack_usage,
    load_workspace_policy_and_maintainers, paths_resolve_same_target,
    read_pack_manifest_raw_nofollow, validate_pack_rules_against_locked_severities,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::verify_human_pin_for_action;
use cortex_core::rule_packs::{
    RULE_PACK_SOURCE_BUILTIN, RULE_PACK_SOURCE_EXTERNAL, RulePackError, RulePackInstallOptions,
    get_builtin_rule_pack, install_rule_pack_v1_1_nofollow, is_valid_builtin_pack_slug,
    parse_rule_pack_manifest_str, verify_no_symlink_chain, verify_rule_pack_with_policy,
};
use serde_json::json;
use std::path::PathBuf;
use std::process::ExitCode;

/// Options for [`run_rules_pack_install_cli`].
#[derive(Debug, Clone)]
pub struct PackInstallCliRequest {
    pub pack_path: Option<PathBuf>,
    pub builtin_id: Option<String>,
    pub workspace: Option<PathBuf>,
    pub rules_dir: Option<PathBuf>,
    pub adr_dir: Option<PathBuf>,
    pub require_signature: bool,
    pub allow_overwrite: bool,
    pub origin_trace_id: Option<String>,
    pub emit_json: bool,
}

/// Stateless (`StatelessZeroDb`) atomic multi-pack installer supporting external `<PACK>` files
/// and curated offline `--builtin <ID>` starter packs (`ADR-0025`).
pub fn run_rules_pack_install_cli(req: PackInstallCliRequest) -> ExitCode {
    const LABEL: &str = "cortex rules pack install";
    let emit_json = req.emit_json;

    let subagent_blocked = req
        .origin_trace_id
        .as_deref()
        .is_some_and(|val| !val.trim().is_empty())
        || ensure_human_non_subagent_process(LABEL).is_err();
    if subagent_blocked {
        if emit_json {
            println!(
                "{}",
                json!({
                    "ok": false,
                    "error": "PERMISSION_DENIED",
                    "code": "SELF_CORROBORATION_FORBIDDEN",
                })
            );
        } else {
            eprintln!(
                "PERMISSION_DENIED: SelfCorroborationForbidden: subagents cannot install rule packs."
            );
        }
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let (ws, maintainers_opt, policy_lock_opt) =
        match load_workspace_policy_and_maintainers(LABEL, req.workspace, emit_json) {
            Ok(tuple) => tuple,
            Err(code) => return code,
        };

    let canonical_rules_dir = ws.join(".cortex").join("rules");
    let canonical_adr_dir = ws.join("_cortex").join("decisions");
    let canonical_critic_dir = ws.join(".cortex-pack");

    if let Some(ref custom_rules) = req.rules_dir
        && let Err(msg) = verify_no_symlink_chain(custom_rules)
    {
        return emit_pack_tamper(LABEL, &msg, emit_json);
    }
    if let Some(ref custom_adrs) = req.adr_dir
        && let Err(msg) = verify_no_symlink_chain(custom_adrs)
    {
        return emit_pack_tamper(LABEL, &msg, emit_json);
    }

    let custom_rules_override = req
        .rules_dir
        .as_ref()
        .is_some_and(|dir| !paths_resolve_same_target(dir, &canonical_rules_dir));
    let custom_adr_override = req
        .adr_dir
        .as_ref()
        .is_some_and(|dir| !paths_resolve_same_target(dir, &canonical_adr_dir));
    let isolated_custom_dirs = custom_rules_override || custom_adr_override;

    if policy_lock_opt.is_some() && isolated_custom_dirs {
        return emit_pack_tamper(
            LABEL,
            "POLICY_TAMPER_DETECTED: refusing custom `--rules-dir` or `--adr-dir` outside canonical `.cortex/rules` / `_cortex/decisions` while `policy.lock.json` is active",
            emit_json,
        );
    }

    let is_builtin = req.builtin_id.is_some();
    let (pack, source_kind, effective_require_signature) = match (req.pack_path, req.builtin_id) {
        (Some(pack_path), None) => {
            let raw = match read_pack_manifest_raw_nofollow(LABEL, &pack_path, emit_json) {
                Ok(text) => text,
                Err(code) => return code,
            };
            let source_hint = pack_path.display().to_string();
            let parsed = match parse_rule_pack_manifest_str(&raw, &source_hint) {
                Ok(manifest) => manifest,
                Err(msg) => return emit_pack_parse_error(LABEL, &msg, emit_json),
            };
            (parsed, RULE_PACK_SOURCE_EXTERNAL, req.require_signature)
        }
        (None, Some(slug)) => {
            if !is_valid_builtin_pack_slug(&slug) {
                return emit_pack_usage(
                    LABEL,
                    &format!("invalid built-in pack slug `{slug}`"),
                    emit_json,
                );
            }
            let Some(manifest) = get_builtin_rule_pack(&slug) else {
                return emit_pack_usage(
                    LABEL,
                    &format!(
                        "unknown built-in rule pack `{slug}`; run `cortex rules pack list --builtin` to list available packs"
                    ),
                    emit_json,
                );
            };
            (manifest, RULE_PACK_SOURCE_BUILTIN, false)
        }
        _ => {
            return emit_pack_usage(
                LABEL,
                "specify exactly one of `<PACK>` or `--builtin <ID>`",
                emit_json,
            );
        }
    };

    if isolated_custom_dirs && !pack.critic_packs.is_empty() {
        return emit_pack_usage(
            LABEL,
            "pack bundles `.cortex-pack` critic cartridges, which cannot be materialized with custom `--rules-dir`/`--adr-dir` overrides; install into canonical workspace directories instead",
            emit_json,
        );
    }

    if let Some(ref lock) = policy_lock_opt
        && let Err(msg) = validate_pack_rules_against_locked_severities(lock, &pack)
    {
        return emit_pack_tamper(LABEL, &msg, emit_json);
    }

    let effective_maintainers = if is_builtin {
        None
    } else {
        maintainers_opt.as_ref()
    };
    let now_iso = monotonic_iso8601_utc();
    let pre_report = verify_rule_pack_with_policy(
        &pack,
        effective_maintainers,
        effective_require_signature,
        &now_iso,
    );
    if !pre_report.ok {
        if emit_json {
            println!(
                "{}",
                json!({
                    "ok": false,
                    "error": "RULE_PACK_VERIFY_FAILED",
                    "errors": pre_report.errors,
                })
            );
        } else {
            eprintln!(
                "{LABEL}: verification failed: {}",
                pre_report.errors.join("; ")
            );
        }
        return ExitCode::from(EXIT_CI_VIOLATION);
    }

    let maintainers_active = maintainers_opt.is_some();
    let needs_tty_pin = req.allow_overwrite
        || (!is_builtin && !effective_require_signature)
        || (is_builtin && maintainers_active);
    if needs_tty_pin {
        let action_label = if req.allow_overwrite {
            "cortex rules pack install --force"
        } else if is_builtin {
            "cortex rules pack install --builtin"
        } else {
            "cortex rules pack install --allow-unsigned"
        };
        if let Err(msg) = verify_human_pin_for_action(action_label, &pack.pack_id) {
            return emit_pack_tamper(LABEL, &msg, emit_json);
        }
    }

    let dest_rules = req.rules_dir.unwrap_or(canonical_rules_dir);
    let dest_adrs = req.adr_dir.unwrap_or(canonical_adr_dir);
    let cortex_dir = ws.join("_cortex");

    let (dest_critic_dir_opt, receipts_dir_opt, legacy_receipt_path_opt, adr_lockfile_path_opt) =
        if isolated_custom_dirs {
            let adr_lock_opt = (!custom_adr_override && !pack.adrs.is_empty())
                .then(|| cortex_dir.join("adr.lock"));
            (None, None, None, adr_lock_opt)
        } else {
            (
                Some(canonical_critic_dir),
                Some(cortex_dir.join("packs")),
                Some(cortex_dir.join("pack-receipt.json")),
                Some(cortex_dir.join("adr.lock")),
            )
        };

    let install_opts = RulePackInstallOptions {
        dest_rules_dir: &dest_rules,
        dest_adr_dir: &dest_adrs,
        dest_critic_packs_dir: dest_critic_dir_opt.as_deref(),
        receipts_dir: receipts_dir_opt.as_deref(),
        legacy_receipt_path: legacy_receipt_path_opt.as_deref(),
        adr_lockfile_path: adr_lockfile_path_opt.as_deref(),
        source_kind,
        maintainers_opt: effective_maintainers,
        require_signature: effective_require_signature,
        allow_overwrite: req.allow_overwrite,
        now_iso: &now_iso,
    };

    match install_rule_pack_v1_1_nofollow(&pack, &install_opts) {
        Ok(receipt) => {
            let policy_lock_reseal_required = policy_lock_opt.is_some();
            let next_steps = build_install_next_steps(
                &ws,
                &receipt,
                policy_lock_reseal_required,
                isolated_custom_dirs,
            );
            if emit_json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "epistemic_status": receipt.epistemic_status,
                        "policy_lock_reseal_required": policy_lock_reseal_required,
                        "receipt": receipt,
                        "next_steps": next_steps,
                    })
                );
            } else {
                println!(
                    "{LABEL}: installed `{}` v{} (source={}, rules={}, adrs={}, critic_packs={}, policy_lock_reseal_required={})",
                    receipt.pack_id,
                    receipt.version,
                    receipt.source_kind,
                    receipt.installed_rules.len(),
                    receipt.installed_adrs.len(),
                    receipt.installed_critic_packs.len(),
                    policy_lock_reseal_required
                );
                for step in &next_steps {
                    println!("  next: {step}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(RulePackError::Tamper(msg)) => emit_pack_tamper(LABEL, &msg, emit_json),
        Err(RulePackError::VerificationFailed(rep)) => {
            if emit_json {
                println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            } else {
                eprintln!("{LABEL}: verification failed: {}", rep.errors.join("; "));
            }
            ExitCode::from(EXIT_CI_VIOLATION)
        }
        Err(RulePackError::IoOrUsage(msg)) => emit_pack_usage(LABEL, &msg, emit_json),
    }
}

/// Backward-compatible installer entrypoint without `--force` or explicit `origin_trace_id`.
pub fn run_rules_pack_install_cli_impl(
    pack_path: PathBuf,
    workspace_opt: Option<PathBuf>,
    rules_dir_opt: Option<PathBuf>,
    adr_dir_opt: Option<PathBuf>,
    require_signature: bool,
    emit_json: bool,
) -> ExitCode {
    run_rules_pack_install_cli_with_options(
        pack_path,
        workspace_opt,
        rules_dir_opt,
        adr_dir_opt,
        require_signature,
        false,
        None,
        emit_json,
    )
}

/// Backward-compatible installer entrypoint with explicit overwrite policy (`--force`).
pub fn run_rules_pack_install_cli_with_force(
    pack_path: PathBuf,
    workspace_opt: Option<PathBuf>,
    rules_dir_opt: Option<PathBuf>,
    adr_dir_opt: Option<PathBuf>,
    require_signature: bool,
    allow_overwrite: bool,
    emit_json: bool,
) -> ExitCode {
    run_rules_pack_install_cli_with_options(
        pack_path,
        workspace_opt,
        rules_dir_opt,
        adr_dir_opt,
        require_signature,
        allow_overwrite,
        None,
        emit_json,
    )
}

/// Testable backward-compatible installer entrypoint accepting an explicit `origin_trace_id`.
pub fn run_rules_pack_install_cli_with_origin(
    pack_path: PathBuf,
    workspace_opt: Option<PathBuf>,
    rules_dir_opt: Option<PathBuf>,
    adr_dir_opt: Option<PathBuf>,
    require_signature: bool,
    origin_trace_id: Option<&str>,
    emit_json: bool,
) -> ExitCode {
    run_rules_pack_install_cli_with_options(
        pack_path,
        workspace_opt,
        rules_dir_opt,
        adr_dir_opt,
        require_signature,
        false,
        origin_trace_id,
        emit_json,
    )
}

/// Backward-compatible installer entrypoint accepting explicit overwrite and `origin_trace_id`.
#[allow(clippy::too_many_arguments)]
pub fn run_rules_pack_install_cli_with_options(
    pack_path: PathBuf,
    workspace_opt: Option<PathBuf>,
    rules_dir_opt: Option<PathBuf>,
    adr_dir_opt: Option<PathBuf>,
    require_signature: bool,
    allow_overwrite: bool,
    origin_trace_id: Option<&str>,
    emit_json: bool,
) -> ExitCode {
    run_rules_pack_install_cli(PackInstallCliRequest {
        pack_path: Some(pack_path),
        builtin_id: None,
        workspace: workspace_opt,
        rules_dir: rules_dir_opt,
        adr_dir: adr_dir_opt,
        require_signature,
        allow_overwrite,
        origin_trace_id: origin_trace_id.map(str::to_string),
        emit_json,
    })
}
