//! Stateless (`StatelessZeroDb`) `cortex rules pack uninstall` and `cortex rules pack sign`
//! handlers (`ADR-0025` §1.3, §2.1, §2.4, §3.2).

#![forbid(unsafe_code)]

use super::common::resolve_workspace_or_cwd;
use super::pack_cmd_ops::{
    build_uninstall_next_steps, emit_pack_invalid, emit_pack_parse_error, emit_pack_tamper,
    emit_pack_usage, load_workspace_policy_and_maintainers, read_pack_manifest_raw_nofollow,
    validate_sign_output_path_nofollow, validate_signing_key_file_nofollow,
};
use super::policy_cmd_ops::load_canonical_lock_for_reseal;
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::verify_human_pin_for_action;
use cortex_core::fs_safe::write_atomic_nofollow_mode;
use cortex_core::maintainers::{CORTEX_SSHSIG_NAMESPACE, RULE_PACK_V1_1_SSHSIG_NAMESPACE};
use cortex_core::rule_packs::{
    RULE_PACK_SCHEMA_VERSION, RulePackError, canonical_pack_digest,
    collect_pack_on_disk_rule_ids_nofollow, is_valid_pack_id, parse_rule_pack_manifest_str,
    sign_rule_pack_ssh_keygen, uninstall_rule_pack_nofollow, verify_rule_pack_with_policy,
};
use serde_json::json;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

/// Stateless (`StatelessZeroDb`) uninstaller enforcing subagent block, canonical `policy.lock.json`
/// `rule_severities` pinning checks on actual on-disk YAML rule IDs (while tolerating un-resealed
/// digest drift for rollback), unconditional `/dev/tty` PIN attestation, and safe artifact removal
/// (`ADR-0025` §2.1, §2.3, §2.4, §3.2).
pub fn run_rules_pack_uninstall_cli(
    pack_id: String,
    workspace_opt: Option<PathBuf>,
    force: bool,
    emit_json: bool,
) -> ExitCode {
    const LABEL: &str = "cortex rules pack uninstall";
    if let Err(msg) = ensure_human_non_subagent_process(LABEL) {
        return emit_pack_tamper(LABEL, &msg, emit_json);
    }
    if !is_valid_pack_id(&pack_id) {
        return emit_pack_tamper(
            LABEL,
            &format!("POLICY_TAMPER_DETECTED: invalid `pack_id` `{pack_id}`"),
            emit_json,
        );
    }
    let ws = match resolve_workspace_or_cwd(workspace_opt) {
        Ok(w) => w,
        Err(e) => return emit_pack_usage(LABEL, &e, emit_json),
    };

    let policy_lock_opt = match load_canonical_lock_for_reseal(&ws) {
        Ok(lock_opt) => lock_opt,
        Err((_code, msg)) => return emit_pack_tamper(LABEL, &msg, emit_json),
    };

    let on_disk_rule_ids = match collect_pack_on_disk_rule_ids_nofollow(&ws, &pack_id) {
        Ok(ids) => ids,
        Err(RulePackError::Tamper(msg)) => return emit_pack_tamper(LABEL, &msg, emit_json),
        Err(RulePackError::IoOrUsage(msg)) => return emit_pack_usage(LABEL, &msg, emit_json),
        Err(RulePackError::VerificationFailed(rep)) => {
            return emit_pack_invalid(LABEL, &rep.errors.join("; "), emit_json);
        }
    };

    if let Some(ref lock) = policy_lock_opt
        && !lock.effective_controls.rule_severities.is_empty()
    {
        let pinned: Vec<&str> = on_disk_rule_ids
            .iter()
            .filter(|rid| {
                lock.effective_controls
                    .rule_severities
                    .contains_key(rid.as_str())
            })
            .map(String::as_str)
            .collect();
        if !pinned.is_empty() {
            return emit_pack_tamper(
                LABEL,
                &format!(
                    "POLICY_TAMPER_DETECTED: refusing to uninstall pack `{pack_id}` because owned rule ID(s) [{}] are pinned in `policy.lock.json` `effective_controls.rule_severities`",
                    pinned.join(", ")
                ),
                emit_json,
            );
        }
    }

    if let Err(msg) = verify_human_pin_for_action(LABEL, &pack_id) {
        return emit_pack_tamper(LABEL, &msg, emit_json);
    }

    match uninstall_rule_pack_nofollow(&ws, &pack_id, force) {
        Ok(report) => {
            let policy_lock_reseal_required = policy_lock_opt.is_some();
            let next_steps = build_uninstall_next_steps(&ws, &report, policy_lock_reseal_required);
            if emit_json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "policy_lock_reseal_required": policy_lock_reseal_required,
                        "report": report,
                        "next_steps": next_steps,
                    })
                );
            } else {
                println!(
                    "{LABEL}: uninstalled `{}` v{} (removed_rules={}, removed_adrs={}, removed_critic_packs={}, skipped_shared={}, policy_lock_reseal_required={})",
                    report.pack_id,
                    report.version,
                    report.removed_rules.len(),
                    report.removed_adrs.len(),
                    report.removed_critic_packs.len(),
                    report.skipped_shared_artifacts.len(),
                    policy_lock_reseal_required
                );
                for step in &next_steps {
                    println!("  next: {step}");
                }
            }
            ExitCode::from(EXIT_OK)
        }
        Err(RulePackError::Tamper(msg)) => emit_pack_tamper(LABEL, &msg, emit_json),
        Err(RulePackError::IoOrUsage(msg)) => emit_pack_usage(LABEL, &msg, emit_json),
        Err(RulePackError::VerificationFailed(rep)) => {
            emit_pack_invalid(LABEL, &rep.errors.join("; "), emit_json)
        }
    }
}

/// Stateless (`StatelessZeroDb`) cryptographic signer for v1.0 (`cortex-adr-v1`) and v1.1
/// (`cortex-rule-pack-v1.1`) `RulePackManifest` files (`ADR-0025` §1.3 & §3.2).
pub fn run_rules_pack_sign_cli(
    pack_path: PathBuf,
    signer: String,
    sign_key: PathBuf,
    out_opt: Option<PathBuf>,
    workspace_opt: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    const LABEL: &str = "cortex rules pack sign";
    if let Err(msg) = ensure_human_non_subagent_process(LABEL) {
        return emit_pack_tamper(LABEL, &msg, emit_json);
    }
    let signer_trimmed = signer.trim();
    if signer_trimmed.is_empty()
        || signer_trimmed
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return emit_pack_usage(
            LABEL,
            "invalid `--signer`: must be a non-empty maintainer identifier without whitespace",
            emit_json,
        );
    }

    let (_ws, maintainers_opt, _policy_lock_opt) =
        match load_workspace_policy_and_maintainers(LABEL, workspace_opt, emit_json) {
            Ok(tuple) => tuple,
            Err(code) => return code,
        };
    let now_iso = monotonic_iso8601_utc();

    let active_reg = maintainers_opt
        .as_ref()
        .filter(|r| !r.maintainers.is_empty());
    if let Some(reg) = active_reg {
        let Some(maint) = reg.maintainers.iter().find(|m| m.id == signer_trimmed) else {
            return emit_pack_tamper(
                LABEL,
                &format!(
                    "POLICY_TAMPER_DETECTED: unknown signer `{signer_trimmed}` in `_genesis/maintainers.toml`"
                ),
                emit_json,
            );
        };
        if !maint.is_active_at(&now_iso) {
            return emit_pack_tamper(
                LABEL,
                &format!(
                    "POLICY_TAMPER_DETECTED: signer `{signer_trimmed}` is revoked at `{now_iso}`"
                ),
                emit_json,
            );
        }
    }

    if let Err((code, msg)) = validate_signing_key_file_nofollow(&sign_key) {
        return match code {
            CanonicalExitCode::PolicyTamperDetected => emit_pack_tamper(LABEL, &msg, emit_json),
            _ => emit_pack_usage(LABEL, &msg, emit_json),
        };
    }

    let raw = match read_pack_manifest_raw_nofollow(LABEL, &pack_path, emit_json) {
        Ok(text) => text,
        Err(code) => return code,
    };
    let source_hint = pack_path.display().to_string();
    let mut pack = match parse_rule_pack_manifest_str(&raw, &source_hint) {
        Ok(manifest) => manifest,
        Err(msg) => return emit_pack_parse_error(LABEL, &msg, emit_json),
    };

    // Canonicalize trimmed `pack_id`, clear any prior signature, and verify pre-sign fail-closed.
    pack.pack_id = pack.pack_id.trim().to_string();
    pack.signer_id = None;
    pack.signature = None;
    let pre_report = verify_rule_pack_with_policy(&pack, None, false, &now_iso);
    if !pre_report.ok {
        let msg = format!("refusing to sign invalid rule pack `{}`: {}", pack.pack_id, pre_report.errors.join("; "));
        if emit_json {
            let mut extra = serde_json::Map::new();
            extra.insert("error".to_string(), json!("RULE_PACK_VERIFY_FAILED"));
            extra.insert("errors".to_string(), json!(pre_report.errors));
            crate::fmt::emit_cli_json_error_with_fields(CanonicalExitCode::CiViolation, Some("RULE_PACK_VERIFY_FAILED"), &msg, Some(extra));
        } else {
            eprintln!("{LABEL}: {msg}");
        }
        return ExitCode::from(EXIT_CI_VIOLATION);
    }

    let out_path = out_opt.clone().unwrap_or_else(|| pack_path.clone());
    if let Err(msg) = validate_sign_output_path_nofollow(&out_path) {
        return emit_pack_tamper(LABEL, &msg, emit_json);
    }

    if let Err(err) = sign_rule_pack_ssh_keygen(&mut pack, &sign_key, signer_trimmed) {
        return if err.kind() == io::ErrorKind::PermissionDenied {
            emit_pack_tamper(LABEL, &err.to_string(), emit_json)
        } else {
            emit_pack_usage(LABEL, &format!("pack signing failed: {err}"), emit_json)
        };
    }

    if let Some(reg) = active_reg {
        let post_report = verify_rule_pack_with_policy(&pack, Some(reg), true, &now_iso);
        if !post_report.ok
            || !post_report.signature_verified
            || post_report.verified_signer_id.as_deref() != Some(signer_trimmed)
        {
            return emit_pack_tamper(
                LABEL,
                &format!(
                    "POLICY_TAMPER_DETECTED: `--sign-key` does not match authorized public key for active maintainer `{signer_trimmed}`"
                ),
                emit_json,
            );
        }
    }

    let write_as_json = out_path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        || (out_opt.is_none() && raw.trim_start().starts_with('{'));
    let mut rendered = if write_as_json {
        match serde_json::to_string_pretty(&pack) {
            Ok(text) => text,
            Err(err) => {
                return emit_pack_usage(
                    LABEL,
                    &format!("failed serializing signed JSON pack: {err}"),
                    emit_json,
                );
            }
        }
    } else {
        match serde_yaml::to_string(&pack) {
            Ok(text) => text,
            Err(err) => {
                return emit_pack_usage(
                    LABEL,
                    &format!("failed serializing signed YAML pack: {err}"),
                    emit_json,
                );
            }
        }
    };
    if !rendered.ends_with('\n') {
        rendered.push('\n');
    }

    if let Err(msg) = parse_rule_pack_manifest_str(&rendered, &out_path.display().to_string()) {
        return emit_pack_tamper(
            LABEL,
            &format!("POLICY_TAMPER_DETECTED: serialized signed pack failed re-parse: {msg}"),
            emit_json,
        );
    }

    let canonical_digest = match canonical_pack_digest(&pack) {
        Ok(digest) if digest == pre_report.canonical_digest => digest,
        Ok(digest) => {
            return emit_pack_tamper(
                LABEL,
                &format!(
                    "POLICY_TAMPER_DETECTED: canonical pack digest drifted after signing (`{digest}` != `{}`)",
                    pre_report.canonical_digest
                ),
                emit_json,
            );
        }
        Err(msg) => {
            return emit_pack_tamper(
                LABEL,
                &format!("POLICY_TAMPER_DETECTED: failed computing canonical pack digest: {msg}"),
                emit_json,
            );
        }
    };

    if let Err(err) = write_atomic_nofollow_mode(&out_path, rendered.as_bytes(), 0o644, 0o755) {
        return if err.kind() == io::ErrorKind::PermissionDenied
            || err.raw_os_error() == Some(libc::ELOOP)
        {
            emit_pack_tamper(LABEL, &err.to_string(), emit_json)
        } else {
            emit_pack_usage(
                LABEL,
                &format!("failed writing signed pack `{}`: {err}", out_path.display()),
                emit_json,
            )
        };
    }

    let namespace = if pack.schema_version == RULE_PACK_SCHEMA_VERSION {
        RULE_PACK_V1_1_SSHSIG_NAMESPACE
    } else {
        CORTEX_SSHSIG_NAMESPACE
    };
    if emit_json {
        println!(
            "{}",
            json!({
                "ok": true,
                "pack_id": pack.pack_id,
                "version": pack.version,
                "schema_version": pack.schema_version,
                "signer_id": signer_trimmed,
                "namespace": namespace,
                "canonical_digest": canonical_digest,
                "out_path": out_path,
                "verified_against_maintainers": active_reg.is_some(),
            })
        );
    } else {
        println!(
            "{LABEL}: OK (`{}` v{}, schema={}, signer={}, namespace={}) -> {}",
            pack.pack_id,
            pack.version,
            pack.schema_version,
            signer_trimmed,
            namespace,
            out_path.display()
        );
    }
    ExitCode::from(EXIT_OK)
}
