//! CLI handlers for Phase P2 tamper-evident `BLAKE3` audit ledger (`cortex audit verify`,
//! `cortex audit export`) and signed acceptance-tested rule/ADR cartridges (`cortex rules pack`).

#![forbid(unsafe_code)]

use crate::commands::common::{
    compute_workspace_namespace_readonly, resolve_cortex_home_dir, resolve_workspace_or_cwd,
    validate_safe_cli_output_path,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use crate::runtime_init::verify_in_process_ast_engine;
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::verify_human_tty_presence_for_db;
use cortex_core::audit_ledger::{AuditLedgerStore, AuditVerifyReport, GENESIS_AUDIT_HASH};
use cortex_core::maintainers::MaintainersRegistry;
use cortex_core::rule_packs::{
    RulePackError, RulePackManifest, install_rule_pack_provisional_with_options,
    load_rule_pack_nofollow, verify_no_symlink_chain, verify_rule_pack_with_policy,
};
use serde_json::json;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn has_symlink_target_or_ancestor(path: &Path) -> bool {
    verify_no_symlink_chain(path).is_err()
}

fn emit_tamper(label: &str, msg: &str, emit_json: bool) -> ExitCode {
    if emit_json {
        println!("{}", json!({ "ok": false, "error": "POLICY_TAMPER_DETECTED", "message": msg }));
    } else {
        eprintln!("{label}: POLICY_TAMPER_DETECTED: {msg}");
    }
    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
}

fn emit_usage(label: &str, msg: &str, emit_json: bool) -> ExitCode {
    if emit_json {
        println!("{}", json!({ "ok": false, "error": "USAGE_ERROR", "message": msg }));
    } else {
        eprintln!("{label}: {msg}");
    }
    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
}

fn open_audit_store_cli(label: &str, events_db_opt: Option<PathBuf>, emit_json: bool) -> Result<Option<AuditLedgerStore>, ExitCode> {
    let explicit = events_db_opt.is_some();
    let ev_db = events_db_opt.unwrap_or_else(|| resolve_cortex_home_dir().join("events.sqlite"));
    if has_symlink_target_or_ancestor(&ev_db) {
        return Err(emit_tamper(label, &format!("symlinked `{}`", ev_db.display()), emit_json));
    }
    if !ev_db.exists() {
        return if explicit {
            Err(emit_usage(label, &format!("not found: `{}`", ev_db.display()), emit_json))
        } else {
            Ok(None)
        };
    }
    match AuditLedgerStore::open_readonly(&ev_db) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.to_string().contains("POLICY_TAMPER_DETECTED") => {
            Err(emit_tamper(label, &e.to_string(), emit_json))
        }
        Err(e) => Err(emit_usage(label, &e.to_string(), emit_json)),
    }
}

/// Verify the `BLAKE3` hash chain in `events.sqlite` (`audit_ledger`), returning `0` or exit `78`.
pub fn run_audit_verify_cli_impl(events_db_opt: Option<PathBuf>, emit_json: bool) -> ExitCode {
    let store_opt = match open_audit_store_cli("cortex audit verify", events_db_opt, emit_json) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let Some(store) = store_opt else {
        let empty = AuditVerifyReport {
            ok: true,
            total_entries: 0,
            head_seq: 0,
            head_hash: GENESIS_AUDIT_HASH.to_string(),
            first_broken_seq: None,
            failure_reason: None,
        };
        if emit_json {
            println!("{}", serde_json::to_string(&empty).unwrap_or_default());
        } else {
            println!("cortex audit verify: OK (0 entries)");
        }
        return ExitCode::from(EXIT_OK);
    };

    match store.verify_chain() {
        Ok(rep) if rep.ok => {
            if emit_json {
                println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            } else {
                println!("cortex audit verify: OK (entries={}, head_seq={})", rep.total_entries, rep.head_seq);
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(rep) => {
            if emit_json {
                println!(
                    "{}",
                    json!({
                        "ok": false, "error": "POLICY_TAMPER_DETECTED", "total_entries": rep.total_entries,
                        "head_seq": rep.head_seq, "head_hash": rep.head_hash,
                        "first_broken_seq": rep.first_broken_seq, "failure_reason": rep.failure_reason,
                    })
                );
            } else {
                eprintln!("cortex audit verify: POLICY_TAMPER_DETECTED at seq={:?} ({:?})", rep.first_broken_seq, rep.failure_reason);
            }
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        }
        Err(e) => emit_usage("cortex audit verify", &e.to_string(), emit_json),
    }
}

/// Verify the `audit_ledger` chain and export verified rows to `out_path` as JSONL (`O_NOFOLLOW`).
pub fn run_audit_export_cli_impl(
    out_path: PathBuf,
    events_db_opt: Option<PathBuf>,
    limit: Option<usize>,
    emit_json: bool,
) -> ExitCode {
    if let Err(msg) = ensure_human_non_subagent_process("cortex audit export") {
        return emit_tamper("cortex audit export", &msg, emit_json);
    }
    if let Err((_code, msg)) = validate_safe_cli_output_path(&out_path, None) {
        return emit_tamper("cortex audit export", &msg, emit_json);
    }
    if has_symlink_target_or_ancestor(&out_path) {
        return emit_tamper("cortex audit export", &format!("symlinked `{}`", out_path.display()), emit_json);
    }
    let store = match open_audit_store_cli("cortex audit export", events_db_opt, emit_json) {
        Ok(Some(s)) => s,
        Ok(None) => match AuditLedgerStore::open_in_memory() {
            Ok(s) => s,
            Err(e) => return emit_usage("cortex audit export", &e.to_string(), emit_json),
        },
        Err(code) => return code,
    };

    match store.export_jsonl_nofollow(&out_path, limit) {
        Ok(rep) => {
            if emit_json {
                println!(
                    "{}",
                    json!({
                        "ok": true,
                        "out_path": out_path,
                        "total_entries": rep.total_entries,
                        "head_seq": rep.head_seq,
                        "head_hash": rep.head_hash,
                    })
                );
            } else {
                println!("cortex audit export: wrote {} entries -> {}", rep.total_entries, out_path.display());
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e)
            if matches!(e.kind(), io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData)
                || e.raw_os_error() == Some(libc::ELOOP) =>
        {
            emit_tamper("cortex audit export", &e.to_string(), emit_json)
        }
        Err(e) => emit_usage("cortex audit export", &e.to_string(), emit_json),
    }
}

/// List versioned node and edge revisions scoped to the current workspace namespace (`DC-6`).
pub fn run_audit_revisions_cli_impl(
    workspace: Option<PathBuf>,
    db: Option<PathBuf>,
    entity_id: Option<String>,
    limit: usize,
    emit_json: bool,
) -> ExitCode {
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => return emit_usage("cortex audit revisions", &e, emit_json),
    };
    let cortex_db = db.unwrap_or_else(|| resolve_cortex_home_dir().join("cortex.sqlite"));
    if has_symlink_target_or_ancestor(&cortex_db) {
        return emit_tamper(
            "cortex audit revisions",
            &format!("symlinked `{}`", cortex_db.display()),
            emit_json,
        );
    }
    let store = match cortex_admin::AdminReadStore::open(&cortex_db, None, Some(&ws)) {
        Ok(s) => s,
        Err(e) => return emit_usage("cortex audit revisions", &e.to_string(), emit_json),
    };
    let ns = compute_workspace_namespace_readonly(&ws);
    let revisions = match store.list_entity_revisions_for_namespace(
        Some(&ns),
        entity_id.as_deref(),
        true,
        limit,
    ) {
        Ok(r) => r,
        Err(e) => return emit_usage("cortex audit revisions", &e.to_string(), emit_json),
    };
    if emit_json {
        println!("{}", json!({ "namespace": ns, "revisions": revisions }));
    } else if revisions.is_empty() {
        println!("cortex audit revisions: 0 revision(s) in namespace `{ns}`");
    } else {
        for rev in &revisions {
            println!(
                "{} {} rev={} stage={} ts={} reason={}",
                rev.entity_kind,
                rev.entity_id,
                rev.rev_seq,
                rev.stage_status,
                rev.valid_from,
                if rev.change_reason.is_empty() {
                    "-"
                } else {
                    rev.change_reason.as_str()
                }
            );
        }
    }
    ExitCode::from(EXIT_OK)
}

fn load_pack_and_maintainers(
    label: &str,
    pack_path: &Path,
    workspace_opt: Option<PathBuf>,
    emit_json: bool,
) -> Result<
    (
        PathBuf,
        Option<MaintainersRegistry>,
        Option<cortex_core::PolicyLockfile>,
        RulePackManifest,
    ),
    ExitCode,
> {
    if let Err(err) = verify_in_process_ast_engine() {
        eprintln!("{label}: in-process AST engine error: {err}");
        return Err(ExitCode::from(CanonicalExitCode::SandboxUnavailable));
    }
    let ws = resolve_workspace_or_cwd(workspace_opt).map_err(|e| emit_usage(label, &e, emit_json))?;
    // `H18`: Enforce `policy.lock.json` integrity and required axioms in `rules pack` (`verify` and `install`).
    let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
        Ok(lock) => lock,
        Err(msg) => return Err(emit_tamper(label, &msg, emit_json)),
    };
    if let Some(ref lock) = policy_lock_opt {
        match cortex_core::Constitution::load_from_workspace(&ws) {
            Ok((constitution, _)) => {
                let ax_errs =
                    cortex_core::check_required_axioms(&lock.effective_controls, &constitution);
                if !ax_errs.is_empty() {
                    return Err(emit_tamper(
                        label,
                        &format!("POLICY_TAMPER_DETECTED: {}", ax_errs.join("; ")),
                        emit_json,
                    ));
                }
            }
            Err(e) => {
                return Err(emit_tamper(
                    label,
                    &format!("POLICY_TAMPER_DETECTED: constitution load failed: {e}"),
                    emit_json,
                ));
            }
        }
    }
    let maintainers_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
            return Err(emit_tamper(label, &e.to_string(), emit_json));
        }
        Err(e) => {
            if emit_json {
                println!("{}", json!({ "ok": false, "error": "INVALID_MAINTAINERS_TOML", "message": e.to_string() }));
            } else {
                eprintln!("{label}: invalid `_genesis/maintainers.toml`: {e}");
            }
            return Err(ExitCode::from(EXIT_CI_VIOLATION));
        }
    };
    let pack = match load_rule_pack_nofollow(pack_path) {
        Ok(p) => p,
        Err(msg) if msg.starts_with("POLICY_TAMPER_DETECTED") => {
            return Err(emit_tamper(label, &msg, emit_json));
        }
        Err(msg) if msg.starts_with("rule pack not found:") => {
            return Err(emit_usage(label, &msg, emit_json));
        }
        Err(msg) => {
            if emit_json {
                println!("{}", json!({ "ok": false, "error": "INVALID_RULE_PACK", "message": msg }));
            } else {
                eprintln!("{label}: {msg}");
            }
            return Err(ExitCode::from(EXIT_CI_VIOLATION));
        }
    };
    Ok((ws, maintainers_opt, policy_lock_opt, pack))
}

/// Stateless (`StatelessZeroModel`) verifier for a signed/acceptance-tested rule & ADR pack.
pub fn run_rules_pack_verify_cli_impl(
    pack_path: PathBuf,
    workspace_opt: Option<PathBuf>,
    require_signature: bool,
    emit_json: bool,
) -> ExitCode {
    let (_ws, maintainers_opt, _policy_lock_opt, pack) =
        match load_pack_and_maintainers("cortex rules pack verify", &pack_path, workspace_opt, emit_json) {
            Ok(t) => t,
            Err(code) => return code,
        };
    let report = verify_rule_pack_with_policy(
        &pack,
        maintainers_opt.as_ref(),
        require_signature,
        &monotonic_iso8601_utc(),
    );
    if emit_json {
        println!("{}", serde_json::to_string(&report).unwrap_or_default());
    } else if report.ok {
        println!("cortex rules pack verify: OK (`{}`)", report.pack_id);
    } else {
        eprintln!("cortex rules pack verify: FAILED (`{}`): {}", report.pack_id, report.errors.join("; "));
    }
    if report.ok { ExitCode::from(EXIT_OK) } else { ExitCode::from(EXIT_CI_VIOLATION) }
}

/// Install a verified rule/ADR cartridge as `PROVISIONAL`, blocking subagents with exit `78`.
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

/// Install a verified rule/ADR cartridge with explicit overwrite policy (`--force`), blocking subagents with exit `78`.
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

/// Testable entrypoint for [`run_rules_pack_install_cli_impl`] accepting an explicit `origin_trace_id`.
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
    let subagent_blocked = origin_trace_id.is_some_and(|v| !v.trim().is_empty())
        || ensure_human_non_subagent_process("cortex rules pack install").is_err();
    if subagent_blocked {
        if emit_json {
            println!("{}", json!({ "ok": false, "error": "PERMISSION_DENIED", "code": "SELF_CORROBORATION_FORBIDDEN" }));
        } else {
            eprintln!("PERMISSION_DENIED: SelfCorroborationForbidden: subagents cannot install rule packs.");
        }
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let explicit_ws = workspace_opt.is_some();
    let (ws, maintainers_opt, policy_lock_opt, pack) =
        match load_pack_and_maintainers("cortex rules pack install", &pack_path, workspace_opt, emit_json) {
            Ok(t) => t,
            Err(code) => return code,
        };
    if let Some(ref lock) = policy_lock_opt
        && !lock.effective_controls.rule_severities.is_empty()
    {
        for rule in &pack.rules {
            if let Ok(val) = serde_yaml::from_str::<serde_yaml::Value>(&rule.yaml)
                && let Some(id) = val.get("id").and_then(serde_yaml::Value::as_str)
                && let Some(locked_sev) = lock.effective_controls.rule_severities.get(id)
            {
                let actual_sev = val
                    .get("severity")
                    .and_then(serde_yaml::Value::as_str)
                    .unwrap_or("warning");
                let mut single = std::collections::BTreeMap::new();
                single.insert(id.to_string(), actual_sev.to_string());
                let mut subset_controls = lock.effective_controls.clone();
                subset_controls.rule_severities.clear();
                subset_controls
                    .rule_severities
                    .insert(id.to_string(), locked_sev.clone());
                let sev_errs = cortex_core::check_rule_severities(&subset_controls, &single);
                if !sev_errs.is_empty() {
                    return emit_tamper(
                        "cortex rules pack install",
                        &format!("POLICY_TAMPER_DETECTED: {}", sev_errs.join("; ")),
                        emit_json,
                    );
                }
            }
        }
    }

    let now_iso = monotonic_iso8601_utc();
    let pre = verify_rule_pack_with_policy(&pack, maintainers_opt.as_ref(), require_signature, &now_iso);
    if !pre.ok {
        if emit_json {
            println!("{}", json!({ "ok": false, "error": "RULE_PACK_VERIFY_FAILED", "errors": pre.errors }));
        } else {
            eprintln!("cortex rules pack install: verification failed: {}", pre.errors.join("; "));
        }
        return ExitCode::from(EXIT_CI_VIOLATION);
    }

    if !require_signature || allow_overwrite {
        let action_label = if !require_signature {
            "cortex rules pack install --allow-unsigned"
        } else {
            "cortex rules pack install --force"
        };
        if let Err(msg) = verify_human_tty_presence_for_db(action_label, &pack.pack_id, None, false) {
            return emit_tamper("cortex rules pack install", &msg, emit_json);
        }
    }

    let receipt_path = if !explicit_ws && let Some(ref ad) = adr_dir_opt {
        ad.parent().unwrap_or(ad.as_path()).join("pack-receipt.json")
    } else {
        ws.join("_cortex").join("pack-receipt.json")
    };
    let dest_rules = rules_dir_opt.unwrap_or_else(|| ws.join(".cortex").join("rules"));
    let dest_adrs = adr_dir_opt.unwrap_or_else(|| ws.join("_cortex").join("decisions"));

    match install_rule_pack_provisional_with_options(
        &pack,
        &dest_rules,
        &dest_adrs,
        &receipt_path,
        maintainers_opt.as_ref(),
        require_signature,
        allow_overwrite,
        &now_iso,
    ) {
        Ok(receipt) => {
            if emit_json {
                println!("{}", json!({ "ok": true, "epistemic_status": "PROVISIONAL", "receipt": receipt }));
            } else {
                println!("cortex rules pack install: installed `{}` -> {}", receipt.pack_id, receipt_path.display());
            }
            ExitCode::from(EXIT_OK)
        }
        Err(RulePackError::Tamper(msg)) => emit_tamper("cortex rules pack install", &msg, emit_json),
        Err(RulePackError::VerificationFailed(rep)) => {
            if emit_json {
                println!("{}", serde_json::to_string(&rep).unwrap_or_default());
            } else {
                eprintln!("cortex rules pack install: verification failed: {}", rep.errors.join("; "));
            }
            ExitCode::from(EXIT_CI_VIOLATION)
        }
        Err(RulePackError::IoOrUsage(msg)) => emit_usage("cortex rules pack install", &msg, emit_json),
    }
}

#[cfg(test)]
mod h18_tests {
    use super::*;

    #[test]
    fn h18_rules_pack_verify_enforces_policy_lock_nofollow() {
        let base = std::env::temp_dir().join(format!("cx_pack_h18_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ws = base.join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        let pack_file = base.join("sample.pack.json");
        std::fs::write(&pack_file, "{}").unwrap();

        // Tampered `policy.lock.json` MUST fail closed (`EXIT 78`) in `rules pack verify`!
        std::fs::write(ws.join("policy.lock.json"), "{ \"tampered\": true }\n").unwrap();
        let code = run_rules_pack_verify_cli_impl(pack_file, Some(ws), false, true);
        assert_eq!(
            code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "H18: rules pack verify must fail closed EXIT 78 on tampered policy.lock.json"
        );

        let _ = std::fs::remove_dir_all(&base);
    }
}
