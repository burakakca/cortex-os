//! CLI handlers for Phase P2 tamper-evident `BLAKE3` audit ledger (`cortex audit verify`,
//! `cortex audit export`, `cortex audit revisions`) plus backward-compatible re-exports of
//! `cortex rules pack` handlers from [`super::pack_cmd`].

#![forbid(unsafe_code)]

pub use super::pack_cmd::*;

use crate::commands::common::{
    compute_workspace_namespace_readonly, resolve_cortex_home_dir, resolve_workspace_or_cwd,
    validate_safe_cli_output_path,
};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::ipc::peer_process::ensure_human_non_subagent_process;
use cortex_core::audit_ledger::{AuditLedgerStore, AuditVerifyReport, GENESIS_AUDIT_HASH};
use cortex_core::rule_packs::verify_no_symlink_chain;
use serde_json::json;
use std::io;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn has_symlink_target_or_ancestor(path: &Path) -> bool {
    verify_no_symlink_chain(path).is_err()
}

fn strip_repeated_tamper_prefix(msg: &str) -> &str {
    let mut cur = msg.trim();
    while let Some(rest) = cur.strip_prefix("POLICY_TAMPER_DETECTED:") {
        cur = rest.trim_start();
    }
    cur
}

fn emit_tamper(label: &str, msg: &str, emit_json: bool) -> ExitCode {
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

fn emit_usage(label: &str, msg: &str, emit_json: bool) -> ExitCode {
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

fn open_audit_store_cli(
    label: &str,
    events_db_opt: Option<PathBuf>,
    emit_json: bool,
) -> Result<Option<AuditLedgerStore>, ExitCode> {
    let explicit = events_db_opt.is_some();
    let ev_db = events_db_opt.unwrap_or_else(|| resolve_cortex_home_dir().join("events.sqlite"));
    if has_symlink_target_or_ancestor(&ev_db) {
        return Err(emit_tamper(
            label,
            &format!("symlinked `{}`", ev_db.display()),
            emit_json,
        ));
    }
    if !ev_db.exists() {
        return if explicit {
            Err(emit_usage(
                label,
                &format!("not found: `{}`", ev_db.display()),
                emit_json,
            ))
        } else {
            Ok(None)
        };
    }
    match AuditLedgerStore::open_readonly(&ev_db) {
        Ok(store) => Ok(Some(store)),
        Err(e) if e.to_string().contains("POLICY_TAMPER_DETECTED") => {
            Err(emit_tamper(label, &e.to_string(), emit_json))
        }
        Err(e) => Err(emit_usage(label, &e.to_string(), emit_json)),
    }
}

/// Verify the `BLAKE3` hash chain in `events.sqlite` (`audit_ledger`), returning `0` or exit `78`.
pub fn run_audit_verify_cli_impl(events_db_opt: Option<PathBuf>, emit_json: bool) -> ExitCode {
    let store_opt = match open_audit_store_cli("cortex audit verify", events_db_opt, emit_json) {
        Ok(store) => store,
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
            crate::fmt::print_json(&empty);
        } else {
            println!("cortex audit verify: OK (0 entries)");
        }
        return ExitCode::from(EXIT_OK);
    };

    match store.verify_chain() {
        Ok(rep) if rep.ok => {
            if emit_json {
                crate::fmt::print_json(&rep);
            } else {
                println!(
                    "cortex audit verify: OK (entries={}, head_seq={})",
                    rep.total_entries, rep.head_seq
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Ok(rep) => {
            let seq_label = rep
                .first_broken_seq
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let reason = rep.failure_reason.as_deref().unwrap_or("unknown");
            let msg = format!("audit ledger verification failed at seq={seq_label} ({reason})");
            if emit_json {
                let mut extra = serde_json::Map::new();
                extra.insert("error".to_string(), json!("POLICY_TAMPER_DETECTED"));
                extra.insert("total_entries".to_string(), json!(rep.total_entries));
                extra.insert("head_seq".to_string(), json!(rep.head_seq));
                extra.insert("head_hash".to_string(), json!(rep.head_hash));
                extra.insert("first_broken_seq".to_string(), json!(rep.first_broken_seq));
                extra.insert("failure_reason".to_string(), json!(rep.failure_reason));
                crate::fmt::emit_cli_json_error_with_fields(
                    CanonicalExitCode::PolicyTamperDetected,
                    Some("POLICY_TAMPER_DETECTED"),
                    &msg,
                    Some(extra),
                );
            } else {
                eprintln!(
                    "cortex audit verify: POLICY_TAMPER_DETECTED at seq={seq_label} ({reason})"
                );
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
        return emit_tamper(
            "cortex audit export",
            &format!("symlinked `{}`", out_path.display()),
            emit_json,
        );
    }
    let store = match open_audit_store_cli("cortex audit export", events_db_opt, emit_json) {
        Ok(Some(store)) => store,
        Ok(None) => match AuditLedgerStore::open_in_memory() {
            Ok(store) => store,
            Err(e) => return emit_usage("cortex audit export", &e.to_string(), emit_json),
        },
        Err(code) => return code,
    };

    match store.export_jsonl_nofollow(&out_path, limit) {
        Ok(rep) => {
            if emit_json {
                crate::fmt::print_json(&json!({
                    "ok": true,
                    "out_path": out_path,
                    "total_entries": rep.total_entries,
                    "head_seq": rep.head_seq,
                    "head_hash": rep.head_hash,
                }));
            } else {
                println!(
                    "cortex audit export: wrote {} entries -> {}",
                    rep.total_entries,
                    out_path.display()
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData
            ) || e.raw_os_error() == Some(libc::ELOOP) =>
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
        Ok(store) => store,
        Err(e) => return emit_usage("cortex audit revisions", &e.to_string(), emit_json),
    };
    let ns = compute_workspace_namespace_readonly(&ws);
    let revisions = match store.list_entity_revisions_for_namespace(
        Some(&ns),
        entity_id.as_deref(),
        true,
        limit,
    ) {
        Ok(rows) => rows,
        Err(e) => return emit_usage("cortex audit revisions", &e.to_string(), emit_json),
    };
    if emit_json {
        crate::fmt::print_json(&json!({ "namespace": ns, "revisions": revisions }));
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
