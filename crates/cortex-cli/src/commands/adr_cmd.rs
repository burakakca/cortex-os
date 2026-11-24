//! Team ADR governance commands (`cortex adr stamp|adopt|revoke`) with `O_NOFOLLOW`,
//! optional `SSHSIG` / test-ring signing, and `/dev/tty` human presence PIN verification (`D2`).

#![forbid(unsafe_code)]

pub use super::adr_sync::sync_and_approve_locally_stamped_adr;

use super::adr_sync::sync_and_approve_locally_stamped_adr_with_policy;
use super::common::{open_local_cli_engine, resolve_workspace_namespace, resolve_workspace_or_cwd};
use super::governance::{ensure_registry_has_active_maintainers, ensure_target_within_workspace};
use crate::adr::stamp_staged_adr_files_with_sig;
use crate::cli::{AdrArgs, AdrSubcommand};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::{monotonic_iso8601_after, monotonic_iso8601_utc};
use crate::tty_challenge::{verify_human_tty_presence_for_db, CORTEX_ORIGIN_TRACE_ENV};
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::db::record_hitl_approval;
use cortex_core::{
    CortexEngine, EpistemicStatus, HitlAction, IndexedNode, MaintainersRegistry, Reversibility,
    Sensitivity,
};
use rusqlite::TransactionBehavior;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

pub(super) fn short_nonce_hex() -> String {
    let n = generate_csprng_nonce_128().unwrap_or_else(|_| format!("{:032x}", std::process::id() as u128));
    n[..12].to_string()
}

pub fn run_adr_cli(adr_args: AdrArgs) -> ExitCode {
    match adr_args.action {
        AdrSubcommand::Stamp {
            staged,
            signer,
            sign_key,
            workspace,
            db,
        } => run_adr_stamp_cli(staged, signer, sign_key, workspace, db),
        AdrSubcommand::Adopt {
            uid,
            sensitivity,
            workspace,
            db,
            json,
        } => run_adr_adopt_cli(uid, sensitivity, workspace, db, json),
        AdrSubcommand::Revoke {
            uid,
            reason,
            workspace,
            db,
            json,
        } => run_adr_revoke_cli(uid, reason, workspace, db, json),
        AdrSubcommand::Add {
            source,
            dest_dir,
            lockfile,
            workspace,
            json,
        } => super::adr_registry_cmd::run_adr_add_impl(source, dest_dir, lockfile, workspace, json),
        AdrSubcommand::Lint { path, json } => super::adr_registry_cmd::run_adr_lint_impl(path, json),
        AdrSubcommand::Update {
            uid,
            dest_dir,
            lockfile,
            workspace,
            json,
        } => super::adr_registry_cmd::run_adr_update_impl(
            uid, dest_dir, lockfile, workspace, json,
        ),
        AdrSubcommand::Audit {
            dest_dir,
            lockfile,
            workspace,
            json,
        } => super::adr_registry_cmd::run_adr_audit_impl(dest_dir, lockfile, workspace, json),
        AdrSubcommand::Site {
            out,
            workspace,
            db,
            json,
        } => super::adr_site_cmd::run_adr_site_cli_impl(out, workspace, db, json),
    }
}

fn run_adr_stamp_cli(
    staged: bool,
    signer: Option<String>,
    sign_key: Option<PathBuf>,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
) -> ExitCode {
    if std::env::var_os(CORTEX_ORIGIN_TRACE_ENV)
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        eprintln!(
            "SelfCorroborationForbidden: CORTEX_ORIGIN_TRACE_ID is set; subagents cannot stamp ADRs."
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if !staged {
        eprintln!("cortex adr stamp requires `--staged` (`cortex adr stamp --staged`)");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    // `#2`: When `--db` is supplied, enforce `/dev/tty` 4-digit PIN AND fail-closed
    // `_genesis/maintainers.toml` loading BEFORE mutating staged Markdown files or SQLite.
    let db_gate: Option<(String, Option<MaintainersRegistry>)> = if explicit_db.is_some() {
        let verified_channel = match verify_human_tty_presence_for_db(
            "cortex adr stamp --staged --db",
            &ws.display().to_string(),
            explicit_db.as_deref(),
            false,
        ) {
            Ok(ch) => ch,
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        let reg_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        Some((verified_channel, reg_opt))
    } else {
        None
    };

    let now_iso = monotonic_iso8601_utc();
    match stamp_staged_adr_files_with_sig(&ws, &now_iso, signer.as_deref(), sign_key.as_deref()) {
        Ok(report) => {
            if let Some((verified_channel, reg_opt)) = db_gate {
                let engine = match open_local_cli_engine(explicit_db) {
                    Ok(eng) => eng,
                    Err(e) => {
                        eprintln!("cortex adr stamp --db open failed: {e}");
                        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                    }
                };
                let ns = resolve_workspace_namespace(&ws, None);
                for item in &report.stamped {
                    let md_full_path = ws.join(&item.relative_path);
                    if let Err(e) = sync_and_approve_locally_stamped_adr_with_policy(
                        &engine,
                        &md_full_path,
                        &item.uid,
                        &ns,
                        &now_iso,
                        &verified_channel,
                        reg_opt.as_ref(),
                    ) {
                        eprintln!("cortex adr stamp --db sync failed for {}: {e}", item.uid);
                        return if e.contains("POLICY_TAMPER_DETECTED") {
                            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                        } else {
                            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                        };
                    }
                }
                let _ = engine.persist_snapshot();
            }
            println!(
                "cortex adr stamp --staged: stamped {} ADR file(s)",
                report.stamped.len()
            );
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex adr stamp --staged aborted: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn resolve_uid_or_md_path(
    engine: &CortexEngine,
    ws: &Path,
    ns: &str,
    raw_spec: &str,
    now_iso: &str,
) -> Result<String, String> {
    let cand = Path::new(raw_spec);
    let md_path_opt = if cand.is_absolute() && cand.is_file() {
        Some(cand.to_path_buf())
    } else if ws.join(cand).is_file() {
        Some(ws.join(cand))
    } else {
        None
    };
    if let Some(md_path) = md_path_opt {
        let res = engine
            .sync_markdown_file(&md_path, ns, now_iso)
            .map_err(|e| format!("failed syncing ADR {}: {e}", md_path.display()))?;
        return Ok(res.node.uid);
    }
    Ok(raw_spec.trim().to_string())
}

fn run_adr_adopt_cli(
    uid_or_path: String,
    sensitivity: String,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex adr adopt",
        &uid_or_path,
        explicit_db.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let Ok(target_sens) = sensitivity.parse::<Sensitivity>() else {
        eprintln!("invalid --sensitivity: {sensitivity}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let reg_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let engine = match open_local_cli_engine(explicit_db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let _ = engine.reload_constitution_from_workspace(&ws);
    let ns = resolve_workspace_namespace(&ws, None);
    let now_iso = monotonic_iso8601_utc();
    let target_uid = match resolve_uid_or_md_path(&engine, &ws, &ns, &uid_or_path, &now_iso) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("cortex adr adopt failed: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    if let Err(msg) = ensure_registry_has_active_maintainers(reg_opt.as_ref(), &now_iso) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let target_ns_opt = engine
        .cortex_pool()
        .acquire()
        .ok()
        .and_then(|c| cortex_core::db::get_node_by_uid(&c, &target_uid).ok().flatten())
        .map(|n| n.namespace);
    if let Some(target_ns) = target_ns_opt
        && let Err(msg) = ensure_target_within_workspace(&ws, &target_ns)
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let adopt_res = (|| -> Result<cortex_core::NodeRecord, String> {
        let mut conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
        let (rec, promo_ts, promoted) = {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            let existing = cortex_core::db::get_node_by_uid(&tx, &target_uid)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("ADR node '{target_uid}' not found"))?;
            ensure_target_within_workspace(&ws, &existing.namespace)?;
            let promo_ts = monotonic_iso8601_after(&existing.valid_from);
            let mut_id = format!("HITL-ADOPT-{}", short_nonce_hex());

            if existing.epistemic_status == EpistemicStatus::Provisional {
                let is_high_risk = existing.reversibility == Reversibility::OneWayDoor;
                let req_quorum = reg_opt
                    .as_ref()
                    .map(|r| r.effective_quorum(is_high_risk, &now_iso))
                    .unwrap_or(1);
                cortex_core::db::request_hitl_mutation(
                    &tx,
                    &mut_id,
                    &existing.uid,
                    existing.rev_seq,
                    HitlAction::PromoteTeachRule,
                    "local_human_adr_adopt",
                    "Adopted external ADR via `cortex adr adopt`",
                    &promo_ts,
                )
                .map_err(|e| e.to_string())?;
                let _ = record_hitl_approval(
                    &tx,
                    &mut_id,
                    "local_human_tty",
                    &verified_channel,
                    None,
                    &promo_ts,
                )
                .map_err(|e| e.to_string())?;
                // A configured registry only counts maintainer SSHSIG approvals, so the
                // unsigned `/dev/tty` approval above can only stage the mutation.
                if req_quorum > 1 || reg_opt.is_some() {
                    tx.commit().map_err(|e| e.to_string())?;
                    (existing, promo_ts, false)
                } else {
                    let changed = cortex_core::db::approve_hitl_mutation(&tx, &mut_id, &promo_ts)
                        .map_err(|e| e.to_string())?;
                    if changed != 1 {
                        return Err(format!("approve_hitl_mutation affected {changed} rows"));
                    }
                    let rows = tx
                        .execute(
                            "UPDATE nodes
                             SET epistemic_status = 'HUMAN_VERIFIED',
                                 sensitivity = ?2,
                                 valid_from = ?3,
                                 change_reason = 'adr_adopted_by_human',
                                 updated_at = ?3
                             WHERE uid = ?1 AND rev_seq = ?4 AND epistemic_status = 'PROVISIONAL'",
                            rusqlite::params![
                                target_uid,
                                target_sens.as_str(),
                                promo_ts,
                                existing.rev_seq
                            ],
                        )
                        .map_err(|e| e.to_string())?;
                    if rows != 1 {
                        return Err(format!("adopt UPDATE affected {rows} rows"));
                    }
                    let updated = cortex_core::db::get_node_by_uid(&tx, &target_uid)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| "adopted node vanished".to_string())?;
                    tx.commit().map_err(|e| e.to_string())?;
                    (updated, promo_ts, true)
                }
            } else {
                let _ = record_hitl_approval(
                    &tx,
                    &mut_id,
                    "local_human_tty",
                    &verified_channel,
                    None,
                    &promo_ts,
                );
                tx.commit().map_err(|e| e.to_string())?;
                (existing, promo_ts, false)
            }
        };
        if promoted {
            let vec = engine.embedder().embed_passage(&rec.title, &rec.body);
            engine
                .rcu()
                .upsert_node(Some(&conn), IndexedNode::from_record(&rec), vec, &promo_ts)
                .map_err(|e| e.to_string())?;
        }
        Ok(rec)
    })();

    match adopt_res {
        Ok(rec) => {
            let _ = engine.persist_snapshot();
            if emit_json {
                println!(
                    "{}",
                    json!({
                        "uid": rec.uid,
                        "epistemic_status": rec.epistemic_status.as_str(),
                        "sensitivity": rec.sensitivity.as_str(),
                        "verification_channel": verified_channel
                    })
                );
            } else {
                println!(
                    "cortex adr adopt: {} -> {} (sensitivity={})",
                    rec.uid,
                    rec.epistemic_status.as_str(),
                    rec.sensitivity.as_str()
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex adr adopt failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

fn run_adr_revoke_cli(
    uid_or_path: String,
    reason: String,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    let verified_channel = match verify_human_tty_presence_for_db(
        "cortex adr revoke",
        &uid_or_path,
        explicit_db.as_deref(),
        false,
    ) {
        Ok(ch) => ch,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    // Fail closed on any `_genesis/maintainers.toml` tamper/parse error.
    let reg_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let engine = match open_local_cli_engine(explicit_db) {
        Ok(eng) => eng,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let ns = resolve_workspace_namespace(&ws, None);
    let now_iso = monotonic_iso8601_utc();
    if let Err(msg) = ensure_registry_has_active_maintainers(reg_opt.as_ref(), &now_iso) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let target_uid = match resolve_uid_or_md_path(&engine, &ws, &ns, &uid_or_path, &now_iso) {
        Ok(u) => u,
        Err(e) => {
            eprintln!("cortex adr revoke failed: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };

    let existing_opt = engine
        .cortex_pool()
        .acquire()
        .ok()
        .and_then(|c| cortex_core::db::get_node_by_uid(&c, &target_uid).ok().flatten());
    let Some(existing) = existing_opt else {
        eprintln!("cortex adr revoke: target ADR '{target_uid}' not found");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    };

    if let Err(msg) = ensure_target_within_workspace(&ws, &existing.namespace) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let rev_ts = monotonic_iso8601_after(&existing.valid_from);
    let mut_id = format!("HITL-REV-{}", short_nonce_hex());
    if let Some(reg) = reg_opt.as_ref() {
        let is_high_risk = existing.reversibility == Reversibility::OneWayDoor
            || existing.epistemic_status == EpistemicStatus::Constitutional;
        let required_quorum = reg.effective_quorum(is_high_risk, &now_iso);
        return stage_pending_adr_revoke(
            &engine,
            &existing,
            &mut_id,
            &reason,
            &rev_ts,
            required_quorum,
            emit_json,
        );
    }
    match engine.deprecate_node_with_approval(
        &mut_id,
        &target_uid,
        "local_human_adr_revoke",
        &reason,
        &rev_ts,
    ) {
        Ok(updated) => {
            if let Ok(conn) = engine.cortex_pool().acquire() {
                let _ = record_hitl_approval(&conn, &mut_id, "local_human_cli", &verified_channel, None, &rev_ts);
            }
            let _ = engine.persist_snapshot();
            if emit_json {
                println!(
                    "{}",
                    json!({
                        "uid": updated.uid,
                        "stage_status": updated.stage_status.as_str(),
                        "mutation_id": mut_id
                    })
                );
            } else {
                println!(
                    "cortex adr revoke: {} -> {} ({})",
                    updated.uid,
                    updated.stage_status.as_str(),
                    mut_id
                );
            }
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex adr revoke failed: {e}");
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        }
    }
}

/// Stage (never apply) a `PENDING` `DEPRECATE` HITL mutation for `cortex adr revoke` in a
/// workspace governed by `_genesis/maintainers.toml`; maintainers complete it via
/// `cortex approve --sig` until the M-of-N quorum is met.
fn stage_pending_adr_revoke(
    engine: &CortexEngine,
    existing: &cortex_core::NodeRecord,
    mut_id: &str,
    reason: &str,
    rev_ts: &str,
    required_quorum: usize,
    emit_json: bool,
) -> ExitCode {
    let staged = engine
        .cortex_pool()
        .acquire()
        .map_err(|e| e.to_string())
        .and_then(|conn| {
            cortex_core::db::request_hitl_mutation(
                &conn,
                mut_id,
                &existing.uid,
                existing.rev_seq,
                HitlAction::Deprecate,
                "local_human_adr_revoke",
                reason,
                rev_ts,
            )
            .map_err(|e| e.to_string())
        });
    if let Err(e) = staged {
        eprintln!("cortex adr revoke failed staging HITL mutation: {e}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    if emit_json {
        println!(
            "{}",
            json!({
                "status": "quorum_pending",
                "uid": existing.uid,
                "stage_status": existing.stage_status.as_str(),
                "mutation_id": mut_id,
                "required_quorum": required_quorum,
            })
        );
    } else {
        println!(
            "cortex adr revoke: staged {} for {} (quorum_pending, required_quorum={}); approve with `cortex approve {} --sig`",
            mut_id, existing.uid, required_quorum, mut_id
        );
    }
    ExitCode::from(EXIT_OK)
}
