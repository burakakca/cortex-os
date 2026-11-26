//! Team ADR governance commands (`cortex adr stamp|adopt|revoke`) with `O_NOFOLLOW`,
//! optional `SSHSIG` / test-ring signing, and `/dev/tty` human presence PIN verification (`D2`).

#![forbid(unsafe_code)]

pub use super::adr_sync::sync_and_approve_locally_stamped_adr;

use super::adr_sync::sync_and_approve_locally_stamped_adr_full;
use super::common::{open_local_cli_engine, resolve_workspace_namespace, resolve_workspace_or_cwd};
use super::governance::sig_verify::OwnedDecisionScopeTarget;
use super::governance::{ensure_registry_has_active_maintainers, ensure_target_within_workspace};
use crate::adr::{
    collect_staged_md_files, git_add_relative_path, read_regular_file_nofollow,
    resolve_workspace_relative_md_path, split_markdown_frontmatter, stamp_markdown_document_with_sig,
    stamp_staged_adr_files_with_sig, update_adr_supersedes_frontmatter,
    verify_safe_relative_md_path, veto_markdown_document, write_regular_file_atomic_nofollow,
};
use crate::cli::{AdrArgs, AdrSubcommand};
use crate::exit_codes::{CanonicalExitCode, EXIT_OK};
use crate::serve::{monotonic_iso8601_after, monotonic_iso8601_utc};
use crate::tty_challenge::verify_human_tty_presence_for_db;
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::db::record_hitl_approval;
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::{
    adr_frontmatter_signing_digest, effective_quorum_floor, extract_path_globs_from_text,
    parse_markdown_adr, sign_adr_ssh_keygen, sync_supersedes_edges_idempotent,
    verify_adr_signature, verify_adr_signatures_against_policy, verify_adr_veto_sshsig,
    verify_policy_lock_nofollow, CortexEngine, DecisionScopeTarget, EpistemicStatus, HitlAction,
    IndexedNode, MaintainersRegistry, NodeRecord, NodeType, PolicyLockfile, Reversibility,
    Sensitivity, StageStatus,
};
use rusqlite::TransactionBehavior;
use serde_json::json;
use std::io;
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
        AdrSubcommand::Veto {
            target,
            staged,
            signer,
            sign_key,
            reason,
            workspace,
            json,
        } => cmd_adr_veto(target, staged, signer, sign_key, reason, workspace, json),
        AdrSubcommand::Supersede {
            old_uid,
            by,
            file,
            signer,
            sign_key,
            workspace,
            db,
            json,
        } => cmd_adr_supersede(old_uid, by, file, signer, sign_key, workspace, db, json),
    }
}

fn run_adr_stamp_cli(
    staged: bool,
    signer: Option<String>,
    sign_key: Option<PathBuf>,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
) -> ExitCode {
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex adr stamp") {
        eprintln!("{msg}");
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

    // Fail closed (`EXIT 78`) on ANY `policy.lock.json` or `_genesis/maintainers.toml` tamper/parse error
    // BEFORE mutating staged Markdown files or SQLite (`ADR-0003`/`ADR-0004`).
    let policy_lock_opt: Option<PolicyLockfile> = match verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let reg_opt: Option<MaintainersRegistry> =
        match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
            Ok(r) => r,
            Err(e) => {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };

    let now_iso = monotonic_iso8601_utc();

    // `#2`: When `--db` is supplied, enforce `/dev/tty` 4-digit PIN AND active-maintainer validation
    // BEFORE mutating staged Markdown files or SQLite.
    let verified_channel_opt: Option<String> = if explicit_db.is_some() {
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
        if let Err(msg) = ensure_registry_has_active_maintainers(reg_opt.as_ref(), &now_iso) {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Some(verified_channel)
    } else {
        None
    };

    match stamp_staged_adr_files_with_sig(&ws, &now_iso, signer.as_deref(), sign_key.as_deref()) {
        Ok(report) => {
            if let Some(verified_channel) = verified_channel_opt {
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
                    if let Err(e) = sync_and_approve_locally_stamped_adr_full(
                        &engine,
                        &md_full_path,
                        &item.uid,
                        &ns,
                        &now_iso,
                        &verified_channel,
                        reg_opt.as_ref(),
                        policy_lock_opt.as_ref(),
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
    let policy_lock_opt = match verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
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
                let scope = node_scope_for_adr_governance(&existing);
                let lock_floor = policy_lock_opt
                    .as_ref()
                    .map(|l| effective_quorum_floor(&l.effective_controls, scope.is_high_risk))
                    .unwrap_or(1);

                if let Some(reg) = reg_opt.as_ref() {
                    let eff = reg.evaluate_effective_policy(
                        &scope.as_target(),
                        lock_floor,
                        &now_iso,
                    );
                    if let Some(unsat) = eff.unsatisfiable_reason {
                        return Err(format!("POLICY_TAMPER_DETECTED: {unsat}"));
                    }
                    // Uniform quorum-1 closure (`ADR-0004`): when `_genesis/maintainers.toml` is
                    // present, unsigned `/dev/tty` NEVER records an approval or promotes (even at
                    // quorum 1); only stage PENDING for cryptographic `cortex approve`.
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
                    tx.commit().map_err(|e| e.to_string())?;
                    (existing, promo_ts, false)
                } else {
                    if lock_floor > 1 {
                        return Err(format!(
                            "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {lock_floor} > 1 but `_genesis/maintainers.toml` is absent"
                        ));
                    }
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
            if e.contains("POLICY_TAMPER_DETECTED") {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else {
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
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
    let policy_lock_opt = match verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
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
    let scope = node_scope_for_adr_governance(&existing);
    let lock_floor = policy_lock_opt
        .as_ref()
        .map(|l| effective_quorum_floor(&l.effective_controls, scope.is_high_risk))
        .unwrap_or(1);
    if let Some(reg) = reg_opt.as_ref() {
        let eff = reg.evaluate_effective_policy(&scope.as_target(), lock_floor, &now_iso);
        if let Some(unsat) = eff.unsatisfiable_reason {
            eprintln!("POLICY_TAMPER_DETECTED: {unsat}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        return stage_pending_adr_revoke(
            &engine,
            &existing,
            &mut_id,
            &reason,
            &rev_ts,
            eff.effective_min_quorum,
            emit_json,
        );
    }
    if lock_floor > 1 {
        eprintln!(
            "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {lock_floor} > 1 but `_genesis/maintainers.toml` is absent"
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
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

/// Sign and record a domain-separated Git ADR veto (`cortex-adr-veto-v1`) on a staged or explicit
/// ADR Markdown file (`ADR-0004`).
///
/// Fails closed (`EXIT 78`) unless `_genesis/maintainers.toml` is present and valid,
/// `policy.lock.json` verifies intact, `signer` is active at trusted UTC `now_iso`, `signer` is
/// scope-eligible and holds a role in `effective_veto_roles` for every target ADR, and the
/// generated signature verifies against `signer`'s registered public key.
#[allow(clippy::too_many_arguments)]
pub fn cmd_adr_veto(
    target: Option<PathBuf>,
    staged: bool,
    signer: String,
    sign_key: PathBuf,
    reason: Option<String>,
    workspace: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    if let Err(msg) = crate::ipc::peer_process::ensure_human_non_subagent_process("cortex adr veto")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if staged == target.is_some() {
        eprintln!(
            "cortex adr veto requires exactly one of `<ADR_FILE>` or `--staged`"
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let signer_trimmed = signer.trim();
    if signer_trimmed.is_empty() {
        eprintln!("cortex adr veto requires a non-empty `--signer <MAINTAINER_ID>`");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let policy_lock_opt = match verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let reg = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(Some(r)) => r,
        Ok(None) => {
            eprintln!(
                "POLICY_TAMPER_DETECTED: `cortex adr veto` requires `_genesis/maintainers.toml` with active veto_roles"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Err(e) => {
            eprintln!("POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let now_iso = monotonic_iso8601_utc();
    let Some(maint) = reg.maintainers.iter().find(|m| m.id == signer_trimmed) else {
        eprintln!(
            "POLICY_TAMPER_DETECTED: unknown maintainer `{signer_trimmed}` in `_genesis/maintainers.toml`"
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    };
    if !maint.is_active_at(&now_iso) {
        eprintln!(
            "POLICY_TAMPER_DETECTED: maintainer `{signer_trimmed}` is revoked at `{now_iso}`"
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let rel_targets: Vec<PathBuf> = if staged {
        match collect_staged_md_files(&ws, "cortex adr veto --staged") {
            Ok(list) => list.into_iter().map(PathBuf::from).collect(),
            Err(e) => {
                eprintln!("cortex adr veto aborted: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    } else {
        let target_path = target.expect("target verified Some");
        match resolve_workspace_relative_md_path(&ws, &target_path) {
            Ok(rel) => vec![rel],
            Err(e) => {
                eprintln!("cortex adr veto aborted: {e}");
                return if e.kind() == io::ErrorKind::PermissionDenied {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                };
            }
        }
    };

    // Pre-validate policy eligibility AND verify generated veto signature for EVERY target
    // BEFORE mutating any file on disk.
    let mut prepared: Vec<(PathBuf, String, String, String, String)> =
        Vec::with_capacity(rel_targets.len());
    for rel_path in rel_targets {
        let Some(rel_str) = rel_path.to_str() else {
            eprintln!("cortex adr veto: non-UTF-8 ADR path");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        if let Err(e) = verify_safe_relative_md_path(rel_str) {
            eprintln!("cortex adr veto aborted: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        let raw = match read_regular_file_nofollow(&ws, &rel_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cortex adr veto failed reading `{rel_str}`: {e}");
                return if e.kind() == io::ErrorKind::PermissionDenied {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                };
            }
        };
        let parsed = match parse_markdown_adr(&raw) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("cortex adr veto failed parsing `{rel_str}`: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        let frontmatter_globs = if !parsed.frontmatter.path_globs.is_empty() {
            parsed.frontmatter.path_globs.clone()
        } else {
            parsed
                .raw_frontmatter_yaml
                .as_deref()
                .map(extract_path_globs_from_text)
                .unwrap_or_default()
        };
        let is_constitutional =
            parsed.frontmatter.epistemic_status == Some(EpistemicStatus::Constitutional);
        let is_high_risk = parsed
            .frontmatter
            .reversibility
            .unwrap_or(Reversibility::OneWayDoor)
            == Reversibility::OneWayDoor
            || is_constitutional;
        let lock_floor = policy_lock_opt
            .as_ref()
            .map(|l| effective_quorum_floor(&l.effective_controls, is_high_risk))
            .unwrap_or(1);
        let eff = reg.evaluate_effective_policy(
            &DecisionScopeTarget {
                path_globs: &frontmatter_globs,
                risk_tags: &parsed.frontmatter.risk_tags,
                is_high_risk,
                is_constitutional,
            },
            lock_floor,
            &now_iso,
        );
        if !eff.eligible_maintainer_ids.contains(signer_trimmed) {
            eprintln!(
                "POLICY_TAMPER_DETECTED: maintainer `{signer_trimmed}` scopes do not cover target ADR `{rel_str}`"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        if !eff.eligible_vetoer_ids.contains(signer_trimmed) {
            let allowed_roles: Vec<&str> = eff.veto_roles.iter().map(String::as_str).collect();
            eprintln!(
                "POLICY_TAMPER_DETECTED: maintainer `{signer_trimmed}` (role `{}`) is not in effective_veto_roles [{}] for `{rel_str}`",
                maint.role,
                allowed_roles.join(", ")
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }

        let (vetoed_doc, uid, body_hash, sig) = match veto_markdown_document(
            &raw,
            rel_str,
            &now_iso,
            signer_trimmed,
            &sign_key,
            reason.as_deref(),
        ) {
            Ok(tuple) => tuple,
            Err(e) => {
                eprintln!("cortex adr veto signing failed for `{rel_str}`: {e}");
                return if e.kind() == io::ErrorKind::PermissionDenied {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                };
            }
        };
        let post_parsed = match parse_markdown_adr(&vetoed_doc) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("cortex adr veto post-parse failed for `{rel_str}`: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        let bound = adr_frontmatter_signing_digest(&post_parsed.frontmatter, &body_hash);
        if verify_adr_veto_sshsig(&reg, &uid, &bound, &sig, Some(signer_trimmed), &now_iso)
            .as_deref()
            != Some(signer_trimmed)
        {
            eprintln!(
                "POLICY_TAMPER_DETECTED: `--sign-key` does not match registered pubkey for maintainer `{signer_trimmed}`"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        let rel_owned = rel_str.to_string();
        prepared.push((rel_path, rel_owned, uid, body_hash, vetoed_doc));
    }

    let mut summary_items = Vec::with_capacity(prepared.len());
    for (rel_path, rel_str, uid, body_hash, vetoed_doc) in prepared {
        if let Err(e) = write_regular_file_atomic_nofollow(&ws, &rel_path, &vetoed_doc) {
            eprintln!("cortex adr veto failed writing `{rel_str}`: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        if staged && let Err(e) = git_add_relative_path(&ws, &rel_str) {
            eprintln!("cortex adr veto failed staging `{rel_str}`: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        summary_items.push(json!({
            "relative_path": rel_str,
            "uid": uid,
            "body_blake3": body_hash,
            "signer": signer_trimmed,
            "decision": "veto",
            "reason": reason,
        }));
    }

    if emit_json {
        println!(
            "{}",
            json!({
                "ok": true,
                "decision": "veto",
                "signer": signer_trimmed,
                "vetoed": summary_items,
            })
        );
    } else {
        println!(
            "cortex adr veto: recorded domain-separated veto by `{}` on {} ADR file(s)",
            signer_trimmed,
            summary_items.len()
        );
    }
    ExitCode::from(EXIT_OK)
}

fn node_scope_for_adr_governance(node: &NodeRecord) -> OwnedDecisionScopeTarget {
    let mut scope = OwnedDecisionScopeTarget::from_node(node);
    if node.node_type == NodeType::Axiom {
        scope.is_constitutional = true;
        scope.is_high_risk = true;
    }
    scope
}

fn build_supersede_union_scope_target(
    by_node: &NodeRecord,
    old_node: &NodeRecord,
    file_globs: &[String],
    file_risk_tags: &[String],
    file_is_high_risk: bool,
    file_is_constitutional: bool,
) -> OwnedDecisionScopeTarget {
    let by_scope = node_scope_for_adr_governance(by_node);
    let old_scope = node_scope_for_adr_governance(old_node);

    // If EITHER `by_node` OR `old_node` is unscoped (empty `path_globs`), keep `combined_globs`
    // empty so repo-wide/global maintainer scope and all path-scoped policies are enforced.
    let mut combined_globs = Vec::new();
    if !by_scope.path_globs.is_empty() && !old_scope.path_globs.is_empty() {
        for g in by_scope
            .path_globs
            .iter()
            .chain(old_scope.path_globs.iter())
            .chain(file_globs.iter())
        {
            let t = g.trim();
            if !t.is_empty() && !combined_globs.iter().any(|existing: &String| existing == t) {
                combined_globs.push(t.to_string());
            }
        }
    }

    let mut combined_risk_tags = Vec::new();
    for tag in by_scope
        .risk_tags
        .iter()
        .chain(old_scope.risk_tags.iter())
        .chain(file_risk_tags.iter())
    {
        let t = tag.trim();
        if !t.is_empty()
            && !combined_risk_tags
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(t))
        {
            combined_risk_tags.push(t.to_string());
        }
    }

    let is_constitutional =
        by_scope.is_constitutional || old_scope.is_constitutional || file_is_constitutional;
    let is_high_risk =
        by_scope.is_high_risk || old_scope.is_high_risk || is_constitutional || file_is_high_risk;

    OwnedDecisionScopeTarget {
        path_globs: combined_globs,
        risk_tags: combined_risk_tags,
        is_high_risk,
        is_constitutional,
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_file_authorizes_supersede(
    raw: &str,
    expected_uid: &str,
    by_node: &NodeRecord,
    old_node: &NodeRecord,
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
) -> Result<bool, String> {
    let parsed = parse_markdown_adr(raw)?;
    let Some(stamp_hex) = parsed
        .frontmatter
        .stamped_blake3
        .as_deref()
        .or(parsed.frontmatter.cortex_stamp.as_deref())
        .map(str::trim)
        .filter(|s| s.len() == 64)
    else {
        return Ok(false);
    };
    let stamp_lower = stamp_hex.to_ascii_lowercase();
    let (_, raw_body_after_fm) = split_markdown_frontmatter(raw);
    let trimmed_start = raw_body_after_fm.trim_start_matches(['\r', '\n']);
    let trimmed_nl = trimmed_start.trim_end_matches(['\r', '\n']);
    let h_start = blake3::hash(trimmed_start.as_bytes()).to_hex().to_string();
    let h_nl = blake3::hash(trimmed_nl.as_bytes()).to_hex().to_string();
    let h_parsed = blake3::hash(parsed.body.trim().as_bytes())
        .to_hex()
        .to_string();
    if !constant_time_eq(h_start.as_bytes(), stamp_lower.as_bytes())
        && !constant_time_eq(h_nl.as_bytes(), stamp_lower.as_bytes())
        && !constant_time_eq(h_parsed.as_bytes(), stamp_lower.as_bytes())
    {
        return Ok(false);
    }
    let file_globs = if !parsed.frontmatter.path_globs.is_empty() {
        parsed.frontmatter.path_globs.clone()
    } else {
        parsed
            .raw_frontmatter_yaml
            .as_deref()
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let file_is_constitutional =
        parsed.frontmatter.epistemic_status == Some(EpistemicStatus::Constitutional)
            || parsed.frontmatter.node_type == Some(NodeType::Axiom);
    let file_is_high_risk = parsed.frontmatter.reversibility == Some(Reversibility::OneWayDoor)
        || file_is_constitutional;
    let union_scope = build_supersede_union_scope_target(
        by_node,
        old_node,
        &file_globs,
        &parsed.frontmatter.risk_tags,
        file_is_high_risk,
        file_is_constitutional,
    );
    let lock_floor = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, union_scope.is_high_risk))
        .unwrap_or(1);
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp_lower);
    let target = union_scope.as_target();
    let audit = verify_adr_signatures_against_policy(
        reg,
        expected_uid,
        &bound,
        parsed.frontmatter.cortex_sig.as_deref(),
        parsed.frontmatter.cortex_signer.as_deref(),
        &parsed.frontmatter.cortex_sigs,
        &target,
        lock_floor,
        now_iso,
    );
    if audit.verdict.is_vetoed() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: {}",
            audit.verdict.reason().unwrap_or("ADR vetoed by maintainer")
        ));
    }
    Ok(audit.verdict.is_approved())
}

/// Record an ADR supersession (`by_uid` supersedes `old_uid`, `DF-08`):
/// - When `file` is supplied, idempotently updates `supersedes:` in the new ADR's YAML frontmatter
///   (and optionally co-signs it if `sign_key` is provided).
/// - When `explicit_db` is supplied or `file` is omitted, writes the `EdgeRelation::Supersedes`
///   edge in SQLite via `sync_supersedes_edges_idempotent`, enforcing `/dev/tty` human presence,
///   `policy.lock.json`, and uniform `_genesis/maintainers.toml` cryptographic signature rules.
#[allow(clippy::too_many_arguments)]
pub fn cmd_adr_supersede(
    old_uid: String,
    by_uid: String,
    file: Option<PathBuf>,
    signer: Option<String>,
    sign_key: Option<PathBuf>,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    emit_json: bool,
) -> ExitCode {
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex adr supersede")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let old_trimmed = old_uid.trim();
    let by_trimmed = by_uid.trim();
    if old_trimmed.is_empty() || by_trimmed.is_empty() {
        eprintln!("cortex adr supersede: both `<OLD_UID>` and `--by <NEW_UID>` must be non-empty");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    if old_trimmed == by_trimmed {
        eprintln!("cortex adr supersede: ADR `{by_trimmed}` cannot supersede itself");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let ws = match resolve_workspace_or_cwd(workspace) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let policy_lock_opt = match verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let reg_opt = match MaintainersRegistry::load_from_workspace_nofollow(&ws) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };

    let now_iso = monotonic_iso8601_utc();
    if let Err(msg) = ensure_registry_has_active_maintainers(reg_opt.as_ref(), &now_iso) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let mut file_updated = false;
    let mut updated_file_rel: Option<String> = None;
    let mut updated_file_raw: Option<String> = None;

    if let Some(ref file_path) = file {
        let rel_path = match resolve_workspace_relative_md_path(&ws, file_path) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("cortex adr supersede aborted: {e}");
                return if e.kind() == io::ErrorKind::PermissionDenied {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                };
            }
        };
        let rel_str = rel_path.to_string_lossy().into_owned();
        let raw = match read_regular_file_nofollow(&ws, &rel_path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("cortex adr supersede failed reading `{rel_str}`: {e}");
                return if e.kind() == io::ErrorKind::PermissionDenied {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                };
            }
        };
        let parsed = match parse_markdown_adr(&raw) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("cortex adr supersede failed parsing `{rel_str}`: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        if let Some(fm_uid) = parsed
            .frontmatter
            .uid
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && fm_uid != by_trimmed
        {
            eprintln!(
                "cortex adr supersede: file `{rel_str}` declares `uid: {fm_uid}`, expected `--by {by_trimmed}`"
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }

        let (mut next_raw, changed) = match update_adr_supersedes_frontmatter(&raw, old_trimmed) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("cortex adr supersede failed updating frontmatter: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        };
        let mut wrote = changed;
        if sign_key.is_some() {
            match stamp_markdown_document_with_sig(
                &next_raw,
                &rel_str,
                &now_iso,
                signer.as_deref(),
                sign_key.as_deref(),
            ) {
                Ok((signed, _, _)) => {
                    next_raw = signed;
                    wrote = true;
                }
                Err(e) => {
                    eprintln!("cortex adr supersede signing failed: {e}");
                    return if e.kind() == io::ErrorKind::PermissionDenied {
                        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                    } else {
                        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                    };
                }
            }
        }
        if wrote
            && let Err(e) = write_regular_file_atomic_nofollow(&ws, &rel_path, &next_raw)
        {
            eprintln!("cortex adr supersede failed writing `{rel_str}`: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        file_updated = wrote;
        updated_file_rel = Some(rel_str);
        updated_file_raw = Some(next_raw);
    }

    let mut edges_inserted = 0usize;
    let should_sync_db = explicit_db.is_some() || file.is_none();
    if should_sync_db {
        if let Err(msg) = verify_human_tty_presence_for_db(
            "cortex adr supersede",
            &format!("{by_trimmed}->{old_trimmed}"),
            explicit_db.as_deref(),
            false,
        ) {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        let engine = match open_local_cli_engine(explicit_db) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let conn = match engine.cortex_pool().acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cortex adr supersede db error: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let Some(by_node) = cortex_core::db::get_node_by_uid(&conn, by_trimmed)
            .ok()
            .flatten()
        else {
            eprintln!("cortex adr supersede: superseding ADR `{by_trimmed}` not found in SQLite");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        let Some(old_node) = cortex_core::db::get_node_by_uid(&conn, old_trimmed)
            .ok()
            .flatten()
        else {
            eprintln!("cortex adr supersede: superseded ADR `{old_trimmed}` not found in SQLite");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };
        if let Err(msg) = ensure_target_within_workspace(&ws, &by_node.namespace) {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        if let Err(msg) = ensure_target_within_workspace(&ws, &old_node.namespace) {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        if by_node.namespace != old_node.namespace {
            eprintln!(
                "NAMESPACE_BOLA_DENIED: `{by_trimmed}` and `{old_trimmed}` belong to different namespaces"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        if !matches!(
            by_node.epistemic_status,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        ) || by_node.stage_status != StageStatus::Active
        {
            eprintln!(
                "cortex adr supersede: superseding ADR `{by_trimmed}` must be ACTIVE and HUMAN_VERIFIED/CONSTITUTIONAL"
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }

        let (file_globs, file_risk_tags, file_is_high_risk, file_is_constitutional) =
            if let Some(ref raw_md) = updated_file_raw
                && let Ok(parsed_file) = parse_markdown_adr(raw_md)
            {
                let fg = if !parsed_file.frontmatter.path_globs.is_empty() {
                    parsed_file.frontmatter.path_globs
                } else {
                    parsed_file
                        .raw_frontmatter_yaml
                        .as_deref()
                        .map(extract_path_globs_from_text)
                        .unwrap_or_default()
                };
                let fc = parsed_file.frontmatter.epistemic_status
                    == Some(EpistemicStatus::Constitutional)
                    || parsed_file.frontmatter.node_type == Some(NodeType::Axiom);
                let fh = parsed_file.frontmatter.reversibility
                    == Some(Reversibility::OneWayDoor)
                    || fc;
                (fg, parsed_file.frontmatter.risk_tags, fh, fc)
            } else {
                (Vec::new(), Vec::new(), false, false)
            };
        let union_scope = build_supersede_union_scope_target(
            &by_node,
            &old_node,
            &file_globs,
            &file_risk_tags,
            file_is_high_risk,
            file_is_constitutional,
        );
        let lock_floor = policy_lock_opt
            .as_ref()
            .map(|l| effective_quorum_floor(&l.effective_controls, union_scope.is_high_risk))
            .unwrap_or(1);

        if let Some(reg) = reg_opt.as_ref() {
            // Uniform quorum-1 closure (`ADR-0004`): when `_genesis/maintainers.toml` exists,
            // unsigned `/dev/tty` NEVER authorizes a SQLite `SUPERSEDES` edge without verified
            // cryptographic maintainer signature(s) satisfying effective policy!
            let mut authorized = false;
            if let Some(ref raw_md) = updated_file_raw {
                match verify_file_authorizes_supersede(
                    raw_md,
                    by_trimmed,
                    &by_node,
                    &old_node,
                    reg,
                    policy_lock_opt.as_ref(),
                    &now_iso,
                ) {
                    Ok(ok) => authorized = ok,
                    Err(msg) => {
                        eprintln!("{msg}");
                        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                    }
                }
            }
            if !authorized
                && let (Some(s_id), Some(key_path)) = (
                    signer.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    sign_key.as_deref(),
                )
            {
                let digest = blake3::hash(
                    format!("cortex-adr-supersede:{by_trimmed}->{old_trimmed}").as_bytes(),
                )
                .to_hex()
                .to_string();
                let sig = match sign_adr_ssh_keygen(key_path, by_trimmed, &digest) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("cortex adr supersede signing failed: {e}");
                        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                    }
                };
                if let Some(verified_id) =
                    verify_adr_signature(reg, by_trimmed, &digest, &sig, Some(s_id), &now_iso)
                {
                    let target = union_scope.as_target();
                    let verdict = reg.evaluate_decision_signatures(
                        &target,
                        lock_floor,
                        &now_iso,
                        &[verified_id],
                        &[],
                    );
                    authorized = verdict.is_approved();
                }
            }
            if !authorized {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` requires quorum-verified maintainer signature(s) (via signed `--file` or `--signer`/`--sign-key`) to record SQLite `SUPERSEDES` edge"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        } else if lock_floor > 1 {
            eprintln!(
                "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {lock_floor} > 1 but `_genesis/maintainers.toml` is absent"
            );
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }

        let edge_ts = monotonic_iso8601_after(&by_node.valid_from);
        match sync_supersedes_edges_idempotent(
            &conn,
            engine.rcu(),
            &by_node,
            &[old_trimmed.to_string()],
            &edge_ts,
        ) {
            Ok(n) => {
                edges_inserted = n;
                let _ = engine.persist_snapshot();
            }
            Err(e) => {
                eprintln!("cortex adr supersede failed writing edge: {e}");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
        }
    }

    if emit_json {
        println!(
            "{}",
            json!({
                "ok": true,
                "old_uid": old_trimmed,
                "by_uid": by_trimmed,
                "file": updated_file_rel,
                "file_updated": file_updated,
                "edges_inserted": edges_inserted,
            })
        );
    } else {
        println!(
            "cortex adr supersede: {} supersedes {} (file_updated={}, edges_inserted={})",
            by_trimmed, old_trimmed, file_updated, edges_inserted
        );
    }
    ExitCode::from(EXIT_OK)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(format!("{name}_ed25519"));
        let _ = fs::remove_file(&kp);
        let _ = fs::remove_file(kp.with_extension("pub"));
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&kp)
                .status()
                .expect("ssh-keygen")
                .success()
        );
        let pubkey = fs::read_to_string(kp.with_extension("pub"))
            .expect("read pub")
            .trim()
            .to_string();
        (kp, pubkey)
    }

    #[test]
    fn cmd_adr_veto_and_supersede_enforce_rbac_and_idempotency() {
        let tmp = std::env::temp_dir().join(format!("cx-adr-cmd-p2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();

        let (sec_k, sec_pub) = gen_key(&tmp, "sec");
        let (dev_k, dev_pub) = gen_key(&tmp, "dev");
        let adr_rel = PathBuf::from("docs/adr/ADR-0500.md");
        let adr_abs = ws.join(&adr_rel);
        fs::write(
            &adr_abs,
            "---\nuid: ADR-0500\ntitle: Auth Storage\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nStore hashes with Argon2id.\n",
        )
        .unwrap();

        // 1. Without `_genesis/maintainers.toml`, `cmd_adr_veto` fails closed (EXIT 78).
        assert_eq!(
            cmd_adr_veto(
                Some(adr_rel.clone()),
                false,
                "alice-sec".to_string(),
                sec_k.clone(),
                Some("No registry".to_string()),
                Some(ws.clone()),
                true,
            ),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );

        // 2. Seed `_genesis/maintainers.toml` where only `security` holds veto_roles.
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "\
[[maintainers]]
id = \"alice-sec\"
role = \"security\"
pubkey = \"{sec_pub}\"
scopes = [\"crates/auth/**\"]

[[maintainers]]
id = \"dev-ui\"
role = \"frontend\"
pubkey = \"{dev_pub}\"

[[approval_policies]]
name = \"auth-boundary\"
path_globs = [\"crates/auth/**\"]
veto_roles = [\"security\"]
"
            ),
        )
        .unwrap();

        // Non-veto role (`dev-ui`) MUST fail closed!
        assert_eq!(
            cmd_adr_veto(
                Some(adr_rel.clone()),
                false,
                "dev-ui".to_string(),
                dev_k.clone(),
                Some("Not authorized".to_string()),
                Some(ws.clone()),
                true,
            ),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );

        // Mismatched key for `alice-sec` MUST fail closed BEFORE modifying disk!
        assert_eq!(
            cmd_adr_veto(
                Some(adr_rel.clone()),
                false,
                "alice-sec".to_string(),
                dev_k.clone(),
                Some("Wrong key".to_string()),
                Some(ws.clone()),
                true,
            ),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );

        // Authorized `alice-sec` with matching key succeeds and writes domain-separated veto!
        assert_eq!(
            cmd_adr_veto(
                Some(adr_rel.clone()),
                false,
                "alice-sec".to_string(),
                sec_k.clone(),
                Some("Needs salt rotation".to_string()),
                Some(ws.clone()),
                true,
            ),
            ExitCode::from(EXIT_OK)
        );
        let parsed_after_veto =
            parse_markdown_adr(&fs::read_to_string(&adr_abs).unwrap()).expect("parse vetoed");
        assert!(parsed_after_veto.frontmatter.cortex_sigs.iter().any(|e| {
            e.signer == "alice-sec"
                && e.decision == cortex_core::SignatureDecision::Veto
                && e.reason.as_deref() == Some("Needs salt rotation")
        }));

        // 3. `cmd_adr_supersede` updates `supersedes:` idempotently in file and rejects self-supersession!
        assert_eq!(
            cmd_adr_supersede(
                "ADR-0500".to_string(),
                "ADR-0500".to_string(),
                Some(adr_rel.clone()),
                None,
                None,
                Some(ws.clone()),
                None,
                true,
            ),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        assert_eq!(
            cmd_adr_supersede(
                "ADR-0100".to_string(),
                "ADR-0500".to_string(),
                Some(adr_rel.clone()),
                None,
                None,
                Some(ws.clone()),
                None,
                true,
            ),
            ExitCode::from(EXIT_OK)
        );
        let parsed_sup =
            parse_markdown_adr(&fs::read_to_string(&adr_abs).unwrap()).expect("parse superseded");
        assert_eq!(parsed_sup.frontmatter.supersedes, vec!["ADR-0100".to_string()]);
        // Adding a new `supersedes:` entry clears stale signatures so callers must re-sign!
        assert!(parsed_sup.frontmatter.cortex_sigs.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}
