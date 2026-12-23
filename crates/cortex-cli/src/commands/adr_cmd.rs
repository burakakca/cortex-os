//! Team ADR governance commands (`cortex adr stamp|adopt|revoke`) with `O_NOFOLLOW`,
//! optional `SSHSIG` / test-ring signing, and `/dev/tty` human presence PIN verification (`D2`).

#![forbid(unsafe_code)]

pub use super::adr_sync::{
    sync_and_approve_locally_stamped_adr, sync_and_approve_locally_stamped_adr_with_options,
};

use super::adr_review_card::GovernanceDigestBinding;
use super::adr_stamp_preflight::{preflight_and_lint_staged_adrs, run_stamp_preseal_gate};
use super::adr_sync::sync_and_approve_locally_stamped_adr_from_raw;
use super::common::{
    open_local_cli_engine, resolve_cortex_home_dir, resolve_workspace_namespace,
    resolve_workspace_or_cwd,
};
use super::governance::sig_verify::{OwnedDecisionScopeTarget, MAINTAINER_VETO_SSHSIG_CHANNEL};
use super::governance::{
    append_governance_audit_entry, ensure_registry_has_active_maintainers,
    ensure_target_within_workspace, resolve_events_db_path_for_conn,
};
use crate::adr::{
    collect_staged_md_files, git_add_relative_path, read_regular_file_nofollow,
    resolve_workspace_relative_md_path, split_markdown_frontmatter,
    stamp_markdown_document_with_sig, stamp_verified_adr_batch_with_sig,
    update_adr_supersedes_frontmatter, verify_safe_relative_md_path, veto_markdown_document,
    write_regular_file_atomic_nofollow,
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
    parse_markdown_adr, sign_adr_ssh_keygen,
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

#[cfg(test)]
thread_local! {
    static TEST_AUDIT_EVENTS_DB_OVERRIDE: std::cell::RefCell<Option<Option<PathBuf>>> =
        const { std::cell::RefCell::new(None) };
}

pub(super) fn resolve_audit_events_db_if_available(explicit_db: Option<&Path>) -> Option<PathBuf> {
    if let Some(db) = explicit_db
        && let Some(parent) = db.parent()
        && !parent.as_os_str().is_empty()
    {
        return Some(parent.join("events.sqlite"));
    }
    #[cfg(test)]
    if let Some(overridden) = TEST_AUDIT_EVENTS_DB_OVERRIDE.with(|cell| cell.borrow().clone()) {
        return overridden;
    }
    if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(ch).join("events.sqlite"));
    }
    let home = resolve_cortex_home_dir();
    let default_db = home.join("cortex.sqlite");
    std::fs::symlink_metadata(&default_db)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
        .then(|| home.join("events.sqlite"))
}

pub fn run_adr_cli(adr_args: AdrArgs) -> ExitCode {
    match adr_args.action {
        AdrSubcommand::Stamp {
            staged,
            signer,
            sign_key,
            allow_restamp,
            workspace,
            db,
        } => run_adr_stamp_cli(staged, signer, sign_key, allow_restamp, workspace, db),
        AdrSubcommand::NewId { workspace, json } => {
            super::adr_new_id::run_adr_new_id_cli(workspace, json)
        }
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
            superseded_by,
            workspace,
            db,
            json,
        } => super::adr_supersede_link::run_adr_revoke_cli(
            uid,
            reason,
            superseded_by,
            workspace,
            db,
            json,
        ),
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
        AdrSubcommand::Health {
            strict,
            workspace,
            db,
            json,
        } => super::adr_health_cmd::run_adr_health_cli(strict, workspace, db, json),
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
            db,
            json,
        } => cmd_adr_veto_with_options(AdrVetoOptions {
            target,
            staged,
            signer,
            sign_key,
            reason,
            workspace,
            explicit_db: db,
            emit_json: json,
        }),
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
        AdrSubcommand::Amend {
            old_uid,
            by,
            file,
            reason,
            signer,
            sign_key,
            workspace,
            db,
            json,
        } => super::adr_amend::cmd_adr_amend(
            old_uid, by, file, reason, signer, sign_key, workspace, db, json,
        ),
        AdrSubcommand::Review { uid, reaffirm, contest, resolve_contest, deprecate, co_sign, import_ledger, reason, kind, superseded_by, signer, sign_key, workspace, db, json } =>
            super::adr_review_cmd::cmd_adr_review(super::adr_review_cmd::AdrReviewParams { uid, reaffirm, contest, resolve_contest, deprecate, co_sign, import_ledger, reason, kind, superseded_by, signer, sign_key, workspace, explicit_db: db, emit_json: json, cortex_home_override: None }),
    }
}

fn run_adr_stamp_cli(
    staged: bool,
    signer: Option<String>,
    sign_key: Option<PathBuf>,
    allow_restamp: bool,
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

    // 1. Fail closed (`EXIT 78`) on ANY `policy.lock.json` or `_genesis/maintainers.toml`
    // tamper/parse error BEFORE mutating staged Markdown files or opening SQLite.
    let policy_lock_opt: Option<PolicyLockfile> = match verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let (reg_opt, maint_blake3): (Option<MaintainersRegistry>, Option<[u8; 32]>) =
        match MaintainersRegistry::load_from_workspace_nofollow_with_blake3(&ws) {
            Ok(Some((r, d))) => (Some(r), Some(d)),
            Ok(None) => (None, None),
            Err(e) => {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
    let gov_binding =
        GovernanceDigestBinding::from_loaded(policy_lock_opt.as_ref(), maint_blake3);
    let now_iso = monotonic_iso8601_utc();

    // 2. Preflight & lint staged ADR files (`O_NOFOLLOW`, partial-staging/Git-index parity,
    // `_cortex/adr.lock` quarantine, blocking `lint_local_adr_markdown`, `is_valid_adr_uid`, and
    // intra-batch case-insensitive duplicates) with ZERO DB opens or disk writes.
    let preflight_entries = match preflight_and_lint_staged_adrs(
        &ws,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        &now_iso,
    ) {
        Ok(items) => items,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    let (verified_channel_opt, verified_raw_items) = match run_stamp_preseal_gate(
        &ws,
        explicit_db.as_deref(),
        preflight_entries,
        reg_opt.as_ref(),
        &gov_binding,
        signer.as_deref(),
        sign_key.is_some(),
        allow_restamp,
        &now_iso,
    ) {
        Ok(res) => res,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return code;
        }
    };

    match stamp_verified_adr_batch_with_sig(
        &ws,
        &verified_raw_items,
        &now_iso,
        signer.as_deref(),
        sign_key.as_deref(),
    ) {
        Ok(stamped_docs) => {
            let audit_events_db = resolve_audit_events_db_if_available(explicit_db.as_deref());
            let ws_ns = resolve_workspace_namespace(&ws, None);
            if let Some(verified_channel) = verified_channel_opt {
                let engine = match open_local_cli_engine(explicit_db) {
                    Ok(eng) => eng,
                    Err(e) => {
                        eprintln!("cortex adr stamp --db open failed: {e}");
                        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                    }
                };
                for entry in &stamped_docs {
                    let md_full_path = ws.join(&entry.item.relative_path);
                    if let Err(e) = sync_and_approve_locally_stamped_adr_from_raw(
                        &engine,
                        &md_full_path,
                        &entry.rendered_doc,
                        &entry.item.uid,
                        &ws_ns,
                        &now_iso,
                        &verified_channel,
                        reg_opt.as_ref(),
                        policy_lock_opt.as_ref(),
                        allow_restamp,
                    ) {
                        eprintln!("cortex adr stamp --db sync failed for {}: {e}", entry.item.uid);
                        return if e.contains("POLICY_TAMPER_DETECTED") {
                            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                        } else {
                            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
                        };
                    }
                }
                let _ = engine.persist_snapshot();
            }
            let actor = signer.as_deref().unwrap_or("local_human_cli");
            for entry in &stamped_docs {
                if let Err(e) = append_governance_audit_entry(
                    audit_events_db.as_deref(),
                    actor,
                    "ADR_STAMP",
                    Some(&entry.item.uid),
                    &ws_ns,
                    json!({
                        "relative_path": entry.item.relative_path,
                        "body_blake3": entry.item.body_blake3,
                        "signed": sign_key.is_some(),
                    }),
                    &now_iso,
                ) {
                    eprintln!("{e}");
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }
            if allow_restamp {
                let uids: Vec<String> = stamped_docs.iter().map(|d| d.item.uid.clone()).collect();
                super::adr_review_helpers::warn_if_restamped_uids_in_ledger(&ws, &uids);
            }
            println!(
                "cortex adr stamp --staged: stamped {} ADR file(s)",
                stamped_docs.len()
            );
            ExitCode::from(EXIT_OK)
        }
        Err(e) => {
            eprintln!("cortex adr stamp --staged aborted: {e}");
            if e.kind() == io::ErrorKind::PermissionDenied
                || e.to_string().contains("POLICY_TAMPER_DETECTED")
            {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else {
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
            }
        }
    }
}

pub(super) fn resolve_uid_or_md_path(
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
        let ch = super::common::try_resolve_cortex_home_dir().ok();
        let res = engine
            .sync_markdown_file_with_home(&md_path, ns, now_iso, ch.as_deref())
            .map_err(|e| format!("failed syncing ADR {}: {e}", md_path.display()))?;
        return Ok(res.node.uid);
    }
    Ok(raw_spec.trim().to_string())
}

pub(super) fn lookup_ws_node_or_bola(
    conn: &rusqlite::Connection,
    ws: &Path,
    ns: &str,
    uid: &str,
) -> Result<Option<NodeRecord>, String> {
    if let Some(rec) =
        cortex_core::db::get_node_by_namespace_and_uid(conn, ns, uid).map_err(|e| e.to_string())?
    {
        ensure_target_within_workspace(ws, &rec.namespace)?;
        return Ok(Some(rec));
    }
    if let Some(foreign) = cortex_core::db::get_node_by_uid(conn, uid).map_err(|e| e.to_string())? {
        ensure_target_within_workspace(ws, &foreign.namespace)?;
    }
    Ok(None)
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
    if let Ok(c) = engine.cortex_pool().acquire()
        && let Err(msg) = lookup_ws_node_or_bola(&c, &ws, &ns, &target_uid)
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
            let existing = cortex_core::db::get_node_by_namespace_and_uid(&tx, &ns, &target_uid)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| format!("ADR node '{target_uid}' not found in namespace '{ns}'"))?;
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
                    let eff = reg.evaluate_effective_policy(&scope.as_target(), lock_floor, &now_iso);
                    if let Some(unsat) = eff.unsatisfiable_reason {
                        return Err(format!("POLICY_TAMPER_DETECTED: {unsat}"));
                    }
                    // Uniform quorum-1 closure (`ADR-0004`): stage PENDING only.
                    cortex_core::db::nodes::request_hitl_mutation_for_namespace(
                        &tx, &mut_id, &existing.namespace, &existing.uid, existing.rev_seq,
                        HitlAction::PromoteTeachRule, "local_human_adr_adopt",
                        "Adopted external ADR via `cortex adr adopt`", &promo_ts,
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
                    cortex_core::db::nodes::request_hitl_mutation_for_namespace(
                        &tx, &mut_id, &existing.namespace, &existing.uid, existing.rev_seq,
                        HitlAction::PromoteTeachRule, "local_human_adr_adopt",
                        "Adopted external ADR via `cortex adr adopt`", &promo_ts,
                    )
                    .map_err(|e| e.to_string())?;
                    let _ = record_hitl_approval(
                        &tx, &mut_id, "local_human_tty", &verified_channel, None, &promo_ts,
                    )
                    .map_err(|e| e.to_string())?;
                    let changed = cortex_core::db::approve_hitl_mutation(&tx, &mut_id, &promo_ts)
                        .map_err(|e| e.to_string())?;
                    if changed != 1 {
                        return Err(format!("approve_hitl_mutation affected {changed} rows"));
                    }
                    let rows = tx
                        .execute(
                            "UPDATE nodes SET epistemic_status = 'HUMAN_VERIFIED', sensitivity = ?2, valid_from = ?3, change_reason = 'adr_adopted_by_human', updated_at = ?3 WHERE namespace = ?5 AND uid = ?1 AND rev_seq = ?4 AND epistemic_status = 'PROVISIONAL'",
                            rusqlite::params![target_uid, target_sens.as_str(), promo_ts, existing.rev_seq, existing.namespace],
                        )
                        .map_err(|e| e.to_string())?;
                    if rows != 1 {
                        return Err(format!("adopt UPDATE affected {rows} rows"));
                    }
                    let updated = cortex_core::db::get_node_by_namespace_and_uid(&tx, &existing.namespace, &target_uid)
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
            let events_db = engine
                .cortex_pool()
                .acquire()
                .ok()
                .and_then(|c| resolve_events_db_path_for_conn(&c));
            let _ = engine.persist_snapshot();
            if let Err(e) = append_governance_audit_entry(
                events_db.as_deref(),
                "local_human_adr_adopt",
                "ADR_ADOPT",
                Some(&rec.uid),
                &rec.namespace,
                json!({
                    "epistemic_status": rec.epistemic_status.as_str(),
                    "sensitivity": rec.sensitivity.as_str(),
                    "verification_channel": verified_channel,
                }),
                &now_iso,
            ) {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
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

/// Options for [`cmd_adr_veto_with_options`] including optional explicit SQLite DB propagation (`H8`).
#[derive(Debug, Clone)]
pub struct AdrVetoOptions {
    pub target: Option<PathBuf>,
    pub staged: bool,
    pub signer: String,
    pub sign_key: PathBuf,
    pub reason: Option<String>,
    pub workspace: Option<PathBuf>,
    pub explicit_db: Option<PathBuf>,
    pub emit_json: bool,
}

fn propagate_adr_veto_to_sqlite(
    engine: &CortexEngine,
    ws: &Path,
    ns: &str,
    uid: &str,
    signer: &str,
    sig: &str,
    reason: Option<&str>,
) -> Result<bool, String> {
    let mut conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
    let Some(existing) =
        cortex_core::db::get_node_by_namespace_and_uid(&conn, ns, uid).map_err(|e| e.to_string())?
    else {
        return Ok(false);
    };
    ensure_target_within_workspace(ws, &existing.namespace)?;
    if existing.epistemic_status == EpistemicStatus::Provisional
        && existing.stage_status == StageStatus::Deprecated
    {
        return Ok(false);
    }
    let demote_ts = monotonic_iso8601_after(&existing.valid_from);
    let change_reason = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|r| format!("adr_vetoed_by_{signer}: {r}"))
        .unwrap_or_else(|| format!("adr_vetoed_by_{signer}"));
    let updated = {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if existing.epistemic_status == EpistemicStatus::HumanVerified {
            let demote_mut_id = format!("HITL-VETO-DEMOTE-{}", short_nonce_hex());
            cortex_core::db::nodes::request_hitl_mutation_for_namespace(
                &tx, &demote_mut_id, &existing.namespace, &existing.uid, existing.rev_seq,
                HitlAction::Demote, signer, &change_reason, &demote_ts,
            ).map_err(|e| e.to_string())?;
            let _ = record_hitl_approval(&tx, &demote_mut_id, signer, MAINTAINER_VETO_SSHSIG_CHANNEL, Some(sig), &demote_ts).map_err(|e| e.to_string())?;
            cortex_core::db::approve_hitl_mutation(&tx, &demote_mut_id, &demote_ts).map_err(|e| e.to_string())?;
        }
        if existing.stage_status == StageStatus::Active {
            let depr_mut_id = format!("HITL-VETO-DEPR-{}", short_nonce_hex());
            cortex_core::db::nodes::request_hitl_mutation_for_namespace(
                &tx, &depr_mut_id, &existing.namespace, &existing.uid, existing.rev_seq,
                HitlAction::Deprecate, signer, &change_reason, &demote_ts,
            ).map_err(|e| e.to_string())?;
            let _ = record_hitl_approval(&tx, &depr_mut_id, signer, MAINTAINER_VETO_SSHSIG_CHANNEL, Some(sig), &demote_ts).map_err(|e| e.to_string())?;
            cortex_core::db::approve_hitl_mutation(&tx, &depr_mut_id, &demote_ts).map_err(|e| e.to_string())?;
        }
        tx.execute(
            "UPDATE nodes SET epistemic_status = 'PROVISIONAL', stage_status = 'DEPRECATED', valid_from = ?2, change_reason = ?3, updated_at = ?2 WHERE namespace = ?5 AND uid = ?1 AND rev_seq = ?4",
            rusqlite::params![existing.uid, demote_ts, change_reason, existing.rev_seq, existing.namespace],
        )
        .map_err(|e| e.to_string())?;
        cortex_core::db::adr_epistemic_ops::soft_deprecate_amendments_for_node_in_tx(
            &tx,
            &existing.namespace,
            &existing.uid,
            &demote_ts,
            &change_reason,
        )
        .map_err(|e| e.to_string())?;
        let _ = cortex_core::db::adr_epistemic_ops::set_adr_revocation_kind_if_unset_in_tx(
            &tx, &existing.namespace, &existing.uid, "vetoed_security", &demote_ts,
        );
        let updated = cortex_core::db::get_node_by_namespace_and_uid(&tx, &existing.namespace, &existing.uid)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("vetoed ADR `{uid}` vanished after downgrade"))?;
        tx.commit().map_err(|e| e.to_string())?;
        updated
    };
    let _ = engine.rcu().mark_deprecated_in_namespace(
        Some(&conn), &updated.namespace, &updated.uid, updated.rowid_id, updated.wal_seq.max(0) as u64, &demote_ts,
    );
    Ok(true)
}

pub(super) fn notify_running_daemon_wal_sync(ws: &Path) {
    if tokio::runtime::Handle::try_current().is_ok() {
        return;
    }
    let sock = crate::ipc::resolve_default_socket_path();
    if !std::fs::symlink_metadata(&sock).is_ok_and(|m| !m.file_type().is_symlink()) {
        return;
    }
    if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
        let opts = crate::ipc::ClientConnectOptions {
            socket_path: sock,
            workspace_dir: ws.to_path_buf(),
            requested_egress_mode: None,
            local_endpoint_verified: false,
            origin_trace_id: None,
            timeout: std::time::Duration::from_millis(750),
        };
        rt.block_on(async {
            if let Ok(mut client) = crate::ipc::IpcClient::connect(&opts).await {
                let _ = client.status().await;
            }
        });
    }
}

/// Sign and record a domain-separated Git ADR veto (`cortex-adr-veto-v1`) on a staged or explicit
/// ADR Markdown file (`ADR-0004`, `H8`), immediately propagating downgrade to `cortex.sqlite`.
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
    cmd_adr_veto_with_options(AdrVetoOptions {
        target,
        staged,
        signer,
        sign_key,
        reason,
        workspace,
        explicit_db: None,
        emit_json,
    })
}

pub fn cmd_adr_veto_with_options(opts: AdrVetoOptions) -> ExitCode {
    let AdrVetoOptions {
        target,
        staged,
        signer,
        sign_key,
        reason,
        workspace,
        explicit_db,
        emit_json,
    } = opts;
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
    let mut prepared: Vec<(PathBuf, String, String, String, String, String)> =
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
            parsed.frontmatter.epistemic_status == Some(EpistemicStatus::Constitutional)
                || parsed.frontmatter.node_type == Some(NodeType::Axiom);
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
        prepared.push((rel_path, rel_owned, uid, body_hash, sig, vetoed_doc));
    }

    // `H8`: Immediately propagate `cortex adr veto` downgrade to `cortex.sqlite` (fail closed!).
    let db_to_propagate: Option<PathBuf> = if let Some(ref p) = explicit_db {
        if std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink()) {
            eprintln!("POLICY_TAMPER_DETECTED: refusing symlinked db `{}`", p.display());
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        Some(p.clone())
    } else {
        let default_db = resolve_cortex_home_dir().join("cortex.sqlite");
        match std::fs::symlink_metadata(&default_db) {
            Ok(m) if m.file_type().is_symlink() => {
                eprintln!("POLICY_TAMPER_DETECTED: refusing symlinked default db `{}`", default_db.display());
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            Ok(m) if m.file_type().is_file() => Some(default_db),
            _ => None,
        }
    };
    let engine_opt = match db_to_propagate.as_ref() {
        Some(p) => match open_local_cli_engine(Some(p.clone())) {
            Ok(eng) => Some(eng),
            Err(e) => {
                eprintln!("cortex adr veto failed opening SQLite `{}`: {e}", p.display());
                return if e.contains("POLICY_TAMPER_DETECTED") {
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                } else {
                    ExitCode::from(CanonicalExitCode::SandboxUnavailable)
                };
            }
        },
        None => None,
    };
    let audit_events_db = resolve_audit_events_db_if_available(explicit_db.as_deref());
    let ws_ns = resolve_workspace_namespace(&ws, None);

    let mut summary_items = Vec::with_capacity(prepared.len());
    let mut sqlite_downgraded_any = false;
    for (rel_path, rel_str, uid, body_hash, sig, vetoed_doc) in prepared {
        if let Err(e) = write_regular_file_atomic_nofollow(&ws, &rel_path, &vetoed_doc) {
            eprintln!("cortex adr veto failed writing `{rel_str}`: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        if staged && let Err(e) = git_add_relative_path(&ws, &rel_str) {
            eprintln!("cortex adr veto failed staging `{rel_str}`: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
        let sqlite_downgraded = if let Some(ref engine) = engine_opt {
            match propagate_adr_veto_to_sqlite(engine, &ws, &ws_ns, &uid, signer_trimmed, &sig, reason.as_deref()) {
                Ok(changed) => {
                    sqlite_downgraded_any |= changed;
                    changed
                }
                Err(e) => {
                    eprintln!("cortex adr veto SQLite downgrade failed for `{uid}`: {e}");
                    return if e.contains("POLICY_TAMPER_DETECTED") || e.contains("NAMESPACE_BOLA_DENIED") {
                        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
                    } else {
                        ExitCode::from(CanonicalExitCode::SandboxUnavailable)
                    };
                }
            }
        } else {
            false
        };
        if let Err(e) = append_governance_audit_entry(
            audit_events_db.as_deref(), signer_trimmed, "ADR_VETO", Some(&uid), &ws_ns,
            json!({ "relative_path": rel_str, "body_blake3": body_hash, "reason": reason, "sqlite_downgraded": sqlite_downgraded }),
            &now_iso,
        ) {
            eprintln!("{e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
        summary_items.push(json!({
            "relative_path": rel_str, "uid": uid, "body_blake3": body_hash,
            "signer": signer_trimmed, "decision": "veto", "reason": reason,
            "sqlite_downgraded": sqlite_downgraded,
        }));
    }
    if sqlite_downgraded_any
        && let Some(ref engine) = engine_opt
    {
        let _ = engine.persist_snapshot();
        if explicit_db.is_none() {
            notify_running_daemon_wal_sync(&ws);
        }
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

pub(super) fn node_scope_for_adr_governance(node: &NodeRecord) -> OwnedDecisionScopeTarget {
    let mut scope = OwnedDecisionScopeTarget::from_node(node);
    if node.node_type == NodeType::Axiom {
        scope.is_constitutional = true;
        scope.is_high_risk = true;
    }
    scope
}

pub(super) fn build_single_node_supersede_scope(
    node: &NodeRecord,
    extra_globs: &[String],
    extra_risk_tags: &[String],
    extra_is_high_risk: bool,
    extra_is_constitutional: bool,
) -> OwnedDecisionScopeTarget {
    let base = node_scope_for_adr_governance(node);
    // Keep `path_globs` empty when `node` itself is unscoped so repo-wide/global maintainer scope
    // cannot be narrowed by file metadata (`md_sync.rs` parity, `M4`).
    let mut path_globs = Vec::new();
    if !base.path_globs.is_empty() {
        for g in base.path_globs.iter().chain(extra_globs.iter()) {
            let t = g.trim();
            if !t.is_empty() && !path_globs.iter().any(|existing: &String| existing == t) {
                path_globs.push(t.to_string());
            }
        }
    }
    let mut risk_tags = Vec::new();
    for tag in base.risk_tags.iter().chain(extra_risk_tags.iter()) {
        let t = tag.trim();
        if !t.is_empty()
            && !risk_tags
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(t))
        {
            risk_tags.push(t.to_string());
        }
    }
    let is_constitutional = base.is_constitutional || extra_is_constitutional;
    let is_high_risk = base.is_high_risk || is_constitutional || extra_is_high_risk;
    OwnedDecisionScopeTarget {
        path_globs,
        risk_tags,
        is_high_risk,
        is_constitutional,
    }
}

pub(super) struct SupersedeConjunctionCtx<'a> {
    pub(super) by_node: &'a NodeRecord,
    pub(super) old_node: &'a NodeRecord,
    pub(super) file_globs: &'a [String],
    pub(super) file_risk_tags: &'a [String],
    pub(super) file_is_high_risk: bool,
    pub(super) file_is_constitutional: bool,
    pub(super) reg: &'a MaintainersRegistry,
    pub(super) policy_lock_opt: Option<&'a PolicyLockfile>,
    pub(super) now_iso: &'a str,
}

/// Evaluate cross-domain RBAC **conjunction** for ADR supersession (`M4`, matching
/// `md_sync.rs:452-520`): BOTH `by_node` AND `old_node` must independently satisfy their full
/// domain scopes, quorum floors, `required_roles`, and `veto_roles` with zero verified vetoes.
pub(super) fn evaluate_supersede_pair_conjunction(
    ctx: &SupersedeConjunctionCtx<'_>,
    verified_approvers: &[String],
    verified_vetoers: &[String],
) -> Result<bool, String> {
    let by_scope = build_single_node_supersede_scope(
        ctx.by_node,
        ctx.file_globs,
        ctx.file_risk_tags,
        ctx.file_is_high_risk,
        ctx.file_is_constitutional,
    );
    let old_scope = build_single_node_supersede_scope(ctx.old_node, &[], &[], false, false);

    for scope in [&by_scope, &old_scope] {
        let lock_floor = ctx
            .policy_lock_opt
            .map(|l| effective_quorum_floor(&l.effective_controls, scope.is_high_risk))
            .unwrap_or(1);
        let target = scope.as_target();
        let verdict = ctx.reg.evaluate_decision_signatures(
            &target,
            lock_floor,
            ctx.now_iso,
            verified_approvers,
            verified_vetoers,
        );
        if verdict.is_vetoed() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: {}",
                verdict.reason().unwrap_or("ADR vetoed by maintainer")
            ));
        }
        if !verdict.is_approved() {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) struct VerifiedMarkdownAdrStamp {
    pub(super) stamp_hex: Option<String>,
    pub(super) approvers: Vec<String>,
    pub(super) approver_sigs: Vec<(String, Option<String>)>,
    pub(super) vetoers: Vec<String>,
}

pub(super) fn verify_markdown_adr_stamp_and_vetoers(
    raw: &str,
    expected_uid: &str,
    reg: &MaintainersRegistry,
    policy_lock_opt: Option<&PolicyLockfile>,
    now_iso: &str,
) -> Result<VerifiedMarkdownAdrStamp, String> {
    let parsed = parse_markdown_adr(raw)?;
    let sb = parsed.frontmatter.stamped_blake3.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let cs = parsed.frontmatter.cortex_stamp.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (sb, cs)
        && !constant_time_eq(a.to_ascii_lowercase().as_bytes(), b.to_ascii_lowercase().as_bytes())
    {
        return Ok(VerifiedMarkdownAdrStamp {
            stamp_hex: None,
            approvers: Vec::new(),
            approver_sigs: Vec::new(),
            vetoers: Vec::new(),
        });
    }
    let Some(stamp_hex) = sb.or(cs).filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())) else {
        return Ok(VerifiedMarkdownAdrStamp {
            stamp_hex: None,
            approvers: Vec::new(),
            approver_sigs: Vec::new(),
            vetoers: Vec::new(),
        });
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
        return Ok(VerifiedMarkdownAdrStamp {
            stamp_hex: None,
            approvers: Vec::new(),
            approver_sigs: Vec::new(),
            vetoers: Vec::new(),
        });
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
    let file_is_high_risk = parsed
        .frontmatter
        .reversibility
        .unwrap_or(Reversibility::OneWayDoor)
        == Reversibility::OneWayDoor
        || file_is_constitutional;
    let lock_floor = policy_lock_opt
        .map(|l| effective_quorum_floor(&l.effective_controls, file_is_high_risk))
        .unwrap_or(1);
    let target = DecisionScopeTarget {
        path_globs: &file_globs,
        risk_tags: &parsed.frontmatter.risk_tags,
        is_high_risk: file_is_high_risk,
        is_constitutional: file_is_constitutional,
    };
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp_lower);
    if let Some(claimed_bound) = parsed.frontmatter.cortex_bound_blake3.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && !constant_time_eq(claimed_bound.to_ascii_lowercase().as_bytes(), bound.as_bytes())
    {
        return Ok(VerifiedMarkdownAdrStamp {
            stamp_hex: None,
            approvers: Vec::new(),
            approver_sigs: Vec::new(),
            vetoers: Vec::new(),
        });
    }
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
    let approvers: Vec<String> = audit.verified_approvers.into_iter().collect();
    let approver_sigs: Vec<(String, Option<String>)> = approvers
        .iter()
        .map(|id| {
            let sig = parsed
                .frontmatter
                .cortex_sigs
                .iter()
                .find(|e| {
                    e.decision == cortex_core::maintainers::SignatureDecision::Approve
                        && e.signer.trim() == id.as_str()
                        && !e.sig.trim().is_empty()
                        && verify_adr_signature(
                            reg,
                            expected_uid,
                            &bound,
                            &e.sig,
                            Some(id.as_str()),
                            now_iso,
                        )
                        .as_deref()
                            == Some(id.as_str())
                })
                .map(|e| e.sig.clone())
                .or_else(|| {
                    parsed
                        .frontmatter
                        .cortex_sig
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .filter(|s| {
                            verify_adr_signature(
                                reg,
                                expected_uid,
                                &bound,
                                s,
                                Some(id.as_str()),
                                now_iso,
                            )
                            .as_deref()
                                == Some(id.as_str())
                        })
                        .map(ToOwned::to_owned)
                });
            (id.clone(), sig)
        })
        .collect();
    Ok(VerifiedMarkdownAdrStamp {
        stamp_hex: Some(stamp_lower),
        approvers,
        approver_sigs,
        vetoers: audit.verified_vetoers.into_iter().collect(),
    })
}

pub(super) fn query_verified_vetoers_for_nodes(
    conn: &rusqlite::Connection,
    namespace: &str,
    uids: &[&str],
) -> Vec<String> {
    let mut vetoers = std::collections::BTreeSet::new();
    let Ok(mut stmt) = conn.prepare(
        "SELECT a.reviewer_id FROM hitl_approvals a
         WHERE a.channel IN ('maintainer_veto_sshsig', 'webauthn_veto')
           AND (a.mutation_id = 'INSERT:' || ?1 || ':' || ?2
                OR (a.mutation_id = 'INSERT:' || ?2 AND (SELECT COUNT(*) FROM nodes n2 WHERE n2.uid = ?2) <= 1)
                OR a.mutation_id IN (SELECT m.mutation_id FROM pending_hitl_mutations m WHERE m.target_namespace = ?1 AND m.target_uid = ?2))",
    ) else {
        return Vec::new();
    };
    for uid in uids {
        if let Ok(rows) = stmt.query_map(rusqlite::params![namespace, uid], |r| r.get::<_, String>(0)) {
            for rev in rows.flatten() {
                if !rev.trim().is_empty() {
                    vetoers.insert(rev);
                }
            }
        }
    }
    vetoers.into_iter().collect()
}

pub(super) type VerifiedApproverSigs = Vec<(String, Option<String>)>;

pub(super) fn verify_file_authorizes_supersede(
    raw: &str,
    expected_uid: &str,
    ctx: &SupersedeConjunctionCtx<'_>,
    db_vetoers: &[String],
) -> Result<Option<VerifiedApproverSigs>, String> {
    let verified = verify_markdown_adr_stamp_and_vetoers(
        raw,
        expected_uid,
        ctx.reg,
        ctx.policy_lock_opt,
        ctx.now_iso,
    )?;
    if verified.stamp_hex.is_none() {
        return Ok(None);
    }
    let mut all_vetoers: Vec<String> = db_vetoers.to_vec();
    for v in verified.vetoers {
        if !all_vetoers.iter().any(|existing| existing == &v) {
            all_vetoers.push(v);
        }
    }
    if evaluate_supersede_pair_conjunction(ctx, &verified.approvers, &all_vetoers)? {
        Ok(Some(verified.approver_sigs))
    } else {
        Ok(None)
    }
}

/// Record an ADR supersession (`by_uid` supersedes `old_uid`, `DF-08`, `M4`):
/// - Enforces `/dev/tty` human presence, active-signer checks, and veto verification BEFORE
///   mutating any file on disk or SQLite edge.
/// - Evaluates cross-domain RBAC conjunction across BOTH `by_node` and `old_node` with real
///   `verified_vetoers` loaded from SQLite `hitl_approvals` and Markdown frontmatter.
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
    let target_label = format!("{}->{}", by_uid.trim(), old_uid.trim());
    let db_for_tty = explicit_db.clone();
    cmd_adr_supersede_inner(
        AdrSupersedeParams {
            old_uid,
            by_uid,
            file,
            signer,
            sign_key,
            workspace,
            explicit_db,
            emit_json,
        },
        move || {
            verify_human_tty_presence_for_db(
                "cortex adr supersede",
                &target_label,
                db_for_tty.as_deref(),
                false,
            )
        },
    )
}

struct AdrSupersedeParams {
    old_uid: String,
    by_uid: String,
    file: Option<PathBuf>,
    signer: Option<String>,
    sign_key: Option<PathBuf>,
    workspace: Option<PathBuf>,
    explicit_db: Option<PathBuf>,
    emit_json: bool,
}

fn cmd_adr_supersede_inner(
    params: AdrSupersedeParams,
    verify_tty: impl FnOnce() -> Result<String, String>,
) -> ExitCode {
    let AdrSupersedeParams {
        old_uid,
        by_uid,
        file,
        signer,
        sign_key,
        workspace,
        explicit_db,
        emit_json,
    } = params;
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

    // Enforce `/dev/tty` human presence BEFORE mutating any file on disk (including `--file` mode!).
    let verified_channel = match verify_tty() {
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

    let now_iso = monotonic_iso8601_utc();
    if let Err(msg) = ensure_registry_has_active_maintainers(reg_opt.as_ref(), &now_iso) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let mut file_updated = false;
    let mut updated_file_rel: Option<String> = None;
    let mut updated_file_raw: Option<String> = None;
    let mut pending_file_write: Option<(PathBuf, String, String)> = None;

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

        // `M4`: Verify existing veto status and active-signer/key eligibility BEFORE mutating disk!
        if let Some(reg) = reg_opt.as_ref() {
            if let Err(veto_msg) = verify_markdown_adr_stamp_and_vetoers(
                &raw,
                by_trimmed,
                reg,
                policy_lock_opt.as_ref(),
                &now_iso,
            ) {
                eprintln!("{veto_msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            if signer.is_some() || sign_key.is_some() {
                let Some(s_id) = signer.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                    eprintln!(
                        "POLICY_TAMPER_DETECTED: `cortex adr supersede --file --sign-key` requires an active `--signer <MAINTAINER_ID>`"
                    );
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                };
                if sign_key.is_none() {
                    eprintln!(
                        "POLICY_TAMPER_DETECTED: `cortex adr supersede --file --signer` requires `--sign-key <KEY_PATH>`"
                    );
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
                let Some(maint) = reg.maintainers.iter().find(|m| m.id == s_id) else {
                    eprintln!(
                        "POLICY_TAMPER_DETECTED: unknown maintainer `{s_id}` in `_genesis/maintainers.toml`"
                    );
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                };
                if !maint.is_active_at(&now_iso) {
                    eprintln!(
                        "POLICY_TAMPER_DETECTED: maintainer `{s_id}` is revoked at `{now_iso}`"
                    );
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }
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
                    if let Some(reg) = reg_opt.as_ref()
                        && let Some(s_id) =
                            signer.as_deref().map(str::trim).filter(|s| !s.is_empty())
                    {
                        match verify_markdown_adr_stamp_and_vetoers(
                            &signed,
                            by_trimmed,
                            reg,
                            policy_lock_opt.as_ref(),
                            &now_iso,
                        ) {
                            Ok(verified) if verified.approvers.iter().any(|a| a == s_id) => {}
                            Ok(_) => {
                                eprintln!(
                                    "POLICY_TAMPER_DETECTED: `--sign-key` does not verify against active maintainer `{s_id}` in `_genesis/maintainers.toml`"
                                );
                                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                            }
                            Err(msg) => {
                                eprintln!("{msg}");
                                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                            }
                        }
                    }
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
        if wrote {
            pending_file_write = Some((rel_path, rel_str.clone(), next_raw.clone()));
        }
        file_updated = wrote;
        updated_file_rel = Some(rel_str);
        updated_file_raw = Some(next_raw);
    }

    let mut edges_inserted = 0usize;
    let mut old_deprecated = false;
    let audit_events_db = resolve_audit_events_db_if_available(explicit_db.as_deref());
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let uses_explicit_db = explicit_db.is_some();
    let should_sync_db = uses_explicit_db || file.is_none();
    if should_sync_db {
        let engine = match open_local_cli_engine(explicit_db) {
            Ok(eng) => eng,
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let mut conn = match engine.cortex_pool().acquire() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cortex adr supersede db error: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let by_node = match lookup_ws_node_or_bola(&conn, &ws, &ws_ns, by_trimmed) {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                eprintln!("cortex adr supersede: superseding ADR `{by_trimmed}` not found in SQLite");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        let old_node = match lookup_ws_node_or_bola(&conn, &ws, &ws_ns, old_trimmed) {
            Ok(Some(rec)) => rec,
            Ok(None) => {
                eprintln!("cortex adr supersede: superseded ADR `{old_trimmed}` not found in SQLite");
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            }
            Err(msg) => {
                eprintln!("{msg}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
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
                let fh = parsed_file
                    .frontmatter
                    .reversibility
                    .unwrap_or(Reversibility::OneWayDoor)
                    == Reversibility::OneWayDoor
                    || fc;
                (fg, parsed_file.frontmatter.risk_tags, fh, fc)
            } else {
                (Vec::new(), Vec::new(), false, false)
            };
        // `M4`: Load real `verified_vetoers` from SQLite `hitl_approvals` (NEVER `&[]`!).
        let db_vetoers =
            query_verified_vetoers_for_nodes(&conn, &by_node.namespace, &[by_trimmed, old_trimmed]);

        let mut verified_team_approvals: Vec<(String, Option<String>)> = Vec::new();
        if let Some(reg) = reg_opt.as_ref() {
            let conj_ctx = SupersedeConjunctionCtx {
                by_node: &by_node,
                old_node: &old_node,
                file_globs: &file_globs,
                file_risk_tags: &file_risk_tags,
                file_is_high_risk,
                file_is_constitutional,
                reg,
                policy_lock_opt: policy_lock_opt.as_ref(),
                now_iso: &now_iso,
            };
            // Uniform quorum-1 closure (`ADR-0004`) + cross-domain RBAC conjunction:
            // BOTH `by_node` and `old_node` must independently satisfy their policies.
            let mut authorized = false;
            if let Some(ref raw_md) = updated_file_raw {
                match verify_file_authorizes_supersede(raw_md, by_trimmed, &conj_ctx, &db_vetoers) {
                    Ok(Some(sigs)) => {
                        verified_team_approvals = sigs;
                        authorized = true;
                    }
                    Ok(None) => {}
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
                    match evaluate_supersede_pair_conjunction(
                        &conj_ctx,
                        std::slice::from_ref(&verified_id),
                        &db_vetoers,
                    ) {
                        Ok(ok) => {
                            if ok {
                                verified_team_approvals.push((verified_id, Some(sig)));
                                authorized = true;
                            }
                        }
                        Err(msg) => {
                            eprintln!("{msg}");
                            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                        }
                    }
                }
            }
            if !authorized {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` requires quorum-verified maintainer signature(s) covering BOTH `{by_trimmed}` and `{old_trimmed}` without vetoes to record SQLite `SUPERSEDES` edge"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        } else {
            let by_scope = build_single_node_supersede_scope(
                &by_node,
                &file_globs,
                &file_risk_tags,
                file_is_high_risk,
                file_is_constitutional,
            );
            let old_scope = build_single_node_supersede_scope(&old_node, &[], &[], false, false);
            let by_floor = policy_lock_opt
                .as_ref()
                .map(|l| effective_quorum_floor(&l.effective_controls, by_scope.is_high_risk))
                .unwrap_or(1);
            let old_floor = policy_lock_opt
                .as_ref()
                .map(|l| effective_quorum_floor(&l.effective_controls, old_scope.is_high_risk))
                .unwrap_or(1);
            let required_floor = by_floor.max(old_floor);
            if required_floor > 1 {
                eprintln!(
                    "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {required_floor} > 1 but `_genesis/maintainers.toml` is absent"
                );
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            if file.is_none() && let Err((c, m)) = super::adr_review_helpers::preflight_solo_node_ledger(&ws, &old_node, &now_iso) {
                eprintln!("{m}");
                return ExitCode::from(c);
            }
        }

        let mut_nonce = match cortex_core::generate_csprng_nonce_hex() {
            Ok(n) => n,
            Err(e) => {
                eprintln!("cortex adr supersede failed generating CSPRNG nonce: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
        let mut_id = format!("HITL-SUP-{}", &mut_nonce[..12]);
        let supersede_reason = format!("superseded by {by_trimmed}");
        let approvals: Vec<super::adr_supersede_link::RevokeApproval<'_>> =
            if !verified_team_approvals.is_empty() {
                verified_team_approvals
                    .iter()
                    .map(|(rev_id, sig_opt)| super::adr_supersede_link::RevokeApproval {
                        reviewer_id: rev_id.as_str(),
                        channel: "maintainer_sshsig",
                        signature: sig_opt.as_deref(),
                    })
                    .collect()
            } else {
                vec![super::adr_supersede_link::RevokeApproval {
                    reviewer_id: "local_human_cli",
                    channel: &verified_channel,
                    signature: None,
                }]
            };
        let actor = signer
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| verified_team_approvals.first().map(|(id, _)| id.as_str()))
            .unwrap_or("local_human_adr_supersede");
        let tx_req = super::adr_supersede_link::RevokeTxRequest {
            namespace: &by_node.namespace,
            target_uid: &old_node.uid,
            superseded_by_uid: Some(&by_node.uid),
            mut_id: &mut_id,
            actor,
            reason: &supersede_reason,
            approvals: &approvals,
            forbid_constitutional_target: true,
            revocation_kind: Some(cortex_core::adr_lifecycle::AdrRevocationKind::SupersededByEvolution),
        };
        match super::adr_supersede_link::execute_atomic_revoke_tx(&mut conn, &tx_req) {
            Ok(outcome) => {
                if !outcome.already_deprecated {
                    old_deprecated = true;
                    if let Err(e) = engine.rcu().mark_deprecated_in_namespace(
                        None,
                        &outcome.updated_node.namespace,
                        &outcome.updated_node.uid,
                        outcome.updated_node.rowid_id,
                        outcome.updated_node.wal_seq.max(0) as u64,
                        &outcome.apply_ts,
                    ) {
                        eprintln!("cortex adr supersede failed updating RCU index: {e}");
                        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                    }
                }
                if let Some(edge) = outcome.inserted_edge.as_ref() {
                    engine.rcu().apply_edge_mutation(edge);
                    edges_inserted = 1;
                }
                for rec in &outcome.deprecated_amendments {
                    engine.rcu().apply_amendment_mutation(rec);
                }
                if let Some(meta) = outcome.updated_epistemic_meta.as_ref() { engine.rcu().apply_epistemic_meta_mutation(meta); }
                let _ = engine.persist_snapshot();
                if !uses_explicit_db { notify_running_daemon_wal_sync(&ws); }
                if file.is_none() { super::adr_review_helpers::sync_post_supersede_nodes(&ws, reg_opt.is_some(), &old_node, &by_node, &supersede_reason, &outcome.apply_ts, emit_json); }
            }
            Err((code, msg)) => {
                eprintln!("{msg}");
                return ExitCode::from(code);
            }
        }
    }

    if let Some((rel_path, rel_str, next_raw)) = pending_file_write
        && let Err(e) = write_regular_file_atomic_nofollow(&ws, &rel_path, &next_raw)
    {
        eprintln!("cortex adr supersede failed writing `{rel_str}`: {e}");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    if let Err(e) = append_governance_audit_entry(
        audit_events_db.as_deref(),
        signer.as_deref().unwrap_or("local_human_cli"),
        "ADR_SUPERSEDE",
        Some(by_trimmed),
        &ws_ns,
        json!({ "old_uid": old_trimmed, "by_uid": by_trimmed, "file": updated_file_rel, "file_updated": file_updated, "edges_inserted": edges_inserted, "old_deprecated": old_deprecated }),
        &now_iso,
    ) {
        eprintln!("{e}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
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
                "old_deprecated": old_deprecated,
            })
        );
    } else {
        println!(
            "cortex adr supersede: {} supersedes {} (file_updated={}, edges_inserted={}, old_deprecated={})",
            by_trimmed, old_trimmed, file_updated, edges_inserted, old_deprecated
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

        // Authorized `alice-sec` with matching key succeeds and writes domain-separated veto
        // (using an isolated scratch DB so this unit test never touches the host `~/.cortex`).
        let isolated_db = tmp.join("cortex.sqlite");
        assert_eq!(
            cmd_adr_veto_with_options(AdrVetoOptions {
                target: Some(adr_rel.clone()),
                staged: false,
                signer: "alice-sec".to_string(),
                sign_key: sec_k.clone(),
                reason: Some("Needs salt rotation".to_string()),
                workspace: Some(ws.clone()),
                explicit_db: Some(isolated_db),
                emit_json: true,
            }),
            ExitCode::from(EXIT_OK)
        );
        let parsed_after_veto =
            parse_markdown_adr(&fs::read_to_string(&adr_abs).unwrap()).expect("parse vetoed");
        assert!(parsed_after_veto.frontmatter.cortex_sigs.iter().any(|e| {
            e.signer == "alice-sec"
                && e.decision == cortex_core::SignatureDecision::Veto
                && e.reason.as_deref() == Some("Needs salt rotation")
        }));

        // 3. `cmd_adr_supersede` enforces self-supersession, `/dev/tty`, and veto protection (`M4`)!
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
        // Headless `--file` call without `/dev/tty` MUST fail closed (`EXIT 78`) BEFORE mutating disk!
        let before_headless = fs::read_to_string(&adr_abs).unwrap();
        assert_eq!(
            cmd_adr_supersede_inner(
                AdrSupersedeParams {
                    old_uid: "ADR-0100".to_string(),
                    by_uid: "ADR-0500".to_string(),
                    file: Some(adr_rel.clone()),
                    signer: None,
                    sign_key: None,
                    workspace: Some(ws.clone()),
                    explicit_db: None,
                    emit_json: true,
                },
                || Err("controlling terminal `/dev/tty` unavailable".to_string()),
            ),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );
        assert_eq!(fs::read_to_string(&adr_abs).unwrap(), before_headless);
        // Even with verified TTY, vetoed `ADR-0500` MUST be rejected BEFORE mutating disk (`EXIT 78`).
        assert_eq!(
            cmd_adr_supersede_inner(
                AdrSupersedeParams {
                    old_uid: "ADR-0100".to_string(),
                    by_uid: "ADR-0500".to_string(),
                    file: Some(adr_rel.clone()),
                    signer: None,
                    sign_key: None,
                    workspace: Some(ws.clone()),
                    explicit_db: None,
                    emit_json: true,
                },
                || Ok("tty_pin_verified".to_string()),
            ),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );
        // Non-vetoed ADR with verified TTY updates `supersedes:` and clears stale signatures!
        let adr_clean_rel = PathBuf::from("docs/adr/ADR-0501.md");
        let adr_clean_abs = ws.join(&adr_clean_rel);
        let (signed_clean, _, _) = stamp_markdown_document_with_sig(
            "---\nuid: ADR-0501\ntitle: Clean Replacement\nreversibility: two_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nClean replacement body.\n",
            "docs/adr/ADR-0501.md",
            "2026-11-26T10:00:00Z",
            Some("alice-sec"),
            Some(&sec_k),
        )
        .expect("stamp clean adr");
        fs::write(&adr_clean_abs, &signed_clean).unwrap();
        TEST_AUDIT_EVENTS_DB_OVERRIDE
            .with(|cell| *cell.borrow_mut() = Some(Some(tmp.join("events.sqlite"))));
        let rc_sup = cmd_adr_supersede_inner(
            AdrSupersedeParams {
                old_uid: "ADR-0100".to_string(),
                by_uid: "ADR-0501".to_string(),
                file: Some(adr_clean_rel),
                signer: None,
                sign_key: None,
                workspace: Some(ws.clone()),
                explicit_db: None,
                emit_json: true,
            },
            || Ok("tty_pin_verified".to_string()),
        );
        TEST_AUDIT_EVENTS_DB_OVERRIDE.with(|cell| *cell.borrow_mut() = None);
        assert_eq!(rc_sup, ExitCode::from(EXIT_OK));
        let parsed_sup =
            parse_markdown_adr(&fs::read_to_string(&adr_clean_abs).unwrap()).expect("parse superseded");
        assert_eq!(parsed_sup.frontmatter.supersedes, vec!["ADR-0100".to_string()]);
        // Adding a new `supersedes:` entry clears stale signatures so callers must re-sign!
        assert!(parsed_sup.frontmatter.cortex_sigs.is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn h8_m4_m7_veto_propagates_to_sqlite_and_audit_ledger_and_supersede_loads_db_vetoers() {
        use cortex_core::db::nodes::insert_node_attested;
        use cortex_core::{ApprovalAttestation, AuditLedgerStore, NewNode};

        let tmp = std::env::temp_dir().join(format!("cx-adr-h8-m4-m7-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("_genesis")).unwrap();

        let (sec_k, sec_pub) = gen_key(&tmp, "sec");
        let (ui_k, ui_pub) = gen_key(&tmp, "ui");
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "\
quorum_two_way_door = 1
quorum_one_way_door = 1

[[maintainers]]
id = \"alice-sec\"
role = \"security\"
pubkey = \"{sec_pub}\"
scopes = [\"crates/auth/**\"]

[[maintainers]]
id = \"ui-dev\"
role = \"frontend\"
pubkey = \"{ui_pub}\"
scopes = [\"crates/ui/**\"]

[[approval_policies]]
name = \"auth-boundary\"
path_globs = [\"crates/auth/**\"]
required_roles = [\"security\"]
veto_roles = [\"security\"]

[[approval_policies]]
name = \"ui-boundary\"
path_globs = [\"crates/ui/**\"]
required_roles = [\"frontend\"]
veto_roles = [\"frontend\"]
"
            ),
        )
        .unwrap();

        let db_path = tmp.join("cortex.sqlite");
        let events_path = tmp.join("events.sqlite");
        let ws_ns = resolve_workspace_namespace(&ws, None);
        {
            let eng = CortexEngine::open(&db_path, None, None, None, 2).expect("open eng");
            let conn = eng.cortex_pool().acquire().unwrap();
            for (uid, body, rev) in [
                (
                    "ADR-VETO-DB",
                    "path_globs: [crates/auth/**]\nAuth boundary policy.",
                    Reversibility::OneWayDoor,
                ),
                (
                    "ADR-AUTH-NEW",
                    "path_globs: [crates/auth/**]\nNew auth policy.",
                    Reversibility::TwoWayDoor,
                ),
                (
                    "ADR-UI-NEW",
                    "path_globs: [crates/ui/**]\nNew UI policy.",
                    Reversibility::TwoWayDoor,
                ),
            ] {
                insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ws_ns.clone(),
                        node_type: NodeType::Decision,
                        title: uid.to_string(),
                        body: body.to_string(),
                        reversibility: rev,
                        epistemic_status: EpistemicStatus::HumanVerified,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Shareable),
                        model_id: None,
                        valid_from: "2026-11-20T00:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-11-20T00:00:00Z".to_string(),
                    },
                    &ApprovalAttestation::TestSynthetic {
                        reviewer_id: "test".to_string(),
                    },
                )
                .expect("seed node");
            }
        }

        let adr_rel = PathBuf::from("docs/adr/ADR-VETO-DB.md");
        fs::write(
            ws.join(&adr_rel),
            "---\nuid: ADR-VETO-DB\ntitle: Auth Veto Target\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\nAuth boundary policy.\n",
        )
        .unwrap();

        // 1. `H8` + `M7`: `cmd_adr_veto_with_options` IMMEDIATELY downgrades `ADR-VETO-DB` in SQLite
        //    to PROVISIONAL + DEPRECATED and records a hash-chained `ADR_VETO` audit ledger entry!
        let veto_code = cmd_adr_veto_with_options(AdrVetoOptions {
            target: Some(adr_rel),
            staged: false,
            signer: "alice-sec".to_string(),
            sign_key: sec_k.clone(),
            reason: Some("Broken crypto invariant".to_string()),
            workspace: Some(ws.clone()),
            explicit_db: Some(db_path.clone()),
            emit_json: true,
        });
        assert_eq!(veto_code, ExitCode::from(EXIT_OK));

        {
            let eng = CortexEngine::open(&db_path, None, None, None, 2).expect("reopen eng");
            let conn = eng.cortex_pool().acquire().unwrap();
            let node = cortex_core::db::get_node_by_uid(&conn, "ADR-VETO-DB")
                .unwrap()
                .unwrap();
            assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
            assert_eq!(node.stage_status, StageStatus::Deprecated);
        }
        let audit = AuditLedgerStore::open(&events_path).expect("open audit ledger");
        let verify = audit.verify_chain().expect("verify chain");
        assert!(verify.ok && verify.total_entries >= 1, "{verify:?}");

        // 2. `M4` DB mode: `ADR-VETO-DB` carries a real `maintainer_veto_sshsig` in `hitl_approvals`,
        //    so even `alice-sec` attempting to supersede it MUST be blocked by real `verified_vetoers`!
        let vetoed_sup_code = cmd_adr_supersede_inner(
            AdrSupersedeParams {
                old_uid: "ADR-VETO-DB".to_string(),
                by_uid: "ADR-AUTH-NEW".to_string(),
                file: None,
                signer: Some("alice-sec".to_string()),
                sign_key: Some(sec_k),
                workspace: Some(ws.clone()),
                explicit_db: Some(db_path.clone()),
                emit_json: true,
            },
            || Ok("tty_pin_verified".to_string()),
        );
        assert_eq!(
            vetoed_sup_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "M4: DB mode must load real verified_vetoers and block superseding vetoed node"
        );

        // 3. `M4` conjunction: `ui-dev` CANNOT supersede `ADR-AUTH-NEW` from `ADR-UI-NEW`!
        let cross_dom_code = cmd_adr_supersede_inner(
            AdrSupersedeParams {
                old_uid: "ADR-AUTH-NEW".to_string(),
                by_uid: "ADR-UI-NEW".to_string(),
                file: None,
                signer: Some("ui-dev".to_string()),
                sign_key: Some(ui_k),
                workspace: Some(ws),
                explicit_db: Some(db_path),
                emit_json: true,
            },
            || Ok("tty_pin_verified".to_string()),
        );
        assert_eq!(
            cross_dom_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
            "M4: conjunction must reject ui-dev superseding auth ADR"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn wave6_c4_multi_workspace_shared_uid_isolation_veto_edit_hitl_redaction_edges_and_rcu() {
        let tmp = std::env::temp_dir().join(format!("cx-wave6-c4-iso-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws_a = tmp.join("repo-a");
        let ws_b = tmp.join("repo-b");
        fs::create_dir_all(ws_a.join("docs/adr")).unwrap();
        fs::create_dir_all(ws_a.join("_genesis")).unwrap();
        fs::create_dir_all(ws_b.join("docs/adr")).unwrap();
        fs::create_dir_all(ws_b.join("_genesis")).unwrap();

        let (sec_k, sec_pub) = gen_key(&tmp, "sec_c4");
        let reg_toml = format!(
            "[[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{sec_pub}\"\n\n\
             [[approval_policies]]\nname = \"global\"\nveto_roles = [\"security\"]\n"
        );
        fs::write(ws_a.join("_genesis/maintainers.toml"), &reg_toml).unwrap();
        fs::write(ws_b.join("_genesis/maintainers.toml"), &reg_toml).unwrap();

        let db_path = tmp.join("shared_cortex.sqlite");
        let eng = CortexEngine::open(&db_path, None, None, None, 2).expect("open shared engine");
        let ns_a = resolve_workspace_namespace(&ws_a, None);
        let ns_b = resolve_workspace_namespace(&ws_b, None);
        assert_ne!(ns_a, ns_b);

        // Seed IDENTICAL UID `ADR-0001` in BOTH Repo A (`local_only`) and Repo B (`shareable`),
        // plus `ADR-0002` + `SUPERSEDES` edge in Repo A only!
        let seed = |ns: &str, uid: &str, title: &str, body: &str, sens: Sensitivity| {
            let mut conn = eng.cortex_pool().acquire().unwrap();
            let tx = conn.transaction().unwrap();
            let rec = cortex_core::db::insert_node_attested(
                &tx,
                &cortex_core::NewNode {
                    uid: uid.to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: title.to_string(),
                    body: body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(sens),
                    model_id: None,
                    valid_from: "2026-11-26T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-26T00:00:00Z".to_string(),
                },
                &cortex_core::ApprovalAttestation::TtyPin {
                    reviewer_id: "alice-sec".to_string(),
                    pin_nonce_hash: "test-pin-nonce-hash-c4".to_string(),
                },
            )
            .expect("seed attested node");
            tx.commit().unwrap();
            let vec = eng.embedder().embed_passage(&rec.title, &rec.body);
            eng.rcu()
                .upsert_node(None, IndexedNode::from_record(&rec), vec, &rec.valid_from)
                .unwrap();
            rec
        };
        let a1 = seed(&ns_a, "ADR-0001", "Repo A Secret Auth", "Repo A private key handling policy.", Sensitivity::LocalOnly);
        let a2 = seed(&ns_a, "ADR-0002", "Repo A Next Auth", "Repo A supersedes old secret auth.", Sensitivity::Shareable);
        let b1 = seed(&ns_b, "ADR-0001", "Repo B Public Cache", "Repo B shareable Redis caching decision.", Sensitivity::Shareable);

        // Insert SUPERSEDES edge in Repo A and pending HITL mutations for BOTH Repo A & Repo B `ADR-0001`.
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            let inserted = cortex_core::sync_supersedes_edges_idempotent(
                &conn,
                eng.rcu(),
                &a2,
                &["ADR-0001".to_string()],
                "2026-11-26T00:01:00Z",
            )
            .expect("insert repo A supersedes edge");
            assert_eq!(inserted, 1);

            cortex_core::db::nodes::request_hitl_mutation_for_namespace(
                &conn, "HITL-A-0001", &ns_a, "ADR-0001", a1.rev_seq,
                HitlAction::PromoteTeachRule, "agent-a", "Repo A secret reason", "2026-11-26T00:02:00Z",
            ).unwrap();
            cortex_core::db::nodes::request_hitl_mutation_for_namespace(
                &conn, "HITL-B-0001", &ns_b, "ADR-0001", b1.rev_seq,
                HitlAction::PromoteTeachRule, "agent-b", "Repo B shareable reason", "2026-11-26T00:02:01Z",
            ).unwrap();
        }

        // 1. `/api/hitl` namespace scoping + `L8` `local_only` redaction isolation:
        let store = cortex_admin::AdminReadStore::open(&db_path, None, Some(&ws_b)).unwrap();
        let mut hitl_a = store.list_pending_hitl_for_namespace(Some(&ns_a), 50).unwrap();
        let mut hitl_b = store.list_pending_hitl_for_namespace(Some(&ns_b), 50).unwrap();
        assert_eq!(hitl_a.len(), 1);
        assert_eq!(hitl_a[0].mutation_id, "HITL-A-0001");
        assert_eq!(hitl_b.len(), 1);
        assert_eq!(hitl_b[0].mutation_id, "HITL-B-0001");
        crate::serve::rpc_admin::redact_local_only_pending_hitl_items(&store, &mut hitl_a);
        crate::serve::rpc_admin::redact_local_only_pending_hitl_items(&store, &mut hitl_b);
        assert_eq!(hitl_a[0].reason, "[REDACTED: local_only]");
        assert_eq!(hitl_b[0].reason, "Repo B shareable reason");

        // 2. `edges` namespace isolation: Repo A edge must NEVER leak into Repo B!
        let edges_a: i64 = store.cortex_conn().query_row(
            "SELECT COUNT(*) FROM edges WHERE namespace = ?1 AND stage_status = 'ACTIVE'",
            rusqlite::params![&ns_a], |r| r.get(0),
        ).unwrap();
        let edges_b: i64 = store.cortex_conn().query_row(
            "SELECT COUNT(*) FROM edges WHERE namespace = ?1 AND stage_status = 'ACTIVE'",
            rusqlite::params![&ns_b], |r| r.get(0),
        ).unwrap();
        assert_eq!(edges_a, 1);
        assert_eq!(edges_b, 0);

        // 3. Markdown edit/sync in Repo A MUST NOT touch Repo B's `ADR-0001`!
        let adr_a_path = ws_a.join("docs/adr/ADR-0001.md");
        fs::write(
            &adr_a_path,
            "---\nuid: ADR-0001\ntitle: Repo A Edited\nsensitivity: local_only\n---\n\nEdited Repo A body.\n",
        )
        .unwrap();
        let _ = eng.sync_markdown_file(&adr_a_path, &ns_a, "2026-11-26T00:05:00Z").unwrap();
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            let b_after_sync = cortex_core::db::get_node_by_namespace_and_uid(&conn, &ns_b, "ADR-0001")
                .unwrap()
                .expect("Repo B ADR-0001 intact");
            assert_eq!(b_after_sync.epistemic_status, EpistemicStatus::HumanVerified);
            assert_eq!(b_after_sync.stage_status, StageStatus::Active);
            assert_eq!(b_after_sync.title, "Repo B Public Cache");
        }

        // 4. Veto in Repo A + RCU `mark_deprecated_in_namespace`:
        let veto_code = cmd_adr_veto_with_options(AdrVetoOptions {
            target: Some(PathBuf::from("docs/adr/ADR-0001.md")),
            staged: false,
            signer: "alice-sec".to_string(),
            sign_key: sec_k,
            reason: Some("Repo A superseded".to_string()),
            workspace: Some(ws_a.clone()),
            explicit_db: Some(db_path.clone()),
            emit_json: true,
        });
        assert_eq!(veto_code, ExitCode::from(EXIT_OK));

        // Verify SQLite state + daemon WAL sync (`mark_deprecated_in_namespace`) on live RCU!
        {
            let conn = eng.cortex_pool().acquire().unwrap();
            let a_after = cortex_core::db::get_node_by_namespace_and_uid(&conn, &ns_a, "ADR-0001")
                .unwrap()
                .unwrap();
            assert_eq!(a_after.epistemic_status, EpistemicStatus::Provisional);
            assert_eq!(a_after.stage_status, StageStatus::Deprecated);

            let b_after = cortex_core::db::get_node_by_namespace_and_uid(&conn, &ns_b, "ADR-0001")
                .unwrap()
                .unwrap();
            assert_eq!(b_after.epistemic_status, EpistemicStatus::HumanVerified);
            assert_eq!(b_after.stage_status, StageStatus::Active);

            eng.rcu()
                .mark_deprecated_in_namespace(
                    Some(&conn),
                    &a_after.namespace,
                    &a_after.uid,
                    a_after.rowid_id,
                    a_after.wal_seq.max(0) as u64,
                    &a_after.updated_at,
                )
                .unwrap();
        }
        let recall_b = eng
            .recall_context(&cortex_core::RecallRequest {
                query: "Redis caching decision",
                namespace: &ns_b,
                egress_mode: "cloud_llm",
                top_k: 5,
                token_budget: 2048,
                now_iso_opt: Some("2026-11-26T00:10:00Z"),
            })
            .expect("recall Repo B");
        assert!(
            recall_b.active_hits.iter().any(|h| h.uid == "ADR-0001"),
            "C4: Repo B live ADR-0001 must remain recallable in RCU after Repo A deprecation"
        );
        let recall_a = eng
            .recall_context(&cortex_core::RecallRequest {
                query: "secret auth policy",
                namespace: &ns_a,
                egress_mode: "strictly_local",
                top_k: 5,
                token_budget: 2048,
                now_iso_opt: Some("2026-11-26T00:10:00Z"),
            })
            .expect("recall Repo A");
        assert!(
            !recall_a.active_hits.iter().any(|h| h.uid == "ADR-0001"),
            "C4: Repo A deprecated ADR-0001 must be evicted from Repo A RCU recall"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn wave6_h8_m2_cli_adr_veto_under_runtime_capability_tier_downgrades_sqlite_fail_closed() {
        use clap::Parser;
        use cortex_core::db::runtime_guard::{
            RuntimeCapabilityTier, enter_scoped_runtime_capability,
        };

        let tmp = std::env::temp_dir().join(format!("cx-wave6-h8-veto-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        fs::create_dir_all(ws.join("_genesis")).unwrap();

        let (sec_k, sec_pub) = gen_key(&tmp, "sec_h8");
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "[[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{sec_pub}\"\n\n\
                 [[approval_policies]]\nname = \"global\"\nveto_roles = [\"security\"]\n"
            ),
        )
        .unwrap();
        let adr_rel = PathBuf::from("docs/adr/ADR-0888.md");
        fs::write(
            ws.join(&adr_rel),
            "---\nuid: ADR-0888\ntitle: Legacy Pool\nreversibility: one_way_door\nsensitivity: shareable\n---\n\nOld pool config.\n",
        )
        .unwrap();

        let db_path = tmp.join("cortex.sqlite");
        let eng = CortexEngine::open(&db_path, None, None, None, 2).expect("open db");
        let ns = resolve_workspace_namespace(&ws, None);
        {
            let mut conn = eng.cortex_pool().acquire().unwrap();
            let tx = conn.transaction().unwrap();
            cortex_core::db::insert_node_attested(
                &tx,
                &cortex_core::NewNode {
                    uid: "ADR-0888".to_string(),
                    namespace: ns.clone(),
                    node_type: NodeType::Decision,
                    title: "Legacy Pool".to_string(),
                    body: "Old pool config.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-26T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-26T00:00:00Z".to_string(),
                },
                &cortex_core::ApprovalAttestation::TtyPin {
                    reviewer_id: "alice-sec".to_string(),
                    pin_nonce_hash: "test-pin-nonce-hash-c4".to_string(),
                },
            )
            .unwrap();
            tx.commit().unwrap();
        }
        drop(eng);

        // 1. Parse real CLI args and verify `init_policy()` == `LazyStatefulAllowed` (NOT `StatelessZeroDb`!).
        let cli = crate::cli::Cli::try_parse_from([
            "cortex",
            "adr",
            "veto",
            adr_rel.to_str().unwrap(),
            "--signer",
            "alice-sec",
            "--sign-key",
            sec_k.to_str().unwrap(),
            "--reason",
            "H8 security veto",
            "--workspace",
            ws.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
            "--json",
        ])
        .expect("parse cortex adr veto with --db");
        let cmd = cli.command.expect("parsed subcommand");
        let policy = cmd.init_policy();
        assert_eq!(
            policy,
            crate::runtime_init::CommandInitPolicy::LazyStatefulAllowed,
            "H8/M2: AdrSubcommand::Veto must be LazyStatefulAllowed so SQLite downgrade executes"
        );
        let crate::cli::Commands::Adr(adr_args) = cmd else {
            panic!("expected Commands::Adr");
        };

        // 2. Run under active RuntimeCapabilityTier matching `init_policy()`!
        let exit = {
            let _guard = enter_scoped_runtime_capability(RuntimeCapabilityTier::LazyStatefulAllowed);
            run_adr_cli(adr_args)
        };
        assert_eq!(exit, ExitCode::from(EXIT_OK));

        // 3. Verify SQLite node is downgraded `HUMAN_VERIFIED -> PROVISIONAL / DEPRECATED` AND audit logged!
        let verify_eng = CortexEngine::open(&db_path, None, None, None, 1).unwrap();
        let conn = verify_eng.cortex_pool().acquire().unwrap();
        let rec = cortex_core::db::get_node_by_namespace_and_uid(&conn, &ns, "ADR-0888")
            .unwrap()
            .unwrap();
        assert_eq!(rec.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(rec.stage_status, StageStatus::Deprecated);
        let ev_store = cortex_core::audit_ledger::AuditLedgerStore::open(&tmp.join("events.sqlite"))
            .expect("open sibling events.sqlite");
        let rep = ev_store.verify_chain().expect("verify audit chain");
        assert!(rep.ok && rep.total_entries >= 1, "ADR_VETO must record verified audit entry");

        // 4. Symlinked `--db` MUST fail closed (`EXIT 78`) instead of silently succeeding via `.ok()`!
        let sym_db = tmp.join("sym_cortex.sqlite");
        std::os::unix::fs::symlink(&db_path, &sym_db).unwrap();
        let sym_exit = cmd_adr_veto_with_options(AdrVetoOptions {
            target: Some(adr_rel),
            staged: false,
            signer: "alice-sec".to_string(),
            sign_key: sec_k,
            reason: Some("symlink fail closed".to_string()),
            workspace: Some(ws),
            explicit_db: Some(sym_db),
            emit_json: true,
        });
        assert_eq!(sym_exit, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

        let _ = fs::remove_dir_all(&tmp);
    }
}
