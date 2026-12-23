//! Human `/dev/tty` `cortex adr conflict <UID_A> <UID_B> (--declare | --resolve) --reason <TEXT>`
//! governance command (`ADR-20261223-63CB25`).
//!
//! Operates under `CommandInitPolicy::SqliteOnlyZeroModel` (`0` ML model weight loads, lightweight
//! `SqlitePool::open_cortex(..., 1)` with `PRAGMA wal_checkpoint(PASSIVE)` and zero `snapshot.bin`
//! write races), enforcing symmetric dual-endpoint `ADR-0004` `src ∪ dst` RBAC conjunction,
//! backing-Markdown `raw_blake3` + `-wal`/`-shm` post-PIN TOCTOU verification, and fail-closed
//! `H12` audit-ledger redaction.

#![forbid(unsafe_code)]

use crate::cli::AdrConflictArgs;
use crate::commands::adr_cmd::{
    notify_running_daemon_wal_sync, resolve_audit_events_db_if_available,
};
use crate::commands::adr_conflict_rbac::{
    check_in_tx_declare_veto, check_sqlite_sidecars_not_symlinks, enforce_dual_endpoint_rbac,
    lookup_endpoint_checked,
};
use crate::commands::adr_review_card::{
    GovernanceDigestBinding, build_conflict_review_card_lines,
    verify_governance_and_db_unchanged_post_pin,
};
use crate::commands::adr_review_helpers::{
    ensure_not_deprecated_in_verified_ledger, scan_workspace_backing_adrs,
};
use crate::commands::common::{
    guard_default_db_migration_while_daemon_active, resolve_cortex_db_path,
    resolve_cortex_db_path_no_create, resolve_workspace_namespace, resolve_workspace_or_cwd,
};
use crate::commands::governance::{
    append_governance_audit_entry, ensure_registry_has_active_maintainers,
};
use crate::exit_codes::CanonicalExitCode;
use crate::ipc::current_euid;
use crate::serve::monotonic_iso8601_utc;
use crate::tty_challenge::HumanTty;
use cortex_core::adr_health::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
use cortex_core::conflicts_ops::{
    NO_ACTIVE_CONFLICT_EDGE, canonical_conflict_pair, has_active_conflicts_with_edge_between,
    resolve_conflict_edge_in_tx, upsert_conflict_edge_active_in_tx,
    validate_conflict_declare_endpoint,
};
use cortex_core::db::adr_epistemic_ops::{
    has_active_amendment_between, has_active_supersedes_edge_between,
};
use cortex_core::db::nodes::get_node_by_namespace_and_uid;
use cortex_core::{
    MaintainersRegistry, Sensitivity, SqlitePool, is_valid_adr_uid, verify_no_symlink_chain_full,
    verify_policy_lock_nofollow,
};
use rusqlite::TransactionBehavior;
use serde_json::json;
use std::path::Path;
use std::process::ExitCode;

const MAX_CONFLICT_REASON_CHARS: usize = 512;

/// Public CLI entry point for `cortex adr conflict`.
pub fn cmd_adr_conflict(args: AdrConflictArgs) -> ExitCode {
    cmd_adr_conflict_inner(args, |explicit_db, target_summary, review_lines| {
        let tty = HumanTty::acquire_for_db("cortex adr conflict", explicit_db)?;
        tty.confirm_with_context("cortex adr conflict", target_summary, review_lines)
    })
}

/// Test-injectable implementation of `cortex adr conflict`.
pub(crate) fn cmd_adr_conflict_inner<F>(args: AdrConflictArgs, confirm_tty: F) -> ExitCode
where
    F: FnOnce(Option<&Path>, &str, &[String]) -> Result<String, String>,
{
    if let Err(msg) =
        crate::ipc::peer_process::ensure_human_non_subagent_process("cortex adr conflict")
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    cmd_adr_conflict_verified(args, confirm_tty)
}

fn cmd_adr_conflict_verified<F>(args: AdrConflictArgs, confirm_tty: F) -> ExitCode
where
    F: FnOnce(Option<&Path>, &str, &[String]) -> Result<String, String>,
{

    let mode = if args.declare { "declare" } else { "resolve" };
    let uid_a_in = args.uid_a.trim();
    let uid_b_in = args.uid_b.trim();
    if !is_valid_adr_uid(&uid_a_in.to_ascii_uppercase())
        || !is_valid_adr_uid(&uid_b_in.to_ascii_uppercase())
    {
        eprintln!(
            "cortex adr conflict: invalid ADR UID (`{uid_a_in}`, `{uid_b_in}`); expected ^[A-Z][A-Z0-9_-]{{1,63}}$"
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    if uid_a_in.eq_ignore_ascii_case(uid_b_in) {
        eprintln!("cortex adr conflict: self-conflict forbidden (`{uid_a_in}`)");
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }
    let reason = args.reason.trim();
    if reason.is_empty()
        || reason.chars().count() > MAX_CONFLICT_REASON_CHARS
        || reason.chars().any(char::is_control)
    {
        eprintln!(
            "cortex adr conflict: `--reason` must be non-empty, <= {MAX_CONFLICT_REASON_CHARS} chars, and free of control characters"
        );
        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
    }

    let ws = match resolve_workspace_or_cwd(args.workspace) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cortex adr conflict: {e}");
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        }
    };
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now_iso = monotonic_iso8601_utc();

    let policy_lock_opt = match verify_policy_lock_nofollow(&ws) {
        Ok(l) => l,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    let (reg_opt, maint_blake3) =
        match MaintainersRegistry::load_from_workspace_nofollow_with_blake3(&ws) {
            Ok(Some((r, d))) => (Some(r), Some(d)),
            Ok(None) => (None, None),
            Err(e) => {
                eprintln!("POLICY_TAMPER_DETECTED: failed loading `_genesis/maintainers.toml`: {e}");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
        };
    if let Err(msg) = ensure_registry_has_active_maintainers(reg_opt.as_ref(), &now_iso) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let gov_binding = GovernanceDigestBinding::from_loaded(policy_lock_opt.as_ref(), maint_blake3);

    let pre_backing = match scan_workspace_backing_adrs(
        &ws,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        &now_iso,
    ) {
        Ok(b) => b,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };
    let pre_hash_a = pre_backing.get(uid_a_in).map(|b| b.raw_blake3.clone());
    let pre_hash_b = pre_backing.get(uid_b_in).map(|b| b.raw_blake3.clone());

    let uses_explicit_db = args.db.is_some();
    let ro_db_path = resolve_cortex_db_path_no_create(args.db.as_deref());
    if let Err(msg) = verify_no_symlink_chain_full(&ro_db_path) {
        eprintln!("POLICY_TAMPER_DETECTED: {msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let (pre_src, pre_dst, pre_title_a, pre_title_b) =
        if ro_db_path.exists() {
            match open_sqlite_readonly_wal_safe(&ro_db_path, current_euid(), false) {
                OpenRoOutcome::Opened(ro_conn) => {
                    let na = match lookup_endpoint_checked(&ro_conn, &ws_ns, uid_a_in) {
                        Ok(n) => n,
                        Err((code, msg)) => {
                            eprintln!("{msg}");
                            return ExitCode::from(code);
                        }
                    };
                    let nb = match lookup_endpoint_checked(&ro_conn, &ws_ns, uid_b_in) {
                        Ok(n) => n,
                        Err((code, msg)) => {
                            eprintln!("{msg}");
                            return ExitCode::from(code);
                        }
                    };
                    if args.declare {
                        let (Some(a), Some(b)) = (na.as_ref(), nb.as_ref()) else {
                            eprintln!(
                                "cortex adr conflict --declare: both `{uid_a_in}` and `{uid_b_in}` must exist in SQLite namespace `{ws_ns}`"
                            );
                            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                        };
                        if let Err(msg) = validate_conflict_declare_endpoint(a)
                            .and_then(|_| validate_conflict_declare_endpoint(b))
                        {
                            eprintln!("cortex adr conflict: {msg}");
                            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                        }
                        for uid in [&a.uid, &b.uid] {
                            if let Err((code, msg)) = ensure_not_deprecated_in_verified_ledger(
                                &ws,
                                uid,
                                reg_opt.as_ref(),
                                policy_lock_opt.as_ref(),
                                &now_iso,
                            ) {
                                eprintln!("{msg}");
                                return ExitCode::from(code);
                            }
                        }
                        if has_active_supersedes_edge_between(&ro_conn, &ws_ns, &a.uid, &b.uid)
                            .unwrap_or(false)
                        {
                            eprintln!(
                                "CONFLICTS_WITH_SUPERSEDES_COLLISION: `{}` and `{}` already have an active SUPERSEDES edge",
                                a.uid, b.uid
                            );
                            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                        }
                        if has_active_amendment_between(&ro_conn, &ws_ns, &a.uid, &b.uid)
                            .unwrap_or(false)
                        {
                            eprintln!(
                                "CONFLICTS_WITH_AMENDS_COLLISION: `{}` and `{}` already have an active AMENDS link",
                                a.uid, b.uid
                            );
                            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                        }
                        let (cs, cd) = canonical_conflict_pair(&a.uid, &b.uid);
                        let (ta, tb) = if cs == a.uid {
                            (Some(a.title.clone()), Some(b.title.clone()))
                        } else {
                            (Some(b.title.clone()), Some(a.title.clone()))
                        };
                        (cs.to_string(), cd.to_string(), ta, tb)
                    } else {
                        let a_uid = na.as_ref().map(|n| n.uid.as_str()).unwrap_or(uid_a_in);
                        let b_uid = nb.as_ref().map(|n| n.uid.as_str()).unwrap_or(uid_b_in);
                        if !has_active_conflicts_with_edge_between(&ro_conn, &ws_ns, a_uid, b_uid)
                            .unwrap_or(false)
                        {
                            eprintln!(
                                "{NO_ACTIVE_CONFLICT_EDGE}: no active CONFLICTS_WITH edge between `{a_uid}` and `{b_uid}` in namespace `{ws_ns}`"
                            );
                            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                        }
                        let (cs, cd) = canonical_conflict_pair(a_uid, b_uid);
                        let ta = na.as_ref().filter(|n| n.uid == cs).or(nb.as_ref().filter(|n| n.uid == cs)).map(|n| n.title.clone());
                        let tb = nb.as_ref().filter(|n| n.uid == cd).or(na.as_ref().filter(|n| n.uid == cd)).map(|n| n.title.clone());
                        (cs.to_string(), cd.to_string(), ta, tb)
                    }
                }
                OpenRoOutcome::Absent => {
                    eprintln!(
                        "cortex adr conflict: SQLite database `{}` not found",
                        ro_db_path.display()
                    );
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
                OpenRoOutcome::Tamper(e) => {
                    eprintln!("POLICY_TAMPER_DETECTED: {e}");
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
                OpenRoOutcome::SandboxRestricted(e) | OpenRoOutcome::Unreadable(e) => {
                    eprintln!("cortex adr conflict: failed opening SQLite read-only: {e}");
                    return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
                }
            }
        } else {
            eprintln!(
                "cortex adr conflict: SQLite database `{}` not found",
                ro_db_path.display()
            );
            return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
        };

    let (target_summary, review_lines) = build_conflict_review_card_lines(
        &ws_ns,
        mode,
        &pre_src,
        &pre_dst,
        pre_title_a.as_deref(),
        pre_title_b.as_deref(),
        reason,
        args.signer.as_deref(),
    );
    if let Err(msg) = confirm_tty(args.db.as_deref(), &target_summary, &review_lines) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    // Post-PIN TOCTOU verification: governance lockfiles, DB symlink chain, backing-MD `raw_blake3`,
    // and SQLite `-wal`/`-shm` sidecars.
    if let Err(msg) =
        verify_governance_and_db_unchanged_post_pin(&ws, args.db.as_deref(), &gov_binding)
    {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    let post_backing = match scan_workspace_backing_adrs(
        &ws,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        &now_iso,
    ) {
        Ok(b) => b,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };
    let post_hash_a = post_backing.get(uid_a_in).map(|b| b.raw_blake3.clone());
    let post_hash_b = post_backing.get(uid_b_in).map(|b| b.raw_blake3.clone());
    if post_hash_a != pre_hash_a || post_hash_b != pre_hash_b {
        eprintln!(
            "POLICY_TAMPER_DETECTED: GOVERNANCE_CHANGED_SINCE_REVIEW (backing ADR Markdown changed while waiting for PIN confirmation)"
        );
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if args.declare {
        for uid in [&pre_src, &pre_dst] {
            if let Err((code, msg)) = ensure_not_deprecated_in_verified_ledger(
                &ws,
                uid,
                reg_opt.as_ref(),
                policy_lock_opt.as_ref(),
                &now_iso,
            ) {
                eprintln!("{msg}");
                return ExitCode::from(code);
            }
        }
    }

    let db_path = match resolve_cortex_db_path(args.db.clone()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cortex adr conflict: {e}");
            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
        }
    };
    if let Err(msg) = check_sqlite_sidecars_not_symlinks(&db_path) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }
    if let Err(msg) = guard_default_db_migration_while_daemon_active(&db_path) {
        eprintln!("{msg}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    let pool = match SqlitePool::open_cortex(&db_path, 1) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("cortex adr conflict: failed opening SQLite DB: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };
    let mut conn = match pool.acquire() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cortex adr conflict: failed acquiring SQLite connection: {e}");
            return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
        }
    };

    let node_a_opt = match lookup_endpoint_checked(&conn, &ws_ns, uid_a_in) {
        Ok(n) => n,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };
    let node_b_opt = match lookup_endpoint_checked(&conn, &ws_ns, uid_b_in) {
        Ok(n) => n,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };
    let uid_a_eff = node_a_opt.as_ref().map(|n| n.uid.as_str()).unwrap_or(uid_a_in);
    let uid_b_eff = node_b_opt.as_ref().map(|n| n.uid.as_str()).unwrap_or(uid_b_in);
    let (canon_src, canon_dst) = canonical_conflict_pair(uid_a_eff, uid_b_eff);
    let (src_node_opt, dst_node_opt) = if canon_src == uid_a_eff {
        (node_a_opt.as_ref(), node_b_opt.as_ref())
    } else {
        (node_b_opt.as_ref(), node_a_opt.as_ref())
    };
    let backing_src = post_backing.get(canon_src);
    let backing_dst = post_backing.get(canon_dst);

    let verified_signer_opt = match enforce_dual_endpoint_rbac(
        &conn,
        &ws_ns,
        mode,
        src_node_opt,
        dst_node_opt,
        backing_src,
        backing_dst,
        canon_src,
        canon_dst,
        reason,
        reg_opt.as_ref(),
        policy_lock_opt.as_ref(),
        args.signer.as_deref(),
        args.sign_key.as_deref(),
        &now_iso,
    ) {
        Ok(v) => v,
        Err((code, msg)) => {
            eprintln!("{msg}");
            return ExitCode::from(code);
        }
    };

    let (edge_id, stage_status, changed, both_non_local) = {
        let tx = match conn.transaction_with_behavior(TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("cortex adr conflict: transaction start failed: {e}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
        };
        let res: Result<(String, String, bool), (CanonicalExitCode, String)> = if args.declare {
            let (Some(sa), Some(sb)) = (src_node_opt, dst_node_opt) else {
                eprintln!(
                    "cortex adr conflict --declare: both `{canon_src}` and `{canon_dst}` must exist in SQLite namespace `{ws_ns}`"
                );
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            };
            if let (Some(reg), Some(vid)) = (reg_opt.as_ref(), verified_signer_opt.as_deref())
                && let Err(err) = check_in_tx_declare_veto(
                    &tx,
                    &ws_ns,
                    canon_src,
                    canon_dst,
                    sa,
                    sb,
                    backing_src,
                    backing_dst,
                    reg,
                    policy_lock_opt.as_ref(),
                    vid,
                    &now_iso,
                )
            {
                eprintln!("{}", err.1);
                return ExitCode::from(err.0);
            }
            upsert_conflict_edge_active_in_tx(&tx, &ws_ns, sa, sb, &now_iso, reason)
                .map(|o| (o.edge.edge_id, o.edge.stage_status.as_str().to_string(), o.changed))
                .map_err(|m| (CanonicalExitCode::ShallowRepoOrUsage, format!("cortex adr conflict: {m}")))
        } else {
            resolve_conflict_edge_in_tx(&tx, &ws_ns, canon_src, canon_dst, &now_iso, reason)
                .map(|edges| (edges[0].edge_id.clone(), edges[0].stage_status.as_str().to_string(), true))
                .map_err(|m| (CanonicalExitCode::ShallowRepoOrUsage, format!("cortex adr conflict: {m}")))
        };
        // Read live sensitivity inside `tx` so a concurrent change to `local_only` never leaks
        // into `events.sqlite` `audit_ledger` (`H12`).
        let live_both_non_local = matches!(
            (
                get_node_by_namespace_and_uid(&tx, &ws_ns, canon_src).ok().flatten().map(|n| n.sensitivity),
                get_node_by_namespace_and_uid(&tx, &ws_ns, canon_dst).ok().flatten().map(|n| n.sensitivity),
            ),
            (
                Some(Sensitivity::Public | Sensitivity::Shareable),
                Some(Sensitivity::Public | Sensitivity::Shareable)
            )
        );
        match res {
            Ok((eid, st, ch)) => {
                if let Err(e) = tx.commit() {
                    eprintln!("cortex adr conflict: commit failed: {e}");
                    return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
                }
                (eid, st, ch, live_both_non_local)
            }
            Err((code, msg)) => {
                eprintln!("{msg}");
                return ExitCode::from(code);
            }
        }
    };

    let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
    drop(conn);
    drop(pool);

    if !uses_explicit_db {
        notify_running_daemon_wal_sync(&ws);
    }

    let audit_events_db = resolve_audit_events_db_if_available(args.db.as_deref());
    let (audit_target, audit_detail) = if both_non_local {
        (
            Some(edge_id.as_str()),
            json!({
                "mode": mode,
                "src_uid": canon_src,
                "dst_uid": canon_dst,
                "edge_id": edge_id,
                "stage_status": stage_status,
                "changed": changed,
                "reason": reason,
            }),
        )
    } else {
        (
            None,
            json!({
                "mode": mode,
                "stage_status": stage_status,
                "changed": changed,
                "sensitivity_redacted": true,
            }),
        )
    };
    if let Err(e) = append_governance_audit_entry(
        audit_events_db.as_deref(),
        args.signer.as_deref().unwrap_or("local_human_tty"),
        "ADR_CONFLICT",
        audit_target,
        &ws_ns,
        audit_detail,
        &now_iso,
    ) {
        eprintln!("{e}");
        return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
    }

    if args.json {
        println!(
            "{}",
            json!({
                "ok": true,
                "mode": mode,
                "namespace": ws_ns,
                "src_uid": canon_src,
                "dst_uid": canon_dst,
                "edge_id": edge_id,
                "stage_status": stage_status,
                "changed": changed,
            })
        );
    } else {
        println!(
            "cortex adr conflict: {mode}d {canon_src} <-> {canon_dst} (edge_id={edge_id}, stage_status={stage_status}, changed={changed})"
        );
    }
    ExitCode::from(CanonicalExitCode::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::db::adr_epistemic_ops::upsert_adr_amendment_active;
    use cortex_core::db::edges_ops::{insert_edge_for_namespace, list_active_edges};
    use cortex_core::{
        AdrAmendmentOrigin, ApprovalAttestation, AuditLedgerStore, CortexEngine, EdgeRelation,
        EpistemicStatus, NewEdge, NewNode, NodeType, Reversibility, StageStatus,
        sign_adr_ssh_keygen,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    struct TestWs(PathBuf);
    impl TestWs {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "cx-adr-conflict-unit-{tag}-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(p.join(".git")).expect("mkdir .git");
            fs::create_dir_all(p.join("docs/adr")).expect("mkdir docs/adr");
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestWs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn seed_node(
        eng: &CortexEngine,
        ns: &str,
        uid: &str,
        nt: NodeType,
        epistemic: EpistemicStatus,
        sens: Sensitivity,
        body: &str,
    ) {
        let att = match epistemic {
            EpistemicStatus::Provisional => ApprovalAttestation::Provisional,
            EpistemicStatus::Constitutional => ApprovalAttestation::ConstitutionGenesis {
                constitution_blake3: "test-const".into(),
            },
            EpistemicStatus::HumanVerified => ApprovalAttestation::TestSynthetic {
                reviewer_id: "conflict-test".into(),
            },
        };
        eng.insert_node_attested(
            &NewNode {
                uid: uid.into(),
                namespace: ns.into(),
                node_type: nt,
                title: format!("Title for {uid}"),
                body: body.into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: epistemic,
                stage_status: StageStatus::Active,
                sensitivity: Some(sens),
                model_id: None,
                valid_from: "2026-06-01T00:00:00Z".into(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-06-01T00:00:00Z".into(),
            },
            &att,
        )
        .expect("seed node");
    }

    fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
        let kp = dir.join(format!("{name}_ed25519"));
        assert!(
            Command::new("ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&kp)
                .status()
                .expect("ssh-keygen")
                .success()
        );
        let pubkey = fs::read_to_string(kp.with_extension("pub"))
            .expect("pub")
            .trim()
            .to_string();
        (kp, pubkey)
    }

    fn ok_tty(_: Option<&Path>, _: &str, _: &[String]) -> Result<String, String> {
        Ok("tty_pin_verified".into())
    }

    fn base_args(ws: &Path, db: &Path, a: &str, b: &str, declare: bool) -> AdrConflictArgs {
        AdrConflictArgs {
            uid_a: a.into(),
            uid_b: b.into(),
            declare,
            resolve: !declare,
            reason: "incompatible timeout contract".into(),
            signer: None,
            sign_key: None,
            workspace: Some(ws.to_path_buf()),
            db: Some(db.to_path_buf()),
            json: true,
        }
    }

    #[test]
    fn solo_declare_idempotent_resolve_validations_and_h12_audit_redaction() {
        let ws = TestWs::new("solo");
        let db = ws.path().join("cortex.sqlite");
        let ns = resolve_workspace_namespace(ws.path(), None);
        {
            let eng = CortexEngine::open(&db, None, None, None, 2).unwrap();
            seed_node(
                &eng,
                &ns,
                "ADR-0010",
                NodeType::Decision,
                EpistemicStatus::HumanVerified,
                Sensitivity::Shareable,
                "## Decision\n\nUse 5000ms timeout.\n",
            );
            seed_node(
                &eng,
                &ns,
                "ADR-0020",
                NodeType::Decision,
                EpistemicStatus::HumanVerified,
                Sensitivity::Shareable,
                "## Decision\n\nUse 15000ms timeout.\n",
            );
            seed_node(
                &eng,
                &ns,
                "ADR-0030",
                NodeType::Decision,
                EpistemicStatus::HumanVerified,
                Sensitivity::LocalOnly,
                "## Decision\n\nPrivate local timeout.\n",
            );
            seed_node(
                &eng,
                &ns,
                "ADR-PROV",
                NodeType::Decision,
                EpistemicStatus::Provisional,
                Sensitivity::Shareable,
                "draft",
            );
            seed_node(
                &eng,
                &ns,
                "AX-001",
                NodeType::Axiom,
                EpistemicStatus::Constitutional,
                Sensitivity::Public,
                "const",
            );
            seed_node(
                &eng,
                &ns,
                "RULE-001",
                NodeType::Rule,
                EpistemicStatus::HumanVerified,
                Sensitivity::Shareable,
                "rule",
            );
            seed_node(
                &eng,
                "ws:other-tenant",
                "ADR-FOREIGN",
                NodeType::Decision,
                EpistemicStatus::HumanVerified,
                Sensitivity::Shareable,
                "foreign",
            );
        }

        // Self-conflict, PROVISIONAL, CONSTITUTIONAL, Rule, and foreign-namespace BOLA rejected.
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0010", "ADR-0010", true), ok_tty),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0010", "ADR-PROV", true), ok_tty),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0010", "AX-001", true), ok_tty),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0010", "RULE-001", true), ok_tty),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        // Case-insensitive foreign-namespace BOLA fails closed with EXIT 78.
        assert_eq!(
            cmd_adr_conflict_verified(
                base_args(ws.path(), &db, "ADR-0010", "adr-foreign", true),
                ok_tty
            ),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );
        // Resolve without active conflict fails with EXIT 64.
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0010", "ADR-0020", false), ok_tty),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );

        // Declare reversed args (`ADR-0020`, `adr-0010`) -> canonicalized `(ADR-0010, ADR-0020)`.
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0020", "adr-0010", true), ok_tty),
            ExitCode::from(CanonicalExitCode::Ok)
        );
        // Idempotent second declare leaves rev_seq == 1 (zero WAL/revision churn).
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0010", "ADR-0020", true), ok_tty),
            ExitCode::from(CanonicalExitCode::Ok)
        );
        {
            let pool = SqlitePool::open_cortex(&db, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let active = list_active_edges(&conn).unwrap();
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].src_uid, "ADR-0010");
            assert_eq!(active[0].dst_uid, "ADR-0020");
            assert_eq!(active[0].relation, EdgeRelation::ConflictsWith);
            assert_eq!(active[0].rev_seq, 1);
        }

        // Declare involving LocalOnly `ADR-0030` redacts audit_ledger entry under H12.
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0010", "ADR-0030", true), ok_tty),
            ExitCode::from(CanonicalExitCode::Ok)
        );
        let events_db = ws.path().join("events.sqlite");
        let ledger = AuditLedgerStore::open_readonly(&events_db).unwrap();
        let entries = ledger.list_entries(20).unwrap();
        let redacted = entries
            .iter()
            .find(|e| e.action == "ADR_CONFLICT" && e.detail_json.contains("sensitivity_redacted"))
            .expect("expected H12 redacted ADR_CONFLICT entry");
        assert!(redacted.target_uid.is_none());
        assert!(!redacted.detail_json.contains("ADR-0030"));
        assert!(!redacted.detail_json.contains("incompatible timeout contract"));

        // Resolve `(ADR-0020, ADR-0010)` succeeds cleanly.
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0020", "ADR-0010", false), ok_tty),
            ExitCode::from(CanonicalExitCode::Ok)
        );
        // Active SUPERSEDES or AMENDS blocks `--declare`.
        {
            let pool = SqlitePool::open_cortex(&db, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let _ = upsert_adr_amendment_active(
                &conn,
                &ns,
                "ADR-0020",
                "ADR-0010",
                AdrAmendmentOrigin::CliDb,
                "2026-06-05T00:00:00Z",
                "amend test",
            )
            .unwrap();
        }
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0010", "ADR-0020", true), ok_tty),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
        {
            let pool = SqlitePool::open_cortex(&db, 1).unwrap();
            let conn = pool.acquire().unwrap();
            let _ = insert_edge_for_namespace(
                &conn,
                &ns,
                &NewEdge {
                    edge_id: "EDGE-SUP-TEST".into(),
                    src_uid: "ADR-0020".into(),
                    dst_uid: "ADR-0030".into(),
                    relation: EdgeRelation::Supersedes,
                    weight: 1.0,
                    stage_status: StageStatus::Active,
                    valid_from: "2026-06-06T00:00:00Z".into(),
                    updated_at: "2026-06-06T00:00:00Z".into(),
                },
            )
            .unwrap();
        }
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-0020", "ADR-0030", true), ok_tty),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
        );
    }

    #[test]
    fn post_pin_backing_md_toctou_and_team_dual_endpoint_rbac_veto_rules() {
        let ws = TestWs::new("team-toctou");
        let db = ws.path().join("cortex.sqlite");
        let ns = resolve_workspace_namespace(ws.path(), None);
        let keys_dir = ws.path().join("keys");
        fs::create_dir_all(&keys_dir).unwrap();
        let (auth_key, auth_pub) = gen_key(&keys_dir, "auth");
        let (global_key, global_pub) = gen_key(&keys_dir, "global");
        let (sec_key, sec_pub) = gen_key(&keys_dir, "sec");

        fs::create_dir_all(ws.path().join("_genesis")).unwrap();
        fs::write(
            ws.path().join("_genesis/maintainers.toml"),
            format!(
                r#"version = "1.0"
quorum_two_way_door = 1
quorum_one_way_door = 1

[[maintainers]]
id = "auth-lead"
role = "auth"
scopes = ["crates/auth/**"]
pubkey = "{auth_pub}"

[[maintainers]]
id = "global-lead"
role = "platform"
scopes = ["**"]
pubkey = "{global_pub}"

[[maintainers]]
id = "sec-vetoer"
role = "security"
scopes = ["**"]
pubkey = "{sec_pub}"

[[approval_policies]]
name = "security-veto"
path_globs = ["**"]
min_quorum = 1
veto_roles = ["security"]
"#
            ),
        )
        .unwrap();

        let adr_a_path = ws.path().join("docs/adr/ADR-A1.md");
        let adr_b_path = ws.path().join("docs/adr/ADR-B2.md");
        fs::write(
            &adr_a_path,
            "---\nuid: ADR-A1\ntitle: Auth Policy\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\n## Decision\n\nAuth policy.\n",
        )
        .unwrap();
        fs::write(
            &adr_b_path,
            "---\nuid: ADR-B2\ntitle: Billing Policy\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/billing/**\"\n---\n\n## Decision\n\nBilling policy.\n",
        )
        .unwrap();
        {
            let eng = CortexEngine::open(&db, None, None, None, 2).unwrap();
            seed_node(
                &eng,
                &ns,
                "ADR-A1",
                NodeType::Decision,
                EpistemicStatus::HumanVerified,
                Sensitivity::Shareable,
                "path_globs: [\"crates/auth/**\"]\n\n## Decision\n\nAuth policy.\n",
            );
            seed_node(
                &eng,
                &ns,
                "ADR-B2",
                NodeType::Decision,
                EpistemicStatus::HumanVerified,
                Sensitivity::Shareable,
                "path_globs: [\"crates/billing/**\"]\n\n## Decision\n\nBilling policy.\n",
            );
        }

        // 1. Backing-MD mutated during PIN wait -> TOCTOU aborts EXIT 78.
        let mut toctou_args = base_args(ws.path(), &db, "ADR-A1", "ADR-B2", true);
        toctou_args.signer = Some("global-lead".into());
        toctou_args.sign_key = Some(global_key.clone());
        let adr_a_clone = adr_a_path.clone();
        let rc = cmd_adr_conflict_verified(toctou_args, move |_, _, _| {
            fs::write(
                &adr_a_clone,
                "---\nuid: ADR-A1\ntitle: Auth Policy Tampered\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\n---\n\n## Decision\n\nTampered.\n",
            )
            .unwrap();
            Ok("tty_pin_verified".into())
        });
        assert_eq!(rc, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        // Restore original backing MD.
        fs::write(
            &adr_a_path,
            "---\nuid: ADR-A1\ntitle: Auth Policy\nepistemic_status: HUMAN_VERIFIED\nreversibility: one_way_door\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\n## Decision\n\nAuth policy.\n",
        )
        .unwrap();

        // 2. Unsigned call in team repo rejected EXIT 78.
        assert_eq!(
            cmd_adr_conflict_verified(base_args(ws.path(), &db, "ADR-A1", "ADR-B2", true), ok_tty),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );

        // 3. Signer covering only `crates/auth/**` rejected on dual-endpoint `scope_a ∪ scope_b`.
        let mut scoped_args = base_args(ws.path(), &db, "ADR-A1", "ADR-B2", true);
        scoped_args.signer = Some("auth-lead".into());
        scoped_args.sign_key = Some(auth_key);
        assert_eq!(
            cmd_adr_conflict_verified(scoped_args, ok_tty),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );

        // 4. Global signer covering both domains succeeds.
        let mut ok_args = base_args(ws.path(), &db, "ADR-A1", "ADR-B2", true);
        ok_args.signer = Some("global-lead".into());
        ok_args.sign_key = Some(global_key.clone());
        assert_eq!(
            cmd_adr_conflict_verified(ok_args, ok_tty),
            ExitCode::from(CanonicalExitCode::Ok)
        );

        // 5. Record a real DB veto on `ADR-A1` -> `--resolve` MUST STILL SUCCEED (bypasses vetoers),
        //    whereas a subsequent `--declare` MUST FAIL CLOSED (`EXIT 78`).
        {
            let pool = SqlitePool::open_cortex(&db, 1).unwrap();
            let conn = pool.acquire().unwrap();
            cortex_core::db::nodes::request_hitl_mutation_for_namespace(
                &conn,
                "HITL-VETO-A1",
                &ns,
                "ADR-A1",
                1,
                cortex_core::HitlAction::Deprecate,
                "sec-vetoer",
                "security veto",
                "2026-06-08T00:00:00Z",
            )
            .unwrap();
            let sig = sign_adr_ssh_keygen(&sec_key, "ADR-A1", "veto-digest").unwrap();
            cortex_core::db::record_hitl_approval(
                &conn,
                "HITL-VETO-A1",
                "sec-vetoer",
                "maintainer_veto_sshsig",
                Some(&sig),
                "2026-06-08T00:00:00Z",
            )
            .unwrap();
        }
        let mut resolve_args = base_args(ws.path(), &db, "ADR-A1", "ADR-B2", false);
        resolve_args.signer = Some("global-lead".into());
        resolve_args.sign_key = Some(global_key.clone());
        assert_eq!(
            cmd_adr_conflict_verified(resolve_args, ok_tty),
            ExitCode::from(CanonicalExitCode::Ok)
        );

        let mut redeclare_args = base_args(ws.path(), &db, "ADR-A1", "ADR-B2", true);
        redeclare_args.signer = Some("global-lead".into());
        redeclare_args.sign_key = Some(global_key);
        assert_eq!(
            cmd_adr_conflict_verified(redeclare_args, ok_tty),
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );
    }
}
