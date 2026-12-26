//! `--import-ledger` reconciliation and post-PIN TOCTOU helpers for `cortex adr review`.

#![forbid(unsafe_code)]

use super::adr_cmd::resolve_audit_events_db_if_available;
use super::adr_review_card::{GovernanceDigestBinding, verify_governance_and_db_unchanged_post_pin};
use super::adr_review_cmd::{ReviewMode, tamper_err, usage_err};
use super::adr_review_helpers::{
    BackingAdrRecord, preflight_ledger_and_solo_pin, scan_workspace_backing_adrs,
};
use super::adr_review_lifecycle_card::build_import_ledger_review_card_lines;
use super::common::{
    compute_workspace_namespace_readonly, resolve_cortex_db_path_no_create,
    resolve_workspace_namespace,
};
use super::governance::append_governance_audit_entry;
use crate::exit_codes::CanonicalExitCode;
use crate::ipc::current_euid;
use cortex_core::adr_health::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
use cortex_core::adr_lifecycle::sigs::verify_adr_lifecycle_entry_against_policy;
use cortex_core::adr_lifecycle::solo_pin::write_solo_lifecycle_pin;
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_REL_PATH, AdrLifecycleStatus, load_adr_lifecycle_ledger_nofollow_with_raw,
};
use cortex_core::db::adr_epistemic_ops::{
    get_adr_epistemic_meta, upsert_adr_epistemic_lifecycle,
};
use cortex_core::db::get_node_by_namespace_and_uid;
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::md_sync_lifecycle::{
    DeferredLifecycleSupersedes, VerifiedLifecycleMatch, apply_verified_lifecycle_deprecation,
    apply_verified_lifecycle_veto_h8, reconcile_deferred_lifecycle_supersedes,
};
use cortex_core::{
    Constitution, EpistemicStatus, MaintainersRegistry, NodeRecord, NodeType, PolicyLockfile,
    StageStatus, build_canonical_adr_stored_body, effective_quorum_floor,
    verify_policy_lock_nofollow,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub(super) fn verify_governance_only_post_pin(
    ws: &Path,
    expected: &GovernanceDigestBinding,
) -> Result<(), (CanonicalExitCode, String)> {
    let lock = verify_policy_lock_nofollow(ws).map_err(tamper_err)?;
    let maint = MaintainersRegistry::load_from_workspace_nofollow_with_blake3(ws).map_err(|e| {
        tamper_err(format!(
            "POLICY_TAMPER_DETECTED: failed reloading maintainers: {e}"
        ))
    })?;
    let current =
        GovernanceDigestBinding::from_loaded(lock.as_ref(), maint.as_ref().map(|(_, d)| *d));
    if current != *expected {
        return Err(tamper_err(
            "POLICY_TAMPER_DETECTED: GOVERNANCE_CHANGED_SINCE_REVIEW (`policy.lock.json` or `_genesis/maintainers.toml` changed while waiting for PIN confirmation)",
        ));
    }
    Ok(())
}

pub(super) fn verify_ledger_unchanged_post_pin(
    ws: &Path,
    expected_digest: Option<[u8; 32]>,
) -> Result<(), (CanonicalExitCode, String)> {
    let loaded = load_adr_lifecycle_ledger_nofollow_with_raw(ws).map_err(|e| {
        tamper_err(format!(
            "POLICY_TAMPER_DETECTED: FILE_CHANGED_SINCE_REVIEW (`{ADR_LIFECYCLE_LEDGER_REL_PATH}` unreadable post-PIN: {e})"
        ))
    })?;
    let actual_digest = loaded.as_ref().map(|(_, _, d)| *d);
    match (expected_digest, actual_digest) {
        (None, None) => Ok(()),
        (Some(exp), Some(act)) if constant_time_eq(&exp, &act) => Ok(()),
        _ => Err(tamper_err(format!(
            "POLICY_TAMPER_DETECTED: FILE_CHANGED_SINCE_REVIEW (`{ADR_LIFECYCLE_LEDGER_REL_PATH}` changed while waiting for PIN confirmation)"
        ))),
    }
}

pub(super) type RoNodeWithMeta = (NodeRecord, Option<cortex_core::AdrEpistemicMetaRecord>);

pub(super) fn read_ro_node_and_meta(
    explicit_db: Option<&Path>,
    ws_ns: &str,
    uid: &str,
    check_foreign_bola: bool,
) -> Result<Option<RoNodeWithMeta>, (CanonicalExitCode, String)> {
    let db_path = resolve_cortex_db_path_no_create(explicit_db);
    if let Err(msg) = cortex_core::verify_no_symlink_chain_full(&db_path) {
        return Err(tamper_err(msg));
    }
    let conn = match open_sqlite_readonly_wal_safe(&db_path, current_euid(), false) {
        OpenRoOutcome::Opened(c) => c,
        OpenRoOutcome::Absent => return Ok(None),
        OpenRoOutcome::Tamper(msg) => return Err(tamper_err(msg)),
        OpenRoOutcome::SandboxRestricted(msg) | OpenRoOutcome::Unreadable(msg) => {
            return Err((CanonicalExitCode::SandboxUnavailable, msg));
        }
    };
    let has_nodes: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nodes')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !has_nodes {
        return Ok(None);
    }
    let Some(node) = get_node_by_namespace_and_uid(&conn, ws_ns, uid)
        .map_err(|e| usage_err(format!("SQLite lookup failed: {e}")))?
    else {
        if check_foreign_bola
            && let Some(foreign) = cortex_core::db::get_node_by_uid(&conn, uid)
                .map_err(|e| usage_err(format!("SQLite lookup failed: {e}")))?
            && !crate::ipc::is_namespace_within_boundary(ws_ns, &foreign.namespace)
        {
            return Err(tamper_err(format!(
                "NAMESPACE_BOLA_DENIED: target namespace '{}' is outside workspace boundary '{ws_ns}'",
                foreign.namespace
            )));
        }
        return Ok(None);
    };
    let meta = get_adr_epistemic_meta(&conn, ws_ns, &node.uid).ok().flatten();
    Ok(Some((node, meta)))
}

/// Strictly read-only pre-PIN validation of `--superseded-by <BY_UID>` against SQLite
/// (foreign-namespace BOLA, existence, `ACTIVE` + `HUMAN_VERIFIED`/`CONSTITUTIONAL`,
/// `Decision`/`Axiom` type constraint, and `SUPERSEDES` acyclicity).
#[allow(clippy::too_many_arguments)]
pub(super) fn validate_superseded_by_ro(
    explicit_db: Option<&Path>,
    ws_ns: &str,
    target_uid: &str,
    target_node_type: NodeType,
    sup_uid: &str,
    check_foreign_bola: bool,
    require_in_db: bool,
) -> Result<Option<NodeRecord>, (CanonicalExitCode, String)> {
    let db_path = resolve_cortex_db_path_no_create(explicit_db);
    if let Err(msg) = cortex_core::verify_no_symlink_chain_full(&db_path) {
        return Err(tamper_err(msg));
    }
    let conn = match open_sqlite_readonly_wal_safe(&db_path, current_euid(), false) {
        OpenRoOutcome::Opened(c) => c,
        OpenRoOutcome::Absent => {
            if require_in_db {
                return Err(usage_err(format!(
                    "SUPERSEDES_TARGET_NOT_FOUND: replacement UID '{sup_uid}' not found in namespace '{ws_ns}'"
                )));
            }
            return Ok(None);
        }
        OpenRoOutcome::Tamper(msg) => return Err(tamper_err(msg)),
        OpenRoOutcome::SandboxRestricted(msg) | OpenRoOutcome::Unreadable(msg) => {
            return Err((CanonicalExitCode::SandboxUnavailable, msg));
        }
    };
    let has_nodes: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nodes')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !has_nodes {
        if require_in_db {
            return Err(usage_err(format!(
                "SUPERSEDES_TARGET_NOT_FOUND: replacement UID '{sup_uid}' not found in namespace '{ws_ns}'"
            )));
        }
        return Ok(None);
    }
    let in_ns = get_node_by_namespace_and_uid(&conn, ws_ns, sup_uid)
        .map_err(|e| usage_err(format!("SQLite lookup failed: {e}")))?;
    if in_ns.is_none() {
        if check_foreign_bola
            && let Some(foreign) = cortex_core::db::get_node_by_uid(&conn, sup_uid)
                .map_err(|e| usage_err(format!("SQLite lookup failed: {e}")))?
            && !crate::ipc::is_namespace_within_boundary(ws_ns, &foreign.namespace)
        {
            return Err(tamper_err(format!(
                "NAMESPACE_BOLA_DENIED: replacement UID '{sup_uid}' belongs to namespace '{}' outside workspace boundary '{ws_ns}'",
                foreign.namespace
            )));
        }
        if require_in_db {
            return Err(usage_err(format!(
                "SUPERSEDES_TARGET_NOT_FOUND: replacement UID '{sup_uid}' not found in namespace '{ws_ns}'"
            )));
        }
        return Ok(None);
    }
    let validated = super::adr_supersede_link::validate_superseding_replacement_in_tx(
        &conn,
        ws_ns,
        target_uid,
        target_node_type,
        sup_uid,
    )?;
    Ok(Some(validated))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_import_ledger_mode<F>(
    ws: &Path,
    explicit_db: Option<PathBuf>,
    cortex_home: Option<&Path>,
    reg_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    gov_binding: &GovernanceDigestBinding,
    now_iso: &str,
    emit_json: bool,
    confirm_tty: F,
) -> Result<(), (CanonicalExitCode, String)>
where
    F: FnOnce(&str, &[String]) -> Result<String, String>,
{
    let Some((ledger, raw_bytes, raw_digest)) = load_adr_lifecycle_ledger_nofollow_with_raw(ws)
        .map_err(|e| tamper_err(format!("POLICY_TAMPER_DETECTED: {e}")))?
    else {
        return Err(usage_err(format!(
            "cortex adr review --import-ledger: `{ADR_LIFECYCLE_LEDGER_REL_PATH}` does not exist"
        )));
    };
    let adrs = scan_workspace_backing_adrs(ws, reg_opt, policy_lock_opt, now_iso)?;
    let constitution = Constitution::load_from_workspace(ws).map(|(c, _)| c).ok();

    let mut verified_matches: BTreeMap<String, (BackingAdrRecord, VerifiedLifecycleMatch)> =
        BTreeMap::new();
    let mut active_uids = Vec::new();
    let mut deprecated_uids = Vec::new();

    for (uid, entry) in &ledger.entries {
        if constitution
            .as_ref()
            .is_some_and(|c| c.axioms.iter().any(|a| a.id.trim().eq_ignore_ascii_case(uid)))
        {
            return Err(tamper_err(format!(
                "CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: ledger entry `{uid}` targets a CONSTITUTIONAL axiom"
            )));
        }
        let Some(backing) = adrs.get(uid) else {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: ledger entry `{uid}` has no backing Markdown ADR in `docs/adr/` or `_cortex/decisions/`"
            )));
        };
        if backing.uid != *uid {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: ledger entry `{uid}` case-mismatches backing ADR `{}`",
                backing.uid
            )));
        }
        if !backing.is_git_ledger_shareable() || backing.stamp_tampered {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: ledger entry `{uid}` targets a non-shareable, constitutional, or tampered ADR"
            )));
        }
        let Some(ref bound_digest) = backing.target_bound_digest else {
            return Err(tamper_err(format!(
                "POLICY_TAMPER_DETECTED: backing ADR `{uid}` is missing a valid `stamped_blake3`"
            )));
        };
        let scope = backing.as_scope_target();
        let lock_floor = policy_lock_opt
            .map(|l| effective_quorum_floor(&l.effective_controls, scope.is_high_risk))
            .unwrap_or(1);

        let matched = if let Some(reg) = reg_opt {
            let empty_v = BTreeSet::new();
            let vetoers = if entry.status == AdrLifecycleStatus::Active {
                &backing.git_vetoers
            } else {
                &empty_v
            };
            let audit = verify_adr_lifecycle_entry_against_policy(
                reg,
                &ledger.ledger_id,
                uid,
                entry,
                bound_digest,
                &scope,
                lock_floor,
                vetoers,
                now_iso,
            )
            .map_err(|e| tamper_err(format!("POLICY_TAMPER_DETECTED: {e}")))?;
            if !audit.verdict.is_approved() {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: ledger entry `{uid}` failed team quorum/policy verification: {}",
                    audit.verdict.reason().unwrap_or("denied")
                )));
            }
            VerifiedLifecycleMatch {
                entry: entry.clone(),
                verified_signers: audit.verified_approvers,
                channel: "maintainer_lifecycle_sshsig",
            }
        } else {
            if lock_floor > 1 {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {lock_floor} > 1 for `{uid}` without `_genesis/maintainers.toml`"
                )));
            }
            if !constant_time_eq(entry.target_bound_digest.as_bytes(), bound_digest.as_bytes()) {
                return Err(tamper_err(format!(
                    "POLICY_TAMPER_DETECTED: ledger entry `{uid}` target_bound_digest does not match `{}`",
                    backing.rel_str
                )));
            }
            VerifiedLifecycleMatch {
                entry: entry.clone(),
                verified_signers: BTreeSet::from(["local_human_solo_pin".to_string()]),
                channel: "solo_lifecycle_pin_verified",
            }
        };

        if entry.status == AdrLifecycleStatus::Deprecated {
            deprecated_uids.push(uid.clone());
        } else {
            active_uids.push(uid.clone());
        }
        verified_matches.insert(uid.clone(), (backing.clone(), matched));
    }

    if reg_opt.is_none() {
        preflight_ledger_and_solo_pin(ws, false, cortex_home)?;
    }

    let ro_ns = compute_workspace_namespace_readonly(ws);
    let ledger_hex = blake3::hash(&raw_bytes).to_hex().to_string();
    let (target_summary, review_card) = build_import_ledger_review_card_lines(
        &ro_ns,
        &ledger.ledger_id,
        ledger.revision,
        &ledger_hex,
        &active_uids,
        &deprecated_uids,
        reg_opt.is_some(),
    );
    confirm_tty(&target_summary, &review_card).map_err(tamper_err)?;

    verify_governance_and_db_unchanged_post_pin(ws, explicit_db.as_deref(), gov_binding)
        .map_err(tamper_err)?;
    verify_ledger_unchanged_post_pin(ws, Some(raw_digest))?;

    let audit_events_db = resolve_audit_events_db_if_available(explicit_db.as_deref());
    let db_handle = super::common::open_local_cli_sqlite_only(explicit_db).map_err(|e| {
        if e.contains("POLICY_TAMPER_DETECTED") {
            tamper_err(e)
        } else {
            (CanonicalExitCode::SandboxUnavailable, e)
        }
    })?;
    let ws_ns = resolve_workspace_namespace(ws, None);
    let mut conn = db_handle.pool.acquire().map_err(|e| {
        (
            CanonicalExitCode::SandboxUnavailable,
            format!("DB acquire failed: {e}"),
        )
    })?;
    let model_id = super::common::read_sqlite_meta_model_id(&conn);

    let mut active_updated = 0usize;
    let mut unsynced_active_skipped = 0usize;
    let mut deprecated_applied = 0usize;
    let mut deferred_supersedes: Vec<DeferredLifecycleSupersedes> = Vec::new();

    for (uid, (backing, matched)) in &verified_matches {
        if matched.entry.status == AdrLifecycleStatus::Deprecated {
            let stored_body = build_canonical_adr_stored_body(
                &backing.parsed_body,
                &backing.path_globs,
                &backing.risk_tags,
            );
            let vf = backing
                .valid_from
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(now_iso);
            let horizon = backing.review_horizon_days.unwrap_or(180).max(1);
            let (_rec, def_opt) = if backing.is_policy_vetoed && !backing.git_vetoer_sigs.is_empty()
            {
                apply_verified_lifecycle_veto_h8(
                    &mut conn,
                    None,
                    &ws_ns,
                    uid,
                    &backing.title,
                    &stored_body,
                    NodeType::Decision,
                    backing.reversibility,
                    Some(backing.sensitivity),
                    vf,
                    horizon,
                    &model_id,
                    matched,
                    &backing.git_vetoer_sigs,
                    now_iso,
                    audit_events_db.as_deref(),
                )
            } else {
                apply_verified_lifecycle_deprecation(
                    &mut conn,
                    None,
                    &ws_ns,
                    uid,
                    &backing.title,
                    &stored_body,
                    NodeType::Decision,
                    backing.reversibility,
                    Some(backing.sensitivity),
                    vf,
                    horizon,
                    &model_id,
                    matched,
                    now_iso,
                    audit_events_db.as_deref(),
                )
            }
            .map_err(|e| {
                usage_err(format!(
                    "failed applying ledger deprecation for `{uid}`: {e}"
                ))
            })?;
            if let Some(def) = def_opt {
                deferred_supersedes.push(def);
            }
            deprecated_applied += 1;
        } else {
            let existing_opt = get_node_by_namespace_and_uid(&conn, &ws_ns, uid)
                .map_err(|e| usage_err(format!("DB lookup failed for `{uid}`: {e}")))?;
            if let Some(node) = existing_opt
                && node.stage_status == StageStatus::Active
                && node.epistemic_status == EpistemicStatus::HumanVerified
            {
                let _ = upsert_adr_epistemic_lifecycle(
                    &conn,
                    &ws_ns,
                    &node.uid,
                    matched.entry.last_reviewed_at.as_deref(),
                    matched.entry.contest_status.as_str(),
                    matched.entry.contest_reason.as_deref(),
                    None,
                    now_iso,
                )
                .map_err(|e| {
                    usage_err(format!("epistemic meta upsert failed for `{uid}`: {e}"))
                })?;
                active_updated += 1;
            } else {
                unsynced_active_skipped += 1;
            }
        }
    }

    if !deferred_supersedes.is_empty() {
        reconcile_deferred_lifecycle_supersedes(&conn, None, &deferred_supersedes)
            .map_err(|e| usage_err(format!("Pass-2 supersedes reconciliation failed: {e}")))?;
    }
    drop(conn);
    db_handle.checkpoint_and_notify_daemon(ws);

    let mut solo_pin_written = false;
    if reg_opt.is_none()
        && let Some(ch) = cortex_home
    {
        write_solo_lifecycle_pin(ch, ws, &raw_bytes, ledger.revision).map_err(|e| {
            (
                CanonicalExitCode::SandboxUnavailable,
                format!(
                    "SQLite reconciled, but writing solo lifecycle pin failed ({e}); retry `cortex adr review --import-ledger`"
                ),
            )
        })?;
        solo_pin_written = true;
    }

    append_governance_audit_entry(
        audit_events_db.as_deref(),
        "local_human_tty",
        ReviewMode::ImportLedger.audit_action(),
        None,
        &ws_ns,
        json!({
            "ledger_id": ledger.ledger_id,
            "revision": ledger.revision,
            "ledger_blake3": ledger_hex,
            "active_updated": active_updated,
            "unsynced_active_skipped": unsynced_active_skipped,
            "deprecated_applied": deprecated_applied,
            "solo_pin_written": solo_pin_written,
        }),
        now_iso,
    )
    .map_err(tamper_err)?;

    if emit_json {
        crate::fmt::print_json(&json!({
            "ok": true,
            "mode": "import_ledger",
            "ledger_id": ledger.ledger_id,
            "revision": ledger.revision,
            "active_updated": active_updated,
            "unsynced_active_skipped": unsynced_active_skipped,
            "deprecated_applied": deprecated_applied,
            "solo_pin_written": solo_pin_written,
        }));
    } else {
        println!(
            "cortex adr review --import-ledger: reconciled rev {} (deprecated={}, active_updated={}, unsynced_active_skipped={}, solo_pin={})",
            ledger.revision,
            deprecated_applied,
            active_updated,
            unsynced_active_skipped,
            solo_pin_written
        );
    }
    Ok(())
}
