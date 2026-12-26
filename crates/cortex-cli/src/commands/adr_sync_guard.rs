//! Fail-closed `ADR_UID_COLLISION:` preflight & single-connection state machine for
//! `cortex adr stamp --staged` (`ADR-20261215-2C9408`).

#![forbid(unsafe_code)]

use super::adr_cmd::short_nonce_hex;
use super::governance::append_governance_audit_entry;
use super::governance::sig_verify::MAINTAINER_VETO_SSHSIG_CHANNEL;
use crate::serve::monotonic_iso8601_after;
use cortex_core::adr_health::{OpenRoOutcome, open_sqlite_readonly_wal_safe};
use cortex_core::db::{
    approve_hitl_mutation, get_node_by_namespace_and_uid, list_nodes_by_namespace_and_uid_ci,
    record_hitl_approval, request_hitl_mutation_for_namespace,
};
use cortex_core::maintainers::{MaintainersRegistry, SignatureDecision};
use cortex_core::{
    CortexEngine, EpistemicStatus, HitlAction, MarkdownFrontmatter, NodeRecord, NodeType,
    Reversibility, Sensitivity, StageStatus, adr_stored_body_matches_canonical,
    build_canonical_adr_stored_body, derive_canonical_adr_fallback_uid,
    extract_path_globs_from_text, is_valid_adr_uid, parse_markdown_adr,
};
use rusqlite::{Connection, Transaction, params};
use serde_json::json;
use std::path::Path;

/// Canonical parsed ADR snapshot used for collision comparison and SQLite sync.
#[derive(Debug, Clone)]
pub(crate) struct IncomingAdrSnapshot {
    pub uid: String,
    pub title: String,
    pub parsed_body: String,
    pub canonical_body: String,
    pub path_globs: Vec<String>,
    pub risk_tags: Vec<String>,
    pub amends: Vec<String>,
    pub assumptions: Vec<String>,
    pub revisit_if: Vec<String>,
    pub exclude_path_globs: Vec<String>,
    pub verified_by: Vec<String>,
    pub depends_on: Vec<String>,
    pub reversibility: Option<Reversibility>,
    pub sensitivity: Option<Sensitivity>,
}

/// Typed outcome reported by [`super::adr_sync::sync_and_approve_locally_stamped_adr_from_raw`]
/// so CLI callers surface pending-quorum staging and `H8` downgrades explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AdrSyncOutcome {
    Promoted,
    Refreshed,
    Unchanged,
    PendingQuorum,
    DowngradedPendingQuorum,
}

/// Complete `(epistemic_status, stage_status)` verdict from collision inspection.
#[derive(Debug, Clone)]
pub(crate) enum CollisionVerdict {
    InsertNew,
    PromoteProvisional(NodeRecord),
    ExistingHumanVerifiedUnchanged(NodeRecord),
    RestampHumanVerified {
        existing: NodeRecord,
        core_changed: bool,
    },
}

/// Fail-closed collision error separating `POLICY_TAMPER_DETECTED` (`EXIT 78`) from
/// `ADR_UID_COLLISION:` (`CLI_USAGE_ERROR` `EXIT 64`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CollisionError {
    Tamper(String),
    Collision(String),
    Storage(String),
}

impl std::fmt::Display for CollisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tamper(msg) | Self::Collision(msg) | Self::Storage(msg) => f.write_str(msg),
        }
    }
}

fn derive_fallback_title(body: &str, uid: &str) -> String {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(heading) = trimmed.strip_prefix('#') {
            let clean = heading.trim_start_matches('#').trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
    }
    format!("Architecture Decision {uid}")
}

/// Build an [`IncomingAdrSnapshot`] from raw Markdown. When `apply_stamp_defaults` is `true`,
/// omitted `reversibility` and `sensitivity` adopt `cortex adr stamp`'s exact post-stamp defaults
/// (`one_way_door` and `shareable`) so preflight matches post-stamp content 1:1.
pub(crate) fn build_incoming_adr_snapshot(
    raw_md: &str,
    rel_or_full_path: &Path,
    explicit_uid_override: Option<&str>,
    apply_stamp_defaults: bool,
) -> Result<IncomingAdrSnapshot, String> {
    let parsed = parse_markdown_adr(raw_md)?;
    let fm = &parsed.frontmatter;
    let uid = explicit_uid_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| {
            fm.uid
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| derive_canonical_adr_fallback_uid(rel_or_full_path));

    if !is_valid_adr_uid(&uid) {
        return Err(format!(
            "INVALID_ADR_UID: `{uid}` in `{}` violates `^[A-Z][A-Z0-9_-]{{1,63}}$`",
            rel_or_full_path.display()
        ));
    }

    let frontmatter_globs = if !fm.path_globs.is_empty() {
        fm.path_globs.clone()
    } else {
        parsed
            .raw_frontmatter_yaml
            .as_deref()
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let raw_body = if parsed.body.is_empty() {
        fm.title.clone().unwrap_or_else(|| uid.clone())
    } else {
        parsed.body.clone()
    };
    let canonical_body =
        build_canonical_adr_stored_body(&raw_body, &frontmatter_globs, &fm.risk_tags);
    let title = fm
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_fallback_title(&canonical_body, &uid));

    let (reversibility, sensitivity) = if apply_stamp_defaults {
        (
            Some(fm.reversibility.unwrap_or(Reversibility::OneWayDoor)),
            Some(fm.sensitivity.unwrap_or(Sensitivity::Shareable)),
        )
    } else {
        (fm.reversibility, fm.sensitivity)
    };

    let clean_list = |vals: &[String]| -> Vec<String> {
        vals.iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect()
    };

    Ok(IncomingAdrSnapshot {
        uid,
        title,
        parsed_body: raw_body,
        canonical_body,
        path_globs: frontmatter_globs,
        risk_tags: fm.risk_tags.clone(),
        amends: clean_list(&fm.amends),
        assumptions: clean_list(&fm.assumptions),
        revisit_if: clean_list(&fm.revisit_if),
        exclude_path_globs: clean_list(&fm.exclude_path_globs),
        verified_by: clean_list(&fm.verified_by),
        depends_on: clean_list(&fm.depends_on),
        reversibility,
        sensitivity,
    })
}

/// Evaluate the complete `(epistemic_status, stage_status)` + case-variant collision state
/// machine on `conn` (read-only preflight or active `BEGIN IMMEDIATE` transaction).
pub(crate) fn evaluate_adr_stamp_collision_on_conn(
    conn: &Connection,
    namespace: &str,
    incoming: &IncomingAdrSnapshot,
    allow_restamp: bool,
) -> Result<CollisionVerdict, CollisionError> {
    if !is_valid_adr_uid(&incoming.uid) {
        return Err(CollisionError::Collision(format!(
            "INVALID_ADR_UID: `{}` violates `^[A-Z][A-Z0-9_-]{{1,63}}$`",
            incoming.uid
        )));
    }
    let rows = list_nodes_by_namespace_and_uid_ci(conn, namespace, &incoming.uid)
        .map_err(|e| CollisionError::Storage(format!("SQLite collision lookup failed: {e}")))?;

    if rows.is_empty() {
        return Ok(CollisionVerdict::InsertNew);
    }

    // 1. Any CONSTITUTIONAL row (any stage_status, any casing): ALWAYS fail closed (`EXIT 78`).
    if let Some(const_row) = rows
        .iter()
        .find(|r| r.epistemic_status == EpistemicStatus::Constitutional)
    {
        return Err(CollisionError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: refusing to overwrite or collide with CONSTITUTIONAL node `{}` in namespace `{namespace}` (even with `--allow-restamp`)",
            const_row.uid
        )));
    }

    // 2. Any ASCII case-variant row (`row.uid != incoming.uid`): ALWAYS fail closed (`EXIT 64`).
    if let Some(case_row) = rows.iter().find(|r| r.uid != incoming.uid) {
        return Err(CollisionError::Collision(format!(
            "ADR_UID_COLLISION: staged UID `{}` collides case-insensitively with existing node `{}` in namespace `{namespace}`; generate a fresh UID via `cortex adr new-id`",
            incoming.uid, case_row.uid
        )));
    }

    let existing = rows
        .into_iter()
        .next()
        .expect("rows is non-empty with exact-case match");

    // 3. Any DEPRECATED or ARCHIVED row (any epistemic_status): ALWAYS fail closed (`EXIT 64`).
    if existing.stage_status != StageStatus::Active {
        return Err(CollisionError::Collision(format!(
            "ADR_UID_COLLISION: UID `{}` already exists in namespace `{namespace}` with stage_status={} (revoked/archived precedent is immutable); generate a fresh UID via `cortex adr new-id`",
            existing.uid,
            existing.stage_status.as_str()
        )));
    }

    // 4. ACTIVE + PROVISIONAL: allowed for promotion with full metadata refresh.
    if existing.epistemic_status == EpistemicStatus::Provisional {
        return Ok(CollisionVerdict::PromoteProvisional(existing));
    }

    // 5. ACTIVE + HUMAN_VERIFIED: compare canonical title, trailing/legacy body, reversibility,
    // sensitivity, and any existing `adr_epistemic_meta` row (v5-safe table probe).
    let title_unchanged = existing.title == incoming.title;
    let body_unchanged = adr_stored_body_matches_canonical(
        &existing.body,
        &incoming.parsed_body,
        &incoming.path_globs,
        &incoming.risk_tags,
    );
    let eff_rev = incoming.reversibility.unwrap_or(existing.reversibility);
    let eff_sens = incoming.sensitivity.unwrap_or(existing.sensitivity);
    let core_changed =
        !(title_unchanged && body_unchanged && existing.reversibility == eff_rev && existing.sensitivity == eff_sens);

    let has_meta_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'adr_epistemic_meta')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| CollisionError::Storage(format!("SQLite epistemic meta table probe failed: {e}")))?;
    let mut epistemic_meta_changed = if has_meta_table {
        match cortex_core::db::adr_epistemic_ops::get_adr_epistemic_meta(
            conn,
            namespace,
            &existing.uid,
        )
        .map_err(|e| CollisionError::Storage(format!("SQLite epistemic meta lookup failed: {e}")))?
        {
            Some(meta) if !meta.is_empty_frontmatter_meta() => {
                meta.assumptions != incoming.assumptions
                    || meta.revisit_if != incoming.revisit_if
                    || meta.exclude_path_globs != incoming.exclude_path_globs
                    || meta.verified_by != incoming.verified_by
            }
            // Initial frontmatter-list backfill (no row yet, or lifecycle-only row from `adr review`)
            // does not require `--allow-restamp`.
            Some(_) | None => false,
        }
    } else {
        false
    };
    if !epistemic_meta_changed {
        let existing_amends =
            cortex_core::db::adr_epistemic_ops::list_active_frontmatter_amendments_by_src(
                conn,
                namespace,
                &existing.uid,
            )
            .map_err(|e| CollisionError::Storage(format!("SQLite amendments lookup failed: {e}")))?;
        if !existing_amends.is_empty()
            && !cortex_core::md_sync_edges::frontmatter_amends_match_records(
                &incoming.amends,
                &existing_amends,
            )
        {
            epistemic_meta_changed = true;
        }
    }
    if !epistemic_meta_changed
        && cortex_core::md_sync_edges::frontmatter_depends_on_differs_for_stamp_guard(
            conn,
            namespace,
            &existing.uid,
            &incoming.depends_on,
        )
        .map_err(|e| CollisionError::Storage(format!("SQLite depends_on lookup failed: {e}")))?
    {
        epistemic_meta_changed = true;
    }

    if !core_changed && !epistemic_meta_changed {
        return Ok(CollisionVerdict::ExistingHumanVerifiedUnchanged(existing));
    }

    if !allow_restamp {
        return Err(CollisionError::Collision(format!(
            "ADR_UID_COLLISION: UID `{}` already exists as HUMAN_VERIFIED in namespace `{namespace}` with different {} (existing title: `{}`); generate a fresh UID via `cortex adr new-id`, or pass `--allow-restamp` to intentionally update this ADR in place",
            existing.uid,
            if core_changed { "content" } else { "epistemic frontmatter metadata" },
            existing.title
        )));
    }

    Ok(CollisionVerdict::RestampHumanVerified {
        existing,
        core_changed,
    })
}

fn open_db_readonly_zero_sidecar(db_path: &Path) -> Result<Option<Connection>, CollisionError> {
    if let Err(msg) = cortex_core::verify_no_symlink_chain_full(db_path) {
        return Err(CollisionError::Tamper(msg));
    }
    match open_sqlite_readonly_wal_safe(db_path, crate::ipc::current_euid(), false) {
        OpenRoOutcome::Opened(conn) => Ok(Some(conn)),
        OpenRoOutcome::Absent => Ok(None),
        OpenRoOutcome::Tamper(msg) => Err(CollisionError::Tamper(msg)),
        OpenRoOutcome::SandboxRestricted(msg) | OpenRoOutcome::Unreadable(msg) => {
            Err(CollisionError::Storage(format!(
                "failed opening database `{}` read-only for collision preflight: {msg}",
                db_path.display()
            )))
        }
    }
}

/// Execute zero-sidecar read-only preflight collision checks across all staged ADRs before
/// mutating any staged file on disk or creating/opening `CortexEngine` writable.
pub(crate) fn preflight_db_collisions_readonly(
    db_path: &Path,
    namespace: &str,
    staged_snapshots: &[IncomingAdrSnapshot],
    allow_restamp: bool,
) -> Result<Vec<CollisionVerdict>, CollisionError> {
    let Some(conn) = open_db_readonly_zero_sidecar(db_path)? else {
        return Ok(vec![CollisionVerdict::InsertNew; staged_snapshots.len()]);
    };
    let has_nodes_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nodes')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| CollisionError::Storage(format!("SQLite schema probe failed: {e}")))?;
    if !has_nodes_table {
        return Ok(vec![CollisionVerdict::InsertNew; staged_snapshots.len()]);
    }
    let mut verdicts = Vec::with_capacity(staged_snapshots.len());
    for snap in staged_snapshots {
        verdicts.push(evaluate_adr_stamp_collision_on_conn(
            &conn,
            namespace,
            snap,
            allow_restamp,
        )?);
    }
    Ok(verdicts)
}

/// Mark prior `PENDING` `PROMOTE_TEACH_RULE` HITL mutations for `(namespace, uid)` as `'EXPIRED'`
/// (optionally keeping `keep_mutation_id`), preventing orphaned queue rows after promotion or
/// revision/signer rotation.
pub(super) fn expire_stale_pending_promote_mutations(
    tx: &Transaction<'_>,
    namespace: &str,
    uid: &str,
    keep_mutation_id: Option<&str>,
    resolved_at: &str,
) -> Result<(), String> {
    match keep_mutation_id {
        Some(keep) => {
            tx.execute(
                "UPDATE pending_hitl_mutations
                 SET status = 'EXPIRED', resolved_at = ?4
                 WHERE target_namespace = ?1
                   AND target_uid = ?2
                   AND status = 'PENDING'
                   AND requested_action = 'PROMOTE_TEACH_RULE'
                   AND mutation_id != ?3",
                params![namespace, uid, keep, resolved_at],
            )
            .map_err(|e| e.to_string())?;
        }
        None => {
            tx.execute(
                "UPDATE pending_hitl_mutations
                 SET status = 'EXPIRED', resolved_at = ?3
                 WHERE target_namespace = ?1
                   AND target_uid = ?2
                   AND status = 'PENDING'
                   AND requested_action = 'PROMOTE_TEACH_RULE'",
                params![namespace, uid, resolved_at],
            )
            .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Returns `true` when frontmatter `risk_tags` declares `constitutional` (case-insensitive),
/// matching `cortex_core::adr_registry_local::verify_local_human_verified_adr`.
pub(super) fn has_constitutional_risk_tag(risk_tags: &[String]) -> bool {
    risk_tags
        .iter()
        .any(|t| t.trim().eq_ignore_ascii_case("constitutional"))
}

/// Computes `(is_high_risk, is_constitutional)` for SQLite ADR promotion/sync authority checks,
/// maintaining parity with `verify_local_human_verified_adr` and `adr_stamp_preflight`.
pub(super) fn classify_adr_risk_flags(
    node_type: NodeType,
    eff_rev: Reversibility,
    risk_tags: &[String],
    existing: Option<(NodeType, Reversibility)>,
) -> (bool, bool) {
    let existing_axiom = existing.is_some_and(|(nt, _)| nt == NodeType::Axiom);
    let existing_owd = existing.is_some_and(|(_, rev)| rev == Reversibility::OneWayDoor);
    let is_constitutional =
        node_type == NodeType::Axiom || existing_axiom || has_constitutional_risk_tag(risk_tags);
    let is_high_risk = eff_rev == Reversibility::OneWayDoor || existing_owd || is_constitutional;
    (is_high_risk, is_constitutional)
}

pub(super) fn classify_existing_verified_risk_flags(
    is_restamp: bool,
    incoming: &IncomingAdrSnapshot,
    parsed_node_type: Option<NodeType>,
    existing: &NodeRecord,
) -> (bool, bool) {
    let existing_const = existing.epistemic_status == EpistemicStatus::Constitutional;
    let (hr, is_const) = classify_adr_risk_flags(
        parsed_node_type.unwrap_or(existing.node_type),
        incoming.reversibility.unwrap_or(existing.reversibility),
        &incoming.risk_tags,
        Some((existing.node_type, existing.reversibility)),
    );
    (is_restamp || hr || existing_const, is_const || existing_const)
}

/// Reuse an existing `PENDING` `PROMOTE_TEACH_RULE` HITL mutation for `(namespace, uid, rev_seq)`
/// only when every previously recorded approval is a `maintainer_sshsig` row matching
/// `verified_approvers` and the ADR's current signature (`supersedes_uid IS NULL`); otherwise
/// expire stale `PENDING` rows and insert `fallback_mutation_id`.
#[allow(clippy::too_many_arguments)]
pub(super) fn find_or_request_pending_promote_mutation(
    tx: &Transaction<'_>,
    fallback_mutation_id: &str,
    namespace: &str,
    uid: &str,
    rev_seq: i64,
    verified_approvers: &[String],
    fm: &MarkdownFrontmatter,
    actor: &str,
    reason: &str,
    created_at: &str,
) -> Result<String, String> {
    use rusqlite::OptionalExtension;
    let existing: Option<String> = tx
        .query_row(
            "SELECT mutation_id
             FROM pending_hitl_mutations
             WHERE target_namespace = ?1
               AND target_uid = ?2
               AND target_rev_seq = ?3
               AND status = 'PENDING'
               AND requested_action = 'PROMOTE_TEACH_RULE'
               AND supersedes_uid IS NULL
             ORDER BY created_at DESC, rowid DESC
             LIMIT 1",
            params![namespace, uid, rev_seq],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some(existing_id) = existing {
        let recorded = cortex_core::db::list_hitl_approvals_for_mutation(tx, &existing_id)
            .map_err(|e| e.to_string())?;
        let still_valid = recorded.iter().all(|row| {
            row.channel == "maintainer_sshsig"
                && verified_approvers.iter().any(|s| s == &row.reviewer_id)
                && row.signature.as_deref() == find_sig_for_signer(fm, &row.reviewer_id)
        });
        if still_valid {
            expire_stale_pending_promote_mutations(
                tx,
                namespace,
                uid,
                Some(&existing_id),
                created_at,
            )?;
            return Ok(existing_id);
        }
    }
    expire_stale_pending_promote_mutations(tx, namespace, uid, None, created_at)?;
    cortex_core::db::request_hitl_mutation_for_namespace(
        tx,
        fallback_mutation_id,
        namespace,
        uid,
        rev_seq,
        cortex_core::HitlAction::PromoteTeachRule,
        actor,
        reason,
        created_at,
    )
    .map_err(|e| e.to_string())?;
    Ok(fallback_mutation_id.to_string())
}

pub(crate) fn find_sig_for_signer<'a>(fm: &'a MarkdownFrontmatter, signer_id: &str) -> Option<&'a str> {
    if let Some(entry) = fm.cortex_sigs.iter().find(|e| {
        e.decision == SignatureDecision::Approve
            && e.signer.trim() == signer_id
            && !e.sig.trim().is_empty()
    }) {
        return Some(entry.sig.trim());
    }
    if fm.cortex_signer.as_deref().map(str::trim) == Some(signer_id) {
        return fm
            .cortex_sig
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
    }
    None
}

pub(crate) fn find_veto_sig_for_signer<'a>(fm: &'a MarkdownFrontmatter, signer_id: &str) -> Option<&'a str> {
    fm.cortex_sigs
        .iter()
        .find(|e| {
            e.decision == SignatureDecision::Veto
                && e.signer.trim() == signer_id
                && !e.sig.trim().is_empty()
        })
        .map(|e| e.sig.trim())
}

/// Record HITL approver rows inside an active `BEGIN IMMEDIATE` transaction, enforcing uniform
/// quorum-1 closure (never recording unsigned `local_human_tty` when `maintainers.toml` exists).
pub(crate) fn record_adr_sync_approvals(
    tx: &Transaction<'_>,
    mutation_id: &str,
    registry_opt: Option<&MaintainersRegistry>,
    verified_approvers: &[String],
    fm: &MarkdownFrontmatter,
    verified_channel: &str,
    ts: &str,
) -> Result<(), String> {
    if registry_opt.is_some() {
        for approver in verified_approvers {
            let sig_ref = find_sig_for_signer(fm, approver);
            let _ = record_hitl_approval(tx, mutation_id, approver, "maintainer_sshsig", sig_ref, ts)
                .map_err(|e| e.to_string())?;
        }
    } else {
        let _ = record_hitl_approval(tx, mutation_id, "local_human_tty", verified_channel, None, ts)
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Immediately downgrade an existing `HUMAN_VERIFIED` SQLite row inside an active
/// `BEGIN IMMEDIATE` transaction when `adr_sync` detects a maintainer veto, tamper, signer
/// revocation, or dropped quorum (`ADR-0005` §2.1).
pub(crate) fn downgrade_existing_verified_node_on_tx(
    tx: &Transaction<'_>,
    current: &NodeRecord,
    reason: &str,
    vetoers: &[String],
    is_veto: bool,
    fm: &MarkdownFrontmatter,
) -> Result<(NodeRecord, String, String), String> {
    let demote_ts = monotonic_iso8601_after(&current.valid_from);
    let actor = vetoers.first().map(String::as_str).unwrap_or("adr_sync_policy_guard").to_string();
    let demote_mut_id = format!("HITL-SYNC-DEMOTE-{}", short_nonce_hex());
    request_hitl_mutation_for_namespace(
        tx, &demote_mut_id, &current.namespace, &current.uid, current.rev_seq,
        HitlAction::Demote, &actor, reason, &demote_ts,
    ).map_err(|e| e.to_string())?;
    if vetoers.is_empty() {
        let _ = record_hitl_approval(tx, &demote_mut_id, &actor, "adr_sync_fail_closed", None, &demote_ts)
            .map_err(|e| e.to_string())?;
    } else {
        for v in vetoers {
            let _ = record_hitl_approval(
                tx, &demote_mut_id, v, MAINTAINER_VETO_SSHSIG_CHANNEL,
                find_veto_sig_for_signer(fm, v), &demote_ts,
            ).map_err(|e| e.to_string())?;
        }
    }
    approve_hitl_mutation(tx, &demote_mut_id, &demote_ts).map_err(|e| e.to_string())?;

    if is_veto && current.stage_status == StageStatus::Active {
        let depr_mut_id = format!("HITL-SYNC-DEPR-{}", short_nonce_hex());
        request_hitl_mutation_for_namespace(
            tx, &depr_mut_id, &current.namespace, &current.uid, current.rev_seq,
            HitlAction::Deprecate, &actor, reason, &demote_ts,
        ).map_err(|e| e.to_string())?;
        for v in vetoers {
            let _ = record_hitl_approval(
                tx, &depr_mut_id, v, MAINTAINER_VETO_SSHSIG_CHANNEL,
                find_veto_sig_for_signer(fm, v), &demote_ts,
            ).map_err(|e| e.to_string())?;
        }
        approve_hitl_mutation(tx, &depr_mut_id, &demote_ts).map_err(|e| e.to_string())?;
        tx.execute(
            "UPDATE nodes SET epistemic_status = 'PROVISIONAL', stage_status = 'DEPRECATED',
                 valid_from = ?3, change_reason = ?4, updated_at = ?3
             WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?5",
            params![current.namespace, current.uid, demote_ts, reason, current.rev_seq],
        ).map_err(|e| e.to_string())?;
        let _ = cortex_core::db::adr_epistemic_ops::set_adr_revocation_kind_if_unset_in_tx(
            tx, &current.namespace, &current.uid, "vetoed_security", &demote_ts,
        );
    } else {
        tx.execute(
            "UPDATE nodes SET epistemic_status = 'PROVISIONAL',
                 valid_from = ?3, change_reason = ?4, updated_at = ?3
             WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?5",
            params![current.namespace, current.uid, demote_ts, reason, current.rev_seq],
        ).map_err(|e| e.to_string())?;
    }
    cortex_core::db::conflicts_ops::soft_deprecate_incident_epistemic_links_for_node_in_tx(
        tx,
        &current.namespace,
        &current.uid,
        &demote_ts,
        reason,
    )
    .map_err(|e| e.to_string())?;
    let updated = get_node_by_namespace_and_uid(tx, &current.namespace, &current.uid)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "downgraded ADR node missing".to_string())?;
    Ok((updated, actor, demote_ts))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_downgrade_post_commit(
    engine: &CortexEngine,
    conn: &Connection,
    events_db: Option<&Path>,
    node: NodeRecord,
    actor: String,
    ts: String,
    is_veto: bool,
    reason: String,
    vetoers: Vec<String>,
    return_err: Option<String>,
) -> Result<(), String> {
    let _ = engine.rcu().mark_deprecated_in_namespace(
        Some(conn), &node.namespace, &node.uid, node.rowid_id, node.wal_seq.max(0) as u64, &ts,
    );
    append_governance_audit_entry(
        events_db,
        &actor,
        if is_veto { "ADR_SYNC_VETO_DOWNGRADE" } else { "ADR_SYNC_DOWNGRADE" },
        Some(&node.uid),
        &node.namespace,
        json!({
            "reason": reason,
            "vetoers": vetoers,
            "epistemic_status": node.epistemic_status.as_str(),
            "stage_status": node.stage_status.as_str(),
        }),
        &ts,
    )?;
    if let Some(err) = return_err { Err(err) } else { Ok(()) }
}

pub(crate) fn verify_stamped_body_blake3(
    raw_md: &str,
    parsed_body: &str,
    fm: &MarkdownFrontmatter,
) -> (Option<String>, bool) {
    let sb = fm
        .stamped_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cs = fm
        .cortex_stamp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (sb, cs)
        && !cortex_core::ipc_auth::constant_time_eq(
            a.to_ascii_lowercase().as_bytes(),
            b.to_ascii_lowercase().as_bytes(),
        )
    {
        return (None, true);
    }
    let has_bound = fm
        .cortex_bound_blake3
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let Some(stamp_hex) = sb
        .or(cs)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
    else {
        return (None, has_bound || sb.is_some() || cs.is_some());
    };
    let stamp_lower = stamp_hex.to_ascii_lowercase();
    let (_, raw_body_after_fm) = crate::adr::split_markdown_frontmatter(raw_md);
    let trimmed_start = raw_body_after_fm.trim_start_matches(['\r', '\n']);
    let trimmed_nl = trimmed_start.trim_end_matches(['\r', '\n']);
    let h_start = blake3::hash(trimmed_start.as_bytes()).to_hex().to_string();
    let h_nl = blake3::hash(trimmed_nl.as_bytes()).to_hex().to_string();
    let h_parsed = blake3::hash(parsed_body.trim().as_bytes())
        .to_hex()
        .to_string();
    if !(cortex_core::ipc_auth::constant_time_eq(h_start.as_bytes(), stamp_lower.as_bytes())
        || cortex_core::ipc_auth::constant_time_eq(h_nl.as_bytes(), stamp_lower.as_bytes())
        || cortex_core::ipc_auth::constant_time_eq(h_parsed.as_bytes(), stamp_lower.as_bytes()))
    {
        return (None, true);
    }
    if let Some(claimed_bound) = fm
        .cortex_bound_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let expected_bound = cortex_core::adr_frontmatter_signing_digest(fm, &stamp_lower);
        if !cortex_core::ipc_auth::constant_time_eq(
            claimed_bound.to_ascii_lowercase().as_bytes(),
            expected_bound.as_bytes(),
        ) {
            return (None, true);
        }
    }
    (Some(stamp_lower), false)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn sync_adr_links_and_meta_post_commit(
    conn: &Connection,
    engine: &CortexEngine,
    node: &NodeRecord,
    fm: &MarkdownFrontmatter,
    incoming: &IncomingAdrSnapshot,
    registry_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&cortex_core::PolicyLockfile>,
    verified_approvers: &[String],
    verified_vetoers: &[String],
    now_iso: &str,
) -> Result<(), String> {
    let auth_ctx = cortex_core::SupersedesAuthorizationContext {
        maintainers: registry_opt,
        policy_lock: policy_lock_opt,
        verified_approvers,
        verified_vetoers,
        src_path_globs: &incoming.path_globs,
        src_risk_tags: &incoming.risk_tags,
        now_iso,
    };
    cortex_core::md_sync_edges::sync_all_adr_frontmatter_links_and_meta(
        conn,
        engine.rcu(),
        node,
        fm,
        &auth_ctx,
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::db::{ApprovalAttestation, insert_node_attested};
    use cortex_core::{CortexEngine, EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity, StageStatus};

    fn make_snap(uid: &str, body: &str) -> IncomingAdrSnapshot {
        let raw = format!(
            "---\nuid: {uid}\ntitle: Title {uid}\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n{body}\n"
        );
        build_incoming_adr_snapshot(&raw, Path::new(&format!("docs/adr/{uid}.md")), Some(uid), true)
            .expect("build snap")
    }

    #[test]
    fn preflight_db_collisions_readonly_preserves_verdict_length_and_order() {
        let tmp = std::env::temp_dir().join(format!("cx-sync-guard-verdicts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let s_new = make_snap("ADR-20261225-900001", "New body.");
        let s_prov = make_snap("ADR-20261225-900002", "Prov body.");
        let s_hv = make_snap("ADR-20261225-900003", "Verified body.");
        let batch = vec![s_new.clone(), s_prov.clone(), s_hv.clone()];

        // 1. Absent DB -> InsertNew for every entry.
        let absent_db = tmp.join("absent.sqlite");
        let v_absent = preflight_db_collisions_readonly(&absent_db, "ws:g", &batch, false).unwrap();
        assert_eq!(v_absent.len(), 3);
        assert!(v_absent.iter().all(|v| matches!(v, CollisionVerdict::InsertNew)));

        // 2. Empty SQLite without `nodes` table -> InsertNew for every entry.
        let empty_db = tmp.join("empty.sqlite");
        let _ = rusqlite::Connection::open(&empty_db).unwrap();
        let v_empty = preflight_db_collisions_readonly(&empty_db, "ws:g", &batch, false).unwrap();
        assert_eq!(v_empty.len(), 3);
        assert!(v_empty.iter().all(|v| matches!(v, CollisionVerdict::InsertNew)));

        // 3. Populated DB -> exact per-index mixed verdicts (`InsertNew`, `PromoteProvisional`, `ExistingHumanVerifiedUnchanged`).
        let live_db = tmp.join("live.sqlite");
        {
            let engine = CortexEngine::open(&live_db, None, None, None, 2).unwrap();
            let conn = engine.cortex_pool().acquire().unwrap();
            let prov_node = NewNode {
                uid: s_prov.uid.clone(),
                namespace: "ws:g".to_string(),
                node_type: NodeType::Decision,
                title: s_prov.title.clone(),
                body: s_prov.canonical_body.clone(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::Provisional,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: Some(engine.embedder().model_id().to_string()),
                valid_from: "2026-12-25T10:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-25T10:00:00Z".to_string(),
            };
            insert_node_attested(&conn, &prov_node, &ApprovalAttestation::Provisional).unwrap();
            let hv_node = NewNode {
                uid: s_hv.uid.clone(),
                namespace: "ws:g".to_string(),
                node_type: NodeType::Decision,
                title: s_hv.title.clone(),
                body: s_hv.canonical_body.clone(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: Some(engine.embedder().model_id().to_string()),
                valid_from: "2026-12-25T10:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-12-25T10:00:00Z".to_string(),
            };
            insert_node_attested(
                &conn,
                &hv_node,
                &ApprovalAttestation::TtyPin {
                    reviewer_id: "local_human_tty".to_string(),
                    pin_nonce_hash: "test-hash".to_string(),
                },
            )
            .unwrap();
        }
        let v_live = preflight_db_collisions_readonly(&live_db, "ws:g", &batch, false).unwrap();
        assert_eq!(v_live.len(), 3);
        assert!(matches!(v_live[0], CollisionVerdict::InsertNew));
        assert!(matches!(v_live[1], CollisionVerdict::PromoteProvisional(_)));
        assert!(matches!(v_live[2], CollisionVerdict::ExistingHumanVerifiedUnchanged(_)));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn depends_on_addition_requires_allow_restamp_while_retired_target_allows_unchanged_cosign() {
        let engine = CortexEngine::open_in_memory().expect("engine");
        let conn = engine.cortex_pool().acquire().expect("conn");
        let ns = "ws:dep-guard";
        let base_raw = "---\nuid: ADR-SRC-1\ntitle: Source\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\n---\n\nBody\n";
        let snap_empty = build_incoming_adr_snapshot(base_raw, Path::new("docs/adr/ADR-SRC-1.md"), Some("ADR-SRC-1"), true).unwrap();
        let insert_hv = |uid: &str, title: &str, body: &str, status: StageStatus| {
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: uid.into(),
                    namespace: ns.into(),
                    node_type: NodeType::Decision,
                    title: title.into(),
                    body: body.into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: status,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: Some(engine.embedder().model_id().to_string()),
                    valid_from: "2026-12-25T10:00:00Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-25T10:00:00Z".into(),
                },
                &ApprovalAttestation::TtyPin {
                    reviewer_id: "local_human_tty".into(),
                    pin_nonce_hash: "h".into(),
                },
            )
            .unwrap()
        };
        insert_hv("ADR-SRC-1", "Source", &snap_empty.canonical_body, StageStatus::Active);
        insert_hv("ADR-LIVE-2", "Live Target", "Live", StageStatus::Active);
        insert_hv("ADR-DEAD-3", "Dead Target", "Dead", StageStatus::Deprecated);

        // Adding `depends_on: [ADR-LIVE-2]` (`[] -> [UID]`) MUST block without `--allow-restamp`
        // and classify as `RestampHumanVerified` with `--allow-restamp`.
        let with_live_dep = "---\nuid: ADR-SRC-1\ntitle: Source\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\ndepends_on:\n  - ADR-LIVE-2\n---\n\nBody\n";
        let snap_live = build_incoming_adr_snapshot(with_live_dep, Path::new("docs/adr/ADR-SRC-1.md"), Some("ADR-SRC-1"), true).unwrap();
        let err = evaluate_adr_stamp_collision_on_conn(&conn, ns, &snap_live, false).unwrap_err();
        assert!(matches!(err, CollisionError::Collision(_)), "{err}");
        let verdict = evaluate_adr_stamp_collision_on_conn(&conn, ns, &snap_live, true).unwrap();
        assert!(matches!(verdict, CollisionVerdict::RestampHumanVerified { core_changed: false, .. }));

        // If an unmodified ADR references a now-deprecated target (`ADR-DEAD-3`) whose edge was
        // retired, co-signing without `--allow-restamp` MUST NOT false-collide!
        let with_dead_dep = "---\nuid: ADR-SRC-1\ntitle: Source\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\ndepends_on:\n  - ADR-DEAD-3\n---\n\nBody\n";
        let snap_dead = build_incoming_adr_snapshot(with_dead_dep, Path::new("docs/adr/ADR-SRC-1.md"), Some("ADR-SRC-1"), true).unwrap();
        let v_dead = evaluate_adr_stamp_collision_on_conn(&conn, ns, &snap_dead, false).unwrap();
        assert!(matches!(v_dead, CollisionVerdict::ExistingHumanVerifiedUnchanged(_)));
    }
}

