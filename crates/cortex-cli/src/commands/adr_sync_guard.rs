//! Fail-closed `ADR_UID_COLLISION:` preflight & single-connection state machine for
//! `cortex adr stamp --staged --db` (`ADR-20261215-2C9408`).

#![forbid(unsafe_code)]

use super::adr_cmd::short_nonce_hex;
use super::governance::append_governance_audit_entry;
use super::governance::sig_verify::MAINTAINER_VETO_SSHSIG_CHANNEL;
use crate::serve::monotonic_iso8601_after;
use cortex_core::db::{
    approve_hitl_mutation, get_node_by_namespace_and_uid, list_nodes_by_namespace_and_uid_ci,
    record_hitl_approval, request_hitl_mutation_for_namespace,
};
use cortex_core::maintainers::{MaintainersRegistry, SignatureDecision};
use cortex_core::{
    CortexEngine, EpistemicStatus, HitlAction, MarkdownFrontmatter, NodeRecord, Reversibility,
    Sensitivity, StageStatus, adr_stored_body_matches_canonical, build_canonical_adr_stored_body,
    derive_canonical_adr_fallback_uid, extract_path_globs_from_text, is_valid_adr_uid,
    parse_markdown_adr,
};
use rusqlite::{Connection, OpenFlags, Transaction, params};
use serde_json::json;
use std::fs;
use std::io;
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
    pub reversibility: Option<Reversibility>,
    pub sensitivity: Option<Sensitivity>,
}

/// Complete `(epistemic_status, stage_status)` verdict from collision inspection.
#[derive(Debug, Clone)]
pub(crate) enum CollisionVerdict {
    InsertNew,
    PromoteProvisional(NodeRecord),
    ExistingHumanVerifiedUnchanged(NodeRecord),
    RestampHumanVerified(NodeRecord),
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

    Ok(IncomingAdrSnapshot {
        uid,
        title,
        parsed_body: raw_body,
        canonical_body,
        path_globs: frontmatter_globs,
        risk_tags: fm.risk_tags.clone(),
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

    // 5. ACTIVE + HUMAN_VERIFIED: compare canonical title, trailing/legacy body, reversibility & sensitivity.
    let title_unchanged = existing.title == incoming.title;
    let body_unchanged = adr_stored_body_matches_canonical(
        &existing.body,
        &incoming.parsed_body,
        &incoming.path_globs,
        &incoming.risk_tags,
    );
    let eff_rev = incoming.reversibility.unwrap_or(existing.reversibility);
    let eff_sens = incoming.sensitivity.unwrap_or(existing.sensitivity);
    let content_changed =
        !(title_unchanged && body_unchanged && existing.reversibility == eff_rev && existing.sensitivity == eff_sens);

    if !content_changed {
        return Ok(CollisionVerdict::ExistingHumanVerifiedUnchanged(existing));
    }

    if !allow_restamp {
        return Err(CollisionError::Collision(format!(
            "ADR_UID_COLLISION: UID `{}` already exists as HUMAN_VERIFIED in namespace `{namespace}` with different content (existing title: `{}`); generate a fresh UID via `cortex adr new-id`, or pass `--allow-restamp` to intentionally update this ADR in place",
            existing.uid, existing.title
        )));
    }

    Ok(CollisionVerdict::RestampHumanVerified(existing))
}

fn percent_encode_sqlite_uri_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut out = String::with_capacity(raw.len() + 16);
    for b in raw.bytes() {
        match b {
            b'%' => out.push_str("%25"),
            b'?' => out.push_str("%3F"),
            b'#' => out.push_str("%23"),
            _ => out.push(b as char),
        }
    }
    out
}

fn open_db_readonly_zero_sidecar(db_path: &Path) -> Result<Option<Connection>, CollisionError> {
    if let Err(msg) = cortex_core::verify_no_symlink_chain_full(db_path) {
        return Err(CollisionError::Tamper(msg));
    }
    let meta = match fs::symlink_metadata(db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(CollisionError::Storage(format!(
                "failed inspecting database `{}`: {e}",
                db_path.display()
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(CollisionError::Tamper(format!(
            "POLICY_TAMPER_DETECTED: database path `{}` must be a regular non-symlink file",
            db_path.display()
        )));
    }

    let wal_path = Path::new(&format!("{}-wal", db_path.display())).to_path_buf();
    let wal_present = fs::symlink_metadata(&wal_path).is_ok();
    let conn = if wal_present {
        Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    } else {
        let uri = format!(
            "file:{}?mode=ro&immutable=1",
            percent_encode_sqlite_uri_path(db_path)
        );
        Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    }
    .map_err(|e| {
        CollisionError::Storage(format!(
            "failed opening database `{}` read-only for collision preflight: {e}",
            db_path.display()
        ))
    })?;
    let _ = conn.execute_batch("PRAGMA query_only = ON; PRAGMA busy_timeout = 5000;");
    Ok(Some(conn))
}

/// Execute zero-sidecar read-only preflight collision checks across all staged ADRs before
/// mutating any staged file on disk or creating/opening `CortexEngine` writable.
pub(crate) fn preflight_db_collisions_readonly(
    db_path: &Path,
    namespace: &str,
    staged_snapshots: &[IncomingAdrSnapshot],
    allow_restamp: bool,
) -> Result<(), CollisionError> {
    let Some(conn) = open_db_readonly_zero_sidecar(db_path)? else {
        return Ok(());
    };
    let has_nodes_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'nodes')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| CollisionError::Storage(format!("SQLite schema probe failed: {e}")))?;
    if !has_nodes_table {
        return Ok(());
    }
    for snap in staged_snapshots {
        let _ = evaluate_adr_stamp_collision_on_conn(&conn, namespace, snap, allow_restamp)?;
    }
    Ok(())
}

pub(crate) fn find_sig_for_signer<'a>(fm: &'a MarkdownFrontmatter, signer_id: &str) -> Option<&'a str> {
    if let Some(entry) = fm.cortex_sigs.iter().find(|e| {
        e.decision == SignatureDecision::Approve
            && e.signer.trim() == signer_id
            && !e.sig.trim().is_empty()
    }) {
        return Some(entry.sig.trim());
    }
    fm.cortex_sig.as_deref().map(str::trim).filter(|s| !s.is_empty())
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
    } else {
        tx.execute(
            "UPDATE nodes SET epistemic_status = 'PROVISIONAL',
                 valid_from = ?3, change_reason = ?4, updated_at = ?3
             WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?5",
            params![current.namespace, current.uid, demote_ts, reason, current.rev_seq],
        ).map_err(|e| e.to_string())?;
    }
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
