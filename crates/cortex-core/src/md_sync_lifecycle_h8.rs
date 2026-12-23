//! Canonical `H8` (`PROVISIONAL + DEPRECATED` backed by an archived `HUMAN_VERIFIED` revision
//! and `maintainer_veto_sshsig` approvals) lifecycle restoration for verified-vetoed ADRs
//! (`ADR-20261222-9807F7` §3.2).

#![forbid(unsafe_code)]

use crate::audit_ledger::{AuditLedgerInput, AuditLedgerStore};
use crate::db;
use crate::db::adr_epistemic_ops::upsert_adr_epistemic_lifecycle;
use crate::md_sync_lifecycle::{
    DeferredLifecycleSupersedes, VerifiedLifecycleMatch, apply_deprecated_rcu_updates,
    load_or_insert_provisional_in_tx, promote_provisional_in_tx,
    try_link_lifecycle_superseded_by_in_tx,
};
use crate::rcu::RcuIndex;
use crate::schema::{
    EpistemicStatus, HitlAction, NodeRecord, NodeType, Reversibility, Sensitivity, StageStatus,
};
use crate::schema_v6::AdrAmendmentRecord;
use crate::util::next_monotonic_iso;
use crate::xml_safe::generate_csprng_nonce_hex;
use rusqlite::Connection;
use std::path::Path;

/// Atomically materialize and enforce canonical `H8` (`PROVISIONAL + DEPRECATED` backed by an
/// archived `HUMAN_VERIFIED` revision and `maintainer_veto_sshsig` approvals) for a verified-vetoed
/// ADR deprecated in `_cortex/adr_lifecycle.json` — preventing empty-DB rebuild loss and repeated
/// `HUMAN_VERIFIED <-> PROVISIONAL` oscillation.
#[allow(clippy::too_many_arguments)]
pub fn apply_verified_lifecycle_veto_h8(
    conn: &mut Connection,
    rcu: &RcuIndex,
    namespace: &str,
    uid: &str,
    title: &str,
    body: &str,
    node_type: NodeType,
    reversibility: Reversibility,
    sensitivity: Option<Sensitivity>,
    valid_from: &str,
    review_horizon_days: i64,
    model_id: &str,
    matched: &VerifiedLifecycleMatch,
    verified_vetoers: &[(String, Option<String>)],
    now_iso: &str,
    audit_ledger_path: Option<&Path>,
) -> anyhow::Result<(NodeRecord, Option<DeferredLifecycleSupersedes>)> {
    if node_type == NodeType::Axiom {
        anyhow::bail!("CONSTITUTIONAL_LIFECYCLE_FORBIDDEN: cannot deprecate Axiom `{uid}`");
    }
    if verified_vetoers.is_empty() {
        anyhow::bail!(
            "POLICY_TAMPER_DETECTED: verified vetoer attestation required for H8 lifecycle deprecation of `{uid}`"
        );
    }
    let primary_actor = matched
        .verified_signers
        .iter()
        .next()
        .map(String::as_str)
        .unwrap_or("adr_lifecycle_ledger")
        .to_string();
    let primary_vetoer = verified_vetoers[0].0.clone();
    let nonce = generate_csprng_nonce_hex()?;
    let short_nonce = &nonce[..12];

    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut current = load_or_insert_provisional_in_tx(
        &tx,
        namespace,
        uid,
        title,
        body,
        node_type,
        reversibility,
        sensitivity,
        valid_from,
        review_horizon_days,
        model_id,
    )?;

    let already_canonical_h8: bool = current.epistemic_status == EpistemicStatus::Provisional
        && current.stage_status == StageStatus::Deprecated
        && tx.query_row(
            "SELECT EXISTS (
                SELECT 1
                FROM node_revisions r
                JOIN pending_hitl_mutations m
                  ON m.target_namespace = r.namespace AND m.target_uid = r.node_uid
                JOIN hitl_approvals a ON a.mutation_id = m.mutation_id
                WHERE r.namespace = ?1 AND r.node_uid = ?2
                  AND r.rev_seq = (
                      SELECT MAX(r2.rev_seq)
                      FROM node_revisions r2
                      WHERE r2.namespace = ?1 AND r2.node_uid = ?2
                        AND r2.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
                  )
                  AND m.status = 'APPROVED'
                  AND m.requested_action IN ('DEMOTE', 'DEPRECATE')
                  AND m.target_rev_seq >= r.rev_seq
                  AND a.channel IN ('maintainer_veto_sshsig', 'webauthn_veto')
            )",
            rusqlite::params![namespace, uid],
            |r| r.get::<_, i64>(0),
        )? != 0;

    let mut did_transition = false;
    let mut dep_ams: Vec<AdrAmendmentRecord> = Vec::new();
    let mut dep_conflicts: Vec<crate::schema::EdgeRecord> = Vec::new();
    let dep_reason = matched
        .entry
        .reason
        .clone()
        .unwrap_or_else(|| "vetoed and deprecated via verified _cortex/adr_lifecycle.json".to_string());
    if !already_canonical_h8 {
        current = promote_provisional_in_tx(
            &tx,
            current,
            namespace,
            uid,
            short_nonce,
            &primary_actor,
            matched,
            now_iso,
            "md_sync_lifecycle_restore_pre_veto",
        )?;
        let veto_ts = next_monotonic_iso(&current.valid_from, now_iso);
        let actions: &[(HitlAction, &str)] = if current.stage_status != StageStatus::Deprecated {
            &[(HitlAction::Demote, "DEM"), (HitlAction::Deprecate, "DEP")]
        } else {
            &[(HitlAction::Demote, "DEM")]
        };
        for &(action, tag) in actions {
            let mut_id = format!("HITL-LC-H8-{tag}-{short_nonce}");
            db::request_hitl_mutation_for_namespace(
                &tx,
                &mut_id,
                namespace,
                uid,
                current.rev_seq,
                action,
                &primary_vetoer,
                &dep_reason,
                &veto_ts,
            )?;
            db::approve_hitl_mutation(&tx, &mut_id, &veto_ts)?;
            for (vid, vsig) in verified_vetoers {
                db::record_hitl_approval(
                    &tx,
                    &mut_id,
                    vid,
                    "maintainer_veto_sshsig",
                    vsig.as_deref(),
                    &veto_ts,
                )?;
            }
        }
        tx.execute(
            "UPDATE nodes
             SET epistemic_status = 'PROVISIONAL',
                 stage_status = 'DEPRECATED',
                 valid_from = ?3,
                 updated_at = ?3,
                 change_reason = 'md_sync_lifecycle_veto_h8'
             WHERE namespace = ?1 AND uid = ?2",
            rusqlite::params![namespace, uid, veto_ts],
        )?;
        let retired =
            crate::db::conflicts_ops::soft_deprecate_incident_epistemic_links_for_node_in_tx(
                &tx,
                namespace,
                uid,
                &veto_ts,
                &dep_reason,
            )?;
        dep_ams.extend(retired.deprecated_amendments);
        dep_conflicts.extend(retired.deprecated_conflict_edges);
        current = db::get_node_by_namespace_and_uid(&tx, namespace, uid)?
            .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        did_transition = true;
    }

    let meta_ts = if current.updated_at.as_str() >= now_iso {
        current.updated_at.clone()
    } else {
        now_iso.to_string()
    };
    if !did_transition {
        let retired =
            crate::db::conflicts_ops::soft_deprecate_incident_epistemic_links_for_node_in_tx(
                &tx,
                namespace,
                uid,
                &meta_ts,
                "lifecycle_veto_h8_link_cleanup",
            )?;
        dep_ams.extend(retired.deprecated_amendments);
        dep_conflicts.extend(retired.deprecated_conflict_edges);
    }
    let link_res = try_link_lifecycle_superseded_by_in_tx(
        &tx,
        namespace,
        uid,
        matched.entry.superseded_by.as_deref(),
        &meta_ts,
    )?;
    dep_ams.extend(link_res.dep_ams);
    dep_conflicts.extend(link_res.dep_conflicts);
    let needs_pass2 = link_res.needs_pass2;

    let effective_kind = matched
        .entry
        .revocation_kind
        .map(|k| k.as_str())
        .or(Some("vetoed_security"));
    let meta_opt = upsert_adr_epistemic_lifecycle(
        &tx,
        namespace,
        uid,
        matched.entry.last_reviewed_at.as_deref(),
        matched.entry.contest_status.as_str(),
        matched.entry.contest_reason.as_deref(),
        effective_kind,
        &meta_ts,
    )?;
    tx.commit()?;

    apply_deprecated_rcu_updates(
        conn,
        rcu,
        &current,
        link_res.new_edge,
        dep_ams,
        &dep_conflicts,
        meta_opt.as_ref(),
    )?;

    if did_transition && let Some(audit_path) = audit_ledger_path {
        let ledger = AuditLedgerStore::open(audit_path)?;
        let detail_json = serde_json::json!({
            "channel": "maintainer_veto_sshsig",
            "verified_signers": matched.verified_signers.iter().collect::<Vec<_>>(),
            "verified_vetoers": verified_vetoers.iter().map(|(v, _)| v).collect::<Vec<_>>(),
            "revocation_kind": effective_kind,
            "superseded_by": matched.entry.superseded_by,
            "entry_revision": matched.entry.revision,
        })
        .to_string();
        ledger.append_entry(&AuditLedgerInput {
            entry_id: format!("AUD-LC-H8-{short_nonce}"),
            actor: primary_vetoer,
            action: "ADR_LIFECYCLE_SYNC_VETO_H8".to_string(),
            target_uid: Some(uid.to_string()),
            namespace: namespace.to_string(),
            detail_json,
            created_at: meta_ts.clone(),
        })?;
    }

    let deferred = if needs_pass2 {
        matched
            .entry
            .superseded_by
            .as_ref()
            .map(|sup| DeferredLifecycleSupersedes {
                namespace: namespace.to_string(),
                deprecated_uid: uid.to_string(),
                superseded_by: sup.clone(),
                now_iso: meta_ts,
            })
    } else {
        None
    };
    Ok((current, deferred))
}
