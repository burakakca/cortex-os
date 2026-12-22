//! Local `cortex adr stamp --staged --db` SQLite/HITL synchronization helper (`#2`).
//!
//! Enforces `_genesis/maintainers.toml` M-of-N quorum, atomic `BEGIN IMMEDIATE` mutations, and
//! `hitl_approvals` ledger recording so single-user `adr stamp --staged --db` can never bypass
//! multi-maintainer quorum or leave payloadless `MODIFY_CONSTITUTIONAL` approvals dangling.

#![forbid(unsafe_code)]

use super::adr_cmd::short_nonce_hex;
use super::adr_sync_guard::{
    CollisionVerdict, build_incoming_adr_snapshot, downgrade_existing_verified_node_on_tx,
    evaluate_adr_stamp_collision_on_conn, finish_downgrade_post_commit, record_adr_sync_approvals,
    sync_adr_links_and_meta_post_commit, verify_stamped_body_blake3,
};
use super::common::read_nofollow_utf8_bounded;
use super::governance::{append_governance_audit_entry, resolve_events_db_path_for_conn};
use crate::serve::monotonic_iso8601_after;
use cortex_core::db::{
    ApprovalAttestation, approve_hitl_mutation, get_node_by_namespace_and_uid,
    insert_node_attested, request_hitl_mutation_for_namespace,
};
use cortex_core::maintainers::{
    DecisionScopeTarget, MaintainersRegistry, SignatureDecision,
    find_ancestor_maintainers_nofollow, verify_adr_signatures_against_policy,
};
use cortex_core::{
    CortexEngine, EpistemicStatus, HitlAction, IndexedNode, NewNode, NodeRecord, NodeType,
    PolicyLockfile, Reversibility, StageStatus, adr_frontmatter_signing_digest,
    effective_quorum_floor, find_ancestor_policy_lock_nofollow,
    has_any_epistemic_frontmatter_field, parse_markdown_adr,
};
use rusqlite::{TransactionBehavior, params};
use serde_json::json;
use std::path::Path;

pub fn sync_and_approve_locally_stamped_adr(
    engine: &CortexEngine,
    md_full_path: &Path,
    uid: &str,
    ns: &str,
    now_iso: &str,
) -> Result<(), String> {
    sync_and_approve_locally_stamped_adr_with_options(engine, md_full_path, uid, ns, now_iso, false)
}

pub fn sync_and_approve_locally_stamped_adr_with_options(
    engine: &CortexEngine,
    md_full_path: &Path,
    uid: &str,
    ns: &str,
    now_iso: &str,
    allow_restamp: bool,
) -> Result<(), String> {
    let lock_opt = find_ancestor_policy_lock_nofollow(md_full_path)?;
    let reg_opt = find_ancestor_maintainers_nofollow(md_full_path)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed loading maintainers.toml: {e}"))?;
    sync_and_approve_locally_stamped_adr_full(
        engine,
        md_full_path,
        uid,
        ns,
        now_iso,
        "tty_pin_verified",
        reg_opt.as_ref(),
        lock_opt.as_ref(),
        allow_restamp,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sync_and_approve_locally_stamped_adr_full(
    engine: &CortexEngine,
    md_full_path: &Path,
    uid: &str,
    ns: &str,
    now_iso: &str,
    verified_channel: &str,
    registry_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    allow_restamp: bool,
) -> Result<(), String> {
    let raw_md = read_nofollow_utf8_bounded(md_full_path, 1024 * 1024)?;
    sync_and_approve_locally_stamped_adr_from_raw(
        engine,
        md_full_path,
        &raw_md,
        uid,
        ns,
        now_iso,
        verified_channel,
        registry_opt,
        policy_lock_opt,
        allow_restamp,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn sync_and_approve_locally_stamped_adr_from_raw(
    engine: &CortexEngine,
    md_full_path: &Path,
    raw_md: &str,
    uid: &str,
    ns: &str,
    now_iso: &str,
    verified_channel: &str,
    registry_opt: Option<&MaintainersRegistry>,
    policy_lock_opt: Option<&PolicyLockfile>,
    allow_restamp: bool,
) -> Result<(), String> {
    let parsed = parse_markdown_adr(raw_md)?;
    let incoming = build_incoming_adr_snapshot(raw_md, md_full_path, Some(uid), false)?;
    let short_hex = short_nonce_hex();

    let (verified_stamp_opt, stamp_or_bound_tampered) =
        verify_stamped_body_blake3(raw_md, &parsed.body, &parsed.frontmatter);

    // Unified ADR-0004 authority check (multi-sig + RBAC + veto + policy.lock.json floor +
    // uniform quorum-1 closure: when `maintainers.toml` exists, unsigned `/dev/tty` NEVER counts).
    let eval_authority = |is_high_risk: bool,
                          is_constitutional: bool,
                          existing_epistemic_differs: bool|
     -> Result<(bool, Vec<String>, Vec<String>), String> {
        let lock_floor = policy_lock_opt
            .map(|l| effective_quorum_floor(&l.effective_controls, is_high_risk))
            .unwrap_or(1);
        match registry_opt {
            Some(reg) => {
                if reg.active_count(now_iso) == 0 {
                    return Err(
                        "POLICY_TAMPER_DETECTED: `_genesis/maintainers.toml` has no active maintainers"
                            .to_string(),
                    );
                }
                let target = DecisionScopeTarget {
                    path_globs: &incoming.path_globs,
                    risk_tags: &incoming.risk_tags,
                    is_high_risk,
                    is_constitutional,
                };
                if let Some(ref stamp_hex) = verified_stamp_opt {
                    let bound_digest =
                        adr_frontmatter_signing_digest(&parsed.frontmatter, stamp_hex);
                    let audit = verify_adr_signatures_against_policy(
                        reg,
                        &incoming.uid,
                        &bound_digest,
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
                            audit
                                .verdict
                                .reason()
                                .unwrap_or("ADR vetoed by authorized maintainer")
                        ));
                    }
                    Ok((
                        audit.verdict.is_approved(),
                        audit.verified_approvers.into_iter().collect(),
                        audit.verified_vetoers.into_iter().collect(),
                    ))
                } else {
                    Ok((false, Vec::new(), Vec::new()))
                }
            }
            None => {
                if lock_floor > 1 {
                    return Err(format!(
                        "POLICY_TAMPER_DETECTED: policy.lock.json requires quorum {lock_floor} > 1 but `_genesis/maintainers.toml` is absent"
                    ));
                }
                let has_bound = parsed
                    .frontmatter
                    .cortex_bound_blake3
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
                if stamp_or_bound_tampered
                    || ((has_any_epistemic_frontmatter_field(&parsed.frontmatter)
                        || existing_epistemic_differs)
                        && (verified_stamp_opt.is_none() || !has_bound))
                {
                    return Ok((false, Vec::new(), Vec::new()));
                }
                Ok((true, Vec::new(), Vec::new()))
            }
        }
    };

    enum PostCommitWork {
        None,
        UpsertLive {
            node: NodeRecord,
            ts: String,
            audit_action: &'static str,
            mutation_id: String,
            verified_approvers: Vec<String>,
            verified_vetoers: Vec<String>,
        },
        LinksAndMetaOnly {
            node: NodeRecord,
            verified_approvers: Vec<String>,
            verified_vetoers: Vec<String>,
            audit_refresh_meta: bool,
            ts: String,
        },
        DowngradeEvict {
            node: NodeRecord,
            actor: String,
            ts: String,
            is_veto: bool,
            reason: String,
            vetoers: Vec<String>,
            return_err: Option<String>,
        },
    }

    let mut conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
    let events_db = resolve_events_db_path_for_conn(&conn);

    let post_work = {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let verdict = evaluate_adr_stamp_collision_on_conn(&tx, ns, &incoming, allow_restamp)
            .map_err(|e| e.to_string())?;

        match verdict {
            CollisionVerdict::InsertNew => {
                let eff_rev = incoming.reversibility.unwrap_or(Reversibility::TwoWayDoor);
                let node_type = parsed.frontmatter.node_type.unwrap_or(NodeType::Decision);
                let is_high_risk = eff_rev == Reversibility::OneWayDoor
                    || node_type == NodeType::Axiom;
                let is_constitutional = node_type == NodeType::Axiom;
                let (authorized, verified_approvers, verified_vetoers) =
                    eval_authority(is_high_risk, is_constitutional, false)?;

                let initial_valid_from = parsed
                    .frontmatter
                    .valid_from
                    .clone()
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| now_iso.to_string());
                let review_horizon_days =
                    parsed.frontmatter.review_horizon_days.unwrap_or(180).max(1);
                let new_node = NewNode {
                    uid: incoming.uid.clone(),
                    namespace: ns.to_string(),
                    node_type,
                    title: incoming.title.clone(),
                    body: incoming.canonical_body.clone(),
                    reversibility: eff_rev,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: incoming.sensitivity,
                    model_id: Some(engine.embedder().model_id().to_string()),
                    valid_from: initial_valid_from.clone(),
                    origin_trace_id: None,
                    review_horizon_days: Some(review_horizon_days),
                    created_at: initial_valid_from,
                };
                let inserted =
                    insert_node_attested(&tx, &new_node, &ApprovalAttestation::Provisional)
                        .map_err(|e| e.to_string())?;
                let promo_ts = monotonic_iso8601_after(&inserted.valid_from);
                let mutation_id = format!("HITL-ADR-{short_hex}");
                request_hitl_mutation_for_namespace(
                    &tx,
                    &mutation_id,
                    &inserted.namespace,
                    &inserted.uid,
                    inserted.rev_seq,
                    HitlAction::PromoteTeachRule,
                    "local_human_adr_stamp",
                    "Local human developer stamped staged ADR via `cortex adr stamp --staged`",
                    &promo_ts,
                )
                .map_err(|e| e.to_string())?;
                record_adr_sync_approvals(
                    &tx,
                    &mutation_id,
                    registry_opt,
                    &verified_approvers,
                    &parsed.frontmatter,
                    verified_channel,
                    &promo_ts,
                )?;
                if !authorized {
                    tx.commit().map_err(|e| e.to_string())?;
                    PostCommitWork::None
                } else {
                    let approved = approve_hitl_mutation(&tx, &mutation_id, &promo_ts)
                        .map_err(|e| e.to_string())?;
                    if approved != 1 {
                        return Err(format!(
                            "failed approving staged ADR promotion (affected {approved} rows)"
                        ));
                    }
                    let updated_rows = tx
                        .execute(
                            "UPDATE nodes
                             SET epistemic_status = 'HUMAN_VERIFIED',
                                 valid_from = ?3,
                                 change_reason = 'Approved via local `cortex adr stamp --staged`',
                                 updated_at = ?3
                             WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?4 AND epistemic_status = 'PROVISIONAL'",
                            params![inserted.namespace, inserted.uid, promo_ts, inserted.rev_seq],
                        )
                        .map_err(|e| e.to_string())?;
                    if updated_rows != 1 {
                        return Err(format!(
                            "ADR promotion updated {updated_rows} rows (expected 1)"
                        ));
                    }
                    let updated =
                        get_node_by_namespace_and_uid(&tx, &inserted.namespace, &inserted.uid)
                            .map_err(|e| e.to_string())?
                            .ok_or_else(|| "promoted ADR node missing".to_string())?;
                    tx.commit().map_err(|e| e.to_string())?;
                    PostCommitWork::UpsertLive {
                        node: updated,
                        ts: promo_ts,
                        audit_action: "ADR_SYNC_PROMOTE",
                        mutation_id,
                        verified_approvers,
                        verified_vetoers,
                    }
                }
            }
            CollisionVerdict::PromoteProvisional(existing) => {
                let eff_rev = incoming.reversibility.unwrap_or(existing.reversibility);
                let eff_sens = incoming.sensitivity.unwrap_or(existing.sensitivity);
                let node_type = parsed.frontmatter.node_type.unwrap_or(existing.node_type);
                let is_high_risk = eff_rev == Reversibility::OneWayDoor
                    || node_type == NodeType::Axiom
                    || existing.reversibility == Reversibility::OneWayDoor
                    || existing.node_type == NodeType::Axiom;
                let is_constitutional =
                    node_type == NodeType::Axiom || existing.node_type == NodeType::Axiom;
                let (authorized, verified_approvers, verified_vetoers) =
                    eval_authority(is_high_risk, is_constitutional, false)?;

                let promo_ts = monotonic_iso8601_after(&existing.valid_from);
                let mutation_id = format!("HITL-ADR-{short_hex}");
                if !authorized {
                    let prov_changed = existing.title != incoming.title
                        || existing.body != incoming.canonical_body
                        || existing.reversibility != eff_rev
                        || existing.sensitivity != eff_sens;
                    let target_node = if prov_changed {
                        tx.execute(
                            "UPDATE nodes
                             SET title = ?3, body = ?4, reversibility = ?5, sensitivity = ?6,
                                 valid_from = ?7, updated_at = ?7,
                                 change_reason = 'local_adr_provisional_refresh'
                             WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?8 AND epistemic_status = 'PROVISIONAL'",
                            params![
                                existing.namespace,
                                existing.uid,
                                incoming.title,
                                incoming.canonical_body,
                                eff_rev.as_str(),
                                eff_sens.as_str(),
                                promo_ts,
                                existing.rev_seq,
                            ],
                        )
                        .map_err(|e| e.to_string())?;
                        get_node_by_namespace_and_uid(&tx, &existing.namespace, &existing.uid)
                            .map_err(|e| e.to_string())?
                            .ok_or_else(|| "refreshed provisional ADR node missing".to_string())?
                    } else {
                        existing
                    };
                    let mut_ts = monotonic_iso8601_after(&target_node.valid_from);
                    request_hitl_mutation_for_namespace(
                        &tx,
                        &mutation_id,
                        &target_node.namespace,
                        &target_node.uid,
                        target_node.rev_seq,
                        HitlAction::PromoteTeachRule,
                        "local_human_adr_stamp",
                        "Local human developer stamped staged ADR via `cortex adr stamp --staged`",
                        &mut_ts,
                    )
                    .map_err(|e| e.to_string())?;
                    if registry_opt.is_some() {
                        record_adr_sync_approvals(
                            &tx,
                            &mutation_id,
                            registry_opt,
                            &verified_approvers,
                            &parsed.frontmatter,
                            verified_channel,
                            &mut_ts,
                        )?;
                    }
                    tx.commit().map_err(|e| e.to_string())?;
                    PostCommitWork::None
                } else {
                    request_hitl_mutation_for_namespace(
                        &tx,
                        &mutation_id,
                        &existing.namespace,
                        &existing.uid,
                        existing.rev_seq,
                        HitlAction::PromoteTeachRule,
                        "local_human_adr_stamp",
                        "Local human developer stamped staged ADR via `cortex adr stamp --staged`",
                        &promo_ts,
                    )
                    .map_err(|e| e.to_string())?;
                    record_adr_sync_approvals(
                        &tx,
                        &mutation_id,
                        registry_opt,
                        &verified_approvers,
                        &parsed.frontmatter,
                        verified_channel,
                        &promo_ts,
                    )?;
                    let approved = approve_hitl_mutation(&tx, &mutation_id, &promo_ts)
                        .map_err(|e| e.to_string())?;
                    if approved != 1 {
                        return Err(format!(
                            "failed approving staged ADR promotion (affected {approved} rows)"
                        ));
                    }
                    let updated_rows = tx
                        .execute(
                            "UPDATE nodes
                             SET title = ?3, body = ?4, reversibility = ?5, sensitivity = ?6,
                                 epistemic_status = 'HUMAN_VERIFIED',
                                 valid_from = ?7,
                                 change_reason = 'Approved via local `cortex adr stamp --staged`',
                                 updated_at = ?7
                             WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?8 AND epistemic_status = 'PROVISIONAL'",
                            params![
                                existing.namespace,
                                existing.uid,
                                incoming.title,
                                incoming.canonical_body,
                                eff_rev.as_str(),
                                eff_sens.as_str(),
                                promo_ts,
                                existing.rev_seq,
                            ],
                        )
                        .map_err(|e| e.to_string())?;
                    if updated_rows != 1 {
                        return Err(format!(
                            "ADR promotion updated {updated_rows} rows (expected 1)"
                        ));
                    }
                    let updated =
                        get_node_by_namespace_and_uid(&tx, &existing.namespace, &existing.uid)
                            .map_err(|e| e.to_string())?
                            .ok_or_else(|| "promoted ADR node missing".to_string())?;
                    tx.commit().map_err(|e| e.to_string())?;
                    PostCommitWork::UpsertLive {
                        node: updated,
                        ts: promo_ts,
                        audit_action: "ADR_SYNC_PROMOTE",
                        mutation_id,
                        verified_approvers,
                        verified_vetoers,
                    }
                }
            }
            verdict @ (CollisionVerdict::ExistingHumanVerifiedUnchanged(_)
            | CollisionVerdict::RestampHumanVerified { .. }) => {
                let (existing, core_restamp, meta_only_restamp) = match verdict {
                    CollisionVerdict::RestampHumanVerified {
                        existing,
                        core_changed,
                    } => (existing, core_changed, !core_changed),
                    CollisionVerdict::ExistingHumanVerifiedUnchanged(existing) => {
                        (existing, false, false)
                    }
                    _ => unreachable!(),
                };
                let existing_meta_differs =
                    cortex_core::db::adr_epistemic_ops::get_adr_epistemic_meta(
                        &tx,
                        ns,
                        &existing.uid,
                    )
                    .map_err(|e| e.to_string())?
                    .is_some_and(|m| {
                        !cortex_core::md_sync_edges::epistemic_meta_matches_frontmatter(
                            &m,
                            &parsed.frontmatter,
                        )
                    });
                let existing_amends =
                    cortex_core::db::adr_epistemic_ops::list_active_frontmatter_amendments_by_src(
                        &tx,
                        ns,
                        &existing.uid,
                    )
                    .map_err(|e| e.to_string())?;
                let existing_epistemic_differs = existing_meta_differs
                    || (!existing_amends.is_empty()
                        && !cortex_core::md_sync_edges::frontmatter_amends_match_records(
                            &parsed.frontmatter.amends,
                            &existing_amends,
                        ));
                let is_constitutional = existing.node_type == NodeType::Axiom
                    || parsed.frontmatter.node_type == Some(NodeType::Axiom);
                let (authorized, verified_approvers, verified_vetoers) =
                    match eval_authority(true, is_constitutional, existing_epistemic_differs) {
                        Ok(tuple) => tuple,
                        Err(err_msg) => {
                            let veto_signers: Vec<String> = parsed
                                .frontmatter
                                .cortex_sigs
                                .iter()
                                .filter(|e| {
                                    e.decision == SignatureDecision::Veto
                                        && !e.signer.trim().is_empty()
                                })
                                .map(|e| e.signer.trim().to_string())
                                .collect();
                            let is_veto = !veto_signers.is_empty()
                                || err_msg.to_ascii_lowercase().contains("veto");
                            let (downgraded, actor, ts) = downgrade_existing_verified_node_on_tx(
                                &tx,
                                &existing,
                                &err_msg,
                                &veto_signers,
                                is_veto,
                                &parsed.frontmatter,
                            )?;
                            tx.commit().map_err(|e| e.to_string())?;
                            return finish_downgrade_post_commit(
                                engine,
                                &conn,
                                events_db.as_deref(),
                                downgraded,
                                actor,
                                ts,
                                is_veto,
                                err_msg.clone(),
                                veto_signers,
                                Some(err_msg),
                            );
                        }
                    };
                if !authorized {
                    let reason =
                        "ADR failed signature/quorum/stamp verification on sync; downgraded to PROVISIONAL"
                            .to_string();
                    let (downgraded, actor, ts) = downgrade_existing_verified_node_on_tx(
                        &tx,
                        &existing,
                        &reason,
                        &verified_vetoers,
                        false,
                        &parsed.frontmatter,
                    )?;
                    tx.commit().map_err(|e| e.to_string())?;
                    PostCommitWork::DowngradeEvict {
                        node: downgraded,
                        actor,
                        ts,
                        is_veto: false,
                        reason,
                        vetoers: verified_vetoers,
                        return_err: None,
                    }
                } else if !core_restamp {
                    drop(tx);
                    PostCommitWork::LinksAndMetaOnly {
                        node: existing,
                        verified_approvers,
                        verified_vetoers,
                        audit_refresh_meta: meta_only_restamp,
                        ts: now_iso.to_string(),
                    }
                } else {
                    let eff_rev = incoming.reversibility.unwrap_or(existing.reversibility);
                    let eff_sens = incoming.sensitivity.unwrap_or(existing.sensitivity);
                    let mod_ts = monotonic_iso8601_after(&existing.valid_from);
                    let mutation_id = format!("HITL-ADR-MOD-{short_hex}");
                    request_hitl_mutation_for_namespace(
                        &tx,
                        &mutation_id,
                        &existing.namespace,
                        &existing.uid,
                        existing.rev_seq,
                        HitlAction::ModifyConstitutional,
                        "local_human_adr_stamp",
                        "Local human developer re-stamped staged ADR (`cortex adr stamp --staged --allow-restamp`)",
                        &mod_ts,
                    )
                    .map_err(|e| e.to_string())?;
                    record_adr_sync_approvals(
                        &tx,
                        &mutation_id,
                        registry_opt,
                        &verified_approvers,
                        &parsed.frontmatter,
                        verified_channel,
                        &mod_ts,
                    )?;
                    let approved = approve_hitl_mutation(&tx, &mutation_id, &mod_ts)
                        .map_err(|e| e.to_string())?;
                    if approved != 1 {
                        return Err(format!(
                            "failed approving ADR refresh (affected {approved} rows)"
                        ));
                    }
                    let rows = tx
                        .execute(
                            "UPDATE nodes
                             SET title = ?3, body = ?4, reversibility = ?5, sensitivity = ?6,
                                 valid_from = ?7, updated_at = ?7,
                                 change_reason = 'local_adr_stamp_refresh'
                             WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?8",
                            params![
                                existing.namespace,
                                existing.uid,
                                incoming.title,
                                incoming.canonical_body,
                                eff_rev.as_str(),
                                eff_sens.as_str(),
                                mod_ts,
                                existing.rev_seq,
                            ],
                        )
                        .map_err(|e| e.to_string())?;
                    if rows != 1 {
                        return Err(format!("ADR refresh updated {rows} rows (expected 1)"));
                    }
                    let updated =
                        get_node_by_namespace_and_uid(&tx, &existing.namespace, &existing.uid)
                            .map_err(|e| e.to_string())?
                            .ok_or_else(|| "refreshed ADR node missing".to_string())?;
                    tx.commit().map_err(|e| e.to_string())?;
                    PostCommitWork::UpsertLive {
                        node: updated,
                        ts: mod_ts,
                        audit_action: "ADR_SYNC_REFRESH",
                        mutation_id,
                        verified_approvers,
                        verified_vetoers,
                    }
                }
            }
        }
    };

    match post_work {
        PostCommitWork::None => Ok(()),
        PostCommitWork::LinksAndMetaOnly {
            node,
            verified_approvers,
            verified_vetoers,
            audit_refresh_meta,
            ts,
        } => {
            sync_adr_links_and_meta_post_commit(
                &conn,
                engine,
                &node,
                &parsed.frontmatter,
                &incoming,
                registry_opt,
                policy_lock_opt,
                &verified_approvers,
                &verified_vetoers,
                now_iso,
            )?;
            if audit_refresh_meta {
                let actor = verified_approvers
                    .first()
                    .map(String::as_str)
                    .unwrap_or("local_human_tty");
                append_governance_audit_entry(
                    events_db.as_deref(),
                    actor,
                    "ADR_SYNC_REFRESH",
                    Some(&node.uid),
                    &node.namespace,
                    json!({
                        "epistemic_meta_only": true,
                        "verified_approvers": verified_approvers,
                        "epistemic_status": node.epistemic_status.as_str(),
                    }),
                    &ts,
                )?;
            }
            Ok(())
        }
        PostCommitWork::UpsertLive {
            node,
            ts,
            audit_action,
            mutation_id,
            verified_approvers,
            verified_vetoers,
        } => {
            let vec = engine.embedder().embed_passage(&node.title, &node.body);
            engine
                .rcu()
                .upsert_node(Some(&conn), IndexedNode::from_record(&node), vec, &ts)
                .map_err(|e| e.to_string())?;
            sync_adr_links_and_meta_post_commit(
                &conn,
                engine,
                &node,
                &parsed.frontmatter,
                &incoming,
                registry_opt,
                policy_lock_opt,
                &verified_approvers,
                &verified_vetoers,
                now_iso,
            )?;
            let actor = verified_approvers
                .first()
                .map(String::as_str)
                .unwrap_or("local_human_tty");
            append_governance_audit_entry(
                events_db.as_deref(),
                actor,
                audit_action,
                Some(&node.uid),
                &node.namespace,
                json!({
                    "mutation_id": mutation_id,
                    "verified_approvers": verified_approvers,
                    "epistemic_status": node.epistemic_status.as_str(),
                }),
                &ts,
            )?;
            Ok(())
        }
        PostCommitWork::DowngradeEvict {
            node,
            actor,
            ts,
            is_veto,
            reason,
            vetoers,
            return_err,
        } => finish_downgrade_post_commit(
            engine,
            &conn,
            events_db.as_deref(),
            node,
            actor,
            ts,
            is_veto,
            reason,
            vetoers,
            return_err,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adr::{stamp_markdown_document, stamp_markdown_document_with_sig, veto_markdown_document};
    use cortex_core::db::get_node_by_uid;
    use cortex_core::{
        compute_policy_lock, write_policy_lock_nofollow, PolicyControls, PolicyTemplateKind,
    };
    use std::fs;
    use std::path::PathBuf;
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
    fn adr_sync_closes_quorum1_unsigned_tty_enforces_lock_and_syncs_supersedes() {
        let tmp = std::env::temp_dir().join(format!("cx-adr-sync-p2-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let ws = tmp.join("ws");
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join("docs/adr")).unwrap();
        assert!(Command::new("git").current_dir(&ws).args(["init", "-q"]).status().unwrap().success());

        let (alice_k, alice_pub) = gen_key(&tmp, "alice");
        fs::write(
            ws.join("_genesis/maintainers.toml"),
            format!(
                "\
quorum_two_way_door = 1
quorum_one_way_door = 1

[[maintainers]]
id = \"alice\"
role = \"security\"
pubkey = \"{alice_pub}\"

[[approval_policies]]
name = \"sec-veto\"
veto_roles = [\"security\"]
"
            ),
        )
        .unwrap();

        let db_path = tmp.join("cortex.sqlite");
        let engine = CortexEngine::open(&db_path, None, None, None, 2).expect("open engine");
        let ns = "proj:adr-sync-p2";

        // 1. Quorum-1 unsigned-TTY closure: even with `quorum_two_way_door = 1`, unsigned ADR MUST NOT promote!
        let (unsig_md, _, _) = stamp_markdown_document(
            "---\nuid: ADR-Q1-UNSIG\ntitle: Unsigned Q1\nreversibility: two_way_door\nsensitivity: shareable\n---\n\nUnsigned body.\n",
            "docs/adr/ADR-Q1-UNSIG.md",
            "2026-11-26T10:00:00Z",
        )
        .unwrap();
        let unsig_path = ws.join("docs/adr/ADR-Q1-UNSIG.md");
        fs::write(&unsig_path, unsig_md).unwrap();
        sync_and_approve_locally_stamped_adr(
            &engine,
            &unsig_path,
            "ADR-Q1-UNSIG",
            ns,
            "2026-11-26T10:01:00Z",
        )
        .expect("stages PENDING without promoting");
        let conn = engine.cortex_pool().acquire().unwrap();
        let node_unsig = get_node_by_uid(&conn, "ADR-Q1-UNSIG").unwrap().unwrap();
        assert_eq!(
            node_unsig.epistemic_status,
            EpistemicStatus::Provisional,
            "maintainers.toml present -> unsigned TTY MUST NEVER promote even at quorum 1!"
        );
        let tty_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM hitl_approvals WHERE reviewer_id = 'local_human_tty'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tty_rows, 0, "must never record local_human_tty when maintainers.toml exists");
        drop(conn);

        // 2. Signed ADR-OLD + signed ADR-NEW superseding ADR-OLD -> promotes & creates SUPERSEDES edge!
        let (old_md, _, _) = stamp_markdown_document_with_sig(
            "---\nuid: ADR-OLD\ntitle: Old Decision\nreversibility: two_way_door\nsensitivity: shareable\n---\n\nOld body.\n",
            "docs/adr/ADR-OLD.md",
            "2026-11-26T10:00:00Z",
            Some("alice"),
            Some(&alice_k),
        )
        .unwrap();
        let old_path = ws.join("docs/adr/ADR-OLD.md");
        fs::write(&old_path, old_md).unwrap();
        sync_and_approve_locally_stamped_adr(&engine, &old_path, "ADR-OLD", ns, "2026-11-26T10:02:00Z")
            .expect("old adr signed sync");

        let (new_md, _, _) = stamp_markdown_document_with_sig(
            "---\nuid: ADR-NEW\ntitle: New Decision\nreversibility: two_way_door\nsensitivity: shareable\nsupersedes:\n  - ADR-OLD\n---\n\nNew body.\n",
            "docs/adr/ADR-NEW.md",
            "2026-11-26T10:03:00Z",
            Some("alice"),
            Some(&alice_k),
        )
        .unwrap();
        let new_path = ws.join("docs/adr/ADR-NEW.md");
        fs::write(&new_path, &new_md).unwrap();
        sync_and_approve_locally_stamped_adr(&engine, &new_path, "ADR-NEW", ns, "2026-11-26T10:04:00Z")
            .expect("new adr signed sync");
        let conn = engine.cortex_pool().acquire().unwrap();
        let node_new = get_node_by_uid(&conn, "ADR-NEW").unwrap().unwrap();
        assert_eq!(node_new.epistemic_status, EpistemicStatus::HumanVerified);
        let sup_edges: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM edges WHERE src_uid = 'ADR-NEW' AND dst_uid = 'ADR-OLD' AND relation = 'SUPERSEDES' AND stage_status = 'ACTIVE'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sup_edges, 1, "expected SUPERSEDES edge from ADR-NEW to ADR-OLD");
        drop(conn);

        // 3. Vetoed ADR fails closed with POLICY_TAMPER_DETECTED!
        let (veto_md, _, _, _) = veto_markdown_document(
            &new_md,
            "docs/adr/ADR-NEW.md",
            "2026-11-26T10:05:00Z",
            "alice",
            &alice_k,
            Some("Security issue"),
        )
        .unwrap();
        fs::write(&new_path, veto_md).unwrap();
        let err_veto = sync_and_approve_locally_stamped_adr(
            &engine,
            &new_path,
            "ADR-NEW",
            ns,
            "2026-11-26T10:06:00Z",
        )
        .expect_err("vetoed ADR must fail closed");
        assert!(err_veto.contains("POLICY_TAMPER_DETECTED"), "{err_veto}");
        // `H8`: Existing `HUMAN_VERIFIED` SQLite row MUST be downgraded immediately BEFORE returning error!
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let downgraded = get_node_by_uid(&conn, "ADR-NEW").unwrap().unwrap();
            assert_eq!(
                downgraded.epistemic_status,
                EpistemicStatus::Provisional,
                "H8: vetoed ADR must be downgraded to PROVISIONAL in SQLite before returning error"
            );
            assert_eq!(
                downgraded.stage_status,
                StageStatus::Deprecated,
                "H8: vetoed ADR must be marked DEPRECATED in SQLite before returning error"
            );
        }

        // 4. Solo workspace (no maintainers.toml) with policy.lock.json quorum_one_way_door = 2 fails closed!
        let ws_solo = tmp.join("ws_solo");
        fs::create_dir_all(ws_solo.join("docs/adr")).unwrap();
        assert!(Command::new("git").current_dir(&ws_solo).args(["init", "-q"]).status().unwrap().success());
        let lock = compute_policy_lock(
            &ws_solo,
            &PolicyControls::from_template(PolicyTemplateKind::Balanced),
            &[],
        )
        .expect("compute solo lock");
        write_policy_lock_nofollow(&ws_solo, &lock).unwrap();
        let (solo_owd, _, _) = stamp_markdown_document(
            "---\nuid: ADR-SOLO-OWD\ntitle: Solo OWD\nreversibility: one_way_door\nsensitivity: shareable\n---\n\nSolo OWD body.\n",
            "docs/adr/ADR-SOLO-OWD.md",
            "2026-11-26T10:00:00Z",
        )
        .unwrap();
        let solo_path = ws_solo.join("docs/adr/ADR-SOLO-OWD.md");
        fs::write(&solo_path, solo_owd).unwrap();
        let err_solo = sync_and_approve_locally_stamped_adr(
            &engine,
            &solo_path,
            "ADR-SOLO-OWD",
            "proj:solo-lock",
            "2026-11-26T10:07:00Z",
        )
        .expect_err("solo workspace with lock quorum 2 must fail closed");
        assert!(err_solo.contains("POLICY_TAMPER_DETECTED"), "{err_solo}");

        let _ = fs::remove_dir_all(&tmp);
    }
}
