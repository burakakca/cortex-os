//! Local `cortex adr stamp --staged --db` SQLite/HITL synchronization helper (`#2`).
//!
//! Enforces `_genesis/maintainers.toml` M-of-N quorum, atomic `BEGIN IMMEDIATE` mutations, and
//! `hitl_approvals` ledger recording so single-user `adr stamp --staged --db` can never bypass
//! multi-maintainer quorum or leave payloadless `MODIFY_CONSTITUTIONAL` approvals dangling.

#![forbid(unsafe_code)]

use super::adr_cmd::short_nonce_hex;
use super::common::read_nofollow_utf8_bounded;
use super::governance::sig_verify::MAINTAINER_VETO_SSHSIG_CHANNEL;
use super::governance::{append_governance_audit_entry, resolve_events_db_path_for_conn};
use crate::adr::split_markdown_frontmatter;
use crate::serve::monotonic_iso8601_after;
use cortex_core::db::{
    approve_hitl_mutation, get_node_by_namespace_and_uid, record_hitl_approval,
    request_hitl_mutation_for_namespace,
};
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::maintainers::{
    find_ancestor_maintainers_nofollow, verify_adr_signatures_against_policy, DecisionScopeTarget,
    MaintainersRegistry, SignatureDecision,
};
use cortex_core::{
    adr_frontmatter_signing_digest, effective_quorum_floor, extract_path_globs_from_text,
    find_ancestor_policy_lock_nofollow, parse_markdown_adr, sync_supersedes_edges_authorized,
    CortexEngine, EpistemicStatus, HitlAction, IndexedNode, MarkdownFrontmatter, NodeRecord,
    NodeType, PolicyLockfile, Reversibility, StageStatus, SupersedesAuthorizationContext,
};
use rusqlite::{params, TransactionBehavior};
use serde_json::json;
use std::path::Path;

pub fn sync_and_approve_locally_stamped_adr(
    engine: &CortexEngine,
    md_full_path: &Path,
    uid: &str,
    ns: &str,
    now_iso: &str,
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
    )
}

fn verify_stamped_body_blake3(
    raw_md: &str,
    parsed_body: &str,
    fm: &MarkdownFrontmatter,
) -> Option<String> {
    let stamp_hex = fm
        .stamped_blake3
        .as_deref()
        .or(fm.cortex_stamp.as_deref())
        .map(str::trim)
        .filter(|s| s.len() == 64)?;
    let stamp_lower = stamp_hex.to_ascii_lowercase();
    let (_, raw_body_after_fm) = split_markdown_frontmatter(raw_md);
    let trimmed_start = raw_body_after_fm.trim_start_matches(['\r', '\n']);
    let trimmed_nl = trimmed_start.trim_end_matches(['\r', '\n']);
    let h_start = blake3::hash(trimmed_start.as_bytes()).to_hex().to_string();
    let h_nl = blake3::hash(trimmed_nl.as_bytes()).to_hex().to_string();
    let h_parsed = blake3::hash(parsed_body.trim().as_bytes())
        .to_hex()
        .to_string();
    (constant_time_eq(h_start.as_bytes(), stamp_lower.as_bytes())
        || constant_time_eq(h_nl.as_bytes(), stamp_lower.as_bytes())
        || constant_time_eq(h_parsed.as_bytes(), stamp_lower.as_bytes()))
    .then_some(stamp_lower)
}

fn find_sig_for_signer<'a>(fm: &'a MarkdownFrontmatter, signer_id: &str) -> Option<&'a str> {
    if let Some(entry) = fm.cortex_sigs.iter().find(|e| {
        e.decision == SignatureDecision::Approve
            && e.signer.trim() == signer_id
            && !e.sig.trim().is_empty()
    }) {
        return Some(entry.sig.trim());
    }
    fm.cortex_sig
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn find_veto_sig_for_signer<'a>(fm: &'a MarkdownFrontmatter, signer_id: &str) -> Option<&'a str> {
    fm.cortex_sigs
        .iter()
        .find(|e| {
            e.decision == SignatureDecision::Veto
                && e.signer.trim() == signer_id
                && !e.sig.trim().is_empty()
        })
        .map(|e| e.sig.trim())
}

/// Immediately downgrade an existing `HUMAN_VERIFIED` SQLite + RCU node when `adr_sync` detects
/// a maintainer veto, tamper, signer revocation, or dropped quorum (`H8`, `ADR-0005` §2.1).
fn downgrade_existing_verified_node_in_adr_sync(
    engine: &CortexEngine,
    existing: &NodeRecord,
    reason: &str,
    vetoers: &[String],
    is_veto: bool,
    fm: &MarkdownFrontmatter,
) -> Result<(), String> {
    if existing.epistemic_status != EpistemicStatus::HumanVerified {
        return Ok(());
    }
    let mut conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
    let Some(current) =
        get_node_by_namespace_and_uid(&conn, &existing.namespace, &existing.uid)
            .map_err(|e| e.to_string())?
    else {
        return Ok(());
    };
    if current.epistemic_status != EpistemicStatus::HumanVerified {
        return Ok(());
    }
    let demote_ts = monotonic_iso8601_after(&current.valid_from);
    let actor = vetoers
        .first()
        .map(String::as_str)
        .unwrap_or("adr_sync_policy_guard");
    let updated = {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        let demote_mut_id = format!("HITL-SYNC-DEMOTE-{}", short_nonce_hex());
        request_hitl_mutation_for_namespace(
            &tx,
            &demote_mut_id,
            &current.namespace,
            &current.uid,
            current.rev_seq,
            HitlAction::Demote,
            actor,
            reason,
            &demote_ts,
        )
        .map_err(|e| e.to_string())?;
        if vetoers.is_empty() {
            let _ = record_hitl_approval(
                &tx,
                &demote_mut_id,
                actor,
                "adr_sync_fail_closed",
                None,
                &demote_ts,
            )
            .map_err(|e| e.to_string())?;
        } else {
            for v in vetoers {
                let sig_ref = find_veto_sig_for_signer(fm, v);
                let _ = record_hitl_approval(
                    &tx,
                    &demote_mut_id,
                    v,
                    MAINTAINER_VETO_SSHSIG_CHANNEL,
                    sig_ref,
                    &demote_ts,
                )
                .map_err(|e| e.to_string())?;
            }
        }
        approve_hitl_mutation(&tx, &demote_mut_id, &demote_ts).map_err(|e| e.to_string())?;

        if is_veto && current.stage_status == StageStatus::Active {
            let depr_mut_id = format!("HITL-SYNC-DEPR-{}", short_nonce_hex());
            request_hitl_mutation_for_namespace(
                &tx,
                &depr_mut_id,
                &current.namespace,
                &current.uid,
                current.rev_seq,
                HitlAction::Deprecate,
                actor,
                reason,
                &demote_ts,
            )
            .map_err(|e| e.to_string())?;
            for v in vetoers {
                let sig_ref = find_veto_sig_for_signer(fm, v);
                let _ = record_hitl_approval(
                    &tx,
                    &depr_mut_id,
                    v,
                    MAINTAINER_VETO_SSHSIG_CHANNEL,
                    sig_ref,
                    &demote_ts,
                )
                .map_err(|e| e.to_string())?;
            }
            approve_hitl_mutation(&tx, &depr_mut_id, &demote_ts).map_err(|e| e.to_string())?;
            tx.execute(
                "UPDATE nodes
                 SET epistemic_status = 'PROVISIONAL',
                     stage_status = 'DEPRECATED',
                     valid_from = ?3,
                     change_reason = ?4,
                     updated_at = ?3
                 WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?5",
                params![current.namespace, current.uid, demote_ts, reason, current.rev_seq],
            )
            .map_err(|e| e.to_string())?;
        } else {
            tx.execute(
                "UPDATE nodes
                 SET epistemic_status = 'PROVISIONAL',
                     valid_from = ?3,
                     change_reason = ?4,
                     updated_at = ?3
                 WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?5",
                params![current.namespace, current.uid, demote_ts, reason, current.rev_seq],
            )
            .map_err(|e| e.to_string())?;
        }
        let updated = get_node_by_namespace_and_uid(&tx, &current.namespace, &current.uid)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "downgraded ADR node missing".to_string())?;
        tx.commit().map_err(|e| e.to_string())?;
        updated
    };
    if is_veto {
        let _ = engine.rcu().mark_deprecated_in_namespace(
            Some(&conn),
            &updated.namespace,
            &updated.uid,
            updated.rowid_id,
            updated.wal_seq.max(0) as u64,
            &demote_ts,
        );
    } else {
        let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
        let _ = engine
            .rcu()
            .upsert_node(Some(&conn), IndexedNode::from_record(&updated), vec, &demote_ts);
    }
    let events_db = resolve_events_db_path_for_conn(&conn);
    append_governance_audit_entry(
        events_db.as_deref(),
        actor,
        if is_veto {
            "ADR_SYNC_VETO_DOWNGRADE"
        } else {
            "ADR_SYNC_DOWNGRADE"
        },
        Some(&updated.uid),
        &updated.namespace,
        json!({
            "reason": reason,
            "vetoers": vetoers,
            "epistemic_status": updated.epistemic_status.as_str(),
            "stage_status": updated.stage_status.as_str(),
        }),
        &demote_ts,
    )?;
    Ok(())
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
) -> Result<(), String> {
    let raw_md = read_nofollow_utf8_bounded(md_full_path, 1024 * 1024)?;
    let parsed = parse_markdown_adr(&raw_md)?;

    let existing_opt = {
        let conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
        get_node_by_namespace_and_uid(&conn, ns, uid).map_err(|e| e.to_string())?
    };
    let sync_ts = existing_opt
        .as_ref()
        .map_or_else(|| now_iso.to_string(), |ex| monotonic_iso8601_after(&ex.valid_from));
    let synced = engine
        .sync_markdown_file(md_full_path, ns, &sync_ts)
        .map_err(|e| format!("sync_markdown_file failed: {e}"))?;
    let short_hex = short_nonce_hex();

    let frontmatter_globs = if !parsed.frontmatter.path_globs.is_empty() {
        parsed.frontmatter.path_globs.clone()
    } else {
        parsed
            .raw_frontmatter_yaml
            .as_deref()
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let verified_stamp_opt =
        verify_stamped_body_blake3(&raw_md, &parsed.body, &parsed.frontmatter);

    // Unified ADR-0004 authority check (multi-sig + RBAC + veto + policy.lock.json floor +
    // uniform quorum-1 closure: when `maintainers.toml` exists, unsigned `/dev/tty` NEVER counts).
    let eval_authority = |is_high_risk: bool,
                          is_constitutional: bool|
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
                    path_globs: &frontmatter_globs,
                    risk_tags: &parsed.frontmatter.risk_tags,
                    is_high_risk,
                    is_constitutional,
                };
                if let Some(ref stamp_hex) = verified_stamp_opt {
                    let bound_digest =
                        adr_frontmatter_signing_digest(&parsed.frontmatter, stamp_hex);
                    let audit = verify_adr_signatures_against_policy(
                        reg,
                        &synced.node.uid,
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
                Ok((true, Vec::new(), Vec::new()))
            }
        }
    };

    if synced.node.epistemic_status == EpistemicStatus::Provisional {
        let is_high_risk = synced.node.reversibility == Reversibility::OneWayDoor
            || synced.node.node_type == NodeType::Axiom
            || parsed.frontmatter.node_type == Some(NodeType::Axiom)
            || parsed
                .frontmatter
                .reversibility
                .unwrap_or(Reversibility::OneWayDoor)
                == Reversibility::OneWayDoor;
        let is_constitutional =
            synced.node.node_type == NodeType::Axiom || parsed.frontmatter.node_type == Some(NodeType::Axiom);
        let (authorized, verified_approvers, verified_vetoers) =
            eval_authority(is_high_risk, is_constitutional)?;

        let promo_ts = monotonic_iso8601_after(&synced.node.valid_from);
        let mutation_id = format!("HITL-ADR-{short_hex}");
        let mut conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
        let promoted_opt = {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            request_hitl_mutation_for_namespace(
                &tx,
                &mutation_id,
                &synced.node.namespace,
                &synced.node.uid,
                synced.node.rev_seq,
                HitlAction::PromoteTeachRule,
                "local_human_adr_stamp",
                "Local human developer stamped staged ADR via `cortex adr stamp --staged`",
                &promo_ts,
            )
            .map_err(|e| e.to_string())?;
            if registry_opt.is_some() {
                // Uniform quorum-1 closure (`ADR-0004`): NEVER record unsigned `local_human_tty`
                // when `_genesis/maintainers.toml` is present!
                for approver in &verified_approvers {
                    let sig_ref = find_sig_for_signer(&parsed.frontmatter, approver);
                    let _ = record_hitl_approval(
                        &tx,
                        &mutation_id,
                        approver,
                        "maintainer_sshsig",
                        sig_ref,
                        &promo_ts,
                    )
                    .map_err(|e| e.to_string())?;
                }
            } else {
                let _ = record_hitl_approval(
                    &tx,
                    &mutation_id,
                    "local_human_tty",
                    verified_channel,
                    None,
                    &promo_ts,
                )
                .map_err(|e| e.to_string())?;
            }

            if !authorized {
                // Policy/quorum/role not yet satisfied: leave HITL mutation PENDING without unilateral promotion.
                tx.commit().map_err(|e| e.to_string())?;
                None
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
                        params![synced.node.namespace, synced.node.uid, promo_ts, synced.node.rev_seq],
                    )
                    .map_err(|e| e.to_string())?;
                if updated_rows != 1 {
                    return Err(format!(
                        "ADR promotion updated {updated_rows} rows (expected 1)"
                    ));
                }
                let updated =
                    get_node_by_namespace_and_uid(&tx, &synced.node.namespace, &synced.node.uid)
                        .map_err(|e| e.to_string())?
                        .ok_or_else(|| "promoted ADR node missing".to_string())?;
                tx.commit().map_err(|e| e.to_string())?;
                Some(updated)
            }
        };
        if let Some(updated) = promoted_opt {
            let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
            engine
                .rcu()
                .upsert_node(Some(&conn), IndexedNode::from_record(&updated), vec, &promo_ts)
                .map_err(|e| e.to_string())?;
            let auth_ctx = SupersedesAuthorizationContext {
                maintainers: registry_opt,
                policy_lock: policy_lock_opt,
                verified_approvers: &verified_approvers,
                verified_vetoers: &verified_vetoers,
                src_path_globs: &frontmatter_globs,
                src_risk_tags: &parsed.frontmatter.risk_tags,
                now_iso,
            };
            let _ = sync_supersedes_edges_authorized(
                &conn,
                engine.rcu(),
                &updated,
                &parsed.frontmatter.supersedes,
                &auth_ctx,
            )
            .map_err(|e| e.to_string())?;
            let events_db = resolve_events_db_path_for_conn(&conn);
            let actor = verified_approvers
                .first()
                .map(String::as_str)
                .unwrap_or("local_human_tty");
            append_governance_audit_entry(
                events_db.as_deref(),
                actor,
                "ADR_SYNC_PROMOTE",
                Some(&updated.uid),
                &updated.namespace,
                json!({
                    "mutation_id": mutation_id,
                    "verified_approvers": verified_approvers,
                    "epistemic_status": updated.epistemic_status.as_str(),
                }),
                &promo_ts,
            )?;
        }
        return Ok(());
    }

    // Existing `HUMAN_VERIFIED` or `CONSTITUTIONAL` node: validate veto & authority FIRST,
    // immediately downgrading any existing `HUMAN_VERIFIED` SQLite + RCU row BEFORE returning
    // on veto/tamper/revocation/under-quorum (`H8`), and only mutating content when changed.
    let is_constitutional = synced.node.epistemic_status == EpistemicStatus::Constitutional
        || synced.node.node_type == NodeType::Axiom;
    let (authorized, verified_approvers, verified_vetoers) =
        match eval_authority(true, is_constitutional) {
            Ok(tuple) => tuple,
            Err(err_msg) => {
                let veto_signers: Vec<String> = parsed
                    .frontmatter
                    .cortex_sigs
                    .iter()
                    .filter(|e| e.decision == SignatureDecision::Veto && !e.signer.trim().is_empty())
                    .map(|e| e.signer.trim().to_string())
                    .collect();
                let is_veto = !veto_signers.is_empty()
                    || err_msg.to_ascii_lowercase().contains("veto");
                let _ = downgrade_existing_verified_node_in_adr_sync(
                    engine,
                    &synced.node,
                    &err_msg,
                    &veto_signers,
                    is_veto,
                    &parsed.frontmatter,
                );
                return Err(err_msg);
            }
        };
    let has_any_sig = parsed
        .frontmatter
        .cortex_sig
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || !parsed.frontmatter.cortex_sigs.is_empty();
    let has_any_stamp = parsed
        .frontmatter
        .stamped_blake3
        .as_deref()
        .or(parsed.frontmatter.cortex_stamp.as_deref())
        .is_some_and(|s| !s.trim().is_empty());
    if !authorized
        && synced.node.epistemic_status == EpistemicStatus::HumanVerified
        && (has_any_sig || has_any_stamp)
    {
        downgrade_existing_verified_node_in_adr_sync(
            engine,
            &synced.node,
            "ADR failed signature/quorum/stamp verification on sync; downgraded to PROVISIONAL",
            &verified_vetoers,
            false,
            &parsed.frontmatter,
        )?;
        return Ok(());
    }

    let new_body = if parsed.body.is_empty() {
        synced.node.body.clone()
    } else {
        parsed.body
    };
    let new_title = parsed
        .frontmatter
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| synced.node.title.clone());
    let body_unchanged = synced.node.body == new_body
        || (!frontmatter_globs.is_empty()
            && synced.node.body.starts_with("path_globs:")
            && synced
                .node
                .body
                .split_once('\n')
                .is_some_and(|(_, rest)| rest == new_body));
    let content_changed = synced.node.title != new_title || !body_unchanged;
    if !content_changed {
        if authorized && !parsed.frontmatter.supersedes.is_empty() {
            let conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
            let auth_ctx = SupersedesAuthorizationContext {
                maintainers: registry_opt,
                policy_lock: policy_lock_opt,
                verified_approvers: &verified_approvers,
                verified_vetoers: &verified_vetoers,
                src_path_globs: &frontmatter_globs,
                src_risk_tags: &parsed.frontmatter.risk_tags,
                now_iso,
            };
            let _ = sync_supersedes_edges_authorized(
                &conn,
                engine.rcu(),
                &synced.node,
                &parsed.frontmatter.supersedes,
                &auth_ctx,
            )
            .map_err(|e| e.to_string())?;
        }
        return Ok(());
    }

    let mod_ts = monotonic_iso8601_after(&synced.node.valid_from);
    let mutation_id = format!("HITL-ADR-MOD-{short_hex}");
    let mut conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
    let updated_opt = {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        request_hitl_mutation_for_namespace(
            &tx,
            &mutation_id,
            &synced.node.namespace,
            &synced.node.uid,
            synced.node.rev_seq,
            HitlAction::ModifyConstitutional,
            "local_human_adr_stamp",
            "Local human developer re-stamped staged ADR (`cortex adr stamp --staged`)",
            &mod_ts,
        )
        .map_err(|e| e.to_string())?;
        if registry_opt.is_some() {
            for approver in &verified_approvers {
                let sig_ref = find_sig_for_signer(&parsed.frontmatter, approver);
                let _ = record_hitl_approval(
                    &tx,
                    &mutation_id,
                    approver,
                    "maintainer_sshsig",
                    sig_ref,
                    &mod_ts,
                )
                .map_err(|e| e.to_string())?;
            }
        } else {
            let _ = record_hitl_approval(
                &tx,
                &mutation_id,
                "local_human_tty",
                verified_channel,
                None,
                &mod_ts,
            )
            .map_err(|e| e.to_string())?;
        }

        if !authorized {
            // Policy/quorum/role not satisfied: leave verified node untouched & mutation PENDING.
            tx.commit().map_err(|e| e.to_string())?;
            None
        } else {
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
                     SET title = ?3, body = ?4, valid_from = ?5, updated_at = ?5,
                         change_reason = 'local_adr_stamp_refresh'
                     WHERE namespace = ?1 AND uid = ?2 AND rev_seq = ?6",
                    params![
                        synced.node.namespace,
                        synced.node.uid,
                        new_title,
                        new_body,
                        mod_ts,
                        synced.node.rev_seq
                    ],
                )
                .map_err(|e| e.to_string())?;
            if rows != 1 {
                return Err(format!("ADR refresh updated {rows} rows (expected 1)"));
            }
            let updated =
                get_node_by_namespace_and_uid(&tx, &synced.node.namespace, &synced.node.uid)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "refreshed ADR node missing".to_string())?;
            tx.commit().map_err(|e| e.to_string())?;
            Some(updated)
        }
    };
    if let Some(updated) = updated_opt {
        let vec = engine.embedder().embed_passage(&updated.title, &updated.body);
        engine
            .rcu()
            .upsert_node(Some(&conn), IndexedNode::from_record(&updated), vec, &mod_ts)
            .map_err(|e| e.to_string())?;
        let auth_ctx = SupersedesAuthorizationContext {
            maintainers: registry_opt,
            policy_lock: policy_lock_opt,
            verified_approvers: &verified_approvers,
            verified_vetoers: &verified_vetoers,
            src_path_globs: &frontmatter_globs,
            src_risk_tags: &parsed.frontmatter.risk_tags,
            now_iso,
        };
        let _ = sync_supersedes_edges_authorized(
            &conn,
            engine.rcu(),
            &updated,
            &parsed.frontmatter.supersedes,
            &auth_ctx,
        )
        .map_err(|e| e.to_string())?;
        let events_db = resolve_events_db_path_for_conn(&conn);
        let actor = verified_approvers
            .first()
            .map(String::as_str)
            .unwrap_or("local_human_tty");
        append_governance_audit_entry(
            events_db.as_deref(),
            actor,
            "ADR_SYNC_REFRESH",
            Some(&updated.uid),
            &updated.namespace,
            json!({
                "mutation_id": mutation_id,
                "verified_approvers": verified_approvers,
                "epistemic_status": updated.epistemic_status.as_str(),
            }),
            &mod_ts,
        )?;
    }
    Ok(())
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
