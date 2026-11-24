//! Local `cortex adr stamp --staged --db` SQLite/HITL synchronization helper (`#2`).
//!
//! Enforces `_genesis/maintainers.toml` M-of-N quorum, atomic `BEGIN IMMEDIATE` mutations, and
//! `hitl_approvals` ledger recording so single-user `adr stamp --staged --db` can never bypass
//! multi-maintainer quorum or leave payloadless `MODIFY_CONSTITUTIONAL` approvals dangling.

#![forbid(unsafe_code)]

use super::adr_cmd::short_nonce_hex;
use super::common::read_nofollow_utf8_bounded;
use crate::serve::monotonic_iso8601_after;
use cortex_core::db::{
    approve_hitl_mutation, get_node_by_uid, record_hitl_approval, request_hitl_mutation,
};
use cortex_core::maintainers::{
    find_ancestor_maintainers_nofollow, verify_adr_signature, MaintainersRegistry,
};
use cortex_core::{
    parse_markdown_adr, CortexEngine, EpistemicStatus, HitlAction, IndexedNode, Reversibility,
};
use rusqlite::{params, TransactionBehavior};
use std::path::Path;

pub fn sync_and_approve_locally_stamped_adr(
    engine: &CortexEngine,
    md_full_path: &Path,
    uid: &str,
    ns: &str,
    now_iso: &str,
) -> Result<(), String> {
    let reg_opt = find_ancestor_maintainers_nofollow(md_full_path)
        .map_err(|e| format!("POLICY_TAMPER_DETECTED: failed loading maintainers.toml: {e}"))?;
    sync_and_approve_locally_stamped_adr_with_policy(
        engine,
        md_full_path,
        uid,
        ns,
        now_iso,
        "tty_pin_verified",
        reg_opt.as_ref(),
    )
}

pub(super) fn sync_and_approve_locally_stamped_adr_with_policy(
    engine: &CortexEngine,
    md_full_path: &Path,
    uid: &str,
    ns: &str,
    now_iso: &str,
    verified_channel: &str,
    registry_opt: Option<&MaintainersRegistry>,
) -> Result<(), String> {
    let raw_md = read_nofollow_utf8_bounded(md_full_path, 1024 * 1024)?;
    let parsed = parse_markdown_adr(&raw_md)?;

    let existing_opt = {
        let conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
        get_node_by_uid(&conn, uid).map_err(|e| e.to_string())?
    };
    let sync_ts = existing_opt
        .as_ref()
        .map_or_else(|| now_iso.to_string(), |ex| monotonic_iso8601_after(&ex.valid_from));
    let synced = engine
        .sync_markdown_file(md_full_path, ns, &sync_ts)
        .map_err(|e| format!("sync_markdown_file failed: {e}"))?;
    let short_hex = short_nonce_hex();

    // Determine verified local reviewer (`maintainer_sshsig` if validly signed, else canonical TTY).
    let body_hash = blake3::hash(parsed.body.trim().as_bytes()).to_hex().to_string();
    let (reviewer_id, approval_channel, sig_opt) = match (
        registry_opt,
        parsed.frontmatter.cortex_sig.as_deref().map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(reg), Some(sig)) => {
            let bound_digest =
                cortex_core::adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
            if let Some(signer_id) = verify_adr_signature(
                reg,
                &synced.node.uid,
                &bound_digest,
                sig,
                parsed.frontmatter.cortex_signer.as_deref(),
                now_iso,
            ) {
                (signer_id, "maintainer_sshsig".to_string(), Some(sig.to_string()))
            } else {
                ("local_human_tty".to_string(), verified_channel.to_string(), None)
            }
        }
        _ => ("local_human_tty".to_string(), verified_channel.to_string(), None),
    };

    if synced.node.epistemic_status == EpistemicStatus::Provisional {
        let is_high_risk = synced.node.reversibility == Reversibility::OneWayDoor
            || parsed
                .frontmatter
                .reversibility
                .unwrap_or(Reversibility::OneWayDoor)
                == Reversibility::OneWayDoor;
        let required_quorum = registry_opt
            .map(|r| r.effective_quorum(is_high_risk, now_iso))
            .unwrap_or(1);

        let promo_ts = monotonic_iso8601_after(&synced.node.valid_from);
        let mutation_id = format!("HITL-ADR-{short_hex}");
        let mut conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
        let promoted_opt = {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| e.to_string())?;
            request_hitl_mutation(
                &tx,
                &mutation_id,
                &synced.node.uid,
                synced.node.rev_seq,
                HitlAction::PromoteTeachRule,
                "local_human_adr_stamp",
                "Local human developer stamped staged ADR via `cortex adr stamp --staged`",
                &promo_ts,
            )
            .map_err(|e| e.to_string())?;
            let _ = record_hitl_approval(
                &tx,
                &mutation_id,
                &reviewer_id,
                &approval_channel,
                sig_opt.as_deref(),
                &promo_ts,
            )
            .map_err(|e| e.to_string())?;

            if required_quorum > 1 {
                // Multi-maintainer quorum required: stage PENDING HITL mutation without unilateral promotion!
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
                             valid_from = ?2,
                             change_reason = 'Approved via local `cortex adr stamp --staged`',
                             updated_at = ?2
                         WHERE uid = ?1 AND rev_seq = ?3 AND epistemic_status = 'PROVISIONAL'",
                        params![synced.node.uid, promo_ts, synced.node.rev_seq],
                    )
                    .map_err(|e| e.to_string())?;
                if updated_rows != 1 {
                    return Err(format!(
                        "ADR promotion updated {updated_rows} rows (expected 1)"
                    ));
                }
                let updated = get_node_by_uid(&tx, &synced.node.uid)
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
        }
        return Ok(());
    }

    // Existing `HUMAN_VERIFIED` or `CONSTITUTIONAL` node: only mutate when content actually changed
    // (never leaving a payloadless `APPROVED MODIFY_CONSTITUTIONAL` row dangling at `OLD.rev_seq`).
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
    let content_changed = synced.node.title != new_title || synced.node.body != new_body;
    if !content_changed {
        return Ok(());
    }

    let required_quorum = registry_opt
        .map(|r| r.effective_quorum(true, now_iso))
        .unwrap_or(1);
    let mod_ts = monotonic_iso8601_after(&synced.node.valid_from);
    let mutation_id = format!("HITL-ADR-MOD-{short_hex}");
    let mut conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
    let updated_opt = {
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        request_hitl_mutation(
            &tx,
            &mutation_id,
            &synced.node.uid,
            synced.node.rev_seq,
            HitlAction::ModifyConstitutional,
            "local_human_adr_stamp",
            "Local human developer re-stamped staged ADR (`cortex adr stamp --staged`)",
            &mod_ts,
        )
        .map_err(|e| e.to_string())?;
        let _ = record_hitl_approval(
            &tx,
            &mutation_id,
            &reviewer_id,
            &approval_channel,
            sig_opt.as_deref(),
            &mod_ts,
        )
        .map_err(|e| e.to_string())?;

        if required_quorum > 1 {
            // Multi-maintainer quorum required: leave verified node untouched & mutation PENDING.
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
                     SET title = ?2, body = ?3, valid_from = ?4, updated_at = ?4,
                         change_reason = 'local_adr_stamp_refresh'
                     WHERE uid = ?1 AND rev_seq = ?5",
                    params![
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
            let updated = get_node_by_uid(&tx, &synced.node.uid)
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
    }
    Ok(())
}
