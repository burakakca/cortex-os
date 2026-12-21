//! Conflict escalation staging, deterministic `PROVISIONAL` dedup UID enumeration, unit-normalized
//! verbatim matching, and related review-evidence merging helpers for passive U-Gate v2 ingestion.

#![forbid(unsafe_code)]

use super::units::{
    CanonicalUnitParam, canonicalize_units_for_verbatim_eq, extract_canonical_unit_params,
    unit_params_conflict,
};
use crate::db::{self, ShadowRelatedEvidence};
use crate::rcu::IndexedNode;
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use crate::util::truncate_utf8_word_boundary;
use rusqlite::{Connection, OptionalExtension, params};

pub(super) const PROVISIONAL_DEDUP_SCAN_LIMIT: i64 = 4096;

pub(super) fn is_non_retryable_stage_constraint_error(err: &rusqlite::Error) -> bool {
    let rusqlite::Error::SqliteFailure(e, msg_opt) = err else {
        return false;
    };
    if e.code != rusqlite::ErrorCode::ConstraintViolation {
        return false;
    }
    let msg = msg_opt.as_deref().unwrap_or("");
    !msg.contains("HITL_APPROVAL_REQUIRED")
        && !msg.contains("PHYSICAL_DELETE_FORBIDDEN")
        && !msg.contains("NAMESPACE_BOLA_DENIED")
}

pub(super) fn is_unit_normalized_verbatim_match(
    canonical_sentence: &str,
    event_units: &[CanonicalUnitParam],
    title: &str,
    body: &str,
) -> bool {
    let title = title.trim();
    let body = body.trim();
    let combined = if !title.is_empty() && !body.is_empty() {
        let clean_title = if title.ends_with('.') && !title.ends_with("..") {
            title.strip_suffix('.').unwrap_or(title).trim_end()
        } else {
            title
        };
        Some(format!("{clean_title}. {body}"))
    } else {
        None
    };
    let cand_text: &str = match (&combined, body.is_empty(), title.is_empty()) {
        (Some(c), _, _) => c.as_str(),
        (None, false, _) => body,
        (None, true, false) => title,
        (None, true, true) => return false,
    };
    // Enforce candidate-wide unit parity (title + body) matching `route_ugate_v2` so a unit
    // constraint in `title` can never be silently dropped on a `body`-only match (`ADR-0015` §1).
    if unit_params_conflict(event_units, &extract_canonical_unit_params(cand_text)) {
        return false;
    }
    if !body.is_empty() {
        canonical_sentence == canonicalize_units_for_verbatim_eq(body)
            || combined
                .as_deref()
                .is_some_and(|c| canonical_sentence == canonicalize_units_for_verbatim_eq(c))
    } else {
        canonical_sentence == canonicalize_units_for_verbatim_eq(title)
    }
}

pub(super) fn merge_related_review_evidence(
    top_hv: &[(IndexedNode, f32)],
    top_const: &[(IndexedNode, f32)],
    pinned_hv_uid: Option<&str>,
    pinned_const_uid: Option<&str>,
    max_entries: usize,
) -> Vec<ShadowRelatedEvidence> {
    if max_entries == 0 {
        return Vec::new();
    }
    let mut all: Vec<ShadowRelatedEvidence> = Vec::with_capacity(top_hv.len() + top_const.len());
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for (n, cos) in top_hv {
        if cos.is_finite() && seen.insert(n.uid.as_str()) {
            all.push(ShadowRelatedEvidence {
                uid: n.uid.clone(),
                title: n.title.clone(),
                cosine: *cos,
                kind: None,
                mutation_id: None,
            });
        }
    }
    for (n, cos) in top_const {
        if cos.is_finite() && seen.insert(n.uid.as_str()) {
            all.push(ShadowRelatedEvidence {
                uid: n.uid.clone(),
                title: n.title.clone(),
                cosine: *cos,
                kind: Some("constitutional".to_string()),
                mutation_id: None,
            });
        }
    }
    all.sort_by(|a, b| b.cosine.total_cmp(&a.cosine).then_with(|| a.uid.cmp(&b.uid)));
    let mut out: Vec<ShadowRelatedEvidence> = all.iter().take(max_entries).cloned().collect();
    let is_pinned = |uid: &str| {
        pinned_hv_uid.is_some_and(|p| p == uid) || pinned_const_uid.is_some_and(|p| p == uid)
    };
    for pinned in [pinned_hv_uid, pinned_const_uid].into_iter().flatten() {
        if out.iter().any(|e| e.uid == pinned) {
            continue;
        }
        let Some(entry) = all.iter().find(|e| e.uid == pinned) else {
            continue;
        };
        if out.len() < max_entries {
            out.push(entry.clone());
        } else if let Some(slot) = out.iter().rposition(|e| !is_pinned(&e.uid)) {
            out[slot] = entry.clone();
        }
    }
    out.sort_by(|a, b| b.cosine.total_cmp(&a.cosine).then_with(|| a.uid.cmp(&b.uid)));
    out
}

/// Enumerate all deterministic Tier-1 `PROVISIONAL` UIDs that could represent an exact repeat of
/// `(namespace, dedup_hex)` across conflict generations (`PROV-CONF`, `0..=MAX_SHADOW_GENERATIONS`),
/// shadow promotion generations (`PROV-SHADOW` under `SHADOW_PROMOTE_DOMAIN`, `0..=MAX_SHADOW_GENERATIONS`),
/// and the legacy consolidate domain (`SHADOW_CONSOLIDATE_LEGACY_DOMAIN`).
pub(super) fn deterministic_provisional_dedup_uids(namespace: &str, dedup_hex: &str) -> Vec<String> {
    let mut uids = Vec::with_capacity((db::MAX_SHADOW_GENERATIONS as usize + 1) * 2 + 1);
    uids.push(format!("PROV-CONF-{}", dedup_hex[..12].to_ascii_uppercase()));
    for generation in 1..=db::MAX_SHADOW_GENERATIONS {
        let gen_hex = db::shadow_ops::deterministic_shadow_id(
            &format!("conflict-escalate-v1#g{generation}"),
            namespace,
            dedup_hex,
        );
        uids.push(format!("PROV-CONF-{}", gen_hex[..12].to_ascii_uppercase()));
    }
    let legacy_hex = db::shadow_ops::deterministic_shadow_id(
        db::SHADOW_CONSOLIDATE_LEGACY_DOMAIN,
        namespace,
        dedup_hex,
    );
    uids.push(format!(
        "PROV-SHADOW-{}",
        legacy_hex[..12].to_ascii_uppercase()
    ));
    for generation in 0..=db::MAX_SHADOW_GENERATIONS {
        let domain = if generation == 0 {
            db::SHADOW_PROMOTE_DOMAIN.to_string()
        } else {
            format!("{}#g{generation}", db::SHADOW_PROMOTE_DOMAIN)
        };
        let gen_hex = db::shadow_ops::deterministic_shadow_id(&domain, namespace, dedup_hex);
        uids.push(format!("PROV-SHADOW-{}", gen_hex[..12].to_ascii_uppercase()));
    }
    uids
}

pub(super) enum ConflictStageResult {
    Created {
        node: Box<NodeRecord>,
        mutation_id: String,
    },
    ExistingPending {
        node_uid: String,
        mutation_id: String,
    },
    AlreadyVerified {
        node_uid: String,
    },
    Exhausted,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn stage_conflict_escalation_in_tx(
    tx: &Connection,
    namespace: &str,
    dedup_hex: &str,
    raw_display: &str,
    model_id: &str,
    origin_trace_id: Option<&str>,
    related_uid: &str,
    related_json: Option<&str>,
    base_reason: &str,
    now_iso: &str,
) -> rusqlite::Result<ConflictStageResult> {
    let mut prior_history: Vec<String> = Vec::new();
    for generation in 0..=db::MAX_SHADOW_GENERATIONS {
        let (cand_uid, mut_id) = if generation == 0 {
            let dedup_short = &dedup_hex[..12];
            (
                format!("PROV-CONF-{}", dedup_short.to_ascii_uppercase()),
                format!("HITL-CONF-{dedup_short}"),
            )
        } else {
            let gen_hex = db::shadow_ops::deterministic_shadow_id(
                &format!("conflict-escalate-v1#g{generation}"),
                namespace,
                dedup_hex,
            );
            let short = &gen_hex[..12];
            (
                format!("PROV-CONF-{}", short.to_ascii_uppercase()),
                format!("HITL-CONF-{short}"),
            )
        };

        if let Some(existing) = db::get_node_by_namespace_and_uid(tx, namespace, &cand_uid)? {
            if existing.stage_status == StageStatus::Active
                && existing.epistemic_status.is_recall_eligible()
            {
                return Ok(ConflictStageResult::AlreadyVerified {
                    node_uid: existing.uid,
                });
            }
            if existing.stage_status == StageStatus::Active
                && existing.epistemic_status == EpistemicStatus::Provisional
            {
                let pending_mid: Option<String> = tx
                    .query_row(
                        "SELECT mutation_id FROM pending_hitl_mutations
                         WHERE target_namespace = ?1 AND target_uid = ?2 AND target_rev_seq = ?3
                           AND requested_action = 'PROMOTE_TEACH_RULE' AND status = 'PENDING'
                         ORDER BY created_at ASC, mutation_id ASC
                         LIMIT 1",
                        params![namespace, existing.uid, existing.rev_seq],
                        |r| r.get(0),
                    )
                    .optional()?;
                if let Some(mid) = pending_mid {
                    return Ok(ConflictStageResult::ExistingPending {
                        node_uid: existing.uid,
                        mutation_id: mid,
                    });
                }
            }
            let latest_mut: Option<(String, String)> = tx
                .query_row(
                    "SELECT mutation_id, status FROM pending_hitl_mutations
                     WHERE target_namespace = ?1 AND target_uid = ?2
                       AND requested_action = 'PROMOTE_TEACH_RULE'
                     ORDER BY created_at DESC, mutation_id DESC
                     LIMIT 1",
                    params![namespace, existing.uid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let label = match latest_mut {
                Some((mid, st)) => {
                    format!("{}:{}/{mid}:{st}", existing.uid, existing.stage_status.as_str())
                }
                None => format!("{}:{}", existing.uid, existing.stage_status.as_str()),
            };
            prior_history.push(label);
            continue;
        }

        if let Some(existing_mut) = db::get_hitl_mutation_row(tx, &mut_id)? {
            if existing_mut.target_namespace == namespace {
                prior_history.push(format!("{}:{}", existing_mut.mutation_id, existing_mut.status));
            }
            continue;
        }

        let effective_reason = if !prior_history.is_empty() {
            format!(
                "{base_reason} [generation={generation}, prior={}]",
                prior_history.join(",")
            )
        } else if generation > 0 {
            format!("{base_reason} [generation={generation}]")
        } else {
            base_reason.to_string()
        };

        tx.execute_batch("SAVEPOINT cortex_conf_gen_slot;")?;
        let slot_res = (|| -> rusqlite::Result<Option<ConflictStageResult>> {
            let rec = db::insert_node(
                tx,
                &NewNode {
                    uid: cand_uid,
                    namespace: namespace.to_string(),
                    node_type: NodeType::Rule,
                    title: truncate_utf8_word_boundary(raw_display, 96),
                    body: raw_display.to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(model_id.to_string()),
                    valid_from: now_iso.to_string(),
                    origin_trace_id: origin_trace_id.map(ToOwned::to_owned),
                    review_horizon_days: Some(180),
                    created_at: now_iso.to_string(),
                },
            )?;
            let inserted = db::request_hitl_mutation_for_namespace_v5_if_absent(
                tx,
                &mut_id,
                namespace,
                &rec.uid,
                rec.rev_seq,
                HitlAction::PromoteTeachRule,
                "ugate_v2_escalate_conflict",
                &effective_reason,
                now_iso,
                Some(related_uid),
                related_json,
            )?;
            if inserted {
                Ok(Some(ConflictStageResult::Created {
                    node: Box::new(rec),
                    mutation_id: mut_id,
                }))
            } else {
                Ok(None)
            }
        })();
        match slot_res {
            Ok(Some(created)) => {
                tx.execute_batch("RELEASE SAVEPOINT cortex_conf_gen_slot;")?;
                return Ok(created);
            }
            Ok(None) => {
                tx.execute_batch(
                    "ROLLBACK TO SAVEPOINT cortex_conf_gen_slot; RELEASE SAVEPOINT cortex_conf_gen_slot;",
                )?;
            }
            Err(err) => {
                let _ = tx.execute_batch(
                    "ROLLBACK TO SAVEPOINT cortex_conf_gen_slot; RELEASE SAVEPOINT cortex_conf_gen_slot;",
                );
                return Err(err);
            }
        }
    }
    Ok(ConflictStageResult::Exhausted)
}
