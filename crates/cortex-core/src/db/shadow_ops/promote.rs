//! Idempotent, lifecycle-aware Tier-1 promotion staging for `shadow_rule_candidates` (`ADR-0009` §2).
//!
//! Manages an atomic write envelope (`BEGIN IMMEDIATE` when autocommit, or a nested `SAVEPOINT`
//! when called inside an existing transaction) across the legacy consolidate domain and hashed
//! generation slots (`shadow-promote-v1`, `shadow-promote-v1#g1..#g8`) while keeping the
//! `PROV-SHADOW-<12HEX>` / `HITL-SHADOW-<12hex>` ID format unchanged.

#![forbid(unsafe_code)]

use crate::db::migrations::msg_err_to_sqlite;
use crate::db::nodes::{
    get_hitl_mutation_row, get_node_by_namespace_and_uid, insert_node,
    request_hitl_mutation_for_namespace_v5_if_absent,
};
use super::ShadowSemanticScanState;
use crate::db::shadow_ops::cooldown::{
    PriorLifecycleVerdict, resolve_prior_lifecycle_in_tx,
};
use crate::db::shadow_ops::evidence::{
    ShadowEvidenceBuildInput, build_shadow_promotion_evidence_json,
};
use crate::db::shadow_ops::{
    MAX_SHADOW_GENERATIONS, SHADOW_CONSOLIDATE_LEGACY_DOMAIN, SHADOW_PROMOTE_DOMAIN,
    ShadowCandidateRow, ShadowPromotionRequest, ShadowPromotionResult, ShadowUpsertCheckedOutcome,
    ShadowUpsertInput, ShadowUpsertOutcome, canonicalize_shadow_utc_iso, deterministic_shadow_id,
    sanitize_reason_flag_value,
};
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeType, Reversibility, Sensitivity, StageStatus,
};
use crate::util::truncate_utf8_word_boundary;
use rusqlite::{Connection, OptionalExtension, params};

fn find_pending_promote_mutation_for_node(
    conn: &Connection,
    namespace: &str,
    node_uid: &str,
    rev_seq: i64,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT mutation_id FROM pending_hitl_mutations
         WHERE target_namespace = ?1 AND target_uid = ?2 AND target_rev_seq = ?3
           AND requested_action = 'PROMOTE_TEACH_RULE' AND status = 'PENDING'
         ORDER BY created_at ASC, mutation_id ASC
         LIMIT 1",
        params![namespace, node_uid, rev_seq],
        |r| r.get(0),
    )
    .optional()
}

fn find_latest_promote_mutation_status(
    conn: &Connection,
    namespace: &str,
    node_uid: &str,
) -> rusqlite::Result<Option<(String, String)>> {
    conn.query_row(
        "SELECT mutation_id, status FROM pending_hitl_mutations
         WHERE target_namespace = ?1 AND target_uid = ?2
           AND requested_action = 'PROMOTE_TEACH_RULE'
         ORDER BY created_at DESC, mutation_id DESC
         LIMIT 1",
        params![namespace, node_uid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()
}

fn find_approved_promote_mutation_id(
    conn: &Connection,
    namespace: &str,
    node_uid: &str,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT mutation_id FROM pending_hitl_mutations
         WHERE target_namespace = ?1 AND target_uid = ?2
           AND requested_action = 'PROMOTE_TEACH_RULE' AND status = 'APPROVED'
         ORDER BY created_at DESC, mutation_id DESC
         LIMIT 1",
        params![namespace, node_uid],
        |r| r.get(0),
    )
    .optional()
}

/// Execute lifecycle cooldown resolution, evidence assembly, `stage_shadow_promotion`, and
/// zero-loss `Variant` bookkeeping inside `upsert_or_corroborate_shadow_candidate_checked`.
/// Returns `Ok(Some(outcome))` when handled in place, or `Ok(None)` when a non-verbatim `Variant`
/// must fall through to independent shadow row insertion.
pub(super) struct PromoteMatchedParams<'a> {
    pub(super) ns: &'a str,
    pub(super) dedup_hash: &'a str,
    pub(super) text: &'a str,
    pub(super) effective_session_id: &'a str,
    pub(super) canon_now: &'a str,
    pub(super) expires_at: &'a str,
    pub(super) matched: ShadowCandidateRow,
    pub(super) cosine: f32,
    pub(super) is_exact_or_verbatim: bool,
    pub(super) new_hit_count: i64,
    pub(super) q8_skips: usize,
}

pub(super) fn promote_matched_shadow_candidate_in_tx(
    conn: &Connection,
    input: &ShadowUpsertInput<'_>,
    scan_state: ShadowSemanticScanState<'_>,
    p: PromoteMatchedParams<'_>,
) -> rusqlite::Result<Option<ShadowUpsertCheckedOutcome>> {
    let PromoteMatchedParams {
        ns,
        dedup_hash,
        text,
        effective_session_id,
        canon_now,
        expires_at,
        matched,
        cosine,
        is_exact_or_verbatim,
        new_hit_count,
        q8_skips,
    } = p;
    let semantic_matches_opt = match scan_state {
        ShadowSemanticScanState::DeterministicOnly => None,
        ShadowSemanticScanState::RequireScanBeforePromote => {
            return Ok(Some(ShadowUpsertCheckedOutcome::NeedsSemanticScan {
                candidate_id: matched.candidate_id,
                text: matched.text,
                embedding_q8: matched.embedding_q8,
            }));
        }
        ShadowSemanticScanState::Scanned {
            expected_candidate_id: Some(exp),
            ..
        } if exp != matched.candidate_id => {
            return Ok(Some(ShadowUpsertCheckedOutcome::NeedsSemanticScan {
                candidate_id: matched.candidate_id,
                text: matched.text,
                embedding_q8: matched.embedding_q8,
            }));
        }
        ShadowSemanticScanState::Scanned { matches, .. } => Some(matches),
    };

    let lifecycle = resolve_prior_lifecycle_in_tx(
        conn,
        ns,
        &matched.dedup_hash,
        (dedup_hash != matched.dedup_hash).then_some(dedup_hash),
        semantic_matches_opt,
        input.now_iso,
    )?;
    let prior_lifecycle_ev = match lifecycle {
        PriorLifecycleVerdict::CooldownBlocked { .. } => {
            if is_exact_or_verbatim {
                conn.execute(
                    "UPDATE shadow_rule_candidates
                     SET hit_count = ?3, last_session_id = ?4, updated_at = ?5, expires_at = ?6
                     WHERE candidate_id = ?1 AND namespace = ?2",
                    params![
                        matched.candidate_id,
                        ns,
                        new_hit_count,
                        effective_session_id,
                        canon_now,
                        expires_at
                    ],
                )?;
                return Ok(Some(ShadowUpsertCheckedOutcome::Done(
                    ShadowUpsertOutcome::Corroborated {
                        candidate_id: matched.candidate_id,
                        hit_count: new_hit_count,
                        cosine,
                        already_promoted_mutation_id: None,
                    },
                    q8_skips,
                )));
            }
            return Ok(None);
        }
        PriorLifecycleVerdict::PriorRejectionElapsed { evidence }
        | PriorLifecycleVerdict::PriorDeprecation { evidence } => Some(evidence),
        PriorLifecycleVerdict::None => None,
    };

    let source_clean = input
        .source
        .map(sanitize_reason_flag_value)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "shadow_corroboration".to_string());
    let const_flag = input
        .constitutional_conflict_uid
        .map(sanitize_reason_flag_value)
        .filter(|s| !s.is_empty())
        .map(|uid| format!(", constitutional_conflict={uid}"))
        .unwrap_or_default();
    let reason = format!(
        "Tier-2 shadow candidate corroborated across {new_hit_count} sessions (cos={cosine:.3}, verbatim={is_exact_or_verbatim}, unit_conflict=false{const_flag}, source={source_clean}, candidate={})",
        matched.candidate_id
    );
    let related_json = build_shadow_promotion_evidence_json(
        conn,
        &ShadowEvidenceBuildInput {
            namespace: ns,
            matched: &matched,
            effective_session_id,
            incoming_text: text,
            incoming_embedding_f32: input.embedding_f32,
            cosine,
            is_verbatim: is_exact_or_verbatim,
            prior_lifecycle: prior_lifecycle_ev.as_ref(),
            related_verified: input.related_verified,
            canon_now,
        },
    )?;

    match stage_shadow_promotion(
        conn,
        &ShadowPromotionRequest {
            namespace: ns,
            dedup_hash: &matched.dedup_hash,
            text: &matched.text,
            model_id: input.model_id,
            actor: "shadow_buffer_corroboration",
            reason: &reason,
            related_candidates_json: related_json.as_deref(),
            now_iso: canon_now,
        },
    )? {
        ShadowPromotionResult::Created {
            node_uid,
            mutation_id,
            ..
        } => {
            conn.execute(
                "UPDATE shadow_rule_candidates
                 SET hit_count = ?3, last_session_id = ?4, promoted_mutation_id = ?5,
                     updated_at = ?6, expires_at = ?7
                 WHERE candidate_id = ?1 AND namespace = ?2",
                params![
                    matched.candidate_id,
                    ns,
                    new_hit_count,
                    effective_session_id,
                    &mutation_id,
                    canon_now,
                    expires_at
                ],
            )?;
            Ok(Some(ShadowUpsertCheckedOutcome::Done(
                ShadowUpsertOutcome::PromotedToHitl {
                    candidate_id: matched.candidate_id,
                    hit_count: new_hit_count,
                    cosine,
                    node_uid,
                    mutation_id,
                },
                q8_skips,
            )))
        }
        ShadowPromotionResult::ExistingPending { mutation_id, .. } => {
            if is_exact_or_verbatim {
                conn.execute(
                    "UPDATE shadow_rule_candidates
                     SET hit_count = ?3, last_session_id = ?4, promoted_mutation_id = ?5,
                         updated_at = ?6, expires_at = ?7
                     WHERE candidate_id = ?1 AND namespace = ?2",
                    params![
                        matched.candidate_id,
                        ns,
                        new_hit_count,
                        effective_session_id,
                        &mutation_id,
                        canon_now,
                        expires_at
                    ],
                )?;
                return Ok(Some(ShadowUpsertCheckedOutcome::Done(
                    ShadowUpsertOutcome::Corroborated {
                        candidate_id: matched.candidate_id,
                        hit_count: new_hit_count,
                        cosine,
                        already_promoted_mutation_id: Some(mutation_id),
                    },
                    q8_skips,
                )));
            }
            conn.execute(
                "UPDATE shadow_rule_candidates
                 SET promoted_mutation_id = ?3, updated_at = ?4
                 WHERE candidate_id = ?1 AND namespace = ?2",
                params![matched.candidate_id, ns, &mutation_id, canon_now],
            )?;
            Ok(None)
        }
        ShadowPromotionResult::AlreadyVerified {
            node_uid,
            approved_mutation_id,
        } => {
            let stamp = approved_mutation_id.unwrap_or_else(|| format!("VERIFIED:{node_uid}"));
            if is_exact_or_verbatim {
                conn.execute(
                    "UPDATE shadow_rule_candidates
                     SET hit_count = ?3, last_session_id = ?4, promoted_mutation_id = ?5,
                         updated_at = ?6
                     WHERE candidate_id = ?1 AND namespace = ?2",
                    params![
                        matched.candidate_id,
                        ns,
                        new_hit_count,
                        effective_session_id,
                        &stamp,
                        canon_now
                    ],
                )?;
                return Ok(Some(ShadowUpsertCheckedOutcome::Done(
                    ShadowUpsertOutcome::Corroborated {
                        candidate_id: matched.candidate_id,
                        hit_count: new_hit_count,
                        cosine,
                        already_promoted_mutation_id: Some(stamp),
                    },
                    q8_skips,
                )));
            }
            conn.execute(
                "UPDATE shadow_rule_candidates
                 SET promoted_mutation_id = ?3, updated_at = ?4
                 WHERE candidate_id = ?1 AND namespace = ?2",
                params![matched.candidate_id, ns, &stamp, canon_now],
            )?;
            Ok(None)
        }
        ShadowPromotionResult::Exhausted => {
            if is_exact_or_verbatim {
                conn.execute(
                    "UPDATE shadow_rule_candidates
                     SET hit_count = ?3, last_session_id = ?4, updated_at = ?5, expires_at = ?6
                     WHERE candidate_id = ?1 AND namespace = ?2",
                    params![
                        matched.candidate_id,
                        ns,
                        new_hit_count,
                        effective_session_id,
                        canon_now,
                        expires_at
                    ],
                )?;
                return Ok(Some(ShadowUpsertCheckedOutcome::Done(
                    ShadowUpsertOutcome::Corroborated {
                        candidate_id: matched.candidate_id,
                        hit_count: new_hit_count,
                        cosine,
                        already_promoted_mutation_id: None,
                    },
                    q8_skips,
                )));
            }
            Ok(None)
        }
    }
}

/// Idempotently stage a shadow candidate into Tier-1 `nodes` (`PROVISIONAL` + `local_only`) and
/// `pending_hitl_mutations` (`PENDING` `PROMOTE_TEACH_RULE`). Manages its own atomic write
/// envelope (`BEGIN IMMEDIATE` when autocommit, or a nested `SAVEPOINT` when called inside an
/// existing transaction).
///
/// Inspects existing node lifecycles across the legacy consolidate domain (generation 0) and
/// hashed generation slots (`shadow-promote-v1`, `shadow-promote-v1#g1..#g8`) while keeping the
/// `PROV-SHADOW-<12HEX>` / `HITL-SHADOW-<12hex>` ID format unchanged:
/// - Active `HUMAN_VERIFIED` or `CONSTITUTIONAL` -> `AlreadyVerified` (no-op).
/// - Active `PROVISIONAL` with a live `PENDING` mutation -> `ExistingPending` (reuses it).
/// - `DEPRECATED`, `ARCHIVED`, or rejected/expired `PROVISIONAL`, or a pre-existing colliding
///   `mutation_id` -> records same-namespace prior lifecycle metadata in the reason and advances
///   to the next generation instead of failing with a primary-key collision.
pub fn stage_shadow_promotion(
    conn: &Connection,
    req: &ShadowPromotionRequest<'_>,
) -> rusqlite::Result<ShadowPromotionResult> {
    let ns = req.namespace.trim();
    if ns.is_empty() {
        return Err(msg_err_to_sqlite(
            "NAMESPACE_BOLA_DENIED: stage_shadow_promotion requires verified non-empty namespace",
        ));
    }
    let dedup_hash = req.dedup_hash.trim();
    let text = req.text.trim();
    if dedup_hash.is_empty() || text.is_empty() {
        return Err(msg_err_to_sqlite(
            "INVALID_SHADOW_CANDIDATE: stage_shadow_promotion requires non-empty dedup_hash and text",
        ));
    }
    let canon_now = canonicalize_shadow_utc_iso(req.now_iso)?;
    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint {
        "SAVEPOINT cortex_shadow_stage_promote;"
    } else {
        "BEGIN IMMEDIATE;"
    })?;

    let tx_res = (|| -> rusqlite::Result<ShadowPromotionResult> {
        let mut prior_history: Vec<String> = Vec::new();

        // Check legacy consolidate UID family first so ingest and consolidate converge without duplicates.
        let legacy_hex = deterministic_shadow_id(SHADOW_CONSOLIDATE_LEGACY_DOMAIN, ns, dedup_hash);
        let legacy_uid = format!("PROV-SHADOW-{}", legacy_hex[..12].to_ascii_uppercase());
        if let Some(leg_node) = get_node_by_namespace_and_uid(conn, ns, &legacy_uid)? {
            if leg_node.stage_status == StageStatus::Active
                && leg_node.epistemic_status.is_recall_eligible()
            {
                let approved_mid = find_approved_promote_mutation_id(conn, ns, &leg_node.uid)?;
                return Ok(ShadowPromotionResult::AlreadyVerified {
                    node_uid: leg_node.uid,
                    approved_mutation_id: approved_mid,
                });
            }
            if leg_node.stage_status == StageStatus::Active
                && leg_node.epistemic_status == EpistemicStatus::Provisional
                && let Some(pending_mid) = find_pending_promote_mutation_for_node(
                    conn,
                    ns,
                    &leg_node.uid,
                    leg_node.rev_seq,
                )?
            {
                return Ok(ShadowPromotionResult::ExistingPending {
                    node_uid: leg_node.uid,
                    mutation_id: pending_mid,
                });
            }
            let label = match find_latest_promote_mutation_status(conn, ns, &leg_node.uid)? {
                Some((mid, st)) => {
                    format!("{}:{}/{mid}:{st}", leg_node.uid, leg_node.stage_status.as_str())
                }
                None => format!("{}:{}", leg_node.uid, leg_node.stage_status.as_str()),
            };
            prior_history.push(label);
        }

        for generation in 0..=MAX_SHADOW_GENERATIONS {
            let domain = if generation == 0 {
                SHADOW_PROMOTE_DOMAIN.to_string()
            } else {
                format!("{SHADOW_PROMOTE_DOMAIN}#g{generation}")
            };
            let hash_hex = deterministic_shadow_id(&domain, ns, dedup_hash);
            let short_hex = &hash_hex[..12];
            let node_uid = format!("PROV-SHADOW-{}", short_hex.to_ascii_uppercase());
            let mutation_id = format!("HITL-SHADOW-{short_hex}");

            if let Some(existing) = get_node_by_namespace_and_uid(conn, ns, &node_uid)? {
                if existing.stage_status == StageStatus::Active
                    && existing.epistemic_status.is_recall_eligible()
                {
                    let approved_mid = find_approved_promote_mutation_id(conn, ns, &existing.uid)?;
                    return Ok(ShadowPromotionResult::AlreadyVerified {
                        node_uid: existing.uid,
                        approved_mutation_id: approved_mid,
                    });
                }
                if existing.stage_status == StageStatus::Active
                    && existing.epistemic_status == EpistemicStatus::Provisional
                    && let Some(pending_mid) = find_pending_promote_mutation_for_node(
                        conn,
                        ns,
                        &existing.uid,
                        existing.rev_seq,
                    )?
                {
                    return Ok(ShadowPromotionResult::ExistingPending {
                        node_uid: existing.uid,
                        mutation_id: pending_mid,
                    });
                }
                let label = match find_latest_promote_mutation_status(conn, ns, &existing.uid)? {
                    Some((mid, st)) => {
                        format!("{}:{}/{mid}:{st}", existing.uid, existing.stage_status.as_str())
                    }
                    None => format!("{}:{}", existing.uid, existing.stage_status.as_str()),
                };
                prior_history.push(label);
                continue;
            }

            // Guard against any pre-existing mutation_id collision BEFORE inserting a new node so
            // we never leave an orphaned PROVISIONAL node behind. Only record same-namespace
            // metadata in `prior_history` to prevent cross-namespace BOLA disclosure.
            if let Some(existing_mut) = get_hitl_mutation_row(conn, &mutation_id)? {
                if existing_mut.target_namespace == ns {
                    prior_history.push(format!("{}:{}", existing_mut.mutation_id, existing_mut.status));
                }
                continue;
            }

            let effective_reason = if !prior_history.is_empty() {
                format!(
                    "{} [generation={generation}, prior={}]",
                    req.reason,
                    prior_history.join(",")
                )
            } else if generation > 0 {
                format!("{} [generation={generation}]", req.reason)
            } else {
                req.reason.to_string()
            };

            conn.execute_batch("SAVEPOINT cortex_shadow_gen_slot;")?;
            let slot_res = (|| -> rusqlite::Result<Option<ShadowPromotionResult>> {
                let rec = insert_node(
                    conn,
                    &NewNode {
                        uid: node_uid,
                        namespace: ns.to_string(),
                        node_type: NodeType::Rule,
                        title: truncate_utf8_word_boundary(text, 96),
                        body: text.to_string(),
                        reversibility: Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::Provisional,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::LocalOnly),
                        model_id: Some(req.model_id.to_string()),
                        valid_from: canon_now.clone(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: canon_now.clone(),
                    },
                )?;
                let inserted = request_hitl_mutation_for_namespace_v5_if_absent(
                    conn,
                    &mutation_id,
                    ns,
                    &rec.uid,
                    rec.rev_seq,
                    HitlAction::PromoteTeachRule,
                    req.actor,
                    &effective_reason,
                    &canon_now,
                    None,
                    req.related_candidates_json,
                )?;
                if inserted {
                    Ok(Some(ShadowPromotionResult::Created {
                        node_uid: rec.uid,
                        mutation_id,
                        generation,
                    }))
                } else {
                    Ok(None)
                }
            })();
            match slot_res {
                Ok(Some(created)) => {
                    conn.execute_batch("RELEASE SAVEPOINT cortex_shadow_gen_slot;")?;
                    return Ok(created);
                }
                Ok(None) => {
                    conn.execute_batch(
                        "ROLLBACK TO SAVEPOINT cortex_shadow_gen_slot; RELEASE SAVEPOINT cortex_shadow_gen_slot;",
                    )?;
                }
                Err(err) => {
                    let _ = conn.execute_batch(
                        "ROLLBACK TO SAVEPOINT cortex_shadow_gen_slot; RELEASE SAVEPOINT cortex_shadow_gen_slot;",
                    );
                    return Err(err);
                }
            }
        }

        Ok(ShadowPromotionResult::Exhausted)
    })();

    let rollback_sql = if use_savepoint {
        "ROLLBACK TO SAVEPOINT cortex_shadow_stage_promote; RELEASE SAVEPOINT cortex_shadow_stage_promote;"
    } else {
        "ROLLBACK;"
    };
    match tx_res {
        Ok(res) => {
            let commit_sql = if use_savepoint {
                "RELEASE SAVEPOINT cortex_shadow_stage_promote;"
            } else {
                "COMMIT;"
            };
            if let Err(err) = conn.execute_batch(commit_sql) {
                let _ = conn.execute_batch(rollback_sql);
                return Err(err);
            }
            Ok(res)
        }
        Err(err) => {
            let _ = conn.execute_batch(rollback_sql);
            Err(err)
        }
    }
}
