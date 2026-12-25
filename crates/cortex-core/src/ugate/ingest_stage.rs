//! Conflict escalation staging, deterministic `PROVISIONAL` dedup UID enumeration, unit-normalized
//! verbatim matching, and related review-evidence merging helpers for passive U-Gate v2 ingestion.

#![forbid(unsafe_code)]

use super::IngestOrigin;
use super::prefilter_structural::{
    is_authorized_uid_prefix_for_target, strip_leading_bracketed_uid_prefix,
};
use super::route::UGateV2Decision;
use super::units::{
    CanonicalUnitParam, canonicalize_units_for_verbatim_eq, extract_canonical_unit_params,
    unit_params_conflict,
};
use crate::db::shadow_ops::ShadowInsertPolicy;
use crate::db::shadow_ops::cooldown::shadow_cooldown_deferred_sqlite_err;
use crate::db::{
    self, SHADOW_RECENT_REJECTED_SCAN_LIMIT, ShadowRelatedEvidence, ShadowSemanticScanState,
    ShadowUpsertCheckedOutcome, ShadowUpsertInput, ShadowUpsertOutcome, UGateIngestGuard,
};
use crate::rcu::IndexedNode;
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use crate::util::truncate_utf8_word_boundary;
use crate::{CortexEngine, UGateIngestOutcome};
use rusqlite::{Connection, OptionalExtension, params};

pub(super) const PROVISIONAL_DEDUP_SCAN_LIMIT: i64 = 4096;

/// Maximum novel uncorroborated `shadow_rule_candidates` rows inserted from a single ingested
/// text block (`ingest_ugate_text_block`). Candidates are ranked by `rule_score` descending;
/// remaining candidates still check existing rows for cross-session corroboration or same-session
/// deduplication without consuming session cap slots on multi-section pasted plans.
pub const UGATE_MAX_SHADOW_INSERTS_PER_BLOCK: usize = 8;

/// Deferred `ShadowStage` staging payload buffered during burst-bounded text-block ingestion so
/// highest-confidence rules take priority while lower-score candidates still corroborate existing
/// rows.
pub(super) struct DeferredShadowStage {
    pub(super) raw_display: String,
    pub(super) dedup_hex: String,
    pub(super) rule_score: f32,
    pub(super) match_qvec: Vec<f32>,
    pub(super) related_evidence: Vec<ShadowRelatedEvidence>,
    pub(super) constitutional_conflict_uid: Option<String>,
}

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
        && !msg.contains("SHADOW_COOLDOWN_SCAN_DEFERRED")
}

pub(crate) fn is_unit_normalized_verbatim_match(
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

/// Evaluate canonical unit-normalized verbatim equivalence against a live node (`cand_uid`,
/// `title`, `body`), also matching inputs prefixed with an authorized bracketed UID tag (such as
/// `[AX-001]: <body>` or `[RULE-C77718D8B48C]: <body>`) without stripping semantic/negation tags
/// or weakening `ADR-0015` §1 unit and polarity checks.
pub(crate) fn is_unit_normalized_verbatim_match_for_uid(
    sentence: &str,
    cand_uid: &str,
    title: &str,
    body: &str,
) -> bool {
    let raw_units = extract_canonical_unit_params(sentence);
    let raw_canon = canonicalize_units_for_verbatim_eq(sentence);
    if is_unit_normalized_verbatim_match(&raw_canon, &raw_units, title, body) {
        return true;
    }
    if let Some((tag_uid, stripped)) = strip_leading_bracketed_uid_prefix(sentence)
        && is_authorized_uid_prefix_for_target(tag_uid, cand_uid)
    {
        let stripped_units = extract_canonical_unit_params(stripped);
        let stripped_canon = canonicalize_units_for_verbatim_eq(stripped);
        return is_unit_normalized_verbatim_match(&stripped_canon, &stripped_units, title, body);
    }
    false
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

/// Prepend cap-exempt governance evidence (such as `kind: "prior_rejection"`,
/// `kind: "prior_deprecation"`, or `kind: "adr_unit_conflict"`) ahead of capped
/// verified/constitutional neighbours while filtering non-finite cosines / blank UIDs and
/// deduplicating by `uid`.
pub(super) fn prepend_cap_exempt_evidence(
    cap_exempt: Vec<ShadowRelatedEvidence>,
    capped_neighbors: Vec<ShadowRelatedEvidence>,
) -> Vec<ShadowRelatedEvidence> {
    let mut seen: std::collections::HashSet<String> =
        std::collections::HashSet::with_capacity(cap_exempt.len() + capped_neighbors.len());
    let mut out = Vec::with_capacity(cap_exempt.len() + capped_neighbors.len());
    for ev in cap_exempt.into_iter().chain(capped_neighbors) {
        let trimmed_uid = ev.uid.trim();
        if !ev.cosine.is_finite() || trimmed_uid.is_empty() {
            continue;
        }
        if seen.insert(trimmed_uid.to_string()) {
            out.push(ev);
        }
    }
    out
}

/// Enumerate all deterministic Tier-1 `PROVISIONAL` UIDs that could represent an exact repeat of
/// `(namespace, dedup_hex)` across conflict generations (`PROV-CONF`, `0..=MAX_SHADOW_GENERATIONS`),
/// shadow promotion generations (`PROV-SHADOW` under `SHADOW_PROMOTE_DOMAIN`, `0..=MAX_SHADOW_GENERATIONS`),
/// and the legacy consolidate domain (`SHADOW_CONSOLIDATE_LEGACY_DOMAIN`).
pub(super) fn deterministic_provisional_dedup_uids(namespace: &str, dedup_hex: &str) -> Vec<String> {
    db::shadow_ops::deterministic_lifecycle_uids(namespace, dedup_hex)
}

/// Execute shadow-buffer staging or corroboration for a classified `ShadowStage` task under
/// `insert_policy`, preserving out-of-lock semantic rejection scans and non-retryable constraint
/// fault isolation.
#[allow(clippy::too_many_arguments)]
pub(super) fn execute_shadow_stage_with_policy(
    engine: &CortexEngine,
    task: DeferredShadowStage,
    namespace: &str,
    eff_sess: &str,
    is_verified_sess: bool,
    is_subagent: bool,
    origin: &IngestOrigin,
    origin_trace_id: Option<&str>,
    now_iso: &str,
    canon_now: &str,
    insert_policy: ShadowInsertPolicy,
    guard: &UGateIngestGuard<'_>,
) -> rusqlite::Result<UGateIngestOutcome> {
    let upsert_input = ShadowUpsertInput {
        namespace,
        dedup_hash: &task.dedup_hex,
        text: &task.raw_display,
        decision_score: f64::from(task.rule_score),
        embedding_f32: &task.match_qvec,
        session_id: eff_sess,
        is_subagent,
        origin_trace_id,
        model_id: engine.embedder.model_id(),
        now_iso,
        source: Some(origin.as_str()),
        related_verified: &task.related_evidence,
        constitutional_conflict_uid: task.constitutional_conflict_uid.as_deref(),
    };
    let upsert_res: rusqlite::Result<(ShadowUpsertOutcome, usize)> =
        if is_subagent || !is_verified_sess {
            let conn = engine.cortex_pool.acquire()?;
            match db::shadow_ops::upsert_or_corroborate_shadow_candidate_checked_with_policy(
                &conn,
                &upsert_input,
                ShadowSemanticScanState::DeterministicOnly,
                insert_policy,
            )? {
                ShadowUpsertCheckedOutcome::Done(out, skips) => Ok((out, skips)),
                ShadowUpsertCheckedOutcome::NeedsSemanticScan { .. } => {
                    unreachable!("DeterministicOnly never requests semantic rescan")
                }
            }
        } else {
            let mut preview: Option<(String, String, Vec<u8>)> = {
                let conn = engine.cortex_pool.acquire()?;
                db::preview_shadow_promotion_candidate(
                    &conn,
                    namespace,
                    &task.dedup_hex,
                    &task.raw_display,
                    &task.match_qvec,
                    canon_now,
                    eff_sess,
                )?
            };
            let mut final_res: Option<rusqlite::Result<(ShadowUpsertOutcome, usize)>> = None;
            for _attempt in 0..2 {
                let checked_res =
                    if let Some((ref cand_id, ref cand_text, ref cand_emb_q8)) = preview {
                        let recent_rejected = {
                            let conn = engine.cortex_pool.acquire()?;
                            db::list_recent_rejected_provisional_nodes(
                                &conn,
                                namespace,
                                SHADOW_RECENT_REJECTED_SCAN_LIMIT,
                            )?
                        };
                        let decoded_matched =
                            db::decode_embedding_q8(cand_emb_q8, task.match_qvec.len());
                        let mut texts: Vec<&str> = Vec::with_capacity(2);
                        texts.push(&task.raw_display);
                        if cand_text.as_str() != task.raw_display.as_str() {
                            texts.push(cand_text.as_str());
                        }
                        let mut embs: Vec<&[f32]> = Vec::with_capacity(2);
                        embs.push(&task.match_qvec);
                        if let Some(ref dec) = decoded_matched {
                            embs.push(dec.as_slice());
                        }
                        let semantic_matches = db::scan_semantic_rejected_matches_out_of_lock(
                            &recent_rejected,
                            &texts,
                            &embs,
                            engine.embedder.as_ref(),
                            &engine.rejected_body_embed_cache,
                            guard,
                        )
                        .map_err(|reason| shadow_cooldown_deferred_sqlite_err(&reason))?;
                        // Scan active Decision ADRs strictly at promotion time across BOTH the
                        // persisted Session-1 matched text and Session-2 incoming text so newly
                        // sealed ADRs and cross-lingual/synonym variants are always caught.
                        let mut adr_texts: Vec<&str> = Vec::with_capacity(2);
                        adr_texts.push(cand_text.as_str());
                        if task.raw_display.as_str() != cand_text.as_str() {
                            adr_texts.push(task.raw_display.as_str());
                        }
                        let adr_unit_ev =
                            crate::exocortex_teach::scan_active_adr_unit_conflicts_for_texts(
                                &engine.rcu,
                                namespace,
                                &adr_texts,
                            );
                        let combined_related = if adr_unit_ev.is_empty() {
                            None
                        } else {
                            Some(prepend_cap_exempt_evidence(
                                adr_unit_ev,
                                task.related_evidence.clone(),
                            ))
                        };
                        let promo_input = ShadowUpsertInput {
                            namespace,
                            dedup_hash: &task.dedup_hex,
                            text: &task.raw_display,
                            decision_score: f64::from(task.rule_score),
                            embedding_f32: &task.match_qvec,
                            session_id: eff_sess,
                            is_subagent,
                            origin_trace_id,
                            model_id: engine.embedder.model_id(),
                            now_iso,
                            source: Some(origin.as_str()),
                            related_verified: combined_related
                                .as_deref()
                                .unwrap_or(task.related_evidence.as_slice()),
                            constitutional_conflict_uid: task
                                .constitutional_conflict_uid
                                .as_deref(),
                        };
                        let conn = engine.cortex_pool.acquire()?;
                        db::shadow_ops::upsert_or_corroborate_shadow_candidate_checked_with_policy(
                            &conn,
                            &promo_input,
                            ShadowSemanticScanState::Scanned {
                                expected_candidate_id: Some(cand_id.as_str()),
                                matches: &semantic_matches,
                            },
                            insert_policy,
                        )
                    } else {
                        let conn = engine.cortex_pool.acquire()?;
                        db::shadow_ops::upsert_or_corroborate_shadow_candidate_checked_with_policy(
                            &conn,
                            &upsert_input,
                            ShadowSemanticScanState::RequireScanBeforePromote,
                            insert_policy,
                        )
                    };
                match checked_res {
                    Ok(ShadowUpsertCheckedOutcome::Done(out, q8_skips)) => {
                        final_res = Some(Ok((out, q8_skips)));
                        break;
                    }
                    Ok(ShadowUpsertCheckedOutcome::NeedsSemanticScan {
                        candidate_id,
                        text,
                        embedding_q8,
                    }) => {
                        preview = Some((candidate_id, text, embedding_q8));
                    }
                    Err(err) => {
                        final_res = Some(Err(err));
                        break;
                    }
                }
            }
            final_res.unwrap_or_else(|| {
                Err(shadow_cooldown_deferred_sqlite_err(
                    "concurrent_promotion_race_exhausted",
                ))
            })
        };

    let (
        mut staged_node_uid,
        mut hitl_mutation_id,
        mut shadow_outcome,
        mut stage_error,
        mut shadow_q8_decode_skips,
    ) = (None, None, None, None, 0usize);
    match upsert_res {
        Ok((out, q8_skips)) => {
            shadow_q8_decode_skips = q8_skips;
            if let ShadowUpsertOutcome::PromotedToHitl {
                ref node_uid,
                ref mutation_id,
                ..
            } = out
            {
                staged_node_uid = Some(node_uid.clone());
                hitl_mutation_id = Some(mutation_id.clone());
            }
            shadow_outcome = Some(out);
        }
        Err(err) if is_non_retryable_stage_constraint_error(&err) => {
            stage_error = Some(err.to_string());
        }
        Err(err) => return Err(err),
    }
    Ok(UGateIngestOutcome {
        sentence: task.raw_display,
        decision: UGateV2Decision::ShadowStage {
            rule_score: task.rule_score,
        },
        staged_node_uid,
        hitl_mutation_id,
        shadow_outcome,
        stage_error,
        conflict_suppression: None,
        shadow_q8_decode_skips,
    })
}

pub(super) fn conflict_slot_ids(
    namespace: &str,
    dedup_hex: &str,
    generation: u32,
) -> (String, String) {
    if generation == 0 {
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
    }
}

pub(super) enum ConflictSlotScan {
    AlreadyVerified,
    ExistingPending,
    FreeSlot {
        generation: u32,
        cand_uid: String,
        mut_id: String,
        prior_history: Vec<String>,
    },
    Exhausted,
}

/// Inspect deterministic conflict generation slots `0..=MAX_SHADOW_GENERATIONS` once for
/// `(namespace, dedup_hex)`, returning the first blocking status (`AlreadyVerified` /
/// `ExistingPending`) or the first free `(generation, cand_uid, mut_id)` slot. When
/// `collect_history` is `true`, accumulates prior-generation diagnostic labels for commit-time
/// audit reasons while keeping read-only planning free of extra `latest_mut` queries.
pub(super) fn scan_conflict_slots(
    conn: &Connection,
    namespace: &str,
    dedup_hex: &str,
    collect_history: bool,
) -> rusqlite::Result<ConflictSlotScan> {
    let mut prior_history: Vec<String> = Vec::new();
    let mut first_free: Option<(u32, String, String, Vec<String>)> = None;
    for generation in 0..=db::MAX_SHADOW_GENERATIONS {
        let (cand_uid, mut_id) = conflict_slot_ids(namespace, dedup_hex, generation);

        if let Some(existing) = db::get_node_by_namespace_and_uid(conn, namespace, &cand_uid)? {
            if existing.stage_status == StageStatus::Active
                && existing.epistemic_status.is_recall_eligible()
            {
                return Ok(ConflictSlotScan::AlreadyVerified);
            }
            if existing.stage_status == StageStatus::Active
                && existing.epistemic_status == EpistemicStatus::Provisional
            {
                let pending_mid: Option<String> = conn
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
                if pending_mid.is_some() {
                    return Ok(ConflictSlotScan::ExistingPending);
                }
            }
            if collect_history && first_free.is_none() {
                let latest_mut: Option<(String, String)> = conn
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
            }
            continue;
        }

        if let Some(existing_mut) = db::get_hitl_mutation_row(conn, &mut_id)? {
            if collect_history && first_free.is_none() && existing_mut.target_namespace == namespace {
                prior_history.push(format!("{}:{}", existing_mut.mutation_id, existing_mut.status));
            }
            continue;
        }

        if first_free.is_none() {
            first_free = Some((generation, cand_uid, mut_id, prior_history.clone()));
        }
    }
    Ok(match first_free {
        Some((generation, cand_uid, mut_id, prior_history)) => ConflictSlotScan::FreeSlot {
            generation,
            cand_uid,
            mut_id,
            prior_history,
        },
        None => ConflictSlotScan::Exhausted,
    })
}

pub(super) enum ConflictStageResult {
    Created {
        node: Box<NodeRecord>,
        mutation_id: String,
    },
    ExistingPending,
    AlreadyVerified,
    Exhausted,
}

#[allow(clippy::too_many_arguments)]
fn try_insert_conflict_slot_in_tx(
    tx: &Connection,
    namespace: &str,
    generation: u32,
    cand_uid: String,
    mut_id: String,
    prior_history: &[String],
    raw_display: &str,
    model_id: &str,
    origin_trace_id: Option<&str>,
    related_uid: &str,
    related_json: Option<&str>,
    base_reason: &str,
    now_iso: &str,
) -> rusqlite::Result<Option<ConflictStageResult>> {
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
            Ok(Some(created))
        }
        Ok(None) => {
            tx.execute_batch(
                "ROLLBACK TO SAVEPOINT cortex_conf_gen_slot; RELEASE SAVEPOINT cortex_conf_gen_slot;",
            )?;
            Ok(None)
        }
        Err(err) => {
            let _ = tx.execute_batch(
                "ROLLBACK TO SAVEPOINT cortex_conf_gen_slot; RELEASE SAVEPOINT cortex_conf_gen_slot;",
            );
            Err(err)
        }
    }
}

/// Stage a conflict escalation directly at the free slot already located by [`scan_conflict_slots`]
/// inside the same `BEGIN IMMEDIATE` transaction, avoiding a second `0..=MAX_SHADOW_GENERATIONS`
/// pass in the common case while still falling through to subsequent generations if an atomic
/// mutation-ID insert collides.
#[allow(clippy::too_many_arguments)]
pub(super) fn stage_conflict_escalation_from_slot_in_tx(
    tx: &Connection,
    namespace: &str,
    dedup_hex: &str,
    start_generation: u32,
    start_cand_uid: String,
    start_mut_id: String,
    mut prior_history: Vec<String>,
    raw_display: &str,
    model_id: &str,
    origin_trace_id: Option<&str>,
    related_uid: &str,
    related_json: Option<&str>,
    base_reason: &str,
    now_iso: &str,
) -> rusqlite::Result<ConflictStageResult> {
    if let Some(created) = try_insert_conflict_slot_in_tx(
        tx,
        namespace,
        start_generation,
        start_cand_uid,
        start_mut_id,
        &prior_history,
        raw_display,
        model_id,
        origin_trace_id,
        related_uid,
        related_json,
        base_reason,
        now_iso,
    )? {
        return Ok(created);
    }

    for generation in (start_generation + 1)..=db::MAX_SHADOW_GENERATIONS {
        let (cand_uid, mut_id) = conflict_slot_ids(namespace, dedup_hex, generation);
        if let Some(existing) = db::get_node_by_namespace_and_uid(tx, namespace, &cand_uid)? {
            if existing.stage_status == StageStatus::Active
                && existing.epistemic_status.is_recall_eligible()
            {
                return Ok(ConflictStageResult::AlreadyVerified);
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
                if pending_mid.is_some() {
                    return Ok(ConflictStageResult::ExistingPending);
                }
            }
            prior_history.push(format!("{}:{}", existing.uid, existing.stage_status.as_str()));
            continue;
        }
        if db::get_hitl_mutation_row(tx, &mut_id)?.is_some() {
            continue;
        }
        if let Some(created) = try_insert_conflict_slot_in_tx(
            tx,
            namespace,
            generation,
            cand_uid,
            mut_id,
            &prior_history,
            raw_display,
            model_id,
            origin_trace_id,
            related_uid,
            related_json,
            base_reason,
            now_iso,
        )? {
            return Ok(created);
        }
    }
    Ok(ConflictStageResult::Exhausted)
}
