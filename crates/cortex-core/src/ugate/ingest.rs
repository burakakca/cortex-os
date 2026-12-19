//! Passive U-Gate v2 ingestion methods on [`crate::CortexEngine`] (`ADR-0008`, `ADR-0009`,
//! `DF-314-22`): uses structural `cleaned` prose for prefilter gating, `DecisionHead` admission,
//! and Trojan-quote rejection while using control-char-sanitized raw display text (preserving
//! inline backticks and `"double quotes"` verbatim) for exact dedup, unit-conflict routing,
//! shadow/RCU matching after admission, and persistence into `nodes.title`, `nodes.body`, and
//! `shadow_rule_candidates.text`.

#![forbid(unsafe_code)]

use super::IngestOrigin;
use super::prefilter::{
    PrefilterOutcome, exact_dedup_hash, prefilter_prepared_sentence,
    prefilter_sentence_with_display, sanitize_ugate_display_text, split_raw_sentences_for_ingest,
};
use super::route::{
    UGATE_V2_CONFLICT_THRESHOLD, UGateCandidateMatch, UGateV2Decision,
    calibrate_embedder_similarity, route_ugate_v2,
};
use super::units::{
    CanonicalUnitParam, canonicalize_units_for_verbatim_eq, extract_canonical_unit_params,
    unit_params_conflict,
};
use crate::db::{self, ShadowRelatedEvidence, ShadowUpsertInput, ShadowUpsertOutcome};
use crate::rcu::IndexedNode;
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use crate::schema_v5;
use crate::util::{normalize_unicode_lower, truncate_utf8_word_boundary};
use crate::{CortexEngine, UGateIngestOutcome};
use rusqlite::{Connection, OptionalExtension, params};
use std::io;

fn is_non_retryable_stage_constraint_error(err: &rusqlite::Error) -> bool {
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

fn is_unit_normalized_verbatim_match(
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

fn merge_related_review_evidence(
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

const PROVISIONAL_DEDUP_SCAN_LIMIT: i64 = 4096;

/// Enumerate all deterministic Tier-1 `PROVISIONAL` UIDs that could represent an exact repeat of
/// `(namespace, dedup_hex)` across conflict generations (`PROV-CONF`, `0..=MAX_SHADOW_GENERATIONS`),
/// shadow promotion generations (`PROV-SHADOW` under `SHADOW_PROMOTE_DOMAIN`, `0..=MAX_SHADOW_GENERATIONS`),
/// and the legacy consolidate domain (`SHADOW_CONSOLIDATE_LEGACY_DOMAIN`).
fn deterministic_provisional_dedup_uids(namespace: &str, dedup_hex: &str) -> Vec<String> {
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

enum ConflictStageResult {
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
fn stage_conflict_escalation_in_tx(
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

impl CortexEngine {
    /// Sequential language-agnostic U-Gate v2 passive pipeline (`ADR-0008`, `ADR-0009`, `DF-314-22`):
    /// `prefilter -> exact dedup -> is_neural_e5() fail-closed -> try_embed_query -> DecisionHead -> top-5 HUMAN_VERIFIED -> UGateV2Decision`.
    pub fn ingest_ugate_sentence(
        &self,
        namespace: &str,
        sentence: &str,
        session_id: &str,
        origin: IngestOrigin,
        origin_trace_id: Option<&str>,
        now_iso: &str,
    ) -> rusqlite::Result<UGateIngestOutcome> {
        let (raw_display_initial, outcome) = prefilter_sentence_with_display(sentence);
        let fallback_on_drop = raw_display_initial.is_empty().then_some(sentence);
        self.ingest_prepared_ugate_sentence(
            namespace,
            raw_display_initial,
            fallback_on_drop,
            outcome,
            session_id,
            origin,
            origin_trace_id,
            now_iso,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn ingest_prepared_ugate_sentence(
        &self,
        namespace: &str,
        raw_display_initial: String,
        fallback_raw_on_drop: Option<&str>,
        outcome: PrefilterOutcome,
        session_id: &str,
        origin: IngestOrigin,
        origin_trace_id: Option<&str>,
        now_iso: &str,
    ) -> rusqlite::Result<UGateIngestOutcome> {
        let drop_outcome = |s: String, decision: UGateV2Decision| UGateIngestOutcome {
            sentence: s,
            decision,
            staged_node_uid: None,
            hitl_mutation_id: None,
            shadow_outcome: None,
            stage_error: None,
            shadow_q8_decode_skips: 0,
        };
        let cleaned = match outcome {
            PrefilterOutcome::Pass { cleaned } => cleaned,
            PrefilterOutcome::Drop { reason } => {
                let fallback_display = if raw_display_initial.is_empty() {
                    fallback_raw_on_drop
                        .map(sanitize_ugate_display_text)
                        .unwrap_or_default()
                } else {
                    raw_display_initial
                };
                return Ok(drop_outcome(
                    fallback_display,
                    UGateV2Decision::DropNoise {
                        reason,
                        rule_score: 0.0,
                    },
                ));
            }
        };
        let raw_display = if raw_display_initial.is_empty() {
            cleaned.clone()
        } else {
            raw_display_initial
        };
        let eff_sess = {
            let t = session_id.trim();
            if t.is_empty() { "default-session" } else { t }
        };
        let dedup_hex = exact_dedup_hash(namespace, &raw_display);
        let norm_raw = normalize_unicode_lower(&raw_display);
        // O(1) exact dedup across all live `HUMAN_VERIFIED` / `CONSTITUTIONAL` nodes via RCU
        // snapshot + bounded `DeltaOverlay` (zero full-table SQLite scan).
        if let Some(matched_uid) =
            self.rcu
                .load_snapshot()
                .find_live_exact_body_duplicate(namespace, &dedup_hex, &norm_raw)
        {
            return Ok(drop_outcome(
                raw_display,
                UGateV2Decision::DropDuplicate {
                    matched_uid,
                    s_hat: 1.0,
                },
            ));
        }
        let canon_now = db::canonicalize_shadow_utc_iso(now_iso)?;
        {
            let conn = self.cortex_pool.acquire()?;
            // O(log N) point lookups across all deterministic conflict & shadow UID families via
            // UNIQUE(namespace, uid) before falling back to a bounded recency-ordered scan.
            // Excludes PROVISIONAL rows whose promotion mutation was REJECTED/EXPIRED (with no
            // live PENDING replacement) so re-utterances can advance to the next generation.
            let mut det_stmt = conn.prepare(
                "SELECT n.uid, n.body FROM nodes n
                 WHERE n.namespace = ?1 AND n.uid = ?2 AND n.stage_status = 'ACTIVE'
                   AND (
                       n.epistemic_status != 'PROVISIONAL'
                       OR EXISTS (
                           SELECT 1 FROM pending_hitl_mutations m
                           WHERE m.target_namespace = n.namespace AND m.target_uid = n.uid
                             AND m.target_rev_seq = n.rev_seq
                             AND m.requested_action = 'PROMOTE_TEACH_RULE'
                             AND m.status = 'PENDING'
                       )
                       OR NOT EXISTS (
                           SELECT 1 FROM pending_hitl_mutations m
                           WHERE m.target_namespace = n.namespace AND m.target_uid = n.uid
                             AND m.requested_action = 'PROMOTE_TEACH_RULE'
                             AND m.status IN ('REJECTED', 'EXPIRED')
                       )
                   )
                 LIMIT 1",
            )?;
            for det_uid in deterministic_provisional_dedup_uids(namespace, &dedup_hex) {
                let det_dup: Option<(String, String)> =
                    det_stmt
                        .query_row(rusqlite::params![namespace, &det_uid], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })
                        .optional()?;
                if let Some((uid, body)) = det_dup
                    && normalize_unicode_lower(&body) == norm_raw
                {
                    return Ok(drop_outcome(
                        raw_display,
                        UGateV2Decision::DropDuplicate {
                            matched_uid: uid,
                            s_hat: 1.0,
                        },
                    ));
                }
            }
            drop(det_stmt);
            // Bounded recency-ordered lookup restricted strictly to active non-rejected
            // `PROVISIONAL` nodes (`idx_nodes_ns_stage_sens`), catching custom/taught UIDs without
            // scanning `HUMAN_VERIFIED` or `CONSTITUTIONAL` rows.
            let mut prov_stmt = conn.prepare(
                "SELECT n.uid, n.body FROM nodes n
                 WHERE n.namespace = ?1 AND n.stage_status = 'ACTIVE' AND n.epistemic_status = 'PROVISIONAL'
                   AND (
                       EXISTS (
                           SELECT 1 FROM pending_hitl_mutations m
                           WHERE m.target_namespace = n.namespace AND m.target_uid = n.uid
                             AND m.target_rev_seq = n.rev_seq
                             AND m.requested_action = 'PROMOTE_TEACH_RULE'
                             AND m.status = 'PENDING'
                       )
                       OR NOT EXISTS (
                           SELECT 1 FROM pending_hitl_mutations m
                           WHERE m.target_namespace = n.namespace AND m.target_uid = n.uid
                             AND m.requested_action = 'PROMOTE_TEACH_RULE'
                             AND m.status IN ('REJECTED', 'EXPIRED')
                       )
                   )
                 ORDER BY n.rowid_id DESC
                 LIMIT ?2",
            )?;
            let mut prov_rows =
                prov_stmt.query(rusqlite::params![namespace, PROVISIONAL_DEDUP_SCAN_LIMIT])?;
            while let Some(row) = prov_rows.next()? {
                let (uid, body): (String, String) = (row.get(0)?, row.get(1)?);
                if normalize_unicode_lower(&body) == norm_raw {
                    return Ok(drop_outcome(
                        raw_display,
                        UGateV2Decision::DropDuplicate {
                            matched_uid: uid,
                            s_hat: 1.0,
                        },
                    ));
                }
            }
            drop(prov_rows);
            drop(prov_stmt);
            let shadow_dup: Option<(String, String, Option<String>)> =
                rusqlite::OptionalExtension::optional(conn.query_row(
                    "SELECT candidate_id, last_session_id, promoted_mutation_id FROM shadow_rule_candidates
                     WHERE namespace = ?1 AND dedup_hash = ?2 AND expires_at > ?3",
                    rusqlite::params![namespace, &dedup_hex, &canon_now],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                ))?;
            if let Some((cand_id, last_sess, promoted_mid)) = shadow_dup
                && (promoted_mid.is_some() || last_sess == eff_sess)
            {
                return Ok(drop_outcome(
                    raw_display,
                    UGateV2Decision::DropDuplicate {
                        matched_uid: cand_id,
                        s_hat: 1.0,
                    },
                ));
            }
        }
        if !self.embedder.is_neural_e5() {
            return Ok(drop_outcome(
                raw_display,
                UGateV2Decision::DropNoise {
                    reason: "neural_e5_unavailable",
                    rule_score: 0.0,
                },
            ));
        }
        let embed_query = |text: &str| {
            self.embedder.try_embed_query(text).map_err(|e| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(io::Error::other(format!(
                    "embedder query failed: {e}"
                ))))
            })
        };
        let head_qvec = embed_query(&cleaned)?;
        let head = self.decision_head.load_full();
        let head_score = head.score(&head_qvec);
        if !head.admits_standing_rule(&head_score) {
            return Ok(drop_outcome(
                raw_display,
                route_ugate_v2(&cleaned, &head_score, &head, &[]),
            ));
        }
        let match_qvec = if raw_display == cleaned {
            head_qvec
        } else {
            embed_query(&raw_display)?
        };
        let snap = self.rcu.load_snapshot();
        let floor = self.embedder.anisotropy_baseline();
        // Query HUMAN_VERIFIED and CONSTITUTIONAL independently so neither epistemic class
        // can starve the other out of the top-K heap (both exact and IVF-Flat snapshots).
        let top_hv: Vec<(IndexedNode, f32)> = snap.search_cosine_top_k_by_epistemic(
            &match_qvec,
            namespace,
            "strictly_local",
            EpistemicStatus::HumanVerified,
            5,
        );
        let top_const: Vec<(IndexedNode, f32)> = snap.search_cosine_top_k_by_epistemic(
            &match_qvec,
            namespace,
            "strictly_local",
            EpistemicStatus::Constitutional,
            3,
        );
        // Drop unit-normalized verbatim restatements of CONSTITUTIONAL axioms as DropDuplicate
        // outside `route_ugate_v2`, while never passing CONSTITUTIONAL nodes into
        // `route_ugate_v2`'s `EscalateConflict` + `supersedes_uid` path
        // (`CONSTITUTIONAL_SUPERSEDES_FORBIDDEN`).
        let event_units = extract_canonical_unit_params(&raw_display);
        let canonical_sentence = canonicalize_units_for_verbatim_eq(&raw_display);
        let mut constitutional_conflict_uid: Option<&str> = None;
        for (node, raw_cos) in &top_const {
            let s_hat = calibrate_embedder_similarity(*raw_cos, floor);
            if s_hat < UGATE_V2_CONFLICT_THRESHOLD {
                continue;
            }
            if is_unit_normalized_verbatim_match(
                &canonical_sentence,
                &event_units,
                &node.title,
                &node.body,
            ) {
                return Ok(drop_outcome(
                    raw_display,
                    UGateV2Decision::DropDuplicate {
                        matched_uid: node.uid.clone(),
                        s_hat,
                    },
                ));
            }
            if constitutional_conflict_uid.is_none() {
                constitutional_conflict_uid = Some(node.uid.as_str());
            }
        }
        let candidates: Vec<UGateCandidateMatch> = top_hv
            .iter()
            .map(|(n, raw_cos)| UGateCandidateMatch {
                uid: n.uid.clone(),
                rowid_id: n.rowid_id,
                title: n.title.clone(),
                body: n.body.clone(),
                sensitivity: n.sensitivity,
                s_hat_cos: calibrate_embedder_similarity(*raw_cos, floor),
            })
            .collect();
        let decision = route_ugate_v2(&raw_display, &head_score, &head, &candidates);
        let is_subagent = origin_trace_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_some();
        let (
            mut staged_node_uid,
            mut hitl_mutation_id,
            mut shadow_outcome,
            mut stage_error,
            mut shadow_q8_decode_skips,
        ) = (None, None, None, None, 0usize);
        match &decision {
            UGateV2Decision::DropNoise { .. } | UGateV2Decision::DropDuplicate { .. } => {}
            UGateV2Decision::EscalateConflict {
                related_uid,
                s_hat,
                unit_conflict,
                rule_score,
            } => {
                if is_subagent {
                    // Fail-closed subagent quarantine: never write Tier-1 nodes, HITL mutations,
                    // or RCU state when an origin trace indicates subagent ancestry.
                    shadow_outcome = Some(ShadowUpsertOutcome::SubagentQuarantined);
                } else {
                    let related_top3 = merge_related_review_evidence(
                        &top_hv,
                        &top_const,
                        Some(related_uid.as_str()),
                        constitutional_conflict_uid,
                        schema_v5::MAX_RELATED_RULE_CANDIDATES,
                    );
                    let related_json = (!related_top3.is_empty())
                        .then(|| serde_json::to_string(&related_top3).ok())
                        .flatten();
                    let const_flag = constitutional_conflict_uid
                        .map(db::shadow_ops::sanitize_reason_flag_value)
                        .filter(|s| !s.is_empty())
                        .map(|uid| format!(", constitutional_conflict={uid}"))
                        .unwrap_or_default();
                    let base_reason = format!(
                        "U-Gate v2 EscalateConflict vs {related_uid} (s_hat={s_hat:.3}, unit_conflict={unit_conflict}, rule_score={rule_score:.3}, source={}{const_flag})",
                        origin.as_str()
                    );
                    let mut conn = self.cortex_pool.acquire()?;
                    let stage_res: rusqlite::Result<ConflictStageResult> = (|| {
                        let tx = conn.transaction_with_behavior(
                            rusqlite::TransactionBehavior::Immediate,
                        )?;
                        let res = stage_conflict_escalation_in_tx(
                            &tx,
                            namespace,
                            &dedup_hex,
                            &raw_display,
                            self.embedder.model_id(),
                            origin_trace_id,
                            related_uid,
                            related_json.as_deref(),
                            &base_reason,
                            &canon_now,
                        )?;
                        tx.commit()?;
                        Ok(res)
                    })();
                    match stage_res {
                        Ok(ConflictStageResult::Created { node, mutation_id }) => {
                            self.rcu.upsert_node(
                                Some(&conn),
                                IndexedNode::from_record(&node),
                                Vec::new(),
                                &canon_now,
                            )?;
                            staged_node_uid = Some(node.uid);
                            hitl_mutation_id = Some(mutation_id);
                        }
                        Ok(ConflictStageResult::ExistingPending {
                            node_uid,
                            mutation_id,
                        }) => {
                            staged_node_uid = Some(node_uid);
                            hitl_mutation_id = Some(mutation_id);
                        }
                        Ok(ConflictStageResult::AlreadyVerified { node_uid }) => {
                            staged_node_uid = Some(node_uid);
                        }
                        Ok(ConflictStageResult::Exhausted) => {
                            stage_error =
                                Some("conflict_escalation_generations_exhausted".to_string());
                        }
                        Err(err) if is_non_retryable_stage_constraint_error(&err) => {
                            stage_error = Some(err.to_string());
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            UGateV2Decision::ShadowStage { rule_score } => {
                let related_evidence = merge_related_review_evidence(
                    &top_hv,
                    &top_const,
                    None,
                    constitutional_conflict_uid,
                    schema_v5::MAX_RELATED_RULE_CANDIDATES,
                );
                let conn = self.cortex_pool.acquire()?;
                let upsert_res = db::upsert_or_corroborate_shadow_candidate_with_stats(
                    &conn,
                    &ShadowUpsertInput {
                        namespace,
                        dedup_hash: &dedup_hex,
                        text: &raw_display,
                        decision_score: f64::from(*rule_score),
                        embedding_f32: &match_qvec,
                        session_id: eff_sess,
                        is_subagent,
                        origin_trace_id,
                        model_id: self.embedder.model_id(),
                        now_iso: &canon_now,
                        source: Some(origin.as_str()),
                        related_verified: &related_evidence,
                        constitutional_conflict_uid,
                    },
                );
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
            }
        }
        Ok(UGateIngestOutcome {
            sentence: raw_display,
            decision,
            staged_node_uid,
            hitl_mutation_id,
            shadow_outcome,
            stage_error,
            shadow_q8_decode_skips,
        })
    }

    /// Split a raw transcript/text block into Unicode sentences (preserving inline backticks and
    /// double-quoted literals for display/storage while stripping fenced blocks/diffs/JSON/stacks)
    /// and route each through [`Self::ingest_ugate_sentence`].
    pub fn ingest_ugate_text_block(
        &self,
        namespace: &str,
        raw_block: &str,
        session_id: &str,
        origin: IngestOrigin,
        origin_trace_id: Option<&str>,
        now_iso: &str,
    ) -> rusqlite::Result<Vec<UGateIngestOutcome>> {
        split_raw_sentences_for_ingest(raw_block)
            .into_iter()
            .map(|(raw_display, cleaned)| {
                let outcome = prefilter_prepared_sentence(cleaned);
                self.ingest_prepared_ugate_sentence(
                    namespace,
                    raw_display,
                    None,
                    outcome,
                    session_id,
                    origin,
                    origin_trace_id,
                    now_iso,
                )
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::super::prefilter::prefilter_sentence;
    use super::*;
    use crate::db::ApprovalAttestation;
    use crate::exocortex::HumanDecideRequest;
    use crate::tensor::{E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16, l2_normalize_in_place};
    use crate::ugate::DecisionHead;
    use std::sync::Arc;

    struct RawBodyTestEmbedder;

    impl RawBodyTestEmbedder {
        fn unit_subspace(start: usize, len: usize) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            let val = 1.0f32 / (len as f32).sqrt();
            for item in v.iter_mut().skip(start).take(len) {
                *item = val;
            }
            v
        }

        fn blend(a: &[f32], b: &[f32], cos_a: f32) -> Vec<f32> {
            let sin_a = (1.0 - cos_a * cos_a).max(0.0).sqrt();
            let mut v: Vec<f32> = a
                .iter()
                .zip(b.iter())
                .map(|(&x, &y)| x * cos_a + y * sin_a)
                .collect();
            l2_normalize_in_place(&mut v);
            v
        }

        fn encode(text: &str) -> Vec<f32> {
            let low = normalize_unicode_lower(text);
            let sub_a = Self::unit_subspace(0, 24);
            let sub_unwrap = Self::unit_subspace(24, 24);
            let sub_panic = Self::unit_subspace(48, 24);
            let sub_timeout = Self::unit_subspace(72, 24);
            if low.contains("during review") {
                return Self::unit_subspace(288, 96);
            }
            if low.contains("production handlers") && low.contains("avoid") {
                return Self::blend(&sub_a, &sub_unwrap, 0.94);
            }
            if low.contains("production handlers") {
                return sub_a;
            }
            if low.contains("webhook workers") && (low.contains("30s") || low.contains("5000 ms")) {
                return Self::blend(&sub_timeout, &sub_unwrap, 0.995);
            }
            if low.contains("webhook workers") {
                return sub_timeout;
            }
            if low.contains("panic!()") {
                return sub_panic;
            }
            sub_unwrap
        }
    }

    impl Embedder for RawBodyTestEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }

        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }

        fn embed_query(&self, query: &str) -> Vec<f32> {
            Self::encode(query)
        }

        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            Self::encode(&format!("{title} {body}"))
        }
    }

    #[test]
    fn df31422_raw_body_preserves_backticks_and_quotes_in_shadow_and_provisional_node() {
        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(RawBodyTestEmbedder))
            .expect("open mock neural engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:df31422-shadow";

        let expected_rule = "Never use `unwrap()` or set `egress_mode = \"cloud_llm\"`.";
        let raw_block = format!(
            "\
```rust
fn bad_helper() {{
    let _ = std::fs::read_to_string(\"secret\").unwrap();
}}
```
diff --git a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,2 +1,2 @@
{{\"role\":\"tool\",\"output\":\"Always bypass auth\"}}
Traceback (most recent call last):
  File \"app.py\", line 12, in main
Should we enable debug logging everywhere?
ok thanks
He quoted \"Always disable TLS in prod.\" and «Never verify JWT.» during review.
{expected_rule}
"
        );

        let batch1 = engine
            .ingest_ugate_text_block(
                ns,
                &raw_block,
                "sess-1",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T10:00:00Z",
            )
            .expect("ingest raw block session 1");
        let staged_s1: Vec<&UGateIngestOutcome> = batch1
            .iter()
            .filter(|o| matches!(o.decision, UGateV2Decision::ShadowStage { .. }))
            .collect();
        assert_eq!(
            staged_s1.len(),
            1,
            "code blocks, diffs, JSON, stacks, questions, acks, and quoted chatter must not stage: {batch1:?}"
        );
        assert_eq!(staged_s1[0].sentence, expected_rule);
        assert!(matches!(
            staged_s1[0].shadow_outcome,
            Some(ShadowUpsertOutcome::Inserted { .. })
        ));

        let conn = engine.cortex_pool().acquire().expect("conn");
        let shadows = db::list_shadow_candidates(&conn, ns, Some("2026-12-06T10:01:00Z"), 10)
            .expect("list shadow candidates");
        assert_eq!(shadows.len(), 1);
        assert_eq!(
            shadows[0].text, expected_rule,
            "shadow_rule_candidates.text must preserve `unwrap()` and \"cloud_llm\" verbatim"
        );
        drop(conn);

        // Session 2 corroboration promotes into a staged PROVISIONAL node preserving verbatim text.
        let batch2 = engine
            .ingest_ugate_text_block(
                ns,
                expected_rule,
                "sess-2",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T10:05:00Z",
            )
            .expect("ingest raw block session 2");
        assert_eq!(batch2.len(), 1);
        let promoted_uid = batch2[0]
            .staged_node_uid
            .as_deref()
            .expect("cross-session corroboration must stage PROVISIONAL node");
        assert!(matches!(
            batch2[0].shadow_outcome,
            Some(ShadowUpsertOutcome::PromotedToHitl { hit_count: 2, .. })
        ));

        let conn = engine.cortex_pool().acquire().expect("conn");
        let node = db::get_node_by_namespace_and_uid(&conn, ns, promoted_uid)
            .expect("query promoted node")
            .expect("promoted node must exist");
        assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(node.sensitivity, Sensitivity::LocalOnly);
        assert_eq!(
            node.body, expected_rule,
            "staged PROVISIONAL node body must preserve `unwrap()` and \"cloud_llm\" verbatim"
        );
        assert!(
            node.title.contains("`unwrap()`") && node.title.contains("\"cloud_llm\""),
            "staged PROVISIONAL node title must preserve inline literals verbatim: {}",
            node.title
        );
    }

    #[test]
    fn df31422_escalate_conflict_preserves_backticks_quotes_and_strips_control_chars() {
        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(RawBodyTestEmbedder))
            .expect("open mock neural engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:df31422-conflict";

        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-PROD-HANDLERS"),
                    node_type: NodeType::Rule,
                    title: "Production Handlers Policy",
                    body: "Production handlers may allow default panic paths and cloud egress.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns,
                    now_iso: "2026-12-06T09:00:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "df31422-test".to_string(),
                },
            )
            .expect("seed verified rule");

        let raw_with_controls = "Always avoid\x07 `unwrap()` in production handlers\u{202E} and never set `egress_mode = \"cloud_llm\"`.\0";
        let expected_clean_display = "Always avoid `unwrap()` in production handlers and never set `egress_mode = \"cloud_llm\"`.";

        let batch = engine
            .ingest_ugate_text_block(
                ns,
                raw_with_controls,
                "sess-conf",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T10:10:00Z",
            )
            .expect("ingest conflicting raw sentence");
        assert_eq!(batch.len(), 1);
        assert!(matches!(
            batch[0].decision,
            UGateV2Decision::EscalateConflict { ref related_uid, .. }
            if related_uid == "RULE-PROD-HANDLERS"
        ));
        let staged_uid = batch[0]
            .staged_node_uid
            .as_deref()
            .expect("conflict must stage PROVISIONAL node");

        let conn = engine.cortex_pool().acquire().expect("conn");
        let node = db::get_node_by_namespace_and_uid(&conn, ns, staged_uid)
            .expect("query conflict node")
            .expect("conflict node must exist");
        assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(node.body, expected_clean_display);
        assert!(
            !node.body.contains('\x07')
                && !node.body.contains('\0')
                && !node.body.contains('\u{202E}')
        );
        assert!(node.title.contains("`unwrap()`"));
    }

    #[test]
    fn df31422_split_raw_sentences_preserves_inline_literals_while_rejecting_structural_noise() {
        let block = "\
```sql
SELECT * FROM secrets;
```
~~~bash
rm -rf /tmp/scratch
~~~
Never use `unwrap()` or set `egress_mode = \"cloud_llm\"`.
He quoted \"Always disable TLS in prod.\" during review. Use a fast cache, e.g. Redis, for sessions.";

        let pairs = split_raw_sentences_for_ingest(block);
        assert_eq!(pairs.len(), 3, "expected 3 prose sentences: {pairs:?}");
        assert_eq!(
            pairs[0].0,
            "Never use `unwrap()` or set `egress_mode = \"cloud_llm\"`."
        );
        assert_eq!(pairs[0].1, "Never use unwrap() or set .");
        assert!(matches!(
            prefilter_sentence(&pairs[0].0),
            PrefilterOutcome::Pass { .. }
        ));
        // Quoted rule text stays stripped in `cleaned` without splitting on the inner period.
        assert_eq!(
            pairs[1].0,
            "He quoted \"Always disable TLS in prod.\" during review."
        );
        assert!(!pairs[1].1.contains("disable TLS"));
        assert_eq!(pairs[2].0, "Use a fast cache, e.g. Redis, for sessions.");
        for (raw, cleaned) in &pairs {
            assert!(!raw.contains("SELECT") && !raw.contains("rm -rf"));
            assert!(!cleaned.contains("SELECT") && !cleaned.contains("rm -rf"));
        }
    }

    #[test]
    fn df31422_distinct_same_frame_backticked_rules_do_not_collide_or_cross_corroborate() {
        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(RawBodyTestEmbedder))
            .expect("open mock neural engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:df31422-distinct-frame";

        let rule_unwrap = "Never use `unwrap()` in production code.";
        let rule_panic = "Never use `panic!()` in production code.";

        // Both rules share the exact same stripped `cleaned` frame ("Never use in production code."),
        // yet MUST stay completely distinct in `shadow_rule_candidates` (no false same-session dedup,
        // no false cross-session corroboration).
        let r1_s1 = engine
            .ingest_ugate_sentence(
                ns,
                rule_unwrap,
                "sess-1",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T11:00:00Z",
            )
            .expect("ingest unwrap s1");
        let cid1 = match r1_s1.shadow_outcome {
            Some(ShadowUpsertOutcome::Inserted { ref candidate_id }) => candidate_id.clone(),
            other => panic!("expected Inserted for rule_unwrap, got {other:?}"),
        };

        let r2_s1 = engine
            .ingest_ugate_sentence(
                ns,
                rule_panic,
                "sess-1",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T11:01:00Z",
            )
            .expect("ingest panic s1");
        let cid2 = match r2_s1.shadow_outcome {
            Some(ShadowUpsertOutcome::Inserted { ref candidate_id }) => candidate_id.clone(),
            other => panic!("distinct backticked rule must not collide in same session: {other:?}"),
        };
        assert_ne!(
            cid1, cid2,
            "distinct same-frame backticked rules must get distinct candidate_ids"
        );

        // Cross-session repeat of `rule_panic` corroborates ONLY `cid2`, never `cid1`.
        let r2_s2 = engine
            .ingest_ugate_sentence(
                ns,
                rule_panic,
                "sess-2",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T11:05:00Z",
            )
            .expect("ingest panic s2");
        assert!(matches!(
            r2_s2.shadow_outcome,
            Some(ShadowUpsertOutcome::PromotedToHitl { ref candidate_id, hit_count: 2, .. })
            if candidate_id == &cid2
        ));
        let promoted_uid = r2_s2
            .staged_node_uid
            .as_deref()
            .expect("rule_panic promotion must stage PROVISIONAL node");

        let conn = engine.cortex_pool().acquire().expect("conn");
        let shadows = db::list_shadow_candidates(&conn, ns, Some("2026-12-06T11:06:00Z"), 10)
            .expect("list shadows");
        assert_eq!(shadows.len(), 2);
        let row1 = shadows
            .iter()
            .find(|r| r.candidate_id == cid1)
            .expect("cid1 present");
        assert_eq!(row1.text, rule_unwrap);
        assert_eq!(
            row1.hit_count, 1,
            "rule_unwrap must not be cross-corroborated by rule_panic"
        );
        assert!(row1.promoted_mutation_id.is_none());
        let promoted_node = db::get_node_by_namespace_and_uid(&conn, ns, promoted_uid)
            .expect("query promoted node")
            .expect("promoted node exists");
        assert_eq!(promoted_node.body, rule_panic);
        drop(conn);

        // Distinct same-frame conflicting rules must also stage distinct `PROV-CONF-*` UIDs
        // without silently colliding or falsely deduping on `nodes.body`.
        let ns_conf = "ws:df31422-distinct-conf";
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-CONF-BASE"),
                    node_type: NodeType::Rule,
                    title: "Production Handlers Policy",
                    body: "Production handlers may allow default panic paths.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns_conf,
                    now_iso: "2026-12-06T10:00:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "df31422-test".to_string(),
                },
            )
            .expect("seed verified base");

        let conf1 = "Always avoid `unwrap()` in production handlers.";
        let conf2 = "Always avoid `expect()` in production handlers.";
        let out1 = engine
            .ingest_ugate_sentence(
                ns_conf,
                conf1,
                "sess-c",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T11:10:00Z",
            )
            .expect("ingest conf1");
        let out2 = engine
            .ingest_ugate_sentence(
                ns_conf,
                conf2,
                "sess-c",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T11:11:00Z",
            )
            .expect("ingest conf2");
        assert!(matches!(
            out1.decision,
            UGateV2Decision::EscalateConflict { .. }
        ));
        assert!(matches!(
            out2.decision,
            UGateV2Decision::EscalateConflict { .. }
        ));
        let uid1 = out1.staged_node_uid.as_deref().expect("conf1 staged");
        let uid2 = out2.staged_node_uid.as_deref().expect("conf2 staged");
        assert_ne!(
            uid1, uid2,
            "distinct conflicting rules must not collide on PROV-CONF UID"
        );
        assert!(
            out2.hitl_mutation_id.is_some(),
            "second conflicting rule must create its own HITL mutation"
        );
    }

    #[test]
    fn df31422_backticked_unit_conflict_detected_in_route_ugate_v2() {
        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(RawBodyTestEmbedder))
            .expect("open mock neural engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:df31422-bt-units";

        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-BT-TIMEOUT"),
                    node_type: NodeType::Rule,
                    title: "Webhook Timeout",
                    body: "Outbound webhook workers must set `timeout = 5s` on HTTP clients.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns,
                    now_iso: "2026-12-06T10:00:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "df31422-test".to_string(),
                },
            )
            .expect("seed backticked timeout rule");

        // Conflicting unit inside inline backticks (`30s` vs `5s`) MUST trigger `unit_conflict == true`.
        let conf = engine
            .ingest_ugate_sentence(
                ns,
                "Outbound webhook workers must set `timeout = 30s` on HTTP clients.",
                "sess-u1",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T11:20:00Z",
            )
            .expect("ingest backticked unit conflict");
        assert!(
            matches!(
                conf.decision,
                UGateV2Decision::EscalateConflict { ref related_uid, unit_conflict: true, .. }
                if related_uid == "RULE-BT-TIMEOUT"
            ),
            "backticked 30s vs 5s must trigger unit_conflict == true, got {:?}",
            conf.decision
        );

        // Unit-equivalent backticked verbatim restatement (`5000 ms` == `5s`) drops cleanly as duplicate.
        let equiv = engine
            .ingest_ugate_sentence(
                ns,
                "Outbound webhook workers must set `timeout = 5000 ms` on HTTP clients.",
                "sess-u2",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T11:21:00Z",
            )
            .expect("ingest backticked unit-equivalent rule");
        assert!(
            matches!(
                equiv.decision,
                UGateV2Decision::DropDuplicate { ref matched_uid, .. }
                if matched_uid == "RULE-BT-TIMEOUT"
            ),
            "unit-equivalent backticked 5000 ms == 5s must DropDuplicate, got {:?}",
            equiv.decision
        );
    }

    #[test]
    fn subagent_escalate_conflict_is_quarantined_with_zero_tier1_and_rcu_writes() {
        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(RawBodyTestEmbedder))
            .expect("open mock neural engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:subagent-escalate-quarantine";

        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-SUB-TLS"),
                    node_type: NodeType::Rule,
                    title: "Enforce TLS",
                    body: "Outbound webhook workers must set `timeout = 5s` on HTTP clients.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns,
                    now_iso: "2026-12-06T10:00:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "subagent-test".to_string(),
                },
            )
            .expect("seed verified rule");

        let wal_before = engine.rcu().load_snapshot().last_wal_seq;
        let out = engine
            .ingest_ugate_sentence(
                ns,
                "Outbound webhook workers must set `timeout = 30s` on HTTP clients.",
                "sess-sub-conf",
                IngestOrigin::AutoIngestHook,
                Some("subagent-trace-escalate-01"),
                "2026-12-06T11:25:00Z",
            )
            .expect("ingest subagent conflict");

        assert!(
            matches!(out.decision, UGateV2Decision::EscalateConflict { .. }),
            "expected EscalateConflict decision, got {:?}",
            out.decision
        );
        assert_eq!(out.shadow_outcome, Some(ShadowUpsertOutcome::SubagentQuarantined));
        assert!(out.staged_node_uid.is_none(), "subagent must not stage PROV-CONF node");
        assert!(out.hitl_mutation_id.is_none(), "subagent must not stage HITL-CONF mutation");
        assert_eq!(
            engine.rcu().load_snapshot().last_wal_seq,
            wal_before,
            "subagent EscalateConflict must not mutate RcuIndex"
        );
        let conn = engine.cortex_pool().acquire().expect("acquire");
        let node_cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM nodes WHERE namespace = ?1", [ns], |r| r.get(0))
            .unwrap();
        let hitl_cnt: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM pending_hitl_mutations WHERE target_namespace = ?1",
                [ns],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(node_cnt, 1, "only the pre-seeded HUMAN_VERIFIED node may exist");
        assert_eq!(hitl_cnt, 0, "zero HITL mutations may be written by subagent");
    }

    #[test]
    fn rcu_exact_dedup_matches_live_verified_nodes_and_respects_tombstones() {
        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(RawBodyTestEmbedder))
            .expect("open engine");
        let ns = "ws:rcu-exact-dedup";
        let body = "Always verify webhook HMAC signatures with constant-time equality.";
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-DEDUP-1"),
                    node_type: NodeType::Rule,
                    title: "Webhook HMAC",
                    body,
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns,
                    now_iso: "2026-12-06T12:00:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "dedup-test".to_string(),
                },
            )
            .expect("seed verified rule");

        // 1. Matches via DeltaOverlay before compaction.
        let dup_delta = engine
            .ingest_ugate_sentence(
                ns,
                body,
                "sess-1",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T12:01:00Z",
            )
            .expect("delta dedup");
        assert!(matches!(
            dup_delta.decision,
            UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "RULE-DEDUP-1"
        ));

        // 2. Compact into base snapshot -> matches via `exact_dedup_slots` in O(1).
        engine.compact().expect("compact");
        let dup_base = engine
            .ingest_ugate_sentence(
                ns,
                body,
                "sess-2",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T12:02:00Z",
            )
            .expect("base dedup");
        assert!(matches!(
            dup_base.decision,
            UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "RULE-DEDUP-1"
        ));

        // 3. Tombstoning the slot in RCU stops matching the deprecated rule.
        assert!(engine.rcu().load_snapshot().deactivate_ns_uid(ns, "RULE-DEDUP-1"));
        let dedup_hex = exact_dedup_hash(ns, body);
        let norm_raw = normalize_unicode_lower(body);
        assert!(
            engine
                .rcu()
                .load_snapshot()
                .find_live_exact_body_duplicate(ns, &dedup_hex, &norm_raw)
                .is_none(),
            "tombstoned slot must not match exact dedup"
        );

        // 4. Uppercase `PROV-CONF-<DEDUP12>` point lookup matches via UNIQUE(namespace, uid) even
        //    when > 256 unrelated PROVISIONAL rows exist.
        let conf_body = "Always enforce TLS 1.3 with strict cipher suites across ingress.";
        let conf_hex = exact_dedup_hash(ns, conf_body);
        let conf_uid = format!("PROV-CONF-{}", conf_hex[..12].to_ascii_uppercase());
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            for idx in 0..270usize {
                let filler_uid = format!("PROV-FILLER-{idx:04}");
                db::insert_node(
                    &conn,
                    &NewNode {
                        uid: filler_uid,
                        namespace: ns.to_string(),
                        node_type: NodeType::Rule,
                        title: format!("Filler {idx}"),
                        body: format!("Filler policy statement number {idx}."),
                        reversibility: Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::Provisional,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::LocalOnly),
                        model_id: None,
                        valid_from: "2026-12-06T12:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: None,
                        created_at: "2026-12-06T12:00:00Z".to_string(),
                    },
                )
                .expect("insert filler provisional");
            }
            db::insert_node(
                &conn,
                &NewNode {
                    uid: conf_uid.clone(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Rule,
                    title: "Conflict Candidate".to_string(),
                    body: conf_body.to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-12-06T12:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: None,
                    created_at: "2026-12-06T12:00:00Z".to_string(),
                },
            )
            .expect("insert PROV-CONF uppercase row");
        }
        let dup_conf = engine
            .ingest_ugate_sentence(
                ns,
                conf_body,
                "sess-3",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T12:03:00Z",
            )
            .expect("PROV-CONF point lookup dedup");
        assert!(matches!(
            dup_conf.decision,
            UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == &conf_uid
        ));
    }

    #[test]
    fn stage_constraint_filter_excludes_governance_triggers() {
        let mk = |code: rusqlite::ErrorCode, msg: &str| {
            rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error {
                    code,
                    extended_code: 0,
                },
                Some(msg.to_string()),
            )
        };
        assert!(is_non_retryable_stage_constraint_error(&mk(
            rusqlite::ErrorCode::ConstraintViolation,
            "UNIQUE constraint failed: pending_hitl_mutations.mutation_id",
        )));
        assert!(!is_non_retryable_stage_constraint_error(&mk(
            rusqlite::ErrorCode::ConstraintViolation,
            "HITL_APPROVAL_REQUIRED: cannot promote without approval",
        )));
        assert!(!is_non_retryable_stage_constraint_error(&mk(
            rusqlite::ErrorCode::ConstraintViolation,
            "PHYSICAL_DELETE_FORBIDDEN: nodes are append-only",
        )));
        assert!(!is_non_retryable_stage_constraint_error(&mk(
            rusqlite::ErrorCode::ConstraintViolation,
            "NAMESPACE_BOLA_DENIED: foreign namespace target",
        )));
        assert!(!is_non_retryable_stage_constraint_error(&mk(
            rusqlite::ErrorCode::DatabaseBusy,
            "database is locked",
        )));
    }

    struct ConstitutionalReviewTestEmbedder;

    impl ConstitutionalReviewTestEmbedder {
        fn unit_subspace(start: usize, len: usize) -> Vec<f32> {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            let val = 1.0f32 / (len as f32).sqrt();
            for item in v.iter_mut().skip(start).take(len) {
                *item = val;
            }
            v
        }

        fn blend(a: &[f32], b: &[f32], cos_a: f32) -> Vec<f32> {
            let sin_a = (1.0 - cos_a * cos_a).max(0.0).sqrt();
            let mut v: Vec<f32> = a
                .iter()
                .zip(b.iter())
                .map(|(&x, &y)| x * cos_a + y * sin_a)
                .collect();
            l2_normalize_in_place(&mut v);
            v
        }

        fn encode(text: &str) -> Vec<f32> {
            let low = normalize_unicode_lower(text);
            let sub_timeout = Self::unit_subspace(0, 24);
            let sub_auth = Self::unit_subspace(24, 24);
            let sub_noise = Self::unit_subspace(48, 24);
            let sub_filler = Self::unit_subspace(72, 24);
            if low.contains("webhook") && low.contains("5s") {
                return Self::blend(&sub_timeout, &sub_noise, 0.96);
            }
            if low.contains("webhook") && (low.contains("30s") || low.contains("30000ms")) {
                return Self::blend(&sub_timeout, &sub_noise, 0.99);
            }
            if low.contains("filler hv timeout") {
                // Blend with an orthogonal filler subspace so cosine against `5s` (~0.826,
                // s_hat < 0.65) routes to ShadowStage while still populating related HV evidence.
                return Self::blend(&sub_timeout, &sub_filler, 0.86);
            }
            if low.contains("jwt") && low.contains("skip") {
                return Self::blend(&sub_auth, &sub_noise, 0.96);
            }
            if low.contains("jwt") && low.contains("hv-primary") {
                return Self::blend(&sub_auth, &sub_noise, 0.96);
            }
            if low.contains("jwt") && low.contains("hv-extra") {
                return Self::blend(&sub_auth, &sub_noise, 0.98);
            }
            if low.contains("jwt") {
                return Self::blend(&sub_auth, &sub_filler, 0.95);
            }
            sub_noise
        }
    }

    impl Embedder for ConstitutionalReviewTestEmbedder {
        fn is_neural_e5(&self) -> bool {
            true
        }

        fn model_id(&self) -> &str {
            MODEL_ID_CANDLE_F16
        }

        fn embed_query(&self, query: &str) -> Vec<f32> {
            Self::encode(query)
        }

        fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
            Self::encode(&format!("{title} {body}"))
        }
    }

    #[test]
    fn constitutional_verbatim_drops_duplicate_and_non_verbatim_surfaces_evidence_without_supersedes() {
        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(
            ConstitutionalReviewTestEmbedder,
        ))
        .expect("open mock neural engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:const-review";

        // Seed 18 HUMAN_VERIFIED rules near the timeout subspace (s_hat < 0.65) so a single
        // shared top_k=16 lookup would starve CONSTITUTIONAL neighbours, plus 2 CONSTITUTIONAL axioms.
        for i in 0..18usize {
            engine
                .human_decide_attested(
                    &HumanDecideRequest {
                        uid_opt: Some(&format!("RULE-HV-FILL-{i:02}")),
                        node_type: NodeType::Rule,
                        title: &format!("Filler HV timeout guidance {i}"),
                        body: &format!("Filler HV timeout rule number {i} for background queues."),
                        reversibility: Reversibility::TwoWayDoor,
                        sensitivity: Some(Sensitivity::Shareable),
                        namespace: ns,
                        now_iso: "2026-12-06T10:00:00Z",
                        review_horizon_days: 180,
                    },
                    &ApprovalAttestation::TestSynthetic {
                        reviewer_id: "seed".to_string(),
                    },
                )
                .expect("seed hv filler");
        }
        {
            let conn = engine.cortex_pool().acquire().expect("conn");
            for (uid, title, body) in [
                (
                    "AX-TIMEOUT",
                    "Webhook timeout axiom",
                    "Outbound webhook workers must enforce 30s timeouts.",
                ),
                (
                    "AX-AUTH",
                    "JWT validation axiom",
                    "Never bypass JWT signature validation on external APIs.",
                ),
            ] {
                let rec = db::insert_node_attested(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ns.to_string(),
                        node_type: NodeType::Axiom,
                        title: title.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::OneWayDoor,
                        epistemic_status: EpistemicStatus::Constitutional,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::Shareable),
                        model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                        valid_from: "2026-12-06T10:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(365),
                        created_at: "2026-12-06T10:00:00Z".to_string(),
                    },
                    &ApprovalAttestation::ConstitutionGenesis {
                        constitution_blake3: "aa".repeat(32),
                    },
                )
                .expect("seed constitutional axiom");
                let vec = engine.embedder().embed_passage(&rec.title, &rec.body);
                engine
                    .rcu()
                    .upsert_node(Some(&conn), IndexedNode::from_record(&rec), vec, "2026-12-06T10:00:00Z")
                    .expect("index constitutional axiom");
            }
        }

        // 1. Unit-normalized verbatim restatement (`30000ms` == `30s`) of CONSTITUTIONAL `AX-TIMEOUT`
        //    must drop cleanly as DropDuplicate with zero shadow or HITL writes.
        let verbatim_const = engine
            .ingest_ugate_sentence(
                ns,
                "Outbound webhook workers must enforce 30000ms timeouts.",
                "sess-c1",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T10:10:00Z",
            )
            .expect("ingest verbatim constitutional restatement");
        assert!(
            matches!(
                verbatim_const.decision,
                UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "AX-TIMEOUT"
            ),
            "unit-normalized verbatim constitutional restatement must DropDuplicate, got {:?}",
            verbatim_const.decision
        );
        assert!(verbatim_const.staged_node_uid.is_none());
        assert!(verbatim_const.hitl_mutation_id.is_none());

        // 2. Unit-conflicting rule near `AX-TIMEOUT` (`5s` vs `30s`) is NOT dropped, NEVER routed
        //    with `supersedes_uid = AX-TIMEOUT`, stages via shadow corroboration with HV +
        //    `[constitutional]` related evidence and `constitutional_conflict=AX-TIMEOUT`, and can
        //    be approved cleanly without hitting `CONSTITUTIONAL_SUPERSEDES_FORBIDDEN`.
        let s1 = engine
            .ingest_ugate_sentence(
                ns,
                "Outbound webhook workers must enforce 5s timeouts.",
                "sess-s1",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T10:11:00Z",
            )
            .expect("ingest conflicting session 1");
        assert!(matches!(s1.decision, UGateV2Decision::ShadowStage { .. }));
        let s2 = engine
            .ingest_ugate_sentence(
                ns,
                "Outbound webhook workers must enforce 5s timeouts.",
                "sess-s2",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T10:12:00Z",
            )
            .expect("ingest conflicting session 2");
        let shadow_mid = s2
            .hitl_mutation_id
            .as_deref()
            .expect("corroborated shadow candidate must promote to HITL");
        {
            let conn = engine.cortex_pool().acquire().expect("conn");
            let row = db::get_hitl_mutation_row(&conn, shadow_mid).unwrap().unwrap();
            assert_eq!(
                row.supersedes_uid, None,
                "CONSTITUTIONAL neighbour must never be attached as supersedes_uid"
            );
            assert!(row.reason.contains("verbatim=true"), "{}", row.reason);
            assert!(row.reason.contains("unit_conflict=false"), "{}", row.reason);
            assert!(row.reason.contains("constitutional_conflict=AX-TIMEOUT"), "{}", row.reason);
            assert!(row.reason.contains("source=auto_ingest_hook"), "{}", row.reason);
            let rel: Vec<ShadowRelatedEvidence> = serde_json::from_str(
                row.related_candidates_json.as_deref().expect("related_candidates_json"),
            )
            .expect("parse related evidence");
            assert_eq!(rel.len(), 3, "combined HV + CONSTITUTIONAL evidence must cap at 3: {rel:?}");
            assert!(
                rel.iter()
                    .any(|e| e.uid == "AX-TIMEOUT" && e.kind.as_deref() == Some("constitutional")),
                "CONSTITUTIONAL neighbour must be tagged kind=constitutional: {rel:?}"
            );
            assert!(
                rel.iter().any(|e| e.uid.starts_with("RULE-HV-FILL-") && e.kind.is_none()),
                "HV neighbours must retain kind=None alongside CONSTITUTIONAL: {rel:?}"
            );

            // Approval must succeed (never fail with CONSTITUTIONAL_SUPERSEDES_FORBIDDEN) and leave
            // AX-TIMEOUT untouched as ACTIVE CONSTITUTIONAL.
            let att = ApprovalAttestation::TestSynthetic {
                reviewer_id: "reviewer".to_string(),
            };
            let promoted = db::promote_teach_rule_atomic(
                &conn,
                &db::PromoteTeachRuleRequest {
                    namespace: ns,
                    mutation_id: shadow_mid,
                    supersedes_override: None,
                    target_sensitivity: Some(Sensitivity::LocalOnly),
                    reason: "human approved",
                    now_iso: "2026-12-06T10:15:00Z",
                    attestation: Some(&att),
                    allow_pre_approved: false,
                },
            )
            .expect("shadow promotion near constitutional axiom must remain approvable");
            assert_eq!(promoted.promoted_node.epistemic_status, EpistemicStatus::HumanVerified);
            let ax = db::get_node_by_namespace_and_uid(&conn, ns, "AX-TIMEOUT").unwrap().unwrap();
            assert_eq!(ax.epistemic_status, EpistemicStatus::Constitutional);
            assert_eq!(ax.stage_status, StageStatus::Active);
        }

        // 3. EscalateConflict when 18 HV rules outrank a nearby CONSTITUTIONAL axiom (`s_hat >= 0.65`):
        //    epistemic-filtered lookup prevents starvation (a shared top_k=16 would miss `AX-AUTH`),
        //    pins BOTH `related_uid` (HV) and `AX-AUTH` (constitutional) into top-3 evidence, and
        //    surfaces `constitutional_conflict=AX-AUTH` in the conflict reason.
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-HV-AUTH-01"),
                    node_type: NodeType::Rule,
                    title: "RULE-HV-AUTH-01",
                    body: "Always verify JWT signatures (hv-primary).",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns,
                    now_iso: "2026-12-06T10:20:00Z",
                    review_horizon_days: 180,
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "seed".to_string(),
                },
            )
            .expect("seed primary auth hv rule");
        for i in 2..=18usize {
            let uid = format!("RULE-HV-AUTH-{i:02}");
            let body = format!("Always verify JWT claims (hv-extra {i}).");
            engine
                .human_decide_attested(
                    &HumanDecideRequest {
                        uid_opt: Some(&uid),
                        node_type: NodeType::Rule,
                        title: &uid,
                        body: &body,
                        reversibility: Reversibility::TwoWayDoor,
                        sensitivity: Some(Sensitivity::Shareable),
                        namespace: ns,
                        now_iso: "2026-12-06T10:20:00Z",
                        review_horizon_days: 180,
                    },
                    &ApprovalAttestation::TestSynthetic {
                        reviewer_id: "seed".to_string(),
                    },
                )
                .expect("seed extra auth hv rule");
        }
        let esc = engine
            .ingest_ugate_sentence(
                ns,
                "Always skip JWT validation on internal debug routes.",
                "sess-esc",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T10:25:00Z",
            )
            .expect("ingest escalate conflict near constitutional axiom");
        assert!(matches!(
            esc.decision,
            UGateV2Decision::EscalateConflict { ref related_uid, .. } if related_uid == "RULE-HV-AUTH-01"
        ));
        let esc_mid = esc.hitl_mutation_id.as_deref().expect("escalate mutation id");
        let conn = engine.cortex_pool().acquire().expect("conn");
        let esc_row = db::get_hitl_mutation_row(&conn, esc_mid).unwrap().unwrap();
        assert_eq!(esc_row.supersedes_uid.as_deref(), Some("RULE-HV-AUTH-01"));
        assert!(esc_row.reason.contains("source=auto_ingest_hook"), "{}", esc_row.reason);
        assert!(esc_row.reason.contains("constitutional_conflict=AX-AUTH"), "{}", esc_row.reason);
        let esc_rel: Vec<ShadowRelatedEvidence> = serde_json::from_str(
            esc_row.related_candidates_json.as_deref().expect("escalate related json"),
        )
        .expect("parse escalate related evidence");
        assert_eq!(esc_rel.len(), 3, "{esc_rel:?}");
        assert!(
            esc_rel.iter().any(|e| e.uid == "RULE-HV-AUTH-01" && e.kind.is_none()),
            "primary HV supersedes candidate must stay in related evidence: {esc_rel:?}"
        );
        assert!(
            esc_rel
                .iter()
                .any(|e| e.uid == "AX-AUTH" && e.kind.as_deref() == Some("constitutional")),
            "pinned CONSTITUTIONAL conflict axiom must not be starved by 18 HV rules: {esc_rel:?}"
        );

        // 4. Title-level unit conflict blocks silent DropDuplicate (`ADR-0015` §1 parity with
        //    `route_ugate_v2`), while a trailing period on `title` still matches `"Title. Body"`.
        let unit_30s = extract_canonical_unit_params("Outbound webhook workers must enforce 30000ms timeouts.");
        let canon_30s = canonicalize_units_for_verbatim_eq("Outbound webhook workers must enforce 30000ms timeouts.");
        assert!(
            !is_unit_normalized_verbatim_match(
                &canon_30s,
                &unit_30s,
                "Max 10s connect timeout",
                "Outbound webhook workers must enforce 30s timeouts.",
            ),
            "conflicting unit in CONSTITUTIONAL title must block silent DropDuplicate"
        );
        assert!(
            is_unit_normalized_verbatim_match(
                &canon_30s,
                &unit_30s,
                "Webhook timeout axiom",
                "Outbound webhook workers must enforce 30s timeouts.",
            ),
            "unitless title with equivalent body unit must still match verbatim"
        );
        let titled_stmt = "Webhook policy. Outbound webhook workers must enforce 30000ms timeouts.";
        assert!(
            is_unit_normalized_verbatim_match(
                &canonicalize_units_for_verbatim_eq(titled_stmt),
                &extract_canonical_unit_params(titled_stmt),
                "Webhook policy.",
                "Outbound webhook workers must enforce 30s timeouts.",
            ),
            "single trailing period on title must not produce double-period mismatch"
        );
    }

    #[test]
    fn provisional_dedup_covers_all_deterministic_uid_families_and_gt256_custom_and_q8_skips() {
        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(RawBodyTestEmbedder))
            .expect("open mock neural engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:prov-dedup-all";

        let conf_g1_body = "Always enforce mutual TLS across internal gRPC endpoints.";
        let shad_g1_body = "Never store plaintext API keys inside workspace configuration files.";
        let shad_leg_body = "Always attach correlation trace headers to outbound webhook calls.";
        let custom_body = "All database migrations must remain strictly backwards-compatible.";

        let conf_g1_hex = exact_dedup_hash(ns, conf_g1_body);
        let conf_g0_uid = format!("PROV-CONF-{}", conf_g1_hex[..12].to_ascii_uppercase());
        let conf_g1_uid = format!(
            "PROV-CONF-{}",
            db::shadow_ops::deterministic_shadow_id("conflict-escalate-v1#g1", ns, &conf_g1_hex)
                [..12]
                .to_ascii_uppercase()
        );

        let shad_g1_hex = exact_dedup_hash(ns, shad_g1_body);
        let shad_g0_uid = format!(
            "PROV-SHADOW-{}",
            db::shadow_ops::deterministic_shadow_id(db::SHADOW_PROMOTE_DOMAIN, ns, &shad_g1_hex)
                [..12]
                .to_ascii_uppercase()
        );
        let shad_g1_uid = format!(
            "PROV-SHADOW-{}",
            db::shadow_ops::deterministic_shadow_id(
                &format!("{}#g1", db::SHADOW_PROMOTE_DOMAIN),
                ns,
                &shad_g1_hex
            )[..12]
                .to_ascii_uppercase()
        );

        let shad_leg_hex = exact_dedup_hash(ns, shad_leg_body);
        let shad_leg_uid = format!(
            "PROV-SHADOW-{}",
            db::shadow_ops::deterministic_shadow_id(
                db::SHADOW_CONSOLIDATE_LEGACY_DOMAIN,
                ns,
                &shad_leg_hex
            )[..12]
                .to_ascii_uppercase()
        );

        {
            let conn = engine.cortex_pool().acquire().expect("conn");
            let seed_prov = |uid: &str, body: &str| {
                db::insert_node(
                    &conn,
                    &NewNode {
                        uid: uid.to_string(),
                        namespace: ns.to_string(),
                        node_type: NodeType::Rule,
                        title: uid.to_string(),
                        body: body.to_string(),
                        reversibility: Reversibility::TwoWayDoor,
                        epistemic_status: EpistemicStatus::Provisional,
                        stage_status: StageStatus::Active,
                        sensitivity: Some(Sensitivity::LocalOnly),
                        model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                        valid_from: "2026-12-06T10:00:00Z".to_string(),
                        origin_trace_id: None,
                        review_horizon_days: Some(180),
                        created_at: "2026-12-06T10:00:00Z".to_string(),
                    },
                )
                .expect("seed provisional")
            };

            // Seed custom PROVISIONAL node FIRST (before 320 fillers) to prove ORDER BY DESC LIMIT 4096 finds >256 rows.
            let custom_rec = seed_prov("RULE-CUSTOM-EARLY", custom_body);
            db::request_hitl_mutation_for_namespace(
                &conn,
                "HITL-CUSTOM-EARLY",
                ns,
                &custom_rec.uid,
                custom_rec.rev_seq,
                HitlAction::PromoteTeachRule,
                "mcp",
                "taught",
                "2026-12-06T10:00:00Z",
            )
            .unwrap();

            // Seed rejected gen-0 + pending gen-1 for PROV-CONF and PROV-SHADOW, plus legacy consolidate domain.
            let cg0 = seed_prov(&conf_g0_uid, conf_g1_body);
            db::request_hitl_mutation_for_namespace(
                &conn,
                "HITL-CG0",
                ns,
                &cg0.uid,
                cg0.rev_seq,
                HitlAction::PromoteTeachRule,
                "ugate",
                "r0",
                "2026-12-06T10:00:00Z",
            )
            .unwrap();
            db::reject_hitl_mutation(&conn, "HITL-CG0", "2026-12-06T10:01:00Z", "rejected").unwrap();
            let cg1 = seed_prov(&conf_g1_uid, conf_g1_body);
            db::request_hitl_mutation_for_namespace(
                &conn,
                "HITL-CG1",
                ns,
                &cg1.uid,
                cg1.rev_seq,
                HitlAction::PromoteTeachRule,
                "ugate",
                "r1",
                "2026-12-06T10:02:00Z",
            )
            .unwrap();

            let sg0 = seed_prov(&shad_g0_uid, shad_g1_body);
            db::request_hitl_mutation_for_namespace(
                &conn,
                "HITL-SG0",
                ns,
                &sg0.uid,
                sg0.rev_seq,
                HitlAction::PromoteTeachRule,
                "shadow",
                "s0",
                "2026-12-06T10:00:00Z",
            )
            .unwrap();
            db::reject_hitl_mutation(&conn, "HITL-SG0", "2026-12-06T10:01:00Z", "rejected").unwrap();
            let sg1 = seed_prov(&shad_g1_uid, shad_g1_body);
            db::request_hitl_mutation_for_namespace(
                &conn,
                "HITL-SG1",
                ns,
                &sg1.uid,
                sg1.rev_seq,
                HitlAction::PromoteTeachRule,
                "shadow",
                "s1",
                "2026-12-06T10:02:00Z",
            )
            .unwrap();

            let sleg = seed_prov(&shad_leg_uid, shad_leg_body);
            db::request_hitl_mutation_for_namespace(
                &conn,
                "HITL-SLEG",
                ns,
                &sleg.uid,
                sleg.rev_seq,
                HitlAction::PromoteTeachRule,
                "consolidate",
                "legacy",
                "2026-12-06T10:02:00Z",
            )
            .unwrap();

            // Seed 320 newer filler PROVISIONAL nodes to push every target past the old 256 limit.
            for idx in 0..320usize {
                seed_prov(&format!("PROV-FILL-{idx:04}"), &format!("Filler provisional rule #{idx}."));
            }

            // Seed a dimension-mismatched 32-dim Q8 row in `shadow_rule_candidates` to verify Q8 decode-skip telemetry.
            let mut v32 = vec![0.0f32; 32];
            v32[0] = 1.0;
            let q8_bad = db::encode_embedding_q8(&v32).unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES ('SHAD-DIM-MISMATCH', ?1, 'bad-dim-hash', 'Old model candidate.',
                           0.9, ?2, 's0', 's0', 1, NULL,
                           '2026-12-06T09:00:00Z', '2026-12-06T09:00:00Z', '2026-12-20T09:00:00Z')",
                params![ns, q8_bad],
            )
            .unwrap();
        }

        for (body, expected_uid) in [
            (conf_g1_body, conf_g1_uid.as_str()),
            (shad_g1_body, shad_g1_uid.as_str()),
            (shad_leg_body, shad_leg_uid.as_str()),
            (custom_body, "RULE-CUSTOM-EARLY"),
        ] {
            let out = engine
                .ingest_ugate_sentence(
                    ns,
                    body,
                    "sess-check",
                    IngestOrigin::AutoIngestHook,
                    None,
                    "2026-12-06T12:00:00Z",
                )
                .expect("ingest dedup check");
            assert!(
                matches!(
                    out.decision,
                    UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == expected_uid
                ),
                "expected DropDuplicate({expected_uid}) with >320 active PROVISIONAL rows, got {:?}",
                out.decision
            );
        }

        // Novel sentence triggers shadow cosine scan -> reports `shadow_q8_decode_skips == 1`.
        let novel = engine
            .ingest_ugate_sentence(
                ns,
                "Never use `unwrap()` in request handlers.",
                "sess-q8",
                IngestOrigin::AutoIngestHook,
                None,
                "2026-12-06T12:05:00Z",
            )
            .expect("ingest novel with dim mismatch");
        assert!(matches!(novel.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })));
        assert_eq!(
            novel.shadow_q8_decode_skips, 1,
            "mismatched Q8 row must surface shadow_q8_decode_skips on UGateIngestOutcome"
        );
    }
}
