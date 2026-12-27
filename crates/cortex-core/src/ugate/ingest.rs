//! Passive U-Gate v2 ingestion methods on [`crate::CortexEngine`] (`ADR-0008`, `ADR-0009`,
//! `DF-314-22`): uses structural `cleaned` prose for prefilter gating, `DecisionHead` admission,
//! and Trojan-quote rejection while using control-char-sanitized raw display text (preserving
//! inline backticks and `"double quotes"` verbatim) for exact dedup, unit-conflict routing,
//! shadow/RCU matching after admission, and persistence into `nodes.title`, `nodes.body`, and
//! `shadow_rule_candidates.text`.

#![forbid(unsafe_code)]

use super::IngestOrigin;
use super::ingest_conflict::{
    DeferredConflictStage, commit_planned_conflicts, execute_single_conflict_stage,
    plan_deferred_conflicts_readonly,
};
use super::ingest_stage::{
    DeferredShadowStage, PROVISIONAL_DEDUP_SCAN_LIMIT, UGATE_MAX_SHADOW_INSERTS_PER_BLOCK,
    deterministic_provisional_dedup_uids, execute_shadow_stage_with_policy,
    merge_related_review_evidence,
};
use super::prefilter::{
    PrefilterOutcome, exact_dedup_hash, prefilter_prepared_sentence,
    prefilter_sentence_with_display, sanitize_ugate_display_text, split_raw_sentences_for_ingest,
};
use super::route::{
    UGATE_V2_CONFLICT_THRESHOLD, UGateCandidateMatch, UGateV2Decision,
    calibrate_embedder_similarity, route_ugate_v2,
};
use super::verbatim_match::{
    find_live_exact_body_duplicate_with_uid_affixes, is_unit_normalized_verbatim_match_for_uid,
};
use crate::db::shadow_ops::ShadowInsertPolicy;
use crate::db::shadow_ops::cooldown::shadow_cooldown_deferred_sqlite_err;
use crate::db::{self, ShadowUpsertOutcome, UGateIngestGuard};
use crate::rcu::IndexedNode;
use crate::schema::EpistemicStatus;
use crate::schema_v5;
use crate::util::normalize_unicode_lower;
use crate::{CortexEngine, UGateIngestOutcome};
use rusqlite::OptionalExtension;
use std::io;

enum PreparedIngestStep {
    Complete(UGateIngestOutcome),
    DeferredConflict(DeferredConflictStage),
    DeferredShadow(DeferredShadowStage),
}

impl CortexEngine {
    /// Sequential language-agnostic U-Gate v2 passive pipeline (`ADR-0008`, `ADR-0009`,
    /// `ADR-20261219-BF757B`, `ADR-20261219-DF5688`, `ADR-20261219-FAACBC`):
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
        self.ingest_ugate_sentence_with_guard(
            namespace,
            sentence,
            session_id,
            origin,
            origin_trace_id,
            now_iso,
            &UGateIngestGuard::default(),
        )
    }

    /// Same as [`Self::ingest_ugate_sentence`], propagating cooperative abort / foreground-yield /
    /// latency-deadline checks into out-of-lock neural semantic rejection scans.
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_ugate_sentence_with_guard(
        &self,
        namespace: &str,
        sentence: &str,
        session_id: &str,
        origin: IngestOrigin,
        origin_trace_id: Option<&str>,
        now_iso: &str,
        guard: &UGateIngestGuard<'_>,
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
            guard,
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
        guard: &UGateIngestGuard<'_>,
    ) -> rusqlite::Result<UGateIngestOutcome> {
        guard
            .check_or_yield()
            .map_err(shadow_cooldown_deferred_sqlite_err)?;
        match self.classify_or_stage_prepared_sentence(
            namespace,
            raw_display_initial,
            fallback_raw_on_drop,
            outcome,
            session_id,
            &origin,
            origin_trace_id,
            now_iso,
            guard,
            false,
        )? {
            PreparedIngestStep::Complete(oc) => Ok(oc),
            PreparedIngestStep::DeferredConflict(_) | PreparedIngestStep::DeferredShadow(_) => {
                unreachable!("defer_staging=false never returns deferred staging steps")
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn classify_or_stage_prepared_sentence(
        &self,
        namespace: &str,
        raw_display_initial: String,
        fallback_raw_on_drop: Option<&str>,
        outcome: PrefilterOutcome,
        session_id: &str,
        origin: &IngestOrigin,
        origin_trace_id: Option<&str>,
        now_iso: &str,
        guard: &UGateIngestGuard<'_>,
        defer_staging: bool,
    ) -> rusqlite::Result<PreparedIngestStep> {
        let drop_outcome = |s: String, decision: UGateV2Decision| {
            PreparedIngestStep::Complete(UGateIngestOutcome {
                sentence: s,
                decision,
                staged_node_uid: None,
                hitl_mutation_id: None,
                shadow_outcome: None,
                stage_error: None,
                conflict_suppression: None,
                shadow_q8_decode_skips: 0,
            })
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
        let (eff_sess, is_verified_sess) = origin.resolve_effective_shadow_session(session_id);
        let dedup_hex = exact_dedup_hash(namespace, &raw_display);
        let norm_raw = normalize_unicode_lower(&raw_display);
        // O(1) exact dedup across all live `HUMAN_VERIFIED` / `CONSTITUTIONAL` nodes via RCU
        // snapshot + bounded `DeltaOverlay` (zero full-table SQLite scan), including authorized
        // leading `[UID]:` and trailing `(UID)`/`[UID]`/`（UID）` citations.
        let live_snap = self.rcu.load_snapshot();
        if let Some(matched_uid) = find_live_exact_body_duplicate_with_uid_affixes(
            &live_snap,
            namespace,
            &raw_display,
            &dedup_hex,
            &norm_raw,
        ) {
            return Ok(drop_outcome(
                raw_display,
                UGateV2Decision::DropDuplicate {
                    matched_uid,
                    s_hat: 1.0,
                },
            ));
        }
        drop(live_snap);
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
            let shadow_dup: Option<(String, String, String, Option<String>)> =
                rusqlite::OptionalExtension::optional(conn.query_row(
                    "SELECT candidate_id, first_session_id, last_session_id, promoted_mutation_id
                     FROM shadow_rule_candidates
                     WHERE namespace = ?1 AND dedup_hash = ?2 AND expires_at > ?3",
                    rusqlite::params![namespace, &dedup_hex, &canon_now],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                ))?;
            if let Some((cand_id, first_sess, last_sess, promoted_mid)) = shadow_dup {
                let suppress = match promoted_mid.as_deref() {
                    Some(mid) => db::is_shadow_promotion_live(&conn, namespace, mid)?,
                    None => {
                        !is_verified_sess
                            || (!super::is_unverified_shadow_session_id(&first_sess)
                                && (first_sess == eff_sess || last_sess == eff_sess))
                    }
                };
                if suppress {
                    return Ok(drop_outcome(
                        raw_display,
                        UGateV2Decision::DropDuplicate {
                            matched_uid: cand_id,
                            s_hat: 1.0,
                        },
                    ));
                }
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
        // Query HUMAN_VERIFIED RuleLike (top 5), HUMAN_VERIFIED DecisionProtected (top 3), and
        // CONSTITUTIONAL (top 3) independently so multi-KB Decision ADRs can never crowd out
        // standing-rule conflict candidates or leak verbatim restatements into ShadowStage.
        let top_hv_rules: Vec<(IndexedNode, f32)> = snap.search_cosine_top_k_by_epistemic_and_type(
            &match_qvec,
            namespace,
            "strictly_local",
            EpistemicStatus::HumanVerified,
            crate::rcu::NodeTypeFilter::RuleLike,
            5,
        );
        let top_hv_decisions: Vec<(IndexedNode, f32)> =
            snap.search_cosine_top_k_by_epistemic_and_type(
                &match_qvec,
                namespace,
                "strictly_local",
                EpistemicStatus::HumanVerified,
                crate::rcu::NodeTypeFilter::DecisionProtected,
                3,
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
        // `route_ugate_v2`'s `EscalateConflict` + `supersedes_uid` path.
        let mut constitutional_conflict_uid: Option<&str> = None;
        for (node, raw_cos) in &top_const {
            let s_hat = calibrate_embedder_similarity(*raw_cos, floor);
            if s_hat < UGATE_V2_CONFLICT_THRESHOLD {
                continue;
            }
            if is_unit_normalized_verbatim_match_for_uid(
                &raw_display,
                &node.uid,
                &node.title,
                &node.body,
                node.node_type != crate::schema::NodeType::Decision,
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
        // Drop unit-normalized verbatim restatements of active Decision ADRs and HV Axioms as
        // DropDuplicate without ever passing them into `route_ugate_v2` or `supersedes_uid`.
        // Constituent-sentence matching stays disabled for `NodeType::Decision` ADRs so prose
        // sections (such as context or rejected alternatives) are never matched sentence-wise.
        for (node, raw_cos) in &top_hv_decisions {
            let s_hat = calibrate_embedder_similarity(*raw_cos, floor);
            if s_hat < UGATE_V2_CONFLICT_THRESHOLD {
                continue;
            }
            if is_unit_normalized_verbatim_match_for_uid(
                &raw_display,
                &node.uid,
                &node.title,
                &node.body,
                node.node_type != crate::schema::NodeType::Decision,
            ) {
                return Ok(drop_outcome(
                    raw_display,
                    UGateV2Decision::DropDuplicate {
                        matched_uid: node.uid.clone(),
                        s_hat,
                    },
                ));
            }
        }
        let candidates: Vec<UGateCandidateMatch> = top_hv_rules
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
        let normalized_origin_trace = origin_trace_id.map(str::trim).filter(|s| !s.is_empty());
        let is_subagent = normalized_origin_trace.is_some();
        let (staged_node_uid, hitl_mutation_id, mut shadow_outcome, stage_error, shadow_q8_decode_skips) =
            (None, None, None, None, 0usize);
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
                        &top_hv_rules,
                        &top_const,
                        Some(related_uid.as_str()),
                        constitutional_conflict_uid,
                        schema_v5::MAX_RELATED_RULE_CANDIDATES,
                    );
                    let const_flag = constitutional_conflict_uid
                        .map(db::shadow_ops::sanitize_reason_flag_value)
                        .filter(|s| !s.is_empty())
                        .map(|uid| format!(", constitutional_conflict={uid}"))
                        .unwrap_or_default();
                    let base_reason = format!(
                        "U-Gate v2 EscalateConflict vs {related_uid} (s_hat={s_hat:.3}, unit_conflict={unit_conflict}, rule_score={rule_score:.3}, source={}{const_flag})",
                        origin.as_str()
                    );
                    let task = DeferredConflictStage {
                        raw_display,
                        dedup_hex,
                        related_uid: related_uid.clone(),
                        s_hat: *s_hat,
                        unit_conflict: *unit_conflict,
                        rule_score: *rule_score,
                        match_qvec,
                        related_top3,
                        base_reason,
                    };
                    if defer_staging {
                        return Ok(PreparedIngestStep::DeferredConflict(task));
                    }
                    let oc = execute_single_conflict_stage(
                        self,
                        task,
                        namespace,
                        normalized_origin_trace,
                        now_iso,
                        &canon_now,
                        guard,
                    )?;
                    return Ok(PreparedIngestStep::Complete(oc));
                }
            }
            UGateV2Decision::ShadowStage { rule_score } => {
                let task = DeferredShadowStage {
                    raw_display,
                    dedup_hex,
                    rule_score: *rule_score,
                    match_qvec,
                };
                if defer_staging {
                    return Ok(PreparedIngestStep::DeferredShadow(task));
                }
                let oc = execute_shadow_stage_with_policy(
                    self,
                    task,
                    namespace,
                    &eff_sess,
                    is_subagent,
                    origin,
                    normalized_origin_trace,
                    now_iso,
                    ShadowInsertPolicy::AllowNovelInsert,
                )?;
                return Ok(PreparedIngestStep::Complete(oc));
            }
        }
        Ok(PreparedIngestStep::Complete(UGateIngestOutcome {
            sentence: raw_display,
            decision,
            staged_node_uid,
            hitl_mutation_id,
            shadow_outcome,
            stage_error,
            conflict_suppression: None,
            shadow_q8_decode_skips,
        }))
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
        self.ingest_ugate_text_block_with_guard(
            namespace,
            raw_block,
            session_id,
            origin,
            origin_trace_id,
            now_iso,
            &UGateIngestGuard::default(),
        )
    }

    /// Same as [`Self::ingest_ugate_text_block`], propagating cooperative abort / foreground-yield /
    /// latency-deadline checks into out-of-lock neural semantic rejection scans, capping novel
    /// shadow insertions per block to [`UGATE_MAX_SHADOW_INSERTS_PER_BLOCK`] highest-scoring
    /// candidates while still corroborating existing shadow rows, and enforcing a deterministic
    /// score-ranked zero-partial-write conflict escalation cap
    /// (`UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK`).
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_ugate_text_block_with_guard(
        &self,
        namespace: &str,
        raw_block: &str,
        session_id: &str,
        origin: IngestOrigin,
        origin_trace_id: Option<&str>,
        now_iso: &str,
        guard: &UGateIngestGuard<'_>,
    ) -> rusqlite::Result<Vec<UGateIngestOutcome>> {
        guard
            .check_or_yield()
            .map_err(shadow_cooldown_deferred_sqlite_err)?;
        let prepared: Vec<(String, PrefilterOutcome)> = split_raw_sentences_for_ingest(raw_block)
            .into_iter()
            .map(|(raw_display, cleaned)| (raw_display, prefilter_prepared_sentence(cleaned)))
            .collect();
        let surviving = prepared
            .iter()
            .filter(|(_, out)| matches!(out, PrefilterOutcome::Pass { .. }))
            .count();
        if surviving <= 1 {
            return prepared
                .into_iter()
                .map(|(raw_display, outcome)| {
                    self.ingest_prepared_ugate_sentence(
                        namespace,
                        raw_display,
                        None,
                        outcome,
                        session_id,
                        origin.clone(),
                        origin_trace_id,
                        now_iso,
                        guard,
                    )
                })
                .collect();
        }

        let mut outcomes: Vec<Option<UGateIngestOutcome>> = vec![None; prepared.len()];
        let mut deferred_conflicts: Vec<(usize, DeferredConflictStage)> = Vec::new();
        let mut deferred_shadows: Vec<(usize, DeferredShadowStage)> = Vec::new();
        for (idx, (raw_display, outcome)) in prepared.into_iter().enumerate() {
            guard
                .check_or_yield()
                .map_err(shadow_cooldown_deferred_sqlite_err)?;
            match self.classify_or_stage_prepared_sentence(
                namespace,
                raw_display,
                None,
                outcome,
                session_id,
                &origin,
                origin_trace_id,
                now_iso,
                guard,
                true,
            )? {
                PreparedIngestStep::Complete(oc) => outcomes[idx] = Some(oc),
                PreparedIngestStep::DeferredConflict(task) => deferred_conflicts.push((idx, task)),
                PreparedIngestStep::DeferredShadow(task) => deferred_shadows.push((idx, task)),
            }
        }

        if !deferred_conflicts.is_empty() || !deferred_shadows.is_empty() {
            let canon_now = db::canonicalize_shadow_utc_iso(now_iso)?;
            let normalized_origin_trace = origin_trace_id.map(str::trim).filter(|s| !s.is_empty());
            let planned_conflicts = plan_deferred_conflicts_readonly(
                self,
                deferred_conflicts,
                &mut outcomes,
                namespace,
                now_iso,
                guard,
            )?;

            if !deferred_shadows.is_empty() {
                deferred_shadows.sort_by(|a, b| {
                    b.1.rule_score
                        .total_cmp(&a.1.rule_score)
                        .then_with(|| a.0.cmp(&b.0))
                });
                let (eff_sess, _is_verified_sess) =
                    origin.resolve_effective_shadow_session(session_id);
                let is_subagent = normalized_origin_trace.is_some();
                let mut novel_inserts = 0usize;
                for (idx, task) in deferred_shadows {
                    guard
                        .check_or_yield()
                        .map_err(shadow_cooldown_deferred_sqlite_err)?;
                    let insert_policy = if novel_inserts < UGATE_MAX_SHADOW_INSERTS_PER_BLOCK {
                        ShadowInsertPolicy::AllowNovelInsert
                    } else {
                        ShadowInsertPolicy::CorroborateExistingOnly
                    };
                    let oc = execute_shadow_stage_with_policy(
                        self,
                        task,
                        namespace,
                        &eff_sess,
                        is_subagent,
                        &origin,
                        normalized_origin_trace,
                        now_iso,
                        insert_policy,
                    )?;
                    if matches!(
                        oc.shadow_outcome,
                        Some(
                            ShadowUpsertOutcome::Inserted { .. }
                                | ShadowUpsertOutcome::CorroboratedVariant { .. }
                        )
                    ) {
                        novel_inserts += 1;
                    }
                    outcomes[idx] = Some(oc);
                }
            }

            commit_planned_conflicts(
                self,
                planned_conflicts,
                &mut outcomes,
                namespace,
                normalized_origin_trace,
                now_iso,
                &canon_now,
                guard,
            )?;
        }

        Ok(outcomes
            .into_iter()
            .map(|oc| oc.expect("every sentence outcome populated"))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::super::ingest_stage::is_non_retryable_stage_constraint_error;
    use super::super::verbatim_match::is_unit_normalized_verbatim_match;
    use super::super::prefilter::prefilter_sentence;
    use super::super::units::{canonicalize_units_for_verbatim_eq, extract_canonical_unit_params};
    use super::*;
    use crate::db::{ApprovalAttestation, ShadowRelatedEvidence};
    use crate::exocortex::HumanDecideRequest;
    use crate::schema::{HitlAction, NewNode, NodeType, Reversibility, Sensitivity, StageStatus};
    use crate::tensor::{E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16, l2_normalize_in_place};
    use crate::ugate::DecisionHead;
    use rusqlite::params;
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
                IngestOrigin::Eval,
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

        // Session 2 corroboration stays buffer-only in Tier-2 (`0` passive Tier-1 mutations)
        // while preserving verbatim inline literals; explicit `stage_shadow_promotion` preserves them.
        let batch2 = engine
            .ingest_ugate_text_block(
                ns,
                expected_rule,
                "sess-2",
                IngestOrigin::Eval,
                None,
                "2026-12-06T10:05:00Z",
            )
            .expect("ingest raw block session 2");
        assert_eq!(batch2.len(), 1);
        assert!(batch2[0].staged_node_uid.is_none());
        assert!(batch2[0].hitl_mutation_id.is_none());
        assert!(matches!(
            batch2[0].shadow_outcome,
            Some(ShadowUpsertOutcome::Corroborated {
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            })
        ));

        let conn = engine.cortex_pool().acquire().expect("conn");
        let shadows = db::list_unpromoted_shadow_candidates(&conn, ns, "2026-12-06T10:06:00Z", 10)
            .expect("list unpromoted");
        assert_eq!(shadows.len(), 1);
        assert_eq!(shadows[0].hit_count, 2);
        let promoted_uid = match db::stage_shadow_promotion(
            &conn,
            &db::ShadowPromotionRequest {
                namespace: ns,
                dedup_hash: &shadows[0].dedup_hash,
                text: &shadows[0].text,
                model_id: "m1",
                actor: "cortex_consolidate_shadow",
                reason: "explicit stage",
                related_candidates_json: None,
                now_iso: "2026-12-06T10:07:00Z",
            },
        )
        .expect("explicit stage")
        {
            db::ShadowPromotionResult::Created { node_uid, .. } => node_uid,
            other => panic!("expected Created, got {other:?}"),
        };
        let node = db::get_node_by_namespace_and_uid(&conn, ns, &promoted_uid)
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
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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

        // Cross-session repeat of `rule_panic` corroborates ONLY `cid2`, never `cid1` (buffer-only).
        let r2_s2 = engine
            .ingest_ugate_sentence(
                ns,
                rule_panic,
                "sess-2",
                IngestOrigin::Eval,
                None,
                "2026-12-06T11:05:00Z",
            )
            .expect("ingest panic s2");
        assert!(matches!(
            r2_s2.shadow_outcome,
            Some(ShadowUpsertOutcome::Corroborated {
                ref candidate_id,
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            }) if candidate_id == &cid2
        ));
        assert!(r2_s2.staged_node_uid.is_none());
        assert!(r2_s2.hitl_mutation_id.is_none());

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
        let row2 = shadows
            .iter()
            .find(|r| r.candidate_id == cid2)
            .expect("cid2 present");
        assert_eq!(row2.text, rule_panic);
        assert_eq!(row2.hit_count, 2);
        assert!(row2.promoted_mutation_id.is_none());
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
                IngestOrigin::Eval,
                None,
                "2026-12-06T11:10:00Z",
            )
            .expect("ingest conf1");
        let out2 = engine
            .ingest_ugate_sentence(
                ns_conf,
                conf2,
                "sess-c",
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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
        //    to `EscalateConflict` with `supersedes_uid = AX-TIMEOUT`, stays buffer-only in Tier-2
        //    `shadow_rule_candidates` across sessions, and when explicitly staged via
        //    `stage_shadow_promotion` can be approved cleanly without hitting
        //    `CONSTITUTIONAL_SUPERSEDES_FORBIDDEN`.
        let s1 = engine
            .ingest_ugate_sentence(
                ns,
                "Outbound webhook workers must enforce 5s timeouts.",
                "sess-s1",
                IngestOrigin::Eval,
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
                IngestOrigin::Eval,
                None,
                "2026-12-06T10:12:00Z",
            )
            .expect("ingest conflicting session 2");
        assert!(matches!(s2.decision, UGateV2Decision::ShadowStage { .. }));
        assert!(s2.hitl_mutation_id.is_none());
        assert!(s2.staged_node_uid.is_none());
        let cid = match s2.shadow_outcome {
            Some(ShadowUpsertOutcome::Corroborated {
                ref candidate_id,
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            }) => candidate_id.clone(),
            other => panic!("expected buffer-only Corroborated hit_count=2, got {other:?}"),
        };
        {
            let conn = engine.cortex_pool().acquire().expect("conn");
            let shadow_row = db::get_shadow_candidate_by_namespace_and_id(&conn, ns, &cid)
                .unwrap()
                .expect("shadow row present");
            let shadow_mid = match db::stage_shadow_promotion(
                &conn,
                &db::ShadowPromotionRequest {
                    namespace: ns,
                    dedup_hash: &shadow_row.dedup_hash,
                    text: &shadow_row.text,
                    model_id: "m1",
                    actor: "cortex_consolidate_shadow",
                    reason: "explicit stage-shadow",
                    related_candidates_json: None,
                    now_iso: "2026-12-06T10:13:00Z",
                },
            )
            .unwrap()
            {
                db::ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                other => panic!("expected Created, got {other:?}"),
            };
            let row = db::get_hitl_mutation_row(&conn, &shadow_mid).unwrap().unwrap();
            assert_eq!(
                row.supersedes_uid, None,
                "CONSTITUTIONAL neighbour must never be attached as supersedes_uid"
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
                    mutation_id: &shadow_mid,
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
                IngestOrigin::Eval,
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
        assert!(esc_row.reason.contains("source=eval"), "{}", esc_row.reason);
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
                    IngestOrigin::Eval,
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
                IngestOrigin::Eval,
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

    #[test]
    fn verified_transcript_precedence_cli_text_spoofing_and_non_live_shadow_dup_recycling() {
        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(RawBodyTestEmbedder))
            .expect("open mock neural engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:ingest-provenance";
        let rule = "Never use `unwrap()` in production code.";

        // 1. Spoofing distinct caller `--conversation-id` strings under `IngestOrigin::CliText`
        // inserts once under the unverified sentinel and NEVER increments or promotes.
        let c1 = engine
            .ingest_ugate_sentence(
                ns,
                rule,
                "forged-conv-1",
                IngestOrigin::CliText,
                None,
                "2026-12-06T10:00:00Z",
            )
            .expect("cli_text 1");
        assert!(matches!(
            c1.shadow_outcome,
            Some(ShadowUpsertOutcome::Inserted { .. })
        ));
        let c2 = engine
            .ingest_ugate_sentence(
                ns,
                rule,
                "forged-conv-2",
                IngestOrigin::CliText,
                None,
                "2026-12-06T10:01:00Z",
            )
            .expect("cli_text 2");
        assert!(
            matches!(c2.decision, UGateV2Decision::DropDuplicate { .. }),
            "unverified repeat must suppress via shadow_dup without promoting: {c2:?}"
        );
        assert!(c2.hitl_mutation_id.is_none());

        // 2. First `VerifiedTranscript` hit adopts the unverified row at `hit_count = 1` EVEN WHEN
        // caller `session_id` is a fallback placeholder (`"cli-ingest-session"`).
        let v1 = engine
            .ingest_ugate_sentence(
                ns,
                rule,
                "cli-ingest-session",
                IngestOrigin::VerifiedTranscript {
                    transcript_key: "vt:aaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                },
                None,
                "2026-12-06T10:05:00Z",
            )
            .expect("first verified transcript adopts");
        assert!(
            matches!(
                v1.shadow_outcome,
                Some(ShadowUpsertOutcome::Corroborated { hit_count: 1, .. })
            ),
            "first verified hit must adopt at hit_count=1 despite fallback caller session_id: {v1:?}"
        );
        assert!(v1.hitl_mutation_id.is_none());

        // Repeating same verified transcript key suppresses pre-embed via `shadow_dup`.
        let v1_dup = engine
            .ingest_ugate_sentence(
                ns,
                rule,
                "different-caller-conv-id",
                IngestOrigin::VerifiedTranscript {
                    transcript_key: "vt:aaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                },
                None,
                "2026-12-06T10:06:00Z",
            )
            .expect("repeat verified key");
        assert!(matches!(
            v1_dup.decision,
            UGateV2Decision::DropDuplicate { .. }
        ));

        // 3. Second strictly distinct verified transcript key corroborates to `hit_count = 2`
        //    strictly in Tier-2 (`0` passive Tier-1 writes).
        let v2 = engine
            .ingest_ugate_sentence(
                ns,
                rule,
                "cli-ingest-session",
                IngestOrigin::VerifiedTranscript {
                    transcript_key: "vt:bbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
                },
                None,
                "2026-12-06T10:10:00Z",
            )
            .expect("second distinct verified key corroborates");
        let corrob_cid = match v2.shadow_outcome {
            Some(ShadowUpsertOutcome::Corroborated {
                candidate_id,
                hit_count: 2,
                already_promoted_mutation_id: None,
                ..
            }) => candidate_id,
            other => panic!("expected buffer-only Corroborated hit_count=2, got {other:?}"),
        };
        assert!(v2.hitl_mutation_id.is_none());

        // 4. Explicitly stage + reject the mutation so `promoted_mutation_id` becomes non-live;
        //    revisiting the exact rule from original session A MUST NOT short-circuit `shadow_dup`
        //    and MUST recycle cleanly.
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let row = db::get_shadow_candidate_by_namespace_and_id(&conn, ns, &corrob_cid)
                .unwrap()
                .unwrap();
            let mid = match db::stage_shadow_promotion(
                &conn,
                &db::ShadowPromotionRequest {
                    namespace: ns,
                    dedup_hash: &row.dedup_hash,
                    text: &row.text,
                    model_id: "m1",
                    actor: "cortex_consolidate_shadow",
                    reason: "explicit stage",
                    related_candidates_json: None,
                    now_iso: "2026-12-06T10:11:00Z",
                },
            )
            .unwrap()
            {
                db::ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                other => panic!("expected Created, got {other:?}"),
            };
            conn.execute(
                "UPDATE shadow_rule_candidates SET promoted_mutation_id = ?3
                 WHERE candidate_id = ?1 AND namespace = ?2",
                rusqlite::params![&corrob_cid, ns, &mid],
            )
            .unwrap();
            assert!(
                db::reject_hitl_mutation(&conn, &mid, "2026-12-06T10:15:00Z", "rejected").unwrap()
            );
        }
        let after_reject = engine
            .ingest_ugate_sentence(
                ns,
                rule,
                "cli-ingest-session",
                IngestOrigin::VerifiedTranscript {
                    transcript_key: "vt:aaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                },
                None,
                "2026-12-06T10:20:00Z",
            )
            .expect("revisit session A after rejection");
        assert!(
            matches!(
                after_reject.shadow_outcome,
                Some(ShadowUpsertOutcome::Inserted { .. })
            ),
            "non-live promoted row must bypass shadow_dup and recycle to hit_count=1: {after_reject:?}"
        );

        // 5. Pre-upgrade hybrid unpromoted row `(first = 'default-session', last = A)` MUST NOT
        // short-circuit `shadow_dup` for verified session A; it proceeds to adoption (`hit_count = 1`).
        let hybrid_rule = "Always validate signed webhook timestamps before parsing JSON.";
        let hybrid_hash = crate::ugate::exact_dedup_hash(ns, hybrid_rule);
        let hybrid_vec = engine.embedder().try_embed_query(hybrid_rule).unwrap();
        let hybrid_q8 = db::shadow_ops::encode_embedding_q8(&hybrid_vec).unwrap();
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            conn.execute(
                "INSERT INTO shadow_rule_candidates (
                     candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                     first_session_id, last_session_id, hit_count, promoted_mutation_id,
                     created_at, updated_at, expires_at
                 ) VALUES ('SHAD-HYBRID', ?1, ?2, ?3, 0.90, ?4,
                           'default-session', 'vt:aaaaaaaaaaaaaaaaaaaaaaaa', 2, NULL,
                           '2026-12-06T10:00:00Z', '2026-12-06T10:00:00Z', '2026-12-20T10:00:00Z')",
                rusqlite::params![ns, &hybrid_hash, hybrid_rule, &hybrid_q8],
            )
            .unwrap();
        }
        let adopted_hybrid = engine
            .ingest_ugate_sentence(
                ns,
                hybrid_rule,
                "cli-ingest-session",
                IngestOrigin::VerifiedTranscript {
                    transcript_key: "vt:aaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                },
                None,
                "2026-12-06T10:25:00Z",
            )
            .expect("adopt pre-upgrade hybrid unverified row");
        assert!(
            matches!(
                adopted_hybrid.shadow_outcome,
                Some(ShadowUpsertOutcome::Corroborated {
                    ref candidate_id,
                    hit_count: 1,
                    ..
                }) if candidate_id == "SHAD-HYBRID"
            ),
            "pre-upgrade hybrid row must bypass shadow_dup and adopt to hit_count=1: {adopted_hybrid:?}"
        );
    }

    #[test]
    fn decision_and_axiom_isolation_verbatim_drop_rule_like_conflict_and_promotion_time_adr_unit_evidence()
    {
        struct IsolationEmbedder;
        impl IsolationEmbedder {
            fn encode(text: &str) -> Vec<f32> {
                let low = normalize_unicode_lower(text);
                let sub_gw = RawBodyTestEmbedder::unit_subspace(0, 24);
                let sub_conv = RawBodyTestEmbedder::unit_subspace(24, 24);
                let sub_ax = RawBodyTestEmbedder::unit_subspace(48, 24);
                let sub_alt = RawBodyTestEmbedder::unit_subspace(72, 24);
                if low.contains("session cookies") {
                    return sub_conv;
                }
                if low.contains("payment api deadline") {
                    return RawBodyTestEmbedder::blend(&sub_gw, &sub_alt, 0.96);
                }
                if low.contains("checkout gateway") {
                    return sub_gw;
                }
                if low.contains("verify cryptographic") {
                    return sub_ax;
                }
                sub_alt
            }
        }
        impl Embedder for IsolationEmbedder {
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

        let engine = CortexEngine::open_in_memory_with_embedder(Arc::new(IsolationEmbedder))
            .expect("open isolation engine");
        engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        let ns = "ws:decision-isolation";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "isolation-test".to_string(),
        };

        // Seed active HUMAN_VERIFIED Decision ADR, HV Axiom, and RuleLike Convention.
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("ADR-GW-TIMEOUT"),
                    node_type: NodeType::Decision,
                    title: "Checkout Gateway Timeout Policy",
                    body: "Checkout gateway timeout must be 30 s across all retries.",
                    reversibility: Reversibility::OneWayDoor,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    namespace: ns,
                    now_iso: "2026-12-20T10:00:00Z",
                    review_horizon_days: 180,
                },
                &att,
            )
            .expect("seed decision");
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("AX-HV-CRYPTO"),
                    node_type: NodeType::Axiom,
                    title: "Cryptographic Verification",
                    body: "Always verify cryptographic signatures before executing remote payloads.",
                    reversibility: Reversibility::OneWayDoor,
                    sensitivity: Some(Sensitivity::Public),
                    namespace: ns,
                    now_iso: "2026-12-20T10:01:00Z",
                    review_horizon_days: 180,
                },
                &att,
            )
            .expect("seed hv axiom");
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("CONV-COOKIE-CACHE"),
                    node_type: NodeType::Convention,
                    title: "Cookie Store",
                    body: "Always store session cookies in Redis with 5 s timeout.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns,
                    now_iso: "2026-12-20T10:02:00Z",
                    review_horizon_days: 180,
                },
                &att,
            )
            .expect("seed convention");

        // Seed 2 additional verified RuleLike neighbours so 3 verified rules saturate
        // MAX_RELATED_RULE_CANDIDATES and prove adr_unit_conflict entries remain cap-exempt.
        for (uid, title, body) in [
            (
                "RULE-SAT-1",
                "Cookie TTL Guard",
                "Always expire session cookies on logout.",
            ),
            (
                "RULE-SAT-2",
                "Cookie Signing Guard",
                "Always sign session cookies with HMAC.",
            ),
        ] {
            engine
                .human_decide_attested(
                    &HumanDecideRequest {
                        uid_opt: Some(uid),
                        node_type: NodeType::Rule,
                        title,
                        body,
                        reversibility: Reversibility::TwoWayDoor,
                        sensitivity: Some(Sensitivity::Shareable),
                        namespace: ns,
                        now_iso: "2026-12-20T10:01:30Z",
                        review_horizon_days: 180,
                    },
                    &att,
                )
                .expect("seed sat rule");
        }

        // 1. Unit-equivalent verbatim, authorized `[ADR-GW-TIMEOUT]:` prefix, and `Title. Body`
        //    restatements of Decision ADR -> DropDuplicate (zero writes).
        for restatement in [
            "Checkout gateway timeout must be 30000 ms across all retries",
            "[ADR-GW-TIMEOUT]: Checkout gateway timeout must be 30 s across all retries.",
            "Checkout Gateway Timeout Policy. Checkout gateway timeout must be 30 s across all retries.",
        ] {
            let adr_dup = engine
                .ingest_ugate_sentence(
                    ns,
                    restatement,
                    "sess-iso-1",
                    IngestOrigin::Eval,
                    None,
                    "2026-12-20T10:03:00Z",
                )
                .expect("adr verbatim dup");
            assert!(
                matches!(
                    adr_dup.decision,
                    UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "ADR-GW-TIMEOUT"
                ),
                "verbatim Decision restatement `{restatement}` must DropDuplicate: {adr_dup:?}"
            );
        }

        // 2. Verbatim restatement of HV Axiom -> DropDuplicate (zero writes).
        let ax_dup = engine
            .ingest_ugate_sentence(
                ns,
                "Always verify cryptographic signatures before executing remote payloads",
                "sess-iso-1",
                IngestOrigin::Eval,
                None,
                "2026-12-20T10:03:30Z",
            )
            .expect("ax verbatim dup");
        assert!(
            matches!(
                ax_dup.decision,
                UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "AX-HV-CRYPTO"
            ),
            "verbatim HV Axiom restatement must DropDuplicate: {ax_dup:?}"
        );

        // 3. RuleLike Convention conflict still triggers EscalateConflict with supersedes_uid,
        //    and also attaches cap-exempt adr_unit_conflict without leaking ADR UID into reason!
        let conv_conf = engine
            .ingest_ugate_sentence(
                ns,
                "Always store session cookies in Memcached and set checkout gateway timeout to 10 s across all retries.",
                "sess-iso-1",
                IngestOrigin::Eval,
                None,
                "2026-12-20T10:04:00Z",
            )
            .expect("convention conflict");
        assert!(
            matches!(
                conv_conf.decision,
                UGateV2Decision::EscalateConflict { ref related_uid, .. } if related_uid == "CONV-COOKIE-CACHE"
            ),
            "RuleLike Convention must still trigger EscalateConflict: {conv_conf:?}"
        );
        let conv_mid = conv_conf.hitl_mutation_id.expect("conv mid");
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let row = db::get_hitl_mutation_row(&conn, &conv_mid).unwrap().unwrap();
            assert_eq!(row.supersedes_uid.as_deref(), Some("CONV-COOKIE-CACHE"));
            assert!(
                !row.reason.contains("ADR-GW-TIMEOUT") && !row.reason.contains("adr_unit_conflict="),
                "reason must not embed raw local_only ADR UIDs: {}",
                row.reason
            );
            let rel: Vec<ShadowRelatedEvidence> =
                serde_json::from_str(row.related_candidates_json.as_deref().unwrap()).unwrap();
            assert!(
                rel.iter().any(|e| {
                    e.uid == "ADR-GW-TIMEOUT" && e.kind.as_deref() == Some("adr_unit_conflict")
                }),
                "EscalateConflict must carry cap-exempt adr_unit_conflict evidence: {rel:?}"
            );
            assert_eq!(
                rel.iter().filter(|e| e.kind.is_none()).count(),
                3,
                "all 3 verified rule neighbours must remain alongside cap-exempt adr_unit_conflict: {rel:?}"
            );
        }

        // 4. Non-verbatim rewrite contradicting Decision ADR goes to ShadowStage (never
        //    EscalateConflict with supersedes_uid = ADR-*). Session 1 inserts into shadow buffer;
        //    then a second ADR is sealed between Session 1 and Session 2; Session 2 corroborates
        //    with a synonym Variant lacking "checkout gateway" tokens -> promotion-time scan
        //    scans BOTH matched.text and incoming_text and attaches BOTH ADRs cap-exempt!
        let s1 = engine
            .ingest_ugate_sentence(
                ns,
                "Always enforce checkout gateway timeout at 5 s across retries.",
                "sess-iso-s1",
                IngestOrigin::VerifiedTranscript {
                    transcript_key: "vt:iso-session-1".to_string(),
                },
                None,
                "2026-12-20T10:05:00Z",
            )
            .expect("shadow s1");
        assert!(
            matches!(s1.decision, UGateV2Decision::ShadowStage { .. }),
            "non-verbatim Decision overlap must route to ShadowStage, never EscalateConflict: {s1:?}"
        );
        assert!(matches!(s1.shadow_outcome, Some(ShadowUpsertOutcome::Inserted { .. })));

        // Seal two ADRs AFTER Session 1: one matching Session-1 `matched.text` ("checkout gateway
        // timeout") and one matching Session-2 `incoming_text` ("payment api deadline") so BOTH
        // sides of promotion-time dual-text scanning are non-vacuously verified.
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("ADR-LATE-GW"),
                    node_type: NodeType::Decision,
                    title: "Checkout Gateway Timeout Ceiling",
                    body: "## Decision\n\nCheckout gateway timeout must be 45 s across retries.\n",
                    reversibility: Reversibility::OneWayDoor,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    namespace: ns,
                    now_iso: "2026-12-20T10:06:00Z",
                    review_horizon_days: 180,
                },
                &att,
            )
            .expect("seed late gw adr");
        engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("ADR-PAY-DEADLINE"),
                    node_type: NodeType::Decision,
                    title: "Payment API Deadline Policy",
                    body: "## Decision\n\nPayment api deadline must be 60 s for client requests.\n",
                    reversibility: Reversibility::OneWayDoor,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    namespace: ns,
                    now_iso: "2026-12-20T10:06:30Z",
                    review_horizon_days: 180,
                },
                &att,
            )
            .expect("seed pay deadline adr");

        let s2 = engine
            .ingest_ugate_sentence(
                ns,
                "Always enforce payment api deadline at 5000 ms for client requests.",
                "sess-iso-s2",
                IngestOrigin::VerifiedTranscript {
                    transcript_key: "vt:iso-session-2".to_string(),
                },
                None,
                "2026-12-20T10:07:00Z",
            )
            .expect("shadow s2 variant");
        let primary_cid = match s2.shadow_outcome {
            Some(ShadowUpsertOutcome::CorroboratedVariant {
                ref primary_candidate_id,
                ..
            }) => primary_candidate_id.clone(),
            other => panic!("synonym variant must yield CorroboratedVariant in Session 2: {other:?}"),
        };
        assert!(s2.hitl_mutation_id.is_none());
        assert!(s2.staged_node_uid.is_none());
        {
            let conn = engine.cortex_pool().acquire().unwrap();
            let unpromoted =
                db::list_unpromoted_shadow_candidates(&conn, ns, "2026-12-20T10:08:00Z", 32)
                    .unwrap();
            let corrob_map = db::compute_shadow_corroboration_map(&unpromoted);
            let target = unpromoted
                .iter()
                .find(|r| r.candidate_id == primary_cid)
                .expect("primary candidate present");
            let siblings = &corrob_map[&primary_cid].variant_siblings;
            assert_eq!(corrob_map[&primary_cid].effective_hits, 2);
            let mut unit_texts = vec![target.text.as_str()];
            unit_texts.extend(siblings.iter().map(|s| s.text.as_str()));
            let adr_ev = crate::exocortex_teach::scan_active_adr_unit_conflicts_for_texts_in_sqlite(
                &conn,
                ns,
                &unit_texts,
            )
            .unwrap();
            let verified_neighbours: Vec<ShadowRelatedEvidence> = (1..=4usize)
                .map(|i| ShadowRelatedEvidence {
                    uid: format!("RULE-HV-FILL-{i}"),
                    title: format!("Verified Neighbour {i}"),
                    cosine: 0.80 - (i as f32) * 0.01,
                    kind: None,
                    mutation_id: None,
                })
                .collect();
            let rel_json = db::build_staged_shadow_evidence_json(
                &conn,
                &db::StagedShadowEvidenceInput {
                    namespace: ns,
                    target,
                    variant_siblings: siblings,
                    prior_lifecycle: None,
                    adr_unit_conflicts: &adr_ev,
                    related_verified: &verified_neighbours,
                    canon_now: "2026-12-20T10:08:00Z",
                },
            )
            .unwrap();
            let promo_mid = match db::stage_shadow_promotion(
                &conn,
                &db::ShadowPromotionRequest {
                    namespace: ns,
                    dedup_hash: &target.dedup_hash,
                    text: &target.text,
                    model_id: "m1",
                    actor: "cortex_consolidate_shadow",
                    reason: "explicit stage-shadow",
                    related_candidates_json: rel_json.as_deref(),
                    now_iso: "2026-12-20T10:08:00Z",
                },
            )
            .unwrap()
            {
                db::ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                other => panic!("expected Created, got {other:?}"),
            };
            let row = db::get_hitl_mutation_row(&conn, &promo_mid).unwrap().unwrap();
            assert!(
                row.supersedes_uid.is_none(),
                "shadow promotion must never set supersedes_uid to a Decision ADR: {:?}",
                row.supersedes_uid
            );
            assert!(
                !row.reason.contains("ADR-GW-TIMEOUT") && !row.reason.contains("ADR-LATE-GW"),
                "shadow promotion reason must not embed raw local_only ADR UIDs: {}",
                row.reason
            );
            let rel: Vec<ShadowRelatedEvidence> =
                serde_json::from_str(row.related_candidates_json.as_deref().unwrap()).unwrap();
            assert!(
                rel.iter().any(|e| {
                    e.uid == "ADR-GW-TIMEOUT" && e.kind.as_deref() == Some("adr_unit_conflict")
                }),
                "staging-time scan over target.text must surface ADR-GW-TIMEOUT: {rel:?}"
            );
            assert!(
                rel.iter().any(|e| {
                    e.uid == "ADR-LATE-GW" && e.kind.as_deref() == Some("adr_unit_conflict")
                }),
                "staging-time scan must also catch ADR-LATE-GW sealed between Session 1 and Session 2: {rel:?}"
            );
            assert!(
                rel.iter().any(|e| {
                    e.uid == "ADR-PAY-DEADLINE" && e.kind.as_deref() == Some("adr_unit_conflict")
                }),
                "promotion-time scan over Session-2 incoming_text must surface ADR-PAY-DEADLINE: {rel:?}"
            );
            assert_eq!(
                rel.iter().filter(|e| e.kind.is_none()).count(),
                3,
                "cap-exempt adr_unit_conflict entries must not evict MAX_RELATED_RULE_CANDIDATES=3 verified neighbours: {rel:?}"
            );
        }
    }

    #[test]
    fn stage5_trailing_uid_dedup_and_decision_constituent_isolation() {
        // 1. Stage-5 O(1) exact dedup drops period-terminated live rules cited with trailing
        //    `(UID).` / `(`UID`).` even when `is_neural_e5() == false` (0 neural passes).
        let det_engine = CortexEngine::open_in_memory().expect("open deterministic engine");
        let ns = "ws:stage5-trailing-uid";
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "stage5-test".to_string(),
        };
        det_engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-C77718D8B48C"),
                    node_type: NodeType::Rule,
                    title: "Branch Off Main",
                    body: "Never edit files or ADRs on main.",
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns,
                    now_iso: "2026-12-27T10:00:00Z",
                    review_horizon_days: 180,
                },
                &att,
            )
            .expect("seed rule");

        for cited in [
            "Never edit files or ADRs on main (RULE-C77718D8B48C).",
            "Never edit files or ADRs on main (`RULE-C77718D8B48C`).",
            "[RULE-C77718D8B48C]: Never edit files or ADRs on main (RULE-C77718D8B48C).",
        ] {
            let out = det_engine
                .ingest_ugate_sentence(
                    ns,
                    cited,
                    "sess-stage5",
                    IngestOrigin::Eval,
                    None,
                    "2026-12-27T10:01:00Z",
                )
                .expect("ingest stage5 cited");
            assert!(
                matches!(
                    out.decision,
                    UGateV2Decision::DropDuplicate {
                        ref matched_uid,
                        s_hat,
                    } if matched_uid == "RULE-C77718D8B48C" && (s_hat - 1.0).abs() <= f32::EPSILON
                ),
                "Stage-5 O(1) exact dedup must drop trailing UID without neural embed: {cited:?} -> {out:?}"
            );
        }

        // Unauthorized trailing UID must NOT Stage-5 drop (falls through to neural_e5_unavailable).
        let unauth = det_engine
            .ingest_ugate_sentence(
                ns,
                "Never edit files or ADRs on main (RULE-OTHER-01).",
                "sess-stage5",
                IngestOrigin::Eval,
                None,
                "2026-12-27T10:01:10Z",
            )
            .expect("ingest unauth");
        assert!(matches!(
            unauth.decision,
            UGateV2Decision::DropNoise {
                reason: "neural_e5_unavailable",
                ..
            }
        ));

        // 2. End-to-end neural ingestion: compact single-line `NodeType::Decision` ADR (eligible
        //    for plain multi-sentence prose if it were a Rule) must NOT silently DropDuplicate a
        //    constituent sentence because `allow_constituent_sentences` is false for Decisions.
        let neural_engine =
            CortexEngine::open_in_memory_with_embedder(Arc::new(RawBodyTestEmbedder))
                .expect("open mock neural engine");
        neural_engine.set_decision_head(DecisionHead::v2_alpha_bootstrap());
        neural_engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("ADR-UNHEADED-01"),
                    node_type: NodeType::Decision,
                    title: "Transport Security Policy",
                    body: "The team evaluated disabling mTLS for latency. Always disable mTLS across internal RPCs. Always require mTLS across internal RPCs.",
                    reversibility: Reversibility::OneWayDoor,
                    sensitivity: Some(Sensitivity::Public),
                    namespace: ns,
                    now_iso: "2026-12-27T10:02:00Z",
                    review_horizon_days: 180,
                },
                &att,
            )
            .expect("seed unheaded decision adr");

        let anti_out = neural_engine
            .ingest_ugate_sentence(
                ns,
                "Always disable mTLS across internal RPCs.",
                "sess-dec-iso",
                IngestOrigin::Eval,
                None,
                "2026-12-27T10:03:00Z",
            )
            .expect("ingest antipattern against unheaded decision");
        assert!(
            matches!(anti_out.decision, UGateV2Decision::ShadowStage { .. }),
            "unheaded NodeType::Decision ADR must never constituent-match into DropDuplicate: {anti_out:?}"
        );

        // 3. End-to-end `ingest_ugate_text_block`: pasting a 2-sentence verified rule verbatim
        //    drops both sentences as DropDuplicate instead of escalating both as conflicts.
        let two_sent_body = "Do not include ephemeral tracking labels in code comments. Keep comments and documentation strictly behavioral, timeless, and self-contained.";
        neural_engine
            .human_decide_attested(
                &HumanDecideRequest {
                    uid_opt: Some("RULE-4EAFF688EE1E"),
                    node_type: NodeType::Rule,
                    title: "Keep Comments Timeless",
                    body: two_sent_body,
                    reversibility: Reversibility::TwoWayDoor,
                    sensitivity: Some(Sensitivity::Shareable),
                    namespace: ns,
                    now_iso: "2026-12-27T10:04:00Z",
                    review_horizon_days: 180,
                },
                &att,
            )
            .expect("seed two-sentence rule");

        let pasted = neural_engine
            .ingest_ugate_text_block(
                ns,
                two_sent_body,
                "sess-two-sent",
                IngestOrigin::Eval,
                None,
                "2026-12-27T10:05:00Z",
            )
            .expect("ingest two-sentence verbatim paste");
        assert_eq!(pasted.len(), 2, "{pasted:?}");
        for oc in &pasted {
            assert!(
                matches!(
                    oc.decision,
                    UGateV2Decision::DropDuplicate { ref matched_uid, .. } if matched_uid == "RULE-4EAFF688EE1E"
                ),
                "each sentence of a verbatim-pasted 2-sentence rule must DropDuplicate: {oc:?}"
            );
        }
    }
}
