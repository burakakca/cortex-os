//! Passive U-Gate v2 `EscalateConflict` 30-day rejection cooldown, generation-slot pre-check,
//! zero-partial-write two-stage per-block conflict burst cap, and suppression accounting
//! (`ADR-20261225-461687`, amending `ADR-0015`, `ADR-20261219-FAACBC`, `ADR-20261223-BF2BA3`,
//! and `ADR-20261223-DC0E2E`).

#![forbid(unsafe_code)]

use super::ingest_stage::{
    ConflictStageResult, conflict_slot_ids, is_non_retryable_stage_constraint_error,
    prepend_cap_exempt_evidence, stage_conflict_escalation_in_tx,
};
use super::route::UGateV2Decision;
use super::UGateIngestOutcome;
use crate::db::shadow_ops::cooldown::shadow_cooldown_deferred_sqlite_err;
use crate::db::{
    self, PriorLifecycleVerdict, RecentRejectedProvisionalNode, SHADOW_RECENT_REJECTED_SCAN_LIMIT,
    SemanticRejectedMatch, ShadowRelatedEvidence, UGateIngestGuard,
};
use crate::rcu::IndexedNode;
use crate::schema::{EpistemicStatus, NodeRecord, StageStatus};
use crate::CortexEngine;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Maximum newly created `EscalateConflict` Tier-1 HITL mutations per ingested text block
/// (`ADR-20261225-461687` §2; default `4` is a `two_way_door` tunable). Pre-commit suppressions
/// (`CooldownSuppressed`, `ExistingPending`, `AlreadyVerified`), subagent quarantine, and
/// generation-exhausted items never consume planned slots; rare post-planning in-transaction
/// constraint errors or concurrent TOCTOU suppressions isolate cleanly via
/// `SAVEPOINT cortex_conf_item` inside the single `BEGIN IMMEDIATE` commit envelope without
/// re-scanning already-skipped overflow items.
pub const UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK: usize = 4;

/// Explains why a passive `UGateV2Decision::EscalateConflict` did not create a new Tier-1
/// `PROVISIONAL` node or `PENDING` HITL mutation (`ADR-20261225-461687` §3).
///
/// Whenever `UGateIngestOutcome::conflict_suppression` is `Some(_)`, both `staged_node_uid` and
/// `hitl_mutation_id` are guaranteed `None`, preserving `hitl_mutation_id.is_some() <=> newly
/// created HITL mutation` across `ShadowStage` and `EscalateConflict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConflictSuppressionReason {
    /// Suppressed by the 30-day passive rejection cooldown (exact deterministic UID family or
    /// unit-compatible semantic paraphrase match against a recent rejected `PROVISIONAL` node).
    CooldownSuppressed,
    /// Skipped after the current text block reached `UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK`
    /// newly planned/created conflict mutations.
    BurstCapSkipped,
    /// An active recall-eligible (`HUMAN_VERIFIED` / `CONSTITUTIONAL`) node already occupies a
    /// deterministic `PROV-CONF-*` generation slot for this sentence.
    AlreadyVerified,
    /// An active `PROVISIONAL` node with a live `PENDING` `PROMOTE_TEACH_RULE` mutation already
    /// occupies a deterministic `PROV-CONF-*` generation slot (or was created by an earlier
    /// identical sentence in the same block).
    ExistingPending,
}

/// Deferred `EscalateConflict` staging payload buffered during text-block ingestion so ranked
/// conflict planning and deferred shadow staging finish before the single `BEGIN IMMEDIATE`
/// commit envelope runs.
pub(super) struct DeferredConflictStage {
    pub(super) raw_display: String,
    pub(super) dedup_hex: String,
    pub(super) related_uid: String,
    pub(super) s_hat: f32,
    pub(super) unit_conflict: bool,
    pub(super) rule_score: f32,
    pub(super) match_qvec: Vec<f32>,
    pub(super) related_top3: Vec<ShadowRelatedEvidence>,
    pub(super) base_reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConflictSlotInspection {
    AlreadyVerified,
    ExistingPending,
    FreeSlotAvailable,
    Exhausted,
}

#[derive(Debug, Clone)]
enum PreResolvedConflict {
    Suppressed(ConflictSuppressionReason),
    StageError(String),
}

enum PlannedCommitResolution {
    Created {
        node_uid: String,
        mutation_id: String,
    },
    Suppressed(ConflictSuppressionReason),
    StageError(String),
}

struct PlannedConflictCreate {
    primary_idx: usize,
    task: DeferredConflictStage,
    semantic_matches: Vec<SemanticRejectedMatch>,
    duplicates: Vec<(usize, DeferredConflictStage)>,
}

/// Read-only conflict plan produced before `DeferredShadow` execution and before opening any
/// SQLite write transaction (`0` SQLite/RCU writes).
pub(super) struct PlannedConflictBlock {
    items: Vec<PlannedConflictCreate>,
}

fn inspect_conflict_slots_readonly(
    conn: &Connection,
    namespace: &str,
    dedup_hex: &str,
) -> rusqlite::Result<ConflictSlotInspection> {
    let mut has_free_slot = false;
    for generation in 0..=db::MAX_SHADOW_GENERATIONS {
        let (cand_uid, mut_id) = conflict_slot_ids(namespace, dedup_hex, generation);
        if let Some(existing) = db::get_node_by_namespace_and_uid(conn, namespace, &cand_uid)? {
            if existing.stage_status == StageStatus::Active
                && existing.epistemic_status.is_recall_eligible()
            {
                return Ok(ConflictSlotInspection::AlreadyVerified);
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
                    return Ok(ConflictSlotInspection::ExistingPending);
                }
            }
            continue;
        }
        if db::get_hitl_mutation_row(conn, &mut_id)?.is_some() {
            continue;
        }
        has_free_slot = true;
    }
    Ok(if has_free_slot {
        ConflictSlotInspection::FreeSlotAvailable
    } else {
        ConflictSlotInspection::Exhausted
    })
}

fn make_conflict_outcome(
    task: DeferredConflictStage,
    staged_node_uid: Option<String>,
    hitl_mutation_id: Option<String>,
    stage_error: Option<String>,
    conflict_suppression: Option<ConflictSuppressionReason>,
) -> UGateIngestOutcome {
    UGateIngestOutcome {
        sentence: task.raw_display,
        decision: UGateV2Decision::EscalateConflict {
            related_uid: task.related_uid,
            s_hat: task.s_hat,
            unit_conflict: task.unit_conflict,
            rule_score: task.rule_score,
        },
        staged_node_uid,
        hitl_mutation_id,
        shadow_outcome: None,
        stage_error,
        conflict_suppression,
        shadow_q8_decode_skips: 0,
    }
}

fn outcome_from_pre_resolved(
    task: DeferredConflictStage,
    resolved: &PreResolvedConflict,
) -> UGateIngestOutcome {
    match resolved {
        PreResolvedConflict::Suppressed(reason) => {
            make_conflict_outcome(task, None, None, None, Some(*reason))
        }
        PreResolvedConflict::StageError(msg) => {
            make_conflict_outcome(task, None, None, Some(msg.clone()), None)
        }
    }
}

fn assemble_conflict_related_json(
    prior_evidence: Option<ShadowRelatedEvidence>,
    adr_unit_ev: Vec<ShadowRelatedEvidence>,
    related_top3: &[ShadowRelatedEvidence],
) -> Option<String> {
    let mut cap_exempt =
        Vec::with_capacity(usize::from(prior_evidence.is_some()) + adr_unit_ev.len());
    if let Some(ev) = prior_evidence {
        cap_exempt.push(ev);
    }
    cap_exempt.extend(adr_unit_ev);
    let merged = prepend_cap_exempt_evidence(cap_exempt, related_top3.to_vec());
    (!merged.is_empty())
        .then(|| serde_json::to_string(&merged).ok())
        .flatten()
}

/// Read-only conflict planning stage (`0` SQLite/RCU writes): ranks deferred conflicts by
/// `(unit_conflict DESC, s_hat DESC, rule_score DESC, original_index ASC)`, fetches recent
/// rejected `PROVISIONAL` nodes at most once per block, checks deterministic slots and 30-day
/// cooldown out-of-lock under `guard`, binds exact intra-block duplicates to their primary
/// planned item, resolves generation-exhausted items without consuming burst-cap slots, and caps
/// planned creates to `UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK`.
pub(super) fn plan_deferred_conflicts_readonly(
    engine: &CortexEngine,
    mut deferred_conflicts: Vec<(usize, DeferredConflictStage)>,
    outcomes: &mut [Option<UGateIngestOutcome>],
    namespace: &str,
    canon_now: &str,
    guard: &UGateIngestGuard<'_>,
) -> rusqlite::Result<PlannedConflictBlock> {
    if deferred_conflicts.is_empty() {
        return Ok(PlannedConflictBlock { items: Vec::new() });
    }
    deferred_conflicts.sort_by(|a, b| {
        b.1.unit_conflict
            .cmp(&a.1.unit_conflict)
            .then_with(|| b.1.s_hat.total_cmp(&a.1.s_hat))
            .then_with(|| b.1.rule_score.total_cmp(&a.1.rule_score))
            .then_with(|| a.0.cmp(&b.0))
    });

    let mut recent_rejected_cache: Option<Vec<RecentRejectedProvisionalNode>> = None;
    let mut planned: Vec<PlannedConflictCreate> =
        Vec::with_capacity(UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK);
    let mut planned_by_dedup: HashMap<String, usize> = HashMap::new();
    let mut resolved_by_dedup: HashMap<String, PreResolvedConflict> = HashMap::new();

    for (idx, task) in deferred_conflicts {
        if let Some(&plan_idx) = planned_by_dedup.get(&task.dedup_hex) {
            planned[plan_idx].duplicates.push((idx, task));
            continue;
        }
        if let Some(pre) = resolved_by_dedup.get(&task.dedup_hex) {
            outcomes[idx] = Some(outcome_from_pre_resolved(task, pre));
            continue;
        }
        if planned.len() >= UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK {
            outcomes[idx] = Some(make_conflict_outcome(
                task,
                None,
                None,
                None,
                Some(ConflictSuppressionReason::BurstCapSkipped),
            ));
            continue;
        }

        guard
            .check_or_yield()
            .map_err(shadow_cooldown_deferred_sqlite_err)?;

        let slot_status = {
            let conn = engine.cortex_pool.acquire()?;
            let status = inspect_conflict_slots_readonly(&conn, namespace, &task.dedup_hex)?;
            if matches!(
                status,
                ConflictSlotInspection::FreeSlotAvailable | ConflictSlotInspection::Exhausted
            ) && recent_rejected_cache.is_none()
            {
                recent_rejected_cache = Some(db::list_recent_rejected_provisional_nodes(
                    &conn,
                    namespace,
                    SHADOW_RECENT_REJECTED_SCAN_LIMIT,
                )?);
            }
            status
        };

        match slot_status {
            ConflictSlotInspection::AlreadyVerified => {
                let pre = PreResolvedConflict::Suppressed(ConflictSuppressionReason::AlreadyVerified);
                resolved_by_dedup.insert(task.dedup_hex.clone(), pre.clone());
                outcomes[idx] = Some(outcome_from_pre_resolved(task, &pre));
                continue;
            }
            ConflictSlotInspection::ExistingPending => {
                let pre = PreResolvedConflict::Suppressed(ConflictSuppressionReason::ExistingPending);
                resolved_by_dedup.insert(task.dedup_hex.clone(), pre.clone());
                outcomes[idx] = Some(outcome_from_pre_resolved(task, &pre));
                continue;
            }
            ConflictSlotInspection::FreeSlotAvailable | ConflictSlotInspection::Exhausted => {}
        }

        let recent_rejected = recent_rejected_cache.as_deref().unwrap_or(&[]);
        let semantic_matches = db::scan_semantic_rejected_matches_out_of_lock(
            recent_rejected,
            &[task.raw_display.as_str()],
            &[task.match_qvec.as_slice()],
            engine.embedder.as_ref(),
            &engine.rejected_body_embed_cache,
            guard,
        )
        .map_err(|reason| shadow_cooldown_deferred_sqlite_err(&reason))?;

        let verdict = {
            let conn = engine.cortex_pool.acquire()?;
            db::resolve_prior_lifecycle_in_tx(
                &conn,
                namespace,
                &task.dedup_hex,
                None,
                Some(&semantic_matches),
                canon_now,
            )?
        };

        if matches!(verdict, PriorLifecycleVerdict::CooldownBlocked { .. }) {
            let pre = PreResolvedConflict::Suppressed(ConflictSuppressionReason::CooldownSuppressed);
            resolved_by_dedup.insert(task.dedup_hex.clone(), pre.clone());
            outcomes[idx] = Some(outcome_from_pre_resolved(task, &pre));
            continue;
        }

        if slot_status == ConflictSlotInspection::Exhausted {
            let pre = PreResolvedConflict::StageError(
                "conflict_escalation_generations_exhausted".to_string(),
            );
            resolved_by_dedup.insert(task.dedup_hex.clone(), pre.clone());
            outcomes[idx] = Some(outcome_from_pre_resolved(task, &pre));
            continue;
        }

        let plan_idx = planned.len();
        planned_by_dedup.insert(task.dedup_hex.clone(), plan_idx);
        planned.push(PlannedConflictCreate {
            primary_idx: idx,
            task,
            semantic_matches,
            duplicates: Vec::new(),
        });
    }

    Ok(PlannedConflictBlock { items: planned })
}

/// Commit `<= UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK` planned conflict creates inside a single
/// `BEGIN IMMEDIATE` write envelope with in-transaction slot/lifecycle re-verification, distinct
/// per-item `SAVEPOINT cortex_conf_item;` fault isolation, post-commit RCU upserts strictly for
/// newly created nodes, and deferred intra-block duplicate finalization.
pub(super) fn commit_planned_conflicts(
    engine: &CortexEngine,
    plan: PlannedConflictBlock,
    outcomes: &mut [Option<UGateIngestOutcome>],
    namespace: &str,
    origin_trace_id: Option<&str>,
    canon_now: &str,
    guard: &UGateIngestGuard<'_>,
) -> rusqlite::Result<()> {
    if plan.items.is_empty() {
        return Ok(());
    }

    guard
        .check_or_yield()
        .map_err(shadow_cooldown_deferred_sqlite_err)?;

    let adr_unit_evs: Vec<Vec<ShadowRelatedEvidence>> = plan
        .items
        .iter()
        .map(|item| {
            crate::exocortex_teach::scan_active_adr_unit_conflicts_for_texts(
                &engine.rcu,
                namespace,
                &[item.task.raw_display.as_str()],
            )
        })
        .collect();

    let mut conn = engine.cortex_pool.acquire()?;
    let (created_nodes, resolutions) = {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut created_nodes: Vec<NodeRecord> = Vec::with_capacity(plan.items.len());
        let mut resolutions: Vec<PlannedCommitResolution> = Vec::with_capacity(plan.items.len());

        for (item, adr_unit_ev) in plan.items.iter().zip(adr_unit_evs) {
            let slot_status =
                inspect_conflict_slots_readonly(&tx, namespace, &item.task.dedup_hex)?;
            match slot_status {
                ConflictSlotInspection::AlreadyVerified => {
                    resolutions.push(PlannedCommitResolution::Suppressed(
                        ConflictSuppressionReason::AlreadyVerified,
                    ));
                    continue;
                }
                ConflictSlotInspection::ExistingPending => {
                    resolutions.push(PlannedCommitResolution::Suppressed(
                        ConflictSuppressionReason::ExistingPending,
                    ));
                    continue;
                }
                ConflictSlotInspection::Exhausted => {
                    let verdict = db::resolve_prior_lifecycle_in_tx(
                        &tx,
                        namespace,
                        &item.task.dedup_hex,
                        None,
                        Some(&item.semantic_matches),
                        canon_now,
                    )?;
                    if matches!(verdict, PriorLifecycleVerdict::CooldownBlocked { .. }) {
                        resolutions.push(PlannedCommitResolution::Suppressed(
                            ConflictSuppressionReason::CooldownSuppressed,
                        ));
                    } else {
                        resolutions.push(PlannedCommitResolution::StageError(
                            "conflict_escalation_generations_exhausted".to_string(),
                        ));
                    }
                    continue;
                }
                ConflictSlotInspection::FreeSlotAvailable => {}
            }

            let verdict = db::resolve_prior_lifecycle_in_tx(
                &tx,
                namespace,
                &item.task.dedup_hex,
                None,
                Some(&item.semantic_matches),
                canon_now,
            )?;
            let prior_evidence = match verdict {
                PriorLifecycleVerdict::CooldownBlocked { .. } => {
                    resolutions.push(PlannedCommitResolution::Suppressed(
                        ConflictSuppressionReason::CooldownSuppressed,
                    ));
                    continue;
                }
                PriorLifecycleVerdict::PriorRejectionElapsed { evidence }
                | PriorLifecycleVerdict::PriorDeprecation { evidence } => Some(evidence),
                PriorLifecycleVerdict::None => None,
            };

            let related_json = assemble_conflict_related_json(
                prior_evidence,
                adr_unit_ev,
                &item.task.related_top3,
            );

            tx.execute_batch("SAVEPOINT cortex_conf_item;")?;
            let stage_res = stage_conflict_escalation_in_tx(
                &tx,
                namespace,
                &item.task.dedup_hex,
                &item.task.raw_display,
                engine.embedder.model_id(),
                origin_trace_id,
                &item.task.related_uid,
                related_json.as_deref(),
                &item.task.base_reason,
                canon_now,
            );
            match stage_res {
                Ok(ConflictStageResult::Created { node, mutation_id }) => {
                    tx.execute_batch("RELEASE SAVEPOINT cortex_conf_item;")?;
                    let node_uid = node.uid.clone();
                    created_nodes.push(*node);
                    resolutions.push(PlannedCommitResolution::Created {
                        node_uid,
                        mutation_id,
                    });
                }
                Ok(ConflictStageResult::ExistingPending) => {
                    tx.execute_batch("RELEASE SAVEPOINT cortex_conf_item;")?;
                    resolutions.push(PlannedCommitResolution::Suppressed(
                        ConflictSuppressionReason::ExistingPending,
                    ));
                }
                Ok(ConflictStageResult::AlreadyVerified) => {
                    tx.execute_batch("RELEASE SAVEPOINT cortex_conf_item;")?;
                    resolutions.push(PlannedCommitResolution::Suppressed(
                        ConflictSuppressionReason::AlreadyVerified,
                    ));
                }
                Ok(ConflictStageResult::Exhausted) => {
                    tx.execute_batch("RELEASE SAVEPOINT cortex_conf_item;")?;
                    resolutions.push(PlannedCommitResolution::StageError(
                        "conflict_escalation_generations_exhausted".to_string(),
                    ));
                }
                Err(err) if is_non_retryable_stage_constraint_error(&err) => {
                    tx.execute_batch(
                        "ROLLBACK TO SAVEPOINT cortex_conf_item; RELEASE SAVEPOINT cortex_conf_item;",
                    )?;
                    resolutions.push(PlannedCommitResolution::StageError(err.to_string()));
                }
                Err(err) => {
                    return Err(err);
                }
            }
        }

        tx.commit()?;
        (created_nodes, resolutions)
    };

    for node in created_nodes {
        engine.rcu.upsert_node(
            Some(&conn),
            IndexedNode::from_record(&node),
            Vec::new(),
            canon_now,
        )?;
    }

    for (item, res) in plan.items.into_iter().zip(resolutions) {
        match res {
            PlannedCommitResolution::Created {
                node_uid,
                mutation_id,
            } => {
                outcomes[item.primary_idx] = Some(make_conflict_outcome(
                    item.task,
                    Some(node_uid),
                    Some(mutation_id),
                    None,
                    None,
                ));
                for (dup_idx, dup_task) in item.duplicates {
                    outcomes[dup_idx] = Some(make_conflict_outcome(
                        dup_task,
                        None,
                        None,
                        None,
                        Some(ConflictSuppressionReason::ExistingPending),
                    ));
                }
            }
            PlannedCommitResolution::Suppressed(reason) => {
                outcomes[item.primary_idx] =
                    Some(make_conflict_outcome(item.task, None, None, None, Some(reason)));
                for (dup_idx, dup_task) in item.duplicates {
                    outcomes[dup_idx] =
                        Some(make_conflict_outcome(dup_task, None, None, None, Some(reason)));
                }
            }
            PlannedCommitResolution::StageError(msg) => {
                outcomes[item.primary_idx] =
                    Some(make_conflict_outcome(item.task, None, None, Some(msg.clone()), None));
                for (dup_idx, dup_task) in item.duplicates {
                    outcomes[dup_idx] =
                        Some(make_conflict_outcome(dup_task, None, None, Some(msg.clone()), None));
                }
            }
        }
    }

    Ok(())
}

/// Execute single-sentence `EscalateConflict` staging through the exact same read-only cooldown
/// planning and `BEGIN IMMEDIATE` commit pipeline as multi-sentence blocks.
pub(super) fn execute_single_conflict_stage(
    engine: &CortexEngine,
    task: DeferredConflictStage,
    namespace: &str,
    origin_trace_id: Option<&str>,
    canon_now: &str,
    guard: &UGateIngestGuard<'_>,
) -> rusqlite::Result<UGateIngestOutcome> {
    let mut outcomes = vec![None];
    let planned = plan_deferred_conflicts_readonly(
        engine,
        vec![(0, task)],
        &mut outcomes,
        namespace,
        canon_now,
        guard,
    )?;
    commit_planned_conflicts(
        engine,
        planned,
        &mut outcomes,
        namespace,
        origin_trace_id,
        canon_now,
        guard,
    )?;
    Ok(outcomes
        .into_iter()
        .next()
        .flatten()
        .expect("single conflict outcome populated"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepend_cap_exempt_evidence_filters_non_finite_and_blank_uids_in_both_inputs() {
        let mk = |uid: &str, cos: f32, kind: Option<&str>| ShadowRelatedEvidence {
            uid: uid.to_string(),
            title: "t".to_string(),
            cosine: cos,
            kind: kind.map(ToOwned::to_owned),
            mutation_id: None,
        };
        let neighbors = vec![
            mk("RULE-NAN", f32::NAN, None),
            mk("   ", 0.91, None),
            mk("RULE-INF", f32::INFINITY, None),
            mk("RULE-OK", 0.88, None),
        ];
        // Even with empty cap_exempt, malformed capped_neighbors entries are filtered out.
        let filtered_only = prepend_cap_exempt_evidence(Vec::new(), neighbors.clone());
        assert_eq!(filtered_only.len(), 1);
        assert_eq!(filtered_only[0].uid, "RULE-OK");

        // Cap-exempt entries are also validated and deduplicated ahead of capped neighbors.
        let cap_exempt = vec![
            mk("   ", 1.0, Some("prior_rejection")),
            mk("PROV-NAN", f32::NEG_INFINITY, Some("prior_rejection")),
            mk("PROV-REJ-1", 0.99, Some("prior_rejection")),
            mk("RULE-OK", 0.95, Some("adr_unit_conflict")),
        ];
        let merged = prepend_cap_exempt_evidence(cap_exempt, neighbors);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].uid, "PROV-REJ-1");
        assert_eq!(merged[0].kind.as_deref(), Some("prior_rejection"));
        assert_eq!(merged[1].uid, "RULE-OK");
        assert_eq!(merged[1].kind.as_deref(), Some("adr_unit_conflict"));
    }

    #[test]
    fn ugate_ingest_outcome_conflict_suppression_is_n_minus_1_serde_compatible() {
        let legacy_json = r#"{
            "sentence": "Always enforce TLS.",
            "decision": {"EscalateConflict": {"related_uid": "RULE-1", "s_hat": 0.9, "unit_conflict": false, "rule_score": 0.92}},
            "staged_node_uid": null,
            "hitl_mutation_id": null,
            "shadow_outcome": null
        }"#;
        let decoded: UGateIngestOutcome =
            serde_json::from_str(legacy_json).expect("legacy JSON without conflict_suppression");
        assert_eq!(decoded.conflict_suppression, None);
        let reencoded = serde_json::to_string(&decoded).unwrap();
        assert!(
            !reencoded.contains("conflict_suppression"),
            "None conflict_suppression must omit via skip_serializing_if: {reencoded}"
        );
    }

    #[test]
    fn slot_precheck_already_verified_and_existing_pending_skip_neural_scans_and_preserve_cap() {
        use crate::schema::{HitlAction, NewNode, NodeType, Reversibility, Sensitivity};
        use crate::tensor::{E5_HIDDEN_SIZE, Embedder, MODEL_ID_CANDLE_F16};
        use crate::ugate::prefilter::exact_dedup_hash;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingNeuralEmbedder {
            rejected_scans: Arc<AtomicUsize>,
        }
        impl Embedder for CountingNeuralEmbedder {
            fn is_neural_e5(&self) -> bool {
                true
            }
            fn model_id(&self) -> &str {
                MODEL_ID_CANDLE_F16
            }
            fn embed_query(&self, query: &str) -> Vec<f32> {
                if query.contains("Rejected sentinel") {
                    self.rejected_scans.fetch_add(1, Ordering::SeqCst);
                }
                let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
                v[0] = 1.0;
                v
            }
            fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
                self.embed_query(&format!("{title} {body}"))
            }
        }

        let scans = Arc::new(AtomicUsize::new(0));
        let eng = CortexEngine::open_in_memory_with_embedder(Arc::new(CountingNeuralEmbedder {
            rejected_scans: Arc::clone(&scans),
        }))
        .unwrap();
        let ns = "ws:slot-precheck";
        let now = "2026-11-05T10:00:00Z";
        let att = db::ApprovalAttestation::TestSynthetic {
            reviewer_id: "lead".to_string(),
        };

        // Seed 2 rejected provisional nodes so any neural scan would increment `scans`.
        {
            let conn = eng.cortex_pool.acquire().unwrap();
            for i in 1..=2 {
                let mid = match db::stage_shadow_promotion(
                    &conn,
                    &db::ShadowPromotionRequest {
                        namespace: ns,
                        dedup_hash: &format!("rej-sentinel-{i}"),
                        text: &format!("Rejected sentinel body {i}."),
                        model_id: MODEL_ID_CANDLE_F16,
                        actor: "test",
                        reason: "seed",
                        related_candidates_json: None,
                        now_iso: "2026-11-01T00:00:00Z",
                    },
                )
                .unwrap()
                {
                    db::ShadowPromotionResult::Created { mutation_id, .. } => mutation_id,
                    other => panic!("expected Created, got {other:?}"),
                };
                assert!(db::reject_hitl_mutation(&conn, &mid, "2026-11-01T01:00:00Z", "seed").unwrap());
            }
        }

        let mk_task = |text: &str, unit_conflict: bool, s_hat: f32, rule_score: f32| {
            let mut qvec = vec![0.0f32; E5_HIDDEN_SIZE];
            qvec[1] = 1.0;
            DeferredConflictStage {
                raw_display: text.to_string(),
                dedup_hex: exact_dedup_hash(ns, text),
                related_uid: "RULE-BASE".to_string(),
                s_hat,
                unit_conflict,
                rule_score,
                match_qvec: qvec,
                related_top3: Vec::new(),
                base_reason: "test".to_string(),
            }
        };

        let verified_text = "Conflict A already verified.";
        let pending_text = "Conflict B existing pending.";
        let (ver_uid, _) = conflict_slot_ids(ns, &exact_dedup_hash(ns, verified_text), 0);
        let (pend_uid, pend_mid) = conflict_slot_ids(ns, &exact_dedup_hash(ns, pending_text), 0);
        {
            let conn = eng.cortex_pool.acquire().unwrap();
            db::insert_node_attested(
                &conn,
                &NewNode {
                    uid: ver_uid,
                    namespace: ns.to_string(),
                    node_type: NodeType::Rule,
                    title: "Verified".to_string(),
                    body: "different edited body so Stage-5 dedup does not intercept".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                    valid_from: "2026-11-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-01T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();
            let pnode = db::insert_node(
                &conn,
                &NewNode {
                    uid: pend_uid,
                    namespace: ns.to_string(),
                    node_type: NodeType::Rule,
                    title: "Pending".to_string(),
                    body: "different edited body".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                    valid_from: "2026-11-01T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-01T00:00:00Z".to_string(),
                },
            )
            .unwrap();
            assert!(
                db::request_hitl_mutation_for_namespace_v5_if_absent(
                    &conn,
                    &pend_mid,
                    ns,
                    &pnode.uid,
                    pnode.rev_seq,
                    HitlAction::PromoteTeachRule,
                    "test",
                    "pending",
                    "2026-11-01T00:00:00Z",
                    None,
                    None,
                )
                .unwrap()
            );
        }

        // 1. Planning ONLY [AlreadyVerified, ExistingPending] performs ZERO neural scans!
        let mut pre_only = vec![None; 2];
        let plan_empty = plan_deferred_conflicts_readonly(
            &eng,
            vec![
                (0, mk_task(verified_text, false, 0.95, 0.90)),
                (1, mk_task(pending_text, false, 0.95, 0.90)),
            ],
            &mut pre_only,
            ns,
            now,
            &UGateIngestGuard::default(),
        )
        .unwrap();
        assert!(plan_empty.items.is_empty());
        assert_eq!(
            scans.load(Ordering::SeqCst),
            0,
            "AlreadyVerified and ExistingPending must short-circuit BEFORE 64-recent neural scan"
        );
        assert_eq!(
            pre_only[0].as_ref().unwrap().conflict_suppression,
            Some(ConflictSuppressionReason::AlreadyVerified)
        );
        assert!(pre_only[0].as_ref().unwrap().staged_node_uid.is_none());
        assert!(pre_only[0].as_ref().unwrap().hitl_mutation_id.is_none());
        assert_eq!(
            pre_only[1].as_ref().unwrap().conflict_suppression,
            Some(ConflictSuppressionReason::ExistingPending)
        );
        assert!(pre_only[1].as_ref().unwrap().staged_node_uid.is_none());
        assert!(pre_only[1].as_ref().unwrap().hitl_mutation_id.is_none());

        // 2. Non-starvation + exact `rule_score DESC` tie-breaker on identical `(unit_conflict, s_hat)`:
        //    [AlreadyVerified, ExistingPending] plus 5 fresh conflicts all with `unit_conflict=false,
        //    s_hat=0.95` and distinct `rule_score` [0.70, 0.85, 0.90, 0.80, 0.75] -> lowest rule_score
        //    (0.70 at idx 2) is BurstCapSkipped while all 4 higher rule_scores are Created!
        let mut outcomes = vec![None; 7];
        let tasks = vec![
            (0, mk_task(verified_text, true, 0.99, 0.99)),
            (1, mk_task(pending_text, true, 0.99, 0.99)),
            (2, mk_task("Fresh lowest rule score.", false, 0.95, 0.70)),
            (3, mk_task("Fresh rank 2 rule score.", false, 0.95, 0.85)),
            (4, mk_task("Fresh rank 1 rule score.", false, 0.95, 0.90)),
            (5, mk_task("Fresh rank 3 rule score.", false, 0.95, 0.80)),
            (6, mk_task("Fresh rank 4 rule score.", false, 0.95, 0.75)),
        ];
        let plan = plan_deferred_conflicts_readonly(
            &eng,
            tasks,
            &mut outcomes,
            ns,
            now,
            &UGateIngestGuard::default(),
        )
        .unwrap();
        commit_planned_conflicts(
            &eng,
            plan,
            &mut outcomes,
            ns,
            None,
            now,
            &UGateIngestGuard::default(),
        )
        .unwrap();
        assert_eq!(
            outcomes[0].as_ref().unwrap().conflict_suppression,
            Some(ConflictSuppressionReason::AlreadyVerified)
        );
        assert_eq!(
            outcomes[1].as_ref().unwrap().conflict_suppression,
            Some(ConflictSuppressionReason::ExistingPending)
        );
        assert_eq!(
            outcomes[2].as_ref().unwrap().conflict_suppression,
            Some(ConflictSuppressionReason::BurstCapSkipped),
            "lowest rule_score on equal s_hat must be BurstCapSkipped"
        );
        for idx in 3..=6 {
            let oc = outcomes[idx].as_ref().unwrap();
            assert!(
                oc.hitl_mutation_id.is_some() && oc.conflict_suppression.is_none(),
                "idx {idx} must be Created (non-starved by AlreadyVerified/ExistingPending): {oc:?}"
            );
        }

        // 3. In-tx TOCTOU re-verification: plan [A, A_dup, B, B_dup], then concurrently approve A's
        //    slot and reject B's slot BEFORE commit_planned_conflicts -> commit suppresses both AND
        //    mirrors AlreadyVerified / CooldownSuppressed onto their attached intra-block duplicates!
        let toctou_a = "TOCTOU approved concurrently.";
        let toctou_b = "TOCTOU rejected concurrently.";
        let mut toctou_out = vec![None; 4];
        let toctou_plan = plan_deferred_conflicts_readonly(
            &eng,
            vec![
                (0, mk_task(toctou_a, false, 0.95, 0.90)),
                (1, mk_task(toctou_a, false, 0.95, 0.90)),
                (2, mk_task(toctou_b, false, 0.95, 0.88)),
                (3, mk_task(toctou_b, false, 0.95, 0.88)),
            ],
            &mut toctou_out,
            ns,
            now,
            &UGateIngestGuard::default(),
        )
        .unwrap();
        assert_eq!(toctou_plan.items.len(), 2);
        {
            let conn = eng.cortex_pool.acquire().unwrap();
            let (uid_a, _) = conflict_slot_ids(ns, &exact_dedup_hash(ns, toctou_a), 0);
            db::insert_node_attested(
                &conn,
                &NewNode {
                    uid: uid_a,
                    namespace: ns.to_string(),
                    node_type: NodeType::Rule,
                    title: "Concurrent Approve".to_string(),
                    body: toctou_a.to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                    valid_from: "2026-11-04T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-04T00:00:00Z".to_string(),
                },
                &att,
            )
            .unwrap();
            let (uid_b, mid_b) = conflict_slot_ids(ns, &exact_dedup_hash(ns, toctou_b), 0);
            let nb = db::insert_node(
                &conn,
                &NewNode {
                    uid: uid_b,
                    namespace: ns.to_string(),
                    node_type: NodeType::Rule,
                    title: "Concurrent Reject".to_string(),
                    body: toctou_b.to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: Some(MODEL_ID_CANDLE_F16.to_string()),
                    valid_from: "2026-11-04T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-04T00:00:00Z".to_string(),
                },
            )
            .unwrap();
            assert!(
                db::request_hitl_mutation_for_namespace_v5_if_absent(
                    &conn,
                    &mid_b,
                    ns,
                    &nb.uid,
                    nb.rev_seq,
                    HitlAction::PromoteTeachRule,
                    "test",
                    "race",
                    "2026-11-04T00:00:00Z",
                    None,
                    None,
                )
                .unwrap()
            );
            assert!(db::reject_hitl_mutation(&conn, &mid_b, "2026-11-04T12:00:00Z", "race-rej").unwrap());
        }
        commit_planned_conflicts(
            &eng,
            toctou_plan,
            &mut toctou_out,
            ns,
            None,
            now,
            &UGateIngestGuard::default(),
        )
        .unwrap();
        assert_eq!(
            toctou_out[0].as_ref().unwrap().conflict_suppression,
            Some(ConflictSuppressionReason::AlreadyVerified)
        );
        assert_eq!(
            toctou_out[1].as_ref().unwrap().conflict_suppression,
            Some(ConflictSuppressionReason::AlreadyVerified),
            "intra-block duplicate of TOCTOU AlreadyVerified must mirror AlreadyVerified"
        );
        assert_eq!(
            toctou_out[2].as_ref().unwrap().conflict_suppression,
            Some(ConflictSuppressionReason::CooldownSuppressed)
        );
        assert_eq!(
            toctou_out[3].as_ref().unwrap().conflict_suppression,
            Some(ConflictSuppressionReason::CooldownSuppressed),
            "intra-block duplicate of TOCTOU CooldownSuppressed must mirror CooldownSuppressed"
        );
        assert!(toctou_out.iter().all(|o| o.as_ref().unwrap().hitl_mutation_id.is_none()));
    }
}
