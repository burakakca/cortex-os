//! Language-agnostic session-bootstrap recall for `RecallContextRequest { session_bootstrap: true }`
//! (`ADR-20261215-927F01` §2.4). Returns verified constitutional axioms, standing workflow rules,
//! and recent revoked-decision warnings within the hook token budget without running embedding
//! search or SCIP code queries.

#![forbid(unsafe_code)]

use super::{BackendRecallOutput, BackendRecallParams, CortexCoreBackend};
use crate::xml_envelope::{
    RecallEnvelopeData, RecallNodeItem, ReviewReminderItem, RevokedDecisionItem,
};
use cortex_core::retrieval::{
    collect_bootstrap_constitutional_axioms, collect_standing_workflow_rules,
    normalize_retrieval_egress,
};
use std::collections::{HashMap, HashSet};

const MAX_BOOTSTRAP_AXIOMS: usize = 8;
const MAX_BOOTSTRAP_STANDING_RULES: usize = 4;
const MAX_BOOTSTRAP_REVOKED_WARNINGS: usize = 5;

impl CortexCoreBackend {
    pub(crate) fn recall_session_bootstrap(
        &self,
        params: &BackendRecallParams,
    ) -> Result<BackendRecallOutput, String> {
        let _fg_guard = self.foreground_activity.enter();
        self.sync_external_sqlite_wal()?;
        let effective_now = self
            .now_iso_override
            .clone()
            .unwrap_or_else(super::monotonic_iso8601_utc);
        let effective_egress = normalize_retrieval_egress(params.egress_mode);
        let snap = self.engine.rcu().load_snapshot();

        let axioms = collect_bootstrap_constitutional_axioms(
            &snap,
            &params.namespace,
            effective_egress,
            Some(effective_now.as_str()),
            MAX_BOOTSTRAP_AXIOMS,
        );

        let mut active_nodes = Vec::with_capacity(axioms.len() + MAX_BOOTSTRAP_STANDING_RULES);
        let mut node_wal_seqs: HashMap<String, u64> = HashMap::new();
        let mut review_reminders = Vec::new();
        let mut seen_uids: HashSet<String> = HashSet::new();

        for ax in axioms {
            seen_uids.insert(ax.uid.clone());
            node_wal_seqs.insert(ax.uid.clone(), ax.wal_seq.max(1));
            if ax.review_due {
                review_reminders.push(ReviewReminderItem {
                    uid: ax.uid.clone(),
                    title: ax.title.clone(),
                    review_horizon_days: ax.review_horizon_days,
                });
            }
            let valid_from = (!ax.valid_from.trim().is_empty()).then_some(ax.valid_from);
            let amended_by =
                snap.resolve_amended_by_for(&params.namespace, &ax.uid, effective_egress);
            let conflicts_with =
                snap.resolve_conflicts_with_for(&params.namespace, &ax.uid, effective_egress);
            active_nodes.push(RecallNodeItem {
                uid: ax.uid,
                node_type: ax.node_type.as_str().to_string(),
                title: ax.title,
                body: ax.body,
                epistemic_status: ax.epistemic_status.as_str().to_string(),
                reversibility: ax.reversibility.as_str().to_string(),
                sensitivity: ax.sensitivity.as_str().to_string(),
                omitted_clauses: 0,
                valid_from,
                review_due: ax.review_due,
                amended_by,
                conflicts_with,
                last_reviewed_at: ax.last_reviewed_at,
                contest_status: ax.contest_status,
            });
        }

        let standing_cap_tokens = (params.token_budget / 3).max(180);
        let exclude_refs: HashSet<&str> = seen_uids.iter().map(String::as_str).collect();
        let standing_rules = collect_standing_workflow_rules(
            &snap,
            &params.namespace,
            effective_egress,
            Some(effective_now.as_str()),
            &exclude_refs,
            MAX_BOOTSTRAP_STANDING_RULES,
            standing_cap_tokens,
        );
        for rule in standing_rules {
            node_wal_seqs.insert(rule.uid.clone(), rule.wal_seq.max(1));
            if rule.review_due {
                review_reminders.push(ReviewReminderItem {
                    uid: rule.uid.clone(),
                    title: rule.title.clone(),
                    review_horizon_days: rule.review_horizon_days,
                });
            }
            let valid_from = (!rule.valid_from.trim().is_empty()).then_some(rule.valid_from);
            let amended_by =
                snap.resolve_amended_by_for(&params.namespace, &rule.uid, effective_egress);
            let conflicts_with =
                snap.resolve_conflicts_with_for(&params.namespace, &rule.uid, effective_egress);
            active_nodes.push(RecallNodeItem {
                uid: rule.uid,
                node_type: rule.node_type.as_str().to_string(),
                title: rule.title,
                body: rule.body,
                epistemic_status: rule.epistemic_status.as_str().to_string(),
                reversibility: rule.reversibility.as_str().to_string(),
                sensitivity: rule.sensitivity.as_str().to_string(),
                omitted_clauses: 0,
                valid_from,
                review_due: rule.review_due,
                amended_by,
                conflicts_with,
                last_reviewed_at: rule.last_reviewed_at,
                contest_status: rule.contest_status,
            });
        }

        let revoked_decisions = {
            let conn = self
                .engine
                .cortex_pool()
                .acquire()
                .map_err(|e| format!("bootstrap recall DB acquire failed: {e}"))?;
            let revoked_rows = cortex_core::db::list_revoked_decisions(
                &conn,
                &params.namespace,
                effective_egress,
                MAX_BOOTSTRAP_REVOKED_WARNINGS,
            )
            .map_err(|e| format!("bootstrap recall revoked lookup failed: {e}"))?;
            let rev_uids: Vec<String> = revoked_rows.iter().map(|r| r.uid.clone()).collect();
            let sup_map = cortex_core::db::revoked::resolve_superseded_by_map(
                &conn,
                &params.namespace,
                &rev_uids,
            )
            .unwrap_or_default();
            let kind_map = cortex_core::db::adr_epistemic_ops::resolve_revocation_kind_map(
                &conn,
                &params.namespace,
                &revoked_rows,
            )
            .unwrap_or_default();
            revoked_rows
                .into_iter()
                .map(|r| {
                    let superseded_by = sup_map.get(&r.uid).cloned();
                    let revocation_kind = kind_map.get(&r.uid).cloned();
                    RevokedDecisionItem {
                        uid: r.uid,
                        title: r.title,
                        body: r.body,
                        sensitivity: r.sensitivity.as_str().to_string(),
                        superseded_by,
                        revocation_kind,
                    }
                })
                .collect()
        };

        Ok(BackendRecallOutput {
            envelope: RecallEnvelopeData {
                active_nodes,
                revoked_decisions,
                code_symbols: Vec::new(),
                review_reminders,
                active_grants: Vec::new(),
            },
            node_wal_seqs,
            node_clause_meta: HashMap::new(),
            code_db_latency_us: 0,
            scip_aug_us: 0,
            scip_aug_timed_out: false,
            code_db_timed_out: false,
            code_db_timeout_cause: None,
            code_db_stats_complete: None,
            code_db_path_stats_state: None,
            cache_hit: false,
            chatter_abstained: false,
        })
    }
}
