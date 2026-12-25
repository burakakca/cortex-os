//! Core retrieval response and request types extracted from [`crate::retrieval`] for
//! modularity (`ADR-20261222-9807F7` §4.1).

#![forbid(unsafe_code)]

use crate::db::CodeContextSymbolHit;
use crate::rcu::IndexedNode;
use crate::schema::{EpistemicStatus, NodeType, Reversibility, Sensitivity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone)]
pub struct FtsSearchHit {
    pub node: IndexedNode,
    pub bm25_score: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallNodeHit {
    pub uid: String,
    pub namespace: String,
    pub node_type: NodeType,
    pub title: String,
    pub body: String,
    pub reversibility: Reversibility,
    pub epistemic_status: EpistemicStatus,
    pub sensitivity: Sensitivity,
    pub rrf_score: f64,
    #[serde(default)]
    pub valid_from: String,
    #[serde(default)]
    pub wal_seq: u64,
    pub review_horizon_days: i64,
    pub review_due: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contest_status: Option<String>,
    #[serde(default)]
    pub omitted_clauses: usize,
    #[serde(default, skip_serializing)]
    pub total_clauses: usize,
    #[serde(default, skip_serializing)]
    pub matched_bullet_flags: Vec<bool>,
    #[serde(default, skip_serializing)]
    pub bullet_source_indices: Vec<usize>,
    #[serde(default, skip_serializing)]
    pub bullet_uncondensed_flags: Vec<bool>,
    #[serde(default, skip_serializing)]
    pub stage1_incomplete: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amended_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts_with: Vec<String>,
}

impl RecallNodeHit {
    pub(super) fn apply_stage1_distilled(&mut self, d: crate::bpe_budget::DistilledBody) {
        self.body = d.text;
        self.omitted_clauses = d.omitted_clauses;
        self.total_clauses = d.total_clauses;
        self.matched_bullet_flags = d.matched_bullet_flags;
        self.bullet_source_indices = d.bullet_source_indices;
        self.bullet_uncondensed_flags = d.bullet_uncondensed_flags;
        self.stage1_incomplete = d.stage1_incomplete;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokedDecisionHit {
    pub uid: String,
    pub title: String,
    pub body: String,
    pub sensitivity: Sensitivity,
    pub valid_from: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallResponse {
    pub namespace: String,
    pub effective_egress_mode: String,
    pub snapshot_epoch: u64,
    pub cache_hit: bool,
    #[serde(default)]
    pub chatter_abstained: bool,
    pub total_latency_micros: u64,
    pub code_db_latency_micros: u64,
    #[serde(default)]
    pub code_db_timed_out: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_timeout_cause: Option<crate::db::code_search_store::CodeDbTimeoutCause>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_stats_complete: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_db_path_stats_state: Option<crate::db::code_search_store::PathStatsCacheState>,
    pub active_hits: Vec<RecallNodeHit>,
    pub revoked_decisions: Vec<RevokedDecisionHit>,
    pub code_symbols: Vec<CodeContextSymbolHit>,
}

#[derive(Debug, Clone)]
pub struct RecallRequest<'a> {
    pub query: &'a str,
    pub namespace: &'a str,
    pub egress_mode: &'a str,
    pub top_k: usize,
    pub token_budget: usize,
    /// Optional `YYYY-MM-DD...` timestamp to evaluate `review_horizon_days` non-destructively.
    pub now_iso_opt: Option<&'a str>,
}
