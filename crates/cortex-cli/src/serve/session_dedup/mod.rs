//! Bounded `(session_id -> uid -> wal_seq / clause digests)` delta deduplication cache across
//! `active_nodes`, `revoked_decisions`, `code_symbols`, `review_reminders`, and `active_grants`,
//! plus deterministic session-scoped `BLAKE3_keyed(daemon_boot_secret, session_id)` XML nonce
//! derivation (`D4`, `R2-1`, `DF-317-05`).

#![forbid(unsafe_code)]

mod clauses;
mod keys;
#[cfg(test)]
mod tests;

pub use clauses::{
    ActiveNodeClauseMeta, MAX_SEEN_CLAUSES_PER_NODE, MAX_SEEN_CLAUSES_PER_SESSION,
    MAX_SEEN_PARTIAL_SLICES_PER_NODE,
};
pub use keys::{
    compute_scoped_session_key, compute_scoped_session_key_with_epoch, derive_session_nonce_hex,
};

use crate::xml_envelope::{
    ActiveGrantItem, RecallEnvelopeData, RecallGrantsVisibility, RenderedEnvelopeReport,
    RenderedSymbolInfo, is_grant_item_visible_to_subagent,
};
use clauses::{
    ActiveNodeFilterOutcome, NodeDedupState, filter_active_node, record_rendered_active_node,
};
use cortex_core::estimate_bpe_tokens;
use keys::{
    SymbolDedupState, advance_symbol_dedup_state, build_synthetic_rendered_report,
    estimate_suppressed_symbol_tokens, fallback_revoked_version_tag, generate_daemon_boot_secret,
    grant_version_tag, insert_bounded, symbol_version_tag,
};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

/// Hard cap on tracked interactive sessions in `SessionDedupCache` (`<= 512` sessions).
pub const MAX_SESSION_DEDUP_ENTRIES: usize = 512;
pub(super) const MAX_TRACKED_ITEMS_PER_SESSION: usize = 512;

#[derive(Debug, Default)]
struct SessionEntry {
    /// Maps `uid -> NodeDedupState` tracking full deliveries (`is_full_delivery`),
    /// Stage-2-rendered clause digests (`<= 64`/node, `<= 2048`/session), and bounded
    /// fallback slice tags (`<= 4`/node) (`R2-1`, `DF-317-05`).
    sent_nodes: HashMap<String, NodeDedupState>,
    /// Exact sum of `state.seen_clauses.len()` across all entries in `sent_nodes`.
    total_seen_clauses: usize,
    sent_revoked: HashMap<String, u64>,
    sent_symbols: HashMap<(String, String), SymbolDedupState>,
    sent_grants: HashMap<String, (u64, ActiveGrantItem)>,
    last_access_tick: u64,
}

#[derive(Debug, Default)]
struct SessionDedupInner {
    sessions: HashMap<String, SessionEntry>,
    clock_tick: u64,
}

/// Thread-safe bounded (`<= 512` sessions) delta deduplication tracker for `recall_context`.
pub struct SessionDedupCache {
    boot_secret: [u8; 32],
    inner: Mutex<SessionDedupInner>,
}

impl Default for SessionDedupCache {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionDedupCache {
    pub fn new() -> Self {
        Self::with_boot_secret(generate_daemon_boot_secret())
    }

    pub fn with_boot_secret(boot_secret: [u8; 32]) -> Self {
        Self {
            boot_secret,
            inner: Mutex::new(SessionDedupInner::default()),
        }
    }

    pub fn tracked_session_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .sessions
            .len()
    }

    /// Returns `true` when `scoped_key_opt` already has a tracked session entry in the dedup cache
    /// (i.e., at least one prior turn rendered context for this scoped session + compaction epoch;
    /// used by `DF-314-45` to inject standing workflow rules strictly on fresh Step-1 / post-compaction turns).
    pub fn has_session(&self, scoped_key_opt: Option<&str>) -> bool {
        let Some(key) = scoped_key_opt.map(str::trim).filter(|val| !val.is_empty()) else {
            return false;
        };
        self.inner
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .sessions
            .contains_key(key)
    }

    /// Read-only filter suppressing previously rendered unchanged items (and stripping already
    /// delivered clauses from partial large ADRs) for `scoped_key_opt` without recording new
    /// candidates until after XML budget rendering succeeds.
    pub fn filter_envelope_scoped(
        &self,
        scoped_key_opt: Option<&str>,
        envelope: RecallEnvelopeData,
        node_wal_seqs: &HashMap<String, u64>,
    ) -> (RecallEnvelopeData, Option<String>, u64) {
        let empty_inactive = HashMap::new();
        self.filter_envelope_scoped_with_grant_deltas(
            scoped_key_opt,
            envelope,
            node_wal_seqs,
            &empty_inactive,
        )
    }

    /// Filter unchanged items (and clause-level deltas for partial ADRs) for `scoped_key_opt`,
    /// and synthesize one-shot terminal deltas (`"consumed"` / `"expired"` / `"revoked"`) for any
    /// `grant_id` previously emitted as `"active"` that is now absent from `envelope.active_grants`.
    pub fn filter_envelope_scoped_with_grant_deltas(
        &self,
        scoped_key_opt: Option<&str>,
        envelope: RecallEnvelopeData,
        node_wal_seqs: &HashMap<String, u64>,
        inactive_grants: &HashMap<String, ActiveGrantItem>,
    ) -> (RecallEnvelopeData, Option<String>, u64) {
        self.filter_envelope_scoped_with_grant_visibility(
            scoped_key_opt,
            envelope,
            node_wal_seqs,
            inactive_grants,
            RecallGrantsVisibility::AllWorkspaceGrants,
        )
    }

    /// Filter unchanged items and synthesize grant-lifecycle deltas strictly within `visibility`
    /// (`ADR-0027`), ensuring `RecallGrantsVisibility::None` never emits or synthesizes grants and
    /// `RecallGrantsVisibility::SubagentReadOnlyOnly` only surfaces `allow_subagents` Tier-2A RO grants.
    pub fn filter_envelope_scoped_with_grant_visibility(
        &self,
        scoped_key_opt: Option<&str>,
        envelope: RecallEnvelopeData,
        node_wal_seqs: &HashMap<String, u64>,
        inactive_grants: &HashMap<String, ActiveGrantItem>,
        visibility: RecallGrantsVisibility,
    ) -> (RecallEnvelopeData, Option<String>, u64) {
        let empty_clause_meta = HashMap::new();
        self.filter_envelope_scoped_with_clause_meta(
            scoped_key_opt,
            envelope,
            node_wal_seqs,
            &empty_clause_meta,
            inactive_grants,
            visibility,
        )
    }

    /// Filter unchanged items with Stage-1 per-node clause relevance metadata and synthesize
    /// grant-lifecycle deltas strictly within `visibility` (`ADR-0027`).
    pub fn filter_envelope_scoped_with_clause_meta(
        &self,
        scoped_key_opt: Option<&str>,
        mut envelope: RecallEnvelopeData,
        node_wal_seqs: &HashMap<String, u64>,
        node_clause_meta: &HashMap<String, ActiveNodeClauseMeta>,
        inactive_grants: &HashMap<String, ActiveGrantItem>,
        visibility: RecallGrantsVisibility,
    ) -> (RecallEnvelopeData, Option<String>, u64) {
        let Some(key) = scoped_key_opt.map(str::trim).filter(|val| !val.is_empty()) else {
            return (envelope, None, 0);
        };
        let nonce = derive_session_nonce_hex(&self.boot_secret, key);
        let mut guard = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        guard.clock_tick = guard.clock_tick.saturating_add(1);
        let tick = guard.clock_tick;
        let Some(entry) = guard.sessions.get_mut(key) else {
            return (envelope, Some(nonce), 0);
        };
        entry.last_access_tick = tick;
        let mut saved_tokens = 0u64;

        let mut kept_nodes = Vec::with_capacity(envelope.active_nodes.len());
        let mut surviving_uids = HashSet::with_capacity(envelope.active_nodes.len());
        for node in envelope.active_nodes {
            let clause_meta_opt = node_clause_meta.get(&node.uid);
            match filter_active_node(node, &entry.sent_nodes, node_wal_seqs, clause_meta_opt) {
                ActiveNodeFilterOutcome::SuppressFull {
                    saved_tokens: delta,
                } => {
                    saved_tokens = saved_tokens.saturating_add(delta);
                }
                ActiveNodeFilterOutcome::EmitDelta {
                    node: delta_node,
                    saved_tokens: delta,
                } => {
                    saved_tokens = saved_tokens.saturating_add(delta);
                    surviving_uids.insert(delta_node.uid.clone());
                    kept_nodes.push(delta_node);
                }
                ActiveNodeFilterOutcome::KeepUnchanged { node: kept_node } => {
                    surviving_uids.insert(kept_node.uid.clone());
                    kept_nodes.push(kept_node);
                }
            }
        }
        envelope.active_nodes = kept_nodes;

        let mut kept_revoked = Vec::with_capacity(envelope.revoked_decisions.len());
        for revoked in envelope.revoked_decisions {
            let ver = node_wal_seqs
                .get(&revoked.uid)
                .copied()
                .filter(|&seq| seq > 0)
                .unwrap_or_else(|| fallback_revoked_version_tag(&revoked));
            if entry.sent_revoked.get(&revoked.uid) == Some(&ver) {
                saved_tokens = saved_tokens.saturating_add(
                    (estimate_bpe_tokens(&revoked.title) + estimate_bpe_tokens(&revoked.body))
                        as u64,
                );
            } else {
                kept_revoked.push(revoked);
            }
        }
        envelope.revoked_decisions = kept_revoked;

        let mut kept_symbols = Vec::with_capacity(envelope.code_symbols.len());
        for symbol in envelope.code_symbols {
            let sym_key = (symbol.file_path.clone(), symbol.symbol.clone());
            let ver = symbol_version_tag(&symbol);
            if entry
                .sent_symbols
                .get(&sym_key)
                .is_some_and(|state| state.should_suppress(ver))
            {
                saved_tokens =
                    saved_tokens.saturating_add(estimate_suppressed_symbol_tokens(&symbol));
            } else {
                kept_symbols.push(symbol);
            }
        }
        envelope.code_symbols = kept_symbols;

        envelope.review_reminders.retain(|reminder| {
            let keep = surviving_uids.contains(&reminder.uid);
            if !keep {
                saved_tokens =
                    saved_tokens.saturating_add(estimate_bpe_tokens(&reminder.title) as u64);
            }
            keep
        });

        if visibility == RecallGrantsVisibility::None {
            envelope.active_grants.clear();
            return (envelope, Some(nonce), saved_tokens);
        }

        let mut incoming_grant_ids = HashSet::with_capacity(envelope.active_grants.len());
        let mut kept_grants = Vec::with_capacity(envelope.active_grants.len());
        for grant in envelope.active_grants {
            if visibility == RecallGrantsVisibility::SubagentReadOnlyOnly
                && !is_grant_item_visible_to_subagent(&grant)
            {
                continue;
            }
            incoming_grant_ids.insert(grant.grant_id.clone());
            let ver = grant_version_tag(&grant);
            if entry
                .sent_grants
                .get(&grant.grant_id)
                .is_some_and(|(prev_ver, _)| *prev_ver == ver)
            {
                let est =
                    estimate_bpe_tokens(&grant.grant_id) + estimate_bpe_tokens(&grant.scope) + 16;
                saved_tokens = saved_tokens.saturating_add(est as u64);
            } else {
                kept_grants.push(grant);
            }
        }
        let mut synthesized_deltas: Vec<ActiveGrantItem> = Vec::new();
        for (grant_id, (_prev_ver, prev_item)) in &entry.sent_grants {
            if visibility == RecallGrantsVisibility::SubagentReadOnlyOnly
                && !is_grant_item_visible_to_subagent(prev_item)
            {
                continue;
            }
            if prev_item.status == "active" && !incoming_grant_ids.contains(grant_id) {
                let delta = if let Some(inactive) = inactive_grants.get(grant_id) {
                    inactive.clone()
                } else {
                    let mut revoked = prev_item.clone();
                    revoked.status = "revoked".to_string();
                    revoked
                };
                if visibility != RecallGrantsVisibility::SubagentReadOnlyOnly
                    || is_grant_item_visible_to_subagent(&delta)
                {
                    synthesized_deltas.push(delta);
                }
            }
        }
        synthesized_deltas.sort_by(|left, right| left.grant_id.cmp(&right.grant_id));
        kept_grants.extend(synthesized_deltas);
        envelope.active_grants = kept_grants;

        (envelope, Some(nonce), saved_tokens)
    }

    /// Record ONLY items reported in `RenderedEnvelopeReport` after token-budgeted XML rendering.
    pub fn record_rendered_scoped(
        &self,
        scoped_key_opt: Option<&str>,
        candidate_envelope: &RecallEnvelopeData,
        report: &RenderedEnvelopeReport,
        node_wal_seqs: &HashMap<String, u64>,
    ) {
        let empty_clause_meta = HashMap::new();
        self.record_rendered_scoped_with_clause_meta(
            scoped_key_opt,
            candidate_envelope,
            report,
            node_wal_seqs,
            &empty_clause_meta,
        );
    }

    /// Record ONLY items reported in `RenderedEnvelopeReport` with Stage-1 clause metadata so
    /// Stage-1 condensed/truncated nodes never falsely promote to `is_full_delivery` and
    /// canonical uncondensed source indices are tracked accurately across turns.
    pub fn record_rendered_scoped_with_clause_meta(
        &self,
        scoped_key_opt: Option<&str>,
        candidate_envelope: &RecallEnvelopeData,
        report: &RenderedEnvelopeReport,
        node_wal_seqs: &HashMap<String, u64>,
        node_clause_meta: &HashMap<String, ActiveNodeClauseMeta>,
    ) {
        let Some(key) = scoped_key_opt.map(str::trim).filter(|val| !val.is_empty()) else {
            return;
        };
        if report.rendered_active_uids.is_empty()
            && report.rendered_revoked_uids.is_empty()
            && report.rendered_symbols.is_empty()
            && report.rendered_grant_ids.is_empty()
        {
            return;
        }
        let active_set: HashSet<&str> = report
            .rendered_active_uids
            .iter()
            .map(String::as_str)
            .collect();
        let revoked_set: HashSet<&str> = report
            .rendered_revoked_uids
            .iter()
            .map(String::as_str)
            .collect();
        let mut sym_set: HashSet<(&str, &str)> = report
            .rendered_symbols
            .iter()
            .map(|(file_path, symbol)| (file_path.as_str(), symbol.as_str()))
            .collect();
        let grant_set: HashSet<&str> = report
            .rendered_grant_ids
            .iter()
            .map(String::as_str)
            .collect();

        let mut guard = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        guard.clock_tick = guard.clock_tick.saturating_add(1);
        let tick = guard.clock_tick;
        if !guard.sessions.contains_key(key)
            && guard.sessions.len() >= MAX_SESSION_DEDUP_ENTRIES
            && let Some(oldest) = guard
                .sessions
                .iter()
                .min_by_key(|(_, entry)| entry.last_access_tick)
                .map(|(sess_key, _)| sess_key.clone())
        {
            guard.sessions.remove(&oldest);
        }
        let entry = guard.sessions.entry(key.to_string()).or_default();
        entry.last_access_tick = tick;

        for node in &candidate_envelope.active_nodes {
            if active_set.contains(node.uid.as_str()) {
                record_rendered_active_node(
                    node,
                    report,
                    node_wal_seqs,
                    node_clause_meta.get(&node.uid),
                    &mut entry.sent_nodes,
                    &mut entry.total_seen_clauses,
                );
            }
        }
        for revoked in &candidate_envelope.revoked_decisions {
            if revoked_set.contains(revoked.uid.as_str()) {
                let ver = node_wal_seqs
                    .get(&revoked.uid)
                    .copied()
                    .filter(|&seq| seq > 0)
                    .unwrap_or_else(|| fallback_revoked_version_tag(revoked));
                insert_bounded(&mut entry.sent_revoked, revoked.uid.clone(), ver);
            }
        }
        for symbol in &candidate_envelope.code_symbols {
            if sym_set.remove(&(symbol.file_path.as_str(), symbol.symbol.as_str())) {
                let sym_key = (symbol.file_path.clone(), symbol.symbol.clone());
                let ver = symbol_version_tag(symbol);
                let info = report.rendered_symbol_states.get(&sym_key).copied().unwrap_or(
                    RenderedSymbolInfo {
                        rendered_summary_bytes: 0,
                        rendered_relation_count: 0,
                        is_full_delivery: true,
                    },
                );
                let next_state =
                    advance_symbol_dedup_state(entry.sent_symbols.get(&sym_key).copied(), ver, info);
                insert_bounded(&mut entry.sent_symbols, sym_key, next_state);
            }
        }
        for grant in &candidate_envelope.active_grants {
            if grant_set.contains(grant.grant_id.as_str()) {
                let ver = grant_version_tag(grant);
                insert_bounded(
                    &mut entry.sent_grants,
                    grant.grant_id.clone(),
                    (ver, grant.clone()),
                );
            }
        }
    }

    /// Filter and immediately record every kept item (compatibility helper for unit tests).
    pub fn filter_and_record_envelope(
        &self,
        session_id_opt: Option<&str>,
        envelope: RecallEnvelopeData,
        node_wal_seqs: &HashMap<String, u64>,
    ) -> (RecallEnvelopeData, Option<String>, u64) {
        let (filtered, nonce, saved) =
            self.filter_envelope_scoped(session_id_opt, envelope, node_wal_seqs);
        if nonce.is_some() {
            let synthetic = build_synthetic_rendered_report(&filtered);
            self.record_rendered_scoped(session_id_opt, &filtered, &synthetic, node_wal_seqs);
        }
        (filtered, nonce, saved)
    }
}
