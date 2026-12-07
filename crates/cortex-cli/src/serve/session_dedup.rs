//! Bounded `(session_id -> uid -> wal_seq)` delta deduplication cache across `active_nodes`,
//! `revoked_decisions`, `code_symbols`, and `review_reminders`, plus deterministic session-scoped
//! `BLAKE3_keyed(daemon_boot_secret, session_id)` XML nonce derivation (`D4`).

#![forbid(unsafe_code)]

use crate::xml_envelope::{
    ActiveGrantItem, CodeSymbolItem, RecallEnvelopeData, RecallNodeItem, RenderedEnvelopeReport,
    RevokedDecisionItem,
};
use cortex_core::estimate_bpe_tokens;
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::hash::Hash;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard cap on tracked interactive sessions in `SessionDedupCache` (`<= 512` sessions).
pub const MAX_SESSION_DEDUP_ENTRIES: usize = 512;
const MAX_TRACKED_ITEMS_PER_SESSION: usize = 512;

fn generate_daemon_boot_secret() -> [u8; 32] {
    let mut key = [0u8; 32];
    if let Ok(mut f) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open("/dev/urandom")
        && f.read_exact(&mut key).is_ok()
    {
        return key;
    }
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-daemon-boot-fallback:");
    h.update(&std::process::id().to_le_bytes());
    h.update(&nanos.to_le_bytes());
    *h.finalize().as_bytes()
}

/// Derive a deterministic 128-bit (`32` lowercase hex chars) session-scoped XML boundary nonce
/// via `BLAKE3_keyed(daemon_boot_secret, scoped_key)`.
pub fn derive_session_nonce_hex(boot_secret: &[u8; 32], session_id: &str) -> String {
    blake3::keyed_hash(boot_secret, session_id.as_bytes()).to_hex().as_str()[..32].to_string()
}

/// Compute a collision-free BLAKE3 scope key isolating both dedup cache state and derived XML
/// nonces across `(session_id, bound_namespace, effective_egress_mode, origin_trace_id)` and
/// optional compaction epoch.
pub fn compute_scoped_session_key_with_epoch(
    session_id: &str,
    bound_namespace: &str,
    effective_egress_mode: &str,
    origin_trace_id: Option<&str>,
    compaction_epoch: Option<&str>,
) -> String {
    let mut h = blake3::Hasher::new();
    h.update(session_id.trim().as_bytes());
    h.update(b"\0");
    h.update(bound_namespace.trim().as_bytes());
    h.update(b"\0");
    h.update(effective_egress_mode.trim().as_bytes());
    h.update(b"\0");
    h.update(origin_trace_id.map(str::trim).unwrap_or("").as_bytes());
    if let Some(epoch) = compaction_epoch.map(str::trim).filter(|s| !s.is_empty()) {
        h.update(b"\0");
        h.update(epoch.as_bytes());
    }
    h.finalize().to_hex().to_string()
}

/// Compute a collision-free BLAKE3 scope key isolating both dedup cache state and derived XML
/// nonces across `(session_id, bound_namespace, effective_egress_mode, origin_trace_id)`.
pub fn compute_scoped_session_key(
    session_id: &str,
    bound_namespace: &str,
    effective_egress_mode: &str,
    origin_trace_id: Option<&str>,
) -> String {
    compute_scoped_session_key_with_epoch(
        session_id,
        bound_namespace,
        effective_egress_mode,
        origin_trace_id,
        None,
    )
}

fn hash_u64_nonzero(parts: &[&[u8]]) -> u64 {
    let mut h = blake3::Hasher::new();
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let mut le = [0u8; 8];
    le.copy_from_slice(&h.finalize().as_bytes()[..8]);
    u64::from_le_bytes(le).max(1)
}

fn fallback_node_version_tag(n: &RecallNodeItem) -> u64 {
    hash_u64_nonzero(&[n.uid.as_bytes(), n.title.as_bytes(), n.body.as_bytes(), n.epistemic_status.as_bytes()])
}

/// Compute `(wal_seq_or_0, body_tag)` for an active node in `SessionDedupCache`:
/// `body_tag` hashes `(wal_seq, uid, title, body, epistemic_status)` via length-prefixed BLAKE3.
/// When a prior turn delivered the complete ADR (`is_full == true`, i.e., `wal_seq > 0` and zero
/// Stage-1 + Stage-2 omitted clauses), subsequent turns deduplicate on `wal_seq` alone; when a
/// prior turn delivered a partial slice (`is_full == false`, whether omitted in Stage 1 or Stage 2),
/// identical slices deduplicate while newly pierced or re-ordered slices emit cleanly (`R2-1`).
fn active_node_dedup_key(n: &RecallNodeItem, node_wal_seqs: &HashMap<String, u64>) -> (u64, u64) {
    let wal_seq = node_wal_seqs.get(&n.uid).copied().unwrap_or(0);
    if wal_seq > 0 {
        let w_bytes = wal_seq.to_le_bytes();
        let tag = hash_u64_nonzero(&[
            &w_bytes,
            n.uid.as_bytes(),
            n.title.as_bytes(),
            n.body.as_bytes(),
            n.epistemic_status.as_bytes(),
        ]);
        (wal_seq, tag)
    } else {
        (0, fallback_node_version_tag(n))
    }
}

const MAX_SEEN_PARTIAL_SLICES_PER_NODE: usize = 4;

fn fallback_revoked_version_tag(r: &RevokedDecisionItem) -> u64 {
    hash_u64_nonzero(&[r.uid.as_bytes(), r.title.as_bytes(), r.body.as_bytes(), r.sensitivity.as_bytes()])
}

fn symbol_version_tag(s: &CodeSymbolItem) -> u64 {
    hash_u64_nonzero(&[
        s.file_path.as_bytes(),
        s.symbol.as_bytes(),
        s.doc_summary.as_deref().unwrap_or("").as_bytes(),
    ])
}

fn grant_version_tag(g: &ActiveGrantItem) -> u64 {
    hash_u64_nonzero(&[
        g.grant_id.as_bytes(),
        g.tier.as_bytes(),
        g.cap.as_bytes(),
        g.scope.as_bytes(),
        g.mode.as_bytes(),
        g.expires_at.as_deref().unwrap_or("").as_bytes(),
        g.status.as_bytes(),
    ])
}

fn insert_bounded<K: Eq + Hash, V>(map: &mut HashMap<K, V>, key: K, val: V) {
    if !map.contains_key(&key) && map.len() >= MAX_TRACKED_ITEMS_PER_SESSION {
        map.clear();
    }
    map.insert(key, val);
}

#[derive(Debug, Default)]
struct SessionEntry {
    /// Maps `uid -> (wal_seq_or_0, is_full_delivery, seen_body_tags)`.
    /// True full deliveries (`wal_seq > 0` and zero Stage-1 + Stage-2 omitted clauses) set
    /// `is_full_delivery = true`; partial deliveries retain up to 4 seen slice digests for the
    /// current `wal_seq` so newly pierced omitted clauses are never suppressed (`R2-1`).
    sent_nodes: HashMap<String, (u64, bool, Vec<u64>)>,
    sent_revoked: HashMap<String, u64>,
    sent_symbols: HashMap<(String, String), u64>,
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
    fn default() -> Self { Self::new() }
}

impl SessionDedupCache {
    pub fn new() -> Self { Self::with_boot_secret(generate_daemon_boot_secret()) }

    pub fn with_boot_secret(boot_secret: [u8; 32]) -> Self {
        Self { boot_secret, inner: Mutex::new(SessionDedupInner::default()) }
    }

    pub fn tracked_session_count(&self) -> usize {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).sessions.len()
    }

    /// Returns `true` when `scoped_key_opt` already has a tracked session entry in the dedup cache
    /// (i.e., at least one prior turn rendered context for this scoped session + compaction epoch;
    /// used by `DF-314-45` to inject standing workflow rules strictly on fresh Step-1 / post-compaction turns).
    pub fn has_session(&self, scoped_key_opt: Option<&str>) -> bool {
        let Some(key) = scoped_key_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            return false;
        };
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .contains_key(key)
    }

    /// Read-only filter suppressing previously rendered unchanged items for `scoped_key_opt`
    /// without recording new candidates until after XML budget rendering succeeds.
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

    /// Filter unchanged items for `scoped_key_opt`, and synthesize one-shot terminal deltas
    /// (`"consumed"` / `"expired"` / `"revoked"`) for any `grant_id` previously emitted as `"active"`
    /// that is now absent from `envelope.active_grants`.
    pub fn filter_envelope_scoped_with_grant_deltas(
        &self,
        scoped_key_opt: Option<&str>,
        mut envelope: RecallEnvelopeData,
        node_wal_seqs: &HashMap<String, u64>,
        inactive_grants: &HashMap<String, ActiveGrantItem>,
    ) -> (RecallEnvelopeData, Option<String>, u64) {
        let Some(key) = scoped_key_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            return (envelope, None, 0);
        };
        let nonce = derive_session_nonce_hex(&self.boot_secret, key);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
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
            let (wal_seq, body_tag) = active_node_dedup_key(&node, node_wal_seqs);
            let already_seen =
                entry
                    .sent_nodes
                    .get(&node.uid)
                    .is_some_and(|(seen_wal, is_full, tags)| {
                        *seen_wal == wal_seq && (*is_full || tags.contains(&body_tag))
                    });
            if already_seen {
                saved_tokens = saved_tokens.saturating_add((estimate_bpe_tokens(&node.title) + estimate_bpe_tokens(&node.body)) as u64);
            } else {
                surviving_uids.insert(node.uid.clone());
                kept_nodes.push(node);
            }
        }
        envelope.active_nodes = kept_nodes;

        let mut kept_revoked = Vec::with_capacity(envelope.revoked_decisions.len());
        for rev in envelope.revoked_decisions {
            let ver = node_wal_seqs.get(&rev.uid).copied().filter(|&w| w > 0)
                .unwrap_or_else(|| fallback_revoked_version_tag(&rev));
            if entry.sent_revoked.get(&rev.uid) == Some(&ver) {
                saved_tokens = saved_tokens.saturating_add((estimate_bpe_tokens(&rev.title) + estimate_bpe_tokens(&rev.body)) as u64);
            } else {
                kept_revoked.push(rev);
            }
        }
        envelope.revoked_decisions = kept_revoked;

        let mut kept_symbols = Vec::with_capacity(envelope.code_symbols.len());
        for sym in envelope.code_symbols {
            let skey = (sym.file_path.clone(), sym.symbol.clone());
            let ver = symbol_version_tag(&sym);
            if entry.sent_symbols.get(&skey) == Some(&ver) {
                let est = estimate_bpe_tokens(&sym.display_name) + sym.doc_summary.as_deref().map_or(0, estimate_bpe_tokens);
                saved_tokens = saved_tokens.saturating_add(est as u64);
            } else {
                kept_symbols.push(sym);
            }
        }
        envelope.code_symbols = kept_symbols;

        envelope.review_reminders.retain(|rem| {
            let keep = surviving_uids.contains(&rem.uid);
            if !keep {
                saved_tokens = saved_tokens.saturating_add(estimate_bpe_tokens(&rem.title) as u64);
            }
            keep
        });

        let mut incoming_grant_ids = HashSet::with_capacity(envelope.active_grants.len());
        let mut kept_grants = Vec::with_capacity(envelope.active_grants.len());
        for grant in envelope.active_grants {
            incoming_grant_ids.insert(grant.grant_id.clone());
            let ver = grant_version_tag(&grant);
            if entry
                .sent_grants
                .get(&grant.grant_id)
                .is_some_and(|(prev_ver, _)| *prev_ver == ver)
            {
                let est = estimate_bpe_tokens(&grant.grant_id) + estimate_bpe_tokens(&grant.scope) + 16;
                saved_tokens = saved_tokens.saturating_add(est as u64);
            } else {
                kept_grants.push(grant);
            }
        }
        let mut synthesized_deltas: Vec<ActiveGrantItem> = Vec::new();
        for (gid, (_prev_ver, prev_item)) in &entry.sent_grants {
            if prev_item.status == "active" && !incoming_grant_ids.contains(gid) {
                let delta = if let Some(inactive) = inactive_grants.get(gid) {
                    inactive.clone()
                } else {
                    let mut revoked = prev_item.clone();
                    revoked.status = "revoked".to_string();
                    revoked
                };
                synthesized_deltas.push(delta);
            }
        }
        synthesized_deltas.sort_by(|a, b| a.grant_id.cmp(&b.grant_id));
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
        let Some(key) = scoped_key_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            return;
        };
        if report.rendered_active_uids.is_empty()
            && report.rendered_revoked_uids.is_empty()
            && report.rendered_symbols.is_empty()
            && report.rendered_grant_ids.is_empty()
        {
            return;
        }
        let active_set: HashSet<&str> = report.rendered_active_uids.iter().map(String::as_str).collect();
        let revoked_set: HashSet<&str> = report.rendered_revoked_uids.iter().map(String::as_str).collect();
        let sym_set: HashSet<(&str, &str)> = report.rendered_symbols.iter().map(|(f, s)| (f.as_str(), s.as_str())).collect();
        let grant_set: HashSet<&str> = report.rendered_grant_ids.iter().map(String::as_str).collect();

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clock_tick = guard.clock_tick.saturating_add(1);
        let tick = guard.clock_tick;
        if !guard.sessions.contains_key(key)
            && guard.sessions.len() >= MAX_SESSION_DEDUP_ENTRIES
            && let Some(oldest) = guard.sessions.iter().min_by_key(|(_, v)| v.last_access_tick).map(|(k, _)| k.clone())
        {
            guard.sessions.remove(&oldest);
        }
        let entry = guard.sessions.entry(key.to_string()).or_default();
        entry.last_access_tick = tick;

        for node in &candidate_envelope.active_nodes {
            if active_set.contains(node.uid.as_str()) {
                let (wal_seq, body_tag) = active_node_dedup_key(node, node_wal_seqs);
                let is_partial = node.omitted_clauses > 0
                    || report.rendered_partial_active_uids.contains(node.uid.as_str());
                let is_full = wal_seq > 0 && !is_partial;
                if !entry.sent_nodes.contains_key(&node.uid)
                    && entry.sent_nodes.len() >= MAX_TRACKED_ITEMS_PER_SESSION
                {
                    entry.sent_nodes.clear();
                }
                let slot = entry
                    .sent_nodes
                    .entry(node.uid.clone())
                    .or_insert_with(|| (wal_seq, false, Vec::new()));
                if slot.0 != wal_seq {
                    slot.0 = wal_seq;
                    slot.1 = is_full;
                    slot.2.clear();
                    slot.2.push(body_tag);
                } else if is_full {
                    slot.1 = true;
                    slot.2.clear();
                    slot.2.push(body_tag);
                } else if !slot.1 && !slot.2.contains(&body_tag) {
                    if slot.2.len() >= MAX_SEEN_PARTIAL_SLICES_PER_NODE {
                        slot.2.remove(0);
                    }
                    slot.2.push(body_tag);
                }
            }
        }
        for rev in &candidate_envelope.revoked_decisions {
            if revoked_set.contains(rev.uid.as_str()) {
                let ver = node_wal_seqs.get(&rev.uid).copied().filter(|&w| w > 0)
                    .unwrap_or_else(|| fallback_revoked_version_tag(rev));
                insert_bounded(&mut entry.sent_revoked, rev.uid.clone(), ver);
            }
        }
        for sym in &candidate_envelope.code_symbols {
            if sym_set.contains(&(sym.file_path.as_str(), sym.symbol.as_str())) {
                let skey = (sym.file_path.clone(), sym.symbol.clone());
                insert_bounded(&mut entry.sent_symbols, skey, symbol_version_tag(sym));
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
        let (filtered, nonce, saved) = self.filter_envelope_scoped(session_id_opt, envelope, node_wal_seqs);
        if nonce.is_some() {
            let synthetic = RenderedEnvelopeReport {
                xml: String::new(),
                rendered_active_uids: filtered.active_nodes.iter().map(|n| n.uid.clone()).collect(),
                rendered_revoked_uids: filtered.revoked_decisions.iter().map(|r| r.uid.clone()).collect(),
                rendered_symbols: filtered.code_symbols.iter().map(|s| (s.file_path.clone(), s.symbol.clone())).collect(),
                rendered_grant_ids: filtered.active_grants.iter().map(|g| g.grant_id.clone()).collect(),
                active_truncated_count: 0,
                active_omitted_clauses_total: 0,
                rendered_partial_active_uids: filtered
                    .active_nodes
                    .iter()
                    .filter(|n| n.omitted_clauses > 0)
                    .map(|n| n.uid.clone())
                    .collect(),
            };
            self.record_rendered_scoped(session_id_opt, &filtered, &synthetic, node_wal_seqs);
        }
        (filtered, nonce, saved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml_envelope::{CodeSymbolItem, ReviewReminderItem};

    fn sample_envelope() -> RecallEnvelopeData {
        RecallEnvelopeData {
            active_nodes: vec![RecallNodeItem {
                uid: "DEC-1".into(), node_type: "DECISION".into(), title: "Title DEC-1".into(),
                body: "Enforce parameterized SQL queries.".into(), epistemic_status: "HUMAN_VERIFIED".into(),
                reversibility: "one_way_door".into(), sensitivity: "shareable".into(),
                omitted_clauses: 0,
            }],
            revoked_decisions: vec![RevokedDecisionItem {
                uid: "REV-1".into(), title: "Legacy raw SQL".into(),
                body: "Superseded due to injection risk.".into(), sensitivity: "shareable".into(),
                superseded_by: None,
            }],
            code_symbols: vec![CodeSymbolItem {
                file_path: "src/db.rs".into(), symbol: "db::query_safe".into(), kind: "Function".into(),
                display_name: "query_safe".into(), doc_summary: Some("Runs parameterized SQL".into()),
            }],
            review_reminders: vec![ReviewReminderItem {
                uid: "DEC-1".into(), title: "Title DEC-1".into(), review_horizon_days: 180,
            }],
            active_grants: vec![],
        }
    }

    #[test]
    fn session_dedup_suppresses_nodes_revoked_symbols_reminders_and_caps_at_512() {
        let cache = SessionDedupCache::with_boot_secret([0x5Au8; 32]);
        let mut seqs = HashMap::from([("DEC-1".to_string(), 10u64)]);
        let env = sample_envelope();

        // 1. `None` session_id never filters.
        let (none_env, none_nonce, _) = cache.filter_and_record_envelope(None, env.clone(), &seqs);
        assert_eq!((none_env.active_nodes.len(), none_env.revoked_decisions.len(), none_env.code_symbols.len(), none_env.review_reminders.len()), (1, 1, 1, 1));
        assert!(none_nonce.is_none());

        // 2. Turn 1 emits all sections; Turn 2 suppresses unchanged items across every section.
        let (t1, n1, saved1) = cache.filter_and_record_envelope(Some("sess-a"), env.clone(), &seqs);
        assert_eq!((t1.active_nodes.len(), t1.revoked_decisions.len(), t1.code_symbols.len(), t1.review_reminders.len()), (1, 1, 1, 1));
        assert_eq!(saved1, 0);
        let (t2, n2, saved2) = cache.filter_and_record_envelope(Some("sess-a"), env.clone(), &seqs);
        assert!(t2.active_nodes.is_empty() && t2.revoked_decisions.is_empty() && t2.code_symbols.is_empty() && t2.review_reminders.is_empty());
        assert!(saved2 > 0);
        assert_eq!(n1, n2);

        // 3. Advancing `wal_seq` re-injects updated `DEC-1` + reminder while keeping unchanged revoked/symbols suppressed.
        seqs.insert("DEC-1".to_string(), 11u64);
        let (t3, _, _) = cache.filter_and_record_envelope(Some("sess-a"), env.clone(), &seqs);
        assert_eq!((t3.active_nodes.len(), t3.review_reminders.len(), t3.revoked_decisions.len(), t3.code_symbols.len()), (1, 1, 0, 0));

        // 4. Updating revoked body or adding a new symbol re-emits only changed/new items.
        let mut updated = env.clone();
        updated.revoked_decisions[0].body = "Superseded by v2 prepared statements.".into();
        updated.code_symbols.push(CodeSymbolItem {
            file_path: "src/db.rs".into(), symbol: "db::exec_tx".into(), kind: "Function".into(),
            display_name: "exec_tx".into(), doc_summary: None,
        });
        let (t4, _, _) = cache.filter_and_record_envelope(Some("sess-a"), updated, &seqs);
        assert_eq!((t4.active_nodes.len(), t4.review_reminders.len(), t4.revoked_decisions.len(), t4.code_symbols.len()), (0, 0, 1, 1));
        assert_eq!(t4.code_symbols[0].symbol, "db::exec_tx");

        // 5. LRU cap strictly bounds tracked sessions at `<= 512`.
        for i in 0..530 {
            let _ = cache.filter_and_record_envelope(Some(&format!("bulk-sess-{i}")), env.clone(), &seqs);
        }
        assert_eq!(cache.tracked_session_count(), MAX_SESSION_DEDUP_ENTRIES);
    }

    #[test]
    fn session_dedup_grants_issuance_suppression_delta_and_compaction_epoch() {
        let cache = SessionDedupCache::with_boot_secret([0xA5u8; 32]);
        let seqs = HashMap::new();
        let g1 = ActiveGrantItem {
            grant_id: "GRT-DEDUP-01".to_string(),
            tier: "2a".to_string(),
            cap: "fs_write".to_string(),
            scope: ".github/workflows/rust-ci.yml".to_string(),
            mode: "once".to_string(),
            expires_at: Some("2026-11-24T18:00:00Z".to_string()),
            status: "active".to_string(),
        };
        let g2 = ActiveGrantItem {
            grant_id: "GRT-DEDUP-02".to_string(),
            tier: "2a".to_string(),
            cap: "fs_read".to_string(),
            scope: "scripts/check.sh".to_string(),
            mode: "ttl".to_string(),
            expires_at: Some("2026-11-24T19:00:00Z".to_string()),
            status: "active".to_string(),
        };

        let k0 = compute_scoped_session_key_with_epoch("sess-grt", "ws:1", "cloud_llm", None, None);
        let k1 = compute_scoped_session_key_with_epoch(
            "sess-grt",
            "ws:1",
            "cloud_llm",
            None,
            Some("count=1"),
        );
        assert_ne!(k0, k1);

        // Turn 1: emits active GRT-DEDUP-01.
        let env1 = RecallEnvelopeData {
            active_grants: vec![g1.clone()],
            ..RecallEnvelopeData::default()
        };
        let (t1, n1, saved1) = cache.filter_and_record_envelope(Some(&k0), env1.clone(), &seqs);
        assert_eq!(t1.active_grants.len(), 1);
        assert_eq!(t1.active_grants[0].status, "active");
        assert_eq!(saved1, 0);

        // Turn 2: unchanged active grant suppressed (0 repeated tokens).
        let (t2, n2, saved2) = cache.filter_and_record_envelope(Some(&k0), env1, &seqs);
        assert!(t2.active_grants.is_empty());
        assert!(saved2 > 0);
        assert_eq!(n1, n2);

        // Turn 3: GRT-DEDUP-01 consumed/revoked (absent from active list) + GRT-DEDUP-02 issued.
        let mut g1_consumed = g1.clone();
        g1_consumed.status = "consumed".to_string();
        let inactive = HashMap::from([(g1.grant_id.clone(), g1_consumed)]);
        let env3 = RecallEnvelopeData {
            active_grants: vec![g2.clone()],
            ..RecallEnvelopeData::default()
        };
        let (t3, _, _) = cache.filter_envelope_scoped_with_grant_deltas(
            Some(&k0),
            env3.clone(),
            &seqs,
            &inactive,
        );
        let rep3 = crate::xml_envelope::render_cortex_context_xml_with_report(
            n1.as_deref().unwrap(),
            &t3,
            1200,
        )
        .unwrap();
        cache.record_rendered_scoped(Some(&k0), &t3, &rep3, &seqs);
        assert_eq!(t3.active_grants.len(), 2);
        assert!(t3.active_grants.iter().any(|g| g.grant_id == "GRT-DEDUP-01" && g.status == "consumed"));
        assert!(t3.active_grants.iter().any(|g| g.grant_id == "GRT-DEDUP-02" && g.status == "active"));

        // Turn 4: both consumed delta and unchanged active grant suppressed!
        let (t4, _, _) = cache.filter_envelope_scoped_with_grant_deltas(
            Some(&k0),
            env3.clone(),
            &seqs,
            &inactive,
        );
        assert!(t4.active_grants.is_empty());

        // Turn 5: compaction_epoch increments -> re-emits active GRT-DEDUP-02, omits dead GRT-DEDUP-01!
        let (t5, n5, _) = cache.filter_envelope_scoped_with_grant_deltas(
            Some(&k1),
            env3,
            &seqs,
            &inactive,
        );
        assert_ne!(n1, n5);
        assert_eq!(t5.active_grants.len(), 1);
        assert_eq!(t5.active_grants[0].grant_id, "GRT-DEDUP-02");
        assert_eq!(t5.active_grants[0].status, "active");
    }

    #[test]
    fn step3_b4_partial_distilled_node_emits_newly_pierced_clauses_on_turn2_while_deduping_repeats() {
        let cache = SessionDedupCache::with_boot_secret([0x66u8; 32]);
        let seqs = HashMap::from([("ADR-0006".to_string(), 42u64)]);
        let mk_slice = |body: &str, omitted: usize| RecallEnvelopeData {
            active_nodes: vec![RecallNodeItem {
                uid: "ADR-0006".into(),
                node_type: "DECISION".into(),
                title: "Runtime & FFI Isolation".into(),
                body: body.into(),
                epistemic_status: "HUMAN_VERIFIED".into(),
                reversibility: "one_way_door".into(),
                sensitivity: "public".into(),
                omitted_clauses: omitted,
            }],
            ..RecallEnvelopeData::default()
        };

        let slice1 = mk_slice("- Shared Pure-Rust SpFairseqTokenizer loads SentencePiece.", 12);
        let slice2 = mk_slice("- Mechanical #![forbid(unsafe_code)] across cortex-core.", 12);

        // Turn 1: §1 emitted.
        let (t1, _, _) = cache.filter_and_record_envelope(Some("sess-b4"), slice1.clone(), &seqs);
        assert_eq!(t1.active_nodes.len(), 1);

        // Turn 2: identical §1 repeat is cleanly deduplicated.
        let (t2, _, saved2) = cache.filter_and_record_envelope(Some("sess-b4"), slice1.clone(), &seqs);
        assert!(t2.active_nodes.is_empty(), "identical partial slice must still deduplicate");
        assert!(saved2 > 0);

        // Turn 3: new query pierces previously omitted §3 clauses on the SAME wal_seq -> MUST emit!
        let (t3, _, _) = cache.filter_and_record_envelope(Some("sess-b4"), slice2.clone(), &seqs);
        assert_eq!(
            t3.active_nodes.len(),
            1,
            "newly pierced omitted clauses must NOT be suppressed by Turn 1 wal_seq"
        );
        assert!(t3.active_nodes[0].body.contains("#![forbid(unsafe_code)]"));

        // Turn 4: returning to §1 does not ping-pong because both slices are remembered (cap=4).
        let (t4, _, _) = cache.filter_and_record_envelope(Some("sess-b4"), slice1, &seqs);
        assert!(t4.active_nodes.is_empty(), "remembered §1 slice must not ping-pong");

        // Turn 5: WAL seq advances (ADR updated) -> re-emits even for previously seen text.
        let seqs_v2 = HashMap::from([("ADR-0006".to_string(), 43u64)]);
        let (t5, _, _) = cache.filter_and_record_envelope(Some("sess-b4"), slice2, &seqs_v2);
        assert_eq!(t5.active_nodes.len(), 1);

        // R2-1: Stage-1 omitted_clauses == 0, but Stage-2 XML budget omits clauses (`rendered_partial_active_uids`):
        // Turn 2 with re-ordered clauses on the SAME wal_seq MUST emit instead of being suppressed!
        let medium_body_turn1 = "\
- Clause 1: Enforce deterministic SHA-256 verification across every model artifact before tensor initialization.\n\
- Clause 2: Bind backend-qualified model_id tags so distinct runtime snapshots never cross-pollinate.\n\
- Clause 3: Isolate all forty POSIX FFI unsafe blocks strictly inside audited crates/cortex-sys wrappers.\n\
- Clause 4: Enforce mechanical #![forbid(unsafe_code)] across cortex-core, cortex-admin, and cortex-cli.\n";
        let medium_body_turn2 = "\
- Clause 4: Enforce mechanical #![forbid(unsafe_code)] across cortex-core, cortex-admin, and cortex-cli.\n\
- Clause 3: Isolate all forty POSIX FFI unsafe blocks strictly inside audited crates/cortex-sys wrappers.\n\
- Clause 1: Enforce deterministic SHA-256 verification across every model artifact before tensor initialization.\n\
- Clause 2: Bind backend-qualified model_id tags so distinct runtime snapshots never cross-pollinate.\n";
        let env_r2_t1 = mk_slice(medium_body_turn1, 0);
        let env_r2_t2 = mk_slice(medium_body_turn2, 0);
        let (f1, n_r2, _) = cache.filter_envelope_scoped(Some("sess-r2-stage2"), env_r2_t1, &seqs);
        let rep1 = crate::xml_envelope::render_cortex_context_xml_with_report_for_query(
            n_r2.as_deref().unwrap(),
            &f1,
            160,
            Some("SHA-256 model"),
        )
        .unwrap();
        assert!(
            rep1.rendered_partial_active_uids.contains("ADR-0006"),
            "Stage-2 tight budget must record ADR-0006 as partially delivered: {:?}",
            rep1
        );
        cache.record_rendered_scoped(Some("sess-r2-stage2"), &f1, &rep1, &seqs);

        let (f2, _, _) = cache.filter_envelope_scoped(Some("sess-r2-stage2"), env_r2_t2, &seqs);
        assert_eq!(
            f2.active_nodes.len(),
            1,
            "R2-1: Stage-2-only partial delivery must NOT suppress Turn 2's re-ordered clauses"
        );
        assert!(f2.active_nodes[0].body.starts_with("- Clause 4:"));
    }

    #[test]
    fn df314_45_has_session_tracks_fresh_vs_active_and_resets_across_compaction_epoch() {
        let cache = SessionDedupCache::with_boot_secret([0x45u8; 32]);
        let seqs = HashMap::from([("DEC-1".to_string(), 1u64)]);
        let k0 = compute_scoped_session_key_with_epoch("sess-df45", "ws:1", "cloud_llm", None, None);
        let k1 = compute_scoped_session_key_with_epoch(
            "sess-df45",
            "ws:1",
            "cloud_llm",
            None,
            Some("epoch=1"),
        );

        assert!(!cache.has_session(None));
        assert!(!cache.has_session(Some("   ")));
        assert!(!cache.has_session(Some(&k0)));

        let _ = cache.filter_and_record_envelope(Some(&k0), sample_envelope(), &seqs);
        assert!(cache.has_session(Some(&k0)));
        assert!(!cache.has_session(Some(&k1)), "new compaction epoch must appear as fresh session");
    }
}