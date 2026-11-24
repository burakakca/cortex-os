//! Bounded `(session_id -> uid -> wal_seq)` delta deduplication cache across `active_nodes`,
//! `revoked_decisions`, `code_symbols`, and `review_reminders`, plus deterministic session-scoped
//! `BLAKE3_keyed(daemon_boot_secret, session_id)` XML nonce derivation (`D4`).

#![forbid(unsafe_code)]

use crate::xml_envelope::{
    CodeSymbolItem, RecallEnvelopeData, RecallNodeItem, RenderedEnvelopeReport, RevokedDecisionItem,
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
        h.update(p);
        h.update(b"\0");
    }
    let mut le = [0u8; 8];
    le.copy_from_slice(&h.finalize().as_bytes()[..8]);
    u64::from_le_bytes(le).max(1)
}

fn fallback_node_version_tag(n: &RecallNodeItem) -> u64 {
    hash_u64_nonzero(&[n.uid.as_bytes(), n.title.as_bytes(), n.body.as_bytes(), n.epistemic_status.as_bytes()])
}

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

fn insert_bounded<K: Eq + Hash>(map: &mut HashMap<K, u64>, key: K, ver: u64) {
    if !map.contains_key(&key) && map.len() >= MAX_TRACKED_ITEMS_PER_SESSION {
        map.clear();
    }
    map.insert(key, ver);
}

#[derive(Debug, Default)]
struct SessionEntry {
    sent_nodes: HashMap<String, u64>,
    sent_revoked: HashMap<String, u64>,
    sent_symbols: HashMap<(String, String), u64>,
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

    /// Read-only filter suppressing previously rendered unchanged items for `scoped_key_opt`
    /// without recording new candidates until after XML budget rendering succeeds.
    pub fn filter_envelope_scoped(
        &self,
        scoped_key_opt: Option<&str>,
        mut envelope: RecallEnvelopeData,
        node_wal_seqs: &HashMap<String, u64>,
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
            let ver = node_wal_seqs.get(&node.uid).copied().filter(|&w| w > 0)
                .unwrap_or_else(|| fallback_node_version_tag(&node));
            if entry.sent_nodes.get(&node.uid) == Some(&ver) {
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
        {
            return;
        }
        let active_set: HashSet<&str> = report.rendered_active_uids.iter().map(String::as_str).collect();
        let revoked_set: HashSet<&str> = report.rendered_revoked_uids.iter().map(String::as_str).collect();
        let sym_set: HashSet<(&str, &str)> = report.rendered_symbols.iter().map(|(f, s)| (f.as_str(), s.as_str())).collect();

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
                let ver = node_wal_seqs.get(&node.uid).copied().filter(|&w| w > 0)
                    .unwrap_or_else(|| fallback_node_version_tag(node));
                insert_bounded(&mut entry.sent_nodes, node.uid.clone(), ver);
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
            }],
            revoked_decisions: vec![RevokedDecisionItem {
                uid: "REV-1".into(), title: "Legacy raw SQL".into(),
                body: "Superseded due to injection risk.".into(), sensitivity: "shareable".into(),
            }],
            code_symbols: vec![CodeSymbolItem {
                file_path: "src/db.rs".into(), symbol: "db::query_safe".into(), kind: "Function".into(),
                display_name: "query_safe".into(), doc_summary: Some("Runs parameterized SQL".into()),
            }],
            review_reminders: vec![ReviewReminderItem {
                uid: "DEC-1".into(), title: "Title DEC-1".into(), review_horizon_days: 180,
            }],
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
}