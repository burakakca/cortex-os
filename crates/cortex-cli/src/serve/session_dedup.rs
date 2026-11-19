//! Bounded `(session_id -> uid -> wal_seq)` delta deduplication cache and deterministic
//! session-scoped `BLAKE3_keyed(daemon_boot_secret, session_id)` XML nonce derivation (`D4`).

#![forbid(unsafe_code)]

use crate::xml_envelope::{RecallEnvelopeData, RecallNodeItem};
use cortex_core::estimate_bpe_tokens;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Hard cap on tracked interactive sessions in `SessionDedupCache` (`<= 512` sessions).
pub const MAX_SESSION_DEDUP_ENTRIES: usize = 512;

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
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cortex-daemon-boot-fallback:");
    hasher.update(&std::process::id().to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Derive a deterministic 128-bit (`32` lowercase hex chars) session-scoped XML boundary nonce
/// via `BLAKE3_keyed(daemon_boot_secret, session_id)`.
pub fn derive_session_nonce_hex(boot_secret: &[u8; 32], session_id: &str) -> String {
    let mac = blake3::keyed_hash(boot_secret, session_id.as_bytes()).to_hex();
    mac.as_str()[..32].to_string()
}

fn fallback_node_version_tag(node: &RecallNodeItem) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(node.uid.as_bytes());
    h.update(b"\0");
    h.update(node.title.as_bytes());
    h.update(b"\0");
    h.update(node.body.as_bytes());
    h.update(b"\0");
    h.update(node.epistemic_status.as_bytes());
    let bytes = h.finalize();
    let mut le = [0u8; 8];
    le.copy_from_slice(&bytes.as_bytes()[..8]);
    u64::from_le_bytes(le).max(1)
}

#[derive(Debug, Default)]
struct SessionEntry {
    sent_nodes: HashMap<String, u64>,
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
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .len()
    }

    /// Filter out already-sent unchanged `active_nodes` when `session_id_opt` is `Some(...)`.
    /// When `session_id_opt` is `None` (or blank), returns `(envelope, None, 0)` untouched.
    pub fn filter_and_record_envelope(
        &self,
        session_id_opt: Option<&str>,
        mut envelope: RecallEnvelopeData,
        node_wal_seqs: &HashMap<String, u64>,
    ) -> (RecallEnvelopeData, Option<String>, u64) {
        let Some(sid) = session_id_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            return (envelope, None, 0);
        };

        let nonce = derive_session_nonce_hex(&self.boot_secret, sid);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.clock_tick = guard.clock_tick.saturating_add(1);
        let tick = guard.clock_tick;

        if !guard.sessions.contains_key(sid) && guard.sessions.len() >= MAX_SESSION_DEDUP_ENTRIES {
            if let Some(oldest_key) = guard
                .sessions
                .iter()
                .min_by_key(|(_, v)| v.last_access_tick)
                .map(|(k, _)| k.clone())
            {
                guard.sessions.remove(&oldest_key);
            }
        }

        let entry = guard.sessions.entry(sid.to_string()).or_default();
        entry.last_access_tick = tick;

        let mut kept = Vec::with_capacity(envelope.active_nodes.len());
        let mut saved_tokens = 0u64;

        for node in envelope.active_nodes {
            let wal_seq = node_wal_seqs
                .get(&node.uid)
                .copied()
                .filter(|&w| w > 0)
                .unwrap_or_else(|| fallback_node_version_tag(&node));

            if entry.sent_nodes.get(&node.uid) == Some(&wal_seq) {
                let est = estimate_bpe_tokens(&node.title) + estimate_bpe_tokens(&node.body);
                saved_tokens = saved_tokens.saturating_add(est as u64);
            } else {
                entry.sent_nodes.insert(node.uid.clone(), wal_seq);
                kept.push(node);
            }
        }

        envelope.active_nodes = kept;
        (envelope, Some(nonce), saved_tokens)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_node(uid: &str, body: &str) -> RecallNodeItem {
        RecallNodeItem {
            uid: uid.to_string(),
            node_type: "DECISION".to_string(),
            title: format!("Title {uid}"),
            body: body.to_string(),
            epistemic_status: "HUMAN_VERIFIED".to_string(),
            reversibility: "one_way_door".to_string(),
            sensitivity: "shareable".to_string(),
        }
    }

    #[test]
    fn session_dedup_suppresses_unchanged_nodes_reinjects_updates_and_caps_at_512() {
        let cache = SessionDedupCache::with_boot_secret([0x5Au8; 32]);
        let mut seqs = HashMap::new();
        seqs.insert("DEC-1".to_string(), 10u64);

        let env = RecallEnvelopeData {
            active_nodes: vec![sample_node("DEC-1", "Enforce parameterized SQL queries.")],
            ..RecallEnvelopeData::default()
        };

        // 1. `None` session_id never filters.
        let (none_env, none_nonce, _) = cache.filter_and_record_envelope(None, env.clone(), &seqs);
        assert_eq!(none_env.active_nodes.len(), 1);
        assert!(none_nonce.is_none());

        // 2. Turn 1 for `sess-a` emits `DEC-1`; Turn 2 suppresses unchanged `DEC-1` with identical nonce.
        let (t1, n1, saved1) = cache.filter_and_record_envelope(Some("sess-a"), env.clone(), &seqs);
        assert_eq!(t1.active_nodes.len(), 1);
        assert_eq!(saved1, 0);
        let (t2, n2, saved2) = cache.filter_and_record_envelope(Some("sess-a"), env.clone(), &seqs);
        assert!(t2.active_nodes.is_empty());
        assert!(saved2 > 0);
        assert_eq!(n1, n2);

        // 3. Advancing `wal_seq` re-injects updated `DEC-1` immediately.
        seqs.insert("DEC-1".to_string(), 11u64);
        let (t3, _, _) = cache.filter_and_record_envelope(Some("sess-a"), env.clone(), &seqs);
        assert_eq!(t3.active_nodes.len(), 1);

        // 4. LRU cap strictly bounds tracked sessions at `<= 512`.
        for i in 0..530 {
            let sid = format!("bulk-sess-{i}");
            let _ = cache.filter_and_record_envelope(Some(&sid), env.clone(), &seqs);
        }
        assert_eq!(cache.tracked_session_count(), MAX_SESSION_DEDUP_ENTRIES);
    }
}
