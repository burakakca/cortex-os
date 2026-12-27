//! Bounded `LRU-4096` hybrid recall response cache (`§3.4`) and bounded `LRU-512` revoked
//! (`DEPRECATED`) passage embedding cache eliminating per-recall neural re-embedding.

#![forbid(unsafe_code)]

use super::RecallResponse;
use crate::db::CodeDbCacheStamp;
use crate::schema::NodeRecord;
use crate::tensor::Embedder;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub const QUERY_LRU_CAPACITY: usize = 4096;
pub const REVOKED_EMBED_LRU_CAPACITY: usize = 512;
pub const COGNITIVE_EMBED_LRU_CAPACITY: usize = 256;
pub const QUERY_EMBED_LRU_CAPACITY: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct CacheKey {
    pub(super) normalized_query: String,
    pub(super) namespace: String,
    pub(super) egress_mode: &'static str,
    pub(super) snapshot_epoch: u64,
    pub(super) last_wal_seq: u64,
    pub(super) top_k: usize,
    pub(super) token_budget: usize,
    pub(super) now_iso_opt: Option<String>,
    pub(super) code_db_stamp: Option<CodeDbCacheStamp>,
    pub(super) workspace_head_sha: Option<String>,
    pub(super) active_paths: Vec<String>,
    pub(super) path_scope_mode: crate::path_globs::PathGlobScopeMode,
    pub(super) decision_head_fingerprint: Option<u64>,
    pub(super) include_revoked: bool,
    pub(super) allow_multi_clause: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RevokedEmbedKey {
    namespace: String,
    uid: String,
    node_type: crate::schema::NodeType,
    rev_seq: i64,
    wal_seq: i64,
    model_id: String,
    content_hash: [u8; 32],
}

fn compute_text_content_hash(title: &str, body: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&(title.len() as u64).to_le_bytes());
    h.update(title.as_bytes());
    h.update(&(body.len() as u64).to_le_bytes());
    h.update(body.as_bytes());
    *h.finalize().as_bytes()
}

fn compute_revoked_content_hash(
    node_type: crate::schema::NodeType,
    title: &str,
    body: &str,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    let nt = node_type.as_str();
    h.update(&(nt.len() as u64).to_le_bytes());
    h.update(nt.as_bytes());
    h.update(&(title.len() as u64).to_le_bytes());
    h.update(title.as_bytes());
    h.update(&(body.len() as u64).to_le_bytes());
    h.update(body.as_bytes());
    *h.finalize().as_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CognitiveEmbedKey {
    namespace: String,
    model_id: String,
    content_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct QueryEmbedKey {
    namespace: String,
    model_id: String,
    query_hash: [u8; 32],
}

fn compute_query_embed_hash(query: &str) -> [u8; 32] {
    let trimmed = query.trim();
    let mut h = blake3::Hasher::new();
    h.update(b"cortex-query-embed-v1\0");
    h.update(&(trimmed.len() as u64).to_le_bytes());
    h.update(trimmed.as_bytes());
    *h.finalize().as_bytes()
}

type CognitiveEmbedLruState = (
    VecDeque<CognitiveEmbedKey>,
    HashMap<CognitiveEmbedKey, Arc<[f32]>>,
);

type QueryEmbedLruState = (
    VecDeque<QueryEmbedKey>,
    HashMap<QueryEmbedKey, Arc<[f32]>>,
);

type RevokedEmbedLruState = (
    VecDeque<RevokedEmbedKey>,
    HashMap<RevokedEmbedKey, Arc<[f32]>>,
);

/// Bounded `LRU-4096` query response cache + bounded `LRU-512` revoked-passage vector cache
/// + bounded `LRU-256` cognitive passage vector cache + bounded `LRU-128` query vector cache.
pub struct QueryLruCache {
    capacity: usize,
    recall_generation: AtomicU64,
    inner: Mutex<(VecDeque<CacheKey>, HashMap<CacheKey, RecallResponse>)>,
    revoked_embeds: Mutex<RevokedEmbedLruState>,
    cognitive_embeds: Mutex<CognitiveEmbedLruState>,
    query_embeds: Mutex<QueryEmbedLruState>,
}

impl Default for QueryLruCache {
    fn default() -> Self {
        Self::new(QUERY_LRU_CAPACITY)
    }
}

impl QueryLruCache {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            recall_generation: AtomicU64::new(0),
            inner: Mutex::new((VecDeque::with_capacity(cap), HashMap::with_capacity(cap))),
            revoked_embeds: Mutex::new((
                VecDeque::with_capacity(REVOKED_EMBED_LRU_CAPACITY),
                HashMap::with_capacity(REVOKED_EMBED_LRU_CAPACITY),
            )),
            cognitive_embeds: Mutex::new((
                VecDeque::with_capacity(COGNITIVE_EMBED_LRU_CAPACITY),
                HashMap::with_capacity(COGNITIVE_EMBED_LRU_CAPACITY),
            )),
            query_embeds: Mutex::new((
                VecDeque::with_capacity(QUERY_EMBED_LRU_CAPACITY),
                HashMap::with_capacity(QUERY_EMBED_LRU_CAPACITY),
            )),
        }
    }

    pub(super) fn recall_generation(&self) -> u64 {
        self.recall_generation.load(Ordering::Acquire)
    }

    pub(super) fn get(&self, key: &CacheKey) -> Option<RecallResponse> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let (order, map) = &mut *guard;
        let resp = map.get(key)?.clone();
        if let Some(pos) = order.iter().position(|k| k == key) {
            order.remove(pos);
        }
        order.push_back(key.clone());
        Some(resp)
    }

    pub(super) fn insert_if_generation(
        &self,
        key: CacheKey,
        value: RecallResponse,
        expected_generation: u64,
    ) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.recall_generation.load(Ordering::Acquire) != expected_generation {
            return;
        }
        let (order, map) = &mut *guard;
        if map.contains_key(&key) {
            if let Some(pos) = order.iter().position(|k| k == &key) {
                order.remove(pos);
            }
        } else if map.len() >= self.capacity
            && let Some(oldest) = order.pop_front()
        {
            map.remove(&oldest);
        }
        order.push_back(key.clone());
        map.insert(key, value);
    }

    /// Clear cached recall responses and advance the monotonic generation (e.g. when
    /// `CortexEngine::set_decision_head` swaps the active classifier) so concurrent in-flight
    /// recalls started under a previous head cannot repopulate stale entries, while preserving
    /// expensive passage embedding caches.
    pub fn clear_recall_responses(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.recall_generation.fetch_add(1, Ordering::AcqRel);
        guard.0.clear();
        guard.1.clear();
    }

    /// Return the cached passage embedding for a `DEPRECATED` [`NodeRecord`], or compute & cache
    /// it outside the mutex lock (keyed strictly by `(namespace, uid, node_type, rev_seq, wal_seq,
    /// model_id, length-prefixed 32-byte blake3(node_type, title, body))` for full tenant,
    /// node-type, model, and raw-SQL mutation isolation).
    pub(super) fn get_or_embed_revoked_passage(
        &self,
        rec: &NodeRecord,
        embedder: &dyn Embedder,
        expected_dim: usize,
    ) -> Arc<[f32]> {
        let key = RevokedEmbedKey {
            namespace: rec.namespace.clone(),
            uid: rec.uid.clone(),
            node_type: rec.node_type,
            rev_seq: rec.rev_seq,
            wal_seq: rec.wal_seq,
            model_id: embedder.model_id().to_string(),
            content_hash: compute_revoked_content_hash(rec.node_type, &rec.title, &rec.body),
        };
        {
            let mut guard = self
                .revoked_embeds
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let (order, map) = &mut *guard;
            if expected_dim > 0
                && let Some(vec) = map.get(&key).cloned()
                && vec.len() == expected_dim
                && vec.iter().all(|v| v.is_finite())
            {
                if let Some(pos) = order.iter().position(|k| k == &key) {
                    order.remove(pos);
                }
                order.push_back(key);
                return vec;
            }
        }
        // Run potentially expensive neural passage inference WITHOUT holding the cache mutex.
        let computed: Arc<[f32]> = Arc::from(crate::bpe_budget::embed_node_passage(
            embedder,
            rec.node_type,
            &rec.title,
            &rec.body,
        ));
        if expected_dim > 0
            && computed.len() == expected_dim
            && computed.iter().all(|v| v.is_finite())
        {
            let mut guard = self
                .revoked_embeds
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let (order, map) = &mut *guard;
            if map.contains_key(&key) {
                if let Some(pos) = order.iter().position(|k| k == &key) {
                    order.remove(pos);
                }
            } else if map.len() >= REVOKED_EMBED_LRU_CAPACITY
                && let Some(oldest) = order.pop_front()
            {
                map.remove(&oldest);
            }
            order.push_back(key.clone());
            map.insert(key, Arc::clone(&computed));
        }
        computed
    }

    /// Return the cached passage embedding for a constitutional axiom or `guardian_watch` domain,
    /// or compute & cache it outside the mutex lock (keyed strictly by `(namespace, model_id,
    /// length-prefixed 32-byte blake3(title, body))` so constitution edits auto-invalidate and
    /// cross-tenant/embedder boundaries remain isolated).
    pub(crate) fn get_or_embed_cognitive_passage(
        &self,
        namespace: &str,
        title: &str,
        body: &str,
        embedder: &dyn Embedder,
    ) -> Arc<[f32]> {
        let expected_dim = embedder.dim();
        if !embedder.is_neural_e5() || expected_dim == 0 {
            return Arc::from(embedder.embed_passage(title, body));
        }
        let key = CognitiveEmbedKey {
            namespace: namespace.to_string(),
            model_id: embedder.model_id().to_string(),
            content_hash: compute_text_content_hash(title, body),
        };
        {
            let mut guard = self
                .cognitive_embeds
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let (order, map) = &mut *guard;
            if let Some(vec) = map.get(&key).cloned()
                && vec.len() == expected_dim
                && vec.iter().all(|v| v.is_finite())
            {
                if let Some(pos) = order.iter().position(|k| k == &key) {
                    order.remove(pos);
                }
                order.push_back(key);
                return vec;
            }
        }
        let computed: Arc<[f32]> = Arc::from(embedder.embed_passage(title, body));
        if computed.len() == expected_dim && computed.iter().all(|v| v.is_finite()) {
            let mut guard = self
                .cognitive_embeds
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let (order, map) = &mut *guard;
            if map.contains_key(&key) {
                if let Some(pos) = order.iter().position(|k| k == &key) {
                    order.remove(pos);
                }
            } else if map.len() >= COGNITIVE_EMBED_LRU_CAPACITY
                && let Some(oldest) = order.pop_front()
            {
                map.remove(&oldest);
            }
            order.push_back(key.clone());
            map.insert(key, Arc::clone(&computed));
        }
        computed
    }

    /// Look up a cached query embedding vector without running inference on miss.
    pub(crate) fn get_cached_query_vec(
        &self,
        namespace: &str,
        query: &str,
        embedder: &dyn Embedder,
    ) -> Option<Vec<f32>> {
        let expected_dim = embedder.dim();
        if !embedder.is_neural_e5() || expected_dim == 0 {
            return None;
        }
        let key = QueryEmbedKey {
            namespace: namespace.to_string(),
            model_id: embedder.model_id().to_string(),
            query_hash: compute_query_embed_hash(query),
        };
        let mut guard = self.query_embeds.lock().unwrap_or_else(|e| e.into_inner());
        let (order, map) = &mut *guard;
        let vec = map.get(&key).cloned()?;
        if vec.len() != expected_dim || !vec.iter().all(|v| v.is_finite()) {
            return None;
        }
        if let Some(pos) = order.iter().position(|k| k == &key) {
            order.remove(pos);
        }
        order.push_back(key);
        Some(vec.to_vec())
    }

    /// Return the cached query embedding for `(namespace, model_id, query)`, or compute and
    /// cache it outside the mutex lock so warm `steelman`/`socratic` calls avoid re-embedding.
    pub(crate) fn get_or_embed_query(
        &self,
        namespace: &str,
        query: &str,
        embedder: &dyn Embedder,
    ) -> Vec<f32> {
        let trimmed = query.trim();
        let expected_dim = embedder.dim();
        if !embedder.is_neural_e5() || expected_dim == 0 {
            return embedder.embed_query(trimmed);
        }
        if let Some(cached) = self.get_cached_query_vec(namespace, trimmed, embedder) {
            return cached;
        }
        let computed = embedder.embed_query(trimmed);
        if computed.len() == expected_dim && computed.iter().all(|v| v.is_finite()) {
            let key = QueryEmbedKey {
                namespace: namespace.to_string(),
                model_id: embedder.model_id().to_string(),
                query_hash: compute_query_embed_hash(trimmed),
            };
            let stored: Arc<[f32]> = Arc::from(computed.as_slice());
            let mut guard = self.query_embeds.lock().unwrap_or_else(|e| e.into_inner());
            let (order, map) = &mut *guard;
            if map.contains_key(&key) {
                if let Some(pos) = order.iter().position(|k| k == &key) {
                    order.remove(pos);
                }
            } else if map.len() >= QUERY_EMBED_LRU_CAPACITY
                && let Some(oldest) = order.pop_front()
            {
                map.remove(&oldest);
            }
            order.push_back(key.clone());
            map.insert(key, stored);
        }
        computed
    }

    /// Pre-warm bounded `cognitive_embeds` for every axiom and `guardian_watch` entry in
    /// `constitution`. Calls `before_each()` before every neural forward pass and aborts
    /// immediately if it returns `false`.
    pub fn prewarm_cognitive_passages(
        &self,
        namespace: &str,
        constitution: &crate::exocortex::Constitution,
        embedder: &dyn Embedder,
        mut before_each: impl FnMut() -> bool,
    ) {
        if !embedder.is_neural_e5() || embedder.dim() == 0 {
            return;
        }
        for ax in &constitution.axioms {
            if !before_each() {
                return;
            }
            let _ =
                self.get_or_embed_cognitive_passage(namespace, &ax.id, &ax.statement, embedder);
        }
        for g in &constitution.expertise_map.guardian_watch {
            if !before_each() {
                return;
            }
            let _ = self.get_or_embed_cognitive_passage(namespace, "", &g.domain, embedder);
        }
    }
}
