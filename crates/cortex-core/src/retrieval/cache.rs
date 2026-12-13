//! Bounded `LRU-4096` hybrid recall response cache (`§3.4`) and bounded `LRU-512` revoked
//! (`DEPRECATED`) passage embedding cache eliminating per-recall neural re-embedding.

#![forbid(unsafe_code)]

use super::RecallResponse;
use crate::db::CodeDbCacheStamp;
use crate::schema::NodeRecord;
use crate::tensor::Embedder;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

pub const QUERY_LRU_CAPACITY: usize = 4096;
pub const REVOKED_EMBED_LRU_CAPACITY: usize = 512;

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
    pub(super) active_paths: Vec<String>,
    pub(super) path_scope_mode: crate::path_globs::PathGlobScopeMode,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RevokedEmbedKey {
    namespace: String,
    uid: String,
    rev_seq: i64,
    wal_seq: i64,
    model_id: String,
    content_hash: [u8; 32],
}

fn compute_revoked_content_hash(title: &str, body: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&(title.len() as u64).to_le_bytes());
    h.update(title.as_bytes());
    h.update(&(body.len() as u64).to_le_bytes());
    h.update(body.as_bytes());
    *h.finalize().as_bytes()
}

type RevokedEmbedLruState = (
    VecDeque<RevokedEmbedKey>,
    HashMap<RevokedEmbedKey, Arc<[f32]>>,
);

/// Bounded `LRU-4096` query response cache (§3.4) + bounded `LRU-512` revoked-passage vector cache.
pub struct QueryLruCache {
    capacity: usize,
    inner: Mutex<(VecDeque<CacheKey>, HashMap<CacheKey, RecallResponse>)>,
    revoked_embeds: Mutex<RevokedEmbedLruState>,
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
            inner: Mutex::new((VecDeque::with_capacity(cap), HashMap::with_capacity(cap))),
            revoked_embeds: Mutex::new((
                VecDeque::with_capacity(REVOKED_EMBED_LRU_CAPACITY),
                HashMap::with_capacity(REVOKED_EMBED_LRU_CAPACITY),
            )),
        }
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

    pub(super) fn insert(&self, key: CacheKey, value: RecallResponse) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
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

    /// Return the cached passage embedding for a `DEPRECATED` [`NodeRecord`], or compute & cache
    /// it outside the mutex lock (keyed strictly by `(namespace, uid, rev_seq, wal_seq, model_id,
    /// length-prefixed 32-byte blake3(title, body))` for full tenant, model, and raw-SQL mutation
    /// isolation).
    pub(super) fn get_or_embed_revoked_passage(
        &self,
        rec: &NodeRecord,
        embedder: &dyn Embedder,
        expected_dim: usize,
    ) -> Arc<[f32]> {
        let key = RevokedEmbedKey {
            namespace: rec.namespace.clone(),
            uid: rec.uid.clone(),
            rev_seq: rec.rev_seq,
            wal_seq: rec.wal_seq,
            model_id: embedder.model_id().to_string(),
            content_hash: compute_revoked_content_hash(&rec.title, &rec.body),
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
        let computed: Arc<[f32]> = Arc::from(embedder.embed_passage(&rec.title, &rec.body));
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
}
