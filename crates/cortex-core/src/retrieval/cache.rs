//! Bounded `LRU-4096` hybrid recall response cache (`§3.4`).

#![forbid(unsafe_code)]

use super::RecallResponse;
use crate::db::CodeDbCacheStamp;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

pub const QUERY_LRU_CAPACITY: usize = 4096;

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
}

/// Bounded `LRU-4096` query response cache (§3.4).
pub struct QueryLruCache {
    capacity: usize,
    inner: Mutex<(VecDeque<CacheKey>, HashMap<CacheKey, RecallResponse>)>,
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
}
