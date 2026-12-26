//! Crash-consistent `ArcSwap<ActiveSnapshot>` RCU index, `1024`-slot `DeltaOverlay`,
//! `pending_compaction_ops` race-free compaction (`Deprecated-Leakage == 0.00`),
//! `rowid_id`-indexed `PagedAtomicCounter`, bounded min-heap `topk`, `CXSNAP35` binary snapshots,
//! and global `wal_seq` forward recovery across `nodes` and `edges` (`AC-01.3`).

#![deny(unsafe_op_in_unsafe_fn)]

pub mod amendments;
pub mod conflicts;
pub mod counter;
pub(crate) mod epistemic_codec;
pub mod ivf;
pub mod snapshot_codec;
pub mod topk;

pub use amendments::{
    IndexedAmendment, IndexedEpistemicMeta, MAX_AMENDED_BY_ATTR_BYTES, MAX_AMENDED_BY_ITEMS,
    NodeLifecycleView, SnapshotEpistemicState, format_amended_by_attr_xml_escaped,
    format_amended_by_entry,
};
pub use conflicts::{
    MAX_CONFLICTS_WITH_ATTR_BYTES, MAX_CONFLICTS_WITH_ITEMS, MAX_CONFLICTS_WITH_RESOLVED,
    format_conflicts_with_attr_xml_escaped,
};
pub use counter::PagedAtomicCounter;
pub use ivf::{IVF_ACTIVATION_THRESHOLD, IvfIndex, search_ivf_cosine_top_k_with_floor};
pub use snapshot_codec::{
    MAX_SNAPSHOT_BYTES, SNAPSHOT_MAGIC_V33, SNAPSHOT_MAGIC_V34, SNAPSHOT_MAGIC_V35, SNAPSHOT_MAGIC_V36, SNAPSHOT_MAGIC_V37, SNAPSHOT_MAGIC_V38,
    extract_verified_embeddings_for_namespace, load_or_create_snapshot_key, load_snapshot_key_readonly, load_verified_snapshot_readonly, read_verified_snapshot, write_snapshot_atomic, write_verified_snapshot,
};
#[cfg(any(test, feature = "test-support"))]
pub use snapshot_codec::write_legacy_cxsnap33_snapshot;
pub use topk::{
    NodeTypeFilter, search_snapshot_cosine_top_k_by_epistemic,
    search_snapshot_cosine_top_k_by_epistemic_and_type, search_snapshot_cosine_top_k_with_floor,
};

use crate::db::{
    clear_pending_compaction_ops, list_active_edges, list_active_recall_nodes,
    list_edges_since_wal_seq, list_nodes_since_wal_seq, log_pending_compaction_op,
    set_snapshot_epoch,
};
use crate::schema::{
    EdgeRecord, EdgeRelation, EpistemicStatus, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use crate::tensor::{E5_HIDDEN_SIZE, Embedder};
use arc_swap::ArcSwap;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub const DELTA_OVERLAY_CAPACITY: usize = 1024;
pub const DELTA_BITSET_WORDS: usize = 16; // 16 * 64 == 1024 slots
pub const COUNTER_PAGE_SIZE: usize = 4096; // 4096 * 4 B == 16 KiB per page (~400 KB for 100k nodes)

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexedNode {
    pub rowid_id: i64,
    pub uid: String,
    pub namespace: String,
    pub node_type: NodeType,
    pub title: String,
    pub body: String,
    pub reversibility: Reversibility,
    pub epistemic_status: EpistemicStatus,
    pub stage_status: StageStatus,
    pub sensitivity: Sensitivity,
    pub model_id: String,
    pub wal_seq: u64,
    pub valid_from: String,
    pub review_horizon_days: i64,
}

impl IndexedNode {
    pub fn from_record(rec: &NodeRecord) -> Self {
        Self {
            rowid_id: rec.rowid_id,
            uid: rec.uid.clone(),
            namespace: rec.namespace.clone(),
            node_type: rec.node_type,
            title: rec.title.clone(),
            body: rec.body.clone(),
            reversibility: rec.reversibility,
            epistemic_status: rec.epistemic_status,
            stage_status: rec.stage_status,
            sensitivity: rec.sensitivity,
            model_id: rec.model_id.clone(),
            wal_seq: rec.wal_seq.max(0) as u64,
            valid_from: rec.valid_from.clone(),
            review_horizon_days: rec.review_horizon_days,
        }
    }

    #[inline]
    pub fn is_live_recallable(&self) -> bool {
        self.stage_status == StageStatus::Active && self.epistemic_status.is_recall_eligible()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IndexedEdge {
    pub edge_id: String,
    pub namespace: String,
    pub src_uid: String,
    pub dst_uid: String,
    pub relation: EdgeRelation,
    pub weight: f64,
    pub wal_seq: u64,
}

impl IndexedEdge {
    pub fn from_record(rec: &EdgeRecord) -> Self {
        Self {
            edge_id: rec.edge_id.clone(),
            namespace: rec.namespace.clone(),
            src_uid: rec.src_uid.clone(),
            dst_uid: rec.dst_uid.clone(),
            relation: rec.relation,
            weight: rec.weight,
            wal_seq: rec.wal_seq.max(0) as u64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct DeltaEntry {
    pub node: IndexedNode,
    pub vector: Box<[f32]>,
}

/// Error returned by [`DeltaOverlay::insert`] when all `1024` overlay slots are exhausted.
/// Returns ownership of `(node, vector)` so the coordinator never drops a live write (`C3`).
#[derive(Debug, Clone)]
pub struct DeltaOverlayFull {
    pub node: IndexedNode,
    pub vector: Vec<f32>,
}

/// Lock-free `1024`-slot delta ring/buffer between compactions (`[AtomicU64; 16]`).
/// Strictly quarantines `PROVISIONAL` and non-`ACTIVE` nodes from entering vector recall.
pub struct DeltaOverlay {
    pub active_bitset: [AtomicU64; DELTA_BITSET_WORDS],
    write_cursor: AtomicUsize,
    slots: Box<[OnceLock<DeltaEntry>]>,
}

impl Default for DeltaOverlay {
    fn default() -> Self {
        Self::new()
    }
}

impl DeltaOverlay {
    pub fn new() -> Self {
        let slots: Vec<OnceLock<DeltaEntry>> = (0..DELTA_OVERLAY_CAPACITY)
            .map(|_| OnceLock::new())
            .collect();
        Self {
            active_bitset: std::array::from_fn(|_| AtomicU64::new(0)),
            write_cursor: AtomicUsize::new(0),
            slots: slots.into_boxed_slice(),
        }
    }

    /// Insert a live recallable `(node, vector)` into the overlay, returning
    /// `Err(Box<DeltaOverlayFull>)` with full ownership intact if all `1024` slots
    /// are exhausted (`C3`).
    pub fn insert(&self, node: IndexedNode, vector: Vec<f32>) -> Result<bool, Box<DeltaOverlayFull>> {
        if !node.is_live_recallable() {
            return Ok(false);
        }

        let slot = self.write_cursor.fetch_add(1, Ordering::AcqRel);
        if slot >= DELTA_OVERLAY_CAPACITY {
            return Err(Box::new(DeltaOverlayFull { node, vector }));
        }

        self.deactivate_ns_uid(&node.namespace, &node.uid);

        let _ = self.slots[slot].set(DeltaEntry {
            node,
            vector: vector.into_boxed_slice(),
        });
        let word_idx = slot / 64;
        let bit_mask = 1u64 << (slot % 64);
        self.active_bitset[word_idx].fetch_or(bit_mask, Ordering::Release);
        Ok(true)
    }

    /// Clear any active bit matching `(namespace, uid)` in `O(active_words)`.
    pub fn deactivate_ns_uid(&self, namespace: &str, uid: &str) -> bool {
        let mut cleared = false;
        for (word_idx, atom_word) in self.active_bitset.iter().enumerate() {
            let mut word = atom_word.load(Ordering::Acquire);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let slot = word_idx * 64 + bit;
                if let Some(entry) = self.slots[slot].get()
                    && entry.node.namespace == namespace
                    && entry.node.uid == uid
                {
                    atom_word.fetch_and(!(1u64 << bit), Ordering::AcqRel);
                    cleared = true;
                }
                word &= word - 1;
            }
        }
        cleared
    }

    /// Clear any active bit matching `uid` across namespaces in `O(active_words)`.
    pub fn deactivate_uid(&self, uid: &str) -> bool {
        let mut cleared = false;
        for (word_idx, atom_word) in self.active_bitset.iter().enumerate() {
            let mut word = atom_word.load(Ordering::Acquire);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let slot = word_idx * 64 + bit;
                if let Some(entry) = self.slots[slot].get()
                    && entry.node.uid == uid
                {
                    atom_word.fetch_and(!(1u64 << bit), Ordering::AcqRel);
                    cleared = true;
                }
                word &= word - 1;
            }
        }
        cleared
    }

    pub fn active_count(&self) -> usize {
        self.active_bitset
            .iter()
            .map(|w| w.load(Ordering::Acquire).count_ones() as usize)
            .sum()
    }

    pub fn iter_active(&self) -> Vec<&DeltaEntry> {
        let mut out = Vec::new();
        for (word_idx, atom_word) in self.active_bitset.iter().enumerate() {
            let mut word = atom_word.load(Ordering::Acquire);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let slot = word_idx * 64 + bit;
                if let Some(entry) = self.slots[slot].get() {
                    out.push(entry);
                }
                word &= word - 1;
            }
        }
        out
    }
}

/// Immutable compacted vector/graph snapshot with atomic tombstone bitset (`active_word_bitset`)
/// paired with its generation-consistent `DeltaOverlay`.
pub struct ActiveSnapshot {
    pub snapshot_epoch: u64,
    pub last_wal_seq: u64,
    pub model_id: String,
    pub dim: usize,
    pub active_word_bitset: Box<[AtomicU64]>,
    pub nodes: Arc<[IndexedNode]>,
    pub vectors: Arc<[f32]>,
    pub uid_to_slot: Arc<HashMap<String, usize>>,
    pub ns_uid_to_slot: Arc<HashMap<(String, String), usize>>,
    pub rowid_to_slot: Arc<HashMap<i64, usize>>,
    /// Exact normalized `(namespace, body)` BLAKE3 dedup index mapping `exact_dedup_hash` -> base slots.
    pub exact_dedup_slots: Arc<HashMap<String, Vec<usize>>>,
    /// Compact index of base slots holding live `CONSTITUTIONAL` axioms for exact `O(#constitutional)`
    /// lookups immune to IVF cluster crowding.
    pub constitutional_slots: Arc<[usize]>,
    pub decision_protected_slots: Arc<[usize]>,
    pub rule_like_ns_counts: Arc<HashMap<String, usize>>,
    pub ivf: Option<Arc<IvfIndex>>,
    pub edges_by_id: HashMap<String, IndexedEdge>,
    pub adj_out: HashMap<String, Vec<IndexedEdge>>,
    pub adj_in: HashMap<String, Vec<IndexedEdge>>,
    pub epistemic: Arc<SnapshotEpistemicState>,
    pub delta: Arc<DeltaOverlay>,
}

impl ActiveSnapshot {
    pub fn empty(model_id: impl Into<String>) -> Self {
        Self {
            snapshot_epoch: 0,
            last_wal_seq: 0,
            model_id: model_id.into(),
            dim: E5_HIDDEN_SIZE,
            active_word_bitset: Vec::new().into_boxed_slice(),
            nodes: Arc::from(Vec::new()),
            vectors: Arc::from(Vec::new()),
            uid_to_slot: Arc::new(HashMap::new()),
            ns_uid_to_slot: Arc::new(HashMap::new()),
            rowid_to_slot: Arc::new(HashMap::new()),
            exact_dedup_slots: Arc::new(HashMap::new()),
            constitutional_slots: Arc::from(Vec::new()),
            decision_protected_slots: Arc::from(Vec::new()),
            rule_like_ns_counts: Arc::new(HashMap::new()),
            ivf: None,
            edges_by_id: HashMap::new(),
            adj_out: HashMap::new(),
            adj_in: HashMap::new(),
            epistemic: Arc::new(SnapshotEpistemicState::default()),
            delta: Arc::new(DeltaOverlay::new()),
        }
    }

    pub fn build(
        snapshot_epoch: u64,
        last_wal_seq: u64,
        model_id: String,
        dim: usize,
        entries: Vec<(IndexedNode, Vec<f32>)>,
        edges: Vec<IndexedEdge>,
        delta: Arc<DeltaOverlay>,
    ) -> Self {
        let mut live_entries: Vec<(IndexedNode, Vec<f32>)> = entries
            .into_iter()
            .filter(|(n, v)| n.is_live_recallable() && v.len() == dim)
            .collect();
        live_entries.sort_by_key(|(n, _)| n.rowid_id);

        let n = live_entries.len();
        let word_count = n.div_ceil(64);
        let mut raw_words = vec![0u64; word_count];
        let mut nodes = Vec::with_capacity(n);
        let mut vectors = Vec::with_capacity(n * dim);
        let mut uid_to_slot = HashMap::with_capacity(n);
        let mut ns_uid_to_slot = HashMap::with_capacity(n);
        let mut rowid_to_slot = HashMap::with_capacity(n);
        let mut exact_dedup_slots: HashMap<String, Vec<usize>> = HashMap::with_capacity(n);
        let mut constitutional_slots: Vec<usize> = Vec::new();
        let mut decision_protected_slots: Vec<usize> = Vec::new();
        let mut rule_like_ns_counts: HashMap<String, usize> = HashMap::new();

        for (slot, (node, vec)) in live_entries.into_iter().enumerate() {
            raw_words[slot / 64] |= 1u64 << (slot % 64);
            uid_to_slot.insert(node.uid.clone(), slot);
            ns_uid_to_slot.insert((node.namespace.clone(), node.uid.clone()), slot);
            rowid_to_slot.insert(node.rowid_id, slot);
            let dedup_key = crate::ugate::exact_dedup_hash(&node.namespace, &node.body);
            exact_dedup_slots.entry(dedup_key).or_default().push(slot);
            if node.epistemic_status == EpistemicStatus::Constitutional {
                constitutional_slots.push(slot);
            } else if node.epistemic_status == EpistemicStatus::HumanVerified {
                if NodeTypeFilter::DecisionProtected.matches(node.node_type) {
                    decision_protected_slots.push(slot);
                } else if NodeTypeFilter::RuleLike.matches(node.node_type) {
                    *rule_like_ns_counts.entry(node.namespace.clone()).or_insert(0) += 1;
                }
            }
            nodes.push(node);
            vectors.extend_from_slice(&vec);
        }

        let ivf = if n >= IVF_ACTIVATION_THRESHOLD {
            Some(Arc::new(IvfIndex::build(&vectors, dim, n)))
        } else {
            None
        };

        let active_word_bitset: Box<[AtomicU64]> = raw_words
            .into_iter()
            .map(AtomicU64::new)
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let mut edges_by_id = HashMap::with_capacity(edges.len());
        let mut adj_out: HashMap<String, Vec<IndexedEdge>> = HashMap::new();
        let mut adj_in: HashMap<String, Vec<IndexedEdge>> = HashMap::new();
        for edge in edges {
            adj_out.entry(edge.src_uid.clone()).or_default().push(edge.clone());
            adj_in.entry(edge.dst_uid.clone()).or_default().push(edge.clone());
            edges_by_id.insert(edge.edge_id.clone(), edge);
        }

        Self {
            snapshot_epoch,
            last_wal_seq,
            model_id,
            dim,
            active_word_bitset,
            nodes: Arc::from(nodes),
            vectors: Arc::from(vectors),
            uid_to_slot: Arc::new(uid_to_slot),
            ns_uid_to_slot: Arc::new(ns_uid_to_slot),
            rowid_to_slot: Arc::new(rowid_to_slot),
            exact_dedup_slots: Arc::new(exact_dedup_slots),
            constitutional_slots: Arc::from(constitutional_slots),
            decision_protected_slots: Arc::from(decision_protected_slots),
            rule_like_ns_counts: Arc::new(rule_like_ns_counts),
            ivf,
            edges_by_id,
            adj_out,
            adj_in,
            epistemic: Arc::new(SnapshotEpistemicState::default()),
            delta,
        }
    }

    #[inline]
    pub fn is_slot_active(&self, slot: usize) -> bool {
        if slot >= self.nodes.len() {
            return false;
        }
        let word = self.active_word_bitset[slot / 64].load(Ordering::Acquire);
        (word & (1u64 << (slot % 64))) != 0
    }

    fn deactivate_base_ns_uid(&self, namespace: &str, uid: &str) -> bool {
        if let Some(&slot) = self
            .ns_uid_to_slot
            .get(&(namespace.to_string(), uid.to_string()))
        {
            let mask = !(1u64 << (slot % 64));
            let prev = self.active_word_bitset[slot / 64].fetch_and(mask, Ordering::AcqRel);
            return (prev & (1u64 << (slot % 64))) != 0;
        }
        false
    }

    /// Tombstone only the entry matching `(namespace, uid)` in both base snapshot and delta.
    pub fn deactivate_ns_uid(&self, namespace: &str, uid: &str) -> bool {
        let base_changed = self.deactivate_base_ns_uid(namespace, uid);
        let delta_changed = self.delta.deactivate_ns_uid(namespace, uid);
        base_changed || delta_changed
    }

    pub fn deactivate_uid(&self, uid: &str) -> bool {
        let mut changed = false;
        if let Some(&slot) = self.uid_to_slot.get(uid) {
            let mask = !(1u64 << (slot % 64));
            let prev = self.active_word_bitset[slot / 64].fetch_and(mask, Ordering::AcqRel);
            if (prev & (1u64 << (slot % 64))) != 0 {
                changed = true;
            }
        }
        for ((_, u), &slot) in self.ns_uid_to_slot.iter() {
            if u == uid {
                let mask = !(1u64 << (slot % 64));
                let prev = self.active_word_bitset[slot / 64].fetch_and(mask, Ordering::AcqRel);
                if (prev & (1u64 << (slot % 64))) != 0 {
                    changed = true;
                }
            }
        }
        if self.delta.deactivate_uid(uid) {
            changed = true;
        }
        changed
    }

    pub fn active_node_count(&self) -> usize {
        let base_active: usize = self
            .active_word_bitset
            .iter()
            .map(|w| w.load(Ordering::Acquire).count_ones() as usize)
            .sum();
        base_active + self.delta.active_count()
    }

    pub fn active_node_count_for_namespace(&self, namespace: &str) -> usize {
        let mut live_uids: HashSet<&str> = HashSet::new();
        for (word_idx, atom_word) in self.active_word_bitset.iter().enumerate() {
            let mut word = atom_word.load(Ordering::Acquire);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let slot = word_idx * 64 + bit;
                if slot < self.nodes.len() {
                    let node = &self.nodes[slot];
                    if node.namespace == namespace && node.is_live_recallable() {
                        live_uids.insert(node.uid.as_str());
                    }
                }
                word &= word - 1;
            }
        }
        for entry in self.delta.iter_active() {
            if entry.node.namespace == namespace && entry.node.is_live_recallable() {
                live_uids.insert(entry.node.uid.as_str());
            }
        }
        live_uids.len()
    }

    /// Resolve a live recallable node strictly within `namespace` (`C4`).
    pub fn find_live_node_in_namespace(&self, namespace: &str, uid: &str) -> Option<&IndexedNode> {
        for entry in self.delta.iter_active() {
            if entry.node.namespace == namespace
                && entry.node.uid == uid
                && entry.node.is_live_recallable()
            {
                return Some(&entry.node);
            }
        }
        if let Some(&slot) = self
            .ns_uid_to_slot
            .get(&(namespace.to_string(), uid.to_string()))
            && self.is_slot_active(slot)
        {
            let node = &self.nodes[slot];
            if node.is_live_recallable() {
                return Some(node);
            }
        }
        None
    }

    /// O(1) exact normalized-body duplicate lookup across live recallable nodes in `namespace`
    /// (`HUMAN_VERIFIED` / `CONSTITUTIONAL`), checking the bounded `DeltaOverlay` first and then
    /// the immutable compacted `exact_dedup_slots` index (respecting atomic tombstones).
    pub fn find_live_exact_body_duplicate(
        &self,
        namespace: &str,
        dedup_hex: &str,
        norm_raw: &str,
    ) -> Option<String> {
        let mut seen_delta_uids = HashSet::new();
        for entry in self.delta.iter_active().into_iter().rev() {
            if entry.node.namespace != namespace || !seen_delta_uids.insert(entry.node.uid.as_str())
            {
                continue;
            }
            if entry.node.is_live_recallable()
                && crate::util::normalize_unicode_lower(&entry.node.body) == norm_raw
            {
                return Some(entry.node.uid.clone());
            }
        }
        if let Some(slots) = self.exact_dedup_slots.get(dedup_hex) {
            for &slot in slots {
                if self.is_slot_active(slot) {
                    let node = &self.nodes[slot];
                    if node.namespace == namespace
                        && !seen_delta_uids.contains(node.uid.as_str())
                        && node.is_live_recallable()
                        && crate::util::normalize_unicode_lower(&node.body) == norm_raw
                    {
                        return Some(node.uid.clone());
                    }
                }
            }
        }
        None
    }

    pub fn find_live_node(&self, uid: &str) -> Option<&IndexedNode> {
        for entry in self.delta.iter_active() {
            if entry.node.uid == uid && entry.node.is_live_recallable() {
                return Some(&entry.node);
            }
        }
        if let Some(&slot) = self.uid_to_slot.get(uid)
            && self.is_slot_active(slot)
        {
            let node = &self.nodes[slot];
            if node.is_live_recallable() {
                return Some(node);
            }
        }
        None
    }

    /// Lock-free bounded min-heap cosine top-K search (`min_score = -1.0`, preserving full
    /// `sprint2_recall_corpus` ranking parity).
    #[inline]
    pub fn search_cosine_top_k(
        &self,
        query_vec: &[f32],
        namespace: &str,
        egress_mode: &str,
        top_k: usize,
    ) -> Vec<(IndexedNode, f32)> {
        search_snapshot_cosine_top_k_with_floor(self, query_vec, namespace, egress_mode, top_k, -1.0)
    }

    /// Lock-free bounded min-heap cosine top-K search discarding candidates below `min_score`.
    #[inline]
    pub fn search_cosine_top_k_with_floor(
        &self,
        query_vec: &[f32],
        namespace: &str,
        egress_mode: &str,
        top_k: usize,
        min_score: f32,
    ) -> Vec<(IndexedNode, f32)> {
        search_snapshot_cosine_top_k_with_floor(
            self,
            query_vec,
            namespace,
            egress_mode,
            top_k,
            min_score,
        )
    }

    /// Lock-free bounded min-heap cosine top-K search restricted strictly to a single
    /// recall-eligible [`EpistemicStatus`] class (`HumanVerified` or `Constitutional`),
    /// preventing mutual top-K starvation across epistemic classes on both exact and IVF snapshots.
    #[inline]
    pub fn search_cosine_top_k_by_epistemic(
        &self,
        query_vec: &[f32],
        namespace: &str,
        egress_mode: &str,
        epistemic: EpistemicStatus,
        top_k: usize,
    ) -> Vec<(IndexedNode, f32)> {
        search_snapshot_cosine_top_k_by_epistemic(
            self, query_vec, namespace, egress_mode, epistemic, top_k, -1.0,
        )
    }

    /// Lock-free bounded min-heap cosine top-K search restricted strictly to a single
    /// recall-eligible [`EpistemicStatus`] class and [`NodeTypeFilter`] partition.
    #[inline]
    pub fn search_cosine_top_k_by_epistemic_and_type(
        &self,
        query_vec: &[f32],
        namespace: &str,
        egress_mode: &str,
        epistemic: EpistemicStatus,
        type_filter: NodeTypeFilter,
        top_k: usize,
    ) -> Vec<(IndexedNode, f32)> {
        search_snapshot_cosine_top_k_by_epistemic_and_type(
            self, query_vec, namespace, egress_mode, epistemic, type_filter, top_k, -1.0,
        )
    }
}

#[derive(Debug, Clone)]
enum PendingCompactionOp {
    UpsertActive {
        node: IndexedNode,
        vector: Vec<f32>,
        sql_op_seq: Option<i64>,
    },
    TombstoneDeprecated {
        namespace: Option<String>,
        uid: String,
        wal_seq: u64,
        sql_op_seq: Option<i64>,
    },
}

struct CompactionCoordinator {
    compaction_in_progress: bool,
    pending_ops: Vec<PendingCompactionOp>,
    /// Highest `wal_seq` whose mutations are ALREADY visible in the published `ActiveSnapshot`.
    published_wal_seq: u64,
    /// Highest `wal_seq` accepted into `coord` (including mutations staged in `pending_ops` or
    /// currently being folded by an in-flight compaction).
    pending_wal_seq: u64,
    /// Minimum `wal_seq` of any accepted mutation not yet visible in the live `ActiveSnapshot`
    /// (`DeltaOverlayFull`). While `Some(barrier)`, live `snap.last_wal_seq` MUST NEVER advance
    /// to or past `barrier` until compaction publishes `next_snap` (`C3`).
    unpublished_wal_barrier: Option<u64>,
    next_epoch: u64,
}

impl CompactionCoordinator {
    fn record_visible_wal(&mut self, wal_seq: u64) -> Option<u64> {
        self.pending_wal_seq = self.pending_wal_seq.max(wal_seq);
        match self.unpublished_wal_barrier {
            None => {
                self.published_wal_seq = self.published_wal_seq.max(wal_seq);
                Some(self.published_wal_seq)
            }
            Some(barrier) => {
                let safe_cap = barrier.saturating_sub(1);
                let clamped = wal_seq.min(safe_cap);
                if clamped > self.published_wal_seq {
                    self.published_wal_seq = clamped;
                    Some(self.published_wal_seq)
                } else {
                    None
                }
            }
        }
    }

    fn record_unpublished_wal(&mut self, wal_seq: u64) {
        self.pending_wal_seq = self.pending_wal_seq.max(wal_seq);
        self.unpublished_wal_barrier = Some(match self.unpublished_wal_barrier {
            Some(prev) => prev.min(wal_seq),
            None => wal_seq,
        });
    }
}

/// Crash-consistent lock-free RCU vector + graph index (`ArcSwap<ActiveSnapshot>`).
pub struct RcuIndex {
    snapshot: ArcSwap<ActiveSnapshot>,
    coord: Mutex<CompactionCoordinator>,
    counters: PagedAtomicCounter,
}

impl RcuIndex {
    pub fn new(model_id: impl Into<String>) -> Self {
        Self {
            snapshot: ArcSwap::from_pointee(ActiveSnapshot::empty(model_id)),
            coord: Mutex::new(CompactionCoordinator {
                compaction_in_progress: false,
                pending_ops: Vec::new(),
                published_wal_seq: 0,
                pending_wal_seq: 0,
                unpublished_wal_barrier: None,
                next_epoch: 1,
            }),
            counters: PagedAtomicCounter::new(),
        }
    }

    #[inline]
    pub fn snapshot(&self) -> &ArcSwap<ActiveSnapshot> {
        &self.snapshot
    }

    #[inline]
    pub fn load_snapshot(&self) -> Arc<ActiveSnapshot> {
        self.snapshot.load_full()
    }

    #[inline]
    pub fn counters(&self) -> &PagedAtomicCounter {
        &self.counters
    }

    pub(crate) fn shallow_clone_snapshot(
        snap: &ActiveSnapshot,
        snapshot_epoch: u64,
        last_wal_seq: u64,
        edges_by_id: HashMap<String, IndexedEdge>,
        adj_out: HashMap<String, Vec<IndexedEdge>>,
        adj_in: HashMap<String, Vec<IndexedEdge>>,
        delta: Arc<DeltaOverlay>,
    ) -> ActiveSnapshot {
        ActiveSnapshot {
            snapshot_epoch,
            last_wal_seq,
            model_id: snap.model_id.clone(),
            dim: snap.dim,
            active_word_bitset: snap
                .active_word_bitset
                .iter()
                .map(|a| AtomicU64::new(a.load(Ordering::Acquire)))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
            nodes: Arc::clone(&snap.nodes),
            vectors: Arc::clone(&snap.vectors),
            uid_to_slot: Arc::clone(&snap.uid_to_slot),
            ns_uid_to_slot: Arc::clone(&snap.ns_uid_to_slot),
            rowid_to_slot: Arc::clone(&snap.rowid_to_slot),
            exact_dedup_slots: Arc::clone(&snap.exact_dedup_slots),
            constitutional_slots: Arc::clone(&snap.constitutional_slots),
            decision_protected_slots: Arc::clone(&snap.decision_protected_slots),
            rule_like_ns_counts: Arc::clone(&snap.rule_like_ns_counts),
            ivf: snap.ivf.as_ref().map(Arc::clone),
            edges_by_id,
            adj_out,
            adj_in,
            epistemic: Arc::clone(&snap.epistemic),
            delta,
        }
    }

    pub(crate) fn publish_wal_seq_locked(&self, target_wal: u64) {
        let snap = self.snapshot.load_full();
        if target_wal <= snap.last_wal_seq {
            return;
        }
        let updated = Self::shallow_clone_snapshot(
            &snap,
            snap.snapshot_epoch,
            target_wal,
            snap.edges_by_id.clone(),
            snap.adj_out.clone(),
            snap.adj_in.clone(),
            Arc::clone(&snap.delta),
        );
        self.snapshot.store(Arc::new(updated));
    }

    pub fn upsert_node(
        &self,
        conn_opt: Option<&Connection>,
        node: IndexedNode,
        vector: Vec<f32>,
        now: &str,
    ) -> rusqlite::Result<()> {
        let mut claimed_compaction: Option<(
            Arc<ActiveSnapshot>,
            u64,
            u64,
            Vec<PendingCompactionOp>,
        )> = None;

        {
            let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
            let snap = self.snapshot.load_full();
            let node_wal = node.wal_seq;

            if !node.is_live_recallable() {
                if coord.compaction_in_progress || !coord.pending_ops.is_empty() {
                    let sql_seq = match conn_opt {
                        Some(c) => Some(log_pending_compaction_op(
                            c,
                            snap.snapshot_epoch,
                            "TOMBSTONE_DEPRECATED",
                            node.rowid_id,
                            &node.uid,
                            node_wal,
                            now,
                        )?),
                        None => None,
                    };
                    coord.pending_ops.push(PendingCompactionOp::TombstoneDeprecated {
                        namespace: Some(node.namespace.clone()),
                        uid: node.uid.clone(),
                        wal_seq: node_wal,
                        sql_op_seq: sql_seq,
                    });
                }
                snap.deactivate_ns_uid(&node.namespace, &node.uid);
                self.evict_epistemic_and_conflicts_for_node_locked(&mut coord, Some(&node.namespace), &node.uid, node_wal);
            } else {
                let ns = node.namespace.clone();
                let uid = node.uid.clone();
                let rowid_id = node.rowid_id;

                if coord.compaction_in_progress || !coord.pending_ops.is_empty() {
                    let sql_seq = match conn_opt {
                        Some(c) => Some(log_pending_compaction_op(
                            c,
                            snap.snapshot_epoch,
                            "UPSERT_ACTIVE",
                            rowid_id,
                            &uid,
                            node_wal,
                            now,
                        )?),
                        None => None,
                    };
                    // Durably stage in `coord.pending_ops` BEFORE tracking WAL (`C3`).
                    coord.pending_ops.push(PendingCompactionOp::UpsertActive {
                        node: node.clone(),
                        vector: vector.clone(),
                        sql_op_seq: sql_seq,
                    });
                    match snap.delta.insert(node, vector) {
                        Ok(_) => {
                            snap.deactivate_base_ns_uid(&ns, &uid);
                            if let Some(pub_wal) = coord.record_visible_wal(node_wal) {
                                self.publish_wal_seq_locked(pub_wal);
                            }
                        }
                        Err(_) => {
                            // Node is staged in `coord.pending_ops` but NOT visible in live `snap`.
                            // Pin `unpublished_wal_barrier` so concurrent writers/edge updates
                            // NEVER advance live `snap.last_wal_seq` ahead of `node_wal` (`C3`).
                            coord.record_unpublished_wal(node_wal);
                        }
                    }
                } else {
                    match snap.delta.insert(node, vector) {
                        Ok(_) => {
                            snap.deactivate_base_ns_uid(&ns, &uid);
                            if let Some(pub_wal) = coord.record_visible_wal(node_wal) {
                                self.publish_wal_seq_locked(pub_wal);
                            }
                        }
                        Err(full) => {
                            let DeltaOverlayFull { node, vector } = *full;
                            // `DeltaOverlay` is full (`>= 1024` writes since last compaction):
                            // stage `(node, vector)` in `coord.pending_ops`, pin the unpublished
                            // WAL barrier, AND atomically claim `compaction_in_progress = true`
                            // BEFORE releasing `coord` so no concurrent deprecation can skip
                            // `TombstoneDeprecated` (`C3`).
                            let sql_seq = match conn_opt {
                                Some(c) => Some(log_pending_compaction_op(
                                    c,
                                    snap.snapshot_epoch,
                                    "UPSERT_ACTIVE",
                                    rowid_id,
                                    &uid,
                                    node_wal,
                                    now,
                                )?),
                                None => None,
                            };
                            coord.pending_ops.push(PendingCompactionOp::UpsertActive {
                                node,
                                vector,
                                sql_op_seq: sql_seq,
                            });
                            coord.record_unpublished_wal(node_wal);
                            coord.compaction_in_progress = true;
                            let epoch = coord.next_epoch;
                            coord.next_epoch += 1;
                            let initial_ops = std::mem::take(&mut coord.pending_ops);
                            claimed_compaction =
                                Some((snap, coord.pending_wal_seq, epoch, initial_ops));
                        }
                    }
                }
            }
        }

        if let Some((base_snap, base_cut_wal, next_epoch, initial_ops)) = claimed_compaction {
            let _ = self.finish_claimed_compaction(
                conn_opt,
                base_snap,
                base_cut_wal,
                next_epoch,
                initial_ops,
                || {},
            )?;
        }
        Ok(())
    }

    fn mark_deprecated_inner(
        &self,
        conn_opt: Option<&Connection>,
        namespace: Option<&str>,
        uid: &str,
        rowid_id: i64,
        wal_seq: u64,
        now: &str,
    ) -> rusqlite::Result<()> {
        let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
        let snap = self.snapshot.load_full();
        if coord.compaction_in_progress || !coord.pending_ops.is_empty() {
            let sql_seq = match conn_opt {
                Some(c) => Some(log_pending_compaction_op(
                    c,
                    snap.snapshot_epoch,
                    "TOMBSTONE_DEPRECATED",
                    rowid_id,
                    uid,
                    wal_seq,
                    now,
                )?),
                None => None,
            };
            coord.pending_ops.push(PendingCompactionOp::TombstoneDeprecated {
                namespace: namespace.map(str::to_string),
                uid: uid.to_string(),
                wal_seq,
                sql_op_seq: sql_seq,
            });
        }
        let _ = match namespace {
            Some(ns) => snap.deactivate_ns_uid(ns, uid),
            None => snap.deactivate_uid(uid),
        };
        self.evict_epistemic_and_conflicts_for_node_locked(&mut coord, namespace, uid, wal_seq);
        Ok(())
    }

    pub fn mark_deprecated_in_namespace(
        &self,
        conn_opt: Option<&Connection>,
        namespace: &str,
        uid: &str,
        rowid_id: i64,
        wal_seq: u64,
        now: &str,
    ) -> rusqlite::Result<()> {
        self.mark_deprecated_inner(conn_opt, Some(namespace), uid, rowid_id, wal_seq, now)
    }

    pub fn mark_deprecated(
        &self,
        conn_opt: Option<&Connection>,
        uid: &str,
        rowid_id: i64,
        wal_seq: u64,
        now: &str,
    ) -> rusqlite::Result<()> {
        self.mark_deprecated_inner(conn_opt, None, uid, rowid_id, wal_seq, now)
    }

    pub fn apply_edge_mutation(&self, edge: &EdgeRecord) {
        let _ = self.apply_edge_mutations(std::slice::from_ref(edge));
    }

    /// Advance the tracked `last_wal_seq` without triggering a full snapshot compaction or
    /// deep-cloning immutable node/vector buffers (`Arc::clone` shallow publish), while strictly
    /// respecting `unpublished_wal_barrier` so live `snap.last_wal_seq` never overtakes an
    /// unpublished overflow node (`C3`).
    pub fn advance_wal_seq(&self, wal_seq: u64) {
        let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pub_wal) = coord.record_visible_wal(wal_seq) {
            self.publish_wal_seq_locked(pub_wal);
        }
    }

    pub fn compact(&self, conn_opt: Option<&Connection>) -> rusqlite::Result<bool> {
        self.compact_with_hook(conn_opt, || {})
    }

    pub fn compact_with_hook<F>(
        &self,
        conn_opt: Option<&Connection>,
        mid_build_hook: F,
    ) -> rusqlite::Result<bool>
    where
        F: FnOnce(),
    {
        let (base_snap, base_cut_wal, next_epoch, initial_ops) = {
            let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
            if coord.compaction_in_progress {
                return Ok(false);
            }
            coord.compaction_in_progress = true;
            let epoch = coord.next_epoch;
            coord.next_epoch += 1;
            let initial_ops = std::mem::take(&mut coord.pending_ops);
            (
                self.snapshot.load_full(),
                coord.pending_wal_seq,
                epoch,
                initial_ops,
            )
        };

        self.finish_claimed_compaction(
            conn_opt,
            base_snap,
            base_cut_wal,
            next_epoch,
            initial_ops,
            mid_build_hook,
        )
    }

    fn finish_claimed_compaction<F>(
        &self,
        conn_opt: Option<&Connection>,
        base_snap: Arc<ActiveSnapshot>,
        mut base_cut_wal: u64,
        next_epoch: u64,
        initial_ops: Vec<PendingCompactionOp>,
        mid_build_hook: F,
    ) -> rusqlite::Result<bool>
    where
        F: FnOnce(),
    {
        struct CompactionResetGuard<'a> {
            coord: &'a Mutex<CompactionCoordinator>,
            armed: bool,
        }
        impl Drop for CompactionResetGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let mut g = self.coord.lock().unwrap_or_else(|e| e.into_inner());
                    g.compaction_in_progress = false;
                }
            }
        }

        let mut reset_guard = CompactionResetGuard {
            coord: &self.coord,
            armed: true,
        };

        let base_active_count: usize = base_snap
            .active_word_bitset
            .iter()
            .map(|w| w.load(Ordering::Acquire).count_ones() as usize)
            .sum();

        let can_shallow_reuse = base_snap.delta.active_count() == 0
            && base_active_count == base_snap.nodes.len()
            && initial_ops.is_empty();

        let mut max_sql_op_seq: Option<i64> = None;

        let apply_ops = |ops: Vec<PendingCompactionOp>,
                         merged: &mut HashMap<(String, String), (IndexedNode, Vec<f32>)>,
                         cut_wal: &mut u64,
                         max_seq: &mut Option<i64>| {
            for op in ops {
                match op {
                    PendingCompactionOp::TombstoneDeprecated {
                        namespace,
                        uid,
                        wal_seq,
                        sql_op_seq,
                    } => {
                        *cut_wal = (*cut_wal).max(wal_seq);
                        if let Some(ns) = namespace {
                            merged.remove(&(ns, uid));
                        } else {
                            merged.retain(|(_, u), _| u != &uid);
                        }
                        if let Some(s) = sql_op_seq {
                            *max_seq = Some((*max_seq).map_or(s, |m| m.max(s)));
                        }
                    }
                    PendingCompactionOp::UpsertActive {
                        node,
                        vector,
                        sql_op_seq,
                    } => {
                        *cut_wal = (*cut_wal).max(node.wal_seq);
                        if node.is_live_recallable() {
                            merged.insert((node.namespace.clone(), node.uid.clone()), (node, vector));
                        } else {
                            merged.remove(&(node.namespace, node.uid));
                        }
                        if let Some(s) = sql_op_seq {
                            *max_seq = Some((*max_seq).map_or(s, |m| m.max(s)));
                        }
                    }
                }
            }
        };

        let build_base_merged = |base: &ActiveSnapshot| {
            let mut merged: HashMap<(String, String), (IndexedNode, Vec<f32>)> =
                HashMap::with_capacity(base.nodes.len() + base.delta.active_count());
            for (slot, node) in base.nodes.iter().enumerate() {
                if base.is_slot_active(slot) && node.is_live_recallable() {
                    let v = base.vectors[slot * base.dim..(slot + 1) * base.dim].to_vec();
                    merged.insert((node.namespace.clone(), node.uid.clone()), (node.clone(), v));
                }
            }
            for entry in base.delta.iter_active() {
                if entry.node.is_live_recallable() {
                    merged.insert(
                        (entry.node.namespace.clone(), entry.node.uid.clone()),
                        (entry.node.clone(), entry.vector.to_vec()),
                    );
                }
            }
            merged
        };

        let mut merged = if can_shallow_reuse {
            mid_build_hook();
            let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
            if coord.pending_ops.is_empty() {
                let latest_live = self.snapshot.load_full();
                let final_wal = coord
                    .pending_wal_seq
                    .max(base_cut_wal)
                    .max(latest_live.last_wal_seq);
                let mut next_snap = Self::shallow_clone_snapshot(&base_snap, next_epoch, final_wal, latest_live.edges_by_id.clone(), latest_live.adj_out.clone(), latest_live.adj_in.clone(), Arc::new(DeltaOverlay::new()));
                next_snap.epistemic = Arc::clone(&latest_live.epistemic);
                self.snapshot.store(Arc::new(next_snap));
                coord.published_wal_seq = final_wal;
                coord.pending_wal_seq = final_wal;
                coord.unpublished_wal_barrier = None;
                coord.compaction_in_progress = false;
                reset_guard.armed = false;
                drop(coord);
                if let Some(conn) = conn_opt {
                    set_snapshot_epoch(conn, next_epoch)?;
                }
                return Ok(true);
            }
            let arrived_ops = std::mem::take(&mut coord.pending_ops);
            base_cut_wal = base_cut_wal.max(coord.pending_wal_seq);
            drop(coord);
            let mut m = build_base_merged(&base_snap);
            apply_ops(arrived_ops, &mut m, &mut base_cut_wal, &mut max_sql_op_seq);
            m
        } else {
            let mut m = build_base_merged(&base_snap);
            apply_ops(initial_ops, &mut m, &mut base_cut_wal, &mut max_sql_op_seq);
            mid_build_hook();
            m
        };

        // Drain loop: merge ALL concurrent `pending_ops` directly into the unbounded compacted
        // `next_snap.nodes` slice (leaving `next_snap.delta` completely empty on publication, `C3`).
        loop {
            let packed_entries: Vec<(IndexedNode, Vec<f32>)> = merged.values().cloned().collect();
            let live_edges: Vec<IndexedEdge> =
                self.snapshot.load_full().edges_by_id.values().cloned().collect();
            let mut next_snap = ActiveSnapshot::build(
                next_epoch,
                base_cut_wal,
                base_snap.model_id.clone(),
                base_snap.dim,
                packed_entries,
                live_edges,
                Arc::new(DeltaOverlay::new()),
            );

            let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
            if !coord.pending_ops.is_empty() {
                let more_ops = std::mem::take(&mut coord.pending_ops);
                base_cut_wal = base_cut_wal.max(coord.pending_wal_seq);
                drop(coord);
                apply_ops(more_ops, &mut merged, &mut base_cut_wal, &mut max_sql_op_seq);
                continue;
            }

            let latest_live = self.snapshot.load_full();
            next_snap.edges_by_id = latest_live.edges_by_id.clone();
            next_snap.adj_out = latest_live.adj_out.clone();
            next_snap.adj_in = latest_live.adj_in.clone();
            next_snap.epistemic = Arc::clone(&latest_live.epistemic);
            let final_wal = coord
                .pending_wal_seq
                .max(base_cut_wal)
                .max(latest_live.last_wal_seq);
            next_snap.last_wal_seq = final_wal;
            self.snapshot.store(Arc::new(next_snap));
            coord.published_wal_seq = final_wal;
            coord.pending_wal_seq = final_wal;
            coord.unpublished_wal_barrier = None;
            coord.compaction_in_progress = false;
            reset_guard.armed = false;
            break;
        }

        if let Some(conn) = conn_opt {
            if let Some(seq) = max_sql_op_seq {
                let _ = clear_pending_compaction_ops(conn, seq)?;
            }
            set_snapshot_epoch(conn, next_epoch)?;
        }

        Ok(true)
    }
}

/// Crash-consistent `SIGKILL` recovery (§4.1) replaying both `nodes` and `edges` past `last_wal_seq`
/// (`node_access_counts` remains dormant in Schema v5 per `ADR-0009` §4; zero startup reload).
pub fn recover_rcu_index_from_wal(
    conn: &Connection,
    embedder: &dyn Embedder,
    snapshot_path_opt: Option<&Path>,
    mac_key_opt: Option<&[u8; 32]>,
) -> rusqlite::Result<RcuIndex> {
    let model_id = embedder.model_id().to_string();

    let loaded_snap = match (snapshot_path_opt, mac_key_opt) {
        (Some(path), Some(key)) if path.exists() => {
            read_verified_snapshot(path, key, &model_id).ok()
        }
        _ => None,
    };

    let rcu = RcuIndex::new(model_id.clone());

    match loaded_snap {
        Some(base_snap) => {
            let base_wal = base_snap.last_wal_seq;
            let base_epoch = base_snap.snapshot_epoch;
            rcu.snapshot.store(Arc::new(base_snap));
            {
                let mut coord = rcu.coord.lock().unwrap_or_else(|e| e.into_inner());
                coord.published_wal_seq = base_wal;
                coord.pending_wal_seq = base_wal;
                coord.unpublished_wal_barrier = None;
                coord.next_epoch = base_epoch + 1;
            }

            for rec in list_nodes_since_wal_seq(conn, base_wal)? {
                let indexed = IndexedNode::from_record(&rec);
                if indexed.is_live_recallable() {
                    let vec = crate::bpe_budget::embed_node_passage(embedder, indexed.node_type, &indexed.title, &indexed.body);
                    rcu.upsert_node(None, indexed, vec, &rec.updated_at)?;
                } else {
                    rcu.mark_deprecated_in_namespace(
                        None,
                        &rec.namespace,
                        &rec.uid,
                        rec.rowid_id,
                        rec.wal_seq.max(0) as u64,
                        &rec.updated_at,
                    )?;
                }
            }

            let delta_edges = list_edges_since_wal_seq(conn, base_wal)?;
            let _ = rcu.apply_edge_mutations(&delta_edges);
            rcu.replay_epistemic_wal_since(conn, base_wal)?;
        }
        None => {
            let active_nodes = list_active_recall_nodes(conn)?;
            let active_edges = list_active_edges(conn)?;
            let (epistemic_state, ep_wal) = SnapshotEpistemicState::load_all_from_conn(conn)?;
            let mut max_wal = ep_wal;
            let mut entries = Vec::with_capacity(active_nodes.len());
            for rec in active_nodes { max_wal = max_wal.max(rec.wal_seq.max(0) as u64); let vec = crate::bpe_budget::embed_node_passage(embedder, rec.node_type, &rec.title, &rec.body); entries.push((IndexedNode::from_record(&rec), vec)); }
            let mut idx_edges = Vec::with_capacity(active_edges.len());
            for erec in active_edges { max_wal = max_wal.max(erec.wal_seq.max(0) as u64); idx_edges.push(IndexedEdge::from_record(&erec)); }
            let mut built = ActiveSnapshot::build(1, max_wal, model_id, embedder.dim(), entries, idx_edges, Arc::new(DeltaOverlay::new()));
            built.epistemic = Arc::new(epistemic_state);
            rcu.snapshot.store(Arc::new(built));
            {
                let mut coord = rcu.coord.lock().unwrap_or_else(|e| e.into_inner());
                coord.published_wal_seq = max_wal;
                coord.pending_wal_seq = max_wal;
                coord.unpublished_wal_barrier = None;
                coord.next_epoch = 2;
            }
        }
    }

    Ok(rcu)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;
    use crate::db::{
        ApprovalAttestation, SqlitePool, approve_hitl_mutation, deprecate_node,
        insert_node_attested, request_hitl_mutation,
    };
    use crate::retrieval::{QueryLruCache, RecallRequest, execute_hybrid_recall};
    use crate::schema::{HitlAction, NewNode};
    use crate::tensor::DeterministicEmbedder;

    #[test]
    fn rcu_upsert_and_mark_deprecated_immediately_advance_last_wal_seq_and_bust_lru_cache() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);

        let initial_wal = rcu.load_snapshot().last_wal_seq;
        assert_eq!(initial_wal, 0);

        // Warm cache with empty query result.
        let req = RecallRequest {
            query: "idempotency webhook payment timeout",
            namespace: "ns-rcu",
            egress_mode: "strictly_local",
            top_k: 5,
            token_budget: 1024,
            now_iso_opt: None,
        };
        let r0 = execute_hybrid_recall(&pool, None, &rcu, &embedder, &cache, &req).expect("r0");
        assert!(r0.active_hits.is_empty());
        assert!(!r0.cache_hit);

        // Insert live node via `upsert_node` (WITHOUT calling `compact()`) -> `last_wal_seq` advances!
        let inserted = {
            let conn = pool.acquire().expect("conn");
            let rec = insert_node_attested(
                &conn,
                &NewNode {
                    uid: "DEC-RCU-15".to_string(),
                    namespace: "ns-rcu".to_string(),
                    node_type: NodeType::Decision,
                    title: "Webhook Idempotency".to_string(),
                    body: "Every payment webhook requires an idempotency key and strict timeout.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: None,
                    valid_from: "2026-11-18T10:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-18T10:00:00Z".to_string(),
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "rcu-test".to_string(),
                },
            )
            .expect("insert");
            let vec = embedder.embed_passage(&rec.title, &rec.body);
            rcu.upsert_node(Some(&conn), IndexedNode::from_record(&rec), vec, &rec.updated_at)
                .expect("upsert");
            rec
        };
        assert_eq!(rcu.load_snapshot().last_wal_seq, inserted.wal_seq as u64);

        // Query hits fresh snapshot (`cache_hit == false`), then second identical query hits cache.
        let r1 = execute_hybrid_recall(&pool, None, &rcu, &embedder, &cache, &req).expect("r1");
        assert!(!r1.cache_hit);
        assert!(r1.active_hits.iter().any(|h| h.uid == "DEC-RCU-15"));

        let r2 = execute_hybrid_recall(&pool, None, &rcu, &embedder, &cache, &req).expect("r2");
        assert!(r2.cache_hit);
        assert!(r2.active_hits.iter().any(|h| h.uid == "DEC-RCU-15"));

        // Deprecate node & call `mark_deprecated` (WITHOUT `compact()`) -> `last_wal_seq` advances
        // immediately so `QueryLruCache` NEVER serves the stale tombstoned node (`#15`)!
        let deprecated = {
            let conn = pool.acquire().expect("conn");
            request_hitl_mutation(
                &conn,
                "MUT-RCU-15",
                "DEC-RCU-15",
                inserted.rev_seq,
                HitlAction::Deprecate,
                "lead",
                "superseded",
                "2026-11-18T11:00:00Z",
            )
            .expect("req");
            approve_hitl_mutation(&conn, "MUT-RCU-15", "2026-11-18T11:00:01Z").expect("app");
            let dep = deprecate_node(&conn, "DEC-RCU-15", "2026-11-18T11:00:02Z", "superseded")
                .expect("dep");
            rcu.mark_deprecated(
                Some(&conn),
                &dep.uid,
                dep.rowid_id,
                dep.wal_seq as u64,
                &dep.updated_at,
            )
            .expect("mark_deprecated");
            dep
        };
        assert_eq!(rcu.load_snapshot().last_wal_seq, deprecated.wal_seq as u64);

        let r3 = execute_hybrid_recall(&pool, None, &rcu, &embedder, &cache, &req).expect("r3");
        assert!(!r3.cache_hit, "mark_deprecated must invalidate QueryLruCache via last_wal_seq");
        assert!(
            r3.active_hits.iter().all(|h| h.uid != "DEC-RCU-15"),
            "tombstoned node must never leak from cache"
        );
    }

    #[test]
    fn c3_overflow_safe_rcu_compaction_2500_sequential_1500_repeated_and_concurrent_burst_zero_loss() {
        let dir = std::env::temp_dir().join(format!("cx_rcu_c3_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");
        let snap_path = dir.join("snapshot.bin");
        let key_path = dir.join("snapshot.key");

        let pool = SqlitePool::open_cortex(&db_path, 4).expect("open pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = Arc::new(RcuIndex::new(embedder.model_id()));
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "c3-stress".to_string(),
        };

        // 1. Write 2,500 sequential distinct UIDs (crossing 1024-slot DeltaOverlay capacity twice!).
        //    Seed in SQLite in a single transaction, then upsert all 2,500 sequentially into RCU.
        let mut new_nodes = Vec::with_capacity(2_500);
        for i in 0..2_500usize {
            new_nodes.push(NewNode {
                uid: format!("C3-SEQ-{i:04}"),
                namespace: "ns-c3".to_string(),
                node_type: NodeType::Rule,
                title: format!("Sequential Rule {i:04}"),
                body: format!("Overflow-safe RCU rule body number {i} for durable recall."),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: Some(embedder.model_id().to_string()),
                valid_from: "2026-11-26T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-26T00:00:00Z".to_string(),
            });
        }
        let inserted_seq = {
            let mut conn = pool.acquire().expect("conn");
            crate::db::batch_insert_nodes_immediate_attested(&mut conn, &new_nodes, &att)
                .expect("batch insert 2500")
        };
        assert_eq!(inserted_seq.len(), 2_500);

        let base_vec = embedder.embed_passage("Sequential Rule", "Overflow-safe RCU rule body");
        for rec in &inserted_seq {
            rcu.upsert_node(None, IndexedNode::from_record(rec), base_vec.clone(), &rec.updated_at)
                .expect("upsert seq");
        }

        // Verify ALL 2,500 sequential UIDs survived multiple automatic DeltaOverlay compactions!
        {
            let snap = rcu.load_snapshot();
            assert_eq!(snap.active_node_count(), 2_500, "zero dropped sequential UIDs");
            for i in 0..2_500usize {
                let uid = format!("C3-SEQ-{i:04}");
                assert!(
                    snap.find_live_node_in_namespace("ns-c3", &uid).is_some(),
                    "missing sequential UID {uid} after DeltaOverlay overflow compaction"
                );
            }
        }

        // 2. Write 1,500 repeated updates to a single hot UID (`C3-HOT-UID`), exceeding 1024 slots
        //    on repeated single-UID mutations alone.
        let hot_rec = {
            let conn = pool.acquire().expect("conn");
            insert_node_attested(
                &conn,
                &NewNode {
                    uid: "C3-HOT-UID".to_string(),
                    namespace: "ns-c3".to_string(),
                    node_type: NodeType::Decision,
                    title: "Hot UID v1499".to_string(),
                    body: "Final version 1499 of hot UID.".to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Shareable),
                    model_id: Some(embedder.model_id().to_string()),
                    valid_from: "2026-11-26T01:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-11-26T01:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert hot")
        };
        let base_hot_wal = hot_rec.wal_seq.max(0) as u64;
        for rev in 0..1_500u64 {
            let mut idx_node = IndexedNode::from_record(&hot_rec);
            idx_node.title = format!("Hot UID v{rev}");
            idx_node.body = format!("Final version {rev} of hot UID.");
            idx_node.wal_seq = base_hot_wal;
            rcu.upsert_node(None, idx_node, base_vec.clone(), "2026-11-26T01:00:00Z")
                .expect("upsert hot rev");
        }
        {
            let snap = rcu.load_snapshot();
            let hot = snap
                .find_live_node_in_namespace("ns-c3", "C3-HOT-UID")
                .expect("hot UID must exist");
            assert_eq!(hot.title, "Hot UID v1499", "latest repeated update must win");
            assert_eq!(snap.active_node_count(), 2_501);
        }

        // 3. Concurrent compaction burst: inject 1,200 brand-new live writes (> 1024 DeltaOverlay
        //    capacity!) DURING `compact_with_hook` mid-build hook so `pending_ops` exceeds 1024!
        let mut burst_nodes = Vec::with_capacity(1_200);
        for i in 0..1_200usize {
            burst_nodes.push(NewNode {
                uid: format!("C3-BURST-{i:04}"),
                namespace: "ns-c3".to_string(),
                node_type: NodeType::Rule,
                title: format!("Burst Rule {i:04}"),
                body: format!("Concurrent compaction burst body {i}."),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: Some(embedder.model_id().to_string()),
                valid_from: "2026-11-26T02:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-26T02:00:00Z".to_string(),
            });
        }
        let inserted_burst = {
            let mut conn = pool.acquire().expect("conn");
            crate::db::batch_insert_nodes_immediate_attested(&mut conn, &burst_nodes, &att)
                .expect("batch insert burst")
        };

        let rcu_for_hook = Arc::clone(&rcu);
        let burst_vec = base_vec.clone();
        let compacted = rcu
            .compact_with_hook(None, || {
                for rec in &inserted_burst {
                    rcu_for_hook
                        .upsert_node(
                            None,
                            IndexedNode::from_record(rec),
                            burst_vec.clone(),
                            &rec.updated_at,
                        )
                        .expect("burst upsert during compaction");
                }
            })
            .expect("compact with burst hook");
        assert!(compacted);

        let snap_after_burst = rcu.load_snapshot();
        assert_eq!(
            snap_after_burst.delta.active_count(),
            0,
            "published snapshot after compaction must have empty DeltaOverlay"
        );
        assert_eq!(
            snap_after_burst.active_node_count(),
            3_701,
            "all 2500 seq + 1 hot + 1200 concurrent burst UIDs must be present (0 dropped)"
        );
        for i in 0..1_200usize {
            let uid = format!("C3-BURST-{i:04}");
            assert!(
                snap_after_burst
                    .find_live_node_in_namespace("ns-c3", &uid)
                    .is_some(),
                "missing concurrent burst UID {uid}"
            );
        }

        // 4. Persist snapshot.bin (with MAC) + add 25 post-snapshot WAL rows + restart recovery!
        let mac_key = load_or_create_snapshot_key(&key_path).expect("snapshot key");
        write_verified_snapshot(&snap_path, &mac_key, &snap_after_burst).expect("write snapshot");

        let mut tail_nodes = Vec::with_capacity(25);
        for i in 0..25usize {
            tail_nodes.push(NewNode {
                uid: format!("C3-TAIL-{i:02}"),
                namespace: "ns-c3".to_string(),
                node_type: NodeType::Rule,
                title: format!("Tail WAL Rule {i:02}"),
                body: format!("Post-snapshot WAL replay entry {i}."),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: Some(embedder.model_id().to_string()),
                valid_from: "2026-11-26T03:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-26T03:00:00Z".to_string(),
            });
        }
        {
            let mut conn = pool.acquire().expect("conn");
            crate::db::batch_insert_nodes_immediate_attested(&mut conn, &tail_nodes, &att)
                .expect("batch insert tail");
        }

        // Verify dormant `node_access_counts` is NOT reloaded on startup (`ADR-0009` §4).
        let hot_rowid = hot_rec.rowid_id;
        {
            let conn = pool.acquire().expect("conn");
            conn.execute(
                "INSERT INTO node_access_counts (rowid_id, access_count, updated_at) VALUES (?1, 7, '2026-11-26T03:00:00Z')",
                params![hot_rowid],
            )
            .expect("seed dormant node_access_counts row");
        }

        let recovered = {
            let conn = pool.acquire().expect("conn");
            recover_rcu_index_from_wal(&conn, &embedder, Some(&snap_path), Some(&mac_key))
                .expect("recover from snapshot + WAL")
        };

        assert_eq!(
            recovered.counters().get(hot_rowid),
            0,
            "ADR-0009 §4: startup recovery must NOT reload dormant node_access_counts"
        );

        let rec_snap = recovered.load_snapshot();
        assert_eq!(
            rec_snap.active_node_count(),
            3_726,
            "post-restart recovered snapshot + WAL replay must contain all 3,726 UIDs"
        );
        for i in 0..2_500usize {
            assert!(
                rec_snap
                    .find_live_node_in_namespace("ns-c3", &format!("C3-SEQ-{i:04}"))
                    .is_some()
            );
        }
        assert!(rec_snap.find_live_node_in_namespace("ns-c3", "C3-HOT-UID").is_some());
        for i in 0..1_200usize {
            assert!(
                rec_snap
                    .find_live_node_in_namespace("ns-c3", &format!("C3-BURST-{i:04}"))
                    .is_some()
            );
        }
        for i in 0..25usize {
            assert!(
                rec_snap
                    .find_live_node_in_namespace("ns-c3", &format!("C3-TAIL-{i:02}"))
                    .is_some()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_synthetic_indexed_node(ns: &str, uid: &str, rowid_id: i64, wal_seq: u64) -> IndexedNode {
        IndexedNode {
            rowid_id,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Rule,
            title: format!("Rule {uid}"),
            body: format!("Synthetic RCU rule body for {uid} in {ns}."),
            reversibility: Reversibility::TwoWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Shareable,
            model_id: crate::tensor::MODEL_ID_DETERMINISTIC.to_string(),
            valid_from: "2026-11-27T00:00:00Z".to_string(),
            review_horizon_days: 180,
            wal_seq,
        }
    }

    #[test]
    fn c3_overflow_upsert_with_concurrent_deprecation_never_resurrects_and_scopes_by_namespace() {
        let embedder = DeterministicEmbedder::default();
        let vec = embedder.embed_passage("Rule", "Synthetic body");
        let rcu = Arc::new(RcuIndex::new(embedder.model_id()));

        // Seed shared UID `ADR-0001` in both `ns-a` and `ns-b`, plus fill DeltaOverlay to capacity (`1024`).
        rcu.upsert_node(
            None,
            make_synthetic_indexed_node("ns-a", "ADR-0001", 1, 1),
            vec.clone(),
            "2026-11-27T00:00:00Z",
        )
        .expect("seed ns-a");
        rcu.upsert_node(
            None,
            make_synthetic_indexed_node("ns-b", "ADR-0001", 2, 2),
            vec.clone(),
            "2026-11-27T00:00:00Z",
        )
        .expect("seed ns-b");
        for i in 3..=DELTA_OVERLAY_CAPACITY {
            rcu.upsert_node(
                None,
                make_synthetic_indexed_node("ns-a", &format!("FILL-{i:04}"), i as i64, i as u64),
                vec.clone(),
                "2026-11-27T00:00:00Z",
            )
            .expect("fill delta");
        }
        assert_eq!(rcu.load_snapshot().delta.active_count(), DELTA_OVERLAY_CAPACITY);

        // During compaction, inject an overflow upsert for `UID-X` (`DeltaOverlayFull`) followed
        // immediately by a deprecation of `UID-X` (and `ns-a/ADR-0001`). `UID-X` and `ns-a/ADR-0001`
        // MUST NOT resurrect after compaction, while `ns-b/ADR-0001` MUST remain live!
        let rcu_hook = Arc::clone(&rcu);
        let v_hook = vec.clone();
        let compacted = rcu
            .compact_with_hook(None, move || {
                rcu_hook
                    .upsert_node(
                        None,
                        make_synthetic_indexed_node("ns-a", "UID-OVERFLOW-X", 2000, 2000),
                        v_hook,
                        "2026-11-27T00:01:00Z",
                    )
                    .expect("overflow upsert during compaction");
                rcu_hook
                    .mark_deprecated_in_namespace(
                        None,
                        "ns-a",
                        "UID-OVERFLOW-X",
                        2000,
                        2001,
                        "2026-11-27T00:01:01Z",
                    )
                    .expect("deprecate overflow node");
                rcu_hook
                    .mark_deprecated_in_namespace(
                        None,
                        "ns-a",
                        "ADR-0001",
                        1,
                        2002,
                        "2026-11-27T00:01:02Z",
                    )
                    .expect("deprecate ns-a ADR-0001");
            })
            .expect("compact");
        assert!(compacted);

        let snap = rcu.load_snapshot();
        assert!(
            snap.find_live_node_in_namespace("ns-a", "UID-OVERFLOW-X").is_none(),
            "deprecated overflow node MUST NOT resurrect after compaction"
        );
        assert!(
            snap.find_live_node_in_namespace("ns-a", "ADR-0001").is_none(),
            "deprecated ns-a ADR-0001 must stay absent"
        );
        assert!(
            snap.find_live_node_in_namespace("ns-b", "ADR-0001").is_some(),
            "ns-b ADR-0001 MUST NOT be evicted by ns-a deprecation"
        );

        // Multi-threaded overflow stress: trigger atomic compaction claim on `DeltaOverlayFull`
        // while a concurrent thread deprecates `UID-RACE` after the overflow upsert is staged.
        for round in 0..8u64 {
            let rcu_mt = Arc::new(RcuIndex::new(embedder.model_id()));
            for i in 1..=DELTA_OVERLAY_CAPACITY {
                rcu_mt
                    .upsert_node(
                        None,
                        make_synthetic_indexed_node("ns-mt", &format!("MT-{i:04}"), i as i64, i as u64),
                        vec.clone(),
                        "2026-11-27T00:02:00Z",
                    )
                    .expect("fill mt delta");
            }
            let target_uid = format!("UID-RACE-{round}");
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let r1 = Arc::clone(&rcu_mt);
            let b1 = Arc::clone(&barrier);
            let v1 = vec.clone();
            let u1 = target_uid.clone();
            let t_upsert = std::thread::spawn(move || {
                b1.wait();
                r1.upsert_node(
                    None,
                    make_synthetic_indexed_node("ns-mt", &u1, 9000, 9000),
                    v1,
                    "2026-11-27T00:02:01Z",
                )
                .expect("overflow upsert");
            });
            let r2 = Arc::clone(&rcu_mt);
            let b2 = Arc::clone(&barrier);
            let u2 = target_uid.clone();
            let t_dep = std::thread::spawn(move || {
                b2.wait();
                // Wait briefly or run immediately; either deprecation happens before upsert
                // or during atomic claimed compaction (never dropped between unlock and compact).
                r2.mark_deprecated_in_namespace(
                    None,
                    "ns-mt",
                    &u2,
                    9000,
                    9001,
                    "2026-11-27T00:02:02Z",
                )
                .expect("concurrent dep");
            });
            t_upsert.join().expect("join upsert");
            t_dep.join().expect("join dep");
            // Regardless of thread scheduling, a final deprecation after join must leave node dead,
            // and `compaction_in_progress` must cleanly reset to false.
            rcu_mt
                .mark_deprecated_in_namespace(
                    None,
                    "ns-mt",
                    &target_uid,
                    9000,
                    9002,
                    "2026-11-27T00:02:03Z",
                )
                .expect("final dep");
            let _ = rcu_mt.compact(None).expect("final compact");
            assert!(
                rcu_mt
                    .load_snapshot()
                    .find_live_node_in_namespace("ns-mt", &target_uid)
                    .is_none()
            );
        }
    }

    #[test]
    fn c3_unpublished_overflow_blocks_concurrent_advance_wal_seq_and_preserves_crash_recovery() {
        let dir = std::env::temp_dir().join(format!("cx_rcu_c3_wal_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");
        let snap_path = dir.join("snapshot.bin");
        let key_path = dir.join("snapshot.key");

        let pool = SqlitePool::open_cortex(&db_path, 2).expect("open pool");
        let embedder = DeterministicEmbedder::default();
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "c3-wal-race".to_string(),
        };

        // Seed 1024 nodes (`wal_seq` 1..=1024) + 1 overflow node `X` (`wal_seq` 1025) in SQLite.
        let mut seed_nodes = Vec::with_capacity(DELTA_OVERLAY_CAPACITY + 1);
        for i in 1..=(DELTA_OVERLAY_CAPACITY + 1) {
            seed_nodes.push(NewNode {
                uid: if i <= DELTA_OVERLAY_CAPACITY {
                    format!("WAL-FILL-{i:04}")
                } else {
                    "WAL-OVERFLOW-X".to_string()
                },
                namespace: "ns-wal".to_string(),
                node_type: NodeType::Rule,
                title: format!("Rule {i}"),
                body: format!("Durable rule body {i}."),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: Some(embedder.model_id().to_string()),
                valid_from: "2026-11-27T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-27T00:00:00Z".to_string(),
            });
        }
        let inserted = {
            let mut conn = pool.acquire().expect("conn");
            crate::db::batch_insert_nodes_immediate_attested(&mut conn, &seed_nodes, &att)
                .expect("batch insert")
        };
        let overflow_rec = inserted.last().expect("overflow rec").clone();
        let overflow_wal = overflow_rec.wal_seq as u64;

        let rcu = Arc::new(RcuIndex::new(embedder.model_id()));
        let base_vec = embedder.embed_passage("Rule", "Durable rule body");
        for rec in &inserted[..DELTA_OVERLAY_CAPACITY] {
            rcu.upsert_node(None, IndexedNode::from_record(rec), base_vec.clone(), &rec.updated_at)
                .expect("fill delta");
        }
        let pre_overflow_wal = rcu.load_snapshot().last_wal_seq;
        assert_eq!(pre_overflow_wal, overflow_wal - 1);

        let mac_key = load_or_create_snapshot_key(&key_path).expect("snapshot key");
        let rcu_hook = Arc::clone(&rcu);
        let snap_path_hook = snap_path.clone();
        let v_hook = base_vec.clone();
        let overflow_rec_hook = overflow_rec.clone();

        let compacted = rcu
            .compact_with_hook(None, move || {
                // 1. Overflow upsert for `X` (`wal = overflow_wal`): DeltaOverlay is FULL,
                //    so `X` is queued in `pending_ops` and NOT in live `snap`.
                rcu_hook
                    .upsert_node(
                        None,
                        IndexedNode::from_record(&overflow_rec_hook),
                        v_hook,
                        &overflow_rec_hook.updated_at,
                    )
                    .expect("overflow upsert");
                assert_eq!(
                    rcu_hook.load_snapshot().last_wal_seq,
                    pre_overflow_wal,
                    "overflow node MUST NOT advance live snap.last_wal_seq before publication"
                );

                // 2. Concurrent higher-WAL deprecation, edge mutation, and explicit `advance_wal_seq`
                //    MUST ALL keep `snap.last_wal_seq <= pre_overflow_wal`!
                rcu_hook
                    .mark_deprecated_in_namespace(
                        None,
                        "ns-wal",
                        "WAL-FILL-0001",
                        1,
                        overflow_wal + 1,
                        "2026-11-27T00:01:00Z",
                    )
                    .expect("concurrent dep");
                assert_eq!(rcu_hook.load_snapshot().last_wal_seq, pre_overflow_wal);

                rcu_hook.apply_edge_mutation(&crate::schema::EdgeRecord {
                    edge_id: "EDGE-RACE-1".to_string(),
                    namespace: "ns-wal".to_string(),
                    src_uid: "WAL-FILL-0002".to_string(),
                    dst_uid: "WAL-FILL-0003".to_string(),
                    relation: EdgeRelation::DependsOn,
                    weight: 1.0,
                    stage_status: StageStatus::Active,
                    rev_seq: 1,
                    wal_seq: (overflow_wal + 2) as i64,
                    valid_from: "2026-11-27T00:01:01Z".to_string(),
                    valid_until: None,
                    change_reason: None,
                    updated_at: "2026-11-27T00:01:01Z".to_string(),
                });
                assert_eq!(rcu_hook.load_snapshot().last_wal_seq, pre_overflow_wal);

                rcu_hook.advance_wal_seq(overflow_wal + 3);
                assert_eq!(
                    rcu_hook.load_snapshot().last_wal_seq,
                    pre_overflow_wal,
                    "advance_wal_seq MUST NOT overtake unpublished overflow node barrier"
                );

                // 3. Simulate crash persisting live snapshot right in the middle of compaction!
                let mid_snap = rcu_hook.load_snapshot();
                write_verified_snapshot(&snap_path_hook, &mac_key, &mid_snap)
                    .expect("persist mid-compaction snapshot");
            })
            .expect("compact");
        assert!(compacted);

        // After compaction finishes, BOTH `WAL-OVERFLOW-X` and `last_wal_seq == overflow_wal + 3` are live!
        let final_snap = rcu.load_snapshot();
        assert_eq!(final_snap.last_wal_seq, overflow_wal + 3);
        assert!(final_snap.find_live_node_in_namespace("ns-wal", "WAL-OVERFLOW-X").is_some());
        assert!(final_snap.find_live_node_in_namespace("ns-wal", "WAL-FILL-0001").is_none());

        // Verify crash recovery from the mid-compaction persisted snapshot replays `WAL-OVERFLOW-X`!
        let recovered = {
            let conn = pool.acquire().expect("conn");
            recover_rcu_index_from_wal(&conn, &embedder, Some(&snap_path), Some(&mac_key))
                .expect("crash recover")
        };
        assert!(
            recovered
                .load_snapshot()
                .find_live_node_in_namespace("ns-wal", "WAL-OVERFLOW-X")
                .is_some(),
            "crash recovery from mid-compaction snapshot MUST NOT lose unpublished overflow node X"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
