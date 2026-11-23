//! Crash-consistent `ArcSwap<ActiveSnapshot>` RCU index, `1024`-slot `DeltaOverlay`,
//! `pending_compaction_ops` race-free compaction (`Deprecated-Leakage == 0.00`),
//! `rowid_id`-indexed `PagedAtomicCounter`, bounded min-heap `topk`, `CXSNAP34` binary snapshots,
//! and global `wal_seq` forward recovery across `nodes` and `edges` (`AC-01.3`).

#![deny(unsafe_op_in_unsafe_fn)]

pub mod ivf;
pub mod snapshot_codec;
pub mod topk;

pub use ivf::{IVF_ACTIVATION_THRESHOLD, IvfIndex, search_ivf_cosine_top_k_with_floor};
pub use snapshot_codec::{
    MAX_SNAPSHOT_BYTES, SNAPSHOT_MAGIC_V33, SNAPSHOT_MAGIC_V34, load_or_create_snapshot_key,
    read_verified_snapshot, write_legacy_cxsnap33_snapshot, write_snapshot_atomic,
    write_verified_snapshot,
};
pub use topk::search_snapshot_cosine_top_k_with_floor;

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
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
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

    /// Insert a live, verified/constitutional node into the delta overlay.
    /// Returns `Ok(false)` without inserting if the node is `PROVISIONAL` or not `ACTIVE`.
    /// Returns `Err(())` if all `1024` slots are exhausted (signaling immediate compaction).
    pub fn insert(&self, node: IndexedNode, vector: Vec<f32>) -> Result<bool, ()> {
        if !node.is_live_recallable() {
            return Ok(false);
        }
        self.deactivate_uid(&node.uid);

        let slot = self.write_cursor.fetch_add(1, Ordering::AcqRel);
        if slot >= DELTA_OVERLAY_CAPACITY {
            return Err(());
        }

        let _ = self.slots[slot].set(DeltaEntry {
            node,
            vector: vector.into_boxed_slice(),
        });
        let word_idx = slot / 64;
        let bit_mask = 1u64 << (slot % 64);
        self.active_bitset[word_idx].fetch_or(bit_mask, Ordering::Release);
        Ok(true)
    }

    /// Clear any active bit matching `uid` in `O(active_words)`.
    pub fn deactivate_uid(&self, uid: &str) -> bool {
        let mut cleared = false;
        for (word_idx, atom_word) in self.active_bitset.iter().enumerate() {
            let mut word = atom_word.load(Ordering::Acquire);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let slot = word_idx * 64 + bit;
                if let Some(entry) = self.slots[slot].get() {
                    if entry.node.uid == uid {
                        atom_word.fetch_and(!(1u64 << bit), Ordering::AcqRel);
                        cleared = true;
                    }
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
    pub rowid_to_slot: Arc<HashMap<i64, usize>>,
    pub ivf: Option<Arc<IvfIndex>>,
    pub edges_by_id: HashMap<String, IndexedEdge>,
    pub adj_out: HashMap<String, Vec<IndexedEdge>>,
    pub adj_in: HashMap<String, Vec<IndexedEdge>>,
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
            rowid_to_slot: Arc::new(HashMap::new()),
            ivf: None,
            edges_by_id: HashMap::new(),
            adj_out: HashMap::new(),
            adj_in: HashMap::new(),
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
        let mut rowid_to_slot = HashMap::with_capacity(n);

        for (slot, (node, vec)) in live_entries.into_iter().enumerate() {
            raw_words[slot / 64] |= 1u64 << (slot % 64);
            uid_to_slot.insert(node.uid.clone(), slot);
            rowid_to_slot.insert(node.rowid_id, slot);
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
            rowid_to_slot: Arc::new(rowid_to_slot),
            ivf,
            edges_by_id,
            adj_out,
            adj_in,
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

    pub fn deactivate_uid(&self, uid: &str) -> bool {
        let mut changed = false;
        if let Some(&slot) = self.uid_to_slot.get(uid) {
            let mask = !(1u64 << (slot % 64));
            let prev = self.active_word_bitset[slot / 64].fetch_and(mask, Ordering::AcqRel);
            if (prev & (1u64 << (slot % 64))) != 0 {
                changed = true;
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

    pub fn find_live_node(&self, uid: &str) -> Option<&IndexedNode> {
        for entry in self.delta.iter_active() {
            if entry.node.uid == uid && entry.node.is_live_recallable() {
                return Some(&entry.node);
            }
        }
        if let Some(&slot) = self.uid_to_slot.get(uid) {
            if self.is_slot_active(slot) {
                let node = &self.nodes[slot];
                if node.is_live_recallable() {
                    return Some(node);
                }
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
}

/// `rowid_id`-indexed paged atomic access counter (§4.1).
pub struct PagedAtomicCounter {
    pages: ArcSwap<Vec<Arc<[AtomicU32; COUNTER_PAGE_SIZE]>>>,
    grow_lock: Mutex<()>,
}

impl Default for PagedAtomicCounter {
    fn default() -> Self {
        Self::new()
    }
}

impl PagedAtomicCounter {
    pub fn new() -> Self {
        Self {
            pages: ArcSwap::from_pointee(Vec::new()),
            grow_lock: Mutex::new(()),
        }
    }

    fn ensure_page(&self, page_idx: usize) {
        if self.pages.load().len() > page_idx {
            return;
        }
        let _guard = self.grow_lock.lock().unwrap_or_else(|e| e.into_inner());
        let current = self.pages.load_full();
        if current.len() > page_idx {
            return;
        }
        let mut next = (*current).clone();
        while next.len() <= page_idx {
            let page: Box<[AtomicU32; COUNTER_PAGE_SIZE]> = (0..COUNTER_PAGE_SIZE)
                .map(|_| AtomicU32::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice()
                .try_into()
                .expect("exact COUNTER_PAGE_SIZE");
            next.push(Arc::from(page));
        }
        self.pages.store(Arc::new(next));
    }

    pub fn increment(&self, rowid_id: i64) -> u32 {
        if rowid_id < 0 {
            return 0;
        }
        let idx = rowid_id as usize;
        let page_idx = idx / COUNTER_PAGE_SIZE;
        let slot_idx = idx % COUNTER_PAGE_SIZE;
        self.ensure_page(page_idx);
        let pages = self.pages.load();
        pages[page_idx][slot_idx].fetch_add(1, Ordering::Relaxed) + 1
    }

    pub fn get(&self, rowid_id: i64) -> u32 {
        if rowid_id < 0 {
            return 0;
        }
        let idx = rowid_id as usize;
        let page_idx = idx / COUNTER_PAGE_SIZE;
        let slot_idx = idx % COUNTER_PAGE_SIZE;
        let pages = self.pages.load();
        pages
            .get(page_idx)
            .map(|p| p[slot_idx].load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn flush_to_sqlite(&self, conn: &Connection, now: &str) -> rusqlite::Result<usize> {
        let pages = self.pages.load_full();
        let mut flushed = 0usize;
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT INTO node_access_counts (rowid_id, access_count, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(rowid_id) DO UPDATE SET
                     access_count = excluded.access_count,
                     updated_at = excluded.updated_at",
            )?;
            for (p_idx, page) in pages.iter().enumerate() {
                for (s_idx, cell) in page.iter().enumerate() {
                    let count = cell.load(Ordering::Relaxed);
                    if count > 0 {
                        let rowid = (p_idx * COUNTER_PAGE_SIZE + s_idx) as i64;
                        stmt.execute(params![rowid, count as i64, now])?;
                        flushed += 1;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(flushed)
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
        uid: String,
        wal_seq: u64,
        sql_op_seq: Option<i64>,
    },
}

struct CompactionCoordinator {
    compaction_in_progress: bool,
    pending_ops: Vec<PendingCompactionOp>,
    last_wal_seq: u64,
    next_epoch: u64,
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
                last_wal_seq: 0,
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

    pub fn upsert_node(
        &self,
        conn_opt: Option<&Connection>,
        node: IndexedNode,
        vector: Vec<f32>,
        now: &str,
    ) -> rusqlite::Result<()> {
        let mut need_compact = false;
        let new_wal_seq = {
            let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
            coord.last_wal_seq = coord.last_wal_seq.max(node.wal_seq);
            let snap = self.snapshot.load_full();
            snap.deactivate_uid(&node.uid);

            if !node.is_live_recallable() {
                if coord.compaction_in_progress {
                    let sql_seq = match conn_opt {
                        Some(c) => Some(log_pending_compaction_op(
                            c,
                            snap.snapshot_epoch,
                            "TOMBSTONE_DEPRECATED",
                            node.rowid_id,
                            &node.uid,
                            node.wal_seq,
                            now,
                        )?),
                        None => None,
                    };
                    coord.pending_ops.push(PendingCompactionOp::TombstoneDeprecated {
                        uid: node.uid,
                        wal_seq: node.wal_seq,
                        sql_op_seq: sql_seq,
                    });
                }
                coord.last_wal_seq
            } else {
                let sql_seq = if coord.compaction_in_progress {
                    match conn_opt {
                        Some(c) => Some(log_pending_compaction_op(
                            c,
                            snap.snapshot_epoch,
                            "UPSERT_ACTIVE",
                            node.rowid_id,
                            &node.uid,
                            node.wal_seq,
                            now,
                        )?),
                        None => None,
                    }
                } else {
                    None
                };

                if coord.compaction_in_progress {
                    coord.pending_ops.push(PendingCompactionOp::UpsertActive {
                        node: node.clone(),
                        vector: vector.clone(),
                        sql_op_seq: sql_seq,
                    });
                }

                if snap.delta.insert(node.clone(), vector.clone()).is_err() {
                    if coord.compaction_in_progress {
                        let fresh_delta = DeltaOverlay::new();
                        for entry in snap.delta.iter_active() {
                            let _ = fresh_delta.insert(entry.node.clone(), entry.vector.to_vec());
                        }
                        let _ = fresh_delta.insert(node, vector);
                        let updated = ActiveSnapshot {
                            snapshot_epoch: snap.snapshot_epoch,
                            last_wal_seq: coord.last_wal_seq.max(snap.last_wal_seq),
                            model_id: snap.model_id.clone(),
                            dim: snap.dim,
                            active_word_bitset: snap
                                .active_word_bitset
                                .iter()
                                .map(|w| AtomicU64::new(w.load(Ordering::Acquire)))
                                .collect::<Vec<_>>()
                                .into_boxed_slice(),
                            nodes: Arc::clone(&snap.nodes),
                            vectors: Arc::clone(&snap.vectors),
                            uid_to_slot: Arc::clone(&snap.uid_to_slot),
                            rowid_to_slot: Arc::clone(&snap.rowid_to_slot),
                            ivf: snap.ivf.as_ref().map(Arc::clone),
                            edges_by_id: snap.edges_by_id.clone(),
                            adj_out: snap.adj_out.clone(),
                            adj_in: snap.adj_in.clone(),
                            delta: Arc::new(fresh_delta),
                        };
                        self.snapshot.store(Arc::new(updated));
                    } else {
                        need_compact = true;
                    }
                }
                coord.last_wal_seq
            }
        };

        if need_compact {
            let compacted = self.compact(conn_opt)?;
            if !compacted {
                self.advance_wal_seq(new_wal_seq);
            }
        } else {
            self.advance_wal_seq(new_wal_seq);
        }
        Ok(())
    }

    pub fn mark_deprecated(
        &self,
        conn_opt: Option<&Connection>,
        uid: &str,
        rowid_id: i64,
        wal_seq: u64,
        now: &str,
    ) -> rusqlite::Result<()> {
        let new_wal_seq = {
            let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
            coord.last_wal_seq = coord.last_wal_seq.max(wal_seq);
            let snap = self.snapshot.load_full();
            snap.deactivate_uid(uid);

            if coord.compaction_in_progress {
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
                    uid: uid.to_string(),
                    wal_seq,
                    sql_op_seq: sql_seq,
                });
            }
            coord.last_wal_seq
        };
        self.advance_wal_seq(new_wal_seq);
        Ok(())
    }

    pub fn apply_edge_mutation(&self, edge: &EdgeRecord) {
        let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
        let w = edge.wal_seq.max(0) as u64;
        coord.last_wal_seq = coord.last_wal_seq.max(w);
        let snap = self.snapshot.load_full();

        let mut edges_map = snap.edges_by_id.clone();
        if edge.stage_status == StageStatus::Active {
            edges_map.insert(edge.edge_id.clone(), IndexedEdge::from_record(edge));
        } else {
            edges_map.remove(&edge.edge_id);
        }

        let mut adj_out: HashMap<String, Vec<IndexedEdge>> = HashMap::new();
        let mut adj_in: HashMap<String, Vec<IndexedEdge>> = HashMap::new();
        for e in edges_map.values() {
            adj_out.entry(e.src_uid.clone()).or_default().push(e.clone());
            adj_in.entry(e.dst_uid.clone()).or_default().push(e.clone());
        }

        let updated = ActiveSnapshot {
            snapshot_epoch: snap.snapshot_epoch,
            last_wal_seq: coord.last_wal_seq.max(snap.last_wal_seq),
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
            rowid_to_slot: Arc::clone(&snap.rowid_to_slot),
            ivf: snap.ivf.as_ref().map(Arc::clone),
            edges_by_id: edges_map,
            adj_out,
            adj_in,
            delta: Arc::clone(&snap.delta),
        };
        self.snapshot.store(Arc::new(updated));
    }

    /// Advance the tracked `last_wal_seq` without triggering a full snapshot compaction or
    /// deep-cloning immutable node/vector buffers (`Arc::clone` shallow publish).
    pub fn advance_wal_seq(&self, wal_seq: u64) {
        let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
        coord.last_wal_seq = coord.last_wal_seq.max(wal_seq);
        let snap = self.snapshot.load_full();
        let target_wal = coord.last_wal_seq.max(snap.last_wal_seq);
        if target_wal <= snap.last_wal_seq {
            return;
        }
        let updated = ActiveSnapshot {
            snapshot_epoch: snap.snapshot_epoch,
            last_wal_seq: target_wal,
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
            rowid_to_slot: Arc::clone(&snap.rowid_to_slot),
            ivf: snap.ivf.as_ref().map(Arc::clone),
            edges_by_id: snap.edges_by_id.clone(),
            adj_out: snap.adj_out.clone(),
            adj_in: snap.adj_in.clone(),
            delta: Arc::clone(&snap.delta),
        };
        self.snapshot.store(Arc::new(updated));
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
        let (base_snap, base_cut_wal, next_epoch) = {
            let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
            if coord.compaction_in_progress {
                return Ok(false);
            }
            coord.compaction_in_progress = true;
            coord.pending_ops.clear();
            let epoch = coord.next_epoch;
            coord.next_epoch += 1;
            (self.snapshot.load_full(), coord.last_wal_seq, epoch)
        };

        let candidate_delta = Arc::new(DeltaOverlay::new());
        let base_active_count: usize = base_snap
            .active_word_bitset
            .iter()
            .map(|w| w.load(Ordering::Acquire).count_ones() as usize)
            .sum();

        let mut next_snap = if base_snap.delta.active_count() == 0
            && base_active_count == base_snap.nodes.len()
        {
            ActiveSnapshot {
                snapshot_epoch: next_epoch,
                last_wal_seq: base_cut_wal,
                model_id: base_snap.model_id.clone(),
                dim: base_snap.dim,
                active_word_bitset: base_snap
                    .active_word_bitset
                    .iter()
                    .map(|w| AtomicU64::new(w.load(Ordering::Acquire)))
                    .collect::<Vec<_>>()
                    .into_boxed_slice(),
                nodes: Arc::clone(&base_snap.nodes),
                vectors: Arc::clone(&base_snap.vectors),
                uid_to_slot: Arc::clone(&base_snap.uid_to_slot),
                rowid_to_slot: Arc::clone(&base_snap.rowid_to_slot),
                ivf: base_snap.ivf.as_ref().map(Arc::clone),
                edges_by_id: base_snap.edges_by_id.clone(),
                adj_out: base_snap.adj_out.clone(),
                adj_in: base_snap.adj_in.clone(),
                delta: Arc::clone(&candidate_delta),
            }
        } else {
            let mut merged_by_uid: HashMap<String, (IndexedNode, Vec<f32>)> = HashMap::new();
            for (slot, node) in base_snap.nodes.iter().enumerate() {
                if base_snap.is_slot_active(slot) && node.is_live_recallable() {
                    let v =
                        base_snap.vectors[slot * base_snap.dim..(slot + 1) * base_snap.dim].to_vec();
                    merged_by_uid.insert(node.uid.clone(), (node.clone(), v));
                }
            }
            for entry in base_snap.delta.iter_active() {
                if entry.node.is_live_recallable() {
                    merged_by_uid.insert(
                        entry.node.uid.clone(),
                        (entry.node.clone(), entry.vector.to_vec()),
                    );
                }
            }

            let packed_entries: Vec<(IndexedNode, Vec<f32>)> = merged_by_uid.into_values().collect();
            let edges: Vec<IndexedEdge> = base_snap.edges_by_id.values().cloned().collect();
            ActiveSnapshot::build(
                next_epoch,
                base_cut_wal,
                base_snap.model_id.clone(),
                base_snap.dim,
                packed_entries,
                edges,
                Arc::clone(&candidate_delta),
            )
        };

        mid_build_hook();

        let max_sql_op_seq = {
            let mut coord = self.coord.lock().unwrap_or_else(|e| e.into_inner());
            let latest_live = self.snapshot.load_full();
            next_snap.edges_by_id = latest_live.edges_by_id.clone();
            next_snap.adj_out = latest_live.adj_out.clone();
            next_snap.adj_in = latest_live.adj_in.clone();

            let ops: Vec<PendingCompactionOp> = coord.pending_ops.drain(..).collect();
            let mut max_seq: Option<i64> = None;

            for op in ops {
                match op {
                    PendingCompactionOp::TombstoneDeprecated {
                        uid,
                        wal_seq,
                        sql_op_seq,
                    } => {
                        coord.last_wal_seq = coord.last_wal_seq.max(wal_seq);
                        next_snap.deactivate_uid(&uid);
                        if let Some(s) = sql_op_seq {
                            max_seq = Some(max_seq.map_or(s, |m| m.max(s)));
                        }
                    }
                    PendingCompactionOp::UpsertActive {
                        node,
                        vector,
                        sql_op_seq,
                    } => {
                        coord.last_wal_seq = coord.last_wal_seq.max(node.wal_seq);
                        next_snap.deactivate_uid(&node.uid);
                        let _ = next_snap.delta.insert(node, vector);
                        if let Some(s) = sql_op_seq {
                            max_seq = Some(max_seq.map_or(s, |m| m.max(s)));
                        }
                    }
                }
            }

            next_snap.last_wal_seq = coord.last_wal_seq.max(base_cut_wal);
            self.snapshot.store(Arc::new(next_snap));
            coord.compaction_in_progress = false;
            max_seq
        };

        if let Some(conn) = conn_opt {
            if let Some(seq) = max_sql_op_seq {
                let _ = clear_pending_compaction_ops(conn, seq)?;
            }
            set_snapshot_epoch(conn, next_epoch)?;
        }

        Ok(true)
    }
}

/// Crash-consistent `SIGKILL` recovery (§4.1) replaying both `nodes` and `edges` past `last_wal_seq`.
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
                coord.last_wal_seq = base_wal;
                coord.next_epoch = base_epoch + 1;
            }

            for rec in list_nodes_since_wal_seq(conn, base_wal)? {
                let indexed = IndexedNode::from_record(&rec);
                if indexed.is_live_recallable() {
                    let vec = embedder.embed_passage(&indexed.title, &indexed.body);
                    rcu.upsert_node(None, indexed, vec, &rec.updated_at)?;
                } else {
                    rcu.mark_deprecated(
                        None,
                        &rec.uid,
                        rec.rowid_id,
                        rec.wal_seq.max(0) as u64,
                        &rec.updated_at,
                    )?;
                }
            }

            for edge_rec in list_edges_since_wal_seq(conn, base_wal)? {
                rcu.apply_edge_mutation(&edge_rec);
            }
        }
        None => {
            let active_nodes = list_active_recall_nodes(conn)?;
            let active_edges = list_active_edges(conn)?;
            let mut max_wal = 0u64;
            let mut entries = Vec::with_capacity(active_nodes.len());
            for rec in active_nodes {
                max_wal = max_wal.max(rec.wal_seq.max(0) as u64);
                let vec = embedder.embed_passage(&rec.title, &rec.body);
                entries.push((IndexedNode::from_record(&rec), vec));
            }
            let mut idx_edges = Vec::with_capacity(active_edges.len());
            for erec in active_edges {
                max_wal = max_wal.max(erec.wal_seq.max(0) as u64);
                idx_edges.push(IndexedEdge::from_record(&erec));
            }
            let built = ActiveSnapshot::build(
                1,
                max_wal,
                model_id,
                embedder.dim(),
                entries,
                idx_edges,
                Arc::new(DeltaOverlay::new()),
            );
            rcu.snapshot.store(Arc::new(built));
            {
                let mut coord = rcu.coord.lock().unwrap_or_else(|e| e.into_inner());
                coord.last_wal_seq = max_wal;
                coord.next_epoch = 2;
            }
        }
    }

    Ok(rcu)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{SqlitePool, approve_hitl_mutation, deprecate_node, insert_node, request_hitl_mutation};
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
            let rec = insert_node(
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
}
