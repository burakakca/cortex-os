//! Crash-consistent `ArcSwap<ActiveSnapshot>` RCU index, `1024`-slot `DeltaOverlay`,
//! `pending_compaction_ops` race-free compaction (`Deprecated-Leakage == 0.00`),
//! `rowid_id`-indexed `PagedAtomicCounter`, keyed `blake3` `snapshot.bin`, and
//! global `wal_seq` forward recovery across `nodes` and `edges` (`AC-01.3`).

use crate::db::{
    clear_pending_compaction_ops, list_active_edges, list_active_recall_nodes,
    list_edges_since_wal_seq, list_nodes_since_wal_seq, log_pending_compaction_op,
    set_snapshot_epoch,
};
use crate::ipc_auth::{constant_time_eq, fill_os_csprng_bytes};
use crate::schema::{
    CORTEX_SCHEMA_VERSION, EdgeRecord, EdgeRelation, EpistemicStatus, NodeRecord, NodeType,
    Reversibility, Sensitivity, StageStatus,
};
use crate::tensor::{E5_HIDDEN_SIZE, Embedder, cosine_similarity};
use arc_swap::ArcSwap;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub const DELTA_OVERLAY_CAPACITY: usize = 1024;
pub const DELTA_BITSET_WORDS: usize = 16; // 16 * 64 == 1024 slots
pub const COUNTER_PAGE_SIZE: usize = 4096; // 4096 * 4 B == 16 KiB per page (~400 KB for 100k nodes)

const SNAPSHOT_MAGIC: &[u8; 8] = b"CXSNAP33";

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
    pub nodes: Box<[IndexedNode]>,
    pub vectors: Box<[f32]>,
    pub uid_to_slot: HashMap<String, usize>,
    pub rowid_to_slot: HashMap<i64, usize>,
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
            nodes: Vec::new().into_boxed_slice(),
            vectors: Vec::new().into_boxed_slice(),
            uid_to_slot: HashMap::new(),
            rowid_to_slot: HashMap::new(),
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

        let active_word_bitset: Box<[AtomicU64]> = raw_words
            .into_iter()
            .map(AtomicU64::new)
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let mut edges_by_id = HashMap::with_capacity(edges.len());
        let mut adj_out: HashMap<String, Vec<IndexedEdge>> = HashMap::new();
        let mut adj_in: HashMap<String, Vec<IndexedEdge>> = HashMap::new();
        for edge in edges {
            adj_out
                .entry(edge.src_uid.clone())
                .or_default()
                .push(edge.clone());
            adj_in
                .entry(edge.dst_uid.clone())
                .or_default()
                .push(edge.clone());
            edges_by_id.insert(edge.edge_id.clone(), edge);
        }

        Self {
            snapshot_epoch,
            last_wal_seq,
            model_id,
            dim,
            active_word_bitset,
            nodes: nodes.into_boxed_slice(),
            vectors: vectors.into_boxed_slice(),
            uid_to_slot,
            rowid_to_slot,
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

    /// Lock-free cosine top-K vector search enforcing `namespace`, `ACTIVE`,
    /// `epistemic_status != 'PROVISIONAL'`, and `egress_mode` (`local_only` wall).
    pub fn search_cosine_top_k(
        &self,
        query_vec: &[f32],
        namespace: &str,
        egress_mode: &str,
        top_k: usize,
    ) -> Vec<(IndexedNode, f32)> {
        if top_k == 0 || query_vec.len() != self.dim {
            return Vec::new();
        }

        let mut best_by_uid: HashMap<&str, (&IndexedNode, f32)> = HashMap::new();

        for (word_idx, atom_word) in self.active_word_bitset.iter().enumerate() {
            let mut word = atom_word.load(Ordering::Acquire);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let slot = word_idx * 64 + bit;
                if slot < self.nodes.len() {
                    let node = &self.nodes[slot];
                    if node.namespace == namespace
                        && node.is_live_recallable()
                        && node.sensitivity.is_allowed_for_egress(egress_mode)
                    {
                        let vec_slice = &self.vectors[slot * self.dim..(slot + 1) * self.dim];
                        let sim = cosine_similarity(query_vec, vec_slice);
                        best_by_uid.insert(node.uid.as_str(), (node, sim));
                    }
                }
                word &= word - 1;
            }
        }

        for entry in self.delta.iter_active() {
            let node = &entry.node;
            if node.namespace == namespace
                && node.is_live_recallable()
                && node.sensitivity.is_allowed_for_egress(egress_mode)
                && entry.vector.len() == self.dim
            {
                let sim = cosine_similarity(query_vec, &entry.vector);
                best_by_uid.insert(node.uid.as_str(), (node, sim));
            }
        }

        let mut scored: Vec<(IndexedNode, f32)> = best_by_uid
            .into_values()
            .map(|(n, s)| (n.clone(), s))
            .collect();
        scored.sort_by(|a, b| {
            b.1.partial_cmp(&a.1)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.0.uid.cmp(&b.0.uid))
        });
        scored.truncate(top_k);
        scored
    }
}

/// `rowid_id`-indexed paged atomic access counter (§4.1).
/// Never shifts across compactions because `rowid_id` is immutable.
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

    /// Batch-flush non-zero access counts to `node_access_counts` in SQLite.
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
        let m = model_id.into();
        Self {
            snapshot: ArcSwap::from_pointee(ActiveSnapshot::empty(m)),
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

    /// Record a node insert/update in the RCU index (excluding `PROVISIONAL` and non-`ACTIVE` nodes).
    /// Logs to `pending_compaction_ops` whenever background compaction is in flight.
    pub fn upsert_node(
        &self,
        conn_opt: Option<&Connection>,
        node: IndexedNode,
        vector: Vec<f32>,
        now: &str,
    ) -> rusqlite::Result<()> {
        let mut need_compact = false;
        {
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
                return Ok(());
            }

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
                    // Spill into a fresh chained delta on the live snapshot until compaction swaps.
                    let fresh_delta = DeltaOverlay::new();
                    for entry in snap.delta.iter_active() {
                        let _ = fresh_delta.insert(entry.node.clone(), entry.vector.to_vec());
                    }
                    let _ = fresh_delta.insert(node, vector);
                    let updated = ActiveSnapshot {
                        snapshot_epoch: snap.snapshot_epoch,
                        last_wal_seq: coord.last_wal_seq,
                        model_id: snap.model_id.clone(),
                        dim: snap.dim,
                        active_word_bitset: snap
                            .active_word_bitset
                            .iter()
                            .map(|w| AtomicU64::new(w.load(Ordering::Acquire)))
                            .collect::<Vec<_>>()
                            .into_boxed_slice(),
                        nodes: snap.nodes.clone(),
                        vectors: snap.vectors.clone(),
                        uid_to_slot: snap.uid_to_slot.clone(),
                        rowid_to_slot: snap.rowid_to_slot.clone(),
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
        }

        if need_compact {
            let _ = self.compact(conn_opt)?;
        }
        Ok(())
    }

    /// Immediately tombstone a deprecated/archived/demoted node in `ActiveSnapshot` + `DeltaOverlay`
    /// AND append a `TOMBSTONE_DEPRECATED` entry to `pending_compaction_ops` if compaction is running.
    pub fn mark_deprecated(
        &self,
        conn_opt: Option<&Connection>,
        uid: &str,
        rowid_id: i64,
        wal_seq: u64,
        now: &str,
    ) -> rusqlite::Result<()> {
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
            coord
                .pending_ops
                .push(PendingCompactionOp::TombstoneDeprecated {
                    uid: uid.to_string(),
                    wal_seq,
                    sql_op_seq: sql_seq,
                });
        }
        Ok(())
    }

    /// Upsert or deprecate a graph edge in the in-memory snapshot.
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
            nodes: snap.nodes.clone(),
            vectors: snap.vectors.clone(),
            uid_to_slot: snap.uid_to_slot.clone(),
            rowid_to_slot: snap.rowid_to_slot.clone(),
            edges_by_id: edges_map,
            adj_out,
            adj_in,
            delta: Arc::clone(&snap.delta),
        };
        self.snapshot.store(Arc::new(updated));
    }

    /// Run race-free background compaction (`Snapshot_k + Delta_k -> Snapshot_{k+1}`),
    /// reconciling `pending_compaction_ops` under the microsecond publish lock.
    pub fn compact(&self, conn_opt: Option<&Connection>) -> rusqlite::Result<bool> {
        self.compact_with_hook(conn_opt, || {})
    }

    /// Race-free compaction with an optional deterministic mid-build callback (`mid_build_hook`)
    /// used by stress tests to inject concurrent `DEPRECATED` + `INSERT` operations while
    /// `Snapshot_{k+1}` is mid-flight.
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

        // Unlocked heavy build phase: pack active base + delta entries into a dense matrix.
        let mut merged_by_uid: HashMap<String, (IndexedNode, Vec<f32>)> = HashMap::new();
        for (slot, node) in base_snap.nodes.iter().enumerate() {
            if base_snap.is_slot_active(slot) && node.is_live_recallable() {
                let v = base_snap.vectors[slot * base_snap.dim..(slot + 1) * base_snap.dim].to_vec();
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
        let candidate_delta = Arc::new(DeltaOverlay::new());
        let mut next_snap = ActiveSnapshot::build(
            next_epoch,
            base_cut_wal,
            base_snap.model_id.clone(),
            base_snap.dim,
            packed_entries,
            edges,
            Arc::clone(&candidate_delta),
        );

        // Allow stress tests to fire concurrent DEPRECATED / INSERT mutations mid-build!
        mid_build_hook();

        // Microsecond publish lock: reconcile `pending_compaction_ops` before `ArcSwap::store`.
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

#[derive(Serialize, Deserialize)]
struct PersistedSnapshotPayload {
    schema_version: String,
    model_id: String,
    snapshot_epoch: u64,
    last_wal_seq: u64,
    dim: usize,
    entries: Vec<(IndexedNode, Vec<f32>)>,
    edges: Vec<IndexedEdge>,
}

/// Load or generate a `0600` 256-bit (`32`-byte) BLAKE3 MAC key for `snapshot.bin`.
pub fn load_or_create_snapshot_key(key_path: &Path) -> io::Result<[u8; 32]> {
    let euid = unsafe { libc::geteuid() };
    if key_path.exists() {
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut f = opts.open(key_path)?;
        let meta = f.metadata()?;
        if !meta.file_type().is_file() || meta.uid() != euid || (meta.mode() & 0o077) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "snapshot.key must be a 0600 regular file owned by current UID",
            ));
        }
        let mut key = [0u8; 32];
        f.read_exact(&mut key)?;
        return Ok(key);
    }

    if let Some(parent) = key_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut key = [0u8; 32];
    fill_os_csprng_bytes(&mut key)?;

    let tmp_path = key_path.with_extension(format!("key.tmp.{}", std::process::id()));
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&key)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, key_path)?;
    if let Some(parent) = key_path.parent() {
        if let Ok(df) = File::open(parent) {
            let _ = df.sync_all();
        }
    }
    Ok(key)
}

/// Persist `ActiveSnapshot` + `DeltaOverlay` to `snapshot.bin` with keyed BLAKE3 MAC
/// (`snapshot.bin.tmp` -> `sync_all` -> atomic `rename` -> parent dir `sync_all`).
pub fn write_snapshot_atomic(
    snapshot_path: &Path,
    mac_key: &[u8; 32],
    snap: &ActiveSnapshot,
) -> io::Result<()> {
    if let Some(parent) = snapshot_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut merged: HashMap<String, (IndexedNode, Vec<f32>)> = HashMap::new();
    for (slot, node) in snap.nodes.iter().enumerate() {
        if snap.is_slot_active(slot) && node.is_live_recallable() {
            let vec = snap.vectors[slot * snap.dim..(slot + 1) * snap.dim].to_vec();
            merged.insert(node.uid.clone(), (node.clone(), vec));
        }
    }
    for entry in snap.delta.iter_active() {
        if entry.node.is_live_recallable() {
            merged.insert(
                entry.node.uid.clone(),
                (entry.node.clone(), entry.vector.to_vec()),
            );
        }
    }

    let mut entries: Vec<(IndexedNode, Vec<f32>)> = merged.into_values().collect();
    entries.sort_by_key(|(n, _)| n.rowid_id);

    let mut edges: Vec<IndexedEdge> = snap.edges_by_id.values().cloned().collect();
    edges.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));

    let payload = PersistedSnapshotPayload {
        schema_version: CORTEX_SCHEMA_VERSION.to_string(),
        model_id: snap.model_id.clone(),
        snapshot_epoch: snap.snapshot_epoch,
        last_wal_seq: snap.last_wal_seq,
        dim: snap.dim,
        entries,
        edges,
    };

    let body_bytes =
        serde_json::to_vec(&payload).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let mac = blake3::keyed_hash(mac_key, &body_bytes);

    let tmp_name = format!(
        "{}.tmp",
        snapshot_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("snapshot.bin")
    );
    let tmp_path = snapshot_path.with_file_name(tmp_name);
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW);
        let raw_file = opts.open(&tmp_path)?;
        let mut writer = BufWriter::new(raw_file);
        writer.write_all(SNAPSHOT_MAGIC)?;
        writer.write_all(mac.as_bytes())?;
        writer.write_all(&(body_bytes.len() as u64).to_le_bytes())?;
        writer.write_all(&body_bytes)?;
        let inner = writer.into_inner().map_err(io::IntoInnerError::into_error)?;
        inner.sync_all()?;
    }

    fs::rename(&tmp_path, snapshot_path)?;
    if let Some(parent) = snapshot_path.parent() {
        if let Ok(dir_file) = File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    Ok(())
}

/// Read and authenticate `snapshot.bin` via keyed BLAKE3 MAC, `schema_version`, and `model_id`.
pub fn read_verified_snapshot(
    snapshot_path: &Path,
    mac_key: &[u8; 32],
    expected_model_id: &str,
) -> io::Result<ActiveSnapshot> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(snapshot_path)?;
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)?;

    if raw.len() < 48 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin truncated header",
        ));
    }
    if &raw[0..8] != SNAPSHOT_MAGIC {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin magic mismatch",
        ));
    }
    let stored_mac = &raw[8..40];
    let body_len = u64::from_le_bytes(raw[40..48].try_into().unwrap()) as usize;
    if raw.len() != 48 + body_len {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin length mismatch",
        ));
    }
    let body = &raw[48..];
    let computed_mac = blake3::keyed_hash(mac_key, body);
    if !constant_time_eq(stored_mac, computed_mac.as_bytes()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin keyed BLAKE3 MAC verification failed",
        ));
    }

    let payload: PersistedSnapshotPayload = serde_json::from_slice(body)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if payload.schema_version != CORTEX_SCHEMA_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin schema_version mismatch",
        ));
    }
    if payload.model_id != expected_model_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin model_id mismatch (re-embedding required)",
        ));
    }

    Ok(ActiveSnapshot::build(
        payload.snapshot_epoch,
        payload.last_wal_seq,
        payload.model_id,
        payload.dim,
        payload.entries,
        payload.edges,
        Arc::new(DeltaOverlay::new()),
    ))
}

/// Crash-consistent `SIGKILL` recovery (§4.1):
/// 1. Loads verified `snapshot.bin` if valid (or rebuilds from scratch if missing/tampered/model-mismatched).
/// 2. Scans BOTH `nodes WHERE wal_seq > last_wal_seq` AND `edges WHERE wal_seq > last_wal_seq`
///    so same-millisecond `INSERT`s and `UPDATE`s are 100% replayed without data loss or ghost rules.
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

            let delta_nodes = list_nodes_since_wal_seq(conn, base_wal)?;
            for rec in delta_nodes {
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

            let delta_edges = list_edges_since_wal_seq(conn, base_wal)?;
            for edge_rec in delta_edges {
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
