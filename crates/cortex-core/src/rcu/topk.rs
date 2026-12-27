//! Zero-clone bounded min-heap (`BinaryHeap`) cosine top-K search over `ActiveSnapshot` + `DeltaOverlay` (`D3`).
//!
//! Scans active bitsets and delta slots using borrowed references only, maintaining a bounded
//! `top_k` heap and cloning [`IndexedNode`] strictly for the final `<= top_k` winners.

#![forbid(unsafe_code)]

use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::schema::{EpistemicStatus, NodeType};
use crate::tensor::cosine_similarity;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::atomic::Ordering as AtomicOrdering;

/// Exhaustive `NodeType` partition filter for lock-free RCU top-K cosine searches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeTypeFilter {
    /// Match all six `NodeType` variants.
    All,
    /// Match standing-rule variants eligible for passive U-Gate v2 conflict routing and
    /// `PROMOTE_TEACH_RULE` supersession (`Rule`, `Convention`, `Gotcha`, `AntiPattern`).
    RuleLike,
    /// Match architectural decisions and axioms isolated from passive `EscalateConflict`
    /// and non-`Decision` `SUPERSEDES` (`Decision`, `Axiom`).
    DecisionProtected,
}

impl NodeTypeFilter {
    #[inline]
    pub const fn matches(self, node_type: NodeType) -> bool {
        match self {
            Self::All => true,
            Self::RuleLike => matches!(
                node_type,
                NodeType::Rule | NodeType::Convention | NodeType::Gotcha | NodeType::AntiPattern
            ),
            Self::DecisionProtected => matches!(node_type, NodeType::Decision | NodeType::Axiom),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CandidateNodeRef<'a> {
    BaseSlot(usize),
    DeltaNode(&'a IndexedNode),
}

impl<'a> CandidateNodeRef<'a> {
    #[inline]
    pub(crate) fn resolve(self, snap: &'a ActiveSnapshot) -> &'a IndexedNode {
        match self {
            Self::BaseSlot(slot) => &snap.nodes[slot],
            Self::DeltaNode(n) => n,
        }
    }
}

/// Heap wrapper ordered so that the **worst** element among current top-K candidates compares as
/// `Ordering::Greater` (`BinaryHeap::peek()` / `pop()` evicts the weakest candidate in `O(log k)`).
#[derive(Clone, Copy)]
pub(crate) struct WorstFirstCandidate<'a> {
    pub(crate) score: f32,
    pub(crate) valid_from_key: Option<(i64, u32)>,
    pub(crate) wal_seq: u64,
    pub(crate) uid: &'a str,
    pub(crate) node_ref: CandidateNodeRef<'a>,
}

#[inline]
pub(crate) fn sanitize_score(raw: f32) -> f32 {
    if raw.is_nan() {
        f32::NEG_INFINITY
    } else if raw == 0.0 {
        0.0
    } else {
        raw
    }
}

impl PartialEq for WorstFirstCandidate<'_> {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.score.to_bits() == other.score.to_bits()
            && self.valid_from_key == other.valid_from_key
            && self.wal_seq == other.wal_seq
            && self.uid == other.uid
    }
}

impl Eq for WorstFirstCandidate<'_> {}

impl PartialOrd for WorstFirstCandidate<'_> {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for WorstFirstCandidate<'_> {
    #[inline]
    fn cmp(&self, other: &Self) -> Ordering {
        // Better item = higher score, newer canonical timestamp, higher wal_seq, smaller UID (`Less`).
        // Worse item compares `Greater` so `BinaryHeap::peek()` evicts the weakest candidate.
        other
            .score
            .total_cmp(&self.score)
            .then_with(|| other.valid_from_key.cmp(&self.valid_from_key))
            .then_with(|| other.wal_seq.cmp(&self.wal_seq))
            .then_with(|| self.uid.cmp(other.uid))
    }
}

#[inline]
pub(crate) fn push_bounded<'a>(
    heap: &mut BinaryHeap<WorstFirstCandidate<'a>>,
    top_k: usize,
    cand: WorstFirstCandidate<'a>,
) {
    if heap.len() < top_k {
        heap.push(cand);
    } else if let Some(&worst) = heap.peek()
        && cand < worst
    {
        let _ = heap.pop();
        heap.push(cand);
    }
}

/// Execute lock-free bounded-heap cosine top-K search with an explicit `min_score` floor,
/// enforcing `namespace`, `ACTIVE`, `epistemic_status != 'PROVISIONAL'`, and `egress_mode`.
/// Automatically dispatches to IVF-Flat when `snap.ivf` is populated (`>= 50k` nodes).
pub fn search_snapshot_cosine_top_k_with_floor(
    snap: &ActiveSnapshot,
    query_vec: &[f32],
    namespace: &str,
    egress_mode: &str,
    top_k: usize,
    min_score: f32,
) -> Vec<(IndexedNode, f32)> {
    search_snapshot_cosine_top_k_with_floor_and_median(
        snap,
        query_vec,
        namespace,
        egress_mode,
        top_k,
        min_score,
    )
    .0
}

/// Maximum body length (bytes) classifying a live node into the short-node background stratum
/// (constitutional axioms and concise standing rules).
pub const SHORT_NODE_MAX_BODY_BYTES: usize = 600;

/// Minimum body length (bytes) classifying a live node as a long architectural document when
/// detecting mixed short-rule and long-ADR corpora.
pub const SHORT_NODE_MIXED_CORPUS_LONG_MIN_BYTES: usize = 1500;

/// Minimum count of long architectural documents activating stratified short-node hubness
/// calibration.
pub const SHORT_NODE_MIXED_CORPUS_MIN_LONG_NODES: usize = 6;

/// Minimum short-node stratum size required to compute [`VectorBgStats::short_median`].
pub const SHORT_NODE_MIN_MEDIAN_COUNT: usize = 4;

/// Minimum short-node stratum size required to compute [`VectorBgStats::short_q75`], preventing
/// quartile collapse when two relevant short rules appear in a tiny stratum.
pub const SHORT_NODE_MIN_Q75_COUNT: usize = 8;

/// Robust background similarity distribution statistics computed over all live recallable
/// egress-allowed nodes in a workspace (`count >= 6`, non-IVF) for language-agnostic hubness
/// and cross-lingual standout calibration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VectorBgStats {
    pub count: usize,
    pub median: f32,
    pub mad: f32,
    pub q75: f32,
    pub long_node_count: usize,
    pub short_count: usize,
    pub short_median: Option<f32>,
    pub short_q75: Option<f32>,
}

struct BgStatsAccumulator {
    enabled: bool,
    scored_sims: Vec<f32>,
    short_sims: Vec<f32>,
    long_node_count: usize,
}

impl BgStatsAccumulator {
    fn new(enabled: bool, capacity_hint: usize) -> Self {
        Self {
            enabled,
            scored_sims: if enabled {
                Vec::with_capacity(capacity_hint.min(512))
            } else {
                Vec::new()
            },
            short_sims: if enabled {
                Vec::with_capacity(capacity_hint.min(64))
            } else {
                Vec::new()
            },
            long_node_count: 0,
        }
    }

    #[inline]
    fn observe(&mut self, body_len: usize, sim: f32) {
        if !self.enabled || !sim.is_finite() {
            return;
        }
        self.scored_sims.push(sim);
        if body_len >= SHORT_NODE_MIXED_CORPUS_LONG_MIN_BYTES {
            self.long_node_count += 1;
        } else if body_len <= SHORT_NODE_MAX_BODY_BYTES {
            self.short_sims.push(sim);
        }
    }

    fn finish(mut self) -> Option<VectorBgStats> {
        if !self.enabled || self.scored_sims.len() < 6 {
            return None;
        }
        let n = self.scored_sims.len();
        let mid = (n - 1) / 2;
        let median = {
            let (_, med_ref, _) = self
                .scored_sims
                .select_nth_unstable_by(mid, |a, b| a.total_cmp(b));
            *med_ref
        };
        let q75_idx = ((n - 1) * 3) / 4;
        let q75 = {
            let (_, q75_ref, _) = self
                .scored_sims
                .select_nth_unstable_by(q75_idx, |a, b| a.total_cmp(b));
            *q75_ref
        };
        let mut abs_devs: Vec<f32> = self.scored_sims.iter().map(|&s| (s - median).abs()).collect();
        let mad = {
            let (_, mad_ref, _) = abs_devs.select_nth_unstable_by(mid, |a, b| a.total_cmp(b));
            *mad_ref
        };
        let short_count = self.short_sims.len();
        let short_median = if short_count >= SHORT_NODE_MIN_MEDIAN_COUNT {
            let smid = (short_count - 1) / 2;
            let (_, smed_ref, _) = self
                .short_sims
                .select_nth_unstable_by(smid, |a, b| a.total_cmp(b));
            Some(*smed_ref)
        } else {
            None
        };
        let short_q75 = if short_count >= SHORT_NODE_MIN_Q75_COUNT {
            let sq75_idx = ((short_count - 1) * 3) / 4;
            let (_, sq75_ref, _) = self
                .short_sims
                .select_nth_unstable_by(sq75_idx, |a, b| a.total_cmp(b));
            Some(*sq75_ref)
        } else {
            None
        };
        Some(VectorBgStats {
            count: n,
            median,
            mad,
            q75,
            long_node_count: self.long_node_count,
            short_count,
            short_median,
            short_q75,
        })
    }
}

/// Same as [`search_snapshot_cosine_top_k_with_floor_and_stats`], returning only the lower-median.
pub fn search_snapshot_cosine_top_k_with_floor_and_median(
    snap: &ActiveSnapshot,
    query_vec: &[f32],
    namespace: &str,
    egress_mode: &str,
    top_k: usize,
    min_score: f32,
) -> (Vec<(IndexedNode, f32)>, Option<f32>) {
    let (hits, stats) = search_snapshot_cosine_top_k_with_floor_and_stats(
        snap,
        query_vec,
        namespace,
        egress_mode,
        top_k,
        min_score,
    );
    (hits, stats.map(|s| s.median))
}

/// Execute lock-free bounded-heap cosine top-K search restricted strictly to a single
/// recall-eligible [`EpistemicStatus`] class (`HumanVerified` or `Constitutional`), preventing
/// mutual top-K starvation across epistemic classes on both exact and IVF-Flat snapshots.
pub fn search_snapshot_cosine_top_k_by_epistemic(
    snap: &ActiveSnapshot,
    query_vec: &[f32],
    namespace: &str,
    egress_mode: &str,
    epistemic: EpistemicStatus,
    top_k: usize,
    min_score: f32,
) -> Vec<(IndexedNode, f32)> {
    search_snapshot_cosine_top_k_by_epistemic_and_type(
        snap,
        query_vec,
        namespace,
        egress_mode,
        epistemic,
        NodeTypeFilter::All,
        top_k,
        min_score,
    )
}

/// Execute lock-free bounded-heap cosine top-K search restricted strictly to a single
/// recall-eligible [`EpistemicStatus`] class and [`NodeTypeFilter`] partition.
#[allow(clippy::too_many_arguments)]
pub fn search_snapshot_cosine_top_k_by_epistemic_and_type(
    snap: &ActiveSnapshot,
    query_vec: &[f32],
    namespace: &str,
    egress_mode: &str,
    epistemic: EpistemicStatus,
    type_filter: NodeTypeFilter,
    top_k: usize,
    min_score: f32,
) -> Vec<(IndexedNode, f32)> {
    search_snapshot_cosine_top_k_inner(
        snap,
        query_vec,
        namespace,
        egress_mode,
        Some(epistemic),
        type_filter,
        top_k,
        min_score,
        false,
    )
    .0
}

/// Same as [`search_snapshot_cosine_top_k_with_floor`], also returning robust background
/// distribution statistics (`median`, `mad`, `q75`) across all live recallable egress-allowed
/// nodes in `namespace` whenever `snap.ivf` is `None` and at least `6` nodes are scored.
pub fn search_snapshot_cosine_top_k_with_floor_and_stats(
    snap: &ActiveSnapshot,
    query_vec: &[f32],
    namespace: &str,
    egress_mode: &str,
    top_k: usize,
    min_score: f32,
) -> (Vec<(IndexedNode, f32)>, Option<VectorBgStats>) {
    search_snapshot_cosine_top_k_inner(
        snap,
        query_vec,
        namespace,
        egress_mode,
        None,
        NodeTypeFilter::All,
        top_k,
        min_score,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn search_snapshot_cosine_top_k_inner(
    snap: &ActiveSnapshot,
    query_vec: &[f32],
    namespace: &str,
    egress_mode: &str,
    epistemic_filter: Option<EpistemicStatus>,
    type_filter: NodeTypeFilter,
    top_k: usize,
    min_score: f32,
    compute_stats: bool,
) -> (Vec<(IndexedNode, f32)>, Option<VectorBgStats>) {
    if top_k == 0
        || query_vec.len() != snap.dim
        || epistemic_filter.is_some_and(|e| !e.is_recall_eligible())
    {
        return (Vec::new(), None);
    }
    let use_constitutional_slots = epistemic_filter == Some(EpistemicStatus::Constitutional);
    let use_decision_protected_slots = epistemic_filter == Some(EpistemicStatus::HumanVerified)
        && type_filter == NodeTypeFilter::DecisionProtected;
    // CONSTITUTIONAL and HV DecisionProtected lookups bypass approximate IVF pruning and scan
    // their compact in-memory slot indexes + DeltaOverlay directly for exact recall without
    // full-cluster IVF fallbacks.
    if !use_constitutional_slots
        && !use_decision_protected_slots
        && let Some(ivf) = snap.ivf.as_deref()
    {
        let hits = crate::rcu::ivf::search_ivf_cosine_top_k_with_floor_and_epistemic_and_type(
            snap,
            ivf,
            query_vec,
            namespace,
            egress_mode,
            epistemic_filter,
            type_filter,
            top_k,
            min_score,
            None,
        );
        return (hits, None);
    }

    let delta_entries = snap.delta.iter_active();
    let mut seen_delta_uids: HashSet<&str> = HashSet::with_capacity(delta_entries.len());
    let mut delta_latest_by_uid: HashMap<&str, (&IndexedNode, f32)> =
        HashMap::with_capacity(delta_entries.len());

    // Walk newest delta entries first and mark every namespace-matching UID as masked so a newer
    // tombstoned, local_only, epistemic-updated, or type-changed delta entry cannot fall through
    // to a stale base slot.
    for entry in delta_entries.iter().rev() {
        let node = &entry.node;
        if node.namespace != namespace {
            continue;
        }
        if !seen_delta_uids.insert(node.uid.as_str()) {
            continue;
        }
        if node.is_live_recallable()
            && epistemic_filter.is_none_or(|e| node.epistemic_status == e)
            && type_filter.matches(node.node_type)
            && node.sensitivity.is_allowed_for_egress(egress_mode)
            && entry.vector.len() == snap.dim
        {
            let sim = sanitize_score(cosine_similarity(query_vec, &entry.vector));
            delta_latest_by_uid.insert(node.uid.as_str(), (node, sim));
        }
    }

    let mut heap: BinaryHeap<WorstFirstCandidate<'_>> =
        BinaryHeap::with_capacity(top_k.min(256) + 1);
    let mut bg_acc = BgStatsAccumulator::new(
        compute_stats,
        snap.nodes.len().saturating_add(delta_latest_by_uid.len()),
    );

    if use_constitutional_slots || use_decision_protected_slots {
        let slot_index = if use_constitutional_slots {
            snap.constitutional_slots.as_ref()
        } else {
            snap.decision_protected_slots.as_ref()
        };
        for &slot in slot_index {
            if !snap.is_slot_active(slot) {
                continue;
            }
            let node = &snap.nodes[slot];
            if node.namespace == namespace
                && node.is_live_recallable()
                && epistemic_filter.is_none_or(|e| node.epistemic_status == e)
                && type_filter.matches(node.node_type)
                && node.sensitivity.is_allowed_for_egress(egress_mode)
                && !seen_delta_uids.contains(node.uid.as_str())
            {
                let vec_slice = &snap.vectors[slot * snap.dim..(slot + 1) * snap.dim];
                let sim = sanitize_score(cosine_similarity(query_vec, vec_slice));
                if sim >= min_score {
                    push_bounded(
                        &mut heap,
                        top_k,
                        WorstFirstCandidate {
                            score: sim,
                            valid_from_key: crate::util::parse_canonical_utc_sort_key(
                                &node.valid_from,
                            ),
                            wal_seq: node.wal_seq,
                            uid: node.uid.as_str(),
                            node_ref: CandidateNodeRef::BaseSlot(slot),
                        },
                    );
                }
            }
        }
    } else {
        for (word_idx, atom_word) in snap.active_word_bitset.iter().enumerate() {
            let mut word = atom_word.load(AtomicOrdering::Acquire);
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let slot = word_idx * 64 + bit;
                if slot < snap.nodes.len() {
                    let node = &snap.nodes[slot];
                    if node.namespace == namespace
                        && node.is_live_recallable()
                        && epistemic_filter.is_none_or(|e| node.epistemic_status == e)
                        && type_filter.matches(node.node_type)
                        && node.sensitivity.is_allowed_for_egress(egress_mode)
                        && !seen_delta_uids.contains(node.uid.as_str())
                    {
                        let vec_slice = &snap.vectors[slot * snap.dim..(slot + 1) * snap.dim];
                        let sim = sanitize_score(cosine_similarity(query_vec, vec_slice));
                        bg_acc.observe(node.body.len(), sim);
                        if sim >= min_score {
                            push_bounded(
                                &mut heap,
                                top_k,
                                WorstFirstCandidate {
                                    score: sim,
                                    valid_from_key: crate::util::parse_canonical_utc_sort_key(
                                        &node.valid_from,
                                    ),
                                    wal_seq: node.wal_seq,
                                    uid: node.uid.as_str(),
                                    node_ref: CandidateNodeRef::BaseSlot(slot),
                                },
                            );
                        }
                    }
                }
                word &= word - 1;
            }
        }
    }

    for (&uid, &(node, sim)) in &delta_latest_by_uid {
        bg_acc.observe(node.body.len(), sim);
        if sim >= min_score {
            push_bounded(
                &mut heap,
                top_k,
                WorstFirstCandidate {
                    score: sim,
                    valid_from_key: crate::util::parse_canonical_utc_sort_key(&node.valid_from),
                    wal_seq: node.wal_seq,
                    uid,
                    node_ref: CandidateNodeRef::DeltaNode(node),
                },
            );
        }
    }

    let bg_stats = bg_acc.finish();

    let mut winners = heap.into_vec();
    winners.sort();

    let hits = winners
        .into_iter()
        .map(|w| (w.node_ref.resolve(snap).clone(), w.score))
        .collect();
    (hits, bg_stats)
}

/// Compute exact cosine similarity between `query_vec` and a specific live node `(namespace, uid)`
/// in `snap` (`O(1)` lookup on base snapshot after checking active delta overlay; `P1.2` / `DF-Q11`).
pub fn snapshot_cosine_for_uid(
    snap: &ActiveSnapshot,
    query_vec: &[f32],
    namespace: &str,
    uid: &str,
) -> Option<f32> {
    if query_vec.len() != snap.dim {
        return None;
    }
    let mut delta_sim: Option<f32> = None;
    for entry in snap.delta.iter_active() {
        if entry.node.namespace == namespace
            && entry.node.uid == uid
            && entry.node.is_live_recallable()
            && entry.vector.len() == snap.dim
        {
            delta_sim = Some(sanitize_score(cosine_similarity(query_vec, &entry.vector)));
        }
    }
    if delta_sim.is_some() {
        return delta_sim;
    }
    if let Some(&slot) = snap
        .ns_uid_to_slot
        .get(&(namespace.to_string(), uid.to_string()))
        && snap.is_slot_active(slot)
        && snap.nodes[slot].is_live_recallable()
    {
        let vec_slice = &snap.vectors[slot * snap.dim..(slot + 1) * snap.dim];
        return Some(sanitize_score(cosine_similarity(query_vec, vec_slice)));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rcu::DeltaOverlay;
    use crate::schema::{EpistemicStatus, NodeType, Reversibility, Sensitivity, StageStatus};
    use crate::tensor::E5_HIDDEN_SIZE;
    use std::sync::Arc;

    fn make_node(rowid_id: i64, uid: &str) -> IndexedNode {
        IndexedNode {
            rowid_id,
            uid: uid.to_string(),
            namespace: "ns".to_string(),
            node_type: NodeType::Rule,
            title: format!("Title {uid}"),
            body: format!("Body {uid}"),
            reversibility: Reversibility::TwoWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Shareable,
            model_id: "test-model".to_string(),
            wal_seq: rowid_id as u64,
            valid_from: "2026-01-01T00:00:00Z".to_string(),
            review_horizon_days: 180,
        }
    }

    #[test]
    fn bounded_min_heap_matches_exact_score_and_uid_tiebreak_and_floor() {
        let mut q = vec![0.0f32; E5_HIDDEN_SIZE];
        q[0] = 1.0;

        let mut v_high = vec![0.0f32; E5_HIDDEN_SIZE];
        v_high[0] = 1.0;

        let mut v_tie = vec![0.0f32; E5_HIDDEN_SIZE];
        v_tie[0] = 0.6;
        v_tie[1] = 0.8;

        let mut v_low = vec![0.0f32; E5_HIDDEN_SIZE];
        v_low[1] = 1.0; // orthogonal -> cosine 0.0

        let snap = ActiveSnapshot::build(
            1,
            4,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            vec![
                (make_node(1, "RULE-C"), v_tie.clone()),
                (make_node(2, "RULE-A"), v_tie),
                (make_node(3, "RULE-TOP"), v_high),
                (make_node(4, "RULE-LOW"), v_low),
            ],
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );

        let top2 = snap.search_cosine_top_k(&q, "ns", "cloud_llm", 2);
        assert_eq!(top2.len(), 2);
        assert_eq!(top2[0].0.uid, "RULE-TOP");
        assert_eq!(top2[1].0.uid, "RULE-A", "equal cosine must break ties by uid ASC");

        let floored = snap.search_cosine_top_k_with_floor(&q, "ns", "cloud_llm", 10, 0.55);
        assert_eq!(floored.len(), 3, "RULE-LOW (cos=0.0) must be filtered by min_score=0.55");
    }

    #[test]
    fn step5_topk_with_median_masks_delta_tombstones_ignores_nan_and_computes_lower_median() {
        let mut q = vec![0.0f32; E5_HIDDEN_SIZE];
        q[0] = 1.0;
        let vec_cos = |c: f32| {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            v[0] = c;
            v[1] = (1.0f32 - c * c).max(0.0).sqrt();
            v
        };

        // 5 live nodes (< 6) -> bg_median must be None.
        let snap5 = ActiveSnapshot::build(
            1,
            5,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            (1..=5)
                .map(|i| (make_node(i, &format!("N-{i}")), vec_cos(0.5 + 0.05 * i as f32)))
                .collect(),
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );
        let (_, med5) =
            search_snapshot_cosine_top_k_with_floor_and_median(&snap5, &q, "ns", "cloud_llm", 5, 0.0);
        assert!(med5.is_none(), "n=5 (< 6) must yield bg_median=None");

        // 7 base nodes including 1 NaN vector + 1 shareable base node downgraded to LocalOnly in delta:
        // Effective finite cloud_llm scores: [0.50, 0.60, 0.70, 0.80, 0.90, 0.95] -> n=6 -> lower-median idx 2 = 0.70!
        let delta = Arc::new(DeltaOverlay::new());
        let mut downgraded = make_node(7, "N-DOWNGRADED");
        downgraded.sensitivity = Sensitivity::LocalOnly;
        downgraded.wal_seq = 99;
        assert!(delta.insert(downgraded, vec_cos(0.99)).expect("insert delta"));

        let mut nan_vec = vec![0.0f32; E5_HIDDEN_SIZE];
        nan_vec[0] = f32::NAN;

        let snap7 = ActiveSnapshot::build(
            2,
            8,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            vec![
                (make_node(1, "N-1"), vec_cos(0.50)),
                (make_node(2, "N-2"), vec_cos(0.60)),
                (make_node(3, "N-3"), vec_cos(0.70)),
                (make_node(4, "N-4"), vec_cos(0.80)),
                (make_node(5, "N-5"), vec_cos(0.90)),
                (make_node(6, "N-6"), vec_cos(0.95)),
                (make_node(7, "N-DOWNGRADED"), vec_cos(0.99)),
                (make_node(8, "N-NAN"), nan_vec),
            ],
            Vec::new(),
            delta,
        );
        let (hits, med6) =
            search_snapshot_cosine_top_k_with_floor_and_median(&snap7, &q, "ns", "cloud_llm", 10, 0.85);
        let uids: Vec<&str> = hits.iter().map(|(n, _)| n.uid.as_str()).collect();
        assert_eq!(
            uids,
            vec!["N-6", "N-5"],
            "LocalOnly delta downgrade must mask base N-DOWNGRADED and NaN node must be excluded: {uids:?}"
        );
        let med = med6.expect("n=6 finite nodes must compute lower-median");
        assert!(
            (med - 0.70).abs() < 1e-4,
            "lower-median of [0.50,0.60,0.70,0.80,0.90,0.95] must be 0.70 (idx 2), got {med}"
        );
    }

    #[test]
    fn epistemic_filtered_search_prevents_mutual_starvation_on_exact_and_ivf_and_masks_delta() {
        use crate::rcu::IvfIndex;

        let mut q = vec![0.0f32; E5_HIDDEN_SIZE];
        q[0] = 1.0;
        let vec_cos = |c: f32| {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            v[0] = c;
            v[1] = (1.0f32 - c * c).max(0.0).sqrt();
            v
        };

        // 20 high-cosine HUMAN_VERIFIED rules + 3 CONSTITUTIONAL axioms + 1 HV rule upgraded to
        // CONSTITUTIONAL in DeltaOverlay. A shared top_k=16 lookup would completely starve the
        // CONSTITUTIONAL axioms; epistemic-filtered search must return them on both exact and IVF.
        let mut entries: Vec<(IndexedNode, Vec<f32>)> = Vec::new();
        for i in 1..=20i64 {
            let mut n = make_node(i, &format!("HV-{i:02}"));
            n.epistemic_status = EpistemicStatus::HumanVerified;
            entries.push((n, vec_cos(0.99 - (i as f32) * 0.0005)));
        }
        for i in 1..=3i64 {
            let mut n = make_node(100 + i, &format!("AX-{i:02}"));
            n.epistemic_status = EpistemicStatus::Constitutional;
            entries.push((n, vec_cos(0.91 - (i as f32) * 0.01)));
        }
        let mut base_upgraded = make_node(200, "N-UPGRADED");
        base_upgraded.epistemic_status = EpistemicStatus::HumanVerified;
        entries.push((base_upgraded, vec_cos(0.999)));

        let delta = Arc::new(DeltaOverlay::new());
        let mut delta_upgraded = make_node(200, "N-UPGRADED");
        delta_upgraded.epistemic_status = EpistemicStatus::Constitutional;
        delta_upgraded.wal_seq = 500;
        assert!(delta.insert(delta_upgraded, vec_cos(0.94)).expect("insert delta"));

        let mut snap = ActiveSnapshot::build(
            1,
            500,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            entries,
            Vec::new(),
            delta,
        );

        let verify_snapshot = |s: &ActiveSnapshot, label: &str| {
            let const_hits = s.search_cosine_top_k_by_epistemic(
                &q,
                "ns",
                "strictly_local",
                EpistemicStatus::Constitutional,
                3,
            );
            let const_uids: Vec<&str> = const_hits.iter().map(|(n, _)| n.uid.as_str()).collect();
            assert_eq!(
                const_uids,
                vec!["N-UPGRADED", "AX-01", "AX-02"],
                "{label}: CONSTITUTIONAL top-3 must not be starved by 20 higher-cosine HV nodes"
            );

            let hv_hits = s.search_cosine_top_k_by_epistemic(
                &q,
                "ns",
                "strictly_local",
                EpistemicStatus::HumanVerified,
                5,
            );
            let hv_uids: Vec<&str> = hv_hits.iter().map(|(n, _)| n.uid.as_str()).collect();
            assert_eq!(hv_uids.len(), 5, "{label}: HV top-5 must return 5 entries");
            assert!(
                !hv_uids.contains(&"N-UPGRADED"),
                "{label}: delta upgrade to CONSTITUTIONAL must mask stale base HV slot: {hv_uids:?}"
            );
            assert!(
                hv_hits.iter().all(|(n, _)| n.epistemic_status == EpistemicStatus::HumanVerified),
                "{label}: HV search must return only HUMAN_VERIFIED"
            );
            assert!(
                s.search_cosine_top_k_by_epistemic(
                    &q,
                    "ns",
                    "strictly_local",
                    EpistemicStatus::Provisional,
                    5,
                )
                .is_empty(),
                "{label}: PROVISIONAL must never be returned by recall lookup"
            );
        };

        verify_snapshot(&snap, "exact");
        let ivf = IvfIndex::build_with_params(&snap.vectors, E5_HIDDEN_SIZE, snap.nodes.len(), 2, 2, 4);
        snap.ivf = Some(Arc::new(ivf));
        verify_snapshot(&snap, "ivf");

        // Reverse direction: 20 high-cosine CONSTITUTIONAL rules must never starve 5 HV rules.
        let mut rev_entries: Vec<(IndexedNode, Vec<f32>)> = Vec::new();
        for i in 1..=20i64 {
            let mut n = make_node(i, &format!("AX-MANY-{i:02}"));
            n.epistemic_status = EpistemicStatus::Constitutional;
            rev_entries.push((n, vec_cos(0.99 - (i as f32) * 0.0005)));
        }
        for i in 1..=5i64 {
            let mut n = make_node(100 + i, &format!("HV-LOW-{i:02}"));
            n.epistemic_status = EpistemicStatus::HumanVerified;
            rev_entries.push((n, vec_cos(0.88 - (i as f32) * 0.005)));
        }
        let mut rev_snap = ActiveSnapshot::build(
            2,
            25,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            rev_entries,
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );
        let rev_ivf = IvfIndex::build_with_params(
            &rev_snap.vectors,
            E5_HIDDEN_SIZE,
            rev_snap.nodes.len(),
            2,
            2,
            4,
        );
        rev_snap.ivf = Some(Arc::new(rev_ivf));
        let rev_hv = rev_snap.search_cosine_top_k_by_epistemic(
            &q,
            "ns",
            "strictly_local",
            EpistemicStatus::HumanVerified,
            5,
        );
        assert_eq!(rev_hv.len(), 5, "HV top-5 must not be starved by 20 CONSTITUTIONAL rules");
        assert_eq!(rev_hv[0].0.uid, "HV-LOW-01");

        // Cluster-level IVF truncation regression (`n_clusters = 6, default_nprobe = 1`):
        // Construct 6 orthogonal cluster directions; place dense pure-HV clusters closest to `q`
        // and a CONSTITUTIONAL axiom in a lower-ranked mixed cluster -> CONSTITUTIONAL must still
        // achieve 100% exact recall via `constitutional_slots`.
        let unit_axis = |axis: usize, cos_q: f32| {
            let mut v = vec![0.0f32; E5_HIDDEN_SIZE];
            v[0] = cos_q;
            v[axis] = (1.0f32 - cos_q * cos_q).max(0.0).sqrt();
            v
        };
        let mut hv_crowds_const: Vec<(IndexedNode, Vec<f32>)> = Vec::new();
        for cluster in 1..=5usize {
            for j in 0..4usize {
                let rowid = (cluster * 10 + j) as i64;
                let mut n = make_node(rowid, &format!("HV-C{cluster}-{j}"));
                n.epistemic_status = EpistemicStatus::HumanVerified;
                hv_crowds_const.push((n, unit_axis(cluster * 10, 0.96 - (cluster as f32) * 0.02)));
            }
        }
        let mut far_ax = make_node(999, "AX-MIXED-FAR");
        far_ax.epistemic_status = EpistemicStatus::Constitutional;
        hv_crowds_const.push((far_ax, unit_axis(60, 0.75)));
        let mut snap_nprobe1 = ActiveSnapshot::build(
            3,
            999,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            hv_crowds_const,
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );
        snap_nprobe1.ivf = Some(Arc::new(IvfIndex::build_with_params(
            &snap_nprobe1.vectors,
            E5_HIDDEN_SIZE,
            snap_nprobe1.nodes.len(),
            6,
            1,
            8,
        )));
        let ax_nprobe1 = snap_nprobe1.search_cosine_top_k_by_epistemic(
            &q,
            "ns",
            "strictly_local",
            EpistemicStatus::Constitutional,
            3,
        );
        assert_eq!(
            ax_nprobe1.iter().map(|(n, _)| n.uid.as_str()).collect::<Vec<_>>(),
            vec!["AX-MIXED-FAR"],
            "CONSTITUTIONAL lookup must bypass IVF nprobe=1 truncation and never starve"
        );

        // Reverse cluster-level IVF truncation (`n_clusters = 6, default_nprobe = 1`):
        // Closest clusters to `q` are purely CONSTITUTIONAL; HV nodes live in farther clusters ->
        // epistemic-filtered IVF must continue probing until matched HV clusters satisfy nprobe & top_k.
        let mut const_crowds_hv: Vec<(IndexedNode, Vec<f32>)> = Vec::new();
        for cluster in 1..=4usize {
            for j in 0..4usize {
                let rowid = (cluster * 10 + j) as i64;
                let mut n = make_node(rowid, &format!("AX-C{cluster}-{j}"));
                n.epistemic_status = EpistemicStatus::Constitutional;
                const_crowds_hv.push((n, unit_axis(cluster * 10, 0.98 - (cluster as f32) * 0.02)));
            }
        }
        for cluster in 5..=6usize {
            for j in 0..3usize {
                let rowid = (cluster * 10 + j) as i64;
                let mut n = make_node(rowid, &format!("HV-FAR-{cluster}-{j}"));
                n.epistemic_status = EpistemicStatus::HumanVerified;
                const_crowds_hv.push((n, unit_axis(cluster * 10, 0.70 - ((cluster - 5) as f32) * 0.05)));
            }
        }
        let mut rev_nprobe1 = ActiveSnapshot::build(
            4,
            999,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            const_crowds_hv,
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );
        rev_nprobe1.ivf = Some(Arc::new(IvfIndex::build_with_params(
            &rev_nprobe1.vectors,
            E5_HIDDEN_SIZE,
            rev_nprobe1.nodes.len(),
            6,
            1,
            8,
        )));
        let hv_nprobe1 = rev_nprobe1.search_cosine_top_k_by_epistemic(
            &q,
            "ns",
            "strictly_local",
            EpistemicStatus::HumanVerified,
            5,
        );
        assert_eq!(
            hv_nprobe1.len(),
            5,
            "HV lookup on IVF with nprobe=1 must skip pure-CONSTITUTIONAL clusters and find 5 HV nodes"
        );
        assert!(
            hv_nprobe1
                .iter()
                .all(|(n, _)| n.epistemic_status == EpistemicStatus::HumanVerified)
        );
    }

    #[test]
    fn bounded_min_heap_breaks_cosine_ties_by_recency_wal_seq_and_uid_including_eviction() {
        let mut q = vec![0.0f32; E5_HIDDEN_SIZE];
        q[0] = 1.0;

        let mut v_tie = vec![0.0f32; E5_HIDDEN_SIZE];
        v_tie[0] = 0.8;
        v_tie[1] = 0.6;

        // Place weaker/older candidates earlier in base slots so `heap.len() == top_k` evicts them
        // when newer or higher-wal_seq equal-cosine candidates arrive later.
        let mut n_malformed = make_node(1, "ADR-0000-MALFORMED");
        n_malformed.valid_from = "not-a-timestamp".to_string();
        n_malformed.wal_seq = 999;

        let mut n_old = make_node(2, "ADR-0001-OLD");
        n_old.valid_from = "2026-01-01T00:00:00Z".to_string();
        n_old.wal_seq = 50;

        let mut n_mid_low_wal = make_node(3, "ADR-0002-MID-LOW-WAL");
        n_mid_low_wal.valid_from = "2026-06-15T12:00:00Z".to_string();
        n_mid_low_wal.wal_seq = 10;

        // Canonical UTC-equivalent instant (`+00:00` == `Z`) with higher `wal_seq` wins over mid_low_wal.
        let mut n_mid_high_wal = make_node(4, "ADR-0009-MID-HIGH-WAL");
        n_mid_high_wal.valid_from = "2026-06-15T12:00:00+00:00".to_string();
        n_mid_high_wal.wal_seq = 20;

        // Fractional-second UTC (`12:00:00.500Z`) must outrank whole-second (`12:00:00Z`) despite `'.' < 'Z'`.
        // Equal newest timestamp & wal_seq breaks tie by UID ASC (`ADR-0005-NEW-A` < `ADR-0006-NEW-B`).
        let mut n_new_b = make_node(5, "ADR-0006-NEW-B");
        n_new_b.valid_from = "2026-06-15T12:00:00.500Z".to_string();
        n_new_b.wal_seq = 5;

        let mut n_new_a = make_node(6, "ADR-0005-NEW-A");
        n_new_a.valid_from = "2026-06-15T12:00:00.500Z".to_string();
        n_new_a.wal_seq = 5;

        let snap = ActiveSnapshot::build(
            1,
            999,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            vec![
                (n_malformed, v_tie.clone()),
                (n_old, v_tie.clone()),
                (n_mid_low_wal, v_tie.clone()),
                (n_mid_high_wal, v_tie.clone()),
                (n_new_b, v_tie.clone()),
                (n_new_a, v_tie),
            ],
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );

        let top3 = snap.search_cosine_top_k(&q, "ns", "cloud_llm", 3);
        let top3_uids: Vec<&str> = top3.iter().map(|(n, _)| n.uid.as_str()).collect();
        assert_eq!(
            top3_uids,
            vec!["ADR-0005-NEW-A", "ADR-0006-NEW-B", "ADR-0009-MID-HIGH-WAL"],
            "equal-cosine top-3 eviction must preserve (canonical valid_from DESC, wal_seq DESC, uid ASC)"
        );

        let all = snap.search_cosine_top_k(&q, "ns", "cloud_llm", 10);
        let all_uids: Vec<&str> = all.iter().map(|(n, _)| n.uid.as_str()).collect();
        assert_eq!(
            all_uids,
            vec![
                "ADR-0005-NEW-A",
                "ADR-0006-NEW-B",
                "ADR-0009-MID-HIGH-WAL",
                "ADR-0002-MID-LOW-WAL",
                "ADR-0001-OLD",
                "ADR-0000-MALFORMED",
            ],
            "malformed timestamp must sort after all valid ISO timestamps"
        );
    }

    #[test]
    fn node_type_filter_partitions_rule_like_and_decision_protected_across_exact_and_ivf_snapshots() {
        let mut v_rule = vec![0.0f32; E5_HIDDEN_SIZE];
        v_rule[0] = 1.0;
        let mut v_dec = vec![0.0f32; E5_HIDDEN_SIZE];
        v_dec[1] = 1.0;

        let make_typed = |rowid: i64, uid: &str, nt: NodeType| -> IndexedNode {
            let mut n = make_node(rowid, uid);
            n.node_type = nt;
            n
        };

        // 1. Exact snapshot: verify all 6 NodeType variants partition cleanly across RuleLike and
        //    DecisionProtected (including delta overlay).
        let base_entries = vec![
            (make_typed(1, "RULE-1", NodeType::Rule), v_rule.clone()),
            (make_typed(2, "CONV-1", NodeType::Convention), v_rule.clone()),
            (make_typed(3, "GOTCHA-1", NodeType::Gotcha), v_rule.clone()),
            (make_typed(4, "ANTI-1", NodeType::AntiPattern), v_rule.clone()),
            (make_typed(5, "ADR-1", NodeType::Decision), v_rule.clone()),
            (make_typed(6, "AX-HV-1", NodeType::Axiom), v_rule.clone()),
        ];
        let delta = Arc::new(DeltaOverlay::new());
        assert!(
            delta
                .insert(make_typed(7, "ADR-DELTA", NodeType::Decision), v_rule.clone())
                .expect("delta insert")
        );
        let snap = ActiveSnapshot::build(
            1,
            7,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            base_entries,
            Vec::new(),
            delta,
        );
        assert_eq!(snap.decision_protected_slots.len(), 2);

        let rules = snap.search_cosine_top_k_by_epistemic_and_type(
            &v_rule,
            "ns",
            "strictly_local",
            EpistemicStatus::HumanVerified,
            NodeTypeFilter::RuleLike,
            10,
        );
        let rule_uids: HashSet<&str> = rules.iter().map(|(n, _)| n.uid.as_str()).collect();
        assert_eq!(
            rule_uids,
            HashSet::from(["RULE-1", "CONV-1", "GOTCHA-1", "ANTI-1"]),
            "RuleLike must include all 4 standing-rule variants and exclude Decision/Axiom"
        );

        let decisions = snap.search_cosine_top_k_by_epistemic_and_type(
            &v_rule,
            "ns",
            "strictly_local",
            EpistemicStatus::HumanVerified,
            NodeTypeFilter::DecisionProtected,
            10,
        );
        let dec_uids: HashSet<&str> = decisions.iter().map(|(n, _)| n.uid.as_str()).collect();
        assert_eq!(
            dec_uids,
            HashSet::from(["ADR-1", "AX-HV-1", "ADR-DELTA"]),
            "DecisionProtected must include Decision + HV Axiom across base and delta"
        );

        // 2. IVF snapshot with nprobe=1: DecisionProtected must still achieve 100% exact recall
        //    via `decision_protected_slots` even when a Decision sits in a distant cluster.
        let mut ivf_entries = Vec::with_capacity(64);
        for i in 0..60 {
            ivf_entries.push((make_typed(100 + i, &format!("RULE-BG-{i}"), NodeType::Rule), v_rule.clone()));
        }
        ivf_entries.push((make_typed(200, "ADR-FAR", NodeType::Decision), v_dec.clone()));
        let mut ivf_snap = ActiveSnapshot::build(
            2,
            200,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            ivf_entries,
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );
        let mut ivf = crate::rcu::ivf::IvfIndex::build(
            &ivf_snap.vectors,
            E5_HIDDEN_SIZE,
            ivf_snap.nodes.len(),
        );
        ivf.default_nprobe = 1;
        ivf_snap.ivf = Some(Arc::new(ivf));

        let ivf_decs = ivf_snap.search_cosine_top_k_by_epistemic_and_type(
            &v_rule,
            "ns",
            "strictly_local",
            EpistemicStatus::HumanVerified,
            NodeTypeFilter::DecisionProtected,
            3,
        );
        assert_eq!(
            ivf_decs.iter().map(|(n, _)| n.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-FAR"],
            "DecisionProtected must bypass IVF pruning via decision_protected_slots for 100% exact recall"
        );

        // 3. Delta masking across type changes, sensitivity downgrade, and base-slot deactivation.
        let delta_mask = Arc::new(DeltaOverlay::new());
        let mut adr_to_rule = make_typed(5, "ADR-1", NodeType::Rule);
        adr_to_rule.wal_seq = 50;
        let mut rule_to_adr = make_typed(1, "RULE-1", NodeType::Decision);
        rule_to_adr.wal_seq = 51;
        let mut local_adr = make_typed(8, "ADR-LOCAL", NodeType::Decision);
        local_adr.sensitivity = Sensitivity::LocalOnly;
        local_adr.wal_seq = 52;
        assert!(delta_mask.insert(adr_to_rule, v_rule.clone()).unwrap());
        assert!(delta_mask.insert(rule_to_adr, v_rule.clone()).unwrap());
        assert!(delta_mask.insert(local_adr, v_rule.clone()).unwrap());
        let masked_snap = ActiveSnapshot::build(
            3,
            52,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            vec![
                (make_typed(1, "RULE-1", NodeType::Rule), v_rule.clone()),
                (make_typed(5, "ADR-1", NodeType::Decision), v_rule.clone()),
                (make_typed(8, "ADR-LOCAL", NodeType::Decision), v_rule.clone()),
                (make_typed(9, "ADR-DEACT", NodeType::Decision), v_rule.clone()),
            ],
            Vec::new(),
            delta_mask,
        );
        assert!(masked_snap.deactivate_ns_uid("ns", "ADR-DEACT"));
        let cloud_decs = masked_snap.search_cosine_top_k_by_epistemic_and_type(
            &v_rule,
            "ns",
            "cloud_llm",
            EpistemicStatus::HumanVerified,
            NodeTypeFilter::DecisionProtected,
            10,
        );
        assert_eq!(
            cloud_decs.iter().map(|(n, _)| n.uid.as_str()).collect::<Vec<_>>(),
            vec!["RULE-1"],
            "delta type flip, LocalOnly downgrade, and deactivate_ns_uid must all mask stale base slots"
        );
        let cloud_rules = masked_snap.search_cosine_top_k_by_epistemic_and_type(
            &v_rule,
            "ns",
            "cloud_llm",
            EpistemicStatus::HumanVerified,
            NodeTypeFilter::RuleLike,
            10,
        );
        assert_eq!(
            cloud_rules.iter().map(|(n, _)| n.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-1"],
            "delta Decision -> Rule flip must move node into RuleLike and mask old Rule -> Decision"
        );

        // 4. IVF with nprobe=1 where pure-Decision cluster sits closest to query: RuleLike must
        //    skip pure-Decision clusters and still retrieve distant RuleLike hits.
        let mut crowd_entries = Vec::with_capacity(64);
        for i in 0..60 {
            crowd_entries.push((
                make_typed(300 + i, &format!("ADR-CROWD-{i}"), NodeType::Decision),
                v_rule.clone(),
            ));
        }
        crowd_entries.push((make_typed(400, "RULE-FAR-1", NodeType::Rule), v_dec.clone()));
        crowd_entries.push((make_typed(401, "CONV-FAR-2", NodeType::Convention), v_dec.clone()));
        let mut crowd_snap = ActiveSnapshot::build(
            4,
            401,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            crowd_entries,
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );
        let mut crowd_ivf = crate::rcu::ivf::IvfIndex::build(
            &crowd_snap.vectors,
            E5_HIDDEN_SIZE,
            crowd_snap.nodes.len(),
        );
        crowd_ivf.default_nprobe = 1;
        crowd_snap.ivf = Some(Arc::new(crowd_ivf));
        let crowd_rules = crowd_snap.search_cosine_top_k_by_epistemic_and_type(
            &v_rule,
            "ns",
            "strictly_local",
            EpistemicStatus::HumanVerified,
            NodeTypeFilter::RuleLike,
            5,
        );
        let crowd_rule_uids: HashSet<&str> =
            crowd_rules.iter().map(|(n, _)| n.uid.as_str()).collect();
        assert_eq!(
            crowd_rule_uids,
            HashSet::from(["RULE-FAR-1", "CONV-FAR-2"]),
            "RuleLike IVF lookup must skip pure-Decision clusters even at nprobe=1"
        );
        assert_eq!(crowd_snap.rule_like_ns_counts.get("ns").copied(), Some(2));
        assert!(
            crowd_snap
                .search_cosine_top_k_by_epistemic_and_type(
                    &v_rule,
                    "empty-rule-ns",
                    "strictly_local",
                    EpistemicStatus::HumanVerified,
                    NodeTypeFilter::RuleLike,
                    5,
                )
                .is_empty(),
            "workspace with zero RuleLike base slots must short-circuit cleanly"
        );
        assert!(crowd_snap.deactivate_ns_uid("ns", "CONV-FAR-2"));
        let post_deact_rules = crowd_snap.search_cosine_top_k_by_epistemic_and_type(
            &v_rule,
            "ns",
            "strictly_local",
            EpistemicStatus::HumanVerified,
            NodeTypeFilter::RuleLike,
            5,
        );
        assert_eq!(
            post_deact_rules.iter().map(|(n, _)| n.uid.as_str()).collect::<Vec<_>>(),
            vec!["RULE-FAR-1"]
        );

        // 5. find_live_exact_body_duplicate masks stale base slots superseded by a newer delta body.
        let mut base_rule = make_typed(500, "RULE-EDIT-1", NodeType::Rule);
        base_rule.body = "Old exact rule body.".to_string();
        let mut updated_rule = base_rule.clone();
        updated_rule.body = "New updated rule body.".to_string();
        updated_rule.wal_seq = 501;
        let edit_delta = Arc::new(DeltaOverlay::new());
        assert!(edit_delta.insert(updated_rule, v_rule.clone()).unwrap());
        let edit_snap = ActiveSnapshot::build(
            5,
            501,
            "test-model".to_string(),
            E5_HIDDEN_SIZE,
            vec![(base_rule, v_rule.clone())],
            Vec::new(),
            edit_delta,
        );
        let old_hex = crate::ugate::exact_dedup_hash("ns", "Old exact rule body.");
        let old_norm = crate::util::normalize_unicode_lower("Old exact rule body.");
        assert_eq!(
            edit_snap.find_live_exact_body_duplicate("ns", &old_hex, &old_norm),
            None,
            "delta update for RULE-EDIT-1 must mask its stale base body in find_live_exact_body_duplicate"
        );
        let new_hex = crate::ugate::exact_dedup_hash("ns", "New updated rule body.");
        let new_norm = crate::util::normalize_unicode_lower("New updated rule body.");
        assert_eq!(
            edit_snap.find_live_exact_body_duplicate("ns", &new_hex, &new_norm),
            Some("RULE-EDIT-1".to_string())
        );
    }

    #[test]
    fn vector_bg_stats_tracks_stratified_short_and_long_counts_across_base_and_delta_overrides() {
        use crate::rcu::DeltaOverlay;
        use crate::schema::{EpistemicStatus, Reversibility, Sensitivity, StageStatus};
        use std::sync::Arc;

        let mk_vec = |cos: f32| -> Vec<f32> {
            let mut v = vec![0.0f32; 4];
            v[0] = cos;
            v[1] = (1.0 - cos * cos).max(0.0).sqrt();
            v
        };
        let mk_node = |id: i64, uid: &str, body_len: usize, stage: StageStatus| IndexedNode {
            rowid_id: id,
            uid: uid.to_string(),
            namespace: "ns".to_string(),
            node_type: if body_len >= SHORT_NODE_MIXED_CORPUS_LONG_MIN_BYTES {
                NodeType::Decision
            } else {
                NodeType::Rule
            },
            title: uid.to_string(),
            body: "x".repeat(body_len),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: stage,
            sensitivity: Sensitivity::Public,
            valid_from: "2026-12-27".to_string(),
            review_horizon_days: 180,
            wal_seq: id as u64,
            model_id: "test-model".to_string(),
        };

        // 6 long base ADRs (`2000 B`, cos 0.70..0.75) + 4 short base rules (`200 B`, cos 0.80..0.83)
        // + 1 mid-size ADR (`1000 B`, neither short nor long).
        let mut base = Vec::new();
        for i in 0..6 {
            base.push((
                mk_node(i + 1, &format!("ADR-L{i}"), 2000, StageStatus::Active),
                mk_vec(0.70 + (i as f32) * 0.01),
            ));
        }
        for i in 0..4 {
            base.push((
                mk_node(20 + i, &format!("RULE-S{i}"), 200, StageStatus::Active),
                mk_vec(0.80 + (i as f32) * 0.01),
            ));
        }
        base.push((mk_node(40, "ADR-MID", 1000, StageStatus::Active), mk_vec(0.76)));

        let snap_small_short = ActiveSnapshot::build(
            1,
            40,
            "test-model".to_string(),
            4,
            base.clone(),
            Vec::new(),
            Arc::new(DeltaOverlay::new()),
        );
        let qv = mk_vec(1.0);
        let (_, st_opt) = search_snapshot_cosine_top_k_with_floor_and_stats(
            &snap_small_short,
            &qv,
            "ns",
            "cloud_llm",
            5,
            0.0,
        );
        let st = st_opt.expect("stats present for 11 nodes");
        assert_eq!(st.count, 11);
        assert_eq!(st.long_node_count, 6);
        assert_eq!(st.short_count, 4);
        assert!(st.short_median.is_some(), "short_median populated at short_count >= 4");
        assert!(st.short_q75.is_none(), "short_q75 omitted until short_count >= 8");
        assert!((st.short_median.unwrap() - 0.81).abs() < 1e-4);

        // DeltaOverlay + base deactivation overrides:
        // - ADR-L0 (long 2000B -> short 150B at 0.84): long_node_count 6 -> 5, short_count +1
        // - RULE-S0 (short 200B -> LocalOnly in delta): masked under cloud_llm egress (short -1)
        // - RULE-S1 (short 200B -> deactivated base slot): masked via bitset (short -1)
        // - 6 new short rules via delta (0.85..0.90): total short_count = 4 + 1 - 1 - 1 + 6 = 9 (>= 8!)
        let delta = Arc::new(DeltaOverlay::new());
        assert!(delta
            .insert(mk_node(100, "ADR-L0", 150, StageStatus::Active), mk_vec(0.84))
            .unwrap());
        let mut local_rule = mk_node(101, "RULE-S0", 200, StageStatus::Active);
        local_rule.sensitivity = Sensitivity::LocalOnly;
        assert!(delta.insert(local_rule, mk_vec(0.80)).unwrap());
        for i in 0..6 {
            assert!(delta
                .insert(
                    mk_node(110 + i, &format!("RULE-D{i}"), 180, StageStatus::Active),
                    mk_vec(0.85 + (i as f32) * 0.01),
                )
                .unwrap());
        }
        let snap_delta = ActiveSnapshot::build(
            2,
            120,
            "test-model".to_string(),
            4,
            base,
            Vec::new(),
            delta,
        );
        assert!(snap_delta.deactivate_ns_uid("ns", "RULE-S1"));
        let (_, st2_opt) = search_snapshot_cosine_top_k_with_floor_and_stats(
            &snap_delta,
            &qv,
            "ns",
            "cloud_llm",
            5,
            0.0,
        );
        let st2 = st2_opt.expect("stats present with delta");
        assert_eq!(st2.count, 15);
        assert_eq!(
            st2.long_node_count, 5,
            "delta long->short override must decrement long_node_count"
        );
        assert_eq!(
            st2.short_count, 9,
            "delta LocalOnly masking and base deactivation must exclude masked short nodes"
        );
        assert!((st2.short_median.expect("short_median") - 0.86).abs() < 1e-4);
        assert!((st2.short_q75.expect("short_q75 at >= 8") - 0.88).abs() < 1e-4);
    }
}
