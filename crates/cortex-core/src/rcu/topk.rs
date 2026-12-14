//! Zero-clone bounded min-heap (`BinaryHeap`) cosine top-K search over `ActiveSnapshot` + `DeltaOverlay` (`D3`).
//!
//! Scans active bitsets and delta slots using borrowed references only, maintaining a bounded
//! `top_k` heap and cloning [`IndexedNode`] strictly for the final `<= top_k` winners.

#![forbid(unsafe_code)]

use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::tensor::cosine_similarity;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::atomic::Ordering as AtomicOrdering;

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
        self.score.to_bits() == other.score.to_bits() && self.uid == other.uid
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
        // Better item = higher score, then lexicographically smaller UID (`Less`).
        // Worse item  = lower score, then lexicographically larger UID (`Greater`),
        // which places the worst item at the top of `std::collections::BinaryHeap`.
        other
            .score
            .total_cmp(&self.score)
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

/// Robust background similarity distribution statistics computed over all live recallable
/// egress-allowed nodes in a workspace (`count >= 6`, non-IVF) for language-agnostic hubness
/// and cross-lingual standout calibration.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VectorBgStats {
    pub count: usize,
    pub median: f32,
    pub mad: f32,
    pub q75: f32,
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
    if top_k == 0 || query_vec.len() != snap.dim {
        return (Vec::new(), None);
    }
    if let Some(ivf) = snap.ivf.as_deref() {
        let hits = crate::rcu::ivf::search_ivf_cosine_top_k_with_floor(
            snap,
            ivf,
            query_vec,
            namespace,
            egress_mode,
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
    // tombstoned or local_only delta entry cannot fall through to a stale base slot.
    for entry in delta_entries.iter().rev() {
        let node = &entry.node;
        if node.namespace != namespace {
            continue;
        }
        if !seen_delta_uids.insert(node.uid.as_str()) {
            continue;
        }
        if node.is_live_recallable()
            && node.sensitivity.is_allowed_for_egress(egress_mode)
            && entry.vector.len() == snap.dim
        {
            let sim = sanitize_score(cosine_similarity(query_vec, &entry.vector));
            delta_latest_by_uid.insert(node.uid.as_str(), (node, sim));
        }
    }

    let mut heap: BinaryHeap<WorstFirstCandidate<'_>> =
        BinaryHeap::with_capacity(top_k.min(256) + 1);
    let mut scored_sims: Vec<f32> = Vec::with_capacity(
        snap.nodes
            .len()
            .saturating_add(delta_latest_by_uid.len())
            .min(512),
    );

    for (word_idx, atom_word) in snap.active_word_bitset.iter().enumerate() {
        let mut word = atom_word.load(AtomicOrdering::Acquire);
        while word != 0 {
            let bit = word.trailing_zeros() as usize;
            let slot = word_idx * 64 + bit;
            if slot < snap.nodes.len() {
                let node = &snap.nodes[slot];
                if node.namespace == namespace
                    && node.is_live_recallable()
                    && node.sensitivity.is_allowed_for_egress(egress_mode)
                    && !seen_delta_uids.contains(node.uid.as_str())
                {
                    let vec_slice = &snap.vectors[slot * snap.dim..(slot + 1) * snap.dim];
                    let sim = sanitize_score(cosine_similarity(query_vec, vec_slice));
                    if sim.is_finite() {
                        scored_sims.push(sim);
                    }
                    if sim >= min_score {
                        push_bounded(
                            &mut heap,
                            top_k,
                            WorstFirstCandidate {
                                score: sim,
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

    for (&uid, &(node, sim)) in &delta_latest_by_uid {
        if sim.is_finite() {
            scored_sims.push(sim);
        }
        if sim >= min_score {
            push_bounded(
                &mut heap,
                top_k,
                WorstFirstCandidate {
                    score: sim,
                    uid,
                    node_ref: CandidateNodeRef::DeltaNode(node),
                },
            );
        }
    }

    let bg_stats = if scored_sims.len() >= 6 {
        let n = scored_sims.len();
        let mid = (n - 1) / 2;
        let median = {
            let (_, med_ref, _) = scored_sims.select_nth_unstable_by(mid, |a, b| a.total_cmp(b));
            *med_ref
        };
        let q75_idx = ((n - 1) * 3) / 4;
        let q75 = {
            let (_, q75_ref, _) =
                scored_sims.select_nth_unstable_by(q75_idx, |a, b| a.total_cmp(b));
            *q75_ref
        };
        let mut abs_devs: Vec<f32> = scored_sims.iter().map(|&s| (s - median).abs()).collect();
        let mad = {
            let (_, mad_ref, _) = abs_devs.select_nth_unstable_by(mid, |a, b| a.total_cmp(b));
            *mad_ref
        };
        Some(VectorBgStats {
            count: n,
            median,
            mad,
            q75,
        })
    } else {
        None
    };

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
}
