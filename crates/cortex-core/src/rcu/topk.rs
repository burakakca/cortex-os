//! Zero-clone bounded min-heap (`BinaryHeap`) cosine top-K search over `ActiveSnapshot` + `DeltaOverlay` (`D3`).
//!
//! Scans active bitsets and delta slots using borrowed references only, maintaining a bounded
//! `top_k` heap and cloning [`IndexedNode`] strictly for the final `<= top_k` winners.

#![forbid(unsafe_code)]

use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::tensor::cosine_similarity;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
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
    if top_k == 0 || query_vec.len() != snap.dim {
        return Vec::new();
    }
    if let Some(ivf) = snap.ivf.as_deref() {
        return crate::rcu::ivf::search_ivf_cosine_top_k_with_floor(
            snap,
            ivf,
            query_vec,
            namespace,
            egress_mode,
            top_k,
            min_score,
            None,
        );
    }

    let delta_entries = snap.delta.iter_active();
    let mut delta_latest_by_uid: HashMap<&str, (&IndexedNode, f32)> =
        HashMap::with_capacity(delta_entries.len());

    for entry in delta_entries {
        let node = &entry.node;
        if node.namespace == namespace
            && node.is_live_recallable()
            && node.sensitivity.is_allowed_for_egress(egress_mode)
            && entry.vector.len() == snap.dim
        {
            let sim = sanitize_score(cosine_similarity(query_vec, &entry.vector));
            delta_latest_by_uid.insert(node.uid.as_str(), (node, sim));
        }
    }

    let mut heap: BinaryHeap<WorstFirstCandidate<'_>> =
        BinaryHeap::with_capacity(top_k.min(256) + 1);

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
                    && !delta_latest_by_uid.contains_key(node.uid.as_str())
                {
                    let vec_slice = &snap.vectors[slot * snap.dim..(slot + 1) * snap.dim];
                    let sim = sanitize_score(cosine_similarity(query_vec, vec_slice));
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

    let mut winners = heap.into_vec();
    winners.sort();

    winners
        .into_iter()
        .map(|w| (w.node_ref.resolve(snap).clone(), w.score))
        .collect()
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
}
