//! Bounded `2-hop` graph expansion (`max_degree = 32`) and Reciprocal Rank Fusion (`k = 60`)
//! with `0.35x` 2-hop graph down-weighting (`M14`, `P1.2`).

#![forbid(unsafe_code)]

use crate::rcu::{ActiveSnapshot, IndexedNode};
use std::collections::{HashMap, HashSet, VecDeque};

pub const RRF_K: f64 = 60.0;
pub const MAX_GRAPH_DEGREE: usize = 32;
/// RRF weight applied to 2-hop graph neighbors so transitive links augment direct semantic/lexical
/// hits instead of matching rank-1 direct hits (`P1.2`).
pub const GRAPH_RRF_WEIGHT: f64 = 0.35;

/// Parameterless Reciprocal Rank Fusion (`k = 60`, unweighted sum across ranked lists).
/// Each input slice is an ordered list of candidate `uid`s (`index 0 == 1-based rank 1`).
pub fn rrf_fuse_ranked_lists(ranked_lists: &[&[String]], k: f64) -> Vec<(String, f64)> {
    let weighted: Vec<(&[String], f64)> = ranked_lists.iter().map(|&l| (l, 1.0)).collect();
    rrf_fuse_weighted_ranked_lists(&weighted, k)
}

/// Weighted Reciprocal Rank Fusion (`k = 60`), preserving deterministic `(score DESC, uid ASC)` order.
pub fn rrf_fuse_weighted_ranked_lists(
    ranked_lists: &[(&[String], f64)],
    k: f64,
) -> Vec<(String, f64)> {
    let mut scores: HashMap<String, f64> = HashMap::new();
    for &(list, weight) in ranked_lists {
        if weight <= 0.0 {
            continue;
        }
        let mut seen_in_list = HashSet::with_capacity(list.len());
        for (idx, uid) in list.iter().enumerate() {
            if seen_in_list.insert(uid.as_str()) {
                let rank_1based = (idx + 1) as f64;
                *scores.entry(uid.clone()).or_insert(0.0) += weight / (k + rank_1based);
            }
        }
    }

    let mut out: Vec<(String, f64)> = scores.into_iter().collect();
    out.sort_by(|a, b| {
        b.1.partial_cmp(&a.1)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    out
}

/// Bounded `2-hop` graph expansion (`max_degree = 32`) over `ActiveSnapshot` adjacency lists,
/// deterministically sorted by `(weight DESC, uid ASC)` with a balanced outgoing (`<= 16`) +
/// incoming (`<= 16`) budget so incoming edges are never starved (`M14`), strictly re-applying
/// `namespace`, `ACTIVE`, `epistemic_status != 'PROVISIONAL'`, and `egress_mode`.
pub fn expand_2hop_neighbors(
    snap: &ActiveSnapshot,
    seed_uids: &[String],
    namespace: &str,
    effective_egress: &str,
    max_degree: usize,
) -> Vec<IndexedNode> {
    let mut visited: HashSet<String> = seed_uids.iter().cloned().collect();
    let mut queue: VecDeque<(String, u8)> = seed_uids.iter().cloned().map(|u| (u, 0u8)).collect();
    let mut expanded = Vec::new();

    let in_budget = (max_degree / 2).min(16);
    let out_budget = max_degree.saturating_sub(in_budget).min(16);
    let sanitize_weight = |w: f64| if w.is_nan() { f64::NEG_INFINITY } else { w };

    while let Some((curr_uid, hop)) = queue.pop_front() {
        if hop >= 2 {
            continue;
        }
        let mut out_ranked: Vec<(f64, &str)> = snap
            .adj_out
            .get(&curr_uid)
            .map(|edges| {
                edges
                    .iter()
                    .filter(|e| e.namespace == namespace)
                    .map(|e| (sanitize_weight(e.weight), e.dst_uid.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        out_ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(b.1)));

        let mut in_ranked: Vec<(f64, &str)> = snap
            .adj_in
            .get(&curr_uid)
            .map(|edges| {
                edges
                    .iter()
                    .filter(|e| e.namespace == namespace)
                    .map(|e| (sanitize_weight(e.weight), e.src_uid.as_str()))
                    .collect()
            })
            .unwrap_or_default();
        in_ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(b.1)));

        let mut selected: Vec<&str> = Vec::with_capacity(out_budget + in_budget);
        let mut picked_local: HashSet<&str> = HashSet::with_capacity(out_budget + in_budget);

        let mut out_taken = 0usize;
        for (_, nb_uid) in out_ranked {
            if out_taken >= out_budget {
                break;
            }
            if !visited.contains(nb_uid) && picked_local.insert(nb_uid) {
                selected.push(nb_uid);
                out_taken += 1;
            }
        }

        let mut in_taken = 0usize;
        for (_, nb_uid) in in_ranked {
            if in_taken >= in_budget {
                break;
            }
            if !visited.contains(nb_uid) && picked_local.insert(nb_uid) {
                selected.push(nb_uid);
                in_taken += 1;
            }
        }

        for nb_uid in selected {
            if visited.contains(nb_uid) {
                continue;
            }
            visited.insert(nb_uid.to_string());
            if let Some(node) = snap.find_live_node_in_namespace(namespace, nb_uid)
                && node.is_live_recallable()
                && node.sensitivity.is_allowed_for_egress(effective_egress)
            {
                expanded.push(node.clone());
                queue.push_back((node.uid.clone(), hop + 1));
            }
        }
    }

    expanded
}
