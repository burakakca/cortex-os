//! Post-RRF normative rare-identifier priority and language-agnostic statistical vector standout
//! calibration helpers split from `retrieval.rs`.

#![forbid(unsafe_code)]

use crate::rcu::IndexedNode;
use crate::rcu::topk::VectorBgStats;
use std::collections::{HashMap, HashSet};

/// Primary neural E5 cosine similarity floor rejecting out-of-domain prose while preserving
/// mono-lingual and high-similarity cross-lingual recall.
pub(super) const RECALL_NEURAL_E5_MIN_COSINE: f32 = 0.84;

/// Lower pre-filter floor for neural E5 candidate collection so sharply isolated cross-lingual
/// standouts shifted below `0.84` by cross-lingual cone offset reach statistical outlier gating.
pub(super) const RECALL_NEURAL_STANDOUT_MIN_COSINE: f32 = 0.80;

/// Deterministic FNV-1a cosine floor rejecting common-trigram collisions on multi-KB ADRs.
pub(super) const RECALL_DETERMINISTIC_MIN_COSINE: f32 = 0.24;

const RECALL_NEURAL_VEC_ONLY_ESCAPE_COSINE: f32 = 0.89;
const RECALL_NEURAL_VEC_ONLY_MEDIAN_MARGIN: f32 = 0.032;
const RECALL_NEURAL_VEC_ONLY_HIGH_COSINE: f32 = 0.870;
const RECALL_NEURAL_VEC_ONLY_HIGH_MARGIN: f32 = 0.018;
const RECALL_NEURAL_VEC_ONLY_NO_MEDIAN_FLOOR: f32 = 0.85;

/// Robust MAD z-score & quartile separation constants for sub-`0.84` cross-lingual standouts.
const STANDOUT_MAD_SCALE: f32 = 1.4826;
const STANDOUT_SIGMA_FLOOR: f32 = 0.008;
const STANDOUT_Z_FLOOR: f32 = 2.90;
const STANDOUT_MEDIAN_MARGIN_SMALL: f32 = 0.032;
const STANDOUT_MEDIAN_MARGIN_LARGE: f32 = 0.026;
const STANDOUT_Q75_MARGIN: f32 = 0.0195;
const STANDOUT_Q75_MIN_CORPUS: usize = 12;
const MAX_SUB_FLOOR_STANDOUT_ADMISSIONS: usize = 3;

/// Per-identifier RRF bonus for documents matching ultra-rare verbatim code identifiers inside
/// their title or `## Decision` body, overcoming `E5_MAX_LENGTH` passage truncation on long ADRs.
const NORMATIVE_RARE_CODE_RRF_BONUS: f64 = 0.025;
const MAX_NORMATIVE_RARE_CODE_BONUS_TERMS: usize = 4;

/// Additional RRF bonus when the query explicitly cites the document's UID.
const EXPLICIT_UID_RRF_BONUS: f64 = 0.035;

/// Collect live recallable, egress-allowed nodes in `namespace` from `snap`, walking newest delta
/// entries before base slots and deduplicating UIDs before liveness/egress checks.
pub(crate) fn collect_live_namespace_nodes<'a>(
    snap: &'a crate::rcu::ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
) -> Vec<&'a IndexedNode> {
    let mut live_nodes = Vec::new();
    let mut seen_uids: HashSet<&'a str> = HashSet::new();
    let candidates = snap
        .delta
        .iter_active()
        .into_iter()
        .rev()
        .map(|entry| &entry.node)
        .chain(
            snap.nodes
                .iter()
                .enumerate()
                .filter(|(slot, _)| snap.is_slot_active(*slot))
                .map(|(_, n)| n),
        );
    for n in candidates {
        if n.namespace != namespace || !seen_uids.insert(n.uid.as_str()) {
            continue;
        }
        if n.is_live_recallable() && n.sensitivity.is_allowed_for_egress(effective_egress) {
            live_nodes.push(n);
        }
    }
    live_nodes
}

/// Return the candidate collection floor passed into `rcu::topk` vector search.
#[inline]
pub(super) fn candidate_vector_prefilter_floor(is_neural_e5: bool) -> f32 {
    if is_neural_e5 {
        RECALL_NEURAL_STANDOUT_MIN_COSINE
    } else {
        RECALL_DETERMINISTIC_MIN_COSINE
    }
}

/// Build the primary vector UID set (`sim >= 0.84` under neural E5) passed into FTS secondary
/// cosine gating so sub-`0.84` standout candidates never bypass the FTS secondary floor.
pub(super) fn primary_vec_uid_set(
    raw_vec_hits: &[(IndexedNode, f32)],
    is_neural_e5: bool,
) -> HashSet<&str> {
    raw_vec_hits
        .iter()
        .filter(|(_, sim)| !is_neural_e5 || *sim >= RECALL_NEURAL_E5_MIN_COSINE)
        .map(|(n, _)| n.uid.as_str())
        .collect()
}

#[inline]
fn passes_sub_floor_statistical_standout(sim: f32, st: VectorBgStats) -> bool {
    if !sim.is_finite()
        || !st.median.is_finite()
        || !st.mad.is_finite()
        || !st.q75.is_finite()
        || sim < RECALL_NEURAL_STANDOUT_MIN_COSINE
    {
        return false;
    }
    let delta_med = sim - st.median;
    let sigma = (STANDOUT_MAD_SCALE * st.mad).max(STANDOUT_SIGMA_FLOOR);
    let z = delta_med / sigma;
    if z < STANDOUT_Z_FLOOR {
        return false;
    }
    if st.count >= STANDOUT_Q75_MIN_CORPUS {
        delta_med >= STANDOUT_MEDIAN_MARGIN_LARGE && (sim - st.q75) >= STANDOUT_Q75_MARGIN
    } else {
        delta_med >= STANDOUT_MEDIAN_MARGIN_SMALL
    }
}

/// Filter raw vector candidates through language-agnostic hubness and cross-lingual standout
/// calibration (`ADR-0008` zero lexicons, `ADR-0029` no `DecisionHead` active-recall gating).
pub(super) fn filter_vector_candidates(
    raw_vec_hits: Vec<(IndexedNode, f32)>,
    is_neural_e5: bool,
    raw_query: &str,
    fts_uid_set: &HashSet<&str>,
    vec_bg_stats: Option<VectorBgStats>,
) -> Vec<(IndexedNode, f32)> {
    if !is_neural_e5 {
        return raw_vec_hits;
    }
    let mut sub_floor_admitted = 0usize;
    raw_vec_hits
        .into_iter()
        .filter(|(node, sim)| {
            if *sim >= RECALL_NEURAL_E5_MIN_COSINE {
                if fts_uid_set.contains(node.uid.as_str())
                    || super::fts_filter::query_explicitly_mentions_uid(raw_query, &node.uid)
                    || *sim >= RECALL_NEURAL_VEC_ONLY_ESCAPE_COSINE
                {
                    return true;
                }
                return match vec_bg_stats {
                    Some(st) => {
                        (*sim - st.median) >= RECALL_NEURAL_VEC_ONLY_MEDIAN_MARGIN
                            || (*sim >= RECALL_NEURAL_VEC_ONLY_HIGH_COSINE
                                && (*sim - st.median) >= RECALL_NEURAL_VEC_ONLY_HIGH_MARGIN)
                    }
                    None => *sim >= RECALL_NEURAL_VEC_ONLY_NO_MEDIAN_FLOOR,
                };
            }
            if sub_floor_admitted >= MAX_SUB_FLOOR_STANDOUT_ADMISSIONS {
                return false;
            }
            let Some(st) = vec_bg_stats else {
                return false;
            };
            if passes_sub_floor_statistical_standout(*sim, st) {
                sub_floor_admitted += 1;
                true
            } else {
                false
            }
        })
        .collect()
}

/// Boost fused RRF scores proportionally for explicit UID citations and verbatim ultra-rare
/// normative code-identifier matches, then re-sort deterministically by `(score DESC, uid ASC)`.
pub(super) fn apply_normative_rare_code_and_uid_rrf_bonus(
    mut fused: Vec<(String, f64)>,
    raw_query: &str,
    normative_rare_code_counts: &HashMap<String, usize>,
) -> Vec<(String, f64)> {
    let mut changed = false;
    for (uid, score) in &mut fused {
        if super::fts_filter::query_explicitly_mentions_uid(raw_query, uid) {
            *score += EXPLICIT_UID_RRF_BONUS;
            changed = true;
        }
        if let Some(&count) = normative_rare_code_counts.get(uid.as_str())
            && count > 0
        {
            let capped = count.min(MAX_NORMATIVE_RARE_CODE_BONUS_TERMS) as f64;
            *score += NORMATIVE_RARE_CODE_RRF_BONUS * capped;
            changed = true;
        }
    }
    if changed {
        fused.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    }
    fused
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{EpistemicStatus, NodeType, Reversibility, Sensitivity, StageStatus};

    fn make_node(uid: &str) -> IndexedNode {
        IndexedNode {
            rowid_id: 1,
            uid: uid.to_string(),
            namespace: "ws:test".to_string(),
            node_type: NodeType::Decision,
            title: uid.to_string(),
            body: String::new(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Sensitivity::Public,
            valid_from: "2026-12-14".to_string(),
            review_horizon_days: 180,
            wal_seq: 1,
            model_id: String::new(),
        }
    }

    #[test]
    fn sub_floor_standout_admits_sharp_crosslingual_spike_and_rejects_flat_ood_and_small_corpora() {
        let fts_empty = HashSet::new();
        let tr_spike = vec![(make_node("ADR-0015"), 0.8187)];
        let stats_large = VectorBgStats {
            count: 34,
            median: 0.7890,
            mad: 0.0048,
            q75: 0.7925,
        };
        let admitted = filter_vector_candidates(tr_spike.clone(), true, "negasyon", &fts_empty, Some(stats_large));
        assert_eq!(admitted.len(), 1);
        assert_eq!(admitted[0].0.uid, "ADR-0015");

        // Flat OOD prompt (`d_q75 = 0.0174 < 0.0195`, `z = 2.15 < 2.90`) must abstain.
        let ood_flat = vec![(make_node("AX-001"), 0.8388)];
        let stats_ood = VectorBgStats {
            count: 34,
            median: 0.8134,
            mad: 0.0079,
            q75: 0.8213,
        };
        assert!(
            filter_vector_candidates(ood_flat, true, "regex iso dates", &fts_empty, Some(stats_ood))
                .is_empty()
        );

        // Missing stats (`count < 6` or IVF) must fail closed on sub-0.84 candidates.
        assert!(filter_vector_candidates(tr_spike, true, "negasyon", &fts_empty, None).is_empty());

        // `primary_vec_uid_set` must exclude sub-0.84 candidates so FTS secondary cosine floor is never bypassed.
        let mixed = vec![(make_node("ADR-0015"), 0.8187), (make_node("ADR-0029"), 0.86)];
        let primary = primary_vec_uid_set(&mixed, true);
        assert!(primary.contains("ADR-0029"));
        assert!(!primary.contains("ADR-0015"));

        // Sub-floor admissions cap at `MAX_SUB_FLOOR_STANDOUT_ADMISSIONS` (3).
        let five_spikes: Vec<(IndexedNode, f32)> = (1..=5)
            .map(|i| (make_node(&format!("ADR-00{i}")), 0.825))
            .collect();
        let capped = filter_vector_candidates(five_spikes, true, "query", &fts_empty, Some(stats_large));
        assert_eq!(capped.len(), MAX_SUB_FLOOR_STANDOUT_ADMISSIONS);
    }
}
