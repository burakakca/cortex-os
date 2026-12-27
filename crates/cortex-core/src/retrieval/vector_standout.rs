//! Post-RRF normative rare-identifier priority and language-agnostic statistical vector standout
//! calibration helpers split from `retrieval.rs`.

#![forbid(unsafe_code)]

use crate::rcu::IndexedNode;
use crate::rcu::topk::{
    SHORT_NODE_MAX_BODY_BYTES, SHORT_NODE_MIXED_CORPUS_MIN_LONG_NODES, VectorBgStats,
};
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

/// Tightened fallback margins applied to short nodes (`<= 600 B`) on mixed corpora when the short
/// stratum has too few members to estimate a stable short-node median or upper quartile.
const SHORT_NODE_FALLBACK_VEC_ONLY_MEDIAN_MARGIN: f32 = 0.042;
const SHORT_NODE_FALLBACK_VEC_ONLY_HIGH_MARGIN: f32 = 0.026;
const SHORT_NODE_FALLBACK_STANDOUT_Z_FLOOR: f32 = 3.40;
const SHORT_NODE_FALLBACK_STANDOUT_MEDIAN_MARGIN_SMALL: f32 = 0.042;
const SHORT_NODE_FALLBACK_STANDOUT_MEDIAN_MARGIN_LARGE: f32 = 0.036;
const SHORT_NODE_FALLBACK_STANDOUT_Q75_MARGIN: f32 = 0.0275;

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

#[inline]
fn passes_primary_vector_margin(sim: f32, st: VectorBgStats, apply_short_guard: bool) -> bool {
    if !sim.is_finite() || !st.median.is_finite() {
        return false;
    }
    if !apply_short_guard {
        let delta = sim - st.median;
        return delta >= RECALL_NEURAL_VEC_ONLY_MEDIAN_MARGIN
            || (sim >= RECALL_NEURAL_VEC_ONLY_HIGH_COSINE
                && delta >= RECALL_NEURAL_VEC_ONLY_HIGH_MARGIN);
    }
    if let Some(short_med) = st.short_median.filter(|v| v.is_finite()) {
        let eff_med = st.median.max(short_med);
        let delta = sim - eff_med;
        delta >= RECALL_NEURAL_VEC_ONLY_MEDIAN_MARGIN
            || (sim >= RECALL_NEURAL_VEC_ONLY_HIGH_COSINE
                && delta >= RECALL_NEURAL_VEC_ONLY_HIGH_MARGIN)
    } else {
        let delta = sim - st.median;
        delta >= SHORT_NODE_FALLBACK_VEC_ONLY_MEDIAN_MARGIN
            || (sim >= RECALL_NEURAL_VEC_ONLY_HIGH_COSINE
                && delta >= SHORT_NODE_FALLBACK_VEC_ONLY_HIGH_MARGIN)
    }
}

#[inline]
fn passes_sub_floor_statistical_standout(
    sim: f32,
    st: VectorBgStats,
    apply_short_guard: bool,
) -> bool {
    if !sim.is_finite()
        || !st.median.is_finite()
        || !st.mad.is_finite()
        || !st.q75.is_finite()
        || sim < RECALL_NEURAL_STANDOUT_MIN_COSINE
    {
        return false;
    }
    let sigma = (STANDOUT_MAD_SCALE * st.mad).max(STANDOUT_SIGMA_FLOOR);
    if !apply_short_guard {
        let delta_med = sim - st.median;
        let z = delta_med / sigma;
        if z < STANDOUT_Z_FLOOR {
            return false;
        }
        return if st.count >= STANDOUT_Q75_MIN_CORPUS {
            delta_med >= STANDOUT_MEDIAN_MARGIN_LARGE && (sim - st.q75) >= STANDOUT_Q75_MARGIN
        } else {
            delta_med >= STANDOUT_MEDIAN_MARGIN_SMALL
        };
    }

    if let Some(short_med) = st.short_median.filter(|v| v.is_finite()) {
        let eff_med = st.median.max(short_med);
        let delta_med = sim - eff_med;
        let z = delta_med / sigma;
        if z < STANDOUT_Z_FLOOR {
            return false;
        }
        if st.count >= STANDOUT_Q75_MIN_CORPUS {
            let q75_ok = if let Some(short_q75) = st.short_q75.filter(|v| v.is_finite()) {
                (sim - st.q75.max(short_q75)) >= STANDOUT_Q75_MARGIN
            } else {
                (sim - st.q75) >= SHORT_NODE_FALLBACK_STANDOUT_Q75_MARGIN
            };
            delta_med >= STANDOUT_MEDIAN_MARGIN_LARGE && q75_ok
        } else {
            delta_med >= STANDOUT_MEDIAN_MARGIN_SMALL
        }
    } else {
        let delta_med = sim - st.median;
        let z = delta_med / sigma;
        if z < SHORT_NODE_FALLBACK_STANDOUT_Z_FLOOR {
            return false;
        }
        if st.count >= STANDOUT_Q75_MIN_CORPUS {
            delta_med >= SHORT_NODE_FALLBACK_STANDOUT_MEDIAN_MARGIN_LARGE
                && (sim - st.q75) >= SHORT_NODE_FALLBACK_STANDOUT_Q75_MARGIN
        } else {
            delta_med >= SHORT_NODE_FALLBACK_STANDOUT_MEDIAN_MARGIN_SMALL
        }
    }
}

/// Filter raw vector candidates through language-agnostic hubness, stratified short-node
/// calibration, and cross-lingual standout gating (`ADR-20261223-DC0E2E` zero lexicons,
/// `ADR-0029` no `DecisionHead` active-recall gating).
pub(super) fn filter_vector_candidates(
    raw_vec_hits: Vec<(IndexedNode, f32)>,
    is_neural_e5: bool,
    raw_query: &str,
    strong_fts_uid_set: &HashSet<&str>,
    strict_path_filter: bool,
    vec_bg_stats: Option<VectorBgStats>,
) -> Vec<(IndexedNode, f32)> {
    if !is_neural_e5 {
        return raw_vec_hits;
    }
    let has_strong_code_token = crate::scip_query::query_has_strong_non_hyphen_code_token(raw_query);
    let prose_short_guard_eligible = !strict_path_filter && !has_strong_code_token;
    let mut sub_floor_admitted = 0usize;
    raw_vec_hits
        .into_iter()
        .filter(|(node, sim)| {
            if !sim.is_finite() {
                return false;
            }
            let explicit_uid = super::fts_filter::query_explicitly_mentions_uid(raw_query, &node.uid);
            let strong_fts = strong_fts_uid_set.contains(node.uid.as_str());
            let apply_short_guard = prose_short_guard_eligible
                && !strong_fts
                && !explicit_uid
                && node.body.len() <= SHORT_NODE_MAX_BODY_BYTES
                && vec_bg_stats.is_some_and(|st| {
                    st.long_node_count >= SHORT_NODE_MIXED_CORPUS_MIN_LONG_NODES
                });
            if *sim >= RECALL_NEURAL_E5_MIN_COSINE {
                if strong_fts || explicit_uid || *sim >= RECALL_NEURAL_VEC_ONLY_ESCAPE_COSINE {
                    return true;
                }
                return match vec_bg_stats {
                    Some(st) => passes_primary_vector_margin(*sim, st, apply_short_guard),
                    None => *sim >= RECALL_NEURAL_VEC_ONLY_NO_MEDIAN_FLOOR,
                };
            }
            if sub_floor_admitted >= MAX_SUB_FLOOR_STANDOUT_ADMISSIONS {
                return false;
            }
            let Some(st) = vec_bg_stats else {
                return false;
            };
            if passes_sub_floor_statistical_standout(*sim, st, apply_short_guard) {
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

    fn make_node_with_body(uid: &str, body_len: usize) -> IndexedNode {
        IndexedNode {
            rowid_id: 1,
            uid: uid.to_string(),
            namespace: "ws:test".to_string(),
            node_type: NodeType::Decision,
            title: uid.to_string(),
            body: "a".repeat(body_len),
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

    fn make_node(uid: &str) -> IndexedNode {
        make_node_with_body(uid, 0)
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
            long_node_count: 0,
            short_count: 34,
            short_median: Some(0.7890),
            short_q75: Some(0.7925),
        };
        let admitted = filter_vector_candidates(
            tr_spike.clone(),
            true,
            "negasyon",
            &fts_empty,
            false,
            Some(stats_large),
        );
        assert_eq!(admitted.len(), 1);
        assert_eq!(admitted[0].0.uid, "ADR-0015");

        // Flat OOD prompt (`d_q75 = 0.0174 < 0.0195`, `z = 2.15 < 2.90`) must abstain.
        let ood_flat = vec![(make_node("AX-001"), 0.8388)];
        let stats_ood = VectorBgStats {
            count: 34,
            median: 0.8134,
            mad: 0.0079,
            q75: 0.8213,
            long_node_count: 0,
            short_count: 34,
            short_median: Some(0.8134),
            short_q75: Some(0.8213),
        };
        assert!(
            filter_vector_candidates(
                ood_flat,
                true,
                "regex iso dates",
                &fts_empty,
                false,
                Some(stats_ood)
            )
            .is_empty()
        );

        // Missing stats (`count < 6` or IVF) must fail closed on sub-0.84 candidates.
        assert!(
            filter_vector_candidates(tr_spike, true, "negasyon", &fts_empty, false, None)
                .is_empty()
        );

        // Sub-floor admissions cap at `MAX_SUB_FLOOR_STANDOUT_ADMISSIONS` (3).
        let five_spikes: Vec<(IndexedNode, f32)> = (1..=5)
            .map(|i| (make_node(&format!("ADR-00{i}")), 0.825))
            .collect();
        let capped = filter_vector_candidates(
            five_spikes,
            true,
            "query",
            &fts_empty,
            false,
            Some(stats_large),
        );
        assert_eq!(capped.len(), MAX_SUB_FLOOR_STANDOUT_ADMISSIONS);
    }

    #[test]
    fn stratified_short_node_hubness_rejects_mixed_corpus_short_ood_while_preserving_exemptions() {
        let fts_empty = HashSet::new();
        let mixed_stats = VectorBgStats {
            count: 74,
            median: 0.8050,
            mad: 0.0065,
            q75: 0.8150,
            long_node_count: 60,
            short_count: 14,
            short_median: Some(0.8220),
            short_q75: Some(0.8260),
        };

        // 1. Sub-0.84 short node hub (`AX-001` at 0.8388): beats global median/q75 (`z=+3.50`,
        //    `d_q75=+0.0238`), but fails stratified `short_median`/`short_q75` (`d_q75=+0.0128`).
        let short_sub = vec![(make_node_with_body("AX-001", 260), 0.8388)];
        assert!(
            filter_vector_candidates(
                short_sub.clone(),
                true,
                "write a step-by-step regex for calendar dates",
                &fts_empty,
                false,
                Some(mixed_stats)
            )
            .is_empty(),
            "hyphenated prose (`step-by-step`) must not disable stratified short-node guard"
        );

        // 2. Concise ADR (`3,200 B > 600 B`) at the same score is NOT penalized by short-node guard.
        let concise_adr = vec![(make_node_with_body("ADR-CONCISE", 3200), 0.8388)];
        assert_eq!(
            filter_vector_candidates(
                concise_adr,
                true,
                "write a step-by-step regex for calendar dates",
                &fts_empty,
                false,
                Some(mixed_stats)
            )
            .len(),
            1
        );

        // 3. Above-0.84 short node hub (`0.8460`): beats global `0.8050 + 0.032 = 0.8370`,
        //    but fails stratified `short_median` (`0.8220 + 0.032 = 0.8540`).
        let short_primary = vec![(make_node_with_body("RULE-HUB", 220), 0.8460)];
        assert!(
            filter_vector_candidates(
                short_primary.clone(),
                true,
                "follow-up notes on and/or formatting 3.14",
                &fts_empty,
                false,
                Some(mixed_stats)
            )
            .is_empty(),
            "prose decimals (`3.14`), slash pairs (`and/or`), and hyphens (`follow-up`) must not exempt guard"
        );

        // 4. Genuine short-rule match clearing stratified `short_median + 0.032` (`0.8560`) passes.
        let short_real = vec![(make_node_with_body("RULE-REAL", 220), 0.8560)];
        assert_eq!(
            filter_vector_candidates(
                short_real,
                true,
                "feature branch policy",
                &fts_empty,
                false,
                Some(mixed_stats)
            )
            .len(),
            1
        );

        // 5. StrictFilter active_paths, strong non-hyphen code tokens (`--no-verify`), and Strong
        //    FTS corroboration each exempt the short-node guard cleanly.
        assert_eq!(
            filter_vector_candidates(
                short_primary.clone(),
                true,
                "follow-up notes",
                &fts_empty,
                true,
                Some(mixed_stats)
            )
            .len(),
            1
        );
        assert_eq!(
            filter_vector_candidates(
                short_primary.clone(),
                true,
                "check --no-verify flag behavior",
                &fts_empty,
                false,
                Some(mixed_stats)
            )
            .len(),
            1
        );
        let strong_fts = HashSet::from(["RULE-HUB"]);
        assert_eq!(
            filter_vector_candidates(
                short_primary.clone(),
                true,
                "follow-up notes",
                &strong_fts,
                false,
                Some(mixed_stats)
            )
            .len(),
            1
        );

        // 6. Rule-only / sprint2 corpus (`long_node_count < 6`) leaves short nodes untouched.
        let rule_only_stats = VectorBgStats {
            long_node_count: 0,
            ..mixed_stats
        };
        assert_eq!(
            filter_vector_candidates(
                short_sub,
                true,
                "follow-up notes",
                &fts_empty,
                false,
                Some(rule_only_stats)
            )
            .len(),
            1
        );

        // 7. Tiny short stratum (`short_count < 4`, `short_median = None`) uses tightened fallback.
        let tiny_short_stats = VectorBgStats {
            short_count: 2,
            short_median: None,
            short_q75: None,
            ..mixed_stats
        };
        // `0.8460 - 0.8050 = 0.0410 < 0.0420` rejected; `0.8480 - 0.8050 = 0.0430 >= 0.0420` kept.
        assert!(
            filter_vector_candidates(
                short_primary,
                true,
                "follow-up notes",
                &fts_empty,
                false,
                Some(tiny_short_stats)
            )
            .is_empty()
        );
        assert_eq!(
            filter_vector_candidates(
                vec![(make_node_with_body("RULE-HUB", 220), 0.8480)],
                true,
                "follow-up notes",
                &fts_empty,
                false,
                Some(tiny_short_stats)
            )
            .len(),
            1
        );

        // 8. Non-finite scores fail closed even above escape thresholds.
        assert!(
            filter_vector_candidates(
                vec![
                    (make_node_with_body("RULE-INF", 220), f32::INFINITY),
                    (make_node_with_body("RULE-NAN", 220), f32::NAN),
                ],
                true,
                "follow-up notes",
                &strong_fts,
                true,
                Some(mixed_stats)
            )
            .is_empty()
        );
    }
}
