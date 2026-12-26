//! Language-agnostic `NodeType`-aware 3-tier pairwise consolidation analysis (`ADR-0008`,
//! `ADR-20261223-63CB25`):
//! 1. `unit_params_conflict` (advisory only, never auto-staged under `--stage`),
//! 2. `duplicate_pair` (strict canonicalized verbatim equivalence + matching `node_type`,
//!    `path_globs`, and `exclude_path_globs`, oriented `Constitutional > Public > Shareable >
//!    LocalOnly` — safe to stage `HitlAction::Deprecate` subject to `--stage` guards),
//! 3. `semantic_overlap` (advisory only, never auto-staged under `--stage`).

#![forbid(unsafe_code)]

use crate::commands::consolidate_cmd::ConsolidateCandidate;
use cortex_core::adr_health::{
    UnitBearingClause, canonical_verbatim_normative_key, extract_normative_text_for_node,
    extract_unit_bearing_clauses_for_node, find_unit_conflicts_for_clauses,
    globs_overlap_expanded,
};
use cortex_core::bpe_budget::truncate_utf8_to_token_budget;
use cortex_core::{
    Embedder, EpistemicStatus, NodeRecord, Sensitivity, StageStatus, extract_path_globs_from_text,
};
use std::collections::{BTreeSet, HashMap, HashSet};

pub(crate) const MAX_CONSOLIDATE_PAIRWISE_NODES: usize = 1000;
const CONSOLIDATE_DISTILL_MAX_TOKENS: usize = 384;
const CONSOLIDATE_UNIT_NEURAL_COSINE_FLOOR: f64 = 0.78;
const CONSOLIDATE_UNIT_DETERMINISTIC_COSINE_FLOOR: f64 = 0.24;
const CONSOLIDATE_MAX_UNIT_CLAUSES_PER_NODE: usize = 32;

fn normalized_cosine_f64(a: &[f32], b: &[f32]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    let mut dot = 0.0f64;
    let mut na = 0.0f64;
    let mut nb = 0.0f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = x as f64;
        let yf = y as f64;
        dot += xf * yf;
        na += xf * xf;
        nb += yf * yf;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom <= 1e-12 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

fn normalize_glob_set(globs: &[String]) -> BTreeSet<String> {
    globs
        .iter()
        .map(|g| g.trim().replace('\\', "/"))
        .filter(|g| !g.is_empty())
        .collect()
}

fn sensitivity_rank(s: Sensitivity) -> u8 {
    match s {
        Sensitivity::Public => 2,
        Sensitivity::Shareable => 1,
        Sensitivity::LocalOnly => 0,
    }
}

/// Choose `(primary, secondary)` so higher-authority (`Constitutional`) and higher-visibility
/// (`Public > Shareable > LocalOnly`) nodes are ALWAYS `primary` and never proposed for
/// deprecation in favor of a lower-visibility or `LocalOnly` copy.
fn orient_duplicate_pair<'a>(
    a: &'a NodeRecord,
    b: &'a NodeRecord,
) -> (&'a NodeRecord, &'a NodeRecord) {
    let key = |n: &'a NodeRecord| {
        (
            std::cmp::Reverse(u8::from(
                n.epistemic_status == EpistemicStatus::Constitutional,
            )),
            std::cmp::Reverse(sensitivity_rank(n.sensitivity)),
            n.valid_from.as_str(),
            n.uid.as_str(),
        )
    };
    if key(a) <= key(b) { (a, b) } else { (b, a) }
}

/// Canonical uppercase undirected pair key for active link skip-sets (`adr_amendments`,
/// `SUPERSEDES`, `CONFLICTS_WITH`).
pub(crate) fn canonical_skip_pair_key(a: &str, b: &str) -> (String, String) {
    let ua = a.trim().to_ascii_uppercase();
    let ub = b.trim().to_ascii_uppercase();
    if ua <= ub { (ua, ub) } else { (ub, ua) }
}

struct PreparedPairwiseNode<'a> {
    node: &'a NodeRecord,
    vec: Vec<f32>,
    verbatim_key: String,
    globs: Vec<String>,
    norm_globs: BTreeSet<String>,
    norm_excludes: BTreeSet<String>,
    unit_clauses: Vec<UnitBearingClause>,
}

fn prepare_pairwise_nodes<'a>(
    nodes: &'a [NodeRecord],
    embedder: &dyn Embedder,
    exclude_globs_by_uid: &HashMap<String, Vec<String>>,
    cached_embeddings: Option<&HashMap<(i64, u64), Vec<f32>>>,
) -> (Vec<PreparedPairwiseNode<'a>>, bool) {
    let eligible: Vec<&NodeRecord> = nodes
        .iter()
        .filter(|n| {
            n.stage_status == StageStatus::Active
                && matches!(
                    n.epistemic_status,
                    EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
                )
        })
        .collect();
    let pairwise_truncated = eligible.len() > MAX_CONSOLIDATE_PAIRWISE_NODES;
    let prepared = eligible
        .into_iter()
        .take(MAX_CONSOLIDATE_PAIRWISE_NODES)
        .map(|n| {
            let normative = extract_normative_text_for_node(n.node_type, &n.title, &n.body);
            // Reuse MAC-verified `snapshot.bin` embeddings strictly for non-`Decision` nodes with
            // matching `E5_HIDDEN_SIZE` dimension; `NodeType::Decision` ADRs re-embed normatively
            // via `extract_normative_text_for_node` so Context/Consequences prose cannot cause
            // false-positive `semantic_overlap` (`ADR-20261223-63CB25`).
            let vec = (n.node_type != cortex_core::NodeType::Decision)
                .then(|| {
                    cached_embeddings
                        .and_then(|map| map.get(&(n.rowid_id, n.wal_seq.max(0) as u64)))
                        .filter(|v| {
                            v.len() == cortex_core::tensor::E5_HIDDEN_SIZE
                                && v.iter().all(|x| x.is_finite())
                        })
                        .cloned()
                })
                .flatten()
                .unwrap_or_else(|| {
                    let distilled =
                        truncate_utf8_to_token_budget(&normative, CONSOLIDATE_DISTILL_MAX_TOKENS);
                    // `extract_normative_text_for_node` already prepends `n.title`, so pass an
                    // empty title here to avoid double-title encoding while preserving
                    // `ADR-20261223-63CB25`'s Context-excluded consolidation contract.
                    embedder.embed_passage("", distilled)
                });
            let verbatim_key = canonical_verbatim_normative_key(&normative);
            let globs = extract_path_globs_from_text(&n.body);
            let norm_globs = normalize_glob_set(&globs);
            let norm_excludes = exclude_globs_by_uid
                .get(&n.uid)
                .map(|v| normalize_glob_set(v))
                .unwrap_or_default();
            let unit_clauses = extract_unit_bearing_clauses_for_node(
                n.node_type,
                &n.title,
                &n.body,
                CONSOLIDATE_MAX_UNIT_CLAUSES_PER_NODE,
            );
            PreparedPairwiseNode {
                node: n,
                vec,
                verbatim_key,
                globs,
                norm_globs,
                norm_excludes,
                unit_clauses,
            }
        })
        .collect();
    (prepared, pairwise_truncated)
}

/// Same as [`analyze_pairwise_conflicts_and_duplicates`], optionally reusing MAC-verified
/// `snapshot.bin` embeddings keyed by `(rowid_id, wal_seq)` when the snapshot `model_id` matches
/// `embedder.model_id()`, re-embedding only newer or uncached nodes.
pub(crate) fn analyze_pairwise_conflicts_and_duplicates_with_cache(
    nodes: &[NodeRecord],
    embedder: &dyn Embedder,
    sim_threshold: f64,
    active_link_skip_set: &HashSet<(String, String)>,
    exclude_globs_by_uid: &HashMap<String, Vec<String>>,
    cached_embeddings: Option<&HashMap<(i64, u64), Vec<f32>>>,
) -> (Vec<ConsolidateCandidate>, bool) {
    let (prepared, pairwise_truncated) =
        prepare_pairwise_nodes(nodes, embedder, exclude_globs_by_uid, cached_embeddings);

    let unit_cos_floor = if embedder.is_neural_e5() {
        CONSOLIDATE_UNIT_NEURAL_COSINE_FLOOR
    } else {
        CONSOLIDATE_UNIT_DETERMINISTIC_COSINE_FLOOR
    };

    let mut out = Vec::new();
    for i in 0..prepared.len() {
        let a = &prepared[i];
        for b in prepared.iter().skip(i + 1) {
            if a.node.namespace != b.node.namespace {
                continue;
            }
            let skip_key = canonical_skip_pair_key(&a.node.uid, &b.node.uid);
            if active_link_skip_set.contains(&skip_key) {
                continue;
            }
            let sim = normalized_cosine_f64(&a.vec, &b.vec);
            let rounded_sim = (sim * 10_000.0).round() / 10_000.0;
            let globs_overlap = globs_overlap_expanded(&a.globs, &b.globs);

            // Tier 1: `unit_params_conflict` (advisory only — NEVER auto-staged as DEPRECATE).
            if (globs_overlap || sim >= unit_cos_floor)
                && !a.unit_clauses.is_empty()
                && !b.unit_clauses.is_empty()
            {
                let conflicts = find_unit_conflicts_for_clauses(&a.unit_clauses, &b.unit_clauses);
                if !conflicts.is_empty() {
                    let details: Vec<String> = conflicts
                        .iter()
                        .map(|(dim, det)| format!("{dim}: {det}"))
                        .collect();
                    out.push(ConsolidateCandidate {
                        kind: "unit_params_conflict".to_string(),
                        primary_uid: a.node.uid.clone(),
                        secondary_uid: Some(b.node.uid.clone()),
                        similarity: Some(rounded_sim),
                        shadow_hits: None,
                        shadow_verified: None,
                        reason: format!(
                            "Conflicting physical-unit clauses between `{}` and `{}` ({}); adjudicate via `cortex adr conflict {} {} --declare --reason '<REASON>'` or update the superseded record",
                            a.node.uid,
                            b.node.uid,
                            details.join("; "),
                            a.node.uid,
                            b.node.uid
                        ),
                    });
                    continue;
                }
            }

            // Tier 2: `duplicate_pair` — strict canonicalized verbatim equivalence + identical
            // `node_type` + identical normalized `path_globs` & `exclude_path_globs` (immune to
            // polarity flips and disjoint-scope collisions).
            let exact_verbatim_match = !a.verbatim_key.is_empty()
                && a.verbatim_key == b.verbatim_key
                && a.node.node_type == b.node.node_type
                && a.norm_globs == b.norm_globs
                && a.norm_excludes == b.norm_excludes;
            if exact_verbatim_match {
                let (primary, secondary) = orient_duplicate_pair(a.node, b.node);
                out.push(ConsolidateCandidate {
                    kind: "duplicate_pair".to_string(),
                    primary_uid: primary.uid.clone(),
                    secondary_uid: Some(secondary.uid.clone()),
                    similarity: Some(rounded_sim.max(1.0)),
                    shadow_hits: None,
                    shadow_verified: None,
                    reason: format!(
                        "Active verified nodes `{}` and `{}` have identical canonicalized normative text and scope (cosine {:.3})",
                        primary.uid, secondary.uid, sim
                    ),
                });
                continue;
            }

            // Tier 3: `semantic_overlap` (advisory only — NEVER auto-staged as DEPRECATE).
            if sim >= sim_threshold {
                out.push(ConsolidateCandidate {
                    kind: "semantic_overlap".to_string(),
                    primary_uid: a.node.uid.clone(),
                    secondary_uid: Some(b.node.uid.clone()),
                    similarity: Some(rounded_sim),
                    shadow_hits: None,
                    shadow_verified: None,
                    reason: format!(
                        "Active verified nodes `{}` and `{}` have high normative overlap (cosine {:.3} >= {:.3}) without exact verbatim equivalence; review manually via `cortex adr conflict --declare`, `cortex adr review --contest`, or `cortex adr supersede`",
                        a.node.uid, b.node.uid, sim, sim_threshold
                    ),
                });
            }
        }
    }

    (out, pairwise_truncated)
}
