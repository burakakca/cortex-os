//! Bounded `2-hop` graph expansion (`max_degree = 32`) and Reciprocal Rank Fusion (`k = 60`)
//! with `0.35x` 2-hop graph down-weighting (`M14`, `P1.2`).

#![forbid(unsafe_code)]

use crate::rcu::{ActiveSnapshot, IndexedNode};
use crate::schema::{EdgeRelation, NodeRecord};
use crate::util::parse_canonical_utc_sort_key;
use std::collections::{HashMap, HashSet, VecDeque};

pub const RRF_K: f64 = 60.0;
pub const MAX_GRAPH_DEGREE: usize = 32;
/// RRF weight applied to 2-hop graph neighbors so transitive links augment direct semantic/lexical
/// hits instead of matching rank-1 direct hits (`P1.2`).
pub const GRAPH_RRF_WEIGHT: f64 = 0.35;
/// Bounded 1-hop `CONFLICTS_WITH` co-recall caps and RRF weight (`ADR-20261223-63CB25`).
pub const MAX_CONFLICT_CO_RECALL_PER_SEED: usize = 2;
pub const MAX_CONFLICT_CO_RECALL_TOTAL: usize = 4;
pub const CONFLICT_RRF_WEIGHT: f64 = 0.25;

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

/// Re-sort fused `(uid, score)` hits breaking exact score ties by recency
/// `(canonical valid_from DESC, wal_seq DESC, uid ASC)`.
pub(super) fn sort_fused_hits_by_score_and_recency(
    fused: &mut [(String, f64)],
    node_lookup: &HashMap<String, IndexedNode>,
) {
    fused.sort_by(|a, b| {
        b.1.total_cmp(&a.1)
            .then_with(|| {
                let ka = node_lookup
                    .get(&a.0)
                    .and_then(|n| parse_canonical_utc_sort_key(&n.valid_from));
                let kb = node_lookup
                    .get(&b.0)
                    .and_then(|n| parse_canonical_utc_sort_key(&n.valid_from));
                kb.cmp(&ka)
            })
            .then_with(|| {
                let wa = node_lookup.get(&a.0).map_or(0, |n| n.wal_seq);
                let wb = node_lookup.get(&b.0).map_or(0, |n| n.wal_seq);
                wb.cmp(&wa)
            })
            .then_with(|| a.0.cmp(&b.0))
    });
}

/// Append active, recall-eligible, egress-allowed replacement nodes referenced by
/// `superseded_by_map` for matched `revoked_rows` into `node_lookup` and `graph_ranked`.
pub(super) fn append_revoked_successor_nodes(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    revoked_rows: &[NodeRecord],
    superseded_by_map: &HashMap<String, String>,
    node_lookup: &mut HashMap<String, IndexedNode>,
    graph_ranked: &mut Vec<String>,
) {
    if revoked_rows.is_empty() || superseded_by_map.is_empty() {
        return;
    }
    let mut seen: HashSet<String> = graph_ranked.iter().cloned().collect();
    for rev in revoked_rows {
        let Some(sup_uid) = superseded_by_map.get(&rev.uid) else {
            continue;
        };
        if let Some(node) = snap.find_live_node_in_namespace(namespace, sup_uid)
            && node.is_live_recallable()
            && node.sensitivity.is_allowed_for_egress(effective_egress)
        {
            let uid = node.uid.clone();
            node_lookup.entry(uid.clone()).or_insert_with(|| node.clone());
            if seen.insert(uid.clone()) {
                graph_ranked.push(uid);
            }
        }
    }
}

/// Append active, recall-eligible, egress-allowed amending ADRs (`adr_amendments`) pointing
/// at any seed UID into `node_lookup` and `graph_ranked` (`GRAPH_RRF_WEIGHT = 0.35x`),
/// enforcing the `H12` `effective_egress` privacy wall strictly.
pub(super) fn append_amending_source_nodes(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    seed_uids: &[String],
    node_lookup: &mut HashMap<String, IndexedNode>,
    graph_ranked: &mut Vec<String>,
) {
    if seed_uids.is_empty() || snap.epistemic.amendments_by_dst.is_empty() {
        return;
    }
    // Exclude existing direct `seed_uids` (matching `expand_2hop_neighbors`) so an already-seeded
    // amending ADR cannot double-dip a third `GRAPH_RRF_WEIGHT` channel to outrank the `#1` seed.
    let mut seen: HashSet<String> = graph_ranked
        .iter()
        .chain(seed_uids.iter())
        .cloned()
        .collect();
    for dst_uid in seed_uids {
        for (_, src_node) in snap.active_amending_sources_for(namespace, dst_uid, effective_egress) {
            if !src_node.is_live_recallable()
                || !src_node.sensitivity.is_allowed_for_egress(effective_egress)
            {
                continue;
            }
            let uid = src_node.uid.clone();
            node_lookup.entry(uid.clone()).or_insert(src_node);
            if seen.insert(uid.clone()) {
                graph_ranked.push(uid);
            }
        }
    }
}

/// Append up to [`MAX_CONFLICT_CO_RECALL_PER_SEED`] per seed and [`MAX_CONFLICT_CO_RECALL_TOTAL`]
/// total active, live-recallable, `H12`-egress-allowed 1-hop `CONFLICTS_WITH` peer ADRs into
/// `node_lookup` and `conflict_ranked` (`CONFLICT_RRF_WEIGHT = 0.25x`).
pub(super) fn append_conflicting_peer_nodes(
    snap: &ActiveSnapshot,
    namespace: &str,
    effective_egress: &str,
    seed_uids: &[String],
    node_lookup: &mut HashMap<String, IndexedNode>,
    conflict_ranked: &mut Vec<String>,
) {
    if seed_uids.is_empty() || snap.edges_by_id.is_empty() {
        return;
    }
    let mut seen: HashSet<String> = conflict_ranked.iter().cloned().collect();
    let mut total_added = 0usize;
    for seed_uid in seed_uids {
        if total_added >= MAX_CONFLICT_CO_RECALL_TOTAL {
            break;
        }
        let mut per_seed_added = 0usize;
        for (_, peer) in snap.active_conflicting_peers_for(namespace, seed_uid, effective_egress) {
            if per_seed_added >= MAX_CONFLICT_CO_RECALL_PER_SEED
                || total_added >= MAX_CONFLICT_CO_RECALL_TOTAL
            {
                break;
            }
            if !peer.is_live_recallable()
                || !peer.sensitivity.is_allowed_for_egress(effective_egress)
            {
                continue;
            }
            let uid = peer.uid.clone();
            node_lookup.entry(uid.clone()).or_insert(peer);
            if seen.insert(uid.clone()) {
                conflict_ranked.push(uid);
                per_seed_added += 1;
                total_added += 1;
            }
        }
    }
}

/// Bounded `2-hop` graph expansion (`max_degree = 32`) over `ActiveSnapshot` adjacency lists,
/// excluding outgoing `SUPERSEDES` and bidirectional `CONFLICTS_WITH` (handled strictly as
/// bounded 1-hop co-recall), restricting `DEPENDS_ON` strictly to outbound 1-hop (`adj_out` at
/// `hop == 0`, without re-enqueueing neighbors reached exclusively via `DEPENDS_ON`),
/// pre-filtering liveness and `H12` egress visibility BEFORE consuming neighbor degree budgets,
/// and sorting deterministically by `(weight DESC, canonical valid_from DESC, wal_seq DESC, uid ASC)`.
pub fn expand_2hop_neighbors(
    snap: &ActiveSnapshot,
    seed_uids: &[String],
    namespace: &str,
    effective_egress: &str,
    max_degree: usize,
) -> Vec<IndexedNode> {
    let mut visited: HashSet<String> = seed_uids.iter().cloned().collect();
    let mut enqueued_for_hop2: HashSet<String> = seed_uids.iter().cloned().collect();
    let mut queue: VecDeque<(String, u8)> = seed_uids.iter().cloned().map(|u| (u, 0u8)).collect();
    let mut expanded = Vec::new();

    let in_budget = (max_degree / 2).min(16);
    let out_budget = max_degree.saturating_sub(in_budget).min(16);
    let sanitize_weight = |w: f64| if w.is_nan() { f64::NEG_INFINITY } else { w };
    let recency_key = |uid: &str| {
        snap.find_live_node_in_namespace(namespace, uid)
            .map(|n| (parse_canonical_utc_sort_key(&n.valid_from), n.wal_seq))
            .unwrap_or((None, 0))
    };

    type RankedNeighbor<'a> = (f64, Option<(i64, u32)>, u64, &'a str);

    while let Some((curr_uid, hop)) = queue.pop_front() {
        if hop >= 2 {
            continue;
        }
        let mut non_depends_out_targets: HashSet<&str> = HashSet::new();
        let mut out_ranked: Vec<RankedNeighbor<'_>> = snap
            .adj_out
            .get(&curr_uid)
            .map(|edges| {
                edges
                    .iter()
                    .filter(|e| {
                        e.namespace == namespace
                            && e.relation != EdgeRelation::Supersedes
                            && e.relation != EdgeRelation::ConflictsWith
                            && (e.relation != EdgeRelation::DependsOn || hop == 0)
                    })
                    .map(|e| {
                        if e.relation != EdgeRelation::DependsOn {
                            non_depends_out_targets.insert(e.dst_uid.as_str());
                        }
                        let (vf, ws) = recency_key(e.dst_uid.as_str());
                        (sanitize_weight(e.weight), vf, ws, e.dst_uid.as_str())
                    })
                    .collect()
            })
            .unwrap_or_default();
        out_ranked.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.3.cmp(b.3))
        });

        let mut in_ranked: Vec<RankedNeighbor<'_>> = snap
            .adj_in
            .get(&curr_uid)
            .map(|edges| {
                edges
                    .iter()
                    .filter(|e| {
                        e.namespace == namespace
                            && e.relation != EdgeRelation::ConflictsWith
                            && e.relation != EdgeRelation::DependsOn
                    })
                    .map(|e| {
                        let (vf, ws) = recency_key(e.src_uid.as_str());
                        (sanitize_weight(e.weight), vf, ws, e.src_uid.as_str())
                    })
                    .collect()
            })
            .unwrap_or_default();
        in_ranked.sort_by(|a, b| {
            b.0.total_cmp(&a.0)
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
                .then_with(|| a.3.cmp(b.3))
        });

        let mut selected: Vec<(IndexedNode, bool)> = Vec::with_capacity(out_budget + in_budget);
        let mut picked_local: HashSet<&str> = HashSet::with_capacity(out_budget + in_budget);
        let mut picked_hop2_local: HashSet<&str> = HashSet::with_capacity(out_budget + in_budget);

        let mut out_taken = 0usize;
        for (_, _, _, nb_uid) in out_ranked {
            if out_taken >= out_budget {
                break;
            }
            let allow_hop2 = non_depends_out_targets.contains(nb_uid);
            let can_emit = !visited.contains(nb_uid) && !picked_local.contains(nb_uid);
            let can_upgrade_hop2 =
                allow_hop2 && hop == 0 && !enqueued_for_hop2.contains(nb_uid) && !picked_hop2_local.contains(nb_uid);
            if !can_emit && !can_upgrade_hop2 {
                continue;
            }
            if let Some(node) = snap.find_live_node_in_namespace(namespace, nb_uid)
                && node.is_live_recallable()
                && node.sensitivity.is_allowed_for_egress(effective_egress)
            {
                picked_local.insert(nb_uid);
                if allow_hop2 {
                    picked_hop2_local.insert(nb_uid);
                }
                selected.push((node.clone(), allow_hop2));
                out_taken += 1;
            }
        }

        let mut in_taken = 0usize;
        for (_, _, _, nb_uid) in in_ranked {
            if in_taken >= in_budget {
                break;
            }
            let can_emit = !visited.contains(nb_uid) && !picked_local.contains(nb_uid);
            let can_upgrade_hop2 =
                hop == 0 && !enqueued_for_hop2.contains(nb_uid) && !picked_hop2_local.contains(nb_uid);
            if !can_emit && !can_upgrade_hop2 {
                continue;
            }
            if let Some(node) = snap.find_live_node_in_namespace(namespace, nb_uid)
                && node.is_live_recallable()
                && node.sensitivity.is_allowed_for_egress(effective_egress)
            {
                picked_local.insert(nb_uid);
                picked_hop2_local.insert(nb_uid);
                selected.push((node.clone(), true));
                in_taken += 1;
            }
        }

        for (node, allow_hop2) in selected {
            let uid = node.uid.clone();
            if visited.insert(uid.clone()) {
                expanded.push(node);
            }
            if allow_hop2 && enqueued_for_hop2.insert(uid.clone()) {
                queue.push_back((uid, hop + 1));
            }
        }
    }

    expanded
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rcu::{IndexedEdge, RcuIndex};
    use crate::schema::{
        EdgeRecord, EpistemicStatus, NodeRecord, NodeType, Reversibility, Sensitivity, StageStatus,
    };

    fn make_node(ns: &str, rowid: i64, uid: &str, sens: Sensitivity) -> IndexedNode {
        IndexedNode::from_record(&NodeRecord {
            rowid_id: rowid,
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: format!("Title {uid}"),
            body: format!("Body {uid}"),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: sens,
            model_id: "det".into(),
            rev_seq: 1,
            wal_seq: rowid as u64 as i64,
            valid_from: "2026-06-01T00:00:00Z".into(),
            valid_until: None,
            origin_trace_id: None,
            review_horizon_days: 180,
            change_reason: None,
            created_at: "2026-06-01T00:00:00Z".into(),
            updated_at: "2026-06-01T00:00:00Z".into(),
        })
    }

    #[test]
    fn expand_2hop_h12_hidden_edges_do_not_starve_visible_neighbor_and_exclude_conflicts_with() {
        let rcu = RcuIndex::new("det");
        let ns = "ws:graph-h12";
        let vec = vec![0.0f32; 384];
        rcu.upsert_node(
            None,
            make_node(ns, 1, "ADR-SEED", Sensitivity::Shareable),
            vec.clone(),
            "2026-06-01T00:00:00Z",
        )
        .unwrap();
        let mut edges = Vec::new();
        // 18 higher-weight `LocalOnly` DEPENDS_ON neighbors that must NOT consume `out_budget=16`.
        for i in 1..=18 {
            let uid = format!("ADR-LOCAL-{i:02}");
            rcu.upsert_node(
                None,
                make_node(ns, 10 + i, &uid, Sensitivity::LocalOnly),
                vec.clone(),
                "2026-06-01T00:00:00Z",
            )
            .unwrap();
            edges.push(EdgeRecord {
                edge_id: format!("E-LOC-{i:02}"),
                namespace: ns.into(),
                src_uid: "ADR-SEED".into(),
                dst_uid: uid,
                relation: EdgeRelation::DependsOn,
                weight: 10.0,
                stage_status: StageStatus::Active,
                rev_seq: 1,
                wal_seq: 100 + i,
                valid_from: "2026-06-01T00:00:00Z".into(),
                valid_until: None,
                change_reason: None,
                updated_at: "2026-06-01T00:00:00Z".into(),
            });
        }
        // Lower-weight `Shareable` neighbor MUST still be expanded under `cloud_llm`.
        rcu.upsert_node(
            None,
            make_node(ns, 50, "ADR-VISIBLE", Sensitivity::Shareable),
            vec.clone(),
            "2026-06-01T00:00:00Z",
        )
        .unwrap();
        edges.push(EdgeRecord {
            edge_id: "E-VIS".into(),
            namespace: ns.into(),
            src_uid: "ADR-SEED".into(),
            dst_uid: "ADR-VISIBLE".into(),
            relation: EdgeRelation::DependsOn,
            weight: 0.5,
            stage_status: StageStatus::Active,
            rev_seq: 1,
            wal_seq: 200,
            valid_from: "2026-06-01T00:00:00Z".into(),
            valid_until: None,
            change_reason: None,
            updated_at: "2026-06-01T00:00:00Z".into(),
        });
        // `CONFLICTS_WITH` peer MUST NOT be traversed by `expand_2hop_neighbors`.
        rcu.upsert_node(
            None,
            make_node(ns, 60, "ADR-CONF-PEER", Sensitivity::Shareable),
            vec,
            "2026-06-01T00:00:00Z",
        )
        .unwrap();
        edges.push(EdgeRecord {
            edge_id: "E-CONF".into(),
            namespace: ns.into(),
            src_uid: "ADR-SEED".into(),
            dst_uid: "ADR-CONF-PEER".into(),
            relation: EdgeRelation::ConflictsWith,
            weight: 100.0,
            stage_status: StageStatus::Active,
            rev_seq: 1,
            wal_seq: 201,
            valid_from: "2026-06-01T00:00:00Z".into(),
            valid_until: None,
            change_reason: None,
            updated_at: "2026-06-01T00:00:00Z".into(),
        });
        let _ = rcu.apply_edge_mutations(&edges);
        let snap = rcu.load_snapshot();
        let _keep: Option<&IndexedEdge> = snap.edges_by_id.get("E-VIS");

        let out = expand_2hop_neighbors(
            &snap,
            &["ADR-SEED".to_string()],
            ns,
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        );
        let uids: Vec<&str> = out.iter().map(|n| n.uid.as_str()).collect();
        assert_eq!(uids, vec!["ADR-VISIBLE"]);
    }

    #[test]
    fn expand_2hop_depends_on_is_outbound_1hop_only_and_preserves_multi_edge_hop2() {
        let rcu = RcuIndex::new("det");
        let ns = "ws:graph-dep-1hop";
        let vec = vec![0.0f32; 384];
        for (i, uid) in ["SEED", "HUB", "ROOT", "SISTER", "DUAL", "HOP2"]
            .iter()
            .enumerate()
        {
            rcu.upsert_node(
                None,
                make_node(ns, (i + 1) as i64, uid, Sensitivity::Shareable),
                vec.clone(),
                "2026-06-01T00:00:00Z",
            )
            .unwrap();
        }
        let mk_edge = |id: &str, src: &str, dst: &str, rel: EdgeRelation, w: f64, seq: i64| EdgeRecord {
            edge_id: id.into(),
            namespace: ns.into(),
            src_uid: src.into(),
            dst_uid: dst.into(),
            relation: rel,
            weight: w,
            stage_status: StageStatus::Active,
            rev_seq: 1,
            wal_seq: seq,
            valid_from: "2026-06-01T00:00:00Z".into(),
            valid_until: None,
            change_reason: None,
            updated_at: "2026-06-01T00:00:00Z".into(),
        };
        let edges = vec![
            mk_edge("E1", "SEED", "HUB", EdgeRelation::DependsOn, 5.0, 10),
            mk_edge("E2", "HUB", "ROOT", EdgeRelation::DependsOn, 5.0, 11),
            mk_edge("E3", "HUB", "SISTER", EdgeRelation::GovernedBy, 5.0, 12),
            // Dual-edge target: higher-weight DependsOn + lower-weight GovernedBy must keep hop-2!
            mk_edge("E4", "SEED", "DUAL", EdgeRelation::DependsOn, 10.0, 13),
            mk_edge("E5", "SEED", "DUAL", EdgeRelation::GovernedBy, 1.0, 14),
            mk_edge("E6", "DUAL", "HOP2", EdgeRelation::GovernedBy, 2.0, 15),
        ];
        let _ = rcu.apply_edge_mutations(&edges);
        let snap = rcu.load_snapshot();

        // Seeding SEED reaches HUB (1-hop DependsOn) and DUAL + HOP2 (GovernedBy hop-2),
        // but MUST NOT reach ROOT (2-hop DependsOn) or SISTER (hop-2 through DependsOn-only HUB).
        let out_seed: Vec<String> = expand_2hop_neighbors(
            &snap,
            &["SEED".to_string()],
            ns,
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        )
        .into_iter()
        .map(|n| n.uid)
        .collect();
        assert!(out_seed.contains(&"HUB".to_string()), "{out_seed:?}");
        assert!(out_seed.contains(&"DUAL".to_string()), "{out_seed:?}");
        assert!(out_seed.contains(&"HOP2".to_string()), "{out_seed:?}");
        assert!(!out_seed.contains(&"ROOT".to_string()), "2-hop DependsOn leaked: {out_seed:?}");
        assert!(!out_seed.contains(&"SISTER".to_string()), "DependsOn-only node re-enqueued: {out_seed:?}");

        // Seeding HUB MUST NOT traverse inbound DependsOn (`SEED -> HUB`).
        let out_hub: Vec<String> = expand_2hop_neighbors(
            &snap,
            &["HUB".to_string()],
            ns,
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        )
        .into_iter()
        .map(|n| n.uid)
        .collect();
        assert!(!out_hub.contains(&"SEED".to_string()), "inbound DependsOn leaked: {out_hub:?}");
        assert!(out_hub.contains(&"ROOT".to_string()), "direct 1-hop outbound DependsOn from HUB");

        // Multi-edge upgrade parity: if X is reached via DependsOn AND also via inbound GovernedBy
        // (or a second seed's GovernedBy), X must appear once AND still expand hop-2 `H2`.
        let rcu2 = RcuIndex::new("det");
        for (id, uid) in [(1, "S1"), (2, "S2"), (3, "X"), (4, "H2")] {
            rcu2.upsert_node(None, make_node(ns, id, uid, Sensitivity::Public), vec.clone(), "2026-12-26T00:00:00Z")
                .unwrap();
        }
        // Case A: S1 --[DependsOn]--> X AND X --[GovernedBy]--> S1 (inbound on S1) AND X --[GovernedBy]--> H2.
        rcu2.apply_edge_mutation(&mk_edge("E-DEP", "S1", "X", EdgeRelation::DependsOn, 5.0, 1));
        rcu2.apply_edge_mutation(&mk_edge("E-IN", "X", "S1", EdgeRelation::GovernedBy, 2.0, 2));
        rcu2.apply_edge_mutation(&mk_edge("E-H2", "X", "H2", EdgeRelation::GovernedBy, 2.0, 3));
        let snap_a = rcu2.load_snapshot();
        let out_a: Vec<String> = expand_2hop_neighbors(&snap_a, &["S1".into()], ns, "cloud_llm", MAX_GRAPH_DEGREE)
            .into_iter()
            .map(|n| n.uid)
            .collect();
        assert_eq!(out_a.iter().filter(|u| u.as_str() == "X").count(), 1, "no duplicate X: {out_a:?}");
        assert!(out_a.contains(&"H2".to_string()), "inbound GovernedBy must upgrade X to hop-2: {out_a:?}");

        // Case B: S1 --[DependsOn]--> X, S2 --[GovernedBy]--> X, X --[GovernedBy]--> H2.
        let rcu3 = RcuIndex::new("det");
        for (id, uid) in [(1, "S1"), (2, "S2"), (3, "X"), (4, "H2")] {
            rcu3.upsert_node(None, make_node(ns, id, uid, Sensitivity::Public), vec.clone(), "2026-12-26T00:00:00Z")
                .unwrap();
        }
        rcu3.apply_edge_mutation(&mk_edge("E-DEP", "S1", "X", EdgeRelation::DependsOn, 5.0, 1));
        rcu3.apply_edge_mutation(&mk_edge("E-GOV", "S2", "X", EdgeRelation::GovernedBy, 2.0, 2));
        rcu3.apply_edge_mutation(&mk_edge("E-H2", "X", "H2", EdgeRelation::GovernedBy, 2.0, 3));
        let snap_b = rcu3.load_snapshot();
        let out_b: Vec<String> = expand_2hop_neighbors(
            &snap_b,
            &["S1".into(), "S2".into()],
            ns,
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        )
        .into_iter()
        .map(|n| n.uid)
        .collect();
        assert_eq!(out_b.iter().filter(|u| u.as_str() == "X").count(), 1, "no duplicate X: {out_b:?}");
        assert!(out_b.contains(&"H2".to_string()), "second seed GovernedBy must upgrade X to hop-2: {out_b:?}");
    }

    #[test]
    fn append_amending_source_nodes_co_recalls_unseeded_amendments_without_double_dipping_seeds() {
        let rcu = RcuIndex::new("det");
        let ns = "ws:amend-seed-dedup";
        let vec = vec![0.0; 4];
        for (id, uid) in [(1, "ADR-PARENT"), (2, "ADR-AMEND-SEEDED"), (3, "ADR-AMEND-UNSEEDED")] {
            rcu.upsert_node(
                None,
                make_node(ns, id, uid, Sensitivity::Public),
                vec.clone(),
                "2026-12-26T00:00:00Z",
            )
            .unwrap();
        }
        for (wal_seq, src_uid) in [(10, "ADR-AMEND-SEEDED"), (11, "ADR-AMEND-UNSEEDED")] {
            rcu.apply_amendment_mutation(&crate::AdrAmendmentRecord {
                namespace: ns.to_string(),
                src_uid: src_uid.to_string(),
                dst_uid: "ADR-PARENT".to_string(),
                origin: crate::AdrAmendmentOrigin::Frontmatter,
                stage_status: StageStatus::Active,
                rev_seq: 1,
                wal_seq,
                valid_from: "2026-12-26T00:00:00Z".to_string(),
                valid_until: None,
                change_reason: None,
                updated_at: "2026-12-26T00:00:00Z".to_string(),
            });
        }
        let snap = rcu.load_snapshot();
        let seeds = vec!["ADR-PARENT".to_string(), "ADR-AMEND-SEEDED".to_string()];
        let mut node_lookup = HashMap::new();
        let mut graph_ranked = Vec::new();
        append_amending_source_nodes(
            &snap,
            ns,
            "cloud_llm",
            &seeds,
            &mut node_lookup,
            &mut graph_ranked,
        );
        assert_eq!(
            graph_ranked,
            vec!["ADR-AMEND-UNSEEDED".to_string()],
            "unseeded amending ADR must be co-recalled while already-seeded ADR must not double-dip graph_ranked"
        );
    }
}
