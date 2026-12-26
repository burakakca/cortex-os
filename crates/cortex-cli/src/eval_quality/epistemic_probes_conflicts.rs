//! Deterministic offline-safe epistemic robustness probes covering active symmetric
//! `CONFLICTS_WITH` 1-hop co-recall + `H12` + tight-budget XML shedding + `SessionDedupCache` +
//! atomic RCU eviction, and `cortex-admin` `edge_revisions` `H12` redaction.

#![forbid(unsafe_code)]

use super::TempEvalWorkspace;
use crate::serve::session_dedup::{SessionDedupCache, compute_scoped_session_key};
use crate::xml_envelope::{
    CodeSymbolItem, RecallEnvelopeData, RecallNodeItem,
    render_cortex_context_xml_with_report_for_query,
};
use cortex_admin::AdminReadStore;
use cortex_core::conflicts_ops::{
    resolve_conflict_edge_in_tx, soft_deprecate_incident_epistemic_links_for_node_in_tx,
    upsert_conflict_edge_active_in_tx,
};
use cortex_core::retrieval::RecallRequest;
use cortex_core::{
    ApprovalAttestation, CortexEngine, EdgeRelation, EpistemicStatus, NewEdge, NewNode, NodeRecord,
    NodeType, Reversibility, Sensitivity, StageStatus,
};
use std::collections::HashMap;

pub(super) fn seed_decision_record(
    engine: &CortexEngine,
    ns: &str,
    uid: &str,
    title: &str,
    body: &str,
    sensitivity: Sensitivity,
    valid_from: &str,
) -> Result<NodeRecord, String> {
    let conn = engine.cortex_pool().acquire().map_err(|e| e.to_string())?;
    let rec = cortex_core::db::insert_node_attested(
        &conn,
        &NewNode {
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Some(sensitivity),
            model_id: Some(engine.embedder().model_id().to_string()),
            valid_from: valid_from.to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(180),
            created_at: valid_from.to_string(),
        },
        &ApprovalAttestation::TtyPin {
            reviewer_id: format!("eval-{uid}"),
            pin_nonce_hash: "0".repeat(64),
        },
    )
    .map_err(|e| e.to_string())?;
    let vec = cortex_core::embed_node_passage(
        engine.embedder().as_ref(),
        rec.node_type,
        &rec.title,
        &rec.body,
    );
    engine
        .rcu()
        .upsert_node(
            Some(&conn),
            cortex_core::rcu::IndexedNode::from_record(&rec),
            vec,
            valid_from,
        )
        .map_err(|e| e.to_string())?;
    Ok(rec)
}

/// Verify 1-hop `CONFLICTS_WITH` co-recall + non-2-hop isolation, `H12` redaction & starvation
/// prevention, `(+N)` overflow suffix, tight-budget progressive XML shedding preserving
/// `conflicts_with` and tail reserve, `SessionDedupCache` invalidation, and atomic RCU eviction.
pub(super) fn probe_conflicts_with_corecall_h12_and_dedup() -> Result<(), String> {
    let eng = CortexEngine::open_in_memory().map_err(|e| e.to_string())?;
    let ns = "ws:epistemic-conflicts";

    let n_seed = seed_decision_record(
        &eng,
        ns,
        "ADR-CF-SEED",
        "Primary gateway timeout contract",
        "## Decision\n\nGateway RPC timeout is strictly 5000ms for checkout requests.\n",
        Sensitivity::Shareable,
        "2026-06-01T00:00:00Z",
    )?;
    let n_peer1 = seed_decision_record(
        &eng,
        ns,
        "ADR-CF-PEER1",
        "Legacy circuit breaker budget",
        "## Decision\n\nLegacy circuit breaker enforces a 12000ms ceiling on batch retries.\n",
        Sensitivity::Shareable,
        "2026-06-02T00:00:00Z",
    )?;
    let n_peer2 = seed_decision_record(
        &eng,
        ns,
        "ADR-CF-PEER2",
        "Alternative queue pause",
        "## Decision\n\nQueue worker pause is 8000ms.\n",
        Sensitivity::Shareable,
        "2026-06-03T00:00:00Z",
    )?;
    let n_peer3 = seed_decision_record(
        &eng,
        ns,
        "ADR-CF-PEER3",
        "Third batch policy",
        "## Decision\n\nBatch pause is 9000ms.\n",
        Sensitivity::Shareable,
        "2026-06-04T00:00:00Z",
    )?;
    let n_peer4 = seed_decision_record(
        &eng,
        ns,
        "ADR-CF-PEER4",
        "Fourth stream policy",
        "## Decision\n\nStreaming pause is 15000ms.\n",
        Sensitivity::Shareable,
        "2026-06-05T00:00:00Z",
    )?;
    let n_local = seed_decision_record(
        &eng,
        ns,
        "ADR-CF-LOCAL",
        "Private secret workstation timeout",
        "## Decision\n\nPrivate workstation timeout is 250ms.\n",
        Sensitivity::LocalOnly,
        "2026-06-06T00:00:00Z",
    )?;
    let _n_twohop = seed_decision_record(
        &eng,
        ns,
        "ADR-CF-2HOP",
        "Unrelated downstream billing ledger",
        "## Decision\n\nUse double-entry accounting for ledger postings.\n",
        Sensitivity::Shareable,
        "2026-06-01T00:00:00Z",
    )?;

    // Link `ADR-CF-SEED` with 4 shareable conflicts + 1 local_only conflict, and link
    // `ADR-CF-PEER1 -> ADR-CF-2HOP` via `DEPENDS_ON` to confirm 1-hop isolation.
    {
        let conn = eng.cortex_pool().acquire().map_err(|e| e.to_string())?;
        let mut edges = Vec::new();
        for (peer, ts) in [
            (&n_peer1, "2026-07-01T00:00:00Z"),
            (&n_peer2, "2026-07-02T00:00:00Z"),
            (&n_peer3, "2026-07-03T00:00:00Z"),
            (&n_peer4, "2026-07-04T00:00:00Z"),
            (&n_local, "2026-07-05T00:00:00Z"),
        ] {
            let out = upsert_conflict_edge_active_in_tx(
                &conn,
                ns,
                &n_seed,
                peer,
                ts,
                "eval conflict",
            )?;
            edges.push(out.edge);
        }
        let dep_edge = cortex_core::db::edges_ops::insert_edge_for_namespace(
            &conn,
            ns,
            &NewEdge {
                edge_id: "EDGE-EVAL-2HOP".into(),
                src_uid: "ADR-CF-PEER1".into(),
                dst_uid: "ADR-CF-2HOP".into(),
                relation: EdgeRelation::DependsOn,
                weight: 1.0,
                stage_status: StageStatus::Active,
                valid_from: "2026-07-06T00:00:00Z".into(),
                updated_at: "2026-07-06T00:00:00Z".into(),
            },
        )
        .map_err(|e| e.to_string())?;
        edges.push(dep_edge);
        let _ = eng.rcu().apply_edge_mutations(&edges);
    }

    // 1. Recall under `cloud_llm`: seed carries 4 visible conflicts (local_only excluded),
    //    `ADR-CF-LOCAL` never leaks, and `ADR-CF-2HOP` is NOT pulled in via 2-hop conflict expansion.
    let cloud_req = RecallRequest {
        query: "Primary gateway timeout contract checkout 5000ms",
        namespace: ns,
        egress_mode: "cloud_llm",
        top_k: 8,
        token_budget: 2048,
        now_iso_opt: Some("2026-08-01T00:00:00Z"),
    };
    let cloud_resp = eng.recall_context(&cloud_req).map_err(|e| e.to_string())?;
    let seed_hit = cloud_resp
        .active_hits
        .iter()
        .find(|h| h.uid == "ADR-CF-SEED")
        .ok_or("conflicts_with probe: ADR-CF-SEED missing from recall")?;
    if seed_hit.conflicts_with.len() != 4 {
        return Err(format!(
            "conflicts_with probe: expected 4 visible conflicts under cloud_llm, got {:?}",
            seed_hit.conflicts_with
        ));
    }
    if seed_hit.conflicts_with.iter().any(|u| u == "ADR-CF-LOCAL")
        || cloud_resp.active_hits.iter().any(|h| h.uid == "ADR-CF-LOCAL")
    {
        return Err("conflicts_with probe: H12 leaked ADR-CF-LOCAL under cloud_llm".to_string());
    }
    if cloud_resp.active_hits.iter().any(|h| h.uid == "ADR-CF-2HOP") {
        return Err(
            "conflicts_with probe: CONFLICTS_WITH leaked 2-hop neighbor ADR-CF-2HOP".to_string(),
        );
    }

    // 2. Formatted XML attribute renders `(+1)` for 4 conflicts and survives tight-budget
    //    progressive attribute shedding without starving active nodes or tail symbols.
    let attr = cortex_core::format_conflicts_with_attr_xml_escaped(
        &seed_hit.conflicts_with,
        cortex_core::MAX_CONFLICTS_WITH_ATTR_BYTES,
    );
    if !attr.contains("(+1)") {
        return Err(format!(
            "conflicts_with probe: expected (+1) overflow suffix in `{attr}`"
        ));
    }
    let tight_item = RecallNodeItem {
        uid: "ADR-CF-SEED".into(),
        node_type: "DECISION".into(),
        title: "Primary gateway timeout contract".into(),
        body: "Gateway RPC timeout is strictly 5000ms for checkout requests.".into(),
        epistemic_status: "HUMAN_VERIFIED".into(),
        reversibility: "one_way_door".into(),
        sensitivity: "shareable".into(),
        omitted_clauses: 0,
        valid_from: Some("2026-06-01T00:00:00Z".into()),
        review_due: true,
        amended_by: vec![
            "ADR-AM-1 (Very long amendment title to force tight budget shedding behavior cleanly)"
                .into(),
        ],
        conflicts_with: seed_hit.conflicts_with.clone(),
        last_reviewed_at: Some("2026-07-01T00:00:00Z".into()),
        contest_status: Some("contested".into()),
    };
    let tight_rep = render_cortex_context_xml_with_report_for_query(
        "0123456789abcdef0123456789abcdef",
        &RecallEnvelopeData {
            active_nodes: vec![tight_item.clone()],
            code_symbols: vec![CodeSymbolItem {
                file_path: "crates/gw/src/timeout.rs".into(),
                symbol: "rust-analyzer cargo gw 0.1.0 timeout/check().".into(),
                kind: "Function".into(),
                display_name: "check".into(),
                doc_summary: Some("Enforce checkout RPC timeout.".into()),
                outgoing_relations: Vec::new(),
            }],
            ..RecallEnvelopeData::default()
        },
        250,
        Some("gateway timeout"),
    )
    .map_err(|e| e.to_string())?;
    if tight_rep.rendered_active_uids.is_empty()
        || !tight_rep.xml.contains("conflicts_with=\"")
        || !tight_rep.xml.contains("contest_status=\"contested\"")
        || !tight_rep.xml.contains("review_due=\"true\"")
        || tight_rep.xml.contains("Very long amendment title")
        || tight_rep.rendered_symbols.is_empty()
    {
        return Err(format!(
            "conflicts_with probe: tight 250-token budget failed shedding/preservation/tail invariants:\n{}",
            tight_rep.xml
        ));
    }

    // 3. `SessionDedupCache` busts immediately when 4th conflict is added or resolved.
    let dedup = SessionDedupCache::with_boot_secret([0x5Bu8; 32]);
    let skey = compute_scoped_session_key("sess-conflicts", ns, "cloud_llm", None);
    let seqs = HashMap::from([("ADR-CF-SEED".to_string(), 10u64)]);
    let env_4 = RecallEnvelopeData {
        active_nodes: vec![tight_item.clone()],
        ..RecallEnvelopeData::default()
    };
    let (f1, n1, _) = dedup.filter_envelope_scoped(Some(&skey), env_4, &seqs);
    let r1 = render_cortex_context_xml_with_report_for_query(
        n1.as_deref().unwrap_or("0123456789abcdef0123456789abcdef"),
        &f1,
        1200,
        None,
    )
    .map_err(|e| e.to_string())?;
    dedup.record_rendered_scoped(Some(&skey), &f1, &r1, &seqs);
    let mut item_3 = tight_item;
    item_3.conflicts_with.truncate(3);
    let (f2, _, _) = dedup.filter_envelope_scoped(
        Some(&skey),
        RecallEnvelopeData {
            active_nodes: vec![item_3],
            ..RecallEnvelopeData::default()
        },
        &seqs,
    );
    if f2.active_nodes.is_empty() {
        return Err(
            "conflicts_with probe: SessionDedupCache failed to bust when 4th conflict was removed"
                .to_string(),
        );
    }

    // 4. Resolving conflict & retiring peer atomically evicts from RCU snapshot.
    {
        let conn = eng.cortex_pool().acquire().map_err(|e| e.to_string())?;
        let resolved = resolve_conflict_edge_in_tx(
            &conn,
            ns,
            "ADR-CF-SEED",
            "ADR-CF-PEER4",
            "2026-08-02T00:00:00Z",
            "resolved in conflicts probe",
        )?;
        let _ = eng.rcu().apply_edge_mutations(&resolved);
        let retired = soft_deprecate_incident_epistemic_links_for_node_in_tx(
            &conn,
            ns,
            "ADR-CF-PEER3",
            "2026-08-03T00:00:00Z",
            "retired in conflicts probe",
        )
        .map_err(|e| e.to_string())?;
        if retired.deprecated_conflict_edges.is_empty() {
            return Err(
                "conflicts_with probe: retirement cascade did not soft-deprecate ADR-CF-PEER3 conflict"
                    .to_string(),
            );
        }
        eng.rcu()
            .mark_deprecated_in_namespace(
                Some(&conn),
                ns,
                "ADR-CF-PEER3",
                n_peer3.rowid_id,
                retired.deprecated_conflict_edges[0].wal_seq.max(0) as u64,
                "2026-08-03T00:00:00Z",
            )
            .map_err(|e| e.to_string())?;
    }
    let after_peers = eng
        .rcu()
        .load_snapshot()
        .resolve_conflicts_with_for(ns, "ADR-CF-SEED", "cloud_llm");
    if after_peers
        .iter()
        .any(|u| u == "ADR-CF-PEER4" || u == "ADR-CF-PEER3")
        || after_peers.len() != 2
    {
        return Err(format!(
            "conflicts_with probe: expected 2 remaining visible conflicts after resolve+retire, got {after_peers:?}"
        ));
    }
    Ok(())
}

/// Verify `cortex-admin` `list_entity_revisions_for_namespace` omits `LocalOnly`-incident
/// `edge_revisions` under `redact_local_only_body = true` (including direct `--entity-id` probes)
/// across both scoped and unscoped queries, while exposing them under `false`.
pub(super) fn probe_cortex_admin_edge_revisions_h12() -> Result<(), String> {
    let ws = TempEvalWorkspace::new("ep_admin_h12")?;
    let db_path = ws.path.join("cortex.sqlite");
    let ns = "ws:admin-edge-h12";
    let (local_edge_id, share_edge_id) = {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).map_err(|e| e.to_string())?;
        let n_pub = seed_decision_record(
            &eng,
            ns,
            "ADR-ADM-PUB",
            "Public baseline",
            "## Decision\n\nPublic contract.\n",
            Sensitivity::Public,
            "2026-01-01T00:00:00Z",
        )?;
        let n_share = seed_decision_record(
            &eng,
            ns,
            "ADR-ADM-SHARE",
            "Shareable peer",
            "## Decision\n\nShareable contract.\n",
            Sensitivity::Shareable,
            "2026-01-02T00:00:00Z",
        )?;
        let n_local = seed_decision_record(
            &eng,
            ns,
            "ADR-ADM-LOCAL",
            "Private peer",
            "## Decision\n\nPrivate local contract.\n",
            Sensitivity::LocalOnly,
            "2026-01-03T00:00:00Z",
        )?;
        let conn = eng.cortex_pool().acquire().map_err(|e| e.to_string())?;
        let e_share = upsert_conflict_edge_active_in_tx(
            &conn,
            ns,
            &n_pub,
            &n_share,
            "2026-02-01T00:00:00Z",
            "declare shareable conflict",
        )?
        .edge;
        let _ = resolve_conflict_edge_in_tx(
            &conn,
            ns,
            &n_pub.uid,
            &n_share.uid,
            "2026-02-02T00:00:00Z",
            "resolved shareable conflict",
        )?;
        let e_local = upsert_conflict_edge_active_in_tx(
            &conn,
            ns,
            &n_pub,
            &n_local,
            "2026-02-03T00:00:00Z",
            "declare secret local conflict",
        )?
        .edge;
        let _ = resolve_conflict_edge_in_tx(
            &conn,
            ns,
            &n_pub.uid,
            &n_local.uid,
            "2026-02-04T00:00:00Z",
            "SECRET_LOCAL_CONFLICT_REASON",
        )?;
        (e_local.edge_id, e_share.edge_id)
    };

    let store = AdminReadStore::open(&db_path, None, None).map_err(|e| e.to_string())?;
    for scope in [Some(ns), None] {
        let redacted = store
            .list_entity_revisions_for_namespace(scope, None, true, 50)
            .map_err(|e| e.to_string())?;
        if redacted.iter().any(|r| r.entity_id == local_edge_id) {
            return Err(format!(
                "admin H12 probe: leaked LocalOnly edge `{local_edge_id}` under scope={scope:?}"
            ));
        }
        if !redacted.iter().any(|r| r.entity_id == share_edge_id) {
            return Err(format!(
                "admin H12 probe: missing shareable edge `{share_edge_id}` under scope={scope:?}"
            ));
        }
        let probed = store
            .list_entity_revisions_for_namespace(scope, Some(&local_edge_id), true, 50)
            .map_err(|e| e.to_string())?;
        if !probed.is_empty() {
            return Err(format!(
                "admin H12 probe: direct --entity-id probe leaked `{local_edge_id}`"
            ));
        }
        let unredacted = store
            .list_entity_revisions_for_namespace(scope, Some(&local_edge_id), false, 50)
            .map_err(|e| e.to_string())?;
        if unredacted.len() != 1 || unredacted[0].sensitivity.as_deref() != Some("local_only") {
            return Err(format!(
                "admin H12 probe: unredacted query did not expose `{local_edge_id}` cleanly"
            ));
        }
    }
    Ok(())
}
