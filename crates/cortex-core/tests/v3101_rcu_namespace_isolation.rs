//! Regression suite for `v3.10.1` (`[H4]` Live Cross-Namespace `RcuIndex` Edge Leak &
//! `CXSNAP35` binary snapshot upgrade).
//!
//! Proves:
//! 1. Active edges in `ws:repo-a` (`ADR-0009 -> ADR-0002`) NEVER leak into `expand_2hop_neighbors`
//!    (outgoing or incoming) or `recall_context` in `ws:repo-b` even when both workspaces define
//!    live nodes with identical UIDs (`ADR-0002`, `ADR-0009`), and foreign edges cannot starve
//!    a workspace's `MAX_GRAPH_DEGREE` degree budget.
//! 2. `CXSNAP35` binary snapshot roundtrip preserves `IndexedEdge.namespace` end-to-end across
//!    `edges_by_id`, `adj_out`, and `adj_in` (plus post-snapshot SQLite WAL edge replay).
//! 3. Any legacy `v3.10.0` `CXSNAP34` `snapshot.bin` on disk (even with a valid keyed BLAKE3 MAC)
//!    is cleanly rejected by `read_verified_snapshot` and `read_verified_snapshot_model_id`,
//!    causing `recover_rcu_index_from_wal` and `CortexEngine::open` to rebuild deterministically
//!    from SQLite (0 SQLite migrations, 0 corruption) and persist a fresh `CXSNAP35` snapshot.

#![forbid(unsafe_code)]

use cortex_core::db::edges_ops::{insert_edge_for_namespace, list_active_edges, list_edges_since_wal_seq};
use cortex_core::rcu::snapshot_codec::{
    SNAPSHOT_MAGIC_V34, SNAPSHOT_MAGIC_V35, SNAPSHOT_MAGIC_V36, SNAPSHOT_MAGIC_V37,
    SNAPSHOT_MAGIC_V38, read_verified_snapshot_model_id,
};
use cortex_core::retrieval::expand_2hop_neighbors;
use cortex_core::{
    ActiveSnapshot, ApprovalAttestation, CortexEngine, DeltaOverlay, DeterministicEmbedder,
    EdgeRelation, Embedder, EpistemicStatus, IndexedEdge, IndexedNode, MAX_GRAPH_DEGREE, NewEdge,
    NewNode, NodeType, RecallRequest, Reversibility, Sensitivity, StageStatus, embed_node_passage,
    load_or_create_snapshot_key, read_verified_snapshot, recover_rcu_index_from_wal,
    write_verified_snapshot,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx_v3101_rcu_ns_{prefix}_{}_{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_node(ns: &str, uid: &str, title: &str, body: &str, ts: &str) -> NewNode {
    NewNode {
        uid: uid.to_string(),
        namespace: ns.to_string(),
        node_type: NodeType::Decision,
        title: title.to_string(),
        body: body.to_string(),
        reversibility: Reversibility::OneWayDoor,
        epistemic_status: EpistemicStatus::HumanVerified,
        stage_status: StageStatus::Active,
        sensitivity: Some(Sensitivity::Shareable),
        model_id: None,
        valid_from: ts.to_string(),
        origin_trace_id: None,
        review_horizon_days: Some(180),
        created_at: ts.to_string(),
    }
}

fn write_framed_legacy_snapshot(
    snapshot_path: &Path,
    magic: &[u8; 8],
    mac_key: &[u8; 32],
    body: &[u8],
) {
    let mut hasher = blake3::Hasher::new_keyed(mac_key);
    hasher.update(magic);
    hasher.update(body);
    let mac = hasher.finalize();

    let mut frame = Vec::with_capacity(48 + body.len());
    frame.extend_from_slice(magic);
    frame.extend_from_slice(mac.as_bytes());
    frame.extend_from_slice(&(body.len() as u64).to_le_bytes());
    frame.extend_from_slice(body);
    fs::write(snapshot_path, frame).expect("write framed legacy snapshot");
}

#[test]
fn cross_namespace_edges_never_leak_into_expand_2hop_or_recall_context() {
    let engine = CortexEngine::open_in_memory().expect("open in-memory engine");
    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "v3101-ns-isolation".to_string(),
    };

    // Seed colliding UIDs `ADR-0009` and `ADR-0002` in BOTH `ws:repo-a` and `ws:repo-b`.
    engine
        .insert_node_attested(
            &make_node(
                "ws:repo-a",
                "ADR-0009",
                "Repo A Schema Governance",
                "Repo A schema governance policy and migration triggers.",
                "2026-12-01T10:00:00Z",
            ),
            &att,
        )
        .expect("insert repo-a ADR-0009");
    engine
        .insert_node_attested(
            &make_node(
                "ws:repo-a",
                "ADR-0002",
                "Repo A Grants Boundary",
                "Repo A cryptographic capability grants policy.",
                "2026-12-01T10:00:01Z",
            ),
            &att,
        )
        .expect("insert repo-a ADR-0002");

    engine
        .insert_node_attested(
            &make_node(
                "ws:repo-b",
                "ADR-0009",
                "Repo B Quantum Telemetry Pipeline",
                "Quantum telemetry ingestion pipeline specification for repo-b.",
                "2026-12-01T10:00:02Z",
            ),
            &att,
        )
        .expect("insert repo-b ADR-0009");
    engine
        .insert_node_attested(
            &make_node(
                "ws:repo-b",
                "ADR-0002",
                "Repo B Unrelated Printer Layout",
                "Legacy thermal receipt paper margins and monochrome font sizing.",
                "2026-12-01T10:00:03Z",
            ),
            &att,
        )
        .expect("insert repo-b ADR-0002");
    engine
        .insert_node_attested(
            &make_node(
                "ws:repo-b",
                "DEC-0010",
                "Repo B Quantum Telemetry Retention",
                "Quantum telemetry metrics retention windows for repo-b.",
                "2026-12-01T10:00:04Z",
            ),
            &att,
        )
        .expect("insert repo-b DEC-0010");

    // Capture baseline `recall_context` in `ws:repo-b` BEFORE adding any edge in `ws:repo-a`.
    let req_b = RecallRequest {
        query: "quantum telemetry ingestion pipeline",
        namespace: "ws:repo-b",
        egress_mode: "cloud_llm",
        top_k: 2,
        token_budget: 2048,
        now_iso_opt: Some("2026-12-01T12:00:00Z"),
    };
    let baseline_b = engine.recall_context(&req_b).expect("baseline recall repo-b");
    let baseline_uids: Vec<String> = baseline_b.active_hits.iter().map(|h| h.uid.clone()).collect();
    assert_eq!(baseline_uids, vec!["ADR-0009".to_string(), "DEC-0010".to_string()]);

    // Insert active edge `ADR-0009 -> ADR-0002` ONLY in `ws:repo-a` and mirror into RCU!
    let edge_a = {
        let conn = engine.cortex_pool().acquire().expect("conn");
        insert_edge_for_namespace(
            &conn,
            "ws:repo-a",
            &NewEdge {
                edge_id: "EDGE-REPO-A-09-02".to_string(),
                src_uid: "ADR-0009".to_string(),
                dst_uid: "ADR-0002".to_string(),
                relation: EdgeRelation::GovernedBy,
                weight: 10.0,
                stage_status: StageStatus::Active,
                valid_from: "2026-12-01T10:01:00Z".to_string(),
                updated_at: "2026-12-01T10:01:00Z".to_string(),
            },
        )
        .expect("insert repo-a edge")
    };
    assert_eq!(edge_a.namespace, "ws:repo-a");
    engine.rcu().apply_edge_mutation(&edge_a);

    // Check both pre-compaction and post-compaction snapshots.
    for phase in ["pre-compact", "post-compact"] {
        let snap = engine.rcu().load_snapshot();
        assert_eq!(
            snap.edges_by_id
                .get("EDGE-REPO-A-09-02")
                .map(|e| e.namespace.as_str()),
            Some("ws:repo-a"),
            "{phase}: RCU snapshot must preserve edge namespace"
        );

        // `ws:repo-a` MUST traverse both outgoing (`ADR-0009 -> ADR-0002`) and incoming (`ADR-0002 <- ADR-0009`).
        let exp_a_out = expand_2hop_neighbors(
            &snap,
            &["ADR-0009".to_string()],
            "ws:repo-a",
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        );
        assert_eq!(
            exp_a_out.iter().map(|n| n.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-0002"],
            "{phase}: ws:repo-a outgoing expansion must reach ADR-0002"
        );
        let exp_a_in = expand_2hop_neighbors(
            &snap,
            &["ADR-0002".to_string()],
            "ws:repo-a",
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        );
        assert_eq!(
            exp_a_in.iter().map(|n| n.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-0009"],
            "{phase}: ws:repo-a incoming expansion must reach ADR-0009"
        );

        // `ws:repo-b` MUST have ZERO outgoing AND ZERO incoming edge leakage from `ws:repo-a`!
        let exp_b_out = expand_2hop_neighbors(
            &snap,
            &["ADR-0009".to_string()],
            "ws:repo-b",
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        );
        assert!(
            exp_b_out.is_empty(),
            "{phase}: ws:repo-b outgoing expand_2hop_neighbors leaked cross-namespace edge: {exp_b_out:?}"
        );
        let exp_b_in = expand_2hop_neighbors(
            &snap,
            &["ADR-0002".to_string()],
            "ws:repo-b",
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        );
        assert!(
            exp_b_in.is_empty(),
            "{phase}: ws:repo-b incoming expand_2hop_neighbors leaked cross-namespace edge: {exp_b_in:?}"
        );

        // `recall_context` in `ws:repo-b` must produce IDENTICAL top-2 hits & scores (zero graph boost for ADR-0002).
        let after_b = engine.recall_context(&req_b).expect("recall repo-b after repo-a edge");
        assert_eq!(
            after_b.active_hits.iter().map(|h| h.uid.as_str()).collect::<Vec<_>>(),
            vec!["ADR-0009", "DEC-0010"],
            "{phase}: ws:repo-b recall_context leaked ADR-0002 via ws:repo-a edge"
        );
        assert!(
            after_b.active_hits.iter().all(|h| h.namespace == "ws:repo-b"),
            "{phase}: every hit must belong strictly to ws:repo-b"
        );
        assert_eq!(
            after_b.active_hits[0].rrf_score, baseline_b.active_hits[0].rrf_score,
            "{phase}: ws:repo-a edge must not perturb ws:repo-b RRF scores"
        );
        assert_eq!(
            after_b.active_hits[1].rrf_score, baseline_b.active_hits[1].rrf_score,
            "{phase}: ws:repo-a edge must not perturb ws:repo-b RRF scores"
        );

        engine.compact().expect("compact");
    }
}

#[test]
fn foreign_namespace_high_weight_edges_cannot_starve_degree_budget() {
    let make_indexed = |rowid: i64, ns: &str, uid: &str| IndexedNode {
        rowid_id: rowid,
        uid: uid.to_string(),
        namespace: ns.to_string(),
        node_type: NodeType::Rule,
        title: uid.to_string(),
        body: uid.to_string(),
        reversibility: Reversibility::TwoWayDoor,
        epistemic_status: EpistemicStatus::HumanVerified,
        stage_status: StageStatus::Active,
        sensitivity: Sensitivity::Shareable,
        model_id: "m1".to_string(),
        wal_seq: rowid as u64,
        valid_from: "2026-12-01T00:00:00Z".to_string(),
        review_horizon_days: 180,
    };

    let unit = vec![0.0f32; cortex_core::E5_HIDDEN_SIZE];
    let mut entries = vec![
        (make_indexed(1, "ws:repo-a", "ADR-0009"), unit.clone()),
        (make_indexed(2, "ws:repo-b", "ADR-0009"), unit.clone()),
        (make_indexed(3, "ws:repo-b", "ADR-0002"), unit.clone()),
    ];
    let mut edges = Vec::new();
    // Flood `ws:repo-a` with 24 high-weight outgoing + 24 incoming edges on `ADR-0009`.
    for i in 0..24usize {
        let uid = format!("FLOOD-A-{i:02}");
        entries.push((make_indexed(10 + i as i64, "ws:repo-a", &uid), unit.clone()));
        edges.push(IndexedEdge {
            edge_id: format!("EA-OUT-{i:02}"),
            namespace: "ws:repo-a".to_string(),
            src_uid: "ADR-0009".to_string(),
            dst_uid: uid.clone(),
            relation: EdgeRelation::DependsOn,
            weight: 100.0 + i as f64,
            wal_seq: 10 + i as u64,
        });
        edges.push(IndexedEdge {
            edge_id: format!("EA-IN-{i:02}"),
            namespace: "ws:repo-a".to_string(),
            src_uid: uid,
            dst_uid: "ADR-0009".to_string(),
            relation: EdgeRelation::GovernedBy,
            weight: 100.0 + i as f64,
            wal_seq: 100 + i as u64,
        });
    }
    // Single low-weight edge in `ws:repo-b` (`ADR-0009 -> ADR-0002`).
    edges.push(IndexedEdge {
        edge_id: "EB-REAL-01".to_string(),
        namespace: "ws:repo-b".to_string(),
        src_uid: "ADR-0009".to_string(),
        dst_uid: "ADR-0002".to_string(),
        relation: EdgeRelation::DependsOn,
        weight: 0.1,
        wal_seq: 200,
    });

    let snap = ActiveSnapshot::build(
        1,
        200,
        "m1".to_string(),
        cortex_core::E5_HIDDEN_SIZE,
        entries,
        edges,
        Arc::new(DeltaOverlay::new()),
    );
    let exp_b = expand_2hop_neighbors(
        &snap,
        &["ADR-0009".to_string()],
        "ws:repo-b",
        "cloud_llm",
        MAX_GRAPH_DEGREE,
    );
    assert_eq!(
        exp_b.iter().map(|n| n.uid.as_str()).collect::<Vec<_>>(),
        vec!["ADR-0002"],
        "foreign-namespace edges must never starve ws:repo-b's degree budget"
    );
}

#[test]
fn cxsnap35_roundtrip_preserves_edge_namespace_and_cxsnap34_triggers_deterministic_sqlite_rebuild() {
    let tmp = TempDirGuard::new("cxsnap35_upgrade");
    let db_path = tmp.path().join("cortex.sqlite");
    let snap_path = tmp.path().join("snapshot.bin");
    let key_path = tmp.path().join("snapshot.key");

    let att = ApprovalAttestation::TestSynthetic {
        reviewer_id: "v3101-snap-test".to_string(),
    };

    // 1. Seed SQLite with two namespaces sharing UIDs `ADR-0009` and `ADR-0002` + edge ONLY in `ws:repo-a`.
    {
        let engine = CortexEngine::open(&db_path, None, Some(&snap_path), Some(&key_path), 2)
            .expect("open engine");
        for (ns, title_9, title_2) in [
            ("ws:repo-a", "Repo A ADR-0009", "Repo A ADR-0002"),
            ("ws:repo-b", "Repo B ADR-0009", "Repo B ADR-0002"),
        ] {
            engine
                .insert_node_attested(
                    &make_node(ns, "ADR-0009", title_9, title_9, "2026-12-01T10:00:00Z"),
                    &att,
                )
                .expect("insert ADR-0009");
            engine
                .insert_node_attested(
                    &make_node(ns, "ADR-0002", title_2, title_2, "2026-12-01T10:00:01Z"),
                    &att,
                )
                .expect("insert ADR-0002");
        }
        let edge_a = {
            let conn = engine.cortex_pool().acquire().expect("conn");
            let e = insert_edge_for_namespace(
                &conn,
                "ws:repo-a",
                &NewEdge {
                    edge_id: "EDGE-SNAP-A-1".to_string(),
                    src_uid: "ADR-0009".to_string(),
                    dst_uid: "ADR-0002".to_string(),
                    relation: EdgeRelation::GovernedBy,
                    weight: 0.9,
                    stage_status: StageStatus::Active,
                    valid_from: "2026-12-01T10:00:05Z".to_string(),
                    updated_at: "2026-12-01T10:00:05Z".to_string(),
                },
            )
            .expect("insert edge in repo-a");
            // Verify SQLite queries (`list_active_edges` and `list_edges_since_wal_seq`) populate `namespace`.
            let active = list_active_edges(&conn).expect("list_active_edges");
            assert_eq!(active.len(), 1);
            assert_eq!(active[0].namespace, "ws:repo-a");
            let since = list_edges_since_wal_seq(&conn, 0).expect("list_edges_since_wal_seq");
            assert_eq!(since.len(), 1);
            assert_eq!(since[0].namespace, "ws:repo-a");
            e
        };
        engine.rcu().apply_edge_mutation(&edge_a);
        engine.compact().expect("compact");
        engine.persist_snapshot().expect("persist CXSNAP35 snapshot");
    }

    // 2. Verify on-disk snapshot uses `CXSNAP38` magic and roundtrips `IndexedEdge.namespace` verbatim!
    let raw_v38 = fs::read(&snap_path).expect("read CXSNAP38 snapshot.bin");
    assert_eq!(&raw_v38[..8], SNAPSHOT_MAGIC_V38);
    let mac_key = load_or_create_snapshot_key(&key_path).expect("load mac key");
    let embedder = DeterministicEmbedder::default();
    assert_eq!(
        read_verified_snapshot_model_id(&snap_path, &mac_key).expect("v38 model_id"),
        embedder.model_id()
    );
    let loaded_v38 =
        read_verified_snapshot(&snap_path, &mac_key, embedder.model_id()).expect("read CXSNAP38");
    let rt_edge = loaded_v38
        .edges_by_id
        .get("EDGE-SNAP-A-1")
        .expect("roundtripped edge present");
    assert_eq!(rt_edge.namespace, "ws:repo-a");
    assert_eq!(rt_edge.src_uid, "ADR-0009");
    assert_eq!(rt_edge.dst_uid, "ADR-0002");
    assert!(
        expand_2hop_neighbors(
            &loaded_v38,
            &["ADR-0009".to_string()],
            "ws:repo-b",
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        )
        .is_empty(),
        "roundtripped CXSNAP38 snapshot must keep ws:repo-b isolated from ws:repo-a edges"
    );
    assert_eq!(
        expand_2hop_neighbors(
            &loaded_v38,
            &["ADR-0009".to_string()],
            "ws:repo-a",
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        )
        .len(),
        1
    );

    // 3. Overwrite `snapshot.bin` with validly MAC-authenticated legacy `CXSNAP34`..`CXSNAP37` payloads
    //    and prove BOTH direct rejection AND deterministic SQLite rebuild via `recover_rcu_index_from_wal`!
    let legacy_snap_path = tmp.path().join("legacy_v34.bin");
    write_framed_legacy_snapshot(&legacy_snap_path, SNAPSHOT_MAGIC_V34, &mac_key, &raw_v38[48..]);

    let v34_err = read_verified_snapshot(&legacy_snap_path, &mac_key, embedder.model_id())
        .err()
        .expect("CXSNAP34 payload must be rejected");
    assert_eq!(v34_err.kind(), io::ErrorKind::InvalidData);
    assert!(
        read_verified_snapshot_model_id(&legacy_snap_path, &mac_key).is_err(),
        "read_verified_snapshot_model_id must reject CXSNAP34 so CortexEngine triggers rebuild"
    );

    let legacy_v35_path = tmp.path().join("legacy_v35.bin");
    write_framed_legacy_snapshot(&legacy_v35_path, SNAPSHOT_MAGIC_V35, &mac_key, &raw_v38[48..]);
    let v35_err = read_verified_snapshot(&legacy_v35_path, &mac_key, embedder.model_id())
        .err()
        .expect("CXSNAP35 payload must be rejected");
    assert_eq!(v35_err.kind(), io::ErrorKind::InvalidData);
    assert!(
        read_verified_snapshot_model_id(&legacy_v35_path, &mac_key).is_err(),
        "read_verified_snapshot_model_id must reject CXSNAP35 so CortexEngine triggers rebuild"
    );

    let legacy_v36_path = tmp.path().join("legacy_v36.bin");
    write_framed_legacy_snapshot(&legacy_v36_path, SNAPSHOT_MAGIC_V36, &mac_key, &raw_v38[48..]);
    let v36_err = read_verified_snapshot(&legacy_v36_path, &mac_key, embedder.model_id())
        .err()
        .expect("CXSNAP36 payload must be rejected");
    assert_eq!(v36_err.kind(), io::ErrorKind::InvalidData);
    assert!(
        read_verified_snapshot_model_id(&legacy_v36_path, &mac_key).is_err(),
        "read_verified_snapshot_model_id must reject CXSNAP36 so CortexEngine triggers rebuild"
    );

    let legacy_v37_path = tmp.path().join("legacy_v37.bin");
    write_framed_legacy_snapshot(&legacy_v37_path, SNAPSHOT_MAGIC_V37, &mac_key, &raw_v38[48..]);
    let v37_err = read_verified_snapshot(&legacy_v37_path, &mac_key, embedder.model_id())
        .err()
        .expect("CXSNAP37 payload must be rejected");
    assert_eq!(v37_err.kind(), io::ErrorKind::InvalidData);
    assert!(
        read_verified_snapshot_model_id(&legacy_v37_path, &mac_key).is_err(),
        "read_verified_snapshot_model_id must reject CXSNAP37 so CortexEngine triggers rebuild"
    );

    // Direct `recover_rcu_index_from_wal` must fall back cleanly to SQLite with full edge namespaces.
    {
        let pool = cortex_core::SqlitePool::open_cortex(&db_path, 2).expect("open sqlite pool");
        let conn = pool.acquire().expect("conn");
        let recovered = recover_rcu_index_from_wal(
            &conn,
            &embedder,
            Some(&legacy_v37_path),
            Some(&mac_key),
        )
        .expect("recover_rcu_index_from_wal must rebuild cleanly from SQLite on CXSNAP37");
        let rec_snap = recovered.load_snapshot();
        assert_eq!(rec_snap.active_node_count(), 4);
        assert_eq!(
            rec_snap
                .edges_by_id
                .get("EDGE-SNAP-A-1")
                .map(|e| e.namespace.as_str()),
            Some("ws:repo-a")
        );
        assert!(
            expand_2hop_neighbors(
                &rec_snap,
                &["ADR-0009".to_string()],
                "ws:repo-b",
                "cloud_llm",
                MAX_GRAPH_DEGREE,
            )
            .is_empty()
        );
    }

    // 4. End-to-end `CortexEngine::open` with a legacy `CXSNAP37` `snapshot.bin` must rebuild
    //    deterministically from SQLite AND upgrade `snapshot.bin` on disk to `CXSNAP38`!
    write_framed_legacy_snapshot(&snap_path, SNAPSHOT_MAGIC_V37, &mac_key, &raw_v38[48..]);
    assert_eq!(&fs::read(&snap_path).unwrap()[..8], SNAPSHOT_MAGIC_V37);

    let upgraded = CortexEngine::open(&db_path, None, Some(&snap_path), Some(&key_path), 2)
        .expect("CortexEngine::open must cleanly upgrade legacy CXSNAP37 snapshot");
    assert_eq!(
        &fs::read(&snap_path).unwrap()[..8],
        SNAPSHOT_MAGIC_V38,
        "CortexEngine::open must atomically rewrite rejected CXSNAP37 snapshot as CXSNAP38"
    );
    let up_snap = upgraded.rcu().load_snapshot();
    assert_eq!(
        up_snap
            .edges_by_id
            .get("EDGE-SNAP-A-1")
            .map(|e| e.namespace.as_str()),
        Some("ws:repo-a")
    );
    assert!(
        expand_2hop_neighbors(
            &up_snap,
            &["ADR-0009".to_string()],
            "ws:repo-b",
            "cloud_llm",
            MAX_GRAPH_DEGREE,
        )
        .is_empty()
    );

    // 5. Verify post-snapshot WAL replay of an edge added in `ws:repo-b` preserves `ws:repo-b` namespace.
    let wal_snap_path = tmp.path().join("wal_base.bin");
    write_verified_snapshot(&wal_snap_path, &mac_key, &up_snap).expect("write wal base");
    {
        let conn = upgraded.cortex_pool().acquire().expect("conn");
        insert_edge_for_namespace(
            &conn,
            "ws:repo-b",
            &NewEdge {
                edge_id: "EDGE-WAL-B-1".to_string(),
                src_uid: "ADR-0009".to_string(),
                dst_uid: "ADR-0002".to_string(),
                relation: EdgeRelation::GovernedBy,
                weight: 0.8,
                stage_status: StageStatus::Active,
                valid_from: "2026-12-01T10:05:00Z".to_string(),
                updated_at: "2026-12-01T10:05:00Z".to_string(),
            },
        )
        .expect("insert post-snapshot edge in ws:repo-b");

        let replayed = recover_rcu_index_from_wal(
            &conn,
            &embedder,
            Some(&wal_snap_path),
            Some(&mac_key),
        )
        .expect("recover + WAL edge replay");
        let rep_snap = replayed.load_snapshot();
        assert_eq!(
            rep_snap
                .edges_by_id
                .get("EDGE-SNAP-A-1")
                .map(|e| e.namespace.as_str()),
            Some("ws:repo-a")
        );
        assert_eq!(
            rep_snap
                .edges_by_id
                .get("EDGE-WAL-B-1")
                .map(|e| e.namespace.as_str()),
            Some("ws:repo-b")
        );
    }
}

#[test]
fn cxsnap37_to_cxsnap38_upgrade_rebuilds_decision_vectors_with_zero_shadow_purge() {
    let tmp = TempDirGuard::new("cxsnap38_shadow_preserve");
    let db_path = tmp.path().join("cortex.sqlite");
    let snap_path = tmp.path().join("snapshot.bin");
    let key_path = tmp.path().join("snapshot.key");
    let ns = "ws:cxsnap38-upgrade";

    let decision_title = "Session Token Custody Boundary";
    let decision_body = concat!(
        "- **Scope boundary:** Does NOT govern unrelated Redis caching or GraphQL gateways.\n\n",
        "## Context\n",
        "Legacy CLI wrappers stored tokens in unencrypted temp files across workspace builds.\n\n",
        "## Decision\n",
        "### 1. Ephemeral Custody\n",
        "All daemon authentication secrets must live in 0600 files opened with O_NOFOLLOW.\n\n",
        "### 2. Zero-TTL Rotation\n",
        "Rotate per-process session nonces whenever the daemon restarts.\n\n",
        "## Steelman Coverage\n",
        "- Addressed: symlink substitution during restart.\n",
    );
    let rule_title = "Always use parameterized queries";
    let rule_body = "## Context\nNever interpolate untrusted SQL parameters.\n## Decision\nUse rusqlite::params! everywhere.";

    {
        let engine = CortexEngine::open(&db_path, None, Some(&snap_path), Some(&key_path), 2)
            .expect("open engine");
        let att = ApprovalAttestation::TestSynthetic {
            reviewer_id: "HITL-CXSNAP38".to_string(),
        };
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "ADR-9838".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Decision,
                    title: decision_title.to_string(),
                    body: decision_body.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-12-26T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-26T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert structured decision");
        engine
            .insert_node_attested(
                &NewNode {
                    uid: "RULE-9838".to_string(),
                    namespace: ns.to_string(),
                    node_type: NodeType::Rule,
                    title: rule_title.to_string(),
                    body: rule_body.to_string(),
                    reversibility: Reversibility::TwoWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::LocalOnly),
                    model_id: None,
                    valid_from: "2026-12-26T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-12-26T00:00:00Z".to_string(),
                },
                &att,
            )
            .expect("insert standing rule");

        // Seed a Tier-2 `shadow_rule_candidates` row that MUST survive CXSNAP37 -> CXSNAP38 intact.
        let conn = engine.cortex_pool().acquire().expect("conn");
        conn.execute(
            "INSERT INTO shadow_rule_candidates (
                candidate_id, namespace, dedup_hash, text, decision_score, embedding_q8,
                first_session_id, last_session_id, hit_count, promoted_mutation_id,
                created_at, updated_at, expires_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10, ?11, ?12)",
            rusqlite::params![
                "SHAD-KEEP-38",
                ns,
                "dedup-keep-38",
                "Never use unwrap in daemon IPC parsers.",
                0.88_f64,
                vec![0u8; 384],
                "sess-keep-1",
                "sess-keep-1",
                1_i64,
                "2026-12-26T00:00:00Z",
                "2026-12-26T00:00:00Z",
                "2027-01-26T00:00:00Z",
            ],
        )
        .expect("seed shadow_rule_candidates");
        drop(conn);

        engine.compact().expect("compact");
        engine.persist_snapshot().expect("persist CXSNAP38");
    }

    // Rewrite `snapshot.bin` on disk as a validly MAC-authenticated legacy `CXSNAP37` frame.
    let raw_v38 = fs::read(&snap_path).expect("read v38");
    assert_eq!(&raw_v38[..8], SNAPSHOT_MAGIC_V38);
    let mac_key = load_or_create_snapshot_key(&key_path).expect("load mac key");
    write_framed_legacy_snapshot(&snap_path, SNAPSHOT_MAGIC_V37, &mac_key, &raw_v38[48..]);
    assert_eq!(&fs::read(&snap_path).unwrap()[..8], SNAPSHOT_MAGIC_V37);

    // Reopen: must deterministically rebuild from SQLite, rewrite as CXSNAP38, preserve 100% of
    // `shadow_rule_candidates`, and produce Decision-first vectors for Decision nodes only.
    let reopened = CortexEngine::open(&db_path, None, Some(&snap_path), Some(&key_path), 2)
        .expect("upgrade CXSNAP37 -> CXSNAP38");
    assert_eq!(
        &fs::read(&snap_path).unwrap()[..8],
        SNAPSHOT_MAGIC_V38,
        "CXSNAP37 snapshot must upgrade atomically to CXSNAP38"
    );
    assert_eq!(
        reopened.shadow_buffer_purged_on_model_change(),
        0,
        "CXSNAP37 -> CXSNAP38 rebuild must purge 0 shadow_rule_candidates rows"
    );
    {
        let conn = reopened.cortex_pool().acquire().expect("conn");
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM shadow_rule_candidates WHERE candidate_id = 'SHAD-KEEP-38'",
                [],
                |r| r.get(0),
            )
            .expect("count shadow rows");
        assert_eq!(count, 1, "seeded shadow_rule_candidates row must survive intact");
    }

    let embedder = DeterministicEmbedder::default();
    let expected_decision_vec =
        embed_node_passage(&embedder, NodeType::Decision, decision_title, decision_body);
    let raw_decision_vec = embedder.embed_passage(decision_title, decision_body);
    assert_ne!(
        expected_decision_vec, raw_decision_vec,
        "structured Decision passage must differ from raw unfiltered body embedding"
    );
    let expected_rule_vec = embedder.embed_passage(rule_title, rule_body);

    let snap = reopened.rcu().load_snapshot();
    let dec_idx = snap
        .nodes
        .iter()
        .position(|n| n.uid == "ADR-9838")
        .expect("ADR-9838 indexed");
    let rule_idx = snap
        .nodes
        .iter()
        .position(|n| n.uid == "RULE-9838")
        .expect("RULE-9838 indexed");
    let dim = snap.dim;
    let stored_dec_vec = &snap.vectors[dec_idx * dim..(dec_idx + 1) * dim];
    let stored_rule_vec = &snap.vectors[rule_idx * dim..(rule_idx + 1) * dim];
    assert_eq!(
        stored_dec_vec,
        expected_decision_vec.as_slice(),
        "rebuilt CXSNAP38 snapshot must store Decision-first vector for NodeType::Decision"
    );
    assert_eq!(
        stored_rule_vec,
        expected_rule_vec.as_slice(),
        "rebuilt CXSNAP38 snapshot must keep non-Decision vectors unchanged"
    );
}
