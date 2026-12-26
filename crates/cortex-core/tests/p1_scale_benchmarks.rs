use cortex_core::ci_ast_diff::{
    ExtractedAstFunction, MAX_BIPARTITE_DIM, Tier1AstDiffConfig, match_renamed_functions_bipartite,
};
use cortex_core::db::{
    EventsStore, GovernanceEventRecord, SqlitePool, get_node_by_uid, run_cortex_gc,
};
use cortex_core::rcu::{
    ActiveSnapshot, DeltaOverlay, IVF_ACTIVATION_THRESHOLD, IndexedNode, IvfIndex, RcuIndex,
    search_ivf_cosine_top_k_with_floor,
};
use cortex_core::schema::{
    EdgeRecord, EdgeRelation, EpistemicStatus, NewNode, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use cortex_core::scip_assertion::{
    ScipAssertionViolationKind, ScipCallGraph, ScipEntrypointSelector, ScipPathAssertionRule,
    ScipSymbolSelector, evaluate_scip_assertions_diff_with_changed_files,
    evaluate_scip_assertions_single_graph,
};
use cortex_core::scip_ingest::{
    SCIP_ROLE_DEFINITION, ScipExplicitRelationship, ScipParsedDocument, ScipParsedIndex,
    ScipParsedOccurrence, ScipParsedSymbol,
};
use cortex_core::tensor::l2_normalize_in_place;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;
use std::time::Instant;

fn make_indexed_node(rowid_id: i64, uid: &str, sensitivity: Sensitivity) -> IndexedNode {
    IndexedNode {
        rowid_id,
        uid: uid.to_string(),
        namespace: "ns-scale".to_string(),
        node_type: NodeType::Rule,
        title: format!("Rule {uid}"),
        body: format!("Body for {uid}"),
        reversibility: Reversibility::TwoWayDoor,
        epistemic_status: EpistemicStatus::HumanVerified,
        stage_status: StageStatus::Active,
        sensitivity,
        model_id: "test-model".to_string(),
        wal_seq: rowid_id as u64,
        valid_from: "2026-11-19T00:00:00Z".to_string(),
        review_horizon_days: 180,
    }
}

fn deterministic_unit_vec(seed: u64, dim: usize) -> Vec<f32> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"p1-scale-vec:");
    hasher.update(&seed.to_le_bytes());
    let mut reader = hasher.finalize_xof();
    let mut raw = vec![0u8; dim * 4];
    reader.fill(&mut raw);
    let mut v: Vec<f32> = raw
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&b| {
            let bits = u32::from_le_bytes(b);
            ((bits as f64) / (u32::MAX as f64) * 2.0 - 1.0) as f32
        })
        .collect();
    l2_normalize_in_place(&mut v);
    v
}

#[test]
fn p1_ivf_matches_exact_cosine_and_zero_deprecated_leakage() {
    let dim = 64usize;
    let n = 512usize;
    let mut entries = Vec::with_capacity(n);
    for i in 0..n {
        let sens = if i % 10 == 0 {
            Sensitivity::LocalOnly
        } else {
            Sensitivity::Shareable
        };
        let node = make_indexed_node((i + 1) as i64, &format!("NODE-{i:04}"), sens);
        let mut vec = deterministic_unit_vec(i as u64 + 1, dim);
        // Create 8 distinct semantic clusters around basis directions so k-means++ forms crisp buckets.
        let cluster = i % 8;
        vec[cluster] += 2.5;
        l2_normalize_in_place(&mut vec);
        entries.push((node, vec));
    }

    let mut snap = ActiveSnapshot::build(
        1,
        n as u64,
        "test-model".to_string(),
        dim,
        entries,
        Vec::new(),
        Arc::new(DeltaOverlay::new()),
    );
    assert!(
        snap.ivf.is_none(),
        "snapshots below IVF_ACTIVATION_THRESHOLD ({IVF_ACTIVATION_THRESHOLD}) must stay exact"
    );

    let ivf_a = IvfIndex::build_with_params(&snap.vectors, dim, snap.nodes.len(), 16, 8, 8);
    let ivf_b = IvfIndex::build_with_params(&snap.vectors, dim, snap.nodes.len(), 16, 8, 8);
    assert_eq!(
        ivf_a.centroids, ivf_b.centroids,
        "BLAKE3-seeded spherical k-means++ must be 100% deterministic"
    );
    assert_eq!(ivf_a.postings, ivf_b.postings);

    let query = snap.vectors[3 * dim..4 * dim].to_vec(); // NODE-0003 (Shareable)

    // Full-probe IVF must match exact scan identically (both UIDs and scores).
    let exact_top = snap.search_cosine_top_k_with_floor(&query, "ns-scale", "cloud_llm", 10, -1.0);
    let ivf_full = search_ivf_cosine_top_k_with_floor(
        &snap,
        &ivf_a,
        &query,
        "ns-scale",
        "cloud_llm",
        10,
        -1.0,
        Some(ivf_a.n_clusters),
    );
    assert_eq!(exact_top.len(), 10);
    assert_eq!(exact_top.len(), ivf_full.len());
    for ((en, es), (in_, is_)) in exact_top.iter().zip(ivf_full.iter()) {
        assert_eq!(en.uid, in_.uid);
        assert!((es - is_).abs() < 1e-6);
    }

    // Egress isolation: `local_only` NODE-0000 is excluded under `cloud_llm` and included under `strictly_local`.
    let q_local = snap.vectors[0..dim].to_vec();
    let cloud_hits = search_ivf_cosine_top_k_with_floor(
        &snap,
        &ivf_a,
        &q_local,
        "ns-scale",
        "cloud_llm",
        5,
        -1.0,
        Some(8),
    );
    assert!(cloud_hits.iter().all(|(node, _)| node.uid != "NODE-0000"));
    let local_hits = search_ivf_cosine_top_k_with_floor(
        &snap,
        &ivf_a,
        &q_local,
        "ns-scale",
        "strictly_local",
        5,
        -1.0,
        Some(8),
    );
    assert_eq!(local_hits[0].0.uid, "NODE-0000");

    // Attach IVF onto snapshot and verify automatic dispatch + zero deprecated leakage + exact delta scan.
    snap.ivf = Some(Arc::new(ivf_a));
    assert!(snap.deactivate_uid("NODE-0003"));
    let after_tombstone =
        snap.search_cosine_top_k_with_floor(&query, "ns-scale", "cloud_llm", 10, -1.0);
    assert!(
        after_tombstone.iter().all(|(node, _)| node.uid != "NODE-0003"),
        "Deprecated-Leakage MUST be 0.00 under IVF search"
    );

    // Insert a live node into DeltaOverlay matching `query` -> must be top-1 immediately.
    let delta_node = make_indexed_node(9999, "DELTA-EXACT-01", Sensitivity::Shareable);
    snap.delta
        .insert(delta_node, query.clone())
        .expect("insert into delta");
    let with_delta =
        snap.search_cosine_top_k_with_floor(&query, "ns-scale", "cloud_llm", 5, -1.0);
    assert_eq!(with_delta[0].0.uid, "DELTA-EXACT-01");

    // Verify `RcuIndex::advance_wal_seq` and `apply_edge_mutation` use Arc::clone (zero vector copy).
    let rcu = RcuIndex::new("test-model");
    rcu.snapshot().store(Arc::new(snap));
    let before = rcu.load_snapshot();
    rcu.advance_wal_seq(5_000);
    let after_wal = rcu.load_snapshot();
    assert_eq!(after_wal.last_wal_seq, 5_000);
    assert!(Arc::ptr_eq(&before.vectors, &after_wal.vectors));
    assert!(Arc::ptr_eq(&before.nodes, &after_wal.nodes));

    rcu.apply_edge_mutation(&EdgeRecord {
        edge_id: "E-1".to_string(),
        namespace: "ns-scale".to_string(),
        src_uid: "NODE-0001".to_string(),
        dst_uid: "NODE-0002".to_string(),
        relation: EdgeRelation::DependsOn,
        weight: 1.0,
        stage_status: StageStatus::Active,
        rev_seq: 1,
        wal_seq: 5_001,
        valid_from: "2026-11-19T00:00:00Z".to_string(),
        valid_until: None,
        change_reason: None,
        updated_at: "2026-11-19T00:00:00Z".to_string(),
    });
    let after_edge = rcu.load_snapshot();
    assert_eq!(after_edge.last_wal_seq, 5_001);
    assert!(Arc::ptr_eq(&before.vectors, &after_edge.vectors));
    assert!(Arc::ptr_eq(&before.nodes, &after_edge.nodes));
}

#[test]
fn p1_scip_multi_shard_merge_and_single_graph_eval() {
    let shard_routes = ScipParsedIndex {
        documents: vec![
            ScipParsedDocument {
                relative_path: "src/routes/admin.ts".to_string(),
                language: "typescript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "src/routes/admin.ts::deleteTenant()".to_string(),
                    kind: "Function".to_string(),
                    display_name: "deleteTenant".to_string(),
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    symbol: "src/routes/admin.ts::deleteTenant()".to_string(),
                    range: vec![4, 0, 12],
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    enclosing_range: vec![4, 0, 14, 1],
                }],
                relationships: vec![ScipExplicitRelationship {
                    src_symbol: "src/routes/admin.ts::deleteTenant()".to_string(),
                    dst_file_path: None,
                    dst_symbol: "src/db/sql.ts::rawSqlQuery()".to_string(),
                    rel_kind: "CALLS".to_string(),
                }],
            },
            ScipParsedDocument {
                relative_path: "src/routes/billing.ts".to_string(),
                language: "typescript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "src/routes/billing.ts::getInvoice()".to_string(),
                    kind: "Function".to_string(),
                    display_name: "getInvoice".to_string(),
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    symbol: "src/routes/billing.ts::getInvoice()".to_string(),
                    range: vec![8, 0, 10],
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    enclosing_range: vec![8, 0, 16, 1],
                }],
                relationships: vec![ScipExplicitRelationship {
                    src_symbol: "src/routes/billing.ts::getInvoice()".to_string(),
                    dst_file_path: None,
                    dst_symbol: "src/auth/guard.ts::requireAuth()".to_string(),
                    rel_kind: "CALLS".to_string(),
                }],
            },
        ],
        ..Default::default()
    };

    let shard_services = ScipParsedIndex {
        documents: vec![
            ScipParsedDocument {
                relative_path: "src/db/sql.ts".to_string(),
                language: "typescript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "src/db/sql.ts::rawSqlQuery()".to_string(),
                    kind: "Function".to_string(),
                    display_name: "rawSqlQuery".to_string(),
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    symbol: "src/db/sql.ts::rawSqlQuery()".to_string(),
                    range: vec![1, 0, 11],
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    enclosing_range: vec![1, 0, 6, 1],
                }],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "src/auth/guard.ts".to_string(),
                language: "typescript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "src/auth/guard.ts::requireAuth()".to_string(),
                    kind: "Function".to_string(),
                    display_name: "requireAuth".to_string(),
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    symbol: "src/auth/guard.ts::requireAuth()".to_string(),
                    range: vec![1, 0, 11],
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    enclosing_range: vec![1, 0, 6, 1],
                }],
                relationships: Vec::new(),
            },
        ],
        ..Default::default()
    };

    // Unified 2-pass multi-shard build AND incremental `merge_parsed_index` must agree.
    let unified = ScipCallGraph::from_parsed_indices(&[shard_routes.clone(), shard_services.clone()]);
    let mut incremental = ScipCallGraph::from_parsed_index(&shard_routes);
    incremental.merge_parsed_index(&shard_services);

    let rules = vec![ScipPathAssertionRule {
        id: "P1-SCIP-NO-RAW-SQL".to_string(),
        rule_type: "scip_path_assertion".to_string(),
        severity: "block".to_string(),
        message: None,
        entrypoints: vec![ScipEntrypointSelector {
            file_glob: "src/routes/*.ts".to_string(),
            pattern: None,
            symbol_glob: None,
        }],
        must_reach_any: vec![ScipSymbolSelector {
            symbol_glob: "*::requireAuth(*)".to_string(),
        }],
        must_not_reach: vec![ScipSymbolSelector {
            symbol_glob: "*::rawSqlQuery(*)".to_string(),
        }],
        follow_implementations: true,
        max_hops: 5,
        edge_kinds: Vec::new(),
        enforces: Vec::new(),
    }];

    let empty_sources = BTreeMap::new();
    let v_unified = evaluate_scip_assertions_single_graph(&rules, &unified, &empty_sources);
    let v_incr = evaluate_scip_assertions_single_graph(&rules, &incremental, &empty_sources);
    assert_eq!(v_unified.len(), 2, "missing guard + forbidden sink on deleteTenant");
    assert_eq!(v_incr.len(), 2);
    assert!(v_unified
        .iter()
        .any(|v| v.kind == ScipAssertionViolationKind::ReachedForbiddenSink));

    // Diff-cone pruning when only `src/db/sql.ts` changed: must evaluate `admin.ts` (caller) and skip `billing.ts`!
    let mut changed = BTreeSet::new();
    changed.insert("src/db/sql.ts".to_string());
    let scoped = evaluate_scip_assertions_diff_with_changed_files(
        &rules,
        None,
        &unified,
        &empty_sources,
        &empty_sources,
        Some(&changed),
    );
    assert_eq!(
        scoped.entrypoints_checked, 1,
        "reverse diff-cone must skip untouched billing.ts entrypoint"
    );
    assert_eq!(scoped.head_violations.len(), 2);
    assert!(scoped
        .head_violations
        .iter()
        .all(|v| v.entrypoint_file == "src/routes/admin.ts"));

    let full = evaluate_scip_assertions_diff_with_changed_files(
        &rules,
        None,
        &unified,
        &empty_sources,
        &empty_sources,
        None,
    );
    assert_eq!(full.entrypoints_checked, 2);
}

fn make_synthetic_ast_fn(
    file: &str,
    sym: &str,
    bucket: usize,
    extra_tok: Option<&str>,
) -> ExtractedAstFunction {
    let mut tokens: Vec<String> = (0..32)
        .map(|k| format!("tok_{bucket}_{k}"))
        .collect();
    if let Some(t) = extra_tok {
        tokens.push(t.to_string());
    }
    ExtractedAstFunction {
        file_path: file.to_string(),
        symbol_name: sym.to_string(),
        start_line: 1,
        end_line: 30,
        ast_nodes: 24,
        normalized_tokens: tokens,
        taint_and_sink_classes: BTreeSet::new(),
    }
}

#[test]
fn p1_kuhn_munkres_max_bipartite_dim_cap() {
    assert_eq!(MAX_BIPARTITE_DIM, 1024);
    let total = MAX_BIPARTITE_DIM + 96; // 1120 > 1024
    let mut base_fns = Vec::with_capacity(total);
    let mut head_fns = Vec::with_capacity(total);

    // 1050 low-overlap (below 0.80) distractors + 70 high-Jaccard renames at the tail!
    for i in 0..total {
        if i < total - 70 {
            // Distinct buckets so Jaccard == 0.0 (filtered out before Hungarian)
            base_fns.push(make_synthetic_ast_fn(
                &format!("src/base_{i:04}.ts"),
                &format!("base_only_{i}"),
                i * 2,
                None,
            ));
            head_fns.push(make_synthetic_ast_fn(
                &format!("src/head_{i:04}.ts"),
                &format!("head_only_{i}"),
                i * 2 + 1,
                None,
            ));
        } else {
            let shared_bucket = 100_000 + i;
            let base_file = format!("src/mod_{i:04}.ts");
            let head_file = if i == total - 1 {
                "src/moved_target.ts".to_string()
            } else {
                base_file.clone()
            };
            base_fns.push(make_synthetic_ast_fn(
                &base_file,
                &format!("old_fn_{i}"),
                shared_bucket,
                None,
            ));
            head_fns.push(make_synthetic_ast_fn(
                &head_file,
                &format!("new_fn_{i}"),
                shared_bucket,
                Some("minor_edit"),
            ));
        }
    }

    let cfg = Tier1AstDiffConfig::default();
    let (pairs_1, moved_1) = match_renamed_functions_bipartite(&base_fns, &head_fns, &cfg);
    let (pairs_2, moved_2) = match_renamed_functions_bipartite(&base_fns, &head_fns, &cfg);

    assert_eq!(pairs_1, pairs_2, "capped matcher must be deterministic");
    assert_eq!(moved_1, moved_2);
    assert_eq!(pairs_1.len(), 70);
    assert!(pairs_1.len() <= MAX_BIPARTITE_DIM);
    assert_eq!(moved_1.len(), 1, "cross-file >=0.95 moved symbol detected");
    assert_eq!(moved_1[0].head_file, "src/moved_target.ts");
}

#[test]
fn p1_readonly_pool_rejects_writes_and_gc_optimizes_fts() {
    let dir = std::env::temp_dir().join(format!("cx_p1_db_maint_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");

    let cortex_path = dir.join("cortex.sqlite");
    let events_path = dir.join("events.sqlite");

    let rw_pool = SqlitePool::open_cortex(&cortex_path, 4).expect("open rw pool");
    {
        let mut conn = rw_pool.acquire().expect("acquire rw");
        let batch = vec![
            NewNode {
                uid: "BATCH-01".to_string(),
                namespace: "ns-maint".to_string(),
                node_type: NodeType::Decision,
                title: "Immediate Transaction Batching".to_string(),
                body: "Batch node inserts inside BEGIN IMMEDIATE transactions.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-19T00:00:00Z".to_string(),
                origin_trace_id: None,
                review_horizon_days: Some(180),
                created_at: "2026-11-19T00:00:00Z".to_string(),
            },
            NewNode {
                uid: "BATCH-02-SUB".to_string(),
                namespace: "ns-maint".to_string(),
                node_type: NodeType::Rule,
                title: "Subagent Quarantine Check".to_string(),
                body: "Subagent batch node must remain PROVISIONAL and local_only.".to_string(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                stage_status: StageStatus::Active,
                sensitivity: Some(Sensitivity::Shareable),
                model_id: None,
                valid_from: "2026-11-19T00:00:00Z".to_string(),
                origin_trace_id: Some("trace-sub-99".to_string()),
                review_horizon_days: Some(90),
                created_at: "2026-11-19T00:00:00Z".to_string(),
            },
        ];
        let records = cortex_core::batch_insert_nodes_immediate_attested(
            &mut conn,
            &batch,
            &cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "bench-test".to_string(),
            },
        )
        .expect("batch insert");
        assert_eq!(records.len(), 2);
        assert!(records[1].wal_seq > records[0].wal_seq);
        assert_eq!(records[1].epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(records[1].sensitivity, Sensitivity::LocalOnly);
    }

    // Read-only pool must allow reads and strictly reject any write attempt.
    let ro_pool = SqlitePool::open_cortex_readonly(&cortex_path, 4).expect("open readonly pool");
    {
        let ro_conn = ro_pool.acquire().expect("acquire ro");
        let found = get_node_by_uid(&ro_conn, "BATCH-01")
            .expect("read query")
            .expect("node exists");
        assert_eq!(found.title, "Immediate Transaction Batching");

        let write_attempt = ro_conn.execute(
            "UPDATE nodes SET title = 'tampered' WHERE uid = 'BATCH-01'",
            [],
        );
        assert!(
            write_attempt.is_err(),
            "read-only pool must reject SQL write statements"
        );
    }
    drop(ro_pool);
    drop(rw_pool);

    // Seed events.sqlite with one expired (2020) and one future (2099) record.
    {
        let ev_store = EventsStore::open(&events_path).expect("open events");
        ev_store
            .record_governance_event(&GovernanceEventRecord {
                event_id: "EV-OLD-1".to_string(),
                namespace: "ns-maint".to_string(),
                harness: "cli".to_string(),
                event_kind: "gc_test".to_string(),
                decision: "allow".to_string(),
                exit_code: 0,
                rule_or_uid: None,
                detail_json: "{}".to_string(),
                created_at: "2020-01-01T00:00:00Z".to_string(),
            })
            .expect("insert old ev");
        ev_store
            .record_governance_event(&GovernanceEventRecord {
                event_id: "EV-KEEP-1".to_string(),
                namespace: "ns-maint".to_string(),
                harness: "cli".to_string(),
                event_kind: "gc_test".to_string(),
                decision: "allow".to_string(),
                exit_code: 0,
                rule_or_uid: None,
                detail_json: "{}".to_string(),
                created_at: "2099-01-01T00:00:00Z".to_string(),
            })
            .expect("insert keep ev");
    }

    let report =
        run_cortex_gc(&cortex_path, Some(&events_path), 90).expect("run_cortex_gc succeeds");
    assert_eq!(report.retention_days, 90);
    assert_eq!(report.events_pruned, 1);
    assert!(report.events_vacuumed);
    assert!(report.events_wal_checkpointed);
    assert!(report.cortex_fts_optimized);
    assert!(report.cortex_wal_checkpointed);
    assert!(report.cortex_vacuumed);

    // Confirm FTS5 remains healthy after optimize + checkpoint + incremental_vacuum.
    let verify_pool = SqlitePool::open_cortex_readonly(&cortex_path, 2).expect("reopen ro");
    let vconn = verify_pool.acquire().expect("acquire verify");
    let fts_hits: i64 = vconn
        .query_row(
            "SELECT COUNT(*) FROM nodes_fts WHERE nodes_fts MATCH 'Batching'",
            [],
            |r| r.get(0),
        )
        .expect("fts query");
    assert_eq!(fts_hits, 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[ignore = "nightly-scale"]
fn bench_01_ivf_50k_build_and_recall_latency() {
    let dim = 64usize;
    let n = IVF_ACTIVATION_THRESHOLD;
    let entries: Vec<(IndexedNode, Vec<f32>)> = (0..n)
        .map(|i| {
            let node = make_indexed_node((i + 1) as i64, &format!("N-{i:06}"), Sensitivity::Shareable);
            let vec = deterministic_unit_vec(i as u64 + 1, dim);
            (node, vec)
        })
        .collect();

    let t0 = Instant::now();
    let snap = ActiveSnapshot::build(
        1,
        n as u64,
        "bench-model".to_string(),
        dim,
        entries,
        Vec::new(),
        Arc::new(DeltaOverlay::new()),
    );
    let build_ms = t0.elapsed().as_millis();
    assert!(snap.ivf.is_some(), "50k snapshot must auto-build IVF");

    let q = deterministic_unit_vec(42, dim);
    let t1 = Instant::now();
    let hits = snap.search_cosine_top_k(&q, "ns-scale", "cloud_llm", 10);
    let query_us = t1.elapsed().as_micros();
    assert_eq!(hits.len(), 10);
    eprintln!("bench_01: 50k IVF build={build_ms}ms query={query_us}us");
}

#[test]
#[ignore = "nightly-scale"]
fn bench_02_rcu_arc_clone_edge_mutation_and_wal_advance() {
    let dim = 64usize;
    let n = 10_000usize;
    let entries: Vec<(IndexedNode, Vec<f32>)> = (0..n)
        .map(|i| {
            (
                make_indexed_node((i + 1) as i64, &format!("N-{i:05}"), Sensitivity::Shareable),
                deterministic_unit_vec(i as u64 + 1, dim),
            )
        })
        .collect();
    let snap = ActiveSnapshot::build(
        1,
        n as u64,
        "bench-model".to_string(),
        dim,
        entries,
        Vec::new(),
        Arc::new(DeltaOverlay::new()),
    );
    let rcu = RcuIndex::new("bench-model");
    rcu.snapshot().store(Arc::new(snap));
    let before = rcu.load_snapshot();

    let t0 = Instant::now();
    for step in 1..=500u64 {
        rcu.advance_wal_seq(n as u64 + step);
    }
    let elapsed_ms = t0.elapsed().as_millis();
    let after = rcu.load_snapshot();
    assert!(Arc::ptr_eq(&before.vectors, &after.vectors));
    eprintln!("bench_02: 500 advance_wal_seq on 10k snap = {elapsed_ms}ms");
}

#[test]
#[ignore = "nightly-scale"]
fn bench_03_scip_multi_shard_reverse_cone_scale() {
    let mut shards = Vec::new();
    for s in 0..10usize {
        let mut docs = Vec::new();
        for f in 0..200usize {
            let fp = format!("src/routes/s{s}_f{f}.ts");
            let sym = format!("{fp}::handler()");
            docs.push(ScipParsedDocument {
                relative_path: fp,
                language: "typescript".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: sym.clone(),
                    kind: "Function".to_string(),
                    display_name: "handler".to_string(),
                    ..Default::default()
                }],
                occurrences: Vec::new(),
                relationships: vec![ScipExplicitRelationship {
                    src_symbol: sym,
                    dst_file_path: Some(format!("src/services/svc_{s}.ts")),
                    dst_symbol: format!("src/services/svc_{s}.ts::check()"),
                    rel_kind: "CALLS".to_string(),
                }],
            });
        }
        shards.push(ScipParsedIndex {
            documents: docs,
            ..Default::default()
        });
    }
    let graph = ScipCallGraph::from_parsed_indices(&shards);
    let rules = vec![ScipPathAssertionRule {
        id: "BENCH-SCIP".to_string(),
        rule_type: "scip_path_assertion".to_string(),
        severity: "block".to_string(),
        message: None,
        entrypoints: vec![ScipEntrypointSelector {
            file_glob: "src/routes/*.ts".to_string(),
            pattern: None,
            symbol_glob: None,
        }],
        must_reach_any: vec![ScipSymbolSelector {
            symbol_glob: "*::check(*)".to_string(),
        }],
        must_not_reach: Vec::new(),
        follow_implementations: true,
        max_hops: 5,
        edge_kinds: Vec::new(),
        enforces: Vec::new(),
    }];
    let empty = BTreeMap::new();
    let mut changed = BTreeSet::new();
    changed.insert("src/services/svc_0.ts".to_string());
    let t0 = Instant::now();
    let report = evaluate_scip_assertions_diff_with_changed_files(
        &rules,
        None,
        &graph,
        &empty,
        &empty,
        Some(&changed),
    );
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(report.entrypoints_checked, 200);
    eprintln!("bench_03: 2000-file SCIP reverse-cone eval = {elapsed_ms}ms");
}

#[test]
#[ignore = "nightly-scale"]
fn bench_04_kuhn_munkres_1500x1500_capped_latency() {
    let n = 1500usize;
    let base: Vec<ExtractedAstFunction> = (0..n)
        .map(|i| make_synthetic_ast_fn(&format!("src/f_{i}.ts"), &format!("b_{i}"), i, None))
        .collect();
    let head: Vec<ExtractedAstFunction> = (0..n)
        .map(|i| {
            make_synthetic_ast_fn(
                &format!("src/f_{i}.ts"),
                &format!("h_{i}"),
                i,
                Some("delta"),
            )
        })
        .collect();
    let cfg = Tier1AstDiffConfig::default();
    let t0 = Instant::now();
    let (pairs, _) = match_renamed_functions_bipartite(&base, &head, &cfg);
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(pairs.len(), MAX_BIPARTITE_DIM);
    eprintln!("bench_04: 1500x1500 capped Hungarian = {elapsed_ms}ms");
}

#[test]
#[ignore = "nightly-scale"]
fn bench_05_sqlite_batch_insert_and_gc_maintenance() {
    let dir = std::env::temp_dir().join(format!("cx_p1_bench05_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    let cortex_path = dir.join("cortex.sqlite");
    let pool = SqlitePool::open_cortex(&cortex_path, 4).expect("open pool");
    let batch: Vec<NewNode> = (0..5_000usize)
        .map(|i| NewNode {
            uid: format!("B5-{i:05}"),
            namespace: "ns-b5".to_string(),
            node_type: NodeType::Rule,
            title: format!("Batch Rule {i}"),
            body: format!("Benchmark rule body {i} for SQLite batch insert."),
            reversibility: Reversibility::TwoWayDoor,
            epistemic_status: EpistemicStatus::HumanVerified,
            stage_status: StageStatus::Active,
            sensitivity: Some(Sensitivity::Shareable),
            model_id: None,
            valid_from: "2026-11-19T00:00:00Z".to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(180),
            created_at: "2026-11-19T00:00:00Z".to_string(),
        })
        .collect();
    let t0 = Instant::now();
    {
        let mut conn = pool.acquire().expect("acquire");
        let inserted = cortex_core::batch_insert_nodes_immediate_attested(
            &mut conn,
            &batch,
            &cortex_core::ApprovalAttestation::TestSynthetic {
                reviewer_id: "bench-test".to_string(),
            },
        )
        .expect("batch insert");
        assert_eq!(inserted.len(), 5_000);
    }
    drop(pool);
    let insert_ms = t0.elapsed().as_millis();

    let t1 = Instant::now();
    let report = run_cortex_gc(&cortex_path, None, 90).expect("gc");
    let gc_ms = t1.elapsed().as_millis();
    assert!(report.cortex_fts_optimized);
    eprintln!("bench_05: 5000 batch insert={insert_ms}ms gc={gc_ms}ms");
    let _ = fs::remove_dir_all(&dir);
}
