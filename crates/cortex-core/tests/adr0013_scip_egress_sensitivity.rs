//! `ADR-0013` & Track 1/2 SCIP Egress Sensitivity, Full-Snapshot Pruning, Secret-Path Clamping,
//! BM25 Definition-First Ranking, Additive Index & Socratic Anchor Truncation Integration Suite.
//!
//! Runs in its own isolated OS test process so `CODE_DB_WRITE_EPOCH` bumps never race with
//! `cortex_core::retrieval::tests` during parallel `cargo test --workspace`.

#![forbid(unsafe_code)]

use cortex_core::db::{SqlitePool, search_code_symbols, upsert_scip_symbol_for_namespace};
use cortex_core::exocortex::{SocraticExplainRequest, execute_socratic_explain};
use cortex_core::schema::ScipSymbol;
use cortex_core::scip_ingest::{
    SCIP_ROLE_DEFINITION, ScipExplicitRelationship, ScipParsedDocument, ScipParsedIndex,
    ScipParsedOccurrence, ScipParsedSymbol,
};
use cortex_core::{Constitution, CortexEngine, Sensitivity};
use rusqlite::{Connection, params};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cortex_adr0013_{prefix}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn write_scip_json(&self, filename: &str, idx: &ScipParsedIndex) -> PathBuf {
        let p = self.0.join(filename);
        fs::write(&p, serde_json::to_string(idx).expect("serialize scip json"))
            .expect("write scip json");
        p
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_doc(
    file_path: &str,
    symbol: &str,
    display_name: &str,
    rels: Vec<ScipExplicitRelationship>,
) -> ScipParsedDocument {
    ScipParsedDocument {
        relative_path: file_path.to_string(),
        language: "rust".to_string(),
        symbols: vec![ScipParsedSymbol {
            symbol: symbol.to_string(),
            kind: "Function".to_string(),
            display_name: display_name.to_string(),
            documentation: vec![format!("Doc for {display_name}")],
            ..Default::default()
        }],
        occurrences: vec![ScipParsedOccurrence {
            range: vec![1, 0, 10],
            enclosing_range: vec![1, 0, 12, 1],
            symbol: symbol.to_string(),
            symbol_roles: SCIP_ROLE_DEFINITION,
        }],
        relationships: rels,
    }
}

fn count_rows(conn: &Connection, sql: &str, ns: &str, file_path: &str) -> i64 {
    conn.query_row(sql, params![ns, file_path], |r| r.get(0))
        .expect("count query")
}

#[test]
fn prune_false_preserves_absent_files_and_prune_true_removes_symbols_fts_occ_rels() {
    let engine = CortexEngine::open_in_memory().expect("in-memory engine");
    let tmp = TempDirGuard::new("prune_vs_additive");

    let sym_a = "rust-analyzer cargo app 0.1.0 alpha_keep().";
    let sym_b = "rust-analyzer cargo app 0.1.0 beta_gone().";

    let snap_ab = tmp.write_scip_json(
        "snap_ab.json",
        &ScipParsedIndex {
            documents: vec![
                make_doc(
                    "src/a.rs",
                    sym_a,
                    "alpha_keep",
                    vec![ScipExplicitRelationship {
                        src_symbol: sym_a.to_string(),
                        dst_file_path: Some("src/b.rs".to_string()),
                        dst_symbol: sym_b.to_string(),
                        rel_kind: "CALLS".to_string(),
                    }],
                ),
                make_doc(
                    "src/b.rs",
                    sym_b,
                    "beta_gone",
                    vec![ScipExplicitRelationship {
                        src_symbol: sym_b.to_string(),
                        dst_file_path: Some("<external>".to_string()),
                        dst_symbol: "std::fmt::Display".to_string(),
                        rel_kind: "REFERENCES".to_string(),
                    }],
                ),
            ],
            ..Default::default()
        },
    );

    let snap_a_only = tmp.write_scip_json(
        "snap_a_only.json",
        &ScipParsedIndex {
            documents: vec![make_doc("src/a.rs", sym_a, "alpha_keep", vec![])],
            ..Default::default()
        },
    );

    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-app",
            Sensitivity::LocalOnly,
            &snap_ab,
            "sha-1",
            "2026-12-01T00:00:00Z",
            false,
        )
        .expect("initial ingest");

    // Additive / sharded ingest (`prune_absent_files = false`) MUST retain `src/b.rs`.
    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-app",
            Sensitivity::LocalOnly,
            &snap_a_only,
            "sha-2",
            "2026-12-01T00:01:00Z",
            false,
        )
        .expect("additive re-ingest");

    {
        let conn = engine.code_pool().expect("code pool").acquire().expect("conn");
        assert_eq!(
            count_rows(
                &conn,
                "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
                "ns-app",
                "src/b.rs"
            ),
            1
        );
        assert_eq!(
            count_rows(
                &conn,
                "SELECT COUNT(*) FROM scip_occurrences WHERE namespace = ?1 AND file_path = ?2",
                "ns-app",
                "src/b.rs"
            ),
            1
        );
        assert_eq!(
            count_rows(
                &conn,
                "SELECT COUNT(*) FROM scip_relationships WHERE namespace = ?1 AND src_file_path = ?2",
                "ns-app",
                "src/b.rs"
            ),
            1
        );
        assert_eq!(
            search_code_symbols(&conn, "ns-app", "strictly_local", "beta_gone", 4)
                .expect("fts beta before prune")
                .len(),
            1
        );
    }

    // Full-snapshot ingest (`prune_absent_files = true`) removes `src/b.rs` everywhere while keeping `src/a.rs`.
    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-app",
            Sensitivity::LocalOnly,
            &snap_a_only,
            "sha-3",
            "2026-12-01T00:02:00Z",
            true,
        )
        .expect("full-snapshot prune re-ingest");

    {
        let conn = engine.code_pool().expect("code pool").acquire().expect("conn");
        assert_eq!(
            count_rows(
                &conn,
                "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
                "ns-app",
                "src/b.rs"
            ),
            0
        );
        assert_eq!(
            count_rows(
                &conn,
                "SELECT COUNT(*) FROM scip_occurrences WHERE namespace = ?1 AND file_path = ?2",
                "ns-app",
                "src/b.rs"
            ),
            0
        );
        assert_eq!(
            count_rows(
                &conn,
                "SELECT COUNT(*) FROM scip_relationships WHERE namespace = ?1 AND src_file_path = ?2",
                "ns-app",
                "src/b.rs"
            ),
            0
        );
        assert_eq!(
            count_rows(
                &conn,
                "SELECT COUNT(*) FROM scip_relationships WHERE namespace = ?1 AND dst_file_path = ?2",
                "ns-app",
                "src/b.rs"
            ),
            0
        );
        assert!(
            search_code_symbols(&conn, "ns-app", "strictly_local", "beta_gone", 4)
                .expect("fts beta after prune")
                .is_empty()
        );
        assert_eq!(
            count_rows(
                &conn,
                "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
                "ns-app",
                "src/a.rs"
            ),
            1
        );
        assert_eq!(
            count_rows(
                &conn,
                "SELECT COUNT(*) FROM scip_occurrences WHERE namespace = ?1 AND file_path = ?2",
                "ns-app",
                "src/a.rs"
            ),
            1
        );
        assert_eq!(
            search_code_symbols(&conn, "ns-app", "strictly_local", "alpha_keep", 4)
                .expect("fts alpha after prune")
                .len(),
            1
        );
    }
}

#[test]
fn prune_true_with_empty_snapshot_never_wipes_existing_namespace() {
    let engine = CortexEngine::open_in_memory().expect("in-memory engine");
    let tmp = TempDirGuard::new("empty_guard");

    let snap = tmp.write_scip_json(
        "snap.json",
        &ScipParsedIndex {
            documents: vec![
                make_doc(
                    "src/a.rs",
                    "rust-analyzer cargo app 0.1.0 alpha_keep().",
                    "alpha_keep",
                    vec![],
                ),
                make_doc(
                    "src/b.rs",
                    "rust-analyzer cargo app 0.1.0 beta_keep().",
                    "beta_keep",
                    vec![],
                ),
            ],
            ..Default::default()
        },
    );
    let empty_snap = tmp.write_scip_json("empty.json", &ScipParsedIndex::default());

    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-empty-guard",
            Sensitivity::LocalOnly,
            &snap,
            "sha-1",
            "2026-12-01T00:00:00Z",
            false,
        )
        .expect("seed ingest");

    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-empty-guard",
            Sensitivity::LocalOnly,
            &empty_snap,
            "sha-empty",
            "2026-12-01T00:01:00Z",
            true,
        )
        .expect("empty prune ingest");

    let conn = engine.code_pool().expect("code pool").acquire().expect("conn");
    assert_eq!(
        count_rows(
            &conn,
            "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
            "ns-empty-guard",
            "src/a.rs"
        ),
        1
    );
    assert_eq!(
        count_rows(
            &conn,
            "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
            "ns-empty-guard",
            "src/b.rs"
        ),
        1
    );
    assert_eq!(
        search_code_symbols(&conn, "ns-empty-guard", "strictly_local", "beta_keep", 4)
            .expect("fts beta retained")
            .len(),
        1
    );
}

#[test]
fn prune_is_strictly_isolated_per_namespace() {
    let engine = CortexEngine::open_in_memory().expect("in-memory engine");
    let tmp = TempDirGuard::new("ns_isolation");

    let snap_a = tmp.write_scip_json(
        "snap_a.json",
        &ScipParsedIndex {
            documents: vec![
                make_doc(
                    "src/a.rs",
                    "rust-analyzer cargo a 0.1.0 a_fn().",
                    "a_fn",
                    vec![],
                ),
                make_doc(
                    "src/shared.rs",
                    "rust-analyzer cargo a 0.1.0 shared_a_gone().",
                    "shared_a_gone",
                    vec![],
                ),
            ],
            ..Default::default()
        },
    );
    let snap_b = tmp.write_scip_json(
        "snap_b.json",
        &ScipParsedIndex {
            documents: vec![
                make_doc(
                    "src/shared.rs",
                    "rust-analyzer cargo b 0.1.0 shared_b_stay().",
                    "shared_b_stay",
                    vec![],
                ),
                make_doc(
                    "src/c.rs",
                    "rust-analyzer cargo b 0.1.0 c_stay().",
                    "c_stay",
                    vec![],
                ),
            ],
            ..Default::default()
        },
    );
    let snap_a_next = tmp.write_scip_json(
        "snap_a_next.json",
        &ScipParsedIndex {
            documents: vec![make_doc(
                "src/a.rs",
                "rust-analyzer cargo a 0.1.0 a_fn().",
                "a_fn",
                vec![],
            )],
            ..Default::default()
        },
    );

    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-a",
            Sensitivity::LocalOnly,
            &snap_a,
            "sha-a1",
            "2026-12-01T00:00:00Z",
            false,
        )
        .expect("ingest ns-a");
    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-b",
            Sensitivity::LocalOnly,
            &snap_b,
            "sha-b1",
            "2026-12-01T00:00:00Z",
            false,
        )
        .expect("ingest ns-b");

    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-a",
            Sensitivity::LocalOnly,
            &snap_a_next,
            "sha-a2",
            "2026-12-01T00:01:00Z",
            true,
        )
        .expect("prune ns-a");

    let conn = engine.code_pool().expect("code pool").acquire().expect("conn");
    assert_eq!(
        count_rows(
            &conn,
            "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
            "ns-a",
            "src/shared.rs"
        ),
        0
    );
    assert_eq!(
        count_rows(
            &conn,
            "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
            "ns-b",
            "src/shared.rs"
        ),
        1
    );
    assert_eq!(
        count_rows(
            &conn,
            "SELECT COUNT(*) FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
            "ns-b",
            "src/c.rs"
        ),
        1
    );
    assert_eq!(
        search_code_symbols(&conn, "ns-b", "strictly_local", "shared_b_stay", 4)
            .expect("ns-b fts intact")
            .len(),
        1
    );
}

#[test]
fn sensitive_scip_document_paths_are_clamped_to_local_only_during_ingest() {
    let engine = CortexEngine::open_in_memory().expect("in-memory engine");
    let tmp = TempDirGuard::new("secret_clamp");

    let idx_path = tmp.write_scip_json(
        "mixed.json",
        &ScipParsedIndex {
            documents: vec![
                make_doc(
                    "src/lib.rs",
                    "rust-analyzer cargo app 0.1.0 public_safe_fn().",
                    "public_safe_fn",
                    vec![],
                ),
                make_doc(
                    ".env.prod",
                    "rust-analyzer cargo app 0.1.0 env_secret_token().",
                    "env_secret_token",
                    vec![],
                ),
                make_doc(
                    ".git/config",
                    "rust-analyzer cargo app 0.1.0 git_remote_secret().",
                    "git_remote_secret",
                    vec![],
                ),
                make_doc(
                    ".agents/a.rs",
                    "rust-analyzer cargo app 0.1.0 agent_harness_secret().",
                    "agent_harness_secret",
                    vec![],
                ),
                make_doc(
                    "certs/server.pem",
                    "rust-analyzer cargo app 0.1.0 pem_private_blob().",
                    "pem_private_blob",
                    vec![],
                ),
                make_doc(
                    "credentials.toml",
                    "rust-analyzer cargo app 0.1.0 cred_api_secret().",
                    "cred_api_secret",
                    vec![],
                ),
            ],
            ..Default::default()
        },
    );

    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-clamp",
            Sensitivity::Shareable,
            &idx_path,
            "sha-clamp",
            "2026-12-02T00:00:00Z",
            true,
        )
        .expect("ingest with shareable ceiling");

    let conn = engine.code_pool().expect("code pool").acquire().expect("conn");
    let safe_cloud = search_code_symbols(&conn, "ns-clamp", "cloud_llm", "public_safe_fn", 4)
        .expect("cloud search safe");
    assert_eq!(safe_cloud.len(), 1);
    assert_eq!(safe_cloud[0].file_path, "src/lib.rs");

    for (fp, sym_name) in [
        (".env.prod", "env_secret_token"),
        (".git/config", "git_remote_secret"),
        (".agents/a.rs", "agent_harness_secret"),
        ("certs/server.pem", "pem_private_blob"),
        ("credentials.toml", "cred_api_secret"),
    ] {
        let cloud = search_code_symbols(&conn, "ns-clamp", "cloud_llm", sym_name, 4)
            .expect("cloud search sensitive");
        assert!(
            cloud.is_empty(),
            "sensitive path `{fp}` must be hidden under cloud_llm"
        );
        let stored_sens: String = conn
            .query_row(
                "SELECT sensitivity FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
                params!["ns-clamp", fp],
                |r| r.get(0),
            )
            .expect("query stored sensitivity");
        assert_eq!(
            stored_sens, "local_only",
            "sensitive path `{fp}` must be stored as local_only"
        );
    }
}

#[test]
fn socratic_explain_bounds_code_anchor_doc_summary_to_200_bytes_utf8_safe() {
    let engine = CortexEngine::open_in_memory().expect("in-memory engine");
    let tmp = TempDirGuard::new("socratic_doc");

    let long_doc = format!(
        "Güvenlik sınırlarını koruyan çğıİöşü açıklaması: {}",
        "Detaylı protokol analizi ve eşzamanlı invariant kontrolü. ".repeat(20)
    );
    assert!(long_doc.len() > 1000);

    let idx_path = tmp.write_scip_json(
        "socratic.json",
        &ScipParsedIndex {
            documents: vec![ScipParsedDocument {
                relative_path: "src/exec.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "rust-analyzer cargo app 0.1.0 socratic_bounded_fn().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "socratic_bounded_fn".to_string(),
                    documentation: vec![long_doc],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        },
    );

    engine
        .ingest_scip_file_for_namespace_with_prune(
            "ns-soc",
            Sensitivity::Shareable,
            &idx_path,
            "sha-soc",
            "2026-12-02T00:00:00Z",
            true,
        )
        .expect("ingest socratic fixture");

    let c = Constitution::default_profile();
    let resp = execute_socratic_explain(
        engine.code_pool(),
        &c,
        &SocraticExplainRequest {
            concept: "socratic_bounded_fn",
            scip_symbol_opt: Some("socratic_bounded_fn"),
            namespace: "ns-soc",
            egress_mode: "cloud_llm",
        },
    )
    .expect("socratic explain");
    assert_eq!(resp.code_symbols.len(), 1);
    let bounded = resp.code_symbols[0]
        .doc_summary
        .as_deref()
        .expect("doc_summary present");
    assert!(
        bounded.len() <= 200,
        "socratic code_anchor doc_summary ({} B) exceeded 200 B cap",
        bounded.len()
    );
    assert!(bounded.ends_with("..."));
}

#[test]
fn search_code_symbols_prefers_non_reference_definitions_with_bm25_and_falls_back() {
    let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
    let conn = pool.acquire().expect("conn");

    // Fresh code DB must provision additive `idx_scip_sym_ns_symbol`.
    let has_idx: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = 'idx_scip_sym_ns_symbol')",
            [],
            |r| r.get(0),
        )
        .expect("check index");
    assert!(has_idx, "fresh code DB must create idx_scip_sym_ns_symbol");

    // Insert noisy Reference & local rows BEFORE the real Function definition so rowid order
    // alone would return noise first.
    upsert_scip_symbol_for_namespace(
        &conn,
        "ns-rank",
        Sensitivity::Shareable,
        &ScipSymbol {
            file_path: "src/caller1.rs".to_string(),
            symbol: "rust-analyzer cargo app 0.1.0 execute_seatbelt_scip().".to_string(),
            kind: "Reference".to_string(),
            display_name: "execute_seatbelt_scip".to_string(),
            doc_summary: None,
        },
    )
    .expect("ref row");
    upsert_scip_symbol_for_namespace(
        &conn,
        "ns-rank",
        Sensitivity::Shareable,
        &ScipSymbol {
            file_path: "src/caller2.rs".to_string(),
            symbol: "local 0".to_string(),
            kind: "Local".to_string(),
            display_name: "execute_seatbelt_scip".to_string(),
            doc_summary: None,
        },
    )
    .expect("local row");
    upsert_scip_symbol_for_namespace(
        &conn,
        "ns-rank",
        Sensitivity::Shareable,
        &ScipSymbol {
            file_path: "src/exec.rs".to_string(),
            symbol: "rust-analyzer cargo app 0.1.0 exec/execute_seatbelt_scip().".to_string(),
            kind: "Function".to_string(),
            display_name: "execute_seatbelt_scip".to_string(),
            doc_summary: Some("Runs macOS Seatbelt SCIP sandbox".to_string()),
        },
    )
    .expect("def row");

    // Definition-first query must return ONLY the real Function definition (no Reference/local noise).
    let def_hits = search_code_symbols(&conn, "ns-rank", "cloud_llm", "execute_seatbelt_scip", 4)
        .expect("def hits");
    assert_eq!(def_hits.len(), 1);
    assert_eq!(def_hits[0].kind, "Function");
    assert_eq!(def_hits[0].file_path, "src/exec.rs");

    // When ZERO non-reference definitions match, fallback returns Reference/local hits cleanly.
    upsert_scip_symbol_for_namespace(
        &conn,
        "ns-rank",
        Sensitivity::Shareable,
        &ScipSymbol {
            file_path: "src/only_ref.rs".to_string(),
            symbol: "rust-analyzer cargo app 0.1.0 external_only_ref_target().".to_string(),
            kind: "Reference".to_string(),
            display_name: "external_only_ref_target".to_string(),
            doc_summary: None,
        },
    )
    .expect("ref-only row");

    let fallback_hits =
        search_code_symbols(&conn, "ns-rank", "cloud_llm", "external_only_ref_target", 4)
            .expect("fallback hits");
    assert_eq!(fallback_hits.len(), 1);
    assert_eq!(fallback_hits[0].kind, "Reference");
    assert_eq!(fallback_hits[0].file_path, "src/only_ref.rs");
}

#[test]
fn track3_language_agnostic_prefix_gate_active_paths_and_workspace_first_relations() {
    use cortex_core::db::upsert_scip_relationship_for_namespace;
    use cortex_core::schema::ScipRelationship;
    use cortex_core::{
        format_compact_scip_relations, format_socratic_code_anchor, search_code_symbols_for_paths,
    };

    let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
    let conn = pool.acquire().expect("conn");

    for (fp, sym, kind, disp) in [
        (
            "crates/cortex-cli/src/doctor/mod.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 doctor/DoctorReport#doc08_status.",
            "Field",
            "doc08_status",
        ),
        (
            "crates/cortex-cli/src/auth/webauthn.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 auth/WebAuthnStore#",
            "Struct",
            "WebAuthnStore",
        ),
        (
            "crates/cortex-cli/src/fmt.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 fmt/format_summary().",
            "Function",
            "format_summary",
        ),
        (
            "crates/cortex-core/src/db/migrations.rs",
            "rust-analyzer cargo cortex-core 3.11.2 db/ForeignKeysRestoreGuard#",
            "Struct",
            "ForeignKeysRestoreGuard",
        ),
        (
            "crates/cortex-core/src/rcu.rs",
            "rust-analyzer cargo cortex-core 3.11.2 rcu/RcuIndex#",
            "Struct",
            "RcuIndex",
        ),
        (
            "crates/cortex-core/src/rcu.rs",
            "rust-analyzer cargo cortex-core 3.11.2 rcu/SnapshotRcuEngine#",
            "Struct",
            "SnapshotRcuEngine",
        ),
        (
            "crates/cortex-cli/src/scip_runner/exec.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 scip_runner/exec/execute_macos_seatbelt_scip().",
            "Function",
            "execute_macos_seatbelt_scip",
        ),
        (
            "crates/cortex-cli/src/scip_runner/linux_exec.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 scip_runner/linux_exec/execute_macos_seatbelt_scip_helper().",
            "Function",
            "execute_macos_seatbelt_scip_helper",
        ),
        (
            "crates/cortex-cli/src/ci_check/policy_lock.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 ci_check/policy_lock/verify_policy_lock_nofollow().",
            "Function",
            "verify_policy_lock_nofollow",
        ),
        (
            "crates/cortex-core/src/gateway.rs",
            "rust-analyzer cargo cortex-core 3.11.2 gateway/PublicGateway#",
            "Struct",
            "PublicGateway",
        ),
        (
            "crates/cortex-core/src/db/postgres_guard.rs",
            "rust-analyzer cargo cortex-core 3.11.2 db/verify_postgres_query().",
            "Function",
            "verify_postgres_query",
        ),
        // Dogfood noise traps: anonymous `local N` vars, test functions, and single-word coincidental fns.
        (
            "crates/cortex-cli/src/commands/fix.rs",
            "local 22",
            "Variable",
            "p_it",
        ),
        (
            "crates/cortex-cli/src/commands/fix.rs",
            "local 51",
            "Variable",
            "fix",
        ),
        (
            "crates/cortex-cli/src/teach.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 teach/can_teach_rule().",
            "Function",
            "can_teach_rule",
        ),
        (
            "crates/cortex-cli/src/quorum.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 quorum/check_quorum().",
            "Function",
            "check_quorum",
        ),
        (
            "crates/cortex-core/src/flow.rs",
            "rust-analyzer cargo cortex-core 3.11.2 flow/StepAction#Continue.",
            "EnumMember",
            "Continue",
        ),
        (
            "crates/cortex-core/src/yaml.rs",
            "rust-analyzer cargo cortex-core 3.11.2 yaml/format_yaml_key().",
            "Function",
            "format_yaml_key",
        ),
        (
            "crates/cortex-cli/tests/v311_dogfood.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 v311_dogfood/df02c_scip_dogfood_bugs_do_not_false_fire().",
            "Function",
            "df02c_scip_dogfood_bugs_do_not_false_fire",
        ),
        (
            "crates/cortex-cli/src/router.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 router/route_args_have_auth_guard().",
            "Function",
            "route_args_have_auth_guard",
        ),
    ] {
        upsert_scip_symbol_for_namespace(
            &conn,
            "ns-t3",
            Sensitivity::Shareable,
            &ScipSymbol {
                file_path: fp.to_string(),
                symbol: sym.to_string(),
                kind: kind.to_string(),
                display_name: disp.to_string(),
                doc_summary: Some(format!("Symbol {disp}")),
            },
        )
        .expect("upsert sym");
    }

    // 1. Live conversational dogfood sentences (English + Turkish + short 2-3 char prose tokens +
    //    local vars + test functions + single-word coincidences) MUST return 0 spam hits with
    //    ZERO static stop-word lists.
    for casual in [
        "okey fix it",
        "okey i did, you can check",
        "key continue",
        "do we have still dogfood bugs",
        "did we finish everything? what left? give me the local step commands",
        "for now i want to continue locally",
        "bu konuda yerel olarak devam edelim mi",
        "do it",
        "for me",
    ] {
        let hits = search_code_symbols(&conn, "ns-t3", "cloud_llm", casual, 8)
            .expect("casual query");
        assert!(
            hits.is_empty(),
            "casual prompt `{casual}` must return 0 spam symbols, got: {:?}",
            hits.iter().map(|h| (&h.file_path, &h.symbol, &h.display_name)).collect::<Vec<_>>()
        );
    }

    // 2. Real multi-word technical prose (`>= 2` distinct segments), single-word lookups,
    //    explicit test queries, and code-shaped queries MUST still match cleanly.
    let seatbelt_prose =
        search_code_symbols(&conn, "ns-t3", "cloud_llm", "macos seatbelt", 8).expect("seatbelt");
    assert!(
        seatbelt_prose
            .iter()
            .any(|h| h.display_name == "execute_macos_seatbelt_scip")
    );

    let policy_prose = search_code_symbols(&conn, "ns-t3", "cloud_llm", "policy lock verify", 8)
        .expect("policy lock verify");
    assert!(
        policy_prose
            .iter()
            .any(|h| h.display_name == "verify_policy_lock_nofollow")
    );

    let explicit_test = search_code_symbols(
        &conn,
        "ns-t3",
        "cloud_llm",
        "df02c_scip_dogfood_bugs_do_not_false_fire",
        8,
    )
    .expect("explicit test symbol");
    assert!(
        explicit_test
            .iter()
            .any(|h| h.display_name == "df02c_scip_dogfood_bugs_do_not_false_fire")
    );

    let gw_hits = search_code_symbols(
        &conn,
        "ns-t3",
        "cloud_llm",
        "PublicGateway Tenant Isolation",
        8,
    )
    .expect("PublicGateway");
    assert!(gw_hits.iter().any(|h| h.display_name == "PublicGateway"));

    let ast_pg = search_code_symbols(&conn, "ns-t3", "cloud_llm", "ast-grep postgres", 8)
        .expect("ast-grep postgres");
    assert!(
        ast_pg
            .iter()
            .any(|h| h.display_name == "verify_postgres_query")
    );

    let rcu_hits = search_code_symbols(&conn, "ns-t3", "cloud_llm", "rcu", 8).expect("rcu");
    assert!(rcu_hits.iter().any(|h| h.display_name == "RcuIndex"));

    let idx_hits = search_code_symbols(&conn, "ns-t3", "cloud_llm", "Index", 8).expect("Index");
    assert!(idx_hits.iter().any(|h| h.display_name == "RcuIndex"));

    let snap_hits =
        search_code_symbols(&conn, "ns-t3", "cloud_llm", "snapshotrcu", 8).expect("snapshotrcu");
    assert!(
        snap_hits
            .iter()
            .any(|h| h.display_name == "SnapshotRcuEngine")
    );

    // 3. `active_paths` promotion stably moves active-file symbol ahead of sibling match.
    let boosted = search_code_symbols_for_paths(
        &conn,
        "ns-t3",
        "cloud_llm",
        "execute_macos_seatbelt_scip",
        &["crates/cortex-cli/src/scip_runner/linux_exec.rs".to_string()],
        8,
    )
    .expect("active_paths boosted");
    assert!(boosted.len() >= 2);
    assert_eq!(
        boosted[0].file_path,
        "crates/cortex-cli/src/scip_runner/linux_exec.rs"
    );

    // 4. Workspace-first SQL relation ordering prevents `<external>` ASCII `<` starvation!
    let src_fp = "crates/cortex-cli/src/scip_runner/exec.rs";
    let src_sym =
        "rust-analyzer cargo cortex-cli 3.11.2 scip_runner/exec/execute_macos_seatbelt_scip().";
    for i in 0..10 {
        upsert_scip_relationship_for_namespace(
            &conn,
            "ns-t3",
            &ScipRelationship {
                src_file_path: src_fp.to_string(),
                src_symbol: src_sym.to_string(),
                dst_file_path: "<external>".to_string(),
                dst_symbol: format!(
                    "rust-analyzer cargo core 1.100.0 option/Option#ext_{i}()."
                ),
                rel_kind: "CALLS".to_string(),
            },
        )
        .expect("insert stdlib external rel");
    }
    upsert_scip_relationship_for_namespace(
        &conn,
        "ns-t3",
        &ScipRelationship {
            src_file_path: src_fp.to_string(),
            src_symbol: src_sym.to_string(),
            dst_file_path: "crates/cortex-core/src/rcu.rs".to_string(),
            dst_symbol: "rust-analyzer cargo cortex-core 3.11.2 rcu/RcuIndex#".to_string(),
            rel_kind: "CALLS".to_string(),
        },
    )
    .expect("insert workspace rel");

    let exec_hits = search_code_symbols(
        &conn,
        "ns-t3",
        "cloud_llm",
        "execute_macos_seatbelt_scip",
        4,
    )
    .expect("exec hits");
    let exec_sym = exec_hits
        .iter()
        .find(|h| h.file_path == src_fp)
        .expect("exec sym");
    assert!(
        exec_sym.outgoing_relations[0].contains("crates/cortex-core/src/rcu.rs"),
        "workspace relation must sort ahead of all 10 <external> rows: {:?}",
        exec_sym.outgoing_relations
    );

    let compact = format_compact_scip_relations(&exec_sym.outgoing_relations, 3, 160);
    assert_eq!(compact, "relations: CALLS rcu/RcuIndex");
    let anchor = format_socratic_code_anchor(exec_sym);
    assert_eq!(
        anchor,
        "execute_macos_seatbelt_scip (Function) @ crates/cortex-cli/src/scip_runner/exec.rs -> [CALLS rcu/RcuIndex]"
    );
}
