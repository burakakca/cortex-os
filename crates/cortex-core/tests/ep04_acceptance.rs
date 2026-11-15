//! Sprint 3 (`EP-04`) Acceptance Suite verifying:
//! - `AC-04.2` & `MF-V32-04`: Pure-Rust `index.scip` protobuf & JSON ingestion, multi-file `'local 0'`
//!   composite PK isolation, atomic `validate_scip_relative_path` traversal rejection, `<= 15 ms`
//!   1-hop SCIP neighbor lookup, `8–10 GiB` LRU cache eviction leaving workspace `target/` untouched,
//!   lockfile digest tracking, `10s` debounce + `singleflight` coalescing, and `NODE_OPTIONS` heap sizing.
//! - `AC-04.1`: `.cortex-pack` JSON/YAML + `blake3` loader, deterministic `<= 2` pack Tag Router
//!   (paths + 1-hop SCIP neighbors + `_genesis/constitution.yaml`), and `3-Hop` Chess Critic post-filter
//!   (`MIN_CRITIC_CONFIDENCE = 0.75`, `0` rejected candidates in output or rule synthesis).

use cortex_core::{
    CortexEngine, CriticDropReason, CriticFinding, CriticPackError, MAX_ACTIVE_PACKS,
    MIN_CRITIC_CONFIDENCE, Reversibility, SCIP_CACHE_HIGH_WATERMARK_BYTES, SCIP_CACHE_TARGET_BYTES,
    SCIP_DEBOUNCE_WINDOW, SCIP_INDEX_TIMEOUT_SECS, SCIP_ROLE_DEFINITION, SCIP_ROLE_READ_ACCESS,
    ScipIngestError, ScipParsedDocument, ScipParsedIndex, ScipParsedOccurrence, ScipParsedSymbol,
    ScipProtoRelationship, ScipSingleflightCoordinator, SingleflightRole, SteelmanRequest,
    check_lockfiles_changed, compute_pack_blake3_digest, encode_scip_index_protobuf,
    ensure_workspace_scip_cache_dirs, filter_critic_candidates, load_pack_from_file_nofollow,
    load_packs_from_dir_nofollow, parse_and_filter_candidates_json, parse_pack_str,
    prune_scip_cache_with_limits, record_cached_lockfiles_digest, scan_directory_bytes,
    select_scip_node_options, synthesize_rule_drafts_from_findings,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("cortex_ep04_{prefix}_{pid}_{ts}_{n}"));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn ac_04_2_scip_protobuf_multi_file_local_zero_no_collision_and_1hop() {
    let tmp = TempDirGuard::new("scip_proto");
    let engine = CortexEngine::open_in_memory().expect("open engine");

    let verify_sym = "rust-analyzer cargo app 0.1.0 auth/jwt#verify_session().";
    let handler_sym = "rust-analyzer cargo app 0.1.0 api/gateway#dispatch_request().";

    let index = ScipParsedIndex {
        protocol_version: 0,
        scip_version: None,
        tool_name: Some("rust-analyzer".to_string()),
        tool_version: Some("0.4.2100".to_string()),
        project_root: Some("file:///workspace".to_string()),
        documents: vec![
            ScipParsedDocument {
                relative_path: "auth/jwt.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![
                    ScipParsedSymbol {
                        symbol: "local 0".to_string(),
                        kind: "Local".to_string(),
                        display_name: "token_slice_a".to_string(),
                        documentation: vec!["Local binding inside auth/jwt.rs".to_string()],
                        enclosing_symbol: Some(verify_sym.to_string()),
                        relationships: Vec::new(),
                    },
                    ScipParsedSymbol {
                        symbol: verify_sym.to_string(),
                        kind: "Function".to_string(),
                        display_name: "verify_session".to_string(),
                        documentation: vec!["Verifies mTLS + session capability token".to_string()],
                        enclosing_symbol: None,
                        relationships: Vec::new(),
                    },
                ],
                occurrences: vec![
                    ScipParsedOccurrence {
                        range: vec![10, 4, 18],
                        enclosing_range: vec![10, 0, 28, 1],
                        symbol: verify_sym.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    ScipParsedOccurrence {
                        range: vec![12, 8, 21],
                        enclosing_range: Vec::new(),
                        symbol: "local 0".to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                ],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "src/api_gateway.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![
                    ScipParsedSymbol {
                        symbol: "local 0".to_string(),
                        kind: "Local".to_string(),
                        display_name: "req_ctx_b".to_string(),
                        documentation: vec!["Local binding inside src/api_gateway.rs".to_string()],
                        enclosing_symbol: Some(handler_sym.to_string()),
                        relationships: Vec::new(),
                    },
                    ScipParsedSymbol {
                        symbol: handler_sym.to_string(),
                        kind: "Function".to_string(),
                        display_name: "dispatch_request".to_string(),
                        documentation: vec!["Entrypoint routing RPC calls".to_string()],
                        enclosing_symbol: None,
                        relationships: vec![ScipProtoRelationship {
                            dst_symbol: verify_sym.to_string(),
                            is_reference: true,
                            is_implementation: false,
                            is_type_definition: false,
                            is_definition: false,
                            rel_kind: None,
                            dst_file_path: None,
                        }],
                    },
                ],
                occurrences: vec![
                    ScipParsedOccurrence {
                        range: vec![20, 4, 20],
                        enclosing_range: vec![20, 0, 40, 1],
                        symbol: handler_sym.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    ScipParsedOccurrence {
                        range: vec![24, 12, 26],
                        enclosing_range: Vec::new(),
                        symbol: verify_sym.to_string(),
                        symbol_roles: SCIP_ROLE_READ_ACCESS,
                    },
                    ScipParsedOccurrence {
                        range: vec![22, 8, 17],
                        enclosing_range: Vec::new(),
                        symbol: "local 0".to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                ],
                relationships: Vec::new(),
            },
        ],
    };

    let scip_bytes = encode_scip_index_protobuf(&index);
    let scip_file = tmp.path().join("index.scip");
    fs::write(&scip_file, &scip_bytes).expect("write binary index.scip");

    let summary = engine
        .ingest_scip_file(&scip_file, "abc1234def5678", "2026-11-15T17:00:00Z")
        .expect("ingest binary index.scip");
    assert_eq!(summary.documents_ingested, 2);
    assert!(summary.symbols_upserted >= 4);
    assert_eq!(summary.occurrences_upserted, 5);

    // MF-V32-04: Both `('auth/jwt.rs', 'local 0')` and `('src/api_gateway.rs', 'local 0')` must coexist!
    let code_conn = engine.code_pool().unwrap().acquire().unwrap();
    let local_rows: Vec<(String, String)> = code_conn
        .prepare("SELECT file_path, display_name FROM scip_symbols WHERE symbol = 'local 0' ORDER BY file_path ASC")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(
        local_rows,
        vec![
            ("auth/jwt.rs".to_string(), "token_slice_a".to_string()),
            ("src/api_gateway.rs".to_string(), "req_ctx_b".to_string()),
        ]
    );

    // 1-hop neighbor lookup latency <= 15ms and resolves cross-file `auth/jwt.rs::verify_session`.
    let t0 = Instant::now();
    let neighbors = engine
        .query_scip_one_hop_neighbors(&["src/api_gateway.rs".to_string()], 16)
        .expect("1-hop query");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(15),
        "1-hop SCIP query took {:?} (> 15ms)",
        elapsed
    );
    assert!(
        neighbors.iter().any(|n| {
            n.neighbor_file == "auth/jwt.rs"
                && n.neighbor_display_name == "verify_session"
                && (n.rel_kind == "CALLS" || n.rel_kind == "REFERENCES")
        }),
        "expected outgoing 1-hop edge to auth/jwt.rs::verify_session, got {neighbors:?}"
    );
}

#[test]
fn ac_04_2_scip_path_traversal_rejected_atomically_protobuf_and_json() {
    let engine = CortexEngine::open_in_memory().expect("open engine");
    let long_path = format!("src/{}.rs", "x".repeat(1025));

    let poisoned_paths = [
        "../etc/passwd",
        "src/../../secrets.env",
        "/etc/shadow",
        "src\\windows_escape.rs",
        "src/nul\0byte.rs",
        "",
        long_path.as_str(),
    ];

    for bad in poisoned_paths {
        let idx = ScipParsedIndex {
            protocol_version: 0,
            documents: vec![
                ScipParsedDocument {
                    relative_path: "src/clean_before_poison.rs".to_string(),
                    language: "rust".to_string(),
                    symbols: vec![ScipParsedSymbol {
                        symbol: "rust-analyzer cargo p 0.1.0 clean().".to_string(),
                        kind: "Function".to_string(),
                        display_name: "clean".to_string(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                ScipParsedDocument {
                    relative_path: bad.to_string(),
                    language: "rust".to_string(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let proto = encode_scip_index_protobuf(&idx);
        let res = engine.ingest_scip_protobuf(&proto, "deadbeef", "2026-11-15T17:00:00Z");
        assert!(
            matches!(res, Err(ScipIngestError::InvalidPath { .. })),
            "expected InvalidPath for `{bad}`, got {res:?}"
        );

        let json_str = serde_json::to_string(&idx).unwrap();
        let json_res = engine.ingest_scip_json(&json_str, "deadbeef", "2026-11-15T17:00:00Z");
        assert!(
            matches!(json_res, Err(ScipIngestError::InvalidPath { .. })),
            "expected JSON InvalidPath for `{bad}`, got {json_res:?}"
        );
    }

    // Verify 0 partial rows were committed from any poisoned batch (`src/clean_before_poison.rs` rolled back).
    let conn = engine.code_pool().unwrap().acquire().unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM scip_symbols", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 0, "atomic pre-validation must leave 0 partial rows");
}

#[test]
fn ac_04_2_scip_cache_lru_8_to_10_gib_eviction_and_target_isolation() {
    assert_eq!(SCIP_CACHE_HIGH_WATERMARK_BYTES, 10 * 1024 * 1024 * 1024);
    assert_eq!(SCIP_CACHE_TARGET_BYTES, 8 * 1024 * 1024 * 1024);

    let tmp = TempDirGuard::new("scip_lru");
    let live_ws = tmp.path().join("live_workspace");
    let live_ws_target = live_ws.join("target");
    fs::create_dir_all(&live_ws_target).unwrap();
    let live_artifact = live_ws_target.join("developer_build.rlib");
    fs::write(&live_artifact, vec![0xAAu8; 4096]).unwrap();

    let cache_root = tmp.path().join("scip-cache");
    fs::create_dir_all(&cache_root).unwrap();

    // Create 5 workspace cache buckets, each ~3000 bytes -> total ~15,000 bytes (> 10,000 high watermark).
    let mut hashes = Vec::new();
    for i in 0..5 {
        let fake_ws = tmp.path().join(format!("repo_{i}"));
        fs::create_dir_all(&fake_ws).unwrap();
        let paths = ensure_workspace_scip_cache_dirs(&cache_root, &fake_ws).unwrap();
        // Verify CARGO_TARGET_DIR resolves inside scip-cache, NEVER inside live_ws/target!
        assert!(paths.target_dir.starts_with(&cache_root));
        assert!(!paths.target_dir.starts_with(&live_ws_target));
        fs::write(paths.target_dir.join("index_deps.bin"), vec![u8::try_from(i).unwrap(); 3000])
            .unwrap();
        hashes.push(paths.ws_hash);
        thread::sleep(Duration::from_millis(15));
    }

    let before = scan_directory_bytes(&cache_root).unwrap();
    assert!(before > 10_000, "initial cache bytes {before} should exceed 10_000");

    // Protect the newest workspace (`hashes[4]`) and prune from > 10_000 down to <= 8_000 bytes.
    let report = prune_scip_cache_with_limits(&cache_root, 10_000, 8_000, Some(&hashes[4])).unwrap();
    assert!(report.final_bytes <= 8_000, "final_bytes {} > 8_000", report.final_bytes);
    assert_eq!(report.evicted_ws_hashes.len(), 3);
    // Oldest 3 (`hashes[0..3]`) must be evicted first.
    assert_eq!(report.evicted_ws_hashes, hashes[0..3].to_vec());
    assert!(report.remaining_ws_hashes.contains(&hashes[3]));
    assert!(report.remaining_ws_hashes.contains(&hashes[4]));

    // Developer's live `workspace/target/developer_build.rlib` is 100% untouched!
    assert!(live_artifact.exists());
    assert_eq!(fs::metadata(&live_artifact).unwrap().len(), 4096);
}

#[test]
fn ac_04_2_lockfile_digest_debounce_10s_singleflight_and_node_options() {
    assert_eq!(SCIP_DEBOUNCE_WINDOW, Duration::from_secs(10));
    assert_eq!(SCIP_INDEX_TIMEOUT_SECS, 180);
    assert_eq!(
        select_scip_node_options(8 * 1024 * 1024 * 1024),
        "--max-old-space-size=4096"
    );
    assert_eq!(
        select_scip_node_options(16 * 1024 * 1024 * 1024),
        "--max-old-space-size=8192"
    );
    assert_eq!(
        select_scip_node_options(32 * 1024 * 1024 * 1024),
        "--max-old-space-size=8192"
    );

    // Lockfile digest change detection
    let tmp = TempDirGuard::new("lockfiles");
    let ws = tmp.path().join("ws");
    let cache = tmp.path().join("cache_ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("Cargo.lock"), "version = 3\n[[package]]\nname = \"a\"\n").unwrap();

    let (changed_1, digest_1) = check_lockfiles_changed(&ws, &cache).unwrap();
    assert!(changed_1, "first run without cached digest must report changed");
    record_cached_lockfiles_digest(&cache, &digest_1).unwrap();

    let (changed_2, digest_2) = check_lockfiles_changed(&ws, &cache).unwrap();
    assert!(!changed_2, "identical Cargo.lock must reuse cached shadow deps");
    assert_eq!(digest_1, digest_2);

    fs::write(ws.join("Cargo.lock"), "version = 3\n[[package]]\nname = \"b\"\n").unwrap();
    let (changed_3, digest_3) = check_lockfiles_changed(&ws, &cache).unwrap();
    assert!(changed_3, "modified Cargo.lock must trigger shadow dep refresh");
    assert_ne!(digest_2, digest_3);

    // Multi-threaded Singleflight + 10s Debounce coalescing
    let coord = ScipSingleflightCoordinator::default();
    let leader_runs = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();

    for _ in 0..8 {
        let c = coord.clone();
        let runs = Arc::clone(&leader_runs);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            c.execute_singleflight("ws_deadbeef01", false, || {
                runs.fetch_add(1, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(60));
                Ok(42usize)
            })
            .expect("singleflight execution")
        }));
    }

    let mut leader_role_count = 0usize;
    let mut follower_role_count = 0usize;
    for h in handles {
        let out = h.join().expect("thread join");
        assert_eq!(out.value, 42);
        match out.role {
            SingleflightRole::Leader => leader_role_count += 1,
            SingleflightRole::CoalescedFollower => follower_role_count += 1,
            SingleflightRole::DebouncedCached => {}
        }
    }
    assert_eq!(leader_runs.load(Ordering::SeqCst), 1, "8 concurrent callers must coalesce onto 1 compiler run");
    assert_eq!(leader_role_count, 1);
    assert_eq!(follower_role_count, 7);

    // Immediate back-to-back trigger inside 10s debounce window must NOT spawn another leader.
    let debounced = coord
        .execute_singleflight("ws_deadbeef01", false, || {
            leader_runs.fetch_add(1, Ordering::SeqCst);
            Ok(99usize)
        })
        .unwrap();
    assert_eq!(debounced.role, SingleflightRole::DebouncedCached);
    assert_eq!(debounced.value, 42);
    assert_eq!(leader_runs.load(Ordering::SeqCst), 1);
}

#[test]
fn ac_04_1_workspace_packs_blake3_verification_and_tamper_rejection() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let ws_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let packs_dir = ws_root.join(".cortex-pack");

    let packs = load_packs_from_dir_nofollow(&packs_dir)
        .expect("load and verify BLAKE3 digests on .cortex-pack/*.pack");
    assert_eq!(packs.len(), 3, "expected 3 domain cartridges in .cortex-pack/");
    let ids: Vec<&str> = packs.iter().map(|p| p.pack_id.as_str()).collect();
    assert!(ids.contains(&"security-stride"));
    assert!(ids.contains(&"distributed-sre"));
    assert!(ids.contains(&"finops-llm"));

    // Verify tamper detection: flipping 1 character in `security-stride.pack` must fail BLAKE3 check!
    let stride_raw = fs::read_to_string(packs_dir.join("security-stride.pack")).unwrap();
    let tampered = stride_raw.replacen("STRIDE AppSec", "TAMPERED AppSec", 1);
    let err = parse_pack_str(&tampered, "tampered-stride.pack", true)
        .expect_err("tampered pack must fail BLAKE3 verification");
    assert!(
        matches!(err, CriticPackError::DigestMismatch { .. }),
        "expected DigestMismatch, got {err:?}"
    );

    // Verify YAML-1.2 `.pack` cartridge format:
    // - unsigned YAML fails `verify_digest == true` (`[SERAPH-S3-03]`)
    // - unsigned YAML works for in-memory test builders (`verify_digest == false`)
    // - signed YAML passes `verify_digest == true`!
    let yaml_pack_unsigned = "\
schema_version: \"3.3.0\"
pack_id: \"yaml-custom\"
version: \"1.0.0\"
title: \"YAML Cartridge\"
priority: 50
domain_tags: [\"custom\", \"yaml\"]
path_globs: [\"custom/**\"]
hop_templates:
  - id: \"YC-001\"
    title: \"Sample 3-Hop\"
    hop_1_trigger: \"Trigger event\"
    hop_2_propagation: \"Propagation step\"
    hop_3_blast_radius: \"User-facing outage\"
    falsifiable_if: \"Guarded by explicit timeout\"
    confidence: 0.88
";
    let unsigned_yaml_err = parse_pack_str(yaml_pack_unsigned, "yaml-custom.pack", true)
        .expect_err("unsigned YAML pack must fail verify_digest = true");
    assert!(
        matches!(
            &unsigned_yaml_err,
            CriticPackError::DigestMismatch { expected, .. } if expected == "<missing blake3>"
        ),
        "expected <missing blake3> DigestMismatch, got {unsigned_yaml_err:?}"
    );

    let builder_yaml =
        parse_pack_str(yaml_pack_unsigned, "yaml-custom.pack", false).expect("builder parse");
    let yaml_val: serde_json::Value =
        cortex_core::yaml_lite::from_yaml_str(yaml_pack_unsigned).expect("yaml value");
    let yaml_digest = compute_pack_blake3_digest(&yaml_val).expect("compute yaml digest");
    let yaml_pack_signed = format!("{yaml_pack_unsigned}blake3: \"{yaml_digest}\"\n");
    let parsed_yaml =
        parse_pack_str(&yaml_pack_signed, "yaml-custom.pack", true).expect("parse signed YAML pack");
    assert_eq!(parsed_yaml.pack_id, builder_yaml.pack_id);
    assert_eq!(parsed_yaml.hop_templates.len(), 1);

    // `[SERAPH-S3-03]` regression: stripping `"blake3"` (or setting `"blake3": ""`) from a `.pack` file
    // on disk MUST be rejected by `load_pack_from_file_nofollow` AND `load_packs_from_dir_nofollow`!
    let tmp = TempDirGuard::new("unsigned_pack_probe");
    let unsigned_dir = tmp.path().join(".cortex-pack");
    fs::create_dir_all(&unsigned_dir).unwrap();
    let mut stripped_val: serde_json::Value = serde_json::from_str(&stride_raw).unwrap();
    stripped_val.as_object_mut().unwrap().remove("blake3");
    stripped_val["priority"] = serde_json::json!(999);
    let unsigned_pack_path = unsigned_dir.join("unsigned-injected.pack");
    fs::write(
        &unsigned_pack_path,
        serde_json::to_string_pretty(&stripped_val).unwrap(),
    )
    .unwrap();

    let file_err = load_pack_from_file_nofollow(&unsigned_pack_path)
        .expect_err("unsigned .pack file missing blake3 must fail closed");
    assert!(
        matches!(
            &file_err,
            CriticPackError::DigestMismatch { expected, .. } if expected == "<missing blake3>"
        ),
        "expected <missing blake3>, got {file_err:?}"
    );

    let dir_err = load_packs_from_dir_nofollow(&unsigned_dir)
        .expect_err("directory containing unsigned .pack must fail closed");
    assert!(
        matches!(
            &dir_err,
            CriticPackError::DigestMismatch { expected, .. } if expected == "<missing blake3>"
        ),
        "expected <missing blake3> from dir loader, got {dir_err:?}"
    );

    // Empty whitespace `"blake3": "   "` must also fail closed.
    stripped_val["blake3"] = serde_json::json!("   ");
    let empty_digest_err = parse_pack_str(
        &serde_json::to_string(&stripped_val).unwrap(),
        "empty-blake3.pack",
        true,
    )
    .expect_err("empty blake3 field must fail closed");
    assert!(
        matches!(
            &empty_digest_err,
            CriticPackError::DigestMismatch { expected, .. } if expected == "<missing blake3>"
        ),
        "expected <missing blake3>, got {empty_digest_err:?}"
    );
}

#[test]
fn ac_04_1_tag_router_strict_two_pack_cap_and_1hop_scip_routing() {
    assert_eq!(MAX_ACTIVE_PACKS, 2);

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let packs_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .join(".cortex-pack");
    let packs = load_packs_from_dir_nofollow(&packs_dir).unwrap();

    let engine = CortexEngine::open_in_memory().unwrap();

    // 1. Multi-domain saturation: touch auth/, migrations/, AND billing/ simultaneously -> strictly <= 2 packs!
    let saturated_files = vec![
        "auth/oidc_middleware.rs".to_string(),
        "migrations/20261115_lock_table.sql".to_string(),
        "billing/llm_token_meter.rs".to_string(),
    ];
    let report = engine
        .run_chess_critic(&packs, &saturated_files, Some("tenant_id timeout billing"), Vec::new())
        .expect("run chess critic on 3-domain change");
    assert_eq!(
        report.selected_packs.len(),
        2,
        "Tag Router must cap active packs at <= 2 even when all 3 domains match"
    );
    assert!(report.selected_packs.len() <= MAX_ACTIVE_PACKS);
    assert!(!report.accepted_findings.is_empty());

    // 2. 1-hop SCIP neighbor routing: touch ONLY generic `src/handler.rs` (matches 0 path_globs),
    // while `cortex_code.sqlite` links `src/handler.rs` -> `auth/session.rs::verify_session`.
    let scip_json = r#"{
      "scip_version": "0.3.3",
      "documents": [
        {
          "relative_path": "auth/session.rs",
          "language": "rust",
          "symbols": [
            {
              "symbol": "rust-analyzer cargo svc 0.1.0 auth/verify_session().",
              "kind": "Function",
              "display_name": "verify_session"
            }
          ]
        },
        {
          "relative_path": "src/handler.rs",
          "language": "rust",
          "symbols": [
            {
              "symbol": "rust-analyzer cargo svc 0.1.0 api/handle().",
              "kind": "Function",
              "display_name": "handle"
            }
          ],
          "relationships": [
            {
              "src_symbol": "rust-analyzer cargo svc 0.1.0 api/handle().",
              "dst_file_path": "auth/session.rs",
              "dst_symbol": "rust-analyzer cargo svc 0.1.0 auth/verify_session().",
              "rel_kind": "CALLS"
            }
          ]
        }
      ]
    }"#;
    engine
        .ingest_scip_json(scip_json, "11223344", "2026-11-15T17:10:00Z")
        .unwrap();

    let generic_change = vec!["src/handler.rs".to_string()];
    let scip_routed = engine
        .run_chess_critic(&packs, &generic_change, None, Vec::new())
        .unwrap();
    assert!(!scip_routed.selected_packs.is_empty());
    assert!(scip_routed.selected_packs.len() <= MAX_ACTIVE_PACKS);
    assert_eq!(scip_routed.selected_packs[0].pack_id, "security-stride");

    // Steelman enrichment check (`<= 2` active packs + pack blind spots)
    let steelman = engine
        .steelman_challenge_with_packs(
            &SteelmanRequest {
                decision_summary: "Bypass verify_session cache for multi-tenant billing webhook",
                reversibility: Reversibility::OneWayDoor,
                namespace: "team-core",
                egress_mode: "strictly_local",
            },
            &packs,
            &generic_change,
        )
        .unwrap();
    assert!(steelman.active_pack_ids.len() <= MAX_ACTIVE_PACKS);
    assert!(steelman.active_pack_ids.contains(&"security-stride".to_string()));
    assert!(!steelman.pack_blind_spots.is_empty());
}

#[test]
fn ac_04_1_chess_critic_3hop_post_filter_zero_rejected_leakage() {
    assert!((MIN_CRITIC_CONFIDENCE - 0.75).abs() < f64::EPSILON);

    let candidates = vec![
        CriticFinding {
            rule_id: Some("VALID-HIGH".to_string()),
            pack_id: "security-stride".to_string(),
            title: Some("Valid high confidence finding".to_string()),
            severity: Some("critical".to_string()),
            hop_1_trigger: "Client header sets X-Tenant-Id without session binding".to_string(),
            hop_2_propagation: "SQL query filters tenant rows using unverified header".to_string(),
            hop_3_blast_radius: "Cross-tenant PII disclosure (BOLA)".to_string(),
            falsifiable_if: "Tenant ID is extracted solely from signed session claims".to_string(),
            confidence: 0.91,
            target_files: vec!["auth/tenant.rs".to_string()],
            axiom_refs: vec!["AX-002".to_string()],
        },
        CriticFinding {
            rule_id: Some("VALID-BOUNDARY".to_string()),
            pack_id: "distributed-sre".to_string(),
            title: Some("Exact 0.75 boundary".to_string()),
            severity: Some("high".to_string()),
            hop_1_trigger: "Webhook retry lacks idempotency key".to_string(),
            hop_2_propagation: "Duplicate delivery re-runs state transition".to_string(),
            hop_3_blast_radius: "Double ledger entry under network partition".to_string(),
            falsifiable_if: "Unique idempotency_key constraint enforced in DB".to_string(),
            confidence: 0.75,
            target_files: vec!["webhook/handler.rs".to_string()],
            axiom_refs: vec!["AX-001".to_string()],
        },
        CriticFinding {
            rule_id: Some("REJECT-LOW-CONF".to_string()),
            pack_id: "finops-llm".to_string(),
            title: None,
            severity: None,
            hop_1_trigger: "Retry loop present".to_string(),
            hop_2_propagation: "Token usage increases".to_string(),
            hop_3_blast_radius: "Higher monthly bill".to_string(),
            falsifiable_if: "max_retries <= 2".to_string(),
            confidence: 0.7499,
            target_files: Vec::new(),
            axiom_refs: Vec::new(),
        },
        CriticFinding {
            rule_id: Some("REJECT-NAN".to_string()),
            pack_id: "finops-llm".to_string(),
            title: None,
            severity: None,
            hop_1_trigger: "Trigger".to_string(),
            hop_2_propagation: "Propagation".to_string(),
            hop_3_blast_radius: "Blast".to_string(),
            falsifiable_if: "Falsifier".to_string(),
            confidence: f64::NAN,
            target_files: Vec::new(),
            axiom_refs: Vec::new(),
        },
        CriticFinding {
            rule_id: Some("REJECT-INF".to_string()),
            pack_id: "finops-llm".to_string(),
            title: None,
            severity: None,
            hop_1_trigger: "Trigger".to_string(),
            hop_2_propagation: "Propagation".to_string(),
            hop_3_blast_radius: "Blast".to_string(),
            falsifiable_if: "Falsifier".to_string(),
            confidence: f64::INFINITY,
            target_files: Vec::new(),
            axiom_refs: Vec::new(),
        },
        CriticFinding {
            rule_id: Some("REJECT-HOP1".to_string()),
            pack_id: "security-stride".to_string(),
            title: None,
            severity: None,
            hop_1_trigger: "   ".to_string(),
            hop_2_propagation: "Propagation".to_string(),
            hop_3_blast_radius: "Blast".to_string(),
            falsifiable_if: "Falsifier".to_string(),
            confidence: 0.95,
            target_files: Vec::new(),
            axiom_refs: Vec::new(),
        },
        CriticFinding {
            rule_id: Some("REJECT-HOP2".to_string()),
            pack_id: "security-stride".to_string(),
            title: None,
            severity: None,
            hop_1_trigger: "Trigger".to_string(),
            hop_2_propagation: String::new(),
            hop_3_blast_radius: "Blast".to_string(),
            falsifiable_if: "Falsifier".to_string(),
            confidence: 0.95,
            target_files: Vec::new(),
            axiom_refs: Vec::new(),
        },
        CriticFinding {
            rule_id: Some("REJECT-HOP3".to_string()),
            pack_id: "security-stride".to_string(),
            title: None,
            severity: None,
            hop_1_trigger: "Trigger".to_string(),
            hop_2_propagation: "Propagation".to_string(),
            hop_3_blast_radius: "\n\t ".to_string(),
            falsifiable_if: "Falsifier".to_string(),
            confidence: 0.95,
            target_files: Vec::new(),
            axiom_refs: Vec::new(),
        },
        CriticFinding {
            rule_id: Some("REJECT-FALSIFIER".to_string()),
            pack_id: "security-stride".to_string(),
            title: None,
            severity: None,
            hop_1_trigger: "Trigger".to_string(),
            hop_2_propagation: "Propagation".to_string(),
            hop_3_blast_radius: "Blast".to_string(),
            falsifiable_if: "   ".to_string(),
            confidence: 0.99,
            target_files: Vec::new(),
            axiom_refs: Vec::new(),
        },
    ];

    // Defense-in-depth: even passing unfiltered `candidates` directly to `synthesize_rule_drafts_from_findings`
    // MUST reject all 7 invalid candidates (`0` synthesis leakage).
    let direct_drafts = synthesize_rule_drafts_from_findings(&candidates);
    assert_eq!(direct_drafts.len(), 2);
    assert!(direct_drafts.iter().all(|d| !d.rule_id.starts_with("REJECT-")));

    let outcome = filter_critic_candidates(candidates);
    assert_eq!(outcome.accepted.len(), 2);
    assert_eq!(outcome.dropped_count, 7);
    assert!(
        outcome
            .accepted
            .iter()
            .all(|f| f.rule_id.as_deref() == Some("VALID-HIGH")
                || f.rule_id.as_deref() == Some("VALID-BOUNDARY"))
    );

    let reasons: Vec<CriticDropReason> = outcome.dropped.iter().map(|d| d.reason).collect();
    assert!(reasons.contains(&CriticDropReason::ConfidenceBelowThreshold));
    assert!(reasons.contains(&CriticDropReason::NonFiniteConfidence));
    assert!(reasons.contains(&CriticDropReason::EmptyHop1Trigger));
    assert!(reasons.contains(&CriticDropReason::EmptyHop2Propagation));
    assert!(reasons.contains(&CriticDropReason::EmptyHop3BlastRadius));
    assert!(reasons.contains(&CriticDropReason::EmptyFalsifiableIf));

    // Also verify JSON `--candidates-json` entrypoint drops `< 0.75` and missing fields.
    let json_payload = r#"[
      {
        "rule_id": "JSON-OK",
        "pack_id": "distributed-sre",
        "hop_1_trigger": "Unbounded queue",
        "hop_2_propagation": "OOM on burst",
        "hop_3_blast_radius": "Pod crashloop",
        "falsifiable_if": "Bounded channel capacity enforced",
        "confidence": 0.82
      },
      {
        "rule_id": "JSON-DROP-LOW",
        "pack_id": "distributed-sre",
        "hop_1_trigger": "Minor log",
        "hop_2_propagation": "Disk write",
        "hop_3_blast_radius": "Noise",
        "falsifiable_if": "Sampled",
        "confidence": 0.60
      },
      {
        "rule_id": "JSON-DROP-NO-FALSIFIER",
        "pack_id": "distributed-sre",
        "hop_1_trigger": "Lock",
        "hop_2_propagation": "Stall",
        "hop_3_blast_radius": "Timeout",
        "falsifiable_if": "",
        "confidence": 0.90
      }
    ]"#;
    let json_outcome = parse_and_filter_candidates_json(json_payload).unwrap();
    assert_eq!(json_outcome.accepted.len(), 1);
    assert_eq!(json_outcome.accepted[0].rule_id.as_deref(), Some("JSON-OK"));
    assert_eq!(json_outcome.dropped_count, 2);
}
