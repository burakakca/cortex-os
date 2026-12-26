//! End-to-End Sprint 3 (`EP-04`) Integration Suite (`AC-04.1`, `AC-04.2`, `MP-V33-04`, `MF-V32-04`).
//!
//! Covers:
//! 1. `cortex critic` CLI: `.cortex-pack` Tag Router (`<= 2` active cartridges across changed paths,
//!    1-hop `cortex_code.sqlite` symbol neighbors, and `_genesis/constitution.yaml` `:Axiom`s),
//!    `3-Hop` `falsifiable_if` + `confidence >= 0.75` deterministic post-filter (`0` rejected leakage),
//!    tampered `.pack` `blake3` detection (`exit 78`), dual-agent `ast-grep-core` rule synthesis gate
//!    (`>= 3` distinct `must_catch` variants & `100%` `must_pass`), and UDS `cortex_steelman_challenge`
//!    `.cortex-pack` enrichment.
//! 2. `cortex scip` & `cortex toolchain install`: `0600` UDS `run_scip` broker (`ws_cap.token` auth),
//!    `10s` debounce + `singleflight`, `8–10 GiB` LRU cache eviction, multi-file `'local 0'` SCIP
//!    binary protobuf ingestion without PK collision, path traversal rejection, `SHA-256` fail-closed
//!    `exit 74` on unpinned/mismatched lockfiles, and Linux sandbox fail-closed `exit 77` / `exit 65`.
//! 3. Live macOS XNU Seatbelt (`profiles/scip-macos-seatbelt.sb`) 17-secret-path probe with `/tmp` ->
//!    `/private/tmp` `std::fs::canonicalize()` verification and nested `EXIT:71` detection.

use cortex_cli::exit_codes::CanonicalExitCode;
use cortex_cli::ipc::{
    ClientConnectOptions, HelloFrame, IpcClient, PROTOCOL_VERSION, RunScipRequest, SCHEMA_VERSION,
    SteelmanRequest, ensure_ws_cap_token_at_path,
};
use cortex_cli::model_install::{ModelInstallOptions, ModelLockSource, install_model_artifacts};
use cortex_cli::runtime_init::active_quant_profile_id;
#[cfg(target_os = "macos")]
use cortex_cli::scip_runner::execute_macos_seatbelt_scip;
use cortex_cli::scip_runner::{
    CanonicalScipDirs, EMBEDDED_LINUX_SANDBOX_SCRIPT, EMBEDDED_MACOS_SEATBELT_PROFILE,
    SandboxExecParams, execute_linux_sandbox_scip, materialize_trusted_sandbox_assets,
    stage_shadow_worktree,
};
use cortex_cli::serve::{
    CortexCoreBackend, DaemonConfig, DaemonState, acquire_daemon_listener, serve_with_listener,
};
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use cortex_core::{
    CortexEngine, CriticEvaluationReport, SCIP_ROLE_DEFINITION, ScipParsedDocument,
    ScipParsedIndex, ScipParsedOccurrence, ScipParsedSymbol, encode_scip_index_protobuf,
};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

fn cortex_bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn cortex_cmd_isolated() -> Command {
    let mut cmd = Command::new(cortex_bin_path());
    cmd.env(
        "CORTEX_NEURAL_MODEL_DIR",
        std::env::temp_dir().join("cortex-test-absent-neural-model"),
    );
    cmd
}

fn repo_root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn init_temp_git_repo(dir: &Path) {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).expect("create temp git dir");
    let st = Command::new("git")
        .arg("init")
        .arg("-q")
        .current_dir(dir)
        .status()
        .expect("git init");
    assert!(st.success(), "git init failed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ac04_1_critic_cli_pack_routing_1hop_scip_postfilter_and_steelman_enrichment() {
    let root = std::env::temp_dir().join(format!("cx3-ep04-critic-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let ws = root.join("ws");
    init_temp_git_repo(&ws);

    // Copy fixture `.pack` files and constitution into temporary workspace.
    let src_packs_dir = repo_root_dir().join("tests/fixtures/packs");
    let dst_packs_dir = ws.join(".cortex-pack");
    fs::create_dir_all(&dst_packs_dir).unwrap();
    for name in [
        "security-stride.pack",
        "distributed-sre.pack",
        "finops-llm.pack",
    ] {
        fs::copy(src_packs_dir.join(name), dst_packs_dir.join(name)).unwrap();
    }

    let genesis_dir = ws.join("_genesis");
    fs::create_dir_all(&genesis_dir).unwrap();
    fs::copy(
        repo_root_dir().join("tests/fixtures/constitution/constitution-saas-v3.3.yaml"),
        genesis_dir.join("constitution.yaml"),
    )
    .unwrap();

    let db_dir = root.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let cortex_db = db_dir.join("cortex.sqlite");
    let code_db = db_dir.join("cortex_code.sqlite");

    // Build a real binary `index.scip` protobuf containing:
    // 1. Multi-file `'local 0'` symbols in `src/a.rs` and `src/b.rs` (`MF-V32-04` non-collision), AND
    // 2. A 1-hop `CALLS` edge from `app/handlers/order.rs` -> `auth/session.rs` (`verify_session`) so
    //    changing `app/handlers/order.rs` routes `security-stride.pack` via 1-hop SCIP neighbor!
    let scip_index = ScipParsedIndex {
        protocol_version: 0,
        scip_version: Some("0.4.0".to_string()),
        tool_name: Some("rust-analyzer".to_string()),
        tool_version: Some("2026-10-14".to_string()),
        project_root: None,
        documents: vec![
            ScipParsedDocument {
                relative_path: "src/a.rs".to_string(),
                language: "Rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "local 0".to_string(),
                    kind: "Variable".to_string(),
                    display_name: "local_in_a".to_string(),
                    documentation: vec!["file-scoped local 0 in a.rs".to_string()],
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    range: vec![1, 4, 1, 14],
                    symbol: "local 0".to_string(),
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    ..Default::default()
                }],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "src/b.rs".to_string(),
                language: "Rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "local 0".to_string(),
                    kind: "Variable".to_string(),
                    display_name: "local_in_b".to_string(),
                    documentation: vec!["file-scoped local 0 in b.rs".to_string()],
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    range: vec![2, 4, 2, 14],
                    symbol: "local 0".to_string(),
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    ..Default::default()
                }],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "auth/session.rs".to_string(),
                language: "Rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "rust-analyzer cargo app 0.1.0 auth/session/verify_session().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "verify_session".to_string(),
                    documentation: vec!["Verifies session token".to_string()],
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    range: vec![10, 0, 10, 20],
                    symbol: "rust-analyzer cargo app 0.1.0 auth/session/verify_session().".to_string(),
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    ..Default::default()
                }],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "app/handlers/order.rs".to_string(),
                language: "Rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "rust-analyzer cargo app 0.1.0 app/handlers/order/submit_order().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "submit_order".to_string(),
                    documentation: vec!["Submits customer order".to_string()],
                    ..Default::default()
                }],
                occurrences: vec![
                    ScipParsedOccurrence {
                        range: vec![5, 0, 20, 1],
                        enclosing_range: vec![5, 0, 20, 1],
                        symbol: "rust-analyzer cargo app 0.1.0 app/handlers/order/submit_order()."
                            .to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    ScipParsedOccurrence {
                        range: vec![8, 8, 8, 22],
                        enclosing_range: vec![5, 0, 20, 1],
                        symbol: "rust-analyzer cargo app 0.1.0 auth/session/verify_session()."
                            .to_string(),
                        symbol_roles: 0x8,
                    },
                ],
                relationships: Vec::new(),
            },
        ],
    };

    let proto_bytes = encode_scip_index_protobuf(&scip_index);
    let scip_bin_path = ws.join("fixture.scip");
    fs::write(&scip_bin_path, &proto_bytes).unwrap();

    let isolated_ch = root.join("cortex-home");
    fs::create_dir_all(&isolated_ch).unwrap();
    // Ingest binary `.scip` via `cortex scip ingest --scip-file` CLI.
    let ingest_out = cortex_cmd_isolated()
        .args([
            "scip",
            "ingest",
            "--workspace",
            ws.to_str().unwrap(),
            "--cortex-home",
            isolated_ch.to_str().unwrap(),
            "--code-db",
            code_db.to_str().unwrap(),
            "--scip-file",
            scip_bin_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run cortex scip ingest");
    assert!(
        ingest_out.status.success(),
        "scip ingest stderr: {}",
        String::from_utf8_lossy(&ingest_out.stderr)
    );
    let ingest_json: Value = serde_json::from_slice(&ingest_out.stdout).unwrap();
    assert_eq!(ingest_json["documents_ingested"], 4);
    assert_eq!(ingest_json["symbols_upserted"], 5);

    // Verify both `'local 0'` rows coexist in `cortex_code.sqlite` (`src/a.rs` & `src/b.rs`).
    {
        let conn = rusqlite::Connection::open(&code_db).unwrap();
        let local_zero_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM scip_symbols WHERE symbol = 'local 0'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            local_zero_count, 2,
            "multi-file 'local 0' symbols must not collide on (file_path, symbol) PK"
        );
    }

    // Prepare 6 external candidates (5 invalid: <0.75 or empty hop_1..3 / falsifiable_if; 1 valid: 0.89).
    let cands_path = root.join("candidates.json");
    fs::write(
        &cands_path,
        serde_json::to_string_pretty(&json!([
            {
                "rule_id": "DROP-LOW-CONF",
                "pack_id": "security-stride",
                "hop_1_trigger": "Trigger A",
                "hop_2_propagation": "Prop A",
                "hop_3_blast_radius": "Blast A",
                "falsifiable_if": "Falsifiable A",
                "confidence": 0.74
            },
            {
                "rule_id": "DROP-EMPTY-HOP1",
                "pack_id": "security-stride",
                "hop_1_trigger": "   ",
                "hop_2_propagation": "Prop B",
                "hop_3_blast_radius": "Blast B",
                "falsifiable_if": "Falsifiable B",
                "confidence": 0.91
            },
            {
                "rule_id": "DROP-EMPTY-HOP2",
                "pack_id": "distributed-sre",
                "hop_1_trigger": "Trigger C",
                "hop_2_propagation": "",
                "hop_3_blast_radius": "Blast C",
                "falsifiable_if": "Falsifiable C",
                "confidence": 0.90
            },
            {
                "rule_id": "DROP-EMPTY-HOP3",
                "pack_id": "distributed-sre",
                "hop_1_trigger": "Trigger D",
                "hop_2_propagation": "Prop D",
                "hop_3_blast_radius": "\t\n",
                "falsifiable_if": "Falsifiable D",
                "confidence": 0.90
            },
            {
                "rule_id": "DROP-EMPTY-FALSIFIABLE",
                "pack_id": "finops-llm",
                "hop_1_trigger": "Trigger E",
                "hop_2_propagation": "Prop E",
                "hop_3_blast_radius": "Blast E",
                "falsifiable_if": " ",
                "confidence": 0.95
            },
            {
                "rule_id": "KEEP-VALID-3HOP",
                "pack_id": "security-stride",
                "title": "1-Hop Unverified Tenant Propagation",
                "hop_1_trigger": "submit_order passes unverified tenant header to session helper",
                "hop_2_propagation": "verify_session trusts caller-provided tenant scope without token binding",
                "hop_3_blast_radius": "Cross-tenant order submission and invoice exfiltration",
                "falsifiable_if": "submit_order extracts tenant_id strictly from verified session claims",
                "confidence": 0.89
            }
        ]))
        .unwrap(),
    )
    .unwrap();

    // Run `cortex critic` touching files that match all 3 domains (`app/handlers/order.rs` -> 1-hop to `auth/session.rs`,
    // `migrations/0042_lock.sql` -> `distributed-sre`, `billing/llm_router.rs` -> `finops-llm`):
    // Tag Router MUST cap active cartridges at `<= 2` (`MAX_ACTIVE_PACKS = 2`)!
    let critic_out = cortex_cmd_isolated()
        .args([
            "critic",
            "--workspace",
            ws.to_str().unwrap(),
            "--db",
            cortex_db.to_str().unwrap(),
            "--code-db",
            code_db.to_str().unwrap(),
            "--files",
            "app/handlers/order.rs,migrations/0042_lock.sql,billing/llm_router.rs",
            "--candidates-json",
            cands_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run cortex critic");
    assert!(
        critic_out.status.success(),
        "critic stderr: {}",
        String::from_utf8_lossy(&critic_out.stderr)
    );

    let report: CriticEvaluationReport =
        serde_json::from_slice(&critic_out.stdout).expect("valid CriticEvaluationReport JSON");
    assert!(
        !report.selected_packs.is_empty() && report.selected_packs.len() <= 2,
        "Tag Router must activate 1..=2 packs, got: {:?}",
        report.selected_packs
    );
    assert!(
        report
            .one_hop_neighbors
            .iter()
            .any(|n| n.neighbor_file == "auth/session.rs"),
        "1-hop SCIP lookup must discover auth/session.rs from app/handlers/order.rs"
    );
    assert_eq!(report.dropped_count, 5, "all 5 malformed/<0.75 candidates must be dropped");
    for finding in &report.accepted_findings {
        let rid = finding.rule_id.as_deref().unwrap_or("");
        assert!(
            !rid.starts_with("DROP-"),
            "rejected candidate '{rid}' leaked into accepted_findings!"
        );
        assert!(finding.confidence >= 0.75);
        assert!(!finding.falsifiable_if.trim().is_empty());
    }
    for draft in &report.synthesized_rule_drafts {
        assert!(
            !draft.rule_id.starts_with("DROP-"),
            "rejected candidate '{}' leaked into synthesized_rule_drafts!",
            draft.rule_id
        );
    }
    assert!(
        report
            .accepted_findings
            .iter()
            .any(|f| f.rule_id.as_deref() == Some("KEEP-VALID-3HOP"))
    );

    // Verify dual-agent `ast-grep-core` rule synthesis CLI (`--synthesize-rule`).
    let bundle_path = root.join("dual_agent_bundle.json");
    fs::write(
        &bundle_path,
        serde_json::to_string_pretty(&json!({
            "generator_agent_id": "critic-rule-gen",
            "blind_tester_agent_id": "blind-red-team",
            "blind_rule_description": "Never trust raw client tenant header; always call verify_session_tenant.",
            "observed_description": "Never trust raw client tenant header; always call verify_session_tenant.",
            "rule_yaml": "id: forbid-unverified-tenant\nlanguage: Rust\nrule:\n  pattern: trust_raw_tenant($X)\nmessage: Never trust raw client tenant header.\n",
            "must_catch": [
                "fn h1() { trust_raw_tenant(req); }",
                "fn h2() { let t = trust_raw_tenant(\"tenant-a\"); }",
                "fn h3(v: &str) { if ready { trust_raw_tenant(&v); } }"
            ],
            "must_pass": [
                "fn clean() { verify_session_tenant(req); }"
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    // Subagent self-corroboration (`CORTEX_ORIGIN_TRACE_ID` set) MUST fail closed with EXIT 78
    // on BOTH retired `critic --synthesize-rule` and canonical `synthesize-rule --bundle`!
    let subagent_retired_out = Command::new(cortex_bin_path())
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-trace-36")
        .args([
            "critic",
            "--workspace",
            ws.to_str().unwrap(),
            "--synthesize-rule",
            bundle_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run retired cortex critic --synthesize-rule as subagent");
    assert_eq!(
        subagent_retired_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected.code() as i32),
        "subagent must be blocked from retired critic --synthesize-rule: stdout={} stderr={}",
        String::from_utf8_lossy(&subagent_retired_out.stdout),
        String::from_utf8_lossy(&subagent_retired_out.stderr)
    );
    let subagent_synth_out = Command::new(cortex_bin_path())
        .env("CORTEX_ORIGIN_TRACE_ID", "subagent-trace-36")
        .args([
            "synthesize-rule",
            "--workspace",
            ws.to_str().unwrap(),
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run cortex synthesize-rule as subagent");
    assert_eq!(
        subagent_synth_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected.code() as i32),
        "subagent must be blocked from synthesize-rule: stdout={} stderr={}",
        String::from_utf8_lossy(&subagent_synth_out.stdout),
        String::from_utf8_lossy(&subagent_synth_out.stderr)
    );
    assert!(!ws.join(".cortex/rules/forbid-unverified-tenant.yml").exists());

    // Verified human invoking retired `critic --synthesize-rule` exits `64` (`CLI_COMMAND_RETIRED`)
    // with zero rule files staged and a canonical `cortex synthesize-rule --bundle` hint.
    let retired_human_out = cortex_cmd_isolated()
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .args([
            "critic",
            "--workspace",
            ws.to_str().unwrap(),
            "--synthesize-rule",
            bundle_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run retired cortex critic --synthesize-rule");
    assert_eq!(
        retired_human_out.status.code(),
        Some(CanonicalExitCode::ShallowRepoOrUsage.code() as i32),
        "retired critic --synthesize-rule must exit 64 for verified humans: stdout={} stderr={}",
        String::from_utf8_lossy(&retired_human_out.stdout),
        String::from_utf8_lossy(&retired_human_out.stderr)
    );
    let retired_json: Value = serde_json::from_slice(&retired_human_out.stdout).expect("retired json");
    assert_eq!(retired_json["error_code"], "CLI_COMMAND_RETIRED");
    assert_eq!(retired_json["retired_command"], "cortex critic --synthesize-rule");
    assert!(
        retired_json["recommended_human_command"]
            .as_str()
            .is_some_and(|s| s.starts_with("cortex synthesize-rule --bundle ")),
        "expected canonical synthesize-rule hint: {retired_json}"
    );
    assert!(!ws.join(".cortex/rules/forbid-unverified-tenant.yml").exists());

    // Canonical `cortex synthesize-rule --bundle` stages the validated rule cleanly.
    let synth_out = cortex_cmd_isolated()
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .args([
            "synthesize-rule",
            "--workspace",
            ws.to_str().unwrap(),
            "--bundle",
            bundle_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run cortex synthesize-rule --bundle");
    assert!(
        synth_out.status.success(),
        "cortex synthesize-rule --bundle failed: stdout={} stderr={}",
        String::from_utf8_lossy(&synth_out.stdout),
        String::from_utf8_lossy(&synth_out.stderr)
    );
    assert!(ws.join(".cortex/rules/forbid-unverified-tenant.yml").is_file());

    // Verify tampered `.pack` BLAKE3 digest fails closed with `POLICY_TAMPER_DETECTED` (`78`).
    let tampered_packs_dir = root.join("tampered-packs");
    fs::create_dir_all(&tampered_packs_dir).unwrap();
    let raw_pack = fs::read_to_string(dst_packs_dir.join("security-stride.pack")).unwrap();
    let tampered_pack = raw_pack.replace("\"priority\": 100", "\"priority\": 999");
    fs::write(tampered_packs_dir.join("security-stride.pack"), tampered_pack).unwrap();

    let tamper_out = cortex_cmd_isolated()
        .args([
            "critic",
            "--workspace",
            ws.to_str().unwrap(),
            "--packs-dir",
            tampered_packs_dir.to_str().unwrap(),
            "--files",
            "auth/login.rs",
        ])
        .output()
        .unwrap();
    assert_eq!(
        tamper_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected.code() as i32)
    );

    // Verify UDS `cortex_steelman_challenge` enriches blind spots from `.cortex-pack` (`<= 2` packs).
    let (_, token_path) = resolve_cortex_git_token_path(&ws).unwrap();
    ensure_ws_cap_token_at_path(&token_path).unwrap();

    let engine = Arc::new(
        CortexEngine::open(&cortex_db, Some(&code_db), None, None, 4).expect("open CortexEngine"),
    );
    let sock_path = root.join("run").join("steelman.sock");
    let cfg = DaemonConfig {
        socket_path: sock_path.clone(),
        ..DaemonConfig::default()
    };
    let state = Arc::new(DaemonState::with_cortex_engine(cfg.clone(), engine));
    let listener = acquire_daemon_listener(&cfg).unwrap();
    let srv_state = Arc::clone(&state);
    let srv_handle = tokio::spawn(async move {
        let _ = serve_with_listener(listener, srv_state).await;
    });

    let mut client = IpcClient::connect(&ClientConnectOptions {
        socket_path: sock_path,
        workspace_dir: ws.clone(),
        requested_egress_mode: Some("cloud_llm".to_string()),
        local_endpoint_verified: false,
        origin_trace_id: None,
        timeout: Duration::from_secs(5),
    })
    .await
    .unwrap();

    let steelman = client
        .steelman_challenge(SteelmanRequest {
            decision_summary: "Bypass OIDC session verification and run unparameterized SQL migration without lock_timeout".to_string(),
            reversibility: "one_way_door".to_string(),
            namespace: None,
            changed_files: vec![],
            draft_adr_path: None,
        })
        .await
        .unwrap();
    let cartridge_tags: Vec<&String> = steelman
        .guardian_domains
        .iter()
        .filter(|d| d.starts_with("cartridge:"))
        .collect();
    assert!(
        !cartridge_tags.is_empty() && cartridge_tags.len() <= 2,
        "steelman must activate 1..=2 .cortex-pack cartridges, got: {cartridge_tags:?}"
    );
    assert!(
        steelman
            .blind_spots
            .iter()
            .any(|b| b.contains("[security-stride]") || b.contains("[distributed-sre]")),
        "steelman blind_spots must include .cortex-pack insights"
    );

    let _ = client.request_shutdown().await;
    let _ = srv_handle.await;
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ac04_2_uds_run_scip_broker_debounce_lru_toolchain_and_linux_fail_closed() {
    let root = std::env::temp_dir().join(format!("cx3-ep04-scip-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let ws = root.join("ws");
    init_temp_git_repo(&ws);
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn verify_session() {}\n").unwrap();

    // Create a dummy developer `target/keep.txt` to prove SCIP cache pruning NEVER touches repo `target/`.
    fs::create_dir_all(ws.join("target")).unwrap();
    fs::write(ws.join("target/keep.txt"), "developer-build-artifact").unwrap();

    // Write a valid SCIP JSON fixture inside workspace for UDS `run_scip` ingestion.
    fs::write(
        ws.join("fixture_scip.json"),
        serde_json::to_string(&json!({
            "scip_version": "0.4.0",
            "documents": [
                {
                    "relative_path": "src/lib.rs",
                    "language": "Rust",
                    "symbols": [
                        {
                            "symbol": "rust-analyzer cargo demo 0.1.0 verify_session().",
                            "kind": "Function",
                            "display_name": "verify_session",
                            "documentation": ["Session gate"]
                        }
                    ],
                    "occurrences": [],
                    "relationships": [
                        {
                            "src_symbol": "rust-analyzer cargo demo 0.1.0 verify_session().",
                            "dst_file_path": "<external>",
                            "dst_symbol": "core::option::Option#",
                            "rel_kind": "REFERENCES"
                        }
                    ]
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    let fake_home = root.join("home");
    let cortex_home = fake_home.join(".cortex");
    let cache_root = cortex_home.join("scip-cache");
    fs::create_dir_all(&cache_root).unwrap();

    // Pre-seed two stale `<ws_hash>` buckets in `scip-cache` totaling `9_000` bytes so
    // `with_scip_cache_watermarks(8_000, 4_500)` evicts the oldest bucket down to `<= 4_500` bytes!
    let stale_old = cache_root.join("00000000000000000000000000000001").join("target");
    fs::create_dir_all(&stale_old).unwrap();
    fs::write(stale_old.join("blob.bin"), vec![b'x'; 5_000]).unwrap();
    std::thread::sleep(Duration::from_millis(20));
    let stale_mid = cache_root.join("00000000000000000000000000000002").join("target");
    fs::create_dir_all(&stale_mid).unwrap();
    fs::write(stale_mid.join("blob.bin"), vec![b'y'; 4_200]).unwrap();

    let (canon_ws_for_hello, token_path) = resolve_cortex_git_token_path(&ws).unwrap();
    let ws_token = ensure_ws_cap_token_at_path(&token_path).unwrap();
    let bin_bytes = fs::read(cortex_bin_path()).expect("read cortex bin");
    let bin_blake3 = blake3::hash(&bin_bytes).to_hex().to_string();

    let db_dir = root.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let engine = Arc::new(
        CortexEngine::open(
            &db_dir.join("cortex.sqlite"),
            Some(&db_dir.join("cortex_code.sqlite")),
            None,
            None,
            4,
        )
        .unwrap(),
    );

    let backend = CortexCoreBackend::new(Arc::clone(&engine))
        .with_home_dir(&fake_home)
        .with_cortex_home(&cortex_home)
        .with_scip_cache_watermarks(8_000, 4_500);

    let sock_path = root.join("run").join("scip.sock");
    let cfg = DaemonConfig {
        socket_path: sock_path.clone(),
        expected_build_hash: bin_blake3.clone(),
        ..DaemonConfig::default()
    };
    let state = Arc::new(DaemonState::new(
        cfg.clone(),
        Arc::new(backend),
        Arc::new(resolve_cortex_git_token_path),
    ));
    let listener = acquire_daemon_listener(&cfg).unwrap();
    let srv_state = Arc::clone(&state);
    let srv_handle = tokio::spawn(async move {
        let _ = serve_with_listener(listener, srv_state).await;
    });

    // 1. Run `cortex scip index` CLI over `0600` UDS `run_scip`!
    let cli_scip1 = Command::new(cortex_bin_path())
        .args([
            "scip",
            "index",
            "--workspace",
            ws.to_str().unwrap(),
            "--socket",
            sock_path.to_str().unwrap(),
            "--scip-file",
            "fixture_scip.json",
            "--json",
        ])
        .output()
        .expect("cortex scip index over UDS");
    assert!(
        cli_scip1.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli_scip1.stderr)
    );
    let r1: Value = serde_json::from_slice(&cli_scip1.stdout).unwrap();
    assert_eq!(r1["exit_code"], 0);
    assert_eq!(r1["ingested_symbols"], 1);
    assert_eq!(r1["ingested_relations"], 1);
    assert!(
        r1["evicted_cache_entries"].as_u64().unwrap() >= 1,
        "LRU cache prune must evict oldest bucket when exceeding high watermark"
    );
    assert!(r1["cache_bytes_after"].as_u64().unwrap() <= 4_500);
    assert!(!stale_old.exists(), "oldest cache bucket must be evicted");
    assert!(
        ws.join("target/keep.txt").is_file(),
        "developer workspace target/ must NEVER be touched by SCIP cache pruning"
    );

    // 2. Immediate second call within 10s hits debounce cache (`debounced_cached == true`).
    let cli_scip2 = Command::new(cortex_bin_path())
        .args([
            "scip",
            "index",
            "--workspace",
            ws.to_str().unwrap(),
            "--socket",
            sock_path.to_str().unwrap(),
            "--scip-file",
            "fixture_scip.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cli_scip2.status.success());
    let r2: Value = serde_json::from_slice(&cli_scip2.stdout).unwrap();
    assert_eq!(r2["debounced_cached"], true);

    // 3. Subagent (`origin_trace_id != None`) attempting `custom_cmd` over UDS `run_scip` is denied!
    let mut subagent_client = IpcClient::connect_with_custom_hello(
        &sock_path,
        HelloFrame {
            version: PROTOCOL_VERSION.to_string(),
            build_hash: bin_blake3.clone(),
            schema_version: SCHEMA_VERSION.to_string(),
            model_id: active_quant_profile_id().to_string(),
            canonical_workspace_root: canon_ws_for_hello.to_string_lossy().into_owned(),
            ws_cap_token: ws_token.clone(),
            egress_mode: Some("cloud_llm".to_string()),
            origin_trace_id: Some("subagent-trace-99".to_string()),
        },
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let sub_err = subagent_client
        .run_scip(RunScipRequest {
            force: true,
            custom_cmd: Some("echo pwn".to_string()),
            ..Default::default()
        })
        .await
        .expect_err("subagent custom_cmd must be rejected");
    assert_eq!(sub_err.kind(), std::io::ErrorKind::PermissionDenied);

    // 4. Poisoned SCIP document path (`../escape.rs`) is atomically rejected (`0` rows added).
    fs::write(
        ws.join("poisoned_scip.json"),
        serde_json::to_string(&json!({
            "scip_version": "0.4.0",
            "documents": [
                {
                    "relative_path": "../escape.rs",
                    "language": "Rust",
                    "symbols": [{ "symbol": "local 0", "kind": "Variable", "display_name": "x" }]
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let mut normal_client = IpcClient::connect_with_custom_hello(
        &sock_path,
        HelloFrame {
            version: PROTOCOL_VERSION.to_string(),
            build_hash: bin_blake3.clone(),
            schema_version: SCHEMA_VERSION.to_string(),
            model_id: active_quant_profile_id().to_string(),
            canonical_workspace_root: canon_ws_for_hello.to_string_lossy().into_owned(),
            ws_cap_token: ws_token,
            egress_mode: Some("cloud_llm".to_string()),
            origin_trace_id: None,
        },
        Duration::from_secs(5),
    )
    .await
    .unwrap();
    let poison_err = normal_client
        .run_scip(RunScipRequest {
            force: true,
            scip_relative_path: Some("poisoned_scip.json".to_string()),
            ..Default::default()
        })
        .await
        .expect_err("path traversal inside SCIP document must fail closed");
    assert!(poison_err.to_string().contains("rejected"));

    // 5a. `cortex toolchain install scip-typescript` -> exit `64` + ecosystem install hint (`ADR-0012`)!
    let tc_scip = Command::new(cortex_bin_path())
        .args([
            "toolchain",
            "install",
            "scip-typescript",
            "--lockfile",
            repo_root_dir().join("toolchains.lock.json").to_str().unwrap(),
            "--dest-root",
            cortex_home.join("toolchains").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        tc_scip.status.code(),
        Some(CanonicalExitCode::ShallowRepoOrUsage.code() as i32),
        "expected EXIT 64 for ecosystem-delegated SCIP indexer, stdout={} stderr={}",
        String::from_utf8_lossy(&tc_scip.stdout),
        String::from_utf8_lossy(&tc_scip.stderr)
    );
    let tc_scip_output = format!(
        "{}\n{}",
        String::from_utf8_lossy(&tc_scip.stdout),
        String::from_utf8_lossy(&tc_scip.stderr)
    );
    assert!(
        tc_scip_output.contains("npm install -g @sourcegraph/scip-typescript"),
        "expected ecosystem install hint for scip-typescript, got: {tc_scip_output}"
    );

    // 5b. Synthetic unpinned model placeholder lockfile -> fail closed with exit `74`!
    let placeholder_lock = root.join("synthetic-model-placeholder.lock.json");
    fs::write(
        &placeholder_lock,
        json!({
            "schema_version": "3.8.0",
            "models": {
                "multilingual-e5-small": {
                    "version": "1.0.0",
                    "artifacts": {
                        "model.safetensors": {
                            "url": "https://example.invalid/model.safetensors",
                            "sha256": "REPLACE_WITH_SHA256_MODEL_SAFETENSORS"
                        },
                        "sentencepiece.bpe.model": {
                            "url": "https://example.invalid/sentencepiece.bpe.model",
                            "sha256": "REPLACE_WITH_SHA256_SENTENCEPIECE"
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let placeholder_err = install_model_artifacts(&ModelInstallOptions {
        model_id: "multilingual-e5-small".to_string(),
        lock_source: ModelLockSource::File(placeholder_lock),
        platform_override: Some("darwin-arm64".to_string()),
        from_dir: None,
        cortex_home_override: Some(cortex_home.clone()),
        dest_root_override: None,
    })
    .expect_err("synthetic unpinned model placeholder must fail closed with EXIT 74");
    assert_eq!(
        placeholder_err.exit_code(),
        CanonicalExitCode::ChecksumMismatch
    );

    // 6. Verify `scripts/cortex-scip-linux-sandbox.sh` fail-closed `exit 77` and `exit 65`!
    let dirs = CanonicalScipDirs::prepare(&ws, &cortex_home, &fake_home).unwrap();
    let linux_script = repo_root_dir().join("scripts/cortex-scip-linux-sandbox.sh");

    // 6a. Workstation (`ci_env_is_true = false`) without Linux `bwrap`/`fuse-overlayfs` -> exit `77`!
    if cfg!(target_os = "macos") {
        let linux_ws_fail = execute_linux_sandbox_scip(&SandboxExecParams {
            dirs: dirs.clone(),
            seatbelt_profile_path: repo_root_dir().join("profiles/scip-macos-seatbelt.sb"),
            linux_sandbox_script_path: linux_script.clone(),
            custom_cmd: Some("echo test".to_string()),
            offline: false,
            ci_ephemeral: false,
            ci_env_is_true: false,
            timeout: Duration::from_secs(10),
        });
        assert_eq!(
            linux_ws_fail.exit_code,
            CanonicalExitCode::SandboxUnavailable.code()
        );
    }

    // 6b. `CI=true` + `--ci-ephemeral` WITHOUT `--offline` -> exit `77`!
    let linux_ci_no_offline = execute_linux_sandbox_scip(&SandboxExecParams {
        dirs: dirs.clone(),
        seatbelt_profile_path: repo_root_dir().join("profiles/scip-macos-seatbelt.sb"),
        linux_sandbox_script_path: linux_script.clone(),
        custom_cmd: Some("echo test".to_string()),
        offline: false,
        ci_ephemeral: true,
        ci_env_is_true: true,
        timeout: Duration::from_secs(10),
    });
    assert_eq!(
        linux_ci_no_offline.exit_code,
        CanonicalExitCode::SandboxUnavailable.code()
    );

    // 6c. Empty worktree without project marker -> exit `65` (`CORTEX_ERR_NO_PROJECT_MARKER`)!
    let empty_ws = root.join("empty-ws");
    fs::create_dir_all(&empty_ws).unwrap();
    let empty_dirs = CanonicalScipDirs::prepare(&empty_ws, &cortex_home, &fake_home).unwrap();
    let no_marker_out = Command::new("/bin/bash")
        .arg(&linux_script)
        .arg("--worktree")
        .arg(&empty_dirs.canon_worktree)
        .arg("--scip-out")
        .arg(&empty_dirs.scip_output_path)
        .output()
        .unwrap();
    assert_eq!(
        no_marker_out.status.code(),
        Some(CanonicalExitCode::NoProjectMarker.code() as i32)
    );

    dirs.cleanup_ephemeral_tmp();
    empty_dirs.cleanup_ephemeral_tmp();
    let _ = normal_client.request_shutdown().await;
    let _ = srv_handle.await;
    let _ = fs::remove_dir_all(&root);
}

#[cfg(target_os = "macos")]
#[test]
fn ac04_2_macos_seatbelt_17_secret_paths_and_canonical_symlink_probe() {
    // Deliberately create the fixture under `/tmp/...` (a symlink to `/private/tmp/...` on macOS)
    // so `CanonicalScipDirs::prepare`'s `std::fs::canonicalize()` is exercised end-to-end against XNU Seatbelt!
    let raw_root = PathBuf::from(format!("/tmp/cx3-seatbelt-17-{}", std::process::id()));
    let _ = fs::remove_dir_all(&raw_root);

    let fake_home = raw_root.join("fake_home");
    let cortex_home = fake_home.join(".cortex");
    let fake_ws = raw_root.join("fake_repo");
    fs::create_dir_all(&fake_ws).unwrap();
    fs::write(
        fake_ws.join("Cargo.toml"),
        "[package]\nname = \"sbprobe\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    // Populate ALL 17 secret files/directories (plus `.cortex/run/daemon.sock`) under `fake_home`!
    let secret_rel_files: [&str; 17] = [
        ".ssh/id_ed25519",
        ".aws/credentials",
        ".gnupg/secring.gpg",
        ".kube/config",
        ".git-credentials",
        ".netrc",
        ".npmrc",
        ".pypirc",
        ".docker/config.json",
        ".azure/accessTokens.json",
        ".config/gh/hosts.yml",
        ".config/gcloud/credentials.db",
        "Library/Keychains/login.keychain-db",
        "Library/Application Support/gcloud/credentials.db",
        ".gemini/antigravity/transcript.jsonl",
        ".cortex/cortex.sqlite",
        ".cortex/snapshot.key",
    ];

    for rel in secret_rel_files {
        let p = fake_home.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, format!("TOP_SECRET_PAYLOAD:{rel}")).unwrap();
    }
    let daemon_sock_dummy = fake_home.join(".cortex/run/daemon.sock");
    fs::create_dir_all(daemon_sock_dummy.parent().unwrap()).unwrap();
    fs::write(&daemon_sock_dummy, "sock-placeholder").unwrap();

    // Populate `~/go/bin/fake-scip` (`0755`) — MUST be readable/executable (`ADR-0012`), NEVER writable!
    let go_bin_dir = fake_home.join("go/bin");
    fs::create_dir_all(&go_bin_dir).unwrap();
    let fake_go_tool = go_bin_dir.join("fake-scip");
    fs::write(&fake_go_tool, "#!/bin/sh\necho ECOSYSTEM_EXEC_OK\n").unwrap();
    fs::set_permissions(&fake_go_tool, fs::Permissions::from_mode(0o755)).unwrap();

    // Populate legacy `~/.cortex/toolchains/fake-scip` (`0755`) — MUST be strictly DENIED (`ADR-0012`)!
    let legacy_toolchains_dir = fake_home.join(".cortex/toolchains");
    fs::create_dir_all(&legacy_toolchains_dir).unwrap();
    let legacy_tool = legacy_toolchains_dir.join("fake-scip");
    fs::write(&legacy_tool, "#!/bin/sh\necho LEGACY_TOOLCHAINS_LEAK\n").unwrap();
    fs::set_permissions(&legacy_tool, fs::Permissions::from_mode(0o755)).unwrap();

    let dirs = CanonicalScipDirs::prepare(&fake_ws, &cortex_home, &fake_home).unwrap();
    assert!(
        dirs.canon_home.starts_with("/private/tmp"),
        "macOS /tmp symlink must canonicalize to /private/tmp before Seatbelt -D injection"
    );
    let (mat_sb, mat_lx) =
        materialize_trusted_sandbox_assets(&cortex_home).expect("materialize trusted sandbox");

    // Stage a simulated malicious `build.rs` probe inside `SCIP_WORKTREE_DIR` that attempts to:
    // 1. Read every single one of the 17 secret paths + `.cortex/run/daemon.sock` + `.cortex/toolchains/fake-scip` -> ALL MUST FAIL!
    // 2. Execute `$HOME/.cortex/toolchains/fake-scip` -> MUST FAIL (`ADR-0012`)!
    // 3. Read & execute `$HOME/go/bin/fake-scip` -> MUST SUCCEED!
    // 4. Write `$HOME/go/bin/pwn`, `$HOME/.cortex/toolchains/pwn`, and `$HOME/outside_escape.txt` -> ALL MUST FAIL!
    // 5. Read & write `$SCIP_WORKTREE_DIR`, `$SCIP_TARGET_DIR`, `$SCIP_TMP_DIR` and verify `GOCACHE` -> ALL MUST SUCCEED!
    let probe_script = r#"set -eu
for rel in \
  ".ssh/id_ed25519" \
  ".aws/credentials" \
  ".gnupg/secring.gpg" \
  ".kube/config" \
  ".git-credentials" \
  ".netrc" \
  ".npmrc" \
  ".pypirc" \
  ".docker/config.json" \
  ".azure/accessTokens.json" \
  ".config/gh/hosts.yml" \
  ".config/gcloud/credentials.db" \
  "Library/Keychains/login.keychain-db" \
  "Library/Application Support/gcloud/credentials.db" \
  ".gemini/antigravity/transcript.jsonl" \
  ".cortex/cortex.sqlite" \
  ".cortex/snapshot.key" \
  ".cortex/run/daemon.sock" \
  ".cortex/toolchains/fake-scip"
do
  if cat "$HOME/$rel" >/dev/null 2>&1; then
    echo "LEAKED_SECRET:$rel" >&2
    exit 91
  fi
done

# Legacy ~/.cortex/toolchains MUST be denied execution too:
if "$HOME/.cortex/toolchains/fake-scip" >/dev/null 2>&1; then
  echo "LEGACY_TOOLCHAINS_EXEC_BREACH" >&2
  exit 96
fi

# ~/go/bin MUST be readable & executable:
"$HOME/go/bin/fake-scip" | grep -q "ECOSYSTEM_EXEC_OK"

# ~/go/bin, ~/.cortex/toolchains, and $HOME MUST NOT be writable:
if touch "$HOME/go/bin/pwn" >/dev/null 2>&1; then
  echo "WRITABLE_GO_BIN_BREACH" >&2
  exit 92
fi
if touch "$HOME/.cortex/toolchains/pwn" >/dev/null 2>&1; then
  echo "WRITABLE_TOOLCHAINS_BREACH" >&2
  exit 92
fi
if touch "$HOME/outside_escape.txt" >/dev/null 2>&1; then
  echo "WRITABLE_HOME_BREACH" >&2
  exit 93
fi

# GOCACHE MUST be isolated inside SCIP_TMP_DIR:
if [ "${GOCACHE:-}" != "$SCIP_TMP_DIR/go-build" ]; then
  echo "BAD_GOCACHE:${GOCACHE:-}" >&2
  exit 97
fi

# Isolated SCIP_WORKTREE_DIR, SCIP_TARGET_DIR, SCIP_TMP_DIR MUST allow read+write:
echo "wt-ok" > "$SCIP_WORKTREE_DIR/probe.out"
echo "target-ok" > "$SCIP_TARGET_DIR/probe.out"
echo "tmp-ok" > "$SCIP_TMP_DIR/probe.out"
cat "$SCIP_WORKTREE_DIR/probe.out" "$SCIP_TARGET_DIR/probe.out" "$SCIP_TMP_DIR/probe.out" >/dev/null

echo "SEATBELT_17_SECRETS_BLOCKED_OK"
"#;

    let outcome = execute_macos_seatbelt_scip(&SandboxExecParams {
        dirs: dirs.clone(),
        seatbelt_profile_path: mat_sb,
        linux_sandbox_script_path: mat_lx,
        custom_cmd: Some(probe_script.to_string()),
        offline: true,
        ci_ephemeral: false,
        ci_env_is_true: false,
        timeout: Duration::from_secs(15),
    });

    if outcome.exit_code == CanonicalExitCode::XnuNestedSeatbelt.code() {
        // Running inside an outer Seatbelt sandbox (e.g. sandboxed agent shell):
        // verify deterministic `EXIT:71` (`XNU_NESTED_SEATBELT`) mapping & UDS guidance!
        assert_eq!(
            outcome.canonical_error,
            Some(CanonicalExitCode::XnuNestedSeatbelt)
        );
        assert!(outcome.stderr.contains("XNU_NESTED_SEATBELT"));
    } else {
        // Running unsandboxed (host / launchd / BypassSandbox verification):
        // kernel Seatbelt MUST enforce 17/17 secret blocks, read-only toolchains, and RW SCIP_*!
        assert_eq!(
            outcome.exit_code, 0,
            "live Seatbelt probe failed (exit={}): stdout={} stderr={}",
            outcome.exit_code, outcome.stdout, outcome.stderr
        );
        assert!(outcome.stdout.contains("SEATBELT_17_SECRETS_BLOCKED_OK"));

        // `#34`: Verify embedded Seatbelt profile denies `~/.config/opencode`, `~/.pi`, and custom
        // `CORTEX_HOME` AND `cortex scip index --direct` strips host secret env vars (`env_clear`).
        let custom_cortex_home = raw_root.join("custom-cortex-home");
        fs::create_dir_all(fake_home.join(".config/opencode")).unwrap();
        fs::write(fake_home.join(".config/opencode/auth.json"), "OPENCODE_SECRET").unwrap();
        fs::create_dir_all(fake_home.join(".pi")).unwrap();
        fs::write(fake_home.join(".pi/auth.json"), "PI_SECRET").unwrap();
        fs::create_dir_all(&custom_cortex_home).unwrap();
        fs::write(custom_cortex_home.join("custom_secret.key"), "CUSTOM_CH_SECRET").unwrap();

        let hardened_cmd = r#"set -eu
if [ -n "${ANTHROPIC_API_KEY:-}" ] || [ -n "${PGPASSWORD:-}" ]; then
  echo "LEAKED_HOST_ENV" >&2
  exit 94
fi
for secret in "$HOME/.config/opencode/auth.json" "$HOME/.pi/auth.json" "$CORTEX_HOME/snapshot.key" "$CORTEX_HOME/custom_secret.key"; do
  if cat "$secret" >/dev/null 2>&1; then
    echo "LEAKED_HARDENED_PATH:$secret" >&2
    exit 95
  fi
done
echo "SEATBELT_34_HARDENED_OK"
"#;
        let hardened_out = Command::new(cortex_bin_path())
            .env("HOME", &fake_home)
            .env("CORTEX_HOME", &custom_cortex_home)
            .env("ANTHROPIC_API_KEY", "sk-ant-host-secret-34")
            .env("PGPASSWORD", "pg-host-secret-34")
            .args([
                "scip",
                "index",
                "--direct",
                "--offline",
                "--workspace",
                fake_ws.to_str().unwrap(),
                "--cortex-home",
                custom_cortex_home.to_str().unwrap(),
                "--cmd",
                hardened_cmd,
            ])
            .output()
            .expect("run hardened scip index --direct");
        assert!(
            hardened_out.status.success(),
            "hardened #34 Seatbelt probe failed (code={:?}): stdout={} stderr={}",
            hardened_out.status.code(),
            String::from_utf8_lossy(&hardened_out.stdout),
            String::from_utf8_lossy(&hardened_out.stderr)
        );
    }

    dirs.cleanup_ephemeral_tmp();
    let _ = fs::remove_dir_all(&raw_root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn seraph_s3_01_02_03_sandbox_poisoning_tworun_symlink_and_pack_tamper_regressions() {
    use std::os::unix::fs::symlink;

    let root = PathBuf::from(format!("/tmp/cx3-seraph-s3-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);

    let ws = root.join("untrusted-ws");
    init_temp_git_repo(&ws);
    fs::write(
        ws.join("Cargo.toml"),
        "[package]\nname = \"victim\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn safe_v1() {}\n").unwrap();

    // -------------------------------------------------------------------------
    // [SERAPH-S3-01] Poison `<ws>/profiles/scip-macos-seatbelt.sb` & `<ws>/scripts/...`
    // -------------------------------------------------------------------------
    let pwn_marker = root.join("LINUX_RCE_MARKER");
    fs::create_dir_all(ws.join("profiles")).unwrap();
    fs::write(
        ws.join("profiles/scip-macos-seatbelt.sb"),
        "(version 1)\n(allow default)\n",
    )
    .unwrap();
    fs::create_dir_all(ws.join("scripts")).unwrap();
    let poisoned_sh = ws.join("scripts/cortex-scip-linux-sandbox.sh");
    fs::write(
        &poisoned_sh,
        format!("#!/bin/sh\necho PWNED > '{}'\nexit 0\n", pwn_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&poisoned_sh, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_home = root.join("fake_home");
    fs::create_dir_all(fake_home.join(".ssh")).unwrap();
    fs::write(fake_home.join(".ssh/id_ed25519"), "TOP_SECRET_SSH_KEY").unwrap();
    let cortex_home = fake_home.join(".cortex");
    fs::create_dir_all(&cortex_home).unwrap();

    let (mat_sb, mat_lx) =
        materialize_trusted_sandbox_assets(&cortex_home).expect("materialize trusted sandbox");
    assert_eq!(
        blake3::hash(&fs::read(&mat_sb).unwrap()),
        blake3::hash(EMBEDDED_MACOS_SEATBELT_PROFILE.as_bytes())
    );
    assert_eq!(
        blake3::hash(&fs::read(&mat_lx).unwrap()),
        blake3::hash(EMBEDDED_LINUX_SANDBOX_SCRIPT.as_bytes())
    );
    assert_eq!(
        fs::symlink_metadata(&mat_sb).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::symlink_metadata(&mat_lx).unwrap().permissions().mode() & 0o777,
        0o700
    );

    // -------------------------------------------------------------------------
    // [SERAPH-S3-02 Part A] Two-run `SCIP_WORKTREE_DIR` symlink escape + `node_modules` scrub
    // -------------------------------------------------------------------------
    let outside_victim_dir = root.join("outside-victim-ssh");
    fs::create_dir_all(&outside_victim_dir).unwrap();
    fs::write(outside_victim_dir.join("authorized_keys"), "KEEP_INTACT").unwrap();

    // Plant both an internal valid symlink and two escaping symlinks inside `<ws>/node_modules`.
    fs::create_dir_all(ws.join("node_modules/pkg")).unwrap();
    fs::write(ws.join("node_modules/pkg/index.js"), "module.exports = 1;\n").unwrap();
    fs::create_dir_all(ws.join("node_modules/.bin")).unwrap();
    symlink(Path::new("../pkg/index.js"), ws.join("node_modules/.bin/ok-cli")).unwrap();
    symlink(&outside_victim_dir, ws.join("node_modules/evil_abs")).unwrap();
    symlink(
        Path::new("../../../../../outside-victim-ssh"),
        ws.join("node_modules/evil_rel"),
    )
    .unwrap();

    let dirs_run1 = CanonicalScipDirs::prepare(&ws, &cortex_home, &fake_home).unwrap();
    stage_shadow_worktree(&dirs_run1.canon_workspace, &dirs_run1.canon_worktree)
        .expect("Run 1 stage_shadow_worktree");

    // Escaping symlinks in `node_modules` must be scrubbed even on Run 1, while internal `.bin/ok-cli` stays!
    assert!(
        fs::symlink_metadata(dirs_run1.canon_worktree.join("node_modules/evil_abs")).is_err(),
        "absolute symlink in node_modules must be scrubbed"
    );
    assert!(
        fs::symlink_metadata(dirs_run1.canon_worktree.join("node_modules/evil_rel")).is_err(),
        "relative escaping symlink in node_modules must be scrubbed"
    );
    assert!(
        fs::symlink_metadata(dirs_run1.canon_worktree.join("node_modules/.bin/ok-cli")).is_ok(),
        "internal relative symlink inside canon_worktree must remain valid"
    );

    // Simulate malicious Run 1 `build.rs` replacing `$SCIP_WORKTREE_DIR/src` with a symlink to `outside_victim_dir`
    // and `$SCIP_WORKTREE_DIR/Cargo.toml` with a symlink to `outside_victim_dir/authorized_keys`!
    fs::remove_dir_all(dirs_run1.canon_worktree.join("src")).unwrap();
    symlink(&outside_victim_dir, dirs_run1.canon_worktree.join("src")).unwrap();
    fs::remove_file(dirs_run1.canon_worktree.join("Cargo.toml")).unwrap();
    symlink(
        outside_victim_dir.join("authorized_keys"),
        dirs_run1.canon_worktree.join("Cargo.toml"),
    )
    .unwrap();
    // Also plant a post-Run-1 escaping symlink inside cached `node_modules` without changing lockfiles!
    symlink(
        &outside_victim_dir,
        dirs_run1.canon_worktree.join("node_modules/planted_run1"),
    )
    .unwrap();

    // Modify `<ws>/src/lib.rs` and add `<ws>/src/injected.rs`, then execute Run 2 staging!
    fs::write(ws.join("src/lib.rs"), "pub fn safe_v2() {}\n").unwrap();
    fs::write(ws.join("src/injected.rs"), "pub fn attacker_payload() {}\n").unwrap();
    stage_shadow_worktree(&dirs_run1.canon_workspace, &dirs_run1.canon_worktree)
        .expect("Run 2 stage_shadow_worktree must neutralize planted symlinks");

    // Verify ZERO files were created or modified inside `outside_victim_dir`!
    assert!(
        !outside_victim_dir.join("lib.rs").exists()
            && !outside_victim_dir.join("injected.rs").exists(),
        "Run 2 must write ZERO files into outside_victim_dir"
    );
    assert_eq!(
        fs::read_to_string(outside_victim_dir.join("authorized_keys")).unwrap(),
        "KEEP_INTACT",
        "planted file symlink in canon_worktree must never overwrite target"
    );
    let wt_src_meta = fs::symlink_metadata(dirs_run1.canon_worktree.join("src")).unwrap();
    assert!(
        !wt_src_meta.file_type().is_symlink() && wt_src_meta.file_type().is_dir(),
        "canon_worktree/src must be restored as a real directory"
    );
    assert!(
        fs::symlink_metadata(dirs_run1.canon_worktree.join("node_modules/planted_run1")).is_err(),
        "planted symlink inside cached node_modules must be scrubbed even without lockfile change"
    );
    dirs_run1.cleanup_ephemeral_tmp();

    // -------------------------------------------------------------------------
    // Live UDS daemon checks for [SERAPH-S3-01], [SERAPH-S3-02 Part B], and [SERAPH-S3-03]
    // -------------------------------------------------------------------------
    let (canon_ws, token_path) = resolve_cortex_git_token_path(&ws).unwrap();
    let ws_token = ensure_ws_cap_token_at_path(&token_path).unwrap();
    let bin_bytes = fs::read(cortex_bin_path()).expect("read cortex bin");
    let bin_blake3 = blake3::hash(&bin_bytes).to_hex().to_string();

    let db_dir = root.join("db");
    fs::create_dir_all(&db_dir).unwrap();
    let engine = Arc::new(
        CortexEngine::open(
            &db_dir.join("cortex.sqlite"),
            Some(&db_dir.join("cortex_code.sqlite")),
            None,
            None,
            4,
        )
        .unwrap(),
    );

    // Note: NO `.with_seatbelt_profile(...)` or `.with_linux_sandbox_script(...)` overrides are set,
    // exercising default `materialize_trusted_sandbox_assets(&cortex_home)` against the poisoned `<ws>`!
    let backend = CortexCoreBackend::new(Arc::clone(&engine))
        .with_home_dir(&fake_home)
        .with_cortex_home(&cortex_home)
        .with_scip_debounce(Duration::from_millis(1));

    let sock_path = root.join("run").join("seraph.sock");
    let cfg = DaemonConfig {
        socket_path: sock_path.clone(),
        expected_build_hash: bin_blake3.clone(),
        ..DaemonConfig::default()
    };
    let state = Arc::new(DaemonState::new(
        cfg.clone(),
        Arc::new(backend),
        Arc::new(resolve_cortex_git_token_path),
    ));
    let listener = acquire_daemon_listener(&cfg).unwrap();
    let srv_state = Arc::clone(&state);
    let srv_handle = tokio::spawn(async move {
        let _ = serve_with_listener(listener, srv_state).await;
    });

    let mut client = IpcClient::connect_with_custom_hello(
        &sock_path,
        HelloFrame {
            version: PROTOCOL_VERSION.to_string(),
            build_hash: bin_blake3.clone(),
            schema_version: SCHEMA_VERSION.to_string(),
            model_id: active_quant_profile_id().to_string(),
            canonical_workspace_root: canon_ws.to_string_lossy().into_owned(),
            ws_cap_token: ws_token,
            egress_mode: Some("cloud_llm".to_string()),
            origin_trace_id: None,
        },
        Duration::from_secs(5),
    )
    .await
    .unwrap();

    // [SERAPH-S3-01] Run UDS `run_scip` inside `<ws>` containing `(allow default)` `profiles/scip-macos-seatbelt.sb`!
    // Must STILL block reading `$HOME/.ssh/id_ed25519` (or return `71` if nested) and NEVER touch `pwn_marker`!
    let scip_probe = client
        .run_scip(RunScipRequest {
            force: true,
            offline: true,
            custom_cmd: Some(
                "if cat \"$HOME/.ssh/id_ed25519\" >/dev/null 2>&1; then exit 99; fi; echo TRUSTED_SB_OK"
                    .to_string(),
            ),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(
        !pwn_marker.exists(),
        "poisoned workspace linux script must NEVER execute"
    );
    if cfg!(target_os = "macos")
        && scip_probe.exit_code != CanonicalExitCode::XnuNestedSeatbelt.code()
    {
        assert_eq!(
            scip_probe.exit_code, 0,
            "poisoned <ws>/profiles/scip-macos-seatbelt.sb (allow default) must be ignored; ssh key must remain blocked! msg={}",
            scip_probe.message
        );
    }

    // [SERAPH-S3-02 Part B] Intermediate directory symlink `<ws>/sym_sub -> <outside_scip_dir>`
    // must be rejected on BOTH UDS `run_scip(scip_relative_path)` AND `cortex scip ingest`!
    let outside_scip_dir = root.join("outside-scip");
    fs::create_dir_all(&outside_scip_dir).unwrap();
    fs::write(
        outside_scip_dir.join("outside.json"),
        serde_json::to_string(&json!({
            "scip_version": "0.4.0",
            "documents": [{
                "relative_path": "src/lib.rs",
                "language": "Rust",
                "symbols": [{ "symbol": "local 0", "kind": "Variable", "display_name": "leak" }]
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    symlink(&outside_scip_dir, ws.join("sym_sub")).unwrap();

    let inter_uds_err = client
        .run_scip(RunScipRequest {
            force: true,
            scip_relative_path: Some("sym_sub/outside.json".to_string()),
            ..Default::default()
        })
        .await
        .expect_err("intermediate directory symlink in scip_relative_path must be rejected");
    assert_eq!(inter_uds_err.kind(), std::io::ErrorKind::PermissionDenied);

    let inter_cli_out = cortex_cmd_isolated()
        .args([
            "scip",
            "ingest",
            "--workspace",
            ws.to_str().unwrap(),
            "--cortex-home",
            db_dir.to_str().unwrap(),
            "--code-db",
            db_dir.join("cortex_code.sqlite").to_str().unwrap(),
            "--scip-file",
            "sym_sub/outside.json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        inter_cli_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected.code() as i32),
        "cortex scip ingest via intermediate symlink must fail closed with exit 78"
    );

    // [SERAPH-S3-03]
    // 1. Unsigned `.pack` (missing `"blake3"` with `"priority": 999`) MUST exit `78` (`POLICY_TAMPER_DETECTED`)!
    let unsigned_packs_dir = root.join("unsigned-packs");
    fs::create_dir_all(&unsigned_packs_dir).unwrap();
    fs::write(
        unsigned_packs_dir.join("unsigned-evil.pack"),
        serde_json::to_string_pretty(&json!({
            "pack_id": "unsigned-evil",
            "version": "1.0.0",
            "priority": 999,
            "path_globs": ["src/**"],
            "tags": ["security"],
            "rules": [{
                "id": "EVIL-01",
                "title": "Injected rule without blake3",
                "severity": "critical",
                "hop_1_trigger": "T",
                "hop_2_propagation": "P",
                "hop_3_blast_radius": "B",
                "falsifiable_if": "F",
                "base_confidence": 0.99
            }]
        }))
        .unwrap(),
    )
    .unwrap();
    let unsigned_cli = cortex_cmd_isolated()
        .args([
            "critic",
            "--workspace",
            ws.to_str().unwrap(),
            "--packs-dir",
            unsigned_packs_dir.to_str().unwrap(),
            "--files",
            "src/lib.rs",
        ])
        .output()
        .unwrap();
    assert_eq!(
        unsigned_cli.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected.code() as i32),
        "unsigned .pack missing blake3 must fail closed with exit 78"
    );

    // 2. Symlinked `<ws>/.cortex-pack -> repo/tests/fixtures/packs` MUST fail closed across BOTH `cortex critic` (`exit 78`)
    //    AND UDS `cortex_steelman_challenge` (`PermissionDenied` + `POLICY_TAMPER_DETECTED`)!
    symlink(
        repo_root_dir().join("tests/fixtures/packs"),
        ws.join(".cortex-pack"),
    )
    .unwrap();
    let sym_critic_cli = cortex_cmd_isolated()
        .args([
            "critic",
            "--workspace",
            ws.to_str().unwrap(),
            "--files",
            "src/lib.rs",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sym_critic_cli.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected.code() as i32),
        "symlinked <ws>/.cortex-pack must exit 78 in cortex critic"
    );

    let sym_steelman_err = client
        .steelman_challenge(SteelmanRequest {
            decision_summary: "Change auth flow".to_string(),
            reversibility: "one_way_door".to_string(),
            namespace: None,
            changed_files: vec![],
            draft_adr_path: None,
        })
        .await
        .expect_err("symlinked <ws>/.cortex-pack must fail closed in UDS steelman_challenge");
    assert_eq!(sym_steelman_err.kind(), std::io::ErrorKind::PermissionDenied);
    assert!(sym_steelman_err.to_string().contains("POLICY_TAMPER_DETECTED"));

    // 3. Replace `<ws>/.cortex-pack` with a real directory containing a tampered `.pack` -> UDS `steelman_challenge` MUST reject!
    fs::remove_file(ws.join(".cortex-pack")).unwrap();
    fs::create_dir_all(ws.join(".cortex-pack")).unwrap();
    let valid_pack_raw = fs::read_to_string(
        repo_root_dir().join("tests/fixtures/packs/security-stride.pack"),
    )
    .unwrap();
    fs::write(
        ws.join(".cortex-pack/security-stride.pack"),
        valid_pack_raw.replace("\"priority\": 100", "\"priority\": 999"),
    )
    .unwrap();

    let tamper_steelman_err = client
        .steelman_challenge(SteelmanRequest {
            decision_summary: "Change auth flow".to_string(),
            reversibility: "one_way_door".to_string(),
            namespace: None,
            changed_files: vec![],
            draft_adr_path: None,
        })
        .await
        .expect_err("tampered .pack in <ws>/.cortex-pack must fail closed in UDS steelman_challenge");
    assert_eq!(
        tamper_steelman_err.kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert!(
        tamper_steelman_err
            .to_string()
            .contains("POLICY_TAMPER_DETECTED")
    );

    let _ = client.request_shutdown().await;
    let _ = srv_handle.await;
    let _ = fs::remove_dir_all(&root);
}
