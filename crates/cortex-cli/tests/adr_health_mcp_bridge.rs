//! End-to-end UDS IPC and MCP stdio integration tests for read-only `cortex_adr_health`
//! (`ADR-20261223-98F827`): live daemon roundtrip with custom `--db`/`--code-db`, subagent
//! `origin_trace_id` allow, exact-namespace error parity, and N-1 `BUILD_HASH_MISMATCH` /
//! legacy `UnexpectedEof` non-fallback behavior.

#![forbid(unsafe_code)]

use cortex_cli::adr::stamp_markdown_document;
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::ipc::{
    AdrHealthRequest, ClientConnectOptions, HelloAck, IpcClient, IpcResponse,
    compute_binary_build_hash, ensure_ws_cap_token_at_path,
};
use cortex_cli::mcp_stdio::{
    JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_PERMISSION_DENIED, McpBridgeConfig,
    handle_mcp_request,
};
use cortex_cli::runtime_init::build_tokio_runtime;
use cortex_cli::serve::{
    CortexCoreBackend, DaemonConfig, DaemonState, GitTokenResolver, acquire_daemon_listener,
    serve_with_listener,
};
use cortex_core::adr_health::DbSyncStatus;
use cortex_core::{CortexEngine, PolicyTemplateKind, build_constitution_from_template};
use serde_json::json;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

fn fresh_tmp_base(label: &str) -> PathBuf {
    let base_tmp = if Path::new("/tmp").is_dir() {
        PathBuf::from("/tmp")
    } else {
        std::env::temp_dir()
    };
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let root = base_tmp.join(format!("cx-ah-mcp-{label}-{}", &nonce[..10]));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    root
}

fn init_ws_with_cap(base: &Path) -> (PathBuf, PathBuf) {
    let ws = base.join("ws");
    let git_cortex = ws.join(".git").join("cortex");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&git_cortex)
        .expect("mkdir .git/cortex");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("mcp-ah"));
    c.write_to_workspace_nofollow(&ws).unwrap();
    let canon_ws = fs::canonicalize(&ws).unwrap();
    let token_path = canon_ws.join(".git").join("cortex").join("ws_cap.token");
    let _ = ensure_ws_cap_token_at_path(&token_path).expect("provision token");
    (canon_ws, token_path)
}

#[test]
fn live_uds_and_mcp_stdio_roundtrip_serves_adr_health_and_allows_subagent_trace() {
    let base = fresh_tmp_base("roundtrip");
    let (canon_ws, token_path) = init_ws_with_cap(&base);
    let home = base.join("home");
    let cortex_home = home.join(".cortex");
    fs::create_dir_all(&cortex_home).unwrap();

    let (md, _, _) = stamp_markdown_document(
        "---\nuid: ADR-LIVE-1\ntitle: Live Bridge Test\nnode_type: DECISION\nreversibility: one_way_door\nsensitivity: shareable\nvalid_from: 2026-12-01\n---\n\n# Live Bridge\n\n## Decision\n\nServe read-only ADR health over UDS.\n",
        "docs/adr/ADR-LIVE-1.md",
        "2026-12-01T00:00:00Z",
    )
    .unwrap();
    fs::write(canon_ws.join("docs/adr/ADR-LIVE-1.md"), md).unwrap();

    let custom_db = base.join("dbs/custom_cortex.sqlite");
    let custom_code = base.join("dbs/custom_code.sqlite");
    fs::create_dir_all(custom_db.parent().unwrap()).unwrap();
    let engine =
        Arc::new(CortexEngine::open(&custom_db, Some(&custom_code), None, None, 2).unwrap());
    let backend = Arc::new(
        CortexCoreBackend::with_now_iso(engine, "2026-12-15T00:00:00Z")
            .with_home_dir(&home)
            .with_cortex_home(&cortex_home),
    );

    let sock_path = base.join("daemon.sock");
    let resolver_ws = canon_ws.clone();
    let resolver_tok = token_path.clone();
    let git_resolver: Arc<GitTokenResolver> =
        Arc::new(move |_: &Path| Ok((resolver_ws.clone(), resolver_tok.clone())));

    let daemon_cfg = DaemonConfig {
        socket_path: sock_path.clone(),
        expected_build_hash: compute_binary_build_hash().to_string(),
        ..DaemonConfig::default()
    };
    let state = Arc::new(DaemonState::new(daemon_cfg, backend, git_resolver));

    let rt = build_tokio_runtime(2).expect("tokio rt");
    rt.block_on(async move {
        let listener = acquire_daemon_listener(&state.config).expect("bind uds");
        let server_state = Arc::clone(&state);
        let server = tokio::spawn(async move {
            serve_with_listener(listener, server_state)
                .await
                .expect("serve loop");
        });

        // 1. Direct UDS `IpcClient::adr_health` roundtrip.
        let mut client = IpcClient::connect_and_handshake(
            &ClientConnectOptions {
                socket_path: sock_path.clone(),
                workspace_dir: canon_ws.clone(),
                requested_egress_mode: None,
                local_endpoint_verified: false,
                origin_trace_id: None,
                timeout: Duration::from_secs(3),
            },
            |_: &Path| Ok((canon_ws.clone(), token_path.clone())),
        )
        .await
        .expect("connect uds");
        let direct = client
            .adr_health(AdrHealthRequest::default())
            .await
            .expect("direct adr_health");
        assert_eq!(direct.effective_egress_mode, "cloud_llm");
        assert_eq!(direct.report.summary.db_sync_status, DbSyncStatus::Checked);
        assert!(!direct.offline_stateless);
        assert!(direct.offline_advisory.is_none());

        // 2. MCP `tools/call` over live UDS (primary + subagent `_meta.origin_trace_id`).
        let mcp_cfg = McpBridgeConfig {
            socket_path: sock_path.clone(),
            workspace_dir: canon_ws.clone(),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(3),
        };

        let primary = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "cortex_adr_health",
                    "arguments": { "strict": false }
                }
            }),
            &mcp_cfg,
        )
        .await
        .expect("primary reply");
        assert!(primary.get("error").is_none(), "primary error: {primary}");
        assert_eq!(
            primary.pointer("/result/structuredContent/offline_stateless"),
            Some(&json!(false))
        );
        assert_eq!(
            primary.pointer("/result/structuredContent/report/summary/db_sync_status"),
            Some(&json!("checked"))
        );

        let subagent = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "cortex_adr_health",
                    "arguments": { "strict": true },
                    "_meta": { "origin_trace_id": "subagent-reader-42" }
                }
            }),
            &mcp_cfg,
        )
        .await
        .expect("subagent reply");
        assert!(
            subagent.get("error").is_none(),
            "subagent must be allowed: {subagent}"
        );
        assert_eq!(
            subagent.pointer("/result/structuredContent/report/strict"),
            Some(&json!(true))
        );

        // 3. Exact-namespace errors over live UDS map to `-32602` (`CLI_USAGE_ERROR`) and
        //    `-32001` (`NAMESPACE_BOLA_DENIED`).
        let bound_ns = primary
            .pointer("/result/structuredContent/bound_namespace")
            .unwrap()
            .as_str()
            .unwrap();
        let sub_ns_err = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "cortex_adr_health",
                    "arguments": { "namespace": format!("{bound_ns}::sub") }
                }
            }),
            &mcp_cfg,
        )
        .await
        .expect("sub ns reply");
        assert_eq!(
            sub_ns_err["error"]["code"], JSONRPC_INVALID_PARAMS,
            "{sub_ns_err}"
        );
        assert_eq!(
            sub_ns_err["error"]["data"]["code"],
            json!("CLI_USAGE_ERROR")
        );

        let bola_err = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "cortex_adr_health",
                    "arguments": { "namespace": "ws:foreign-tenant-0000" }
                }
            }),
            &mcp_cfg,
        )
        .await
        .expect("bola reply");
        assert_eq!(
            bola_err["error"]["code"], JSONRPC_PERMISSION_DENIED,
            "{bola_err}"
        );
        assert_eq!(
            bola_err["error"]["data"]["code"],
            json!("NAMESPACE_BOLA_DENIED")
        );

        state.shutdown_flag.store(true, Ordering::SeqCst);
        server.await.expect("server join");
    });

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn build_hash_mismatch_and_legacy_eof_never_fallback_offline() {
    let base = fresh_tmp_base("n1-eof");
    let base_async = base.clone();
    let (canon_ws, _token_path) = init_ws_with_cap(&base);
    let ws_ns = resolve_workspace_namespace(&canon_ws, None);
    let rt = build_tokio_runtime(2).expect("tokio rt");

    rt.block_on(async move {
        // Case A: N-1 daemon rejecting HELLO with `BUILD_HASH_MISMATCH` (`AuthOrProtocol`) must
        // fail closed and NEVER degrade to `offline_adr_health`.
        let sock_mismatch = base_async.join("mismatch.sock");
        let listener_a = UnixListener::bind(&sock_mismatch).expect("bind mismatch");
        let thread_a = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener_a.accept() {
                let mut w = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let _ = reader.read_line(&mut line);
                let err_resp = IpcResponse::Error {
                    code: "BUILD_HASH_MISMATCH".to_string(),
                    message: "daemon build hash differs from client".to_string(),
                };
                let mut payload = serde_json::to_string(&err_resp).unwrap();
                payload.push('\n');
                let _ = w.write_all(payload.as_bytes());
            }
        });
        let cfg_a = McpBridgeConfig {
            socket_path: sock_mismatch,
            workspace_dir: canon_ws.clone(),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(2),
        };
        let rep_a = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": { "name": "cortex_adr_health", "arguments": {} }
            }),
            &cfg_a,
        )
        .await
        .expect("mismatch reply");
        assert!(
            rep_a.get("error").is_some(),
            "BUILD_HASH_MISMATCH must error: {rep_a}"
        );
        assert_eq!(
            rep_a.pointer("/error/data/code"),
            Some(&json!("BUILD_HASH_MISMATCH")),
            "{rep_a}"
        );
        assert!(
            rep_a
                .pointer("/result/structuredContent/offline_stateless")
                .is_none(),
            "must never fallback offline on AuthOrProtocol"
        );
        thread_a.join().unwrap();

        // Case B: Same-hash legacy listener accepting HELLO then closing stream (`UnexpectedEof`)
        // on unknown `"adr_health"` op must fail closed (`JSONRPC_INTERNAL_ERROR`), NOT offline.
        let sock_eof = base_async.join("legacy-eof.sock");
        let listener_b = UnixListener::bind(&sock_eof).expect("bind eof");
        let ws_ns_b = ws_ns.clone();
        let thread_b = std::thread::spawn(move || {
            if let Ok((stream, _)) = listener_b.accept() {
                let mut w = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                let mut hello_line = String::new();
                if reader.read_line(&mut hello_line).unwrap_or(0) > 0 {
                    let ack = IpcResponse::Hello(HelloAck {
                        ok: true,
                        effective_egress_mode: "cloud_llm".to_string(),
                        bound_namespace: ws_ns_b,
                        error_code: None,
                        message: None,
                        active_model_id: Some("deterministic-hash-v1".to_string()),
                    });
                    let mut ack_s = serde_json::to_string(&ack).unwrap();
                    ack_s.push('\n');
                    let _ = w.write_all(ack_s.as_bytes());
                    let mut req_line = String::new();
                    let _ = reader.read_line(&mut req_line);
                }
                // Drop both halves without replying -> client observes UnexpectedEof.
            }
        });
        let cfg_b = McpBridgeConfig {
            socket_path: sock_eof,
            workspace_dir: canon_ws.clone(),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(2),
        };
        let rep_b = handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": { "name": "cortex_adr_health", "arguments": {} }
            }),
            &cfg_b,
        )
        .await
        .expect("eof reply");
        assert_eq!(rep_b["error"]["code"], JSONRPC_INTERNAL_ERROR, "{rep_b}");
        assert!(
            rep_b
                .pointer("/result/structuredContent/offline_stateless")
                .is_none(),
            "UnexpectedEof must NOT degrade to offline_stateless"
        );
        thread_b.join().unwrap();
    });

    let _ = fs::remove_dir_all(&base);
}
