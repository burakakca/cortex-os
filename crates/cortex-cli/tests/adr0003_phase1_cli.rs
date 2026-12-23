//! ADR-0003 Phase 1 (P0) + `DF-01` + `DF-10` + `cortex upgrade` CLI Integration Test Suite.
//!
//! Hermetically verifies every `cortex-cli` governance enforcement & live-context requirement:
//! 1. `DF-01` & `DF-10`: `hook-agy pre-tool-use` Antigravity `protojson` wire contract and
//!    context-aware `edit_file` `"Target"` + `"Replacement"` disambiguation.
//! 2. Live `cortex serve`: `validate_hello_frame` (`egress_mode`, `maintainers.toml` / `.cortex-pack`
//!    drift, `required_axiom_ids`), `CortexCoreBackend` per-request `$CORTEX_HOME/profile.yaml` ZPD
//!    overlay (immutable shared `ArcSwap<Constitution>`, `guardian_watch` fail-closed rejection),
//!    and `changed_files` + workspace-scoped SCIP 1-hop `.cortex-pack` routing with non-evictable
//!    `STRICT` security slot (`<= 2` active packs) + `dropped_pack_ids`.
//! 3. MCP manifest (`active_paths` / `changed_files`) and hook `active_paths` extraction.
//! 4. `ci-check` 9/9 `PolicyControls` enforcement (`allow_inline_suppressions`, `required_axiom_ids`,
//!    `rule_severities`, unborn `HEAD` tamper lock) and `stop_gate` `evaluate_tier1_snapshot_ast_diff`.
//! 5. `doctor` (`DOC-13`), `rules lint`, `cortex init` fail-closed checks, `decide`/`approve`
//!    locked quorum floor & tamper rejection, and `cortex upgrade` legacy v1.0 -> v1.1 migration
//!    with verified rollback.

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "common/pty_helper.rs"]
mod pty_helper;

use cortex_cli::ci_check::{
    CiCheckOptions, evaluate_tier1_snapshot_ast_diff, execute_ci_check,
};
use cortex_cli::cli::{InitArgs, RulesArgs, RulesSubcommand};
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::commands::hooks::extract_hook_active_paths;
use cortex_cli::commands::init_cmd::run_init_with_template;
use cortex_cli::commands::rules_cmd::run_rules_cli;
use cortex_cli::doctor::{DoctorOptions, execute_doctor_checks};
use cortex_cli::exit_codes::{
    CanonicalExitCode, EXIT_OK, POLICY_TAMPER_DETECTED,
    SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
};
use cortex_cli::ipc::{
    HelloFrame, PROTOCOL_VERSION, SCHEMA_VERSION, SocraticRequest, SteelmanRequest,
    compute_binary_build_hash, ensure_ws_cap_token_at_path,
};
use cortex_cli::mcp_stdio::mcp_tools_manifest;
use cortex_cli::runtime_init::active_quant_profile_id;
use cortex_cli::serve::{
    CortexCoreBackend, DaemonConfig, DaemonState, RecallBackend, validate_hello_frame,
};
use cortex_cli::upgrade::{
    CanonicalTemplate, HumanApproval, ManagedEntry, ManagedLockManifest, ManagedMode,
    UpgradeClass, UpgradeError, UpgradeOptions, apply_upgrade_verified, plan_upgrade,
    rollback_upgrade_verified, write_manifest_nofollow,
};
use cortex_core::ipc_auth::resolve_cortex_git_token_path;
use cortex_core::{
    CortexEngine, POLICY_LOCK_FILENAME, PolicyControls, PolicyTemplateKind, Reversibility,
    SCIP_ROLE_DEFINITION, ScipParsedDocument, ScipParsedIndex, ScipParsedOccurrence,
    ScipParsedSymbol, Sensitivity, TeachRuleRequest, build_constitution_from_template,
    compute_policy_lock, encode_scip_index_protobuf, sha256_hex, verify_policy_lock_nofollow,
    write_policy_lock_nofollow,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir(PathBuf);

impl ScopedTempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-adr0003-cli-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn cortex_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cortex")
}

fn repo_root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Cortex Test")
        .env("GIT_AUTHOR_EMAIL", "test@cortex-os.local")
        .env("GIT_COMMITTER_NAME", "Cortex Test")
        .env("GIT_COMMITTER_EMAIL", "test@cortex-os.local")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed in {}: {}",
        args,
        repo.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo).expect("mkdir repo");
    run_git(repo, &["init", "-q", "-b", "main"]);
    run_git(repo, &["config", "commit.gpgsign", "false"]);
}

fn run_cortex_stdin(args: &[&str], stdin_json: &Value, envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(cortex_bin());
    cmd.args(args)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn cortex binary");
    if let Some(mut stdin) = child.stdin.take() {
        let body = serde_json::to_vec(stdin_json).expect("serialize stdin JSON");
        stdin.write_all(&body).expect("write stdin JSON");
    }
    child.wait_with_output().expect("wait cortex binary")
}

fn run_cortex_cmd(args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(cortex_bin());
    cmd.args(args)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().expect("run cortex binary")
}

fn make_hello_frame(ws_canon: &Path, token: &str, egress_mode: Option<&str>) -> HelloFrame {
    HelloFrame {
        version: PROTOCOL_VERSION.to_string(),
        build_hash: compute_binary_build_hash().to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        model_id: active_quant_profile_id().to_string(),
        canonical_workspace_root: ws_canon.to_string_lossy().into_owned(),
        ws_cap_token: token.to_string(),
        egress_mode: egress_mode.map(ToOwned::to_owned),
        origin_trace_id: None,
    }
}

#[derive(Serialize)]
struct LegacyV1CanonicalPayload<'a> {
    schema_version: &'a str,
    effective_controls: &'a PolicyControls,
    hierarchy: &'a [String],
    constitution_blake3: &'a Option<String>,
    rules_blake3: &'a BTreeMap<String, String>,
}

fn write_legacy_v1_policy_lock(
    ws: &Path,
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_bytes: &[u8],
    rules_blake3: &BTreeMap<String, String>,
) -> String {
    let mut legacy_controls = controls.clone();
    legacy_controls.external_host_policy = None;
    legacy_controls.git_local_write_policy = None;
    let constitution_blake3 = Some(blake3::hash(constitution_bytes).to_hex().to_string());
    let canonical = serde_json::to_vec(&LegacyV1CanonicalPayload {
        schema_version: "1.0",
        effective_controls: &legacy_controls,
        hierarchy,
        constitution_blake3: &constitution_blake3,
        rules_blake3,
    })
    .expect("serialize canonical v1 payload");
    let lock_blake3 = blake3::hash(&canonical).to_hex().to_string();
    let lock_json = json!({
        "schema_version": "1.0",
        "effective_controls": &legacy_controls,
        "hierarchy": hierarchy,
        "constitution_blake3": constitution_blake3,
        "rules_blake3": rules_blake3,
        "lock_blake3": lock_blake3,
    });
    let raw = format!(
        "{}\n",
        serde_json::to_string_pretty(&lock_json).expect("pretty v1 json")
    );
    fs::write(ws.join(POLICY_LOCK_FILENAME), &raw).expect("write legacy v1 policy.lock.json");
    raw
}

fn minimal_ts_rule_yaml(rule_id: &str, severity: &str) -> String {
    format!(
        "id: \"{rule_id}\"\nlanguage: \"TypeScript\"\nseverity: \"{severity}\"\nmessage: \"Synthetic policy rule {rule_id}\"\nrule:\n  pattern: \"rawSqlQuery($$$ARGS)\"\n"
    )
}

fn copy_builtin_packs(ws: &Path) {
    let src_dir = repo_root_dir().join("tests/fixtures/packs");
    let dst_dir = ws.join(".cortex-pack");
    fs::create_dir_all(&dst_dir).expect("mkdir .cortex-pack");
    for name in [
        "security-stride.pack",
        "distributed-sre.pack",
        "finops-llm.pack",
    ] {
        fs::copy(src_dir.join(name), dst_dir.join(name))
            .unwrap_or_else(|e| panic!("copy {name}: {e}"));
    }
}

fn build_order_to_auth_scip_bytes() -> Vec<u8> {
    let scip_index = ScipParsedIndex {
        protocol_version: 0,
        scip_version: Some("0.4.0".to_string()),
        tool_name: Some("rust-analyzer".to_string()),
        tool_version: Some("2026-11-26".to_string()),
        project_root: None,
        documents: vec![
            ScipParsedDocument {
                relative_path: "auth/session.rs".to_string(),
                language: "Rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "rust-analyzer cargo app 0.1.0 auth/session/verify_session()."
                        .to_string(),
                    kind: "Function".to_string(),
                    display_name: "verify_session".to_string(),
                    documentation: vec!["Verifies tenant session claims".to_string()],
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    range: vec![10, 0, 10, 20],
                    symbol: "rust-analyzer cargo app 0.1.0 auth/session/verify_session()."
                        .to_string(),
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    ..Default::default()
                }],
                relationships: Vec::new(),
            },
            ScipParsedDocument {
                relative_path: "app/handlers/order.rs".to_string(),
                language: "Rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "rust-analyzer cargo app 0.1.0 app/handlers/order/submit_order()."
                        .to_string(),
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
    encode_scip_index_protobuf(&scip_index)
}

// ============================================================================
// 1. DF-01 & DF-10: Antigravity `hook-agy pre-tool-use` protojson contract
// ============================================================================

#[test]
fn df01_hook_agy_pre_tool_use_deny_omits_extra_protojson_fields_and_embeds_rule_in_reason() {
    let tmp = ScopedTempDir::new("df01-deny");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    let ws_str = ws.to_string_lossy().into_owned();
    let target_path = ws.join("_genesis/constitution.yaml");

    let payload = json!({
        "cwd": ws_str,
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": target_path.to_string_lossy(),
                "Content": "version: \"3.3\"\n"
            }
        }
    });
    let out = run_cortex_stdin(&["hook-agy", "pre-tool-use"], &payload, &[]);
    assert!(
        out.status.success(),
        "hook-agy pre-tool-use must exit 0 with JSON decision; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let resp: Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid protojson object");
    let obj = resp.as_object().expect("top-level JSON object");
    assert_eq!(obj.get("decision").and_then(Value::as_str), Some("deny"));
    let reason = obj
        .get("reason")
        .and_then(Value::as_str)
        .expect("deny payload must include reason");
    assert!(
        reason.contains("[rule="),
        "deny reason must embed `[rule=...]`, got: {reason}"
    );
    assert!(
        !obj.contains_key("rule_id"),
        "DF-01 violation: protojson output must NEVER include top-level `rule_id`: {resp}"
    );
    assert!(
        !obj.contains_key("matched_token"),
        "DF-01 violation: protojson output must NEVER include top-level `matched_token`: {resp}"
    );
    assert_eq!(
        obj.len(),
        2,
        "DF-01 deny wire envelope must only contain `decision` and `reason`, got: {resp}"
    );
}

#[test]
fn df01_and_df10_hook_agy_pre_tool_use_allows_benign_and_edit_file_target_comment() {
    let tmp = ScopedTempDir::new("df01-df10-allow");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).expect("mkdir src");
    let src_file = ws.join("src/lib.rs");
    fs::write(&src_file, "// Inspect comment.\npub fn demo() {}\n").expect("write src/lib.rs");
    let ws_str = ws.to_string_lossy().into_owned();
    let src_str = src_file.to_string_lossy().into_owned();

    // 1. Benign write_file allow payload
    let benign_payload = json!({
        "cwd": ws_str,
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": src_str,
                "Content": "pub fn ok() -> u32 { 1 }\n"
            }
        }
    });
    let benign_out = run_cortex_stdin(&["hook-agy", "pre-tool-use"], &benign_payload, &[]);
    assert!(benign_out.status.success());
    let benign_resp: Value = serde_json::from_slice(&benign_out.stdout).expect("allow json");
    let benign_obj = benign_resp.as_object().expect("allow json object");
    assert_eq!(
        benign_obj.get("decision").and_then(Value::as_str),
        Some("allow")
    );
    assert!(!benign_obj.contains_key("rule_id"));
    assert!(!benign_obj.contains_key("matched_token"));

    // 2. DF-10 end-to-end via CLI binary: `edit_file` with `Target: "// Inspect comment."` + `Replacement: "// ok"`
    let df10_payload = json!({
        "cwd": ws_str,
        "toolCall": {
            "name": "edit_file",
            "args": {
                "Path": src_str,
                "Target": "// Inspect comment.",
                "Replacement": "// ok"
            }
        }
    });
    let df10_out = run_cortex_stdin(&["hook-agy", "pre-tool-use"], &df10_payload, &[]);
    assert!(df10_out.status.success());
    let df10_resp: Value = serde_json::from_slice(&df10_out.stdout).expect("df10 json");
    let df10_obj = df10_resp.as_object().expect("df10 json object");
    assert_eq!(
        df10_obj.get("decision").and_then(Value::as_str),
        Some("allow"),
        "DF-10 edit_file with Target comment + Replacement sibling must be allowed, got: {df10_resp}"
    );
    assert!(!df10_obj.contains_key("rule_id"));
    assert!(!df10_obj.contains_key("matched_token"));

    // 3. Standalone `"Target": "/etc/passwd"` (no replacement sibling) MUST still be denied without extra keys
    let evil_target_payload = json!({
        "cwd": ws_str,
        "toolCall": {
            "name": "call_mcp_tool",
            "args": {
                "Target": "/etc/passwd"
            }
        }
    });
    let evil_out = run_cortex_stdin(&["hook-agy", "pre-tool-use"], &evil_target_payload, &[]);
    assert!(evil_out.status.success());
    let evil_resp: Value = serde_json::from_slice(&evil_out.stdout).expect("evil target json");
    let evil_obj = evil_resp.as_object().expect("evil json object");
    assert_eq!(evil_obj.get("decision").and_then(Value::as_str), Some("deny"));
    assert!(
        evil_obj
            .get("reason")
            .and_then(Value::as_str)
            .is_some_and(|r| r.contains("[rule="))
    );
    assert!(!evil_obj.contains_key("rule_id"));
    assert!(!evil_obj.contains_key("matched_token"));
}

// ============================================================================
// 2. Live `cortex serve`: `validate_hello_frame`, PersonalProfile overlay,
//    `policy.lock.json` enforcement, and `exec_steelman` SCIP 1-hop routing
// ============================================================================

#[test]
fn serve_hello_enforces_locked_egress_mode_strictly_local_vs_cloud_llm() {
    let tmp = ScopedTempDir::new("hello-egress");
    let ws = tmp.path().join("repo");
    init_git_repo(&ws);
    let ws_canon = fs::canonicalize(&ws).expect("canonicalize ws");

    let strict_const = build_constitution_from_template(PolicyTemplateKind::Strict, Some("sec"));
    strict_const
        .write_to_workspace_nofollow(&ws_canon)
        .expect("write strict constitution");
    let strict_controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
    assert_eq!(strict_controls.egress_mode, "strictly_local");
    let lock = compute_policy_lock(&ws_canon, &strict_controls, &["template:strict".to_string()])
        .expect("compute v1.1 lock");
    write_policy_lock_nofollow(&ws_canon, &lock).expect("write v1.1 lock");

    let (_, token_path) = resolve_cortex_git_token_path(&ws_canon).expect("resolve token path");
    let token = ensure_ws_cap_token_at_path(&token_path).expect("provision ws_cap.token");
    let engine = Arc::new(CortexEngine::open_in_memory().expect("open in-memory engine"));

    // Case A: cloud_llm HELLO rejected with POLICY_EGRESS_DENIED
    let cfg_cloud = DaemonConfig {
        socket_path: tmp.path().join("daemon.sock"),
        local_endpoint_verified: false,
        ..DaemonConfig::default()
    };
    let state_cloud = DaemonState::with_cortex_engine(cfg_cloud, Arc::clone(&engine));
    let hello_cloud = make_hello_frame(&ws_canon, &token, Some("cloud_llm"));
    let (code, msg) = validate_hello_frame(&hello_cloud, &state_cloud)
        .expect_err("cloud_llm must fail closed under strictly_local lock");
    assert_eq!(code, "POLICY_EGRESS_DENIED", "unexpected err: {msg}");

    // Case B: client claims strictly_local without verified local endpoint -> resolves to cloud_llm -> POLICY_EGRESS_DENIED
    let hello_unverified_local = make_hello_frame(&ws_canon, &token, Some("strictly_local"));
    let (code_unverified, _) = validate_hello_frame(&hello_unverified_local, &state_cloud)
        .expect_err("unverified local endpoint must resolve fail-closed to cloud_llm and fail");
    assert_eq!(code_unverified, "POLICY_EGRESS_DENIED");

    // Case C: strictly_local with local_endpoint_verified = true succeeds
    let cfg_local = DaemonConfig {
        socket_path: tmp.path().join("daemon.sock"),
        local_endpoint_verified: true,
        ..DaemonConfig::default()
    };
    let state_local = DaemonState::with_cortex_engine(cfg_local, engine);
    let session = validate_hello_frame(&hello_unverified_local, &state_local)
        .expect("strictly_local with verified endpoint must succeed");
    assert_eq!(session.effective_egress_mode, "strictly_local");
}

#[test]
fn serve_hello_fails_closed_on_maintainers_packs_drift_and_missing_required_axiom() {
    let tmp = ScopedTempDir::new("hello-tamper");
    let ws = tmp.path().join("repo");
    init_git_repo(&ws);
    let ws_canon = fs::canonicalize(&ws).expect("canonicalize ws");

    let strict_const = build_constitution_from_template(PolicyTemplateKind::Strict, Some("sec"));
    strict_const
        .write_to_workspace_nofollow(&ws_canon)
        .expect("write constitution");
    let orig_maintainers = "version = \"1\"\nquorum_one_way_door = 2\n";
    fs::write(ws_canon.join("_genesis/maintainers.toml"), orig_maintainers)
        .expect("write maintainers.toml");
    copy_builtin_packs(&ws_canon);
    let orig_pack_bytes =
        fs::read(ws_canon.join(".cortex-pack/security-stride.pack")).expect("read pack");

    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
    controls.egress_mode = "cloud_llm".to_string();
    let lock = compute_policy_lock(&ws_canon, &controls, &["repo:strict".to_string()])
        .expect("compute v1.1 lock");
    write_policy_lock_nofollow(&ws_canon, &lock).expect("write v1.1 lock");

    let (_, token_path) = resolve_cortex_git_token_path(&ws_canon).expect("resolve token path");
    let token = ensure_ws_cap_token_at_path(&token_path).expect("provision token");
    let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
    let state = DaemonState::with_cortex_engine(
        DaemonConfig {
            socket_path: tmp.path().join("daemon.sock"),
            ..DaemonConfig::default()
        },
        engine,
    );
    let hello = make_hello_frame(&ws_canon, &token, Some("cloud_llm"));

    // Baseline intact v1.1 lockfile passes HELLO
    validate_hello_frame(&hello, &state).expect("baseline v1.1 lockfile must pass HELLO");

    // 1. Drift `_genesis/maintainers.toml` -> POLICY_TAMPER_DETECTED
    fs::write(
        ws_canon.join("_genesis/maintainers.toml"),
        "version = \"1\"\nquorum_one_way_door = 1\n",
    )
    .expect("mutate maintainers.toml");
    let (code_m, msg_m) =
        validate_hello_frame(&hello, &state).expect_err("drifted maintainers.toml must fail");
    assert_eq!(code_m, "POLICY_TAMPER_DETECTED");
    assert!(msg_m.contains("maintainers.toml"), "msg: {msg_m}");
    fs::write(ws_canon.join("_genesis/maintainers.toml"), orig_maintainers)
        .expect("restore maintainers.toml");

    // 2. Drift `.cortex-pack/*.pack` -> POLICY_TAMPER_DETECTED
    let mut mutated_pack = orig_pack_bytes.clone();
    mutated_pack.extend_from_slice(b"\n");
    fs::write(
        ws_canon.join(".cortex-pack/security-stride.pack"),
        &mutated_pack,
    )
    .expect("mutate pack");
    let (code_p, msg_p) =
        validate_hello_frame(&hello, &state).expect_err("drifted .cortex-pack must fail");
    assert_eq!(code_p, "POLICY_TAMPER_DETECTED");
    assert!(msg_p.contains(".cortex-pack"), "msg: {msg_p}");
    fs::write(
        ws_canon.join(".cortex-pack/security-stride.pack"),
        &orig_pack_bytes,
    )
    .expect("restore pack");

    // 3. Missing `required_axiom_ids` (`AX-004`) even with freshly sealed BLAKE3 digests -> POLICY_TAMPER_DETECTED
    let mut missing_ax_const = strict_const.clone();
    missing_ax_const.axioms.retain(|a| a.id != "AX-004");
    missing_ax_const
        .write_to_workspace_nofollow(&ws_canon)
        .expect("write constitution missing AX-004");
    let resealed = compute_policy_lock(&ws_canon, &controls, &["repo:strict".to_string()])
        .expect("reseal lock with matching constitution digest");
    write_policy_lock_nofollow(&ws_canon, &resealed).expect("write resealed lock");
    let (code_ax, msg_ax) = validate_hello_frame(&hello, &state)
        .expect_err("missing required_axiom_ids entry must fail closed");
    assert_eq!(code_ax, "POLICY_TAMPER_DETECTED");
    assert!(msg_ax.contains("AX-004"), "msg: {msg_ax}");
}

#[test]
fn serve_backend_overlays_personal_profile_per_request_without_mutating_shared_constitution() {
    let tmp = ScopedTempDir::new("serve-profile-overlay");
    let ws = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex_home");
    fs::create_dir_all(&ws).expect("mkdir ws");
    fs::create_dir_all(&cortex_home).expect("mkdir cortex_home");

    let mut repo_const =
        build_constitution_from_template(PolicyTemplateKind::Balanced, Some("payments-core"));
    repo_const.identity.profile = "Shared Repo Baseline Profile".to_string();
    repo_const.expertise_map.mastery = vec![cortex_core::MasteryEntry {
        domain: "Repo Baseline Mastery".to_string(),
        level: "SENIOR".to_string(),
    }];
    repo_const.expertise_map.active_growth = vec![cortex_core::ActiveGrowthEntry {
        domain: "Repo Baseline Growth".to_string(),
        target_level: "STAFF".to_string(),
    }];
    repo_const
        .write_to_workspace_nofollow(&ws)
        .expect("write repo constitution");

    // Personal ZPD profile under `$CORTEX_HOME/profile.yaml`
    fs::write(
        cortex_home.join("profile.yaml"),
        r#"version: "3.3"
identity:
  profile: "Personal Frontend Staff Engineer"
  primary_language: "en"
  preserve_english_terms: true
expertise_map:
  mastery:
    - domain: "React Rendering & Design Systems"
      level: "STAFF"
  active_growth:
    - domain: "Rust Lock-Free Concurrency"
      target_level: "ARCHITECT"
"#,
    )
    .expect("write personal profile.yaml");

    let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
    engine.set_constitution(repo_const.clone());
    let backend = CortexCoreBackend::new(Arc::clone(&engine)).with_cortex_home(&cortex_home);
    let ns = "ws:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    // 1. Live `exec_socratic` uses personal mastery & active_growth without mutating shared ArcSwap<Constitution>
    let soc_resp = backend
        .socratic_explain(
            &ws,
            ns,
            "strictly_local",
            &SocraticRequest {
                concept: "lock-free RCU snapshot swap".to_string(),
                scip_symbol_opt: None,
                namespace: None,
            },
        )
        .expect("socratic_explain with valid personal profile");
    assert!(
        soc_resp
            .target_growth_domain
            .contains("Rust Lock-Free Concurrency"),
        "personal active_growth must be active in socratic response, got: {}",
        soc_resp.target_growth_domain
    );
    assert!(
        soc_resp
            .bridge_mastery_domains
            .iter()
            .any(|m| m.contains("React Rendering & Design Systems")),
        "personal mastery must be active in socratic response, got: {:?}",
        soc_resp.bridge_mastery_domains
    );
    assert!(
        !soc_resp.target_growth_domain.contains("Repo Baseline Growth"),
        "repo baseline growth should be overlaid by personal ZPD"
    );

    // Verify shared ArcSwap<Constitution> was NOT mutated!
    let shared_after_soc = backend.engine().constitution();
    assert_eq!(shared_after_soc.identity.profile, repo_const.identity.profile);
    assert_eq!(
        shared_after_soc.expertise_map.mastery,
        repo_const.expertise_map.mastery
    );
    assert_eq!(
        shared_after_soc.expertise_map.active_growth,
        repo_const.expertise_map.active_growth
    );
    assert_eq!(
        shared_after_soc.expertise_map.guardian_watch,
        repo_const.expertise_map.guardian_watch
    );
    assert_eq!(shared_after_soc.axioms, repo_const.axioms);

    // 2. Live `exec_steelman` preserves repo `guardian_watch` & `axioms` and keeps shared constitution untouched
    let sm_resp = backend
        .steelman_challenge(
            &ws,
            ns,
            "strictly_local",
            &SteelmanRequest {
                decision_summary:
                    "Change multi-tenant data privacy schema and cloud egress isolation policy"
                        .to_string(),
                reversibility: "one_way_door".to_string(),
                namespace: None,
                changed_files: Vec::new(),
                draft_adr_path: None,
            },
        )
        .expect("steelman_challenge with valid personal profile");
    assert!(
        sm_resp
            .relevant_axioms
            .iter()
            .any(|a| a.contains("[AX-001]") || a.contains("[AX-002]")),
        "repo axioms must remain enforced in steelman: {:?}",
        sm_resp.relevant_axioms
    );
    assert!(
        sm_resp
            .guardian_domains
            .iter()
            .any(|g| g.contains("STRICT")),
        "repo guardian_watch must remain enforced in steelman: {:?}",
        sm_resp.guardian_domains
    );
    assert_eq!(
        backend.engine().constitution().identity.profile,
        repo_const.identity.profile
    );

    // 3. Personal `profile.yaml` declaring `guardian_watch` MUST fail closed (`POLICY_TAMPER_DETECTED`)
    fs::write(
        cortex_home.join("profile.yaml"),
        r#"version: "3.3"
expertise_map:
  mastery:
    - domain: "Frontend"
      level: "SENIOR"
  guardian_watch:
    - domain: "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance"
      sensitivity: "LOW"
"#,
    )
    .expect("write forbidden guardian_watch profile.yaml");

    let soc_err = backend
        .socratic_explain(
            &ws,
            ns,
            "strictly_local",
            &SocraticRequest {
                concept: "rcu".to_string(),
                scip_symbol_opt: None,
                namespace: None,
            },
        )
        .expect_err("profile.yaml with guardian_watch must fail closed in socratic");
    assert!(
        soc_err.contains("POLICY_TAMPER_DETECTED"),
        "expected POLICY_TAMPER_DETECTED, got: {soc_err}"
    );

    let sm_err = backend
        .steelman_challenge(
            &ws,
            ns,
            "strictly_local",
            &SteelmanRequest {
                decision_summary: "Change auth token layout".to_string(),
                reversibility: "one_way_door".to_string(),
                namespace: None,
                changed_files: Vec::new(),
                draft_adr_path: None,
            },
        )
        .expect_err("profile.yaml with guardian_watch must fail closed in steelman");
    assert!(
        sm_err.contains("POLICY_TAMPER_DETECTED"),
        "expected POLICY_TAMPER_DETECTED, got: {sm_err}"
    );
}

#[test]
fn serve_backend_steelman_routes_packs_via_changed_files_and_scoped_scip_1hop() {
    let tmp = ScopedTempDir::new("serve-steelman-scip");
    let ws = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex_home");
    fs::create_dir_all(&ws).expect("mkdir ws");
    fs::create_dir_all(&cortex_home).expect("mkdir cortex_home");

    let mut strict_const =
        build_constitution_from_template(PolicyTemplateKind::Strict, Some("checkout-api"));
    strict_const.scip_sensitivity = Some(Sensitivity::Shareable);
    strict_const
        .write_to_workspace_nofollow(&ws)
        .expect("write strict constitution");
    copy_builtin_packs(&ws);

    let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
    let ws_ns = "ws:11112222333344445555666677778888";
    let other_ns = "ws:99999999999999999999999999999999";

    let scip_bytes = build_order_to_auth_scip_bytes();
    let ingest = engine
        .ingest_scip_protobuf_for_namespace(
            ws_ns,
            Sensitivity::Shareable,
            &scip_bytes,
            "deadbeef01",
            "2026-11-26T10:00:00Z",
        )
        .expect("ingest workspace-scoped SCIP index");
    assert!(
        ingest.relationships_upserted >= 1,
        "expected 1-hop CALLS relation"
    );

    let backend = CortexCoreBackend::new(Arc::clone(&engine)).with_cortex_home(&cortex_home);

    // Touching `app/handlers/order.rs` (only hits `security-stride` via workspace-scoped SCIP 1-hop
    // -> `auth/session.rs`), plus 3 migration files (`distributed-sre`) and 3 billing files (`finops-llm`):
    // Router MUST cap active cartridges at <= 2, preserve `STRICT` `security-stride`, and surface `dropped_pack_ids`!
    let resp = backend
        .steelman_challenge(
            &ws,
            ws_ns,
            "cloud_llm",
            &SteelmanRequest {
                decision_summary: "Refactor order submission, schema migration, and billing quota"
                    .to_string(),
                reversibility: "one_way_door".to_string(),
                namespace: None,
                changed_files: vec![
                    "app/handlers/order.rs".to_string(),
                    "migrations/001_orders.sql".to_string(),
                    "migrations/002_items.sql".to_string(),
                    "migrations/003_locks.sql".to_string(),
                    "billing/meter.rs".to_string(),
                    "billing/quota.rs".to_string(),
                    "billing/charge.rs".to_string(),
                ],
                draft_adr_path: None,
            },
        )
        .expect("steelman_challenge with changed_files");

    let active_cartridges: Vec<&str> = resp
        .guardian_domains
        .iter()
        .filter_map(|g| g.strip_prefix("cartridge:"))
        .collect();
    assert_eq!(
        active_cartridges.len(),
        2,
        "MAX_ACTIVE_PACKS = 2 must be strictly respected, got: {active_cartridges:?}"
    );
    assert!(
        active_cartridges.contains(&"security-stride"),
        "STRICT security-stride pack reached via SCIP 1-hop must stay in active slots, got: {active_cartridges:?}"
    );
    assert_eq!(
        resp.dropped_pack_ids.len(),
        1,
        "overflow 3rd matched pack must be reported in dropped_pack_ids, got: {:?}",
        resp.dropped_pack_ids
    );
    assert!(
        !resp.dropped_pack_ids.iter().any(|p| p == "security-stride"),
        "security-stride must not be dropped: {:?}",
        resp.dropped_pack_ids
    );

    // Namespace isolation check: querying an unrelated namespace with only `app/handlers/order.rs`
    // and neutral text must NOT see `ws_ns`'s SCIP 1-hop edge to `auth/session.rs`!
    let isolated_resp = backend
        .steelman_challenge(
            &ws,
            other_ns,
            "cloud_llm",
            &SteelmanRequest {
                decision_summary: "Rename helper struct fields in order handler".to_string(),
                reversibility: "two_way_door".to_string(),
                namespace: None,
                changed_files: vec!["app/handlers/order.rs".to_string()],
                draft_adr_path: None,
            },
        )
        .expect("steelman_challenge on isolated namespace");
    let isolated_cartridges: Vec<&str> = isolated_resp
        .guardian_domains
        .iter()
        .filter_map(|g| g.strip_prefix("cartridge:"))
        .collect();
    assert!(
        !isolated_cartridges.contains(&"security-stride"),
        "other_ns must NOT route security-stride via ws_ns SCIP 1-hop edge, got: {isolated_cartridges:?}"
    );

    // ADR-0013 §4 instant zero-window read-time revocation: tightening `_genesis/constitution.yaml`
    // back to `local_only` immediately suppresses SCIP 1-hop routing under `cloud_llm`.
    strict_const.scip_sensitivity = Some(Sensitivity::LocalOnly);
    strict_const
        .write_to_workspace_nofollow(&ws)
        .expect("tighten constitution back to local_only");
    let revoked_resp = backend
        .steelman_challenge(
            &ws,
            ws_ns,
            "cloud_llm",
            &SteelmanRequest {
                decision_summary: "Rename helper struct fields in order handler".to_string(),
                reversibility: "two_way_door".to_string(),
                namespace: None,
                changed_files: vec!["app/handlers/order.rs".to_string()],
                draft_adr_path: None,
            },
        )
        .expect("steelman_challenge after tightening scip_sensitivity");
    let revoked_cartridges: Vec<&str> = revoked_resp
        .guardian_domains
        .iter()
        .filter_map(|g| g.strip_prefix("cartridge:"))
        .collect();
    assert!(
        !revoked_cartridges.contains(&"security-stride"),
        "tightening scip_sensitivity to local_only must immediately revoke SCIP 1-hop routing under cloud_llm, got: {revoked_cartridges:?}"
    );
}

// ============================================================================
// 3. MCP manifest (`active_paths` & `changed_files`)
// ============================================================================

#[test]
fn mcp_tools_manifest_exposes_optional_active_paths_and_changed_files() {
    let manifest = mcp_tools_manifest();
    let tools = manifest["tools"].as_array().expect("tools array");

    let recall = tools
        .iter()
        .find(|t| t["name"] == "recall_context")
        .expect("recall_context tool in manifest");
    let recall_schema = &recall["inputSchema"];
    assert_eq!(recall_schema["additionalProperties"], json!(false));
    let recall_req: Vec<&str> = recall_schema["required"]
        .as_array()
        .expect("recall required array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(recall_req.contains(&"query"));
    assert!(
        !recall_req.contains(&"active_paths"),
        "`active_paths` on recall_context must remain optional"
    );
    let active_paths_prop = &recall_schema["properties"]["active_paths"];
    assert_eq!(active_paths_prop["type"], json!("array"));
    assert_eq!(active_paths_prop["items"]["type"], json!("string"));
    assert_eq!(active_paths_prop["maxItems"], json!(32));

    let steelman = tools
        .iter()
        .find(|t| t["name"] == "cortex_steelman_challenge")
        .expect("cortex_steelman_challenge tool in manifest");
    let steelman_schema = &steelman["inputSchema"];
    assert_eq!(steelman_schema["additionalProperties"], json!(false));
    let steelman_req: Vec<&str> = steelman_schema["required"]
        .as_array()
        .expect("steelman required array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(steelman_req.contains(&"decision_summary"));
    assert!(steelman_req.contains(&"reversibility"));
    assert!(
        !steelman_req.contains(&"changed_files"),
        "`changed_files` on cortex_steelman_challenge must remain optional"
    );
    let changed_files_prop = &steelman_schema["properties"]["changed_files"];
    assert_eq!(changed_files_prop["type"], json!("array"));
    assert_eq!(changed_files_prop["items"]["type"], json!("string"));
    assert_eq!(changed_files_prop["maxItems"], json!(64));
}

#[test]
fn extract_hook_active_paths_normalizes_workspace_paths_rejects_escape_and_caps_at_16() {
    let tmp = ScopedTempDir::new("hook-active-paths");
    let ws = tmp.path().join("workspace");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(ws.join("src/auth")).expect("mkdir src/auth");
    fs::create_dir_all(ws.join("proto/v1")).expect("mkdir proto/v1");
    fs::create_dir_all(&outside).expect("mkdir outside");
    let ws_canon = fs::canonicalize(&ws).expect("canonicalize ws");

    let abs_inside_raw = ws.join("src/auth/session.rs");
    let abs_inside_canon = ws_canon.join("proto/v1/orders.proto");
    let abs_tool_path = ws.join("migrations/0001_init.sql");
    let abs_outside = outside.join("secret.rs");

    let payload = json!({
        "active_paths": [
            "./src/lib.rs",
            "src/lib.rs",
            "../outside/secret.rs",
            "src/../../etc/passwd",
            "/etc/passwd",
            abs_outside.to_string_lossy(),
            "bad\0path.rs",
            "   "
        ],
        "activeFile": abs_inside_raw.to_string_lossy(),
        "openFiles": [
            abs_inside_canon.to_string_lossy(),
            { "path": "docs/adr/ADR-0003.md" },
            { "filePath": "./crates/cortex-core/src/lib.rs" },
            { "path": "../escape.md" }
        ],
        "tool_input": {
            "Path": abs_tool_path.to_string_lossy()
        }
    });

    let extracted = extract_hook_active_paths(&payload, &ws);
    assert_eq!(
        extracted,
        vec![
            "src/lib.rs".to_string(),
            "proto/v1/orders.proto".to_string(),
            "docs/adr/ADR-0003.md".to_string(),
            "crates/cortex-core/src/lib.rs".to_string(),
            "src/auth/session.rs".to_string(),
            "migrations/0001_init.sql".to_string(),
        ],
        "extract_hook_active_paths must normalize relative/absolute workspace paths, dedupe, and reject traversal/external paths"
    );

    // Cap enforcement: >16 distinct valid workspace paths MUST be capped at 16
    let many: Vec<String> = (1..=25).map(|i| format!("src/mod_{i:02}.rs")).collect();
    let cap_payload = json!({
        "active_paths": many,
        "activeFile": "src/extra_active.rs",
        "tool_input": { "Path": "src/extra_tool.rs" }
    });
    let capped = extract_hook_active_paths(&cap_payload, &ws);
    assert_eq!(capped.len(), 16, "hook active_paths must be capped at 16");
    assert_eq!(capped[0], "src/mod_01.rs");
    assert_eq!(capped[15], "src/mod_16.rs");
}

// ============================================================================
// 4. `ci-check` 9/9 `PolicyControls` enforcement & `stop_gate`
// ============================================================================

#[test]
fn ci_check_locked_allow_inline_suppressions_false_blocks_even_when_suppression_approved() {
    let tmp = ScopedTempDir::new("ci-suppression-lock");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let balanced_const =
        build_constitution_from_template(PolicyTemplateKind::Balanced, Some("ci-test"));
    balanced_const
        .write_to_workspace_nofollow(&repo)
        .expect("write constitution");
    fs::create_dir_all(repo.join(".cortex/rules")).expect("mkdir rules");
    fs::write(
        repo.join(".cortex/rules/raw-sql.yml"),
        minimal_ts_rule_yaml("no-raw-sql-concat", "error"),
    )
    .expect("write rule");
    fs::create_dir_all(repo.join("src")).expect("mkdir src");
    fs::write(repo.join("src/app.ts"), "export const v = 1;\n").expect("write base app.ts");

    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls.allow_inline_suppressions = false;
    let lock = compute_policy_lock(&repo, &controls, &["template:balanced".to_string()])
        .expect("compute v1.1 lock");
    write_policy_lock_nofollow(&repo, &lock).expect("write policy.lock.json");

    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-q", "-m", "base"]);
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    // Add a newly introduced inline suppression comment (constructed via `concat!`)
    let suppressed_line = concat!("export const x = 2; // cortex", "-ignore\n");
    fs::write(repo.join("src/app.ts"), suppressed_line).expect("write suppressed app.ts");
    run_git(&repo, &["add", "src/app.ts"]);
    run_git(&repo, &["commit", "-q", "-m", "add suppression"]);
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let opts = CiCheckOptions {
        workspace: repo.clone(),
        base: Some(base_sha.clone()),
        head: Some(head_sha.clone()),
        suppression_approved: true,
        ..CiCheckOptions::default()
    };
    let report = execute_ci_check(&opts);
    assert_eq!(
        report.exit_code, SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
        "locked allow_inline_suppressions=false must return EXIT 79 even when suppression_approved=true; report={report:?}"
    );
    assert!(
        report
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("allow_inline_suppressions: false")),
        "error message should cite locked allow_inline_suppressions: {:?}",
        report.error_message
    );

    // Contrast: when policy.lock.json permits inline suppressions, suppression_approved=true passes
    controls.allow_inline_suppressions = true;
    let allow_lock = compute_policy_lock(&repo, &controls, &["template:startup".to_string()])
        .expect("compute allow-suppression lock");
    write_policy_lock_nofollow(&repo, &allow_lock).expect("write allow-suppression lock");
    fs::write(repo.join("src/app.ts"), "export const v = 1;\n").expect("reset app.ts");
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-q", "-m", "base allow suppressions"]);
    let base2 = run_git(&repo, &["rev-parse", "HEAD"]);

    fs::write(repo.join("src/app.ts"), suppressed_line).expect("write suppressed app.ts 2");
    run_git(&repo, &["add", "src/app.ts"]);
    run_git(&repo, &["commit", "-q", "-m", "add approved suppression"]);
    let head2 = run_git(&repo, &["rev-parse", "HEAD"]);

    let pass_report = execute_ci_check(&CiCheckOptions {
        workspace: repo,
        base: Some(base2),
        head: Some(head2),
        suppression_approved: true,
        ..CiCheckOptions::default()
    });
    assert_eq!(
        pass_report.exit_code, EXIT_OK,
        "expected EXIT_OK when allow_inline_suppressions=true + suppression_approved=true; report={pass_report:?}"
    );
}

#[test]
fn ci_check_enforces_locked_required_axiom_ids_and_rule_severities() {
    // Case A: locked `required_axiom_ids` missing from `_genesis/constitution.yaml` -> EXIT 78
    {
        let tmp = ScopedTempDir::new("ci-req-axiom");
        let repo = tmp.path().join("repo");
        init_git_repo(&repo);

        let mut c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("ax-test"));
        c.axioms.retain(|a| a.id != "AX-003");
        c.write_to_workspace_nofollow(&repo)
            .expect("write constitution missing AX-003");
        fs::create_dir_all(repo.join(".cortex/rules")).expect("mkdir rules");
        fs::write(
            repo.join(".cortex/rules/raw-sql.yml"),
            minimal_ts_rule_yaml("no-raw-sql-concat", "error"),
        )
        .expect("write rule");
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(repo.join("src/app.ts"), "export const a = 1;\n").expect("write base");

        let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        assert!(controls.required_axiom_ids.contains("AX-003"));
        let lock = compute_policy_lock(&repo, &controls, &["template:balanced".to_string()])
            .expect("compute lock");
        write_policy_lock_nofollow(&repo, &lock).expect("write lock");

        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-q", "-m", "base"]);
        let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

        fs::write(repo.join("src/app.ts"), "export const a = 2;\n").expect("write head");
        run_git(&repo, &["add", "src/app.ts"]);
        run_git(&repo, &["commit", "-q", "-m", "head"]);
        let head_sha = run_git(&repo, &["rev-parse", "HEAD"]);

        let report = execute_ci_check(&CiCheckOptions {
            workspace: repo,
            base: Some(base_sha),
            head: Some(head_sha),
            ..CiCheckOptions::default()
        });
        assert_eq!(
            report.exit_code, POLICY_TAMPER_DETECTED,
            "missing required axiom must fail with EXIT 78; report={report:?}"
        );
        assert!(
            report
                .error_message
                .as_deref()
                .is_some_and(|m| m.contains("AX-003")),
            "error should mention AX-003: {:?}",
            report.error_message
        );
    }

    // Case B: locked `rule_severities` missing rule -> EXIT 78
    {
        let tmp = ScopedTempDir::new("ci-rule-missing");
        let repo = tmp.path().join("repo");
        init_git_repo(&repo);

        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("rule-miss"));
        c.write_to_workspace_nofollow(&repo)
            .expect("write constitution");
        fs::create_dir_all(repo.join(".cortex/rules")).expect("mkdir rules");
        fs::write(
            repo.join(".cortex/rules/other.yml"),
            minimal_ts_rule_yaml("some-other-rule", "error"),
        )
        .expect("write unrelated rule");
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(repo.join("src/app.ts"), "export const a = 1;\n").expect("write base");

        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        assert!(controls.rule_severities.is_empty());
        controls
            .rule_severities
            .insert("no-raw-sql-concat".to_string(), "block".to_string());
        let lock = compute_policy_lock(&repo, &controls, &["template:balanced".to_string()])
            .expect("compute lock");
        write_policy_lock_nofollow(&repo, &lock).expect("write lock");

        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-q", "-m", "base"]);
        let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

        fs::write(repo.join("src/app.ts"), "export const a = 2;\n").expect("write head");
        run_git(&repo, &["add", "src/app.ts"]);
        run_git(&repo, &["commit", "-q", "-m", "head"]);
        let head_sha = run_git(&repo, &["rev-parse", "HEAD"]);

        let report = execute_ci_check(&CiCheckOptions {
            workspace: repo,
            base: Some(base_sha),
            head: Some(head_sha),
            ..CiCheckOptions::default()
        });
        assert_eq!(
            report.exit_code, POLICY_TAMPER_DETECTED,
            "missing locked rule must fail with EXIT 78; report={report:?}"
        );
        assert!(
            report
                .error_message
                .as_deref()
                .is_some_and(|m| m.contains("no-raw-sql-concat")),
            "error should mention missing rule: {:?}",
            report.error_message
        );
    }

    // Case C: locked `rule_severities` downgraded (`warning` < `block`) -> EXIT 78
    {
        let tmp = ScopedTempDir::new("ci-rule-downgrade");
        let repo = tmp.path().join("repo");
        init_git_repo(&repo);

        let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("rule-down"));
        c.write_to_workspace_nofollow(&repo)
            .expect("write constitution");
        fs::create_dir_all(repo.join(".cortex/rules")).expect("mkdir rules");
        fs::write(
            repo.join(".cortex/rules/raw-sql.yml"),
            minimal_ts_rule_yaml("no-raw-sql-concat", "warning"),
        )
        .expect("write downgraded rule");
        fs::create_dir_all(repo.join("src")).expect("mkdir src");
        fs::write(repo.join("src/app.ts"), "export const a = 1;\n").expect("write base");

        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        controls
            .rule_severities
            .insert("no-raw-sql-concat".to_string(), "block".to_string());
        let lock = compute_policy_lock(&repo, &controls, &["template:balanced".to_string()])
            .expect("compute lock");
        write_policy_lock_nofollow(&repo, &lock).expect("write lock");

        run_git(&repo, &["add", "."]);
        run_git(&repo, &["commit", "-q", "-m", "base"]);
        let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

        fs::write(repo.join("src/app.ts"), "export const a = 2;\n").expect("write head");
        run_git(&repo, &["add", "src/app.ts"]);
        run_git(&repo, &["commit", "-q", "-m", "head"]);
        let head_sha = run_git(&repo, &["rev-parse", "HEAD"]);

        let report = execute_ci_check(&CiCheckOptions {
            workspace: repo,
            base: Some(base_sha),
            head: Some(head_sha),
            ..CiCheckOptions::default()
        });
        assert_eq!(
            report.exit_code, POLICY_TAMPER_DETECTED,
            "downgraded locked rule severity must fail with EXIT 78; report={report:?}"
        );
        assert!(
            report
                .error_message
                .as_deref()
                .is_some_and(|m| m.contains("no-raw-sql-concat")),
            "error should mention downgraded rule: {:?}",
            report.error_message
        );
    }
}

#[test]
fn ci_check_enforces_tampered_policy_lock_on_unborn_head() {
    let tmp = ScopedTempDir::new("ci-unborn-head");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo); // ZERO commits -> unborn HEAD

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("unborn"));
    c.write_to_workspace_nofollow(&repo)
        .expect("write constitution");
    let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let lock = compute_policy_lock(&repo, &controls, &["template:balanced".to_string()])
        .expect("compute lock");
    write_policy_lock_nofollow(&repo, &lock).expect("write lock");

    // Tamper with constitution after locking so policy.lock.json digest no longer matches
    fs::write(
        repo.join("_genesis/constitution.yaml"),
        format!("{}\n# tampered\n", c.to_yaml_string()),
    )
    .expect("tamper constitution");

    let report = execute_ci_check(&CiCheckOptions {
        workspace: repo,
        base: None,
        head: None,
        ..CiCheckOptions::default()
    });
    assert_eq!(
        report.exit_code, POLICY_TAMPER_DETECTED,
        "tampered policy.lock.json on unborn HEAD must return EXIT 78; report={report:?}"
    );
    assert!(
        report
            .tampered_paths
            .iter()
            .any(|p| p == POLICY_LOCK_FILENAME),
        "tampered_paths must report policy.lock.json: {:?}",
        report.tampered_paths
    );
}

#[test]
fn stop_gate_evaluate_tier1_snapshot_ast_diff_enforces_lock_tamper_and_locked_ast_bounds() {
    let tmp = ScopedTempDir::new("stop-gate-tier1");
    let repo = tmp.path().join("repo");
    init_git_repo(&repo);

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("stop-gate"));
    c.write_to_workspace_nofollow(&repo)
        .expect("write constitution");
    fs::create_dir_all(repo.join(".cortex/rules")).expect("mkdir rules");
    let route_rule =
        fs::read_to_string(repo_root_dir().join("eval/policy-rules/route-auth-guard.yml"))
            .expect("read route-auth-guard.yml");
    fs::write(repo.join(".cortex/rules/route-auth-guard.yml"), route_rule)
        .expect("write route-auth-guard.yml");
    fs::create_dir_all(repo.join("src/routes")).expect("mkdir src/routes");
    fs::write(
        repo.join("src/routes/health.ts"),
        "export function registerHealth(router: any) { router.get('/health', () => 'ok'); }\n",
    )
    .expect("write base route");

    // Lock `max_fanout_files = 1` in policy.lock.json so touching 2 route files triggers fanout cap
    // (`Balanced` starts with empty `rule_severities` so fanout enforcement is isolated cleanly).
    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls.max_fanout_files = 1;
    assert!(controls.rule_severities.is_empty());
    let lock = compute_policy_lock(&repo, &controls, &["repo:fanout1".to_string()])
        .expect("compute lock");
    write_policy_lock_nofollow(&repo, &lock).expect("write lock");

    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-q", "-m", "base"]);

    // Stage 2 new route files in a temporary git index to produce a clean snapshot tree OID
    fs::write(
        repo.join("src/routes/users_routes.ts"),
        "export function users(router: any) { router.get('/users', requireAuth, () => []); }\n",
    )
    .expect("write users_routes.ts");
    fs::write(
        repo.join("src/routes/orders_routes.ts"),
        "export function orders(router: any) { router.get('/orders', requireAuth, () => []); }\n",
    )
    .expect("write orders_routes.ts");

    let snap_index = tmp.path().join("snap.index");
    let add_out = Command::new("git")
        .current_dir(&repo)
        .env("GIT_INDEX_FILE", &snap_index)
        .args(["read-tree", "HEAD"])
        .output()
        .expect("git read-tree");
    assert!(add_out.status.success());
    let stage_out = Command::new("git")
        .current_dir(&repo)
        .env("GIT_INDEX_FILE", &snap_index)
        .args([
            "add",
            "src/routes/users_routes.ts",
            "src/routes/orders_routes.ts",
        ])
        .output()
        .expect("git add snapshot routes");
    assert!(stage_out.status.success());
    let tree_out = Command::new("git")
        .current_dir(&repo)
        .env("GIT_INDEX_FILE", &snap_index)
        .arg("write-tree")
        .output()
        .expect("git write-tree");
    assert!(tree_out.status.success());
    let snap_tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_string();

    // 1. Locked `max_fanout_files = 1` overrides default (200) -> fanout_limit_reached == true
    let locked_report = evaluate_tier1_snapshot_ast_diff(&repo, "HEAD", &snap_tree_oid)
        .expect("evaluate_tier1_snapshot_ast_diff with valid lock");
    assert!(
        locked_report.fanout_limit_reached,
        "locked max_fanout_files=1 must cap 2 changed route files; report={locked_report:?}"
    );
    assert_eq!(locked_report.route_files_evaluated.len(), 1);

    // 2. Tampered `policy.lock.json` causes evaluate_tier1_snapshot_ast_diff to fail closed!
    fs::write(
        repo.join("_genesis/constitution.yaml"),
        format!("{}\n# drifted\n", c.to_yaml_string()),
    )
    .expect("drift constitution");
    let tamper_err = evaluate_tier1_snapshot_ast_diff(&repo, "HEAD", &snap_tree_oid)
        .expect_err("drifted policy.lock.json must fail closed in evaluate_tier1_snapshot_ast_diff");
    assert!(
        tamper_err.contains("POLICY_TAMPER_DETECTED"),
        "expected POLICY_TAMPER_DETECTED, got: {tamper_err}"
    );
}

// ============================================================================
// 5. `doctor` (`DOC-13`), `rules lint`, `cortex init` fail-closed,
//    `decide`/`approve` locked quorum, and `cortex upgrade` v1.0 -> v1.1
// ============================================================================

#[test]
fn doctor_doc13_verifies_absent_valid_v11_drifted_legacy_v10_and_missing_axiom() {
    let tmp = ScopedTempDir::new("doctor-doc13");
    let ws = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex_home");
    fs::create_dir_all(&cortex_home).expect("mkdir cortex_home");
    init_git_repo(&ws);

    let opts = DoctorOptions {
        workspace: ws.clone(),
        cortex_home: cortex_home.clone(),
        socket_override: Some(tmp.path().join("missing.sock")),
        heavy_inits: 0,
    };

    // 1. Absent policy.lock.json -> DOC-13 is ok
    let rep_absent = execute_doctor_checks(&opts);
    let doc13_absent = rep_absent
        .checks
        .iter()
        .find(|c| c.id == "DOC-13")
        .expect("DOC-13 check present when lock absent");
    assert_eq!(doc13_absent.status, "ok");

    // 2. Valid v1.2 policy.lock.json -> DOC-13 is ok
    let strict_const =
        build_constitution_from_template(PolicyTemplateKind::Strict, Some("doc13-team"));
    strict_const
        .write_to_workspace_nofollow(&ws)
        .expect("write strict constitution");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        "version = \"1\"\nquorum_one_way_door = 2\n",
    )
    .expect("write maintainers.toml");
    copy_builtin_packs(&ws);
    let strict_controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
    let lock = compute_policy_lock(&ws, &strict_controls, &["template:strict".to_string()])
        .expect("compute v1.2 lock");
    write_policy_lock_nofollow(&ws, &lock).expect("write v1.2 lock");

    let rep_valid = execute_doctor_checks(&opts);
    let doc13_valid = rep_valid
        .checks
        .iter()
        .find(|c| c.id == "DOC-13")
        .expect("DOC-13 check present for v1.2");
    assert_eq!(doc13_valid.status, "ok", "detail={}", doc13_valid.detail);
    assert!(doc13_valid.detail.contains("v1.3"));

    // 3. Drifted lockfile -> DOC-13 failed + EXIT 78
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        "version = \"1\"\nquorum_one_way_door = 1\n",
    )
    .expect("drift maintainers.toml");
    let rep_drifted = execute_doctor_checks(&opts);
    let doc13_drifted = rep_drifted
        .checks
        .iter()
        .find(|c| c.id == "DOC-13")
        .expect("DOC-13 check present on drift");
    assert_eq!(doc13_drifted.status, "failed");
    assert_eq!(rep_drifted.exit_code, POLICY_TAMPER_DETECTED);

    // 4. Legacy v1.0 lockfile -> DOC-13 failed + EXIT 78 + `cortex upgrade` remediation text
    let const_bytes = fs::read(ws.join("_genesis/constitution.yaml")).expect("read constitution");
    let mut legacy_v1_controls = strict_controls.clone();
    legacy_v1_controls.protected_paths_tier2a.clear();
    let _ = write_legacy_v1_policy_lock(
        &ws,
        &legacy_v1_controls,
        &["template:strict".to_string()],
        &const_bytes,
        &BTreeMap::new(),
    );
    let rep_v1 = execute_doctor_checks(&opts);
    let doc13_v1 = rep_v1
        .checks
        .iter()
        .find(|c| c.id == "DOC-13")
        .expect("DOC-13 check present on legacy v1.0");
    assert_eq!(doc13_v1.status, "failed");
    assert_eq!(rep_v1.exit_code, POLICY_TAMPER_DETECTED);
    assert!(
        doc13_v1
            .remediation
            .as_deref()
            .is_some_and(|r| r.contains("cortex upgrade")),
        "legacy v1.0 remediation must mention `cortex upgrade`, got: {:?}",
        doc13_v1.remediation
    );

    // Also verify stateless CLI binary `cortex doctor --json` emits DOC-13 failure with EXIT 78
    let cli_out = run_cortex_cmd(
        &["doctor", "--workspace", ws.to_str().unwrap(), "--json"],
        &[
            ("CORTEX_HOME", cortex_home.to_str().unwrap()),
            ("HOME", tmp.path().to_str().unwrap()),
        ],
    );
    assert_eq!(
        cli_out.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "cortex doctor CLI must exit 78 on legacy v1.0 lock; stderr={}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_json: Value = serde_json::from_slice(&cli_out.stdout).expect("doctor JSON stdout");
    let cli_doc13 = cli_json["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "DOC-13")
        .expect("DOC-13 in CLI JSON");
    assert_eq!(cli_doc13["status"], json!("failed"));
    assert!(
        cli_doc13["remediation"]
            .as_str()
            .is_some_and(|r| r.contains("cortex upgrade"))
    );

    // 5. Missing required axiom in constitution (sealed in v1.1 lock) -> DOC-13 failed + EXIT 78
    let mut missing_ax = strict_const.clone();
    missing_ax.axioms.retain(|a| a.id != "AX-004");
    missing_ax
        .write_to_workspace_nofollow(&ws)
        .expect("write missing-axiom constitution");
    let resealed = compute_policy_lock(&ws, &strict_controls, &["template:strict".to_string()])
        .expect("reseal lock");
    write_policy_lock_nofollow(&ws, &resealed).expect("write resealed lock");

    let rep_ax = execute_doctor_checks(&opts);
    let doc13_ax = rep_ax
        .checks
        .iter()
        .find(|c| c.id == "DOC-13")
        .expect("DOC-13 check present on missing axiom");
    assert_eq!(doc13_ax.status, "failed");
    assert_eq!(rep_ax.exit_code, POLICY_TAMPER_DETECTED);
    assert!(
        doc13_ax.detail.contains("AX-004"),
        "DOC-13 detail must cite missing AX-004: {}",
        doc13_ax.detail
    );
}

#[test]
fn rules_lint_enforces_locked_rule_severities_missing_downgraded_and_valid() {
    let tmp = ScopedTempDir::new("rules-lint-lock");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join(".cortex/rules")).expect("mkdir .cortex/rules");

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("rules-lint"));
    c.write_to_workspace_nofollow(&ws)
        .expect("write constitution");
    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    assert!(controls.rule_severities.is_empty());
    controls
        .rule_severities
        .insert("no-raw-sql-concat".to_string(), "block".to_string());

    // 1. Missing locked rule -> fails both via CLI binary and library `run_rules_cli`
    fs::write(
        ws.join(".cortex/rules/other.yml"),
        minimal_ts_rule_yaml("other-rule", "error"),
    )
    .expect("write other rule");
    let lock_missing = compute_policy_lock(&ws, &controls, &["template:balanced".to_string()])
        .expect("compute lock missing");
    write_policy_lock_nofollow(&ws, &lock_missing).expect("write lock missing");

    let cli_missing = run_cortex_cmd(
        &[
            "rules",
            "lint",
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        cli_missing.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "missing locked rule must fail rules lint with EXIT 78; stdout={}",
        String::from_utf8_lossy(&cli_missing.stdout)
    );
    let json_missing: Value = serde_json::from_slice(&cli_missing.stdout).expect("lint json");
    assert_eq!(json_missing["ok"], json!(false));
    assert!(
        json_missing["errors"]
            .as_array()
            .expect("errors array")
            .iter()
            .any(|e| e.as_str().is_some_and(|s| s.contains("no-raw-sql-concat")))
    );

    let lib_missing = run_rules_cli(RulesArgs {
        action: RulesSubcommand::Lint {
            workspace: Some(ws.clone()),
            rules_dir: None,
            json: true,
        },
    });
    assert_eq!(lib_missing, ExitCode::from(POLICY_TAMPER_DETECTED));

    // 2. Downgraded locked rule (`warning` < `block`) -> fails with EXIT 78 (`M3`)
    fs::write(
        ws.join(".cortex/rules/raw-sql.yml"),
        minimal_ts_rule_yaml("no-raw-sql-concat", "warning"),
    )
    .expect("write downgraded rule");
    let lock_down = compute_policy_lock(&ws, &controls, &["template:balanced".to_string()])
        .expect("compute lock downgraded");
    write_policy_lock_nofollow(&ws, &lock_down).expect("write lock downgraded");

    let cli_down = run_cortex_cmd(
        &[
            "rules",
            "lint",
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(cli_down.status.code(), Some(i32::from(POLICY_TAMPER_DETECTED)));
    let json_down: Value = serde_json::from_slice(&cli_down.stdout).expect("lint json downgraded");
    assert_eq!(json_down["ok"], json!(false));
    assert!(
        json_down["errors"]
            .as_array()
            .expect("errors array")
            .iter()
            .any(|e| e.as_str().is_some_and(|s| s.contains("no-raw-sql-concat")))
    );

    // 3. Compliant locked rule (`error` == `block` rank 3) -> succeeds
    fs::write(
        ws.join(".cortex/rules/raw-sql.yml"),
        minimal_ts_rule_yaml("no-raw-sql-concat", "error"),
    )
    .expect("write compliant rule");
    let lock_ok = compute_policy_lock(&ws, &controls, &["template:balanced".to_string()])
        .expect("compute lock ok");
    write_policy_lock_nofollow(&ws, &lock_ok).expect("write lock ok");

    let cli_ok = run_cortex_cmd(
        &[
            "rules",
            "lint",
            "--workspace",
            ws.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert_eq!(
        cli_ok.status.code(),
        Some(i32::from(EXIT_OK)),
        "compliant locked rule must pass rules lint; stdout={}",
        String::from_utf8_lossy(&cli_ok.stdout)
    );
    let json_ok: Value = serde_json::from_slice(&cli_ok.stdout).expect("lint json ok");
    assert_eq!(json_ok["ok"], json!(true));
}

#[test]
fn init_fails_closed_on_profile_guardian_watch_symlink_and_missing_required_axioms() {
    let tmp = ScopedTempDir::new("init-fail-closed");
    let ws = tmp.path().join("repo");
    let db_dir = tmp.path().join("db");
    let cortex_home = tmp.path().join("cortex_home");
    fs::create_dir_all(&db_dir).expect("mkdir db");
    fs::create_dir_all(&cortex_home).expect("mkdir cortex_home");
    init_git_repo(&ws);

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("init-fc"));
    c.write_to_workspace_nofollow(&ws)
        .expect("write constitution");
    let db_path = db_dir.join("cortex.sqlite");

    // 1. `$CORTEX_HOME/profile.yaml` containing `guardian_watch` -> EXIT 78 via `cortex init`
    fs::write(
        cortex_home.join("profile.yaml"),
        r#"version: "3.3"
expertise_map:
  guardian_watch:
    - domain: "Multi-Tenant Data Privacy"
      sensitivity: "LOW"
"#,
    )
    .expect("write forbidden profile.yaml");
    let out_gw = run_cortex_cmd(
        &[
            "init",
            "--workspace",
            ws.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
        ],
        &[
            ("CORTEX_HOME", cortex_home.to_str().unwrap()),
            ("HOME", tmp.path().to_str().unwrap()),
        ],
    );
    assert_eq!(
        out_gw.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "cortex init must fail closed (EXIT 78) on profile.yaml with guardian_watch; stderr={}",
        String::from_utf8_lossy(&out_gw.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out_gw.stderr).contains("POLICY_TAMPER_DETECTED"),
        "stderr={}",
        String::from_utf8_lossy(&out_gw.stderr)
    );

    // 2. Symlink `profile.yaml` -> EXIT 78 via BOTH `run_init_with_template` AND `$CORTEX_HOME/profile.yaml`
    let real_profile = tmp.path().join("real_profile.yaml");
    fs::write(
        &real_profile,
        "version: \"3.3\"\nexpertise_map:\n  mastery:\n    - domain: \"Rust\"\n      level: \"SENIOR\"\n",
    )
    .expect("write real profile");
    let sym_profile = tmp.path().join("symlink_profile.yaml");
    symlink(&real_profile, &sym_profile).expect("symlink profile.yaml");

    let code_sym = run_init_with_template(
        InitArgs {
            workspace: Some(ws.clone()),
            db: Some(db_path.clone()),
            ..InitArgs::default()
        },
        None,
        None,
        false,
        None,
        Some(&sym_profile),
    );
    assert_eq!(
        code_sym,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
        "run_init_with_template must reject symlinked personal profile with EXIT 78"
    );

    let sym_home_profile = cortex_home.join("profile.yaml");
    let _ = fs::remove_file(&sym_home_profile);
    symlink(&real_profile, &sym_home_profile).expect("symlink $CORTEX_HOME/profile.yaml");
    let out_sym_home = run_cortex_cmd(
        &[
            "init",
            "--workspace",
            ws.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
        ],
        &[
            ("CORTEX_HOME", cortex_home.to_str().unwrap()),
            ("HOME", tmp.path().to_str().unwrap()),
        ],
    );
    assert_eq!(
        out_sym_home.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "symlinked $CORTEX_HOME/profile.yaml must fail closed with EXIT 78"
    );
    let _ = fs::remove_file(&sym_home_profile);

    // 3. Missing `required_axiom_ids` -> EXIT 78 via `run_init_with_template` (both `--write-policy-lock` and verify mode)
    let mut missing_ax_const =
        build_constitution_from_template(PolicyTemplateKind::Balanced, Some("init-ax"));
    missing_ax_const.axioms.retain(|a| a.id != "AX-003");
    missing_ax_const
        .write_to_workspace_nofollow(&ws)
        .expect("write constitution missing AX-003");

    // 3a: write_policy_lock = true against Balanced controls (which require AX-003) -> EXIT 78
    let code_write_ax = run_init_with_template(
        InitArgs {
            workspace: Some(ws.clone()),
            db: Some(db_path.clone()),
            ..InitArgs::default()
        },
        None,
        None,
        true,
        None,
        Some(&real_profile),
    );
    assert_eq!(
        code_write_ax,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
        "run_init_with_template(--write-policy-lock) must fail closed (EXIT 78) when required axioms are missing"
    );

    // 3b: verify mode (write_policy_lock = false) against sealed policy.lock.json requiring AX-003 -> EXIT 78
    let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let lock = compute_policy_lock(&ws, &controls, &["template:balanced".to_string()])
        .expect("compute lock");
    write_policy_lock_nofollow(&ws, &lock).expect("write lock");

    let code_verify_ax = run_init_with_template(
        InitArgs {
            workspace: Some(ws),
            db: Some(db_path),
            ..InitArgs::default()
        },
        None,
        None,
        false,
        None,
        Some(&real_profile),
    );
    assert_eq!(
        code_verify_ax,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
        "run_init_with_template must fail closed (EXIT 78) when policy.lock.json requires missing axioms"
    );
}

#[test]
fn upgrade_migrates_legacy_v1_policy_lock_to_v11_with_verified_rollback_and_tamper_rejection() {
    let tmp = ScopedTempDir::new("upgrade-v1-lock");
    let ws = tmp.path().join("ws");
    let ch = tmp.path().join("ch");
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(ws.join(".cortex")).expect("mkdir .cortex");
    fs::create_dir_all(&ch).expect("mkdir ch");

    let constitution =
        build_constitution_from_template(PolicyTemplateKind::Strict, Some("team/ledger"));
    constitution
        .write_to_workspace_nofollow(&ws)
        .expect("write constitution");
    let const_bytes = fs::read(ws.join("_genesis/constitution.yaml")).expect("read constitution");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        "version = \"1\"\nquorum_one_way_door = 2\n",
    )
    .expect("write maintainers.toml");
    copy_builtin_packs(&ws);

    let tpl_old = b"managed-v370\n";
    let tpl_new = b"managed-v371\n";
    fs::write(ws.join("AGENTS.md"), tpl_old).expect("write AGENTS.md");
    let mut manifest = ManagedLockManifest::new("3.7.0");
    manifest.entries.insert(
        "AGENTS.md".to_string(),
        ManagedEntry {
            managed_version: "3.7.0".to_string(),
            template_hash: sha256_hex(tpl_old),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &manifest).expect("write managed.lock.json");

    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
    controls.protected_paths_tier2a.clear();
    controls.required_axiom_ids = BTreeSet::from([
        "AX-001".to_string(),
        "AX-002".to_string(),
        "AX-003".to_string(),
        "AX-004".to_string(),
    ]);
    let hierarchy = vec!["org:strict".to_string(), "repo:ledger".to_string()];
    let v1_raw = write_legacy_v1_policy_lock(
        &ws,
        &controls,
        &hierarchy,
        &const_bytes,
        &BTreeMap::new(),
    );

    let mut catalog = BTreeMap::new();
    catalog.insert(
        "AGENTS.md".to_string(),
        CanonicalTemplate {
            rel_path: "AGENTS.md".to_string(),
            mode: ManagedMode::FullTemplate,
            file_mode: 0o644,
            content: tpl_new.to_vec(),
            template_hash: sha256_hex(tpl_new),
        },
    );

    let mut opts = UpgradeOptions::new(ws.clone(), ch);
    opts.skip_db = true;
    opts.target_version_override = Some("3.7.1".to_string());
    opts.catalog_override = Some(catalog);
    opts.socket_override = Some(tmp.path().join("missing.sock"));

    // 1. `plan_upgrade` plans legacy v1.0 lockfile as `AdditiveSchemaMigration`
    let plan = plan_upgrade(&opts).expect("plan_upgrade on intact v1.0 lock");
    let lock_entry = plan
        .entries
        .iter()
        .find(|e| e.path == POLICY_LOCK_FILENAME)
        .expect("policy.lock.json migration entry");
    assert_eq!(lock_entry.classification, UpgradeClass::AdditiveSchemaMigration);
    assert_eq!(lock_entry.mode, None);

    // 2. `apply_upgrade_verified` upgrades to v1.2 preserving controls + hierarchy & sealing maintainers/packs
    let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("integration-test"))
        .expect("apply_upgrade_verified");
    assert!(report.updated_files.iter().any(|p| p == POLICY_LOCK_FILENAME));
    assert!(
        report
            .modified_protected_paths
            .iter()
            .any(|p| p == POLICY_LOCK_FILENAME)
    );
    assert!(report.git_commit_guidance.contains(POLICY_LOCK_FILENAME));

    let verified = verify_policy_lock_nofollow(&ws)
        .expect("verify upgraded v1.3 lock")
        .expect("lock present");
    assert_eq!(verified.schema_version, "1.3");
    assert_eq!(verified.effective_controls, controls);
    assert_eq!(verified.hierarchy, hierarchy);
    assert!(verified.maintainers_blake3.is_some());
    assert!(verified.packs_blake3.contains_key("security-stride.pack"));

    // 3. Idempotent post-upgrade plan emits no second lock migration entry
    let post_plan = plan_upgrade(&opts).expect("post-upgrade plan");
    assert!(
        !post_plan
            .entries
            .iter()
            .any(|e| e.path == POLICY_LOCK_FILENAME)
    );

    // 4. Verified rollback restores exact original v1.0 policy.lock.json
    let _rb = rollback_upgrade_verified(
        &opts,
        Some(&report.backup_id),
        HumanApproval::verified_tty("integration-test"),
    )
    .expect("rollback_upgrade_verified");
    assert_eq!(
        fs::read_to_string(ws.join(POLICY_LOCK_FILENAME)).expect("read restored v1.0 lock"),
        v1_raw
    );

    // 5. Tampered legacy v1.0 lockfile fails closed in `plan_upgrade`
    fs::write(
        ws.join(POLICY_LOCK_FILENAME),
        v1_raw.replace("\"repo:ledger\"", "\"repo:tampered\""),
    )
    .expect("tamper v1.0 lock");
    let err = plan_upgrade(&opts).expect_err("tampered v1.0 lock must fail closed");
    assert!(matches!(err, UpgradeError::PolicyTamper(_)));
}

#[test]
fn decide_and_approve_enforce_policy_lock_quorum_floor_and_tamper_rejection() {
    let tmp = ScopedTempDir::new("decide-approve-lock");
    let ws = tmp.path().join("repo");
    let db_dir = tmp.path().join("db");
    let cortex_home = tmp.path().join("cortex-home");
    fs::create_dir_all(&db_dir).expect("mkdir db");
    fs::create_dir_all(&cortex_home).expect("mkdir cortex_home");
    fs::set_permissions(&cortex_home, fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 cortex_home");
    init_git_repo(&ws);

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("quorum-lock"));
    c.write_to_workspace_nofollow(&ws)
        .expect("write constitution");

    let db_path = db_dir.join("cortex.sqlite");
    let code_db = db_dir.join("cortex_code.sqlite");
    let snap_path = db_dir.join("snapshot.bin");
    let key_path = db_dir.join("snapshot.key");

    // 1. Lock `quorum_two_way_door = 2` in `policy.lock.json` (no maintainers.toml!) ->
    //    `cortex decide` for a two_way_door decision MUST fail closed (`EXIT 78`, QUORUM_REQUIRED)!
    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls.quorum_two_way_door = 2;
    controls.quorum_one_way_door = 2;
    let lock = compute_policy_lock(&ws, &controls, &["org:quorum2".to_string()])
        .expect("compute quorum-2 lock");
    write_policy_lock_nofollow(&ws, &lock).expect("write lock");

    let mut decide_cmd = Command::new(cortex_bin());
    decide_cmd
        .args([
            "decide",
            "--title",
            "Use bounded queue",
            "--body",
            "Bound in-memory job queue at 1024 items.",
            "--reversibility",
            "two_way_door",
            "--workspace",
            ws.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
        ])
        .env("CORTEX_HOME", &cortex_home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID");
    let decide_out = pty_helper::run_with_pty_pin(&mut decide_cmd);
    assert_eq!(
        decide_out.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "decide must reject unsigned single approval when policy.lock.json requires quorum=2; stderr={}",
        String::from_utf8_lossy(&decide_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&decide_out.stderr).contains("QUORUM_REQUIRED"),
        "stderr={}",
        String::from_utf8_lossy(&decide_out.stderr)
    );

    // 2. Stage a PROVISIONAL teach_rule mutation and verify `cortex approve` respects the locked
    //    quorum floor (`2`) over a solo workspace (first approval stays `quorum_pending`, NOT applied),
    //    and fails closed (`EXIT 78`) if `policy.lock.json` is drifted!
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let mutation_id = {
        let engine = CortexEngine::open(
            &db_path,
            Some(&code_db),
            Some(&snap_path),
            Some(&key_path),
            2,
        )
        .expect("open engine");
        let staged = engine
            .teach_rule(&TeachRuleRequest {
                uid_opt: None,
                title: "Require explicit timeouts",
                body: "All outbound HTTP clients must set a <=5s timeout.",
                reversibility: Reversibility::TwoWayDoor,
                namespace: &ws_ns,
                actor: "test_human",
                origin_trace_id: None,
                now_iso: "2026-11-26T10:00:00Z",
            })
            .expect("stage teach_rule");
        staged.mutation_id
    };

    let mut approve_cmd = Command::new(cortex_bin());
    approve_cmd
        .args([
            "approve",
            &mutation_id,
            "--workspace",
            ws.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
            "--json",
        ])
        .env("CORTEX_HOME", &cortex_home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID");
    let approve_out = pty_helper::run_with_pty_pin(&mut approve_cmd);
    // `M5`: When `_genesis/maintainers.toml` is absent and `policy.lock.json` requires quorum >= 2,
    // `cortex approve` fails closed immediately with `EXIT 78` before inserting any `hitl_approvals` row!
    assert_eq!(
        approve_out.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "solo approve under locked quorum=2 must fail closed with EXIT 78 (M5); stdout={} stderr={}",
        String::from_utf8_lossy(&approve_out.stdout),
        String::from_utf8_lossy(&approve_out.stderr)
    );
    {
        let pool = cortex_core::db::SqlitePool::open_cortex(&db_path, 1).expect("open db");
        let conn = pool.acquire().expect("conn");
        assert_eq!(
            cortex_core::db::count_hitl_approvals_for_mutation(&conn, &mutation_id)
                .expect("count approvals"),
            0,
            "M5: locked-solo EXIT 78 must not insert any hitl_approvals row"
        );
    }

    // 3. Tamper with constitution so policy.lock.json drifts -> `cortex approve` fails closed (EXIT 78)
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        format!("{}\n# drifted\n", c.to_yaml_string()),
    )
    .expect("drift constitution");
    let mut approve_tamper_cmd = Command::new(cortex_bin());
    approve_tamper_cmd
        .args([
            "approve",
            &mutation_id,
            "--workspace",
            ws.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
        ])
        .env("CORTEX_HOME", &cortex_home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID");
    let approve_tamper_out = pty_helper::run_with_pty_pin(&mut approve_tamper_cmd);
    assert_eq!(
        approve_tamper_out.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "approve must fail closed (EXIT 78) on drifted policy.lock.json; stderr={}",
        String::from_utf8_lossy(&approve_tamper_out.stderr)
    );
}
