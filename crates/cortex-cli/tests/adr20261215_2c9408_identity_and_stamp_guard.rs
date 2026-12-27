//! Integration tests for `ADR-20261215-2C9408`:
//! 1. `cortex adr new-id` (plain & `--json`, `StatelessZeroDb`, tamper `EXIT 78`, cap breach `EXIT 64`).
//! 2. `ADR-0022` live `hook-agy pre-tool-use` ALLOW/DENY parity for `cortex adr new-id` and `--allow-restamp`.
//! 3. Online (`CortexCoreBackend`) and offline (`mcp_stdio`) `cortex_steelman_challenge` `suggested_adr_uid`
//!    provisioning, all-status SQLite collision avoidance without `local_only` disclosure, warm latency `< 500 ms`,
//!    and `-32001` / `POLICY_TAMPER_DETECTED` symlink tamper parity.
//! 4. `cortex adr stamp --staged [--db] [--allow-restamp]` zero-sidecar preflight, intra-batch duplicate &
//!    invalid-UID guards, `_cortex/adr.lock` precedence before DB creation, single-connection (`max_connections=1`)
//!    deadlock freedom, trailer preservation, legacy leading-`path_globs:` compatibility, same-day `PROVISIONAL`
//!    promotion, `DEPRECATED`/`ARCHIVED`/case-variant/`CONSTITUTIONAL` rejection, and team `ADR-0004` quorum + `H8`
//!    veto semantics.

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "common/pty_helper.rs"]
mod pty_helper;

use clap::{CommandFactory, Parser};
use cortex_cli::cli::Cli;
use cortex_cli::commands::adr_sync::{
    sync_and_approve_locally_stamped_adr, sync_and_approve_locally_stamped_adr_with_options,
};
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_cli::ipc::SteelmanRequest;
use cortex_cli::mcp_stdio::{JSONRPC_PERMISSION_DENIED, McpBridgeConfig, handle_mcp_request};
use cortex_cli::runtime_init::{CommandInitPolicy, SubcommandLazyResource};
use cortex_cli::serve::{CortexCoreBackend, RecallBackend};
use cortex_core::adr_registry::{AdrLockEntry, AdrLockfile};
use cortex_core::db::nodes::get_node_by_uid;
use cortex_core::db::{insert_node_attested, namespace_has_uid_ci};
use cortex_core::{
    ApprovalAttestation, CortexEngine, EpistemicStatus, NewNode, NodeType, Reversibility,
    Sensitivity, StageStatus, is_valid_adr_uid,
};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir(PathBuf);

impl ScopedTempDir {
    fn new(label: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-adr2c9408-{label}-{}-{seq}",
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

fn exit_of(out: &Output) -> ExitCode {
    ExitCode::from(
        out.status
            .code()
            .and_then(|c| u8::try_from(c).ok())
            .unwrap_or(255),
    )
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

fn gen_ed25519_keypair(dir: &Path, name: &str) -> (PathBuf, String) {
    let key_path = dir.join(format!("{name}_ed25519"));
    let _ = fs::remove_file(&key_path);
    let _ = fs::remove_file(key_path.with_extension("pub"));
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key_path)
        .status()
        .expect("spawn ssh-keygen");
    assert!(status.success(), "ssh-keygen failed for {name}");
    let pubkey = fs::read_to_string(key_path.with_extension("pub"))
        .expect("read ed25519 pubkey")
        .trim()
        .to_string();
    (key_path, pubkey)
}

fn run_cortex_cmd(args: &[&str], home: &Path) -> Output {
    Command::new(cortex_bin())
        .args(args)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env("CORTEX_HOME", home)
        .env("CORTEX_EMBEDDER", "deterministic")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run cortex binary")
}

fn run_cortex_pty(args: &[&str], home: &Path) -> Output {
    let mut cmd = Command::new(cortex_bin());
    cmd.args(args)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env("CORTEX_HOME", home)
        .env("CORTEX_EMBEDDER", "deterministic");
    pty_helper::run_with_pty_pin(&mut cmd)
}

fn is_dated_adr_uid(uid: &str) -> bool {
    let Some(rest) = uid.strip_prefix("ADR-") else {
        return false;
    };
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() != 2 {
        return false;
    }
    let (date, hex) = (parts[0], parts[1]);
    date.len() == 8
        && date.bytes().all(|b| b.is_ascii_digit())
        && hex.len() == 6
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
        && is_valid_adr_uid(uid)
}

fn seed_node(
    eng: &CortexEngine,
    ns: &str,
    uid: &str,
    title: &str,
    body: &str,
    meta: (EpistemicStatus, StageStatus, Sensitivity),
) {
    let (epistemic, stage, sensitivity) = meta;
    let conn = eng.cortex_pool().acquire().expect("acquire conn");
    let att = match epistemic {
        EpistemicStatus::Constitutional => ApprovalAttestation::ConstitutionGenesis {
            constitution_blake3: "test-const-blake3".to_string(),
        },
        _ => ApprovalAttestation::TestSynthetic {
            reviewer_id: "test-seed".to_string(),
        },
    };
    insert_node_attested(
        &conn,
        &NewNode {
            uid: uid.to_string(),
            namespace: ns.to_string(),
            node_type: NodeType::Decision,
            title: title.to_string(),
            body: body.to_string(),
            reversibility: Reversibility::OneWayDoor,
            epistemic_status: epistemic,
            stage_status: stage,
            sensitivity: Some(sensitivity),
            model_id: None,
            valid_from: "2026-12-15".to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(180),
            created_at: "2026-12-15T00:00:00Z".to_string(),
        },
        &att,
    )
    .expect("seed node");
}

#[test]
fn cortex_adr_new_id_cli_plain_json_stateless_tamper_and_cap_breach() {
    // 1. Clap init policy is strictly StatelessZeroDb and defines zero aliases on `new-id` and `--allow-restamp`.
    let parsed = Cli::try_parse_from(["cortex", "adr", "new-id"]).expect("parse adr new-id");
    assert_eq!(
        parsed.command.expect("cmd").init_policy(),
        CommandInitPolicy::StatelessZeroDb
    );
    let root = Cli::command();
    let adr_cmd = root
        .get_subcommands()
        .find(|s| s.get_name() == "adr")
        .expect("adr subcommand");
    let new_id_cmd = adr_cmd
        .get_subcommands()
        .find(|s| s.get_name() == "new-id")
        .expect("new-id subcommand");
    assert_eq!(new_id_cmd.get_all_aliases().count(), 0);
    let stamp_cmd = adr_cmd
        .get_subcommands()
        .find(|s| s.get_name() == "stamp")
        .expect("stamp subcommand");
    let allow_restamp_arg = stamp_cmd
        .get_arguments()
        .find(|a| a.get_long() == Some("allow-restamp"))
        .expect("--allow-restamp flag");
    assert_eq!(allow_restamp_arg.get_all_aliases().map(|v| v.len()).unwrap_or(0), 0);

    // 2. Direct in-process call verifies zero heavy inits (`heavy_inits == 0`).
    let tmp = ScopedTempDir::new("new-id");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(&home).unwrap();
    // Broken WIP YAML + valid frontmatter ADR + non-Markdown file must all be tolerated cleanly.
    fs::write(
        ws.join("docs/adr/ADR-20261215-ABCDEF-wip.md"),
        "---\nuid: [\nbroken yaml\n---\nWIP body\n",
    )
    .unwrap();
    fs::write(
        ws.join("_cortex/decisions/pack-entry.md"),
        "---\nuid: ADR-20261215-123456\ntitle: Pack ADR\n---\nBody\n",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/README.txt"), "notes").unwrap();

    {
        let lazy_res: SubcommandLazyResource<()> =
            SubcommandLazyResource::new(CommandInitPolicy::StatelessZeroDb);
        let _guard = lazy_res.enter_scoped_policy();
        let code = cortex_cli::commands::adr_new_id::run_adr_new_id_cli(Some(ws.clone()), false);
        assert_eq!(code, ExitCode::from(EXIT_OK));
        assert_eq!(lazy_res.init_call_count(), 0);
        assert!(lazy_res.get_or_try_init(|| Ok(())).is_err());
    }

    let ws_str = ws.to_string_lossy().into_owned();
    // 3. Plain stdout emits `ADR-YYYYMMDD-<6HEX>\n` and creates zero DB/workspace files.
    let plain = run_cortex_cmd(&["adr", "new-id", "--workspace", &ws_str], &home);
    assert_eq!(exit_of(&plain), ExitCode::from(EXIT_OK));
    let plain_stdout = String::from_utf8_lossy(&plain.stdout);
    let plain_uid = plain_stdout.trim();
    assert!(is_dated_adr_uid(plain_uid), "unexpected plain uid: {plain_stdout:?}");
    assert!(!home.join("cortex.sqlite").exists(), "new-id must never create sqlite db");

    // 4. JSON stdout emits `{uid, date_utc, filename_prefix}`.
    let jout = run_cortex_cmd(&["adr", "new-id", "--workspace", &ws_str, "--json"], &home);
    assert_eq!(exit_of(&jout), ExitCode::from(EXIT_OK));
    let jval: Value = serde_json::from_slice(&jout.stdout).expect("valid json output");
    let juid = jval["uid"].as_str().expect("uid field");
    assert!(is_dated_adr_uid(juid), "unexpected json uid: {jval}");
    assert_eq!(jval["filename_prefix"].as_str(), Some(juid));
    let date_utc = jval["date_utc"].as_str().expect("date_utc field");
    assert_eq!(date_utc.len(), 10);
    assert_eq!(&date_utc[4..5], "-");
    assert_eq!(&date_utc[7..8], "-");

    // 5. Symlink tamper fails closed with `EXIT 78` (`POLICY_TAMPER_DETECTED`) in both plain & JSON modes.
    let outside = tmp.path().join("outside.md");
    fs::write(&outside, "---\nuid: ADR-OUT\n---\n").unwrap();
    symlink(&outside, ws.join("docs/adr/evil.md")).unwrap();

    let tamper_plain = run_cortex_cmd(&["adr", "new-id", "--workspace", &ws_str], &home);
    assert_eq!(
        exit_of(&tamper_plain),
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    assert!(
        String::from_utf8_lossy(&tamper_plain.stderr).contains("POLICY_TAMPER_DETECTED"),
        "stderr={}",
        String::from_utf8_lossy(&tamper_plain.stderr)
    );

    let tamper_json = run_cortex_cmd(&["adr", "new-id", "--workspace", &ws_str, "--json"], &home);
    assert_eq!(
        exit_of(&tamper_json),
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    let tj: Value = serde_json::from_slice(&tamper_json.stdout).expect("json error envelope");
    assert_eq!(tj["ok"], json!(false));
    assert_eq!(tj["error"], json!("POLICY_TAMPER_DETECTED"));

    // 6. Entry cap breach (`> 512`) fails closed with `EXIT 64` (`CLI_USAGE_ERROR`) in plain & JSON modes.
    let cap_ws = tmp.path().join("cap-ws");
    fs::create_dir_all(cap_ws.join("docs/adr")).unwrap();
    for i in 0..513 {
        fs::write(cap_ws.join(format!("docs/adr/entry-{i:04}.txt")), "x").unwrap();
    }
    let cap_str = cap_ws.to_string_lossy().into_owned();
    let cap_json = run_cortex_cmd(&["adr", "new-id", "--workspace", &cap_str, "--json"], &home);
    assert_eq!(
        exit_of(&cap_json),
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
    );
    let cj: Value = serde_json::from_slice(&cap_json.stdout).expect("json cap error");
    assert_eq!(cj["ok"], json!(false));
    assert_eq!(cj["error"], json!("CLI_USAGE_ERROR"));
}

#[test]
fn adr0022_hook_allows_new_id_and_rejects_path_args_and_allow_restamp() {
    let tmp = ScopedTempDir::new("hook-new-id");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(&home).unwrap();

    let eval_hook = |cmd: &str| -> Value {
        let payload = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        });
        let mut child = Command::new(cortex_bin())
            .args(["hook-agy", "pre-tool-use"])
            .env("HOME", &home)
            .env("CORTEX_HOME", home.join(".cortex"))
            .env("CORTEX_EMBEDDER", "deterministic")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "hook-agy failed on `{cmd}`: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).expect("json decision")
    };

    for ok in [
        "cortex adr new-id",
        "cortex adr new-id --json",
        "cortex adr new-id --help",
    ] {
        let res = eval_hook(ok);
        assert_eq!(res["decision"], "allow", "must allow `{ok}`, got {res}");
    }

    for bad in [
        "cortex adr new-id --workspace /tmp",
        "cortex adr new-id --db /tmp/x.sqlite",
        "cortex adr new-id extra-positional",
        "cortex adr stamp --staged --allow-restamp",
    ] {
        let res = eval_hook(bad);
        assert_eq!(res["decision"], "deny", "must deny `{bad}`, got {res}");
    }
}

#[test]
fn steelman_online_and_offline_provision_suggested_adr_uid_avoid_all_sqlite_statuses_and_reject_tamper() {
    let tmp = ScopedTempDir::new("steelman-uid");
    let ws = tmp.path().join("ws");
    let ch = tmp.path().join("cortex-home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(&ch).unwrap();
    fs::write(
        ws.join("docs/adr/ADR-20261215-AABBCC-existing.md"),
        "---\nuid: ADR-20261215-AABBCC\ntitle: Existing\n---\nBody\n",
    )
    .unwrap();

    let eng = Arc::new(CortexEngine::open_in_memory().expect("open in-memory engine"));
    let ns = "ws:steelman-adr-uid";
    // Seed SQLite across PROVISIONAL, DEPRECATED, ARCHIVED, and ACTIVE+local_only rows.
    seed_node(
        &eng,
        ns,
        "ADR-20261215-100001",
        "Provisional Draft",
        "Provisional draft body",
        (EpistemicStatus::Provisional, StageStatus::Active, Sensitivity::Shareable),
    );
    seed_node(
        &eng,
        ns,
        "ADR-20261215-100002",
        "Deprecated Decision",
        "Deprecated body",
        (EpistemicStatus::HumanVerified, StageStatus::Deprecated, Sensitivity::Shareable),
    );
    seed_node(
        &eng,
        ns,
        "ADR-20261215-100003",
        "Archived Decision",
        "Archived body",
        (EpistemicStatus::HumanVerified, StageStatus::Archived, Sensitivity::Shareable),
    );
    seed_node(
        &eng,
        ns,
        "ADR-20261215-SECRET",
        "SECRET_LOCAL_ONLY_TITLE",
        "SECRET_LOCAL_ONLY_BODY",
        (EpistemicStatus::HumanVerified, StageStatus::Active, Sensitivity::LocalOnly),
    );

    // Parameterized case-insensitive DB lookup detects all four statuses strictly within `ns`.
    {
        let conn = eng.cortex_pool().acquire().unwrap();
        for uid in [
            "adr-20261215-100001",
            "adr-20261215-100002",
            "adr-20261215-100003",
            "adr-20261215-secret",
        ] {
            assert!(
                namespace_has_uid_ci(&conn, ns, uid).unwrap(),
                "expected collision match for {uid}"
            );
            assert!(
                !namespace_has_uid_ci(&conn, "ws:foreign", uid).unwrap(),
                "foreign namespace must stay isolated"
            );
        }
    }

    let backend = CortexCoreBackend::new(Arc::clone(&eng)).with_cortex_home(&ch);

    // 1. Online `one_way_door` and `two_way_door` both populate `suggested_adr_uid` without leaking `local_only`.
    for rev in ["one_way_door", "two_way_door"] {
        let resp = backend
            .steelman_challenge(
                &ws,
                ns,
                "cloud_llm",
                &SteelmanRequest {
                    decision_summary: "Adopt collision-safe ADR identity".to_string(),
                    reversibility: rev.to_string(),
                    namespace: None,
                    changed_files: vec![],
                    draft_adr_path: None,
                },
            )
            .expect("online steelman succeeds");
        let uid = resp
            .suggested_adr_uid
            .as_deref()
            .expect("suggested_adr_uid populated");
        assert!(is_dated_adr_uid(uid), "invalid suggested_adr_uid for {rev}: {uid}");
        let dumped = serde_json::to_string(&resp).unwrap();
        assert!(!dumped.contains("ADR-20261215-SECRET"), "leaked local_only UID: {dumped}");
        assert!(!dumped.contains("SECRET_LOCAL_ONLY_TITLE"), "leaked local_only title: {dumped}");
    }

    // 2. Warm online call hits workspace ADR UID cache and stays comfortably < 500 ms.
    let start = Instant::now();
    let warm = backend
        .steelman_challenge(
            &ws,
            ns,
            "cloud_llm",
            &SteelmanRequest {
                decision_summary: "Warm latency check".to_string(),
                reversibility: "one_way_door".to_string(),
                namespace: None,
                changed_files: vec![],
                draft_adr_path: None,
            },
        )
        .expect("warm steelman succeeds");
    assert!(warm.suggested_adr_uid.is_some());
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "warm online steelman exceeded 500 ms: {:?}",
        start.elapsed()
    );

    // 3. Offline MCP `cortex_steelman_challenge` populates `suggested_adr_uid` without SQLite.
    let rt = cortex_cli::runtime_init::build_tokio_runtime(1).expect("tokio rt");
    let offline_cfg = McpBridgeConfig {
        socket_path: tmp.path().join("nonexistent-daemon.sock"),
        workspace_dir: ws.clone(),
        env_egress_mode: Some("cloud_llm".to_string()),
        local_endpoint_verified: false,
        env_origin_trace_id: None,
        rpc_timeout: Duration::from_millis(200),
    };
    let offline_ok = rt
        .block_on(handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "cortex_steelman_challenge",
                    "arguments": {
                        "decision_summary": "Offline ADR provisioning check",
                        "reversibility": "one_way_door"
                    }
                }
            }),
            &offline_cfg,
        ))
        .expect("offline reply");
    assert!(offline_ok.get("error").is_none(), "unexpected offline error: {offline_ok}");
    let offline_uid = offline_ok["result"]["structuredContent"]["suggested_adr_uid"]
        .as_str()
        .expect("offline suggested_adr_uid");
    assert!(is_dated_adr_uid(offline_uid), "invalid offline uid: {offline_uid}");

    // 4. Introducing a symlink under `docs/adr` fails closed in BOTH online and offline modes.
    let outside = tmp.path().join("outside.md");
    fs::write(&outside, "---\nuid: ADR-OUT\n---\n").unwrap();
    // Sleep briefly so directory mtime ticks past the cached stat fingerprint.
    std::thread::sleep(Duration::from_millis(20));
    symlink(&outside, ws.join("docs/adr/tamper.md")).unwrap();

    let online_err = backend
        .steelman_challenge(
            &ws,
            ns,
            "cloud_llm",
            &SteelmanRequest {
                decision_summary: "Tamper check".to_string(),
                reversibility: "one_way_door".to_string(),
                namespace: None,
                changed_files: vec![],
                draft_adr_path: None,
            },
        )
        .expect_err("online symlink tamper must fail closed");
    assert!(
        online_err.contains("POLICY_TAMPER_DETECTED"),
        "expected POLICY_TAMPER_DETECTED, got: {online_err}"
    );

    let offline_err = rt
        .block_on(handle_mcp_request(
            &json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "cortex_steelman_challenge",
                    "arguments": {
                        "decision_summary": "Offline tamper check",
                        "reversibility": "one_way_door"
                    }
                }
            }),
            &offline_cfg,
        ))
        .expect("offline tamper reply");
    assert_eq!(offline_err["error"]["code"], JSONRPC_PERMISSION_DENIED);
    assert!(
        offline_err["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("POLICY_TAMPER_DETECTED"),
        "offline tamper error={offline_err}"
    );
}

#[test]
fn stamp_collision_guard_solo_and_allow_restamp_preserve_trailers_and_reject_collisions() {
    let tmp = ScopedTempDir::new("stamp-solo");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    let db_path = tmp.path().join("db/cortex.sqlite");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(tmp.path().join("db")).unwrap();
    init_git_repo(&ws);
    let ws_str = ws.to_string_lossy().into_owned();
    let db_str = db_path.to_string_lossy().into_owned();
    let ns = resolve_workspace_namespace(&ws, None);

    // 1. Initial stamp persists canonical trailing `path_globs` & `risk_tags` trailers.
    let adr_rel = "docs/adr/ADR-20261215-111111-auth.md";
    let adr_abs = ws.join(adr_rel);
    fs::write(
        &adr_abs,
        "\
---
uid: ADR-20261215-111111
title: Auth Boundary
reversibility: one_way_door
epistemic_status: PROVISIONAL
sensitivity: shareable
valid_from: 2026-12-15
path_globs:
  - \"crates/auth/**\"
risk_tags:
  - security
---

Enforce strict tenant binding on every auth handler.
",
    )
    .unwrap();
    run_git(&ws, &["add", adr_rel]);

    let first = run_cortex_pty(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", &db_str],
        &home,
    );
    assert_eq!(
        exit_of(&first),
        ExitCode::from(EXIT_OK),
        "first stamp failed: stderr={}",
        String::from_utf8_lossy(&first.stderr)
    );
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        let conn = eng.cortex_pool().acquire().unwrap();
        let row = get_node_by_uid(&conn, "ADR-20261215-111111")
            .unwrap()
            .expect("stamped row");
        assert_eq!(row.epistemic_status, EpistemicStatus::HumanVerified);
        assert!(row.body.contains("path_globs: [\"crates/auth/**\"]"), "body={}", row.body);
        assert!(row.body.contains("risk_tags: [\"security\"]"), "body={}", row.body);
    }

    // 2. Idempotent re-stamp with unchanged content succeeds WITHOUT `--allow-restamp`.
    run_git(&ws, &["add", adr_rel]);
    let idem = run_cortex_pty(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", &db_str],
        &home,
    );
    assert_eq!(
        exit_of(&idem),
        ExitCode::from(EXIT_OK),
        "idempotent re-stamp failed: stderr={}",
        String::from_utf8_lossy(&idem.stderr)
    );

    // 3. Modified content WITHOUT `--allow-restamp` fails closed (`EXIT 64`, `ADR_UID_COLLISION:`)
    //    with ZERO disk mutations and ZERO SQLite mutations.
    let modified_doc = "\
---
uid: ADR-20261215-111111
title: Auth Boundary Revised
reversibility: two_way_door
epistemic_status: PROVISIONAL
sensitivity: public
valid_from: 2026-12-15
path_globs:
  - \"crates/auth/**\"
  - \"crates/token/**\"
risk_tags:
  - security
  - identity
---

Updated tenant binding contract with token rotation.
";
    fs::write(&adr_abs, modified_doc).unwrap();
    run_git(&ws, &["add", adr_rel]);

    let collision = run_cortex_pty(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", &db_str],
        &home,
    );
    assert_eq!(
        exit_of(&collision),
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
        "expected EXIT 64, stderr={}",
        String::from_utf8_lossy(&collision.stderr)
    );
    assert!(
        String::from_utf8_lossy(&collision.stderr).contains("ADR_UID_COLLISION:"),
        "stderr={}",
        String::from_utf8_lossy(&collision.stderr)
    );
    assert_eq!(
        fs::read_to_string(&adr_abs).unwrap(),
        modified_doc,
        "disk file must remain untouched on collision refusal"
    );
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        let conn = eng.cortex_pool().acquire().unwrap();
        let row = get_node_by_uid(&conn, "ADR-20261215-111111").unwrap().unwrap();
        assert_eq!(row.title, "Auth Boundary");
        assert_eq!(row.reversibility, Reversibility::OneWayDoor);
        assert_eq!(row.sensitivity, Sensitivity::Shareable);
    }

    // 4. Same modified content WITH `--allow-restamp` succeeds, preserves updated trailers,
    //    and persists updated title, reversibility, and sensitivity!
    let restamp = run_cortex_pty(
        &[
            "adr",
            "stamp",
            "--staged",
            "--allow-restamp",
            "--workspace",
            &ws_str,
            "--db",
            &db_str,
        ],
        &home,
    );
    assert_eq!(
        exit_of(&restamp),
        ExitCode::from(EXIT_OK),
        "allow-restamp failed: stderr={}",
        String::from_utf8_lossy(&restamp.stderr)
    );
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        let conn = eng.cortex_pool().acquire().unwrap();
        let row = get_node_by_uid(&conn, "ADR-20261215-111111").unwrap().unwrap();
        assert_eq!(row.title, "Auth Boundary Revised");
        assert_eq!(row.reversibility, Reversibility::TwoWayDoor);
        assert_eq!(row.sensitivity, Sensitivity::Public);
        assert!(row.body.contains("crates/token/**"), "trailer stripped: {}", row.body);
        assert!(row.body.contains("identity"), "risk_tags stripped: {}", row.body);
    }
    run_git(&ws, &["add", adr_rel]);
    run_git(&ws, &["commit", "-q", "-m", "commit auth adr"]);

    // Seed edge-case rows directly in SQLite: case-variant, DEPRECATED, ARCHIVED, CONSTITUTIONAL, and stale PROVISIONAL.
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        seed_node(
            &eng,
            &ns,
            "adr-20261215-222222",
            "Lowercase Legacy",
            "Identical body.",
            (EpistemicStatus::HumanVerified, StageStatus::Active, Sensitivity::Shareable),
        );
        seed_node(
            &eng,
            &ns,
            "ADR-20261215-333333",
            "Deprecated ADR",
            "Revoked decision.",
            (EpistemicStatus::HumanVerified, StageStatus::Deprecated, Sensitivity::Shareable),
        );
        seed_node(
            &eng,
            &ns,
            "ADR-20261215-444444",
            "Archived ADR",
            "Archived decision.",
            (EpistemicStatus::HumanVerified, StageStatus::Archived, Sensitivity::Shareable),
        );
        seed_node(
            &eng,
            &ns,
            "ADR-20261215-555555",
            "Constitutional Axiom",
            "Immutable axiom.",
            (EpistemicStatus::Constitutional, StageStatus::Active, Sensitivity::Public),
        );
        seed_node(
            &eng,
            &ns,
            "ADR-20261215-666666",
            "Stale Same-Day Draft",
            "Stale draft prose.",
            (EpistemicStatus::Provisional, StageStatus::Active, Sensitivity::LocalOnly),
        );
    }

    // 5. Case-variant, DEPRECATED, and ARCHIVED all fail closed (`EXIT 64`, `ADR_UID_COLLISION:`) even with `--allow-restamp`.
    for (uid, title, body) in [
        ("ADR-20261215-222222", "Lowercase Legacy", "Identical body."),
        ("ADR-20261215-333333", "Reuse Deprecated", "Attempting reuse."),
        ("ADR-20261215-444444", "Reuse Archived", "Attempting reuse."),
    ] {
        let rel = format!("docs/adr/{uid}.md");
        let abs = ws.join(&rel);
        let raw = format!(
            "---\nuid: {uid}\ntitle: {title}\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n{body}\n"
        );
        fs::write(&abs, &raw).unwrap();
        run_git(&ws, &["add", &rel]);
        let out = run_cortex_pty(
            &[
                "adr",
                "stamp",
                "--staged",
                "--allow-restamp",
                "--workspace",
                &ws_str,
                "--db",
                &db_str,
            ],
            &home,
        );
        assert_eq!(
            exit_of(&out),
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            "uid={uid} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("ADR_UID_COLLISION:"),
            "uid={uid} stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read_to_string(&abs).unwrap(), raw);
        run_git(&ws, &["reset", "-q", "HEAD", &rel]);
        let _ = fs::remove_file(&abs);
    }

    // 6. CONSTITUTIONAL overwrite always fails closed with `EXIT 78` (`POLICY_TAMPER_DETECTED`), even with `--allow-restamp`.
    let const_rel = "docs/adr/ADR-20261215-555555.md";
    let const_abs = ws.join(const_rel);
    let const_raw = "---\nuid: ADR-20261215-555555\ntitle: Overwrite Axiom\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\nAttempt overwrite.\n";
    fs::write(&const_abs, const_raw).unwrap();
    run_git(&ws, &["add", const_rel]);
    let const_out = run_cortex_pty(
        &[
            "adr",
            "stamp",
            "--staged",
            "--allow-restamp",
            "--workspace",
            &ws_str,
            "--db",
            &db_str,
        ],
        &home,
    );
    assert_eq!(
        exit_of(&const_out),
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
        "stderr={}",
        String::from_utf8_lossy(&const_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&const_out.stderr).contains("POLICY_TAMPER_DETECTED"),
        "stderr={}",
        String::from_utf8_lossy(&const_out.stderr)
    );
    assert_eq!(fs::read_to_string(&const_abs).unwrap(), const_raw);
    run_git(&ws, &["reset", "-q", "HEAD", const_rel]);
    let _ = fs::remove_file(&const_abs);

    // 7. Stale same-day `ACTIVE + PROVISIONAL` row updates title, canonical body+trailers, and sensitivity cleanly on promotion.
    let prov_rel = "docs/adr/ADR-20261215-666666.md";
    let prov_abs = ws.join(prov_rel);
    fs::write(
        &prov_abs,
        "\
---
uid: ADR-20261215-666666
title: Final Promoted Title
reversibility: two_way_door
epistemic_status: PROVISIONAL
sensitivity: public
valid_from: 2026-12-15
path_globs:
  - \"crates/promo/**\"
risk_tags:
  - governance
---

Final promoted contract prose.
",
    )
    .unwrap();
    run_git(&ws, &["add", prov_rel]);
    let prov_out = run_cortex_pty(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", &db_str],
        &home,
    );
    assert_eq!(
        exit_of(&prov_out),
        ExitCode::from(EXIT_OK),
        "provisional promotion failed: stderr={}",
        String::from_utf8_lossy(&prov_out.stderr)
    );
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        let conn = eng.cortex_pool().acquire().unwrap();
        let row = get_node_by_uid(&conn, "ADR-20261215-666666").unwrap().unwrap();
        assert_eq!(row.epistemic_status, EpistemicStatus::HumanVerified);
        assert_eq!(row.title, "Final Promoted Title");
        assert_eq!(row.reversibility, Reversibility::TwoWayDoor);
        assert_eq!(row.sensitivity, Sensitivity::Public);
        assert!(row.body.contains("Final promoted contract prose."), "body={}", row.body);
        assert!(row.body.contains("crates/promo/**"), "body={}", row.body);
    }
}

#[test]
fn stamp_batch_duplicates_invalid_uid_and_lock_guard_fail_closed_before_db_creation() {
    let tmp = ScopedTempDir::new("stamp-preflight");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&ws);
    let ws_str = ws.to_string_lossy().into_owned();

    // 1. Intra-batch duplicate UIDs (with nonexistent `--db`) fail closed BEFORE writing disk OR creating DB.
    let f1 = ws.join("docs/adr/dup-one.md");
    let f2 = ws.join("docs/adr/dup-two.md");
    let raw1 = "---\nuid: ADR-20261215-AAAAAA\ntitle: First\nepistemic_status: PROVISIONAL\n---\nBody one.\n";
    let raw2 = "---\nuid: ADR-20261215-AAAAAA\ntitle: Second\nepistemic_status: PROVISIONAL\n---\nBody two.\n";
    fs::write(&f1, raw1).unwrap();
    fs::write(&f2, raw2).unwrap();
    run_git(&ws, &["add", "docs/adr/dup-one.md", "docs/adr/dup-two.md"]);
    let db_dup = tmp.path().join("never-created-dup.sqlite");
    let db_dup_str = db_dup.to_string_lossy().into_owned();

    let dup_out = run_cortex_cmd(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", &db_dup_str],
        &home,
    );
    assert_eq!(
        exit_of(&dup_out),
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
        "stderr={}",
        String::from_utf8_lossy(&dup_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&dup_out.stderr).contains("ADR_UID_COLLISION:"),
        "stderr={}",
        String::from_utf8_lossy(&dup_out.stderr)
    );
    assert_eq!(fs::read_to_string(&f1).unwrap(), raw1);
    assert_eq!(fs::read_to_string(&f2).unwrap(), raw2);
    assert!(!db_dup.exists(), "DB must not be created when preflight rejects duplicate batch");
    run_git(&ws, &["reset", "-q"]);
    let _ = fs::remove_file(&f1);
    let _ = fs::remove_file(&f2);

    // 2. Unified omitted-uid fallback derivation collides cleanly with explicit uid (no double
    //    `ADR-ADR-` prefix), hash-truncates `> 64`-char filename stems into valid `<= 64`-char
    //    fallback UIDs (which still collide cleanly with a matching explicit UID), and fails
    //    closed on explicit `> 64`-char or malformed UIDs before `/dev/tty` or DB creation.
    let fb_explicit = ws.join("docs/adr/explicit.md");
    let fb_implicit = ws.join("docs/adr/ADR-20261215-BBBBBB.md");
    let fb_raw_e = "---\nuid: ADR-20261215-BBBBBB\ntitle: Explicit\nepistemic_status: PROVISIONAL\n---\nOne.\n";
    let fb_raw_i = "---\ntitle: Implicit\nepistemic_status: PROVISIONAL\n---\nTwo.\n";
    fs::write(&fb_explicit, fb_raw_e).unwrap();
    fs::write(&fb_implicit, fb_raw_i).unwrap();
    run_git(&ws, &["add", "docs/adr/explicit.md", "docs/adr/ADR-20261215-BBBBBB.md"]);
    let fb_dup = run_cortex_cmd(&["adr", "stamp", "--staged", "--workspace", &ws_str], &home);
    assert_eq!(
        exit_of(&fb_dup),
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
        "stderr={}",
        String::from_utf8_lossy(&fb_dup.stderr)
    );
    assert!(
        String::from_utf8_lossy(&fb_dup.stderr).contains("ADR_UID_COLLISION:"),
        "stderr={}",
        String::from_utf8_lossy(&fb_dup.stderr)
    );
    assert_eq!(fs::read_to_string(&fb_explicit).unwrap(), fb_raw_e);
    assert_eq!(fs::read_to_string(&fb_implicit).unwrap(), fb_raw_i);
    run_git(&ws, &["reset", "-q"]);
    let _ = fs::remove_file(&fb_explicit);
    let _ = fs::remove_file(&fb_implicit);

    // Overlong omitted-uid filename deterministically hash-truncates to a valid `<= 64`-char UID
    // (`ADR-20261227-84F0B9`) and collides cleanly with a matching explicit UID before `/dev/tty`.
    let overlong_rel = "docs/adr/ADR-20261215-CCCCCC-this-filename-stem-is-intentionally-longer-than-64-characters.md";
    let overlong_abs = ws.join(overlong_rel);
    let truncated_uid = cortex_core::adr_id::derive_canonical_adr_fallback_uid(Path::new(overlong_rel));
    assert!(
        truncated_uid.len() <= 64 && is_valid_adr_uid(&truncated_uid),
        "expected valid <=64-char hash-truncated fallback UID, got `{truncated_uid}`"
    );
    let overlong_raw = "---\ntitle: Overlong Fallback\nepistemic_status: PROVISIONAL\n---\nBody.\n";
    let trunc_explicit = ws.join("docs/adr/explicit-truncated.md");
    let trunc_explicit_raw = format!(
        "---\nuid: {truncated_uid}\ntitle: Explicit Truncated\nepistemic_status: PROVISIONAL\n---\nBody.\n"
    );
    fs::write(&overlong_abs, overlong_raw).unwrap();
    fs::write(&trunc_explicit, &trunc_explicit_raw).unwrap();
    run_git(&ws, &["add", overlong_rel, "docs/adr/explicit-truncated.md"]);
    let db_trunc = tmp.path().join("never-created-trunc.sqlite");
    let db_trunc_str = db_trunc.to_string_lossy().into_owned();
    let overlong_out = run_cortex_cmd(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", &db_trunc_str],
        &home,
    );
    assert_eq!(
        exit_of(&overlong_out),
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
        "stderr={}",
        String::from_utf8_lossy(&overlong_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&overlong_out.stderr).contains("ADR_UID_COLLISION:"),
        "stderr={}",
        String::from_utf8_lossy(&overlong_out.stderr)
    );
    assert_eq!(fs::read_to_string(&overlong_abs).unwrap(), overlong_raw);
    assert_eq!(fs::read_to_string(&trunc_explicit).unwrap(), trunc_explicit_raw);
    assert!(!db_trunc.exists(), "DB must not be created on hash-truncated fallback collision");
    run_git(&ws, &["reset", "-q"]);
    let _ = fs::remove_file(&overlong_abs);
    let _ = fs::remove_file(&trunc_explicit);

    // Explicit `> 64`-char frontmatter UID fails closed in preflight with `INVALID_ADR_UID`.
    let overlong_uid = ws.join("docs/adr/overlong-explicit-uid.md");
    let overlong_uid_raw = "---\nuid: ADR-20261215-CCCCCC-THIS-EXPLICIT-UID-IS-INTENTIONALLY-LONGER-THAN-64-CHARACTERS\ntitle: Overlong Explicit UID\nepistemic_status: PROVISIONAL\n---\nBody.\n";
    fs::write(&overlong_uid, overlong_uid_raw).unwrap();
    run_git(&ws, &["add", "docs/adr/overlong-explicit-uid.md"]);
    let db_overlong_uid = tmp.path().join("never-created-overlong-uid.sqlite");
    let db_overlong_uid_str = db_overlong_uid.to_string_lossy().into_owned();
    let overlong_uid_out = run_cortex_cmd(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", &db_overlong_uid_str],
        &home,
    );
    assert_eq!(
        exit_of(&overlong_uid_out),
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
        "stderr={}",
        String::from_utf8_lossy(&overlong_uid_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&overlong_uid_out.stderr).contains("INVALID_ADR_UID"),
        "stderr={}",
        String::from_utf8_lossy(&overlong_uid_out.stderr)
    );
    assert_eq!(fs::read_to_string(&overlong_uid).unwrap(), overlong_uid_raw);
    assert!(!db_overlong_uid.exists(), "DB must not be created on explicit >64-char UID");
    run_git(&ws, &["reset", "-q"]);
    let _ = fs::remove_file(&overlong_uid);

    let bad = ws.join("docs/adr/bad-uid.md");
    let bad_raw = "---\nuid: adr-lowercase\ntitle: Bad UID\nepistemic_status: PROVISIONAL\n---\nBody.\n";
    fs::write(&bad, bad_raw).unwrap();
    run_git(&ws, &["add", "docs/adr/bad-uid.md"]);
    let db_bad = tmp.path().join("never-created-bad-uid.sqlite");
    let db_bad_str = db_bad.to_string_lossy().into_owned();
    let bad_out = run_cortex_cmd(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", &db_bad_str],
        &home,
    );
    assert_eq!(
        exit_of(&bad_out),
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
        "stderr={}",
        String::from_utf8_lossy(&bad_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&bad_out.stderr).contains("INVALID_ADR_UID"),
        "stderr={}",
        String::from_utf8_lossy(&bad_out.stderr)
    );
    assert_eq!(fs::read_to_string(&bad).unwrap(), bad_raw);
    assert!(!db_bad.exists(), "DB must not be created on malformed explicit UID");
    run_git(&ws, &["reset", "-q"]);
    let _ = fs::remove_file(&bad);

    // 3. Quarantined `_cortex/adr.lock` pack ADR still fails closed (`EXIT 78`) BEFORE DB creation.
    let pack_adr_rel = "_cortex/decisions/ADR-PACK-001.md";
    let pack_adr_abs = ws.join(pack_adr_rel);
    let pack_raw = "---\nuid: ADR-PACK-001\ntitle: Pack Rule\nepistemic_status: PROVISIONAL\n---\nQuarantined.\n";
    fs::write(&pack_adr_abs, pack_raw).unwrap();
    let mut lock = AdrLockfile::default();
    lock.entries.insert(
        "ADR-PACK-001".to_string(),
        AdrLockEntry {
            uid: "ADR-PACK-001".to_string(),
            file_name: "ADR-PACK-001.md".to_string(),
            source: "pack:test".to_string(),
            source_commit: None,
            upstream_rel_path: None,
            blake3_hex: blake3::hash(pack_raw.as_bytes()).to_hex().to_string(),
            byte_len: pack_raw.len(),
            epistemic_status: "PROVISIONAL".to_string(),
            imported_at: "2026-12-15T00:00:00Z".to_string(),
        },
    );
    lock.write_atomic_nofollow(&ws.join("_cortex/adr.lock"))
        .expect("write adr.lock");
    run_git(&ws, &["add", pack_adr_rel]);
    let db_lock = tmp.path().join("never-created-lock.sqlite");
    let db_lock_str = db_lock.to_string_lossy().into_owned();
    let lock_out = run_cortex_cmd(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", &db_lock_str],
        &home,
    );
    assert_eq!(
        exit_of(&lock_out),
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
        "stderr={}",
        String::from_utf8_lossy(&lock_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&lock_out.stderr).contains("cortex adr new-id"),
        "expected updated promotion hint in stderr={}",
        String::from_utf8_lossy(&lock_out.stderr)
    );
    assert!(!db_lock.exists(), "DB must not be created when adr/lock_guard fails closed");
}

#[test]
fn stamp_single_connection_pool_deadlock_free_and_team_multisig_h8_veto_and_legacy_leading_header() {
    let tmp = ScopedTempDir::new("stamp-team-pool1");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    let keys = tmp.path().join("keys");
    let db_path = tmp.path().join("db/cortex.sqlite");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&keys).unwrap();
    fs::create_dir_all(tmp.path().join("db")).unwrap();
    init_git_repo(&ws);

    let ws_str = ws.to_string_lossy().into_owned();
    let db_str = db_path.to_string_lossy().into_owned();
    let ns = resolve_workspace_namespace(&ws, None);

    // 1. Deadlock-free single-connection (`max_connections = 1`) sync & `--allow-restamp` update.
    let solo_adr = ws.join("docs/adr/ADR-20261215-700001.md");
    fs::write(
        &solo_adr,
        "\
---
uid: ADR-20261215-700001
title: Pool-1 Test
reversibility: one_way_door
epistemic_status: PROVISIONAL
sensitivity: shareable
path_globs:
  - \"crates/pool/**\"
---

Initial pool-1 decision.
",
    )
    .unwrap();
    run_git(&ws, &["add", "docs/adr/ADR-20261215-700001.md"]);
    let solo_stamp = run_cortex_cmd(
        &["adr", "stamp", "--staged", "--no-db", "--workspace", &ws_str],
        &home,
    );
    assert_eq!(exit_of(&solo_stamp), ExitCode::from(EXIT_OK));
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 1).expect("open pool size 1");
        sync_and_approve_locally_stamped_adr_with_options(
            &eng,
            &solo_adr,
            "ADR-20261215-700001",
            &ns,
            "2026-12-15T10:00:00Z",
            false,
        )
        .expect("pool=1 initial sync succeeds without deadlock");
        let conn = eng.cortex_pool().acquire().unwrap();
        assert_eq!(
            get_node_by_uid(&conn, "ADR-20261215-700001")
                .unwrap()
                .unwrap()
                .epistemic_status,
            EpistemicStatus::HumanVerified
        );
    }

    // 2. Configure 2-of-2 `_genesis/maintainers.toml` team quorum + veto role for Alice.
    let (alice_key, alice_pub) = gen_ed25519_keypair(&keys, "alice");
    let (bob_key, bob_pub) = gen_ed25519_keypair(&keys, "bob");
    let alice_key_str = alice_key.to_string_lossy().into_owned();
    let bob_key_str = bob_key.to_string_lossy().into_owned();
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "\
version = \"1\"
quorum_two_way_door = 1
quorum_one_way_door = 2

[[maintainers]]
id = \"alice\"
role = \"security\"
pubkey = \"{alice_pub}\"
scopes = [\"**\"]

[[maintainers]]
id = \"bob\"
role = \"architect\"
pubkey = \"{bob_pub}\"
scopes = [\"**\"]

[[approval_policies]]
name = \"security-boundary\"
path_globs = [\"**\"]
min_quorum = 2
required_roles = [\"security\"]
veto_roles = [\"security\"]
"
        ),
    )
    .unwrap();
    run_git(&ws, &["add", "."]);
    run_git(&ws, &["commit", "-q", "-m", "add maintainers"]);

    // 3. Multi-sig co-signing (Alice stamps -> still PROVISIONAL, Bob co-signs unchanged -> HUMAN_VERIFIED).
    let team_rel = "docs/adr/ADR-20261215-777777-team.md";
    let team_abs = ws.join(team_rel);
    fs::write(
        &team_abs,
        "\
---
uid: ADR-20261215-777777
title: Team Security Contract
reversibility: one_way_door
epistemic_status: PROVISIONAL
sensitivity: shareable
path_globs:
  - \"crates/sec/**\"
risk_tags:
  - security
---

Require dual approval for security boundary changes.
",
    )
    .unwrap();
    run_git(&ws, &["add", team_rel]);

    let alice_stamp = run_cortex_pty(
        &[
            "adr",
            "stamp",
            "--staged",
            "--workspace",
            &ws_str,
            "--db",
            &db_str,
            "--signer",
            "alice",
            "--sign-key",
            &alice_key_str,
        ],
        &home,
    );
    assert_eq!(
        exit_of(&alice_stamp),
        ExitCode::from(EXIT_OK),
        "alice stamp failed: stderr={}",
        String::from_utf8_lossy(&alice_stamp.stderr)
    );

    // Bob co-signs the exact same staged ADR to reach quorum 2.
    run_git(&ws, &["add", team_rel]);
    let bob_stamp = run_cortex_pty(
        &[
            "adr",
            "stamp",
            "--staged",
            "--workspace",
            &ws_str,
            "--db",
            &db_str,
            "--signer",
            "bob",
            "--sign-key",
            &bob_key_str,
        ],
        &home,
    );
    assert_eq!(
        exit_of(&bob_stamp),
        ExitCode::from(EXIT_OK),
        "bob co-sign failed: stderr={}",
        String::from_utf8_lossy(&bob_stamp.stderr)
    );
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        let conn = eng.cortex_pool().acquire().unwrap();
        let row = get_node_by_uid(&conn, "ADR-20261215-777777").unwrap().unwrap();
        assert_eq!(row.epistemic_status, EpistemicStatus::HumanVerified);
        assert!(row.body.contains("crates/sec/**"));
    }

    // 4. Cross-branch colliding modified draft WITHOUT `--allow-restamp` MUST fail closed (`EXIT 64`)
    //    AND MUST NOT trigger a premature `H8` downgrade on the verified SQLite row!
    let backup_sealed = fs::read_to_string(&team_abs).unwrap();
    let conflicting_draft = "\
---
uid: ADR-20261215-777777
title: Unrelated Branch Feature
reversibility: one_way_door
epistemic_status: PROVISIONAL
sensitivity: shareable
path_globs:
  - \"crates/sec/**\"
risk_tags:
  - security
---

Conflicting draft from another branch.
";
    fs::write(&team_abs, conflicting_draft).unwrap();
    run_git(&ws, &["add", team_rel]);
    let team_collision = run_cortex_pty(
        &[
            "adr",
            "stamp",
            "--staged",
            "--workspace",
            &ws_str,
            "--db",
            &db_str,
            "--signer",
            "alice",
            "--sign-key",
            &alice_key_str,
        ],
        &home,
    );
    assert_eq!(
        exit_of(&team_collision),
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
        "stderr={}",
        String::from_utf8_lossy(&team_collision.stderr)
    );
    assert!(
        String::from_utf8_lossy(&team_collision.stderr).contains("ADR_UID_COLLISION:"),
        "stderr={}",
        String::from_utf8_lossy(&team_collision.stderr)
    );
    assert_eq!(fs::read_to_string(&team_abs).unwrap(), conflicting_draft);
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        let conn = eng.cortex_pool().acquire().unwrap();
        let row = get_node_by_uid(&conn, "ADR-20261215-777777").unwrap().unwrap();
        assert_eq!(
            row.epistemic_status,
            EpistemicStatus::HumanVerified,
            "colliding draft without --allow-restamp must NOT cause premature H8 downgrade"
        );
    }

    // 5. `--allow-restamp` with only Alice (1 < quorum 2) STILL enforces quorum + H8 downgrade!
    let team_restamp = run_cortex_pty(
        &[
            "adr",
            "stamp",
            "--staged",
            "--allow-restamp",
            "--workspace",
            &ws_str,
            "--db",
            &db_str,
            "--signer",
            "alice",
            "--sign-key",
            &alice_key_str,
        ],
        &home,
    );
    assert_eq!(exit_of(&team_restamp), ExitCode::from(EXIT_OK));
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        let conn = eng.cortex_pool().acquire().unwrap();
        let row = get_node_by_uid(&conn, "ADR-20261215-777777").unwrap().unwrap();
        assert_eq!(
            row.epistemic_status,
            EpistemicStatus::Provisional,
            "--allow-restamp under quorum must trigger H8 downgrade to PROVISIONAL"
        );
    }

    // 6. Restore 2-of-2 sealed ADR, re-promote cleanly, then apply a domain veto (`cortex adr veto`)
    //    on the unchanged trailing-trailer ADR -> immediate H8 downgrade to PROVISIONAL.
    fs::write(&team_abs, &backup_sealed).unwrap();
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 1).unwrap();
        sync_and_approve_locally_stamped_adr_with_options(
            &eng,
            &team_abs,
            "ADR-20261215-777777",
            &ns,
            "2026-12-15T11:00:00Z",
            true,
        )
        .expect("re-promote 2-of-2 sealed ADR");
        let conn = eng.cortex_pool().acquire().unwrap();
        assert_eq!(
            get_node_by_uid(&conn, "ADR-20261215-777777")
                .unwrap()
                .unwrap()
                .epistemic_status,
            EpistemicStatus::HumanVerified
        );
    }
    let veto_out = run_cortex_cmd(
        &[
            "adr",
            "veto",
            team_rel,
            "--workspace",
            &ws_str,
            "--signer",
            "alice",
            "--sign-key",
            &alice_key_str,
            "--reason",
            "Security hold",
        ],
        &home,
    );
    assert_eq!(
        exit_of(&veto_out),
        ExitCode::from(EXIT_OK),
        "veto failed: stderr={}",
        String::from_utf8_lossy(&veto_out.stderr)
    );
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 1).unwrap();
        let veto_sync_err = sync_and_approve_locally_stamped_adr(
            &eng,
            &team_abs,
            "ADR-20261215-777777",
            &ns,
            "2026-12-15T11:05:00Z",
        )
        .expect_err("unchanged vetoed ADR sync must fail closed with VETOED_BY_MAINTAINER");
        assert!(
            veto_sync_err.contains("VETOED_BY_MAINTAINER"),
            "unexpected veto err: {veto_sync_err}"
        );
        let conn = eng.cortex_pool().acquire().unwrap();
        assert_eq!(
            get_node_by_uid(&conn, "ADR-20261215-777777")
                .unwrap()
                .unwrap()
                .epistemic_status,
            EpistemicStatus::Provisional,
            "H8 veto on unchanged trailing-trailer ADR must downgrade immediately"
        );
    }

    // 7. Legacy leading-`path_globs:` SQLite row matches unchanged Markdown without false collision
    //    and permits immediate H8 downgrade.
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 2).unwrap();
        seed_node(
            &eng,
            &ns,
            "ADR-LEGACY-LEAD",
            "Legacy UI Rule",
            "path_globs: [\"crates/ui/**\"]\nRender legacy banner.",
            (EpistemicStatus::HumanVerified, StageStatus::Active, Sensitivity::Shareable),
        );
    }
    let legacy_abs = ws.join("docs/adr/ADR-LEGACY-LEAD.md");
    fs::write(
        &legacy_abs,
        "\
---
uid: ADR-LEGACY-LEAD
title: Legacy UI Rule
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: shareable
path_globs:
  - \"crates/ui/**\"
---

Render legacy banner.
",
    )
    .unwrap();
    {
        let eng = CortexEngine::open(&db_path, None, None, None, 1).unwrap();
        sync_and_approve_locally_stamped_adr(
            &eng,
            &legacy_abs,
            "ADR-LEGACY-LEAD",
            &ns,
            "2026-12-15T11:10:00Z",
        )
        .expect("legacy leading-header row must not false-trigger ADR_UID_COLLISION");
        let conn = eng.cortex_pool().acquire().unwrap();
        assert_eq!(
            get_node_by_uid(&conn, "ADR-LEGACY-LEAD")
                .unwrap()
                .unwrap()
                .epistemic_status,
            EpistemicStatus::Provisional,
            "H8 downgrade must apply cleanly to legacy leading-header row"
        );
    }
}
