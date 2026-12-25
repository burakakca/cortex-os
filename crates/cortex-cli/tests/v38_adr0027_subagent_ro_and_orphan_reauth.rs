//! Comprehensive Adversarial End-to-End Integration Suite for Stage G1 (`ADR-0027`, `DF-314-12`):
//! - V1: N-1 `BLAKE3_keyed` MAC backward compatibility (`allow_subagents: false` omitted on wire)
//!   and on-disk bitflip tamper rejection (`false -> true`, `true -> false`, key deletion).
//! - V2: Subagent read-only structural guardrails (`validate_grant_invariants`,
//!   `resolve_requested_duration_with_subagents`), untrusted `PendingGrantRequest.request_subagent_read`
//!   zero-authority invariant, and `/dev/tty` opt-in confirmation banner rendering.
//! - V3: Quarantined subagent (`CORTEX_ORIGIN_TRACE_ID`) Tier-2A `FsRead` `--allow-subagents`
//!   enforcement, mixed-batch conjunction with zero `--once` consumption on deny (`TM-07`, `TM-13`),
//!   `audit_ledger` `origin_trace_id` + hash-chain integrity, `Stop` gate refusal, and
//!   `<active_grants>` Audit Fixes #1–#3 (unverified `HELLO` spoof, shared-`session_id`
//!   `SessionDedupCache` zero-leak isolation, reason-free subagent visibility).
//! - V4: Live detached PID-1 orphan helper (`python3` double-fork + `setsid` + 15s alarm guard),
//!   fail-closed `UnverifiedOrphan` before reauth (even with `allow_subagents: true`),
//!   `read_proc_info` + `mint_reauth_session_in_store`, full workspace-scoped `PreToolUse` + `Stop`
//!   parity after reauth, child + env-scrubbed grandchild anti-laundering, human governance CLI
//!   lockout (`EXIT 78` `SelfCorroborationForbidden`), and negative matrix (wrong workspace, PID
//!   reuse, `reauth_epoch.lock` mismatch/rollback, clock rollback `> 5s`, TTL expiry, and
//!   `revoke_grants_and_reauth_in_store(..., all = true)` with 0 active grants).
//! - V5: `cortex` CLI shell policy blocking `grant reauth-session` and `--allow-subagents` on
//!   `grant approve`/`add`, plus live subagent refusal on `cortex grant reauth-session`.

#![forbid(unsafe_code)]

use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::grants::classify::classify_target_for_workspace_with_policy_for_op;
use cortex_cli::grants::cli::{
    confirm_grant_on_tty_streams_with_options, mint_grant_into_store_with_subagents,
    resolve_requested_duration_with_subagents, revoke_grants_and_reauth_in_store,
};
use cortex_cli::grants::reauth::{
    CLOCK_ROLLBACK_TOLERANCE_SECS, REAUTH_EPOCH_FILENAME, REAUTH_SESSIONS_FILENAME,
    REAUTH_TTL_DEFAULT_SECS, find_matching_reauth_attestation, load_verified_reauth_sessions,
    mint_reauth_session_in_store, validate_reauth_target_proc,
};
use cortex_cli::grants::{
    BatchGrantDecision, BatchGrantRequirement, GrantCallerIdentity, GrantStoreError,
    StageAccessRequestInput, check_and_consume_grants_for_batch, classify_ancestry_for_grant_use,
    consumed_once_receipt_path, current_unix_secs, find_pending_request, load_grants_key_readonly,
    load_verified_workspace_grants, mint_grant_into_store, stage_access_request_for_workspace,
    workspace_snapshot_path,
};
use cortex_cli::harnesses::guard_core::{
    detect_forbidden_governance_shell_bypass, evaluate_pre_tool_use_payload,
};
use cortex_cli::ipc::peer_process::{PeerTraceInspection, inspect_peer_process_ancestry};
use cortex_cli::ipc::{
    HelloFrame, PROTOCOL_VERSION, SCHEMA_VERSION, compute_binary_build_hash, current_euid,
    ensure_ws_cap_token_at_path,
};
use cortex_cli::serve::session_dedup::{SessionDedupCache, compute_scoped_session_key_with_epoch};
use cortex_cli::serve::{CortexCoreBackend, DaemonConfig, DaemonState, validate_hello_frame};
use cortex_cli::xml_envelope::{
    RecallEnvelopeData, RecallGrantsVisibility, generate_csprng_nonce_128,
    is_grant_item_visible_to_subagent, load_recall_grants_for_workspace_with_visibility,
    render_cortex_context_xml_with_report,
};
use cortex_core::grants::{
    ActiveGrant, GitLocalAction, GrantCapability, GrantDuration, GrantStatus, GrantTarget,
    GrantTier, ONCE_GRANT_MAX_IDLE_SECS, OperationKind, SESSION_GRANT_HARD_CAP_SECS,
    SUBAGENT_RO_TTL_MAX_SECS, compute_grant_mac, format_unix_to_rfc3339_utc,
    is_grant_eligible_for_subagent_read, validate_grant_invariants, verify_grant_mac,
};
use cortex_core::policy_ratchet::{
    ExternalHostPolicy, GitLocalWritePolicy, POLICY_LOCK_SCHEMA_VERSION, PolicyControls,
    PolicyTemplateKind, compute_policy_lock, load_verified_repo_path_policy_fast,
    write_policy_lock_nofollow,
};
use cortex_core::{AuditLedgerStore, Constitution, CortexEngine};
use cortex_sys::proc::{kill_process_group_sigkill, probe_process_alive, read_proc_info};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::io::{Cursor, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_env(label: &str) -> (ScopedTempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
    let nonce = generate_csprng_nonce_128().expect("csprng nonce");
    let raw_base = std::env::temp_dir().join(format!(
        "cx-v38-adr0027-{label}-{}-{}",
        std::process::id(),
        &nonce[..12]
    ));
    let _ = fs::remove_dir_all(&raw_base);
    fs::create_dir_all(&raw_base).expect("create temp base dir");
    let base = fs::canonicalize(&raw_base).expect("canonicalize temp base dir");
    let home = base.join("home");
    let cortex_home = home.join(".cortex");
    let grants_dir = cortex_home.join("grants");
    let ws = base.join("repo");
    fs::create_dir_all(&home).expect("create temp home");
    fs::create_dir_all(&cortex_home).expect("create temp cortex_home");
    fs::set_permissions(&cortex_home, fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 cortex_home");
    fs::create_dir_all(&ws).expect("create temp workspace");
    (ScopedTempDir(base), home, cortex_home, grants_dir, ws)
}

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn git_run(ws: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(ws)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git_init_and_commit(ws: &Path) -> String {
    git_run(ws, &["init", "-q"]);
    git_run(ws, &["config", "user.email", "test@cortex.local"]);
    git_run(ws, &["config", "user.name", "Cortex Test"]);
    git_run(ws, &["add", "-A"]);
    git_run(ws, &["commit", "-q", "-m", "initial"]);
    git_run(ws, &["rev-parse", "--verify", "HEAD"])
}

fn seal_strict_external_policy_v1_3(ws: &Path) {
    let constitution = Constitution::default_profile();
    constitution
        .write_to_workspace_nofollow(ws)
        .expect("write default constitution");
    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls.external_host_policy = Some(ExternalHostPolicy::StrictGrantRequired);
    controls.git_local_write_policy = Some(GitLocalWritePolicy::WorkspaceAllowed);
    let lock = compute_policy_lock(ws, &controls, &[]).expect("compute v1.3 policy.lock.json");
    assert_eq!(lock.schema_version, POLICY_LOCK_SCHEMA_VERSION);
    assert_eq!(lock.schema_version, "1.3");
    write_policy_lock_nofollow(ws, &lock).expect("write v1.3 policy.lock.json");
}

fn run_cortex_cli(
    args: &[&str],
    cwd: &Path,
    home: &Path,
    cortex_home: &Path,
    extra_env: &[(&str, &str)],
    stdin_json: Option<&Value>,
) -> Output {
    let mut cmd = Command::new(cortex_bin());
    cmd.args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .env("CORTEX_HOME", cortex_home)
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, val) in extra_env {
        cmd.env(key, val);
    }
    if stdin_json.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().expect("spawn cortex binary");
    if let Some(payload) = stdin_json
        && let Some(mut child_in) = child.stdin.take()
    {
        let body = serde_json::to_vec(payload).expect("serialize stdin payload");
        child_in.write_all(&body).expect("write stdin payload");
    }
    child.wait_with_output().expect("wait cortex binary")
}

fn parse_hook_json(out: &Output) -> Value {
    assert_eq!(
        out.status.code(),
        Some(i32::from(EXIT_OK)),
        "expected hook EXIT 0, got status={:?}, stdout={}, stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "hook output must be valid JSON ({err}): stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn mint_policy_path_grant(
    grants_dir: &Path,
    events_db: Option<&Path>,
    ws: &Path,
    home: &Path,
    cortex_home: &Path,
    raw_target: &str,
    cap: GrantCapability,
    duration: GrantDuration,
    reason: &str,
    expires_at_unix: Option<u64>,
    now_unix: u64,
    allow_subagents: bool,
) -> ActiveGrant {
    let policy = load_verified_repo_path_policy_fast(ws).expect("load verified policy");
    let op = OperationKind::from_capability(cap);
    let classified = classify_target_for_workspace_with_policy_for_op(
        raw_target,
        ws,
        Some(home),
        Some(cortex_home),
        &policy,
        op,
    )
    .expect("classify policy target");
    let ws_ns = resolve_workspace_namespace(ws, None);
    let exp_iso = expires_at_unix.map(format_unix_to_rfc3339_utc);
    mint_grant_into_store_with_subagents(
        grants_dir,
        events_db,
        &ws_ns,
        None,
        classified.tier,
        cap,
        GrantTarget::Path {
            canonical_path: classified.canonical_path,
            recursive: false,
            anchor_ancestor: classified.anchor_ancestor,
            rel_tail: classified.rel_tail,
        },
        duration,
        reason,
        "human_tty_pin",
        expires_at_unix,
        exp_iso,
        now_unix,
        allow_subagents,
    )
    .expect("mint policy path grant")
}

// ============================================================================
// Detached PID-1 Orphan Helper for V4 (double-fork + setsid + 15s alarm guard)
// ============================================================================

struct OrphanCmdResult {
    code: i32,
    stdout: String,
    stderr: String,
}

struct DetachedOrphanHelper {
    pid: u32,
    ctrl_dir: PathBuf,
    next_seq: u64,
}

impl DetachedOrphanHelper {
    fn spawn(ctrl_dir: &Path, home: &Path, cortex_home: &Path) -> Self {
        fs::create_dir_all(ctrl_dir).expect("create orphan control dir");
        let py_script = r#"
import json, os, signal, subprocess, sys, time

ctrl = sys.argv[1]
p1 = os.fork()
if p1 > 0:
    os.waitpid(p1, 0)
    sys.exit(0)

devnull = os.open(os.devnull, os.O_RDWR)
for fd in (0, 1, 2):
    os.dup2(devnull, fd)
if devnull > 2:
    os.close(devnull)

os.setsid()
mid_pid = os.getpid()
p2 = os.fork()
if p2 > 0:
    os._exit(0)

os.setsid()
children = []
def _cleanup(*_):
    for ch in children:
        try:
            ch.terminate()
        except Exception:
            pass
    os._exit(0)
signal.signal(signal.SIGALRM, _cleanup)
signal.alarm(15)

deadline = time.monotonic() + 2.0
while os.getppid() == mid_pid and time.monotonic() < deadline:
    time.sleep(0.005)

pid_tmp = os.path.join(ctrl, "ready.pid.tmp")
pid_dst = os.path.join(ctrl, "ready.pid")
with open(pid_tmp, "w", encoding="utf-8") as handle:
    handle.write(str(os.getpid()))
os.replace(pid_tmp, pid_dst)

seq = 0
while True:
    if os.path.exists(os.path.join(ctrl, "stop")):
        _cleanup()
    req_path = os.path.join(ctrl, f"req_{seq}.json")
    if not os.path.exists(req_path):
        time.sleep(0.01)
        continue
    with open(req_path, "r", encoding="utf-8") as handle:
        req = json.load(handle)
    env = dict(os.environ)
    for rem_key in req.get("remove_env", []):
        env.pop(rem_key, None)
    for env_key, env_val in req.get("env", {}).items():
        env[env_key] = env_val
    stdin_data = req.get("stdin")
    if req.get("mode") == "spawn_sleeper":
        ch = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(10)"],
            cwd=req["cwd"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        children.append(ch)
        resp = {"code": 0, "stdout": str(ch.pid), "stderr": ""}
    elif req.get("mode") == "tainted_grandchild":
        taint_env = dict(env)
        taint_env["CORTEX_ORIGIN_TRACE_ID"] = req["taint_trace"]
        child_code = (
            "import json, os, subprocess, sys; "
            "cfg = json.loads(sys.argv[1]); "
            "clean = dict(os.environ); "
            "clean.pop('CORTEX_ORIGIN_TRACE_ID', None); "
            "proc = subprocess.run([cfg['bin']] + cfg['args'], cwd=cfg['cwd'], "
            "input=cfg.get('stdin'), text=True, capture_output=True, env=clean, timeout=10); "
            "sys.stdout.write(json.dumps({'code': proc.returncode, 'stdout': proc.stdout, 'stderr': proc.stderr}))"
        )
        proc = subprocess.run(
            [sys.executable, "-c", child_code, json.dumps(req)],
            cwd=req["cwd"],
            text=True,
            capture_output=True,
            env=taint_env,
            timeout=10,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            resp = json.loads(proc.stdout)
        else:
            resp = {"code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    else:
        proc = subprocess.run(
            [req["bin"]] + req["args"],
            cwd=req["cwd"],
            input=stdin_data,
            text=True,
            capture_output=True,
            env=env,
            timeout=10,
        )
        resp = {"code": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}
    resp_tmp = os.path.join(ctrl, f"resp_{seq}.json.tmp")
    resp_dst = os.path.join(ctrl, f"resp_{seq}.json")
    with open(resp_tmp, "w", encoding="utf-8") as handle:
        json.dump(resp, handle)
    os.replace(resp_tmp, resp_dst)
    seq += 1
"#;

        let launcher = Command::new("python3")
            .arg("-c")
            .arg(py_script)
            .arg(ctrl_dir)
            .env("HOME", home)
            .env("CORTEX_HOME", cortex_home)
            .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
            .env_remove("CORTEX_ORIGIN_TRACE_ID")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("spawn python3 detached orphan launcher");
        assert!(
            launcher.status.success(),
            "detached orphan launcher failed: {}",
            String::from_utf8_lossy(&launcher.stderr)
        );

        let ready_path = ctrl_dir.join("ready.pid");
        let deadline = Instant::now() + Duration::from_secs(5);
        let pid = loop {
            if let Ok(raw) = fs::read_to_string(&ready_path) {
                let parsed: u32 = raw.trim().parse().expect("parse detached orphan PID");
                break parsed;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for detached PID-1 orphan helper to publish ready.pid"
            );
            thread::sleep(Duration::from_millis(10));
        };

        Self {
            pid,
            ctrl_dir: ctrl_dir.to_path_buf(),
            next_seq: 0,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &mut self,
        mode: &str,
        args: &[&str],
        cwd: &Path,
        home: &Path,
        cortex_home: &Path,
        extra_env: &[(&str, &str)],
        stdin_json: Option<&Value>,
        taint_trace: Option<&str>,
    ) -> OrphanCmdResult {
        let seq = self.next_seq;
        self.next_seq += 1;

        let mut env_map = serde_json::Map::new();
        env_map.insert("HOME".to_string(), json!(home.to_string_lossy()));
        env_map.insert(
            "CORTEX_HOME".to_string(),
            json!(cortex_home.to_string_lossy()),
        );
        env_map.insert("CORTEX_DISABLE_LOCAL_METRICS".to_string(), json!("1"));
        for (k, v) in extra_env {
            env_map.insert((*k).to_string(), json!(*v));
        }

        let mut req_obj = json!({
            "mode": mode,
            "bin": cortex_bin().to_string_lossy(),
            "args": args,
            "cwd": cwd.to_string_lossy(),
            "env": env_map,
            "remove_env": ["CORTEX_ORIGIN_TRACE_ID"],
            "stdin": stdin_json.map(|v| serde_json::to_string(v).expect("serialize stdin")),
        });
        if let Some(trace) = taint_trace {
            req_obj["taint_trace"] = json!(trace);
        }

        let req_tmp = self.ctrl_dir.join(format!("req_{seq}.json.tmp"));
        let req_dst = self.ctrl_dir.join(format!("req_{seq}.json"));
        fs::write(&req_tmp, serde_json::to_vec(&req_obj).expect("req bytes")).expect("write req");
        fs::rename(&req_tmp, &req_dst).expect("publish req");

        let resp_path = self.ctrl_dir.join(format!("resp_{seq}.json"));
        let deadline = Instant::now() + Duration::from_secs(10);
        let raw = loop {
            if let Ok(bytes) = fs::read(&resp_path) {
                break bytes;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for orphan response seq={seq} (pid={})",
                self.pid
            );
            thread::sleep(Duration::from_millis(10));
        };
        let v: Value = serde_json::from_slice(&raw).expect("parse orphan resp JSON");
        OrphanCmdResult {
            code: v["code"].as_i64().unwrap_or(-1) as i32,
            stdout: v["stdout"].as_str().unwrap_or("").to_string(),
            stderr: v["stderr"].as_str().unwrap_or("").to_string(),
        }
    }

    fn spawn_live_child(&mut self, cwd: &Path, home: &Path, cortex_home: &Path) -> u32 {
        let res = self.dispatch("spawn_sleeper", &[], cwd, home, cortex_home, &[], None, None);
        assert_eq!(res.code, 0, "spawn_sleeper failed: {}", res.stderr);
        res.stdout
            .trim()
            .parse::<u32>()
            .expect("parse live child PID")
    }

    fn run_cortex(
        &mut self,
        args: &[&str],
        cwd: &Path,
        home: &Path,
        cortex_home: &Path,
        extra_env: &[(&str, &str)],
        stdin_json: Option<&Value>,
    ) -> OrphanCmdResult {
        self.dispatch(
            "direct",
            args,
            cwd,
            home,
            cortex_home,
            extra_env,
            stdin_json,
            None,
        )
    }

    fn run_tainted_grandchild(
        &mut self,
        args: &[&str],
        cwd: &Path,
        home: &Path,
        cortex_home: &Path,
        taint_trace: &str,
        stdin_json: Option<&Value>,
    ) -> OrphanCmdResult {
        self.dispatch(
            "tainted_grandchild",
            args,
            cwd,
            home,
            cortex_home,
            &[],
            stdin_json,
            Some(taint_trace),
        )
    }
}

impl Drop for DetachedOrphanHelper {
    fn drop(&mut self) {
        let _ = fs::write(self.ctrl_dir.join("stop"), b"stop\n");
        let deadline = Instant::now() + Duration::from_millis(600);
        while Instant::now() < deadline {
            if probe_process_alive(self.pid).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
        kill_process_group_sigkill(self.pid);
        let kill_deadline = Instant::now() + Duration::from_millis(300);
        while Instant::now() < kill_deadline {
            if probe_process_alive(self.pid).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(15));
        }
    }
}

// ============================================================================
// V1: N-1 MAC Compatibility & On-Disk `allow_subagents` Bitflip Tamper
// ============================================================================

#[test]
fn adr0027_v1_n_minus_1_mac_and_bitflip_tamper() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("v1-mac");
    let ext_dir = home.join("ext_ref");
    fs::create_dir_all(&ext_dir).unwrap();
    let doc_a = ext_dir.join("legacy.md");
    let doc_b = ext_dir.join("subagent.md");
    fs::write(&doc_a, "# Legacy\n").unwrap();
    fs::write(&doc_b, "# Subagent\n").unwrap();
    seal_strict_external_policy_v1_3(&ws);
    let _head = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();

    // 1. Legacy (`allow_subagents: false`) grant omits `allow_subagents` on serialization and
    //    verifies byte-identically under `verify_grant_mac`.
    let legacy_grant = mint_policy_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        &doc_a.to_string_lossy(),
        GrantCapability::FsRead,
        GrantDuration::Ttl { ttl_secs: 3600 },
        "Legacy parent-only read",
        Some(now + 3600),
        now,
        false,
    );
    assert!(!legacy_grant.allow_subagents);
    let serialized_legacy = serde_json::to_string(&legacy_grant).expect("serialize legacy grant");
    assert!(
        !serialized_legacy.contains("allow_subagents"),
        "N-1 compatibility: allow_subagents=false must be omitted from JSON: {serialized_legacy}"
    );
    let deser_legacy: ActiveGrant =
        serde_json::from_str(&serialized_legacy).expect("deserialize legacy JSON");
    assert_eq!(deser_legacy, legacy_grant);
    assert!(!deser_legacy.allow_subagents);

    let key = load_grants_key_readonly(&grants_dir)
        .expect("read grants key")
        .expect("grants.key present");
    assert!(verify_grant_mac(&key, &legacy_grant));
    assert!(verify_grant_mac(&key, &deser_legacy));

    // Flipping `allow_subagents` in-memory diverges MAC strictly (`allow_subagents:1\0` domain).
    let mut flipped_mem = legacy_grant.clone();
    flipped_mem.allow_subagents = true;
    assert!(!verify_grant_mac(&key, &flipped_mem));
    assert_ne!(
        compute_grant_mac(&key, &legacy_grant),
        compute_grant_mac(&key, &flipped_mem)
    );

    // 2. Flipping `allow_subagents` `false -> true` on disk fails `load_verified_workspace_grants`.
    let snap_path = workspace_snapshot_path(&grants_dir, &ws_ns);
    let orig_snap_bytes = fs::read(&snap_path).expect("read snapshot");
    let orig_snap_str = String::from_utf8(orig_snap_bytes.clone()).expect("utf8 snapshot");
    assert!(
        !orig_snap_str.contains("allow_subagents"),
        "on-disk snapshot for legacy grant must omit allow_subagents"
    );

    let mut snap_val: Value = serde_json::from_slice(&orig_snap_bytes).expect("parse snapshot");
    snap_val["grants"][0]["allow_subagents"] = json!(true);
    fs::write(&snap_path, serde_json::to_vec_pretty(&snap_val).unwrap()).unwrap();
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        load_verified_workspace_grants(&grants_dir, &ws_ns),
        Err(GrantStoreError::Tampered(_))
    ));

    // Restore clean snapshot before minting `allow_subagents: true` grant.
    fs::write(&snap_path, &orig_snap_bytes).unwrap();
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        load_verified_workspace_grants(&grants_dir, &ws_ns)
            .expect("restored snapshot loads")
            .is_some()
    );

    // 3. Flipping `allow_subagents` `true -> false` (and deleting key) on disk fails `Tampered`.
    let sub_grant = mint_policy_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        &doc_b.to_string_lossy(),
        GrantCapability::FsRead,
        GrantDuration::Ttl { ttl_secs: 3600 },
        "Opt-in subagent read",
        Some(now + 3600),
        now + 1,
        true,
    );
    assert!(sub_grant.allow_subagents);
    assert!(verify_grant_mac(&key, &sub_grant));
    let sub_json = serde_json::to_string(&sub_grant).expect("serialize subagent grant");
    assert!(sub_json.contains("\"allow_subagents\":true"));

    let gen2_bytes = fs::read(&snap_path).expect("read gen2 snapshot");
    let mut snap_false: Value = serde_json::from_slice(&gen2_bytes).expect("parse gen2");
    let sub_idx = snap_false["grants"]
        .as_array()
        .expect("grants array")
        .iter()
        .position(|g| g["grant_id"].as_str() == Some(sub_grant.grant_id.as_str()))
        .expect("find subagent grant");
    snap_false["grants"][sub_idx]["allow_subagents"] = json!(false);
    fs::write(&snap_path, serde_json::to_vec_pretty(&snap_false).unwrap()).unwrap();
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        load_verified_workspace_grants(&grants_dir, &ws_ns),
        Err(GrantStoreError::Tampered(_))
    ));

    let mut snap_removed: Value = serde_json::from_slice(&gen2_bytes).expect("parse gen2");
    snap_removed["grants"][sub_idx]
        .as_object_mut()
        .expect("grant object")
        .remove("allow_subagents");
    fs::write(
        &snap_path,
        serde_json::to_vec_pretty(&snap_removed).unwrap(),
    )
    .unwrap();
    fs::set_permissions(&snap_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        load_verified_workspace_grants(&grants_dir, &ws_ns),
        Err(GrantStoreError::Tampered(_))
    ));
}

// ============================================================================
// V2: Structural Guardrails, CLI Flags, Untrusted Request Hint & TTY Prompt
// ============================================================================

#[test]
fn adr0027_v2_guardrails_cli_flags_and_untrusted_request_hint() {
    let now = 1_795_000_000u64;
    let ws_ns = "ws:11112222333344445555666677778888";

    let make_subagent_grant = |tier: GrantTier,
                               cap: GrantCapability,
                               target: GrantTarget,
                               duration: GrantDuration,
                               exp_unix: Option<u64>| ActiveGrant {
        grant_id: "GRT-V2000001".to_string(),
        request_id: None,
        workspace_ns: ws_ns.to_string(),
        tier,
        capability: cap,
        target,
        duration,
        status: GrantStatus::Active,
        reason: "Read reference doc".to_string(),
        approved_by: "human_tty_pin".to_string(),
        created_at: format_unix_to_rfc3339_utc(now),
        created_at_unix: now,
        expires_at: exp_unix.map(format_unix_to_rfc3339_utc),
        expires_at_unix: exp_unix,
        consumed_at: None,
        revoked_at: None,
        use_count: 0,
        allow_subagents: true,
        mac_hex: String::new(),
    };

    let valid_path = GrantTarget::Path {
        canonical_path: "/Users/dev/reference/spec.md".to_string(),
        recursive: false,
        anchor_ancestor: None,
        rel_tail: None,
    };

    // Baseline valid `--once` and `--ttl <= 7200s` pass invariants.
    let valid_once = make_subagent_grant(
        GrantTier::Tier2Grantable,
        GrantCapability::FsRead,
        valid_path.clone(),
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
    );
    assert!(validate_grant_invariants(&valid_once).is_ok());
    assert!(is_grant_eligible_for_subagent_read(&valid_once));

    let valid_ttl_max = make_subagent_grant(
        GrantTier::Tier2Grantable,
        GrantCapability::FsRead,
        valid_path.clone(),
        GrantDuration::Ttl {
            ttl_secs: SUBAGENT_RO_TTL_MAX_SECS,
        },
        Some(now + SUBAGENT_RO_TTL_MAX_SECS),
    );
    assert!(validate_grant_invariants(&valid_ttl_max).is_ok());
    assert!(is_grant_eligible_for_subagent_read(&valid_ttl_max));

    // 1. `validate_grant_invariants` MUST reject Tier-2B, Tier-1, Tier-0, FsWrite, GitLocalWrite,
    //    Standing, Session, TTL > 7200s, broad OS dirs, and globs when `allow_subagents == true`.
    let forbidden_grants = [
        make_subagent_grant(
            GrantTier::Tier2SensitiveBreakGlass,
            GrantCapability::FsRead,
            valid_path.clone(),
            GrantDuration::Ttl { ttl_secs: 600 },
            Some(now + 600),
        ),
        make_subagent_grant(
            GrantTier::Tier1CortexInvariant,
            GrantCapability::FsRead,
            valid_path.clone(),
            GrantDuration::Ttl { ttl_secs: 600 },
            Some(now + 600),
        ),
        make_subagent_grant(
            GrantTier::Tier0ManagedTemplate,
            GrantCapability::FsRead,
            valid_path.clone(),
            GrantDuration::Ttl { ttl_secs: 600 },
            Some(now + 600),
        ),
        make_subagent_grant(
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            valid_path.clone(),
            GrantDuration::Ttl { ttl_secs: 600 },
            Some(now + 600),
        ),
        make_subagent_grant(
            GrantTier::Tier2Grantable,
            GrantCapability::GitLocalWrite,
            GrantTarget::GitLocal {
                actions: vec![GitLocalAction::Add],
            },
            GrantDuration::Ttl { ttl_secs: 600 },
            Some(now + 600),
        ),
        make_subagent_grant(
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            valid_path.clone(),
            GrantDuration::Standing {
                review_horizon_days: 30,
                next_review_at: format_unix_to_rfc3339_utc(now + 30 * 86_400),
                last_confirmed_at: format_unix_to_rfc3339_utc(now),
            },
            None,
        ),
        make_subagent_grant(
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            valid_path.clone(),
            GrantDuration::Session {
                session_id: "sess-v2-forbidden".to_string(),
                hard_cap_secs: SESSION_GRANT_HARD_CAP_SECS,
            },
            Some(now + SESSION_GRANT_HARD_CAP_SECS),
        ),
        make_subagent_grant(
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            valid_path,
            GrantDuration::Ttl {
                ttl_secs: SUBAGENT_RO_TTL_MAX_SECS + 1,
            },
            Some(now + SUBAGENT_RO_TTL_MAX_SECS + 1),
        ),
    ];
    for grant in &forbidden_grants {
        assert!(
            validate_grant_invariants(grant).is_err(),
            "validate_grant_invariants must reject {grant:?}"
        );
        assert!(
            !is_grant_eligible_for_subagent_read(grant),
            "is_grant_eligible_for_subagent_read must return false for {grant:?}"
        );
    }

    for bad_path in [
        "/",
        "/Users",
        "/tmp",
        "/private/tmp",
        "/etc",
        "/private/etc",
        "/var",
        "/Users/dev/reference/*.md",
        "/Users/dev/reference/file?.md",
        "/Users/dev/reference/[a-z].md",
        "/Users/dev/reference/{a,b}.md",
        "/Users/dev/reference/../secret.md",
    ] {
        let bad_grant = make_subagent_grant(
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            GrantTarget::Path {
                canonical_path: bad_path.to_string(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Ttl { ttl_secs: 600 },
            Some(now + 600),
        );
        assert!(
            validate_grant_invariants(&bad_grant).is_err(),
            "validate_grant_invariants must reject broad OS dir or glob `{bad_path}`"
        );
    }

    // 2. `resolve_requested_duration_with_subagents` MUST reject every disallowed combo with EXIT 78.
    let bad_duration_cases = [
        (
            GrantTier::Tier2SensitiveBreakGlass,
            GrantCapability::FsRead,
            true,
            None,
            None,
            false,
        ),
        (
            GrantTier::Tier1CortexInvariant,
            GrantCapability::FsRead,
            true,
            None,
            None,
            false,
        ),
        (
            GrantTier::Tier0ManagedTemplate,
            GrantCapability::FsRead,
            true,
            None,
            None,
            false,
        ),
        (
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            true,
            None,
            None,
            false,
        ),
        (
            GrantTier::Tier2Grantable,
            GrantCapability::GitLocalWrite,
            true,
            None,
            None,
            false,
        ),
        (
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            false,
            None,
            None,
            true,
        ),
        (
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            false,
            None,
            Some("sess-v2-flag"),
            false,
        ),
        (
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            false,
            Some("7201s"),
            None,
            false,
        ),
        (
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            false,
            Some("3h"),
            None,
            false,
        ),
    ];
    for (tier, cap, once, ttl, session, permanent) in bad_duration_cases {
        let err = resolve_requested_duration_with_subagents(
            tier, cap, once, ttl, session, None, permanent, None, now, true,
        )
        .expect_err("disallowed --allow-subagents combination must fail");
        assert_eq!(
            err.0,
            CanonicalExitCode::PolicyTamperDetected,
            "expected PolicyTamperDetected (EXIT 78) for ({tier:?}, {cap:?}, once={once}, ttl={ttl:?}, session={session:?}, perm={permanent}), got {err:?}"
        );
    }

    assert!(
        resolve_requested_duration_with_subagents(
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            true,
            None,
            None,
            None,
            false,
            None,
            now,
            true,
        )
        .is_ok()
    );
    assert!(
        resolve_requested_duration_with_subagents(
            GrantTier::Tier2Grantable,
            GrantCapability::FsRead,
            false,
            Some("2h"),
            None,
            None,
            false,
            None,
            now,
            true,
        )
        .is_ok()
    );

    // 3. Untrusted `PendingGrantRequest.request_subagent_read == true` holds ZERO authority when
    //    the human mints with `allow_subagents = false`.
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("v2-hint");
    let ext_dir = home.join("ext_docs");
    fs::create_dir_all(&ext_dir).unwrap();
    let ref_file = ext_dir.join("design.md");
    fs::write(&ref_file, "# Design\n").unwrap();
    seal_strict_external_policy_v1_3(&ws);
    let _head = git_init_and_commit(&ws);

    let ws_ns_real = resolve_workspace_namespace(&ws, None);
    let staged = stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        &ws_ns_real,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: "~/ext_docs/design.md".to_string(),
            capability: "fs_read".to_string(),
            recursive: false,
            reason: "Allow subagent to read design doc".to_string(),
            suggested_duration: Some("1h".to_string()),
            session_id: None,
            request_subagent_read: true,
        },
        now,
    )
    .expect("stage pending request with request_subagent_read=true");

    let pending = find_pending_request(&grants_dir, &ws_ns_real, &staged.request_id, now + 1)
        .expect("lookup pending request")
        .expect("pending request must exist");
    assert!(
        pending.request_subagent_read,
        "advisory request_subagent_read hint must be recorded on PendingGrantRequest"
    );

    // Human approves WITHOUT `--allow-subagents` (`allow_subagents = false`):
    let minted_without_opt_in = mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns_real,
        Some(&pending.request_id),
        pending.tier,
        pending.capability,
        pending.target.clone(),
        GrantDuration::Ttl { ttl_secs: 3600 },
        &pending.reason,
        "human_tty_pin",
        Some(now + 3600),
        Some(format_unix_to_rfc3339_utc(now + 3600)),
        now + 2,
    )
    .expect("mint without allow_subagents");
    assert!(
        !minted_without_opt_in.allow_subagents,
        "untrusted PendingGrantRequest.request_subagent_read=true must hold ZERO authority"
    );
    assert!(!is_grant_eligible_for_subagent_read(&minted_without_opt_in));
    assert!(
        find_pending_request(&grants_dir, &ws_ns_real, &staged.request_id, now + 3)
            .expect("check pending removed")
            .is_none()
    );

    // 4. `confirm_grant_on_tty_streams_with_options(..., true)` renders the explicit subagent banner.
    let mut out_enabled = Vec::new();
    let ch_enabled = confirm_grant_on_tty_streams_with_options(
        &mut Cursor::new("7391\n"),
        &mut out_enabled,
        "cortex grant approve",
        GrantTier::Tier2Grantable,
        GrantCapability::FsRead,
        &ref_file.to_string_lossy(),
        &GrantDuration::Ttl { ttl_secs: 3600 },
        "Read external design spec",
        "7391",
        true,
    )
    .expect("tty confirmation with allow_subagents=true");
    assert_eq!(ch_enabled, "human_tty_pin");
    let rendered_enabled = String::from_utf8(out_enabled).expect("utf8 tty output");
    assert!(
        rendered_enabled.contains(
            "Subagent Read-Only: ENABLED (Tier-2A FsRead only; writes/Tier-2B/secrets remain blocked)"
        ),
        "missing expected subagent opt-in notice in TTY output: {rendered_enabled}"
    );

    let mut out_disabled = Vec::new();
    let ch_disabled = confirm_grant_on_tty_streams_with_options(
        &mut Cursor::new("7391\n"),
        &mut out_disabled,
        "cortex grant approve",
        GrantTier::Tier2Grantable,
        GrantCapability::FsRead,
        &ref_file.to_string_lossy(),
        &GrantDuration::Ttl { ttl_secs: 3600 },
        "Read external design spec",
        "7391",
        false,
    )
    .expect("tty confirmation with allow_subagents=false");
    assert_eq!(ch_disabled, "human_tty_pin");
    let rendered_disabled = String::from_utf8(out_disabled).expect("utf8 tty output");
    assert!(!rendered_disabled.contains("Subagent Read-Only: ENABLED"));
}

// ============================================================================
// V3: Quarantined Subagent Batch Conjunction, Stop Gate & `<active_grants>`
// ============================================================================

#[test]
#[allow(clippy::cognitive_complexity)]
fn adr0027_v3_quarantined_subagent_batch_conjunction_stop_gate_and_active_grants() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("v3-subagent");
    let events_db = cortex_home.join("events.sqlite");

    // External reference directory under isolated test `home`.
    let ext_dir = home.join("ext_ref");
    let real_sym_target = ext_dir.join("real_target");
    fs::create_dir_all(&real_sym_target).unwrap();
    let file_a = ext_dir.join("file_a.txt");
    let file_b = ext_dir.join("file_b.txt");
    let file_c = ext_dir.join("file_c.txt");
    let sym_leaf_real = real_sym_target.join("leaf.txt");
    fs::write(&file_a, "content-a\n").unwrap();
    fs::write(&file_b, "content-b\n").unwrap();
    fs::write(&file_c, "content-c\n").unwrap();
    fs::write(&sym_leaf_real, "content-sym\n").unwrap();
    let sym_dir = ext_dir.join("sym_link");
    std::os::unix::fs::symlink(&real_sym_target, &sym_dir).unwrap();
    let sym_file = sym_dir.join("leaf.txt");

    // Workspace Tier-2A write target + Tier-2B secret target.
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
    fs::write(ws.join(".env.local"), "API_TOKEN=secret_v3\n").unwrap();
    seal_strict_external_policy_v1_3(&ws);
    let head_oid = git_init_and_commit(&ws);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();

    let grant_a = mint_policy_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        &file_a.to_string_lossy(),
        GrantCapability::FsRead,
        GrantDuration::Once {
            max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
        },
        "SECRET_REASON_FILE_A_NEVER_LEAK",
        Some(now + ONCE_GRANT_MAX_IDLE_SECS),
        now,
        true,
    );
    let grant_b = mint_policy_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        &file_b.to_string_lossy(),
        GrantCapability::FsRead,
        GrantDuration::Ttl { ttl_secs: 3600 },
        "SECRET_REASON_FILE_B_NEVER_LEAK",
        Some(now + 3600),
        now,
        true,
    );
    let grant_c = mint_policy_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        &file_c.to_string_lossy(),
        GrantCapability::FsRead,
        GrantDuration::Ttl { ttl_secs: 3600 },
        "SECRET_REASON_FILE_C_PARENT_ONLY",
        Some(now + 3600),
        now,
        false,
    );
    let grant_w = mint_policy_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/ci.yml",
        GrantCapability::FsWrite,
        GrantDuration::Ttl { ttl_secs: 3600 },
        "SECRET_REASON_WORKFLOW_WRITE",
        Some(now + 3600),
        now,
        false,
    );
    let grant_2b = mint_policy_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        ".env.local",
        GrantCapability::FsRead,
        GrantDuration::Ttl { ttl_secs: 900 },
        "SECRET_REASON_TIER2B_ENV",
        Some(now + 900),
        now,
        false,
    );

    let subagent_env = [("CORTEX_ORIGIN_TRACE_ID", "trace-subagent-v3")];
    let ws_str = ws.to_string_lossy().into_owned();
    let file_a_str = file_a.to_string_lossy().into_owned();
    let file_b_str = file_b.to_string_lossy().into_owned();
    let file_c_str = file_c.to_string_lossy().into_owned();
    let sym_file_str = sym_file.to_string_lossy().into_owned();

    // 1. Single `read_file` on file B (`--ttl`, `allow_subagents: true`) -> ALLOWED + audited.
    let read_b = parse_hook_json(&run_cortex_cli(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &subagent_env,
        Some(&json!({
            "cwd": ws_str,
            "toolCall": { "name": "read_file", "args": { "Path": file_b_str } }
        })),
    ));
    assert_eq!(
        read_b["decision"], "allow",
        "subagent read_file on allow_subagents TTL file B must allow: {read_b}"
    );

    let ledger = AuditLedgerStore::open(&events_db).expect("open events.sqlite audit_ledger");
    let chain_report = ledger
        .verify_chain()
        .expect("verify audit_ledger hash chain");
    assert!(
        chain_report.ok,
        "audit_ledger hash chain must remain valid: {chain_report:?}"
    );
    let entries = ledger.list_entries(200).expect("list audit_ledger entries");
    let subagent_audit_hit = entries.iter().any(|entry| {
        if entry.target_uid.as_deref() != Some(grant_b.grant_id.as_str())
            || entry.action != "GRANT_USED"
        {
            return false;
        }
        serde_json::from_str::<Value>(&entry.detail_json).is_ok_and(|detail| {
            detail["origin_trace_id"].as_str() == Some("trace-subagent-v3")
                && detail["caller_identity"].as_str() == Some("quarantined_subagent")
        })
    });
    assert!(
        subagent_audit_hit,
        "audit_ledger must record GRANT_USED with origin_trace_id=trace-subagent-v3 for {}",
        grant_b.grant_id
    );

    // 2. All 4 mixed batches combining file A (`--once`, `allow_subagents: true`) with a forbidden
    //    target MUST DENY AND MUST NOT consume file A's `--once` receipt!
    let once_receipt =
        consumed_once_receipt_path(&grants_dir, &grant_a.grant_id).expect("once receipt path");
    let mixed_batches = [
        format!("cat '{file_a_str}' && echo hacked >> .github/workflows/ci.yml"),
        format!("cat '{file_a_str}' '{file_c_str}'"),
        format!("cat '{file_a_str}' .env.local"),
        format!("cat '{file_a_str}' '{sym_file_str}'"),
    ];
    for cmd in &mixed_batches {
        let out = run_cortex_cli(
            &["hook-agy", "pre-tool-use"],
            &ws,
            &home,
            &cortex_home,
            &subagent_env,
            Some(&json!({
                "cwd": ws_str,
                "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
            })),
        );
        let denied = out.status.code() == Some(i32::from(POLICY_TAMPER_DETECTED))
            || parse_hook_json(&out)["decision"] == "deny";
        assert!(denied, "mixed batch `{cmd}` must deny for subagent");
        assert!(
            !once_receipt.exists(),
            "mixed batch denial `{cmd}` must NEVER consume file A's --once receipt"
        );
    }

    // 3. Pure `read_file` on file A (`--once`, `allow_subagents: true`) -> 1st ALLOWED & consumes
    //    `--once` receipt; 2nd read DENIED!
    let read_a_first = parse_hook_json(&run_cortex_cli(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &subagent_env,
        Some(&json!({
            "cwd": ws_str,
            "toolCall": { "name": "read_file", "args": { "Path": file_a_str } }
        })),
    ));
    assert_eq!(
        read_a_first["decision"], "allow",
        "pure subagent read_file on --once file A must allow on 1st use: {read_a_first}"
    );
    assert!(
        once_receipt.exists(),
        "pure subagent read_file must consume file A's --once receipt"
    );

    let read_a_second = parse_hook_json(&run_cortex_cli(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &subagent_env,
        Some(&json!({
            "cwd": ws_str,
            "toolCall": { "name": "read_file", "args": { "Path": file_a_str } }
        })),
    ));
    assert_eq!(
        read_a_second["decision"], "deny",
        "2nd read_file on consumed --once file A must deny: {read_a_second}"
    );

    // 4. `hook-agy stop` with modified `.github/workflows/ci.yml` + valid parent write receipt ->
    //    DENIED when `CORTEX_ORIGIN_TRACE_ID` is set!
    let policy = load_verified_repo_path_policy_fast(&ws).expect("load policy for write receipt");
    let c_workflow = classify_target_for_workspace_with_policy_for_op(
        ".github/workflows/ci.yml",
        &ws,
        Some(&home),
        Some(&cortex_home),
        &policy,
        OperationKind::Write,
    )
    .expect("classify workflow");
    let parent_receipt_dec = check_and_consume_grants_for_batch(
        &grants_dir,
        &ws,
        &ws_ns,
        None,
        Some(&head_oid),
        &[BatchGrantRequirement::Path {
            canonical_path: c_workflow.canonical_path,
            workspace_rel_path: c_workflow.workspace_rel_path,
            tier: GrantTier::Tier2Grantable,
            capability: GrantCapability::FsWrite,
        }],
        now + 5,
    );
    assert!(matches!(
        parent_receipt_dec,
        BatchGrantDecision::Allowed { .. }
    ));
    fs::write(ws.join(".github/workflows/ci.yml"), "name: ci-modified\n").unwrap();

    let stop_subagent = parse_hook_json(&run_cortex_cli(
        &["hook-agy", "stop"],
        &ws,
        &home,
        &cortex_home,
        &subagent_env,
        Some(&json!({
            "cwd": ws_str,
            "terminationReason": "NO_TOOL_CALL"
        })),
    ));
    assert_eq!(
        stop_subagent["decision"], "continue",
        "hook-agy stop must DENY subagent on modified workflow even with parent write receipt: {stop_subagent}"
    );

    // 5. Audit Fix #1: `validate_hello_frame` (missing `peer_creds`) with spoofed
    //    `HelloFrame.origin_trace_id = Some("forged-subagent")` produces `__unverified_ancestry__:*`
    //    (`RecallGrantsVisibility::None`) -> 0 grants!
    let token_path = ws.join(".git/cortex/ws_cap.token");
    let ws_cap_token = ensure_ws_cap_token_at_path(&token_path).expect("provision ws_cap.token");
    let now_iso = format_unix_to_rfc3339_utc(now + 10);
    let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
    let backend = Arc::new(
        CortexCoreBackend::with_now_iso(engine, &now_iso)
            .with_home_dir(&home)
            .with_cortex_home(&cortex_home),
    );
    let active_model_id = backend.active_model_id().to_string();
    let cfg = DaemonConfig {
        socket_path: home.join("v3-test.sock"),
        expected_version: PROTOCOL_VERSION.to_string(),
        expected_build_hash: compute_binary_build_hash().to_string(),
        ..DaemonConfig::default()
    };
    let ws_clone = ws.clone();
    let tok_clone = token_path.clone();
    let state = DaemonState::new(
        cfg,
        backend,
        Arc::new(move |_: &Path| Ok((ws_clone.clone(), tok_clone.clone()))),
    );
    let forged_hello = HelloFrame {
        version: PROTOCOL_VERSION.to_string(),
        build_hash: compute_binary_build_hash().to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        model_id: active_model_id,
        canonical_workspace_root: ws_str,
        ws_cap_token,
        egress_mode: Some("cloud_llm".to_string()),
        origin_trace_id: Some("forged-subagent".to_string()),
    };
    let unverified_sess =
        validate_hello_frame(&forged_hello, &state).expect("validate_hello_frame");
    assert!(
        !unverified_sess.peer_privilege_verified,
        "missing peer_creds must set peer_privilege_verified=false"
    );
    assert!(
        matches!(
            unverified_sess.peer_tier,
            cortex_cli::ipc::peer_process::PeerAncestryTier::Unverified { .. }
        ),
        "missing peer_creds must classify peer_tier as Unverified, got {:?}",
        unverified_sess.peer_tier
    );
    let resolved_trace = unverified_sess
        .origin_trace_id
        .as_deref()
        .expect("missing peer_creds must set __unverified_ancestry__ trace");
    assert!(
        resolved_trace.starts_with("__unverified_ancestry__:"),
        "spoofed HelloFrame.origin_trace_id must be overridden by __unverified_ancestry__:*, got {resolved_trace}"
    );
    assert_ne!(resolved_trace, "forged-subagent");

    let loaded_none = load_recall_grants_for_workspace_with_visibility(
        &grants_dir,
        &ws,
        &ws_ns,
        Some("sess-v3-shared"),
        Some(&home),
        now + 10,
        RecallGrantsVisibility::None,
    );
    assert!(loaded_none.active.is_empty());
    assert!(loaded_none.inactive.is_empty());

    // 6. Audit Fixes #2 & #3: Subagent visibility + shared-`session_id` `SessionDedupCache` isolation.
    let loaded_all = load_recall_grants_for_workspace_with_visibility(
        &grants_dir,
        &ws,
        &ws_ns,
        Some("sess-v3-shared"),
        Some(&home),
        now + 10,
        RecallGrantsVisibility::AllWorkspaceGrants,
    );
    assert!(
        loaded_all
            .active
            .iter()
            .any(|g| g.grant_id == grant_b.grant_id)
            && loaded_all
                .active
                .iter()
                .any(|g| g.grant_id == grant_c.grant_id)
            && loaded_all
                .active
                .iter()
                .any(|g| g.grant_id == grant_w.grant_id)
            && loaded_all
                .active
                .iter()
                .any(|g| g.grant_id == grant_2b.grant_id),
        "verified parent must see all active workspace grants: {:?}",
        loaded_all.active
    );

    let loaded_sub = load_recall_grants_for_workspace_with_visibility(
        &grants_dir,
        &ws,
        &ws_ns,
        Some("sess-v3-shared"),
        Some(&home),
        now + 10,
        RecallGrantsVisibility::SubagentReadOnlyOnly,
    );
    assert_eq!(loaded_sub.active.len(), 1);
    assert_eq!(loaded_sub.active[0].grant_id, grant_b.grant_id);
    assert!(is_grant_item_visible_to_subagent(&loaded_sub.active[0]));
    assert!(
        !loaded_sub.inactive.contains_key(&grant_c.grant_id)
            && !loaded_sub.inactive.contains_key(&grant_w.grant_id)
            && !loaded_sub.inactive.contains_key(&grant_2b.grant_id)
    );

    // Render subagent XML and confirm ONLY `grant_b` appears, NEVER `reason` or parent/write/Tier-2B grants.
    let nonce = generate_csprng_nonce_128().expect("xml nonce");
    let sub_env_data = RecallEnvelopeData {
        active_grants: loaded_sub.active.clone(),
        ..RecallEnvelopeData::default()
    };
    let sub_report =
        render_cortex_context_xml_with_report(&nonce, &sub_env_data, 1200).expect("render sub xml");
    assert!(sub_report.xml.contains("<active_grants>"));
    assert!(sub_report.xml.contains(&grant_b.grant_id));
    for forbidden_str in [
        grant_c.grant_id.as_str(),
        grant_w.grant_id.as_str(),
        grant_2b.grant_id.as_str(),
        "SECRET_REASON_",
    ] {
        assert!(
            !sub_report.xml.contains(forbidden_str),
            "subagent recall XML must NEVER expose `{forbidden_str}`: {}",
            sub_report.xml
        );
    }

    // Shared-`session_id` `SessionDedupCache`: verified parent sees all grants, then an unverified
    // peer (and a subagent) queried against the SAME scoped key MUST get 0 synthetic `"revoked"`
    // deltas for parent/write/Tier-2B grants!
    let dedup = SessionDedupCache::with_boot_secret([0x27u8; 32]);
    let shared_key =
        compute_scoped_session_key_with_epoch("sess-v3-shared", &ws_ns, "cloud_llm", None, None);
    let unverified_key = compute_scoped_session_key_with_epoch(
        "sess-v3-shared",
        &ws_ns,
        "cloud_llm",
        Some(resolved_trace),
        None,
    );
    let subagent_key = compute_scoped_session_key_with_epoch(
        "sess-v3-shared",
        &ws_ns,
        "cloud_llm",
        Some("trace-subagent-v3"),
        None,
    );
    assert_ne!(shared_key, unverified_key);
    assert_ne!(shared_key, subagent_key);
    assert_ne!(unverified_key, subagent_key);

    let seqs: HashMap<String, u64> = HashMap::new();
    let parent_envelope = RecallEnvelopeData {
        active_grants: loaded_all.active.clone(),
        ..RecallEnvelopeData::default()
    };
    let (parent_filtered, parent_nonce, _) = dedup.filter_envelope_scoped_with_grant_visibility(
        Some(&shared_key),
        parent_envelope,
        &seqs,
        &loaded_all.inactive,
        RecallGrantsVisibility::AllWorkspaceGrants,
    );
    assert_eq!(parent_filtered.active_grants.len(), 4);
    let parent_report = render_cortex_context_xml_with_report(
        parent_nonce.as_deref().expect("parent session nonce"),
        &parent_filtered,
        1200,
    )
    .expect("render parent xml");
    dedup.record_rendered_scoped(Some(&shared_key), &parent_filtered, &parent_report, &seqs);

    // Even when passed the EXACT same `shared_key`, `RecallGrantsVisibility::None` MUST emit 0 grants
    // and ZERO synthetic `"revoked"` deltas for parent/write/Tier-2B grants!
    let (unverified_filtered, _, _) = dedup.filter_envelope_scoped_with_grant_visibility(
        Some(&shared_key),
        RecallEnvelopeData::default(),
        &seqs,
        &loaded_all.inactive,
        RecallGrantsVisibility::None,
    );
    assert!(
        unverified_filtered.active_grants.is_empty(),
        "RecallGrantsVisibility::None must emit 0 grants and 0 synthetic revoked deltas: {:?}",
        unverified_filtered.active_grants
    );

    // Even when passed the EXACT same `shared_key`, `RecallGrantsVisibility::SubagentReadOnlyOnly`
    // MUST NEVER synthesize `"revoked"` deltas for parent-only/write/Tier-2B grants!
    let (sub_shared_filtered, _, _) = dedup.filter_envelope_scoped_with_grant_visibility(
        Some(&shared_key),
        RecallEnvelopeData {
            active_grants: loaded_sub.active,
            ..RecallEnvelopeData::default()
        },
        &seqs,
        &loaded_all.inactive,
        RecallGrantsVisibility::SubagentReadOnlyOnly,
    );
    assert!(
        sub_shared_filtered
            .active_grants
            .iter()
            .all(is_grant_item_visible_to_subagent),
        "subagent dedup filter must never leak parent/write/Tier-2B synthetic deltas: {:?}",
        sub_shared_filtered.active_grants
    );
    assert!(
        !sub_shared_filtered
            .active_grants
            .iter()
            .any(|g| g.grant_id == grant_c.grant_id
                || g.grant_id == grant_w.grant_id
                || g.grant_id == grant_2b.grant_id)
    );
}

// ============================================================================
// V4: Live PID-1 Orphan Re-Auth, Anti-Laundering, CLI Lockout & Negative Matrix
// ============================================================================

#[test]
#[allow(clippy::cognitive_complexity)]
fn adr0027_v4_live_pid1_orphan_reauth_anti_laundering_and_cli_lockout() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("v4-orphan");
    let base = ws.parent().expect("base dir").to_path_buf();
    let events_db = cortex_home.join("events.sqlite");

    let ext_dir = home.join("ext_ref");
    fs::create_dir_all(&ext_dir).unwrap();
    let ref_file = ext_dir.join("notes.txt");
    fs::write(&ref_file, "external reference notes\n").unwrap();

    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
    seal_strict_external_policy_v1_3(&ws);
    let _head = git_init_and_commit(&ws);

    // Secondary workspace for cross-workspace isolation check.
    let ws_other = base.join("repo_other");
    fs::create_dir_all(ws_other.join(".github/workflows")).unwrap();
    fs::write(ws_other.join(".github/workflows/ci.yml"), "name: other\n").unwrap();
    seal_strict_external_policy_v1_3(&ws_other);
    let _head_other = git_init_and_commit(&ws_other);

    let ws_ns = resolve_workspace_namespace(&ws, None);
    let ns_other = resolve_workspace_namespace(&ws_other, None);
    assert_ne!(ws_ns, ns_other);

    let now = current_unix_secs();

    // Mint Tier-2A FsRead WITH `allow_subagents: true` (to prove UnverifiedOrphan is STILL denied
    // before reauth!) and Tier-2A FsWrite on `.github/workflows/ci.yml` for `ws_ns`, plus a write
    // grant on `ws_other` for `ns_other`.
    let grant_ro_sub = mint_policy_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        &ref_file.to_string_lossy(),
        GrantCapability::FsRead,
        GrantDuration::Ttl { ttl_secs: 3600 },
        "Subagent-eligible external read",
        Some(now + 3600),
        now,
        true,
    );
    let _grant_write = mint_policy_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/ci.yml",
        GrantCapability::FsWrite,
        GrantDuration::Ttl { ttl_secs: 3600 },
        "Parent workflow write",
        Some(now + 3600),
        now,
        false,
    );
    let _grant_other_write = mint_policy_path_grant(
        &grants_dir,
        Some(&events_db),
        &ws_other,
        &home,
        &cortex_home,
        ".github/workflows/ci.yml",
        GrantCapability::FsWrite,
        GrantDuration::Ttl { ttl_secs: 3600 },
        "Other workspace workflow write",
        Some(now + 3600),
        now,
        false,
    );

    // Declare `orphan` AFTER `_guard` so `orphan.drop()` stops the helper BEFORE `_guard.drop()`
    // removes `base`!
    let ctrl_dir = base.join("orphan_ctrl");
    let mut orphan = DetachedOrphanHelper::spawn(&ctrl_dir, &home, &cortex_home);

    let ws_str = ws.to_string_lossy().into_owned();
    let ws_other_str = ws_other.to_string_lossy().into_owned();
    let ref_file_str = ref_file.to_string_lossy().into_owned();

    // 1. BEFORE REAUTH: UnverifiedOrphan MUST be DENIED on Tier-2A FsRead EVEN with `allow_subagents: true`!
    let pre_ro_res = orphan.run_cortex(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_str,
            "toolCall": { "name": "read_file", "args": { "Path": ref_file_str } }
        })),
    );
    assert_eq!(pre_ro_res.code, i32::from(EXIT_OK));
    let pre_ro_val: Value = serde_json::from_str(&pre_ro_res.stdout).expect("pre_ro JSON");
    assert_eq!(
        pre_ro_val["decision"], "deny",
        "UnverifiedOrphan must NEVER be eligible for allow_subagents grants: {pre_ro_val}"
    );
    assert!(
        pre_ro_val["reason"]
            .as_str()
            .unwrap_or("")
            .contains("SelfCorroborationForbidden"),
        "expected SelfCorroborationForbidden before reauth: {pre_ro_val}"
    );

    // 2. Verify live `cortex_sys::proc::read_proc_info(orphan.pid)` yields `start_time_token.is_some()`
    //    and exact `canonical_exe_path`, then mint `ReauthSessionAttestation` for `ws_ns`.
    let orphan_proc = read_proc_info(orphan.pid).expect("read_proc_info on live orphan");
    assert_eq!(orphan_proc.pid, orphan.pid);
    assert_eq!(orphan_proc.uid, current_euid());
    assert!(
        orphan_proc.start_time_token.is_some(),
        "live orphan must expose kernel start_time_token: {orphan_proc:?}"
    );
    let raw_exe = orphan_proc
        .exe_path
        .as_deref()
        .expect("live orphan must expose exe_path");
    let expected_canon_exe = fs::canonicalize(raw_exe)
        .expect("canonicalize orphan exe_path")
        .to_string_lossy()
        .into_owned();
    let (start_time_token, canonical_exe_path) =
        validate_reauth_target_proc(&orphan_proc, current_euid(), std::process::id())
            .expect("validate_reauth_target_proc on live orphan");
    assert_eq!(Some(start_time_token), orphan_proc.start_time_token);
    assert_eq!(canonical_exe_path, expected_canon_exe);

    let orphan_ancestry = inspect_peer_process_ancestry(orphan.pid);
    assert!(
        matches!(orphan_ancestry.verdict, PeerTraceInspection::Unverified(_)),
        "detached PID-1 orphan must classify as Unverified before reauth: {orphan_ancestry:?}"
    );
    assert!(
        orphan_ancestry.all_hops_env_clean,
        "clean detached orphan must have all_hops_env_clean=true: {orphan_ancestry:?}"
    );
    assert_eq!(
        orphan_ancestry
            .orphan_reauth_candidate
            .as_ref()
            .map(|p| p.pid),
        Some(orphan.pid)
    );

    let att = mint_reauth_session_in_store(
        &grants_dir,
        &events_db,
        &ws_ns,
        &orphan_proc,
        &canonical_exe_path,
        start_time_token,
        REAUTH_TTL_DEFAULT_SECS,
        now,
    )
    .expect("mint ReauthSessionAttestation for live orphan");
    assert_eq!(att.pid, orphan.pid);
    assert_eq!(att.start_time_token, start_time_token);
    assert_eq!(att.uid, current_euid());
    assert_eq!(att.canonical_exe_path, canonical_exe_path);
    assert_eq!(att.workspace_ns, ws_ns);

    // 3. AFTER REAUTH: orphan's `PreToolUse` on Tier-2A FsRead AND FsWrite (`.github/workflows/ci.yml`)
    //    are ALLOWED, AND `hook-agy stop` with write receipt is ALLOWED strictly for `ws_ns`!
    let post_ro_res = orphan.run_cortex(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_str,
            "toolCall": { "name": "read_file", "args": { "Path": ref_file_str } }
        })),
    );
    assert_eq!(post_ro_res.code, i32::from(EXIT_OK));
    let post_ro_val: Value = serde_json::from_str(&post_ro_res.stdout).expect("post_ro JSON");
    assert_eq!(
        post_ro_val["decision"], "allow",
        "re-authenticated orphan FsRead must allow: {post_ro_val}"
    );

    let post_wr_res = orphan.run_cortex(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_str,
            "toolCall": {
                "name": "write_file",
                "args": { "Path": ".github/workflows/ci.yml", "Content": "name: ci-reauthed\n" }
            }
        })),
    );
    assert_eq!(post_wr_res.code, i32::from(EXIT_OK));
    let post_wr_val: Value = serde_json::from_str(&post_wr_res.stdout).expect("post_wr JSON");
    assert_eq!(
        post_wr_val["decision"], "allow",
        "re-authenticated orphan FsWrite must allow: {post_wr_val}"
    );

    // Persist the modified workflow and verify `hook-agy stop` accepts the write receipt for the
    // re-authenticated orphan parent in `ws_ns`.
    fs::write(ws.join(".github/workflows/ci.yml"), "name: ci-reauthed\n").unwrap();
    let stop_reauthed_res = orphan.run_cortex(
        &["hook-agy", "stop"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_str,
            "terminationReason": "NO_TOOL_CALL"
        })),
    );
    assert_eq!(stop_reauthed_res.code, i32::from(EXIT_OK));
    let stop_reauthed_val: Value =
        serde_json::from_str(&stop_reauthed_res.stdout).expect("stop_reauthed JSON");
    assert_eq!(
        stop_reauthed_val["decision"], "stop",
        "re-authenticated orphan hook-agy stop with write receipt must allow: {stop_reauthed_val}"
    );

    // Confirm audit_ledger recorded `reauthenticated_orphan_parent` attribution for `grant_ro_sub`.
    let ledger = AuditLedgerStore::open(&events_db).expect("open audit_ledger");
    let entries = ledger.list_entries(200).expect("list audit entries");
    assert!(
        entries.iter().any(|entry| {
            entry.target_uid.as_deref() == Some(grant_ro_sub.grant_id.as_str())
                && entry.action == "GRANT_USED"
                && serde_json::from_str::<Value>(&entry.detail_json).is_ok_and(|d| {
                    d["caller_identity"].as_str() == Some("reauthenticated_orphan_parent")
                        && d["reauth_attestation_id"].as_str() == Some(att.attestation_id.as_str())
                })
        }),
        "audit_ledger must attribute grant use to reauthenticated_orphan_parent"
    );

    // 4. ANTI-LAUNDERING:
    //    (a) Tainted child spawned by attested orphan with `CORTEX_ORIGIN_TRACE_ID=trace-child-launder`
    //    (b) Env-scrubbed grandchild spawned by that tainted child (scrubbing `CORTEX_ORIGIN_TRACE_ID`)
    //    BOTH MUST be DENIED on parent write grant (`QuarantinedSubagent` ALWAYS beats attested root)!
    let write_payload = json!({
        "cwd": ws_str,
        "toolCall": {
            "name": "write_file",
            "args": { "Path": ".github/workflows/ci.yml", "Content": "name: laundered\n" }
        }
    });
    let tainted_child_res = orphan.run_cortex(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[("CORTEX_ORIGIN_TRACE_ID", "trace-child-launder")],
        Some(&write_payload),
    );
    assert_eq!(tainted_child_res.code, i32::from(EXIT_OK));
    let tainted_child_val: Value =
        serde_json::from_str(&tainted_child_res.stdout).expect("tainted child JSON");
    assert_eq!(
        tainted_child_val["decision"], "deny",
        "tainted child of attested orphan must deny parent write grant: {tainted_child_val}"
    );
    assert!(
        tainted_child_val["reason"]
            .as_str()
            .unwrap_or("")
            .contains("SelfCorroborationForbidden")
    );

    let scrubbed_grandchild_res = orphan.run_tainted_grandchild(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        "trace-child-launder",
        Some(&write_payload),
    );
    assert_eq!(scrubbed_grandchild_res.code, i32::from(EXIT_OK));
    let scrubbed_grandchild_val: Value =
        serde_json::from_str(&scrubbed_grandchild_res.stdout).expect("scrubbed grandchild JSON");
    assert_eq!(
        scrubbed_grandchild_val["decision"], "deny",
        "env-scrubbed grandchild of tainted child under attested orphan must deny: {scrubbed_grandchild_val}"
    );
    assert!(
        scrubbed_grandchild_val["reason"]
            .as_str()
            .unwrap_or("")
            .contains("SelfCorroborationForbidden")
    );

    // Grandchild MUST also be denied on `hook-agy stop` despite parent's write receipt!
    let stop_grandchild_res = orphan.run_tainted_grandchild(
        &["hook-agy", "stop"],
        &ws,
        &home,
        &cortex_home,
        "trace-child-launder",
        Some(&json!({
            "cwd": ws_str,
            "terminationReason": "NO_TOOL_CALL"
        })),
    );
    assert_eq!(stop_grandchild_res.code, i32::from(EXIT_OK));
    let stop_grandchild_val: Value =
        serde_json::from_str(&stop_grandchild_res.stdout).expect("stop grandchild JSON");
    assert_eq!(
        stop_grandchild_val["decision"], "continue",
        "env-scrubbed grandchild must deny hook-agy stop: {stop_grandchild_val}"
    );

    // 5. HUMAN GOVERNANCE CLI LOCKOUT: attested orphan invoking `grant reauth-session`, `approve`,
    //    or `policy` MUST exit `78` (`SelfCorroborationForbidden`)!
    let orphan_pid_str = orphan.pid.to_string();
    let lockout_cmds: [&[&str]; 3] = [
        &[
            "grant",
            "reauth-session",
            "--pid",
            &orphan_pid_str,
            "--workspace",
            &ws_str,
        ],
        &["approve", "MUT-00000001", "--workspace", &ws_str],
        &["policy", "show", "--workspace", &ws_str],
    ];
    for cmd_args in lockout_cmds {
        let res = orphan.run_cortex(cmd_args, &ws, &home, &cortex_home, &[], None);
        assert_eq!(
            res.code,
            i32::from(POLICY_TAMPER_DETECTED),
            "attested orphan invoking `cortex {}` must exit 78: stdout={}, stderr={}",
            cmd_args.join(" "),
            res.stdout,
            res.stderr
        );
        assert!(
            res.stderr.contains("SelfCorroborationForbidden"),
            "expected SelfCorroborationForbidden on stderr for `cortex {}`, got: {}",
            cmd_args.join(" "),
            res.stderr
        );
    }

    // 6. NEGATIVE MATRIX (all fail closed to `UnverifiedOrphan`):
    //    (a) Wrong workspace (`ws_other`): attested orphan for `ws_ns` is DENIED on `ws_other`!
    let other_ws_res = orphan.run_cortex(
        &["hook-agy", "pre-tool-use"],
        &ws_other,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_other_str,
            "toolCall": {
                "name": "write_file",
                "args": { "Path": ".github/workflows/ci.yml", "Content": "name: cross-ws\n" }
            }
        })),
    );
    assert_eq!(other_ws_res.code, i32::from(EXIT_OK));
    let other_ws_val: Value = serde_json::from_str(&other_ws_res.stdout).expect("other_ws JSON");
    assert_eq!(
        other_ws_val["decision"], "deny",
        "reauth attestation for ws_ns must NEVER authorize ws_other: {other_ws_val}"
    );
    assert!(matches!(
        classify_ancestry_for_grant_use(&orphan_ancestry, Some(&grants_dir), &ns_other, now + 5),
        GrantCallerIdentity::UnverifiedOrphan { .. }
    ));

    //    (b) PID reuse (`start_time_token + 1`):
    let mut reused_ancestry = orphan_ancestry.clone();
    if let Some(ref mut cand) = reused_ancestry.orphan_reauth_candidate {
        cand.start_time_token = Some(start_time_token.saturating_add(1));
    }
    assert!(matches!(
        classify_ancestry_for_grant_use(&reused_ancestry, Some(&grants_dir), &ws_ns, now + 5),
        GrantCallerIdentity::UnverifiedOrphan { .. }
    ));
    let mut reused_proc = orphan_proc.clone();
    reused_proc.start_time_token = Some(start_time_token.saturating_add(1));
    assert!(
        find_matching_reauth_attestation(&grants_dir, &ws_ns, &reused_proc, now + 5)
            .expect("query reused pid")
            .is_none()
    );

    //    (c) Clock rollback (`> 5s`):
    assert!(matches!(
        classify_ancestry_for_grant_use(
            &orphan_ancestry,
            Some(&grants_dir),
            &ws_ns,
            att.created_at_unix
                .saturating_sub(CLOCK_ROLLBACK_TOLERANCE_SECS),
        ),
        GrantCallerIdentity::ReauthenticatedOrphanParent { .. }
    ));
    assert!(matches!(
        classify_ancestry_for_grant_use(
            &orphan_ancestry,
            Some(&grants_dir),
            &ws_ns,
            att.created_at_unix
                .saturating_sub(CLOCK_ROLLBACK_TOLERANCE_SECS + 1),
        ),
        GrantCallerIdentity::UnverifiedOrphan { .. }
    ));

    //    (d) TTL expiry:
    assert!(matches!(
        classify_ancestry_for_grant_use(
            &orphan_ancestry,
            Some(&grants_dir),
            &ws_ns,
            att.expires_at_unix,
        ),
        GrantCallerIdentity::ReauthenticatedOrphanParent { .. }
    ));
    assert!(matches!(
        classify_ancestry_for_grant_use(
            &orphan_ancestry,
            Some(&grants_dir),
            &ws_ns,
            att.expires_at_unix + 1,
        ),
        GrantCallerIdentity::UnverifiedOrphan { .. }
    ));

    //    (e) `reauth_epoch.lock` mismatch / rollback:
    let sessions_file = grants_dir.join(REAUTH_SESSIONS_FILENAME);
    let epoch_file = grants_dir.join(REAUTH_EPOCH_FILENAME);
    let gen1_sessions = fs::read(&sessions_file).expect("read gen1 reauth_sessions.json");
    let _att_gen2 = mint_reauth_session_in_store(
        &grants_dir,
        &events_db,
        &ws_ns,
        &orphan_proc,
        &canonical_exe_path,
        start_time_token,
        REAUTH_TTL_DEFAULT_SECS,
        now + 1,
    )
    .expect("refresh reauth session to gen=2");
    let gen2_sessions = fs::read(&sessions_file).expect("read gen2 reauth_sessions.json");
    let gen2_epoch = fs::read(&epoch_file).expect("read gen2 reauth_epoch.lock");

    // Roll back `reauth_sessions.json` to gen=1 while `reauth_epoch.lock` stays at gen=2.
    fs::write(&sessions_file, &gen1_sessions).unwrap();
    fs::set_permissions(&sessions_file, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        load_verified_reauth_sessions(&grants_dir),
        Err(GrantStoreError::RollbackDetected(_))
    ));
    assert!(matches!(
        classify_ancestry_for_grant_use(&orphan_ancestry, Some(&grants_dir), &ws_ns, now + 5),
        GrantCallerIdentity::UnverifiedOrphan { .. }
    ));
    let rollback_live_res = orphan.run_cortex(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_str,
            "toolCall": { "name": "read_file", "args": { "Path": ref_file_str } }
        })),
    );
    let rollback_live_val: Value =
        serde_json::from_str(&rollback_live_res.stdout).expect("rollback live JSON");
    assert_eq!(
        rollback_live_val["decision"], "deny",
        "reauth_epoch.lock rollback must fail closed for live orphan: {rollback_live_val}"
    );

    // Restore gen=2 and test deleting `reauth_epoch.lock` -> fails closed (`RollbackDetected`).
    fs::write(&sessions_file, &gen2_sessions).unwrap();
    fs::set_permissions(&sessions_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&epoch_file).unwrap();
    assert!(matches!(
        load_verified_reauth_sessions(&grants_dir),
        Err(GrantStoreError::RollbackDetected(_))
    ));
    assert!(matches!(
        classify_ancestry_for_grant_use(&orphan_ancestry, Some(&grants_dir), &ws_ns, now + 5),
        GrantCallerIdentity::UnverifiedOrphan { .. }
    ));
    fs::write(&epoch_file, &gen2_epoch).unwrap();
    fs::set_permissions(&epoch_file, fs::Permissions::from_mode(0o600)).unwrap();

    //    (f) `revoke_grants_and_reauth_in_store(..., all = true)` revokes reauth EVEN WITH 0 ACTIVE GRANTS!
    let zero_cortex_home = base.join("zero_grants_cortex");
    let zero_grants_dir = zero_cortex_home.join("grants");
    let zero_events_db = zero_cortex_home.join("events.sqlite");
    fs::create_dir_all(&zero_cortex_home).unwrap();
    fs::set_permissions(&zero_cortex_home, fs::Permissions::from_mode(0o700)).unwrap();

    let att_zero = mint_reauth_session_in_store(
        &zero_grants_dir,
        &zero_events_db,
        &ws_ns,
        &orphan_proc,
        &canonical_exe_path,
        start_time_token,
        REAUTH_TTL_DEFAULT_SECS,
        now,
    )
    .expect("mint reauth in 0-grant store");
    assert!(matches!(
        classify_ancestry_for_grant_use(&orphan_ancestry, Some(&zero_grants_dir), &ws_ns, now + 2),
        GrantCallerIdentity::ReauthenticatedOrphanParent { .. }
    ));
    let (revoked_zero_grants, revoked_zero_reauth) = revoke_grants_and_reauth_in_store(
        &zero_grants_dir,
        Some(&zero_events_db),
        &ws_ns,
        None,
        true,
        "human_tty_pin",
        now + 10,
    )
    .expect("revoke_grants_and_reauth_in_store with 0 active grants");
    assert!(revoked_zero_grants.is_empty());
    assert_eq!(revoked_zero_reauth, vec![att_zero.attestation_id]);
    assert!(matches!(
        classify_ancestry_for_grant_use(&orphan_ancestry, Some(&zero_grants_dir), &ws_ns, now + 11),
        GrantCallerIdentity::UnverifiedOrphan { .. }
    ));

    // Also revoke all on primary store -> live orphan immediately loses grant access again!
    let (revoked_grants, revoked_reauth) = revoke_grants_and_reauth_in_store(
        &grants_dir,
        Some(&events_db),
        &ws_ns,
        None,
        true,
        "human_tty_pin",
        now + 15,
    )
    .expect("revoke all on primary store");
    assert!(!revoked_grants.is_empty());
    assert!(!revoked_reauth.is_empty());

    let post_revoke_res = orphan.run_cortex(
        &["hook-agy", "pre-tool-use"],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "cwd": ws_str,
            "toolCall": { "name": "read_file", "args": { "Path": ref_file_str } }
        })),
    );
    let post_revoke_val: Value =
        serde_json::from_str(&post_revoke_res.stdout).expect("post_revoke JSON");
    assert_eq!(
        post_revoke_val["decision"], "deny",
        "orphan must fail closed after revoke_grants_and_reauth_in_store(all=true): {post_revoke_val}"
    );

    let final_report = AuditLedgerStore::open(&events_db)
        .expect("reopen events.sqlite")
        .verify_chain()
        .expect("verify final audit chain");
    assert!(
        final_report.ok,
        "events.sqlite audit_ledger chain must stay intact: {final_report:?}"
    );
}

// ============================================================================
// V5: CLI Shell Policy (`grant reauth-session` / `--allow-subagents`) & Refusal
// ============================================================================

#[test]
fn adr0027_v5_cli_policy_and_reauth_subagent_refusal() {
    let (_guard, home, cortex_home, _grants_dir, ws) = fresh_env("v5-cli-policy");
    fs::write(ws.join("README.md"), "# V5\n").unwrap();
    let _head = git_init_and_commit(&ws);

    // 1. Agent shell bypass classifier (backed by `classify_cortex_cli_tokens`) MUST classify
    //    `grant reauth-session` and `--allow-subagents` on `grant approve`/`add` as `MutatingForbidden`!
    for forbidden_cmd in [
        "cortex grant reauth-session --pid 1234",
        "cortex grant reauth-session --pid 1234 --ttl 2h",
        "cortex grant reauth-session --revoke REAUTH-12345678",
        "cortex grant reauth-session --revoke-all",
        "cortex grant approve GRQ-12345678 --once --allow-subagents",
        "cortex grant add --path ~/docs/spec.md --mode read --ttl 1h --allow-subagents",
        "bash -c 'cortex grant reauth-session --pid 1234'",
        "env cortex grant approve GRQ-12345678 --ttl 1h --allow-subagents",
        "python3 -c \"import subprocess; subprocess.run(['cortex', 'grant', 'reauth-session', '--pid', '1234'])\"",
    ] {
        let hit = detect_forbidden_governance_shell_bypass(forbidden_cmd);
        assert!(
            hit.as_deref().is_some_and(
                |msg| msg.contains("POLICY_TAMPER_DETECTED") && msg.contains("cortex grant")
            ),
            "expected MutatingForbidden governance bypass hit for `{forbidden_cmd}`, got {hit:?}"
        );

        let dec = evaluate_pre_tool_use_payload(
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": forbidden_cmd } }
            }),
            None,
            Some(&home),
        );
        assert_eq!(
            dec.decision, "deny",
            "PreToolUse must deny `{forbidden_cmd}`: {dec:?}"
        );
        assert!(
            dec.reason
                .as_deref()
                .unwrap_or("")
                .contains("POLICY_TAMPER_DETECTED"),
            "PreToolUse denial for `{forbidden_cmd}` must include POLICY_TAMPER_DETECTED: {dec:?}"
        );
    }

    // Positive control: read-only safe `cortex` subcommands stay allowed.
    assert!(detect_forbidden_governance_shell_bypass("cortex status").is_none());
    assert!(detect_forbidden_governance_shell_bypass("cortex doctor --json").is_none());

    // 2. Live `cortex grant reauth-session` invoked by a subagent (`CORTEX_ORIGIN_TRACE_ID`) MUST
    //    exit `78` (`SelfCorroborationForbidden`)!
    let subagent_reauth = run_cortex_cli(
        &[
            "grant",
            "reauth-session",
            "--pid",
            "1234",
            "--workspace",
            &ws.to_string_lossy(),
        ],
        &ws,
        &home,
        &cortex_home,
        &[("CORTEX_ORIGIN_TRACE_ID", "trace-subagent-v5")],
        None,
    );
    assert_eq!(
        subagent_reauth.status.code(),
        Some(i32::from(POLICY_TAMPER_DETECTED)),
        "subagent invoking `cortex grant reauth-session` must exit 78: stderr={}",
        String::from_utf8_lossy(&subagent_reauth.stderr)
    );
    assert!(
        String::from_utf8_lossy(&subagent_reauth.stderr).contains("SelfCorroborationForbidden"),
        "expected SelfCorroborationForbidden on stderr: {}",
        String::from_utf8_lossy(&subagent_reauth.stderr)
    );
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn adr_20261222_29eb87_detached_orphan_mcp_stdio_offline_monotonic_and_tier_c_gate() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("v6-mcp-orphan-tierc");
    let ext_dir = home.join("ext_ref");
    fs::create_dir_all(&ext_dir).unwrap();
    let ref_file = ext_dir.join("notes.txt");
    fs::write(&ref_file, "external reference notes\n").unwrap();

    let wf_dir = ws.join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    let wf_file = wf_dir.join("ci.yml");
    fs::write(&wf_file, "name: ci\n").unwrap();
    let mut c = cortex_core::build_constitution_from_template(
        cortex_core::PolicyTemplateKind::Balanced,
        Some("mcp-orphan"),
    );
    c.axioms[0].statement = "Always bind SQL query parameters on workflow boundaries.".to_string();
    c.write_to_workspace_nofollow(&ws).unwrap();
    seal_strict_external_policy_v1_3(&ws);
    let _head = git_init_and_commit(&ws);

    let now = current_unix_secs();
    let sub_ro_grant = mint_policy_path_grant(
        &grants_dir,
        None,
        &ws,
        &home,
        &cortex_home,
        &ref_file.to_string_lossy(),
        GrantCapability::FsRead,
        GrantDuration::Ttl { ttl_secs: 3600 },
        "Seeded allow_subagents read grant for offline monotonic check",
        Some(now + 3600),
        now,
        true,
    );

    let missing_sock = cortex_home.join("missing-daemon.sock");
    let ws_str = ws.to_string_lossy().into_owned();
    let sock_str = missing_sock.to_string_lossy().into_owned();

    let ctrl_dir = cortex_home.join("orphan-ctrl-mcp");
    let mut orphan = DetachedOrphanHelper::spawn(&ctrl_dir, &home, &cortex_home);

    // 0. Live OS `validate_hello_frame_with_peer` on the real detached PID-1 orphan classifies
    //    it as `CleanEnvOrphan { root_candidate.pid == orphan.pid }` for both `None` and spoofed
    //    `HelloFrame.origin_trace_id`, and unconditionally downgrades reserved prefixes to `Unverified`.
    let token_path = cortex_home.join("ws_cap_orphan_hello.token");
    let ws_cap_token = ensure_ws_cap_token_at_path(&token_path).expect("ws_cap token");
    let engine = Arc::new(CortexEngine::open_in_memory().expect("in-memory engine"));
    let backend = Arc::new(
        CortexCoreBackend::new(engine)
            .with_home_dir(&home)
            .with_cortex_home(&cortex_home),
    );
    let active_model_id = backend.active_model_id().to_string();
    let ws_canon = fs::canonicalize(&ws).unwrap();
    let ws_clone = ws_canon.clone();
    let tok_clone = token_path.clone();
    let hello_state = DaemonState::new(
        DaemonConfig {
            socket_path: missing_sock.clone(),
            expected_version: PROTOCOL_VERSION.to_string(),
            expected_build_hash: compute_binary_build_hash().to_string(),
            ..DaemonConfig::default()
        },
        backend,
        Arc::new(move |_: &Path| Ok((ws_clone.clone(), tok_clone.clone()))),
    );
    let hop1_creds = cortex_cli::ipc::peer_process::PeerCredentials {
        uid: cortex_cli::ipc::current_euid(),
        pid: Some(orphan.pid),
    };
    let live_child_pid = orphan.spawn_live_child(&ws, &home, &cortex_home);
    let orphan_creds = cortex_cli::ipc::peer_process::PeerCredentials {
        uid: cortex_cli::ipc::current_euid(),
        pid: Some(live_child_pid),
    };
    let mk_hello = |trace: Option<&str>| HelloFrame {
        version: PROTOCOL_VERSION.to_string(),
        build_hash: compute_binary_build_hash().to_string(),
        schema_version: SCHEMA_VERSION.to_string(),
        model_id: active_model_id.clone(),
        canonical_workspace_root: ws_canon.to_string_lossy().into_owned(),
        ws_cap_token: ws_cap_token.clone(),
        egress_mode: Some("cloud_llm".to_string()),
        origin_trace_id: trace.map(ToOwned::to_owned),
    };
    // Direct hop-1 reparented peer (`orphan.pid` with `ppid == 1`) fails closed to `Unverified`.
    let hop1_sess = cortex_cli::serve::lifecycle::validate_hello_frame_with_peer(
        &mk_hello(None),
        &hello_state,
        Some(hop1_creds),
    )
    .expect("hop-1 orphan HELLO");
    assert!(
        matches!(
            hop1_sess.peer_tier,
            cortex_cli::ipc::peer_process::PeerAncestryTier::Unverified { .. }
        ),
        "hop-1 reparented peer must fail closed to Unverified, got {:?}",
        hop1_sess.peer_tier
    );

    // Child spawned by the detached PID-1 root (`live_child_pid` -> `orphan.pid` -> PID 1)
    // classifies as `CleanEnvOrphan { root_candidate.pid == orphan.pid }`!
    let live_orphan_sess = cortex_cli::serve::lifecycle::validate_hello_frame_with_peer(
        &mk_hello(None),
        &hello_state,
        Some(orphan_creds),
    )
    .expect("live orphan HELLO");
    assert!(
        matches!(
            &live_orphan_sess.peer_tier,
            cortex_cli::ipc::peer_process::PeerAncestryTier::CleanEnvOrphan { root_candidate }
                if root_candidate.pid == orphan.pid
        ),
        "live detached orphan child PID must classify as CleanEnvOrphan(orphan.pid), got {:?}",
        live_orphan_sess.peer_tier
    );
    assert!(!live_orphan_sess.allows_tier_a_human_admin());
    assert!(live_orphan_sess.allows_tier_c_provisional_input());

    let spoof_hello_sess = cortex_cli::serve::lifecycle::validate_hello_frame_with_peer(
        &mk_hello(Some("forged-sub")),
        &hello_state,
        Some(orphan_creds),
    )
    .expect("spoofed orphan HELLO");
    assert!(matches!(
        spoof_hello_sess.peer_tier,
        cortex_cli::ipc::peer_process::PeerAncestryTier::CleanEnvOrphan { .. }
    ));
    assert!(!spoof_hello_sess.allows_tier_c_provisional_input());

    let reserved_hello_sess = cortex_cli::serve::lifecycle::validate_hello_frame_with_peer(
        &mk_hello(Some("__reauth__:REAUTH-1")),
        &hello_state,
        Some(orphan_creds),
    )
    .expect("reserved orphan HELLO");
    assert!(matches!(
        reserved_hello_sess.peer_tier,
        cortex_cli::ipc::peer_process::PeerAncestryTier::Unverified { .. }
    ));

    // 1. Unattested detached PID-1 orphan calling offline `mcp-stdio` `recall_context`
    //    with spoofed `params._meta.origin_trace_id = "forged-sub"` MUST receive `0` active grants!
    let spoof_recall = orphan.run_cortex(
        &["mcp-stdio", "--workspace", &ws_str, "--socket", &sock_str],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "_meta": { "origin_trace_id": "forged-sub" },
                "name": "recall_context",
                "arguments": { "query": "SQL workflow parameters" }
            }
        })),
    );
    assert_eq!(
        spoof_recall.code, 0,
        "mcp-stdio offline recall exited non-zero: stderr={}",
        spoof_recall.stderr
    );
    let spoof_json: Value = serde_json::from_str(spoof_recall.stdout.trim())
        .expect("parse offline mcp-stdio recall JSON-RPC reply");
    assert_eq!(
        spoof_json["result"]["structuredContent"]["active_grants_count"], 0,
        "unattested CleanEnvOrphan spoofing _meta.origin_trace_id must receive 0 grants offline: {spoof_json}"
    );
    assert!(
        !spoof_recall.stdout.contains(&sub_ro_grant.grant_id)
            && !spoof_recall.stdout.contains("<active_grants>"),
        "unattested orphan leaked seeded allow_subagents grant: {}",
        spoof_recall.stdout
    );

    // 1b. Tainted subagent spoofing `_meta.origin_trace_id = "__reauth__:REAUTH-1"` on offline
    //     `mcp-stdio` `recall_context` MUST downgrade to `Unverified`/`None` (0 active grants)!
    let sub_res_recall = orphan.run_tainted_grandchild(
        &["mcp-stdio", "--workspace", &ws_str, "--socket", &sock_str],
        &ws,
        &home,
        &cortex_home,
        "orch-sub-reserved-spoof",
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "_meta": { "origin_trace_id": "__reauth__:REAUTH-1" },
                "name": "recall_context",
                "arguments": { "query": "SQL workflow parameters" }
            }
        })),
    );
    assert_eq!(
        sub_res_recall.code, 0,
        "tainted mcp-stdio offline recall exited non-zero: stderr={}",
        sub_res_recall.stderr
    );
    let sub_res_json: Value = serde_json::from_str(sub_res_recall.stdout.trim())
        .expect("parse tainted reserved-prefix recall JSON-RPC reply");
    assert_eq!(
        sub_res_json["result"]["structuredContent"]["active_grants_count"], 0,
        "tainted subagent spoofing reserved _meta prefix must receive 0 grants offline: {sub_res_json}"
    );
    assert!(
        !sub_res_recall.stdout.contains(&sub_ro_grant.grant_id),
        "tainted subagent spoofing reserved prefix leaked seeded grant: {}",
        sub_res_recall.stdout
    );

    // 2. CleanEnvOrphan calling `cortex_request_access` offline via `mcp-stdio` SUCCEEDS, and
    //    calling `cortex_teach_rule` passes the Tier-C process gate (not `-32001`).
    let orphan_req = orphan.run_cortex(
        &["mcp-stdio", "--workspace", &ws_str, "--socket", &sock_str],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "cortex_request_access",
                "arguments": {
                    "target": ".github/workflows/ci.yml",
                    "capability": "write",
                    "reason": "Update CI workflow from detached harness"
                }
            }
        })),
    );
    assert_eq!(
        orphan_req.code, 0,
        "mcp-stdio cortex_request_access exited non-zero: stderr={}",
        orphan_req.stderr
    );
    let req_json: Value = serde_json::from_str(orphan_req.stdout.trim())
        .expect("parse offline mcp-stdio request_access JSON-RPC reply");
    assert!(
        req_json.get("error").is_none(),
        "CleanEnvOrphan must succeed on Tier-C cortex_request_access via mcp-stdio: {req_json}"
    );

    let orphan_teach = orphan.run_cortex(
        &["mcp-stdio", "--workspace", &ws_str, "--socket", &sock_str],
        &ws,
        &home,
        &cortex_home,
        &[],
        Some(&json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "cortex_teach_rule",
                "arguments": {
                    "title": "Detached orphan rule",
                    "body": "Must pass Tier-C process gate on CleanEnvOrphan."
                }
            }
        })),
    );
    let teach_json: Value = serde_json::from_str(orphan_teach.stdout.trim())
        .expect("parse offline mcp-stdio teach_rule JSON-RPC reply");
    assert_ne!(
        teach_json["error"]["code"], -32001,
        "CleanEnvOrphan must NOT be rejected with PermissionDenied (-32001) on cortex_teach_rule: {teach_json}"
    );

    // 3. Passing `_meta.origin_trace_id` or tainted `CORTEX_ORIGIN_TRACE_ID` MUST deny
    //    both `cortex_request_access` and `cortex_teach_rule` via `mcp-stdio` (`-32001`).
    for (tool, args) in [
        (
            "cortex_request_access",
            json!({
                "target": ".github/workflows/ci.yml",
                "capability": "write",
                "reason": "Subagent attempt"
            }),
        ),
        (
            "cortex_teach_rule",
            json!({
                "title": "Subagent rule",
                "body": "Must be denied for subagents."
            }),
        ),
    ] {
        let meta_res = orphan.run_cortex(
            &["mcp-stdio", "--workspace", &ws_str, "--socket", &sock_str],
            &ws,
            &home,
            &cortex_home,
            &[],
            Some(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "_meta": { "origin_trace_id": "sub-meta-client" },
                    "name": tool,
                    "arguments": args
                }
            })),
        );
        let meta_json: Value = serde_json::from_str(meta_res.stdout.trim())
            .expect("parse meta-tagged mcp-stdio JSON-RPC reply");
        assert_eq!(
            meta_json["error"]["code"], -32001,
            "_meta.origin_trace_id must receive PermissionDenied (-32001) on {tool}: {meta_json}"
        );

        let sub_res = orphan.run_tainted_grandchild(
            &["mcp-stdio", "--workspace", &ws_str, "--socket", &sock_str],
            &ws,
            &home,
            &cortex_home,
            "orch-subagent-mcp",
            Some(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            })),
        );
        let sub_json: Value = serde_json::from_str(sub_res.stdout.trim())
            .expect("parse tainted mcp-stdio JSON-RPC reply");
        assert_eq!(
            sub_json["error"]["code"], -32001,
            "tainted subagent must receive PermissionDenied (-32001) on {tool}: {sub_json}"
        );
    }
}
