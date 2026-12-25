//! `ADR-0025` End-to-End Integration & Verification Contract Suite:
//! 1. `cortex rules pack list` & `verify` (curated `--builtin` packs, invalid slugs, Clap conflicts,
//!    and raw-key v1.0 smuggling rejection -> `EXIT 78`).
//! 2. Multi-pack `install` (`_cortex/packs/<id>.receipt.json` + `_cortex/pack-receipt.json` +
//!    `_cortex/adr.lock` + `.cortex-pack/`), isolated custom dirs on unlocked workspaces vs
//!    locked custom-dir denial (`EXIT 78`), `policy_lock_reseal_required` & structured `next_steps`,
//!    and `--builtin` `/dev/tty` PIN gate when `_genesis/maintainers.toml` is active.
//! 3. Quarantined ADR stamping block (`adr stamp --staged` -> `EXIT 78`), `adr add` `pack:` prefix
//!    and unforced overwrite guards (`EXIT 78`), `adr update` pack skipping & explicit `--uid`
//!    guidance, and `upgrade` `preflight` / `catalog` user-data preservation.
//! 4. `cortex rules pack uninstall` (headless non-TTY -> `EXIT 78`, path-traversal -> `EXIT 78`,
//!    rollback of un-resealed install via `/dev/tty` PIN, pinned `rule_severities` refusal ->
//!    `EXIT 78`, receipt update/removal, and empty `_cortex/adr.lock` cleanup).
//! 5. `cortex rules pack sign` (`ssh-keygen` Ed25519 signing + verification for v1.0 & v1.1,
//!    invalid-pack pre-sign rejection, and revoked/unknown/wrong-key signer rejection).
//! 6. Unified omitted-severity SSOT parity (`rules lint` + `rules pack install`), duplicate
//!    `.cortex-pack` `pack_id` -> `EXIT 78` in `cortex critic`, and `StatelessZeroDb` runtime tiers.

#![forbid(unsafe_code)]

use clap::Parser;
use cortex_cli::cli::{Cli, RulesArgs, RulesSubcommand};
use cortex_cli::commands::rules_cmd::run_rules_cli;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use cortex_cli::runtime_init::CommandInitPolicy;
use cortex_cli::upgrade::catalog::{discover_user_data_paths, is_explicit_user_data_path};
use cortex_cli::upgrade::preflight::scan_pending_provisional_adrs_nofollow;
use cortex_core::critic::compute_cortex_pack_canonical_json_and_digest;
use cortex_core::extract_yaml_rule_severities_from_str;
use cortex_core::policy_ratchet::{
    PolicyControls, compute_policy_lock, write_policy_lock_nofollow,
};
use cortex_core::rule_packs::{PackInstallReceipt, get_builtin_rule_pack};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const PYTHON_DETACHED_DRIVER: &str = r#"
import os, subprocess, sys
pid = os.fork()
if pid == 0:
    os.setsid()
    os._exit(subprocess.call(sys.argv[1:]))
_, st = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(st))
"#;

const PYTHON_PTY_PIN_DRIVER: &str = r#"
import fcntl, os, pty, re, select, subprocess, sys, termios, threading, time
master, slave = pty.openpty()
def setup():
    os.setsid()
    fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
proc = subprocess.Popen(
    sys.argv[1:],
    stdin=slave,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    pass_fds=(slave,),
    preexec_fn=setup,
)
out_chunks, err_chunks = [], []
t_out = threading.Thread(target=lambda: out_chunks.append(proc.stdout.read()))
t_err = threading.Thread(target=lambda: err_chunks.append(proc.stderr.read()))
t_out.start()
t_err.start()
buf = b""
deadline = time.monotonic() + 20.0
while proc.poll() is None and time.monotonic() < deadline:
    r, _, _ = select.select([master], [], [], 0.05)
    if r:
        try:
            chunk = os.read(master, 4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        m = re.search(rb"Enter 4-digit PIN \[(\d{4})\]", buf)
        if m:
            os.write(master, m.group(1) + b"\n")
            buf = buf[m.end():]
rc = proc.wait(timeout=10)
os.close(slave)
os.close(master)
t_out.join()
t_err.join()
sys.stdout.buffer.write(b"".join(out_chunks))
sys.stderr.buffer.write(b"".join(err_chunks))
sys.exit(rc)
"#;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("cortex-adr0025-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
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

fn cortex_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cortex")
}

fn run_cortex(home: &Path, args: &[&str]) -> Output {
    Command::new(cortex_bin())
        .args(args)
        .env("CORTEX_HOME", home)
        .env("CORTEX_EMBEDDER", "deterministic")
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("spawn cortex binary")
}

fn run_cortex_detached(home: &Path, args: &[&str]) -> Output {
    Command::new("python3")
        .arg("-c")
        .arg(PYTHON_DETACHED_DRIVER)
        .arg(cortex_bin())
        .args(args)
        .env("CORTEX_HOME", home)
        .env("CORTEX_EMBEDDER", "deterministic")
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("spawn detached cortex binary")
}

fn run_cortex_with_tty_pin(home: &Path, args: &[&str]) -> Output {
    Command::new("python3")
        .arg("-c")
        .arg(PYTHON_PTY_PIN_DRIVER)
        .arg(cortex_bin())
        .args(args)
        .env("CORTEX_HOME", home)
        .env("CORTEX_EMBEDDER", "deterministic")
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .output()
        .expect("spawn PTY cortex binary")
}

fn git_init(ws: &Path) {
    fs::create_dir_all(ws).expect("mkdir ws");
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "adr0025@cortex.local"][..],
        &["config", "user.name", "Cortex Test"][..],
    ] {
        let status = Command::new("git")
            .current_dir(ws)
            .args(args)
            .status()
            .expect("git init/config");
        assert!(status.success(), "git {args:?} failed");
    }
}

fn parse_stdout_json(out: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|err| {
        panic!(
            "invalid JSON stdout ({err}): stdout=`{stdout}` stderr=`{}`",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn seal_workspace_policy_lock(ws: &Path, rule_severities: BTreeMap<String, String>) {
    let mut controls = PolicyControls::default();
    controls.required_axiom_ids.clear();
    controls.rule_severities = rule_severities;
    let lock = compute_policy_lock(ws, &controls, &[]).expect("compute policy lock");
    write_policy_lock_nofollow(ws, &lock).expect("write policy lock");
}

fn generate_ssh_keypair(dir: &Path, name: &str) -> (PathBuf, String) {
    let priv_key = dir.join(name);
    let status = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&priv_key)
        .status()
        .expect("ssh-keygen");
    assert!(status.success(), "ssh-keygen failed for {name}");
    let pub_key = fs::read_to_string(dir.join(format!("{name}.pub"))).expect("read .pub");
    (priv_key, pub_key.trim().to_string())
}

#[test]
fn adr0025_list_and_verify_builtins_and_v1_smuggling_rejection() {
    let tmp = TempDirGuard::new("list_verify");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    fs::create_dir_all(&ws).expect("mkdir ws");
    fs::create_dir_all(&home).expect("mkdir home");
    let ws_str = ws.to_str().expect("ws utf8");

    // 1. `rules pack list --json` returns all 4 curated built-ins and empty installed list.
    let list_out = run_cortex(
        &home,
        &["rules", "pack", "list", "--workspace", ws_str, "--json"],
    );
    assert_eq!(list_out.status.code(), Some(0));
    let list_json = parse_stdout_json(&list_out);
    assert_eq!(list_json["ok"], Value::Bool(true));
    let builtins = list_json["builtin"].as_array().expect("builtin array");
    let slugs: Vec<&str> = builtins
        .iter()
        .filter_map(|item| item["pack_id"].as_str())
        .collect();
    for expected in [
        "sql-injection-guard",
        "security-basics",
        "distributed-resilience",
        "finops-llm-guard",
    ] {
        assert!(
            slugs.contains(&expected),
            "missing built-in `{expected}` in {slugs:?}"
        );
    }
    assert_eq!(
        list_json["installed"].as_array().expect("installed").len(),
        0
    );

    // 2. Verify every curated built-in pack cleanly (`schema_version == "1.1"`).
    for slug in [
        "sql-injection-guard",
        "security-basics",
        "distributed-resilience",
        "finops-llm-guard",
    ] {
        let out = run_cortex(
            &home,
            &[
                "rules",
                "pack",
                "verify",
                "--builtin",
                slug,
                "--workspace",
                ws_str,
                "--json",
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(0),
            "builtin `{slug}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rep = parse_stdout_json(&out);
        assert_eq!(rep["ok"], Value::Bool(true));
        assert_eq!(rep["schema_version"], Value::String("1.1".to_string()));
        assert_eq!(rep["pack_id"], Value::String(slug.to_string()));
    }

    // 3. Invalid built-in slug & Clap mutual-exclusion conflicts fail closed before execution (EXIT 64).
    let bad_slug = run_cortex(&home, &["rules", "pack", "verify", "--builtin", "../evil"]);
    assert_eq!(
        bad_slug.status.code(),
        Some(CanonicalExitCode::ShallowRepoOrUsage as i32)
    );
    let unknown_slug = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "verify",
            "--builtin",
            "does-not-exist",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        unknown_slug.status.code(),
        Some(CanonicalExitCode::ShallowRepoOrUsage as i32)
    );
    let conflict_sig = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "verify",
            "--builtin",
            "sql-injection-guard",
            "--allow-unsigned",
        ],
    );
    assert_eq!(
        conflict_sig.status.code(),
        Some(CanonicalExitCode::ShallowRepoOrUsage as i32)
    );
    let conflict_pack_and_builtin = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "verify",
            "pack.yaml",
            "--builtin",
            "sql-injection-guard",
        ],
    );
    assert_eq!(
        conflict_pack_and_builtin.status.code(),
        Some(CanonicalExitCode::ShallowRepoOrUsage as i32)
    );

    // 4. Raw-key v1.0 smuggling (`tags: []` / `critic_packs: []` with `schema_version: "1.0"`) -> EXIT 78.
    for (name, extra_key) in [
        ("smuggle_tags.yaml", "tags: []\n"),
        ("smuggle_critic.yaml", "critic_packs: []\n"),
    ] {
        let pack_file = tmp.path().join(name);
        fs::write(
            &pack_file,
            format!(
                "schema_version: \"1.0\"\npack_id: smuggle-pack\nversion: \"1.0.0\"\n{extra_key}rules: []\nadrs: []\n"
            ),
        )
        .expect("write smuggled pack");
        let out = run_cortex(
            &home,
            &[
                "rules",
                "pack",
                "verify",
                pack_file.to_str().expect("pack path"),
                "--workspace",
                ws_str,
                "--allow-unsigned",
                "--json",
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(CanonicalExitCode::PolicyTamperDetected as i32),
            "raw-key v1.0 smuggling `{name}` must exit 78: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn adr0025_multi_pack_install_lock_adr_guards_and_upgrade_preservation() {
    let tmp = TempDirGuard::new("multi_install_guards");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    git_init(&ws);
    fs::create_dir_all(&home).expect("mkdir home");
    let ws_str = ws.to_str().expect("ws utf8");

    // 1. Install two curated built-in packs on unlocked workspace (`sql-injection-guard` + `finops-llm-guard`).
    let inst1 = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "sql-injection-guard",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        inst1.status.code(),
        Some(0),
        "install 1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inst1.stdout),
        String::from_utf8_lossy(&inst1.stderr)
    );
    let inst1_json = parse_stdout_json(&inst1);
    assert_eq!(
        inst1_json["policy_lock_reseal_required"],
        Value::Bool(false)
    );
    let next1: Vec<&str> = inst1_json["next_steps"]
        .as_array()
        .expect("next_steps")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        next1.iter().any(|s| s.contains("docs/adr/ADR-XXXX")),
        "expected promotion hint: {next1:?}"
    );
    assert!(
        next1.iter().any(|s| s.contains("git add")),
        "expected git commit hint: {next1:?}"
    );

    let inst2 = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "finops-llm-guard",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(inst2.status.code(), Some(0));

    let rec2: PackInstallReceipt = serde_json::from_str(
        &fs::read_to_string(ws.join("_cortex/packs/finops-llm-guard.receipt.json"))
            .expect("read rec2"),
    )
    .expect("parse rec2");
    assert_eq!(rec2.installed_critic_packs.len(), 1);
    let critic_rel = format!(
        ".cortex-pack/{}",
        rec2.installed_critic_packs[0].rel_filename
    );
    assert_eq!(critic_rel, ".cortex-pack/finops-llm.pack");

    assert!(
        ws.join("_cortex/packs/sql-injection-guard.receipt.json")
            .is_file()
    );
    assert!(
        ws.join("_cortex/packs/finops-llm-guard.receipt.json")
            .is_file()
    );
    assert!(ws.join("_cortex/pack-receipt.json").is_file());
    assert!(ws.join("_cortex/adr.lock").is_file());
    assert!(ws.join(&critic_rel).is_file());

    // `cortex adr audit --json` MUST pass cleanly after multi-pack install.
    let audit_out = run_cortex(&home, &["adr", "audit", "--workspace", ws_str, "--json"]);
    assert_eq!(audit_out.status.code(), Some(0));

    // `rules pack list --installed --json` reports both packs.
    let list_inst = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "list",
            "--installed",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(list_inst.status.code(), Some(0));
    let list_inst_json = parse_stdout_json(&list_inst);
    assert_eq!(
        list_inst_json["installed"]
            .as_array()
            .expect("installed")
            .len(),
        2
    );

    // 2. Isolated custom dirs on UNLOCKED workspace:
    //    - Packs bundling `.cortex-pack` cartridges (`security-basics`) fail closed (`EXIT 64`) without writing outside canonical dirs.
    //    - Rule/ADR-only packs (`sql-injection-guard`) install cleanly into custom dirs without touching `<ws>/_cortex/packs/`,
    //      `<ws>/_cortex/pack-receipt.json`, `<ws>/_cortex/adr.lock`, or sibling `pack-receipt.json`.
    let lock_before = fs::read_to_string(ws.join("_cortex/adr.lock")).expect("read adr.lock");
    let legacy_before =
        fs::read_to_string(ws.join("_cortex/pack-receipt.json")).expect("read legacy receipt");
    let custom_rules = tmp.path().join("isolated/rules");
    let custom_adrs = tmp.path().join("isolated/adrs");
    let inst_custom_critic = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "security-basics",
            "--workspace",
            ws_str,
            "--rules-dir",
            custom_rules.to_str().expect("custom rules"),
            "--adr-dir",
            custom_adrs.to_str().expect("custom adrs"),
            "--json",
        ],
    );
    assert_eq!(
        inst_custom_critic.status.code(),
        Some(CanonicalExitCode::ShallowRepoOrUsage as i32),
        "pack with critic_packs must refuse custom-dir override"
    );
    assert!(!tmp.path().join("isolated/.cortex-pack").exists());
    assert!(!tmp.path().join("isolated/pack-receipt.json").exists());
    assert!(
        !ws.join("_cortex/packs/security-basics.receipt.json")
            .exists()
    );

    let inst_custom = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "sql-injection-guard",
            "--workspace",
            ws_str,
            "--rules-dir",
            custom_rules.to_str().expect("custom rules"),
            "--adr-dir",
            custom_adrs.to_str().expect("custom adrs"),
            "--json",
        ],
    );
    assert_eq!(
        inst_custom.status.code(),
        Some(0),
        "custom-dir install of rule+ADR pack failed: stdout={} stderr={}",
        String::from_utf8_lossy(&inst_custom.stdout),
        String::from_utf8_lossy(&inst_custom.stderr)
    );
    assert!(custom_rules.join("AX-001-RAW-SQL-TS.yml").is_file());
    assert!(custom_adrs.join("ADR-PACK-SQL-001.md").is_file());
    assert!(!tmp.path().join("isolated/pack-receipt.json").exists());
    assert_eq!(
        fs::read_to_string(ws.join("_cortex/adr.lock")).expect("adr.lock after custom"),
        lock_before
    );
    assert_eq!(
        fs::read_to_string(ws.join("_cortex/pack-receipt.json"))
            .expect("pack-receipt.json unchanged"),
        legacy_before
    );

    // 3. Quarantined ADR stamping guard: `git add _cortex/decisions/<pack_adr>.md && cortex adr stamp --staged` -> EXIT 78.
    let rec1: PackInstallReceipt = serde_json::from_str(
        &fs::read_to_string(ws.join("_cortex/packs/sql-injection-guard.receipt.json"))
            .expect("read rec1"),
    )
    .expect("parse rec1");
    let pack_adr = &rec1.installed_adrs[0];
    let rel_adr = format!("_cortex/decisions/{}", pack_adr.rel_filename);
    let adr_before = fs::read_to_string(ws.join(&rel_adr)).expect("read quarantined adr");
    let add_status = Command::new("git")
        .current_dir(&ws)
        .args(["add", &rel_adr])
        .status()
        .expect("git add quarantined adr");
    assert!(add_status.success());

    let stamp_out = run_cortex(&home, &["adr", "stamp", "--staged", "--workspace", ws_str]);
    assert_eq!(
        stamp_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32),
        "adr stamp on locked quarantined ADR must exit 78: stderr={}",
        String::from_utf8_lossy(&stamp_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(ws.join(&rel_adr)).expect("adr unchanged"),
        adr_before
    );
    assert_eq!(
        run_cortex(&home, &["adr", "audit", "--workspace", ws_str, "--json"])
            .status
            .code(),
        Some(0)
    );

    // 4. `adr add` rejects `pack:` prefix and unforced overwrite of `pack:`-owned UID (`EXIT 78`).
    let add_prefix = run_cortex(
        &home,
        &[
            "adr",
            "add",
            "pack:spoofed",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        add_prefix.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );

    let colliding_adr = tmp.path().join("collide.md");
    fs::write(
        &colliding_adr,
        format!(
            "---\nuid: {}\ntitle: Colliding External ADR\nepistemic_status: PROVISIONAL\nreversibility: two_way_door\n---\n\n## Context\nCollision test.\n\n## Decision\nDo not overwrite pack ADR.\n\n## Consequences\nBlocked.\n",
            pack_adr.id_or_uid
        ),
    )
    .expect("write colliding adr");
    let add_collide = run_cortex(
        &home,
        &[
            "adr",
            "add",
            colliding_adr.to_str().expect("colliding path"),
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        add_collide.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );

    // 5. `adr update` skips `pack:` entries cleanly in bulk mode and guides explicit `--uid`.
    let upd_bulk = run_cortex(&home, &["adr", "update", "--workspace", ws_str, "--json"]);
    assert_eq!(upd_bulk.status.code(), Some(0));
    let upd_bulk_json = parse_stdout_json(&upd_bulk);
    assert!(
        upd_bulk_json["skipped_pack_uids"]
            .as_array()
            .expect("skipped_pack_uids")
            .iter()
            .any(|v| v.as_str() == Some(pack_adr.id_or_uid.as_str()))
    );

    let upd_explicit = run_cortex(
        &home,
        &[
            "adr",
            "update",
            "--uid",
            &pack_adr.id_or_uid,
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        upd_explicit.status.code(),
        Some(CanonicalExitCode::ShallowRepoOrUsage as i32)
    );
    assert!(
        String::from_utf8_lossy(&upd_explicit.stdout).contains("cortex rules pack install --force")
    );

    // 6. `upgrade/preflight` emits promotion hint (never in-place stamp) and `catalog` preserves pack paths.
    let pending = scan_pending_provisional_adrs_nofollow(&ws);
    let quarantined_item = pending
        .iter()
        .find(|item| item.path == rel_adr)
        .expect("quarantined pack ADR reported by preflight");
    assert!(quarantined_item.remediation.contains("docs/adr/ADR-XXXX"));
    assert!(
        !quarantined_item
            .remediation
            .contains(&format!("git add {rel_adr}"))
    );

    assert!(is_explicit_user_data_path(
        "_cortex/packs/sql-injection-guard.receipt.json"
    ));
    assert!(is_explicit_user_data_path("_cortex/pack-receipt.json"));
    assert!(is_explicit_user_data_path("_cortex/adr.lock"));
    assert!(is_explicit_user_data_path(&critic_rel));
    let discovered = discover_user_data_paths(&ws);
    assert!(discovered.iter().any(|p| p == "_cortex/pack-receipt.json"));
    assert!(discovered.iter().any(|p| p == "_cortex/adr.lock"));
    assert!(
        discovered
            .iter()
            .any(|p| p == "_cortex/packs/sql-injection-guard.receipt.json")
    );
    assert!(discovered.iter().any(|p| p == &critic_rel));

    // 7. Lock workspace with `policy.lock.json`: custom dirs denied (`EXIT 78`), canonical install sets `policy_lock_reseal_required`.
    seal_workspace_policy_lock(&ws, BTreeMap::new());
    let locked_custom = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "security-basics",
            "--workspace",
            ws_str,
            "--rules-dir",
            custom_rules.to_str().expect("custom rules"),
            "--json",
        ],
    );
    assert_eq!(
        locked_custom.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );

    let locked_inst = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "security-basics",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(locked_inst.status.code(), Some(0));
    let locked_json = parse_stdout_json(&locked_inst);
    assert_eq!(
        locked_json["policy_lock_reseal_required"],
        Value::Bool(true)
    );
    assert!(
        locked_json["next_steps"]
            .as_array()
            .expect("next_steps")
            .iter()
            .filter_map(Value::as_str)
            .any(|s| s.contains("cortex policy reseal"))
    );

    // 8. When `_genesis/maintainers.toml` is active, `--builtin` install requires `/dev/tty` PIN.
    let keys_dir = tmp.path().join("keys");
    fs::create_dir_all(&keys_dir).expect("mkdir keys");
    let (_k_alice, pub_alice) = generate_ssh_keypair(&keys_dir, "alice");
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "quorum_one_way_door = 1\nquorum_two_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\npubkey = \"{pub_alice}\"\n"
        ),
    )
    .expect("write maintainers.toml");
    seal_workspace_policy_lock(&ws, BTreeMap::new());

    let detached_builtin = run_cortex_detached(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "distributed-resilience",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        detached_builtin.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );
    let tty_builtin = run_cortex_with_tty_pin(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "distributed-resilience",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        tty_builtin.status.code(),
        Some(0),
        "PTY builtin install failed: stdout={} stderr={}",
        String::from_utf8_lossy(&tty_builtin.stdout),
        String::from_utf8_lossy(&tty_builtin.stderr)
    );
}

#[test]
fn adr0025_unlocked_custom_dir_single_override_preserves_receipts_and_adr_audit() {
    let tmp = TempDirGuard::new("custom_single_override");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    // 1. Unlocked `--rules-dir` ALONE (omitting `--adr-dir`):
    //    - Rules land in custom `--rules-dir`, ADRs land in canonical `<ws>/_cortex/decisions/` WITH `<ws>/_cortex/adr.lock` synced.
    //    - `<ws>/_cortex/pack-receipt.json`, `<ws>/_cortex/packs/`, and `<custom_parent>/pack-receipt.json` are NOT mutated.
    //    - `cortex adr audit` stays green!
    let ws1 = tmp.path().join("ws1");
    git_init(&ws1);
    let ws1_str = ws1.to_str().expect("ws1 utf8");
    assert_eq!(
        run_cortex(
            &home,
            &[
                "rules",
                "pack",
                "install",
                "--builtin",
                "finops-llm-guard",
                "--workspace",
                ws1_str,
                "--json",
            ],
        )
        .status
        .code(),
        Some(0)
    );
    let legacy_before_1 =
        fs::read_to_string(ws1.join("_cortex/pack-receipt.json")).expect("read ws1 legacy receipt");

    let only_rules_parent = tmp.path().join("custom_rules_only_root");
    let only_rules_dir = only_rules_parent.join("rules");
    let rules_only_out = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "sql-injection-guard",
            "--workspace",
            ws1_str,
            "--rules-dir",
            only_rules_dir.to_str().expect("only_rules_dir"),
            "--json",
        ],
    );
    assert_eq!(
        rules_only_out.status.code(),
        Some(0),
        "--rules-dir alone failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rules_only_out.stdout),
        String::from_utf8_lossy(&rules_only_out.stderr)
    );
    assert!(only_rules_dir.join("AX-001-RAW-SQL-TS.yml").is_file());
    assert!(!ws1.join(".cortex/rules/AX-001-RAW-SQL-TS.yml").exists());
    assert!(ws1.join("_cortex/decisions/ADR-PACK-SQL-001.md").is_file());
    assert_eq!(
        fs::read_to_string(ws1.join("_cortex/pack-receipt.json")).expect("read ws1 legacy after"),
        legacy_before_1
    );
    assert!(
        !ws1.join("_cortex/packs/sql-injection-guard.receipt.json")
            .exists()
    );
    assert!(!only_rules_parent.join("pack-receipt.json").exists());
    assert_eq!(
        run_cortex(&home, &["adr", "audit", "--workspace", ws1_str, "--json"])
            .status
            .code(),
        Some(0),
        "`cortex adr audit` must remain green after unlocked `--rules-dir` install"
    );

    // 2. Unlocked `--adr-dir` ALONE (omitting `--rules-dir`):
    //    - ADRs land in custom `--adr-dir`, `<ws>/_cortex/adr.lock` and `<ws>/_cortex/pack-receipt.json` stay untouched,
    //      `<custom_parent>/pack-receipt.json` is NOT created, and `cortex adr audit` stays green!
    let ws2 = tmp.path().join("ws2");
    git_init(&ws2);
    let ws2_str = ws2.to_str().expect("ws2 utf8");
    assert_eq!(
        run_cortex(
            &home,
            &[
                "rules",
                "pack",
                "install",
                "--builtin",
                "finops-llm-guard",
                "--workspace",
                ws2_str,
                "--json",
            ],
        )
        .status
        .code(),
        Some(0)
    );
    let legacy_before_2 =
        fs::read_to_string(ws2.join("_cortex/pack-receipt.json")).expect("read ws2 legacy receipt");
    let lock_before_2 =
        fs::read_to_string(ws2.join("_cortex/adr.lock")).expect("read ws2 adr.lock");

    let only_adrs_parent = tmp.path().join("custom_adrs_only_root");
    let only_adrs_dir = only_adrs_parent.join("adrs");
    let adrs_only_out = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "install",
            "--builtin",
            "sql-injection-guard",
            "--workspace",
            ws2_str,
            "--adr-dir",
            only_adrs_dir.to_str().expect("only_adrs_dir"),
            "--json",
        ],
    );
    assert_eq!(
        adrs_only_out.status.code(),
        Some(0),
        "--adr-dir alone failed: stdout={} stderr={}",
        String::from_utf8_lossy(&adrs_only_out.stdout),
        String::from_utf8_lossy(&adrs_only_out.stderr)
    );
    assert!(ws2.join(".cortex/rules/AX-001-RAW-SQL-TS.yml").is_file());
    assert!(only_adrs_dir.join("ADR-PACK-SQL-001.md").is_file());
    assert!(!ws2.join("_cortex/decisions/ADR-PACK-SQL-001.md").exists());
    assert_eq!(
        fs::read_to_string(ws2.join("_cortex/adr.lock")).expect("ws2 adr.lock unchanged"),
        lock_before_2
    );
    assert_eq!(
        fs::read_to_string(ws2.join("_cortex/pack-receipt.json"))
            .expect("ws2 pack-receipt.json unchanged"),
        legacy_before_2
    );
    assert!(
        !ws2.join("_cortex/packs/sql-injection-guard.receipt.json")
            .exists()
    );
    assert!(!only_adrs_parent.join("pack-receipt.json").exists());
    assert_eq!(
        run_cortex(&home, &["adr", "audit", "--workspace", ws2_str, "--json"])
            .status
            .code(),
        Some(0),
        "`cortex adr audit` must remain green after unlocked `--adr-dir` install"
    );
}

#[test]
fn adr0025_uninstall_pin_rule_severities_rollback_and_cleanup() {
    let tmp = TempDirGuard::new("uninstall");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    git_init(&ws);
    fs::create_dir_all(&home).expect("mkdir home");
    let ws_str = ws.to_str().expect("ws utf8");

    // Install `sql-injection-guard`, seal `policy.lock.json`, then install `distributed-resilience` WITHOUT resealing.
    assert_eq!(
        run_cortex(
            &home,
            &[
                "rules",
                "pack",
                "install",
                "--builtin",
                "sql-injection-guard",
                "--workspace",
                ws_str,
                "--json"
            ],
        )
        .status
        .code(),
        Some(0)
    );
    seal_workspace_policy_lock(&ws, BTreeMap::new());
    assert_eq!(
        run_cortex(
            &home,
            &[
                "rules",
                "pack",
                "install",
                "--builtin",
                "distributed-resilience",
                "--workspace",
                ws_str,
                "--json"
            ],
        )
        .status
        .code(),
        Some(0)
    );

    // 1. Headless non-TTY uninstall fails closed (`EXIT 78`).
    let detached = run_cortex_detached(
        &home,
        &[
            "rules",
            "pack",
            "uninstall",
            "distributed-resilience",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        detached.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );

    // 2. Path-traversal `pack_id` fails closed (`EXIT 78`).
    let trav = run_cortex_with_tty_pin(
        &home,
        &[
            "rules",
            "pack",
            "uninstall",
            "../evil",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        trav.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );

    // 3. Rollback of un-resealed `distributed-resilience` SUCCEEDS via `/dev/tty` PIN even with un-resealed lock drift.
    let rb = run_cortex_with_tty_pin(
        &home,
        &[
            "rules",
            "pack",
            "uninstall",
            "distributed-resilience",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        rb.status.code(),
        Some(0),
        "un-resealed rollback failed: stdout={} stderr={}",
        String::from_utf8_lossy(&rb.stdout),
        String::from_utf8_lossy(&rb.stderr)
    );
    let rb_json = parse_stdout_json(&rb);
    assert_eq!(rb_json["policy_lock_reseal_required"], Value::Bool(true));
    assert!(
        !ws.join("_cortex/packs/distributed-resilience.receipt.json")
            .exists()
    );
    assert!(
        ws.join("_cortex/packs/sql-injection-guard.receipt.json")
            .is_file()
    );
    assert!(ws.join("_cortex/pack-receipt.json").is_file());
    assert_eq!(
        run_cortex(&home, &["adr", "audit", "--workspace", ws_str, "--json"])
            .status
            .code(),
        Some(0)
    );

    // 4. Pin an actual on-disk YAML rule ID of `sql-injection-guard` in `policy.lock.json` -> uninstall MUST fail closed (`EXIT 78`).
    let sql_pack = get_builtin_rule_pack("sql-injection-guard").expect("builtin sql pack");
    let extracted = extract_yaml_rule_severities_from_str(&sql_pack.rules[0].yaml, "rule.yml")
        .expect("extract rule severities");
    let pinned_rule_id = extracted[0].0.clone();
    let mut locked_sevs = BTreeMap::new();
    locked_sevs.insert(pinned_rule_id, "error".to_string());
    seal_workspace_policy_lock(&ws, locked_sevs);

    let blocked = run_cortex_with_tty_pin(
        &home,
        &[
            "rules",
            "pack",
            "uninstall",
            "sql-injection-guard",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        blocked.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32),
        "pinned rule uninstall must exit 78: stdout={} stderr={}",
        String::from_utf8_lossy(&blocked.stdout),
        String::from_utf8_lossy(&blocked.stderr)
    );

    // 5. Unlock and uninstall the final remaining pack -> deletes `_cortex/pack-receipt.json` and empty `_cortex/adr.lock`.
    fs::remove_file(ws.join("policy.lock.json")).expect("remove policy.lock.json");
    let final_uninst = run_cortex_with_tty_pin(
        &home,
        &[
            "rules",
            "pack",
            "uninstall",
            "sql-injection-guard",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(final_uninst.status.code(), Some(0));
    assert!(
        !ws.join("_cortex/packs/sql-injection-guard.receipt.json")
            .exists()
    );
    assert!(!ws.join("_cortex/pack-receipt.json").exists());
    assert!(!ws.join("_cortex/adr.lock").exists());
}

#[test]
fn adr0025_pack_sign_v1_and_v1_1_and_maintainer_validation() {
    let tmp = TempDirGuard::new("pack_sign");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    let keys = tmp.path().join("keys");
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    fs::create_dir_all(&home).expect("mkdir home");
    fs::create_dir_all(&keys).expect("mkdir keys");
    let ws_str = ws.to_str().expect("ws utf8");

    let (k_alice, pub_alice) = generate_ssh_keypair(&keys, "alice");
    let (k_bob, pub_bob) = generate_ssh_keypair(&keys, "bob");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "quorum_one_way_door = 1\nquorum_two_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\npubkey = \"{pub_alice}\"\n\n[[maintainers]]\nid = \"bob\"\npubkey = \"{pub_bob}\"\nrevoked_after = \"2025-01-01\"\n"
        ),
    )
    .expect("write maintainers.toml");

    // 1. Sign & verify a valid v1.1 manifest (with tags + critic_packs).
    let mut v11_pack = get_builtin_rule_pack("finops-llm-guard").expect("builtin finops");
    v11_pack.pack_id = "custom-signed-v11".to_string();
    let v11_in = tmp.path().join("v11_in.yaml");
    let v11_out = tmp.path().join("v11_signed.yaml");
    fs::write(&v11_in, serde_yaml::to_string(&v11_pack).expect("ser v11")).expect("write v11");

    let sign_v11 = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "sign",
            v11_in.to_str().expect("v11_in"),
            "--signer",
            "alice",
            "--sign-key",
            k_alice.to_str().expect("k_alice"),
            "--out",
            v11_out.to_str().expect("v11_out"),
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        sign_v11.status.code(),
        Some(0),
        "sign v1.1 failed: stdout={} stderr={}",
        String::from_utf8_lossy(&sign_v11.stdout),
        String::from_utf8_lossy(&sign_v11.stderr)
    );
    let sign_v11_json = parse_stdout_json(&sign_v11);
    assert_eq!(
        sign_v11_json["namespace"],
        Value::String("cortex-rule-pack-v1.1".to_string())
    );
    assert_eq!(
        sign_v11_json["verified_against_maintainers"],
        Value::Bool(true)
    );

    let ver_v11 = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "verify",
            v11_out.to_str().expect("v11_out"),
            "--require-signature",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(ver_v11.status.code(), Some(0));

    // 2. Sign & verify a valid v1.0 manifest (`cortex-adr-v1` namespace).
    let v10_in = tmp.path().join("v10_in.yaml");
    let v10_out = tmp.path().join("v10_signed.yaml");
    fs::write(
        &v10_in,
        "schema_version: \"1.0\"\npack_id: legacy-v10-pack\nversion: \"1.0.0\"\ndescription: Legacy v1.0\nrules:\n  - id: ban-eval-v10\n    language: TypeScript\n    yaml: |\n      id: ban-eval-v10\n      language: TypeScript\n      severity: error\n      message: Ban eval\n      rule:\n        pattern: eval($$$ARGS)\n    must_catch:\n      - path: src/bad1.ts\n        content: \"eval('1');\\n\"\n      - path: src/bad2.ts\n        content: \"const x = eval(code);\\n\"\n    must_pass:\n      - path: src/good.ts\n        content: \"JSON.parse('{}');\\n\"\nadrs: []\n",
    )
    .expect("write v10");
    let sign_v10 = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "sign",
            v10_in.to_str().expect("v10_in"),
            "--signer",
            "alice",
            "--sign-key",
            k_alice.to_str().expect("k_alice"),
            "--out",
            v10_out.to_str().expect("v10_out"),
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(sign_v10.status.code(), Some(0));
    let sign_v10_json = parse_stdout_json(&sign_v10);
    assert_eq!(
        sign_v10_json["namespace"],
        Value::String("cortex-adr-v1".to_string())
    );
    assert_eq!(
        run_cortex(
            &home,
            &[
                "rules",
                "pack",
                "verify",
                v10_out.to_str().expect("v10_out"),
                "--require-signature",
                "--workspace",
                ws_str,
                "--json",
            ],
        )
        .status
        .code(),
        Some(0)
    );

    // 3. Reject revoked signer (`bob`), unknown signer (`mallory`), wrong key (`alice` with `k_bob`), and invalid pack.
    let revoked_out = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "sign",
            v10_in.to_str().expect("v10_in"),
            "--signer",
            "bob",
            "--sign-key",
            k_bob.to_str().expect("k_bob"),
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        revoked_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );

    let unknown_out = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "sign",
            v10_in.to_str().expect("v10_in"),
            "--signer",
            "mallory",
            "--sign-key",
            k_alice.to_str().expect("k_alice"),
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        unknown_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );

    let wrong_key_out = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "sign",
            v10_in.to_str().expect("v10_in"),
            "--signer",
            "alice",
            "--sign-key",
            k_bob.to_str().expect("k_bob"),
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        wrong_key_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );

    let invalid_pack = tmp.path().join("invalid_sign.yaml");
    let invalid_out = tmp.path().join("invalid_signed.yaml");
    fs::write(
        &invalid_pack,
        "schema_version: \"1.1\"\npack_id: broken-pack\nversion: \"1.0.0\"\nrules:\n  - id: broken-rule\n    language: TypeScript\n    yaml: |\n      id: broken-rule\n      language: TypeScript\n      severity: error\n      message: Broken\n      rule:\n        pattern: eval($$$ARGS)\n    must_catch:\n      - path: src/miss.ts\n        content: \"const ok = 1;\\n\"\n    must_pass: []\nadrs: []\n",
    )
    .expect("write invalid pack");
    let invalid_res = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "sign",
            invalid_pack.to_str().expect("invalid_pack"),
            "--signer",
            "alice",
            "--sign-key",
            k_alice.to_str().expect("k_alice"),
            "--out",
            invalid_out.to_str().expect("invalid_out"),
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(invalid_res.status.code(), Some(EXIT_CI_VIOLATION as i32));
    assert!(
        !invalid_out.exists(),
        "invalid pack must never be written on sign refusal"
    );
}

#[test]
fn adr0025_omitted_severity_parity_duplicate_critic_id_and_stateless_tiers() {
    let tmp = TempDirGuard::new("severity_critic_tiers");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    fs::create_dir_all(ws.join(".cortex/rules")).expect("mkdir rules");
    fs::create_dir_all(&home).expect("mkdir home");
    let ws_str = ws.to_str().expect("ws utf8");

    // 1. Unified omitted-severity parity in `rules lint`: blank/non-string severities fail closed,
    //    omitted Tier-1 AST defaults to `hint` (passes lint), and omitted Tier-2 SCIP defaults to `block`.
    fs::write(
        ws.join(".cortex/rules/omitted-ast.yml"),
        "id: omitted-ast\nlanguage: TypeScript\nmessage: AST rule omitting severity\nrule:\n  pattern: eval($X)\n",
    )
    .expect("write omitted ast");
    let ok_lint = run_rules_cli(RulesArgs {
        action: RulesSubcommand::Lint {
            workspace: Some(ws.clone()),
            rules_dir: None,
            json: true,
        },
    });
    assert_eq!(ok_lint, ExitCode::from(EXIT_OK));

    fs::write(
        ws.join(".cortex/rules/blank-sev.yml"),
        "id: blank-sev\nlanguage: TypeScript\nseverity: \"\"\nmessage: Blank severity\nrule:\n  pattern: eval($X)\n",
    )
    .expect("write blank sev");
    let bad_lint = run_rules_cli(RulesArgs {
        action: RulesSubcommand::Lint {
            workspace: Some(ws.clone()),
            rules_dir: None,
            json: true,
        },
    });
    assert_eq!(bad_lint, ExitCode::from(EXIT_CI_VIOLATION));
    fs::remove_file(ws.join(".cortex/rules/blank-sev.yml")).expect("rm blank sev");

    // 1b. `rules pack install` rejects a pack whose AST rule omits `severity:` (defaults `hint`)
    //     when `policy.lock.json` pins that rule ID to `error` (`EXIT 78`).
    let mut locked_sevs = BTreeMap::new();
    locked_sevs.insert("omitted-pack-rule".to_string(), "error".to_string());
    seal_workspace_policy_lock(&ws, locked_sevs);
    let omitted_pack = tmp.path().join("omitted_sev_pack.yaml");
    fs::write(
        &omitted_pack,
        "schema_version: \"1.1\"\npack_id: omitted-sev-pack\nversion: \"1.0.0\"\nrules:\n  - id: omitted-pack-rule\n    language: TypeScript\n    yaml: |\n      id: omitted-pack-rule\n      language: TypeScript\n      message: Omitted severity defaults to hint\n      rule:\n        pattern: eval($$$ARGS)\n    must_catch:\n      - path: src/bad.ts\n        content: \"eval('1');\\n\"\n    must_pass:\n      - path: src/ok.ts\n        content: \"JSON.parse('{}');\\n\"\nadrs: []\n",
    )
    .expect("write omitted_sev_pack");
    let omitted_inst = run_cortex(
        &home,
        &[
            "rules",
            "pack",
            "install",
            omitted_pack.to_str().expect("omitted_pack"),
            "--allow-unsigned",
            "--workspace",
            ws_str,
            "--json",
        ],
    );
    assert_eq!(
        omitted_inst.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32),
        "omitted-severity pack rule below locked floor must exit 78: stdout={} stderr={}",
        String::from_utf8_lossy(&omitted_inst.stdout),
        String::from_utf8_lossy(&omitted_inst.stderr)
    );
    fs::remove_file(ws.join("policy.lock.json")).expect("rm policy.lock.json");

    // 2. Duplicate `.cortex-pack` `pack_id` across top-level & nested subdirs -> `EXIT 78` in `cortex critic`.
    let builtin_finops = get_builtin_rule_pack("finops-llm-guard").expect("finops builtin");
    let (canonical_pack_json, _digest) =
        compute_cortex_pack_canonical_json_and_digest(&builtin_finops.critic_packs[0])
            .expect("canonical critic pack");
    fs::create_dir_all(ws.join(".cortex-pack/nested")).expect("mkdir nested packs");
    fs::write(ws.join(".cortex-pack/a.pack"), &canonical_pack_json).expect("write a.pack");
    fs::write(ws.join(".cortex-pack/nested/b.pack"), &canonical_pack_json).expect("write b.pack");
    let critic_out = run_cortex(
        &home,
        &[
            "critic",
            "--workspace",
            ws_str,
            "--files",
            "src/lib.rs",
            "--json",
        ],
    );
    assert_eq!(
        critic_out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32),
        "duplicate critic pack_id must exit 78: stdout={} stderr={}",
        String::from_utf8_lossy(&critic_out.stdout),
        String::from_utf8_lossy(&critic_out.stderr)
    );

    // 3. All 5 `rules pack` subcommands MUST remain `CommandInitPolicy::StatelessZeroDb`.
    for argv in [
        &["cortex", "rules", "pack", "list"][..],
        &[
            "cortex",
            "rules",
            "pack",
            "verify",
            "--builtin",
            "sql-injection-guard",
        ][..],
        &[
            "cortex",
            "rules",
            "pack",
            "install",
            "--builtin",
            "sql-injection-guard",
        ][..],
        &[
            "cortex",
            "rules",
            "pack",
            "uninstall",
            "sql-injection-guard",
        ][..],
        &[
            "cortex",
            "rules",
            "pack",
            "sign",
            "pack.yaml",
            "--signer",
            "alice",
            "--sign-key",
            "id_ed25519",
        ][..],
    ] {
        let parsed = Cli::try_parse_from(argv)
            .unwrap_or_else(|err| panic!("failed parsing {argv:?}: {err}"));
        let cmd = parsed.command.expect("parsed subcommand");
        assert_eq!(
            cmd.init_policy(),
            CommandInitPolicy::StatelessZeroDb,
            "{argv:?} must be StatelessZeroDb"
        );
    }
}
