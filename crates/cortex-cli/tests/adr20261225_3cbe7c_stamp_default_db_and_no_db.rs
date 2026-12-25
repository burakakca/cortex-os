//! Integration tests for `ADR-20261225-3CBE7C`:
//! - Default `cortex adr stamp --staged` syncs `$CORTEX_HOME/cortex.sqlite` (or `$HOME/.cortex/cortex.sqlite`)
//!   with Pre-Seal Review Card + `/dev/tty` PIN, DB-before-Markdown ordering, snapshot persistence,
//!   `ADR_SYNC_PROMOTE` + `ADR_STAMP` audit logging (even on first-time stamp), and `0` `ADR_SYNC_DRIFT`.
//! - Explicit `--no-db` (`StatelessZeroDb`) enforces literal `0` SQLite opens (including `events.sqlite`),
//!   `0` `.git/cortex/` writes, active-maintainers + solo quorum + paired active `--signer`/`--sign-key`
//!   parity, uniform `--allow-restamp`, and explicit no-sync stderr visibility notice.
//! - DB-before-Markdown failure safety, bare-relative `--db foo.sqlite` `./events.sqlite` parity,
//!   team `1/N` `PENDING` mutation reuse, and `PendingQuorum` / `DowngradedPendingQuorum` notices.

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "common/pty_helper.rs"]
mod pty_helper;

use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_core::db::get_node_by_uid;
use cortex_core::{
    AuditLedgerStore, EpistemicStatus, PolicyControls, PolicyTemplateKind, SqlitePool,
    compute_policy_lock, write_policy_lock_nofollow,
};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir(PathBuf);
impl ScopedTempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "cx-adr-stamp-3cbe7c-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir tmp");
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

fn run_git(repo: &Path, args: &[&str]) {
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
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo.join("docs/adr")).expect("mkdir docs/adr");
    run_git(repo, &["init", "-q", "-b", "main"]);
    run_git(repo, &["config", "commit.gpgsign", "false"]);
}

fn gen_ed25519_keypair(dir: &Path, name: &str) -> (PathBuf, String) {
    let kp = dir.join(format!("{name}_ed25519"));
    let _ = fs::remove_file(&kp);
    let _ = fs::remove_file(kp.with_extension("pub"));
    let st = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&kp)
        .status()
        .expect("spawn ssh-keygen");
    assert!(st.success());
    let pub_s = fs::read_to_string(kp.with_extension("pub"))
        .expect("read pub")
        .trim()
        .to_string();
    (kp, pub_s)
}

fn run_cortex_headless(args: &[&str], cortex_home: Option<&Path>, cwd: Option<&Path>) -> Output {
    let mut cmd = Command::new(cortex_bin());
    cmd.args(args)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("CORTEX_SOCKET_PATH")
        .env("CORTEX_EMBEDDER", "deterministic");
    match cortex_home {
        Some(h) => {
            cmd.env("CORTEX_HOME", h);
        }
        None => {
            cmd.env_remove("CORTEX_HOME").env_remove("HOME");
        }
    }
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    pty_helper::run_headless_no_tty(&mut cmd)
}

fn run_cortex_pty_env(
    args: &[&str],
    cortex_home: Option<&Path>,
    home_override: Option<&Path>,
    cwd: Option<&Path>,
) -> (Output, String) {
    let mut cmd = Command::new(cortex_bin());
    cmd.args(args)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("CORTEX_SOCKET_PATH")
        .env("CORTEX_EMBEDDER", "deterministic");
    match cortex_home {
        Some(h) => {
            cmd.env("CORTEX_HOME", h);
        }
        None => {
            cmd.env_remove("CORTEX_HOME");
        }
    }
    match home_override {
        Some(h) => {
            cmd.env("HOME", h);
        }
        None if cortex_home.is_none() => {
            cmd.env_remove("HOME");
        }
        None => {}
    }
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    pty_helper::run_with_pty_pin_capturing_tty(&mut cmd, None)
}

fn run_cortex_pty(
    args: &[&str],
    cortex_home: Option<&Path>,
    cwd: Option<&Path>,
) -> (Output, String) {
    run_cortex_pty_env(args, cortex_home, None, cwd)
}

#[test]
fn default_stamp_syncs_cortex_home_db_with_review_card_audit_and_zero_drift() {
    let tmp = ScopedTempDir::new("default-sync");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("fresh-cortex-home");
    init_git_repo(&ws);
    let ws_str = ws.to_string_lossy().into_owned();

    let rel = "docs/adr/ADR-20261225-100001.md";
    let abs = ws.join(rel);
    let draft = "\
---
uid: ADR-20261225-100001
title: Default DB Sync Verification
reversibility: one_way_door
epistemic_status: PROVISIONAL
sensitivity: shareable
---

## Context
Need default DB sync.

## Decision
Sync default DB on bare `cortex adr stamp --staged`.

## Alternatives Considered
Require manual `--db`.

## Consequences
Immediate online recall visibility.

## Steelman Coverage
Verified via PTY PIN.
";
    fs::write(&abs, draft).unwrap();
    run_git(&ws, &["add", rel]);

    // 1. Unset CORTEX_HOME + HOME fails closed (`EXIT 64`) BEFORE prompting `/dev/tty`, with 0 disk mutations.
    let (unset_out, unset_tty) = run_cortex_pty(&["adr", "stamp", "--staged", "--workspace", &ws_str], None, None);
    assert_eq!(
        exit_of(&unset_out),
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
        "stderr: {}",
        String::from_utf8_lossy(&unset_out.stderr)
    );
    assert!(!unset_tty.contains("Enter 4-digit PIN"), "must fail before TTY PIN: {unset_tty}");
    assert_eq!(fs::read_to_string(&abs).unwrap(), draft);

    // 2. Bare `cortex adr stamp --staged` (NO `--db`) honors `CORTEX_HOME`, renders review card,
    //    writes HUMAN_VERIFIED to `$CORTEX_HOME/cortex.sqlite`, snapshot.bin, and BOTH audit events on first run.
    let (out, tty) = run_cortex_pty(&["adr", "stamp", "--staged", "--workspace", &ws_str], Some(&home), None);
    assert_eq!(
        exit_of(&out),
        ExitCode::from(EXIT_OK),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        tty.contains("Pre-Seal Adversarial Review Card (cortex adr stamp --staged)"),
        "expected updated review card banner on /dev/tty: {tty}"
    );
    assert!(home.join("cortex.sqlite").is_file(), "default cortex.sqlite must be created");
    assert!(home.join("snapshot.bin").is_file(), "snapshot.bin must be created");
    assert!(home.join("events.sqlite").is_file(), "events.sqlite must be created on first stamp");

    {
        let pool = SqlitePool::open_cortex_readonly(&home.join("cortex.sqlite"), 1).unwrap();
        let conn = pool.acquire().unwrap();
        let node = get_node_by_uid(&conn, "ADR-20261225-100001")
            .unwrap()
            .expect("node synced into default DB");
        assert_eq!(node.epistemic_status, EpistemicStatus::HumanVerified);
    }
    {
        let ledger = AuditLedgerStore::open_readonly(&home.join("events.sqlite")).unwrap();
        assert!(ledger.verify_chain().unwrap().ok);
        let rows = ledger.list_entries(20).unwrap();
        let actions: Vec<&str> = rows.iter().map(|r| r.action.as_str()).collect();
        assert!(actions.contains(&"ADR_SYNC_PROMOTE"), "actions={actions:?}");
        assert!(actions.contains(&"ADR_STAMP"), "actions={actions:?}");
    }

    // 3. `cortex adr health` verifies DB sync (`db_sync_status == "checked"`) and reports ZERO `ADR_SYNC_DRIFT`.
    let health = run_cortex_headless(&["adr", "health", "--workspace", &ws_str, "--json"], Some(&home), None);
    assert_eq!(exit_of(&health), ExitCode::from(EXIT_OK));
    let health_json: Value = serde_json::from_slice(&health.stdout).expect("health json");
    assert_eq!(health_json["summary"]["db_sync_status"].as_str(), Some("checked"), "{health_json}");
    assert_eq!(health_json["summary"]["active_sealed_adrs"].as_u64(), Some(1), "{health_json}");
    let findings = health_json["findings"].as_array().expect("findings array");
    assert!(
        !findings.iter().any(|f| f["code"].as_str() == Some("ADR_SYNC_DRIFT")),
        "unexpected ADR_SYNC_DRIFT after default stamp: {findings:?}"
    );

    // 4. With `CORTEX_HOME` unset and `HOME` set, bare `cortex adr stamp --staged` falls back to `$HOME/.cortex/cortex.sqlite`.
    let ws_home = tmp.path().join("ws-home-fallback");
    let fake_home = tmp.path().join("fake-home");
    fs::create_dir_all(&fake_home).unwrap();
    init_git_repo(&ws_home);
    let rel_h = "docs/adr/ADR-20261225-100002.md";
    fs::write(
        ws_home.join(rel_h),
        "---\nuid: ADR-20261225-100002\ntitle: Home Fallback\nreversibility: two_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\nHome fallback body.\n",
    )
    .unwrap();
    run_git(&ws_home, &["add", rel_h]);
    let (home_out, _) = run_cortex_pty_env(
        &["adr", "stamp", "--staged", "--workspace", &ws_home.to_string_lossy()],
        None,
        Some(&fake_home),
        None,
    );
    assert_eq!(
        exit_of(&home_out),
        ExitCode::from(EXIT_OK),
        "stderr: {}",
        String::from_utf8_lossy(&home_out.stderr)
    );
    assert!(
        fake_home.join(".cortex/cortex.sqlite").is_file(),
        "unset CORTEX_HOME must fall back to $HOME/.cortex/cortex.sqlite"
    );
    assert!(
        fake_home.join(".cortex/events.sqlite").is_file(),
        "unset CORTEX_HOME must record audit in $HOME/.cortex/events.sqlite"
    );
}

#[test]
fn no_db_stateless_purity_uniform_gates_and_policy_parity() {
    let tmp = ScopedTempDir::new("no-db-purity");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("cortex-home");
    let keys = tmp.path().join("keys");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&keys).unwrap();
    init_git_repo(&ws);
    let ws_str = ws.to_string_lossy().into_owned();

    let rel = "docs/adr/ADR-20261225-200001.md";
    let abs = ws.join(rel);
    let draft = "---\nuid: ADR-20261225-200001\ntitle: Pure Stateless\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\n---\n\n## Decision\nPure stateless check.\n";
    fs::write(&abs, draft).unwrap();
    run_git(&ws, &["add", rel]);

    // 1. Bare `cortex adr stamp --staged` without TTY fails closed (`EXIT 78`) with 0 DB/file writes.
    let headless_default = run_cortex_headless(&["adr", "stamp", "--staged", "--workspace", &ws_str], Some(&home), None);
    assert_eq!(exit_of(&headless_default), ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert_eq!(fs::read_to_string(&abs).unwrap(), draft);
    assert!(!home.join("cortex.sqlite").exists());
    assert!(!home.join("events.sqlite").exists());

    // 2. Solo `--no-db` creates 0 SQLite files (even with CORTEX_HOME set) and 0 `.git/cortex/` writes.
    let (alice_k, alice_pub) = gen_ed25519_keypair(&keys, "alice");
    let alice_k_str = alice_k.to_string_lossy().into_owned();
    let solo_with_key = run_cortex_headless(
        &["adr", "stamp", "--staged", "--no-db", "--signer", "alice", "--sign-key", &alice_k_str, "--workspace", &ws_str],
        Some(&home),
        None,
    );
    assert_eq!(exit_of(&solo_with_key), ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert!(
        String::from_utf8_lossy(&solo_with_key.stderr).contains("maintainers.toml"),
        "expected maintainers.toml error: {}",
        String::from_utf8_lossy(&solo_with_key.stderr)
    );

    let ok_no_db = run_cortex_headless(&["adr", "stamp", "--staged", "--no-db", "--workspace", &ws_str], Some(&home), None);
    assert_eq!(exit_of(&ok_no_db), ExitCode::from(EXIT_OK), "stderr: {}", String::from_utf8_lossy(&ok_no_db.stderr));
    let stdout = String::from_utf8_lossy(&ok_no_db.stdout);
    let stderr = String::from_utf8_lossy(&ok_no_db.stderr);
    assert!(stdout.contains("SQLite not synced"), "{stdout}");
    assert!(stderr.contains("--no-db skipped SQLite sync"), "{stderr}");
    assert!(stderr.contains("ADR_OMITTED_SENSITIVITY"), "{stderr}");
    assert!(!home.join("cortex.sqlite").exists());
    assert!(!home.join("cortex_code.sqlite").exists());
    assert!(!home.join("events.sqlite").exists(), "--no-db must perform literally 0 SQLite opens");
    assert!(!ws.join(".git/cortex").exists(), "--no-db must not create .git/cortex");

    // 3. Solo `policy.lock.json` (`quorum_one_way_door = 2`) blocks `--no-db` on `risk_tags: [constitutional]`.
    let ws_locked = tmp.path().join("ws-locked");
    init_git_repo(&ws_locked);
    let lock = compute_policy_lock(
        &ws_locked,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &[],
    )
    .unwrap();
    write_policy_lock_nofollow(&ws_locked, &lock).unwrap();
    let const_rel = "docs/adr/ADR-20261225-200002.md";
    let const_raw = "---\nuid: ADR-20261225-200002\ntitle: Const Tag\nreversibility: two_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\nrisk_tags:\n  - constitutional\n---\n\nBody.\n";
    fs::write(ws_locked.join(const_rel), const_raw).unwrap();
    run_git(&ws_locked, &["add", const_rel]);
    let locked_out = run_cortex_headless(
        &["adr", "stamp", "--staged", "--no-db", "--workspace", &ws_locked.to_string_lossy()],
        Some(&home),
        None,
    );
    assert_eq!(exit_of(&locked_out), ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert!(
        String::from_utf8_lossy(&locked_out.stderr).contains("quorum 2 > 1"),
        "expected solo lock quorum error: {}",
        String::from_utf8_lossy(&locked_out.stderr)
    );
    assert_eq!(fs::read_to_string(ws_locked.join(const_rel)).unwrap(), const_raw);

    // 4. Team repo: `--no-db` requires active `--signer` + `--sign-key`, enforces uniform `--allow-restamp`,
    //    and rejects empty active-maintainers registry (`EXIT 78`).
    let ws_team = tmp.path().join("ws-team");
    init_git_repo(&ws_team);
    fs::create_dir_all(ws_team.join("_genesis")).unwrap();
    fs::write(
        ws_team.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n[[maintainers]]\nid = \"alice\"\nrole = \"security\"\npubkey = \"{alice_pub}\"\n"
        ),
    )
    .unwrap();
    let team_rel = "docs/adr/ADR-20261225-200003.md";
    let team_abs = ws_team.join(team_rel);
    fs::write(
        &team_abs,
        "---\nuid: ADR-20261225-200003\ntitle: Team NoDb\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\nInitial team body.\n",
    )
    .unwrap();
    run_git(&ws_team, &["add", team_rel]);
    let ws_team_str = ws_team.to_string_lossy().into_owned();

    let team_unsigned = run_cortex_headless(
        &["adr", "stamp", "--staged", "--no-db", "--workspace", &ws_team_str],
        Some(&home),
        None,
    );
    assert_eq!(exit_of(&team_unsigned), ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert!(
        String::from_utf8_lossy(&team_unsigned.stderr).contains("requires `--signer <ID> --sign-key <PATH>`"),
        "expected missing signer/key error: {}",
        String::from_utf8_lossy(&team_unsigned.stderr)
    );

    let team_signed = run_cortex_headless(
        &["adr", "stamp", "--staged", "--no-db", "--signer", "alice", "--sign-key", &alice_k_str, "--workspace", &ws_team_str],
        Some(&home),
        None,
    );
    assert_eq!(exit_of(&team_signed), ExitCode::from(EXIT_OK));

    // Edit sealed team ADR -> even with `--sign-key`, missing `--allow-restamp` MUST fail closed (`EXIT 64`)!
    let edited = format!("{}\nPost-seal edit.\n", fs::read_to_string(&team_abs).unwrap());
    fs::write(&team_abs, &edited).unwrap();
    run_git(&ws_team, &["add", team_rel]);
    let blocked_restamp = run_cortex_headless(
        &["adr", "stamp", "--staged", "--no-db", "--signer", "alice", "--sign-key", &alice_k_str, "--workspace", &ws_team_str],
        Some(&home),
        None,
    );
    assert_eq!(exit_of(&blocked_restamp), ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    let ok_restamp = run_cortex_headless(
        &["adr", "stamp", "--staged", "--no-db", "--allow-restamp", "--signer", "alice", "--sign-key", &alice_k_str, "--workspace", &ws_team_str],
        Some(&home),
        None,
    );
    assert_eq!(exit_of(&ok_restamp), ExitCode::from(EXIT_OK));

    // Revoking all maintainers causes `--no-db` to fail closed (`EXIT 78`).
    fs::write(
        ws_team.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n[[maintainers]]\nid = \"alice\"\nrole = \"security\"\nrevoked_after = \"2020-01-01T00:00:00Z\"\npubkey = \"{alice_pub}\"\n"
        ),
    )
    .unwrap();
    let lockout_out = run_cortex_headless(
        &["adr", "stamp", "--staged", "--no-db", "--signer", "alice", "--sign-key", &alice_k_str, "--workspace", &ws_team_str],
        Some(&home),
        None,
    );
    assert_eq!(exit_of(&lockout_out), ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert!(
        String::from_utf8_lossy(&lockout_out.stderr).contains("no active maintainers"),
        "expected empty active-maintainers error: {}",
        String::from_utf8_lossy(&lockout_out.stderr)
    );
}

#[test]
fn db_before_markdown_events_symlink_safety_bare_relative_db_and_pending_quorum_notices() {
    let tmp = ScopedTempDir::new("db-before-md");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("cortex-home");
    let rel_cwd = tmp.path().join("rel-cwd");
    let keys = tmp.path().join("keys");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&rel_cwd).unwrap();
    fs::create_dir_all(&keys).unwrap();
    init_git_repo(&ws);
    let ws_str = ws.to_string_lossy().into_owned();

    // 1. Symlinked `events.sqlite` fails closed (`EXIT 78`) BEFORE mutating DB or staged `.md`.
    let rel = "docs/adr/ADR-20261225-300001.md";
    let abs = ws.join(rel);
    let draft = "---\nuid: ADR-20261225-300001\ntitle: Symlink Guard\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Decision\nStay untouched on events symlink.\n";
    fs::write(&abs, draft).unwrap();
    run_git(&ws, &["add", rel]);
    symlink(tmp.path().join("evil-events.sqlite"), home.join("events.sqlite")).unwrap();

    let (sym_out, _) = run_cortex_pty(&["adr", "stamp", "--staged", "--workspace", &ws_str], Some(&home), None);
    assert_eq!(exit_of(&sym_out), ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert_eq!(
        fs::read_to_string(&abs).unwrap(),
        draft,
        "DB-before-Markdown must leave staged `.md` untouched on events.sqlite symlink tamper"
    );
    assert!(!home.join("cortex.sqlite").exists(), "cortex.sqlite must not be opened on events.sqlite symlink tamper");
    fs::remove_file(home.join("events.sqlite")).unwrap();

    // 2. Bare-relative `--db foo.sqlite` writes BOTH `ADR_SYNC_PROMOTE` and `ADR_STAMP` to `./events.sqlite`
    //    and leaves `$CORTEX_HOME/events.sqlite` absent.
    let (rel_out, _) = run_cortex_pty(
        &["adr", "stamp", "--staged", "--workspace", &ws_str, "--db", "foo.sqlite"],
        Some(&home),
        Some(&rel_cwd),
    );
    assert_eq!(
        exit_of(&rel_out),
        ExitCode::from(EXIT_OK),
        "stderr: {}",
        String::from_utf8_lossy(&rel_out.stderr)
    );
    assert!(rel_cwd.join("foo.sqlite").is_file());
    assert!(rel_cwd.join("events.sqlite").is_file(), "bare-relative --db must write sibling ./events.sqlite");
    assert!(!home.join("events.sqlite").exists(), "must not spill into $CORTEX_HOME/events.sqlite");
    {
        let ledger = AuditLedgerStore::open_readonly(&rel_cwd.join("events.sqlite")).unwrap();
        assert!(ledger.verify_chain().unwrap().ok);
        let rows = ledger.list_entries(20).unwrap();
        let actions: Vec<&str> = rows.iter().map(|r| r.action.as_str()).collect();
        assert!(actions.contains(&"ADR_SYNC_PROMOTE"), "actions={actions:?}");
        assert!(actions.contains(&"ADR_STAMP"), "actions={actions:?}");
    }

    // 3. Team 1/2 pending-quorum PTY default stamp reports `PendingQuorum`, reuses PENDING mutation on retry,
    //    promotes on 2/2, and reports `H8 downgraded to PROVISIONAL` on 1/2 `--allow-restamp`.
    let ws_team = tmp.path().join("ws-team-pty");
    let home_team = tmp.path().join("home-team-pty");
    fs::create_dir_all(&home_team).unwrap();
    init_git_repo(&ws_team);
    fs::create_dir_all(ws_team.join("_genesis")).unwrap();
    let (alice_k, alice_pub) = gen_ed25519_keypair(&keys, "alice_pty");
    let (bob_k, bob_pub) = gen_ed25519_keypair(&keys, "bob_pty");
    fs::write(
        ws_team.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n[[maintainers]]\nid = \"alice\"\nrole = \"architect\"\npubkey = \"{alice_pub}\"\n\n[[maintainers]]\nid = \"bob\"\nrole = \"security\"\npubkey = \"{bob_pub}\"\n"
        ),
    )
    .unwrap();
    let t_rel = "docs/adr/ADR-20261225-300002.md";
    let t_abs = ws_team.join(t_rel);
    fs::write(
        &t_abs,
        "---\nuid: ADR-20261225-300002\ntitle: Team PTY Quorum\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\nInitial quorum body.\n",
    )
    .unwrap();
    run_git(&ws_team, &["add", t_rel]);
    let ws_team_str = ws_team.to_string_lossy().into_owned();
    let alice_k_str = alice_k.to_string_lossy().into_owned();
    let bob_k_str = bob_k.to_string_lossy().into_owned();

    let (alice_out, _) = run_cortex_pty(
        &["adr", "stamp", "--staged", "--signer", "alice", "--sign-key", &alice_k_str, "--workspace", &ws_team_str],
        Some(&home_team),
        None,
    );
    assert_eq!(exit_of(&alice_out), ExitCode::from(EXIT_OK));
    let alice_err = String::from_utf8_lossy(&alice_out.stderr);
    assert!(alice_err.contains("staged PROVISIONAL in SQLite awaiting maintainer SSHSIG quorum"), "{alice_err}");

    let team_db = home_team.join("cortex.sqlite");
    let first_pending_id: String = {
        let pool = SqlitePool::open_cortex_readonly(&team_db, 1).unwrap();
        let conn = pool.acquire().unwrap();
        let node = get_node_by_uid(&conn, "ADR-20261225-300002").unwrap().expect("1/2 node exists");
        assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
        let pending = cortex_core::db::nodes::list_pending_hitl_mutations(&conn, 10).unwrap();
        let matching: Vec<_> = pending.iter().filter(|m| m.target_uid == "ADR-20261225-300002").collect();
        assert_eq!(matching.len(), 1, "expected 1 PENDING mutation after 1/2: {matching:?}");
        matching[0].mutation_id.clone()
    };

    // Re-running Alice's 1/2 stamp must reuse the exact PENDING mutation without duplicating rows.
    let (alice_retry, _) = run_cortex_pty(
        &["adr", "stamp", "--staged", "--signer", "alice", "--sign-key", &alice_k_str, "--workspace", &ws_team_str],
        Some(&home_team),
        None,
    );
    assert_eq!(exit_of(&alice_retry), ExitCode::from(EXIT_OK));
    {
        let pool = SqlitePool::open_cortex_readonly(&team_db, 1).unwrap();
        let conn = pool.acquire().unwrap();
        let pending = cortex_core::db::nodes::list_pending_hitl_mutations(&conn, 10).unwrap();
        let matching: Vec<_> = pending.iter().filter(|m| m.target_uid == "ADR-20261225-300002").collect();
        assert_eq!(matching.len(), 1, "1/2 retry must not duplicate PENDING mutation: {matching:?}");
        assert_eq!(matching[0].mutation_id, first_pending_id);
    }

    let (bob_out, _) = run_cortex_pty(
        &["adr", "stamp", "--staged", "--signer", "bob", "--sign-key", &bob_k_str, "--workspace", &ws_team_str],
        Some(&home_team),
        None,
    );
    assert_eq!(exit_of(&bob_out), ExitCode::from(EXIT_OK));
    {
        let pool = SqlitePool::open_cortex_readonly(&team_db, 1).unwrap();
        let conn = pool.acquire().unwrap();
        let node = get_node_by_uid(&conn, "ADR-20261225-300002").unwrap().expect("2/2 node exists");
        assert_eq!(node.epistemic_status, EpistemicStatus::HumanVerified);
        let pending = cortex_core::db::nodes::list_pending_hitl_mutations(&conn, 10).unwrap();
        assert!(
            pending.iter().all(|m| m.target_uid != "ADR-20261225-300002"),
            "promotion must leave 0 orphaned PENDING mutations: {pending:?}"
        );
    }

    let edited = fs::read_to_string(&t_abs)
        .unwrap()
        .replace("Initial quorum body.", "Edited quorum body.");
    fs::write(&t_abs, edited).unwrap();
    run_git(&ws_team, &["add", t_rel]);
    let (h8_out, _) = run_cortex_pty(
        &["adr", "stamp", "--staged", "--allow-restamp", "--signer", "alice", "--sign-key", &alice_k_str, "--workspace", &ws_team_str],
        Some(&home_team),
        None,
    );
    assert_eq!(exit_of(&h8_out), ExitCode::from(EXIT_OK));
    let h8_err = String::from_utf8_lossy(&h8_out.stderr);
    assert!(h8_err.contains("H8 downgraded to PROVISIONAL"), "{h8_err}");
    {
        let pool = SqlitePool::open_cortex_readonly(&team_db, 1).unwrap();
        let conn = pool.acquire().unwrap();
        let node = get_node_by_uid(&conn, "ADR-20261225-300002").unwrap().expect("H8 node exists");
        assert_eq!(node.epistemic_status, EpistemicStatus::Provisional);
    }
}
