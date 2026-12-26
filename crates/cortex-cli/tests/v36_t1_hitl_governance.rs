//! v3.6 Track 1 regression suite: local CLI governance must enforce `_genesis/maintainers.toml`
//! quorum and maintainer authentication (`approve`, `decide`, `adr revoke`, all-revoked
//! registries), bind targets to the `--workspace` namespace (`approve`, `reject`, `adr adopt`,
//! `adr revoke`), and never resolve `ssh-keygen` through ambient `PATH`.

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "common/pty_helper.rs"]
mod pty_helper;

use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK};
use cortex_core::db::nodes::get_hitl_mutation_row;
use cortex_core::{
    CortexEngine, EpistemicStatus, Reversibility, StageStatus, TeachRuleRequest, TeachRuleResult,
};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Output};

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scoped_tmp(prefix: &str) -> ScopedTempDir {
    let p = std::env::temp_dir().join(format!("cx_v36_t1_{prefix}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create temp dir");
    ScopedTempDir(p)
}

fn run_pty(args: &[&str], path_env: Option<&str>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cortex"));
    cmd.args(args).env_remove("CORTEX_ORIGIN_TRACE_ID");
    if let Some(p) = path_env {
        cmd.env("PATH", p);
    }
    pty_helper::run_with_pty_pin(&mut cmd)
}

fn exit_of(out: &Output) -> ExitCode {
    ExitCode::from(out.status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(255))
}

fn tamper() -> ExitCode {
    ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
}

fn git_init(dir: &Path) {
    fs::create_dir_all(dir).expect("mkdir ws");
    for g in [
        &["init", "-q"][..],
        &["config", "user.email", "test@cortex.local"][..],
        &["config", "user.name", "Cortex Test"][..],
    ] {
        assert!(Command::new("git").current_dir(dir).args(g).status().expect("git").success());
    }
}

fn gen_key(dir: &Path, name: &str) -> (String, String) {
    let kp = dir.join(name);
    assert!(Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&kp)
        .status()
        .expect("ssh-keygen")
        .success());
    let pubkey = fs::read_to_string(kp.with_extension("pub")).expect("read pub").trim().to_string();
    (kp.to_string_lossy().into_owned(), pubkey)
}

fn write_maintainers(ws: &Path, header: &str, alice: &str, bob: &str, revoked: bool) {
    fs::create_dir_all(ws.join("_genesis")).expect("mkdir _genesis");
    let rev = if revoked { "revoked_after = \"2025-01-01\"\n" } else { "" };
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "{header}[[maintainers]]\nid = \"alice\"\npubkey = \"{alice}\"\n{rev}\n[[maintainers]]\nid = \"bob\"\npubkey = \"{bob}\"\n{rev}"
        ),
    )
    .expect("write maintainers");
}

fn teach(db: &Path, ns: &str, title: &str, rev: Reversibility, ts: &str) -> TeachRuleResult {
    let eng = CortexEngine::open(db, None, None, None, 2).expect("open engine");
    eng.teach_rule(&TeachRuleRequest {
        uid_opt: None,
        title,
        body: &format!("{title} body."),
        reversibility: rev,
        namespace: ns,
        actor: "agent-draft",
        now_iso: ts,
        origin_trace_id: None,
    })
    .expect("teach rule")
}

fn node_state(db: &Path, uid: &str) -> (EpistemicStatus, StageStatus) {
    let pool = cortex_core::SqlitePool::open_cortex_readonly(db, 1).expect("pool");
    let conn = pool.acquire().expect("conn");
    let n = cortex_core::db::get_node_by_uid(&conn, uid).expect("q").expect("node");
    (n.epistemic_status, n.stage_status)
}

fn mutation_status(db: &Path, mutation_id: &str) -> String {
    let pool = cortex_core::SqlitePool::open_cortex_readonly(db, 1).expect("pool");
    let conn = pool.acquire().expect("conn");
    get_hitl_mutation_row(&conn, mutation_id).expect("q").expect("row").status
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn cli_governance_binds_workspace_namespace_and_enforces_maintainer_quorum() {
    let tmp = scoped_tmp("gov");
    let (ws_secure, ws_empty, ws_allrev) =
        (tmp.0.join("ws_secure"), tmp.0.join("ws_empty"), tmp.0.join("ws_allrev"));
    for ws in [&ws_secure, &ws_empty, &ws_allrev] {
        git_init(ws);
    }
    let (alice_key, alice_pub) = gen_key(&tmp.0, "alice_ed25519");
    let (bob_key, bob_pub) = gen_key(&tmp.0, "bob_ed25519");
    write_maintainers(&ws_secure, "quorum_one_way_door = 2\n\n", &alice_pub, &bob_pub, false);
    write_maintainers(&ws_allrev, "", &alice_pub, &bob_pub, true);
    let ns_secure = resolve_workspace_namespace(&ws_secure, None);
    let ns_allrev = resolve_workspace_namespace(&ws_allrev, None);
    assert_ne!(ns_secure, resolve_workspace_namespace(&ws_empty, None));

    let db = tmp.0.join("db/cortex.sqlite");
    fs::create_dir_all(tmp.0.join("db")).expect("mkdir db");
    let owd = teach(&db, &ns_secure, "Secure OWD", Reversibility::OneWayDoor, "2026-11-19T10:00:00Z");
    let twd = teach(&db, &ns_secure, "Secure TWD", Reversibility::TwoWayDoor, "2026-11-19T10:01:00Z");
    let rej = teach(&db, &ns_secure, "Secure REJ", Reversibility::TwoWayDoor, "2026-11-19T10:02:00Z");
    let adopt = teach(&db, &ns_secure, "Secure ADOPT", Reversibility::OneWayDoor, "2026-11-19T10:03:00Z");
    let allrev = teach(&db, &ns_allrev, "AllRev OWD", Reversibility::OneWayDoor, "2026-11-19T10:04:00Z");
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let (secure, empty, allrev_ws, dbs) = (s(&ws_secure), s(&ws_empty), s(&ws_allrev), s(&db));

    // Namespace binding (negative): a foreign `--workspace` cannot approve/reject/adopt/revoke.
    let out = run_pty(&["approve", &owd.mutation_id, "--workspace", &empty, "--db", &dbs, "--json"], None);
    assert_eq!(exit_of(&out), tamper());
    assert!(String::from_utf8_lossy(&out.stderr).contains("NAMESPACE_BOLA_DENIED"));
    let out = run_pty(
        &["reject", &rej.mutation_id, "--reason", "cross-ws", "--workspace", &empty, "--db", &dbs],
        None,
    );
    assert_eq!(exit_of(&out), tamper());
    assert_eq!(mutation_status(&db, &rej.mutation_id), "PENDING");
    let out = run_pty(&["adr", "adopt", &adopt.node.uid, "--workspace", &empty, "--db", &dbs], None);
    assert_eq!(exit_of(&out), tamper());
    let out = run_pty(
        &["adr", "review", &owd.node.uid, "--deprecate", "--reason", "x", "--workspace", &empty, "--db", &dbs],
        None,
    );
    assert_eq!(exit_of(&out), tamper());
    assert_eq!(node_state(&db, &owd.node.uid), (EpistemicStatus::Provisional, StageStatus::Active));
    assert_eq!(node_state(&db, &adopt.node.uid).0, EpistemicStatus::Provisional);
    let out = run_pty(
        &["decide", "--title", "X", "--body", "Y", "--namespace", &ns_secure, "--workspace", &empty, "--db", &dbs],
        None,
    );
    assert_eq!(exit_of(&out), tamper());

    // Namespace binding (positive + ADR-0004): unsigned reject in a team-governed workspace fails
    // closed (`EXIT 78`, `UNAUTHORIZED_REVIEWER`), while signed reject by an active maintainer succeeds.
    let out_unsigned = run_pty(
        &["reject", &rej.mutation_id, "--reason", "own ws", "--workspace", &secure, "--db", &dbs],
        None,
    );
    assert_eq!(exit_of(&out_unsigned), tamper(), "{}", String::from_utf8_lossy(&out_unsigned.stderr));
    assert!(String::from_utf8_lossy(&out_unsigned.stderr).contains("UNAUTHORIZED_REVIEWER"));
    assert_eq!(mutation_status(&db, &rej.mutation_id), "PENDING");

    let out = run_pty(
        &[
            "reject",
            &rej.mutation_id,
            "--signer",
            "alice",
            "--sign-key",
            &alice_key,
            "--reason",
            "own ws",
            "--workspace",
            &secure,
            "--db",
            &dbs,
        ],
        None,
    );
    assert_eq!(exit_of(&out), ExitCode::from(EXIT_OK), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(mutation_status(&db, &rej.mutation_id), "REJECTED");

    // Quorum (negative): unsigned approve is refused even for two_way_door quorum 1.
    let out = run_pty(
        &["approve", &twd.mutation_id, "--reviewer", "untrusted_stranger", "--workspace", &secure, "--db", &dbs],
        None,
    );
    assert_eq!(exit_of(&out), tamper());
    assert!(String::from_utf8_lossy(&out.stderr).contains("UNAUTHORIZED_REVIEWER"));
    assert_eq!(node_state(&db, &twd.node.uid).0, EpistemicStatus::Provisional);

    // Quorum (negative): an all-revoked registry fails closed for signed and unsigned approvals.
    for extra in [&["--sign-key", alice_key.as_str()][..], &[][..]] {
        let mut args = vec!["approve", allrev.mutation_id.as_str(), "--workspace", &allrev_ws, "--db", &dbs];
        args.extend_from_slice(extra);
        assert_eq!(exit_of(&run_pty(&args, None)), tamper());
    }
    assert_eq!(node_state(&db, &allrev.node.uid).0, EpistemicStatus::Provisional);

    // Quorum (negative): `decide --reversibility one_way_door` cannot bypass a 2-of-N registry.
    let out = run_pty(
        &["decide", "--uid", "DEC-V36-OWD", "--title", "OWD", "--body", "B", "--reversibility", "one_way_door",
          "--workspace", &secure, "--db", &dbs],
        None,
    );
    assert_eq!(exit_of(&out), tamper());
    assert!(String::from_utf8_lossy(&out.stderr).contains("QUORUM_REQUIRED"));

    // Quorum (positive): signed approvals satisfy 1-of-N and then 2-of-N.
    let out = run_pty(
        &["approve", &twd.mutation_id, "--sign-key", &alice_key, "--workspace", &secure, "--db", &dbs, "--json"],
        None,
    );
    assert_eq!(exit_of(&out), ExitCode::from(EXIT_OK), "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(node_state(&db, &twd.node.uid).0, EpistemicStatus::HumanVerified);
    for (key, expect) in [(&alice_key, "quorum_pending"), (&bob_key, "approved")] {
        let out = run_pty(
            &["approve", &owd.mutation_id, "--sign-key", key, "--workspace", &secure, "--db", &dbs, "--json"],
            None,
        );
        assert_eq!(exit_of(&out), ExitCode::from(EXIT_OK), "{}", String::from_utf8_lossy(&out.stderr));
        let v: Value = serde_json::from_slice(&out.stdout).expect("approve json");
        assert_eq!(v["status"], expect);
    }
    assert_eq!(node_state(&db, &owd.node.uid).0, EpistemicStatus::HumanVerified);

    // Quorum (negative): `adr review --deprecate` on a SQLite-only `HUMAN_VERIFIED` node under
    // 2-of-N quorum stages a `PENDING` `DEPRECATE` mutation instead of deprecating unilaterally.
    let out = run_pty(
        &[
            "adr",
            "review",
            &owd.node.uid,
            "--deprecate",
            "--reason",
            "unilateral",
            "--signer",
            "alice",
            "--sign-key",
            &alice_key,
            "--workspace",
            &secure,
            "--db",
            &dbs,
            "--json",
        ],
        None,
    );
    assert_eq!(exit_of(&out), ExitCode::from(EXIT_OK), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).expect("review stage json");
    assert_eq!(v["status"], "quorum_pending");
    assert_eq!(v["required_quorum"], 2);
    assert_eq!(mutation_status(&db, v["mutation_id"].as_str().expect("mid")), "PENDING");
    assert_eq!(node_state(&db, &owd.node.uid).1, StageStatus::Active);

    // Decide (positive): a workspace without maintainers.toml still records decisions.
    let out = run_pty(
        &["decide", "--uid", "DEC-V36-SOLO", "--title", "Solo", "--body", "B", "--workspace", &empty, "--db", &dbs],
        None,
    );
    assert_eq!(exit_of(&out), ExitCode::from(EXIT_OK), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn approve_ignores_path_shadowed_ssh_keygen_and_rejects_forged_sshsig() {
    let tmp = scoped_tmp("pathsig");
    let ws = tmp.0.join("ws");
    git_init(&ws);
    let (alice_key, alice_pub) = gen_key(&tmp.0, "alice_ed25519");
    let (_bob_key, bob_pub) = gen_key(&tmp.0, "bob_ed25519");
    write_maintainers(&ws, "quorum_one_way_door = 2\n\n", &alice_pub, &bob_pub, false);
    let ns = resolve_workspace_namespace(&ws, None);
    let db = tmp.0.join("db/cortex.sqlite");
    fs::create_dir_all(tmp.0.join("db")).expect("mkdir db");
    let m = teach(&db, &ns, "Forge target", Reversibility::OneWayDoor, "2026-11-19T10:00:00Z");

    let fake_bin = tmp.0.join("fake_bin");
    fs::create_dir_all(&fake_bin).expect("mkdir fake_bin");
    fs::write(fake_bin.join("ssh-keygen"), "#!/bin/sh\nexit 0\n").expect("write stub");
    fs::set_permissions(fake_bin.join("ssh-keygen"), fs::Permissions::from_mode(0o755)).expect("chmod");
    let shadow_path = format!("{}:/usr/bin:/bin", fake_bin.display());
    let forged = tmp.0.join("forged.sig");
    fs::write(&forged, "-----BEGIN SSH SIGNATURE-----\nFORGED\n-----END SSH SIGNATURE-----\n")
        .expect("write forged");
    let (ws_s, db_s, forged_s) = (
        ws.to_string_lossy().into_owned(),
        db.to_string_lossy().into_owned(),
        forged.to_string_lossy().into_owned(),
    );

    // Negative: a shadowed `ssh-keygen` (exit 0) on PATH must not verify forged armor.
    for reviewer in ["alice", "bob"] {
        let out = run_pty(
            &["approve", &m.mutation_id, "--reviewer", reviewer, "--sig", &forged_s, "--workspace", &ws_s, "--db", &db_s],
            Some(&shadow_path),
        );
        assert_eq!(exit_of(&out), tamper(), "{}", String::from_utf8_lossy(&out.stderr));
    }
    assert_eq!(node_state(&db, &m.node.uid).0, EpistemicStatus::Provisional);
    assert_eq!(mutation_status(&db, &m.mutation_id), "PENDING");

    // Positive: a genuine maintainer signature still verifies under the same shadowed PATH,
    // because cortex only executes the verified absolute system `ssh-keygen`.
    let out = run_pty(
        &["approve", &m.mutation_id, "--sign-key", &alice_key, "--workspace", &ws_s, "--db", &db_s, "--json"],
        Some(&shadow_path),
    );
    assert_eq!(exit_of(&out), ExitCode::from(EXIT_OK), "{}", String::from_utf8_lossy(&out.stderr));
    let v: Value = serde_json::from_slice(&out.stdout).expect("approve json");
    assert_eq!(v["status"], "quorum_pending");
    assert_eq!(v["approvals"], 1);
    assert_eq!(v["verification_channel"], "maintainer_sshsig");
}
