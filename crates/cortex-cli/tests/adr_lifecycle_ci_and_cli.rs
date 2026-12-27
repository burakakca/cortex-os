//! Comprehensive CLI, `ci-check`, `stateless_fallback`, 4-site `session_dedup`, `adr site`,
//! `upgrade/catalog.rs`, `adr_sync_guard.rs` backfill, and `consolidate_cmd` integration tests
//! for `_cortex/adr_lifecycle.json` and `ADR-20261222-9807F7`.

#![forbid(unsafe_code)]

use cortex_cli::adr::stamp_markdown_document;
use cortex_cli::ci_check::{CiCheckOptions, execute_ci_check};
use cortex_cli::commands::adr_site_cmd::run_adr_site_cli_impl;
use cortex_cli::commands::adr_sync::sync_and_approve_locally_stamped_adr_with_options;
use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::commands::consolidate_cmd::analyze_consolidation_candidates_with_embedder_and_reviews;
use cortex_cli::exit_codes::{EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::harnesses::stateless_fallback::{
    StatelessFallbackOutcome, build_stateless_offline_xml_fallback,
    build_stateless_offline_xml_fallback_deduped,
};
use cortex_cli::serve::SessionDedupCache;
use cortex_cli::serve::session_dedup::compute_scoped_session_key;
use cortex_cli::upgrade::catalog::{discover_user_data_paths, is_explicit_user_data_path};
use cortex_cli::xml_envelope::{
    RecallEnvelopeData, RecallNodeItem, RevokedDecisionItem,
    render_cortex_context_xml_with_report_for_query,
};
use cortex_core::adr_lifecycle::sigs::sign_adr_lifecycle_sshsig;
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_REL_PATH, ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION, AdrContestStatus,
    AdrLifecycleEntry, AdrLifecycleLedger, AdrLifecycleSignature, AdrLifecycleStatus,
    AdrRevocationKind, generate_adr_lifecycle_ledger_id,
    write_adr_lifecycle_ledger_atomic_nofollow,
};
use cortex_core::db::adr_epistemic_ops::{get_adr_epistemic_meta, upsert_adr_epistemic_lifecycle};
use cortex_core::{
    ApprovalAttestation, CortexEngine, DeterministicEmbedder, EpistemicStatus, NodeRecord, NodeType,
    Reversibility, Sensitivity, StageStatus, adr_frontmatter_signing_digest, parse_markdown_adr,
    sign_adr_ssh_keygen,
};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "cx-cli-lc-{tag}-{}-{}",
            std::process::id(),
            TEST_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn init_git(ws: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ci-test@cortex.local"][..],
        &["config", "user.name", "CI Test"][..],
        &["config", "commit.gpgsign", "false"][..],
    ] {
        assert!(Command::new("git").arg("-C").arg(ws).args(args).status().unwrap().success());
    }
}

fn git_commit(ws: &Path, msg: &str) -> String {
    assert!(Command::new("git").arg("-C").arg(ws).args(["add", "-A"]).status().unwrap().success());
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(ws)
            .args(["commit", "-q", "-m", msg])
            .status()
            .unwrap()
            .success()
    );
    let out = Command::new("git")
        .arg("-C")
        .arg(ws)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn git_write_tree(ws: &Path) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(ws)
        .args(["write-tree"])
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

fn gen_key(dir: &Path, name: &str) -> (PathBuf, String) {
    let kp = dir.join(format!("{name}_ed25519"));
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&kp)
            .status()
            .unwrap()
            .success()
    );
    let pubk = fs::read_to_string(kp.with_extension("pub")).unwrap().trim().to_string();
    (kp, pubk)
}

fn make_team_adr(uid: &str, title: &str, body: &str, signers: &[(&str, &Path)]) -> (String, String) {
    let body_hash = blake3::hash(body.trim().as_bytes()).to_hex().to_string();
    let draft = format!(
        "---\nuid: {uid}\ntitle: \"{title}\"\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2024-01-01T00:00:00Z\nreview_horizon_days: 90\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\n---\n\n{}\n",
        body.trim()
    );
    let parsed = parse_markdown_adr(&draft).unwrap();
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &body_hash);
    let mut sigs = String::new();
    for (id, kp) in signers {
        let s = sign_adr_ssh_keygen(kp, uid, &bound).unwrap();
        let ind = s.lines().map(|l| format!("      {l}")).collect::<Vec<_>>().join("\n");
        sigs.push_str(&format!("  - signer: {id}\n    decision: approve\n    sig: |-\n{ind}\n"));
    }
    let full = format!(
        "---\nuid: {uid}\ntitle: \"{title}\"\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2024-01-01T00:00:00Z\nreview_horizon_days: 90\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\ncortex_bound_blake3: {bound}\ncortex_sigs:\n{sigs}---\n\n{}\n",
        body.trim()
    );
    (full, bound)
}

fn ci_opts(ws: &Path, base: Option<&str>, head: Option<&str>, head_tree: Option<&str>, policy_approved: bool) -> CiCheckOptions {
    CiCheckOptions {
        workspace: ws.to_path_buf(),
        tier: 1,
        base: base.map(ToOwned::to_owned),
        head: head.map(ToOwned::to_owned),
        head_tree: head_tree.map(ToOwned::to_owned),
        policy_dir: None,
        rename_map: None,
        max_fanout_files: 200,
        min_ast_nodes: 15,
        min_normalized_tokens: 25,
        base_scip: None,
        base_scip_shards: Vec::new(),
        head_scip: None,
        head_scip_shards: Vec::new(),
        no_ignore: true,
        policy_approved,
        suppression_approved: false,
        sarif_out: None,
        ci_ephemeral: false,
        offline: true,
        skip_worktree_ignored_probe: false,
        force_strictly_local: false,
        egress_env_override: None,
        json: true,
        heavy_inits: 0,
    }
}

#[test]
fn ci_check_team_lifecycle_security_matrix_purity_precommit_and_unborn_head() {
    let tmp = TempDir::new("ci-matrix");
    let ws = tmp.path().join("repo");
    let keys = tmp.path().join("keys");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(&keys).unwrap();
    init_git(&ws);

    let (alice_kp, alice_pub) = gen_key(&keys, "alice");
    let (bob_kp, bob_pub) = gen_key(&keys, "bob");
    let (carol_kp, carol_pub) = gen_key(&keys, "carol");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 2\nquorum_one_way_door = 2\n\n[[maintainers]]\nid = \"alice\"\nrole = \"architect\"\npubkey = \"{alice_pub}\"\n\n[[maintainers]]\nid = \"bob\"\nrole = \"security\"\npubkey = \"{bob_pub}\"\n\n[[maintainers]]\nid = \"carol\"\nrole = \"architect\"\npubkey = \"{carol_pub}\"\n\n[[approval_policies]]\nname = \"two-sig\"\nmin_quorum = 2\n"
        ),
    )
    .unwrap();
    let (adr1, bound1) = make_team_adr(
        "ADR-9001",
        "Distributed Lock Protocol",
        "## Decision\nUse lease-based distributed lock protocol.",
        &[("alice", &alice_kp), ("bob", &bob_kp)],
    );
    fs::write(ws.join("docs/adr/ADR-9001-lock.md"), &adr1).unwrap();
    let base_sha = git_commit(&ws, "base");

    // 1. Valid 2-of-2 signed ledger transition -> EXIT 0 (exempt from blanket `_cortex/**` HardTamper!).
    let ledger_id = generate_adr_lifecycle_ledger_id().unwrap();
    let mut e1 = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: bound1.clone(),
        status: AdrLifecycleStatus::Active,
        last_reviewed_at: Some("2026-12-20T10:00:00Z".into()),
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: None,
        superseded_by: None,
        reason: None,
        updated_at: "2026-12-20T10:00:00Z".into(),
        signatures: Vec::new(),
    };
    let s_alice = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-9001", &e1).unwrap();
    let s_bob = sign_adr_lifecycle_sshsig(&bob_kp, &ledger_id, "ADR-9001", &e1).unwrap();
    e1.signatures.push(AdrLifecycleSignature {
        signer: "alice".into(),
        sig: s_alice.clone(),
        signed_at: Some("2026-12-20T10:00:00Z".into()),
    });

    // Local `pre-commit` (`effective_base == head_oid && !head_is_tree`): 1/2 signatures allowed
    // with `AWAITING_CO_SIGNERS` warning (`EXIT 0`), whereas `--head-tree` with 1/2 fails `EXIT 78`!
    let mut partial_entries = BTreeMap::new();
    partial_entries.insert("ADR-9001".into(), e1.clone());
    let partial_ledger = AdrLifecycleLedger {
        schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
        ledger_id: ledger_id.clone(),
        revision: 1,
        entries: partial_entries,
    };
    write_adr_lifecycle_ledger_atomic_nofollow(&ws, &partial_ledger).unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&ws)
            .args(["add", ADR_LIFECYCLE_LEDGER_REL_PATH])
            .status()
            .unwrap()
            .success()
    );
    let tree_1of2 = git_write_tree(&ws);
    let precommit_rep = execute_ci_check(&ci_opts(&ws, Some("HEAD"), Some("HEAD"), None, false));
    assert_eq!(
        precommit_rep.exit_code, EXIT_OK,
        "local pre-commit 1/2 must pass with AWAITING_CO_SIGNERS: {:?}",
        precommit_rep.policy_warnings
    );
    assert!(
        precommit_rep
            .policy_warnings
            .iter()
            .any(|w| w.contains("AWAITING_CO_SIGNERS")),
        "missing AWAITING_CO_SIGNERS warning: {:?}",
        precommit_rep.policy_warnings
    );

    // Local `pre-commit` staged-index purity: staging an unsealed/modified ADR alongside the
    // staged ledger MUST fail EXIT 78 even if the working tree file is restored to the valid ADR!
    let saved_adr_raw = fs::read_to_string(ws.join("docs/adr/ADR-9001-lock.md")).unwrap();
    fs::write(
        ws.join("docs/adr/ADR-9001-lock.md"),
        saved_adr_raw.replace("HUMAN_VERIFIED", "PROVISIONAL"),
    )
    .unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&ws)
            .args(["add", "docs/adr/ADR-9001-lock.md"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(ws.join("docs/adr/ADR-9001-lock.md"), &saved_adr_raw).unwrap();
    let staged_mismatch_rep =
        execute_ci_check(&ci_opts(&ws, Some("HEAD"), Some("HEAD"), None, false));
    assert_eq!(
        staged_mismatch_rep.exit_code, POLICY_TAMPER_DETECTED,
        "pre-commit must validate staged ledger against staged ADR, not worktree ADR"
    );
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&ws)
            .args(["add", "docs/adr/ADR-9001-lock.md"])
            .status()
            .unwrap()
            .success()
    );

    let tree_rep = execute_ci_check(&ci_opts(&ws, Some("HEAD"), None, Some(&tree_1of2), true));
    assert_eq!(
        tree_rep.exit_code, POLICY_TAMPER_DETECTED,
        "--head-tree 1/2 must fail closed EXIT 78 even with --policy-approved"
    );

    // Add Bob's co-signature -> 2/2 commit passes EXIT 0, AND dirty `/workspace` tamper does NOT
    // poison commit-to-commit diff (`--base <base_sha> --head <good_sha>`)!
    e1.signatures.push(AdrLifecycleSignature {
        signer: "bob".into(),
        sig: s_bob.clone(),
        signed_at: Some("2026-12-20T10:01:00Z".into()),
    });
    let mut good_entries = BTreeMap::new();
    good_entries.insert("ADR-9001".into(), e1.clone());
    let good_ledger = AdrLifecycleLedger {
        schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
        ledger_id: ledger_id.clone(),
        revision: 1,
        entries: good_entries,
    };
    write_adr_lifecycle_ledger_atomic_nofollow(&ws, &good_ledger).unwrap();
    let good_sha = git_commit(&ws, "signed rev 1");

    // Dirty `/workspace` ledger with garbage -> commit-to-commit check MUST stay pure (EXIT 0)!
    fs::write(ws.join(ADR_LIFECYCLE_LEDGER_REL_PATH), "CORRUPT_WORKTREE").unwrap();
    let pure_rep = execute_ci_check(&ci_opts(&ws, Some(&base_sha), Some(&good_sha), None, false));
    assert_eq!(
        pure_rep.exit_code, EXIT_OK,
        "commit-to-commit check must read Git blobs strictly, ignoring dirty worktree: {:?}",
        pure_rep.policy_warnings
    );
    write_adr_lifecycle_ledger_atomic_nofollow(&ws, &good_ledger).unwrap();

    // 2. Sibling `_cortex/evil.txt` STILL fails EXIT 78 (exemption is strictly canonical ledger!).
    fs::write(ws.join("_cortex/evil.txt"), "evil").unwrap();
    let evil_sha = git_commit(&ws, "evil sibling");
    let evil_rep = execute_ci_check(&ci_opts(&ws, Some(&good_sha), Some(&evil_sha), None, false));
    assert_eq!(evil_rep.exit_code, POLICY_TAMPER_DETECTED);
    fs::remove_file(ws.join("_cortex/evil.txt")).unwrap();
    let clean_base = git_commit(&ws, "remove evil");

    // 3. Attack matrix — EVERY attack fails EXIT 78 EVEN WITH `policy_approved: true`!
    // (a) Delete `_cortex/adr_lifecycle.json`
    fs::remove_file(ws.join(ADR_LIFECYCLE_LEDGER_REL_PATH)).unwrap();
    let del_sha = git_commit(&ws, "delete ledger");
    assert_eq!(
        execute_ci_check(&ci_opts(&ws, Some(&clean_base), Some(&del_sha), None, true)).exit_code,
        POLICY_TAMPER_DETECTED,
        "deleting team ledger must fail EXIT 78 ignoring --policy-approved"
    );

    // (b) Mutate `ledger_id`
    let mut bad_id_ledger = good_ledger.clone();
    bad_id_ledger.ledger_id = "0".repeat(32);
    bad_id_ledger.revision = 2;
    bad_id_ledger.entries.get_mut("ADR-9001").unwrap().revision = 2;
    write_adr_lifecycle_ledger_atomic_nofollow(&ws, &bad_id_ledger).unwrap();
    let bad_id_sha = git_commit(&ws, "mutate ledger_id");
    assert_eq!(
        execute_ci_check(&ci_opts(&ws, Some(&clean_base), Some(&bad_id_sha), None, true)).exit_code,
        POLICY_TAMPER_DETECTED,
        "mutating ledger_id must fail EXIT 78 ignoring --policy-approved"
    );

    // (d) Stuffing Bob's stale rev-1 signature verbatim into a rev-2 semantic change (even when
    //     Alice + Carol satisfy 2/2 quorum!) MUST fail EXIT 78!
    let mut e2_stuffed = e1.clone();
    e2_stuffed.revision = 2;
    e2_stuffed.contest_status = AdrContestStatus::Contested;
    e2_stuffed.contest_reason = Some("Latency regression".into());
    e2_stuffed.updated_at = "2026-12-21T10:00:00Z".into();
    e2_stuffed.signatures.clear();
    let s2_alice = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-9001", &e2_stuffed).unwrap();
    let s2_carol = sign_adr_lifecycle_sshsig(&carol_kp, &ledger_id, "ADR-9001", &e2_stuffed).unwrap();
    e2_stuffed.signatures.push(AdrLifecycleSignature {
        signer: "alice".into(),
        sig: s2_alice,
        signed_at: Some("2026-12-21T10:00:00Z".into()),
    });
    e2_stuffed.signatures.push(AdrLifecycleSignature {
        signer: "carol".into(),
        sig: s2_carol,
        signed_at: Some("2026-12-21T10:01:00Z".into()),
    });
    // Append Bob's stale rev-1 signature verbatim (previously skipped when `base_sigs` was passed on semantic change).
    e2_stuffed.signatures.push(AdrLifecycleSignature {
        signer: "bob".into(),
        sig: s_bob,
        signed_at: Some("2026-12-20T10:01:00Z".into()),
    });
    let mut stuffed_entries = BTreeMap::new();
    stuffed_entries.insert("ADR-9001".into(), e2_stuffed);
    write_adr_lifecycle_ledger_atomic_nofollow(
        &ws,
        &AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
            ledger_id: ledger_id.clone(),
            revision: 2,
            entries: stuffed_entries,
        },
    )
    .unwrap();
    let stuffed_sha = git_commit(&ws, "stale sig stuffed on rev 2");
    assert_eq!(
        execute_ci_check(&ci_opts(&ws, Some(&clean_base), Some(&stuffed_sha), None, true)).exit_code,
        POLICY_TAMPER_DETECTED,
        "stale rev-1 signature stuffed onto rev-2 semantic change must fail EXIT 78"
    );

    // (e) Empty `entries: {}`
    fs::write(
        ws.join(ADR_LIFECYCLE_LEDGER_REL_PATH),
        format!(
            "{{\"schema_version\":\"1.0\",\"ledger_id\":\"{ledger_id}\",\"revision\":2,\"entries\":{{}}}}\n"
        ),
    )
    .unwrap();
    let empty_sha = git_commit(&ws, "empty entries");
    assert_eq!(
        execute_ci_check(&ci_opts(&ws, Some(&clean_base), Some(&empty_sha), None, true)).exit_code,
        POLICY_TAMPER_DETECTED,
        "empty entries must fail EXIT 78 ignoring --policy-approved"
    );

    // (d) Revision step > 64 (jump 1 -> 100)
    let mut jump_ledger = good_ledger.clone();
    jump_ledger.revision = 100;
    jump_ledger.entries.get_mut("ADR-9001").unwrap().revision = 100;
    write_adr_lifecycle_ledger_atomic_nofollow(&ws, &jump_ledger).unwrap();
    let jump_sha = git_commit(&ws, "jump rev");
    assert_eq!(
        execute_ci_check(&ci_opts(&ws, Some(&clean_base), Some(&jump_sha), None, true)).exit_code,
        POLICY_TAMPER_DETECTED,
        "revision jump > 64 must fail EXIT 78 ignoring --policy-approved"
    );

    // (e) Simultaneous unsigned target-ADR edit alongside re-signed ledger fails EXIT 78!
    let hacked_body = "## Decision\nDisable all distributed locks.";
    let hacked_hash = blake3::hash(hacked_body.as_bytes()).to_hex().to_string();
    let hacked_draft = format!(
        "---\nuid: ADR-9001\ntitle: \"Distributed Lock Protocol\"\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2024-01-01T00:00:00Z\nreview_horizon_days: 90\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {hacked_hash}\n---\n\n{hacked_body}\n"
    );
    let parsed_h = parse_markdown_adr(&hacked_draft).unwrap();
    let hacked_bound = adr_frontmatter_signing_digest(&parsed_h.frontmatter, &hacked_hash);
    fs::write(ws.join("docs/adr/ADR-9001-lock.md"), &hacked_draft).unwrap();
    let mut sim_e = AdrLifecycleEntry {
        revision: 2,
        target_bound_digest: hacked_bound,
        status: AdrLifecycleStatus::Active,
        last_reviewed_at: Some("2026-12-21T10:00:00Z".into()),
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: None,
        superseded_by: None,
        reason: None,
        updated_at: "2026-12-21T10:00:00Z".into(),
        signatures: Vec::new(),
    };
    let sa2 = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-9001", &sim_e).unwrap();
    let sb2 = sign_adr_lifecycle_sshsig(&bob_kp, &ledger_id, "ADR-9001", &sim_e).unwrap();
    sim_e.signatures.push(AdrLifecycleSignature { signer: "alice".into(), sig: sa2, signed_at: None });
    sim_e.signatures.push(AdrLifecycleSignature { signer: "bob".into(), sig: sb2, signed_at: None });
    let mut sim_entries = BTreeMap::new();
    sim_entries.insert("ADR-9001".into(), sim_e);
    write_adr_lifecycle_ledger_atomic_nofollow(
        &ws,
        &AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
            ledger_id: ledger_id.clone(),
            revision: 2,
            entries: sim_entries,
        },
    )
    .unwrap();
    let sim_sha = git_commit(&ws, "simultaneous unsigned adr edit");
    assert_eq!(
        execute_ci_check(&ci_opts(&ws, Some(&clean_base), Some(&sim_sha), None, true)).exit_code,
        POLICY_TAMPER_DETECTED,
        "simultaneous unsigned target ADR edit must fail EXIT 78"
    );

    // 4. Unborn HEAD with unsigned team ledger fails EXIT 78!
    let unborn_ws = tmp.path().join("unborn");
    fs::create_dir_all(unborn_ws.join("docs/adr")).unwrap();
    fs::create_dir_all(unborn_ws.join("_genesis")).unwrap();
    init_git(&unborn_ws);
    fs::write(
        unborn_ws.join("_genesis/maintainers.toml"),
        format!("version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nrole = \"architect\"\npubkey = \"{alice_pub}\"\n"),
    )
    .unwrap();
    fs::write(unborn_ws.join("docs/adr/ADR-9001-lock.md"), &adr1).unwrap();
    let mut unsigned_entries = BTreeMap::new();
    unsigned_entries.insert(
        "ADR-9001".into(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: bound1,
            status: AdrLifecycleStatus::Active,
            last_reviewed_at: Some("2026-12-20T10:00:00Z".into()),
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: None,
            superseded_by: None,
            reason: None,
            updated_at: "2026-12-20T10:00:00Z".into(),
            signatures: Vec::new(),
        },
    );
    write_adr_lifecycle_ledger_atomic_nofollow(
        &unborn_ws,
        &AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
            ledger_id,
            revision: 1,
            entries: unsigned_entries,
        },
    )
    .unwrap();
    let unborn_rep = execute_ci_check(&ci_opts(&unborn_ws, None, None, None, true));
    assert_eq!(
        unborn_rep.exit_code, POLICY_TAMPER_DETECTED,
        "unborn HEAD with unsigned team ledger must fail closed EXIT 78"
    );

    // Unborn `HEAD` with `--policy-dir`: trusted `policy_dir/_genesis/maintainers.toml` MUST NOT
    // be bypassed by an attacker injecting their own key into `workspace/_genesis/maintainers.toml`!
    let trusted_policy_dir = tmp.path().join("trusted-policy");
    fs::create_dir_all(trusted_policy_dir.join("_genesis")).unwrap();
    fs::copy(
        unborn_ws.join("_genesis/maintainers.toml"),
        trusted_policy_dir.join("_genesis/maintainers.toml"),
    )
    .unwrap();
    let (mallory_kp, mallory_pub) = gen_key(&keys, "mallory");
    fs::write(
        unborn_ws.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"mallory\"\nrole = \"security\"\npubkey = \"{mallory_pub}\"\n"
        ),
    )
    .unwrap();
    let (m_adr, m_bound) = make_team_adr(
        "ADR-9001",
        "Mallory Forged ADR",
        "## Decision\nForged by mallory.",
        &[("mallory", &mallory_kp)],
    );
    fs::write(unborn_ws.join("docs/adr/ADR-9001-policy.md"), &m_adr).unwrap();
    let m_ledger_id = generate_adr_lifecycle_ledger_id().unwrap();
    let mut m_entry = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: m_bound,
        status: AdrLifecycleStatus::Active,
        last_reviewed_at: Some("2026-12-20T10:00:00Z".into()),
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: None,
        superseded_by: None,
        reason: None,
        updated_at: "2026-12-20T10:00:00Z".into(),
        signatures: Vec::new(),
    };
    let m_sig = sign_adr_lifecycle_sshsig(&mallory_kp, &m_ledger_id, "ADR-9001", &m_entry).unwrap();
    m_entry.signatures.push(AdrLifecycleSignature {
        signer: "mallory".into(),
        sig: m_sig,
        signed_at: None,
    });
    let mut m_entries = BTreeMap::new();
    m_entries.insert("ADR-9001".into(), m_entry);
    write_adr_lifecycle_ledger_atomic_nofollow(
        &unborn_ws,
        &AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
            ledger_id: m_ledger_id,
            revision: 1,
            entries: m_entries,
        },
    )
    .unwrap();
    let mut unborn_pdir_opts = ci_opts(&unborn_ws, None, None, None, true);
    unborn_pdir_opts.policy_dir = Some(trusted_policy_dir);
    let unborn_pdir_rep = execute_ci_check(&unborn_pdir_opts);
    assert_eq!(
        unborn_pdir_rep.exit_code, POLICY_TAMPER_DETECTED,
        "unborn HEAD with --policy-dir must ignore attacker-replaced workspace maintainers.toml"
    );
}

#[test]
fn stateless_fallback_offline_revocation_review_due_tamper_and_dedup_parity() {
    let tmp = TempDir::new("offline-lc");
    let ws = tmp.path().join("repo");
    let keys = tmp.path().join("keys");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(&keys).unwrap();
    init_git(&ws);

    let (alice_kp, alice_pub) = gen_key(&keys, "alice");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!("version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nrole = \"security\"\npubkey = \"{alice_pub}\"\n"),
    )
    .unwrap();
    let (adr_old, bound_old) = make_team_adr(
        "ADR-9101",
        "Legacy Memcached Session Store",
        "## Decision\nStore authentication sessions in unencrypted Memcached cluster.",
        &[("alice", &alice_kp)],
    );
    let (adr_active, bound_active) = make_team_adr(
        "ADR-9102",
        "Encrypted Redis Session Store",
        "## Decision\nStore authentication sessions in TLS-encrypted Redis cluster.",
        &[("alice", &alice_kp)],
    );
    fs::write(ws.join("docs/adr/ADR-9101-old.md"), &adr_old).unwrap();
    fs::write(ws.join("docs/adr/ADR-9102-new.md"), &adr_active).unwrap();

    let ledger_id = generate_adr_lifecycle_ledger_id().unwrap();
    let mut e_old = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: bound_old,
        status: AdrLifecycleStatus::Deprecated,
        last_reviewed_at: None,
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: Some(AdrRevocationKind::SupersededByEvolution),
        superseded_by: Some("ADR-9102".into()),
        reason: Some("Moved to TLS Redis".into()),
        updated_at: "2026-12-20T10:00:00Z".into(),
        signatures: Vec::new(),
    };
    let s1 = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-9101", &e_old).unwrap();
    e_old.signatures.push(AdrLifecycleSignature { signer: "alice".into(), sig: s1, signed_at: None });

    let mut e_act = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: bound_active,
        status: AdrLifecycleStatus::Active,
        last_reviewed_at: Some("2026-12-20T10:00:00Z".into()),
        contest_status: AdrContestStatus::Contested,
        contest_reason: Some("Latency under failover".into()),
        revocation_kind: None,
        superseded_by: None,
        reason: None,
        updated_at: "2026-12-20T10:00:00Z".into(),
        signatures: Vec::new(),
    };
    let s2 = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-9102", &e_act).unwrap();
    e_act.signatures.push(AdrLifecycleSignature { signer: "alice".into(), sig: s2, signed_at: None });

    let mut entries = BTreeMap::new();
    entries.insert("ADR-9101".into(), e_old);
    entries.insert("ADR-9102".into(), e_act);
    write_adr_lifecycle_ledger_atomic_nofollow(
        &ws,
        &AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
            ledger_id: ledger_id.clone(),
            revision: 1,
            entries: entries.clone(),
        },
    )
    .unwrap();

    // 1. Revoked-only query (`Memcached`) MUST surface `<revoked_decisions>` with ADR-9101,
    //    `superseded_by="ADR-9102"`, `revocation_kind="superseded_by_evolution"`,
    //    and zero `<active_decisions>`!
    let xml = build_stateless_offline_xml_fallback(&ws, "Memcached")
        .expect("expected XML snapshot for revoked-only query");
    assert!(xml.contains("<revoked_decisions>"), "revoked-only query must emit <revoked_decisions>: {xml}");
    assert!(xml.contains("uid=\"ADR-9101\""), "missing ADR-9101 in revoked: {xml}");
    assert!(xml.contains("superseded_by=\"ADR-9102\""), "missing superseded_by: {xml}");
    assert!(xml.contains("revocation_kind=\"superseded_by_evolution\""), "missing revocation_kind: {xml}");
    assert!(!xml.contains("<active_decisions>"), "deprecated ADR-9101 must not appear active: {xml}");

    // 2. Active query (`Redis`) shows ADR-9102 with `contest_status="contested"` & `last_reviewed="2026-12-20"`
    //    and `review_due` cleared!
    let act_xml = build_stateless_offline_xml_fallback(&ws, "TLS encrypted Redis session store")
        .expect("expected XML snapshot for active query");
    assert!(act_xml.contains("contest_status=\"contested\""), "missing contest_status: {act_xml}");
    assert!(act_xml.contains("last_reviewed=\"2026-12-20\""), "missing last_reviewed: {act_xml}");
    assert!(!act_xml.contains("review_due=\"true\""), "reaffirmed ADR-9102 must not be review_due: {act_xml}");

    // 3. Offline dedup suppresses repeated identical revoked turn on turn 2.
    let sess_key = format!("sess-offline-rev-{}", std::process::id());
    let turn1 = build_stateless_offline_xml_fallback_deduped(
        &ws,
        "unencrypted Memcached session store ADR-9101",
        Some(&sess_key),
    );
    assert!(matches!(turn1, StatelessFallbackOutcome::Emit(_)), "turn 1 must emit: {turn1:?}");
    let turn2 = build_stateless_offline_xml_fallback_deduped(
        &ws,
        "unencrypted Memcached session store ADR-9101",
        Some(&sess_key),
    );
    assert!(
        matches!(turn2, StatelessFallbackOutcome::AlreadyEmittedForSession),
        "identical offline revoked turn 2 must be dedup-suppressed, got {turn2:?}"
    );

    // 3b. Adding a `local_only` ADR entry in `_cortex/adr_lifecycle.json` MUST be silently
    //     excluded from offline `cloud_llm` recall without bricking public ADRs with false tamper!
    let local_body = "## Decision\nKeep local_only vault topology private.";
    let local_stamp = blake3::hash(local_body.as_bytes()).to_hex().to_string();
    let local_raw = format!(
        "---\nuid: ADR-9150\ntitle: Local Vault\nsensitivity: local_only\nreversibility: one_way_door\nvalid_from: 2026-01-01T00:00:00Z\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {local_stamp}\n---\n\n{local_body}\n"
    );
    let local_parsed = parse_markdown_adr(&local_raw).unwrap();
    let local_bound = adr_frontmatter_signing_digest(&local_parsed.frontmatter, &local_stamp);
    fs::write(ws.join("docs/adr/ADR-9150-local.md"), &local_raw).unwrap();
    let mut entries_with_local = entries.clone();
    entries_with_local.insert(
        "ADR-9150".into(),
        AdrLifecycleEntry {
            revision: 1,
            target_bound_digest: local_bound,
            status: AdrLifecycleStatus::Active,
            last_reviewed_at: Some("2026-12-20T10:00:00Z".into()),
            contest_status: AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: None,
            superseded_by: None,
            reason: None,
            updated_at: "2026-12-20T10:00:00Z".into(),
            signatures: Vec::new(),
        },
    );
    write_adr_lifecycle_ledger_atomic_nofollow(
        &ws,
        &AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
            ledger_id: ledger_id.clone(),
            revision: 2,
            entries: entries_with_local,
        },
    )
    .unwrap();
    let local_ok_xml = build_stateless_offline_xml_fallback(&ws, "TLS encrypted Redis session store")
        .expect("local_only ledger entry must NOT brick public offline recall");
    assert!(
        !local_ok_xml.contains("POLICY_TAMPER_DETECTED"),
        "local_only ledger entry must not emit false tamper: {local_ok_xml}"
    );
    assert!(local_ok_xml.contains("ADR-9102"), "public ADR-9102 must still render");
    assert!(!local_ok_xml.contains("ADR-9150"), "local_only ADR-9150 must never leak");

    // 4. Ledger targeting a stamped `PROVISIONAL` draft (`ADR-9199`) MUST fail closed with
    //    `POLICY_TAMPER_DETECTED` and NEVER surface `ADR-9199` in `<revoked_decisions>`.
    let prov_body = "## Decision\nUnsealed draft Memcached fallback must stay hidden.";
    let prov_stamp = blake3::hash(prov_body.as_bytes()).to_hex().to_string();
    let prov_raw = format!(
        "---\nuid: ADR-9199\ntitle: Provisional Draft Memcached\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2026-01-01T00:00:00Z\nepistemic_status: PROVISIONAL\nstamped_blake3: {prov_stamp}\n---\n\n{prov_body}\n"
    );
    let prov_parsed = parse_markdown_adr(&prov_raw).unwrap();
    let prov_bound = adr_frontmatter_signing_digest(&prov_parsed.frontmatter, &prov_stamp);
    fs::write(ws.join("docs/adr/ADR-9199-draft.md"), &prov_raw).unwrap();
    let mut e_prov = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: prov_bound,
        status: AdrLifecycleStatus::Deprecated,
        last_reviewed_at: None,
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: Some(AdrRevocationKind::OutOfScope),
        superseded_by: None,
        reason: Some("Provisional must fail closed".into()),
        updated_at: "2026-12-20T10:00:00Z".into(),
        signatures: Vec::new(),
    };
    let s_prov = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-9199", &e_prov).unwrap();
    e_prov.signatures.push(AdrLifecycleSignature { signer: "alice".into(), sig: s_prov, signed_at: None });
    entries.insert("ADR-9199".into(), e_prov);
    write_adr_lifecycle_ledger_atomic_nofollow(
        &ws,
        &AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
            ledger_id,
            revision: 2,
            entries,
        },
    )
    .unwrap();
    let prov_res = build_stateless_offline_xml_fallback(&ws, "Memcached")
        .expect("PROVISIONAL target in ledger must emit fail-closed tamper banner");
    assert!(
        prov_res.contains("POLICY_TAMPER_DETECTED"),
        "PROVISIONAL target in ledger must trigger POLICY_TAMPER_DETECTED: {prov_res}"
    );
    assert!(
        !prov_res.contains("<revoked_decisions>"),
        "PROVISIONAL target must NEVER surface in <revoked_decisions>: {prov_res}"
    );

    // 5. Tampered ledger -> fail-closed tamper banner with zero ADR injection!
    fs::write(ws.join(ADR_LIFECYCLE_LEDGER_REL_PATH), "{ corrupt").unwrap();
    let tampered = build_stateless_offline_xml_fallback(&ws, "Redis")
        .expect("tampered ledger must emit tamper warning banner");
    assert!(
        tampered.contains("POLICY_TAMPER") || tampered.contains("TAMPER"),
        "tampered ledger must emit tamper warning banner: {tampered}"
    );
    assert!(
        !tampered.contains("ADR-9102"),
        "tampered ledger must inject zero workspace ADRs: {tampered}"
    );
}

#[test]
fn session_dedup_all_4_sites_xml_zero_overhead_and_revoked_invalidation() {
    let cache = SessionDedupCache::new();
    let scope = compute_scoped_session_key("sess-lc", "ws:dedup", "cloud_llm", None);

    // 1. XML 0-byte overhead when lifecycle attributes are unset.
    let plain_node = RecallNodeItem {
        uid: "ADR-D1".into(),
        node_type: "Decision".into(),
        title: "Plain".into(),
        body: "Keep it plain.".into(),
        epistemic_status: "HUMAN_VERIFIED".into(),
        reversibility: "one_way_door".into(),
        sensitivity: "shareable".into(),
        omitted_clauses: 0,
        valid_from: Some("2026-01-01T00:00:00Z".into()),
        review_due: false,
        amended_by: Vec::new(),
        conflicts_with: Vec::new(),
        last_reviewed_at: None,
        contest_status: None,
    };
    let rep_plain = render_cortex_context_xml_with_report_for_query(
        "deadbeef01234567deadbeef01234567",
        &RecallEnvelopeData {
            active_nodes: vec![plain_node.clone()],
            ..RecallEnvelopeData::default()
        },
        1200,
        None,
    )
    .unwrap();
    assert!(!rep_plain.xml.contains("last_reviewed="));
    assert!(!rep_plain.xml.contains("contest_status="));
    assert!(!rep_plain.xml.contains("revocation_kind="));

    // 2. Active node dedup invalidates when `last_reviewed_at` or `contest_status` changes!
    let mut wal_seqs = HashMap::new();
    wal_seqs.insert("ADR-D1".to_string(), 10u64);
    let data_v1 = RecallEnvelopeData {
        active_nodes: vec![plain_node.clone()],
        ..RecallEnvelopeData::default()
    };
    let (f1, _, _) = cache.filter_envelope_scoped(Some(&scope), data_v1.clone(), &wal_seqs);
    assert_eq!(f1.active_nodes.len(), 1);
    let r1 = render_cortex_context_xml_with_report_for_query("deadbeef01234567deadbeef01234567", &f1, 1200, None).unwrap();
    cache.record_rendered_scoped(Some(&scope), &f1, &r1, &wal_seqs);

    let (f1_dup, _, _) = cache.filter_envelope_scoped(Some(&scope), data_v1, &wal_seqs);
    assert!(f1_dup.active_nodes.is_empty(), "unchanged active node must dedup");

    let mut contested_node = plain_node;
    contested_node.contest_status = Some("contested".into());
    let data_v2 = RecallEnvelopeData {
        active_nodes: vec![contested_node],
        ..RecallEnvelopeData::default()
    };
    let (f2, _, _) = cache.filter_envelope_scoped(Some(&scope), data_v2, &wal_seqs);
    assert_eq!(
        f2.active_nodes.len(),
        1,
        "contest_status change must invalidate active dedup even at same wal_seq"
    );

    // 3. `sent_revoked` invalidates on `superseded_by` or `revocation_kind` change EVEN WHEN
    //    `node_wal_seqs` contains the UID!
    let mut rev_wal = HashMap::new();
    rev_wal.insert("ADR-R1".to_string(), 42u64);
    let rev1 = RevokedDecisionItem {
        uid: "ADR-R1".into(),
        title: "Old Auth".into(),
        body: "Replaced.".into(),
        sensitivity: "shareable".into(),
        superseded_by: None,
        revocation_kind: Some("failed_in_production".into()),
    };
    let rd1 = RecallEnvelopeData {
        revoked_decisions: vec![rev1.clone()],
        ..RecallEnvelopeData::default()
    };
    let (rf1, _, _) = cache.filter_envelope_scoped(Some(&scope), rd1.clone(), &rev_wal);
    assert_eq!(rf1.revoked_decisions.len(), 1);
    let rr1 = render_cortex_context_xml_with_report_for_query("deadbeef01234567deadbeef01234567", &rf1, 1200, None).unwrap();
    cache.record_rendered_scoped(Some(&scope), &rf1, &rr1, &rev_wal);

    let (rf1_dup, _, _) = cache.filter_envelope_scoped(Some(&scope), rd1, &rev_wal);
    assert!(rf1_dup.revoked_decisions.is_empty());

    let mut rev2 = rev1;
    rev2.superseded_by = Some("ADR-R2".into());
    let rd2 = RecallEnvelopeData {
        revoked_decisions: vec![rev2],
        ..RecallEnvelopeData::default()
    };
    let (rf2, _, _) = cache.filter_envelope_scoped(Some(&scope), rd2, &rev_wal);
    assert_eq!(
        rf2.revoked_decisions.len(),
        1,
        "superseded_by change must invalidate sent_revoked even when wal_seq is present"
    );
}

#[test]
fn adr_site_excludes_ledger_deprecated_renders_badges_and_omits_contest_reason() {
    let tmp = TempDir::new("site-lc");
    let ws = tmp.path().join("repo");
    let keys = tmp.path().join("keys");
    let out_dir = tmp.path().join("portal");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(&keys).unwrap();
    init_git(&ws);

    let (alice_kp, alice_pub) = gen_key(&keys, "alice");
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!("version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nrole = \"architect\"\npubkey = \"{alice_pub}\"\n"),
    )
    .unwrap();
    let (adr_active, bound_active) = make_team_adr(
        "ADR-9201",
        "Portal Visible Contested ADR",
        "## Decision\nKeep public portal static.",
        &[("alice", &alice_kp)],
    );
    let (adr_dep, bound_dep) = make_team_adr(
        "ADR-9202",
        "Portal Hidden Deprecated ADR",
        "## Decision\nDeprecated approach.",
        &[("alice", &alice_kp)],
    );
    fs::write(ws.join("docs/adr/ADR-9201-active.md"), &adr_active).unwrap();
    fs::write(ws.join("docs/adr/ADR-9202-dep.md"), &adr_dep).unwrap();

    let ledger_id = generate_adr_lifecycle_ledger_id().unwrap();
    let mut e_act = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: bound_active,
        status: AdrLifecycleStatus::Active,
        last_reviewed_at: Some("2026-12-20T10:00:00Z".into()),
        contest_status: AdrContestStatus::Contested,
        contest_reason: Some("PRIVATE_CONTEST_DETAIL_NEVER_ON_PORTAL".into()),
        revocation_kind: None,
        superseded_by: None,
        reason: None,
        updated_at: "2026-12-20T10:00:00Z".into(),
        signatures: Vec::new(),
    };
    let s1 = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-9201", &e_act).unwrap();
    e_act.signatures.push(AdrLifecycleSignature { signer: "alice".into(), sig: s1, signed_at: None });

    let mut e_dep = AdrLifecycleEntry {
        revision: 1,
        target_bound_digest: bound_dep,
        status: AdrLifecycleStatus::Deprecated,
        last_reviewed_at: None,
        contest_status: AdrContestStatus::None,
        contest_reason: None,
        revocation_kind: Some(AdrRevocationKind::FailedInProduction),
        superseded_by: None,
        reason: Some("PRIVATE_DEPRECATION_INCIDENT_NEVER_ON_PORTAL".into()),
        updated_at: "2026-12-20T10:00:00Z".into(),
        signatures: Vec::new(),
    };
    let s2 = sign_adr_lifecycle_sshsig(&alice_kp, &ledger_id, "ADR-9202", &e_dep).unwrap();
    e_dep.signatures.push(AdrLifecycleSignature { signer: "alice".into(), sig: s2, signed_at: None });

    let mut entries = BTreeMap::new();
    entries.insert("ADR-9201".into(), e_act);
    entries.insert("ADR-9202".into(), e_dep);
    write_adr_lifecycle_ledger_atomic_nofollow(
        &ws,
        &AdrLifecycleLedger {
            schema_version: ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.into(),
            ledger_id,
            revision: 1,
            entries,
        },
    )
    .unwrap();

    // Run `cortex adr site` WITHOUT SQLite DB (`db_opt = None`)!
    let code = run_adr_site_cli_impl(out_dir.clone(), Some(ws.clone()), None, true);
    assert_eq!(code, ExitCode::from(EXIT_OK));

    let html = fs::read_to_string(out_dir.join("index.html")).unwrap();
    let json_raw = fs::read_to_string(out_dir.join("portal-data.json")).unwrap();
    assert!(html.contains("ADR-9201"), "active ADR must appear in HTML");
    assert!(html.contains("Reviewed: 2026-12-20"), "Reviewed badge missing: {html}");
    assert!(html.contains("CONTESTED"), "CONTESTED badge missing: {html}");
    assert!(!html.contains("ADR-9202"), "ledger-deprecated ADR-9202 must be excluded from portal HTML");
    assert!(!json_raw.contains("ADR-9202"), "ledger-deprecated ADR-9202 must be excluded from portal JSON");
    assert!(
        !html.contains("PRIVATE_CONTEST_DETAIL_NEVER_ON_PORTAL")
            && !json_raw.contains("PRIVATE_CONTEST_DETAIL_NEVER_ON_PORTAL"),
        "public portal must NEVER leak free-form contest_reason"
    );
    assert!(
        !html.contains("PRIVATE_DEPRECATION_INCIDENT_NEVER_ON_PORTAL")
            && !json_raw.contains("PRIVATE_DEPRECATION_INCIDENT_NEVER_ON_PORTAL"),
        "public portal must NEVER leak free-form deprecation reason"
    );

    // Removing all `.md` files while keeping a team `_cortex/adr_lifecycle.json` MUST still run
    // ledger verification and fail closed EXIT 78 instead of short-circuiting open!
    fs::remove_file(ws.join("docs/adr/ADR-9201-active.md")).unwrap();
    fs::remove_file(ws.join("docs/adr/ADR-9202-dep.md")).unwrap();
    let code_empty_md = run_adr_site_cli_impl(out_dir, Some(ws), None, true);
    assert_eq!(
        code_empty_md,
        ExitCode::from(POLICY_TAMPER_DETECTED),
        "adr site with zero .md files must still verify _cortex/adr_lifecycle.json and fail closed EXIT 78"
    );
}

#[test]
fn upgrade_catalog_dual_registration_backfill_guard_and_consolidate_horizon() {
    let tmp = TempDir::new("catalog-backfill-cons");
    let ws = tmp.path().join("repo");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex")).unwrap();
    init_git(&ws);

    // 1. `upgrade/catalog.rs` dual registration of `_cortex/adr_lifecycle.json`.
    assert!(is_explicit_user_data_path(ADR_LIFECYCLE_LEDGER_REL_PATH));
    fs::write(ws.join(ADR_LIFECYCLE_LEDGER_REL_PATH), "{}\n").unwrap();
    let discovered = discover_user_data_paths(&ws);
    assert!(
        discovered.iter().any(|p| p == ADR_LIFECYCLE_LEDGER_REL_PATH),
        "discover_user_data_paths must include _cortex/adr_lifecycle.json: {discovered:?}"
    );

    // 2. `adr_sync_guard.rs` backfill fix: a legacy ADR reaffirmed BEFORE frontmatter lists are
    //    backfilled has `adr_epistemic_meta = Some(empty lists + last_reviewed_at)` and MUST NOT
    //    block initial frontmatter backfill without `--allow-restamp`!
    let db = tmp.path().join("cortex.sqlite");
    let ns = resolve_workspace_namespace(&ws, None);
    let legacy_md = "---\nuid: ADR-9301\ntitle: Legacy Backfill ADR\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2025-01-01T00:00:00Z\nepistemic_status: PROVISIONAL\n---\n\n## Decision\nKeep initial backfill clean.\n";
    let stamped_legacy = stamp_markdown_document(
        legacy_md,
        "docs/adr/ADR-9301-legacy.md",
        "2025-01-01T00:00:00Z",
    )
    .unwrap()
    .0;
    let adr_path = ws.join("docs/adr/ADR-9301-legacy.md");
    fs::write(&adr_path, &stamped_legacy).unwrap();
    let engine = CortexEngine::open(&db, None, None, None, 2).unwrap();
    sync_and_approve_locally_stamped_adr_with_options(
        &engine,
        &adr_path,
        "ADR-9301",
        &ns,
        "2025-01-01T00:00:00Z",
        false,
    )
    .expect("initial stamp sync");

    // Reaffirm ADR-9301 -> creates `adr_epistemic_meta` row with empty 4 lists + `last_reviewed_at`!
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        upsert_adr_epistemic_lifecycle(
            &conn,
            &ns,
            "ADR-9301",
            Some("2026-12-10T00:00:00Z"),
            "none",
            None,
            None,
            "2026-12-10T00:00:00Z",
        )
        .unwrap();
    }

    // Backfill `assumptions:` onto the exact same unchanged ADR body WITHOUT `--allow-restamp`!
    let backfilled_md = "---\nuid: ADR-9301\ntitle: Legacy Backfill ADR\nsensitivity: shareable\nreversibility: one_way_door\nvalid_from: 2025-01-01T00:00:00Z\nassumptions:\n  - Single writer per host\nepistemic_status: PROVISIONAL\n---\n\n## Decision\nKeep initial backfill clean.\n";
    let stamped_backfill = stamp_markdown_document(
        backfilled_md,
        "docs/adr/ADR-9301-legacy.md",
        "2026-12-11T00:00:00Z",
    )
    .unwrap()
    .0;
    fs::write(&adr_path, &stamped_backfill).unwrap();
    sync_and_approve_locally_stamped_adr_with_options(
        &engine,
        &adr_path,
        "ADR-9301",
        &ns,
        "2026-12-11T00:00:00Z",
        false, // allow_restamp = false -> MUST SUCCEED because prior 4 frontmatter lists were empty!
    )
    .expect("initial frontmatter backfill after reaffirmation must NOT require --allow-restamp");

    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let meta = get_adr_epistemic_meta(&conn, &ns, "ADR-9301").unwrap().unwrap();
        assert_eq!(meta.assumptions, vec!["Single writer per host".to_string()]);
        assert_eq!(meta.last_reviewed_at.as_deref(), Some("2026-12-10T00:00:00Z"));
    }

    // 3. `consolidate_cmd`: reaffirmed ADR clears `expired_review_horizon`, and exact `>=` boundary fires.
    let node = NodeRecord {
        rowid_id: 1,
        uid: "ADR-9401".into(),
        namespace: ns,
        node_type: NodeType::Decision,
        title: "Consolidation Horizon Test".into(),
        body: "Keep deterministic consolidation horizon.".into(),
        reversibility: Reversibility::OneWayDoor,
        epistemic_status: EpistemicStatus::HumanVerified,
        stage_status: StageStatus::Active,
        sensitivity: Sensitivity::Shareable,
        model_id: "deterministic-fnv1a-v1".into(),
        valid_from: "2024-01-01T00:00:00Z".into(),
        valid_until: None,
        rev_seq: 1,
        wal_seq: 1,
        origin_trace_id: None,
        review_horizon_days: 90,
        change_reason: None,
        created_at: "2024-01-01T00:00:00Z".into(),
        updated_at: "2024-01-01T00:00:00Z".into(),
    };
    let emb = DeterministicEmbedder::default();
    // Exactly 90 days after 2026-09-23 -> 2026-12-22: unified `>=` MUST flag!
    let mut rev_exact = HashMap::new();
    rev_exact.insert("ADR-9401".to_string(), "2026-09-23T00:00:00Z".to_string());
    let c_due = analyze_consolidation_candidates_with_embedder_and_reviews(
        std::slice::from_ref(&node),
        &rev_exact,
        &emb,
        "2026-12-22T00:00:00Z",
        0.95,
    );
    assert!(
        c_due.iter().any(|c| c.kind == "expired_review_horizon" && c.primary_uid == "ADR-9401"),
        "exact >= 90-day boundary must flag expired_review_horizon: {c_due:?}"
    );

    // Recent reaffirmation (2026-12-10) clears `expired_review_horizon`!
    let mut rev_fresh = HashMap::new();
    rev_fresh.insert("ADR-9401".to_string(), "2026-12-10T00:00:00Z".to_string());
    let c_fresh = analyze_consolidation_candidates_with_embedder_and_reviews(
        &[node],
        &rev_fresh,
        &emb,
        "2026-12-22T00:00:00Z",
        0.95,
    );
    assert!(
        !c_fresh.iter().any(|c| c.kind == "expired_review_horizon"),
        "reaffirmed ADR must clear expired_review_horizon: {c_fresh:?}"
    );

    let _ = ApprovalAttestation::Provisional;
}
