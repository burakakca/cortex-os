#![forbid(unsafe_code)]

use super::*;
use crate::adr::StagedAdrRawItem;
use crate::commands::adr_sync_guard::IncomingAdrSnapshot;
use cortex_core::{
    EpistemicStatus, NodeRecord, PolicyControls, PolicyTemplateKind, Sensitivity, StageStatus,
    adr_frontmatter_signing_digest, compute_policy_lock,
};

fn dummy_entry(uid: &str, high_risk: bool) -> PreStampStagedEntry {
    PreStampStagedEntry {
        raw_item: StagedAdrRawItem {
            relative_path: format!("docs/adr/{uid}.md"),
            raw_md: String::new(),
            raw_blake3: String::new(),
        },
        snapshot: IncomingAdrSnapshot {
            uid: uid.to_string(),
            title: "Test".to_string(),
            parsed_body: "Body".to_string(),
            canonical_body: "Body".to_string(),
            path_globs: Vec::new(),
            risk_tags: Vec::new(),
            amends: Vec::new(),
            assumptions: Vec::new(),
            revisit_if: Vec::new(),
            exclude_path_globs: Vec::new(),
            verified_by: Vec::new(),
            depends_on: Vec::new(),
            reversibility: Some(if high_risk {
                Reversibility::OneWayDoor
            } else {
                Reversibility::TwoWayDoor
            }),
            sensitivity: Some(Sensitivity::Shareable),
        },
        is_high_risk_frontmatter: high_risk,
        sensitivity_was_omitted: false,
        has_steelman_section: true,
        missing_one_way_sections: Vec::new(),
        hygiene_warnings: Vec::new(),
        is_unchanged_team_denied: false,
        has_modified_sealed_error: false,
        has_verified_team_approver: false,
    }
}

fn dummy_node(uid: &str, rev: Reversibility, nt: NodeType) -> NodeRecord {
    NodeRecord {
        rowid_id: 1,
        uid: uid.to_string(),
        namespace: "ws:test".to_string(),
        rev_seq: 1,
        wal_seq: 1,
        node_type: nt,
        title: "Test".to_string(),
        body: "Body".to_string(),
        reversibility: rev,
        epistemic_status: EpistemicStatus::Provisional,
        stage_status: StageStatus::Active,
        sensitivity: Sensitivity::Shareable,
        model_id: String::new(),
        valid_from: "2026-12-25T10:00:00Z".to_string(),
        valid_until: None,
        change_reason: None,
        origin_trace_id: None,
        review_horizon_days: 180,
        created_at: "2026-12-25T10:00:00Z".to_string(),
        updated_at: "2026-12-25T10:00:00Z".to_string(),
    }
}

#[test]
fn stamp_policy_prerequisites_and_db_verdict_quorum_enforce_parity() {
    let now = "2026-12-25T10:00:00Z";
    let tmp = std::env::temp_dir().join(format!("cx-stamp-prereq-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let lock = compute_policy_lock(
        &tmp,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &[],
    )
    .expect("compute balanced lock (quorum_one_way_door = 2)");

    let high = [dummy_entry("ADR-20261225-000011", true)];
    let low = [dummy_entry("ADR-20261225-000012", false)];

    let dummy_key = tmp.join("alice_ed25519");
    std::fs::write(&dummy_key, "mock-key-bytes").unwrap();
    let missing_key = tmp.join("missing_ed25519");
    let sym_key = tmp.join("sym_ed25519");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&dummy_key, &sym_key).unwrap();

    // 1. Solo repo with lock quorum > 1 rejects high-risk ADR (one_way_door or AXIOM) in BOTH modes.
    for no_db in [false, true] {
        let (code, msg) = validate_stamp_policy_prerequisites(
            &high,
            None,
            Some(&lock),
            None,
            None,
            no_db,
            now,
        )
        .expect_err("solo high-risk must fail closed");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(msg.contains("POLICY_TAMPER_DETECTED"), "{msg}");
    }

    // 2. Solo repo rejects `--sign-key` AND `--signer` (including whitespace) in BOTH modes.
    for no_db in [false, true] {
        for (s, k) in [
            (Some("alice"), Some(dummy_key.as_path())),
            (Some("alice"), None),
            (None, Some(dummy_key.as_path())),
            (Some("   "), None),
        ] {
            let (code, _) =
                validate_stamp_policy_prerequisites(&low, None, None, s, k, no_db, now)
                    .expect_err("solo signer/sign-key must fail closed");
            assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        }
    }

    // 3. Team repo enforces active signer, paired `--signer`/`--sign-key`, regular key file, and required key under `--no-db`.
    let reg = MaintainersRegistry::from_toml_str(
        "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
         [[maintainers]]\nid = \"alice\"\nrole = \"security\"\n\
         pubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly00000000000000000000 alice\"\n\n\
         [[maintainers]]\nid = \"revoked-bob\"\nrole = \"security\"\nrevoked_after = \"2026-01-01T00:00:00Z\"\n\
         pubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly11111111111111111111 bob\"\n",
    )
    .expect("parse registry");
    for bad_team in [
        (None, None, true),                                       // --no-db without key
        (Some("alice"), None, false),                             // --signer without --sign-key
        (None, Some(dummy_key.as_path()), false),                 // --sign-key without --signer
        (Some("ghost"), Some(dummy_key.as_path()), true),         // unknown maintainer
        (Some("revoked-bob"), Some(dummy_key.as_path()), true),   // revoked maintainer
        (Some("revoked-bob"), Some(dummy_key.as_path()), false),
        (Some("alice"), Some(sym_key.as_path()), false),          // symlinked sign-key
    ] {
        let (code, _) = validate_stamp_policy_prerequisites(
            &high,
            Some(&reg),
            None,
            bad_team.0,
            bad_team.1,
            bad_team.2,
            now,
        )
        .expect_err("invalid team signer/key combo must fail closed");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }
    let (miss_code, _) = validate_stamp_policy_prerequisites(
        &high,
        Some(&reg),
        None,
        Some("alice"),
        Some(missing_key.as_path()),
        false,
        now,
    )
    .expect_err("missing sign-key must fail pre-TTY");
    assert_eq!(miss_code, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    validate_stamp_policy_prerequisites(
        &high,
        Some(&reg),
        None,
        Some("alice"),
        Some(dummy_key.as_path()),
        true,
        now,
    )
    .expect("team --no-db with active signer+key succeeds");
    // Per ADR-20261225-4142C7: unsigned staged draft without signer+key fails closed pre-TTY in team DB-sync.
    let (unsigned_code, unsigned_msg) =
        validate_stamp_policy_prerequisites(&high, Some(&reg), None, None, None, false, now)
            .expect_err("team DB sync without signer+key must reject unsigned staged draft");
    assert_eq!(
        unsigned_code,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
    assert!(
        unsigned_msg.contains("POLICY_TAMPER_DETECTED"),
        "{unsigned_msg}"
    );
    // Already-signed staged file (`has_verified_team_approver == true`) may sync locally without `--sign-key`.
    let mut pre_signed = dummy_entry("ADR-20261225-000013", true);
    pre_signed.has_verified_team_approver = true;
    validate_stamp_policy_prerequisites(
        std::slice::from_ref(&pre_signed),
        Some(&reg),
        None,
        None,
        None,
        false,
        now,
    )
    .expect("team DB sync without signer+key succeeds when verified approver SSHSIG is present");
    // Mixed batch (1 signed + 1 unsigned) fails closed pre-TTY.
    let mixed = [pre_signed, dummy_entry("ADR-20261225-000014", false)];
    let (mixed_code, _) =
        validate_stamp_policy_prerequisites(&mixed, Some(&reg), None, None, None, false, now)
            .expect_err("mixed batch with unsigned draft must fail closed");
    assert_eq!(
        mixed_code,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );

    // 4. Solo DB-verdict quorum aligns `ExistingHumanVerifiedUnchanged` to node risk while keeping
    //    `RestampHumanVerified` unconditionally high-risk (ADR-20261225-4142C7).
    let existing_twd =
        dummy_node("ADR-20261225-000012", Reversibility::TwoWayDoor, NodeType::Decision);
    let existing_owd =
        dummy_node("ADR-20261225-000012", Reversibility::OneWayDoor, NodeType::Decision);
    let existing_axiom =
        dummy_node("ADR-20261225-000012", Reversibility::TwoWayDoor, NodeType::Axiom);
    let mut existing_const =
        dummy_node("ADR-20261225-000012", Reversibility::TwoWayDoor, NodeType::Decision);
    existing_const.epistemic_status = EpistemicStatus::Constitutional;

    for allowed_verdict in [
        CollisionVerdict::PromoteProvisional(existing_twd.clone()),
        CollisionVerdict::ExistingHumanVerifiedUnchanged(existing_twd.clone()),
    ] {
        enforce_solo_db_verdict_quorum(&low, &[allowed_verdict], None, Some(&lock))
            .expect("low-risk two_way_door Decision verdict must pass solo balanced lock");
    }
    for blocking_verdict in [
        CollisionVerdict::ExistingHumanVerifiedUnchanged(existing_owd),
        CollisionVerdict::ExistingHumanVerifiedUnchanged(existing_axiom.clone()),
        CollisionVerdict::ExistingHumanVerifiedUnchanged(existing_const),
        CollisionVerdict::RestampHumanVerified {
            existing: existing_twd.clone(),
            core_changed: true,
        },
        CollisionVerdict::RestampHumanVerified {
            existing: existing_twd,
            core_changed: false,
        },
        CollisionVerdict::PromoteProvisional(existing_axiom),
    ] {
        let (code, _) = enforce_solo_db_verdict_quorum(&low, &[blocking_verdict], None, Some(&lock))
            .expect_err("high-risk or restamp DB verdict must fail closed pre-PIN");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    }

    // 5. Bare-relative `--db foo.sqlite` resolves sibling `./events.sqlite`; invalid explicit paths yield `None`.
    assert_eq!(
        resolve_audit_events_db_if_available(Some(Path::new("foo.sqlite"))),
        Some(PathBuf::from("./events.sqlite"))
    );
    assert_eq!(
        resolve_audit_events_db_if_available(Some(Path::new("/tmp/x/foo.sqlite"))),
        Some(PathBuf::from("/tmp/x/events.sqlite"))
    );
    for invalid in ["", "/", ".", "..", "a/..", ":memory:"] {
        assert_eq!(
            resolve_audit_events_db_if_available(Some(Path::new(invalid))),
            None,
            "invalid explicit DB path `{invalid}` must yield None, never ambient home"
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn execute_stamp_no_db_and_db_sync_verify_purity_ordering_and_zero_phantom_audit() {
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let tmp = std::env::temp_dir().join(format!("cx-stamp-exec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let ws = tmp.join("ws");
    let fresh_home = tmp.join("fresh-home");
    std::fs::create_dir_all(ws.join("docs/adr")).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["init", "-q", "-b", "main"]).status().unwrap().success());

    let rel = "docs/adr/ADR-20261225-500001.md";
    let abs = ws.join(rel);
    let draft = "---\nuid: ADR-20261225-500001\ntitle: Exec Path Test\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Decision\nVerify DB-before-Markdown.\n";
    std::fs::write(&abs, draft).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["add", rel]).status().unwrap().success());
    let raw_items = crate::adr::collect_staged_adrs_raw_verified(&ws).unwrap();

    // 1. `execute_stamp_no_db` writes 0 `.git/cortex/` files and stamps cleanly.
    let rc_nodb = execute_stamp_no_db(&ws, &raw_items, "2026-12-25T10:00:00Z", None, None, false, false);
    assert_eq!(rc_nodb, ExitCode::from(EXIT_OK));
    assert!(!ws.join(".git/cortex").exists(), "--no-db must not create .git/cortex");
    assert!(std::fs::read_to_string(&abs).unwrap().contains("HUMAN_VERIFIED"));

    // Reset file to PROVISIONAL for DB-sync tests.
    std::fs::write(&abs, draft).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["add", rel]).status().unwrap().success());
    let raw_items = crate::adr::collect_staged_adrs_raw_verified(&ws).unwrap();

    // 2. Symlinked `events.sqlite` aborts `EXIT 78` BEFORE opening DB or mutating disk `.md`.
    std::fs::create_dir_all(&fresh_home).unwrap();
    let target_db = fresh_home.join("cortex.sqlite");
    symlink(tmp.join("evil-events.sqlite"), fresh_home.join("events.sqlite")).unwrap();
    let rc_sym = execute_stamp_db_sync(
        &ws,
        StampDbSyncRequest {
            explicit_db: None,
            target_db: target_db.clone(),
            items: raw_items.clone(),
            verified_channel: "tty_pin_verified".to_string(),
            now_iso: "2026-12-25T10:01:00Z".to_string(),
            signer: None,
            sign_key: None,
            allow_restamp: false,
            emit_json: false,
        },
        None,
        None,
    );
    assert_eq!(rc_sym, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert!(!target_db.exists(), "cortex.sqlite must not be created when events.sqlite is symlinked");
    assert_eq!(std::fs::read_to_string(&abs).unwrap(), draft);
    std::fs::remove_file(fresh_home.join("events.sqlite")).unwrap();

    // 3. `git add` failure (`.git/index.lock`) leaves 0 phantom `ADR_STAMP` audit records while SQLite synced.
    std::fs::write(ws.join(".git/index.lock"), b"lock").unwrap();
    let rc_lock = execute_stamp_db_sync(
        &ws,
        StampDbSyncRequest {
            explicit_db: None,
            target_db: target_db.clone(),
            items: raw_items.clone(),
            verified_channel: "tty_pin_verified".to_string(),
            now_iso: "2026-12-25T10:02:00Z".to_string(),
            signer: None,
            sign_key: None,
            allow_restamp: false,
            emit_json: false,
        },
        None,
        None,
    );
    assert_eq!(rc_lock, ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage));
    {
        let ledger = cortex_core::AuditLedgerStore::open_readonly(&fresh_home.join("events.sqlite")).unwrap();
        let actions: Vec<String> = ledger.list_entries(20).unwrap().into_iter().map(|e| e.action).collect();
        assert!(actions.contains(&"ADR_SYNC_PROMOTE".to_string()), "actions={actions:?}");
        assert!(!actions.contains(&"ADR_STAMP".to_string()), "no phantom ADR_STAMP on git add error: {actions:?}");
    }
    std::fs::remove_file(ws.join(".git/index.lock")).unwrap();

    // 4. Clean default DB sync (fresh home) commits SQLite + snapshot.bin + stamped `.md` + verified `ADR_STAMP`.
    let clean_home = tmp.join("clean-home");
    let clean_db = clean_home.join("cortex.sqlite");
    std::fs::write(&abs, draft).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["add", rel]).status().unwrap().success());
    let raw_items = crate::adr::collect_staged_adrs_raw_verified(&ws).unwrap();
    let rc_ok = execute_stamp_db_sync(
        &ws,
        StampDbSyncRequest {
            explicit_db: None,
            target_db: clean_db.clone(),
            items: raw_items.clone(),
            verified_channel: "tty_pin_verified".to_string(),
            now_iso: "2026-12-25T10:03:00Z".to_string(),
            signer: None,
            sign_key: None,
            allow_restamp: false,
            emit_json: false,
        },
        None,
        None,
    );
    assert_eq!(rc_ok, ExitCode::from(EXIT_OK));
    assert!(clean_db.is_file());
    assert!(clean_home.join("snapshot.bin").is_file());
    assert!(std::fs::read_to_string(&abs).unwrap().contains("HUMAN_VERIFIED"));
    {
        let ledger = cortex_core::AuditLedgerStore::open_readonly(&clean_home.join("events.sqlite")).unwrap();
        assert!(ledger.verify_chain().unwrap().ok);
        let actions: Vec<String> = ledger.list_entries(20).unwrap().into_iter().map(|e| e.action).collect();
        assert!(actions.contains(&"ADR_SYNC_PROMOTE".to_string()), "actions={actions:?}");
        assert!(actions.contains(&"ADR_STAMP".to_string()), "actions={actions:?}");
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn null_reversibility_sensitivity_constitutional_trim_and_pre_tty_preflight_invariants() {
    use std::process::Command;

    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let tmp = std::env::temp_dir().join(format!("cx-stamp-null-{}", &nonce[..12]));
    let ws = tmp.join("ws");
    std::fs::create_dir_all(ws.join("docs/adr")).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["init", "-q"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["config", "user.name", "Test"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["config", "user.email", "t@example.com"]).status().unwrap().success());

    // 1. Isolated `two_way_door` ADR with whitespace-padded `" constitutional "` tag must still
    //    classify as high risk in preflight (unmasked by `reversibility: null`).
    let padded_rel = "docs/adr/ADR-20261225-BEEF00-padded-const.md";
    let padded_abs = ws.join(padded_rel);
    let padded_draft = "---\nuid: ADR-20261225-BEEF00\ntitle: Padded Constitutional Tag\nepistemic_status: PROVISIONAL\nreversibility: two_way_door\nsensitivity: shareable\nrisk_tags:\n  - \" constitutional \"\n---\n\n# Context\n\nBody.\n";
    std::fs::write(&padded_abs, padded_draft).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["add", padded_rel]).status().unwrap().success());
    let padded_entries = super::super::adr_stamp_preflight::preflight_and_lint_staged_adrs(
        &ws,
        None,
        None,
        "2026-12-25T10:00:00Z",
    )
    .expect("padded constitutional preflight");
    assert_eq!(padded_entries.len(), 1);
    assert!(
        padded_entries[0].is_high_risk_frontmatter,
        "whitespace-padded constitutional risk_tag must elevate two_way_door ADR to high risk"
    );
    assert!(Command::new("git").current_dir(&ws).args(["rm", "-f", "-q", padded_rel]).status().unwrap().success());
    std::fs::create_dir_all(ws.join("docs/adr")).unwrap();

    // 2. Null/empty YAML frontmatter fields (`reversibility: null`, `sensitivity:`) must receive
    //    `one_way_door` and `shareable` defaults in Markdown, bound digest, AND SQLite.
    let rel = "docs/adr/ADR-20261225-BEEF01-null-fields.md";
    let abs = ws.join(rel);
    let null_draft = "---\nuid: ADR-20261225-BEEF01\ntitle: Null Reversibility Check\nepistemic_status: PROVISIONAL\nreversibility: null\nsensitivity:\n---\n\n# Context\n\nBody.\n";
    std::fs::write(&abs, null_draft).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["add", rel]).status().unwrap().success());

    let raw_items = crate::adr::collect_staged_adrs_raw_verified(&ws).unwrap();
    let entries = super::super::adr_stamp_preflight::preflight_and_lint_staged_adrs(
        &ws,
        None,
        None,
        "2026-12-25T10:00:00Z",
    )
    .expect("preflight entries");
    assert_eq!(entries.len(), 1);
    assert!(entries[0].is_high_risk_frontmatter);
    assert!(entries[0].sensitivity_was_omitted);

    let home = tmp.join("home");
    let db = home.join("cortex.sqlite");
    let rc = execute_stamp_db_sync(
        &ws,
        StampDbSyncRequest {
            explicit_db: None,
            target_db: db.clone(),
            items: raw_items.clone(),
            verified_channel: "tty_pin_verified".to_string(),
            now_iso: "2026-12-25T10:05:00Z".to_string(),
            signer: None,
            sign_key: None,
            allow_restamp: false,
            emit_json: false,
        },
        None,
        None,
    );
    assert_eq!(rc, ExitCode::from(EXIT_OK));

    let stamped_md = std::fs::read_to_string(&abs).unwrap();
    assert!(!stamped_md.contains(": null"), "stamped frontmatter must replace null fields: {stamped_md}");
    let parsed = cortex_core::parse_markdown_adr(&stamped_md).unwrap();
    assert_eq!(parsed.frontmatter.reversibility, Some(cortex_core::Reversibility::OneWayDoor));
    assert_eq!(parsed.frontmatter.sensitivity, Some(cortex_core::Sensitivity::Shareable));
    let stamped_hex = parsed
        .frontmatter
        .stamped_blake3
        .as_deref()
        .expect("stamped_blake3 present");
    let expected_bound = adr_frontmatter_signing_digest(&parsed.frontmatter, stamped_hex);
    assert_eq!(
        parsed.frontmatter.cortex_bound_blake3.as_deref(),
        Some(expected_bound.as_str()),
        "cortex_bound_blake3 must bind post-default one_way_door and shareable"
    );

    let pool = cortex_core::SqlitePool::open_cortex(&db, 1).unwrap();
    let conn = pool.acquire().unwrap();
    let node = cortex_core::db::get_node_by_uid(&conn, "ADR-20261225-BEEF01")
        .unwrap()
        .expect("node stored");
    assert_eq!(node.reversibility, cortex_core::Reversibility::OneWayDoor);
    assert_eq!(node.sensitivity, cortex_core::Sensitivity::Shareable);
    drop(conn);
    drop(pool);

    // 3. Direct adr_sync on raw Markdown omitting `reversibility` fails closed to OneWayDoor.
    let direct_md = "---\nuid: ADR-20261225-BEEF02\ntitle: Omitted Reversibility Direct Sync\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\n---\n\n# Context\n\nDirect body.\n";
    let direct_abs = ws.join("docs/adr/ADR-20261225-BEEF02-omitted.md");
    std::fs::write(&direct_abs, direct_md).unwrap();
    let engine =
        open_local_cli_engine_in_cortex_home(Some(&home), Some(db.clone()), None).unwrap();
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let outcome = sync_and_approve_locally_stamped_adr_from_raw(
        &engine,
        &direct_abs,
        direct_md,
        "ADR-20261225-BEEF02",
        &ws_ns,
        "2026-12-25T10:06:00Z",
        "tty_pin_verified",
        None,
        None,
        false,
    )
    .expect("direct sync");
    assert_eq!(outcome, AdrSyncOutcome::Promoted);
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let direct_node = cortex_core::db::get_node_by_uid(&conn, "ADR-20261225-BEEF02")
            .unwrap()
            .expect("direct node");
        assert_eq!(direct_node.reversibility, cortex_core::Reversibility::OneWayDoor);
    }
    drop(engine);

    // 4. Pre-TTY symlink/type preflight covers absent home, bare-relative DB, symlinks, and dirs.
    let absent_home = tmp.join("nonexistent-cortex-home");
    let absent_ev = preflight_stamp_db_and_events_nofollow(&absent_home.join("cortex.sqlite"))
        .expect("non-existent CORTEX_HOME must pass pre-TTY preflight");
    assert_eq!(absent_ev, Some(absent_home.join("events.sqlite")));
    assert!(!absent_home.exists(), "preflight must not create absent home");

    let bare_ev = preflight_stamp_db_and_events_nofollow(Path::new("foo.sqlite"))
        .expect("bare-relative foo.sqlite must pass pre-TTY preflight");
    assert_eq!(bare_ev, Some(PathBuf::from("./events.sqlite")));

    let sym_home = tmp.join("sym-home");
    std::fs::create_dir_all(&sym_home).unwrap();
    let decoy = tmp.join("decoy.sqlite");
    std::fs::write(&decoy, b"").unwrap();
    let sym_events = sym_home.join("events.sqlite");
    std::os::unix::fs::symlink(&decoy, &sym_events).unwrap();
    let err_ev = preflight_stamp_db_and_events_nofollow(&sym_home.join("cortex.sqlite"))
        .expect_err("symlinked events.sqlite must fail pre-TTY preflight");
    assert_eq!(err_ev.0, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    std::fs::remove_file(&sym_events).unwrap();

    let sym_db = sym_home.join("cortex.sqlite");
    std::os::unix::fs::symlink(&decoy, &sym_db).unwrap();
    let err_db = preflight_stamp_db_and_events_nofollow(&sym_db)
        .expect_err("symlinked cortex.sqlite must fail pre-TTY preflight");
    assert_eq!(err_db.0, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    std::fs::remove_file(&sym_db).unwrap();

    let dir_events = sym_home.join("events.sqlite");
    std::fs::create_dir(&dir_events).unwrap();
    let err_ev_dir = preflight_stamp_db_and_events_nofollow(&sym_home.join("cortex.sqlite"))
        .expect_err("directory at events.sqlite must fail pre-TTY preflight");
    assert_eq!(err_ev_dir.0, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    std::fs::remove_dir(&dir_events).unwrap();

    let dir_db = sym_home.join("cortex.sqlite");
    std::fs::create_dir(&dir_db).unwrap();
    let err_db_dir = preflight_stamp_db_and_events_nofollow(&dir_db)
        .expect_err("directory at cortex.sqlite must fail pre-TTY preflight");
    assert_eq!(err_db_dir.0, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn adr_4142c7_solo_unchanged_two_way_recovery_and_owd_guard() {
    use std::process::Command;

    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let tmp = std::env::temp_dir().join(format!("cx-4142c7-{}", &nonce[..12]));
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    std::fs::create_dir_all(ws.join("docs/adr")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["init", "-q", "-b", "main"]).status().unwrap().success());

    // 1. Solo `balanced` lockfile (`quorum_one_way_door = 2`, `quorum_two_way_door = 1`):
    //    syncing an unchanged `two_way_door` Decision ADR stays `HUMAN_VERIFIED` (`AlreadyCurrent`,
    //    ZERO `ADR_SYNC_DOWNGRADE`), while `--allow-restamp` with modified content fails closed.
    let lock = compute_policy_lock(
        &ws,
        &PolicyControls::from_template(PolicyTemplateKind::Balanced),
        &[],
    )
    .expect("compute balanced lock");
    let twd_rel = "docs/adr/ADR-20261225-600001-twd.md";
    let twd_abs = ws.join(twd_rel);
    let twd_draft = "---\nuid: ADR-20261225-600001\ntitle: Reversible Cache Tweak\nreversibility: two_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Decision\nUse bounded LRU.\n";
    let (twd_stamped, _, _) = crate::adr::stamp_markdown_document_with_sig(
        twd_draft,
        twd_rel,
        "2026-12-25T10:00:00Z",
        None,
        None,
    )
    .expect("stamp solo twd");
    std::fs::write(&twd_abs, &twd_stamped).unwrap();

    let db_path = home.join("cortex.sqlite");
    let engine = open_local_cli_engine_in_cortex_home(Some(&home), Some(db_path), None).unwrap();
    let ws_ns = resolve_workspace_namespace(&ws, None);

    let first = sync_and_approve_locally_stamped_adr_from_raw(
        &engine,
        &twd_abs,
        &twd_stamped,
        "ADR-20261225-600001",
        &ws_ns,
        "2026-12-25T10:00:01Z",
        "tty_pin_verified",
        None,
        Some(&lock),
        false,
    )
    .expect("initial solo two_way_door sync succeeds");
    assert_eq!(first, AdrSyncOutcome::Promoted);

    let recovery = sync_and_approve_locally_stamped_adr_from_raw(
        &engine,
        &twd_abs,
        &twd_stamped,
        "ADR-20261225-600001",
        &ws_ns,
        "2026-12-25T10:00:02Z",
        "tty_pin_verified",
        None,
        Some(&lock),
        false,
    )
    .expect("unchanged solo two_way_door recovery must not fail or downgrade");
    assert_eq!(recovery, AdrSyncOutcome::Unchanged);
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = cortex_core::db::get_node_by_namespace_and_uid(
            &conn,
            &ws_ns,
            "ADR-20261225-600001",
        )
        .unwrap()
        .expect("node exists");
        assert_eq!(node.epistemic_status, EpistemicStatus::HumanVerified);
    }

    // Restamping the same `two_way_door` node with modified body remains unconditionally high-risk!
    let twd_modified = twd_draft.replace("Use bounded LRU.", "Use unbounded LRU.");
    let (twd_restamped, _, _) = crate::adr::stamp_markdown_document_with_sig(
        &twd_modified,
        twd_rel,
        "2026-12-25T10:00:03Z",
        None,
        None,
    )
    .expect("restamp solo twd");
    let restamp_res = sync_and_approve_locally_stamped_adr_from_raw(
        &engine,
        &twd_abs,
        &twd_restamped,
        "ADR-20261225-600001",
        &ws_ns,
        "2026-12-25T10:00:04Z",
        "tty_pin_verified",
        None,
        Some(&lock),
        true,
    );
    assert!(
        matches!(
            restamp_res,
            Ok(AdrSyncOutcome::DowngradedPendingQuorum) | Err(_)
        ),
        "RestampHumanVerified must stay unconditionally high-risk under solo balanced lock: {restamp_res:?}"
    );

    // 1b. Solo `balanced` lockfile `ExistingHumanVerifiedUnchanged` on a `OneWayDoor` node still fails closed.
    let solo_owd_rel = "docs/adr/ADR-20261225-600004-owd.md";
    let solo_owd_abs = ws.join(solo_owd_rel);
    let solo_owd_draft = "---\nuid: ADR-20261225-600004\ntitle: Irreversible OWD\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Decision\nPin schema.\n";
    let (solo_owd_stamped, _, _) = crate::adr::stamp_markdown_document_with_sig(
        solo_owd_draft,
        solo_owd_rel,
        "2026-12-25T10:03:05Z",
        None,
        None,
    )
    .expect("stamp solo owd");
    std::fs::write(&solo_owd_abs, &solo_owd_stamped).unwrap();
    let owd_seed = sync_and_approve_locally_stamped_adr_from_raw(
        &engine,
        &solo_owd_abs,
        &solo_owd_stamped,
        "ADR-20261225-600004",
        &ws_ns,
        "2026-12-25T10:03:06Z",
        "tty_pin_verified",
        None,
        None,
        false,
    )
    .expect("seed unlocked solo owd");
    assert_eq!(owd_seed, AdrSyncOutcome::Promoted);
    let owd_locked_res = sync_and_approve_locally_stamped_adr_from_raw(
        &engine,
        &solo_owd_abs,
        &solo_owd_stamped,
        "ADR-20261225-600004",
        &ws_ns,
        "2026-12-25T10:03:07Z",
        "tty_pin_verified",
        None,
        Some(&lock),
        false,
    );
    assert!(
        matches!(
            owd_locked_res,
            Ok(AdrSyncOutcome::DowngradedPendingQuorum) | Err(_)
        ),
        "solo balanced lock must block unchanged OneWayDoor ADR: {owd_locked_res:?}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn adr_4142c7_team_unsigned_draft_and_preserved_sig_guard() {
    use std::process::Command;

    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let tmp = std::env::temp_dir().join(format!("cx-4142c7-team-{}", &nonce[..12]));
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    std::fs::create_dir_all(ws.join("docs/adr")).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["init", "-q", "-b", "main"]).status().unwrap().success());
    let db_path = home.join("cortex.sqlite");
    let engine = open_local_cli_engine_in_cortex_home(Some(&home), Some(db_path), None).unwrap();
    let ws_ns = resolve_workspace_namespace(&ws, None);

    // 2. Team repository SSHSIG verification (`quorum_two_way_door = 1`, `quorum_one_way_door = 2`):
    let key_dir = cortex_core::maintainers::create_private_sshsig_tmp_dir("cx-4142c7-key")
        .expect("create private key dir");
    let alice_key = key_dir.join("alice_ed25519");
    let keygen_ok = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "alice", "-f"])
        .arg(&alice_key)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    assert!(keygen_ok, "ssh-keygen must be available for Ed25519 team guard tests");
    let alice_pub = std::fs::read_to_string(key_dir.join("alice_ed25519.pub"))
        .expect("read pubkey")
        .trim()
        .to_string();
    let reg = MaintainersRegistry::from_toml_str(&format!(
        "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
         [[maintainers]]\nid = \"alice\"\nrole = \"security\"\npubkey = \"{alice_pub}\"\n"
    ))
    .expect("parse team registry");

    let stage_and_preflight = |rel: &str, content: &str| {
        let abs = ws.join(rel);
        std::fs::write(&abs, content).unwrap();
        assert!(Command::new("git").current_dir(&ws).args(["add", rel]).status().unwrap().success());
        let res = super::super::adr_stamp_preflight::preflight_and_lint_staged_adrs(
            &ws,
            Some(&reg),
            None,
            "2026-12-25T10:05:00Z",
        );
        let _ = Command::new("git").current_dir(&ws).args(["rm", "-f", "-q", rel]).status();
        std::fs::create_dir_all(ws.join("docs/adr")).unwrap();
        res
    };

    // 2a. Fresh unsigned PROVISIONAL draft -> `has_verified_team_approver == false` -> EXIT 78 pre-TTY.
    let team_rel = "docs/adr/ADR-20261225-600002-team.md";
    let team_draft = "---\nuid: ADR-20261225-600002\ntitle: Team OWD Draft\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Decision\nRequire mTLS.\n";
    let entries_unsigned = stage_and_preflight(team_rel, team_draft).expect("unsigned preflight");
    assert!(!entries_unsigned[0].has_verified_team_approver);
    let (code, _) = validate_stamp_policy_prerequisites(
        &entries_unsigned,
        Some(&reg),
        None,
        None,
        None,
        false,
        "2026-12-25T10:05:00Z",
    )
    .expect_err("unsigned team draft must fail closed");
    assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

    // 2b. 1/2 pre-signed team ADR (both HUMAN_VERIFIED and PROVISIONAL frontmatter) -> allowed without `--sign-key`.
    let (signed_hv, _, body_hash) = crate::adr::stamp_markdown_document_with_sig(
        team_draft,
        team_rel,
        "2026-12-25T10:01:00Z",
        Some("alice"),
        Some(&alice_key),
    )
    .expect("sign 1/2 team ADR");
    let entries_hv = stage_and_preflight(team_rel, &signed_hv).expect("signed HV preflight");
    assert!(entries_hv[0].has_verified_team_approver);
    assert!(entries_hv[0].is_unchanged_team_denied);
    validate_stamp_policy_prerequisites(
        &entries_hv,
        Some(&reg),
        None,
        None,
        None,
        false,
        "2026-12-25T10:05:00Z",
    )
    .expect("1/2 pre-signed HV team ADR may sync locally without --sign-key");

    let signed_prov = signed_hv.replacen("epistemic_status: HUMAN_VERIFIED", "epistemic_status: PROVISIONAL", 1);
    let entries_prov = stage_and_preflight(team_rel, &signed_prov).expect("signed PROVISIONAL preflight");
    assert!(entries_prov[0].has_verified_team_approver);
    assert!(
        !entries_prov[0].is_unchanged_team_denied,
        "is_unchanged_team_denied stays gated to HUMAN_VERIFIED"
    );
    validate_stamp_policy_prerequisites(
        &entries_prov,
        Some(&reg),
        None,
        None,
        None,
        false,
        "2026-12-25T10:05:00Z",
    )
    .expect("1/2 pre-signed PROVISIONAL team ADR may sync locally without --sign-key");

    // 2c. Legacy scalar `cortex_sig` + `cortex_signer` (ADR-0004 §2.1) -> allowed without `--sign-key`.
    let parsed_signed = cortex_core::parse_markdown_adr(&signed_hv).unwrap();
    let legacy_bound = adr_frontmatter_signing_digest(&parsed_signed.frontmatter, &body_hash);
    let legacy_sig = cortex_core::sign_adr_ssh_keygen(&alice_key, "ADR-20261225-600002", &legacy_bound)
        .expect("sign legacy scalar");
    let legacy_doc = format!(
        "---\nuid: ADR-20261225-600002\ntitle: Team OWD Draft\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: shareable\nstamped_blake3: {body_hash}\ncortex_signer: alice\ncortex_sig: |-\n  {}\n---\n\n## Decision\nRequire mTLS.\n",
        legacy_sig.replace('\n', "\n  ")
    );
    let entries_legacy = stage_and_preflight(team_rel, &legacy_doc).expect("legacy scalar preflight");
    assert!(entries_legacy[0].has_verified_team_approver);
    validate_stamp_policy_prerequisites(
        &entries_legacy,
        Some(&reg),
        None,
        None,
        None,
        false,
        "2026-12-25T10:05:00Z",
    )
    .expect("legacy scalar cortex_sig/cortex_signer team ADR may sync without --sign-key");

    // 2d. Modified `--allow-restamp` body (stale signature) without `--sign-key` -> EXIT 78!
    let stale_modified = signed_hv.replace("Require mTLS.", "Require mTLS v2.");
    let entries_stale = stage_and_preflight(team_rel, &stale_modified).expect("stale modified preflight");
    assert!(!entries_stale[0].has_verified_team_approver);
    let (stale_code, _) = validate_stamp_policy_prerequisites(
        &entries_stale,
        Some(&reg),
        None,
        None,
        None,
        false,
        "2026-12-25T10:05:00Z",
    )
    .expect_err("modified --allow-restamp ADR with stale signature must fail closed without --sign-key");
    assert_eq!(stale_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

    // 2e. Veto-only ADR:
    //     (i) Even without a matching veto policy, a `decision: veto` signature NEVER satisfies
    //         `has_verified_team_approver` -> rejected pre-TTY (`EXIT 78`) without `--sign-key`.
    //     (ii) Under a matching `[[approval_policies]]` `veto_roles`, rejected immediately in
    //          preflight (`VETOED_BY_MAINTAINER`, EXIT 78).
    let (vetoed_doc, _, _, _) = crate::adr::veto_markdown_document(
        team_draft,
        team_rel,
        "2026-12-25T10:02:00Z",
        "alice",
        &alice_key,
        Some("Missing threat model"),
    )
    .expect("veto team ADR");
    let entries_veto_only =
        stage_and_preflight(team_rel, &vetoed_doc).expect("non-policy veto preflight");
    assert!(
        !entries_veto_only[0].has_verified_team_approver,
        "decision: veto must never satisfy has_verified_team_approver"
    );
    let (veto_only_code, _) = validate_stamp_policy_prerequisites(
        &entries_veto_only,
        Some(&reg),
        None,
        None,
        None,
        false,
        "2026-12-25T10:05:00Z",
    )
    .expect_err("veto-only staged ADR must fail closed without --sign-key");
    assert_eq!(
        veto_only_code,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );

    let veto_reg = MaintainersRegistry::from_toml_str(&format!(
        "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
         [[maintainers]]\nid = \"alice\"\nrole = \"security\"\npubkey = \"{alice_pub}\"\n\n\
         [[approval_policies]]\nname = \"sec-veto\"\nrisk_tags = [\"security\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\"]\n"
    ))
    .expect("parse veto registry");
    let sec_draft = "---\nuid: ADR-20261225-600002\ntitle: Team OWD Draft\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\nrisk_tags:\n  - security\n---\n\n## Decision\nRequire mTLS.\n";
    let (sec_vetoed_doc, _, _, _) = crate::adr::veto_markdown_document(
        sec_draft,
        team_rel,
        "2026-12-25T10:02:00Z",
        "alice",
        &alice_key,
        Some("Missing threat model"),
    )
    .expect("veto security team ADR");
    std::fs::write(ws.join(team_rel), &sec_vetoed_doc).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["add", team_rel]).status().unwrap().success());
    let (veto_code, veto_msg) = super::super::adr_stamp_preflight::preflight_and_lint_staged_adrs(
        &ws,
        Some(&veto_reg),
        None,
        "2026-12-25T10:05:00Z",
    )
    .expect_err("authorized maintainer veto must be rejected pre-TTY");
    let _ = Command::new("git").current_dir(&ws).args(["rm", "-f", "-q", team_rel]).status();
    std::fs::create_dir_all(ws.join("docs/adr")).unwrap();
    assert_eq!(veto_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert!(veto_msg.contains("VETOED_BY_MAINTAINER"), "{veto_msg}");

    // 2f. Team `quorum_two_way_door = 1, quorum_one_way_door = 2` re-syncing unchanged 1-sig
    //     `two_way_door` Decision stays `HUMAN_VERIFIED` (ZERO `ADR_SYNC_DOWNGRADE`).
    let team_twd_rel = "docs/adr/ADR-20261225-600003-team-twd.md";
    let team_twd_abs = ws.join(team_twd_rel);
    let team_twd_draft = "---\nuid: ADR-20261225-600003\ntitle: Team Reversible Tweak\nreversibility: two_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Decision\nTune batch size.\n";
    let (team_twd_signed, _, _) = crate::adr::stamp_markdown_document_with_sig(
        team_twd_draft,
        team_twd_rel,
        "2026-12-25T10:03:00Z",
        Some("alice"),
        Some(&alice_key),
    )
    .expect("sign 1/1 team two_way_door ADR");
    std::fs::write(&team_twd_abs, &team_twd_signed).unwrap();

    let team_first = sync_and_approve_locally_stamped_adr_from_raw(
        &engine,
        &team_twd_abs,
        &team_twd_signed,
        "ADR-20261225-600003",
        &ws_ns,
        "2026-12-25T10:03:01Z",
        "tty_pin_verified",
        Some(&reg),
        None,
        false,
    )
    .expect("initial 1-sig team two_way_door sync succeeds");
    assert_eq!(team_first, AdrSyncOutcome::Promoted);

    let team_resync = sync_and_approve_locally_stamped_adr_from_raw(
        &engine,
        &team_twd_abs,
        &team_twd_signed,
        "ADR-20261225-600003",
        &ws_ns,
        "2026-12-25T10:03:02Z",
        "tty_pin_verified",
        Some(&reg),
        None,
        false,
    )
    .expect("re-syncing unchanged 1-sig team two_way_door ADR must not downgrade");
    assert_eq!(team_resync, AdrSyncOutcome::Unchanged);
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let node = cortex_core::db::get_node_by_namespace_and_uid(
            &conn,
            &ws_ns,
            "ADR-20261225-600003",
        )
        .unwrap()
        .expect("team twd node exists");
        assert_eq!(node.epistemic_status, EpistemicStatus::HumanVerified);
    }

    // 2g. Team `RestampHumanVerified` with 1-sig modified `--allow-restamp` `two_way_door` Decision
    //     requires `quorum_one_way_door = 2` -> downgrades to `DowngradedPendingQuorum`.
    let team_twd_mod = team_twd_draft.replace("Tune batch size.", "Tune batch size v2.");
    let (team_twd_restamp, _, _) = crate::adr::stamp_markdown_document_with_sig(
        &team_twd_mod,
        team_twd_rel,
        "2026-12-25T10:03:03Z",
        Some("alice"),
        Some(&alice_key),
    )
    .expect("1-sig team restamp");
    let team_restamp_res = sync_and_approve_locally_stamped_adr_from_raw(
        &engine,
        &team_twd_abs,
        &team_twd_restamp,
        "ADR-20261225-600003",
        &ws_ns,
        "2026-12-25T10:03:04Z",
        "tty_pin_verified",
        Some(&reg),
        None,
        true,
    )
    .expect("1-sig team restamp returns downgrade");
    assert_eq!(team_restamp_res, AdrSyncOutcome::DowngradedPendingQuorum);

    // 2i. Preservation-parity & defense-in-depth guards:
    //     Pre-signed team ADRs that omit `sensitivity:` or `reversibility:`, or whose
    //     `stamped_blake3` hashes a trailing newline instead of `body.trim()`, would have their
    //     signatures wiped by `stamp_markdown_document_with_sig` — must report
    //     `has_verified_team_approver == false` (EXIT 78 pre-TTY) AND fail closed inside
    //     `execute_stamp_db_sync` with zero DB/disk mutations.
    let omit_sens_base = format!(
        "---\nuid: ADR-20261225-600005\ntitle: Omitted Sens Legacy\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\n---\n\n## Decision\nRequire mTLS.\n"
    );
    let parsed_omit = cortex_core::parse_markdown_adr(&omit_sens_base).unwrap();
    let omit_bound = adr_frontmatter_signing_digest(&parsed_omit.frontmatter, &body_hash);
    let omit_sig = cortex_core::sign_adr_ssh_keygen(&alice_key, "ADR-20261225-600005", &omit_bound)
        .expect("sign omitted-sens doc");
    let omit_sens_doc = format!(
        "---\nuid: ADR-20261225-600005\ntitle: Omitted Sens Legacy\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {body_hash}\ncortex_signer: alice\ncortex_sig: |-\n  {}\n---\n\n## Decision\nRequire mTLS.\n",
        omit_sig.replace('\n', "\n  ")
    );
    let omit_rel = "docs/adr/ADR-20261225-600005-omit-sens.md";
    let entries_omit = stage_and_preflight(omit_rel, &omit_sens_doc).expect("omit-sens preflight");
    assert!(
        !entries_omit[0].has_verified_team_approver,
        "pre-signed doc omitting sensitivity must not pass without --sign-key"
    );
    let (omit_code, _) = validate_stamp_policy_prerequisites(
        &entries_omit,
        Some(&reg),
        None,
        None,
        None,
        false,
        "2026-12-25T10:05:00Z",
    )
    .expect_err("omitted-sensitivity pre-signed team ADR must fail closed pre-TTY");
    assert_eq!(omit_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

    // Direct defense-in-depth check on `execute_stamp_db_sync` when signatures get stripped.
    let guard_home = tmp.join("guard-home");
    let guard_db = guard_home.join("cortex.sqlite");
    std::fs::write(ws.join(omit_rel), &omit_sens_doc).unwrap();
    let guard_rc = execute_stamp_db_sync(
        &ws,
        StampDbSyncRequest {
            explicit_db: None,
            target_db: guard_db.clone(),
            items: vec![entries_omit[0].raw_item.clone()],
            verified_channel: "tty_pin_verified".to_string(),
            now_iso: "2026-12-25T10:05:01Z".to_string(),
            signer: None,
            sign_key: None,
            allow_restamp: false,
            emit_json: false,
        },
        Some(&reg),
        None,
    );
    assert_eq!(guard_rc, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    assert!(!guard_db.exists(), "defense-in-depth guard must abort before creating SQLite");
    assert_eq!(
        std::fs::read_to_string(ws.join(omit_rel)).unwrap(),
        omit_sens_doc,
        "defense-in-depth guard must leave disk ADR untouched"
    );
    let _ = std::fs::remove_file(ws.join(omit_rel));

    // Trailing-newline legacy `stamped_blake3` (`raw_body.trim_start_matches(['\r', '\n'])` != `body.trim()`).
    let trailing_body_hash = blake3::hash(b"## Decision\nRequire mTLS.\n\n").to_hex().to_string();
    let trailing_base = format!(
        "---\nuid: ADR-20261225-600006\ntitle: Trailing NL Legacy\nreversibility: one_way_door\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {trailing_body_hash}\n---\n\n## Decision\nRequire mTLS.\n\n"
    );
    let parsed_trail = cortex_core::parse_markdown_adr(&trailing_base).unwrap();
    let trail_bound =
        adr_frontmatter_signing_digest(&parsed_trail.frontmatter, &trailing_body_hash);
    let trail_sig =
        cortex_core::sign_adr_ssh_keygen(&alice_key, "ADR-20261225-600006", &trail_bound)
            .expect("sign trailing-nl doc");
    let trailing_doc = format!(
        "---\nuid: ADR-20261225-600006\ntitle: Trailing NL Legacy\nreversibility: one_way_door\nsensitivity: shareable\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {trailing_body_hash}\ncortex_signer: alice\ncortex_sig: |-\n  {}\n---\n\n## Decision\nRequire mTLS.\n\n",
        trail_sig.replace('\n', "\n  ")
    );
    let entries_trail = stage_and_preflight("docs/adr/ADR-20261225-600006-trail.md", &trailing_doc)
        .expect("trailing-nl preflight");
    assert!(
        !entries_trail[0].has_verified_team_approver,
        "trailing-newline stamped_blake3 mismatching body.trim() must fail closed without --sign-key"
    );

    // 2j. Revoked signer and out-of-scope signer both yield `has_verified_team_approver == false` -> EXIT 78.
    let revoked_reg = MaintainersRegistry::from_toml_str(&format!(
        "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
         [[maintainers]]\nid = \"alice\"\nrole = \"security\"\nrevoked_after = \"2026-01-01T00:00:00Z\"\npubkey = \"{alice_pub}\"\n\n\
         [[maintainers]]\nid = \"bob\"\nrole = \"security\"\npubkey = \"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyForUnitTestOnly11111111111111111111 bob\"\n"
    ))
    .expect("parse revoked registry");
    std::fs::write(ws.join(team_rel), &signed_hv).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["add", team_rel]).status().unwrap().success());
    let entries_revoked = super::super::adr_stamp_preflight::preflight_and_lint_staged_adrs(
        &ws,
        Some(&revoked_reg),
        None,
        "2026-12-25T10:05:00Z",
    )
    .expect("revoked signer preflight");
    assert!(!entries_revoked[0].has_verified_team_approver);
    let (rev_code, _) = validate_stamp_policy_prerequisites(
        &entries_revoked,
        Some(&revoked_reg),
        None,
        None,
        None,
        false,
        "2026-12-25T10:05:00Z",
    )
    .expect_err("revoked signer must fail closed without --sign-key");
    assert_eq!(rev_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));

    let scoped_reg = MaintainersRegistry::from_toml_str(&format!(
        "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\n\
         [[maintainers]]\nid = \"alice\"\nrole = \"ui\"\nscopes = [\"crates/ui/**\"]\npubkey = \"{alice_pub}\"\n"
    ))
    .expect("parse out-of-scope registry");
    let auth_draft = "---\nuid: ADR-20261225-600007\ntitle: Auth Scoped\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: shareable\npath_globs:\n  - \"crates/auth/**\"\n---\n\n## Decision\nRotate keys.\n";
    let (auth_signed, _, _) = crate::adr::stamp_markdown_document_with_sig(
        auth_draft,
        team_rel,
        "2026-12-25T10:04:00Z",
        Some("alice"),
        Some(&alice_key),
    )
    .expect("sign out-of-scope auth ADR");
    std::fs::write(ws.join(team_rel), &auth_signed).unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["add", team_rel]).status().unwrap().success());
    let entries_oos = super::super::adr_stamp_preflight::preflight_and_lint_staged_adrs(
        &ws,
        Some(&scoped_reg),
        None,
        "2026-12-25T10:05:00Z",
    )
    .expect("out-of-scope preflight");
    assert!(!entries_oos[0].has_verified_team_approver);
    let (oos_code, _) = validate_stamp_policy_prerequisites(
        &entries_oos,
        Some(&scoped_reg),
        None,
        None,
        None,
        false,
        "2026-12-25T10:05:00Z",
    )
    .expect_err("out-of-scope signer must fail closed without --sign-key");
    assert_eq!(oos_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
    let _ = Command::new("git").current_dir(&ws).args(["rm", "-f", "-q", team_rel]).status();

    drop(engine);
    let _ = std::fs::remove_dir_all(&key_dir);
    let _ = std::fs::remove_dir_all(&tmp);
}
