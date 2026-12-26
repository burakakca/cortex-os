//! Unit tests for `grants::cli` staging and duration guardrails.

#![forbid(unsafe_code)]

use super::*;
use std::fs;

#[test]
fn m13_stage_access_request_session_hints_are_always_valid_and_runnable() {
    let nonce = generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-grant-hint-{}", &nonce[..12]));
    let home = base.join("home");
    let cortex_home = base.join("cortex_home");
    let grants_dir = cortex_home.join("grants");
    let ws = base.join("ws");
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();

    let ws_ns = "ws:11112222333344445555666677778888";
    let now = 1_795_000_000u64;

    // 1. With active `session_id` + `suggested_duration: "session"`, hint includes the explicit session ID.
    let with_sid = stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: ".github/workflows/deploy.yml".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "Deploy fix".to_string(),
            suggested_duration: Some("session".to_string()),
            session_id: Some("sess-active-42".to_string()),
            request_subagent_read: false,
        },
        now,
    )
    .expect("stage with session_id");
    assert_eq!(
        with_sid.human_command,
        format!(
            "cortex grant approve {} --session sess-active-42",
            with_sid.request_id
        )
    );
    assert!(
        with_sid
            .alternatives
            .iter()
            .any(|a| a.ends_with("--session sess-active-42"))
    );
    assert!(
        with_sid
            .alternatives
            .iter()
            .all(|a| !a.ends_with(" --session"))
    );
    // Confirm resolve_requested_duration accepts the hinted session ID.
    assert!(
        resolve_requested_duration(
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            false,
            None,
            Some("sess-active-42"),
            Some("sess-active-42"),
            false,
            None,
            now,
        )
        .is_ok()
    );

    // 2. Without `session_id` + `suggested_duration: "session"`, primary hint falls back to runnable `--ttl 1h`
    //    and alternatives show `--session <SESSION_ID>` (NEVER bare `--session` that fails).
    let no_sid = stage_access_request_for_workspace(
        &grants_dir,
        None,
        &ws,
        ws_ns,
        Some(&home),
        Some(&cortex_home),
        &StageAccessRequestInput {
            target: ".github/workflows/build.yml".to_string(),
            capability: "fs_write".to_string(),
            recursive: false,
            reason: "Build fix".to_string(),
            suggested_duration: Some("session".to_string()),
            session_id: None,
            request_subagent_read: false,
        },
        now,
    )
    .expect("stage without session_id");
    assert_eq!(
        no_sid.human_command,
        format!("cortex grant approve {} --ttl 1h", no_sid.request_id)
    );
    assert!(
        no_sid
            .alternatives
            .iter()
            .any(|a| a.ends_with("--session <SESSION_ID>"))
    );
    assert!(
        no_sid
            .alternatives
            .iter()
            .all(|a| !a.ends_with(" --session"))
    );
    // Confirm `--ttl 1h` parses cleanly while bare `--session` without pending_session_id fails.
    assert!(
        resolve_requested_duration(
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            false,
            Some("1h"),
            None,
            None,
            false,
            None,
            now,
        )
        .is_ok()
    );
    assert!(
        resolve_requested_duration(
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            false,
            None,
            Some(""),
            None,
            false,
            None,
            now,
        )
        .is_err()
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0027_allow_subagents_duration_tty_notice_and_mint_guardrails() {
    use cortex_core::grants::GrantTarget;
    use std::io::Cursor;

    let now = 1_795_000_000u64;

    // Valid Tier-2A FsRead with --once or --ttl <= 2h succeeds.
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

    // Fail-closed EXIT 78 on Tier-2B, FsWrite, GitLocalWrite, --session, --permanent, and --ttl > 2h.
    let invalid_cases = [
        (
            GrantTier::Tier2SensitiveBreakGlass,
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
            Some("sess-1"),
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
            Some("2h1m"),
            None,
            false,
        ),
    ];
    for (tier, cap, once, ttl, session, permanent) in invalid_cases {
        let err = resolve_requested_duration_with_subagents(
            tier, cap, once, ttl, session, None, permanent, None, now, true,
        )
        .expect_err("expected fail-closed rejection for invalid --allow-subagents combo");
        assert_eq!(err.0, CanonicalExitCode::PolicyTamperDetected);
    }

    // Physical `/dev/tty` confirmation renders exact ADR-0027 notice prior to PIN when enabled.
    let mut subagent_out = Vec::new();
    let ch = confirm_grant_on_tty_streams_with_options(
        &mut Cursor::new("4821\n"),
        &mut subagent_out,
        "cortex grant approve",
        GrantTier::Tier2Grantable,
        GrantCapability::FsRead,
        "/tmp/example/docs",
        &GrantDuration::Ttl { ttl_secs: 3_600 },
        "Read architecture docs",
        "4821",
        true,
    )
    .expect("subagent tty confirm");
    assert_eq!(ch, "human_tty_pin");
    let rendered = String::from_utf8(subagent_out).expect("utf8");
    assert!(
        rendered.contains(
            "Subagent Read-Only: ENABLED (Tier-2A FsRead only; writes/Tier-2B/secrets remain blocked)"
        ),
        "missing exact ADR-0027 notice: {rendered}"
    );

    let mut plain_out = Vec::new();
    confirm_grant_on_tty_streams_with_options(
        &mut Cursor::new("4821\n"),
        &mut plain_out,
        "cortex grant approve",
        GrantTier::Tier2Grantable,
        GrantCapability::FsRead,
        "/tmp/example/docs",
        &GrantDuration::Ttl { ttl_secs: 3_600 },
        "Read architecture docs",
        "4821",
        false,
    )
    .expect("plain tty confirm");
    assert!(
        !String::from_utf8(plain_out)
            .expect("utf8")
            .contains("Subagent Read-Only: ENABLED")
    );

    // Minting persists allow_subagents: true and records it in audit_ledger.
    let nonce = generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-subagent-mint-{}", &nonce[..12]));
    let grants_dir = base.join("cortex_home/grants");
    let events_db = base.join("cortex_home/events.sqlite");
    let docs_dir = base.join("ws/docs/ref");
    fs::create_dir_all(&docs_dir).expect("mkdir docs");
    let canonical_docs = fs::canonicalize(&docs_dir)
        .expect("canon docs")
        .to_string_lossy()
        .into_owned();
    let ws_ns = "ws:11112222333344445555666677778888";

    let minted = mint_grant_into_store_with_subagents(
        &grants_dir,
        Some(&events_db),
        ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::FsRead,
        GrantTarget::Path {
            canonical_path: canonical_docs.clone(),
            recursive: true,
            anchor_ancestor: None,
            rel_tail: None,
        },
        GrantDuration::Ttl { ttl_secs: 7_200 },
        "Subagent reference read",
        "human_tty_pin",
        Some(now + 7_200),
        Some(format_unix_to_rfc3339_utc(now + 7_200)),
        now,
        true,
    )
    .expect("mint allow_subagents grant");
    assert!(minted.allow_subagents);

    // Invalid FsWrite with allow_subagents == true fails closed structurally before persistence.
    let bad_mint = mint_grant_into_store_with_subagents(
        &grants_dir,
        Some(&events_db),
        ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        GrantTarget::Path {
            canonical_path: canonical_docs,
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        GrantDuration::Ttl { ttl_secs: 600 },
        "Should fail",
        "human_tty_pin",
        Some(now + 600),
        Some(format_unix_to_rfc3339_utc(now + 600)),
        now,
        true,
    );
    assert!(matches!(
        bad_mint,
        Err((CanonicalExitCode::PolicyTamperDetected, _))
    ));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0027_revoke_all_revokes_reauth_sessions_even_with_zero_active_grants() {
    use crate::grants::reauth::{load_verified_reauth_sessions, mint_reauth_session_in_store};
    use crate::ipc::current_euid;
    use cortex_sys::proc::ProcInfo;

    let nonce = generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!("cx-revoke-all-reauth-{}", &nonce[..12]));
    let grants_dir = base.join("cortex_home/grants");
    let events_db = base.join("cortex_home/events.sqlite");
    let fake_bin = base.join("parent-harness");
    fs::create_dir_all(&base).expect("mkdir base");
    fs::write(&fake_bin, "#!/bin/sh\n").expect("write bin");
    let canonical_bin = fs::canonicalize(&fake_bin)
        .expect("canon bin")
        .to_string_lossy()
        .into_owned();

    let ws_a = "ws:11112222333344445555666677778888";
    let ws_b = "ws:22223333444455556666777788889999";
    let uid = current_euid();
    let now = 1_795_000_000u64;

    let proc_a = ProcInfo {
        pid: 5101,
        ppid: 1,
        pgid: 5101,
        sid: 5101,
        uid,
        exe_path: Some(canonical_bin.clone()),
        comm: Some("parent-harness".to_string()),
        has_controlling_tty: false,
        start_time_token: Some(111_222),
    };
    let proc_b = ProcInfo {
        pid: 5102,
        start_time_token: Some(333_444),
        ..proc_a.clone()
    };

    let att_a = mint_reauth_session_in_store(
        &grants_dir,
        &events_db,
        ws_a,
        &proc_a,
        &canonical_bin,
        111_222,
        3_600,
        now,
    )
    .expect("mint ws_a reauth");
    let att_b = mint_reauth_session_in_store(
        &grants_dir,
        &events_db,
        ws_b,
        &proc_b,
        &canonical_bin,
        333_444,
        3_600,
        now,
    )
    .expect("mint ws_b reauth");

    // Zero active grants exist in ws_a (grants snapshot file does NOT exist at all).
    // `revoke --all` MUST still revoke ws_a's reauth session while leaving ws_b untouched!
    let (revoked_grants, revoked_reauth) = revoke_grants_and_reauth_in_store(
        &grants_dir,
        Some(&events_db),
        ws_a,
        None,
        true,
        "human_tty_pin",
        now + 20,
    )
    .expect("revoke --all with 0 grants");
    assert!(revoked_grants.is_empty());
    assert_eq!(revoked_reauth, vec![att_a.attestation_id]);

    let remaining = load_verified_reauth_sessions(&grants_dir).expect("load remaining");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].attestation_id, att_b.attestation_id);

    let ledger = cortex_core::AuditLedgerStore::open(&events_db).expect("open ledger");
    let report = ledger.verify_chain().expect("verify audit chain");
    assert!(report.ok);
    assert!(report.total_entries >= 3);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn adr0027_reauth_cmd_mode_ttl_ancestry_and_tty_stream_checks() {
    use crate::ipc::peer_process::{PeerAncestryInspection, PeerTraceInspection};
    use cortex_sys::proc::ProcInfo;
    use std::io::Cursor;

    // Mutual exclusion and --ttl validation.
    assert!(reauth_cmd::validate_reauth_mode_args(None, None, None, false).is_err());
    assert!(
        reauth_cmd::validate_reauth_mode_args(Some(100), None, Some("REAUTH-1"), false).is_err()
    );
    assert!(reauth_cmd::validate_reauth_mode_args(None, Some("1h"), None, true).is_err());
    assert_eq!(
        reauth_cmd::validate_reauth_mode_args(Some(4242), None, None, false).expect("default ttl"),
        reauth_cmd::ReauthMode::Mint {
            pid: 4242,
            ttl_secs: 7_200,
        }
    );
    assert_eq!(
        reauth_cmd::parse_reauth_ttl_secs(Some("30s"))
            .unwrap_err()
            .0,
        CanonicalExitCode::ShallowRepoOrUsage
    );
    assert_eq!(
        reauth_cmd::parse_reauth_ttl_secs(Some("9h")).unwrap_err().0,
        CanonicalExitCode::PolicyTamperDetected
    );

    let sample_proc = ProcInfo {
        pid: 4242,
        ppid: 1,
        pgid: 4242,
        sid: 4242,
        uid: 501,
        exe_path: Some("/usr/local/bin/node".to_string()),
        comm: Some("node".to_string()),
        has_controlling_tty: false,
        start_time_token: Some(12_345),
    };

    // Subagent trace -> rejected fail-closed.
    let found_trace = PeerAncestryInspection {
        verdict: PeerTraceInspection::FoundTrace("sub-trace-9".to_string()),
        chain: vec![sample_proc.clone()],
        all_hops_env_clean: false,
        orphan_reauth_candidate: None,
    };
    assert_eq!(
        reauth_cmd::validate_reauth_target_ancestry(4242, &found_trace)
            .unwrap_err()
            .0,
        CanonicalExitCode::PolicyTamperDetected
    );

    // Unreadable / >256 KiB env bomb (all_hops_env_clean == false) -> rejected fail-closed.
    let env_bomb = PeerAncestryInspection {
        verdict: PeerTraceInspection::Unverified("env exceeded 256 KiB".to_string()),
        chain: vec![sample_proc.clone()],
        all_hops_env_clean: false,
        orphan_reauth_candidate: None,
    };
    assert_eq!(
        reauth_cmd::validate_reauth_target_ancestry(4242, &env_bomb)
            .unwrap_err()
            .0,
        CanonicalExitCode::PolicyTamperDetected
    );

    // Legitimate PID-1 orphan with all hops verified env-clean -> accepted.
    let clean_orphan = PeerAncestryInspection {
        verdict: PeerTraceInspection::Unverified("detached orphan".to_string()),
        chain: vec![sample_proc.clone()],
        all_hops_env_clean: true,
        orphan_reauth_candidate: Some(sample_proc),
    };
    assert!(reauth_cmd::validate_reauth_target_ancestry(4242, &clean_orphan).is_ok());

    // TTY PIN stream displays sanitized comm + all required identity fields.
    let mut tty_out = Vec::new();
    confirm_reauth_session_on_tty_streams(
        &mut Cursor::new("7391\n"),
        &mut tty_out,
        4242,
        Some("node\x1b[2A\u{202e}harness"),
        "/usr/local/bin/node",
        987_654,
        "ws:11112222333344445555666677778888",
        7_200,
        "7391",
    )
    .expect("reauth tty pin");
    let rendered = String::from_utf8(tty_out).expect("utf8");
    assert!(rendered.contains("pid=4242"));
    assert!(rendered.contains("exe=/usr/local/bin/node"));
    assert!(rendered.contains("start_time_token=987654"));
    assert!(rendered.contains("workspace_ns=ws:11112222333344445555666677778888"));
    assert!(rendered.contains("ttl=7200s"));
    assert!(!rendered.contains('\x1b'));
    assert!(!rendered.contains('\u{202e}'));
    assert!(rendered.contains(crate::fmt::REVIEW_CLOSING_FENCE));
}

#[test]
fn grant_approve_defaults_to_suggested_duration_and_review_card_escapes_losslessly() {
    let now = 1_795_000_000u64;
    let (once, ttl, sess) =
        approve::resolve_approve_duration_defaults(false, None, None, false, "once", None);
    assert!(once && ttl.is_none() && sess.is_none());

    let (once2, ttl2, sess2) =
        approve::resolve_approve_duration_defaults(false, None, None, false, "15m", None);
    assert!(!once2 && ttl2 == Some("15m") && sess2.is_none());

    let (once3, ttl3, sess3) = approve::resolve_approve_duration_defaults(
        false,
        None,
        None,
        false,
        "session",
        Some("sess-42"),
    );
    assert!(!once3 && ttl3.is_none() && sess3 == Some("sess-42"));

    let (_, ttl4, sess4) =
        approve::resolve_approve_duration_defaults(false, None, None, false, "session", None);
    assert_eq!(ttl4, Some("1h"));
    assert!(sess4.is_none());

    // Tampered `"permanent"` suggested_duration is never auto-accepted.
    let (once_p, ttl_p, sess_p) =
        approve::resolve_approve_duration_defaults(false, None, None, false, "permanent", None);
    assert!(!once_p && ttl_p.is_none() && sess_p.is_none());
    assert!(
        resolve_requested_duration_with_subagents(
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            once_p,
            ttl_p,
            sess_p,
            None,
            false,
            None,
            now,
            false,
        )
        .is_err()
    );

    let mut out = Vec::new();
    let dur = GrantDuration::Once {
        max_idle_secs: 600,
    };
    let ch = confirm_grant_on_tty_streams_with_options(
        &mut std::io::Cursor::new("2468\n"),
        &mut out,
        "cortex grant approve",
        GrantTier::Tier2Grantable,
        GrantCapability::FsWrite,
        "/ws/.github/workflows/ci.yml",
        &dur,
        "Fix CI\x1b_APC_EVIL\u{202E}rlo",
        "2468",
        false,
    )
    .expect("grant tty confirm succeeds");
    assert_eq!(ch, "human_tty_pin");
    let rendered = String::from_utf8(out).unwrap();
    assert!(rendered.contains("Access Grant Review Card"), "{rendered}");
    assert!(rendered.contains("<U+001B>_APC_EVIL<U+202E>rlo"), "{rendered}");
    assert!(rendered.contains(crate::fmt::REVIEW_CLOSING_FENCE), "{rendered}");
    assert!(!rendered.contains('\x1b'), "no raw ESC on /dev/tty: {rendered:?}");
}
