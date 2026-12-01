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
        },
        now,
    )
    .expect("stage with session_id");
    assert_eq!(
        with_sid.human_command,
        format!("cortex grant approve {} --session sess-active-42", with_sid.request_id)
    );
    assert!(with_sid
        .alternatives
        .iter()
        .any(|a| a.ends_with("--session sess-active-42")));
    assert!(with_sid
        .alternatives
        .iter()
        .all(|a| !a.ends_with(" --session")));
    // Confirm resolve_requested_duration accepts the hinted session ID.
    assert!(resolve_requested_duration(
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
    .is_ok());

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
        },
        now,
    )
    .expect("stage without session_id");
    assert_eq!(
        no_sid.human_command,
        format!("cortex grant approve {} --ttl 1h", no_sid.request_id)
    );
    assert!(no_sid
        .alternatives
        .iter()
        .any(|a| a.ends_with("--session <SESSION_ID>")));
    assert!(no_sid
        .alternatives
        .iter()
        .all(|a| !a.ends_with(" --session")));
    // Confirm `--ttl 1h` parses cleanly while bare `--session` without pending_session_id fails.
    assert!(resolve_requested_duration(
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
    .is_ok());
    assert!(resolve_requested_duration(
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
    .is_err());

    let _ = fs::remove_dir_all(&base);
}
