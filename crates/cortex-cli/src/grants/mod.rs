//! Scoped human-approved access grants (`ADR-0002`, `v3.7.0`) local hybrid store,
//! `path_namei.rs` 4-tier classifier, atomic `--once` consumer, `Stop` receipt verifier,
//! and human-only `/dev/tty` `cortex grant` CLI.

#![forbid(unsafe_code)]

pub mod caller;
pub mod classify;
pub mod cli;
pub use cli as cli_cmd;
pub mod consume;
pub mod reauth;
mod runtime_audit;
pub mod store;

pub use caller::{
    BatchCallerScope, GrantCallerIdentity, classify_ancestry_for_grant_use,
    classify_current_process_for_grant_use, is_current_process_allowed_for_stop_receipts,
};
pub use classify::{
    ClassifiedTarget, canonical_workspace_root_str, classify_target_for_workspace,
    classify_target_for_workspace_with_policy, collect_cortex_home_roots, collect_home_roots,
    has_valid_stop_receipt_or_grant, has_valid_stop_receipt_or_grant_with_policy,
    load_managed_entries_strict, verify_no_materialized_symlink_components,
};
pub use cli::{
    CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE, StageAccessRequestError, StageAccessRequestInput,
    StageAccessRequestOutcome, canonical_standing_grant_payload, confirm_grant_on_tty_streams,
    current_unix_secs, mint_grant_into_store, prune_grants_in_store, resolve_requested_duration,
    review_standing_grant_in_store, revoke_grants_in_store, run_grant_cli,
    sign_standing_grant_ssh_keygen, stage_access_request_for_workspace,
    verify_standing_grant_sshsig_for_workspace,
};
pub use consume::{
    BatchGrantDecision, BatchGrantRequirement, check_and_consume_grants_for_batch,
    check_and_consume_grants_for_batch_with_caller, check_non_subagent_for_grant_use,
};
pub(crate) use consume::find_matching_grant_for_req_with_scope;
pub use reauth::{
    CLOCK_ROLLBACK_TOLERANCE_SECS, MAX_REAUTH_SESSIONS, MAX_REAUTH_STORE_BYTES,
    REAUTH_TTL_DEFAULT_SECS, REAUTH_TTL_MAX_SECS, REAUTH_TTL_MIN_SECS, ReauthSessionAttestation,
    attestation_matches_proc, audit_reauth_store_readonly, find_matching_reauth_attestation,
    load_verified_reauth_sessions, mint_reauth_session_in_store, revoke_reauth_sessions_locked,
    validate_reauth_target_proc,
};
pub use store::{
    GRANTS_CONSUMED_DIRNAME, GRANTS_EPOCH_FILENAME, GRANTS_KEY_FILENAME, GRANTS_LOCK_FILENAME,
    GrantStoreError, GrantsFileLock, acquire_grants_lock, audit_grants_store_readonly,
    claim_once_receipt_atomic, consumed_once_receipt_path, ensure_private_grants_dir,
    find_pending_request, list_pending_requests, load_grants_key_readonly,
    load_or_create_grants_key, load_verified_consumed_once_receipts,
    load_verified_workspace_grants, load_verified_write_receipts,
    prune_pending_requests_detailed_locked, prune_pending_requests_locked,
    record_write_receipt_locked, remove_consumed_once_receipt, remove_pending_request_locked,
    remove_write_receipts_locked, resolve_strict_cortex_home_with_env,
    resolve_strict_events_db_path, resolve_strict_grants_dir,
    save_verified_workspace_grants_locked, stage_pending_request, verify_private_dir_strict,
    workspace_ns_file_stem, workspace_pending_path, workspace_receipts_path,
    workspace_snapshot_path,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upgrade::manifest::{
        ManagedEntry, ManagedLockManifest, ManagedMode, write_manifest_nofollow,
    };
    use cortex_core::grants::{
        GrantCapability, GrantDuration, GrantTarget, GrantTier, ONCE_GRANT_MAX_IDLE_SECS,
        format_unix_to_rfc3339_utc,
    };
    use cortex_core::sha256_hex;
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::{Arc, Barrier};

    fn make_temp_env(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-grants-{tag}-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        let home = base.join("home");
        let cortex_home = home.join(".cortex");
        let ws = base.join("repo");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&home).unwrap();
        (base, home, cortex_home, ws)
    }

    #[test]
    fn strict_home_resolution_never_falls_back_to_tmp_and_store_rejects_tamper_and_rollback() {
        // TM-29: Both CORTEX_HOME and HOME unset -> fail closed (NO /tmp/.cortex fallback!)
        assert!(matches!(
            resolve_strict_cortex_home_with_env(None, None),
            Err(GrantStoreError::MissingCortexHome(_))
        ));

        let (base, home, cortex_home, ws) = make_temp_env("tamper");
        let grants_dir = cortex_home.join("grants");
        let events_db = cortex_home.join("events.sqlite");
        let ws_ns = "ws:11112222333344445555666677778888";
        let now = 1_795_000_000u64;

        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        let workflow = ws.join(".github/workflows/deploy.yml");
        fs::write(&workflow, "name: deploy\n").unwrap();
        let classified = classify_target_for_workspace(
            ".github/workflows/deploy.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .expect("classify .github/workflows/deploy.yml");
        assert_eq!(classified.tier, GrantTier::Tier2Grantable);

        // Mint a `--once` grant (gen=1)
        let grant = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: classified.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Once {
                max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
            },
            "Update deploy script",
            "human_tty_pin",
            Some(now + 600),
            Some(format_unix_to_rfc3339_utc(now + 600)),
            now,
        )
        .expect("mint grant");

        let snap_path = workspace_snapshot_path(&grants_dir, ws_ns);
        let gen1_backup = fs::read(&snap_path).expect("read gen1 snapshot");

        // Cross-workspace replay MUST fail closed (`TM-31`)
        assert!(
            load_verified_workspace_grants(&grants_dir, "ws:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .expect("absent ws")
                .is_none()
        );

        // Consume `--once` grant -> advances generation to gen=2 & epoch.lock to 2
        let req = BatchGrantRequirement::Path {
            canonical_path: classified.canonical_path.clone(),
            workspace_rel_path: classified.workspace_rel_path.clone(),
            tier: GrantTier::Tier2Grantable,
            capability: GrantCapability::FsWrite,
        };
        let dec1 = check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            ws_ns,
            None,
            Some("deadbeef01"),
            std::slice::from_ref(&req),
            now + 5,
        );
        assert!(matches!(dec1, BatchGrantDecision::Allowed { .. }));

        // Stop hook honors consumed `--once` receipt bound to current HEAD (`TM-25`)
        assert!(has_valid_stop_receipt_or_grant(
            &grants_dir,
            &ws,
            ws_ns,
            ".github/workflows/deploy.yml",
            "deadbeef01",
            None,
            Some(&home),
            Some(&cortex_home),
            now + 10,
        ));
        // Stop hook denies once HEAD advances
        assert!(!has_valid_stop_receipt_or_grant(
            &grants_dir,
            &ws,
            ws_ns,
            ".github/workflows/deploy.yml",
            "deadbeef02",
            None,
            Some(&home),
            Some(&cortex_home),
            now + 10,
        ));

        // TM-30: Restore old valid MAC'd gen=1 snapshot -> rollback detected against epoch.lock (gen=2)!
        fs::write(&snap_path, &gen1_backup).unwrap();
        assert!(matches!(
            load_verified_workspace_grants(&grants_dir, ws_ns),
            Err(GrantStoreError::RollbackDetected(_))
        ));
        let dec_rollback = check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            ws_ns,
            None,
            Some("deadbeef01"),
            std::slice::from_ref(&req),
            now + 20,
        );
        assert!(matches!(dec_rollback, BatchGrantDecision::Denied { .. }));

        // TM-29: Tamper 1 byte of snapshot -> MAC mismatch
        let mut mutated = gen1_backup.clone();
        if let Some(pos) = mutated.windows(6).position(|w| w == b"Update") {
            mutated[pos] = b'X';
        }
        fs::write(&snap_path, &mutated).unwrap();
        assert!(matches!(
            load_verified_workspace_grants(&grants_dir, ws_ns),
            Err(GrantStoreError::Tampered(_))
        ));

        // TM-29: Unsafe 0644 permissions on grants.key -> fail closed
        fs::write(&snap_path, &gen1_backup).unwrap();
        let key_path = grants_dir.join(GRANTS_KEY_FILENAME);
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            load_verified_workspace_grants(&grants_dir, ws_ns),
            Err(GrantStoreError::Tampered(_))
        ));
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();

        // Audit chain in events.sqlite remains valid
        let ledger = cortex_core::AuditLedgerStore::open(&events_db).unwrap();
        let report = ledger.verify_chain().unwrap();
        assert!(report.ok);
        assert!(report.total_entries >= 1);
        assert_eq!(grant.tier, GrantTier::Tier2Grantable);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parallel_once_grant_race_allows_exactly_one_thread_tm18() {
        let (base, home, cortex_home, ws) = make_temp_env("parallel");
        let grants_dir = cortex_home.join("grants");
        let ws_ns = "ws:22223333444455556666777788889999";
        let now = 1_795_000_000u64;

        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(ws.join(".github/workflows/race.yml"), "name: race\n").unwrap();
        let classified = classify_target_for_workspace(
            ".github/workflows/race.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();

        mint_grant_into_store(
            &grants_dir,
            None,
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: classified.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Once {
                max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
            },
            "One-shot edit",
            "human_tty_pin",
            Some(now + 600),
            Some(format_unix_to_rfc3339_utc(now + 600)),
            now,
        )
        .unwrap();

        let n_threads = 16usize;
        let barrier = Arc::new(Barrier::new(n_threads));
        let grants_dir_arc = Arc::new(grants_dir.clone());
        let ws_arc = Arc::new(ws.clone());
        let req = BatchGrantRequirement::Path {
            canonical_path: classified.canonical_path,
            workspace_rel_path: classified.workspace_rel_path,
            tier: GrantTier::Tier2Grantable,
            capability: GrantCapability::FsWrite,
        };

        let mut handles = Vec::new();
        for _ in 0..n_threads {
            let b = Arc::clone(&barrier);
            let gd = Arc::clone(&grants_dir_arc);
            let w = Arc::clone(&ws_arc);
            let r = req.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                matches!(
                    check_and_consume_grants_for_batch(
                        &gd,
                        &w,
                        ws_ns,
                        None,
                        Some("cafebabe01"),
                        &[r],
                        now + 2,
                    ),
                    BatchGrantDecision::Allowed { .. }
                )
            }));
        }

        let allowed_count = handles
            .into_iter()
            .map(|h| h.join().expect("thread join"))
            .filter(|&ok| ok)
            .count();
        assert_eq!(
            allowed_count, 1,
            "exactly 1 of 16 parallel threads must win a --once grant (TM-18)"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn multi_target_conjunction_and_pre_creation_symlink_materialization_tm06_tm07_tm13() {
        let (base, home, cortex_home, ws) = make_temp_env("conjunction");
        let grants_dir = cortex_home.join("grants");
        let ws_ns = "ws:3333444455556666777788889999aaaa";
        let now = 1_795_000_000u64;

        // Seed Tier-0 managed file inside `.github/workflows/` (`TM-06`)
        let mut manifest = ManagedLockManifest::new("3.6.0");
        manifest.entries.insert(
            ".github/workflows/managed-by-cortex.yml".to_string(),
            ManagedEntry {
                managed_version: "3.6.0".to_string(),
                template_hash: sha256_hex(b"managed"),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
        write_manifest_nofollow(&ws, &manifest).unwrap();
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(
            ws.join(".github/workflows/managed-by-cortex.yml"),
            "managed",
        )
        .unwrap();
        fs::write(ws.join(".github/workflows/user.yml"), "user").unwrap();

        let c_managed = classify_target_for_workspace(
            ".github/workflows/managed-by-cortex.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();
        assert_eq!(c_managed.tier, GrantTier::Tier0ManagedTemplate);

        let c_user = classify_target_for_workspace(
            ".github/workflows/user.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();
        assert_eq!(c_user.tier, GrantTier::Tier2Grantable);

        // Mint `--once` grant for `.github/workflows/user.yml`
        mint_grant_into_store(
            &grants_dir,
            None,
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: c_user.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Once {
                max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
            },
            "Edit user workflow",
            "human_tty_pin",
            Some(now + 600),
            Some(format_unix_to_rfc3339_utc(now + 600)),
            now,
        )
        .unwrap();

        // Batch containing granted `.github/workflows/user.yml` + Tier-0 `.github/workflows/managed-by-cortex.yml` MUST DENY
        // and MUST NOT consume the `--once` grant (`TM-13`).
        let dec_mixed = check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            ws_ns,
            None,
            Some("head1"),
            &[
                BatchGrantRequirement::Path {
                    canonical_path: c_user.canonical_path.clone(),
                    workspace_rel_path: c_user.workspace_rel_path.clone(),
                    tier: c_user.tier,
                    capability: GrantCapability::FsWrite,
                },
                BatchGrantRequirement::Path {
                    canonical_path: c_managed.canonical_path.clone(),
                    workspace_rel_path: c_managed.workspace_rel_path.clone(),
                    tier: c_managed.tier,
                    capability: GrantCapability::FsWrite,
                },
            ],
            now + 5,
        );
        assert!(matches!(
            dec_mixed,
            BatchGrantDecision::Denied { ref code, .. } if code == "MANAGED_BY_CORTEX_UPGRADE"
        ));

        // Now solo batch for `.github/workflows/user.yml` still succeeds because `--once` wasn't burned!
        let dec_solo = check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            ws_ns,
            None,
            Some("head1"),
            &[BatchGrantRequirement::Path {
                canonical_path: c_user.canonical_path,
                workspace_rel_path: c_user.workspace_rel_path,
                tier: c_user.tier,
                capability: GrantCapability::FsWrite,
            }],
            now + 6,
        );
        assert!(matches!(dec_solo, BatchGrantDecision::Allowed { .. }));

        // Pre-creation grant symlink materialization check (`TM-07`):
        let c_pre = classify_target_for_workspace(
            ".github/workflows/sub/rust-ci.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();
        assert_eq!(c_pre.tier, GrantTier::Tier2Grantable);
        assert!(c_pre.anchor_ancestor.is_some());
        mint_grant_into_store(
            &grants_dir,
            None,
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: c_pre.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: c_pre.anchor_ancestor.clone(),
                rel_tail: c_pre.rel_tail.clone(),
            },
            GrantDuration::Ttl { ttl_secs: 900 },
            "Create workflow",
            "human_tty_pin",
            Some(now + 900),
            Some(format_unix_to_rfc3339_utc(now + 900)),
            now,
        )
        .unwrap();

        // Materialize symlink at `.github/workflows/sub` -> `outside`
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join(".github/workflows/sub")).unwrap();

        let dec_sym = check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            ws_ns,
            None,
            Some("head1"),
            &[BatchGrantRequirement::Path {
                canonical_path: c_pre.canonical_path,
                workspace_rel_path: c_pre.workspace_rel_path,
                tier: GrantTier::Tier2Grantable,
                capability: GrantCapability::FsWrite,
            }],
            now + 10,
        );
        assert!(matches!(
            dec_sym,
            BatchGrantDecision::Denied { ref code, .. } if code == "POLICY_TAMPER_DETECTED"
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pending_queue_cap_16_dedup_ttl_and_tier2b_tty_break_glass_flow() {
        let (base, home, cortex_home, ws) = make_temp_env("pending_2b");
        let grants_dir = cortex_home.join("grants");
        let ws_ns = "ws:444455556666777788889999aaaabbbb";
        let now = 1_795_000_000u64;

        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        // Stage 16 distinct requests
        for i in 0..16 {
            let p = format!(".github/workflows/job-{i}.yml");
            let res = stage_access_request_for_workspace(
                &grants_dir,
                None,
                &ws,
                ws_ns,
                Some(&home),
                Some(&cortex_home),
                &StageAccessRequestInput {
                    target: p,
                    capability: "fs_write".to_string(),
                    recursive: false,
                    reason: format!("Run job {i}"),
                    suggested_duration: Some("once".to_string()),
                    session_id: None,
                    request_subagent_read: false,
                },
                now,
            )
            .expect("stage request");
            assert_eq!(res.status, "PROVISIONAL_PENDING_HUMAN_APPROVAL");
        }
        // Duplicate of job-0 does NOT grow queue (`TM-27`)
        let dup = stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: ".github/workflows/job-0.yml".to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Updated reason".to_string(),
                suggested_duration: Some("15m".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now + 5,
        )
        .expect("dedup succeeds");
        assert_eq!(dup.reason, "Updated reason");

        // 17th distinct request fails with ResourceLimit (`TM-27`)
        let over = stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: ".github/workflows/job-17.yml".to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Overflow".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now + 5,
        );
        assert!(matches!(
            over,
            Err(StageAccessRequestError::ResourceLimit(_))
        ));

        // After 10m TTL (601s), expired requests auto-prune and a new request succeeds!
        fs::write(ws.join(".env.local"), "API_KEY=demo\n").unwrap();
        let t2b = stage_access_request_for_workspace(
            &grants_dir,
            None,
            &ws,
            ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: ".env.local".to_string(),
                capability: "fs_read".to_string(),
                recursive: false,
                reason: "Debug\x1b[2A\r\u{202e}local env".to_string(),
                suggested_duration: Some("1h".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now + 601,
        )
        .expect("tier 2b single-file stages after expiry");
        assert_eq!(t2b.tier, "tier2_sensitive_break_glass");
        assert!(t2b.human_command.contains("--ack-secret-risk"));
        assert!(t2b.warning.is_some());
        assert!(!t2b.reason.contains('\x1b'));
        assert!(!t2b.reason.contains('\u{202e}'));

        // Tier 2B TTY confirmation requires cloud_llm banner + PIN + verbatim canonical target path!
        let mut out_buf = Vec::new();
        let tty_input = format!("1234\n{}\n", t2b.canonical_target);
        let ch = confirm_grant_on_tty_streams(
            &mut Cursor::new(tty_input),
            &mut out_buf,
            "cortex grant approve",
            GrantTier::Tier2SensitiveBreakGlass,
            GrantCapability::FsRead,
            &t2b.canonical_target,
            &GrantDuration::Ttl { ttl_secs: 900 },
            &t2b.reason,
            "1234",
        )
        .expect("break-glass tty confirm");
        assert_eq!(ch, "human_tty_break_glass");
        let rendered = String::from_utf8(out_buf).unwrap();
        assert!(rendered.contains("cloud_llm"));
        assert!(rendered.contains("BREAK-GLASS"));

        // Mismatched verbatim target path MUST fail!
        let mut out_bad = Vec::new();
        assert!(
            confirm_grant_on_tty_streams(
                &mut Cursor::new("1234\n/wrong/path\n"),
                &mut out_bad,
                "cortex grant approve",
                GrantTier::Tier2SensitiveBreakGlass,
                GrantCapability::FsRead,
                &t2b.canonical_target,
                &GrantDuration::Ttl { ttl_secs: 900 },
                &t2b.reason,
                "1234",
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn revoke_immediately_invalidates_stop_receipt_and_active_grant() {
        let (base, home, cortex_home, ws) = make_temp_env("revoke");
        let grants_dir = cortex_home.join("grants");
        let events_db = cortex_home.join("events.sqlite");
        let ws_ns = "ws:55556666777788889999aaaabbbbcccc";
        let now = 1_795_000_000u64;

        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(ws.join(".github/workflows/rust-ci.yml"), "name: CI\n").unwrap();
        let c = classify_target_for_workspace(
            ".github/workflows/rust-ci.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();

        let grant = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: c.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Ttl { ttl_secs: 900 },
            "Update CI workflow",
            "human_tty_pin",
            Some(now + 900),
            Some(format_unix_to_rfc3339_utc(now + 900)),
            now,
        )
        .unwrap();

        let dec = check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            ws_ns,
            None,
            Some("abcdef99"),
            &[BatchGrantRequirement::Path {
                canonical_path: c.canonical_path.clone(),
                workspace_rel_path: c.workspace_rel_path.clone(),
                tier: GrantTier::Tier2Grantable,
                capability: GrantCapability::FsWrite,
            }],
            now + 5,
        );
        assert!(matches!(dec, BatchGrantDecision::Allowed { .. }));
        assert!(has_valid_stop_receipt_or_grant(
            &grants_dir,
            &ws,
            ws_ns,
            ".github/workflows/rust-ci.yml",
            "abcdef99",
            None,
            Some(&home),
            Some(&cortex_home),
            now + 10,
        ));

        // Revoke immediately invalidates both active grant and Stop receipt!
        let revoked = revoke_grants_in_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            Some(&grant.grant_id),
            false,
            "human_tty_pin",
            now + 15,
        )
        .unwrap();
        assert_eq!(revoked, vec![grant.grant_id]);
        assert!(!has_valid_stop_receipt_or_grant(
            &grants_dir,
            &ws,
            ws_ns,
            ".github/workflows/rust-ci.yml",
            "abcdef99",
            None,
            Some(&home),
            Some(&cortex_home),
            now + 20,
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolve_duration_rejects_tier2b_session_permanent_and_over_30m_ttl() {
        let now = 1_795_000_000u64;
        // Tier 2B rejects --session, --permanent, and --ttl > 30m with PolicyTamperDetected (EXIT 78)
        assert_eq!(
            resolve_requested_duration(
                GrantTier::Tier2SensitiveBreakGlass,
                GrantCapability::FsRead,
                false,
                None,
                Some("sess-1"),
                None,
                false,
                None,
                now
            )
            .unwrap_err()
            .0,
            crate::exit_codes::CanonicalExitCode::PolicyTamperDetected
        );
        assert_eq!(
            resolve_requested_duration(
                GrantTier::Tier2SensitiveBreakGlass,
                GrantCapability::FsRead,
                false,
                None,
                None,
                None,
                true,
                None,
                now
            )
            .unwrap_err()
            .0,
            crate::exit_codes::CanonicalExitCode::PolicyTamperDetected
        );
        assert_eq!(
            resolve_requested_duration(
                GrantTier::Tier2SensitiveBreakGlass,
                GrantCapability::FsRead,
                false,
                Some("31m"),
                None,
                None,
                false,
                None,
                now
            )
            .unwrap_err()
            .0,
            crate::exit_codes::CanonicalExitCode::PolicyTamperDetected
        );
        // GitLocalWrite rejects --permanent
        assert_eq!(
            resolve_requested_duration(
                GrantTier::Tier2Grantable,
                GrantCapability::GitLocalWrite,
                false,
                None,
                None,
                None,
                true,
                None,
                now
            )
            .unwrap_err()
            .0,
            crate::exit_codes::CanonicalExitCode::PolicyTamperDetected
        );
        // Tier 2A --ttl 8h passes; 9h fails
        assert!(
            resolve_requested_duration(
                GrantTier::Tier2Grantable,
                GrantCapability::FsWrite,
                false,
                Some("8h"),
                None,
                None,
                false,
                None,
                now
            )
            .is_ok()
        );
        assert!(
            resolve_requested_duration(
                GrantTier::Tier2Grantable,
                GrantCapability::FsWrite,
                false,
                Some("9h"),
                None,
                None,
                false,
                None,
                now
            )
            .is_err()
        );
    }

    #[test]
    fn m7_full_grant_lifecycle_persists_hash_chained_audit_ledger_entries() {
        let (base, home, cortex_home, ws) = make_temp_env("m7_lifecycle");
        let grants_dir = cortex_home.join("grants");
        let events_db = cortex_home.join("events.sqlite");
        let ws_ns = "ws:6666777788889999aaaabbbbccccdddd";
        let now = 1_795_000_000u64;

        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
        fs::write(ws.join(".env.local"), "SECRET=demo\n").unwrap();

        let c_t2a = classify_target_for_workspace(
            ".github/workflows/deploy.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();
        let c_t2b =
            classify_target_for_workspace(".env.local", &ws, Some(&home), Some(&cortex_home))
                .unwrap();
        assert_eq!(c_t2a.tier, GrantTier::Tier2Grantable);
        assert_eq!(c_t2b.tier, GrantTier::Tier2SensitiveBreakGlass);

        // 1. REQUESTED (Tier 2A + Tier 2B)
        let req_2a = stage_access_request_for_workspace(
            &grants_dir,
            Some(&events_db),
            &ws,
            ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: ".github/workflows/deploy.yml".to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Edit deploy script".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now,
        )
        .expect("stage 2a");
        let req_2b = stage_access_request_for_workspace(
            &grants_dir,
            Some(&events_db),
            &ws,
            ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: ".env.local".to_string(),
                capability: "fs_read".to_string(),
                recursive: false,
                reason: "Inspect local env".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now,
        )
        .expect("stage 2b");

        // 2. APPROVED (`--once` + `--ttl` for Tier 2B, `--once` + `--ttl` + standing for Tier 2A)
        let g2b_once = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            Some(&req_2b.request_id),
            GrantTier::Tier2SensitiveBreakGlass,
            GrantCapability::FsRead,
            GrantTarget::Path {
                canonical_path: c_t2b.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Once {
                max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
            },
            "One-shot read env",
            "human_tty_break_glass",
            Some(now + 600),
            Some(format_unix_to_rfc3339_utc(now + 600)),
            now,
        )
        .expect("mint 2b once");

        let g2a_once = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            Some(&req_2a.request_id),
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: c_t2a.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Once {
                max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
            },
            "One-shot deploy edit",
            "human_tty_pin",
            Some(now + 600),
            Some(format_unix_to_rfc3339_utc(now + 600)),
            now,
        )
        .expect("mint 2a once");

        // 3. CONSUMED (Tier 2B `--once` -> `BREAK_GLASS_GRANT_CONSUMED`, Tier 2A `--once` -> `GRANT_CONSUMED`)
        let req_2b_batch = BatchGrantRequirement::Path {
            canonical_path: c_t2b.canonical_path.clone(),
            workspace_rel_path: c_t2b.workspace_rel_path.clone(),
            tier: GrantTier::Tier2SensitiveBreakGlass,
            capability: GrantCapability::FsRead,
        };
        let req_2a_batch = BatchGrantRequirement::Path {
            canonical_path: c_t2a.canonical_path.clone(),
            workspace_rel_path: c_t2a.workspace_rel_path.clone(),
            tier: GrantTier::Tier2Grantable,
            capability: GrantCapability::FsWrite,
        };
        assert!(matches!(
            check_and_consume_grants_for_batch(
                &grants_dir,
                &ws,
                ws_ns,
                None,
                None,
                std::slice::from_ref(&req_2b_batch),
                now + 5,
            ),
            BatchGrantDecision::Allowed { ref consumed_once_ids, .. } if consumed_once_ids == std::slice::from_ref(&g2b_once.grant_id)
        ));
        assert!(matches!(
            check_and_consume_grants_for_batch(
                &grants_dir,
                &ws,
                ws_ns,
                None,
                Some("head001"),
                std::slice::from_ref(&req_2a_batch),
                now + 6,
            ),
            BatchGrantDecision::Allowed { ref consumed_once_ids, .. } if consumed_once_ids == std::slice::from_ref(&g2a_once.grant_id)
        ));

        // 4. USED + EXPIRED (Tier 2B `--ttl 15m` + Tier 2A `--ttl 15m`)
        let _g2b_ttl = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            None,
            GrantTier::Tier2SensitiveBreakGlass,
            GrantCapability::FsRead,
            GrantTarget::Path {
                canonical_path: c_t2b.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Ttl { ttl_secs: 900 },
            "TTL read env",
            "human_tty_break_glass",
            Some(now + 900),
            Some(format_unix_to_rfc3339_utc(now + 900)),
            now + 10,
        )
        .expect("mint 2b ttl");
        let _g2a_ttl = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: c_t2a.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Ttl { ttl_secs: 900 },
            "TTL write deploy",
            "human_tty_pin",
            Some(now + 900),
            Some(format_unix_to_rfc3339_utc(now + 900)),
            now + 10,
        )
        .expect("mint 2a ttl");

        assert!(matches!(
            check_and_consume_grants_for_batch(
                &grants_dir,
                &ws,
                ws_ns,
                None,
                None,
                std::slice::from_ref(&req_2b_batch),
                now + 20,
            ),
            BatchGrantDecision::Allowed { .. }
        ));
        assert!(matches!(
            check_and_consume_grants_for_batch(
                &grants_dir,
                &ws,
                ws_ns,
                None,
                Some("head001"),
                std::slice::from_ref(&req_2a_batch),
                now + 21,
            ),
            BatchGrantDecision::Allowed { .. }
        ));

        // After TTL expiry: runtime check denies and emits `BREAK_GLASS_GRANT_EXPIRED` / `GRANT_EXPIRED`,
        // and explicit `prune_grants_in_store` also emits per-grant expiry + `GRANT_PRUNED`.
        assert!(matches!(
            check_and_consume_grants_for_batch(
                &grants_dir,
                &ws,
                ws_ns,
                None,
                None,
                std::slice::from_ref(&req_2b_batch),
                now + 950,
            ),
            BatchGrantDecision::Denied { .. }
        ));
        let (pruned_grants, _) =
            prune_grants_in_store(&grants_dir, Some(&events_db), ws_ns, now + 960)
                .expect("prune expired grants");
        assert!(pruned_grants >= 2);

        // 5. REVIEWED + REVOKED (Standing Tier 2A + fresh Tier 2B revoked)
        let standing = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: c_t2a.canonical_path,
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Standing {
                review_horizon_days: 30,
                next_review_at: format_unix_to_rfc3339_utc(now + 1000 + 30 * 86_400),
                last_confirmed_at: format_unix_to_rfc3339_utc(now + 1000),
            },
            "Standing deploy script",
            "human_tty_pin_path_confirm",
            None,
            None,
            now + 1000,
        )
        .expect("mint standing");
        review_standing_grant_in_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            &standing.grant_id,
            Some(14),
            "human_tty_pin_path_confirm",
            now + 1010,
        )
        .expect("review standing");
        revoke_grants_in_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            Some(&standing.grant_id),
            false,
            "human_tty_pin",
            now + 1020,
        )
        .expect("revoke standing");

        let g2b_rev = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            None,
            GrantTier::Tier2SensitiveBreakGlass,
            GrantCapability::FsRead,
            GrantTarget::Path {
                canonical_path: c_t2b.canonical_path,
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Ttl { ttl_secs: 600 },
            "Temp break-glass to revoke",
            "human_tty_break_glass",
            Some(now + 1700),
            Some(format_unix_to_rfc3339_utc(now + 1700)),
            now + 1030,
        )
        .expect("mint 2b to revoke");
        revoke_grants_in_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            Some(&g2b_rev.grant_id),
            false,
            "human_tty_pin",
            now + 1040,
        )
        .expect("revoke 2b");

        // Verify the entire hash-chained `audit_ledger` contains every lifecycle action cleanly!
        let ledger = cortex_core::AuditLedgerStore::open(&events_db).expect("open audit ledger");
        let report = ledger.verify_chain().expect("verify hash chain");
        assert!(report.ok, "audit chain broken: {report:?}");
        let entries = ledger.list_entries(100).expect("list entries");
        let actions: Vec<&str> = entries
            .iter()
            .filter(|e| e.namespace == ws_ns)
            .map(|e| e.action.as_str())
            .collect();
        for expected in [
            "GRANT_REQUESTED",
            "BREAK_GLASS_GRANT_REQUESTED",
            "GRANT_APPROVED",
            "BREAK_GLASS_GRANT_APPROVED",
            "GRANT_USED",
            "BREAK_GLASS_GRANT_USED",
            "GRANT_CONSUMED",
            "BREAK_GLASS_GRANT_CONSUMED",
            "GRANT_EXPIRED",
            "BREAK_GLASS_GRANT_EXPIRED",
            "GRANT_REVIEWED",
            "GRANT_REVOKED",
            "BREAK_GLASS_GRANT_REVOKED",
            "GRANT_PRUNED",
        ] {
            assert!(
                actions.contains(&expected),
                "missing expected audit_ledger action `{expected}`; observed={actions:?}"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn m7_events_store_audit_persistence_failure_fails_closed_without_swallowing() {
        let (base, home, cortex_home, ws) = make_temp_env("m7_failclosed");
        let grants_dir = cortex_home.join("grants");
        let events_db = cortex_home.join("events.sqlite");
        let ws_ns = "ws:777788889999aaaabbbbccccddddeeee";
        let now = 1_795_000_000u64;

        fs::create_dir_all(&cortex_home).unwrap();
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(ws.join(".github/workflows/deploy.yml"), "name: deploy\n").unwrap();
        let c = classify_target_for_workspace(
            ".github/workflows/deploy.yml",
            &ws,
            Some(&home),
            Some(&cortex_home),
        )
        .unwrap();

        // Plant a symlinked `events.sqlite` -> every grant audit operation MUST fail closed!
        let outside_db = base.join("outside.sqlite");
        fs::write(&outside_db, b"").unwrap();
        std::os::unix::fs::symlink(&outside_db, &events_db).unwrap();

        // 1. `stage_access_request_for_workspace` refuses symlinked events.sqlite
        let stage_err = stage_access_request_for_workspace(
            &grants_dir,
            Some(&events_db),
            &ws,
            ws_ns,
            Some(&home),
            Some(&cortex_home),
            &StageAccessRequestInput {
                target: ".github/workflows/deploy.yml".to_string(),
                capability: "fs_write".to_string(),
                recursive: false,
                reason: "Test fail-closed".to_string(),
                suggested_duration: Some("once".to_string()),
                session_id: None,
                request_subagent_read: false,
            },
            now,
        )
        .expect_err("symlinked events.sqlite must fail closed on request");
        assert!(matches!(
            stage_err,
            StageAccessRequestError::PermissionDenied(_)
        ));

        // 2. `mint_grant_into_store` fails closed BEFORE creating grant snapshot!
        let mint_err = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: c.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Once {
                max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
            },
            "Mint must fail closed",
            "human_tty_pin",
            Some(now + 600),
            Some(format_unix_to_rfc3339_utc(now + 600)),
            now,
        )
        .expect_err("symlinked events.sqlite must fail closed on mint");
        assert_eq!(
            mint_err.0,
            crate::exit_codes::CanonicalExitCode::PolicyTamperDetected
        );
        assert!(
            !workspace_snapshot_path(&grants_dir, ws_ns).exists(),
            "failed audit open must abort before persisting grant snapshot"
        );

        // Mint cleanly with a real events.sqlite, then swap in symlinked events.sqlite to test review, revoke, consume!
        fs::remove_file(&events_db).unwrap();
        let standing = mint_grant_into_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            None,
            GrantTier::Tier2Grantable,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: c.canonical_path.clone(),
                recursive: false,
                anchor_ancestor: None,
                rel_tail: None,
            },
            GrantDuration::Standing {
                review_horizon_days: 30,
                next_review_at: format_unix_to_rfc3339_utc(now + 30 * 86_400),
                last_confirmed_at: format_unix_to_rfc3339_utc(now),
            },
            "Standing grant",
            "human_tty_pin_path_confirm",
            None,
            None,
            now,
        )
        .expect("mint standing cleanly");

        fs::remove_file(&events_db).unwrap();
        std::os::unix::fs::symlink(&outside_db, &events_db).unwrap();

        let revw_err = review_standing_grant_in_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            &standing.grant_id,
            Some(14),
            "human_tty_pin_path_confirm",
            now + 10,
        )
        .expect_err("symlinked events.sqlite must fail closed on review");
        assert_eq!(
            revw_err.0,
            crate::exit_codes::CanonicalExitCode::PolicyTamperDetected
        );

        let rev_err = revoke_grants_in_store(
            &grants_dir,
            Some(&events_db),
            ws_ns,
            Some(&standing.grant_id),
            false,
            "human_tty_pin",
            now + 20,
        )
        .expect_err("symlinked events.sqlite must fail closed on revoke");
        assert_eq!(
            rev_err.0,
            crate::exit_codes::CanonicalExitCode::PolicyTamperDetected
        );

        let consume_dec = check_and_consume_grants_for_batch(
            &grants_dir,
            &ws,
            ws_ns,
            None,
            None,
            &[BatchGrantRequirement::Path {
                canonical_path: c.canonical_path,
                workspace_rel_path: c.workspace_rel_path,
                tier: GrantTier::Tier2Grantable,
                capability: GrantCapability::FsWrite,
            }],
            now + 25,
        );
        assert!(matches!(
            consume_dec,
            BatchGrantDecision::Denied { ref code, .. } if code == "POLICY_TAMPER_DETECTED"
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
