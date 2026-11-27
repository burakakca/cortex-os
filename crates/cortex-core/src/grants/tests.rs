#![forbid(unsafe_code)]

use super::*;

fn test_roots() -> (String, Vec<String>, Vec<String>) {
    (
        "/Users/alice/work/repo".to_string(),
        vec!["/Users/alice".to_string()],
        vec!["/Users/alice/.cortex".to_string()],
    )
}

#[test]
fn four_tier_precedence_and_exact_scope_classification() {
    let (ws, homes, ch) = test_roots();
    let managed = vec![
        "scripts/custom-managed.sh".to_string(),
        ".github/workflows/managed-release.yml".to_string(),
    ];

    // Tier 1: CORTEX self-preservation & trust roots (case-insensitive)
    for p in [
        "/Users/alice/work/repo/.cortex/managed.lock.json",
        "/Users/alice/work/repo/_genesis/maintainers.toml",
        "/Users/alice/work/repo/_cortex/decisions/001.md",
        "/Users/alice/work/repo/.agents/plugins/cortex-os/hooks.json",
        "/Users/alice/work/repo/.claude/settings.json",
        "/Users/alice/work/repo/.cursor/hooks.json",
        "/Users/alice/work/repo/.opencode/plugins/cortex-os.ts",
        "/Users/alice/work/repo/.pi/extensions/cortex-os.ts",
        "/Users/alice/work/repo/.gemini/settings.json",
        "/Users/alice/work/repo/opencode.json",
        "/Users/alice/work/repo/profiles/.srt-settings.json",
        "/Users/alice/work/repo/.container-use/environment.json",
        "/Users/alice/work/repo/scripts/cortex-scip-linux-sandbox.sh",
        "/Users/alice/work/repo/SCRIPTS/CORTEX-SCIP-LINUX-SANDBOX.SH",
        "/Users/alice/work/repo/.github/workflows/cortex-ci.yml",
        "/Users/alice/work/repo/.GitHub/Workflows/Cortex-CI.YML",
        "/Users/alice/work/repo/.git/hooks/pre-commit",
        "/Users/alice/work/repo/.git/config",
        "/Users/alice/work/repo/.git/cortex/ws_cap.token",
        "/Users/alice/work/repo/policy.lock.json",
        "/Users/alice/work/repo/toolchains.lock.json",
        "/Users/alice/.cortex/grants/grants.key",
        "/Users/alice/Library/LaunchAgents/com.cortex.serve.plist",
        "/Users/alice/.config/systemd/user/cortex-serve.service",
        "/Users/alice/.config/systemd/user/cortex-serve.socket",
        "/etc/hosts",
    ] {
        assert_eq!(
            classify_canonical_path(p, &ws, &homes, &ch, &managed),
            GrantTier::Tier1CortexInvariant,
            "expected Tier1 for {p}"
        );
    }

    // Tier 0: Dynamic managed.lock.json entries
    for p in [
        "/Users/alice/work/repo/scripts/custom-managed.sh",
        "/Users/alice/work/repo/SCRIPTS/Custom-Managed.sh",
        "/Users/alice/work/repo/.github/workflows/managed-release.yml",
    ] {
        assert_eq!(
            classify_canonical_path(p, &ws, &homes, &ch, &managed),
            GrantTier::Tier0ManagedTemplate,
            "expected Tier0 for {p}"
        );
    }

    // Tier 2B: Non-CORTEX user secrets & host persistence
    for p in [
        "/Users/alice/work/repo/.env",
        "/Users/alice/work/repo/.env.local",
        "/Users/alice/work/repo/apps/api/.Env.Production",
        "/Users/alice/.ssh/id_ed25519",
        "/Users/alice/.aws/credentials",
        "/Users/alice/.gnupg/secring.gpg",
        "/Users/alice/.kube/config",
        "/Users/alice/.docker/config.json",
        "/Users/alice/Library/Keychains/login.keychain-db",
        "/Users/alice/.config/gh/hosts.yml",
        "/Users/alice/.config/gcloud/credentials.db",
        "/Users/alice/.netrc",
        "/Users/alice/.npmrc",
        "/Users/alice/.pypirc",
        "/Users/alice/.git-credentials",
        "/Users/alice/.zshrc",
        "/Users/alice/.bashrc",
        "/Users/alice/.zprofile",
        "/Users/alice/.zshenv",
        "/Users/alice/.bash_profile",
        "/Users/alice/.profile",
        "/Users/alice/.config/fish/config.fish",
        "/Users/alice/Library/LaunchAgents/com.user.backup.plist",
        "/Users/alice/.config/systemd/user/custom.service",
        "/Users/alice/.cargo/config.toml",
        "/Users/alice/.cargo/credentials.toml",
        "/Users/alice/.gitconfig",
        "/Users/alice/.config/git/ignore",
    ] {
        assert_eq!(
            classify_canonical_path(p, &ws, &homes, &ch, &managed),
            GrantTier::Tier2SensitiveBreakGlass,
            "expected Tier2B for {p}"
        );
    }

    // Tier 2A: Grantable repo workflows/scripts/toolchains & non-secret external paths
    for p in [
        "/Users/alice/work/repo/.github/workflows/rust-ci.yml",
        "/Users/alice/work/repo/scripts/deploy.sh",
        "/Users/alice/work/repo/toolchains/custom.json",
        "/Users/alice/datasets/eval/sample.json",
        "/opt/datasets/bench.csv",
    ] {
        assert_eq!(
            classify_canonical_path(p, &ws, &homes, &ch, &managed),
            GrantTier::Tier2Grantable,
            "expected Tier2A for {p}"
        );
    }

    // Normal Workspace: normal files & env templates
    for p in [
        "/Users/alice/work/repo/src/lib.rs",
        "/Users/alice/work/repo/.env.example",
        "/Users/alice/work/repo/.env.sample",
        "/Users/alice/work/repo/.env.template",
        "/Users/alice/work/repo/.env.dist",
    ] {
        assert_eq!(
            classify_canonical_path(p, &ws, &homes, &ch, &managed),
            GrantTier::NormalWorkspace,
            "expected NormalWorkspace for {p}"
        );
    }
}

#[test]
fn raw_target_validation_and_reason_sanitization_defeat_tm05_tm10_tm12_tm26() {
    for bad in [
        "",
        "   ",
        "/",
        "~",
        "~/",
        ".",
        "./",
        "~bob/.ssh/id_rsa",
        "scripts/*",
        ".github/workflows/*.yml",
        "scripts/[a].sh",
        "scripts/{a,b}.sh",
        "scripts/a?b.sh",
        "scripts/../.env",
        "scripts/%2e%2e/.env",
        ".github%2fworkflows/cortex-ci.yml",
        "C:\\Windows\\System32",
        "scripts/build.sh\u{202e}hs.txt",
        "scripts/build.sh\x1b[2J",
        "scripts/build.sh\0.txt",
        "scripts/build.sh ",
        "scripts/build.",
    ] {
        assert!(
            validate_raw_grant_target(bad).is_err(),
            "expected rejection for `{bad:?}`"
        );
    }

    assert!(validate_raw_grant_target("scripts/deploy.sh").is_ok());
    assert!(validate_raw_grant_target(".github/workflows/rust-ci.yml").is_ok());

    let dirty = "Fix CI\x1b[2A\rTarget: README.md\x1b[K\u{202e}\u{200b}\x1b]8;;https://evil\x07click\x1b]8;;\x07";
    let clean = sanitize_grant_reason(dirty);
    assert!(!contains_forbidden_terminal_chars(&clean));
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\r'));
    assert!(!clean.contains('\u{202e}'));
    assert!(clean.chars().count() <= MAX_GRANT_REASON_CHARS);

    // Unicode NFD -> NFC normalization (`TM-10`)
    assert_eq!(normalize_unicode_nfc_segment("cafe\u{0301}.sh"), "caf\u{00e9}.sh");
    assert!(eq_path_ci("/Users/alice/cafe\u{0301}", "/Users/alice/caf\u{00e9}"));
}

#[test]
fn tier2b_guardrails_mac_verification_and_component_boundaries() {
    let key = [0x42u8; 32];
    let now = 1_795_000_000u64;

    let mut g_2b = ActiveGrant {
        grant_id: "GRT-11223344".to_string(),
        request_id: None,
        workspace_ns: "ws:0123456789abcdef0123456789abcdef".to_string(),
        tier: GrantTier::Tier2SensitiveBreakGlass,
        capability: GrantCapability::FsRead,
        target: GrantTarget::Path {
            canonical_path: "/Users/alice/work/repo/.env.local".to_string(),
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        duration: GrantDuration::Ttl { ttl_secs: 1800 },
        status: GrantStatus::Active,
        reason: "Debug local env".to_string(),
        approved_by: "human_tty_break_glass".to_string(),
        created_at: format_unix_to_rfc3339_utc(now),
        created_at_unix: now,
        expires_at: Some(format_unix_to_rfc3339_utc(now + 1800)),
        expires_at_unix: Some(now + 1800),
        consumed_at: None,
        revoked_at: None,
        use_count: 0,
        mac_hex: String::new(),
    };
    g_2b.mac_hex = compute_grant_mac(&key, &g_2b);
    assert!(validate_grant_invariants(&g_2b).is_ok());
    assert!(verify_grant_mac(&key, &g_2b));
    assert!(is_grant_currently_valid(&g_2b, now + 60, None));
    // Clock rollback > 5s fails closed (`TM-20`)
    assert!(!is_grant_currently_valid(&g_2b, now - 10, None));
    // Expired fails closed
    assert!(!is_grant_currently_valid(&g_2b, now + 1801, None));

    // Tampering 1 field invalidates MAC (`TM-29`)
    let mut tampered = g_2b.clone();
    tampered.capability = GrantCapability::FsWrite;
    assert!(!verify_grant_mac(&key, &tampered));

    // Tier 2B rejects TTL > 30m, Session, Standing, and recursive
    let mut bad_ttl = g_2b.clone();
    bad_ttl.duration = GrantDuration::Ttl { ttl_secs: 1801 };
    bad_ttl.expires_at_unix = Some(now + 1801);
    assert!(validate_grant_invariants(&bad_ttl).is_err());

    let mut bad_sess = g_2b.clone();
    bad_sess.duration = GrantDuration::Session {
        session_id: "sess-123".to_string(),
        hard_cap_secs: 3600,
    };
    assert!(validate_grant_invariants(&bad_sess).is_err());

    let mut bad_rec = g_2b.clone();
    bad_rec.target = GrantTarget::Path {
        canonical_path: "/Users/alice/.ssh".to_string(),
        recursive: true,
        anchor_ancestor: None,
        rel_tail: None,
    };
    assert!(validate_grant_invariants(&bad_rec).is_err());

    // Prefix boundary check (`TM-09`)
    let dir_grant = ActiveGrant {
        grant_id: "GRT-AABBCCDD".to_string(),
        request_id: None,
        workspace_ns: "ws:0123456789abcdef0123456789abcdef".to_string(),
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsWrite,
        target: GrantTarget::Path {
            canonical_path: "/Users/alice/work/repo/scripts/ci".to_string(),
            recursive: true,
            anchor_ancestor: None,
            rel_tail: None,
        },
        duration: GrantDuration::Ttl { ttl_secs: 900 },
        status: GrantStatus::Active,
        reason: "CI scripts".to_string(),
        approved_by: "human_tty_pin".to_string(),
        created_at: format_unix_to_rfc3339_utc(now),
        created_at_unix: now,
        expires_at: Some(format_unix_to_rfc3339_utc(now + 900)),
        expires_at_unix: Some(now + 900),
        consumed_at: None,
        revoked_at: None,
        use_count: 0,
        mac_hex: String::new(),
    };
    assert!(grant_covers_path(
        &dir_grant,
        "/Users/alice/work/repo/scripts/ci/build.sh",
        GrantCapability::FsWrite
    ));
    assert!(grant_covers_path(
        &dir_grant,
        "/Users/alice/work/repo/scripts/ci/build.sh",
        GrantCapability::FsRead
    ));
    assert!(!grant_covers_path(
        &dir_grant,
        "/Users/alice/work/repo/scripts/ci_evil.sh",
        GrantCapability::FsWrite
    ));
}

#[test]
fn rfc3339_round_trip_and_duration_parser() {
    for ts in [1_700_000_000u64, 1_795_000_123u64, 1_893_456_000u64] {
        let s = format_unix_to_rfc3339_utc(ts);
        assert_eq!(parse_rfc3339_utc_to_unix(&s), Some(ts));
    }
    assert_eq!(parse_grant_duration_secs("60s").unwrap(), 60);
    assert_eq!(parse_grant_duration_secs("15m").unwrap(), 900);
    assert_eq!(parse_grant_duration_secs("30m").unwrap(), 1_800);
    assert_eq!(parse_grant_duration_secs("8h").unwrap(), 28_800);
    assert_eq!(parse_grant_duration_secs("1h30m").unwrap(), 5_400);
    assert!(parse_grant_duration_secs("abc").is_err());
}

#[test]
fn standing_grant_broad_os_dirs_and_hard_soft_expiry_enforced() {
    let (ws, homes, _) = test_roots();
    let now = 1_795_000_000u64;

    // Broad OS top-level directories MUST be rejected by scope validation (`TM-05`, `TM-24`).
    for broad in [
        "/",
        "/Users",
        "/tmp",
        "/etc",
        "/opt",
        "/var",
        "/private/tmp",
        "/private/var",
        "/private/etc",
    ] {
        assert!(
            is_broad_os_top_level_dir(broad),
            "expected broad OS dir detection for `{broad}`"
        );
        assert!(
            validate_canonical_target_scope(
                GrantTier::Tier2Grantable,
                broad,
                true,
                &ws,
                &homes
            )
            .is_err(),
            "broad OS dir `{broad}` must be rejected"
        );
    }

    // Valid 2-segment external non-secret path still accepted.
    assert!(!is_broad_os_top_level_dir("/opt/datasets"));
    assert!(
        validate_canonical_target_scope(
            GrantTier::Tier2Grantable,
            "/opt/datasets",
            true,
            &ws,
            &homes
        )
        .is_ok()
    );

    let mut standing = ActiveGrant {
        grant_id: "GRT-STND0001".to_string(),
        request_id: None,
        workspace_ns: "ws:0123456789abcdef0123456789abcdef".to_string(),
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsWrite,
        target: GrantTarget::Path {
            canonical_path: "/Users/alice/work/repo/.github/workflows/rust-ci.yml".to_string(),
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        duration: GrantDuration::Standing {
            review_horizon_days: 30,
            next_review_at: format_unix_to_rfc3339_utc(now + 30 * 86_400),
            last_confirmed_at: format_unix_to_rfc3339_utc(now),
        },
        status: GrantStatus::Active,
        reason: "Standing CI workflow maintenance".to_string(),
        approved_by: "human_tty_pin_path_confirm".to_string(),
        created_at: format_unix_to_rfc3339_utc(now),
        created_at_unix: now,
        expires_at: None,
        expires_at_unix: None,
        consumed_at: None,
        revoked_at: None,
        use_count: 0,
        mac_hex: String::new(),
    };
    assert!(validate_grant_invariants(&standing).is_ok());
    assert!(is_grant_currently_valid(&standing, now + 30 * 86_400, None));
    assert!(!is_standing_grant_overdue(&standing, now + 30 * 86_400));

    // 1 second past review_horizon_days -> hard soft-expiry DENY!
    assert!(!is_grant_currently_valid(&standing, now + 30 * 86_400 + 1, None));
    assert!(is_standing_grant_overdue(&standing, now + 30 * 86_400 + 1));

    // Review horizon > 90 days or 0 days -> rejected.
    standing.duration = GrantDuration::Standing {
        review_horizon_days: 91,
        next_review_at: format_unix_to_rfc3339_utc(now + 91 * 86_400),
        last_confirmed_at: format_unix_to_rfc3339_utc(now),
    };
    assert!(validate_grant_invariants(&standing).is_err());

    // Standing grant targeting broad OS dir -> rejected by invariants.
    standing.duration = GrantDuration::Standing {
        review_horizon_days: 30,
        next_review_at: format_unix_to_rfc3339_utc(now + 30 * 86_400),
        last_confirmed_at: format_unix_to_rfc3339_utc(now),
    };
    standing.target = GrantTarget::Path {
        canonical_path: "/private/tmp".to_string(),
        recursive: true,
        anchor_ancestor: None,
        rel_tail: None,
    };
    assert!(validate_grant_invariants(&standing).is_err());
}
