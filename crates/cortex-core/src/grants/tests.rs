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
        "/Users/alice/work/repo/profiles/scip-macos-seatbelt.sb",
        "/Users/alice/work/repo/PROFILES/SCIP-MACOS-SEATBELT.SB",
        "/Users/alice/work/repo/.container-use/environment.json",
        "/Users/alice/work/repo/scripts/cortex-scip-linux-sandbox.sh",
        "/Users/alice/work/repo/SCRIPTS/CORTEX-SCIP-LINUX-SANDBOX.SH",
        "/Users/alice/work/repo/scripts/cortex-orchestrate-guard.sh",
        "/Users/alice/work/repo/scripts/cortex-toolchain-install.sh",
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

    // Tier 2A: Grantable root-anchored repo workflows (`ADR-0010`); external Tier-3 paths follow
    // `external_host_policy` (`HandsOff` under empty policy -> `NormalWorkspace`, `Strict` -> `Tier2Grantable`).
    for p in [
        "/Users/alice/work/repo/.github/workflows/rust-ci.yml",
        "/Users/alice/work/repo/.github/workflows/release.yml",
    ] {
        assert_eq!(
            classify_canonical_path(p, &ws, &homes, &ch, &managed),
            GrantTier::Tier2Grantable,
            "expected Tier2A for {p}"
        );
    }
    let strict_policy = crate::path_policy_glob::RepoPathPolicy::from_controls(
        &crate::policy_ratchet::PolicyControls::from_template(
            crate::policy_ratchet::PolicyTemplateKind::Strict,
        ),
    )
    .expect("strict policy");
    for ext in [
        "/Users/alice/datasets/eval/sample.json",
        "/opt/datasets/bench.csv",
    ] {
        assert_eq!(
            classify_canonical_path(ext, &ws, &homes, &ch, &managed),
            GrantTier::NormalWorkspace,
            "expected unlocked HandsOff Tier-3 allow for {ext}"
        );
        assert_eq!(
            classify_canonical_path_with_policy(ext, &ws, &homes, &ch, &managed, &strict_policy),
            GrantTier::Tier2Grantable,
            "expected Strict Tier-3 grantable for {ext}"
        );
    }

    // Normal Workspace: normal files, generic `profiles/`/`scripts/`/`toolchains/`, & env templates
    for p in [
        "/Users/alice/work/repo/src/lib.rs",
        "/Users/alice/work/repo/profiles/models.py",
        "/Users/alice/work/repo/profiles/dev.toml",
        "/Users/alice/work/repo/scripts/dev.sh",
        "/Users/alice/work/repo/scripts/deploy.sh",
        "/Users/alice/work/repo/scripts/build-linux-gnu-manylinux228.sh",
        "/Users/alice/work/repo/toolchains/cc/BUILD",
        "/Users/alice/work/repo/toolchains/custom.json",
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

    // Full Unicode NFC across APFS NFD Hangul Jamo, Japanese Dakuten, Vietnamese, Cyrillic, Greek.
    assert!(eq_path_ci(
        "/Users/alice/\u{1112}\u{1161}\u{11AB}\u{1100}\u{1173}\u{11AF}.md",
        "/Users/alice/한글.md"
    ));
    assert!(eq_path_ci(
        "/Users/alice/か\u{3099}っこう.txt",
        "/Users/alice/がっこう.txt"
    ));
    assert!(eq_path_ci(
        "/Users/alice/tie\u{0302}\u{0301}ng.md",
        "/Users/alice/tiếng.md"
    ));
    assert!(eq_path_ci(
        "/Users/alice/е\u{0308}лка.rs",
        "/Users/alice/ёлка.rs"
    ));

    // NFC-to-ASCII singleton confusables (`U+212A` Kelvin `K`) fail closed against allowlist smuggling.
    assert!(contains_confusable_path_homoglyph("/Users/alice/.gemini/config/s\u{212A}ills/foo"));
    assert!(contains_confusable_path_homoglyph("snapshot.\u{212A}ey"));
    assert!(contains_confusable_path_homoglyph("/System/Library/Framewor\u{212A}s/a"));
    assert!(validate_raw_grant_target("snapshot.\u{212A}ey").is_err());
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
        allow_subagents: false,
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
        allow_subagents: false,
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
        allow_subagents: false,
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

#[test]
fn adr0010_ssot_exact_paths_23_filenames_and_ws_rel_segments() {
    use super::tiers::{
        PROTECTED_ANCESTOR_ROOT_DIRS, TIER1_EXACT_WS_PATHS, TIER1_FILENAMES,
        classify_ws_rel_segments, is_tier1_exact_ws_path,
    };

    assert_eq!(TIER1_FILENAMES.len(), 23);
    assert_eq!(TIER1_EXACT_WS_PATHS.len(), 6);
    assert_eq!(PROTECTED_ANCESTOR_ROOT_DIRS, &[".github", "profiles", "scripts"]);
    assert_eq!(
        crate::governance_paths::PROTECTED_ROOT_DIRS,
        &[".cortex-pack", ".container-use"]
    );

    // Every TIER1_FILENAMES entry must classify as Tier-1 at root, nested depth, and uppercase.
    for &fname in TIER1_FILENAMES {
        assert_eq!(
            classify_ws_rel_segments(&[fname]),
            GrantTier::Tier1CortexInvariant,
            "root filename {fname}"
        );
        let upper = fname.to_ascii_uppercase();
        assert_eq!(
            classify_ws_rel_segments(&["packages", "svc", &upper]),
            GrantTier::Tier1CortexInvariant,
            "nested uppercase filename {fname}"
        );
    }

    // All 6 exact workspace paths must match `is_tier1_exact_ws_path` & `classify_ws_rel_segments`.
    for &exact in TIER1_EXACT_WS_PATHS {
        assert!(is_tier1_exact_ws_path(exact), "exact match failed: {exact:?}");
        let upper_owned: Vec<String> = exact.iter().map(|s| s.to_ascii_uppercase()).collect();
        let upper_refs: Vec<&str> = upper_owned.iter().map(String::as_str).collect();
        assert!(
            is_tier1_exact_ws_path(&upper_refs),
            "uppercase exact match failed: {exact:?}"
        );
        assert_eq!(
            classify_ws_rel_segments(&upper_refs),
            GrantTier::Tier1CortexInvariant,
            "classify_ws_rel_segments failed for exact path: {exact:?}"
        );
    }

    // Wrong parent / extra depth / traversal are NOT exact ws paths.
    assert!(!is_tier1_exact_ws_path(&["profiles", "models.py"]));
    assert!(!is_tier1_exact_ws_path(&["scripts", "dev.sh"]));
    assert!(!is_tier1_exact_ws_path(&["sub", "profiles", ".srt-settings.json"]));
    assert!(!is_tier1_exact_ws_path(&["profiles", "..", ".srt-settings.json"]));

    // Root-anchored `.github/workflows/**` -> Tier-2A; nested `sub/.github/workflows/ci.yml` -> NormalWorkspace;
    // nested `cortex-ci.yml` -> Tier-1 via TIER1_FILENAMES.
    assert_eq!(
        classify_ws_rel_segments(&[".github", "workflows", "ci.yml"]),
        GrantTier::Tier2Grantable
    );
    assert_eq!(
        classify_ws_rel_segments(&[".GitHub", "Workflows", "release.yml"]),
        GrantTier::Tier2Grantable
    );
    assert_eq!(
        classify_ws_rel_segments(&["sub", ".github", "workflows", "ci.yml"]),
        GrantTier::NormalWorkspace
    );
    assert_eq!(
        classify_ws_rel_segments(&["sub", ".github", "workflows", "cortex-ci.yml"]),
        GrantTier::Tier1CortexInvariant
    );

    // Zero-collision NormalWorkspace defaults.
    for normal in [
        &["profiles", "models.py"][..],
        &["scripts", "dev.sh"][..],
        &["scripts", "build-linux-gnu-manylinux228.sh"][..],
        &["toolchains", "cc", "BUILD"][..],
        &[".env.example"][..],
        &["caf\u{00e9}", "models.py"][..],
        &["cafe\u{0301}", "models.py"][..],
    ] {
        assert_eq!(
            classify_ws_rel_segments(normal),
            GrantTier::NormalWorkspace,
            "expected NormalWorkspace for {normal:?}"
        );
        assert!(!crate::governance_paths::is_protected_rel_segments(normal));
    }

    // Traversal, terminal controls, and Unicode confusable homoglyphs fail closed to Tier-1.
    for hostile in [
        &["src", "..", "AGENTS.md"][..],
        &["src", "evil\u{202e}rs"][..],
        &["src", "bad\x1b[31m.rs"][..],
        &["\u{ff0e}env"][..],
        &["scripts", "a\u{0430}.sh"][..], // Cyrillic small letter a mixed with ASCII
    ] {
        assert_eq!(
            classify_ws_rel_segments(hostile),
            GrantTier::Tier1CortexInvariant,
            "expected Tier-1 fail-closed for {hostile:?}"
        );
        assert!(crate::governance_paths::is_protected_rel_segments(hostile));
    }
}

#[test]
fn adr0010_protected_ancestor_guard_disk_presence_symlink_and_fail_closed() {
    use super::tiers::is_protected_ancestor_ws_segments;

    // 1. ws_root == None -> fail-closed for all PROTECTED_ANCESTOR_ROOT_DIRS, false for normal dirs.
    assert!(is_protected_ancestor_ws_segments(&[".github"], None));
    assert!(is_protected_ancestor_ws_segments(&[".GitHub"], None));
    assert!(is_protected_ancestor_ws_segments(&["profiles"], None));
    assert!(is_protected_ancestor_ws_segments(&["PROFILES"], None));
    assert!(is_protected_ancestor_ws_segments(&["scripts"], None));
    assert!(is_protected_ancestor_ws_segments(&["Scripts"], None));
    assert!(!is_protected_ancestor_ws_segments(&["toolchains"], None));
    assert!(!is_protected_ancestor_ws_segments(&["src"], None));
    assert!(!is_protected_ancestor_ws_segments(&["profiles", "models.py"], None));
    assert!(!is_protected_ancestor_ws_segments(&["scripts", "dev.sh"], None));
    assert!(!is_protected_ancestor_ws_segments(&[], None));

    // 2. Empty/user-only workspace (no exact CORTEX files): `.github` stays true; `profiles`/`scripts` are false.
    let tmp = std::env::temp_dir().join(format!(
        "cx-adr0010-anc-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("profiles")).unwrap();
    std::fs::create_dir_all(tmp.join("scripts")).unwrap();
    std::fs::write(tmp.join("profiles/models.py"), "class Profile: pass\n").unwrap();
    std::fs::write(tmp.join("scripts/dev.sh"), "#!/bin/sh\necho dev\n").unwrap();

    assert!(is_protected_ancestor_ws_segments(&[".github"], Some(&tmp)));
    assert!(!is_protected_ancestor_ws_segments(&["profiles"], Some(&tmp)));
    assert!(!is_protected_ancestor_ws_segments(&["scripts"], Some(&tmp)));

    // 3. Presence of ANY exact CORTEX file under `profiles/` or `scripts/` activates the guard.
    std::fs::write(tmp.join("profiles/scip-macos-seatbelt.sb"), "(version 1)\n").unwrap();
    assert!(is_protected_ancestor_ws_segments(&["profiles"], Some(&tmp)));
    assert!(is_protected_ancestor_ws_segments(&["PROFILES"], Some(&tmp)));
    assert!(!is_protected_ancestor_ws_segments(&["profiles", "models.py"], Some(&tmp)));
    assert!(!is_protected_ancestor_ws_segments(&["scripts"], Some(&tmp)));

    // 4. Dangling symlink at an exact CORTEX script path still activates the guard via `symlink_metadata`.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(
            "/nonexistent/target",
            tmp.join("scripts/cortex-orchestrate-guard.sh"),
        )
        .unwrap();
        assert!(is_protected_ancestor_ws_segments(&["scripts"], Some(&tmp)));
        assert!(is_protected_ancestor_ws_segments(&["Scripts"], Some(&tmp)));
        assert!(!is_protected_ancestor_ws_segments(&["scripts", "dev.sh"], Some(&tmp)));
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn adr0011_policy_aware_tiers_and_ancestor_reconciliation() {
    use super::tiers::{
        classify_canonical_path_with_policy, classify_raw_rel_segments_with_policy,
        classify_ws_rel_segments_with_policy, is_protected_ancestor_ws_segments_with_policy,
    };
    use crate::path_policy_glob::RepoPathPolicy;
    use crate::policy_ratchet::PolicyControls;

    let mut controls = PolicyControls::default();
    controls.protected_paths_tier1.insert("infra/prod/**".to_string());
    controls.protected_paths_tier2a.insert("migrations/**".to_string());
    controls
        .relaxed_default_tier2a_paths
        .insert(".github/workflows/dev-*.yml".to_string());
    let policy = RepoPathPolicy::from_controls(&controls).expect("valid policy");

    assert_eq!(
        classify_ws_rel_segments_with_policy(&["infra", "prod", "main.tf"], &policy),
        GrantTier::Tier1CortexInvariant
    );
    assert_eq!(
        classify_ws_rel_segments_with_policy(&["migrations"], &policy),
        GrantTier::Tier2Grantable
    );
    assert_eq!(
        classify_ws_rel_segments_with_policy(&[".github", "workflows", "dev-ci.yml"], &policy),
        GrantTier::NormalWorkspace
    );
    assert_eq!(
        classify_ws_rel_segments_with_policy(&[".github", "workflows", "release.yml"], &policy),
        GrantTier::Tier2Grantable
    );
    assert_eq!(
        classify_raw_rel_segments_with_policy("infra/prod/.env.prod", &[], &policy),
        GrantTier::Tier2SensitiveBreakGlass
    );
    assert_eq!(
        classify_canonical_path_with_policy("/ws/migrations/001.sql", "/ws", &[], &[], &[], &policy),
        GrantTier::Tier2Grantable
    );
    assert!(is_protected_ancestor_ws_segments_with_policy(&["infra"], None, &policy));
    assert!(!is_protected_ancestor_ws_segments_with_policy(&["migrations"], None, &policy));
    assert!(is_protected_ancestor_ws_segments_with_policy(&[".github"], None, &policy));
}

#[test]
fn adr0020_four_tier_operation_matrix_tier1a_1b_1c_sdk_gemini_and_tier3() {
    use crate::path_policy_glob::RepoPathPolicy;
    use crate::policy_ratchet::{ExternalHostPolicy, PolicyControls, PolicyTemplateKind};

    let (ws, homes, ch) = test_roots();
    let managed = vec!["scripts/custom-managed.sh".to_string()];

    let hands_off = RepoPathPolicy::empty();
    let mut ro_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    ro_controls.external_host_policy = Some(ExternalHostPolicy::ReadonlyAllowed);
    let readonly_allowed = RepoPathPolicy::from_controls(&ro_controls).unwrap();
    let strict = RepoPathPolicy::from_controls(
        &PolicyControls::from_template(PolicyTemplateKind::Strict),
    )
    .unwrap();

    // 1. Tier 1A workspace governance kernel: Read -> NormalWorkspace, Write -> Tier1CortexInvariant.
    for p in [
        "/Users/alice/work/repo/AGENTS.md",
        "/Users/alice/work/repo/policy.lock.json",
        "/Users/alice/work/repo/_genesis/constitution.yaml",
        "/Users/alice/work/repo/.cortex/rules/custom.yml",
        "/Users/alice/work/repo/.github/workflows/cortex-ci.yml",
        "/Users/alice/work/repo/.git/HEAD",
        "/Users/alice/work/repo/.git/config",
        "/Users/alice/work/repo/.git/hooks/pre-commit",
        "/Users/alice/work/repo/packaging/com.cortex.serve.plist",
    ] {
        assert_eq!(
            classify_canonical_path_for_op(p, &ws, &homes, &ch, &managed, &strict, OperationKind::Read),
            GrantTier::NormalWorkspace,
            "Tier 1A Read must allow {p}"
        );
        assert_eq!(
            classify_canonical_path_for_op(p, &ws, &homes, &ch, &managed, &hands_off, OperationKind::Write),
            GrantTier::Tier1CortexInvariant,
            "Tier 1A Write must deny {p}"
        );
    }

    // 2. Tier 1B cryptographic keys, `.git/cortex/**`, `$CORTEX_HOME`, host auth/configs: Read+Write DENY.
    for p in [
        "/Users/alice/work/repo/.git/cortex/ws_cap.token",
        "/Users/alice/work/repo/.git/cortex/other.bin",
        "/Users/alice/work/repo/ws_cap.token",
        "/Users/alice/work/repo/.cortex/snapshot.key",
        "/Users/alice/work/repo/sub/dek_keyring.json",
        "/Users/alice/work/repo/grants.key",
        "/Users/alice/work/repo/webauthn_creds.json",
        "/Users/alice/.cortex/cortex.sqlite",
        "/Users/alice/.gemini",
        "/Users/alice/.gemini/settings.json",
        "/Users/alice/.gemini/oauth_creds.json",
        "/Users/alice/.gemini/config/hooks.json",
        "/Users/alice/.gemini/antigravity-cli/settings.json",
        "/Users/alice/.gemini/antigravity/config/mcp.json",
        "/Users/alice/.gemini/antigravity-cli/oauth_tokens.json",
        "/Users/alice/.gemini/antigravity/brain/conv-1/.system_generated/logs/transcript.jsonl",
        "/Users/alice/.gemini/antigravity-cli/brain/conv-1/.system_generated/logs/transcript.jsonl",
        "/Users/alice/.config/opencode/opencode.json",
        "/Users/alice/.pi/agent/settings.json",
        "/Users/alice/.claude/settings.json",
        "/Users/alice/.cursor/hooks.json",
        "/Users/alice/Library/LaunchAgents/com.cortex.serve.plist",
        "/Users/alice/.config/systemd/user/cortex-serve.service",
        "/Users/alice/.config/systemd/user/cortex-serve.socket",
    ] {
        for op in [OperationKind::Read, OperationKind::Write] {
            assert_eq!(
                classify_canonical_path_for_op(p, &ws, &homes, &ch, &managed, &hands_off, op),
                GrantTier::Tier1CortexInvariant,
                "Tier 1B {op:?} must unconditionally deny {p}"
            );
        }
    }

    // `~/.gemini/config/skills/<skill>/**`: Read ALLOW (non-secret), Write DENY, secret file Tier 2B!
    let skill_md = "/Users/alice/.gemini/config/skills/rust-tdd/SKILL.md";
    assert_eq!(
        classify_canonical_path_for_op(skill_md, &ws, &homes, &ch, &managed, &strict, OperationKind::Read),
        GrantTier::NormalWorkspace
    );
    assert_eq!(
        classify_canonical_path_for_op(skill_md, &ws, &homes, &ch, &managed, &hands_off, OperationKind::Write),
        GrantTier::Tier1CortexInvariant
    );
    let skill_env = "/Users/alice/.gemini/config/skills/rust-tdd/.env";
    assert_eq!(
        classify_canonical_path_for_op(skill_env, &ws, &homes, &ch, &managed, &hands_off, OperationKind::Read),
        GrantTier::Tier2SensitiveBreakGlass
    );
    assert_eq!(
        classify_canonical_path_for_op(skill_env, &ws, &homes, &ch, &managed, &hands_off, OperationKind::Write),
        GrantTier::Tier1CortexInvariant
    );

    // `.system_generated/{steps,tasks}/**`: Write DENY even under HandsOff.
    for sys_p in [
        "/Users/alice/.gemini/antigravity/brain/conv-1/.system_generated/steps/42/output.txt",
        "/Users/alice/.gemini/antigravity-cli/brain/conv-1/.system_generated/tasks/t1.log",
    ] {
        assert_eq!(
            classify_canonical_path_for_op(sys_p, &ws, &homes, &ch, &managed, &hands_off, OperationKind::Write),
            GrantTier::Tier1CortexInvariant
        );
    }

    // 3. Tier 1C OS trust roots: Read+Write DENY vs. closed macOS SDK Read-Only allowlist ONLY.
    for os_root in [
        "/etc/passwd",
        "/private/etc/hosts",
        "/root/.bashrc",
        "/private/var/root/.ssh/id_rsa",
        "/private/var/db/dslocal/nodes/Default",
        "/var/db/dslocal/nodes/Default",
        "/proc/self/environ",
        "/sys/kernel/notes",
        "/boot/vmlinuz",
        "/var/run/docker.sock",
        "/private/var/run/docker.sock",
        "/run/secrets/db_password",
        "/Library/Keychains/System.keychain",
        "/Library/Preferences/com.apple.loginwindow.plist",
        "/Library/LaunchDaemons/com.apple.example.plist",
        "/System/Library/Keychains/SystemCACertificates.plist",
    ] {
        for op in [OperationKind::Read, OperationKind::Write] {
            assert_eq!(
                classify_canonical_path_for_op(os_root, &ws, &homes, &ch, &managed, &hands_off, op),
                GrantTier::Tier1CortexInvariant,
                "Tier 1C {op:?} must deny {os_root}"
            );
        }
    }
    for sdk_path in [
        "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/stdio.h",
        "/System/Library/Frameworks/CoreFoundation.framework/Headers/CFBase.h",
        "/System/Library/SDKs/MacOSX.sdk/usr/include/stdlib.h",
        "/System/Library/PrivateFrameworks/CoreSymbolication.framework/Headers/CS.h",
        "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/cache",
    ] {
        assert_eq!(
            classify_canonical_path_for_op(sdk_path, &ws, &homes, &ch, &managed, &strict, OperationKind::Read),
            GrantTier::NormalWorkspace,
            "Tier 1C closed SDK allowlist Read must allow {sdk_path}"
        );
        assert_eq!(
            classify_canonical_path_for_op(sdk_path, &ws, &homes, &ch, &managed, &hands_off, OperationKind::Write),
            GrantTier::Tier1CortexInvariant,
            "Tier 1C closed SDK allowlist Write must deny {sdk_path}"
        );
    }

    // 4. Tier 3 external non-secret host paths across all 3 `external_host_policy` modes.
    for tier3 in [
        "/Users/alice/.gemini/antigravity-cli/brain/conv-1/implementation_plan.md",
        "/Users/alice/.gemini/antigravity-cli/brain/conv-1/scratch/check.py",
        "/Users/alice/.cargo/registry/src/index.crates.io/serde/src/lib.rs",
        "/Users/alice/.rustup/toolchains/stable/bin/rustc",
        "/opt/homebrew/include/sqlite3.h",
        "/tmp/build-scratch/out.txt",
        "/usr/include/stdio.h",
        "/usr/lib/x86_64-linux-gnu/libc.so",
    ] {
        assert_eq!(
            classify_canonical_path_for_op(tier3, &ws, &homes, &ch, &managed, &hands_off, OperationKind::Read),
            GrantTier::NormalWorkspace
        );
        assert_eq!(
            classify_canonical_path_for_op(tier3, &ws, &homes, &ch, &managed, &hands_off, OperationKind::Write),
            GrantTier::NormalWorkspace
        );
        assert_eq!(
            classify_canonical_path_for_op(tier3, &ws, &homes, &ch, &managed, &readonly_allowed, OperationKind::Read),
            GrantTier::NormalWorkspace
        );
        assert_eq!(
            classify_canonical_path_for_op(tier3, &ws, &homes, &ch, &managed, &readonly_allowed, OperationKind::Write),
            GrantTier::Tier2Grantable
        );
        assert_eq!(
            classify_canonical_path_for_op(tier3, &ws, &homes, &ch, &managed, &strict, OperationKind::Read),
            GrantTier::Tier2Grantable
        );
        assert_eq!(
            classify_canonical_path_for_op(tier3, &ws, &homes, &ch, &managed, &strict, OperationKind::Write),
            GrantTier::Tier2Grantable
        );
    }
}

fn sample_subagent_ro_grant(now: u64, allow_subagents: bool) -> ActiveGrant {
    ActiveGrant {
        grant_id: "GRT-SUBRO001".to_string(),
        request_id: Some("GRQ-SUBRO001".to_string()),
        workspace_ns: "ws:0123456789abcdef0123456789abcdef".to_string(),
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsRead,
        target: GrantTarget::Path {
            canonical_path: "/opt/datasets/eval".to_string(),
            recursive: true,
            anchor_ancestor: None,
            rel_tail: None,
        },
        duration: GrantDuration::Ttl { ttl_secs: 3_600 },
        status: GrantStatus::Active,
        reason: "Subagent read-only reference datasets".to_string(),
        approved_by: "human_tty_pin".to_string(),
        created_at: format_unix_to_rfc3339_utc(now),
        created_at_unix: now,
        expires_at: Some(format_unix_to_rfc3339_utc(now + 3_600)),
        expires_at_unix: Some(now + 3_600),
        consumed_at: None,
        revoked_at: None,
        use_count: 0,
        allow_subagents,
        mac_hex: String::new(),
    }
}

#[test]
fn adr0027_n_minus_1_mac_compat_serde_defaults_and_allow_subagents_mac_binding() {
    assert_eq!(GRANT_STORE_SCHEMA_VERSION, 1);
    assert_eq!(SUBAGENT_RO_TTL_MAX_SECS, 7_200);

    let key = [0xA5u8; 32];
    let now = 1_795_100_000u64;
    let mut parent_only = sample_subagent_ro_grant(now, false);

    // Recompute the exact pre-ADR-0027 v1 MAC layout directly to prove N-1 byte identity.
    let mut legacy_hasher = blake3::Hasher::new_keyed(&key);
    let push_str = |hasher: &mut blake3::Hasher, value: &str| {
        hasher.update(&(value.len() as u64).to_le_bytes());
        hasher.update(value.as_bytes());
        hasher.update(b"\0");
    };
    let push_opt_str = |hasher: &mut blake3::Hasher, opt: Option<&str>| match opt {
        Some(value) => {
            hasher.update(b"1:");
            push_str(hasher, value);
        }
        None => {
            hasher.update(b"0:\0");
        }
    };
    let push_opt_u64 = |hasher: &mut blake3::Hasher, opt: Option<u64>| match opt {
        Some(value) => {
            hasher.update(b"1:");
            hasher.update(&value.to_le_bytes());
            hasher.update(b"\0");
        }
        None => {
            hasher.update(b"0:\0");
        }
    };

    legacy_hasher.update(GRANT_MAC_DOMAIN);
    legacy_hasher.update(b"active_grant\0");
    legacy_hasher.update(&GRANT_STORE_SCHEMA_VERSION.to_le_bytes());
    push_str(&mut legacy_hasher, &parent_only.grant_id);
    push_opt_str(&mut legacy_hasher, parent_only.request_id.as_deref());
    push_str(&mut legacy_hasher, &parent_only.workspace_ns);
    push_str(&mut legacy_hasher, parent_only.tier.as_str());
    push_str(&mut legacy_hasher, parent_only.capability.as_str());
    legacy_hasher.update(b"path\0");
    push_str(&mut legacy_hasher, "/opt/datasets/eval");
    legacy_hasher.update(&[u8::from(true)]);
    push_opt_str(&mut legacy_hasher, None);
    push_opt_str(&mut legacy_hasher, None);
    legacy_hasher.update(b"ttl\0");
    legacy_hasher.update(&3_600u64.to_le_bytes());
    push_str(&mut legacy_hasher, parent_only.status.as_str());
    push_str(&mut legacy_hasher, &parent_only.reason);
    push_str(&mut legacy_hasher, &parent_only.approved_by);
    push_str(&mut legacy_hasher, &parent_only.created_at);
    legacy_hasher.update(&parent_only.created_at_unix.to_le_bytes());
    push_opt_str(&mut legacy_hasher, parent_only.expires_at.as_deref());
    push_opt_u64(&mut legacy_hasher, parent_only.expires_at_unix);
    push_opt_str(&mut legacy_hasher, parent_only.consumed_at.as_deref());
    push_opt_str(&mut legacy_hasher, parent_only.revoked_at.as_deref());
    legacy_hasher.update(&parent_only.use_count.to_le_bytes());

    let mut subagent_hasher = legacy_hasher.clone();
    subagent_hasher.update(b"allow_subagents:1\0");

    let expected_legacy_mac = legacy_hasher.finalize().to_hex().to_string();
    let expected_subagent_mac = subagent_hasher.finalize().to_hex().to_string();
    assert_ne!(expected_legacy_mac, expected_subagent_mac);

    parent_only.mac_hex = compute_grant_mac(&key, &parent_only);
    assert_eq!(parent_only.mac_hex, expected_legacy_mac);
    assert!(verify_grant_mac(&key, &parent_only));

    // Serde omits `allow_subagents` when `false` and parses legacy JSON missing the field as `false`.
    let legacy_json = serde_json::to_string(&parent_only).expect("serialize parent-only grant");
    assert!(
        !legacy_json.contains("allow_subagents"),
        "allow_subagents=false must be omitted from JSON: {legacy_json}"
    );
    let parsed_legacy: ActiveGrant =
        serde_json::from_str(&legacy_json).expect("deserialize legacy grant JSON");
    assert!(!parsed_legacy.allow_subagents);
    assert!(verify_grant_mac(&key, &parsed_legacy));

    // Flipping `allow_subagents` false -> true invalidates MAC in constant time.
    let mut flipped_true = parent_only;
    flipped_true.allow_subagents = true;
    assert!(!verify_grant_mac(&key, &flipped_true));

    // Valid `allow_subagents: true` grant uses the domain-separated MAC suffix and round-trips JSON.
    let mut subagent_grant = sample_subagent_ro_grant(now, true);
    subagent_grant.mac_hex = compute_grant_mac(&key, &subagent_grant);
    assert_eq!(subagent_grant.mac_hex, expected_subagent_mac);
    assert!(verify_grant_mac(&key, &subagent_grant));

    let subagent_json = serde_json::to_string(&subagent_grant).expect("serialize subagent grant");
    assert!(subagent_json.contains("\"allow_subagents\":true"));
    let parsed_subagent: ActiveGrant =
        serde_json::from_str(&subagent_json).expect("deserialize subagent grant JSON");
    assert!(parsed_subagent.allow_subagents);
    assert!(verify_grant_mac(&key, &parsed_subagent));

    // Flipping `allow_subagents` true -> false also invalidates MAC.
    let mut flipped_false = subagent_grant;
    flipped_false.allow_subagents = false;
    assert!(!verify_grant_mac(&key, &flipped_false));

    // PendingGrantRequest.request_subagent_read omits when false and defaults false on legacy JSON.
    let pending_default = PendingGrantRequest {
        request_id: "GRQ-LEGACY01".to_string(),
        workspace_ns: "ws:0123456789abcdef0123456789abcdef".to_string(),
        tier: GrantTier::Tier2Grantable,
        capability: GrantCapability::FsRead,
        target: GrantTarget::Path {
            canonical_path: "/opt/datasets/eval".to_string(),
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        reason: "Inspect dataset".to_string(),
        suggested_duration: "1h".to_string(),
        session_id: None,
        request_subagent_read: false,
        created_at: format_unix_to_rfc3339_utc(now),
        expires_at: format_unix_to_rfc3339_utc(now + 600),
        created_at_unix: now,
        expires_at_unix: now + 600,
    };
    let pending_json = serde_json::to_string(&pending_default).expect("serialize pending request");
    assert!(!pending_json.contains("request_subagent_read"));
    let parsed_pending: PendingGrantRequest =
        serde_json::from_str(&pending_json).expect("deserialize legacy pending request");
    assert!(!parsed_pending.request_subagent_read);

    let mut pending_hint = pending_default;
    pending_hint.request_subagent_read = true;
    let hint_json = serde_json::to_string(&pending_hint).expect("serialize hint pending request");
    assert!(hint_json.contains("\"request_subagent_read\":true"));
    let parsed_hint: PendingGrantRequest =
        serde_json::from_str(&hint_json).expect("deserialize hint pending request");
    assert!(parsed_hint.request_subagent_read);
}

#[test]
fn adr0027_allow_subagents_invariants_accept_ephemeral_tier2a_fsread_and_fail_closed_elsewhere() {
    let now = 1_795_200_000u64;

    // 1. Valid Tier2Grantable + FsRead + Path + Once (<= 600s)
    let mut valid_once = sample_subagent_ro_grant(now, true);
    valid_once.target = GrantTarget::Path {
        canonical_path: "/Users/alice/work/repo/.github/workflows/rust-ci.yml".to_string(),
        recursive: false,
        anchor_ancestor: None,
        rel_tail: None,
    };
    valid_once.duration = GrantDuration::Once {
        max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS,
    };
    valid_once.expires_at = Some(format_unix_to_rfc3339_utc(now + ONCE_GRANT_MAX_IDLE_SECS));
    valid_once.expires_at_unix = Some(now + ONCE_GRANT_MAX_IDLE_SECS);
    assert!(validate_grant_invariants(&valid_once).is_ok());
    assert!(is_grant_currently_valid(&valid_once, now + 10, None));

    // 2. Valid Tier2Grantable + FsRead + Path + Ttl at exact bounds (60s and 7200s)
    for valid_ttl in [TTL_GRANT_MIN_SECS, SUBAGENT_RO_TTL_MAX_SECS] {
        let mut valid_ttl_grant = sample_subagent_ro_grant(now, true);
        valid_ttl_grant.duration = GrantDuration::Ttl {
            ttl_secs: valid_ttl,
        };
        valid_ttl_grant.expires_at = Some(format_unix_to_rfc3339_utc(now + valid_ttl));
        valid_ttl_grant.expires_at_unix = Some(now + valid_ttl);
        assert!(
            validate_grant_invariants(&valid_ttl_grant).is_ok(),
            "expected valid allow_subagents TTL={valid_ttl}s"
        );
        assert!(is_grant_currently_valid(
            &valid_ttl_grant,
            now + valid_ttl,
            None
        ));
        assert!(!is_grant_currently_valid(
            &valid_ttl_grant,
            now + valid_ttl + 1,
            None
        ));
    }

    // 3. Reject non-Tier2Grantable tiers (Tier2B, Tier1, Tier0, NormalWorkspace)
    for forbidden_tier in [
        GrantTier::Tier2SensitiveBreakGlass,
        GrantTier::Tier1CortexInvariant,
        GrantTier::Tier0ManagedTemplate,
        GrantTier::NormalWorkspace,
    ] {
        let mut bad = sample_subagent_ro_grant(now, true);
        bad.tier = forbidden_tier;
        bad.target = GrantTarget::Path {
            canonical_path: "/opt/datasets/eval/file.txt".to_string(),
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        };
        bad.duration = GrantDuration::Ttl { ttl_secs: 600 };
        bad.expires_at = Some(format_unix_to_rfc3339_utc(now + 600));
        bad.expires_at_unix = Some(now + 600);
        let err = validate_grant_invariants(&bad)
            .expect_err("non-Tier2A allow_subagents must fail closed");
        assert!(
            err.contains("POLICY_TAMPER_DETECTED"),
            "tier {forbidden_tier:?} error must include POLICY_TAMPER_DETECTED: {err}"
        );
    }

    // 4. Reject FsWrite, GitLocalWrite, and non-Path targets
    let mut bad_write = sample_subagent_ro_grant(now, true);
    bad_write.capability = GrantCapability::FsWrite;
    let err_write = validate_grant_invariants(&bad_write).expect_err("FsWrite must fail closed");
    assert!(err_write.contains("POLICY_TAMPER_DETECTED"), "{err_write}");

    let mut bad_git = sample_subagent_ro_grant(now, true);
    bad_git.capability = GrantCapability::GitLocalWrite;
    bad_git.target = GrantTarget::GitLocal {
        actions: vec![GitLocalAction::Add, GitLocalAction::Commit],
    };
    let err_git = validate_grant_invariants(&bad_git).expect_err("GitLocalWrite must fail closed");
    assert!(err_git.contains("POLICY_TAMPER_DETECTED"), "{err_git}");

    let mut bad_target_variant = sample_subagent_ro_grant(now, true);
    bad_target_variant.target = GrantTarget::GitLocal {
        actions: vec![GitLocalAction::Add],
    };
    let err_variant = validate_grant_invariants(&bad_target_variant)
        .expect_err("non-Path target must fail closed");
    assert!(
        err_variant.contains("POLICY_TAMPER_DETECTED"),
        "{err_variant}"
    );

    // 5. Reject Standing, Session, TTL > 7200s, TTL < 60s, tampered expiry window > 7200s, and Once > 600s
    let mut bad_standing = sample_subagent_ro_grant(now, true);
    bad_standing.duration = GrantDuration::Standing {
        review_horizon_days: 30,
        next_review_at: format_unix_to_rfc3339_utc(now + 30 * 86_400),
        last_confirmed_at: format_unix_to_rfc3339_utc(now),
    };
    bad_standing.expires_at = None;
    bad_standing.expires_at_unix = None;
    let err_standing =
        validate_grant_invariants(&bad_standing).expect_err("Standing must fail closed");
    assert!(
        err_standing.contains("POLICY_TAMPER_DETECTED"),
        "{err_standing}"
    );

    let mut bad_session = sample_subagent_ro_grant(now, true);
    bad_session.duration = GrantDuration::Session {
        session_id: "sess-real-01".to_string(),
        hard_cap_secs: 3_600,
    };
    let err_session =
        validate_grant_invariants(&bad_session).expect_err("Session must fail closed");
    assert!(
        err_session.contains("POLICY_TAMPER_DETECTED"),
        "{err_session}"
    );

    let mut bad_ttl_over = sample_subagent_ro_grant(now, true);
    bad_ttl_over.duration = GrantDuration::Ttl {
        ttl_secs: SUBAGENT_RO_TTL_MAX_SECS + 1,
    };
    bad_ttl_over.expires_at = Some(format_unix_to_rfc3339_utc(
        now + SUBAGENT_RO_TTL_MAX_SECS + 1,
    ));
    bad_ttl_over.expires_at_unix = Some(now + SUBAGENT_RO_TTL_MAX_SECS + 1);
    let err_ttl_over =
        validate_grant_invariants(&bad_ttl_over).expect_err("TTL 7201s must fail closed");
    assert!(
        err_ttl_over.contains("POLICY_TAMPER_DETECTED"),
        "{err_ttl_over}"
    );

    let mut bad_ttl_under = sample_subagent_ro_grant(now, true);
    bad_ttl_under.duration = GrantDuration::Ttl {
        ttl_secs: TTL_GRANT_MIN_SECS - 1,
    };
    bad_ttl_under.expires_at = Some(format_unix_to_rfc3339_utc(now + TTL_GRANT_MIN_SECS - 1));
    bad_ttl_under.expires_at_unix = Some(now + TTL_GRANT_MIN_SECS - 1);
    let err_ttl_under =
        validate_grant_invariants(&bad_ttl_under).expect_err("TTL 59s must fail closed");
    assert!(
        err_ttl_under.contains("POLICY_TAMPER_DETECTED"),
        "{err_ttl_under}"
    );

    let mut bad_expiry_window = sample_subagent_ro_grant(now, true);
    bad_expiry_window.duration = GrantDuration::Ttl { ttl_secs: 3_600 };
    bad_expiry_window.expires_at = Some(format_unix_to_rfc3339_utc(
        now + SUBAGENT_RO_TTL_MAX_SECS + 1,
    ));
    bad_expiry_window.expires_at_unix = Some(now + SUBAGENT_RO_TTL_MAX_SECS + 1);
    let err_window = validate_grant_invariants(&bad_expiry_window)
        .expect_err("tampered expires_at_unix > 7200s must fail closed");
    assert!(
        err_window.contains("POLICY_TAMPER_DETECTED"),
        "{err_window}"
    );

    let mut bad_once_over = sample_subagent_ro_grant(now, true);
    bad_once_over.duration = GrantDuration::Once {
        max_idle_secs: ONCE_GRANT_MAX_IDLE_SECS + 1,
    };
    bad_once_over.expires_at = Some(format_unix_to_rfc3339_utc(
        now + ONCE_GRANT_MAX_IDLE_SECS + 1,
    ));
    bad_once_over.expires_at_unix = Some(now + ONCE_GRANT_MAX_IDLE_SECS + 1);
    assert!(validate_grant_invariants(&bad_once_over).is_err());

    // 6. Reject broad OS top-level dirs, glob wildcards, and `..` path traversal components
    for bad_path in [
        "/",
        "/etc",
        "/Users",
        "/home",
        "/tmp",
        "/var",
        "/opt",
        "/private/tmp",
        "/private/var",
        "/private/etc",
        "/opt/datasets/*",
        "/opt/datasets/file?.json",
        "/opt/datasets/[a-z].json",
        "/opt/datasets/{a,b}.json",
        "/opt/datasets/../secrets",
        "/opt/datasets/..",
    ] {
        let mut bad_target = sample_subagent_ro_grant(now, true);
        bad_target.target = GrantTarget::Path {
            canonical_path: bad_path.to_string(),
            recursive: true,
            anchor_ancestor: None,
            rel_tail: None,
        };
        let err = validate_grant_invariants(&bad_target)
            .expect_err("forbidden allow_subagents path must fail closed");
        assert!(
            err.contains("POLICY_TAMPER_DETECTED"),
            "path `{bad_path}` error must include POLICY_TAMPER_DETECTED: {err}"
        );
    }
}

#[test]
fn confusable_homoglyph_rejects_greek_extended_and_nfc_singletons() {
    for bad in [
        "/Users/alice/.gemini/config/s\u{212A}ills/foo/SKILL.md",
        "/Users/alice/work/\u{212B}ngstrom.txt",
        "/Users/alice/work/secret\u{2126}",
        "/Users/alice/work/.env\u{1FBE}",
        "/Users/alice/work/a\u{1F71}.txt",
        "/Users/alice/work/foo\u{037E}bar",
        "/Users/alice/work/foo\u{1FEF}bar",
    ] {
        assert!(
            contains_confusable_path_homoglyph(bad),
            "expected confusable/NFC-singleton path to be rejected: {bad:?}"
        );
    }
    assert!(
        !contains_confusable_path_homoglyph("/Users/alice/work/αβγ/δ"),
        "pure non-ASCII Greek path segments without ASCII/dot mixing must stay allowed"
    );
}
