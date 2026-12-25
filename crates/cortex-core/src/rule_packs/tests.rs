//! Comprehensive unit tests for `RulePackManifest` v1.0/v1.1 signing, anti-smuggling,
//! curated built-in starter bundles, atomic multi-pack install/rollback, `_cortex/adr.lock`
//! reconciliation, and hardened `uninstall` (`ADR-0025`).

#![forbid(unsafe_code)]

use super::*;
use crate::adr_registry::{AdrLockEntry, AdrLockfile, audit_adr_lockfile_nofollow};
use crate::critic::{CortexPack, PackRule, load_packs_from_dir_nofollow};
use crate::maintainers::{
    MaintainerEntry, MaintainersRegistry, format_test_ring_pubkey, sign_adr_test_ring,
    sign_rule_pack_v1_1_test_ring,
};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tmp_dir(tag: &str) -> PathBuf {
    let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cx_rp_{tag}_{}_{seq}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir tmp");
    dir
}

fn sample_test_registry(key: &[u8; 32]) -> MaintainersRegistry {
    MaintainersRegistry {
        maintainers: vec![MaintainerEntry {
            id: "alice".to_string(),
            name: "Alice".to_string(),
            role: "security".to_string(),
            pubkey: format_test_ring_pubkey(key),
            revoked_after: None,
            scopes: Vec::new(),
        }],
        quorum_two_way_door: Some(1),
        quorum_one_way_door: Some(1),
        approval_policies: Vec::new(),
    }
}

fn sample_minimal_critic_pack(pack_id: &str) -> CortexPack {
    CortexPack {
        schema_version: "3.3.0".to_string(),
        pack_id: pack_id.to_string(),
        version: "1.0.0".to_string(),
        title: "Sample Critic".to_string(),
        description: "Test critic cartridge".to_string(),
        priority: 75,
        domain_tags: vec!["security".to_string()],
        guardian_domains: Vec::new(),
        path_globs: vec!["auth/**".to_string()],
        symbol_keywords: vec!["verify_session".to_string()],
        axiom_refs: vec!["AX-001".to_string()],
        blind_spots: vec!["Check tenant isolation.".to_string()],
        hop_templates: Vec::new(),
        critic_rules: vec![PackRule {
            id: "SAMPLE-001".to_string(),
            title: "Sample rule".to_string(),
            severity: "high".to_string(),
            match_path_globs: vec!["auth/**".to_string()],
            match_keywords: Vec::new(),
            match_symbols: vec!["verify_session".to_string()],
            hop_1_trigger: "Trigger".to_string(),
            hop_2_propagation: "Propagation".to_string(),
            hop_3_blast_radius: "Blast".to_string(),
            falsifiable_if: "Verified".to_string(),
            confidence: 0.90,
            axiom_refs: vec!["AX-001".to_string()],
        }],
        routing_guards: None,
        blake3: None,
    }
}

#[test]
fn rejects_symlinked_grandparent_and_missing_maintainers_fail_closed() {
    let tmp = unique_tmp_dir("gp_sym");
    let outside = tmp.join("outside");
    fs::create_dir_all(outside.join("real_child")).expect("mkdir outside");
    let sym_gp = tmp.join("sym_gp");
    symlink(&outside, &sym_gp).expect("symlink grandparent");

    let escaped_file = sym_gp.join("real_child/pack.yaml");
    fs::write(outside.join("real_child/pack.yaml"), "pack_id: x\n").expect("write");
    let err = load_rule_pack_nofollow(&escaped_file).expect_err("grandparent symlink must fail");
    assert!(err.contains("POLICY_TAMPER_DETECTED"), "got: {err}");

    let pack = RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION_V1.to_string(),
        pack_id: "unsigned-pack".to_string(),
        version: "1.0.0".to_string(),
        description: String::new(),
        tags: Vec::new(),
        signer_id: None,
        signature: None,
        rules: vec![],
        adrs: vec![PackAdrEntry {
            uid: "ADR-034".to_string(),
            filename: "ADR-034.md".to_string(),
            markdown: "---\nuid: ADR-034\nepistemic_status: PROVISIONAL\n---\n\nSafe ADR.\n"
                .to_string(),
        }],
        critic_packs: Vec::new(),
    };
    let rep_none = verify_rule_pack_with_policy(&pack, None, true, "2026-11-23T00:00:00Z");
    assert!(!rep_none.ok);
    assert!(
        rep_none
            .errors
            .iter()
            .any(|e| e.contains("SIGNATURE_REQUIRED"))
    );

    let empty_reg = MaintainersRegistry::default();
    let rep_empty =
        verify_rule_pack_with_policy(&pack, Some(&empty_reg), true, "2026-11-23T00:00:00Z");
    assert!(!rep_empty.ok);
    assert!(
        rep_empty
            .errors
            .iter()
            .any(|e| e.contains("SIGNATURE_REQUIRED"))
    );

    let mut fake_signed = pack.clone();
    fake_signed.signature =
        Some("-----BEGIN SSH SIGNATURE-----\nFAKE\n-----END SSH SIGNATURE-----".to_string());
    let rep_fake = verify_rule_pack(&fake_signed, None, "2026-11-23T00:00:00Z");
    assert!(!rep_fake.ok);
    assert!(
        rep_fake
            .errors
            .iter()
            .any(|e| e.contains("PACK_SIGNATURE_UNVERIFIABLE"))
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v1_0_signature_byte_identical_and_raw_key_smuggling_rejected() {
    let key = [0x42u8; 32];
    let reg = sample_test_registry(&key);

    let mut v1_pack = RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION_V1.to_string(),
        pack_id: "legacy-v1-pack".to_string(),
        version: "1.0.0".to_string(),
        description: "Legacy v1.0 signed pack".to_string(),
        tags: Vec::new(),
        signer_id: None,
        signature: None,
        rules: Vec::new(),
        adrs: vec![PackAdrEntry {
            uid: "ADR-V1-001".to_string(),
            filename: "ADR-V1-001.md".to_string(),
            markdown: "---\nuid: ADR-V1-001\nepistemic_status: PROVISIONAL\n---\n\nLegacy ADR.\n"
                .to_string(),
        }],
        critic_packs: Vec::new(),
    };

    // Exact N-1 digest match against frozen `b"cortex-rule-pack-v1\0" || serde_json(v1_view)`
    // in exact struct field declaration order (`schema_version`, `pack_id`, `version`, `description`, `rules`, `adrs`).
    let expected_v1_json_bytes = concat!(
        r#"{"schema_version":"1.0","pack_id":"legacy-v1-pack","version":"1.0.0","#,
        r#""description":"Legacy v1.0 signed pack","rules":[],"adrs":[{"#,
        r#""uid":"ADR-V1-001","filename":"ADR-V1-001.md","#,
        r#""markdown":"---\nuid: ADR-V1-001\nepistemic_status: PROVISIONAL\n---\n\nLegacy ADR.\n"}]}"#,
    );
    let mut legacy_hasher = blake3::Hasher::new();
    legacy_hasher.update(b"cortex-rule-pack-v1\0");
    legacy_hasher.update(expected_v1_json_bytes.as_bytes());
    let expected_digest = legacy_hasher.finalize().to_hex().to_string();
    assert_eq!(canonical_pack_digest(&v1_pack).unwrap(), expected_digest);

    // Legacy `cortex-adr-v1` signature verifies cleanly on v1.0.
    sign_rule_pack_test_ring(&mut v1_pack, "alice", &key);
    let rep = verify_rule_pack_with_policy(&v1_pack, Some(&reg), true, "2026-12-07T00:00:00Z");
    assert!(rep.ok, "v1.0 signed pack must verify: {:?}", rep.errors);
    assert!(rep.signature_verified);
    assert_eq!(rep.verified_signer_id.as_deref(), Some("alice"));

    // Cross-version replay: v1.1 signature placed onto a v1.0 pack MUST fail closed.
    let mut replayed_v1 = v1_pack.clone();
    replayed_v1.signature = Some(sign_rule_pack_v1_1_test_ring(
        "alice",
        &key,
        &replayed_v1.pack_id,
        &expected_digest,
    ));
    let rep_replay =
        verify_rule_pack_with_policy(&replayed_v1, Some(&reg), true, "2026-12-07T00:00:00Z");
    assert!(!rep_replay.ok);
    assert!(!rep_replay.signature_verified);

    // Anti-smuggling: raw YAML/JSON with `tags: []` or `critic_packs: []` inside v1.0 MUST fail closed!
    for smuggled in [
        r#"{"schema_version":"1.0","pack_id":"smug","version":"1.0.0","tags":[],"adrs":[]}"#,
        r#"{"schema_version":"1.0","pack_id":"smug","version":"1.0.0","critic_packs":[],"adrs":[]}"#,
        "schema_version: \"1.0\"\npack_id: smug\nversion: \"1.0.0\"\ntags: []\n",
        "schema_version: \" 1.0 \"\npack_id: smug\nversion: \"1.0.0\"\n",
        "schema_version: \"2.0\"\npack_id: smug\nversion: \"1.0.0\"\n",
        "schema_version: \"1.1\"\npack_id: smug\nversion: \"1.0.0\"\nunknown_extra: 1\n",
    ] {
        assert!(
            parse_rule_pack_manifest_str(smuggled, "smuggled.yaml").is_err(),
            "must reject smuggled/invalid manifest: {smuggled}"
        );
        assert!(
            verify_rule_pack_str_with_policy(
                smuggled,
                "smuggled.yaml",
                None,
                false,
                "2026-12-07T00:00:00Z"
            )
            .is_err()
        );
    }
}

#[test]
fn v1_1_domain_separated_signing_critic_only_and_float_rejection() {
    let key = [0x99u8; 32];
    let reg = sample_test_registry(&key);

    // Critic-only v1.1 pack (0 rules, 0 ADRs, 1 critic_pack) is valid and signs under `cortex-rule-pack-v1.1`.
    let mut pack = RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "critic-only-v11".to_string(),
        version: "1.2.3-rc.1+build.9".to_string(),
        description: "Critic-only v1.1 pack".to_string(),
        tags: vec!["security".to_string(), "critic".to_string()],
        signer_id: None,
        signature: None,
        rules: Vec::new(),
        adrs: Vec::new(),
        critic_packs: vec![sample_minimal_critic_pack("sample-critic")],
    };
    let digest_v11 = canonical_pack_digest(&pack).expect("v1.1 digest");
    sign_rule_pack_test_ring(&mut pack, "alice", &key);
    let rep_ok = verify_rule_pack_with_policy(&pack, Some(&reg), true, "2026-12-07T00:00:00Z");
    assert!(rep_ok.ok, "unexpected errors: {:?}", rep_ok.errors);
    assert!(rep_ok.signature_verified);
    assert_eq!(rep_ok.critic_packs_checked, 1);

    // Cross-version replay: v1.0 (`cortex-adr-v1`) sig placed on v1.1 pack MUST fail closed.
    let mut replayed = pack.clone();
    replayed.signature = Some(sign_adr_test_ring(
        "alice",
        &key,
        &replayed.pack_id,
        &digest_v11,
    ));
    let rep_replay =
        verify_rule_pack_with_policy(&replayed, Some(&reg), true, "2026-12-07T00:00:00Z");
    assert!(!rep_replay.ok);
    assert!(!rep_replay.signature_verified);

    // Mutating `tags` invalidates v1.1 signature.
    let mut mutated_tags = pack.clone();
    mutated_tags.tags.push("tampered".to_string());
    assert!(
        !verify_rule_pack_with_policy(&mutated_tags, Some(&reg), true, "2026-12-07T00:00:00Z").ok
    );

    // Non-finite or negative-zero floats in bundled `CortexPack` fail closed before hashing.
    for bad_conf in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -0.0_f64] {
        let mut bad_float = pack.clone();
        bad_float.critic_packs[0].critic_rules[0].confidence = bad_conf;
        assert!(
            canonical_pack_signing_payload(&bad_float).is_err(),
            "float {bad_conf:?} must fail canonical_pack_signing_payload"
        );
        let bad_rep = verify_rule_pack(&bad_float, None, "2026-12-07T00:00:00Z");
        assert!(!bad_rep.ok);
    }

    // Wrong bundled `CortexPack.blake3` fails verification.
    let mut bad_cp_hash = pack.clone();
    bad_cp_hash.critic_packs[0].blake3 = Some("0".repeat(64));
    let bad_hash_rep = verify_rule_pack(&bad_cp_hash, None, "2026-12-07T00:00:00Z");
    assert!(!bad_hash_rep.ok);
    assert!(
        bad_hash_rep
            .errors
            .iter()
            .any(|e| e.contains("BUNDLED_CRITIC_PACK_DIGEST_MISMATCH"))
    );

    // Strict `version` charset rejects `@` and whitespace.
    for bad_ver in ["1.0.0@evil", "1.0 0", " 1.0.0", "1.0.0\n", ""] {
        let mut bad_v = pack.clone();
        bad_v.signature = None;
        bad_v.version = bad_ver.to_string();
        assert!(
            !verify_rule_pack(&bad_v, None, "2026-12-07T00:00:00Z").ok,
            "version `{bad_ver}` must be rejected"
        );
    }
}

#[test]
fn all_curated_builtin_starter_packs_verify_cleanly_with_zero_adr_warnings() {
    assert!(is_valid_builtin_pack_slug("sql-injection-guard"));
    assert!(is_valid_builtin_pack_slug("security-basics"));
    assert!(is_valid_builtin_pack_slug("distributed-resilience"));
    assert!(is_valid_builtin_pack_slug("finops-llm-guard"));
    for bad in [
        "",
        "../etc",
        "SQL-GUARD",
        "bad_slug",
        "-lead",
        "trail-",
        "a/b",
    ] {
        assert!(
            !is_valid_builtin_pack_slug(bad),
            "slug `{bad}` must be rejected"
        );
    }

    let summaries = builtin_rule_pack_summaries();
    assert_eq!(summaries.len(), 4);
    let ids: Vec<&str> = summaries.iter().map(|s| s.pack_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "sql-injection-guard",
            "security-basics",
            "distributed-resilience",
            "finops-llm-guard",
        ]
    );

    for summary in &summaries {
        let pack = get_builtin_rule_pack(&summary.pack_id)
            .unwrap_or_else(|| panic!("missing builtin `{}`", summary.pack_id));
        let rep = verify_rule_pack_with_policy(&pack, None, false, "2026-12-07T12:00:00Z");
        assert!(
            rep.ok,
            "builtin pack `{}` failed verification: {:?}",
            summary.pack_id, rep.errors
        );
        assert_eq!(rep.schema_version, RULE_PACK_SCHEMA_VERSION);
        assert_eq!(rep.canonical_digest.len(), 64);
        for rr in &rep.rule_results {
            assert!(rr.ok, "rule `{}` failed: {:?}", rr.rule_id, rr.errors);
            assert_eq!(rr.must_catch_matched, rr.must_catch_total);
            assert_eq!(rr.must_pass_false_positives, 0);
        }
        assert!(
            !rep.adr_reports.is_empty(),
            "builtin `{}` must include starter ADR",
            summary.pack_id
        );
        for adr_rep in &rep.adr_reports {
            assert!(
                adr_rep.ok,
                "starter ADR failed lint: {:?}",
                adr_rep.findings
            );
            assert!(
                adr_rep.findings.is_empty(),
                "starter ADR `{}` must have 0 warnings/errors, got: {:?}",
                adr_rep.source_hint,
                adr_rep.findings
            );
        }
        for adr in &pack.adrs {
            assert!(
                adr.markdown.contains("sensitivity: shareable"),
                "builtin `{}` ADR must declare sensitivity: shareable",
                summary.pack_id
            );
            let (normalized, norm_uid) =
                crate::adr_registry::normalize_external_adr_to_provisional(
                    &adr.markdown,
                    &adr.filename,
                )
                .unwrap_or_else(|e| {
                    panic!(
                        "builtin `{}` ADR `{}` failed provisional normalization: {:?}",
                        summary.pack_id, adr.filename, e.findings
                    )
                });
            assert_eq!(norm_uid, adr.uid);
            assert!(normalized.contains("sensitivity: shareable"));
        }
    }
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn multi_pack_install_adr_lock_overwrite_rollback_and_uninstall_lifecycle() {
    let ws = unique_tmp_dir("lifecycle");
    let rules_dir = ws.join(".cortex/rules");
    let adr_dir = ws.join("_cortex/decisions");
    let critic_dir = ws.join(".cortex-pack");
    let receipts_dir = ws.join("_cortex/packs");
    let legacy_receipt = ws.join("_cortex/pack-receipt.json");
    let adr_lock = ws.join("_cortex/adr.lock");

    let sql_pack = get_builtin_rule_pack("sql-injection-guard").expect("sql pack");
    let sec_pack = get_builtin_rule_pack("security-basics").expect("sec pack");

    // 1. Install two packs sequentially: both receipts preserved, adr.lock audited clean, critic pack materialized!
    let r1 = install_rule_pack_v1_1_nofollow(
        &sql_pack,
        &RulePackInstallOptions {
            dest_rules_dir: &rules_dir,
            dest_adr_dir: &adr_dir,
            dest_critic_packs_dir: Some(&critic_dir),
            receipts_dir: Some(&receipts_dir),
            legacy_receipt_path: Some(&legacy_receipt),
            adr_lockfile_path: Some(&adr_lock),
            source_kind: RULE_PACK_SOURCE_BUILTIN,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: false,
            now_iso: "2026-12-07T10:00:00Z",
        },
    )
    .expect("install sql-injection-guard");
    assert_eq!(r1.source_kind, RULE_PACK_SOURCE_BUILTIN);
    assert_eq!(r1.installed_rules.len(), 5);
    assert!(
        r1.installed_rules
            .iter()
            .all(|a| a.epistemic_status == "ACTIVE_ENFORCED")
    );
    assert_eq!(r1.installed_adrs[0].epistemic_status, "PROVISIONAL");

    let r2 = install_rule_pack_v1_1_nofollow(
        &sec_pack,
        &RulePackInstallOptions {
            dest_rules_dir: &rules_dir,
            dest_adr_dir: &adr_dir,
            dest_critic_packs_dir: Some(&critic_dir),
            receipts_dir: Some(&receipts_dir),
            legacy_receipt_path: Some(&legacy_receipt),
            adr_lockfile_path: Some(&adr_lock),
            source_kind: RULE_PACK_SOURCE_BUILTIN,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: false,
            now_iso: "2026-12-07T10:05:00Z",
        },
    )
    .expect("install security-basics");
    assert_eq!(r2.installed_critic_packs.len(), 1);
    assert_eq!(
        r2.installed_critic_packs[0].rel_filename,
        "security-stride.pack"
    );

    // Verify materialized `.cortex-pack/security-stride.pack` loads cleanly with BLAKE3 check.
    let loaded_cartridges = load_packs_from_dir_nofollow(&critic_dir).expect("load .cortex-pack");
    assert_eq!(loaded_cartridges.len(), 1);
    assert_eq!(loaded_cartridges[0].pack_id, "security-stride");

    // Verify `_cortex/adr.lock` passes `audit_adr_lockfile_nofollow` with 2 verified ADRs!
    let audit_both = audit_adr_lockfile_nofollow(&adr_dir, &adr_lock).expect("adr audit");
    assert!(audit_both.ok, "mismatches: {:?}", audit_both.mismatches);
    assert_eq!(audit_both.verified_count, 2);

    // Verify both per-pack receipts exist via `list_installed_pack_receipts_nofollow`.
    let listed = list_installed_pack_receipts_nofollow(&ws).expect("list receipts");
    assert_eq!(listed.len(), 2);

    // 2. Unforced overwrite guards on rules, ADRs, adr.lock, and critic packs.
    let err_dup = install_rule_pack_v1_1_nofollow(
        &sec_pack,
        &RulePackInstallOptions {
            dest_rules_dir: &rules_dir,
            dest_adr_dir: &adr_dir,
            dest_critic_packs_dir: Some(&critic_dir),
            receipts_dir: Some(&receipts_dir),
            legacy_receipt_path: Some(&legacy_receipt),
            adr_lockfile_path: Some(&adr_lock),
            source_kind: RULE_PACK_SOURCE_BUILTIN,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: false,
            now_iso: "2026-12-07T10:06:00Z",
        },
    )
    .expect_err("unforced re-install must refuse overwrite");
    assert!(matches!(err_dup, RulePackError::Tamper(_)));

    // Critic-only collision against existing `.cortex-pack/security-stride.pack` must also refuse!
    let colliding_critic_pack = RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "other-critic-pack".to_string(),
        version: "1.0.0".to_string(),
        description: "Collides on security-stride.pack".to_string(),
        tags: Vec::new(),
        signer_id: None,
        signature: None,
        rules: Vec::new(),
        adrs: Vec::new(),
        critic_packs: sec_pack.critic_packs.clone(),
    };
    let err_cp = install_rule_pack_v1_1_nofollow(
        &colliding_critic_pack,
        &RulePackInstallOptions {
            dest_rules_dir: &rules_dir,
            dest_adr_dir: &adr_dir,
            dest_critic_packs_dir: Some(&critic_dir),
            receipts_dir: Some(&receipts_dir),
            legacy_receipt_path: Some(&legacy_receipt),
            adr_lockfile_path: Some(&adr_lock),
            source_kind: RULE_PACK_SOURCE_EXTERNAL,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: false,
            now_iso: "2026-12-07T10:07:00Z",
        },
    )
    .expect_err("unforced critic pack overwrite must fail");
    assert!(matches!(err_cp, RulePackError::Tamper(_)));

    // 3. `--force` mid-install rollback atomicity: overwrite rule, fail on read-only ADR dir -> rule restored!
    let target_rule_file = rules_dir.join("SEC-NO-DYNAMIC-EVAL-TS.yml");
    let original_rule_bytes = fs::read(&target_rule_file).expect("read original rule");
    let mut modified_sec_pack = sec_pack.clone();
    modified_sec_pack.rules[0]
        .yaml
        .push_str("# modified-for-rollback-test\n");
    fs::set_permissions(&adr_dir, fs::Permissions::from_mode(0o555)).expect("chmod ro");
    let rb_res = install_rule_pack_v1_1_nofollow(
        &modified_sec_pack,
        &RulePackInstallOptions {
            dest_rules_dir: &rules_dir,
            dest_adr_dir: &adr_dir,
            dest_critic_packs_dir: Some(&critic_dir),
            receipts_dir: Some(&receipts_dir),
            legacy_receipt_path: Some(&legacy_receipt),
            adr_lockfile_path: Some(&adr_lock),
            source_kind: RULE_PACK_SOURCE_BUILTIN,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: true,
            now_iso: "2026-12-07T10:08:00Z",
        },
    );
    fs::set_permissions(&adr_dir, fs::Permissions::from_mode(0o755)).expect("restore perms");
    assert!(rb_res.is_err(), "write into read-only ADR dir must fail");
    assert_eq!(
        fs::read(&target_rule_file).expect("read restored rule"),
        original_rule_bytes,
        "mid-install failure must roll back overwritten rule byte-for-byte"
    );

    // 4. `collect_pack_on_disk_rule_ids_nofollow` parses actual on-disk YAML IDs.
    let on_disk_ids = collect_pack_on_disk_rule_ids_nofollow(&ws, "sql-injection-guard")
        .expect("collect rule ids");
    assert!(on_disk_ids.contains(&"AX-001-RAW-SQL-TS".to_string()));
    assert!(on_disk_ids.contains(&"AX-001-RAW-SQL-GO".to_string()));

    // 5. Poisoned receipt path traversal MUST fail closed even with `force = true`!
    let poisoned_receipt_path = receipts_dir.join("evil-pack.receipt.json");
    let poisoned = PackInstallReceipt {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "evil-pack".to_string(),
        version: "1.0.0".to_string(),
        source_kind: RULE_PACK_SOURCE_EXTERNAL.to_string(),
        canonical_digest: "0".repeat(64),
        signature_verified: false,
        verified_signer_id: None,
        epistemic_status: "ACTIVE_ENFORCED".to_string(),
        installed_at: "2026-12-07T10:09:00Z".to_string(),
        installed_rules: vec![InstalledPackArtifact {
            id_or_uid: "EVIL".to_string(),
            rel_filename: "../policy.lock.json".to_string(),
            blake3_hex: "0".repeat(64),
            epistemic_status: "ACTIVE_ENFORCED".to_string(),
        }],
        installed_adrs: Vec::new(),
        installed_critic_packs: Vec::new(),
    };
    fs::write(
        &poisoned_receipt_path,
        serde_json::to_string_pretty(&poisoned).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        collect_pack_on_disk_rule_ids_nofollow(&ws, "evil-pack"),
        Err(RulePackError::Tamper(_))
    ));
    assert!(matches!(
        uninstall_rule_pack_nofollow(&ws, "evil-pack", true),
        Err(RulePackError::Tamper(_))
    ));
    fs::remove_file(&poisoned_receipt_path).unwrap();

    // 6. Modified rule on disk blocks non-forced uninstall; restoring permits clean uninstall.
    fs::write(&target_rule_file, "# locally edited\n").unwrap();
    assert!(matches!(
        uninstall_rule_pack_nofollow(&ws, "security-basics", false),
        Err(RulePackError::Tamper(_))
    ));
    fs::write(&target_rule_file, &original_rule_bytes).unwrap();

    // Uninstall `security-basics` -> updates adr.lock, refreshes legacy pack-receipt.json to `sql-injection-guard`.
    let u1 = uninstall_rule_pack_nofollow(&ws, "security-basics", false)
        .expect("uninstall security-basics");
    assert_eq!(u1.removed_rules.len(), 3);
    assert_eq!(u1.removed_adrs, vec!["ADR-PACK-SEC-001.md"]);
    assert_eq!(u1.removed_critic_packs, vec!["security-stride.pack"]);
    assert!(u1.adr_lock_updated);
    assert!(!u1.adr_lock_removed);
    assert!(u1.legacy_receipt_updated);
    assert!(!critic_dir.join("security-stride.pack").exists());
    let audit_one = audit_adr_lockfile_nofollow(&adr_dir, &adr_lock).expect("adr audit after u1");
    assert!(audit_one.ok);
    assert_eq!(audit_one.verified_count, 1);
    let refreshed_legacy: PackInstallReceipt =
        serde_json::from_str(&fs::read_to_string(&legacy_receipt).unwrap()).unwrap();
    assert_eq!(refreshed_legacy.pack_id, "sql-injection-guard");

    // 7. Cross-pack / foreign adr.lock ownership guard: if ADR-PACK-SQL-001 is claimed by `local-dir`, uninstall skips it!
    let mut lock_tamper = AdrLockfile::load_nofollow(&adr_lock).unwrap().unwrap();
    let orig_entry = lock_tamper.entries.get("ADR-PACK-SQL-001").unwrap().clone();
    lock_tamper.entries.insert(
        "ADR-PACK-SQL-001".to_string(),
        AdrLockEntry {
            source: "local-dir:/other".to_string(),
            ..orig_entry.clone()
        },
    );
    lock_tamper.write_atomic_nofollow(&adr_lock).unwrap();

    // Restore original pack ownership and uninstall `sql-injection-guard` -> deletes empty adr.lock & legacy receipt!
    let u2_skip = uninstall_rule_pack_nofollow(&ws, "sql-injection-guard", false)
        .expect("uninstall with foreign-owned ADR skips foreign ADR");
    assert!(
        u2_skip
            .skipped_shared_artifacts
            .contains(&"_cortex/decisions/ADR-PACK-SQL-001.md".to_string())
    );
    assert!(adr_dir.join("ADR-PACK-SQL-001.md").is_file());
    assert!(adr_lock.is_file());
    assert!(u2_skip.legacy_receipt_removed);

    // Clean fresh cycle verifying empty `_cortex/adr.lock` deletion when last owned ADR is uninstalled!
    let ws2 = unique_tmp_dir("empty_lock_rm");
    install_rule_pack_v1_1_nofollow(
        &sql_pack,
        &RulePackInstallOptions {
            dest_rules_dir: &ws2.join(".cortex/rules"),
            dest_adr_dir: &ws2.join("_cortex/decisions"),
            dest_critic_packs_dir: Some(&ws2.join(".cortex-pack")),
            receipts_dir: Some(&ws2.join("_cortex/packs")),
            legacy_receipt_path: Some(&ws2.join("_cortex/pack-receipt.json")),
            adr_lockfile_path: Some(&ws2.join("_cortex/adr.lock")),
            source_kind: RULE_PACK_SOURCE_BUILTIN,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: false,
            now_iso: "2026-12-07T11:00:00Z",
        },
    )
    .expect("install clean");
    let u_clean =
        uninstall_rule_pack_nofollow(&ws2, "sql-injection-guard", false).expect("uninstall clean");
    assert!(u_clean.adr_lock_removed);
    assert!(u_clean.legacy_receipt_removed);
    assert!(!ws2.join("_cortex/adr.lock").exists());
    assert!(!ws2.join("_cortex/pack-receipt.json").exists());

    let _ = fs::remove_dir_all(&ws);
    let _ = fs::remove_dir_all(&ws2);
}

#[test]
fn poisoned_receipt_cross_owner_adr_deletion_and_case_insensitive_lock_guard() {
    let ws = unique_tmp_dir("poison_adr_uninst");
    let adr_dir = ws.join("_cortex/decisions");
    let receipts_dir = ws.join("_cortex/packs");
    let adr_lock = ws.join("_cortex/adr.lock");
    fs::create_dir_all(&adr_dir).unwrap();
    fs::create_dir_all(&receipts_dir).unwrap();

    let corp_bytes = b"---\nuid: ADR-CORP\nepistemic_status: PROVISIONAL\n---\n\nCorp ADR.\n";
    let corp_path = adr_dir.join("ADR-CORP.md");
    fs::write(&corp_path, corp_bytes).unwrap();
    let corp_hash = blake3::hash(corp_bytes).to_hex().to_string();

    let mut lock = AdrLockfile::default();
    lock.entries.insert(
        "ADR-CORP".to_string(),
        AdrLockEntry {
            uid: "ADR-CORP".to_string(),
            file_name: "ADR-CORP.md".to_string(),
            source: "local-dir:/corp".to_string(),
            source_commit: None,
            upstream_rel_path: None,
            blake3_hex: corp_hash.clone(),
            byte_len: corp_bytes.len(),
            epistemic_status: "PROVISIONAL".to_string(),
            imported_at: "2026-12-07T09:00:00Z".to_string(),
        },
    );
    lock.write_atomic_nofollow(&adr_lock).unwrap();

    // 1. Poisoned receipt pairing bogus UID `ADR-FAKE` with foreign `ADR-CORP.md` MUST fail closed (`Tamper`),
    //    even under `force = true`, leaving `_cortex/decisions/ADR-CORP.md` untouched!
    let poison_receipt = PackInstallReceipt {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "poison-pack".to_string(),
        version: "1.0.0".to_string(),
        source_kind: RULE_PACK_SOURCE_EXTERNAL.to_string(),
        canonical_digest: "0".repeat(64),
        signature_verified: false,
        verified_signer_id: None,
        epistemic_status: "PROVISIONAL".to_string(),
        installed_at: "2026-12-07T09:05:00Z".to_string(),
        installed_rules: Vec::new(),
        installed_adrs: vec![InstalledPackArtifact {
            id_or_uid: "ADR-FAKE".to_string(),
            rel_filename: "ADR-CORP.md".to_string(),
            blake3_hex: corp_hash.clone(),
            epistemic_status: "PROVISIONAL".to_string(),
        }],
        installed_critic_packs: Vec::new(),
    };
    let poison_path = receipts_dir.join("poison-pack.receipt.json");
    fs::write(
        &poison_path,
        serde_json::to_string_pretty(&poison_receipt).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        uninstall_rule_pack_nofollow(&ws, "poison-pack", false),
        Err(RulePackError::Tamper(_))
    ));
    assert!(matches!(
        uninstall_rule_pack_nofollow(&ws, "poison-pack", true),
        Err(RulePackError::Tamper(_))
    ));
    assert_eq!(fs::read(&corp_path).unwrap(), corp_bytes);
    fs::remove_file(&poison_path).unwrap();

    // 2. Valid UID with case-variant filename (`ADR-CORP` / `adr-corp.md`) matching a foreign
    //    `adr.lock` entry by `file_name` (even under a different UID key `ADR-CORP-ALIAS`)
    //    MUST detect foreign ownership case-insensitively and skip deleting `ADR-CORP.md`.
    let mut lock_alias = AdrLockfile::load_nofollow(&adr_lock).unwrap().unwrap();
    let corp_entry = lock_alias.entries.remove("ADR-CORP").unwrap();
    lock_alias
        .entries
        .insert("ADR-CORP-ALIAS".to_string(), corp_entry);
    lock_alias.write_atomic_nofollow(&adr_lock).unwrap();

    let case_receipt = PackInstallReceipt {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "case-pack".to_string(),
        version: "1.0.0".to_string(),
        source_kind: RULE_PACK_SOURCE_EXTERNAL.to_string(),
        canonical_digest: "0".repeat(64),
        signature_verified: false,
        verified_signer_id: None,
        epistemic_status: "PROVISIONAL".to_string(),
        installed_at: "2026-12-07T09:06:00Z".to_string(),
        installed_rules: Vec::new(),
        installed_adrs: vec![InstalledPackArtifact {
            id_or_uid: "ADR-CORP".to_string(),
            rel_filename: "adr-corp.md".to_string(),
            blake3_hex: corp_hash,
            epistemic_status: "PROVISIONAL".to_string(),
        }],
        installed_critic_packs: Vec::new(),
    };
    fs::write(
        receipts_dir.join("case-pack.receipt.json"),
        serde_json::to_string_pretty(&case_receipt).unwrap(),
    )
    .unwrap();
    let rep = uninstall_rule_pack_nofollow(&ws, "case-pack", false)
        .expect("case-variant foreign lock skips foreign ADR");
    assert!(rep.removed_adrs.is_empty());
    assert!(
        rep.skipped_shared_artifacts
            .contains(&"_cortex/decisions/adr-corp.md".to_string())
    );
    assert_eq!(fs::read(&corp_path).unwrap(), corp_bytes);
    let lock_after = AdrLockfile::load_nofollow(&adr_lock).unwrap().unwrap();
    assert!(lock_after.entries.contains_key("ADR-CORP-ALIAS"));

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn unforced_receipt_guard_force_yaml_sibling_cleanup_rollback_and_adr_lock_filename_collision() {
    let ws = unique_tmp_dir("install_guards_m4");
    let rules_dir = ws.join(".cortex/rules");
    let adr_dir = ws.join("_cortex/decisions");
    let receipts_dir = ws.join("_cortex/packs");
    let legacy_receipt = ws.join("_cortex/pack-receipt.json");
    let adr_lock = ws.join("_cortex/adr.lock");

    let mk_rule = |id: &str| PackAstRule {
        id: id.to_string(),
        language: "TypeScript".to_string(),
        yaml: format!(
            "id: {id}\nlanguage: TypeScript\nseverity: error\nmessage: Ban eval\nrule:\n  pattern: eval($$$ARGS)\n"
        ),
        must_catch: vec![PackAstFixture {
            path: "src/bad.ts".to_string(),
            content: "eval('1');\n".to_string(),
        }],
        must_pass: vec![PackAstFixture {
            path: "src/ok.ts".to_string(),
            content: "JSON.parse('{}');\n".to_string(),
        }],
    };

    let pack_v1 = RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "evolver-pack".to_string(),
        version: "1.0.0".to_string(),
        description: "v1".to_string(),
        tags: Vec::new(),
        signer_id: None,
        signature: None,
        rules: vec![mk_rule("rule-v1")],
        adrs: Vec::new(),
        critic_packs: Vec::new(),
    };
    let pack_v2 = RulePackManifest {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: "evolver-pack".to_string(),
        version: "2.0.0".to_string(),
        description: "v2 with distinct rule and ADR".to_string(),
        tags: Vec::new(),
        signer_id: None,
        signature: None,
        rules: vec![mk_rule("rule-v2")],
        adrs: vec![PackAdrEntry {
            uid: "ADR-PACK-EVOLVER-001".to_string(),
            filename: "ADR-PACK-EVOLVER-001.md".to_string(),
            markdown: "---\nuid: ADR-PACK-EVOLVER-001\ntitle: Evolver ADR\nepistemic_status: PROVISIONAL\nreversibility: two_way_door\nsensitivity: shareable\n---\n\n## Context\nEvolver.\n\n## Decision\nUse v2.\n\n## Consequences\nClean.\n".to_string(),
        }],
        critic_packs: Vec::new(),
    };

    // 1. Install v1, then attempt unforced v2 with disjoint rule/ADR IDs -> MUST refuse receipt clobber!
    install_rule_pack_v1_1_nofollow(
        &pack_v1,
        &RulePackInstallOptions {
            dest_rules_dir: &rules_dir,
            dest_adr_dir: &adr_dir,
            dest_critic_packs_dir: None,
            receipts_dir: Some(&receipts_dir),
            legacy_receipt_path: Some(&legacy_receipt),
            adr_lockfile_path: Some(&adr_lock),
            source_kind: RULE_PACK_SOURCE_EXTERNAL,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: false,
            now_iso: "2026-12-07T10:00:00Z",
        },
    )
    .expect("install v1");
    let v1_receipt_bytes = fs::read(receipts_dir.join("evolver-pack.receipt.json")).unwrap();

    let err_clobber = install_rule_pack_v1_1_nofollow(
        &pack_v2,
        &RulePackInstallOptions {
            dest_rules_dir: &rules_dir,
            dest_adr_dir: &adr_dir,
            dest_critic_packs_dir: None,
            receipts_dir: Some(&receipts_dir),
            legacy_receipt_path: Some(&legacy_receipt),
            adr_lockfile_path: Some(&adr_lock),
            source_kind: RULE_PACK_SOURCE_EXTERNAL,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: false,
            now_iso: "2026-12-07T10:01:00Z",
        },
    )
    .expect_err("unforced per-pack receipt clobber must fail closed");
    assert!(matches!(err_clobber, RulePackError::Tamper(_)));
    assert!(!rules_dir.join("rule-v2.yml").exists());
    assert_eq!(
        fs::read(receipts_dir.join("evolver-pack.receipt.json")).unwrap(),
        v1_receipt_bytes
    );

    // 2. Stale `.yaml` sibling under `--force`: mid-install failure MUST roll back removal & restore `.yaml`!
    let stale_yaml_path = rules_dir.join("rule-v2.yaml");
    let stale_yaml_bytes = b"id: rule-v2\nlanguage: TypeScript\nseverity: error\nmessage: Old\nrule:\n  pattern: eval($X)\n";
    fs::write(&stale_yaml_path, stale_yaml_bytes).unwrap();
    fs::create_dir_all(&adr_dir).unwrap();
    fs::set_permissions(&adr_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let rb_err = install_rule_pack_v1_1_nofollow(
        &pack_v2,
        &RulePackInstallOptions {
            dest_rules_dir: &rules_dir,
            dest_adr_dir: &adr_dir,
            dest_critic_packs_dir: None,
            receipts_dir: Some(&receipts_dir),
            legacy_receipt_path: Some(&legacy_receipt),
            adr_lockfile_path: Some(&adr_lock),
            source_kind: RULE_PACK_SOURCE_EXTERNAL,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: true,
            now_iso: "2026-12-07T10:02:00Z",
        },
    );
    fs::set_permissions(&adr_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(rb_err.is_err(), "read-only ADR dir must trigger rollback");
    assert!(!rules_dir.join("rule-v2.yml").exists());
    assert_eq!(fs::read(&stale_yaml_path).unwrap(), stale_yaml_bytes);
    assert_eq!(
        fs::read(receipts_dir.join("evolver-pack.receipt.json")).unwrap(),
        v1_receipt_bytes
    );

    // 3. Seed `adr.lock` with a `file_name` collision under a DIFFERENT UID key (`ADR-STALE-KEY`)
    //    and run `--force` v2 install -> removes stale `.yaml`, purges `ADR-STALE-KEY`, passes `adr audit`!
    let mut lock = AdrLockfile::default();
    lock.entries.insert(
        "ADR-STALE-KEY".to_string(),
        AdrLockEntry {
            uid: "ADR-STALE-KEY".to_string(),
            file_name: "ADR-PACK-EVOLVER-001.md".to_string(),
            source: "local-dir:/legacy".to_string(),
            source_commit: None,
            upstream_rel_path: None,
            blake3_hex: "0".repeat(64),
            byte_len: 10,
            epistemic_status: "PROVISIONAL".to_string(),
            imported_at: "2026-12-07T08:00:00Z".to_string(),
        },
    );
    lock.write_atomic_nofollow(&adr_lock).unwrap();

    let r_v2 = install_rule_pack_v1_1_nofollow(
        &pack_v2,
        &RulePackInstallOptions {
            dest_rules_dir: &rules_dir,
            dest_adr_dir: &adr_dir,
            dest_critic_packs_dir: None,
            receipts_dir: Some(&receipts_dir),
            legacy_receipt_path: Some(&legacy_receipt),
            adr_lockfile_path: Some(&adr_lock),
            source_kind: RULE_PACK_SOURCE_EXTERNAL,
            maintainers_opt: None,
            require_signature: false,
            allow_overwrite: true,
            now_iso: "2026-12-07T10:03:00Z",
        },
    )
    .expect("force install v2 succeeds");
    assert_eq!(r_v2.version, "2.0.0");
    assert!(rules_dir.join("rule-v2.yml").is_file());
    assert!(
        !stale_yaml_path.exists(),
        "stale `.yaml` sibling must be removed under --force"
    );
    let updated_lock = AdrLockfile::load_nofollow(&adr_lock).unwrap().unwrap();
    assert!(!updated_lock.entries.contains_key("ADR-STALE-KEY"));
    assert!(updated_lock.entries.contains_key("ADR-PACK-EVOLVER-001"));
    let audit = audit_adr_lockfile_nofollow(&adr_dir, &adr_lock).expect("adr audit");
    assert!(audit.ok, "adr audit mismatches: {:?}", audit.mismatches);
    assert_eq!(audit.verified_count, 1);

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn list_installed_pack_receipts_rejects_misnamed_and_duplicate_pack_ids() {
    let ws = unique_tmp_dir("receipt_stem_bind");
    let receipts_dir = ws.join("_cortex/packs");
    fs::create_dir_all(&receipts_dir).unwrap();

    let mk_receipt = |id: &str| PackInstallReceipt {
        schema_version: RULE_PACK_SCHEMA_VERSION.to_string(),
        pack_id: id.to_string(),
        version: "1.0.0".to_string(),
        source_kind: RULE_PACK_SOURCE_EXTERNAL.to_string(),
        canonical_digest: "0".repeat(64),
        signature_verified: false,
        verified_signer_id: None,
        epistemic_status: "ACTIVE_ENFORCED".to_string(),
        installed_at: "2026-12-07T10:00:00Z".to_string(),
        installed_rules: Vec::new(),
        installed_adrs: Vec::new(),
        installed_critic_packs: Vec::new(),
    };

    // 1. Misnamed receipt `spoof.receipt.json` claiming `pack_id: "other"` MUST fail closed (`Tamper`).
    let spoof_path = receipts_dir.join("spoof.receipt.json");
    fs::write(
        &spoof_path,
        serde_json::to_string_pretty(&mk_receipt("other")).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        list_installed_pack_receipts_nofollow(&ws),
        Err(RulePackError::Tamper(_))
    ));
    fs::remove_file(&spoof_path).unwrap();

    // 2. Invalid `pack_id` inside receipt MUST fail closed (`Tamper`).
    let bad_id_path = receipts_dir.join("bad..id.receipt.json");
    fs::write(
        &bad_id_path,
        serde_json::to_string_pretty(&mk_receipt("bad..id")).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        list_installed_pack_receipts_nofollow(&ws),
        Err(RulePackError::Tamper(_))
    ));
    fs::remove_file(&bad_id_path).unwrap();

    // 3. Case-insensitive duplicate receipts (`Alpha.receipt.json` + `alpha.receipt.json`) MUST fail closed
    //    (duplicate check on case-sensitive filesystems; stem mismatch on case-insensitive APFS).
    fs::write(
        receipts_dir.join("Alpha.receipt.json"),
        serde_json::to_string_pretty(&mk_receipt("Alpha")).unwrap(),
    )
    .unwrap();
    fs::write(
        receipts_dir.join("alpha.receipt.json"),
        serde_json::to_string_pretty(&mk_receipt("alpha")).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        list_installed_pack_receipts_nofollow(&ws),
        Err(RulePackError::Tamper(_))
    ));

    let _ = fs::remove_dir_all(&ws);
}
