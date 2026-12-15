//! Comprehensive acceptance tests for `ADR-0011` (`PolicyControls v1.2`, glob-subsumption ratchet,
//! raw-JSON anti-smuggling, `< 0.2 ms` fast loader, 6-layer precedence, CI/orchestrate/SARIF audit,
//! solo baseline, and `md_sync` embedder `model_id` fix).

#![forbid(unsafe_code)]

use cortex_core::{
    CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID, CiPathClassification, Constitution, DeterministicEmbedder,
    Embedder, GrantTier, MAX_PATH_POLICY_PATTERN_BYTES, MAX_PATH_POLICY_PATTERNS,
    POLICY_LOCK_FILENAME, POLICY_LOCK_LEGACY_SCHEMA_VERSION, POLICY_LOCK_SCHEMA_VERSION,
    POLICY_LOCK_V1_1_SCHEMA_VERSION, PolicyControls, PolicyTemplateKind, RepoPathPolicy,
    UpgradePolicyLockState, build_tier1_sarif_log_with_audit, classify_canonical_path_with_policy,
    classify_raw_rel_segments_with_policy, classify_ws_rel_segments_with_policy,
    compute_policy_lock, compute_policy_lock_with_parent_floor,
    is_ci_protected_tamper_path_with_policy, is_orchestrate_protected_path_with_policy,
    is_protected_ancestor_ws_segments_with_policy, is_protected_rel_segments_with_policy,
    load_verified_repo_path_policy_fast, merge_policy_ratchet, path_policy_glob_matches,
    path_policy_glob_matches_segments, pattern_subsumes, sync_markdown_file_readonly,
    validate_path_policy_pattern, validate_relaxed_default_tier2a_pattern,
    verify_policy_lock_for_upgrade, verify_policy_lock_nofollow, verify_policy_lock_str_canonical,
    write_policy_lock_nofollow,
};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cortex-adr0011-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Serialize)]
struct LegacyControls9<'a> {
    max_fanout_files: usize,
    min_ast_nodes: usize,
    min_normalized_tokens: usize,
    quorum_two_way_door: usize,
    quorum_one_way_door: usize,
    allow_inline_suppressions: bool,
    egress_mode: &'a str,
    rule_severities: &'a BTreeMap<String, String>,
    required_axiom_ids: &'a BTreeSet<String>,
}

impl<'a> From<&'a PolicyControls> for LegacyControls9<'a> {
    fn from(c: &'a PolicyControls) -> Self {
        Self {
            max_fanout_files: c.max_fanout_files,
            min_ast_nodes: c.min_ast_nodes,
            min_normalized_tokens: c.min_normalized_tokens,
            quorum_two_way_door: c.quorum_two_way_door,
            quorum_one_way_door: c.quorum_one_way_door,
            allow_inline_suppressions: c.allow_inline_suppressions,
            egress_mode: &c.egress_mode,
            rule_severities: &c.rule_severities,
            required_axiom_ids: &c.required_axiom_ids,
        }
    }
}

fn build_v1_0_lock_json(
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: Option<String>,
    rules_blake3: BTreeMap<String, String>,
) -> String {
    #[derive(Serialize)]
    struct P<'a> {
        schema_version: &'a str,
        effective_controls: LegacyControls9<'a>,
        hierarchy: &'a [String],
        constitution_blake3: &'a Option<String>,
        rules_blake3: &'a BTreeMap<String, String>,
    }
    let bytes = serde_json::to_vec(&P {
        schema_version: POLICY_LOCK_LEGACY_SCHEMA_VERSION,
        effective_controls: LegacyControls9::from(controls),
        hierarchy,
        constitution_blake3: &constitution_blake3,
        rules_blake3: &rules_blake3,
    })
    .unwrap();
    let lock_blake3 = blake3::hash(&bytes).to_hex().to_string();
    serde_json::json!({
        "schema_version": POLICY_LOCK_LEGACY_SCHEMA_VERSION,
        "effective_controls": LegacyControls9::from(controls),
        "hierarchy": hierarchy,
        "constitution_blake3": constitution_blake3,
        "rules_blake3": rules_blake3,
        "lock_blake3": lock_blake3,
    })
    .to_string()
}

fn build_v1_1_lock_json(
    controls: &PolicyControls,
    hierarchy: &[String],
    constitution_blake3: Option<String>,
    rules_blake3: BTreeMap<String, String>,
    maintainers_blake3: Option<String>,
    packs_blake3: BTreeMap<String, String>,
) -> String {
    #[derive(Serialize)]
    struct P<'a> {
        schema_version: &'a str,
        effective_controls: LegacyControls9<'a>,
        hierarchy: &'a [String],
        constitution_blake3: &'a Option<String>,
        rules_blake3: &'a BTreeMap<String, String>,
        maintainers_blake3: &'a Option<String>,
        packs_blake3: &'a BTreeMap<String, String>,
    }
    let bytes = serde_json::to_vec(&P {
        schema_version: POLICY_LOCK_V1_1_SCHEMA_VERSION,
        effective_controls: LegacyControls9::from(controls),
        hierarchy,
        constitution_blake3: &constitution_blake3,
        rules_blake3: &rules_blake3,
        maintainers_blake3: &maintainers_blake3,
        packs_blake3: &packs_blake3,
    })
    .unwrap();
    let lock_blake3 = blake3::hash(&bytes).to_hex().to_string();
    serde_json::json!({
        "schema_version": POLICY_LOCK_V1_1_SCHEMA_VERSION,
        "effective_controls": LegacyControls9::from(controls),
        "hierarchy": hierarchy,
        "constitution_blake3": constitution_blake3,
        "rules_blake3": rules_blake3,
        "maintainers_blake3": maintainers_blake3,
        "packs_blake3": packs_blake3,
        "lock_blake3": lock_blake3,
    })
    .to_string()
}

fn bset(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

// ============================================================================
// 1. Schema v1.0 / v1.1 / v1.2 Verification, Parity & Anti-Smuggling
// ============================================================================

#[test]
fn v1_0_rejected_at_runtime_and_v1_1_has_byte_identical_blake3_parity() {
    let tmp = TempDirGuard::new("schema_parity");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    let const_raw = Constitution::default_profile().to_yaml_string();
    fs::write(ws.join("_genesis/constitution.yaml"), &const_raw).unwrap();
    let const_hash = Some(blake3::hash(const_raw.as_bytes()).to_hex().to_string());

    let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let hierarchy = vec!["org.yaml".to_string()];

    // v1.0 lockfile: rejected at runtime & fast loader, accepted ONLY by upgrade helper.
    let v10 = build_v1_0_lock_json(&controls, &hierarchy, const_hash.clone(), BTreeMap::new());
    fs::write(ws.join(POLICY_LOCK_FILENAME), &v10).unwrap();

    let err_canon = verify_policy_lock_str_canonical(&v10).unwrap_err();
    assert!(err_canon.contains("legacy schema_version"), "{err_canon}");
    let err_fast = load_verified_repo_path_policy_fast(&ws).unwrap_err();
    assert!(err_fast.contains("legacy schema_version"), "{err_fast}");
    let upg10 = verify_policy_lock_for_upgrade(&ws).unwrap().unwrap();
    assert!(upg10.is_legacy_v1());
    assert!(!upg10.is_v1_2());

    // v1.1 lockfile: byte-identical BLAKE3 parity, accepted everywhere, empty RepoPathPolicy.
    let v11 = build_v1_1_lock_json(
        &controls,
        &hierarchy,
        const_hash,
        BTreeMap::new(),
        None,
        BTreeMap::new(),
    );
    fs::write(ws.join(POLICY_LOCK_FILENAME), &v11).unwrap();

    let parsed_v11 = verify_policy_lock_str_canonical(&v11).expect("v1.1 parity");
    assert_eq!(parsed_v11.schema_version, POLICY_LOCK_V1_1_SCHEMA_VERSION);
    assert!(verify_policy_lock_nofollow(&ws).unwrap().is_some());
    let fast_pol = load_verified_repo_path_policy_fast(&ws).expect("fast v1.1 load");
    assert!(fast_pol.is_empty());
    let upg11 = verify_policy_lock_for_upgrade(&ws).unwrap().unwrap();
    assert!(matches!(upg11, UpgradePolicyLockState::CurrentV1_1(_)));
    assert!(!upg11.is_v1_2());
}

#[test]
fn raw_json_anti_smuggling_rejects_all_five_v12_keys_in_v10_and_v11() {
    let tmp = TempDirGuard::new("anti_smuggle");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();

    let controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let v10 = build_v1_0_lock_json(&controls, &[], None, BTreeMap::new());
    let v11 = build_v1_1_lock_json(&controls, &[], None, BTreeMap::new(), None, BTreeMap::new());

    let smuggled_fields: &[(&str, serde_json::Value)] = &[
        ("protected_paths_tier1", serde_json::json!([])),
        ("protected_paths_tier2a", serde_json::json!(["migrations/**"])),
        ("relaxed_default_tier2a_paths", serde_json::json!([])),
        ("ci_block_custom_tier2a", serde_json::json!(false)),
        ("parent_controls_floor", serde_json::Value::Null),
    ];

    for (key, val) in smuggled_fields {
        // Smuggle inside v1.1 `effective_controls`
        let mut doc11: serde_json::Value = serde_json::from_str(&v11).unwrap();
        doc11["effective_controls"][*key] = val.clone();
        let err = verify_policy_lock_str_canonical(&doc11.to_string()).unwrap_err();
        assert!(
            err.contains("POLICY_TAMPER_DETECTED") && err.contains(key),
            "v1.1 effective_controls smuggle `{key}` must fail: {err}"
        );

        // Smuggle at v1.1 root
        let mut root11: serde_json::Value = serde_json::from_str(&v11).unwrap();
        root11[*key] = val.clone();
        let err_r = verify_policy_lock_str_canonical(&root11.to_string()).unwrap_err();
        assert!(
            err_r.contains("POLICY_TAMPER_DETECTED") && err_r.contains(key),
            "v1.1 root smuggle `{key}` must fail: {err_r}"
        );

        // Smuggle inside v1.0 upgrade path (`effective_controls` + root)
        let mut doc10: serde_json::Value = serde_json::from_str(&v10).unwrap();
        doc10["effective_controls"][*key] = val.clone();
        fs::write(ws.join(POLICY_LOCK_FILENAME), doc10.to_string()).unwrap();
        let err10 = verify_policy_lock_for_upgrade(&ws).unwrap_err();
        assert!(
            err10.contains("POLICY_TAMPER_DETECTED") && err10.contains(key),
            "v1.0 effective_controls smuggle `{key}` must fail: {err10}"
        );

        let mut root10: serde_json::Value = serde_json::from_str(&v10).unwrap();
        root10[*key] = val.clone();
        fs::write(ws.join(POLICY_LOCK_FILENAME), root10.to_string()).unwrap();
        let err10_r = verify_policy_lock_for_upgrade(&ws).unwrap_err();
        assert!(
            err10_r.contains("POLICY_TAMPER_DETECTED") && err10_r.contains(key),
            "v1.0 root smuggle `{key}` must fail: {err10_r}"
        );
    }
}

#[test]
fn v1_2_seals_controls_and_parent_controls_floor_and_fast_loader_skips_tree_walk() {
    let tmp = TempDirGuard::new("v12_seal_fast");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::write(
        ws.join("_genesis/constitution.yaml"),
        Constitution::default_profile().to_yaml_string(),
    )
    .unwrap();

    // Absent lockfile -> empty policy.
    assert!(load_verified_repo_path_policy_fast(&ws).unwrap().is_empty());

    let mut parent_floor = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    parent_floor.protected_paths_tier1 = bset(&["infra/prod/**"]);

    let mut controls = parent_floor.clone();
    controls.protected_paths_tier2a = bset(&["migrations/**"]);
    controls.ci_block_custom_tier2a = true;

    let lock_no_floor = compute_policy_lock(&ws, &controls, &[]).expect("compute v1.2 lock without floor");
    assert_eq!(lock_no_floor.schema_version, POLICY_LOCK_SCHEMA_VERSION);
    assert!(lock_no_floor.parent_controls_floor.is_none());

    let lock = compute_policy_lock_with_parent_floor(
        &ws,
        &controls,
        &["org-policy.yaml".to_string()],
        Some(&parent_floor),
    )
    .expect("compute v1.3 lock");
    assert_eq!(lock.schema_version, POLICY_LOCK_SCHEMA_VERSION);
    assert_eq!(lock.schema_version, "1.3");
    assert_eq!(lock.parent_controls_floor.as_ref(), Some(&parent_floor));

    write_policy_lock_nofollow(&ws, &lock).unwrap();
    let upg = verify_policy_lock_for_upgrade(&ws).unwrap().unwrap();
    assert!(matches!(upg, UpgradePolicyLockState::CurrentV1_1(_)));
    assert!(upg.is_v1_2());
    assert!(upg.is_v1_3());

    // Tampering `parent_controls_floor` or any v1.2 field triggers BLAKE3 mismatch.
    let raw = fs::read_to_string(ws.join(POLICY_LOCK_FILENAME)).unwrap();
    let mut tampered: serde_json::Value = serde_json::from_str(&raw).unwrap();
    tampered["parent_controls_floor"]["protected_paths_tier1"] = serde_json::json!([]);
    assert!(
        verify_policy_lock_str_canonical(&tampered.to_string())
            .unwrap_err()
            .contains("BLAKE3 mismatch")
    );

    let mut tampered_flag: serde_json::Value = serde_json::from_str(&raw).unwrap();
    tampered_flag["effective_controls"]["ci_block_custom_tier2a"] = serde_json::json!(false);
    assert!(
        verify_policy_lock_str_canonical(&tampered_flag.to_string())
            .unwrap_err()
            .contains("BLAKE3 mismatch")
    );

    // Proof that `load_verified_repo_path_policy_fast` skips walking `_genesis/`:
    // drift `_genesis/constitution.yaml` -> full verify fails, fast loader still verifies canonical lock!
    fs::write(ws.join("_genesis/constitution.yaml"), "drifted: true\n").unwrap();
    assert!(
        verify_policy_lock_nofollow(&ws)
            .unwrap_err()
            .contains("constitution.yaml")
    );
    let t0 = Instant::now();
    let fast = load_verified_repo_path_policy_fast(&ws).expect("fast loader skips tree walk");
    let elapsed_ms = t0.elapsed().as_millis();
    assert!(elapsed_ms < 50, "fast loader took unexpectedly long: {elapsed_ms}ms");
    assert!(fast.matches_custom_tier1(&["infra", "prod", "main.tf"]));
    assert!(fast.matches_custom_tier2a(&["migrations", "001.sql"]));
    assert!(fast.ci_block_custom_tier2a());

    // Symlinked `policy.lock.json` fails closed in fast loader.
    let ws_sym = tmp.path().join("ws_sym");
    fs::create_dir_all(&ws_sym).unwrap();
    let outside = tmp.path().join("outside.lock.json");
    fs::write(&outside, &raw).unwrap();
    symlink(&outside, ws_sym.join(POLICY_LOCK_FILENAME)).unwrap();
    let err_sym = load_verified_repo_path_policy_fast(&ws_sym).unwrap_err();
    assert!(err_sym.contains("POLICY_TAMPER_DETECTED"), "{err_sym}");
}

// ============================================================================
// 2. Glob Validation, Normalization, ReDoS & Subsumption Ratchet
// ============================================================================

#[test]
fn glob_validation_bounds_nfc_ci_redos_and_adversarial_rejections() {
    // Valid globs including Latin/Turkish NFC
    for ok in [
        "migrations/**",
        "infra/prod/**",
        "**/Dockerfile*",
        "src/café/**",
        "src/cafe\u{0301}/**",
        "rapor/çağrı/*.sql",
    ] {
        assert!(validate_path_policy_pattern(ok).is_ok(), "should accept `{ok}`");
    }

    // Forbidden globs
    for bad in [
        "",
        " migrations/**",
        "migrations/** ",
        "/etc/passwd",
        "migrations/",
        "./migrations/**",
        "a//b",
        "a\\b",
        "C:/secret",
        "../secret",
        "a/./b",
        "a/b.",
        "a/%2e%2e/b",
        "a%2fb",
        "a%5cb",
        "a%00b",
        "a?b",
        "a[0-9]b",
        "{a,b}",
        "foo**bar",
        "*",
        "**",
        "**/*",
        "*/**",
        "*/*",
        "*/**/*",
        "foo\u{202E}bar",
        "foo\x1b[31mbar",
        "f\u{043E}o/bar", // Cyrillic 'о' mixed with ASCII
        "foo／bar",       // Fullwidth slash
    ] {
        assert!(
            validate_path_policy_pattern(bad).is_err(),
            "must reject invalid pattern `{bad}`"
        );
    }

    // Byte cap: 256 allowed, 257 rejected.
    let ok256 = "a".repeat(MAX_PATH_POLICY_PATTERN_BYTES);
    let bad257 = "a".repeat(MAX_PATH_POLICY_PATTERN_BYTES + 1);
    assert!(validate_path_policy_pattern(&ok256).is_ok());
    assert!(validate_path_policy_pattern(&bad257).is_err());

    // Pattern count cap: 128 allowed, 129 rejected.
    let mut c128 = PolicyControls::default();
    for i in 0..MAX_PATH_POLICY_PATTERNS {
        c128.protected_paths_tier2a.insert(format!("dir_{i}/**"));
    }
    assert!(RepoPathPolicy::from_controls(&c128).is_ok());
    c128.protected_paths_tier2a.insert("dir_overflow/**".to_string());
    assert!(RepoPathPolicy::from_controls(&c128).is_err());

    // Relaxed workflow validation: strictly `.github/workflows/<subpath>`, never `cortex-ci.yml` or Tier-1.
    assert!(validate_relaxed_default_tier2a_pattern(".github/workflows/dev-*.yml").is_ok());
    assert!(validate_relaxed_default_tier2a_pattern(".github/workflows/**").is_ok());
    for bad_relax in [
        "src/**",
        ".github/workflows",
        ".github/workflows/cortex-ci.yml",
        ".github/workflows/CORTEX-CI.YML",
        ".github/workflows/.git/foo.yml",
        ".github/workflows/AGENTS.md",
    ] {
        assert!(
            validate_relaxed_default_tier2a_pattern(bad_relax).is_err(),
            "must reject relaxed pattern `{bad_relax}`"
        );
    }

    // NFC + ASCII-CI + `dir/**` matches both `dir` and `dir/a/b`.
    assert!(path_policy_glob_matches("src/café/**", "SRC/cafe\u{0301}/index.ts"));
    assert!(path_policy_glob_matches("rapor/çağrı/*.sql", "RAPOR/c\u{0327}ag\u{0306}rı/q1.SQL"));
    assert!(path_policy_glob_matches_segments("migrations/**", &["migrations"]));
    assert!(path_policy_glob_matches_segments("migrations/**", &["MIGRATIONS", "001.sql"]));

    // Adversarial ReDoS pattern finishes fast via iterative DP.
    let t0 = Instant::now();
    assert!(!path_policy_glob_matches(
        "a/**/**/**/**/**/**/**/**/b",
        "a/x/x/x/x/x/x/x/x/x/x/x/x/x/x/x/c"
    ));
    assert!(t0.elapsed().as_millis() < 20);
}

#[test]
fn pattern_subsumes_and_merge_policy_ratchet_enforce_monotonicity() {
    // Reflexive + sound subsumption
    for p in ["infra/**", "infra/prod/**", "**/Dockerfile*", "a*b*c/*.sql"] {
        assert!(pattern_subsumes(p, p), "reflexive failed for `{p}`");
    }
    assert!(pattern_subsumes("infra/**", "infra/prod/**"));
    assert!(pattern_subsumes("infra/**", "infra/prod/main.tf"));
    assert!(pattern_subsumes("infra/**", "infra"));
    assert!(pattern_subsumes("a*c", "a*b*c"));
    assert!(!pattern_subsumes("infra/prod/**", "infra/**"));
    assert!(!pattern_subsumes("*.tf", "infra/main.tf"));
    assert!(!pattern_subsumes("a*c", "a*d"));

    // Reflexive ratchet merge
    let mut parent = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    parent.protected_paths_tier1 = bset(&["infra/prod/**"]);
    parent.protected_paths_tier2a = bset(&["migrations/**", "billing/prod/**"]);
    parent.relaxed_default_tier2a_paths = bset(&[".github/workflows/**"]);
    parent.ci_block_custom_tier2a = false;
    assert_eq!(merge_policy_ratchet(&parent, &parent).unwrap(), parent);

    // Child tightens: broadens t1, promotes billing/prod/** into t1 (`billing/**`), narrows relaxation, enables ci_block.
    let mut tighter = parent.clone();
    tighter.protected_paths_tier1 = bset(&["infra/**", "billing/**"]);
    tighter.protected_paths_tier2a = bset(&["migrations/**", "billing/prod/**"]);
    tighter.relaxed_default_tier2a_paths = bset(&[".github/workflows/dev-*.yml"]);
    tighter.ci_block_custom_tier2a = true;
    let merged = merge_policy_ratchet(&parent, &tighter).expect("tightening merge succeeds");
    assert!(merged.protected_paths_tier1.contains("infra/**"));
    assert!(merged.protected_paths_tier1.contains("billing/**"));
    // Redundant `billing/prod/**` subsumed by `billing/**` in Tier-1 is stripped from Tier-2A.
    assert!(!merged.protected_paths_tier2a.contains("billing/prod/**"));
    assert!(merged.protected_paths_tier2a.contains("migrations/**"));
    assert_eq!(merged.relaxed_default_tier2a_paths, bset(&[".github/workflows/dev-*.yml"]));
    assert!(merged.ci_block_custom_tier2a);

    // Child loosening Tier-1 fails.
    let mut loose_t1 = parent.clone();
    loose_t1.protected_paths_tier1 = bset(&["infra/prod/us-east/**"]);
    assert!(merge_policy_ratchet(&parent, &loose_t1).is_err());

    // Child dropping Tier-2A without Tier-1 coverage fails.
    let mut loose_t2a = parent.clone();
    loose_t2a.protected_paths_tier2a = bset(&["migrations/**"]);
    assert!(merge_policy_ratchet(&parent, &loose_t2a).is_err());

    // Child widening relaxed workflows or introducing relaxation when parent has none fails.
    let mut no_relax_parent = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    let mut add_relax_child = no_relax_parent.clone();
    add_relax_child.relaxed_default_tier2a_paths = bset(&[".github/workflows/dev.yml"]);
    assert!(merge_policy_ratchet(&no_relax_parent, &add_relax_child).is_err());

    no_relax_parent.relaxed_default_tier2a_paths = bset(&[".github/workflows/dev-*.yml"]);
    let mut wider_relax = no_relax_parent.clone();
    wider_relax.relaxed_default_tier2a_paths = bset(&[".github/workflows/**"]);
    assert!(merge_policy_ratchet(&no_relax_parent, &wider_relax).is_err());

    // Child flipping `ci_block_custom_tier2a` from true -> false fails.
    let mut block_parent = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    block_parent.ci_block_custom_tier2a = true;
    let unblock_child = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    assert!(merge_policy_ratchet(&block_parent, &unblock_child).is_err());
}

// ============================================================================
// 3. Multi-Group `strictest_union`, 6-Layer Precedence & Stage-1 Shell Helpers
// ============================================================================

#[test]
fn strictest_union_intersects_relaxation_groups_and_preserves_empty_floor() {
    let empty = RepoPathPolicy::empty();
    let c_wt = PolicyControls {
        relaxed_default_tier2a_paths: bset(&[".github/workflows/dev.yml"]),
        ..Default::default()
    };
    let wt_pol = RepoPathPolicy::from_controls(&c_wt).unwrap();

    // HEAD has no relaxations + worktree relaxes `dev.yml` => NOT relaxed!
    let union_empty = empty.strictest_union(&wt_pol);
    assert!(!union_empty.is_relaxed_default_workflow(&[".github", "workflows", "dev.yml"]));
    assert!(!wt_pol.strictest_union(&empty).is_relaxed_default_workflow(&[".github", "workflows", "dev.yml"]));

    // Dual-group exact logical AND: `dev-*.yml` ∩ `*-ci.yml` relaxes ONLY `dev-ci.yml`.
    let c_head = PolicyControls {
        protected_paths_tier1: bset(&["infra/prod/**"]),
        relaxed_default_tier2a_paths: bset(&[".github/workflows/dev-*.yml"]),
        ..Default::default()
    };
    let c_work = PolicyControls {
        protected_paths_tier2a: bset(&["migrations/**"]),
        relaxed_default_tier2a_paths: bset(&[".github/workflows/*-ci.yml"]),
        ci_block_custom_tier2a: true,
        ..Default::default()
    };

    let combined = RepoPathPolicy::from_controls(&c_head)
        .unwrap()
        .strictest_union(&RepoPathPolicy::from_controls(&c_work).unwrap());
    assert!(combined.is_relaxed_default_workflow(&[".github", "workflows", "dev-ci.yml"]));
    assert!(!combined.is_relaxed_default_workflow(&[".github", "workflows", "dev-deploy.yml"]));
    assert!(!combined.is_relaxed_default_workflow(&[".github", "workflows", "prod-ci.yml"]));
    assert!(!combined.is_relaxed_default_workflow(&[".github", "workflows", "cortex-ci.yml"]));
    assert!(combined.matches_custom_tier1(&["infra", "prod", "x.tf"]));
    assert!(combined.matches_custom_tier2a(&["migrations", "001.sql"]));
    assert!(combined.ci_block_custom_tier2a());
}

#[test]
fn six_layer_precedence_ancestor_guard_and_stage1_shell_helpers() {
    let c = PolicyControls {
        protected_paths_tier1: bset(&["infra/prod/**", "**/Dockerfile*"]),
        protected_paths_tier2a: bset(&["migrations/**", "infra/prod/override.tf"]),
        relaxed_default_tier2a_paths: bset(&[".github/workflows/**"]),
        ..Default::default()
    };
    let pol = RepoPathPolicy::from_controls(&c).unwrap();

    // Layer 1 built-in Tier-1 NEVER relaxed (even with `.github/workflows/**` relaxation).
    assert_eq!(
        classify_ws_rel_segments_with_policy(&[".github", "workflows", "cortex-ci.yml"], &pol),
        GrantTier::Tier1CortexInvariant
    );
    assert_eq!(
        classify_ws_rel_segments_with_policy(&["policy.lock.json"], &pol),
        GrantTier::Tier1CortexInvariant
    );

    // Layer 2 Tier-0 managed beats Custom Tier-1/2A in canonical + raw classifiers.
    let managed = vec!["infra/prod/managed.yaml".to_string()];
    assert_eq!(
        classify_raw_rel_segments_with_policy("infra/prod/managed.yaml", &managed, &pol),
        GrantTier::Tier0ManagedTemplate
    );
    assert_eq!(
        classify_canonical_path_with_policy(
            "/ws/infra/prod/managed.yaml",
            "/ws",
            &["/Users/dev".to_string()],
            &["/Users/dev/.cortex".to_string()],
            &managed,
            &pol,
        ),
        GrantTier::Tier0ManagedTemplate
    );

    // Layer 3 built-in Tier-2B beats Custom Tier-1/2A.
    assert_eq!(
        classify_ws_rel_segments_with_policy(&["infra", "prod", ".env.production"], &pol),
        GrantTier::Tier2SensitiveBreakGlass
    );
    assert_eq!(
        classify_canonical_path_with_policy(
            "/ws/migrations/.env.secret",
            "/ws",
            &[],
            &[],
            &[],
            &pol,
        ),
        GrantTier::Tier2SensitiveBreakGlass
    );

    // Layer 4 Custom Tier-1 beats Layer 5 Custom Tier-2A.
    assert_eq!(
        classify_ws_rel_segments_with_policy(&["infra", "prod", "override.tf"], &pol),
        GrantTier::Tier1CortexInvariant
    );

    // Layer 5 Custom Tier-2A covers both `migrations` root and nested files.
    assert_eq!(
        classify_ws_rel_segments_with_policy(&["migrations"], &pol),
        GrantTier::Tier2Grantable
    );
    assert_eq!(
        classify_ws_rel_segments_with_policy(&["migrations", "001.sql"], &pol),
        GrantTier::Tier2Grantable
    );

    // Layer 6 Default Tier-2A relaxed workflow becomes NormalWorkspace.
    assert_eq!(
        classify_ws_rel_segments_with_policy(&[".github", "workflows", "ci.yml"], &pol),
        GrantTier::NormalWorkspace
    );
    assert_eq!(
        classify_canonical_path_with_policy(
            "/ws/.github/workflows/ci.yml",
            "/ws",
            &[],
            &[],
            &[],
            &pol,
        ),
        GrantTier::NormalWorkspace
    );

    // Protected-Ancestor Guard: `infra` is strict proper ancestor of `infra/prod/**` -> true;
    // `migrations` is the root of `migrations/**` -> false (stays Tier-2A grantable);
    // `.github` is ALWAYS protected ancestor -> true!
    assert!(is_protected_ancestor_ws_segments_with_policy(&["infra"], None, &pol));
    assert!(!is_protected_ancestor_ws_segments_with_policy(&["migrations"], None, &pol));
    assert!(is_protected_ancestor_ws_segments_with_policy(&[".github"], None, &pol));

    // Stage-1 shell helpers
    assert!(pol.matches_single_segment_or_custom_root("Dockerfile.prod"));
    assert!(pol.matches_single_segment_or_custom_root("infra"));
    assert!(pol.matches_single_segment_or_custom_root("migrations"));
    assert!(!pol.matches_single_segment_or_custom_root("src"));

    assert!(pol.glob_matches_custom_target(&["inf*", "prod", "*.tf"], ""));
    assert!(pol.glob_matches_custom_target(&["in?ra", "[p]rod", "main.tf"], ""));
    assert!(pol.glob_matches_custom_target(&["inf*"], ""));
    // `src/*.rs` CAN match `src/Dockerfile.rs` (overlaps `**/Dockerfile*`), while `src/lib*.rs` cannot!
    assert!(pol.glob_matches_custom_target(&["src", "*.rs"], ""));
    assert!(!pol.glob_matches_custom_target(&["src", "lib*.rs"], ""));
    assert!(!pol.glob_matches_custom_target(&["src", "main.rs"], ""));
}

// ============================================================================
// 4. CI / Orchestrate / SARIF Audit, Solo Baseline, Templates & `md_sync` Fix
// ============================================================================

#[test]
fn ci_orchestrate_and_sarif_enforce_unrelaxed_workflow_precedence_and_audit_notes() {
    let mut c = PolicyControls {
        protected_paths_tier1: bset(&["infra/prod/**"]),
        protected_paths_tier2a: bset(&["migrations/**", ".github/workflows/deploy.yml"]),
        relaxed_default_tier2a_paths: bset(&[".github/workflows/dev-*.yml"]),
        ci_block_custom_tier2a: false,
        ..Default::default()
    };
    let pol_audit = RepoPathPolicy::from_controls(&c).unwrap();

    // Unrelaxed workflow also listed in `protected_paths_tier2a` MUST remain HardTamper!
    assert_eq!(
        is_ci_protected_tamper_path_with_policy(".github/workflows/deploy.yml", &pol_audit),
        CiPathClassification::HardTamper
    );
    // Relaxed workflow is Allowed in CI, yet STILL blocked in `orchestrate`!
    assert_eq!(
        is_ci_protected_tamper_path_with_policy(".github/workflows/dev-lint.yml", &pol_audit),
        CiPathClassification::Allowed
    );
    assert!(is_orchestrate_protected_path_with_policy(
        ".github/workflows/dev-lint.yml",
        &pol_audit
    ));
    // Custom Tier-1 -> HardTamper in CI and blocked in orchestrate.
    assert_eq!(
        is_ci_protected_tamper_path_with_policy("infra/prod/main.tf", &pol_audit),
        CiPathClassification::HardTamper
    );
    assert!(is_orchestrate_protected_path_with_policy("infra/prod/main.tf", &pol_audit));
    assert!(is_protected_rel_segments_with_policy(&["infra", "prod", "main.tf"], &pol_audit));

    // Custom Tier-2A -> CustomTier2aAudit when `ci_block_custom_tier2a == false`,
    // HardTamper when `true`, and ALWAYS blocked in `orchestrate`.
    assert_eq!(
        is_ci_protected_tamper_path_with_policy("migrations/001.sql", &pol_audit),
        CiPathClassification::CustomTier2aAudit
    );
    assert!(is_orchestrate_protected_path_with_policy("migrations/001.sql", &pol_audit));

    c.ci_block_custom_tier2a = true;
    let pol_block = RepoPathPolicy::from_controls(&c).unwrap();
    assert_eq!(
        is_ci_protected_tamper_path_with_policy("migrations/001.sql", &pol_block),
        CiPathClassification::HardTamper
    );

    // SARIF audit builder emits `CORTEX-CUSTOM-TIER2A-AUDIT` at `level = "note"`.
    let sarif = build_tier1_sarif_log_with_audit(
        "cortex-ci-check",
        &[],
        &[],
        &["./migrations/001.sql".to_string()],
    );
    assert_eq!(sarif.runs.len(), 1);
    assert_eq!(sarif.runs[0].results.len(), 1);
    let res = &sarif.runs[0].results[0];
    assert_eq!(res.rule_id, CUSTOM_TIER2A_AUDIT_SARIF_RULE_ID);
    assert_eq!(res.level, "note");
    assert_eq!(
        res.locations[0].physical_location.artifact_location.uri,
        "migrations/001.sql"
    );
    assert_eq!(res.locations[0].physical_location.region.start_line, 1);
    assert_eq!(res.locations[0].physical_location.region.start_column, None);
    assert_eq!(res.locations[0].physical_location.region.end_column, None);
    assert!(
        !res.partial_fingerprints
            .contains_key("primaryLocationLineHash"),
        "CORTEX-OS must not emit GitHub's reserved primaryLocationLineHash key"
    );
    assert!(
        res.partial_fingerprints
            .contains_key(cortex_core::CORTEX_SARIF_FINGERPRINT_KEY)
    );
    assert!(
        sarif.runs[0].tool.driver.rules[0]
            .help
            .as_ref()
            .and_then(|h| h.markdown.as_deref())
            .is_some_and(|m| !m.is_empty()),
        "custom Tier-2A audit rule descriptor must include Markdown help"
    );
}

#[test]
fn solo_baseline_template_defaults_and_md_sync_embedder_model_id() {
    let strict = PolicyControls::from_template(PolicyTemplateKind::Strict);
    assert!(strict.protected_paths_tier2a.contains("scripts/**"));
    assert!(strict.protected_paths_tier1.is_empty());
    assert!(!strict.ci_block_custom_tier2a);

    let balanced = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    assert!(balanced.protected_paths_tier1.is_empty());
    assert!(balanced.protected_paths_tier2a.is_empty());
    let startup = PolicyControls::from_template(PolicyTemplateKind::Startup);
    assert!(startup.protected_paths_tier1.is_empty());
    assert!(startup.protected_paths_tier2a.is_empty());

    let axioms = bset(&["AX-001", "AX-002"]);
    let solo_no_const = PolicyControls::minimal_solo_baseline(false, axioms.clone(), 0);
    assert!(solo_no_const.required_axiom_ids.is_empty());
    assert!(solo_no_const.rule_severities.is_empty());
    assert!(!solo_no_const.allow_inline_suppressions);
    assert_eq!(solo_no_const.egress_mode, "cloud_llm");
    assert_eq!(solo_no_const.quorum_one_way_door, 1);

    let solo_with_const = PolicyControls::minimal_solo_baseline(true, axioms.clone(), 2);
    assert_eq!(solo_with_const.required_axiom_ids, axioms);
    assert_eq!(solo_with_const.quorum_one_way_door, 2);

    // `md_sync.rs` stamps `embedder.model_id()` instead of hardcoded `active_quant_profile_id()`.
    let tmp = TempDirGuard::new("md_sync_model_id");
    let adr_dir = tmp.path().join("docs/adr");
    fs::create_dir_all(&adr_dir).unwrap();
    let adr_file = adr_dir.join("ADR-9999-embedder-model-id.md");
    fs::write(
        &adr_file,
        "---\nuid: ADR-9999\ntitle: Embedder Model ID Test\nstatus: PROVISIONAL\nreversibility: two_way_door\nsensitivity: public\n---\n\nBody text for deterministic embedder check.\n",
    )
    .unwrap();

    let engine = cortex_core::CortexEngine::open_in_memory().unwrap();
    let embedder = DeterministicEmbedder::default();
    let constitution = Constitution::default_profile();
    let synced = sync_markdown_file_readonly(
        &adr_file,
        "default",
        &constitution,
        engine.cortex_pool(),
        engine.rcu(),
        &embedder,
        "2026-12-01T12:00:00Z",
    )
    .expect("sync markdown file");
    assert_eq!(synced.node.model_id, embedder.model_id());
}
