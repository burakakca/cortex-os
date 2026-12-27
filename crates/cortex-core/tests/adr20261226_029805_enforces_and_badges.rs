//! Comprehensive tests for `ADR-20261226-029805`: bidirectional rule-side `enforces:`,
//! unified severity resolution + `policy.lock.json` tightening, fail-closed `H12`/`H8` rule
//! visibility, and `adr health` enforcement badges + link diagnostics.

use cortex_core::adr_health::{
    AdrHealthConfig, CODE_ADR_VERIFIED_BY_MISMATCH, CODE_RULE_DANGLING_ADR_LINK,
    CODE_RULE_ENFORCES_PROVISIONAL_ADR, CODE_RULE_ENFORCES_RETIRED_ADR,
    DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS, DEFAULT_MAX_GIT_LOG_COMMITS,
    evaluate_adr_health,
};
use cortex_core::ast_synthesis::{
    BlindAdversarialTestSuite, ProducerRuleDraft, load_ast_rules_from_yaml_str,
    verify_blind_dual_agent_synthesis,
};
use cortex_core::db::insert_node_attested;
use cortex_core::policy_ratchet::{
    PolicyControls, compute_policy_lock, write_policy_lock_nofollow,
};
use cortex_core::rule_packs::{
    PackAstFixture, PackAstRule, RulePackManifest, verify_rule_pack_with_policy,
};
use cortex_core::scip_assertion::load_scip_assertions_from_yaml_str;
use cortex_core::yaml_rule_severity::{
    INVALID_YAML_RULE_SEVERITY, RuleEnforcementTier, classify_rule_enforcement_tier,
    effective_rule_severity_with_lock, parse_rule_enforces_field, rule_enforcement_severity_rank,
    scan_workspace_rule_inventory_nofollow_current_euid,
};
use cortex_core::{
    ApprovalAttestation, CortexEngine, EpistemicStatus, NewNode, NodeType, PolicyTemplateKind,
    Reversibility, Sensitivity, StageStatus, adr_frontmatter_signing_digest,
    build_constitution_from_template, parse_markdown_adr,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);
static COUNTER: AtomicU64 = AtomicU64::new(0);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx_enforces_test_{prefix}_{}_{}",
            std::process::id(),
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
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

fn build_stamped_solo_adr(extra_fm: &str, body: &str) -> String {
    let trimmed = body.trim_start_matches(['\r', '\n']);
    let stamp = blake3::hash(trimmed.as_bytes()).to_hex().to_string();
    let draft = format!(
        "---\n{extra_fm}\nepistemic_status: HUMAN_VERIFIED\nvalid_from: 2026-12-26\nstamped_blake3: {stamp}\n---\n\n{trimmed}"
    );
    let parsed = parse_markdown_adr(&draft).expect("parse draft");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp);
    format!(
        "---\n{extra_fm}\nepistemic_status: HUMAN_VERIFIED\nvalid_from: 2026-12-26\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\n---\n\n{trimmed}"
    )
}

#[test]
fn enforces_parser_severity_ranker_and_all_core_rule_parsers() {
    // 1. `enforces:` parsing: omitted, null, single string, sequence, `[]`, invalid, >32 cap.
    let parse_map = |raw: &str| {
        serde_yaml::from_str::<serde_yaml::Value>(raw)
            .unwrap()
            .as_mapping()
            .unwrap()
            .clone()
    };
    assert_eq!(parse_rule_enforces_field(&parse_map("id: R1\n"), "t").unwrap(), None);
    assert_eq!(
        parse_rule_enforces_field(&parse_map("id: R1\nenforces: null\n"), "t").unwrap(),
        None
    );
    assert_eq!(
        parse_rule_enforces_field(&parse_map("id: R1\nenforces: ADR-0003\n"), "t").unwrap(),
        Some(vec!["ADR-0003".to_string()])
    );
    assert_eq!(
        parse_rule_enforces_field(&parse_map("id: R1\nenforces: []\n"), "t").unwrap(),
        Some(Vec::new())
    );
    assert_eq!(
        parse_rule_enforces_field(
            &parse_map("id: R1\nenforces:\n  - ADR-0010\n  - ADR-0003\n  - ADR-0010\n"),
            "t"
        )
        .unwrap(),
        Some(vec!["ADR-0003".to_string(), "ADR-0010".to_string()])
    );
    assert!(parse_rule_enforces_field(&parse_map("id: R1\nenforces: adr-0003\n"), "t").is_err());
    assert!(parse_rule_enforces_field(&parse_map("id: R1\nenforces: [123]\n"), "t").is_err());
    assert!(parse_rule_enforces_field(&parse_map("id: R1\nenforces: 42\n"), "t").is_err());
    let over_cap: String = (0..33).map(|i| format!("  - ADR-{i:04}\n")).collect();
    assert!(
        parse_rule_enforces_field(&parse_map(&format!("id: R1\nenforces:\n{over_cap}")), "t")
            .is_err()
    );

    // 2. Severity ranking & tightening-only lockfile overrides (never promotes unranked/invalid).
    assert_eq!(rule_enforcement_severity_rank("critical"), Some(3));
    assert_eq!(rule_enforcement_severity_rank("high"), Some(3));
    assert_eq!(rule_enforcement_severity_rank("deny"), Some(3));
    assert_eq!(rule_enforcement_severity_rank("block"), Some(3));
    assert_eq!(rule_enforcement_severity_rank("error"), Some(3));
    assert_eq!(rule_enforcement_severity_rank("warning"), Some(2));
    assert_eq!(rule_enforcement_severity_rank("hint"), Some(1));
    assert_eq!(rule_enforcement_severity_rank("off"), Some(0));
    assert_eq!(rule_enforcement_severity_rank("bogus"), None);
    assert_eq!(classify_rule_enforcement_tier("critical"), RuleEnforcementTier::Blocking);
    assert_eq!(classify_rule_enforcement_tier("hint"), RuleEnforcementTier::Advisory);
    assert_eq!(classify_rule_enforcement_tier("off"), RuleEnforcementTier::Off);
    assert_eq!(classify_rule_enforcement_tier("bogus"), RuleEnforcementTier::Off);

    let tmp = TempDir::new("sev-lock");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("sev-lock"));
    c.write_to_workspace_nofollow(&ws).unwrap();
    let controls = PolicyControls {
        rule_severities: BTreeMap::from([
            ("R-UP".to_string(), "error".to_string()),
            ("R-KEEP".to_string(), "warning".to_string()),
            ("R-BAD".to_string(), "error".to_string()),
        ]),
        ..PolicyControls::default()
    };
    let lock = compute_policy_lock(&ws, &controls, &["repo:test".to_string()]).unwrap();
    assert_eq!(effective_rule_severity_with_lock("warning", "R-UP", Some(&lock)), "error");
    assert_eq!(effective_rule_severity_with_lock("critical", "R-KEEP", Some(&lock)), "critical");
    assert_eq!(
        effective_rule_severity_with_lock("bogus", "R-BAD", Some(&lock)),
        INVALID_YAML_RULE_SEVERITY,
        "malformed YAML severity must never be promoted by policy.lock.json"
    );
}

#[test]
fn core_ast_scip_blind_gate_and_pack_parsers_enforce_enforces_schema() {
    // 3. `ast_synthesis`: wrapper inheritance, child override, child `[]` clear, TSX clone, off-rule invalid `enforces:` rejected.
    let wrapper_yaml = r#"
id: WRAPPER
sensitivity: public
epistemic_status: HUMAN_VERIFIED
enforces:
  - ADR-0003
rules:
  - id: R-INHERIT
    language: TypeScript
    severity: error
    message: inherit
    rule:
      pattern: forbidden($X)
  - id: R-OVERRIDE
    language: Rust
    severity: null
    enforces: ADR-0006
    message: override
    rule:
      pattern: bad_fn()
  - id: R-CLEAR
    language: Rust
    severity: warning
    enforces: []
    message: clear
    rule:
      pattern: clear_fn()
"#;
    let ast_rules = load_ast_rules_from_yaml_str(wrapper_yaml, "wrapper.yml").unwrap();
    assert_eq!(ast_rules.len(), 3);
    assert_eq!(ast_rules[0].enforces, vec!["ADR-0003"]);
    assert_eq!(ast_rules[1].enforces, vec!["ADR-0006"]);
    assert!(ast_rules[2].enforces.is_empty());

    let off_invalid = "id: R-OFF-BAD\nlanguage: Rust\nseverity: off\nenforces: [bad-uid]\nrule:\n  pattern: foo()\n";
    assert!(
        load_ast_rules_from_yaml_str(off_invalid, "off.yml").is_err(),
        "invalid enforces: must fail closed even on severity: off rules"
    );
    let empty_wrapper_bad = "enforces: [lowercase_bad]\nrules: []\n";
    assert!(load_ast_rules_from_yaml_str(empty_wrapper_bad, "empty.yml").is_err());
    let scalar_rules_bad = "id: BAD-WRAP\nlanguage: Rust\nrules: \"not-a-seq\"\nrule:\n  pattern: bad()\n";
    assert!(
        load_ast_rules_from_yaml_str(scalar_rules_bad, "scalar_rules.yml").is_err(),
        "non-sequence non-null `rules:` must fail closed"
    );

    // 4. `scip_assertion`: single-string, null, sequence, wrapper inheritance.
    let scip_yaml = r#"
enforces: ADR-0014
rules:
  - id: SCIP-INHERIT
    type: scip_path_assertion
    entrypoints:
      - file_glob: "src/api/**"
    must_reach_any:
      - symbol_glob: "*::auth(*)"
  - id: SCIP-SINGLE
    type: scip_path_assertion
    enforces: ADR-0016
    entrypoints:
      - file_glob: "src/hooks/**"
    must_not_reach:
      - symbol_glob: "*::open_db(*)"
"#;
    let scip_rules = load_scip_assertions_from_yaml_str(scip_yaml, "scip.yml").unwrap();
    assert_eq!(scip_rules.len(), 2);
    assert_eq!(scip_rules[0].enforces, vec!["ADR-0014"]);
    assert_eq!(scip_rules[0].severity, "block");
    assert_eq!(scip_rules[1].enforces, vec!["ADR-0016"]);
    let scip_bad = "id: SCIP-BAD\ntype: scip_path_assertion\nenforces: [bad]\nentrypoints:\n  - file_glob: 'src/**'\n";
    assert!(load_scip_assertions_from_yaml_str(scip_bad, "scip_bad.yml").is_err());
    let scip_scalar_rules = "id: SCIP-SCALAR\ntype: scip_path_assertion\nrules: 42\n";
    assert!(load_scip_assertions_from_yaml_str(scip_scalar_rules, "scip_scalar.yml").is_err());

    // 5. `ast_synthesis_blind_gate`: accepts valid `enforces:` + TSX clone (including leading empty
    // YAML document separator `---`), rejects invalid `enforces:`.
    let suite = BlindAdversarialTestSuite {
        blind_tester_agent_id: "tester-b".into(),
        observed_description: Some("Disallow raw calls to dangerousSink".into()),
        must_catch: vec![
            "dangerousSink(a);".into(),
            "function f() { return dangerousSink(1, 2); }".into(),
            "const x = () => { if (ok) { dangerousSink(obj.prop, [1, 2]); } };".into(),
        ],
        must_pass: vec!["safeSink(a);".into()],
    };
    let good_draft = ProducerRuleDraft {
        producer_agent_id: "producer-a".into(),
        blind_rule_description: "Disallow raw calls to dangerousSink".into(),
        rule_yaml: "id: no-dangerous-sink\nlanguage: TypeScript\nseverity: null\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\nenforces: ADR-0010\nmessage: forbidden\nrule:\n  pattern: dangerousSink($$$A)\n".into(),
    };
    let good_rep = verify_blind_dual_agent_synthesis(&good_draft, &suite, &[]);
    assert!(good_rep.accepted, "valid enforces + TSX draft must pass: {:?}", good_rep.rejection_reasons);
    let leading_null_draft = ProducerRuleDraft {
        rule_yaml: format!("---\n---\n{}", good_draft.rule_yaml),
        ..good_draft.clone()
    };
    let leading_null_rep = verify_blind_dual_agent_synthesis(&leading_null_draft, &suite, &[]);
    assert!(
        leading_null_rep.accepted,
        "leading empty YAML document before TypeScript rule must still compile TSX clone: {:?}",
        leading_null_rep.rejection_reasons
    );
    let bad_draft = ProducerRuleDraft {
        rule_yaml: good_draft.rule_yaml.replace("ADR-0010", "not-valid-uid"),
        ..good_draft
    };
    let bad_rep = verify_blind_dual_agent_synthesis(&bad_draft, &suite, &[]);
    assert!(!bad_rep.accepted, "invalid enforces must reject blind gate draft");

    // 6. `rule_packs/verify.rs`: validates `enforces:` & strips CORTEX keys before ast-grep.
    let make_pack = |enforces_line: &str| RulePackManifest {
        schema_version: "1.1".into(),
        pack_id: "custom-enforces-test".into(),
        version: "1.0.0".into(),
        description: "Test custom pack".into(),
        tags: Vec::new(),
        signer_id: None,
        signature: None,
        rules: vec![PackAstRule {
            id: "PACK-ENF-1".into(),
            language: "Rust".into(),
            yaml: format!(
                "id: PACK-ENF-1\nlanguage: Rust\nseverity: null\nsensitivity: public\nepistemic_status: HUMAN_VERIFIED\n{enforces_line}message: no boom\nrule:\n  pattern: boom()\n"
            ),
            must_catch: vec![PackAstFixture {
                path: "src/lib.rs".into(),
                content: "fn f() { boom(); }\n".into(),
            }],
            must_pass: vec![PackAstFixture {
                path: "src/lib.rs".into(),
                content: "fn f() { ok(); }\n".into(),
            }],
        }],
        adrs: Vec::new(),
        critic_packs: Vec::new(),
    };
    assert!(verify_rule_pack_with_policy(&make_pack("enforces:\n  - ADR-0003\n"), None, false, "2026-12-26T00:00:00Z").ok);
    assert!(!verify_rule_pack_with_policy(&make_pack("enforces:\n  - bad_uid\n"), None, false, "2026-12-26T00:00:00Z").ok);
}

#[test]
fn adr_health_enforces_badges_h12_zero_oracle_adopted_packs_and_verified_by_mismatch() {
    let tmp = TempDir::new("health-enforces");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("health-enf"));
    c.write_to_workspace_nofollow(&ws).unwrap();

    // Active sealed ADRs
    fs::write(
        ws.join("docs/adr/ADR-1001.md"),
        build_stamped_solo_adr(
            "uid: ADR-1001\ntitle: Blocking Target\nsensitivity: public\npath_globs:\n  - \"src/main.rs\"\nverified_by:\n  - RULE-BLOCK\n  - RULE-OFF\n  - RULE-NO-MATCH",
            "## Decision\nAlways enforce blocking rule.\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-1002.md"),
        build_stamped_solo_adr(
            "uid: ADR-1002\ntitle: Advisory Target\nsensitivity: shareable\npath_globs:\n  - \"src/main.rs\"",
            "## Decision\nAdvisory enforcement.\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-1003.md"),
        build_stamped_solo_adr(
            "uid: ADR-1003\ntitle: Lock-Tightened Target\nsensitivity: public\npath_globs:\n  - \"src/main.rs\"",
            "## Decision\nLockfile tightens warning to error.\n",
        ),
    )
    .unwrap();
    // Retired ADR (superseded on disk by ADR-1004)
    fs::write(
        ws.join("docs/adr/ADR-1004.md"),
        build_stamped_solo_adr(
            "uid: ADR-1004\ntitle: Superseding ADR\nsensitivity: public\nsupersedes:\n  - ADR-1005\n  - ADR-GHOST\npath_globs:\n  - \"src/main.rs\"",
            "## Decision\nSupersedes ADR-1005.\n",
        ),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-1005.md"),
        build_stamped_solo_adr(
            "uid: ADR-1005\ntitle: Retired ADR\nsensitivity: public\npath_globs:\n  - \"src/main.rs\"",
            "## Decision\nOld design.\n",
        ),
    )
    .unwrap();
    // PROVISIONAL ADR (must NOT trigger ADR_VERIFIED_BY_MISMATCH Catch-22!)
    fs::write(
        ws.join("docs/adr/ADR-1006.md"),
        "---\nuid: ADR-1006\ntitle: Draft ADR\nepistemic_status: PROVISIONAL\nsensitivity: public\nverified_by:\n  - RULE-NO-MATCH\n---\n\n## Decision\nDraft.\n",
    )
    .unwrap();
    // local_only sealed ADR (H12 zero-oracle target under cloud_llm!)
    fs::write(
        ws.join("docs/adr/ADR-SECRET-1.md"),
        build_stamped_solo_adr(
            "uid: ADR-SECRET-1\ntitle: Private Secret\nsensitivity: local_only\npath_globs:\n  - \"src/main.rs\"",
            "## Decision\nSecret internal constraint.\n",
        ),
    )
    .unwrap();
    // Quarantined `_cortex/decisions/` pack ADRs: one unadopted PROVISIONAL, one adopted in SQLite!
    fs::write(
        ws.join("_cortex/decisions/ADR-PACK-UNADOPTED.md"),
        "---\nuid: ADR-PACK-UNADOPTED\ntitle: Unadopted Pack\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Decision\nPack draft.\n",
    )
    .unwrap();
    fs::write(
        ws.join("_cortex/decisions/ADR-PACK-ADOPTED.md"),
        "---\nuid: ADR-PACK-ADOPTED\ntitle: Adopted Pack\nepistemic_status: PROVISIONAL\nsensitivity: shareable\n---\n\n## Decision\nAdopted pack.\n",
    )
    .unwrap();

    // Seed SQLite with adopted pack ADR + non-ADR Gotcha (which must NOT pass as valid enforces target!)
    let db_path = tmp.path().join("cortex.sqlite");
    let ns = "ws:health-enf".to_string();
    {
        let engine = CortexEngine::open(&db_path, None, None, None, 16).unwrap();
        let conn = engine.cortex_pool().acquire().unwrap();
        let att = ApprovalAttestation::TestSynthetic { reviewer_id: "test".into() };
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "ADR-PACK-ADOPTED".into(),
                namespace: ns.clone(),
                node_type: NodeType::Decision,
                title: "Adopted Pack".into(),
                body: "Adopted pack.".into(),
                reversibility: Reversibility::OneWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                sensitivity: Some(Sensitivity::Shareable),
                stage_status: StageStatus::Active,
                valid_from: "2026-12-26T00:00:00Z".into(),
                review_horizon_days: Some(180),
                model_id: None,
                origin_trace_id: None,
                created_at: "2026-12-26T00:00:00Z".into(),
            },
            &att,
        )
        .unwrap();
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "GOTCHA-999".into(),
                namespace: ns.clone(),
                node_type: NodeType::Gotcha,
                title: "Not An ADR".into(),
                body: "Gotcha body.".into(),
                reversibility: Reversibility::TwoWayDoor,
                epistemic_status: EpistemicStatus::HumanVerified,
                sensitivity: Some(Sensitivity::Public),
                stage_status: StageStatus::Active,
                valid_from: "2026-12-26T00:00:00Z".into(),
                review_horizon_days: Some(180),
                model_id: None,
                origin_trace_id: None,
                created_at: "2026-12-26T00:00:00Z".into(),
            },
            &att,
        )
        .unwrap();
    }

    // Rules file: public + HUMAN_VERIFIED wrapper, plus a separate omitted-metadata file (must stay hidden under H12!)
    fs::write(
        ws.join(".cortex/rules/enforces-suite.yml"),
        r#"
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules:
  - id: RULE-BLOCK
    language: Rust
    severity: error
    enforces: [ADR-1001, ADR-PACK-ADOPTED]
    message: block
    rule:
      pattern: block_call()
  - id: RULE-ADV
    language: Rust
    enforces: [ADR-1002]
    message: default hint advisory
    rule:
      pattern: adv_call()
  - id: RULE-TIGHTENED
    language: Rust
    severity: warning
    enforces: [ADR-1003]
    message: lockfile elevates to error
    rule:
      pattern: tight_call()
  - id: RULE-OFF
    language: Rust
    severity: off
    enforces: [ADR-1001]
    message: disabled
    rule:
      pattern: off_call()
  - id: RULE-NO-MATCH
    language: Rust
    severity: error
    enforces: [ADR-1004]
    message: targets another adr
    rule:
      pattern: nomatch_call()
  - id: RULE-RETIRED
    language: Rust
    severity: error
    enforces: [ADR-1005]
    message: targets retired
    rule:
      pattern: ret_call()
  - id: RULE-PROV
    language: Rust
    severity: error
    enforces: [ADR-1006, ADR-PACK-UNADOPTED]
    message: targets provisional
    rule:
      pattern: prov_call()
  - id: RULE-DANGLE
    language: Rust
    severity: error
    enforces: [ADR-9999, ADR-SECRET-1, ADR-GHOST, GOTCHA-999]
    message: targets dangling and local_only and non-adr
    rule:
      pattern: dangle_call()
"#,
    )
    .unwrap();
    fs::write(
        ws.join(".cortex/rules/omitted-meta.yml"),
        "id: RULE-HIDDEN-OMITTED\nlanguage: Rust\nseverity: error\nenforces: [ADR-1002]\nmessage: hidden\nrule:\n  pattern: hidden_call()\n",
    )
    .unwrap();

    // Seal policy.lock.json tightening RULE-TIGHTENED to error (and sealing omitted-meta.yml which MUST stay hidden under H12!)
    let controls = PolicyControls {
        quorum_one_way_door: 1,
        quorum_two_way_door: 1,
        rule_severities: BTreeMap::from([("RULE-TIGHTENED".into(), "error".into())]),
        ..PolicyControls::default()
    };
    let lock = compute_policy_lock(&ws, &controls, &["repo:test".to_string()]).unwrap();
    write_policy_lock_nofollow(&ws, &lock).unwrap();

    // Verify shared inventory excludes omitted-meta under cloud_llm even when sealed in policy.lock.json
    let cloud_rules = scan_workspace_rule_inventory_nofollow_current_euid(&ws, false, Some(&lock)).unwrap();
    assert!(!cloud_rules.iter().any(|r| r.id == "RULE-HIDDEN-OMITTED"));
    let adv_rule = cloud_rules.iter().find(|r| r.id == "RULE-ADV").unwrap();
    assert_eq!(adv_rule.severity, "hint", "AST omitted severity must default to hint, not warning");
    let tight_rule = cloud_rules.iter().find(|r| r.id == "RULE-TIGHTENED").unwrap();
    assert_eq!(tight_rule.severity, "error", "policy.lock.json must tighten warning to error");

    let cfg = AdrHealthConfig {
        workspace: ws.clone(),
        namespace: ns,
        db_path: Some(db_path),
        code_db_path: None,
        cortex_home: None,
        effective_egress: "cloud_llm".into(),
        now_iso: "2026-12-26T12:00:00Z".into(),
        expected_euid: cortex_sys::uid::current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    };
    let rep = evaluate_adr_health(&cfg).unwrap();

    // Badges: ADR-1001, ADR-1003, ADR-1004, ADR-PACK-ADOPTED -> Enforced in CI (4); ADR-1002 -> Advisory (1).
    assert_eq!(rep.summary.enforced_in_ci_adrs, 4, "{:?}", rep.enforcement_badges);
    assert_eq!(rep.summary.advisory_enforced_adrs, 1, "{:?}", rep.enforcement_badges);
    let b1001 = rep.enforcement_badges.iter().find(|b| b.uid == "ADR-1001").unwrap();
    assert_eq!(b1001.badge, "Enforced in CI");
    assert_eq!(b1001.enforcing_rules, vec!["RULE-BLOCK"]);
    assert!(b1001.advisory_rules.is_empty(), "off rule must be excluded from badges");
    let b1002 = rep.enforcement_badges.iter().find(|b| b.uid == "ADR-1002").unwrap();
    assert_eq!(b1002.badge, "Advisory");
    assert_eq!(b1002.advisory_rules, vec!["RULE-ADV"]);
    assert!(rep.enforcement_badges.iter().any(|b| b.uid == "ADR-1003" && b.badge == "Enforced in CI"));
    assert!(rep.enforcement_badges.iter().any(|b| b.uid == "ADR-PACK-ADOPTED" && b.badge == "Enforced in CI"));
    assert!(!rep.enforcement_badges.iter().any(|b| b.uid == "ADR-SECRET-1"));

    // Retired check: ADR-1005 -> RULE_ENFORCES_RETIRED_ADR; ADR-GHOST -> RULE_DANGLING_ADR_LINK (NOT retired!).
    assert!(rep.findings.iter().any(|f| {
        f.code == CODE_RULE_ENFORCES_RETIRED_ADR
            && f.uid.as_deref() == Some("RULE-RETIRED")
            && f.related_uid.as_deref() == Some("ADR-1005")
    }));
    assert!(!rep.findings.iter().any(|f| {
        f.code == CODE_RULE_ENFORCES_RETIRED_ADR && f.related_uid.as_deref() == Some("ADR-GHOST")
    }));

    // Provisional check: ADR-1006 & ADR-PACK-UNADOPTED -> RULE_ENFORCES_PROVISIONAL_ADR; ADR-PACK-ADOPTED -> 0 provisional findings!
    assert!(rep.findings.iter().any(|f| {
        f.code == CODE_RULE_ENFORCES_PROVISIONAL_ADR && f.related_uid.as_deref() == Some("ADR-1006")
    }));
    assert!(rep.findings.iter().any(|f| {
        f.code == CODE_RULE_ENFORCES_PROVISIONAL_ADR
            && f.related_uid.as_deref() == Some("ADR-PACK-UNADOPTED")
    }));
    assert!(!rep.findings.iter().any(|f| {
        f.code == CODE_RULE_ENFORCES_PROVISIONAL_ADR
            && f.related_uid.as_deref() == Some("ADR-PACK-ADOPTED")
    }));

    // Dangling check + H12 zero-oracle: ADR-9999 & ADR-SECRET-1 produce identical generic message shape!
    let f_9999 = rep
        .findings
        .iter()
        .find(|f| f.code == CODE_RULE_DANGLING_ADR_LINK && f.related_uid.as_deref() == Some("ADR-9999"))
        .expect("dangling ADR-9999");
    let f_secret = rep
        .findings
        .iter()
        .find(|f| f.code == CODE_RULE_DANGLING_ADR_LINK && f.related_uid.as_deref() == Some("ADR-SECRET-1"))
        .expect("H12 hidden ADR-SECRET-1 must look identical to nonexistent ADR");
    assert_eq!(
        f_9999.message.replace("ADR-9999", "<UID>"),
        f_secret.message.replace("ADR-SECRET-1", "<UID>")
    );
    assert!(rep.findings.iter().any(|f| {
        f.code == CODE_RULE_DANGLING_ADR_LINK && f.related_uid.as_deref() == Some("ADR-GHOST")
    }));
    assert!(rep.findings.iter().any(|f| {
        f.code == CODE_RULE_DANGLING_ADR_LINK && f.related_uid.as_deref() == Some("GOTCHA-999")
    }));

    // verified_by mismatch: RULE-OFF & RULE-NO-MATCH on active ADR-1001 flagged; RULE-BLOCK clean; PROVISIONAL ADR-1006 NOT flagged!
    assert!(rep.findings.iter().any(|f| {
        f.code == CODE_ADR_VERIFIED_BY_MISMATCH
            && f.uid.as_deref() == Some("ADR-1001")
            && f.related_uid.as_deref() == Some("RULE-OFF")
    }));
    assert!(rep.findings.iter().any(|f| {
        f.code == CODE_ADR_VERIFIED_BY_MISMATCH
            && f.uid.as_deref() == Some("ADR-1001")
            && f.related_uid.as_deref() == Some("RULE-NO-MATCH")
    }));
    assert!(!rep.findings.iter().any(|f| {
        f.code == CODE_ADR_VERIFIED_BY_MISMATCH
            && f.uid.as_deref() == Some("ADR-1001")
            && f.related_uid.as_deref() == Some("RULE-BLOCK")
    }));
    assert!(
        !rep.findings.iter().any(|f| {
            f.code == CODE_ADR_VERIFIED_BY_MISMATCH && f.uid.as_deref() == Some("ADR-1006")
        }),
        "PROVISIONAL ADR must not trigger verified_by mismatch Catch-22"
    );
}

#[test]
fn quarantined_pack_human_verified_claim_and_strict_inventory_visibility_fail_closed() {
    let tmp = TempDir::new("quarantine-vis");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").unwrap();

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("quarantine-vis"));
    c.write_to_workspace_nofollow(&ws).unwrap();

    // Unadopted `_cortex/decisions/` file claiming `HUMAN_VERIFIED` + valid solo stamp hashes
    // MUST remain quarantined until adopted in SQLite or `docs/adr/`.
    fs::write(
        ws.join("_cortex/decisions/ADR-PACK-FORGED-HV.md"),
        build_stamped_solo_adr(
            "uid: ADR-PACK-FORGED-HV\ntitle: Unadopted Pack Claiming HV\nsensitivity: public",
            "## Decision\nUntrusted pack claim.\n",
        ),
    )
    .unwrap();

    fs::write(
        ws.join(".cortex/rules/vis-edge.yml"),
        r#"
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules:
  - id: R-VIS-OK
    language: Rust
    severity: error
    enforces: [ADR-PACK-FORGED-HV]
    message: inherits wrapper visibility
    rule:
      pattern: forged_call()
  - id: R-SENS-NULL
    language: Rust
    severity: error
    sensitivity: null
    message: explicit null sensitivity must not inherit wrapper
    rule:
      pattern: s_null()
  - id: R-SENS-EMPTY
    language: Rust
    severity: error
    sensitivity: "   "
    message: blank sensitivity must not inherit wrapper
    rule:
      pattern: s_empty()
  - id: R-SENS-NUM
    language: Rust
    severity: error
    sensitivity: 123
    message: non-string sensitivity must fail closed
    rule:
      pattern: s_num()
  - id: R-SENS-LOCAL
    language: Rust
    severity: error
    sensitivity: local_only
    message: explicit local_only must exclude under cloud_llm
    rule:
      pattern: s_local()
  - id: R-EP-NULL
    language: Rust
    severity: error
    epistemic_status: null
    message: explicit null epistemic_status must not inherit wrapper
    rule:
      pattern: e_null()
  - id: R-EP-EMPTY
    language: Rust
    severity: error
    epistemic_status: ""
    message: empty epistemic_status must not inherit wrapper
    rule:
      pattern: e_empty()
  - id: R-EP-PROV
    language: Rust
    severity: error
    epistemic_status: PROVISIONAL
    message: provisional child must exclude under cloud_llm
    rule:
      pattern: e_prov()
  - id: R-EP-CONFLICT-PROV
    language: Rust
    severity: error
    epistemic_status: HUMAN_VERIFIED
    status: PROVISIONAL
    message: contradictory status must fail closed
    rule:
      pattern: e_conf1()
  - id: R-EP-CONFLICT-NULL
    language: Rust
    severity: error
    epistemic_status: HUMAN_VERIFIED
    status: null
    message: null secondary status must fail closed
    rule:
      pattern: e_conf2()
"#,
    )
    .unwrap();

    // Wrapper with contradictory `epistemic_status: HUMAN_VERIFIED` + `status: PROVISIONAL`
    // must fail closed for all children under `cloud_llm`.
    fs::write(
        ws.join(".cortex/rules/wrapper-conflict.yml"),
        r#"
sensitivity: public
epistemic_status: HUMAN_VERIFIED
status: PROVISIONAL
rules:
  - id: R-WRAP-CONFLICT-CHILD
    language: Rust
    severity: error
    message: hidden by contradictory wrapper
    rule:
      pattern: w_conf()
"#,
    )
    .unwrap();

    // Non-sequence non-null `rules:` must fail closed under both `cloud_llm` and `strictly_local`.
    fs::write(
        ws.join(".cortex/rules/scalar-rules.yml"),
        r#"
id: R-SCALAR-RULES
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules: "not-a-sequence"
language: Rust
severity: error
message: malformed wrapper
"#,
    )
    .unwrap();

    let cloud_rules = scan_workspace_rule_inventory_nofollow_current_euid(&ws, false, None).unwrap();
    let cloud_ids: Vec<&str> = cloud_rules.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(
        cloud_ids,
        vec!["R-VIS-OK"],
        "only R-VIS-OK should pass strict H12 visibility under cloud_llm; got {cloud_ids:?}"
    );

    let local_rules = scan_workspace_rule_inventory_nofollow_current_euid(&ws, true, None).unwrap();
    assert!(
        !local_rules.iter().any(|r| r.id == "R-SCALAR-RULES"),
        "malformed non-sequence `rules:` must be skipped fail-closed even under strictly_local"
    );

    // Evaluate `adr health`: unadopted `_cortex/decisions/ADR-PACK-FORGED-HV.md` claiming
    // `HUMAN_VERIFIED` must emit `RULE_ENFORCES_PROVISIONAL_ADR` and receive zero badges.
    let cfg = AdrHealthConfig {
        workspace: ws.clone(),
        namespace: "ws:quarantine-vis".into(),
        db_path: None,
        code_db_path: None,
        cortex_home: None,
        effective_egress: "cloud_llm".into(),
        now_iso: "2026-12-26T12:00:00Z".into(),
        expected_euid: cortex_sys::uid::current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla: false,
        adr_dir_override: None,
    };
    let rep = evaluate_adr_health(&cfg).unwrap();
    assert!(
        rep.findings.iter().any(|f| {
            f.code == CODE_RULE_ENFORCES_PROVISIONAL_ADR
                && f.uid.as_deref() == Some("R-VIS-OK")
                && f.related_uid.as_deref() == Some("ADR-PACK-FORGED-HV")
        }),
        "unadopted _cortex/decisions file claiming HUMAN_VERIFIED must stay quarantined: {:?}",
        rep.findings
    );
    assert!(
        !rep.enforcement_badges.iter().any(|b| b.uid == "ADR-PACK-FORGED-HV"),
        "quarantined pack ADR must never receive an enforcement badge: {:?}",
        rep.enforcement_badges
    );
}
