//! CLI, portal (`adr site`), `rules lint`, `tier1_clean`, `cortex-admin`, and MCP wire-cap
//! integration tests for `ADR-20261226-029805`.

use cortex_admin::AdminReadStore;
use cortex_cli::commands::adr_site_cmd::run_adr_site_cli_impl;
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use cortex_core::db::insert_node_attested;
use cortex_core::policy_ratchet::{
    PolicyControls, compute_policy_lock, write_policy_lock_nofollow,
};
use cortex_core::{
    ApprovalAttestation, CortexEngine, EpistemicStatus, NewNode, NodeType, PolicyTemplateKind,
    Reversibility, Sensitivity, StageStatus, adr_frontmatter_signing_digest,
    build_constitution_from_template, parse_markdown_adr,
};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

struct TempDir(PathBuf);
static COUNTER: AtomicU64 = AtomicU64::new(0);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx_cli_enf_{prefix}_{}_{}",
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

fn solo_stamp_doc(uid: &str, title: &str, sensitivity: &str, body: &str) -> String {
    let trimmed = body.trim_start_matches(['\r', '\n']);
    let stamp = blake3::hash(trimmed.as_bytes()).to_hex().to_string();
    let draft = format!(
        "---\nuid: {uid}\ntitle: \"{title}\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: {sensitivity}\nvalid_from: 2026-12-26\nstamped_blake3: {stamp}\n---\n\n{trimmed}"
    );
    let parsed = parse_markdown_adr(&draft).expect("parse draft");
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp);
    format!(
        "---\nuid: {uid}\ntitle: \"{title}\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: HUMAN_VERIFIED\nsensitivity: {sensitivity}\nvalid_from: 2026-12-26\nstamped_blake3: {stamp}\ncortex_bound_blake3: {bound}\n---\n\n{trimmed}"
    )
}

fn run_cortex(args: &[&str], ws: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_cortex"))
        .args(args)
        .current_dir(ws)
        .env("CORTEX_EMBEDDER", "deterministic")
        .output()
        .expect("run cortex binary")
}

#[test]
fn adr_site_h11_unverified_solo_badges_sqlite_upgrade_monotonic_ledger_and_empty_docs_lock() {
    let tmp = TempDir::new("site-h11-badges");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join("_cortex/decisions")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("site-h11"));
    c.write_to_workspace_nofollow(&ws).unwrap();

    // 1. Validly stamped solo `docs/adr/` ADRs + unstamped spoof + quarantined `_cortex/decisions/` stamped file.
    fs::write(
        ws.join("docs/adr/ADR-2001.md"),
        solo_stamp_doc("ADR-2001", "Enforced Solo", "public", "## Decision\nBlocking rule.\n"),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-2002.md"),
        solo_stamp_doc("ADR-2002", "Advisory Solo", "shareable", "## Decision\nAdvisory rule.\n"),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-2003.md"),
        solo_stamp_doc("ADR-2003", "Deprecated Solo", "public", "## Decision\nRetired.\n"),
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/ADR-SPOOF.md"),
        "---\nuid: ADR-SPOOF\ntitle: Unstamped Spoof\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\n---\n\nFake.\n",
    )
    .unwrap();
    fs::write(
        ws.join("_cortex/decisions/ADR-PACK-QUAR.md"),
        solo_stamp_doc("ADR-PACK-QUAR", "Quarantined Pack", "public", "## Decision\nQuarantined.\n"),
    )
    .unwrap();

    // Unpinned solo lifecycle ledger marking ADR-2003 deprecated (monotonically suppresses UNVERIFIED_STAMP_ONLY).
    fs::write(
        ws.join("_cortex/adr_lifecycle.json"),
        r#"{
  "schema_version": "1.0",
  "ledger_id": "0123456789abcdef0123456789abcdef",
  "revision": 1,
  "entries": {
    "ADR-2003": {
      "revision": 1,
      "status": "deprecated",
      "target_bound_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "revocation_kind": "superseded_by_evolution",
      "superseded_by": "ADR-2001",
      "contest_status": "none",
      "updated_at": "2026-12-26T00:00:00Z",
      "reason": "replaced"
    }
  }
}"#,
    )
    .unwrap();

    fs::write(
        ws.join(".cortex/rules/portal-rules.yml"),
        r#"
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules:
  - id: PORTAL-BLOCK-1
    language: Rust
    severity: warning
    enforces: [ADR-2001]
    message: lockfile elevates to error
    rule:
      pattern: bad_a()
  - id: PORTAL-ADV-1
    language: Rust
    enforces: [ADR-2002]
    message: omitted ast severity resolves to hint
    rule:
      pattern: bad_b()
  - id: PORTAL-OFF-1
    language: Rust
    severity: off
    enforces: [ADR-2002]
    message: off rule excluded
    rule:
      pattern: bad_c()
"#,
    )
    .unwrap();

    let controls = PolicyControls {
        quorum_one_way_door: 1,
        quorum_two_way_door: 1,
        rule_severities: BTreeMap::from([("PORTAL-BLOCK-1".into(), "error".into())]),
        ..PolicyControls::default()
    };
    let lock = compute_policy_lock(&ws, &controls, &["repo:test".to_string()]).unwrap();
    write_policy_lock_nofollow(&ws, &lock).unwrap();

    // Stateless solo portal (no SQLite DB):
    let out_stateless = ws.join("site-stateless");
    assert_eq!(
        run_adr_site_cli_impl(out_stateless.clone(), Some(ws.clone()), None, false),
        ExitCode::from(EXIT_OK)
    );
    let data: Value =
        serde_json::from_str(&fs::read_to_string(out_stateless.join("portal-data.json")).unwrap())
            .unwrap();
    let html = fs::read_to_string(out_stateless.join("index.html")).unwrap();
    let adrs = data["adrs"].as_array().unwrap();
    assert_eq!(adrs.len(), 2, "only ADR-2001 & ADR-2002 should render: {adrs:?}");
    let a2001 = adrs.iter().find(|a| a["uid"] == "ADR-2001").unwrap();
    assert_eq!(a2001["epistemic_status"], "UNVERIFIED_STAMP_ONLY");
    assert_eq!(a2001["stage_status"], "UNVERIFIED");
    assert_eq!(a2001["enforcement_status"], "enforced_in_ci");
    assert_eq!(a2001["enforcing_rules"], serde_json::json!(["PORTAL-BLOCK-1"]));
    let a2002 = adrs.iter().find(|a| a["uid"] == "ADR-2002").unwrap();
    assert_eq!(a2002["epistemic_status"], "UNVERIFIED_STAMP_ONLY");
    assert_eq!(a2002["enforcement_status"], "advisory");
    assert_eq!(a2002["advisory_rules"], serde_json::json!(["PORTAL-ADV-1"]));
    assert!(html.contains("Enforced in CI: PORTAL-BLOCK-1"));
    assert!(html.contains("Advisory: PORTAL-ADV-1"));
    assert!(html.contains("UNVERIFIED_STAMP_ONLY"));
    assert!(html.contains("\"Enforces: \""));
    assert!(!html.contains("\" Enforces: \""));
    assert!(!html.contains("ADR-SPOOF"));
    assert!(!html.contains("ADR-PACK-QUAR"));
    assert!(!html.contains("ADR-2003"));

    // Verify SQLite attestation upgrades UNVERIFIED_STAMP_ONLY -> HUMAN_VERIFIED case-insensitively!
    let db_path = tmp.path().join("cortex.sqlite");
    let ns = cortex_cli::commands::common::resolve_workspace_namespace(&ws, None);
    {
        let engine = CortexEngine::open(&db_path, None, None, None, 8).unwrap();
        let conn = engine.cortex_pool().acquire().unwrap();
        let att = ApprovalAttestation::TestSynthetic { reviewer_id: "solo".into() };
        insert_node_attested(
            &conn,
            &NewNode {
                uid: "adr-2001".into(),
                namespace: ns.clone(),
                node_type: NodeType::Decision,
                title: "Enforced Solo Verified".into(),
                body: "Blocking rule verified.".into(),
                reversibility: Reversibility::OneWayDoor,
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
    let out_db = ws.join("site-db");
    assert_eq!(
        run_adr_site_cli_impl(out_db.clone(), Some(ws.clone()), Some(db_path.clone()), false),
        ExitCode::from(EXIT_OK)
    );
    let data_db: Value =
        serde_json::from_str(&fs::read_to_string(out_db.join("portal-data.json")).unwrap()).unwrap();
    let adrs_db = data_db["adrs"].as_array().unwrap();
    assert_eq!(
        adrs_db.iter().filter(|a| a["uid"].as_str().unwrap().eq_ignore_ascii_case("ADR-2001")).count(),
        1,
        "case-insensitive SQLite merge must not duplicate ADR-2001: {adrs_db:?}"
    );
    let upgraded = adrs_db
        .iter()
        .find(|a| a["uid"].as_str().unwrap().eq_ignore_ascii_case("ADR-2001"))
        .unwrap();
    assert_eq!(upgraded["epistemic_status"], "HUMAN_VERIFIED");
    assert_eq!(upgraded["source"], "sqlite");
    assert_eq!(upgraded["enforcement_status"], "enforced_in_ci");

    // Empty `docs/adr/` must STILL preserve `policy.lock.json` `rule_severities` tightening!
    let ws_empty = tmp.path().join("ws-empty");
    fs::create_dir_all(ws_empty.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws_empty.join("_genesis")).unwrap();
    c.write_to_workspace_nofollow(&ws_empty).unwrap();
    fs::copy(
        ws.join(".cortex/rules/portal-rules.yml"),
        ws_empty.join(".cortex/rules/portal-rules.yml"),
    )
    .unwrap();
    let lock_empty = compute_policy_lock(
        &ws_empty,
        &PolicyControls {
            quorum_one_way_door: 1,
            quorum_two_way_door: 1,
            rule_severities: BTreeMap::from([("PORTAL-BLOCK-1".into(), "error".into())]),
            ..PolicyControls::default()
        },
        &["repo:test".to_string()],
    )
    .unwrap();
    write_policy_lock_nofollow(&ws_empty, &lock_empty).unwrap();
    let out_empty = ws_empty.join("site-empty");
    assert_eq!(
        run_adr_site_cli_impl(out_empty.clone(), Some(ws_empty.clone()), None, false),
        ExitCode::from(EXIT_OK)
    );
    let data_empty: Value =
        serde_json::from_str(&fs::read_to_string(out_empty.join("portal-data.json")).unwrap())
            .unwrap();
    let r_block = data_empty["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "PORTAL-BLOCK-1")
        .unwrap();
    assert_eq!(r_block["severity"], "error");
    let r_adv = data_empty["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == "PORTAL-ADV-1")
        .unwrap();
    assert_eq!(r_adv["severity"], "hint");
    assert_eq!(r_adv["enforces"], serde_json::json!(["ADR-2002"]));

    // cortex-admin DTO & overview_for_namespace tamper propagation
    let admin_store = AdminReadStore::open(&db_path, None, Some(&ws_empty)).expect("open admin store");
    let admin_rules = admin_store.list_rules_scoped(false).expect("admin cloud rules");
    assert_eq!(
        admin_rules.iter().find(|r| r.id == "PORTAL-BLOCK-1").unwrap().severity,
        "error"
    );
    assert_eq!(
        admin_rules.iter().find(|r| r.id == "PORTAL-ADV-1").unwrap().severity,
        "hint"
    );
    fs::write(ws_empty.join("policy.lock.json"), "{tampered").unwrap();
    let tamper_err = admin_store
        .overview_for_namespace(None)
        .expect_err("overview_for_namespace must propagate POLICY_TAMPER_DETECTED");
    assert!(tamper_err.to_string().contains("POLICY_TAMPER_DETECTED"), "{tamper_err}");
}

#[test]
fn rules_lint_rejects_bad_enforces_without_false_tamper_on_locked_siblings() {
    let tmp = TempDir::new("rules-lint-enf");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("rules-enf"));
    c.write_to_workspace_nofollow(&ws).unwrap();

    fs::write(
        ws.join(".cortex/rules/multi.yml"),
        r#"
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules:
  - id: LOCKED-A
    language: Rust
    severity: error
    enforces: [bad-lowercase-uid]
    message: bad enforces
    rule:
      pattern: a()
  - id: LOCKED-B
    language: Rust
    severity: error
    enforces: [ADR-0003]
    message: good sibling
    rule:
      pattern: b()
"#,
    )
    .unwrap();
    let controls = PolicyControls {
        rule_severities: BTreeMap::from([
            ("LOCKED-A".into(), "error".into()),
            ("LOCKED-B".into(), "error".into()),
        ]),
        ..PolicyControls::default()
    };
    let lock = compute_policy_lock(&ws, &controls, &["repo:test".to_string()]).unwrap();
    write_policy_lock_nofollow(&ws, &lock).unwrap();

    let out = run_cortex(&["rules", "lint", "--json"], &ws);
    assert_eq!(
        out.status.code(),
        Some(EXIT_CI_VIOLATION as i32),
        "bad enforces must exit 1 (lint error), NOT 78 (false POLICY_RULE_MISSING tamper): stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert_ne!(
        out.status.code(),
        Some(CanonicalExitCode::PolicyTamperDetected as i32)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("bad-lowercase-uid"), "{stdout}");
    assert!(!stdout.contains("POLICY_RULE_MISSING"), "{stdout}");
}

#[test]
fn clean_tree_stop_rejects_invalid_enforces_and_ten_adr_rules_light_up_ten_badges() {
    let tmp = TempDir::new("ten-badges-clean");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("ten-badges"));
    c.write_to_workspace_nofollow(&ws).unwrap();

    let target_uids = [
        "ADR-20261223-812C58",
        "ADR-0003",
        "ADR-20261223-80D037",
        "ADR-0006",
        "ADR-0007",
        "ADR-0010",
        "ADR-0011",
        "ADR-0014",
        "ADR-0016",
        "ADR-0018",
    ];
    for uid in target_uids {
        fs::write(
            ws.join(format!("docs/adr/{uid}.md")),
            solo_stamp_doc(uid, uid, "public", "## Decision\nEnforced invariant.\n"),
        )
        .unwrap();
    }

    let rules_yaml = r#"
id: "TEN-BADGE-SUITE"
tier: 1
sensitivity: public
epistemic_status: HUMAN_VERIFIED
rules:
  - id: "ADR-0002-NO-TMP-CORTEX-FALLBACK"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-20261223-812C58"]
    message: "ok"
    rule:
      pattern: "bad01()"
  - id: "ADR-0003-NO-POLICY-LOCK-ERROR-SWALLOW"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-0003"]
    message: "ok"
    rule:
      pattern: "bad02()"
  - id: "ADR-0005-NO-FORGED-HITL-OR-SWALLOWED-AUDIT"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-20261223-80D037"]
    message: "ok"
    rule:
      pattern: "bad03()"
  - id: "ADR-0006-NO-MMAP-OR-PROCESS-ENV-MUTATION"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-0006"]
    message: "ok"
    rule:
      pattern: "bad04()"
  - id: "ADR-0007-NO-CWD-TOOLCHAINS-LOCKFILE"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-0007"]
    message: "ok"
    rule:
      pattern: "bad05()"
  - id: "ADR-0010-NO-CORTEX-OS-REPO-BACKDOOR"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-0010"]
    message: "ok"
    rule:
      pattern: "bad06()"
  - id: "ADR-0011-NO-REGEX-IN-PATH-POLICY-GLOB"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-0011"]
    message: "ok"
    rule:
      pattern: "bad07()"
  - id: "ADR-0014-HARNESS-SCOPED-PRETOOLUSE"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-0014"]
    message: "ok"
    rule:
      pattern: "bad08()"
  - id: "ADR-0014-NO-READ-DIR-IN-GUARD-CORE"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-0014"]
    message: "ok"
    rule:
      pattern: "bad09()"
  - id: "ADR-0016-NO-LOCAL-ENGINE-IN-HOOKS-STOP"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-0016"]
    message: "ok"
    rule:
      pattern: "bad10()"
  - id: "ADR-0018-NO-LS-TREE-LONG-IN-UPGRADE"
    language: "Rust"
    severity: "error"
    enforces: ["ADR-0018"]
    message: "ok"
    rule:
      pattern: "bad11()"
"#;
    fs::write(ws.join(".cortex/rules/repo-dogfood-adrs.yml"), rules_yaml).unwrap();

    // 1. Verify `adr health --json` lights up all 10 Enforced in CI badges (and ADR-0014 has 2 rules).
    let health_out = run_cortex(&["adr", "health", "--json"], &ws);
    assert_eq!(health_out.status.code(), Some(EXIT_OK as i32));
    let health_json: Value = serde_json::from_slice(&health_out.stdout).unwrap();
    assert_eq!(health_json["summary"]["enforced_in_ci_adrs"], 10, "{health_json}");
    assert_eq!(health_json["summary"]["advisory_enforced_adrs"], 0);
    let badges = health_json["enforcement_badges"].as_array().unwrap();
    assert_eq!(badges.len(), 10);
    let b14 = badges.iter().find(|b| b["uid"] == "ADR-0014").unwrap();
    assert_eq!(b14["enforcing_rules"].as_array().unwrap().len(), 2);

    // 2. Verify `adr site` lights up all 10 Enforced in CI badges in `portal-data.json` + HTML.
    let out_site = ws.join("site-ten");
    assert_eq!(
        run_adr_site_cli_impl(out_site.clone(), Some(ws.clone()), None, false),
        ExitCode::from(EXIT_OK)
    );
    let site_json: Value =
        serde_json::from_str(&fs::read_to_string(out_site.join("portal-data.json")).unwrap())
            .unwrap();
    let enforced_count = site_json["adrs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|a| a["enforcement_status"] == "enforced_in_ci")
        .count();
    assert_eq!(enforced_count, 10);

    // 3. Verify clean-tree `ci-check` / `tier1_clean` fails closed when a committed rule has invalid `enforces:`.
    let git = |args: &[&str]| {
        let st = Command::new("git")
            .args(args)
            .current_dir(&ws)
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?} failed");
    };
    git(&["init", "-q", "-b", "main"]);
    git(&["config", "user.email", "t@cortex.local"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "commit.gpgsign", "false"]);
    fs::write(
        ws.join(".cortex/rules/bad-clean.yml"),
        "id: BAD-CLEAN\nlanguage: Rust\nseverity: error\nenforces: [invalid_lower]\nmessage: bad\nrule:\n  pattern: oops()\n",
    )
    .unwrap();
    git(&["add", "."]);
    git(&["commit", "-q", "-m", "init"]);

    let stop_out = run_cortex(&["ci-check", "--base", "HEAD", "--head", "HEAD", "--tier1-only"], &ws);
    assert_ne!(
        stop_out.status.code(),
        Some(EXIT_OK as i32),
        "clean-tree rule validator must reject invalid enforces: stdout={} stderr={}",
        String::from_utf8_lossy(&stop_out.stdout),
        String::from_utf8_lossy(&stop_out.stderr),
    );
}
