//! Integration tests for Phase P1 Developer Workflow Accelerators (`p1-devflow`):
//! 1. `path_globs` extraction, matching, out-of-scope exclusion, and `1.25x` RRF boosting.
//! 2. EARS (`Easy Approach to Requirements Syntax`) Spec-to-ADR parser (`PROVISIONAL` guarantee +
//!    fenced code block isolation) and `run_spec_to_adr_cli_impl`.
//! 3. `IsolatedWorktreeGuard` detached linked worktree creation, symlink defense, and RAII cleanup.
//! 4. SARIF `2.1.0` repair parser (`O_NOFOLLOW`, skipping non-empty `suppressions`) & feedback formatter.
//! 5. `.devcontainer` template rendering (`uid=1000`, Rust + SCIP env, read-only `.cortex` mount).

#![forbid(unsafe_code)]

use cortex_cli::commands::spec_cmd::{
    render_devcontainer_templates, run_devcontainer_init_cli_impl, run_spec_to_adr_cli_impl,
};
use cortex_cli::exit_codes::{CanonicalExitCode, EXIT_OK, POLICY_TAMPER_DETECTED};
use cortex_cli::orchestrate::sarif_repair::{
    format_sarif_repair_feedback, parse_sarif_findings_for_repair,
};
use cortex_cli::orchestrate::worktree::IsolatedWorktreeGuard;
use cortex_core::ears_spec::{
    EarsPattern, parse_ears_spec_markdown, render_provisional_adr_from_ears,
};
use cortex_core::md_sync::parse_markdown_adr;
use cortex_core::path_globs::{
    PathGlobMatch, apply_path_globs_filter_and_boost, extract_path_globs_from_text,
    node_matches_active_paths,
};
use cortex_core::retrieval::RecallNodeHit;
use cortex_core::schema::{EpistemicStatus, NodeType, Reversibility, Sensitivity};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cortex-p1-devflow-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_hit(uid: &str, body: &str, rrf_score: f64) -> RecallNodeHit {
    RecallNodeHit {
        uid: uid.to_string(),
        namespace: "ns-devflow".to_string(),
        node_type: NodeType::Decision,
        title: format!("Decision {uid}"),
        body: body.to_string(),
        reversibility: Reversibility::TwoWayDoor,
        epistemic_status: EpistemicStatus::HumanVerified,
        sensitivity: Sensitivity::Public,
        rrf_score,
        valid_from: String::new(),
        wal_seq: 0,
        review_horizon_days: 90,
        review_due: false,
        omitted_clauses: 0,
        total_clauses: 0,
        matched_bullet_flags: Vec::new(),
        bullet_source_indices: Vec::new(),
        bullet_uncondensed_flags: Vec::new(),
        stage1_incomplete: false,
        amended_by: Vec::new(),
        conflicts_with: Vec::new(),
        last_reviewed_at: None,
        contest_status: None,
    }
}

#[test]
fn p1_path_globs_extraction_filtering_and_deterministic_boost() {
    let inline_body = "---\nuid: ADR-AUTH\npath_globs: [src/auth/**, \"crates/billing/*.rs\"]\n---\nEnforce token expiry.";
    let extracted_inline = extract_path_globs_from_text(inline_body);
    assert_eq!(
        extracted_inline,
        vec![
            "src/auth/**".to_string(),
            "crates/billing/*.rs".to_string()
        ]
    );

    let bullet_body = "path_globs:\n  - crates/cortex-core/src/**\n  - 'crates/cortex-cli/src/orchestrate/*.rs'\nBody text.";
    let extracted_bullet = extract_path_globs_from_text(bullet_body);
    assert_eq!(
        extracted_bullet,
        vec![
            "crates/cortex-core/src/**".to_string(),
            "crates/cortex-cli/src/orchestrate/*.rs".to_string()
        ]
    );

    let unscoped_body = "General architecture invariant without path_globs.";
    assert!(extract_path_globs_from_text(unscoped_body).is_empty());

    let active_paths = vec!["src/auth/middleware/jwt.rs".to_string()];
    assert_eq!(
        node_matches_active_paths(inline_body, &active_paths),
        PathGlobMatch::Matched
    );
    assert_eq!(
        node_matches_active_paths(bullet_body, &active_paths),
        PathGlobMatch::Excluded
    );
    assert_eq!(
        node_matches_active_paths(unscoped_body, &active_paths),
        PathGlobMatch::Unscoped
    );

    let hits = vec![
        make_hit("ADR-01-BILLING", bullet_body, 0.50),
        make_hit("ADR-02-UNSCOPED", unscoped_body, 0.22),
        make_hit("ADR-03-AUTH", inline_body, 0.20),
    ];

    // Empty active_paths leaves hits untouched.
    let untouched = apply_path_globs_filter_and_boost(hits.clone(), &[]);
    assert_eq!(untouched.len(), 3);
    assert_eq!(untouched[0].uid, "ADR-01-BILLING");

    // Non-empty active_paths excludes `ADR-01-BILLING`, boosts `ADR-03-AUTH` (0.20 * 1.25 = 0.25),
    // leaves `ADR-02-UNSCOPED` at 0.22, and sorts `ADR-03-AUTH` ahead of `ADR-02-UNSCOPED`.
    let scoped = apply_path_globs_filter_and_boost(hits, &active_paths);
    assert_eq!(scoped.len(), 2);
    assert_eq!(scoped[0].uid, "ADR-03-AUTH");
    assert!((scoped[0].rrf_score - 0.25).abs() < 1e-9);
    assert_eq!(scoped[1].uid, "ADR-02-UNSCOPED");
    assert!((scoped[1].rrf_score - 0.22).abs() < 1e-9);
}

#[test]
fn p1_ears_spec_to_adr_ignores_fenced_code_and_enforces_provisional_status() {
    let tmp = TempTestDir::new("ears-spec");
    let spec_path = tmp.path().join("payment_gateway_spec.md");
    let out_dir = tmp.path().join("adr_out");

    let spec_md = r#"# Payment Gateway Security Specification

path_globs: [crates/payment/**, src/checkout/*.rs]

## Requirements

1. THE payment-gateway SHALL verify HMAC signatures using constant-time comparison.
2. WHEN a webhook payload arrives, THE webhook-ingester SHALL validate the timestamp window within 300 seconds.
3. WHILE circuit-breaker mode is open, THE payment-gateway SHALL reject outbound settlement calls.
4. IF an untrusted symlink is detected THEN THE file-loader SHALL abort with EXIT 78.
5. WHERE regional PCI-DSS isolation is enabled, THE audit-logger SHALL redact PAN fields before persistence.

```text
WHEN inside a fenced code block, THE ignored-component SHALL NOT be parsed as a requirement.
THE fake-system SHALL never appear in the generated ADR checklist.
```

~~~yaml
IF inside a tilde fenced block THEN THE tilde-system SHALL also be ignored.
~~~
"#;
    fs::write(&spec_path, spec_md).expect("write spec markdown");

    let parsed_reqs = parse_ears_spec_markdown(spec_md);
    assert_eq!(parsed_reqs.len(), 5, "fenced blocks must be ignored");
    assert_eq!(parsed_reqs[0].pattern, EarsPattern::Ubiquitous);
    assert_eq!(parsed_reqs[0].system, "payment-gateway");
    assert_eq!(parsed_reqs[1].pattern, EarsPattern::EventDriven);
    assert_eq!(parsed_reqs[1].system, "webhook-ingester");
    assert_eq!(parsed_reqs[2].pattern, EarsPattern::StateDriven);
    assert_eq!(parsed_reqs[3].pattern, EarsPattern::UnwantedBehavior);
    assert_eq!(parsed_reqs[4].pattern, EarsPattern::OptionalFeature);

    let rendered = render_provisional_adr_from_ears(
        "Payment Gateway Security Specification",
        &parsed_reqs,
        "ADR-PAY-001",
        &["crates/payment/**".to_string()],
        "2026-11-19T13:45:00Z",
    );
    let parsed_adr = parse_markdown_adr(&rendered).expect("rendered ADR must parse cleanly");
    assert_eq!(parsed_adr.frontmatter.uid.as_deref(), Some("ADR-PAY-001"));
    assert_eq!(
        parsed_adr.frontmatter.epistemic_status,
        Some(EpistemicStatus::Provisional)
    );
    assert_eq!(
        parsed_adr.frontmatter.reversibility,
        Some(Reversibility::TwoWayDoor)
    );
    assert!(!rendered.contains("ignored-component"));
    assert!(!rendered.contains("tilde-system"));

    // End-to-end CLI implementation test
    let code = run_spec_to_adr_cli_impl(
        spec_path.clone(),
        Some("ADR-PAY-001".to_string()),
        out_dir.clone(),
        vec!["src/billing/**".to_string()],
        true,
    );
    assert_eq!(code, ExitCode::from(EXIT_OK));

    let written_adr_path = out_dir.join("ADR-PAY-001.md");
    assert!(written_adr_path.is_file());
    let written_raw = fs::read_to_string(&written_adr_path).expect("read generated ADR");
    let written_doc = parse_markdown_adr(&written_raw).expect("parse written ADR");
    assert_eq!(
        written_doc.frontmatter.epistemic_status,
        Some(EpistemicStatus::Provisional)
    );
    assert_eq!(
        written_doc.frontmatter.reversibility,
        Some(Reversibility::TwoWayDoor)
    );
    let globs = extract_path_globs_from_text(&written_raw);
    assert!(globs.contains(&"crates/payment/**".to_string()));
    assert!(globs.contains(&"src/checkout/*.rs".to_string()));
    assert!(globs.contains(&"src/billing/**".to_string()));

    // Empty spec with 0 EARS requirements must fail with ShallowRepoOrUsage (64)
    let empty_spec = tmp.path().join("empty_spec.md");
    fs::write(&empty_spec, "# Empty Spec\n\nNo EARS clauses here.\n").expect("write empty spec");
    let empty_code = run_spec_to_adr_cli_impl(
        empty_spec,
        Some("ADR-EMPTY".to_string()),
        out_dir.clone(),
        Vec::new(),
        false,
    );
    assert_eq!(
        empty_code,
        ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage)
    );

    // Protected output path (`.cortex/decisions`) must fail with PolicyTamperDetected (78)
    let protected_out = tmp.path().join(".cortex").join("decisions");
    let tamper_code = run_spec_to_adr_cli_impl(
        spec_path,
        Some("ADR-TAMPER".to_string()),
        protected_out,
        Vec::new(),
        false,
    );
    assert_eq!(
        tamper_code,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
}

#[test]
fn p1_spec_and_devcontainer_block_subdir_cwd_and_symlink_alias_protected_targets() {
    let tmp = TempTestDir::new("tamper-72");
    let ws = tmp.path().join("repo");
    let sub = ws.join("sub");
    fs::create_dir_all(&sub).expect("mkdir sub");
    fs::create_dir_all(ws.join(".git")).expect("mkdir .git");
    let spec_file = sub.join("feature.md");
    fs::write(
        &spec_file,
        "# Auth Spec\n\nWHEN a client connects, THE SYSTEM SHALL verify peer credentials.\n",
    )
    .expect("write feature spec");

    let alias_ws = tmp.path().join("alias_ws");
    symlink(&ws, &alias_ws).expect("symlink alias_ws");

    let bin = PathBuf::from(env!("CARGO_BIN_EXE_cortex"));

    // Running from subdirectory `cwd = ws/sub` MUST still reject root-anchored protected dirs (`EXIT 78`).
    for bad_dir in [
        ws.join(".cortex-pack"),
        ws.join(".container-use"),
        ws.join(".github/workflows"),
        ws.join("_genesis"),
        alias_ws.join(".github/workflows"),
    ] {
        let out = Command::new(&bin)
            .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
            .current_dir(&sub)
            .args([
                "spec",
                "to-adr",
                "feature.md",
                "--out-dir",
                bad_dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run spec to-adr");
        assert_eq!(
            out.status.code(),
            Some(78),
            "spec to-adr from subdir must reject {} with EXIT 78 (stderr={})",
            bad_dir.display(),
            String::from_utf8_lossy(&out.stderr)
        );

        let dev_out = Command::new(&bin)
            .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
            .current_dir(&sub)
            .args([
                "devcontainer",
                "init",
                "--out-dir",
                bad_dir.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run devcontainer init");
        assert_eq!(
            dev_out.status.code(),
            Some(78),
            "devcontainer init from subdir must reject {} with EXIT 78",
            bad_dir.display()
        );
    }
}

#[test]
fn p1_isolated_worktree_guard_creates_detached_worktree_and_cleans_up_on_drop() {
    let tmp = TempTestDir::new("git-worktree");
    let repo_root = tmp.path().join("repo");
    fs::create_dir_all(&repo_root).expect("create repo dir");

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo_root)
            .args(args)
            .output()
            .expect("git command");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    run_git(&["init"]);
    run_git(&["config", "user.email", "test@cortex-os.local"]);
    run_git(&["config", "user.name", "Cortex Test"]);
    fs::write(repo_root.join("README.md"), "# Base Repo\n").expect("write readme");
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-m", "initial commit"]);

    let wt_path_a: PathBuf;
    let wt_path_b: PathBuf;
    {
        let guard_a = IsolatedWorktreeGuard::create(&repo_root, "HEAD", "agent-alpha")
            .expect("create isolated worktree A");
        let guard_b = IsolatedWorktreeGuard::create(&repo_root, "HEAD", "agent-beta")
            .expect("create isolated worktree B");

        wt_path_a = guard_a.worktree_path().to_path_buf();
        wt_path_b = guard_b.worktree_path().to_path_buf();
        assert_ne!(wt_path_a, wt_path_b);
        assert!(wt_path_a.join("README.md").is_file());
        assert!(wt_path_b.join("README.md").is_file());

        // Mutate worktree A without affecting worktree B or main repo
        fs::write(wt_path_a.join("README.md"), "# Modified by Alpha\n").expect("mutate A");
        assert_eq!(
            fs::read_to_string(wt_path_b.join("README.md")).expect("read B"),
            "# Base Repo\n"
        );
        assert_eq!(
            fs::read_to_string(repo_root.join("README.md")).expect("read main"),
            "# Base Repo\n"
        );
    }

    // Both guards dropped: directories must be gone and `git worktree list` must show only main repo
    assert!(!wt_path_a.exists(), "worktree A directory must be removed on Drop");
    assert!(!wt_path_b.exists(), "worktree B directory must be removed on Drop");

    let wt_list = run_git(&["worktree", "list", "--porcelain"]);
    let worktree_count = wt_list
        .lines()
        .filter(|line| line.starts_with("worktree "))
        .count();
    assert_eq!(
        worktree_count, 1,
        "expected 0 stale linked worktrees after Drop, got:\n{wt_list}"
    );

    // Symlinked repo_root must be rejected with POLICY_TAMPER_DETECTED (78)
    let symlink_repo = tmp.path().join("repo-symlink");
    symlink(&repo_root, &symlink_repo).expect("create repo symlink");
    let err = IsolatedWorktreeGuard::create(&symlink_repo, "HEAD", "tamper-trace")
        .expect_err("symlinked repo root must be rejected");
    assert_eq!(err.0, POLICY_TAMPER_DETECTED);
}

#[test]
fn p1_sarif_repair_parser_skips_suppressed_findings_and_enforces_o_nofollow() {
    let tmp = TempTestDir::new("sarif-repair");
    let sarif_path = tmp.path().join("findings.sarif.json");

    let sarif_json = r#"{
  "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
  "version": "2.1.0",
  "runs": [
    {
      "tool": {
        "driver": {
          "name": "cortex-ci",
          "version": "3.7.1",
          "rules": []
        }
      },
      "results": [
        {
          "ruleId": "NO-RAW-SQL",
          "level": "error",
          "message": { "text": "Use parameterized query instead of string interpolation" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "file:///src/db/query.rs" },
                "region": { "startLine": 42, "startColumn": 5 }
              }
            }
          ]
        },
        {
          "ruleId": "SUPPRESSED-RULE",
          "level": "error",
          "message": { "text": "This finding has an approved SARIF suppression and must be skipped" },
          "suppressions": [
            { "kind": "inSource", "justification": "Approved legacy fixture" }
          ],
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/legacy.rs" },
                "region": { "startLine": 10 }
              }
            }
          ]
        },
        {
          "ruleId": "CORTEX-CUSTOM-TIER2A-AUDIT",
          "level": "note",
          "message": { "text": "Custom Tier-2A protected path `migrations/001.sql` modified" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "migrations/001.sql" },
                "region": { "startLine": 1 }
              }
            }
          ]
        },
        {
          "ruleId": "CORTEX-MOVED-SYMBOL-CANDIDATE",
          "level": "warning",
          "message": { "text": "[MOVED_SYMBOL_CANDIDATE] `a` (src/old.rs) -> `b` (src/new.rs)" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/new.rs" },
                "region": { "startLine": 1 }
              }
            }
          ]
        },
        {
          "ruleId": "ROUTE-AUTH-GUARD",
          "level": "warning",
          "message": { "text": "Public route handler missing auth middleware" },
          "suppressions": [],
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "./crates/api/src/my%20routes%231.rs" },
                "region": { "startLine": 88 }
              }
            }
          ]
        },
        {
          "ruleId": "CONTROL-URI-SANITIZE",
          "level": "error",
          "message": { "text": "Control-tainted URI must fall back safely" },
          "locations": [
            {
              "physicalLocation": {
                "artifactLocation": { "uri": "src/bad%00%0afile.rs" },
                "region": { "startLine": 12 }
              }
            }
          ]
        }
      ]
    }
  ]
}"#;
    fs::write(&sarif_path, sarif_json).expect("write sarif file");

    let findings = parse_sarif_findings_for_repair(&sarif_path).expect("parse sarif findings");
    assert_eq!(
        findings.len(),
        3,
        "suppressed, audit-note, and moved-symbol findings must be skipped"
    );
    assert_eq!(findings[0].rule_id, "NO-RAW-SQL");
    assert_eq!(findings[0].level, "error");
    assert_eq!(findings[0].file_path, "src/db/query.rs");
    assert_eq!(findings[0].start_line, 42);

    assert_eq!(findings[1].rule_id, "ROUTE-AUTH-GUARD");
    assert_eq!(findings[1].level, "warning");
    assert_eq!(findings[1].file_path, "crates/api/src/my routes#1.rs");
    assert_eq!(findings[1].start_line, 88);

    assert_eq!(findings[2].rule_id, "CONTROL-URI-SANITIZE");
    assert_eq!(findings[2].file_path, "unknown_artifact");

    let feedback = format_sarif_repair_feedback(&findings);
    assert!(feedback.contains("1. [NO-RAW-SQL / error] src/db/query.rs:42:"));
    assert!(feedback.contains("2. [ROUTE-AUTH-GUARD / warning] crates/api/src/my routes#1.rs:88:"));
    assert!(!feedback.contains("SUPPRESSED-RULE"));
    assert!(!feedback.contains("CORTEX-CUSTOM-TIER2A-AUDIT"));
    assert!(!feedback.contains("CORTEX-MOVED-SYMBOL-CANDIDATE"));

    // Symlinked SARIF file must be rejected by O_NOFOLLOW
    let sarif_symlink = tmp.path().join("symlink.sarif.json");
    symlink(&sarif_path, &sarif_symlink).expect("symlink sarif");
    assert!(
        parse_sarif_findings_for_repair(&sarif_symlink).is_err(),
        "O_NOFOLLOW must reject symlinked SARIF file"
    );
}

#[test]
fn p1_devcontainer_templates_enforce_non_root_uid_1000_and_scip_env() {
    let templates = render_devcontainer_templates();
    let devcontainer_json = templates
        .get(".devcontainer/devcontainer.json")
        .expect("devcontainer.json template");
    let dockerfile_scip = templates
        .get(".devcontainer/Dockerfile.scip")
        .expect("Dockerfile.scip template");

    let parsed_json: serde_json::Value =
        serde_json::from_str(devcontainer_json).expect("devcontainer.json must be valid JSON");
    assert_eq!(parsed_json["remoteUser"].as_str(), Some("cortex"));
    assert_eq!(
        parsed_json["containerEnv"]["CORTEX_EGRESS_MODE"].as_str(),
        Some("strictly_local")
    );
    assert_eq!(
        parsed_json["customizations"]["cortex"]["uid"].as_u64(),
        Some(1000)
    );
    assert!(devcontainer_json.contains("readonly"));

    assert!(dockerfile_scip.contains("1000"));
    assert!(dockerfile_scip.contains("USER 1000:1000"));
    assert!(dockerfile_scip.contains("CORTEX_TOOLCHAIN_LOCK=toolchains.lock.json"));
    assert!(dockerfile_scip.contains(".cortex"));

    let tmp = TempTestDir::new("devcontainer");
    let target_dir = tmp.path().join(".devcontainer");

    // dry_run = true must not write files
    let dry_code = run_devcontainer_init_cli_impl(Some(target_dir.clone()), true, true);
    assert_eq!(dry_code, ExitCode::from(EXIT_OK));
    assert!(!target_dir.exists());

    // dry_run = false writes devcontainer.json and Dockerfile.scip
    let write_code = run_devcontainer_init_cli_impl(Some(target_dir.clone()), false, true);
    assert_eq!(write_code, ExitCode::from(EXIT_OK));
    assert!(target_dir.join("devcontainer.json").is_file());
    assert!(target_dir.join("Dockerfile.scip").is_file());

    // Protected target directory must be rejected with PolicyTamperDetected (78)
    let protected_dir = tmp.path().join(".cortex");
    let tamper_code = run_devcontainer_init_cli_impl(Some(protected_dir), false, false);
    assert_eq!(
        tamper_code,
        ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
    );
}
