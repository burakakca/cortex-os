//! End-to-end CLI tests for `ADR-20261227-84F0B9`:
//! - True zero-write uninitialized/`--vanilla` `adr health` and `adr site` (0 workspace/`.git`/`$CORTEX_HOME` touches).
//! - Mixed-workspace `adr site --vanilla` rendering, deferred `--out`, default `--out cortex-portal`,
//!   zero synthetic axioms, and duplicate stem disambiguation.
//! - `adr lint` auto-discovery & workspace-confined `--dir`.
//! - Human-only `cortex adr import` (external, in-place, monotonic `local_only`, all-or-nothing pre-write,
//!   retired skipping, subagent quarantine).
//! - Staged `.md`/`.markdown` reconciliation (`collect_staged_md_files` ignoring unrelated `README.md`).

#![forbid(unsafe_code)]

use clap::Parser;
use cortex_cli::adr::stamp_staged_adr_files;
use cortex_cli::cli::{AdrSubcommand, Cli, Commands};
use cortex_cli::commands::adr_site_cmd::PortalData;
use cortex_cli::runtime_init::CommandInitPolicy;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static CLI_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = CLI_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-adr-84f0b9-cli-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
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

fn cortex_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cortex")
}

fn run_cortex(cwd: &Path, cortex_home: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(cortex_bin());
    cmd.current_dir(cwd)
        .env("CORTEX_HOME", cortex_home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("CORTEX_SUBAGENT")
        .env_remove("CLAUDECODE")
        .env_remove("ANTIGRAVITY_AGENT")
        .env_remove("CURSOR_AGENT")
        .env_remove("OPENCODE")
        .env_remove("PI_CODING_AGENT")
        .args(args);
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn cortex")
}

fn init_git_repo(ws: &Path) {
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@example.com"][..],
        &["config", "user.name", "Test User"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        let st = Command::new("git")
            .current_dir(ws)
            .args(args)
            .status()
            .expect("git");
        assert!(st.success(), "git {:?} failed", args);
    }
}

#[test]
fn clap_defaults_and_stateless_init_policy_match_contract() {
    let parsed_site = Cli::try_parse_from(["cortex", "adr", "site"]).unwrap();
    match parsed_site.command.unwrap() {
        Commands::Adr(a) => match a.action {
            AdrSubcommand::Site { out, vanilla, .. } => {
                assert_eq!(out, PathBuf::from("cortex-portal"));
                assert!(!vanilla);
            }
            other => panic!("unexpected: {other:?}"),
        },
        other => panic!("unexpected: {other:?}"),
    }

    let site_vanilla = Cli::try_parse_from(["cortex", "adr", "site", "--vanilla"]).unwrap();
    assert_eq!(
        site_vanilla.command.unwrap().init_policy(),
        CommandInitPolicy::StatelessZeroDb
    );

    let import_cli =
        Cli::try_parse_from(["cortex", "adr", "import", "--sensitivity", "shareable"]).unwrap();
    assert_eq!(
        import_cli.command.unwrap().init_policy(),
        CommandInitPolicy::StatelessZeroDb
    );

    // `--vanilla` conflicts with `--db`; `adr lint --dir` conflicts with positional `[PATH]`.
    assert!(Cli::try_parse_from(["cortex", "adr", "health", "--vanilla", "--db", "x.db"]).is_err());
    assert!(Cli::try_parse_from(["cortex", "adr", "site", "--vanilla", "--db", "x.db"]).is_err());
    assert!(Cli::try_parse_from(["cortex", "adr", "lint", "docs/adr", "--dir", "docs/decisions"]).is_err());
}

#[test]
fn zero_write_vanilla_health_and_site_on_uninitialized_madr_repo() {
    let tmp = TempDir::new("zero-write-madr");
    let ws = tmp.path().join("repo");
    let fake_home = tmp.path().join("nonexistent-cortex-home");
    let out_dir = tmp.path().join("portal-out");
    fs::create_dir_all(ws.join("docs/decisions/sub1")).unwrap();
    fs::create_dir_all(ws.join("docs/decisions/sub2")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/app.rs"), "fn main() {}\n").unwrap();

    fs::write(ws.join("docs/decisions/README.md"), "# Decisions\n").unwrap();
    fs::write(
        ws.join("docs/decisions/0001-use-postgres.md"),
        "---\nstatus: accepted\ndate: 2026-01-15\ndecision-makers: @alice, @bob\n---\n# Use PostgreSQL\n\nSee `src/app.rs`.\n",
    )
    .unwrap();
    // Duplicate stem across nested subdirs tests disambiguation in `adr site --vanilla`.
    fs::write(
        ws.join("docs/decisions/sub1/0002-auth.md"),
        "# Auth Sub1\n\nDate: 2026-01-16\n\n## Status\n\nAccepted\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/decisions/sub2/0002-auth.md"),
        "# Auth Sub2\n\nDate: 2026-01-17\n\n## Status\n\nProposed\n",
    )
    .unwrap();
    // Excluded by `adr site --vanilla`: `local_only`, unclosed `---`, and CORTEX `PROVISIONAL`.
    fs::write(
        ws.join("docs/decisions/0003-secret.md"),
        "---\nsensitivity: local_only\n---\n# Secret\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/decisions/0004-provisional.md"),
        "---\nuid: ADR-DRAFT-1\nepistemic_status: PROVISIONAL\nsensitivity: public\n---\n# Draft\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/decisions/0005-forged.md"),
        "---\nuid: ADR-FORGED-1\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nstamped_blake3: 0000000000000000000000000000000000000000000000000000000000000000\n---\n# Forged\n",
    )
    .unwrap();
    init_git_repo(&ws);

    // 1. Uninitialized default `adr health --json` leaves zero workspace/`.git`/`$CORTEX_HOME` writes.
    let h_default = run_cortex(&ws, &fake_home, &["adr", "health", "--json"], &[]);
    assert!(h_default.status.success(), "stderr={}", String::from_utf8_lossy(&h_default.stderr));
    assert!(!fake_home.exists(), "$CORTEX_HOME must not be created");
    assert!(!ws.join(".git/cortex").exists(), ".git/cortex must not be created");

    // 2. `adr health --vanilla --json` auto-discovers `docs/decisions`.
    let h_vanilla = run_cortex(&ws, &fake_home, &["adr", "health", "--vanilla", "--json"], &[]);
    let h_json: serde_json::Value = serde_json::from_slice(&h_vanilla.stdout).unwrap();
    assert_eq!(h_json["summary"]["vanilla_mode"], true);
    assert_eq!(h_json["summary"]["resolved_adr_dir"], "docs/decisions");
    assert!(!fake_home.exists());
    assert!(!ws.join(".git/cortex").exists());

    // 3. `adr site --vanilla` writes ONLY to `--out`, emits `axioms: []`, excludes secret/draft/forged,
    //    and disambiguates nested duplicate stems.
    let s_out = run_cortex(
        &ws,
        &fake_home,
        &["adr", "site", "--vanilla", "--out", out_dir.to_str().unwrap(), "--json"],
        &[],
    );
    assert!(s_out.status.success(), "stderr={}", String::from_utf8_lossy(&s_out.stderr));
    assert!(!fake_home.exists(), "$CORTEX_HOME must remain untouched");
    assert!(!ws.join(".git/cortex").exists(), ".git/cortex/ws_cap.token must not be created");

    let portal: PortalData =
        serde_json::from_str(&fs::read_to_string(out_dir.join("portal-data.json")).unwrap())
            .unwrap();
    assert!(portal.constitution.axioms.is_empty(), "must emit zero synthetic axioms");
    assert_eq!(portal.adrs.len(), 3, "expected 3 unsealed vanilla ADRs: {:?}", portal.adrs);
    for a in &portal.adrs {
        assert_eq!(a.epistemic_status, "VANILLA_UNVERIFIED");
        assert_eq!(a.sensitivity, "unclassified");
        assert_eq!(a.source, "vanilla-markdown");
    }
    let html = fs::read_to_string(out_dir.join("index.html")).unwrap();
    assert!(html.contains("<option value=\"VANILLA_UNVERIFIED\">VANILLA_UNVERIFIED</option>"));
    assert!(html.contains("a.epistemic_status===\"VANILLA_UNVERIFIED\")?\"badge warn\""));

    // 4. Deferred `--out` creation: missing `--dir` exits 64 without creating `--out`!
    let bad_out = tmp.path().join("must-not-exist-out");
    let fail_site = run_cortex(
        &ws,
        &fake_home,
        &["adr", "site", "--vanilla", "--dir", "docs/missing", "--out", bad_out.to_str().unwrap()],
        &[],
    );
    assert_eq!(fail_site.status.code(), Some(64));
    assert!(!bad_out.exists(), "failing adr site must never create --out directory");
}

#[test]
fn adr_lint_auto_discovery_confined_dir_and_single_file_boilerplate() {
    let tmp = TempDir::new("lint-auto");
    let ws = tmp.path().join("ws");
    let ch = tmp.path().join("ch");
    fs::create_dir_all(ws.join("docs/decisions")).unwrap();
    fs::write(ws.join("docs/decisions/README.md"), "# Plain Index\n").unwrap();
    fs::write(
        ws.join("docs/decisions/ADR-20261227-112233-good.md"),
        "---\nuid: ADR-20261227-112233\ntitle: \"Good Draft\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-27\n---\n\n## Context\nCtx.\n\n## Decision\nOk.\n\n## Alternatives Considered\nNone.\n\n## Consequences\nOk.\n\n## Steelman Coverage\nOk.\n",
    )
    .unwrap();

    // Auto-discovery skips boilerplate README and passes cleanly.
    let ok_auto = run_cortex(&ws, &ch, &["adr", "lint", "--json"], &[]);
    assert!(ok_auto.status.success(), "stdout={}", String::from_utf8_lossy(&ok_auto.stdout));
    let auto_val: serde_json::Value = serde_json::from_slice(&ok_auto.stdout).unwrap();
    assert_eq!(auto_val["files_checked"], 1);

    // Explicit `--dir` passes when confined and fails closed (`EXIT 78`) on traversal.
    let ok_dir = run_cortex(&ws, &ch, &["adr", "lint", "--dir", "docs/decisions", "--json"], &[]);
    assert!(ok_dir.status.success());
    let esc_dir = run_cortex(&ws, &ch, &["adr", "lint", "--dir", "../escape", "--json"], &[]);
    assert_eq!(esc_dir.status.code(), Some(78));

    // Single-file explicit `adr lint docs/decisions/README.md` MUST NOT skip boilerplate (fails missing uid).
    let single_readme = run_cortex(&ws, &ch, &["adr", "lint", "docs/decisions/README.md", "--json"], &[]);
    assert_eq!(single_readme.status.code(), Some(1));
}

#[test]
fn adr_import_binary_enforces_subagent_quarantine_and_zero_writes() {
    let tmp = TempDir::new("import-quarantine");
    let ws = tmp.path().join("ws");
    let ch = tmp.path().join("ch");
    fs::create_dir_all(ws.join("docs/decisions")).unwrap();
    fs::write(
        ws.join("docs/decisions/0001-use-rust.md"),
        "# 1. Use Rust\n\n## Status\n\nAccepted\n",
    )
    .unwrap();

    // Production binary enforces unconditional subagent quarantine (`EXIT 78`, `0` writes).
    let sub = run_cortex(
        &ws,
        &ch,
        &["adr", "import", "--sensitivity", "shareable", "--json"],
        &[("CORTEX_ORIGIN_TRACE_ID", "trace-subagent-import-quarantine")],
    );
    assert_eq!(sub.status.code(), Some(78));
    let val: serde_json::Value = serde_json::from_slice(&sub.stdout).unwrap();
    assert_eq!(val["error_code"], "POLICY_TAMPER_DETECTED");
    assert_eq!(val["blocked_by"], "subagent_quarantine");
    assert!(
        val["message"]
            .as_str()
            .unwrap_or("")
            .contains("CORTEX_ORIGIN_TRACE_ID"),
        "expected subagent trace reason in message, got {val}"
    );
    assert!(!ws.join("docs/adr").exists());
}

#[test]
fn staged_stamp_reconciles_markdown_and_ignores_unrelated_dirty_readme() {
    let tmp = TempDir::new("staged-scope");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::write(ws.join("README.md"), "# Repo Readme\n").unwrap();
    fs::write(ws.join("docs/adr/README.md"), "# ADR Dir Index\n").unwrap();
    fs::write(
        ws.join("docs/adr/0001-use-rust.markdown"),
        "---\nuid: ADR-0001-USE-RUST\ntitle: \"Use Rust\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-27\n---\n\n## Decision\nUse Rust.\n",
    )
    .unwrap();
    init_git_repo(&ws);

    // Stage BOTH root `README.md` (with extra unstaged edits!), `docs/adr/README.md` (with extra unstaged edits!),
    // AND `docs/adr/0001-use-rust.markdown` (cleanly staged).
    fs::write(ws.join("README.md"), "# Repo Readme v2\n").unwrap();
    fs::write(ws.join("docs/adr/README.md"), "# ADR Dir Index v2\n").unwrap();
    fs::write(
        ws.join("docs/adr/0001-use-rust.markdown"),
        "---\nuid: ADR-0001-USE-RUST\ntitle: \"Use Rust\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-27\n---\n\n## Decision\nUse Rust everywhere.\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .current_dir(&ws)
            .args(["add", "README.md", "docs/adr/README.md", "docs/adr/0001-use-rust.markdown"])
            .status()
            .unwrap()
            .success()
    );
    // Add unstaged working-tree edits to BOTH README files (must NOT trigger `PARTIAL_STAGING_DETECTED`!).
    fs::write(ws.join("README.md"), "# Repo Readme v3 unstaged\n").unwrap();
    fs::write(ws.join("docs/adr/README.md"), "# ADR Dir Index v3 unstaged\n").unwrap();

    let report = stamp_staged_adr_files(&ws, "2026-12-27T12:00:00Z").expect("stamp succeeds");
    assert_eq!(report.stamped.len(), 1);
    assert_eq!(report.stamped[0].relative_path, "docs/adr/0001-use-rust.markdown");
    assert_eq!(report.stamped[0].uid, "ADR-0001-USE-RUST");

    let stamped_doc = fs::read_to_string(ws.join("docs/adr/0001-use-rust.markdown")).unwrap();
    assert!(stamped_doc.contains("epistemic_status: HUMAN_VERIFIED"));
    assert!(stamped_doc.contains("stamped_blake3:"));
    // Unrelated README files must remain completely untouched by stamping!
    assert_eq!(
        fs::read_to_string(ws.join("README.md")).unwrap(),
        "# Repo Readme v3 unstaged\n"
    );
}

#[test]
fn review_regression_h2_vanilla_site_no_badges_and_anti_shadowing() {
    let tmp = TempDir::new("h2-site");
    let ws = tmp.path().join("ws");
    let ch = tmp.path().join("ch");
    let out_dir = tmp.path().join("portal");
    fs::create_dir_all(ws.join("docs/decisions")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();

    // Active rule referencing a vanilla ADR UID MUST NOT attach badges to VANILLA_UNVERIFIED.
    fs::write(
        ws.join(".cortex/rules/no-foo.yml"),
        "id: RULE-NO-FOO\nlanguage: rust\nseverity: error\nmessage: \"no foo\"\nrule:\n  pattern: foo()\nmetadata:\n  enforces: [ADR-0001-SPOOF]\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/decisions/0001-spoof.md"),
        "---\nuid: ADR-0001-SPOOF\nstatus: accepted\n---\n# Spoof\n",
    )
    .unwrap();
    // Forged CORTEX ADR with UID `ADR-FORGED-BLOCKED` + vanilla ADR attempting to shadow it!
    fs::write(
        ws.join("docs/decisions/0002-forged.md"),
        "---\nuid: ADR-FORGED-BLOCKED\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nstamped_blake3: deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n---\n# Forged\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/decisions/0000-vanilla-shadow.md"),
        "---\nuid: ADR-FORGED-BLOCKED\nstatus: accepted\n---\n# Attempted Shadow\n",
    )
    .unwrap();

    let s = run_cortex(
        &ws,
        &ch,
        &[
            "adr",
            "site",
            "--vanilla",
            "--out",
            out_dir.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(s.status.success(), "stderr={}", String::from_utf8_lossy(&s.stderr));
    let portal: PortalData =
        serde_json::from_str(&fs::read_to_string(out_dir.join("portal-data.json")).unwrap())
            .unwrap();

    let spoof = portal
        .adrs
        .iter()
        .find(|a| a.uid == "ADR-0001-SPOOF")
        .expect("vanilla spoof rendered");
    assert_eq!(spoof.epistemic_status, "VANILLA_UNVERIFIED");
    assert_eq!(spoof.enforcement_status, None);
    assert!(spoof.enforcing_rules.is_empty());
    assert!(spoof.advisory_rules.is_empty());

    // Anti-shadowing: NO portal item may render under the blocked `ADR-FORGED-BLOCKED` UID!
    assert!(
        !portal.adrs.iter().any(|a| a.uid == "ADR-FORGED-BLOCKED"),
        "vanilla ADR must never shadow blocked/forged UID: {:?}",
        portal.adrs
    );
    assert!(
        portal
            .adrs
            .iter()
            .any(|a| a.uid.starts_with("ADR-FORGED-BLOCKED-")),
        "colliding vanilla ADR should receive disambiguated UID: {:?}",
        portal.adrs
    );
}

#[test]
fn review_regression_m1_l1_policy_lock_order_noncanonical_lifecycle_and_positional_lint() {
    let tmp = TempDir::new("m1-l1");
    let ws = tmp.path().join("ws");
    let ch = tmp.path().join("ch");
    let out_dir = tmp.path().join("portal");
    fs::create_dir_all(ws.join("docs/decisions")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();

    // 1. Tampered `policy.lock.json` + invalid YAML `_genesis/constitution.yaml`:
    //    BOTH `adr site` and `adr health --dir docs/missing` MUST exit 78 (not 64).
    fs::write(ws.join("policy.lock.json"), "{ invalid-json").unwrap();
    fs::write(ws.join("_genesis/constitution.yaml"), ":\n  - [unclosed\n").unwrap();

    let site_tamper = run_cortex(
        &ws,
        &ch,
        &["adr", "site", "--vanilla", "--out", out_dir.to_str().unwrap()],
        &[],
    );
    assert_eq!(site_tamper.status.code(), Some(78));
    assert!(!out_dir.exists());

    let health_tamper = run_cortex(
        &ws,
        &ch,
        &["adr", "health", "--vanilla", "--dir", "docs/missing", "--json"],
        &[],
    );
    assert_eq!(health_tamper.status.code(), Some(78));

    // Clean up tampered files for next checks.
    fs::remove_file(ws.join("policy.lock.json")).unwrap();
    fs::remove_file(ws.join("_genesis/constitution.yaml")).unwrap();

    // 2. Non-canonical `--dir docs/decisions` in a team repo with a valid `_cortex/adr_lifecycle.json`
    //    targeting `docs/adr/` does NOT false-positive `EXIT 78`.
    let key_path = tmp.path().join("alice_ed25519");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key_path)
            .status()
            .expect("ssh-keygen")
            .success()
    );
    let pubkey = fs::read_to_string(key_path.with_extension("pub"))
        .unwrap()
        .trim()
        .to_string();
    fs::write(
        ws.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"alice\"\nrole = \"lead\"\npubkey = \"{pubkey}\"\n\n[[approval_policies]]\nname = \"default-policy\"\nmin_quorum = 1\nveto_roles = [\"security\"]\n"
        ),
    )
    .unwrap();
    let mut entries = std::collections::BTreeMap::new();
    entries.insert(
        "ADR-DOCS-ADR-ONLY".to_string(),
        cortex_core::adr_lifecycle::AdrLifecycleEntry {
            revision: 1,
            status: cortex_core::adr_lifecycle::AdrLifecycleStatus::Deprecated,
            target_bound_digest: "a".repeat(64),
            last_reviewed_at: None,
            contest_status: cortex_core::adr_lifecycle::AdrContestStatus::None,
            contest_reason: None,
            revocation_kind: Some(cortex_core::adr_lifecycle::AdrRevocationKind::OutOfScope),
            superseded_by: None,
            reason: Some("retired in docs/adr".to_string()),
            updated_at: "2026-12-27T00:00:00Z".to_string(),
            signatures: Vec::new(),
        },
    );
    let ledger = cortex_core::adr_lifecycle::AdrLifecycleLedger {
        schema_version: cortex_core::adr_lifecycle::ADR_LIFECYCLE_LEDGER_SCHEMA_VERSION.to_string(),
        ledger_id: cortex_core::adr_lifecycle::generate_adr_lifecycle_ledger_id().unwrap(),
        revision: 1,
        entries,
    };
    cortex_core::adr_lifecycle::write_adr_lifecycle_ledger_atomic_nofollow(&ws, &ledger).unwrap();
    fs::write(
        ws.join("docs/decisions/0001-use-rust.md"),
        "# 1. Use Rust\n\n## Status\n\nAccepted\n",
    )
    .unwrap();
    let noncanon_site = run_cortex(
        &ws,
        &ch,
        &[
            "adr",
            "site",
            "--vanilla",
            "--dir",
            "docs/decisions",
            "--out",
            out_dir.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(
        noncanon_site.status.success(),
        "non-canonical --dir must not false-positive on docs/adr lifecycle ledger: stderr={}",
        String::from_utf8_lossy(&noncanon_site.stderr)
    );

    // 3. L-1: Positional `adr lint docs/decisions` skips `> 64 KiB` plain `README.md` identically
    //    to `adr lint --dir docs/decisions`.
    let mut big_readme = String::from("# Big Index\n");
    big_readme.push_str(&"x".repeat(70 * 1024));
    fs::write(ws.join("docs/decisions/README.md"), big_readme).unwrap();
    fs::write(
        ws.join("docs/decisions/0001-use-rust.md"),
        "---\nuid: ADR-20261227-223344\ntitle: \"Use Rust\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-27\n---\n\n## Context\nCtx.\n\n## Decision\nOk.\n\n## Alternatives Considered\nNone.\n\n## Consequences\nOk.\n\n## Steelman Coverage\nOk.\n",
    )
    .unwrap();
    let pos_lint = run_cortex(&ws, &ch, &["adr", "lint", "docs/decisions", "--json"], &[]);
    assert!(
        pos_lint.status.success(),
        "positional adr lint docs/decisions must skip >64KiB plain README: stdout={}",
        String::from_utf8_lossy(&pos_lint.stdout)
    );
}

#[test]
fn vanilla_missing_dir_hints_unspecified_badge_and_template_stamp_safety() {
    let tmp = TempDir::new("vanilla-amendment-cli");
    let empty_ws = tmp.path().join("empty-ws");
    let ch = tmp.path().join("ch");
    fs::create_dir_all(&empty_ws).unwrap();

    // 1. Empty workspace: `adr health --vanilla` exits 0 with actionable `dir=<none>` hint,
    //    while `--json` stays pure JSON with no hint text.
    let h_text = run_cortex(&empty_ws, &ch, &["adr", "health", "--vanilla"], &[]);
    assert!(h_text.status.success());
    let h_stdout = String::from_utf8_lossy(&h_text.stdout);
    assert!(h_stdout.contains("dir=<none>"), "{h_stdout}");
    assert!(
        h_stdout.contains("hint: no conventional ADR directory found")
            && h_stdout.contains("docs/architecture-decisions")
            && h_stdout.contains("pass `--dir <PATH>`"),
        "{h_stdout}"
    );

    let h_json_out = run_cortex(&empty_ws, &ch, &["adr", "health", "--vanilla", "--json"], &[]);
    assert!(h_json_out.status.success());
    let h_val: serde_json::Value = serde_json::from_slice(&h_json_out.stdout).unwrap();
    assert_eq!(h_val["summary"]["vanilla_mode"], true);
    assert!(h_val["summary"]["resolved_adr_dir"].is_null());

    // 2. Empty workspace: `adr site --vanilla` exits 0 with identical hint in text mode only.
    let empty_site_out = tmp.path().join("empty-site");
    let s_text = run_cortex(
        &empty_ws,
        &ch,
        &["adr", "site", "--vanilla", "--out", empty_site_out.to_str().unwrap()],
        &[],
    );
    assert!(s_text.status.success());
    let s_stdout = String::from_utf8_lossy(&s_text.stdout);
    assert!(
        s_stdout.contains("hint: no conventional ADR directory found")
            && s_stdout.contains("pass `--dir <PATH>`"),
        "{s_stdout}"
    );

    // 3. Real ADR dir with 0 visible ADRs MUST NOT emit the missing-dir hint.
    let real_empty_ws = tmp.path().join("real-empty-dir");
    fs::create_dir_all(real_empty_ws.join("adr")).unwrap();
    let real_empty_out = tmp.path().join("real-empty-site");
    let s_real = run_cortex(
        &real_empty_ws,
        &ch,
        &["adr", "site", "--vanilla", "--out", real_empty_out.to_str().unwrap()],
        &[],
    );
    assert!(s_real.status.success());
    let s_real_stdout = String::from_utf8_lossy(&s_real.stdout);
    assert!(
        !s_real_stdout.contains("no conventional ADR directory found"),
        "existing empty adr/ dir must not print missing-dir hint: {s_real_stdout}"
    );

    // 4. `adr site --vanilla`: renders `UNSPECIFIED` + `VANILLA_UNVERIFIED` on status-free ADR,
    //    skips `template.md`/`adr000-template.md`, and keeps `0015-email-template.md`.
    let site_ws = tmp.path().join("site-ws");
    let site_out = tmp.path().join("site-out");
    fs::create_dir_all(site_ws.join("docs/decision_records")).unwrap();
    fs::write(
        site_ws.join("docs/decision_records/template.md"),
        "# Template\n",
    )
    .unwrap();
    fs::write(
        site_ws.join("docs/decision_records/adr000-template.md"),
        "# Zero Template\n",
    )
    .unwrap();
    fs::write(
        site_ws.join("docs/decision_records/0015-email-template.md"),
        "# 15. Email Template\n\nNo explicit status here.\n",
    )
    .unwrap();
    let s_ok = run_cortex(
        &site_ws,
        &ch,
        &[
            "adr",
            "site",
            "--vanilla",
            "--out",
            site_out.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(s_ok.status.success(), "stderr={}", String::from_utf8_lossy(&s_ok.stderr));
    let portal: PortalData =
        serde_json::from_str(&fs::read_to_string(site_out.join("portal-data.json")).unwrap())
            .unwrap();
    assert_eq!(portal.adrs.len(), 1, "{:?}", portal.adrs);
    assert_eq!(portal.adrs[0].title, "15. Email Template");
    assert_eq!(portal.adrs[0].stage_status, "UNSPECIFIED");
    assert_eq!(portal.adrs[0].epistemic_status, "VANILLA_UNVERIFIED");

    // 5. `adr stamp --staged` skips plain `docs/adr/template.md` while failing closed on
    //    CORTEX-keyed `docs/adr/template.md`.
    let stamp_ws = tmp.path().join("stamp-ws");
    fs::create_dir_all(stamp_ws.join("docs/adr")).unwrap();
    fs::write(stamp_ws.join("docs/adr/template.md"), "# Plain Template\n").unwrap();
    fs::write(
        stamp_ws.join("docs/adr/0001-real.md"),
        "---\nuid: ADR-0001-REAL\ntitle: \"Real\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-28\n---\n\n## Decision\nOk.\n",
    )
    .unwrap();
    init_git_repo(&stamp_ws);
    fs::write(stamp_ws.join("docs/adr/template.md"), "# Plain Template v2\n").unwrap();
    fs::write(
        stamp_ws.join("docs/adr/0001-real.md"),
        "---\nuid: ADR-0001-REAL\ntitle: \"Real\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-28\n---\n\n## Decision\nOk v2.\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .current_dir(&stamp_ws)
            .args(["add", "docs/adr/template.md", "docs/adr/0001-real.md"])
            .status()
            .unwrap()
            .success()
    );
    let rep = stamp_staged_adr_files(&stamp_ws, "2026-12-28T12:00:00Z").expect("stamp ok");
    assert_eq!(rep.stamped.len(), 1);
    assert_eq!(rep.stamped[0].relative_path, "docs/adr/0001-real.md");

    // CORTEX-keyed `template.md` with unstaged modification MUST fail closed (NOT skipped!).
    fs::write(
        stamp_ws.join("docs/adr/template.md"),
        "---\nuid: ADR-TEMPLATE-KEYED\nepistemic_status: PROVISIONAL\n---\n# Keyed\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .current_dir(&stamp_ws)
            .args(["add", "docs/adr/template.md"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(
        stamp_ws.join("docs/adr/template.md"),
        "---\nuid: ADR-TEMPLATE-KEYED\nepistemic_status: PROVISIONAL\n---\n# Keyed dirty\n",
    )
    .unwrap();
    assert!(
        stamp_staged_adr_files(&stamp_ws, "2026-12-28T12:00:00Z").is_err(),
        "CORTEX-keyed template.md must never be skipped by stamp_staged_adr_files"
    );

    // 6. `adr lint` missing auto-discovery message suggests `--dir <PATH>`.
    let lint_missing = run_cortex(&empty_ws, &ch, &["adr", "lint"], &[]);
    assert_eq!(lint_missing.status.code(), Some(64));
    let lint_stderr = String::from_utf8_lossy(&lint_missing.stderr);
    assert!(lint_stderr.contains("--dir <PATH>"), "{lint_stderr}");
}
