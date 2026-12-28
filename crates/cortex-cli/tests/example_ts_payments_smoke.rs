//! Standalone end-to-end smoke test for `examples/ts-payments-api/`:
//! verifies vanilla zero-write health/site, rules lint, ephemeral SSHSIG stamping,
//! sealed static portal badges & `DEPENDS_ON` edges, and `cortex ci-check --tier 1`
//! governing-ADR attribution for both `NO-FLOAT-FOR-MONEY` (`ADR-0001`) and
//! `NO-RAW-SQL-INTERPOLATION` (`ADR-0002`).

#![forbid(unsafe_code)]

use cortex_cli::commands::adr_site_cmd::PortalData;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SMOKE_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = SMOKE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-ts-payments-smoke-{tag}-{}-{seq}",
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

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let ty = entry.file_type().unwrap();
        let target = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else if ty.is_file() {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn run_cortex(cwd: &Path, cortex_home: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_cortex"))
        .current_dir(cwd)
        .env("CORTEX_HOME", cortex_home)
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("CORTEX_SUBAGENT")
        .env_remove("CLAUDECODE")
        .env_remove("ANTIGRAVITY_AGENT")
        .env_remove("CURSOR_AGENT")
        .env_remove("OPENCODE")
        .env_remove("PI_CODING_AGENT")
        .args(args)
        .output()
        .expect("spawn cortex")
}

fn run_git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: stderr={}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn verify_vanilla_and_lint(stage: &Path, ch: &Path, tmp_root: &Path) {
    let vh = run_cortex(stage, ch, &["adr", "health", "--vanilla", "--json"]);
    assert!(vh.status.success(), "stderr={}", String::from_utf8_lossy(&vh.stderr));
    let vh_json: serde_json::Value = serde_json::from_slice(&vh.stdout).unwrap();
    assert_eq!(vh_json["ok"], true);
    assert_eq!(vh_json["summary"]["vanilla_adrs"], 3);
    assert_eq!(vh_json["summary"]["error_count"], 0);
    assert_eq!(vh_json["summary"]["warning_count"], 0);

    let vanilla_site_out = tmp_root.join("site-vanilla");
    let vs = run_cortex(
        stage,
        ch,
        &[
            "adr",
            "site",
            "--vanilla",
            "--workspace",
            stage.to_str().unwrap(),
            "--out",
            vanilla_site_out.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(vs.status.success(), "stderr={}", String::from_utf8_lossy(&vs.stderr));
    let v_portal: PortalData = serde_json::from_str(
        &fs::read_to_string(vanilla_site_out.join("portal-data.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(v_portal.adrs.len(), 3);
    assert!(v_portal.adrs.iter().all(|a| a.epistemic_status == "VANILLA_UNVERIFIED"));
    assert!(v_portal.adrs.iter().all(|a| a.stage_status == "ACCEPTED"));

    let rl = run_cortex(stage, ch, &["rules", "lint", "--json"]);
    assert!(rl.status.success(), "stdout={}", String::from_utf8_lossy(&rl.stdout));
    let rl_json: serde_json::Value = serde_json::from_slice(&rl.stdout).unwrap();
    assert_eq!(rl_json["ok"], true);
    assert_eq!(rl_json["rules_checked"], 2);

    let al = run_cortex(stage, ch, &["adr", "lint", "docs/adr", "--json"]);
    assert!(al.status.success(), "stdout={}", String::from_utf8_lossy(&al.stdout));
}

fn seal_and_verify_portal(stage: &Path, ch: &Path, tmp_root: &Path) {
    let key_path = tmp_root.join("demo_ed25519");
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
        stage.join("_genesis/maintainers.toml"),
        format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 1\n\n[[maintainers]]\nid = \"demo-maintainer\"\nrole = \"lead\"\nscopes = [\"**\"]\npubkey = \"{pubkey}\"\n\n[[approval_policies]]\nname = \"default-policy\"\nmin_quorum = 1\nveto_roles = [\"security\"]\n"
        ),
    )
    .unwrap();
    run_git(stage, &["add", "docs/adr", "_genesis/maintainers.toml"]);

    let stamp = run_cortex(
        stage,
        ch,
        &[
            "adr",
            "stamp",
            "--workspace",
            stage.to_str().unwrap(),
            "--staged",
            "--no-db",
            "--allow-restamp",
            "--signer",
            "demo-maintainer",
            "--sign-key",
            key_path.to_str().unwrap(),
        ],
    );
    assert!(
        stamp.status.success(),
        "stamp failed: stdout={} stderr={}",
        String::from_utf8_lossy(&stamp.stdout),
        String::from_utf8_lossy(&stamp.stderr)
    );
    run_git(stage, &["add", "."]);
    run_git(
        stage,
        &["commit", "-q", "-m", "init: compliant ts-payments-api with sealed ADRs"],
    );

    let sealed_site_out = tmp_root.join("site-sealed");
    let ss = run_cortex(
        stage,
        ch,
        &[
            "adr",
            "site",
            "--workspace",
            stage.to_str().unwrap(),
            "--out",
            sealed_site_out.to_str().unwrap(),
            "--json",
        ],
    );
    assert!(ss.status.success(), "stderr={}", String::from_utf8_lossy(&ss.stderr));
    let portal: PortalData = serde_json::from_str(
        &fs::read_to_string(sealed_site_out.join("portal-data.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(portal.constitution.axioms.len(), 3);
    assert_eq!(portal.rules.len(), 2);
    assert_eq!(portal.adrs.len(), 3);
    for adr in &portal.adrs {
        assert_eq!(adr.epistemic_status, "HUMAN_VERIFIED", "{adr:?}");
        assert_eq!(adr.stage_status, "ACTIVE", "{adr:?}");
    }
    let adr1 = portal.adrs.iter().find(|a| a.uid == "ADR-0001").unwrap();
    assert_eq!(adr1.enforcement_status.as_deref(), Some("enforced_in_ci"));
    assert_eq!(adr1.enforcing_rules, vec!["NO-FLOAT-FOR-MONEY"]);
    let adr2 = portal.adrs.iter().find(|a| a.uid == "ADR-0002").unwrap();
    assert_eq!(adr2.enforcement_status.as_deref(), Some("enforced_in_ci"));
    assert_eq!(adr2.enforcing_rules, vec!["NO-RAW-SQL-INTERPOLATION"]);
    assert!(
        portal
            .edges
            .iter()
            .any(|e| e.src_uid == "ADR-0003" && e.dst_uid == "ADR-0001" && e.relation == "DEPENDS_ON"),
        "expected DEPENDS_ON edge ADR-0003 -> ADR-0001, got {:?}",
        portal.edges
    );
}

fn verify_ci_check_regressions(stage: &Path, ch: &Path, tmp_root: &Path) {
    run_git(stage, &["switch", "-q", "-c", "feat/float-regression"]);
    let charges_path = stage.join("src/routes/charges.ts");
    let orig_charges = fs::read_to_string(&charges_path).unwrap();
    fs::write(
        &charges_path,
        format!(
            "{orig_charges}\nexport function parseLegacyAmount(raw: string): number {{\n  return Math.round(parseFloat(raw) * 100);\n}}\n"
        ),
    )
    .unwrap();
    run_git(stage, &["add", "src/routes/charges.ts"]);
    run_git(stage, &["commit", "-q", "-m", "feat: float regression"]);

    let sarif_path = tmp_root.join("float-results.sarif");
    let ci_float = run_cortex(
        stage,
        ch,
        &[
            "ci-check",
            "--tier",
            "1",
            "--base",
            "main",
            "--head",
            "HEAD",
            "--no-ignore",
            "--sarif-out",
            sarif_path.to_str().unwrap(),
        ],
    );
    assert_eq!(ci_float.status.code(), Some(1));
    let combined_float = format!(
        "{}\n{}",
        String::from_utf8_lossy(&ci_float.stdout),
        String::from_utf8_lossy(&ci_float.stderr)
    );
    assert!(combined_float.contains("NO-FLOAT-FOR-MONEY"), "{combined_float}");
    assert!(combined_float.contains("ADR-0001"), "{combined_float}");
    let sarif_text = fs::read_to_string(&sarif_path).unwrap();
    let sarif_json: serde_json::Value = serde_json::from_str(&sarif_text).unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");
    assert!(sarif_text.contains("NO-FLOAT-FOR-MONEY") && sarif_text.contains("ADR-0001"));

    run_git(stage, &["switch", "-q", "main"]);
    run_git(stage, &["switch", "-q", "-c", "feat/sql-regression"]);
    let ledger_path = stage.join("src/ledger.ts");
    let orig_ledger = fs::read_to_string(&ledger_path).unwrap();
    fs::write(
        &ledger_path,
        format!(
            "{orig_ledger}\nexport async function unsafeLookup(db: DatabaseClient, id: string) {{\n  return db.query(`SELECT * FROM ledger_entries WHERE id = '${{id}}'`);\n}}\n"
        ),
    )
    .unwrap();
    run_git(stage, &["add", "src/ledger.ts"]);
    run_git(stage, &["commit", "-q", "-m", "feat: raw sql regression"]);

    let ci_sql = run_cortex(
        stage,
        ch,
        &[
            "ci-check",
            "--tier",
            "1",
            "--base",
            "main",
            "--head",
            "HEAD",
            "--no-ignore",
        ],
    );
    assert_eq!(ci_sql.status.code(), Some(1));
    let combined_sql = format!(
        "{}\n{}",
        String::from_utf8_lossy(&ci_sql.stdout),
        String::from_utf8_lossy(&ci_sql.stderr)
    );
    assert!(combined_sql.contains("NO-RAW-SQL-INTERPOLATION"), "{combined_sql}");
    assert!(combined_sql.contains("ADR-0002"), "{combined_sql}");
}

#[test]
fn ts_payments_api_standalone_end_to_end_smoke() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let example_src = repo_root.join("examples/ts-payments-api");
    assert!(example_src.is_dir(), "missing {}", example_src.display());

    let tmp = TempDir::new("e2e");
    let stage = tmp.path().join("ts-payments-api");
    let ch = tmp.path().join("cortex-home");
    copy_dir_recursive(&example_src, &stage);

    fs::create_dir_all(stage.join(".cortex")).unwrap();
    fs::create_dir_all(stage.join("_genesis")).unwrap();
    fs::rename(stage.join("rules"), stage.join(".cortex/rules")).unwrap();
    fs::rename(
        stage.join("constitution.yaml"),
        stage.join("_genesis/constitution.yaml"),
    )
    .unwrap();
    fs::remove_dir_all(stage.join("workflows")).unwrap();

    run_git(&stage, &["init", "-q", "-b", "main"]);
    run_git(&stage, &["config", "user.email", "demo@example.com"]);
    run_git(&stage, &["config", "user.name", "Demo Engineer"]);

    verify_vanilla_and_lint(&stage, &ch, tmp.path());
    seal_and_verify_portal(&stage, &ch, tmp.path());
    verify_ci_check_regressions(&stage, &ch, tmp.path());
}
