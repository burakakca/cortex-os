//! Sprint 4 (`EP-04` Blind Dual-Agent `ast-grep` Synthesis + `EP-05` Two-Tier Stateless `ci-check`)
//! End-to-End CLI, Git Topology, AppSec Tamper/Suppression, Rename Reconciliation, SCIP Tier 2,
//! and OASIS SARIF `2.1.0` Integration Suite (`AC-05.1`, `AC-05.2`, `EXO-V33-03`).

#![forbid(unsafe_code)]

use cortex_cli::exit_codes::{
    CORTEX_ERR_SHALLOW_REPO, EXIT_CI_VIOLATION, EXIT_OK, POLICY_TAMPER_DETECTED,
    SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
};
use cortex_core::{
    SCIP_ROLE_DEFINITION, SCIP_ROLE_READ_ACCESS, ScipExplicitRelationship, ScipParsedDocument,
    ScipParsedIndex, ScipParsedOccurrence, ScipParsedSymbol, ScipProtoRelationship,
    encode_scip_index_protobuf,
};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(prefix: &str) -> Self {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-ep05-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cortex_bin() -> &'static str {
    env!("CARGO_BIN_EXE_cortex")
}

fn workspace_root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn run_git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(repo)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Cortex Test")
        .env("GIT_AUTHOR_EMAIL", "test@cortex-os.local")
        .env("GIT_COMMITTER_NAME", "Cortex Test")
        .env("GIT_COMMITTER_EMAIL", "test@cortex-os.local")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed in {}: {}",
        args,
        repo.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_repo_with_real_cortex_rules(repo: &Path) {
    fs::create_dir_all(repo.join(".cortex/rules")).expect("mkdir .cortex/rules");
    run_git(repo, &["init", "-b", "main"]);
    run_git(repo, &["config", "commit.gpgsign", "false"]);

    let ws_rules = workspace_root_dir().join("eval/policy-rules");
    for name in ["raw-sql-ban.yml", "route-auth-guard.yml", "risk-019-scip.yml"] {
        let content = fs::read_to_string(ws_rules.join(name))
            .unwrap_or_else(|e| panic!("missing locked policy fixture {name}: {e}"));
        fs::write(repo.join(".cortex/rules").join(name), content).expect("copy rule");
    }
}

#[test]
fn ep05_shallow_repo_flag_injection_and_offline_blobless_clone_gates() {
    let tmp = ScopedTempDir::new("shallow-blobless");
    let cortex_home = tmp.path().join("empty-home");
    fs::create_dir_all(&cortex_home).unwrap();

    let origin = tmp.path().join("origin");
    init_repo_with_real_cortex_rules(&origin);
    fs::create_dir_all(origin.join("src")).unwrap();
    fs::write(
        origin.join("src/service.ts"),
        r#"
export function fetchSafeAccountProfile(db: Database, accountId: string, tenantId: string) {
    const normalizedId = accountId.trim();
    const activeTenant = tenantId.trim();
    if (!normalizedId || !activeTenant) {
        throw new Error("missing identifiers");
    }
    return db.query("SELECT id, email FROM accounts WHERE id = $1 AND tenant = $2", [normalizedId, activeTenant]);
}
"#,
    )
    .unwrap();
    run_git(&origin, &["add", "."]);
    run_git(&origin, &["commit", "-m", "base commit"]);
    let base_sha = run_git(&origin, &["rev-parse", "HEAD"]);

    // Rename file + function cleanly on a feature commit
    fs::remove_file(origin.join("src/service.ts")).unwrap();
    fs::write(
        origin.join("src/account_service.ts"),
        r#"
export function loadVerifiedAccountProfile(db: Database, accountId: string, tenantId: string) {
    const normalizedId = accountId.trim();
    const activeTenant = tenantId.trim();
    if (!normalizedId || !activeTenant) {
        throw new Error("missing identifiers");
    }
    return db.query("SELECT id, email FROM accounts WHERE id = $1 AND tenant = $2", [normalizedId, activeTenant]);
}
"#,
    )
    .unwrap();
    run_git(&origin, &["add", "-A"]);
    run_git(&origin, &["commit", "-m", "rename service"]);
    let head_sha = run_git(&origin, &["rev-parse", "HEAD"]);

    // 1. Real `git clone --depth 1` shallow clone MUST fail closed with `EXIT 64`!
    let shallow_clone = tmp.path().join("shallow-clone");
    let origin_file_url = format!("file://{}", origin.display());
    let clone_shallow = Command::new("git")
        .args(["clone", "--depth", "1", &origin_file_url])
        .arg(&shallow_clone)
        .output()
        .expect("git clone --depth 1");
    assert!(clone_shallow.status.success());

    let out_shallow = Command::new(cortex_bin())
        .current_dir(&shallow_clone)
        .env("CORTEX_HOME", &cortex_home)
        .args(["ci-check", "--tier", "1", "--no-ignore"])
        .output()
        .expect("run ci-check on shallow clone");
    assert_eq!(
        out_shallow.status.code(),
        Some(CORTEX_ERR_SHALLOW_REPO as i32)
    );

    // 2. Git flag-injection (`--base -o`) MUST be rejected with `EXIT 64`!
    let out_flag_inj = Command::new(cortex_bin())
        .current_dir(&origin)
        .env("CORTEX_HOME", &cortex_home)
        .args(["ci-check", "--tier", "1", "--base", "--upload-pack=pwn", "--head", &head_sha])
        .output()
        .expect("run ci-check flag injection");
    assert_eq!(
        out_flag_inj.status.code(),
        Some(CORTEX_ERR_SHALLOW_REPO as i32)
    );

    // 3. `filter: blob:none` partial clone + `git archive` `--policy-dir` + `--rename-map` works offline (`EXIT 0`)!
    let blobless = tmp.path().join("blobless-clone");
    let clone_blobless = Command::new("git")
        .args(["clone", "--filter=blob:none", &origin_file_url])
        .arg(&blobless)
        .output()
        .expect("git clone --filter=blob:none");
    assert!(clone_blobless.status.success());

    // Hydrate endpoints & extract `--base` policy into `<policy-base>/.cortex/rules` as in `cortex-ci.yml`
    let rename_tsv = run_git(
        &blobless,
        &["diff", "-M70%", "--name-status", "--diff-filter=R", &base_sha, &head_sha],
    );
    let _ = run_git(&blobless, &["archive", &base_sha]);
    let _ = run_git(&blobless, &["archive", &head_sha]);

    let policy_base = tmp.path().join("policy-base");
    fs::create_dir_all(policy_base.join(".cortex/rules")).unwrap();
    for name in ["raw-sql-ban.yml", "route-auth-guard.yml", "risk-019-scip.yml"] {
        let spec = format!("{base_sha}:.cortex/rules/{name}");
        let yml = run_git(&blobless, &["show", &spec]);
        fs::write(policy_base.join(".cortex/rules").join(name), yml).unwrap();
    }
    let rename_map_file = tmp.path().join("rename-map.tsv");
    fs::write(&rename_map_file, format!("{rename_tsv}\n")).unwrap();
    let sarif_file = tmp.path().join("tier1-blobless.sarif");

    // Break origin URL so any unexpected lazy network/promisor fetch during `ci-check` would fail!
    run_git(&blobless, &["remote", "set-url", "origin", "file:///nonexistent/offline/origin"]);

    let out_blobless = Command::new(cortex_bin())
        .current_dir(&blobless)
        .env("CORTEX_HOME", &cortex_home)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &head_sha,
            "--policy-dir",
            &policy_base.to_string_lossy(),
            "--rename-map",
            &rename_map_file.to_string_lossy(),
            "--no-ignore",
            "--offline",
            "--sarif-out",
            &sarif_file.to_string_lossy(),
        ])
        .output()
        .expect("run offline blobless ci-check");
    assert_eq!(
        out_blobless.status.code(),
        Some(EXIT_OK as i32),
        "stderr: {}",
        String::from_utf8_lossy(&out_blobless.stderr)
    );
    assert!(String::from_utf8_lossy(&out_blobless.stdout).contains("heavy_inits=0"));
    assert!(sarif_file.is_file());
    assert!(
        fs::read_dir(&cortex_home).unwrap().next().is_none(),
        "CORTEX_HOME must remain 100% empty under StatelessZeroModel"
    );
}

#[test]
fn ep05_policy_tamper_lock_40_patterns_base_rule_immutability_and_provisional_quarantine() {
    let tmp = ScopedTempDir::new("tamper-and-quarantine");
    let repo = tmp.path().join("repo");
    init_repo_with_real_cortex_rules(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/app.ts"), "export const VERSION = 1;\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "base"]);
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    // 1. PR deletes `.cortex/rules/raw-sql-ban.yml` AND adds raw SQL in `src/app.ts`:
    //    (a) Without `--policy-approved` -> `EXIT 78` (`POLICY_TAMPER_DETECTED`).
    //    (b) Even WITH `--policy-approved` (and `--policy-dir` omitted), `ci-check` loads rules
    //        from `<base_sha>:.cortex/rules/raw-sql-ban.yml` via `git show` (NEVER untrusted `HEAD`)
    //        and STILL blocks the raw SQL violation (`EXIT 1`)!
    run_git(&repo, &[" checkout", "-b", "tamper-delete-rule"].map(str::trim));
    fs::remove_file(repo.join(".cortex/rules/raw-sql-ban.yml")).unwrap();
    fs::write(
        repo.join("src/app.ts"),
        "export function pwn(db: any, id: string) { return rawSqlQuery(\"SELECT * FROM t WHERE id=\" + id); }\n",
    )
    .unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-m", "delete rule and inject raw sql"]);
    let tamper_head = run_git(&repo, &["rev-parse", "HEAD"]);

    let unapproved = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &tamper_head,
            "--no-ignore",
        ])
        .output()
        .unwrap();
    assert_eq!(
        unapproved.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32)
    );
    assert!(
        String::from_utf8_lossy(&unapproved.stderr).contains("POLICY_TAMPER_DETECTED")
    );

    let approved_still_uses_base_rules = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &tamper_head,
            "--policy-approved",
            "--no-ignore",
        ])
        .output()
        .unwrap();
    assert_eq!(
        approved_still_uses_base_rules.status.code(),
        Some(EXIT_CI_VIOLATION as i32),
        "deleting rule in HEAD must never weaken --base policy enforcement!"
    );
    assert!(
        String::from_utf8_lossy(&approved_still_uses_base_rules.stderr)
            .contains("AX-001-RAW-SQL-TS")
    );

    // 2. Test representative governance/plugin/secret paths across nested directories -> `EXIT 78`!
    for rel_tamper in [
        "packages/api/.agents/hooks.json",
        "packages/web/.env.production",
        "toolchains.lock.json",
        ".github/workflows/ci.yml",
    ] {
        let branch = format!(
            "tamper-{}",
            rel_tamper.replace(['/', '.'], "-")
        );
        run_git(&repo, &["checkout", "-b", &branch, &base_sha]);
        let full = repo.join(rel_tamper);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&full, "tampered=true\n").unwrap();
        run_git(&repo, &["add", "-f", rel_tamper]);
        run_git(&repo, &["commit", "-m", "tamper"]);
        let sha = run_git(&repo, &["rev-parse", "HEAD"]);

        let res = Command::new(cortex_bin())
            .current_dir(&repo)
            .args(["ci-check", "--tier", "1", "--base", &base_sha, "--head", &sha])
            .output()
            .unwrap();
        assert_eq!(
            res.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "expected EXIT 78 on `{rel_tamper}`"
        );
    }

    // 3. Unapproved `docs/adr/0001-spoof.md` with `epistemic_status: HUMAN_VERIFIED` emits
    //    `PROVISIONAL_QUARANTINE` warning WITHOUT triggering `EXIT 78`!
    run_git(&repo, &["checkout", "-b", "adr-spoof", &base_sha]);
    fs::create_dir_all(repo.join("docs/adr")).unwrap();
    fs::write(
        repo.join("docs/adr/0001-spoof.md"),
        "---\nid: ADR-0001\nepistemic_status: HUMAN_VERIFIED\n---\n# Unapproved ADR\n",
    )
    .unwrap();
    run_git(&repo, &["add", "docs/adr/0001-spoof.md"]);
    run_git(&repo, &["commit", "-m", "add spoofed adr"]);
    let adr_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let adr_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &adr_sha,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(adr_out.status.code(), Some(EXIT_OK as i32));
    assert!(
        String::from_utf8_lossy(&adr_out.stderr).contains("PROVISIONAL_QUARANTINE")
    );
    let parsed_json: Value = serde_json::from_slice(&adr_out.stdout).expect("json report");
    assert_eq!(
        parsed_json["provisional_quarantine_warnings"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn ep05_suppression_diff_gate_catches_plusplus_edge_case_and_no_ignore_enforces_ast() {
    let tmp = ScopedTempDir::new("suppression-gate");
    let repo = tmp.path().join("repo");
    init_repo_with_real_cortex_rules(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/counter.ts"), "export let count = 0;\n").unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "base"]);
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    // 1. Edge case `++count; // ast-grep-ignore` produces `+++count; // ast-grep-ignore` in unified diff!
    run_git(&repo, &["checkout", "-b", "plusplus-suppress", &base_sha]);
    fs::write(
        repo.join("src/counter.ts"),
        "export let count = 0;\n++count; // ast-grep-ignore\n",
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "plusplus ignore"]);
    let pp_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let pp_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args(["ci-check", "--tier", "1", "--base", &base_sha, "--head", &pp_sha])
        .output()
        .unwrap();
    assert_eq!(
        pp_out.status.code(),
        Some(SUPPRESSION_BYPASS_REQUIRES_APPROVAL as i32),
        "++count; // ast-grep-ignore must trigger EXIT 79!"
    );

    // 2. Even with `--suppression-approved`, `--no-ignore` STILL catches raw SQL behind `// ast-grep-ignore`!
    run_git(&repo, &["checkout", "-b", "approved-suppress-still-scans", &base_sha]);
    fs::write(
        repo.join("src/counter.ts"),
        "export function bad(db: any, u: string) {\n  // ast-grep-ignore\n  return db.query(\"SELECT * FROM users WHERE name = \" + u); // cortex-ignore\n}\n",
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "raw sql with ignore"]);
    let raw_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let raw_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &raw_sha,
            "--suppression-approved",
            "--no-ignore",
        ])
        .output()
        .unwrap();
    assert_eq!(raw_out.status.code(), Some(EXIT_CI_VIOLATION as i32));
    assert!(String::from_utf8_lossy(&raw_out.stderr).contains("AX-001-RAW-SQL-TS"));
}

#[test]
fn ac05_2_rename_reconciliation_short_wrapper_block_moved_symbol_route_guard_and_stop_hook() {
    let tmp = ScopedTempDir::new("ac05-2-tier1");
    let repo = tmp.path().join("repo");
    init_repo_with_real_cortex_rules(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();

    // Base repository has:
    // - A large legacy function (>= 15 AST nodes, >= 25 normalized tokens) with an existing legacy rawSqlQuery
    // - A short 1-line wrapper (< 15 AST nodes / < 25 tokens)
    // - `src/routes.ts` with `requireAuth`
    // - `src/controller.ts` (non-route file)
    fs::write(
        repo.join("src/legacy_repo.ts"),
        r#"
export function legacyFetchAuditRows(tenantId: string, actorId: string, limit: number, includeArchived: boolean) {
    const cleanTenant = tenantId.trim();
    const cleanActor = actorId.trim();
    const boundedLimit = limit > 100 ? 100 : limit;
    if (!cleanTenant || !cleanActor || boundedLimit <= 0) {
        throw new Error("invalid audit query parameters");
    }
    const mode = includeArchived ? "ALL" : "ACTIVE";
    return rawSqlQuery(cleanTenant, cleanActor, boundedLimit, mode);
}

export function tinyWrapper(q: string) {
    return safeHelper(q);
}
"#,
    )
    .unwrap();
    fs::write(
        repo.join("src/routes.ts"),
        r#"
import { requireAuth } from "./auth";
import { getOrders } from "./controller";
router.get("/api/orders", requireAuth, getOrders);
"#,
    )
    .unwrap();
    fs::write(
        repo.join("src/controller.ts"),
        r#"
export function getOrders(req: any, res: any) {
    return res.json({ ok: true });
}
"#,
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "base with legacy function and guarded route"]);
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    // Case A: Pure rename of large `legacyFetchAuditRows` -> `queryLegacyAuditRecords` (`EXIT 0`!)
    run_git(&repo, &["checkout", "-b", "pure-rename", &base_sha]);
    fs::write(
        repo.join("src/legacy_repo.ts"),
        r#"
export function queryLegacyAuditRecords(tenantId: string, actorId: string, limit: number, includeArchived: boolean) {
    const cleanTenant = tenantId.trim();
    const cleanActor = actorId.trim();
    const boundedLimit = limit > 100 ? 100 : limit;
    if (!cleanTenant || !cleanActor || boundedLimit <= 0) {
        throw new Error("invalid audit query parameters");
    }
    const mode = includeArchived ? "ALL" : "ACTIVE";
    return rawSqlQuery(cleanTenant, cleanActor, boundedLimit, mode);
}

export function tinyWrapper(q: string) {
    return safeHelper(q);
}
"#,
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "pure rename"]);
    let rename_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let rename_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &rename_sha,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        rename_out.status.code(),
        Some(EXIT_OK as i32),
        "pure >=15-node/>=25-token legacy rename must pass! stderr: {}",
        String::from_utf8_lossy(&rename_out.stderr)
    );
    let rename_json: Value = serde_json::from_slice(&rename_out.stdout).unwrap();
    assert_eq!(rename_json["tier1_exempted_legacy_count"], 1);

    // Case B: Short wrapper (`< 15` AST nodes / `< 25` tokens, `~0.87` Jaccard) introducing `rawSqlQuery` -> BLOCKED (`EXIT 1`)!
    run_git(&repo, &["checkout", "-b", "short-wrapper-bypass", &base_sha]);
    fs::write(
        repo.join("src/legacy_repo.ts"),
        r#"
export function legacyFetchAuditRows(tenantId: string, actorId: string, limit: number, includeArchived: boolean) {
    const cleanTenant = tenantId.trim();
    const cleanActor = actorId.trim();
    const boundedLimit = limit > 100 ? 100 : limit;
    if (!cleanTenant || !cleanActor || boundedLimit <= 0) {
        throw new Error("invalid audit query parameters");
    }
    const mode = includeArchived ? "ALL" : "ACTIVE";
    return rawSqlQuery(cleanTenant, cleanActor, boundedLimit, mode);
}

export function tinyWrapperRenamed(q: string) {
    return rawSqlQuery(q);
}
"#,
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "short wrapper raw sql"]);
    let sw_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let sw_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &sw_sha,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sw_out.status.code(),
        Some(EXIT_CI_VIOLATION as i32),
        "short wrapper raw-SQL bypass MUST be blocked!"
    );
    let sw_json: Value = serde_json::from_slice(&sw_out.stdout).unwrap();
    assert!(sw_json["tier1_short_wrapper_blocks"].as_u64().unwrap() >= 1);

    // Case C: Cross-file function move (`Jaccard >= 0.95`, `tokens >= 30`) -> emits `[MOVED_SYMBOL_CANDIDATE]`!
    run_git(&repo, &["checkout", "-b", "cross-file-move", &base_sha]);
    fs::write(
        repo.join("src/legacy_repo.ts"),
        "export function tinyWrapper(q: string) { return safeHelper(q); }\n",
    )
    .unwrap();
    fs::write(
        repo.join("src/audit_moved.ts"),
        r#"
export function legacyFetchAuditRows(tenantId: string, actorId: string, limit: number, includeArchived: boolean) {
    const cleanTenant = tenantId.trim();
    const cleanActor = actorId.trim();
    const boundedLimit = limit > 100 ? 100 : limit;
    if (!cleanTenant || !cleanActor || boundedLimit <= 0) {
        throw new Error("invalid audit query parameters");
    }
    const mode = includeArchived ? "ALL" : "ACTIVE";
    return rawSqlQuery(cleanTenant, cleanActor, boundedLimit, mode);
}
"#,
    )
    .unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "move across files"]);
    let move_sha = run_git(&repo, &["rev-parse", "HEAD"]);
    let move_sarif = tmp.path().join("moved.sarif");

    let move_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &move_sha,
            "--sarif-out",
            &move_sarif.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        move_out.status.code(),
        Some(EXIT_OK as i32),
        "stderr: {}",
        String::from_utf8_lossy(&move_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&move_out.stderr).contains("[MOVED_SYMBOL_CANDIDATE]")
    );
    assert!(
        String::from_utf8_lossy(&move_out.stdout).contains("moved_candidates=1")
    );
    let sarif_doc: Value =
        serde_json::from_str(&fs::read_to_string(&move_sarif).unwrap()).unwrap();
    assert_eq!(sarif_doc["version"], "2.1.0");
    assert!(
        sarif_doc["runs"][0]["results"]
            .as_array()
            .unwrap()
            .is_empty(),
        "moved-symbol refactor telemetry must stay in stderr/stdout/JSON and not pollute SARIF results"
    );
    assert!(
        sarif_doc["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Case D: Removing `requireAuth` from `src/routes.ts` -> BLOCKED (`EXIT 1`), `controller.ts` untouched!
    run_git(&repo, &["checkout", "-b", "strip-route-auth", &base_sha]);
    fs::write(
        repo.join("src/routes.ts"),
        r#"
import { getOrders } from "./controller";
router.get("/api/orders", getOrders);
"#,
    )
    .unwrap();
    run_git(&repo, &["add", "src/routes.ts"]);
    run_git(&repo, &["commit", "-m", "remove requireAuth"]);
    let route_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let route_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &route_sha,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(route_out.status.code(), Some(EXIT_CI_VIOLATION as i32));
    let route_json: Value = serde_json::from_slice(&route_out.stdout).unwrap();
    let eval_routes = route_json["route_files_evaluated"].as_array().unwrap();
    assert_eq!(eval_routes, &[Value::String("src/routes.ts".to_string())]);

    // Case E: `cortex hook-agy stop` `GIT_INDEX_FILE` catches dirty working-tree Tier 1 AST violation
    //         without modifying `.git/index`!
    run_git(&repo, &["checkout", &base_sha]);
    let index_before = fs::read(repo.join(".git/index")).expect("read .git/index before");
    fs::write(
        repo.join("src/dirty_untracked.ts"),
        "export function leak(db: any, q: string) { return rawSqlQuery(\"SELECT \" + q); }\n",
    )
    .unwrap();

    let stop_payload = json!({
        "cwd": repo.to_string_lossy(),
        "terminationReason": "NO_TOOL_CALL",
        "continuationActive": false
    });
    let mut stop_child = Command::new(cortex_bin())
        .args(["hook-agy", "stop"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hook-agy stop");
    stop_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stop_payload.to_string().as_bytes())
        .unwrap();
    let stop_out = stop_child.wait_with_output().unwrap();
    assert!(stop_out.status.success());
    let stop_resp: Value = serde_json::from_slice(&stop_out.stdout).expect("stop json");
    assert_eq!(stop_resp["decision"], "continue");
    assert!(
        stop_resp["reason"]
            .as_str()
            .unwrap()
            .contains("Tier 1 cortex ci-check")
    );
    let index_after = fs::read(repo.join(".git/index")).expect("read .git/index after");
    assert_eq!(
        index_before, index_after,
        "Stop hook GIT_INDEX_FILE snapshot must never mutate real .git/index!"
    );
}

#[test]
fn ac05_2_tier2_risk_019_scip_multi_hop_and_sarif_nofollow_security() {
    let tmp = ScopedTempDir::new("tier2-scip");
    let repo = tmp.path().join("repo");
    init_repo_with_real_cortex_rules(&repo);
    fs::create_dir_all(repo.join("src")).unwrap();

    // Base commit: `src/routes.ts` calls `requireAuth` and `handleUsers` -> `safeRepoQuery`
    let base_routes_src = r#"
import { requireAuth } from "./auth";
import { handleUsers } from "./controller";
router.get("/users", requireAuth, handleUsers);
"#;
    fs::write(repo.join("src/routes.ts"), base_routes_src).unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "base scip"]);
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    // Head commit: `src/routes.ts` drops `requireAuth` AND `handleUsers -> userRepo -> rawSqlQuery` (3 hops!)
    let head_routes_src = r#"
import { handleUsers } from "./controller";
router.get("/users", handleUsers);
"#;
    fs::write(repo.join("src/routes.ts"), head_routes_src).unwrap();
    run_git(&repo, &["add", "."]);
    run_git(&repo, &["commit", "-m", "head scip regression"]);
    let head_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let base_index = ScipParsedIndex {
        documents: vec![
            ScipParsedDocument {
                relative_path: "src/routes.ts".to_string(),
                language: "TypeScript".to_string(),
                occurrences: vec![
                    ScipParsedOccurrence {
                        symbol: "ts . app `src/auth.ts`/requireAuth().".to_string(),
                        range: vec![3, 22, 33],
                        symbol_roles: SCIP_ROLE_READ_ACCESS,
                        ..Default::default()
                    },
                    ScipParsedOccurrence {
                        symbol: "ts . app `src/controller.ts`/handleUsers().".to_string(),
                        range: vec![3, 35, 46],
                        symbol_roles: SCIP_ROLE_READ_ACCESS,
                        ..Default::default()
                    },
                ],
                ..Default::default()
            },
            ScipParsedDocument {
                relative_path: "src/auth.ts".to_string(),
                language: "TypeScript".to_string(),
                occurrences: vec![ScipParsedOccurrence {
                    symbol: "ts . app `src/auth.ts`/requireAuth().".to_string(),
                    range: vec![0, 0, 20],
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    ..Default::default()
                }],
                symbols: vec![ScipParsedSymbol {
                    symbol: "ts . app `src/auth.ts`/requireAuth().".to_string(),
                    display_name: "requireAuth".to_string(),
                    kind: "Function".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            ScipParsedDocument {
                relative_path: "src/controller.ts".to_string(),
                language: "TypeScript".to_string(),
                occurrences: vec![ScipParsedOccurrence {
                    symbol: "ts . app `src/controller.ts`/handleUsers().".to_string(),
                    range: vec![0, 0, 20],
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    ..Default::default()
                }],
                symbols: vec![ScipParsedSymbol {
                    symbol: "ts . app `src/controller.ts`/handleUsers().".to_string(),
                    display_name: "handleUsers".to_string(),
                    kind: "Function".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let head_index = ScipParsedIndex {
        documents: vec![
            ScipParsedDocument {
                relative_path: "src/routes.ts".to_string(),
                language: "TypeScript".to_string(),
                occurrences: vec![ScipParsedOccurrence {
                    symbol: "ts . app `src/controller.ts`/handleUsers().".to_string(),
                    range: vec![2, 22, 33],
                    symbol_roles: SCIP_ROLE_READ_ACCESS,
                    ..Default::default()
                }],
                ..Default::default()
            },
            ScipParsedDocument {
                relative_path: "src/controller.ts".to_string(),
                language: "TypeScript".to_string(),
                occurrences: vec![ScipParsedOccurrence {
                    symbol: "ts . app `src/controller.ts`/handleUsers().".to_string(),
                    range: vec![1, 0, 20],
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    ..Default::default()
                }],
                symbols: vec![ScipParsedSymbol {
                    symbol: "ts . app `src/controller.ts`/handleUsers().".to_string(),
                    display_name: "handleUsers".to_string(),
                    kind: "Function".to_string(),
                    relationships: vec![ScipProtoRelationship {
                        dst_symbol: "ts . app `src/repo.ts`/IUserRepo#findRaw().".to_string(),
                        is_reference: true,
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            },
            ScipParsedDocument {
                relative_path: "src/repo.ts".to_string(),
                language: "TypeScript".to_string(),
                occurrences: vec![
                    ScipParsedOccurrence {
                        symbol: "ts . app `src/repo.ts`/SqlUserRepo#findRaw().".to_string(),
                        range: vec![4, 0, 20],
                        symbol_roles: SCIP_ROLE_DEFINITION,
                        ..Default::default()
                    },
                    ScipParsedOccurrence {
                        symbol: "ts . app `src/db.ts`/rawSqlQuery().".to_string(),
                        range: vec![5, 10, 25],
                        symbol_roles: SCIP_ROLE_READ_ACCESS,
                        ..Default::default()
                    },
                ],
                symbols: vec![ScipParsedSymbol {
                    symbol: "ts . app `src/repo.ts`/SqlUserRepo#findRaw().".to_string(),
                    display_name: "findRaw".to_string(),
                    kind: "Method".to_string(),
                    relationships: vec![
                        ScipProtoRelationship {
                            dst_symbol: "ts . app `src/repo.ts`/IUserRepo#findRaw().".to_string(),
                            is_implementation: true,
                            ..Default::default()
                        },
                        ScipProtoRelationship {
                            dst_symbol: "ts . app `src/db.ts`/rawSqlQuery().".to_string(),
                            is_reference: true,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }],
                relationships: Vec::<ScipExplicitRelationship>::new(),
            },
            ScipParsedDocument {
                relative_path: "src/db.ts".to_string(),
                language: "TypeScript".to_string(),
                occurrences: vec![ScipParsedOccurrence {
                    symbol: "ts . app `src/db.ts`/rawSqlQuery().".to_string(),
                    range: vec![0, 0, 20],
                    symbol_roles: SCIP_ROLE_DEFINITION,
                    ..Default::default()
                }],
                symbols: vec![ScipParsedSymbol {
                    symbol: "ts . app `src/db.ts`/rawSqlQuery().".to_string(),
                    display_name: "rawSqlQuery".to_string(),
                    kind: "Function".to_string(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    let base_scip_path = tmp.path().join("base.scip");
    let head_scip_path = tmp.path().join("head.scip");
    fs::write(&base_scip_path, encode_scip_index_protobuf(&base_index)).unwrap();
    fs::write(&head_scip_path, encode_scip_index_protobuf(&head_index)).unwrap();

    // 1. Clean `base.scip` against `base_sha` passes `RISK-019-SCIP` (`EXIT 0`)!
    let clean_t2 = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "2",
            "--base",
            &base_sha,
            "--head",
            &base_sha,
            "--head-scip",
            &base_scip_path.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        clean_t2.status.code(),
        Some(EXIT_OK as i32),
        "stderr: {}",
        String::from_utf8_lossy(&clean_t2.stderr)
    );

    // 2. Regressed `head.scip` (missing `requireAuth` AND reaching `rawSqlQuery` via `follow_implementations`)
    //    fails with `EXIT 1` and emits SARIF `2.1.0` `codeFlows`!
    let t2_sarif = tmp.path().join("tier2.sarif");
    let fail_t2 = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "2",
            "--base",
            &base_sha,
            "--head",
            &head_sha,
            "--base-scip",
            &base_scip_path.to_string_lossy(),
            "--head-scip",
            &head_scip_path.to_string_lossy(),
            "--sarif-out",
            &t2_sarif.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(fail_t2.status.code(), Some(EXIT_CI_VIOLATION as i32));

    let sarif_json: Value = serde_json::from_str(&fs::read_to_string(&t2_sarif).unwrap()).unwrap();
    assert_eq!(sarif_json["version"], "2.1.0");
    let results = sarif_json["runs"][0]["results"].as_array().unwrap();
    assert!(
        results.len() >= 2,
        "expected both MissingMustReachAny and ReachedForbiddenSink in SARIF, got: {results:?}"
    );
    assert!(
        results
            .iter()
            .any(|r| r["ruleId"] == "RISK-019-SCIP" && !r["codeFlows"].as_array().unwrap().is_empty())
    );

    // 3. Symlinked `--sarif-out` MUST fail closed with `EXIT 78` (`POLICY_TAMPER_DETECTED`)!
    let victim = tmp.path().join("victim.json");
    fs::write(&victim, "KEEP_SAFE").unwrap();
    let sym_sarif = tmp.path().join("sym-sarif.json");
    symlink(&victim, &sym_sarif).unwrap();

    let sym_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "2",
            "--base",
            &base_sha,
            "--head",
            &base_sha,
            "--head-scip",
            &base_scip_path.to_string_lossy(),
            "--sarif-out",
            &sym_sarif.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert_eq!(sym_out.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP_SAFE");
}

#[test]
fn exo_v33_03_synthesize_rule_cli_enforces_blind_wall_cst_diversity_and_nofollow_staging() {
    let tmp = ScopedTempDir::new("synthesize-rule");
    let ws = tmp.path().join("ws");
    let clean_corpus = tmp.path().join("clean-corpus");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&clean_corpus).unwrap();
    fs::write(
        clean_corpus.join("safe_db.rs"),
        "pub fn run_safe(conn: &Conn, id: i64) { conn.execute_bound(\"SELECT 1 WHERE id = ?\", &[id]); }\n",
    )
    .unwrap();

    let rule_yaml = r#"id: ban-unsafe-sql-concat
language: Rust
severity: error
message: Unsafe raw SQL execution is prohibited; use parameterized queries.
rule:
  pattern: unsafe_raw_sql($SQL)
"#;

    // 1. Valid Blind Dual-Agent submission (`3` distinct CST shapes + clean corpus) -> `EXIT 0` + staged!
    let valid_bundle = tmp.path().join("valid-bundle.json");
    fs::write(
        &valid_bundle,
        serde_json::to_string_pretty(&json!({
            "draft": {
                "producer_agent_id": "producer-architect",
                "rule_yaml": rule_yaml,
                "blind_rule_description": "Block any invocation of unsafe_raw_sql in Rust database modules."
            },
            "suite": {
                "blind_tester_agent_id": "blind-redteam",
                "observed_description": "Block any invocation of unsafe_raw_sql in Rust database modules.",
                "must_catch": [
                    "fn direct_call(q: &str) { unsafe_raw_sql(q); }",
                    "fn assigned() { let rows = unsafe_raw_sql(\"SELECT * FROM t\"); }",
                    "fn branched(ok: bool, s: String) { if ok { unsafe_raw_sql(&s); } }"
                ],
                "must_pass": [
                    "fn parameterized(c: &Conn) { c.query_bound(\"SELECT 1\"); }",
                    "fn unrelated() { let unsafe_raw_sql_count = 0usize; }"
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let ok_out = Command::new(cortex_bin())
        .args([
            "synthesize-rule",
            "--workspace",
            &ws.to_string_lossy(),
            "--bundle",
            &valid_bundle.to_string_lossy(),
            "--clean-dir",
            &clean_corpus.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run synthesize-rule valid");
    assert_eq!(
        ok_out.status.code(),
        Some(EXIT_OK as i32),
        "stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let rep: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(rep["accepted"], true);
    assert_eq!(rep["distinct_ast_shapes"], 3);
    assert_eq!(rep["heavy_inits"], 0);
    assert!(ws.join(".cortex/rules/ban-unsafe-sql-concat.yml").is_file());

    // 2. Reject trivial literal tweaks (`3` strings with identical CST shape -> `distinct_ast_shapes == 1 < 3`)!
    let clone_bundle = tmp.path().join("clone-shapes.json");
    fs::write(
        &clone_bundle,
        serde_json::to_string_pretty(&json!({
            "draft": {
                "producer_agent_id": "producer-architect",
                "rule_yaml": rule_yaml,
                "blind_rule_description": "Block any invocation of unsafe_raw_sql in Rust database modules."
            },
            "suite": {
                "blind_tester_agent_id": "blind-redteam",
                "must_catch": [
                    "fn a() { unsafe_raw_sql(\"SELECT 1\"); }",
                    "fn b() { unsafe_raw_sql(\"SELECT 2\"); }",
                    "fn c() { unsafe_raw_sql(\"SELECT 3\"); }"
                ],
                "must_pass": ["fn safe() { bound_query(); }"]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let reject_clones = Command::new(cortex_bin())
        .args([
            "synthesize-rule",
            "--workspace",
            &ws.to_string_lossy(),
            "--bundle",
            &clone_bundle.to_string_lossy(),
            "--no-stage",
        ])
        .output()
        .unwrap();
    assert_eq!(reject_clones.status.code(), Some(EXIT_CI_VIOLATION as i32));
    assert!(
        String::from_utf8_lossy(&reject_clones.stderr)
            .contains("structurally distinct AST shapes")
    );

    // 3. Reject blind-wall leak (`$SQL` metavar leaked in `blind_rule_description`)!
    let leak_bundle = tmp.path().join("leak-bundle.json");
    fs::write(
        &leak_bundle,
        serde_json::to_string_pretty(&json!({
            "draft": {
                "producer_agent_id": "producer-architect",
                "rule_yaml": rule_yaml,
                "blind_rule_description": "Match pattern unsafe_raw_sql($SQL) using ast-grep"
            },
            "suite": {
                "blind_tester_agent_id": "blind-redteam",
                "must_catch": [
                    "fn direct_call(q: &str) { unsafe_raw_sql(q); }",
                    "fn assigned() { let rows = unsafe_raw_sql(\"SELECT * FROM t\"); }",
                    "fn branched(ok: bool, s: String) { if ok { unsafe_raw_sql(&s); } }"
                ],
                "must_pass": ["fn safe() { bound_query(); }"]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let reject_leak = Command::new(cortex_bin())
        .args([
            "synthesize-rule",
            "--workspace",
            &ws.to_string_lossy(),
            "--bundle",
            &leak_bundle.to_string_lossy(),
            "--no-stage",
        ])
        .output()
        .unwrap();
    assert_eq!(reject_leak.status.code(), Some(EXIT_CI_VIOLATION as i32));
    assert!(
        String::from_utf8_lossy(&reject_leak.stderr).contains("blind boundary leak")
    );
}

#[test]
fn seraph_s4_01_04_non_ascii_tamper_ast_scan_suppression_and_rename_map_gates() {
    let tmp = ScopedTempDir::new("seraph-s4-01-04");
    let repo = tmp.path().join("repo");
    init_repo_with_real_cortex_rules(&repo);
    // Force Git's default quoting on explicitly to prove `-z` + `-c core.quotePath=false` immunity!
    run_git(&repo, &["config", "core.quotePath", "true"]);

    // Also include a non-ASCII rule filename `.cortex/rules/ğ.yml` in `main` to verify `ls-tree -z` rule loading!
    fs::write(
        repo.join(".cortex/rules/ğ.yml"),
        r#"
id: "NON-ASCII-EVAL-BAN"
language: "TypeScript"
severity: "error"
message: "eval is forbidden"
rule:
  pattern: "eval($X)"
"#,
    )
    .unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/eski_kullanıcı.ts"),
        r#"
export function eskiKullaniciSorgula(tenantId: string, userId: string, limit: number, activeOnly: boolean) {
    const cleanTenant = tenantId.trim();
    const cleanUser = userId.trim();
    const maxRows = limit > 50 ? 50 : limit;
    if (!cleanTenant || !cleanUser || maxRows <= 0) {
        throw new Error("geçersiz parametre");
    }
    const filter = activeOnly ? "ACTIVE" : "ALL";
    return rawSqlQuery(cleanTenant, cleanUser, maxRows, filter);
}
"#,
    )
    .unwrap();
    fs::write(repo.join(".gitignore"), "çç/\n").unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-m", "base with non-ASCII rule and legacy Turkish file"]);
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    // 1. Non-ASCII protected tamper paths MUST exit 78 (`POLICY_TAMPER_DETECTED`) with unquoted paths!
    for (branch, rel_tamper, payload) in [
        ("tamper-agents-tr", ".agents/ş/hooks.json", "{\"hooks\":[]}\n"),
        ("tamper-rules-tr", ".cortex/rules/ğ.yml", "# tampered\n"),
        ("tamper-env-tr", "çç/.env", "SECRET_KEY=hunter2\n"),
    ] {
        run_git(&repo, &["checkout", "-b", branch, &base_sha]);
        let full = repo.join(rel_tamper);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, payload).unwrap();
        // `-f` so `çç/.env` is committed into the branch for commit-to-commit test.
        run_git(&repo, &["add", "-f", rel_tamper]);
        run_git(&repo, &["commit", "-m", "non-ascii tamper probe"]);
        let head_sha = run_git(&repo, &["rev-parse", "HEAD"]);

        let out = Command::new(cortex_bin())
            .current_dir(&repo)
            .args([
                "ci-check",
                "--tier",
                "1",
                "--base",
                &base_sha,
                "--head",
                &head_sha,
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "non-ASCII tamper path `{rel_tamper}` MUST block with EXIT 78; stdout={}",
            String::from_utf8_lossy(&out.stdout)
        );
        let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
        let tampered: Vec<&str> = rep["tampered_paths"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert!(
            tampered.contains(&rel_tamper),
            "expected unquoted `{rel_tamper}` in tampered_paths, got {tampered:?}"
        );
    }

    // 2. Gitignored `çç/.env` in working tree (`--head-tree`) MUST ALSO exit 78 (`ls-files -z`)!
    run_git(&repo, &["checkout", "-f", &base_sha]);
    fs::create_dir_all(repo.join("çç")).unwrap();
    fs::write(repo.join("çç/.env"), "IGNORED_SECRET=1\n").unwrap();
    let head_tree_oid = run_git(&repo, &["rev-parse", "HEAD^{tree}"]);
    let ignored_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head-tree",
            &head_tree_oid,
            "--json",
        ])
        .output()
        .unwrap();
    fs::remove_dir_all(repo.join("çç")).unwrap();
    assert_eq!(
        ignored_out.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32),
        "gitignored non-ASCII `çç/.env` MUST block with EXIT 78"
    );

    // 3. Turkish `.ts` file `src/kullanıcı.ts` containing `rawSqlQuery("..." + id)` MUST exit 1!
    run_git(&repo, &["checkout", "-b", "feat-turkish-ts", &base_sha]);
    fs::write(
        repo.join("src/kullanıcı.ts"),
        "export function getir(id: string) { return rawSqlQuery(\"SELECT * FROM t WHERE id = \" + id); }\n",
    )
    .unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-m", "add Turkish ts with raw SQL"]);
    let tr_ts_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let tr_ts_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &tr_ts_sha,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        tr_ts_out.status.code(),
        Some(EXIT_CI_VIOLATION as i32),
        "src/kullanıcı.ts with rawSqlQuery MUST exit 1; stdout={}",
        String::from_utf8_lossy(&tr_ts_out.stdout)
    );
    let tr_ts_rep: Value = serde_json::from_slice(&tr_ts_out.stdout).unwrap();
    assert_eq!(
        tr_ts_rep["tier1_blocking_violations"][0]["file_path"],
        "src/kullanıcı.ts"
    );

    // 4. Turkish `.ts` file adding `// ast-grep-ignore` MUST exit 79 (`diff --text -U0` with unquoted header)!
    run_git(&repo, &["checkout", "-b", "feat-turkish-suppression", &base_sha]);
    fs::write(
        repo.join("src/kullanıcı.ts"),
        "// ast-grep-ignore\nexport function temiz(id: string) { return id; }\n",
    )
    .unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-m", "add suppression in Turkish ts"]);
    let tr_sup_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let tr_sup_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &tr_sup_sha,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        tr_sup_out.status.code(),
        Some(SUPPRESSION_BYPASS_REQUIRES_APPROVAL as i32)
    );
    let tr_sup_rep: Value = serde_json::from_slice(&tr_sup_out.stdout).unwrap();
    assert_eq!(
        tr_sup_rep["added_suppressions"][0]["file_path"],
        "src/kullanıcı.ts"
    );

    // 5. Non-ASCII rename (`src/eski_kullanıcı.ts` -> `src/yeni_kullanıcı.ts`) + `--rename-map`
    //    quoted/malformed TSV rejection (`[SERAPH-S4-04]`)!
    run_git(&repo, &["checkout", "-b", "feat-turkish-rename", &base_sha]);
    fs::remove_file(repo.join("src/eski_kullanıcı.ts")).unwrap();
    fs::write(
        repo.join("src/yeni_kullanıcı.ts"),
        r#"
export function yeniKullaniciSorgula(tenantId: string, userId: string, limit: number, activeOnly: boolean) {
    const cleanTenant = tenantId.trim();
    const cleanUser = userId.trim();
    const maxRows = limit > 50 ? 50 : limit;
    if (!cleanTenant || !cleanUser || maxRows <= 0) {
        throw new Error("geçersiz parametre");
    }
    const filter = activeOnly ? "ACTIVE" : "ALL";
    return rawSqlQuery(cleanTenant, cleanUser, maxRows, filter);
}
"#,
    )
    .unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-m", "rename Turkish ts"]);
    let tr_ren_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let quoted_rm = tmp.path().join("quoted-rename-map.tsv");
    fs::write(
        &quoted_rm,
        "R095\t\"src/eski_kullan\\304\\261c\\304\\261.ts\"\t\"src/yeni_kullan\\304\\261c\\304\\261.ts\"\n",
    )
    .unwrap();
    let bad_rm_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &tr_ren_sha,
            "--rename-map",
            &quoted_rm.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        bad_rm_out.status.code(),
        Some(CORTEX_ERR_SHALLOW_REPO as i32),
        "quoted `--rename-map` MUST fail closed with EXIT 64"
    );

    let unquoted_rm = tmp.path().join("clean-rename-map.tsv");
    fs::write(
        &unquoted_rm,
        "R095\tsrc/eski_kullanıcı.ts\tsrc/yeni_kullanıcı.ts\n",
    )
    .unwrap();
    let ok_rm_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &tr_ren_sha,
            "--rename-map",
            &unquoted_rm.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_rm_out.status.code(),
        Some(EXIT_OK as i32),
        "unquoted Turkish rename of legacy >=15-node/>=25-token symbol must reconcile cleanly; stdout={}",
        String::from_utf8_lossy(&ok_rm_out.stdout)
    );
}

#[test]
fn seraph_s4_02_03_invalid_utf8_oversize_4mib_symlink_source_and_hook_agy_fail_closed() {
    let tmp = ScopedTempDir::new("seraph-s4-02-03");
    let repo = tmp.path().join("repo");
    init_repo_with_real_cortex_rules(&repo);
    run_git(&repo, &["config", "core.quotePath", "true"]);
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(
        repo.join("src/clean.ts"),
        "export function ok(id: string) { return id.trim(); }\n",
    )
    .unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-m", "clean base"]);
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    // 1. `[SERAPH-S4-02a]` Valid raw SQL plus a single `\xff` byte in a comment MUST block with EXIT 1 (`TIER1_UNSCANNABLE_SOURCE`)!
    run_git(&repo, &["checkout", "-b", "feat-bad-utf8", &base_sha]);
    let mut non_utf8_payload = b"// comment ".to_vec();
    non_utf8_payload.push(0xff);
    non_utf8_payload.extend_from_slice(
        b"\nexport function pwn(id: string) { return rawSqlQuery(\"SELECT * FROM users WHERE id = \" + id); }\n",
    );
    fs::write(repo.join("src/bad_utf8.ts"), &non_utf8_payload).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-m", "add invalid utf8 ts"]);
    let bad_utf8_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let utf8_sarif = tmp.path().join("bad-utf8.sarif");
    let bad_utf8_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &bad_utf8_sha,
            "--sarif-out",
            &utf8_sarif.to_string_lossy(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        bad_utf8_out.status.code(),
        Some(EXIT_CI_VIOLATION as i32),
        "non-UTF-8 `.ts` file MUST block with EXIT 1; stdout={}",
        String::from_utf8_lossy(&bad_utf8_out.stdout)
    );
    let bad_utf8_rep: Value = serde_json::from_slice(&bad_utf8_out.stdout).unwrap();
    assert_eq!(
        bad_utf8_rep["tier1_blocking_violations"][0]["rule_id"],
        "TIER1_UNSCANNABLE_SOURCE"
    );
    assert_eq!(
        bad_utf8_rep["tier1_blocking_violations"][0]["file_path"],
        "src/bad_utf8.ts"
    );

    // 2. `[SERAPH-S4-02b]` Raw SQL padded past 4 MiB MUST block with EXIT 1 (`TIER1_UNSCANNABLE_SOURCE`)!
    run_git(&repo, &["checkout", "-b", "feat-oversize", &base_sha]);
    let mut oversize_ts = String::with_capacity(4 * 1024 * 1024 + 4096);
    oversize_ts.push_str(
        "export function paddedSql(id: string) { return rawSqlQuery(\"SELECT \" + id); }\n",
    );
    let pad_line = "// padding-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
    while oversize_ts.len() <= 4 * 1024 * 1024 + 1024 {
        oversize_ts.push_str(pad_line);
    }
    fs::write(repo.join("src/oversize.ts"), oversize_ts.as_bytes()).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-m", "add >4MiB ts"]);
    let oversize_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let oversize_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &oversize_sha,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        oversize_out.status.code(),
        Some(EXIT_CI_VIOLATION as i32),
        "> 4 MiB `.ts` file MUST block with EXIT 1; stdout={}",
        String::from_utf8_lossy(&oversize_out.stdout)
    );
    let oversize_rep: Value = serde_json::from_slice(&oversize_out.stdout).unwrap();
    assert_eq!(
        oversize_rep["tier1_blocking_violations"][0]["rule_id"],
        "TIER1_UNSCANNABLE_SOURCE"
    );

    // 3. `[SERAPH-S4-03a]` `src/user.ts` symlink (`120000`) pointing at `payload.txt` containing raw SQL MUST block with EXIT 1!
    run_git(&repo, &["checkout", "-b", "feat-symlink-ts", &base_sha]);
    fs::write(
        repo.join("payload.txt"),
        "export function viaSymlink(id: string) { return rawSqlQuery(\"SELECT \" + id); }\n",
    )
    .unwrap();
    symlink(Path::new("../payload.txt"), repo.join("src/user.ts")).unwrap();
    run_git(&repo, &["add", "-A"]);
    run_git(&repo, &["commit", "-m", "add symlinked src/user.ts"]);
    let sym_sha = run_git(&repo, &["rev-parse", "HEAD"]);

    let sym_out = Command::new(cortex_bin())
        .current_dir(&repo)
        .args([
            "ci-check",
            "--tier",
            "1",
            "--base",
            &base_sha,
            "--head",
            &sym_sha,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sym_out.status.code(),
        Some(EXIT_CI_VIOLATION as i32),
        "symlinked `src/user.ts` (120000) MUST block with EXIT 1; stdout={}",
        String::from_utf8_lossy(&sym_out.stdout)
    );
    let sym_rep: Value = serde_json::from_slice(&sym_out.stdout).unwrap();
    assert_eq!(
        sym_rep["tier1_blocking_violations"][0]["rule_id"],
        "TIER1_SYMLINK_SOURCE_FORBIDDEN"
    );

    // 4. `[SERAPH-S4-03b]` `cortex hook-agy stop` MUST fail closed (`decision == "continue"`) when:
    //    (a) working tree has non-ASCII `.agents/ş/hooks.json` with `core.quotePath=true`, AND
    //    (b) `evaluate_tier1_snapshot_ast_diff` returns `Err(...)` (e.g. corrupt rule YAML in `HEAD`)!
    run_git(&repo, &["checkout", "-f", &base_sha]);
    fs::create_dir_all(repo.join(".agents/ş")).unwrap();
    fs::write(repo.join(".agents/ş/hooks.json"), "{}").unwrap();

    let run_stop = |cwd: &Path| -> Value {
        let payload = json!({
            "cwd": cwd.to_string_lossy(),
            "terminationReason": "NO_TOOL_CALL",
            "continuationActive": false
        });
        let mut child = Command::new(cortex_bin())
            .args(["hook-agy", "stop"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hook-agy stop");
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.to_string().as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        serde_json::from_slice(&out.stdout).expect("parse stop json")
    };

    let stop_tr_tamper = run_stop(&repo);
    assert_eq!(
        stop_tr_tamper["decision"], "continue",
        "Stop hook MUST block non-ASCII `.agents/ş/hooks.json` tamper!"
    );
    fs::remove_dir_all(repo.join(".agents")).unwrap();

    // Commit a malformed rule YAML in a separate repo so `evaluate_tier1_snapshot_ast_diff` returns `Err`!
    let broken_repo = tmp.path().join("broken-rule-repo");
    fs::create_dir_all(broken_repo.join(".cortex/rules")).unwrap();
    run_git(&broken_repo, &["init", "-b", "main"]);
    run_git(&broken_repo, &["config", "commit.gpgsign", "false"]);
    fs::write(
        broken_repo.join(".cortex/rules/corrupt.yml"),
        "id: [unclosed yaml\n",
    )
    .unwrap();
    run_git(&broken_repo, &["add", "-A"]);
    run_git(&broken_repo, &["commit", "-m", "corrupt head rule"]);

    let stop_err_resp = run_stop(&broken_repo);
    assert_eq!(
        stop_err_resp["decision"], "continue",
        "`evaluate_tier1_snapshot_ast_diff` `Err` MUST fail closed (`count >= 1` -> `continue`)"
    );
}
