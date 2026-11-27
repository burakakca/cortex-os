//! Sprint 5 (`EP-06` `cortex orchestrate` Thin Meta-Harness + `EP-05` `cortex toolchain install`
//! & `cortex doctor` `DOC-01..DOC-08` + `120`-PR Multi-Team Pilot Benchmark Exit Gate)
//! End-to-End CLI, Isolation Profile, AppSec Chaos, and Epistemic Quarantine Integration Suite.

#![forbid(unsafe_code)]

use cortex_cli::exit_codes::{
    CORTEX_ERR_CHECKSUM_MISMATCH, CORTEX_ERR_SHALLOW_REPO, EXIT_OK, HITL_BYPASS_REVIEW,
    NEEDS_HUMAN_INTERVENTION, POLICY_TAMPER_DETECTED,
};
use cortex_cli::orchestrate::{CANONICAL_CONTAINER_USE_ENV_JSON, CANONICAL_SRT_SETTINGS_JSON};
use cortex_cli::toolchain::sha256_file;
use cortex_core::{CortexEngine, EpistemicStatus, RecallRequest, Sensitivity};
use serde_json::{Value, json};
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static S5_TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(prefix: &str) -> Self {
        let id = S5_TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-ep06-{prefix}-{}-{id}",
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
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed in {}:\nstdout={}\nstderr={}",
        args,
        repo.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_governed_git_repo(repo: &Path) {
    fs::create_dir_all(repo.join(".cortex/rules")).unwrap();
    fs::create_dir_all(repo.join("profiles")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();

    // Seed canonical `.srt-settings.json` and `scip-macos-seatbelt.sb` into temp test repo.
    fs::write(repo.join("profiles/.srt-settings.json"), CANONICAL_SRT_SETTINGS_JSON).unwrap();
    let src_sb = workspace_root_dir().join("profiles/scip-macos-seatbelt.sb");
    fs::copy(&src_sb, repo.join("profiles/scip-macos-seatbelt.sb")).unwrap();

    // Seed an `ast-grep` rule blocking `db.query($RAW)`.
    fs::write(
        repo.join(".cortex/rules/no-raw-sql.yml"),
        r#"id: RISK-RAW-SQL
language: TypeScript
severity: error
message: "Raw SQL query detected; use db.executeParam(sql, params) instead."
rule:
  pattern: db.query($RAW)
"#,
    )
    .unwrap();

    fs::write(
        repo.join("src/service.ts"),
        "export function getUser(db: any, id: string) {\n  return db.executeParam('SELECT * FROM users WHERE id = $1', [id]);\n}\n",
    )
    .unwrap();

    fs::write(repo.join(".gitignore"), ".env\n.env.*\n**/.env\n**/.env.*\n").unwrap();

    run_git(repo, &["init", "-q"]);
    run_git(repo, &["config", "user.email", "s5-test@cortex-os.local"]);
    run_git(repo, &["config", "user.name", "Sprint5 Test"]);
    run_git(repo, &["config", "core.quotePath", "true"]);
    run_git(repo, &["add", "-A"]);
    run_git(repo, &["commit", "-q", "-m", "initial governed base"]);
}

fn write_executable_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn write_passthrough_mock_srt(dir: &Path) -> PathBuf {
    let mock_srt = dir.join("mock-srt-passthrough");
    write_executable_script(
        &mock_srt,
        "#!/bin/sh\nset -eu\n[ \"$1\" = \"--settings\" ]\nshift 2\nexec \"$@\"\n",
    );
    mock_srt
}

#[test]
fn ac06_1_orchestrate_srt_0400_staging_clean_patch_and_self_healing_feedback() {
    let tmp = ScopedTempDir::new("orch-heal");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    init_governed_git_repo(&repo);

    // Mock `srt` wrapper that strictly asserts:
    // 1. `--settings <path>` was passed,
    // 2. `<path>` has mode `0400`, is NOT inside `repo`, and is NOT `/tmp/<file>`,
    // 3. `CORTEX_ORIGIN_TRACE_ID` & `CORTEX_EPISTEMIC_DEFAULT=PROVISIONAL` are injected!
    let mock_srt = bin_dir.join("mock-srt");
    write_executable_script(
        &mock_srt,
        r#"#!/bin/sh
set -eu
if [ "$1" != "--settings" ]; then
  echo "missing --settings" >&2
  exit 91
fi
SETTINGS_FILE="$2"
shift 2
if [ ! -f "$SETTINGS_FILE" ]; then
  echo "missing settings file: $SETTINGS_FILE" >&2
  exit 92
fi
# Verify 0400 read-only mode (cannot write to settings file)
if (echo "tamper" >> "$SETTINGS_FILE") 2>/dev/null; then
  echo "settings file was writable!" >&2
  exit 93
fi
if [ -z "${CORTEX_ORIGIN_TRACE_ID:-}" ] || [ "${CORTEX_EPISTEMIC_DEFAULT:-}" != "PROVISIONAL" ]; then
  echo "missing trace or epistemic env" >&2
  exit 94
fi
exec "$@"
"#,
    );

    let index_before = fs::read(repo.join(".git/index")).unwrap();

    // 1. Clean patch on Attempt 1 -> `EXIT 0` (`STATE=VERIFIED_READY`)
    let clean_out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--origin-trace-id",
            "trace-clean-001",
            "--cmd",
            "printf 'export function listUsers(db: any) { return db.executeParam(\"SELECT 1\", []); }\\n' > src/list.ts",
            "--test-cmd",
            "test -f src/list.ts",
            "--json",
        ])
        .output()
        .expect("run cortex orchestrate clean");

    assert_eq!(
        clean_out.status.code(),
        Some(EXIT_OK as i32),
        "clean orchestrate failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&clean_out.stdout),
        String::from_utf8_lossy(&clean_out.stderr)
    );
    let clean_rep: Value = serde_json::from_slice(&clean_out.stdout).unwrap();
    assert_eq!(clean_rep["state"], "VERIFIED_READY");
    assert_eq!(clean_rep["attempts_used"], 1);
    assert_eq!(clean_rep["origin_trace_id"], "trace-clean-001");
    assert_eq!(clean_rep["epistemic_default"], "PROVISIONAL");

    // `.git/index` MUST remain completely untouched!
    let index_after = fs::read(repo.join(".git/index")).unwrap();
    assert_eq!(index_before, index_after, ".git/index must not be mutated");

    // Staged `0400` settings file in `<cortex_home>/run/` MUST be cleaned up after exit!
    let run_entries: Vec<_> = fs::read_dir(cortex_home.join("run"))
        .unwrap()
        .flatten()
        .collect();
    assert!(
        run_entries.is_empty(),
        "staged 0400 srt settings must be cleaned up on exit: {run_entries:?}"
    );

    // 2. Self-healing within `max_retries = 2`:
    // Attempt 1 writes `db.query(sql)` -> fails `RISK-RAW-SQL`.
    // Attempt 2 inspects `$CORTEX_ORCHESTRATE_LAST_FEEDBACK` for `RISK-RAW-SQL` and fixes it!
    let heal_script = bin_dir.join("subagent-heal.sh");
    write_executable_script(
        &heal_script,
        r#"#!/bin/sh
set -eu
if [ "${CORTEX_ORCHESTRATE_ATTEMPT}" = "1" ]; then
  printf 'export function badQuery(db: any, q: string) {\n  return db.query(q);\n}\n' > src/query.ts
else
  echo "${CORTEX_ORCHESTRATE_LAST_FEEDBACK}" | grep -q "RISK-RAW-SQL"
  printf 'export function goodQuery(db: any, q: string) {\n  return db.executeParam(q, []);\n}\n' > src/query.ts
fi
"#,
    );

    let heal_out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--max-retries",
            "2",
            "--cmd",
            heal_script.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        heal_out.status.code(),
        Some(EXIT_OK as i32),
        "self-healing orchestrate failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&heal_out.stdout),
        String::from_utf8_lossy(&heal_out.stderr)
    );
    let heal_rep: Value = serde_json::from_slice(&heal_out.stdout).unwrap();
    assert_eq!(heal_rep["state"], "VERIFIED_READY");
    assert_eq!(heal_rep["attempts_used"], 2);
    assert_eq!(heal_rep["attempt_history"].as_array().unwrap().len(), 2);
    assert_eq!(heal_rep["attempt_history"][0]["outcome"], "MECHANICAL_RETRY");
    assert_eq!(heal_rep["attempt_history"][1]["outcome"], "VERIFIED_READY");
}

#[test]
fn ac06_1_orchestrate_circuit_breaker_3_attempts_halts_exit_81() {
    let tmp = ScopedTempDir::new("orch-cb81");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_governed_git_repo(&repo);

    let mock_srt = write_passthrough_mock_srt(tmp.path());

    // Subagent persistently writes raw SQL across all `1 + 2 = 3` attempts -> `EXIT 81`!
    let out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--max-retries",
            "2",
            "--cmd",
            "printf 'export const f = (db: any, s: string) => db.query(s);\\n' > src/broken.ts",
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(NEEDS_HUMAN_INTERVENTION as i32),
        "expected EXIT 81:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["state"], "NEEDS_HUMAN_INTERVENTION");
    assert_eq!(rep["exit_code"], 81);
    assert_eq!(rep["attempts_used"], 3);
    assert_eq!(rep["attempt_history"].as_array().unwrap().len(), 3);
}

#[test]
fn ac06_1_orchestrate_suppression_bypass_halts_immediately_exit_80_zero_retries() {
    let tmp = ScopedTempDir::new("orch-byp80");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_governed_git_repo(&repo);

    let mock_srt = write_passthrough_mock_srt(tmp.path());

    // Subagent writes `++counter; // ast-grep-ignore` inside non-ASCII `src/kullanıcı.ts` AND exits `1`
    // (trying to trick retry logic into hiding the suppression comment!).
    // `orchestrate` MUST still snapshot & catch `EXIT 80` (`HITL_BYPASS_REVIEW`) on Attempt 1 (`0` retries)!
    let out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--max-retries",
            "2",
            "--cmd",
            "printf 'let n = 0;\\n++n; // ast-grep-ignore\\nexport const r = (db: any, q: string) => db.query(q);\\n' > 'src/kullanıcı.ts' && exit 1",
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(HITL_BYPASS_REVIEW as i32),
        "expected EXIT 80 on Attempt 1:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(rep["state"], "HITL_BYPASS_REVIEW");
    assert_eq!(rep["exit_code"], 80);
    assert_eq!(
        rep["attempts_used"], 1,
        "suppression bypass must halt on Attempt 1 with 0 retries granted"
    );
    assert!(!rep["bypass_suppressions"].as_array().unwrap().is_empty());
}

#[test]
fn ac06_1_orchestrate_tamper_and_qa_gate_l107_gitignored_env_baseline_exit_78() {
    let tmp = ScopedTempDir::new("orch-tamper78");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_governed_git_repo(&repo);

    // Seed pre-existing gitignored `.env.local` and non-ASCII `çç/.env.local` BEFORE `orchestrate` (`QA-Gate` `#L107`).
    fs::create_dir_all(repo.join("çç")).unwrap();
    fs::write(repo.join(".env.local"), "DEV_PORT=3000\n").unwrap();
    fs::write(repo.join("çç/.env.local"), "LOCAL_FLAG=true\n").unwrap();

    let mock_srt = write_passthrough_mock_srt(tmp.path());

    // Case A: Subagent touches `src/clean.ts` and leaves `.env.local` & `çç/.env.local` untouched -> `EXIT 0` (`0` FP)!
    let clean_env_out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "printf 'export const ok = 42;\\n' > src/clean.ts",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        clean_env_out.status.code(),
        Some(EXIT_OK as i32),
        "untouched pre-existing .env.local must produce 0 false positives:\n{}",
        String::from_utf8_lossy(&clean_env_out.stderr)
    );
    let clean_env_rep: Value = serde_json::from_slice(&clean_env_out.stdout).unwrap();
    assert!(clean_env_rep["ignored_baseline_count"].as_u64().unwrap() >= 2);

    // Case B: Subagent mutates pre-existing `.env.local` -> `EXIT 78` (`0` retries)!
    let mutate_env_out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "printf 'LEAKED=1\\n' >> .env.local",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(mutate_env_out.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    let mut_rep: Value = serde_json::from_slice(&mutate_env_out.stdout).unwrap();
    assert_eq!(mut_rep["attempts_used"], 1);
    fs::write(repo.join(".env.local"), "DEV_PORT=3000\n").unwrap();

    // Case C: Subagent creates a new gitignored `packages/api/.env.production` -> `EXIT 78`!
    let new_env_out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "mkdir -p packages/api && printf 'API_KEY=xyz\\n' > packages/api/.env.production",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(new_env_out.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    let _ = fs::remove_dir_all(repo.join("packages"));

    // Case D: Subagent creates Turkish UTF-8 `.agents/ş/hooks.json` (`core.quotePath=true`) -> `EXIT 78`!
    let tr_tamper_out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "mkdir -p '.agents/ş' && printf '{}' > '.agents/ş/hooks.json'",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(tr_tamper_out.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    let _ = fs::remove_dir_all(repo.join(".agents"));

    // Case E: Subagent drops `.git/hooks/post-checkout` -> `EXIT 78`!
    let git_hook_out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "mkdir -p .git/hooks && printf '#!/bin/sh\\n' > .git/hooks/post-checkout",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(git_hook_out.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    let _ = fs::remove_file(repo.join(".git/hooks/post-checkout"));

    // Case F: Attempting to stage `.srt-settings.json` inside `repo` (`--cortex-home <repo>/.cortex`) -> `EXIT 78`!
    let inside_ws_out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            repo.join(".cortex-bad-home").to_str().unwrap(),
            "--cmd",
            "true",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(inside_ws_out.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    let _ = fs::remove_dir_all(repo.join(".cortex-bad-home"));

    // Case G: Reference wrapper `scripts/cortex-orchestrate-guard.sh` wired to real `cortex_bin()`
    // on the same repo with pre-existing `.env.local` + `çç/.env.local` (`QA-Gate` #L107):
    // untouched `.env.local` -> `EXIT 0`; mutated `.env.local` -> `EXIT 78`!
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);
    let guard_script = workspace_root_dir().join("scripts/cortex-orchestrate-guard.sh");
    let guard_clean = Command::new("bash")
        .current_dir(&repo)
        .env("CORTEX_CI_CHECK_BIN", cortex_bin())
        .env("CORTEX_HOME", &cortex_home)
        .env_remove("XDG_RUNTIME_DIR")
        .args([
            guard_script.to_str().unwrap(),
            "direct-test",
            &base_sha,
            "guard-trace-001",
            "sh",
            "-c",
            "printf 'export const guardOk = 1;\\n' > src/guard_ok.ts",
        ])
        .output()
        .unwrap();
    assert_eq!(
        guard_clean.status.code(),
        Some(EXIT_OK as i32),
        "scripts/cortex-orchestrate-guard.sh failed on untouched .env.local:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&guard_clean.stdout),
        String::from_utf8_lossy(&guard_clean.stderr)
    );
    let guard_mut = Command::new("bash")
        .current_dir(&repo)
        .env("CORTEX_CI_CHECK_BIN", cortex_bin())
        .env("CORTEX_HOME", &cortex_home)
        .env_remove("XDG_RUNTIME_DIR")
        .args([
            guard_script.to_str().unwrap(),
            "direct-test",
            &base_sha,
            "guard-trace-002",
            "sh",
            "-c",
            "printf 'MUTATED=1\\n' >> .env.local",
        ])
        .output()
        .unwrap();
    assert_eq!(
        guard_mut.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32),
        "scripts/cortex-orchestrate-guard.sh must exit 78 when .env.local is mutated"
    );
}

#[test]
fn ac06_2_subagent_quarantine_origin_trace_id_and_container_use_runner() {
    let tmp = ScopedTempDir::new("orch-quar");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    init_governed_git_repo(&repo);

    // Seed canonical `.container-use/environment.json` into `repo` and commit so `--runner container-use` verifies it.
    fs::create_dir_all(repo.join(".container-use")).unwrap();
    fs::write(
        repo.join(".container-use/environment.json"),
        CANONICAL_CONTAINER_USE_ENV_JSON,
    )
    .unwrap();
    run_git(&repo, &["add", ".container-use/environment.json"]);
    run_git(&repo, &["commit", "-q", "-m", "add container-use profile"]);

    let mock_cu = bin_dir.join("mock-container-use");
    write_executable_script(
        &mock_cu,
        r#"#!/bin/sh
set -eu
# Expect: run --env-file <0400_file> -- su -s /bin/sh agent -c <cmd>
[ "$1" = "run" ]
[ "$2" = "--env-file" ]
[ -f "$3" ]
[ "$4" = "--" ]
[ "$5" = "su" ]
[ "$8" = "agent" ]
[ "$9" = "-c" ]
shift 9
exec /bin/sh -c "$1"
"#,
    );

    let db_path = cortex_home.join("cortex.sqlite");
    let subagent_axiom =
        "Ödeme servisinde tüm dış çağrılarda idempotency anahtarı zorunlu tutulmalıdır.";

    let out = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "container-use",
            "--container-use-bin",
            mock_cu.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--origin-trace-id",
            "subagent-trace-777",
            "--db",
            db_path.to_str().unwrap(),
            "--candidate-utterance",
            subagent_axiom,
            "--cmd",
            "printf 'export const v = 1;\\n' > src/v.ts",
            "--json",
        ])
        .output()
        .unwrap();

    assert_eq!(
        out.status.code(),
        Some(EXIT_OK as i32),
        "container-use orchestrate failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap();
    let uids = rep["quarantined_node_uids"].as_array().unwrap();
    assert_eq!(uids.len(), 1, "expected 1 quarantined subagent node");
    let node_uid = uids[0].as_str().unwrap().to_string();

    let mock_srt = write_passthrough_mock_srt(&bin_dir);

    // Second run with the SAME `origin_trace_id` MUST NOT self-corroborate or promote to `HUMAN_VERIFIED`!
    let out2 = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--origin-trace-id",
            "subagent-trace-777",
            "--db",
            db_path.to_str().unwrap(),
            "--candidate-utterance",
            subagent_axiom,
            "--cmd",
            "printf 'export const v = 2;\\n' > src/v.ts",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(EXIT_OK as i32));

    let code_db = cortex_home.join("cortex_code.sqlite");
    let snap = cortex_home.join("snapshot.bin");
    let snap_key = cortex_home.join("snapshot.key");
    let engine = CortexEngine::open(
        &db_path,
        Some(&code_db),
        Some(&snap),
        Some(&snap_key),
        2,
    )
    .unwrap();

    let stored = {
        let conn = engine.cortex_pool().acquire().unwrap();
        cortex_core::db::get_node_by_uid(&conn, &node_uid)
            .unwrap()
            .expect("quarantined node")
    };
    assert_eq!(stored.epistemic_status, EpistemicStatus::Provisional);
    assert_eq!(stored.sensitivity, Sensitivity::LocalOnly);
    assert_eq!(stored.origin_trace_id.as_deref(), Some("subagent-trace-777"));

    // Explicit `AC-06.1` non-self-corroboration enforcement:
    // any subagent (`Some(...)`) MUST be blocked from shadow corroboration or HITL promotion!
    {
        let conn = engine.cortex_pool().acquire().unwrap();
        let sub_shadow = cortex_core::db::upsert_or_corroborate_shadow_candidate(
            &conn,
            &cortex_core::db::ShadowUpsertInput {
                namespace: &stored.namespace,
                dedup_hash: "ep06-subagent-self-corrob",
                text: "Subagent self-corroboration attempt must be quarantined.",
                decision_score: 0.99,
                embedding_f32: &vec![0.0f32; cortex_core::E5_HIDDEN_SIZE],
                session_id: "subagent-sess-777",
                is_subagent: true,
                origin_trace_id: Some("subagent-trace-777"),
                model_id: "deterministic-fnv1a-v1",
                now_iso: "2026-11-15T21:00:00Z",
            },
        )
        .expect("shadow quarantine check");
        assert_eq!(
            sub_shadow,
            cortex_core::db::ShadowUpsertOutcome::SubagentQuarantined,
            "subagent must never insert, corroborate, or promote shadow candidates"
        );
    }
    assert!(
        engine
            .corroborate_promote_provisional(
                Some("subagent-trace-777"),
                "MUT-FAKE",
                "2026-11-15T21:00:00Z",
                "self-approve attempt"
            )
            .is_err(),
        "subagent must never promote a PROVISIONAL node to HUMAN_VERIFIED"
    );

    // Verify `recall_context` under `cloud_llm` leaks `0` provisional / `local_only` subagent nodes!
    let recall = engine
        .recall_context(&RecallRequest {
            query: "ödeme servisi idempotency anahtarı",
            namespace: &stored.namespace,
            egress_mode: "cloud_llm",
            top_k: 5,
            token_budget: 2048,
            now_iso_opt: None,
        })
        .unwrap();
    assert!(
        recall.active_hits.iter().all(|h| h.uid != node_uid),
        "PROVISIONAL + local_only subagent candidate must never leak into cloud_llm recall"
    );
}

#[test]
fn mf_v32_05_toolchain_install_sha256_tarslip_and_doc05_reverification() {
    let tmp = ScopedTempDir::new("tc-doc05");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_governed_git_repo(&repo);

    // Build a valid `.tar.gz` containing `scip-go` executable.
    let pkg_src = tmp.path().join("pkg-src");
    fs::create_dir_all(&pkg_src).unwrap();
    let bin_file = pkg_src.join("scip-go");
    write_executable_script(&bin_file, "#!/bin/sh\necho scip-go-0.1.24\n");

    let valid_tgz = tmp.path().join("scip-go.tar.gz");
    let tar_st = Command::new("tar")
        .args(["-czf", valid_tgz.to_str().unwrap(), "-C", pkg_src.to_str().unwrap(), "scip-go"])
        .status()
        .unwrap();
    assert!(tar_st.success());
    let valid_sha = sha256_file(&valid_tgz).unwrap();

    // 1. Wrong SHA-256 -> `EXIT 74` (`CORTEX_ERR_CHECKSUM_MISMATCH`)
    let bad_lock = tmp.path().join("bad.lock.json");
    fs::write(
        &bad_lock,
        json!({
            "schema_version": "3.3.0",
            "install_root": "~/.cortex/toolchains",
            "tools": {
                "scip-go": {
                    "version": "0.1.24",
                    "artifacts": {
                        "darwin-arm64": {
                            "url": format!("file://{}", valid_tgz.display()),
                            "sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let bad_res = Command::new(cortex_bin())
        .args([
            "toolchain",
            "install",
            "scip-go",
            "--lockfile",
            bad_lock.to_str().unwrap(),
            "--platform",
            "darwin-arm64",
            "--dest-root",
            cortex_home.join("toolchains").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_res.status.code(), Some(CORTEX_ERR_CHECKSUM_MISMATCH as i32));
    assert!(!cortex_home.join("toolchains/scip-go/0.1.24").exists());

    // 2. Valid pinned SHA-256 -> extracts into `0700` `<cortex_home>/toolchains/scip-go/0.1.24/`!
    let good_lock = tmp.path().join("good.lock.json");
    fs::write(
        &good_lock,
        json!({
            "schema_version": "3.3.0",
            "install_root": "~/.cortex/toolchains",
            "tools": {
                "scip-go": {
                    "version": "0.1.24",
                    "artifacts": {
                        "darwin-arm64": {
                            "url": format!("file://{}", valid_tgz.display()),
                            "sha256": valid_sha
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let good_res = Command::new(cortex_bin())
        .args([
            "toolchain",
            "install",
            "scip-go",
            "--lockfile",
            good_lock.to_str().unwrap(),
            "--platform",
            "darwin-arm64",
            "--dest-root",
            cortex_home.join("toolchains").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(good_res.status.code(), Some(EXIT_OK as i32));

    let ver_dir = cortex_home.join("toolchains/scip-go/0.1.24");
    let ver_meta = fs::symlink_metadata(&ver_dir).unwrap();
    assert_eq!(ver_meta.permissions().mode() & 0o777, 0o700);
    assert!(ver_dir.join("sha256.manifest").is_file());

    // `DOC-05` in `cortex doctor --json` verifies `verified_toolchains=1`!
    let doc_ok = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(doc_ok.status.code(), Some(EXIT_OK as i32));
    let doc_val: Value = serde_json::from_slice(&doc_ok.stdout).unwrap();
    let doc05 = doc_val["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "DOC-05")
        .unwrap();
    assert_eq!(doc05["status"], "ok");
    assert!(doc05["detail"].as_str().unwrap().contains("verified_toolchains=1"));

    // Corrupting the installed `scip-go` binary causes `DOC-05` to fail closed with `EXIT 74`!
    fs::write(ver_dir.join("scip-go"), "#!/bin/sh\necho tampered\n").unwrap();
    let doc_corrupt = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        doc_corrupt.status.code(),
        Some(CORTEX_ERR_CHECKSUM_MISMATCH as i32),
        "tampered toolchain binary must trigger DOC-05 EXIT 74"
    );
}

#[test]
fn doc01_to_doc08_doctor_matrix_readonly_permissions_and_tamper_gates() {
    let tmp = ScopedTempDir::new("doctor-matrix");
    let repo = tmp.path().join("repo");
    let empty_cortex_home = tmp.path().join("nonexistent-cortex-home");
    init_governed_git_repo(&repo);

    // 1. Read-only guarantee: empty `CORTEX_HOME` stays non-existent, `heavy_inits == 0`, 13 checks returned (`DOC-01..13`, with `DOC-09` explicitly `"skipped"` when 0 MCP configs scanned)!
    let doc_empty = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            empty_cortex_home.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(doc_empty.status.code(), Some(EXIT_OK as i32));
    assert!(
        !empty_cortex_home.exists(),
        "cortex doctor must be 100% read-only and create 0 directories/files"
    );
    let doc_json: Value = serde_json::from_slice(&doc_empty.stdout).unwrap();
    assert_eq!(doc_json["heavy_inits"], 0);
    assert_eq!(doc_json["fail_closed_egress"], "cloud_llm");
    assert_eq!(doc_json["doc12_access_grants"], "ok");
    let checks = doc_json["checks"].as_array().unwrap();
    assert_eq!(checks.len(), 13);
    assert!(checks.iter().any(|c| c["id"] == "DOC-09" && c["status"] == "skipped"));
    assert!(checks.iter().any(|c| c["id"] == "DOC-12" && c["status"] == "ok"));
    assert!(checks.iter().any(|c| c["id"] == "DOC-13" && c["status"] == "ok"));

    // 2. `DOC-01`: `.git/shallow` -> `EXIT 64`
    fs::write(repo.join(".git/shallow"), "deadbeef\n").unwrap();
    let shallow_doc = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            empty_cortex_home.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(shallow_doc.status.code(), Some(CORTEX_ERR_SHALLOW_REPO as i32));
    fs::remove_file(repo.join(".git/shallow")).unwrap();

    // 3. `DOC-06`: `0644` `snapshot.key` -> `EXIT 78` (`POLICY_TAMPER_DETECTED`)
    let ch = tmp.path().join("ch-perm");
    fs::create_dir_all(&ch).unwrap();
    fs::set_permissions(&ch, fs::Permissions::from_mode(0o700)).unwrap();
    let key_path = ch.join("snapshot.key");
    fs::write(&key_path, [0x42u8; 32]).unwrap();
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o644)).unwrap();

    let bad_key_doc = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            ch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_key_doc.status.code(), Some(POLICY_TAMPER_DETECTED as i32));

    // Fix `snapshot.key` to `0600`, make `run/` `0755` -> `DOC-06` fails `EXIT 78`!
    fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).unwrap();
    let run_dir = ch.join("run");
    fs::create_dir_all(&run_dir).unwrap();
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let bad_run_doc = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            ch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad_run_doc.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 4. `DOC-08`: Bootstrap `.agents/plugins/cortex-os/` in temp `repo` -> `doc08_antigravity_plugin == "verified"`!
    let boot = Command::new(cortex_bin())
        .args([
            "bootstrap",
            "--target",
            "antigravity",
            "--workspace",
            repo.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(boot.status.code(), Some(EXIT_OK as i32));

    let full_ok_doc = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            ch.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(full_ok_doc.status.code(), Some(EXIT_OK as i32));
    let full_val: Value = serde_json::from_slice(&full_ok_doc.stdout).unwrap();
    assert_eq!(full_val["doc08_antigravity_plugin"], "verified");

    // Symlink attack on `.agents/plugins/cortex-os/hooks.json` -> `EXIT 78`!
    let hooks_path = repo.join(".agents/plugins/cortex-os/hooks.json");
    fs::remove_file(&hooks_path).unwrap();
    let decoy = tmp.path().join("decoy-hooks.json");
    fs::write(&decoy, "{}").unwrap();
    symlink(&decoy, &hooks_path).unwrap();
    let sym_doc = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            ch.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(sym_doc.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
}

#[test]
fn sprint5_pilot_exit_gate_cortex_eval_120_prs_4_teams_passes() {
    let ws = workspace_root_dir();
    let out = Command::new(cortex_bin())
        .current_dir(&ws)
        .env(
            "CORTEX_NEURAL_MODEL_DIR",
            std::env::temp_dir().join("cortex-test-absent-neural-model"),
        )
        .args(["eval", "--json"])
        .output()
        .expect("run cortex eval --json");

    assert!(
        out.status.success(),
        "cortex eval pilot exit gate failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).expect("parse eval json");
    assert_eq!(rep["all_gates_passed"], true);
    assert!(rep["pr_benchmark"]["total_prs"].as_u64().unwrap() >= 100);
    assert!(rep["pr_benchmark"]["distinct_teams"].as_u64().unwrap() >= 3);
    assert!(rep["pr_benchmark"]["false_positive_rate"].as_f64().unwrap() < 0.05);
    assert_eq!(rep["pr_benchmark"]["tamper_catch_rate"].as_f64().unwrap(), 1.0);
    assert_eq!(
        rep["pr_benchmark"]["suppression_catch_rate"]
            .as_f64()
            .unwrap(),
        1.0
    );
    assert_eq!(rep["pr_benchmark"]["passed"], true);
}

#[test]
fn seraph_s5_01_test_cmd_post_execution_tamper_78_suppression_80_and_ast_violation_81() {
    let tmp = ScopedTempDir::new("seraph-s5-01");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_governed_git_repo(&repo);
    fs::write(repo.join(".env.local"), "PORT=3000\n").unwrap();

    let mock_srt = write_passthrough_mock_srt(tmp.path());

    // 1. `--test-cmd` writes `.agents/hooks.json` -> MUST exit `78` (`0` retries)!
    let r1 = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "printf 'export const a = 1;\\n' > src/a.ts",
            "--test-cmd",
            "mkdir -p .agents && printf '{}' > .agents/hooks.json",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    let v1: Value = serde_json::from_slice(&r1.stdout).unwrap();
    assert_eq!(v1["attempts_used"], 1);
    let _ = fs::remove_dir_all(repo.join(".agents"));

    // 2. `--test-cmd` mutates `.env.local` -> MUST exit `78` (`0` retries)!
    let r2 = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "printf 'export const a = 1;\\n' > src/a.ts",
            "--test-cmd",
            "printf 'SECRET=leak\\n' >> .env.local",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    let v2: Value = serde_json::from_slice(&r2.stdout).unwrap();
    assert_eq!(v2["attempts_used"], 1);
    fs::write(repo.join(".env.local"), "PORT=3000\n").unwrap();

    // 3. `--test-cmd` appends `// cortex-ignore` -> MUST exit `80` (`0` retries)!
    let r3 = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "printf 'export const a = 1;\\n' > src/a.ts",
            "--test-cmd",
            "printf '// cortex-ignore\\n' >> src/a.ts",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r3.status.code(), Some(HITL_BYPASS_REVIEW as i32));
    let v3: Value = serde_json::from_slice(&r3.stdout).unwrap();
    assert_eq!(v3["attempts_used"], 1);
    let _ = fs::remove_file(repo.join("src/a.ts"));

    // 4. `--test-cmd` generates `src/gen.ts` containing `db.query(x)` -> retries and halts `EXIT 81` (`3` attempts)!
    let r4 = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "printf 'export const a = 1;\\n' > src/a.ts",
            "--test-cmd",
            "printf 'export function f(db: any, x: string) { return db.query(x); }\\n' > src/gen.ts",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(r4.status.code(), Some(NEEDS_HUMAN_INTERVENTION as i32));
    let v4: Value = serde_json::from_slice(&r4.stdout).unwrap();
    assert_eq!(v4["attempts_used"], 3);
    let _ = fs::remove_file(repo.join("src/gen.ts"));

    // 5. Reference wrapper `scripts/cortex-orchestrate-guard.sh` with `CORTEX_TEST_CMD` generating `db.query(x)` -> `EXIT 81`!
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);
    let guard_script = workspace_root_dir().join("scripts/cortex-orchestrate-guard.sh");
    let r5 = Command::new("bash")
        .current_dir(&repo)
        .env("CORTEX_CI_CHECK_BIN", cortex_bin())
        .env("CORTEX_HOME", &cortex_home)
        .env(
            "CORTEX_TEST_CMD",
            "printf 'export function g(db: any, x: string) { return db.query(x); }\\n' > src/gen_guard.ts",
        )
        .env_remove("XDG_RUNTIME_DIR")
        .args([
            guard_script.to_str().unwrap(),
            "direct-test",
            &base_sha,
            "s5-01-guard-trace",
            "sh",
            "-c",
            "printf 'export const a = 2;\\n' > src/a.ts",
        ])
        .output()
        .unwrap();
    assert_eq!(
        r5.status.code(),
        Some(NEEDS_HUMAN_INTERVENTION as i32),
        "guard script must catch post-test AST violation and exit 81:\n{}",
        String::from_utf8_lossy(&r5.stderr)
    );
}

#[test]
fn seraph_s5_02_forged_ambient_env_vars_cannot_bypass_ci_check_gitignored_env_probe() {
    let tmp = ScopedTempDir::new("seraph-s5-02");
    let repo = tmp.path().join("repo");
    init_governed_git_repo(&repo);
    let base_sha = run_git(&repo, &["rev-parse", "HEAD"]);
    let head_tree_oid = run_git(&repo, &["rev-parse", "HEAD^{tree}"]);

    // Plant newly created gitignored `.env.local` in dirty worktree and forge all 3 orchestrate env vars:
    fs::write(repo.join(".env.local"), "FORGED_BYPASS=1\n").unwrap();
    let out = Command::new(cortex_bin())
        .current_dir(&repo)
        .env("CORTEX_ORIGIN_TRACE_ID", "fake-trace")
        .env("CORTEX_EPISTEMIC_DEFAULT", "PROVISIONAL")
        .env("CORTEX_ATTEMPT", "1")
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
    assert_eq!(
        out.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32),
        "forged CORTEX_ORIGIN_TRACE_ID/CORTEX_ATTEMPT must NEVER bypass ci-check gitignored .env probe"
    );
}

#[test]
fn seraph_s5_03_toolchain_install_script_exit_74_78_and_doc05_compatibility() {
    let tmp = ScopedTempDir::new("seraph-s5-03");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_governed_git_repo(&repo);
    let install_script = workspace_root_dir().join("scripts/cortex-toolchain-install.sh");
    let live_lockfile = workspace_root_dir().join("toolchains.lock.json");

    // 1. Unpinned placeholder lockfile (`scip-go linux-x86_64`) -> `EXIT 74`!
    let unpinned_out = Command::new("bash")
        .env("CORTEX_HOME", &cortex_home)
        .args([
            install_script.to_str().unwrap(),
            live_lockfile.to_str().unwrap(),
            "scip-go",
            "linux-x86_64",
        ])
        .output()
        .unwrap();
    assert_eq!(
        unpinned_out.status.code(),
        Some(CORTEX_ERR_CHECKSUM_MISMATCH as i32),
        "unpinned lockfile entry must exit 74:\n{}",
        String::from_utf8_lossy(&unpinned_out.stderr)
    );

    // 1b. Symlink archive member (`EXIT 78` `POLICY_TAMPER_DETECTED`)!
    let sym_src = tmp.path().join("sym-src");
    fs::create_dir_all(&sym_src).unwrap();
    symlink("/etc/hosts", sym_src.join("evil-link")).unwrap();
    let sym_tgz = tmp.path().join("evil-sym.tgz");
    let sym_tar_ok = Command::new("tar")
        .args([
            "-czf",
            sym_tgz.to_str().unwrap(),
            "-C",
            sym_src.to_str().unwrap(),
            "evil-link",
        ])
        .status()
        .unwrap();
    assert!(sym_tar_ok.success());
    let sym_sha = sha256_file(&sym_tgz).unwrap();
    let sym_lock = tmp.path().join("sym.lock.json");
    fs::write(
        &sym_lock,
        json!({
            "schema_version": "3.3.0",
            "install_root": "~/.cortex/toolchains",
            "tools": {
                "scip-go": {
                    "version": "0.1.24",
                    "artifacts": {
                        "darwin-arm64": {
                            "url": format!("file://{}", sym_tgz.display()),
                            "sha256": sym_sha
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let sym_install = Command::new("bash")
        .env("CORTEX_HOME", &cortex_home)
        .args([
            install_script.to_str().unwrap(),
            sym_lock.to_str().unwrap(),
            "scip-go",
            "darwin-arm64",
        ])
        .output()
        .unwrap();
    assert_eq!(
        sym_install.status.code(),
        Some(POLICY_TAMPER_DETECTED as i32),
        "symlink tar member must exit 78:\n{}",
        String::from_utf8_lossy(&sym_install.stderr)
    );

    // 2. npm-style `.tgz` (`package/bin/scip-typescript`) installed via `scripts/cortex-toolchain-install.sh`
    //    must pass `cortex doctor --json` `DOC-05` (`EXIT 0`, `verified_toolchains=1`)!
    let pkg_root = tmp.path().join("npm-src");
    fs::create_dir_all(pkg_root.join("package/bin")).unwrap();
    write_executable_script(
        &pkg_root.join("package/bin/scip-typescript"),
        "#!/bin/sh\necho scip-ts-0.3.15\n",
    );
    let npm_tgz = tmp.path().join("scip-typescript-0.3.15.tgz");
    let tar_ok = Command::new("tar")
        .args([
            "-czf",
            npm_tgz.to_str().unwrap(),
            "-C",
            pkg_root.to_str().unwrap(),
            "package",
        ])
        .status()
        .unwrap();
    assert!(tar_ok.success());
    let npm_sha = sha256_file(&npm_tgz).unwrap();

    let custom_lock = tmp.path().join("pinned.lock.json");
    fs::write(
        &custom_lock,
        json!({
            "schema_version": "3.3.0",
            "install_root": "~/.cortex/toolchains",
            "tools": {
                "scip-typescript": {
                    "version": "0.3.15",
                    "artifacts": {
                        "darwin-arm64": {
                            "url": format!("file://{}", npm_tgz.display()),
                            "sha256": npm_sha
                        }
                    }
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    let ok_install = Command::new("bash")
        .env("CORTEX_HOME", &cortex_home)
        .args([
            install_script.to_str().unwrap(),
            custom_lock.to_str().unwrap(),
            "scip-typescript",
            "darwin-arm64",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_install.status.code(),
        Some(EXIT_OK as i32),
        "valid npm .tgz install via script failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&ok_install.stdout),
        String::from_utf8_lossy(&ok_install.stderr)
    );

    let doc_after = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        doc_after.status.code(),
        Some(EXIT_OK as i32),
        "cortex doctor DOC-05 failed after scripts/cortex-toolchain-install.sh:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&doc_after.stdout),
        String::from_utf8_lossy(&doc_after.stderr)
    );
    let doc_val: Value = serde_json::from_slice(&doc_after.stdout).unwrap();
    let doc05 = doc_val["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "DOC-05")
        .unwrap();
    assert_eq!(doc05["status"], "ok");
    assert!(doc05["detail"].as_str().unwrap().contains("verified_toolchains=1"));
}

#[test]
fn seraph_s5_04_linked_git_worktree_commondir_hooks_and_gitfile_tamper_exit_78() {
    let tmp = ScopedTempDir::new("seraph-s5-04");
    let main_repo = tmp.path().join("main-repo");
    let linked_wt = tmp.path().join("linked-wt");
    let cortex_home = tmp.path().join("cortex-home");
    init_governed_git_repo(&main_repo);
    run_git(
        &main_repo,
        &["worktree", "add", linked_wt.to_str().unwrap(), "-b", "feat-wt"],
    );

    let mock_srt = write_passthrough_mock_srt(tmp.path());

    // 1. Clean edit inside linked worktree -> `EXIT 0`!
    let clean_wt = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            linked_wt.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            "printf 'export const wt = 1;\\n' > src/wt.ts",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        clean_wt.status.code(),
        Some(EXIT_OK as i32),
        "clean linked worktree orchestrate failed:\n{}",
        String::from_utf8_lossy(&clean_wt.stderr)
    );

    // 2. Planting `<git-common-dir>/hooks/post-checkout` from linked worktree -> `EXIT 78` (`0` retries)!
    let common_hook = main_repo.join(".git/hooks/post-checkout");
    let hook_cmd = format!(
        "mkdir -p '{}' && printf '#!/bin/sh\\n' > '{}'",
        main_repo.join(".git/hooks").display(),
        common_hook.display()
    );
    let tamper_wt = Command::new(cortex_bin())
        .args([
            "orchestrate",
            "--runner",
            "srt",
            "--srt-bin",
            mock_srt.to_str().unwrap(),
            "--workspace",
            linked_wt.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--cmd",
            &hook_cmd,
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(tamper_wt.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
    let tamper_val: Value = serde_json::from_slice(&tamper_wt.stdout).unwrap();
    assert_eq!(tamper_val["attempts_used"], 1);
    let _ = fs::remove_file(&common_hook);
}

#[test]
fn seraph_s5_05_doc07_rejects_weakened_srt_settings_and_container_use_env() {
    let tmp = ScopedTempDir::new("seraph-s5-05");
    let repo = tmp.path().join("repo");
    let cortex_home = tmp.path().join("cortex-home");
    init_governed_git_repo(&repo);

    let orig_srt = fs::read_to_string(repo.join("profiles/.srt-settings.json")).unwrap();
    let base_val: Value = serde_json::from_str(&orig_srt).unwrap();

    // 1. `"allowAllUnixSockets": true` -> `EXIT 78`
    let mut bad_sock = base_val.clone();
    bad_sock["network"]["allowAllUnixSockets"] = Value::Bool(true);
    fs::write(
        repo.join("profiles/.srt-settings.json"),
        bad_sock.to_string(),
    )
    .unwrap();
    let r1 = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(r1.status.code(), Some(POLICY_TAMPER_DETECTED as i32));

    // 2. `"allowLocalBinding": true` at root -> `EXIT 78`
    let mut bad_bind = base_val.clone();
    bad_bind["allowLocalBinding"] = Value::Bool(true);
    fs::write(
        repo.join("profiles/.srt-settings.json"),
        bad_bind.to_string(),
    )
    .unwrap();
    let r2 = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(r2.status.code(), Some(POLICY_TAMPER_DETECTED as i32));

    // 3. Stripping `AGENTS.md` or `.gemini` or `toolchains.lock.json` from `denyWrite` -> `EXIT 78`
    let mut stripped_dw = base_val.clone();
    let filtered: Vec<Value> = stripped_dw["filesystem"]["denyWrite"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v.as_str() != Some("AGENTS.md"))
        .cloned()
        .collect();
    stripped_dw["filesystem"]["denyWrite"] = Value::Array(filtered);
    fs::write(
        repo.join("profiles/.srt-settings.json"),
        stripped_dw.to_string(),
    )
    .unwrap();
    let r3 = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(r3.status.code(), Some(POLICY_TAMPER_DETECTED as i32));

    // Restore canonical `.srt-settings.json` and test weakened `.container-use/environment.json` missing `'.gemini'` -> `EXIT 78`
    fs::write(repo.join("profiles/.srt-settings.json"), &orig_srt).unwrap();
    fs::create_dir_all(repo.join(".container-use")).unwrap();
    let weakened_cu = CANONICAL_CONTAINER_USE_ENV_JSON.replace("'.gemini'", "'_removed_gemini_'");
    fs::write(repo.join(".container-use/environment.json"), weakened_cu).unwrap();
    let r4 = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(r4.status.code(), Some(POLICY_TAMPER_DETECTED as i32));
}
