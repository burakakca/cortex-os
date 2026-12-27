//! CORTEX-OS v3.8.1 Phase 3 Runtime, `DOC-05` Model Integrity, Exit Codes (`74`/`78`),
//! CWD Lockfile Removal, and `HISTORICAL_V380_HASHES` Upgrade Integration Tests (`ADR-0007`).

#![forbid(unsafe_code)]

use cortex_cli::exit_codes::{
    CORTEX_ERR_CHECKSUM_MISMATCH, CORTEX_ERR_SHALLOW_REPO, EXIT_OK, POLICY_TAMPER_DETECTED,
};
use cortex_cli::harnesses::skills_templates::SKILL_CORTEX_WORKFLOW_MD;
use cortex_cli::neural_embed::artifacts::{
    target_ort_dylib_pin_key, target_weights_filename, DEFAULT_MODEL_SUBDIR, ORT_DYLIB_FILE,
    ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64, TOKENIZER_FILE_PRIMARY, WEIGHTS_FILE_ORT,
};
use cortex_cli::upgrade::catalog::HISTORICAL_V380_HASHES;
use cortex_cli::upgrade::{plan_upgrade, UpgradeClass, UpgradeOptions};
use cortex_core::sha256_hex;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "cx-v381-rt-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn repo_eval_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .join("eval")
}

fn init_clean_git_repo(repo: &Path) {
    fs::create_dir_all(repo).expect("mkdir repo");
    assert!(
        Command::new("git")
            .current_dir(repo)
            .args(["init", "-q", "-b", "main"])
            .status()
            .expect("git init")
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(repo)
            .args(["config", "user.name", "Cortex Test"])
            .status()
            .expect("git config name")
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(repo)
            .args(["config", "user.email", "test@cortex.local"])
            .status()
            .expect("git config email")
            .success()
    );
    fs::write(repo.join("README.md"), "# test\n").expect("write readme");
    assert!(
        Command::new("git")
            .current_dir(repo)
            .args(["add", "README.md"])
            .status()
            .expect("git add")
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(repo)
            .args(["commit", "-q", "-m", "chore: initial"])
            .status()
            .expect("git commit")
            .success()
    );
}

fn write_0600(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).expect("write file");
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
}

fn mkdir_0700(path: &Path) {
    fs::create_dir_all(path).expect("mkdir");
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
}

fn seed_valid_model_dir(
    cortex_home: &Path,
    model_id: &str,
    artifacts: &[(&str, &str, &[u8])], // (disk_filename, lockfile_pin_key, bytes)
) -> PathBuf {
    mkdir_0700(cortex_home);
    let models_dir = cortex_home.join("models");
    mkdir_0700(&models_dir);
    let model_dir = models_dir.join(model_id);
    mkdir_0700(&model_dir);

    let mut manifest_map: BTreeMap<&str, String> = BTreeMap::new();
    let mut lock_artifacts = serde_json::Map::new();

    for &(disk_name, lock_key, bytes) in artifacts {
        write_0600(&model_dir.join(disk_name), bytes);
        let digest = sha256_hex(bytes);
        manifest_map.insert(disk_name, digest.clone());
        lock_artifacts.insert(
            lock_key.to_string(),
            json!({
                "url": format!("file:///offline/{disk_name}"),
                "sha256": digest,
            }),
        );
    }

    let mut manifest = String::new();
    for (fname, digest) in &manifest_map {
        manifest.push_str(&format!("{digest}  {fname}\n"));
    }
    write_0600(&model_dir.join("sha256.manifest"), manifest.as_bytes());

    let lock_json = json!({
        "schema_version": "3.8.0",
        "models": {
            model_id: {
                "version": "1.0.0",
                "artifacts": Value::Object(lock_artifacts),
            }
        }
    });
    let mut lock_bytes = serde_json::to_vec_pretty(&lock_json).expect("serialize lockfile");
    lock_bytes.push(b'\n');
    write_0600(&model_dir.join("toolchains.lock.json"), &lock_bytes);

    model_dir
}

fn run_doctor_json(repo: &Path, cortex_home: &Path) -> (i32, Value) {
    let out = Command::new(cortex_bin())
        .args([
            "doctor",
            "--workspace",
            repo.to_str().unwrap(),
            "--cortex-home",
            cortex_home.to_str().unwrap(),
            "--json",
        ])
        .env_remove("CORTEX_NEURAL_MODEL_DIR")
        .env_remove("CORTEX_TOOLCHAINS_LOCKFILE")
        .output()
        .expect("run cortex doctor");
    let code = out.status.code().unwrap_or(-1);
    let val: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid doctor JSON (exit={code}): {e}\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (code, val)
}

fn find_doc05(report: &Value) -> &Value {
    report["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["id"] == "DOC-05")
        .expect("DOC-05 check")
}

#[test]
fn doc05_models_absent_is_readonly_exit_0_and_stateless_zero_db() {
    let tmp = ScopedTempDir::new("doc05-absent");
    let repo = tmp.path.join("repo");
    init_clean_git_repo(&repo);
    let nonexistent_home = tmp.path.join("never-created-cortex-home");

    let (code, report) = run_doctor_json(&repo, &nonexistent_home);
    assert_eq!(code, EXIT_OK as i32, "report={report}");
    assert_eq!(report["exit_code"].as_u64(), Some(0));
    assert_eq!(
        report["heavy_inits"].as_u64(),
        Some(0),
        "DOC-05 must preserve StatelessZeroDb (heavy_inits == 0)"
    );
    let doc05 = find_doc05(&report);
    assert_eq!(doc05["status"], "ok");
    assert!(
        doc05["detail"]
            .as_str()
            .unwrap()
            .contains("models=absent (deterministic fallback)"),
        "expected models=absent detail, got: {}",
        doc05["detail"]
    );
    assert!(
        fs::symlink_metadata(&nonexistent_home).is_err(),
        "cortex doctor must create 0 files/dirs when CORTEX_HOME is absent"
    );

    // Empty 0700 `$CORTEX_HOME/models/` directory also reports `models=absent` and EXIT 0.
    let empty_home = tmp.path.join("empty-models-home");
    mkdir_0700(&empty_home);
    mkdir_0700(&empty_home.join("models"));
    let (code_empty, report_empty) = run_doctor_json(&repo, &empty_home);
    assert_eq!(code_empty, EXIT_OK as i32, "report={report_empty}");
    assert_eq!(report_empty["heavy_inits"].as_u64(), Some(0));
    assert!(
        find_doc05(&report_empty)["detail"]
            .as_str()
            .unwrap()
            .contains("models=absent (deterministic fallback)")
    );
    assert_eq!(
        fs::read_dir(empty_home.join("models")).unwrap().count(),
        0,
        "doctor must remain strictly read-only"
    );
}

#[test]
fn doc05_verified_models_corruption_unlisted_symlink_and_bad_permissions() {
    let tmp = ScopedTempDir::new("doc05-models");
    let repo = tmp.path.join("repo");
    init_clean_git_repo(&repo);
    let cortex_home = tmp.path.join("cortex-home");

    let weights_name = target_weights_filename();
    let weights_bytes = b"synthetic-e5-weights-payload-v381";
    let tok_bytes = b"synthetic-sentencepiece-payload-v381";
    let model_dir = seed_valid_model_dir(
        &cortex_home,
        DEFAULT_MODEL_SUBDIR,
        &[
            (weights_name, weights_name, weights_bytes),
            (TOKENIZER_FILE_PRIMARY, TOKENIZER_FILE_PRIMARY, tok_bytes),
        ],
    );

    // 1. Valid single installed model -> verified_models=1, EXIT 0, heavy_inits=0.
    let (code, report) = run_doctor_json(&repo, &cortex_home);
    assert_eq!(code, EXIT_OK as i32, "report={report}");
    assert_eq!(report["heavy_inits"].as_u64(), Some(0));
    let doc05 = find_doc05(&report);
    assert_eq!(doc05["status"], "ok");
    assert!(
        doc05["detail"].as_str().unwrap().contains("verified_models=1"),
        "detail={}",
        doc05["detail"]
    );

    // 2. Generic 2nd model with arch-qualified Linux GNU ORT pin -> verified_models=2, EXIT 0.
    let ort_pin_key = target_ort_dylib_pin_key().unwrap_or(ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64);
    let second_model_dir = seed_valid_model_dir(
        &cortex_home,
        "nli-cross-encoder",
        &[
            (WEIGHTS_FILE_ORT, WEIGHTS_FILE_ORT, b"onnx-nli-bytes"),
            (TOKENIZER_FILE_PRIMARY, TOKENIZER_FILE_PRIMARY, b"sp-nli-bytes"),
            (ORT_DYLIB_FILE, ort_pin_key, b"elf-ort-bytes"),
        ],
    );
    let (code2, report2) = run_doctor_json(&repo, &cortex_home);
    assert_eq!(code2, EXIT_OK as i32, "report={report2}");
    assert!(
        find_doc05(&report2)["detail"]
            .as_str()
            .unwrap()
            .contains("verified_models=2"),
        "detail={}",
        find_doc05(&report2)["detail"]
    );
    fs::remove_dir_all(&second_model_dir).expect("remove second model");

    // 3. 1-byte corrupted weight -> EXIT 74 (CORTEX_ERR_CHECKSUM_MISMATCH).
    let mut bad_weights = weights_bytes.to_vec();
    bad_weights[0] ^= 0x01;
    write_0600(&model_dir.join(weights_name), &bad_weights);
    let (code_corrupt, report_corrupt) = run_doctor_json(&repo, &cortex_home);
    assert_eq!(
        code_corrupt,
        CORTEX_ERR_CHECKSUM_MISMATCH as i32,
        "corrupted weight must return EXIT 74: {report_corrupt}"
    );
    assert_eq!(find_doc05(&report_corrupt)["status"], "failed");
    write_0600(&model_dir.join(weights_name), weights_bytes);

    // 4. Unlisted extra file inside `<model_dir>` -> EXIT 78 (POLICY_TAMPER_DETECTED).
    let unlisted = model_dir.join("unexpected_extra.bin");
    write_0600(&unlisted, b"unlisted");
    let (code_unlisted, report_unlisted) = run_doctor_json(&repo, &cortex_home);
    assert_eq!(
        code_unlisted,
        POLICY_TAMPER_DETECTED as i32,
        "unlisted file must return EXIT 78: {report_unlisted}"
    );
    assert_eq!(find_doc05(&report_unlisted)["status"], "failed");
    fs::remove_file(&unlisted).expect("remove unlisted");

    // 5. Leftover `.stage-*` directory inside `$CORTEX_HOME/models/` -> EXIT 78.
    let stale_stage = cortex_home.join("models").join(".stage-multilingual-e5-small-deadbeef");
    mkdir_0700(&stale_stage);
    let (code_stage, report_stage) = run_doctor_json(&repo, &cortex_home);
    assert_eq!(
        code_stage,
        POLICY_TAMPER_DETECTED as i32,
        "stale staging dir must return EXIT 78: {report_stage}"
    );
    fs::remove_dir_all(&stale_stage).expect("remove stale stage");

    // 6. Symlinked artifact inside `<model_dir>` -> EXIT 78.
    let outside = tmp.path.join("outside_weights.bin");
    write_0600(&outside, weights_bytes);
    fs::remove_file(model_dir.join(weights_name)).expect("rm weights");
    symlink(&outside, model_dir.join(weights_name)).expect("symlink weights");
    let (code_sym, report_sym) = run_doctor_json(&repo, &cortex_home);
    assert_eq!(
        code_sym,
        POLICY_TAMPER_DETECTED as i32,
        "symlinked artifact must return EXIT 78: {report_sym}"
    );
    fs::remove_file(model_dir.join(weights_name)).expect("rm symlink");
    write_0600(&model_dir.join(weights_name), weights_bytes);

    // 7. Bad file permission (`0644`) -> EXIT 78.
    fs::set_permissions(model_dir.join(weights_name), fs::Permissions::from_mode(0o644)).unwrap();
    let (code_fperm, report_fperm) = run_doctor_json(&repo, &cortex_home);
    assert_eq!(
        code_fperm,
        POLICY_TAMPER_DETECTED as i32,
        "0644 weight file must return EXIT 78: {report_fperm}"
    );
    fs::set_permissions(model_dir.join(weights_name), fs::Permissions::from_mode(0o600)).unwrap();

    // 8. Bad directory permission (`0755`) -> EXIT 78.
    fs::set_permissions(&model_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let (code_dperm, report_dperm) = run_doctor_json(&repo, &cortex_home);
    assert_eq!(
        code_dperm,
        POLICY_TAMPER_DETECTED as i32,
        "0755 model_dir must return EXIT 78: {report_dperm}"
    );
    fs::set_permissions(&model_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 9. Placeholder SHA-256 in `<model_dir>/toolchains.lock.json` -> EXIT 74.
    let placeholder_lock = json!({
        "schema_version": "3.8.0",
        "models": {
            DEFAULT_MODEL_SUBDIR: {
                "version": "1.0.0",
                "artifacts": {
                    weights_name: { "sha256": "REPLACE_WITH_SHA256_WEIGHTS" },
                    TOKENIZER_FILE_PRIMARY: { "sha256": sha256_hex(tok_bytes) }
                }
            }
        }
    });
    write_0600(
        &model_dir.join("toolchains.lock.json"),
        &serde_json::to_vec_pretty(&placeholder_lock).unwrap(),
    );
    let (code_ph, report_ph) = run_doctor_json(&repo, &cortex_home);
    assert_eq!(
        code_ph,
        CORTEX_ERR_CHECKSUM_MISMATCH as i32,
        "placeholder pin must return EXIT 74: {report_ph}"
    );
}

#[test]
fn eval_embedder_neural_exit_codes_74_78_64_and_cwd_lockfile_rejected() {
    let tmp = ScopedTempDir::new("eval-exits");
    let eval_dir = repo_eval_dir();
    let ugate = eval_dir.join("sprint2_ugate_corpus.json");
    let recall = eval_dir.join("sprint2_recall_corpus.json");
    let pr = eval_dir.join("sprint5_pr_benchmark.json");

    let run_eval = |cortex_home: &Path, cwd: &Path| {
        Command::new(cortex_bin())
            .current_dir(cwd)
            .args([
                "eval",
                "--embedder",
                "neural",
                "--ugate-corpus",
                ugate.to_str().unwrap(),
                "--recall-corpus",
                recall.to_str().unwrap(),
                "--pr-corpus",
                pr.to_str().unwrap(),
            ])
            .env("CORTEX_HOME", cortex_home)
            .env_remove("CORTEX_NEURAL_MODEL_DIR")
            .env_remove("CORTEX_TOOLCHAINS_LOCKFILE")
            .output()
            .expect("run cortex eval")
    };

    // 1. Absent weights -> EXIT 64 with exact actionable install guidance.
    let empty_home = tmp.path.join("empty-home");
    mkdir_0700(&empty_home);
    let absent_out = run_eval(&empty_home, &tmp.path);
    assert_eq!(
        absent_out.status.code(),
        Some(CORTEX_ERR_SHALLOW_REPO as i32),
        "absent weights must return EXIT 64; stderr={}",
        String::from_utf8_lossy(&absent_out.stderr)
    );
    let absent_stderr = String::from_utf8_lossy(&absent_out.stderr);
    assert!(
        absent_stderr.contains(
            "Run: cortex toolchain install multilingual-e5-small (or for air-gapped hosts: cortex toolchain install multilingual-e5-small --from-dir <DIR>)"
        ),
        "missing actionable install command in stderr: {absent_stderr}"
    );

    #[cfg(feature = "embed-runtime")]
    {
        // 2. Untrusted CWD `./toolchains.lock.json` MUST NOT be used -> EXIT 74 (missing trusted lockfile).
        let weights_name = target_weights_filename();
        let weights_bytes = b"synthetic-weights-cwd-test";
        let tok_bytes = b"synthetic-tok-cwd-test";
        let cortex_home = tmp.path.join("cortex-home");
        let model_dir = seed_valid_model_dir(
            &cortex_home,
            DEFAULT_MODEL_SUBDIR,
            &[
                (weights_name, weights_name, weights_bytes),
                (TOKENIZER_FILE_PRIMARY, TOKENIZER_FILE_PRIMARY, tok_bytes),
            ],
        );
        let cwd_dir = tmp.path.join("untrusted-cwd");
        mkdir_0700(&cwd_dir);
        let saved_lock = fs::read(model_dir.join("toolchains.lock.json")).expect("read lock");
        write_0600(&cwd_dir.join("toolchains.lock.json"), &saved_lock);
        fs::remove_file(model_dir.join("toolchains.lock.json")).expect("remove model lock");

        let cwd_out = run_eval(&cortex_home, &cwd_dir);
        assert_eq!(
            cwd_out.status.code(),
            Some(CORTEX_ERR_CHECKSUM_MISMATCH as i32),
            "CWD ./toolchains.lock.json must be ignored and fail closed with EXIT 74; stderr={}",
            String::from_utf8_lossy(&cwd_out.stderr)
        );

        // Restore model-scoped lockfile for tamper/checksum checks.
        write_0600(&model_dir.join("toolchains.lock.json"), &saved_lock);

        // 3. 1-byte corrupted weight -> EXIT 74 (CORTEX_ERR_CHECKSUM_MISMATCH).
        let mut bad_w = weights_bytes.to_vec();
        bad_w[0] ^= 0xFF;
        write_0600(&model_dir.join(weights_name), &bad_w);
        let corrupt_out = run_eval(&cortex_home, &tmp.path);
        assert_eq!(
            corrupt_out.status.code(),
            Some(CORTEX_ERR_CHECKSUM_MISMATCH as i32),
            "checksum mismatch must map to EXIT 74; stderr={}",
            String::from_utf8_lossy(&corrupt_out.stderr)
        );
        write_0600(&model_dir.join(weights_name), weights_bytes);

        // 4. Symlinked weight -> EXIT 78 (POLICY_TAMPER_DETECTED).
        let external = tmp.path.join("external_weights");
        write_0600(&external, weights_bytes);
        fs::remove_file(model_dir.join(weights_name)).expect("rm weights");
        symlink(&external, model_dir.join(weights_name)).expect("symlink weights");
        let sym_out = run_eval(&cortex_home, &tmp.path);
        assert_eq!(
            sym_out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "symlink tamper must map to EXIT 78; stderr={}",
            String::from_utf8_lossy(&sym_out.stderr)
        );
        fs::remove_file(model_dir.join(weights_name)).expect("rm symlink");
        write_0600(&model_dir.join(weights_name), weights_bytes);

        // 5. Bad permissions (`0644`) -> EXIT 78 (POLICY_TAMPER_DETECTED).
        fs::set_permissions(model_dir.join(weights_name), fs::Permissions::from_mode(0o644)).unwrap();
        let perm_out = run_eval(&cortex_home, &tmp.path);
        assert_eq!(
            perm_out.status.code(),
            Some(POLICY_TAMPER_DETECTED as i32),
            "bad permissions must map to EXIT 78; stderr={}",
            String::from_utf8_lossy(&perm_out.stderr)
        );
    }
}

#[test]
fn historical_v380_workflow_skill_upgrade_classifies_as_safe_template_update() {
    const V380_SKILL_CORTEX_WORKFLOW_MD: &str = concat!(
        "---\n",
        "name: cortex-workflow\n",
        "description: CORTEX-OS governance workflow for handling PreToolUse/Stop hook denials (EXIT 78/79), ADR-0002 4-Tier scoped access grants via cortex_request_access, staging rules via cortex_teach_rule for human /dev/tty cortex approve, and fixing Tier 1 AST violations without inline suppressions.\n",
        "---\n\n",
        "# CORTEX-OS Governance Workflow\n\n",
        "## 1. Zero-Workaround Rule on Hook Denials (`EXIT 78` / `79`)\n",
        "- When a tool call returns `POLICY_TAMPER_DETECTED` or `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, **STOP IMMEDIATELY**.\n",
        "- Never attempt Python/Node one-liners, shell redirections, symlinks, patches, or alternative MCP tools to bypass the guard.\n",
        "- Explain which governance boundary was hit and follow the `ADR-0002` 4-Tier access model below or ask the human user to act in their own terminal.\n\n",
        "## 2. `ADR-0002` 4-Tier Scoped Access Grants\n",
        "- **`TIER1_CORTEX_INVARIANT` (Never Grantable):** `_genesis/**`, `.cortex/**`, `_cortex/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `$CORTEX_HOME/**`, and governance/hook configs are strictly immutable to agents.\n",
        "- **`TIER0_MANAGED_TEMPLATE` (Managed Lifecycle):** Cortex-managed templates (`AGENTS.md`, `profiles/.srt-settings.json`, `.container-use/environment.json`, etc.) are never grantable to agents; ask the human to run `cortex upgrade` in `/dev/tty`.\n",
        "- **`TIER2_GRANTABLE` (Scoped Human Grants):** For operational repo paths (`.github/workflows/**`, `scripts/**`, `toolchains.lock.json`, `profiles/**`) or bounded local Git writes (`GitLocalWrite`), call MCP `cortex_request_access` to stage a `PROVISIONAL` request, share the returned `request_id` / `cortex grant approve <REQ_ID>` command for human `/dev/tty` approval, and wait.\n",
        "- **`TIER2_SENSITIVE_BREAK_GLASS` (Default-Denied Secrets/Persistence):** Non-CORTEX user secrets (`.env*`, `~/.ssh/*`, `~/.aws/*`, shell rc files) are default-denied; only an explicit single-file ephemeral human break-glass grant (`cortex grant add ... --ack-secret-risk`, short TTL, non-recursive, never `--permanent`) can authorize read/write.\n\n",
        "## 3. Human-in-the-Loop (`HITL`) Rule Promotion\n",
        "1. Call `cortex_teach_rule` (`title`, `body`, `reversibility`) via MCP to stage the candidate as `PROVISIONAL`.\n",
        "2. Present the returned `mutation_id` to the user and ask them to run in their interactive terminal:\n",
        "   ```sh\n   cortex approve <MUTATION_ID>\n   ```\n",
        "3. Never invoke `cortex approve`, `cortex decide`, `cortex adr`, `cortex grant`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, or `gh pr edit --add-label` from an agent shell tool.\n\n",
        "## 4. Loop-Free `Stop` Gate Remediation\n",
        "- If the `Stop` hook reports `[rule_id] file:line` Tier 1 violations, you receive **at most 1 continuation turn** to remediate the underlying AST or route-guard defect cleanly.\n",
        "- Fix the code structure directly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.\n"
    );

    let v380_sha = sha256_hex(V380_SKILL_CORTEX_WORKFLOW_MD.as_bytes());
    let skill_paths = [
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        ".claude/skills/cortex-workflow/SKILL.md",
        ".cursor/skills/cortex-workflow/SKILL.md",
        ".opencode/skills/cortex-workflow/SKILL.md",
        ".pi/skills/cortex-workflow/SKILL.md",
    ];
    for rel in skill_paths {
        assert!(
            HISTORICAL_V380_HASHES
                .iter()
                .any(|(p, h)| *p == rel && *h == v380_sha),
            "HISTORICAL_V380_HASHES missing exact v3.8.0 hash ({v380_sha}) for {rel}"
        );
    }

    let tmp = ScopedTempDir::new("v380-upgrade");
    let ws = tmp.path.join("ws");
    let cortex_home = tmp.path.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();
    for rel in skill_paths {
        let full = ws.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, V380_SKILL_CORTEX_WORKFLOW_MD).unwrap();
    }

    let mut opts = UpgradeOptions::new(ws, cortex_home);
    opts.skip_db = true;
    let plan = plan_upgrade(&opts).expect("plan_upgrade must succeed");

    for rel in skill_paths {
        let entry = plan
            .entries
            .iter()
            .find(|e| e.path == rel)
            .unwrap_or_else(|| panic!("upgrade plan missing {rel}"));
        assert_eq!(
            entry.classification,
            UpgradeClass::SafeTemplateUpdate,
            "v3.8.0 {rel} must classify as SAFE_TEMPLATE_UPDATE, got {:?}",
            entry.classification
        );
    }

    // Confirm updated v3.9.1 template aligns `toolchains.lock.json` and exact CORTEX files with Tier-1
    // (removing blanket `profiles/**` and `scripts/**` locks per ADR-0010).
    let tier1_line = SKILL_CORTEX_WORKFLOW_MD
        .lines()
        .find(|l| l.contains("TIER1_CORTEX_INVARIANT"))
        .expect("TIER1_CORTEX_INVARIANT line");
    let tier2_line = SKILL_CORTEX_WORKFLOW_MD
        .lines()
        .find(|l| l.contains("TIER2_GRANTABLE"))
        .expect("TIER2_GRANTABLE line");
    assert!(
        tier1_line.contains("toolchains.lock.json")
            && tier1_line.contains("profiles/scip-macos-seatbelt.sb")
            && tier1_line.contains("profiles/.srt-settings.json")
            && !tier1_line.contains("profiles/**")
    );
    assert!(
        !tier2_line.contains("toolchains.lock.json")
            && !tier2_line.contains("profiles/**")
            && !tier2_line.contains("scripts/**")
    );
}
