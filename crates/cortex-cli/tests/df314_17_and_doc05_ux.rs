//! Wave E Stage E3 integration tests (`DF-314-17`, `DF-317-01`, `DF-314-18` / `DOC-05`):
//! - `cortex approve` & `cortex decide` fail-closed `local_only` cloud-visibility stderr advisory
//!   (preserving `sensitivity=local_only`, `EXIT 0`, valid `--json` stdout, `0` `cloud_llm` leakage,
//!   and suppression under `--sensitivity shareable`, verified local endpoint, or `strictly_local`
//!   `policy.lock.json`).
//! - `cortex doctor --json` (`DOC-05`) preserving `heavy_inits == 0`, `0` files written, and
//!   `cortex scip index` remediation for stale SCIP indexes.

#![deny(unsafe_op_in_unsafe_fn)]

#[path = "common/pty_helper.rs"]
mod pty_helper;

#[forbid(unsafe_code)]
mod df314_17_and_doc05_tests {
    use super::pty_helper;
    use cortex_cli::commands::common::resolve_workspace_namespace;
    use cortex_cli::exit_codes::EXIT_OK;
    use cortex_core::db::code_search::upsert_scip_meta_for_namespace;
    use cortex_core::policy_ratchet::{
        PolicyControls, PolicyTemplateKind, compute_policy_lock, write_policy_lock_nofollow,
    };
    use cortex_core::{
        CORTEX_CODE_SQLITE_DDL, Constitution, CortexEngine, DeterministicEmbedder, RecallRequest,
        Reversibility, TeachRuleRequest, TeachRuleResult,
    };
    use rusqlite::Connection;
    use serde_json::Value;
    use std::fs;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};
    use std::sync::Arc;

    struct ScopedTempDir {
        path: PathBuf,
    }

    impl ScopedTempDir {
        fn new(label: &str) -> Self {
            let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128()
                .unwrap_or_else(|_| "abcdef012345".to_string());
            let raw = std::env::temp_dir().join(format!(
                "cx-df314-17-{label}-{}-{}",
                std::process::id(),
                &nonce[..10]
            ));
            let _ = fs::remove_dir_all(&raw);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&raw)
                .expect("create scoped temp root");
            let path = fs::canonicalize(&raw).unwrap_or(raw);
            Self { path }
        }
    }

    impl Drop for ScopedTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn init_git_repo_with_commit(workspace: &Path) {
        fs::create_dir_all(workspace).expect("mkdir workspace");
        let run_git = |args: &[&str]| {
            let status = Command::new("git")
                .current_dir(workspace)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_TERMINAL_PROMPT", "0")
                .args(args)
                .status()
                .expect("spawn git");
            assert!(status.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.name", "Cortex Test"]);
        run_git(&["config", "user.email", "cortex@example.com"]);
        run_git(&["config", "gc.auto", "0"]);
        run_git(&["config", "gc.autoDetach", "false"]);
        run_git(&["config", "maintenance.auto", "false"]);
        run_git(&["config", "maintenance.autoDetach", "false"]);
        run_git(&["config", "commit.gpgsign", "false"]);
        fs::write(workspace.join("README.md"), "# test repo\n").expect("write README.md");
        run_git(&["add", "README.md"]);
        run_git(&[
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "commit",
            "-q",
            "-m",
            "initial commit",
        ]);
    }

    fn stage_provisional_rule(
        db_path: &Path,
        namespace: &str,
        title: &str,
        body: &str,
        now_iso: &str,
    ) -> TeachRuleResult {
        let engine = CortexEngine::open_with_embedder(
            db_path,
            None,
            None,
            None,
            2,
            Arc::new(DeterministicEmbedder::default()),
        )
        .expect("open deterministic CortexEngine");
        engine
            .teach_rule(&TeachRuleRequest {
                uid_opt: None,
                title,
                body,
                reversibility: Reversibility::TwoWayDoor,
                namespace,
                actor: "agent-draft",
                origin_trace_id: None,
                now_iso,
            })
            .expect("stage provisional rule")
    }

    fn run_cortex_pty(isolated_home: &Path, cortex_home: &Path, args: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cortex"));
        cmd.args(args)
            .env("HOME", isolated_home)
            .env("CORTEX_HOME", cortex_home)
            .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
            .env("CORTEX_EMBEDDER", "deterministic")
            .env_remove("CORTEX_ORIGIN_TRACE_ID");
        pty_helper::run_with_pty_pin(&mut cmd)
    }

    fn collect_tree_entries(root: &Path) -> Vec<String> {
        fn walk(base: &Path, dir: &Path, entries: &mut Vec<String>) {
            let Ok(read_dir) = fs::read_dir(dir) else {
                return;
            };
            for item in read_dir.flatten() {
                let entry_path = item.path();
                let rel = entry_path
                    .strip_prefix(base)
                    .unwrap_or(&entry_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                entries.push(rel);
                if fs::symlink_metadata(&entry_path)
                    .is_ok_and(|meta| meta.file_type().is_dir() && !meta.file_type().is_symlink())
                {
                    walk(base, &entry_path, entries);
                }
            }
        }
        let mut entries = Vec::new();
        walk(root, root, &mut entries);
        entries.sort();
        entries
    }

    #[test]
    fn df314_17_approve_and_decide_default_local_only_emit_advisory_and_preserve_cloud_wall() {
        let tmp = ScopedTempDir::new("advisory-emit");
        let workspace = tmp.path.join("ws");
        let isolated_home = tmp.path.join("home");
        let cortex_home = tmp.path.join("cortex-home");
        let db_path = cortex_home.join("cortex.sqlite");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&isolated_home)
            .expect("mkdir isolated home");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cortex_home)
            .expect("mkdir cortex home");
        init_git_repo_with_commit(&workspace);

        let ws_ns = resolve_workspace_namespace(&workspace, None);
        let staged = stage_provisional_rule(
            &db_path,
            &ws_ns,
            "Vault KMS Envelope Rotation",
            "Always rotate VaultKmsEnvelopeRotationToken keys every 30 days.",
            "2026-12-07T10:00:00Z",
        );

        // 1. `cortex approve <ID> --json` without `--sensitivity`:
        //    EXIT 0, valid JSON with sensitivity=local_only, stderr advisory present.
        let approve_out = run_cortex_pty(
            &isolated_home,
            &cortex_home,
            &[
                "approve",
                &staged.mutation_id,
                "--workspace",
                workspace.to_str().expect("ws str"),
                "--db",
                db_path.to_str().expect("db str"),
                "--json",
            ],
        );
        assert_eq!(
            approve_out.status.code(),
            Some(i32::from(EXIT_OK)),
            "cortex approve failed: stderr={}",
            String::from_utf8_lossy(&approve_out.stderr)
        );
        let approve_json: Value = serde_json::from_slice(&approve_out.stdout).unwrap_or_else(|e| {
            panic!(
                "approve --json stdout must remain valid JSON: {e}\nstdout={}",
                String::from_utf8_lossy(&approve_out.stdout)
            )
        });
        assert_eq!(approve_json["status"], "approved");
        assert_eq!(approve_json["epistemic_status"], "HUMAN_VERIFIED");
        assert_eq!(approve_json["sensitivity"], "local_only");
        let approve_stderr = String::from_utf8_lossy(&approve_out.stderr);
        assert!(
            approve_stderr.contains("sensitivity=local_only")
                && approve_stderr.contains("cloud_llm")
                && approve_stderr.contains("--sensitivity shareable"),
            "approve stderr missing DF-314-17 advisory: {approve_stderr}"
        );

        // 2. `cortex decide --json` without `--sensitivity`:
        //    EXIT 0, valid JSON with sensitivity=local_only, stderr advisory present.
        let decide_json_out = run_cortex_pty(
            &isolated_home,
            &cortex_home,
            &[
                "decide",
                "--uid",
                "DEC-LOCAL-ONLY-01",
                "--title",
                "Vault Seed Privacy",
                "--body",
                "Never emit VaultKmsSecretSeedToken into remote telemetry logs.",
                "--workspace",
                workspace.to_str().expect("ws str"),
                "--db",
                db_path.to_str().expect("db str"),
                "--json",
            ],
        );
        assert_eq!(
            decide_json_out.status.code(),
            Some(i32::from(EXIT_OK)),
            "cortex decide --json failed: stderr={}",
            String::from_utf8_lossy(&decide_json_out.stderr)
        );
        let decide_json: Value =
            serde_json::from_slice(&decide_json_out.stdout).unwrap_or_else(|e| {
                panic!(
                    "decide --json stdout must remain valid JSON: {e}\nstdout={}",
                    String::from_utf8_lossy(&decide_json_out.stdout)
                )
            });
        assert_eq!(decide_json["uid"], "DEC-LOCAL-ONLY-01");
        assert_eq!(decide_json["epistemic_status"], "HUMAN_VERIFIED");
        assert_eq!(decide_json["sensitivity"], "local_only");
        let decide_stderr = String::from_utf8_lossy(&decide_json_out.stderr);
        assert!(
            decide_stderr.contains("sensitivity=local_only")
                && decide_stderr.contains("cloud_llm")
                && decide_stderr.contains("--sensitivity shareable"),
            "decide --json stderr missing DF-314-17 advisory: {decide_stderr}"
        );

        // 3. `cortex decide` text mode surfaces `sensitivity=local_only` clearly in stdout + advisory in stderr.
        let decide_text_out = run_cortex_pty(
            &isolated_home,
            &cortex_home,
            &[
                "decide",
                "--uid",
                "DEC-LOCAL-TEXT-02",
                "--title",
                "Local Text Mode Surface",
                "--body",
                "Verify decide text output surfaces sensitivity explicitly.",
                "--workspace",
                workspace.to_str().expect("ws str"),
                "--db",
                db_path.to_str().expect("db str"),
            ],
        );
        assert_eq!(decide_text_out.status.code(), Some(i32::from(EXIT_OK)));
        let decide_text_stdout = String::from_utf8_lossy(&decide_text_out.stdout);
        assert!(
            decide_text_stdout.contains("sensitivity=local_only"),
            "decide text stdout must surface sensitivity: {decide_text_stdout}"
        );
        let decide_text_stderr = String::from_utf8_lossy(&decide_text_out.stderr);
        assert!(
            decide_text_stderr.contains("sensitivity=local_only")
                && decide_text_stderr.contains("--sensitivity shareable"),
            "decide text stderr missing DF-314-17 advisory: {decide_text_stderr}"
        );

        // 4. Privacy wall preserved: 0 leakage under `cloud_llm`, visible under `strictly_local`.
        let engine = CortexEngine::open_with_embedder(
            &db_path,
            None,
            None,
            None,
            2,
            Arc::new(DeterministicEmbedder::default()),
        )
        .expect("reopen engine for recall");
        let cloud_resp = engine
            .recall_context(&RecallRequest {
                query: "VaultKmsEnvelopeRotationToken VaultKmsSecretSeedToken",
                namespace: &ws_ns,
                egress_mode: "cloud_llm",
                top_k: 10,
                token_budget: 1200,
                now_iso_opt: None,
            })
            .expect("cloud_llm recall");
        assert!(
            cloud_resp
                .active_hits
                .iter()
                .all(|hit| hit.uid != staged.node.uid && hit.uid != "DEC-LOCAL-ONLY-01"),
            "local_only items must never leak under cloud_llm: {:?}",
            cloud_resp.active_hits
        );

        let local_resp = engine
            .recall_context(&RecallRequest {
                query: "VaultKmsEnvelopeRotationToken VaultKmsSecretSeedToken",
                namespace: &ws_ns,
                egress_mode: "strictly_local",
                top_k: 10,
                token_budget: 1200,
                now_iso_opt: None,
            })
            .expect("strictly_local recall");
        assert!(
            local_resp
                .active_hits
                .iter()
                .any(|hit| hit.uid == staged.node.uid),
            "approved local_only rule must be stored and visible under strictly_local"
        );
        assert!(
            local_resp
                .active_hits
                .iter()
                .any(|hit| hit.uid == "DEC-LOCAL-ONLY-01"),
            "decided local_only item must be stored and visible under strictly_local"
        );
    }

    #[test]
    fn df314_17_advisory_suppressed_for_shareable_local_endpoint_and_strictly_local_lock() {
        let tmp = ScopedTempDir::new("advisory-suppress");
        let isolated_home = tmp.path.join("home");
        let cortex_home = tmp.path.join("cortex-home");
        let db_path = cortex_home.join("cortex.sqlite");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&isolated_home)
            .expect("mkdir isolated home");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&cortex_home)
            .expect("mkdir cortex home");

        // Case A: `--sensitivity shareable` suppresses advisory on both `approve` and `decide`.
        let ws_share = tmp.path.join("ws-share");
        init_git_repo_with_commit(&ws_share);
        let ns_share = resolve_workspace_namespace(&ws_share, None);
        let staged_share = stage_provisional_rule(
            &db_path,
            &ns_share,
            "Shareable Idempotency Header",
            "Require X-Idempotency-Key on webhook routes.",
            "2026-12-07T10:10:00Z",
        );

        let approve_share = run_cortex_pty(
            &isolated_home,
            &cortex_home,
            &[
                "approve",
                &staged_share.mutation_id,
                "--sensitivity",
                "shareable",
                "--workspace",
                ws_share.to_str().expect("ws str"),
                "--db",
                db_path.to_str().expect("db str"),
                "--json",
            ],
        );
        assert_eq!(approve_share.status.code(), Some(i32::from(EXIT_OK)));
        let approve_share_json: Value =
            serde_json::from_slice(&approve_share.stdout).expect("parse approve shareable JSON");
        assert_eq!(approve_share_json["sensitivity"], "shareable");
        let approve_share_err = String::from_utf8_lossy(&approve_share.stderr);
        assert!(
            !approve_share_err.contains("sensitivity=local_only")
                && !approve_share_err.contains("cloud_llm"),
            "shareable approve must suppress advisory: {approve_share_err}"
        );

        let decide_share = run_cortex_pty(
            &isolated_home,
            &cortex_home,
            &[
                "decide",
                "--uid",
                "DEC-SHAREABLE-01",
                "--title",
                "Shareable API Contract",
                "--body",
                "Version public REST endpoints under /v1.",
                "--sensitivity",
                "shareable",
                "--workspace",
                ws_share.to_str().expect("ws str"),
                "--db",
                db_path.to_str().expect("db str"),
                "--json",
            ],
        );
        assert_eq!(decide_share.status.code(), Some(i32::from(EXIT_OK)));
        let decide_share_json: Value =
            serde_json::from_slice(&decide_share.stdout).expect("parse decide shareable JSON");
        assert_eq!(decide_share_json["sensitivity"], "shareable");
        let decide_share_err = String::from_utf8_lossy(&decide_share.stderr);
        assert!(
            !decide_share_err.contains("sensitivity=local_only")
                && !decide_share_err.contains("cloud_llm"),
            "shareable decide must suppress advisory: {decide_share_err}"
        );

        // Case B: Verified workspace local endpoint config suppresses advisory even for `local_only`.
        let ws_local_ep = tmp.path.join("ws-local-ep");
        init_git_repo_with_commit(&ws_local_ep);
        let git_cortex_dir = ws_local_ep.join(".git/cortex");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&git_cortex_dir)
            .expect("mkdir .git/cortex");
        fs::set_permissions(&git_cortex_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 .git/cortex");
        let local_ep_cfg = git_cortex_dir.join("local_endpoint.json");
        fs::write(
            &local_ep_cfg,
            r#"{"verified":true,"endpoint":"http://127.0.0.1:11434"}"#,
        )
        .expect("write local_endpoint.json");
        fs::set_permissions(&local_ep_cfg, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 local_endpoint.json");

        let ns_local_ep = resolve_workspace_namespace(&ws_local_ep, None);
        let staged_local_ep = stage_provisional_rule(
            &db_path,
            &ns_local_ep,
            "Local Ollama Only Rule",
            "Keep private heuristics local on Ollama.",
            "2026-12-07T10:20:00Z",
        );

        let approve_ep = run_cortex_pty(
            &isolated_home,
            &cortex_home,
            &[
                "approve",
                &staged_local_ep.mutation_id,
                "--workspace",
                ws_local_ep.to_str().expect("ws str"),
                "--db",
                db_path.to_str().expect("db str"),
                "--json",
            ],
        );
        assert_eq!(approve_ep.status.code(), Some(i32::from(EXIT_OK)));
        let approve_ep_json: Value =
            serde_json::from_slice(&approve_ep.stdout).expect("parse local-ep approve JSON");
        assert_eq!(approve_ep_json["sensitivity"], "local_only");
        let approve_ep_err = String::from_utf8_lossy(&approve_ep.stderr);
        assert!(
            !approve_ep_err.contains("sensitivity=local_only")
                && !approve_ep_err.contains("cloud_llm"),
            "verified local endpoint must suppress approve advisory: {approve_ep_err}"
        );

        let decide_ep = run_cortex_pty(
            &isolated_home,
            &cortex_home,
            &[
                "decide",
                "--uid",
                "DEC-LOCAL-EP-01",
                "--title",
                "Local Endpoint Decision",
                "--body",
                "Local-only decision with verified loopback LLM.",
                "--workspace",
                ws_local_ep.to_str().expect("ws str"),
                "--db",
                db_path.to_str().expect("db str"),
                "--json",
            ],
        );
        assert_eq!(decide_ep.status.code(), Some(i32::from(EXIT_OK)));
        let decide_ep_err = String::from_utf8_lossy(&decide_ep.stderr);
        assert!(
            !decide_ep_err.contains("sensitivity=local_only")
                && !decide_ep_err.contains("cloud_llm"),
            "verified local endpoint must suppress decide advisory: {decide_ep_err}"
        );

        // Case C: `policy.lock.json` locking `egress_mode = "strictly_local"` suppresses advisory.
        let ws_strict = tmp.path.join("ws-strict-lock");
        init_git_repo_with_commit(&ws_strict);
        Constitution::default_profile()
            .write_to_workspace_nofollow(&ws_strict)
            .expect("write default constitution");
        let mut strict_controls = PolicyControls::from_template(PolicyTemplateKind::Startup);
        strict_controls.egress_mode = "strictly_local".to_string();
        let strict_lock = compute_policy_lock(&ws_strict, &strict_controls, &["org:test".into()])
            .expect("compute policy.lock.json");
        write_policy_lock_nofollow(&ws_strict, &strict_lock).expect("write policy.lock.json");

        let ns_strict = resolve_workspace_namespace(&ws_strict, None);
        let staged_strict = stage_provisional_rule(
            &db_path,
            &ns_strict,
            "Airgapped Strictly Local Rule",
            "Zero cloud egress allowed in this repository.",
            "2026-12-07T10:30:00Z",
        );

        let approve_strict = run_cortex_pty(
            &isolated_home,
            &cortex_home,
            &[
                "approve",
                &staged_strict.mutation_id,
                "--workspace",
                ws_strict.to_str().expect("ws str"),
                "--db",
                db_path.to_str().expect("db str"),
                "--json",
            ],
        );
        assert_eq!(
            approve_strict.status.code(),
            Some(i32::from(EXIT_OK)),
            "strictly_local approve failed: stderr={}",
            String::from_utf8_lossy(&approve_strict.stderr)
        );
        let approve_strict_json: Value =
            serde_json::from_slice(&approve_strict.stdout).expect("parse strict approve JSON");
        assert_eq!(approve_strict_json["sensitivity"], "local_only");
        let approve_strict_err = String::from_utf8_lossy(&approve_strict.stderr);
        assert!(
            !approve_strict_err.contains("sensitivity=local_only")
                && !approve_strict_err.contains("cloud_llm"),
            "strictly_local policy.lock.json must suppress approve advisory: {approve_strict_err}"
        );

        let decide_strict = run_cortex_pty(
            &isolated_home,
            &cortex_home,
            &[
                "decide",
                "--uid",
                "DEC-STRICT-LOCK-01",
                "--title",
                "Strictly Local Policy Decision",
                "--body",
                "Recorded under strictly_local policy lock.",
                "--workspace",
                ws_strict.to_str().expect("ws str"),
                "--db",
                db_path.to_str().expect("db str"),
                "--json",
            ],
        );
        assert_eq!(
            decide_strict.status.code(),
            Some(i32::from(EXIT_OK)),
            "strictly_local decide failed: stderr={}",
            String::from_utf8_lossy(&decide_strict.stderr)
        );
        let decide_strict_err = String::from_utf8_lossy(&decide_strict.stderr);
        assert!(
            !decide_strict_err.contains("sensitivity=local_only")
                && !decide_strict_err.contains("cloud_llm"),
            "strictly_local policy.lock.json must suppress decide advisory: {decide_strict_err}"
        );
    }

    #[test]
    fn doc05_doctor_json_preserves_heavy_inits_zero_zero_writes_and_scip_index_remediation() {
        let tmp = ScopedTempDir::new("doc05-ro");
        let workspace = tmp.path.join("ws");
        let isolated_home = tmp.path.join("home");
        let absent_cortex_home = tmp.path.join("never-created-cortex-home");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&isolated_home)
            .expect("mkdir isolated home");
        init_git_repo_with_commit(&workspace);

        let ws_entries_before = collect_tree_entries(&workspace);
        let out = Command::new(env!("CARGO_BIN_EXE_cortex"))
            .env("HOME", &isolated_home)
            .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
            .env_remove("CORTEX_NEURAL_MODEL_DIR")
            .env_remove("CORTEX_TOOLCHAINS_LOCKFILE")
            .args([
                "doctor",
                "--workspace",
                workspace.to_str().expect("ws str"),
                "--cortex-home",
                absent_cortex_home.to_str().expect("absent ch str"),
                "--json",
            ])
            .output()
            .expect("run cortex doctor --json");
        assert_eq!(
            out.status.code(),
            Some(i32::from(EXIT_OK)),
            "doctor failed: stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value = serde_json::from_slice(&out.stdout).expect("parse doctor JSON");
        assert_eq!(report["exit_code"].as_u64(), Some(0));
        assert_eq!(
            report["heavy_inits"].as_u64(),
            Some(0),
            "DOC-05 must keep heavy_inits == 0"
        );
        let doc05 = report["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|check| check["id"] == "DOC-05")
            .expect("DOC-05 check present");
        assert_ne!(doc05["status"], "failed", "doc05={doc05}");
        assert!(
            !absent_cortex_home.exists(),
            "cortex doctor must create 0 files/dirs for absent CORTEX_HOME"
        );
        assert!(
            !workspace.join(".git/cortex").exists(),
            "cortex doctor must never create .git/cortex"
        );
        assert_eq!(
            collect_tree_entries(&workspace),
            ws_entries_before,
            "cortex doctor must write 0 files inside workspace"
        );

        // Verify stale `cortex_code.sqlite` emits `cortex scip index` (never `cortex scip run`)
        // with `heavy_inits == 0` and 0 `-wal`/`-shm` sidecar files created.
        let seeded_home = tmp.path.join("seeded-cortex-home");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&seeded_home)
            .expect("mkdir seeded home");
        let ws_ns = resolve_workspace_namespace(&workspace, None);
        let code_db = seeded_home.join("cortex_code.sqlite");
        {
            let conn = Connection::open(&code_db).expect("open code db");
            let _: String = conn
                .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
                .expect("set WAL mode");
            conn.execute_batch(CORTEX_CODE_SQLITE_DDL)
                .expect("apply code DDL");
            upsert_scip_meta_for_namespace(
                &conn,
                &ws_ns,
                "0.4.0",
                "0000000000000000000000000000000000000000",
                "2026-12-01T00:00:00Z",
            )
            .expect("seed stale scip_meta");
            let _: (i64, i64, i64) = conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .expect("checkpoint code db");
        }
        let wal_path = seeded_home.join("cortex_code.sqlite-wal");
        let shm_path = seeded_home.join("cortex_code.sqlite-shm");
        let _ = fs::remove_file(&wal_path);
        let _ = fs::remove_file(&shm_path);

        let stale_out = Command::new(env!("CARGO_BIN_EXE_cortex"))
            .env("HOME", &isolated_home)
            .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
            .args([
                "doctor",
                "--workspace",
                workspace.to_str().expect("ws str"),
                "--cortex-home",
                seeded_home.to_str().expect("seeded ch str"),
                "--json",
            ])
            .output()
            .expect("run stale doctor --json");
        assert_eq!(stale_out.status.code(), Some(i32::from(EXIT_OK)));
        let stale_report: Value =
            serde_json::from_slice(&stale_out.stdout).expect("parse stale doctor JSON");
        assert_eq!(stale_report["heavy_inits"].as_u64(), Some(0));
        let stale_doc05 = stale_report["checks"]
            .as_array()
            .expect("checks array")
            .iter()
            .find(|check| check["id"] == "DOC-05")
            .expect("DOC-05 check present");
        assert_eq!(stale_doc05["status"], "warn", "doc05={stale_doc05}");
        let remediation = stale_doc05["remediation"]
            .as_str()
            .expect("DOC-05 stale remediation present");
        assert!(
            remediation.contains("cortex scip index") && !remediation.contains("cortex scip run"),
            "DF-317-01 remediation mismatch: {remediation}"
        );
        assert!(
            !wal_path.exists() && !shm_path.exists(),
            "DOC-05 immutable probe must create 0 -wal/-shm sidecars"
        );
    }
}
