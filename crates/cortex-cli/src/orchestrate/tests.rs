//! Unit tests for `orchestrate` submodules (`sandbox_srt`, `runners`, `git_snapshot`, `repair_loop`).

#![forbid(unsafe_code)]

use super::git_snapshot::diff_ignored_baseline;
use super::runners::{
    OrchestrateAgentHarness, OrchestrateRunnerKind, build_agy_agent_cmd, build_claude_agent_cmd,
    build_codex_agent_cmd, build_opencode_agent_cmd, build_pi_agent_cmd,
    resolve_orchestrate_agent_cmd,
};
use super::sandbox_srt::{CANONICAL_SRT_SETTINGS_JSON, StagedReadOnlyFile};
use crate::doctor::validate_srt_settings_json_str;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// Create a fresh test scratch directory under `<workspace>/target/tmp` (never under `/tmp`)
/// so `session_prepare.rs` `/tmp/**` rejection never collides with Linux default `TMPDIR=/tmp`.
fn non_tmp_scratch_dir(tag: &str) -> PathBuf {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/tmp");
    fs::create_dir_all(&base).expect("create target/tmp scratch root");
    let canon_base = fs::canonicalize(&base).expect("canonicalize target/tmp scratch root");
    let dir = canon_base.join(format!("{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn canonical_srt_settings_protects_all_5_harnesses_and_validates_cleanly() {
    let deny_read_len = validate_srt_settings_json_str(CANONICAL_SRT_SETTINGS_JSON)
        .expect("CANONICAL_SRT_SETTINGS_JSON must validate cleanly");
    assert!(deny_read_len >= 21);

    let parsed: Value =
        serde_json::from_str(CANONICAL_SRT_SETTINGS_JSON).expect("parse canonical srt json");
    let deny_read: Vec<&str> = parsed["filesystem"]["denyRead"]
        .as_array()
        .expect("denyRead array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for secret in ["~/.ssh", "~/.gemini", "~/.config/opencode", "~/.pi", "~/.cortex/run"] {
        assert!(
            deny_read.contains(&secret),
            "expected denyRead to contain `{secret}`"
        );
    }

    let deny_write: Vec<&str> = parsed["filesystem"]["denyWrite"]
        .as_array()
        .expect("denyWrite array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for protected in [
        ".agents",
        ".agents/**",
        "**/.agents",
        "**/.agents/**",
        ".claude",
        ".claude/**",
        "**/.claude",
        "**/.claude/**",
        ".cursor",
        ".cursor/**",
        "**/.cursor",
        "**/.cursor/**",
        ".opencode",
        ".opencode/**",
        "**/.opencode",
        "**/.opencode/**",
        "opencode.json",
        "**/opencode.json",
        "opencode.jsonc",
        "**/opencode.jsonc",
        ".pi",
        ".pi/**",
        "**/.pi",
        "**/.pi/**",
        "~/.config/opencode",
        "~/.pi",
        "AGENTS.md",
        "**/AGENTS.md",
        "CLAUDE.md",
        "**/CLAUDE.md",
        ".mcp.json",
        "**/.mcp.json",
    ] {
        assert!(
            deny_write.contains(&protected),
            "expected denyWrite to contain `{protected}`"
        );
    }
}

#[test]
fn five_harness_agent_command_builders_and_raw_cmd_passthrough() {
    assert_eq!(
        build_opencode_agent_cmd("Refactor auth middleware").unwrap(),
        "opencode run \"Refactor auth middleware\" --format json"
    );
    assert_eq!(
        build_pi_agent_cmd("Add unit tests for SQL guard").unwrap(),
        "pi -p \"Add unit tests for SQL guard\""
    );
    assert_eq!(
        build_agy_agent_cmd("Audit route handlers").unwrap(),
        "agy -p \"Audit route handlers\""
    );
    assert_eq!(
        build_claude_agent_cmd("Fix Tier 1 violation").unwrap(),
        "claude -p \"Fix Tier 1 violation\" --output-format json"
    );
    assert_eq!(
        build_codex_agent_cmd("Update schema migration").unwrap(),
        "codex exec \"Update schema migration\""
    );

    // Preset shorthand expansion via `resolve_orchestrate_agent_cmd`:
    assert_eq!(
        resolve_orchestrate_agent_cmd("preset:opencode:Run lint").unwrap(),
        "opencode run \"Run lint\" --format json"
    );
    assert_eq!(
        resolve_orchestrate_agent_cmd("preset:pi:Check types").unwrap(),
        "pi -p \"Check types\""
    );

    // Arbitrary raw `--cmd` compatibility 100% preserved:
    let raw = "echo 'hello world' && cargo test --workspace";
    assert_eq!(resolve_orchestrate_agent_cmd(raw).unwrap(), raw);

    assert_eq!(
        OrchestrateRunnerKind::parse("srt").unwrap(),
        OrchestrateRunnerKind::Srt
    );
    assert_eq!(
        OrchestrateRunnerKind::parse("container-use").unwrap(),
        OrchestrateRunnerKind::ContainerUse
    );
    assert_eq!(
        OrchestrateRunnerKind::parse("direct-test").unwrap(),
        OrchestrateRunnerKind::DirectTest
    );
    assert_eq!(
        OrchestrateAgentHarness::parse("antigravity").unwrap(),
        OrchestrateAgentHarness::Agy
    );
}

#[test]
fn staged_0400_file_verifies_integrity_and_detects_mode_tamper() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "cx-orch-stage-test-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp_dir);
    let run_dir = tmp_dir.join("run");

    let staged = StagedReadOnlyFile::stage_0400_in_run_dir(
        &run_dir,
        "test-srt",
        CANONICAL_SRT_SETTINGS_JSON.as_bytes(),
    )
    .expect("stage 0400 file");
    assert!(staged.verify_intact_0400().is_ok());

    // Tampering permissions from 0400 -> 0600 must trigger POLICY_TAMPER_DETECTED!
    fs::set_permissions(&staged.path, fs::Permissions::from_mode(0o600)).expect("weaken mode");
    let err = staged.verify_intact_0400().expect_err("must detect mode tamper");
    assert_eq!(err.0, crate::exit_codes::POLICY_TAMPER_DETECTED);

    drop(staged);
    let _ = fs::remove_dir_all(&tmp_dir);
}

#[test]
fn diff_ignored_baseline_detects_create_modify_and_delete() {
    let mut base = BTreeMap::new();
    base.insert(".env.local".to_string(), "sha-unchanged".to_string());
    base.insert(".env.prod".to_string(), "sha-old".to_string());
    base.insert(".env.deleted".to_string(), "sha-del".to_string());

    let mut cur = BTreeMap::new();
    cur.insert(".env.local".to_string(), "sha-unchanged".to_string());
    cur.insert(".env.prod".to_string(), "sha-new".to_string());
    cur.insert(".opencode/secret.json".to_string(), "sha-created".to_string());

    let diffs = diff_ignored_baseline(&base, &cur);
    assert_eq!(
        diffs,
        vec![
            ".env.deleted (deleted)".to_string(),
            ".env.prod (modified)".to_string(),
            ".opencode/secret.json (created)".to_string(),
        ]
    );
}

#[test]
fn secret_proxy_enforces_strict_allowlist_and_redacts_high_entropy_patterns() {
    use super::secret_proxy::{REDACTED_SECRET_PLACEHOLDER, SecretEnvSanitizer};

    let env_pairs = [
        ("PATH", "/usr/bin:/bin"),
        ("HOME", "/tmp/home"),
        ("PGPASSWORD", "pg-super-secret-99"),
        ("MYSQL_PWD", "mysql-super-secret-88"),
        ("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE"),
        ("GOOGLE_APPLICATION_CREDENTIALS", "/secrets/gcp-sa.json"),
        ("REDIS_URL", "redis://admin:redispass99@127.0.0.1:6379/0"),
        ("SSH_AUTH_SOCK", "/tmp/ssh-agent-socket-1234"),
        ("API_KEYS", "k1,k2,secret-key-bundle"),
        ("AUTH_TOKENS", "tok-secret-bundle-77"),
        ("ALLOWED_CUSTOM", "safe-custom-value"),
    ];
    let sanitizer =
        SecretEnvSanitizer::capture_and_filter_env(env_pairs, &["ALLOWED_CUSTOM".to_string()]);
    for stripped in [
        "PGPASSWORD",
        "MYSQL_PWD",
        "AWS_ACCESS_KEY_ID",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "REDIS_URL",
        "SSH_AUTH_SOCK",
        "API_KEYS",
        "AUTH_TOKENS",
    ] {
        assert!(
            sanitizer.vars_to_remove.contains(&stripped.to_string()),
            "strict allowlist must strip {stripped}"
        );
    }
    let allowed_keys: Vec<&str> = sanitizer
        .allowed_env_pairs()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(allowed_keys, vec!["PATH", "HOME", "ALLOWED_CUSTOM"]);

    let raw_log = "err pg-super-secret-99 aws=AKIAIOSFODNN7EXAMPLE tok=sk-ant-api03-abcdefghijklmnop \
                   gh=ghp_1234567890abcdef1234 auth=Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc \
                   db=postgres://user:pass@db.internal/app sha=deadbeef0123456789abcdef0123456789abcdef ok=12345";
    let clean = sanitizer.redact_secrets_in_text(raw_log);
    for leaked in [
        "pg-super-secret-99",
        "AKIAIOSFODNN7EXAMPLE",
        "sk-ant-api03-abcdefghijklmnop",
        "ghp_1234567890abcdef1234",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "user:pass",
    ] {
        assert!(!clean.contains(leaked), "leaked secret `{leaked}` in: {clean}");
    }
    assert!(clean.contains(REDACTED_SECRET_PLACEHOLDER));
    assert!(clean.contains("deadbeef0123456789abcdef0123456789abcdef"));
    assert!(clean.contains("ok=12345"));
}

#[test]
fn runners_utf8_truncation_timeout_and_bounded_output_prevent_panics_and_hangs() {
    use super::runners::{
        OrchestrateRunnerKind, invoke_isolated_shell_cmd_with_timeout, truncate_utf8_bytes,
    };
    use std::time::Duration;

    // 8191 ASCII bytes + 2-byte UTF-8 'ğ' spans bytes 8191..8193 -> MUST NOT panic (#65).
    let mut s = "a".repeat(8191);
    s.push('ğ');
    s.push_str("tail");
    let truncated = truncate_utf8_bytes(&s, 8192);
    assert_eq!(truncated.len(), 8191);
    assert!(truncated.is_char_boundary(truncated.len()));

    let tmp = std::env::temp_dir().join(format!("cx-runner-65-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let dummy_srt = tmp.join("srt.json");
    fs::write(&dummy_srt, "{}").unwrap();

    // Runaway child must be killed on timeout (#65).
    let err = invoke_isolated_shell_cmd_with_timeout(
        OrchestrateRunnerKind::DirectTest,
        &tmp,
        "sleep 10",
        None,
        None,
        &dummy_srt,
        None,
        "trace-timeout",
        1,
        "",
        None,
        None,
        false,
        false,
        Duration::from_millis(200),
    )
    .err()
    .expect("runaway command must time out");
    assert_eq!(err.0, crate::exit_codes::CORTEX_ERR_SANDBOX_UNAVAILABLE);
    assert!(err.1.contains("timed out"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn checkpoint_and_container_use_validators_reject_tampering_and_comment_smuggling() {
    use super::checkpoint::OrchestrateResumeCheckpoint;
    use super::sandbox_container::{
        CANONICAL_CONTAINER_USE_ENV_JSON, load_trusted_container_use_env_bytes,
    };
    use crate::doctor::validate_container_use_env_json_str;

    // 1. Canonical container-use env validates cleanly, while commented-out commands are rejected (#66).
    validate_container_use_env_json_str(CANONICAL_CONTAINER_USE_ENV_JSON)
        .expect("canonical container-use env must validate");
    let commented_smuggle = serde_json::json!({
        "workdir": "/workdir",
        "setup_commands": ["# adduser -D -u 1000 agent"],
        "install_commands": [
            "true # find /workdir ! -name '.gemini' chown -Rh agent:agent chown root:root /workdir chmod 0755 /workdir /home/agent/.gemini 0500"
        ]
    })
    .to_string();
    assert!(
        validate_container_use_env_json_str(&commented_smuggle).is_err(),
        "commented-out container-use commands MUST be rejected (#66)"
    );

    // 2. Untracked working-tree `.container-use/environment.json` without committed HEAD blob MUST fail closed (#66).
    let tmp = std::env::temp_dir().join(format!("cx-cu66-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let repo = tmp.join("repo");
    fs::create_dir_all(repo.join(".container-use")).unwrap();
    fs::write(repo.join("README.md"), "# demo\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@cortex.local"][..],
        &["config", "user.name", "Test"][..],
        &["add", "README.md"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(std::process::Command::new("git").arg("-C").arg(&repo).args(args).status().unwrap().success());
    }
    let head_oid = String::from_utf8_lossy(
        &std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    fs::write(repo.join(".container-use/environment.json"), CANONICAL_CONTAINER_USE_ENV_JSON)
        .unwrap();
    let cu_err = load_trusted_container_use_env_bytes(&repo, &head_oid)
        .expect_err("uncommitted working-tree container-use/environment.json MUST fail closed");
    assert_eq!(cu_err.0, crate::exit_codes::CORTEX_ERR_SANDBOX_UNAVAILABLE);

    // 3. Checkpoint loader rejects 0755 run_dir and tampered mismatched trace_id (#64).
    let run_dir = tmp.join("run");
    let cp = OrchestrateResumeCheckpoint {
        trace_id: "orch-trace-64".to_string(),
        task_base_oid: head_oid.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        attempt: 1,
        last_feedback: "fix".to_string(),
        last_tree_oid: None,
        agent_session_id: None,
        updated_at: "2026-11-24T00:00:00Z".to_string(),
    };
    let saved = cp.save_nofollow(&run_dir).expect("save ckpt");
    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let mode_err = OrchestrateResumeCheckpoint::load_nofollow(&run_dir, "orch-trace-64")
        .expect_err("0755 run_dir MUST be rejected");
    assert_eq!(mode_err.0, crate::exit_codes::POLICY_TAMPER_DETECTED);

    fs::set_permissions(&run_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let tampered = fs::read_to_string(&saved)
        .unwrap()
        .replace("orch-trace-64", "different-trace");
    fs::write(&saved, tampered).unwrap();
    let tid_err = OrchestrateResumeCheckpoint::load_nofollow(&run_dir, "orch-trace-64")
        .expect_err("mismatched checkpoint trace_id MUST be rejected");
    assert_eq!(tid_err.0, crate::exit_codes::POLICY_TAMPER_DETECTED);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn execute_orchestrate_resume_enforces_boundaries_bindings_and_attempt_budget() {
    use super::checkpoint::OrchestrateResumeCheckpoint;
    use super::{OrchestrateOptions, execute_orchestrate};

    let tmp = non_tmp_scratch_dir("cx-resume-e2e");
    let repo = tmp.join("repo");
    let ch = tmp.join("cortex-home");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@cortex.local"][..],
        &["config", "user.name", "Test"][..],
        &["add", "-A"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(std::process::Command::new("git").arg("-C").arg(&repo).args(args).status().unwrap().success());
    }
    let head_oid = String::from_utf8_lossy(
        &std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    let base_opts = |ch_dir: std::path::PathBuf, runner: &str, cmd: &str, resume: Option<&str>| {
        OrchestrateOptions {
            workspace: repo.clone(),
            cortex_home: ch_dir,
            runner: runner.to_string(),
            agent: None,
            cmd: cmd.to_string(),
            base: Some(head_oid.clone()),
            worktree: false,
            from_sarif: None,
            resume_trace_id: resume.map(str::to_string),
            redact_secrets: true,
            allow_secret_env: Vec::new(),
            base_scip: None,
            head_scip: None,
            max_retries: 1, // max_attempts = 2
            test_cmd: None,
            srt_bin: None,
            container_use_bin: None,
            srt_settings_override: None,
            origin_trace_id: None,
            db_path: None,
            candidate_utterances: Vec::new(),
            candidate_lang: None,
            json: true,
        }
    };

    // Seed a valid attempt=1 checkpoint inside private `ch/run`.
    let cp = OrchestrateResumeCheckpoint {
        trace_id: "orch-trace-res-1".to_string(),
        task_base_oid: head_oid.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        attempt: 1,
        last_feedback: "previous failure".to_string(),
        last_tree_oid: None,
        agent_session_id: None,
        updated_at: "2026-11-24T00:00:00Z".to_string(),
    };
    cp.save_nofollow(&ch.join("run")).expect("save ckpt");

    // 1. Runner mismatch on `--resume` MUST fail closed with POLICY_TAMPER_DETECTED (78).
    let bad_runner = execute_orchestrate(&base_opts(ch.clone(), "srt", "true", Some("orch-trace-res-1")));
    assert_eq!(bad_runner.exit_code, crate::exit_codes::POLICY_TAMPER_DETECTED);

    // 2. Resuming from a checkpoint inside workspace MUST fail closed with POLICY_TAMPER_DETECTED (78).
    let in_ws_ch = repo.join(".evil-ch");
    cp.save_nofollow(&in_ws_ch.join("run")).expect("save in-ws ckpt");
    let bad_dir = execute_orchestrate(&base_opts(in_ws_ch, "direct-test", "true", Some("orch-trace-res-1")));
    assert_eq!(bad_dir.exit_code, crate::exit_codes::POLICY_TAMPER_DETECTED);

    // 3. Valid `--resume` preserves attempt=1 -> executes ONLY attempt 2 and exhausts budget on failure!
    let marker = tmp.join("attempts.log");
    let fail_cmd = format!("echo $CORTEX_ORCHESTRATE_ATTEMPT >> '{}'; exit 1", marker.display());
    let res2 = execute_orchestrate(&base_opts(ch.clone(), "direct-test", &fail_cmd, Some("orch-trace-res-1")));
    assert_eq!(res2.exit_code, crate::exit_codes::NEEDS_HUMAN_INTERVENTION);
    assert_eq!(res2.attempts_used, 2);
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "2");

    // 4. Resuming again when attempt=2 >= max_attempts=2 fails closed immediately without executing!
    let res3 = execute_orchestrate(&base_opts(ch, "direct-test", &fail_cmd, Some("orch-trace-res-1")));
    assert_eq!(res3.exit_code, crate::exit_codes::NEEDS_HUMAN_INTERVENTION);
    assert_eq!(res3.attempts_used, 2);
    assert_eq!(fs::read_to_string(&marker).unwrap().trim(), "2");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m11_session_prepare_rejects_paths_under_tmp_and_private_tmp() {
    use super::session_prepare::{is_in_or_under_tmp, verify_run_dir_outside_workspace_and_tmp};
    use std::path::Path;

    for bad in [
        "/tmp",
        "/tmp/sub",
        "/tmp/sub/run",
        "/private/tmp",
        "/private/tmp/sub",
        "/private/tmp/sub/run",
    ] {
        assert!(is_in_or_under_tmp(Path::new(bad)), "expected `{bad}` to be rejected");
        let run_err = verify_run_dir_outside_workspace_and_tmp(
            Path::new(bad),
            Path::new("/var/cortex-non-tmp/ws"),
        )
        .expect_err("run_dir under /tmp must fail closed");
        assert_eq!(run_err.0, crate::exit_codes::POLICY_TAMPER_DETECTED);

        let ws_err = verify_run_dir_outside_workspace_and_tmp(
            Path::new("/var/cortex-non-tmp/home/run"),
            Path::new(bad),
        )
        .expect_err("workspace under /tmp must fail closed");
        assert_eq!(ws_err.0, crate::exit_codes::POLICY_TAMPER_DETECTED);
    }

    verify_run_dir_outside_workspace_and_tmp(
        Path::new("/var/cortex-non-tmp/home/run"),
        Path::new("/var/cortex-non-tmp/ws"),
    )
    .expect("disjoint non-tmp paths must pass");

    // End-to-end check: a workspace directory created under `/tmp/...` MUST fail with EXIT 78.
    let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let tmp_ws = std::path::PathBuf::from(format!("/tmp/cx-m11-ws-{}", &nonce[..12]));
    fs::create_dir_all(&tmp_ws).expect("create /tmp ws");
    let opts = super::OrchestrateOptions {
        workspace: tmp_ws.clone(),
        cortex_home: std::env::temp_dir().join(format!("cx-m11-ch-{}", &nonce[..12])),
        runner: "direct-test".to_string(),
        agent: None,
        cmd: "true".to_string(),
        base: None,
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: None,
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    };
    let report = super::execute_orchestrate(&opts);
    let _ = fs::remove_dir_all(&tmp_ws);
    assert_eq!(report.exit_code, crate::exit_codes::POLICY_TAMPER_DETECTED);
    assert!(
        report
            .error_message
            .as_deref()
            .unwrap_or("")
            .contains("/tmp"),
        "expected /tmp rejection message, got: {:?}",
        report.error_message
    );
}

#[test]
fn m11_resume_enforces_human_non_subagent_guard_identically_to_fresh() {
    use super::checkpoint::OrchestrateResumeCheckpoint;
    use super::session_prepare::PreparedSandboxSession;

    let tmp = non_tmp_scratch_dir("cx-m11-res-guard");
    let repo = tmp.join("repo");
    let ch = tmp.join("cortex-home");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@cortex.local"][..],
        &["config", "user.name", "Test"][..],
        &["add", "-A"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(std::process::Command::new("git").arg("-C").arg(&repo).args(args).status().unwrap().success());
    }
    let head_oid = String::from_utf8_lossy(
        &std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    let cp = OrchestrateResumeCheckpoint {
        trace_id: "orch-trace-sub-resume".to_string(),
        task_base_oid: head_oid.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        attempt: 1,
        last_feedback: "prev".to_string(),
        last_tree_oid: None,
        agent_session_id: None,
        updated_at: "2026-11-26T00:00:00Z".to_string(),
    };
    cp.save_nofollow(&ch.join("run")).expect("save ckpt");

    let make_opts = |resume: Option<&str>| super::OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: ch.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        cmd: "true".to_string(),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: resume.map(str::to_string),
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 2,
        test_cmd: None,
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    };

    let subagent_deny = |op: &str| {
        Err(format!(
            "SelfCorroborationForbidden: subagent session cannot invoke `{op}`"
        ))
    };

    let fresh_err = PreparedSandboxSession::prepare_with_human_guard(&make_opts(None), subagent_deny)
        .err()
        .expect("fresh run must fail closed for subagent");
    let resume_err = PreparedSandboxSession::prepare_with_human_guard(
        &make_opts(Some("orch-trace-sub-resume")),
        subagent_deny,
    )
    .err()
    .expect("--resume must enforce human non-subagent guard identically to fresh run");

    assert_eq!(fresh_err.exit_code, crate::exit_codes::POLICY_TAMPER_DETECTED);
    assert_eq!(resume_err.exit_code, crate::exit_codes::POLICY_TAMPER_DETECTED);
    assert_eq!(resume_err.origin_trace_id, "subagent-forbidden");
    assert_eq!(fresh_err.state, resume_err.state);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m11_git_snapshot_fails_closed_when_git_status_exits_nonzero() {
    use super::git_snapshot::verify_no_symlinks_on_untracked_or_modified_protected_paths;

    let tmp = std::env::temp_dir().join(format!("cx-m11-nongit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let err = verify_no_symlinks_on_untracked_or_modified_protected_paths(&tmp)
        .expect_err("non-zero git status must fail closed");
    assert_eq!(err.0, crate::exit_codes::POLICY_TAMPER_DETECTED);
    assert!(err.1.contains("git status -z exited non-zero"), "got: {}", err.1);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m11_srt_profile_denies_nested_genesis_cortex_and_agents() {
    use super::srt_profile::augment_git_base_srt_settings_with_5_harness_paths;

    let parsed: Value = serde_json::from_str(CANONICAL_SRT_SETTINGS_JSON).unwrap();
    let deny_write: Vec<&str> = parsed["filesystem"]["denyWrite"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for rule in [
        "**/_genesis",
        "**/_genesis/**",
        "**/.cortex",
        "**/.cortex/**",
        "**/.agents",
        "**/.agents/**",
        "**/_cortex/decisions/**",
        "**/.github/workflows/**",
        "**/.git/**",
    ] {
        assert!(
            deny_write.contains(&rule),
            "CANONICAL_SRT_SETTINGS_JSON denyWrite missing `{rule}`"
        );
    }

    let legacy = serde_json::json!({
        "filesystem": {
            "denyRead": ["~/.ssh"],
            "denyWrite": [".git"]
        }
    })
    .to_string();
    let upgraded: Value =
        serde_json::from_str(&augment_git_base_srt_settings_with_5_harness_paths(&legacy)).unwrap();
    let up_dw: Vec<&str> = upgraded["filesystem"]["denyWrite"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for rule in ["**/_genesis/**", "**/.cortex/**", "**/.agents/**"] {
        assert!(
            up_dw.contains(&rule),
            "additive SRT upgrade missing nested `{rule}`"
        );
    }
}

#[test]
fn l14_repair_loop_rejects_redact_secrets_false_with_exit_64() {
    let tmp = std::env::temp_dir().join(format!("cx-l14-redact-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let marker = tmp.join("should-not-run");
    let opts = super::OrchestrateOptions {
        workspace: tmp.clone(),
        cortex_home: tmp.join("ch"),
        runner: "direct-test".to_string(),
        agent: None,
        cmd: format!("touch '{}'", marker.display()),
        base: None,
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: false,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: None,
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    };

    let rep = super::execute_orchestrate(&opts);
    assert_eq!(rep.exit_code, crate::exit_codes::CORTEX_ERR_SHALLOW_REPO);
    assert_eq!(rep.state, "CLI_USAGE_ERROR");
    assert!(
        rep.error_message
            .as_deref()
            .unwrap_or("")
            .contains("--redact-secrets=false"),
        "expected explicit rejection message, got: {:?}",
        rep.error_message
    );
    assert!(!marker.exists(), "command must never execute when --redact-secrets=false");
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ug11_orchestrate_lang_flag_parses_optional_and_formats_deprecation_warning() {
    use crate::cli::{Cli, Commands};
    use clap::Parser;

    let omitted = Cli::try_parse_from(["cortex", "orchestrate", "--runner", "srt", "--cmd", "true"])
        .expect("parse orchestrate without --lang");
    match omitted.command {
        Some(Commands::Orchestrate(o)) => assert_eq!(o.lang, None),
        other => panic!("expected Orchestrate, got {other:?}"),
    }

    let explicit = Cli::try_parse_from([
        "cortex",
        "orchestrate",
        "--runner",
        "srt",
        "--cmd",
        "true",
        "--lang",
        "tr",
    ])
    .expect("parse orchestrate with deprecated --lang");
    match explicit.command {
        Some(Commands::Orchestrate(o)) => assert_eq!(o.lang.as_deref(), Some("tr")),
        other => panic!("expected Orchestrate, got {other:?}"),
    }

    assert_eq!(super::deprecated_lang_flag_warning("orchestrate", None), None);
    let warn = super::deprecated_lang_flag_warning("orchestrate", Some("tr"))
        .expect("explicit --lang must produce deprecation warning");
    assert!(warn.contains("orchestrate --lang tr"), "{warn}");
    assert!(warn.contains("deprecated"), "{warn}");
    assert!(warn.contains("v3.9.0"), "{warn}");
    assert!(warn.contains("v4.0.0"), "{warn}");
}

#[test]
fn srt_tmpdir_wrapper_recovers_missing_tmpdir_rejects_trailing_slash_symlink_and_cleans_up() {
    use super::{OrchestrateOptions, execute_orchestrate};
    use std::os::unix::fs::symlink;
    use std::process::Command;

    let tmp = non_tmp_scratch_dir("cx-srt-tmpdir");
    let repo = tmp.join("repo");
    let cortex_home = tmp.join("cortex-home");
    let bin_dir = tmp.join("bin");
    let ext_dir = tmp.join("external");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();
    fs::create_dir_all(&ext_dir).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> u32 { 1 }\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@cortex.local"][..],
        &["config", "user.name", "Test"][..],
        &["add", "-A"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(Command::new("git").arg("-C").arg(&repo).args(args).status().unwrap().success());
    }
    let head_oid = String::from_utf8_lossy(
        &Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    // 1. Mock srt that mimics real `@anthropic-ai/sandbox-runtime` Commander `-c` parsing
    //    (consuming `-c <cmd>` and dropping any trailing positional args!) AND forces nonexistent
    //    `TMPDIR=/nonexistent-srt-claude-dir-$$`. Proves our single-arg wrapper executes the real
    //    command (never silent no-op) AND recovers via Tier 2 workspace fallback cleanly.
    let mock_missing_tmp = bin_dir.join("mock-srt-missing-tmp");
    fs::write(
        &mock_missing_tmp,
        r#"#!/bin/sh
set -eu
[ "$1" = "--settings" ]
shift 2
CMD=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-c" ]; then
    CMD="$2"
    break
  fi
  shift
done
[ -n "$CMD" ] || { echo "mock-srt: missing -c arg" >&2; exit 91; }
export TMPDIR="/nonexistent-srt-claude-dir-$$"
exec /bin/sh -c "$CMD"
"#,
    )
    .unwrap();
    fs::set_permissions(&mock_missing_tmp, fs::Permissions::from_mode(0o755)).unwrap();

    let marker_file = repo.join("src/ran.rs");
    let report_missing = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "srt".to_string(),
        agent: None,
        cmd: "test -d \"$TMPDIR\" && test -d \"$XDG_DATA_HOME\" && test -d \"$XDG_CACHE_HOME\" && test -d \"$XDG_STATE_HOME\" && test -d \"$XDG_CONFIG_HOME\" && printf 'ok' > \"$TMPDIR/rustc-check.tmp\" && printf 'log' > \"$XDG_DATA_HOME/opencode.log\" && printf 'pub fn ran() -> u32 { 7 }\\n' > src/ran.rs".to_string(),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: Some("test -f src/ran.rs && test -d \"$TMPDIR\" && printf 'test-ok' > \"$TMPDIR/cargo-check.tmp\"".to_string()),
        srt_bin: Some(mock_missing_tmp.clone()),
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(
        report_missing.exit_code,
        crate::exit_codes::EXIT_OK,
        "Tier 2 fallback must recover from nonexistent SRT TMPDIR under Commander -c parsing: {report_missing:?}"
    );
    assert!(
        marker_file.is_file(),
        "real -c command must actually execute (not silent no-op)"
    );
    let _ = fs::remove_file(&marker_file);
    for entry in fs::read_dir(&repo).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with(".cortex-orch-tmp-"),
            "leftover fallback temp dir found in workspace: {name}"
        );
    }

    // 2. Trailing-slash symlink TMPDIR must NOT be trusted for Tier 1 (POSIX `[ -L "/sym/" ]` trap).
    let real_target = ext_dir.join("real-target");
    let sym_tmp = ext_dir.join("sym-tmp");
    fs::create_dir_all(&real_target).unwrap();
    symlink(&real_target, &sym_tmp).unwrap();
    let mock_sym_tmp = bin_dir.join("mock-srt-sym-tmp");
    fs::write(
        &mock_sym_tmp,
        format!(
            "#!/bin/sh\nset -eu\n[ \"$1\" = \"--settings\" ]\nshift 2\nexport TMPDIR=\"{}/\"\nexec \"$@\"\n",
            sym_tmp.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_sym_tmp, fs::Permissions::from_mode(0o755)).unwrap();

    let report_sym = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "srt".to_string(),
        agent: None,
        cmd: "test -d \"$TMPDIR\" && printf 'ok' > \"$TMPDIR/probe.tmp\"".to_string(),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: None,
        srt_bin: Some(mock_sym_tmp),
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(report_sym.exit_code, crate::exit_codes::EXIT_OK, "{report_sym:?}");
    assert!(
        fs::read_dir(&real_target).unwrap().next().is_none(),
        "trailing-slash symlink TMPDIR target must remain completely untouched"
    );

    // 3. Subagent `chmod 000` + internal symlink to external canary inside fallback TMPDIR must be
    //    cleaned up safely without touching external canary.
    let canary_file = ext_dir.join("canary.txt");
    fs::write(&canary_file, "keep-me\n").unwrap();
    let report_chmod = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "srt".to_string(),
        agent: None,
        cmd: format!(
            "mkdir -p \"$TMPDIR/locked\" && ln -s '{}' \"$TMPDIR/locked/ext-link\" && chmod 000 \"$TMPDIR/locked\"",
            canary_file.display()
        ),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: None,
        srt_bin: Some(mock_missing_tmp.clone()),
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(report_chmod.exit_code, crate::exit_codes::EXIT_OK, "{report_chmod:?}");
    assert_eq!(fs::read_to_string(&canary_file).unwrap(), "keep-me\n");
    for entry in fs::read_dir(&repo).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".cortex-orch-tmp-"), "locked dir leaked: {name}");
    }

    // 4. Subagent replacing `.cortex-orch-tmp-<nonce>` with a symlink to external canary dir
    //    must fail closed with POLICY_TAMPER_DETECTED (EXIT 78) and never delete canary dir contents.
    let canary_dir = ext_dir.join("canary-dir");
    fs::create_dir_all(&canary_dir).unwrap();
    fs::write(canary_dir.join("precious.txt"), "do-not-delete\n").unwrap();
    let report_tamper = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "srt".to_string(),
        agent: None,
        cmd: format!("rm -rf \"$TMPDIR\" && ln -s '{}' \"$TMPDIR\"", canary_dir.display()),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 2,
        test_cmd: None,
        srt_bin: Some(mock_missing_tmp.clone()),
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(
        report_tamper.exit_code,
        crate::exit_codes::POLICY_TAMPER_DETECTED,
        "symlink swap of fallback temp dir must halt with EXIT 78: {report_tamper:?}"
    );
    assert_eq!(report_tamper.state, "POLICY_TAMPER_DETECTED");
    assert_eq!(report_tamper.attempts_used, 1, "tamper halt must consume 0 retries");
    assert_eq!(
        fs::read_to_string(canary_dir.join("precious.txt")).unwrap(),
        "do-not-delete\n"
    );

    // 5. Subagent replacing `.cortex-orch-tmp-<nonce>` with a regular file must NOT be masked by
    //    the shell wrapper's cleanup (`[ -d "$_cx_t" ]`) and must halt with EXIT 78 (`0` retries).
    let report_nondir = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "srt".to_string(),
        agent: None,
        cmd: "rm -rf \"$TMPDIR\" && printf 'spoof' > \"$TMPDIR\"".to_string(),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 2,
        test_cmd: None,
        srt_bin: Some(mock_missing_tmp.clone()),
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(
        report_nondir.exit_code,
        crate::exit_codes::POLICY_TAMPER_DETECTED,
        "regular-file replacement at fallback temp path must halt with EXIT 78: {report_nondir:?}"
    );
    assert_eq!(report_nondir.attempts_used, 1);

    // 6. Tier-1 external writable TMPDIR (with macOS-style trailing slash): allocates `<TMPDIR>/cx-<nonce>`
    //    without touching the workspace, cleans up cleanly, AND detects Tier-1 symlink swap with EXIT 78.
    let ext_writable_tmp = ext_dir.join("tier1-writable");
    fs::create_dir_all(&ext_writable_tmp).unwrap();
    let mock_tier1_tmp = bin_dir.join("mock-srt-tier1-tmp");
    fs::write(
        &mock_tier1_tmp,
        format!(
            "#!/bin/sh\nset -eu\n[ \"$1\" = \"--settings\" ]\nshift 2\nexport TMPDIR=\"{}/\"\nexec \"$@\"\n",
            ext_writable_tmp.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_tier1_tmp, fs::Permissions::from_mode(0o755)).unwrap();

    let report_t1_ok = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "srt".to_string(),
        agent: None,
        cmd: format!(
            "case \"$TMPDIR\" in {}/cx-*) printf 'ok' > \"$TMPDIR/t1.tmp\" ;; *) exit 97 ;; esac",
            ext_writable_tmp.display()
        ),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: None,
        srt_bin: Some(mock_tier1_tmp),
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(report_t1_ok.exit_code, crate::exit_codes::EXIT_OK, "{report_t1_ok:?}");
    assert!(
        fs::read_dir(&ext_writable_tmp).unwrap().next().is_none(),
        "Tier-1 temp subdir must be removed on exit"
    );

    // 7. Symlink tamper at fallback temp path MUST take precedence over command timeout (EXIT 78 > EXIT 77).
    let dummy_srt = tmp.join("dummy-srt.json");
    fs::write(&dummy_srt, "{}").unwrap();
    let timeout_tamper = super::runners::invoke_isolated_shell_cmd_with_timeout(
        super::runners::OrchestrateRunnerKind::Srt,
        &repo,
        &format!(
            "rm -rf \"$TMPDIR\" && ln -s '{}' \"$TMPDIR\" && sleep 5",
            canary_dir.display()
        ),
        Some(&mock_missing_tmp),
        None,
        &dummy_srt,
        None,
        "trace-timeout-tamper",
        1,
        "",
        None,
        None,
        false,
        false,
        std::time::Duration::from_millis(350),
    );
    let (tt_code, tt_msg) = timeout_tamper.err().expect("timeout + symlink swap must fail closed");
    assert_eq!(
        tt_code,
        crate::exit_codes::POLICY_TAMPER_DETECTED,
        "symlink tamper (78) must take precedence over timeout (77): {tt_msg}"
    );
    assert_eq!(
        fs::read_to_string(canary_dir.join("precious.txt")).unwrap(),
        "do-not-delete\n"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn preset_feedback_injection_is_shell_inert_preserves_resume_and_bounds_sarif_secrets() {
    use super::agent_presets::{MAX_ORCHESTRATE_FEEDBACK_BYTES, OrchestrateAgentHarness};
    use super::{OrchestrateOptions, execute_orchestrate};
    use std::process::Command;

    let tmp = non_tmp_scratch_dir("cx-preset-fb");
    let marker = tmp.join("injected-pwn");

    // 1. Unit: single-quoted CSPRNG-delimited prompt neutralizes shell injection, strips Bidi/C0/C1,
    //    and preserves `--resume <sid>` on Claude/Agy even with multiline feedback.
    let hostile_fb = format!(
        "err line 1\r\n$(touch '{}') `touch '{}'` $HOME 'single' \"double\" \\ \u{202E}bidi\u{200B}\u{0007}\u{0085}",
        marker.display(),
        marker.display()
    );
    let claude_cmd = OrchestrateAgentHarness::Claude
        .build_command_with_feedback(
            "Fix failing test",
            &hostile_fb,
            2,
            "0123456789abcdef",
            Some("  sess-warm-42 \n"),
        )
        .expect("build feedback command");
    assert!(claude_cmd.contains("<cortex_orchestrate_feedback_0123456789abcdef>"));
    assert!(claude_cmd.contains("for attempt 2"));
    assert!(claude_cmd.ends_with(" --resume sess-warm-42"));
    assert!(!claude_cmd.contains('\u{202E}') && !claude_cmd.contains('\u{200B}') && !claude_cmd.contains('\u{0007}'));

    // Execute generated prompt argument via real `/bin/sh -c` with a stub `claude` binary to prove
    // zero command substitution occurred.
    let stub_bin = tmp.join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    let captured_prompt = tmp.join("captured-prompt.txt");
    fs::write(
        stub_bin.join("claude"),
        format!("#!/bin/sh\nprintf '%s' \"$2\" > '{}'\n", captured_prompt.display()),
    )
    .unwrap();
    fs::set_permissions(stub_bin.join("claude"), fs::Permissions::from_mode(0o755)).unwrap();
    let sh_out = Command::new("/bin/sh")
        .args(["-c", &claude_cmd])
        .env("PATH", format!("{}:/usr/bin:/bin", stub_bin.display()))
        .output()
        .expect("run stub claude");
    assert!(sh_out.status.success(), "{sh_out:?}");
    assert!(!marker.exists(), "shell injection executed inside single-quoted feedback!");
    let got_prompt = fs::read_to_string(&captured_prompt).unwrap();
    assert!(got_prompt.contains("$(touch "));
    assert!(got_prompt.contains("Fix failing test"));

    // Control-only feedback falls back cleanly to plain command (no empty tag block).
    let plain_fallback = OrchestrateAgentHarness::OpenCode
        .build_command_with_feedback("Run lint", "\u{202E}\u{200B}\x07  ", 2, "abcdef0123456789", None)
        .unwrap();
    assert_eq!(plain_fallback, "opencode run \"Run lint\" --format json");

    // 2. E2E: `preset:opencode:` Attempt 1 violates RISK-RAW-SQL -> Attempt 2 receives feedback
    //    inside the `opencode` argv prompt (NOT env) and self-heals; `--from-sarif` is redacted
    //    and capped <= MAX_ORCHESTRATE_FEEDBACK_BYTES; `--test-cmd` receives empty LAST_FEEDBACK.
    let repo = tmp.join("repo");
    let cortex_home = tmp.join("cortex-home");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join(".cortex/rules")).unwrap();
    fs::write(
        repo.join(".cortex/rules/no-raw-sql.yml"),
        "id: RISK-RAW-SQL\nlanguage: TypeScript\nseverity: error\nmessage: \"No raw SQL\"\nrule:\n  pattern: db.query($Q)\n",
    )
    .unwrap();
    fs::write(repo.join("src/app.ts"), "export const ok = 1;\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@cortex.local"][..],
        &["config", "user.name", "Test"][..],
        &["add", "-A"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(Command::new("git").arg("-C").arg(&repo).args(args).status().unwrap().success());
    }
    let head_oid = String::from_utf8_lossy(
        &Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    // Oversized (> 20 KiB) SARIF containing an Anthropic secret literal.
    let sarif_path = tmp.join("big.sarif.json");
    let huge_msg = format!(
        "leak sk-ant-api03-supersecretvalue1234567890 {}",
        "x".repeat(20_000)
    );
    let sarif_doc = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "results": [{
                "ruleId": "SARIF-BIG",
                "level": "error",
                "message": { "text": huge_msg },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "src/app.ts" },
                        "region": { "startLine": 1 }
                    }
                }]
            }]
        }]
    });
    fs::write(&sarif_path, serde_json::to_string(&sarif_doc).unwrap()).unwrap();

    let sarif_len_file = tmp.join("sarif-env-len.txt");
    let test_fb_file = tmp.join("test-fb.txt");
    let fake_opencode = stub_bin.join("opencode");
    fs::write(
        &fake_opencode,
        format!(
            r#"#!/bin/sh
set -eu
PROMPT="$2"
printf '%s' "${{CORTEX_REPAIR_SARIF_FEEDBACK:-}}" | wc -c > '{sarif_len}'
if printf '%s' "${{CORTEX_REPAIR_SARIF_FEEDBACK:-}}" | grep -q "supersecretvalue1234567890"; then
  echo "UNREDACTED SECRET IN SARIF ENV" >&2
  exit 95
fi
if printf '%s' "$PROMPT" | grep -q "supersecretvalue1234567890"; then
  echo "UNREDACTED SECRET IN PROMPT" >&2
  exit 96
fi
if [ "$CORTEX_ORCHESTRATE_ATTEMPT" = "1" ]; then
  printf '%s' "$PROMPT" | grep -q "SARIF-BIG"
  printf 'export const bad = (db: any, q: string) => db.query(q);\n' > src/app.ts
else
  printf '%s' "$PROMPT" | grep -q "cortex_orchestrate_feedback_"
  printf '%s' "$PROMPT" | grep -q "RISK-RAW-SQL"
  printf 'export const fixed = (db: any, q: string) => db.executeParam(q, []);\n' > src/app.ts
fi
"#,
            sarif_len = sarif_len_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_opencode, fs::Permissions::from_mode(0o755)).unwrap();

    let mock_srt = stub_bin.join("mock-srt-path");
    fs::write(
        &mock_srt,
        format!(
            "#!/bin/sh\nset -eu\n[ \"$1\" = \"--settings\" ]\nshift 2\nexport PATH=\"{}:$PATH\"\nexec \"$@\"\n",
            stub_bin.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&mock_srt, fs::Permissions::from_mode(0o755)).unwrap();

    let rep = execute_orchestrate(&OrchestrateOptions {
        workspace: repo,
        cortex_home,
        runner: "srt".to_string(),
        agent: None,
        cmd: "preset:opencode:Repair SQL call".to_string(),
        base: Some(head_oid),
        worktree: false,
        from_sarif: Some(sarif_path),
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 2,
        test_cmd: Some(format!(
            "printf '%s' \"${{CORTEX_ORCHESTRATE_LAST_FEEDBACK:-}}\" > '{}'",
            test_fb_file.display()
        )),
        srt_bin: Some(mock_srt),
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(rep.exit_code, crate::exit_codes::EXIT_OK, "{rep:?}");
    assert_eq!(rep.attempts_used, 2);
    let sarif_env_bytes: usize = fs::read_to_string(&sarif_len_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        sarif_env_bytes <= MAX_ORCHESTRATE_FEEDBACK_BYTES,
        "SARIF feedback exceeded cap: {sarif_env_bytes}"
    );
    assert_eq!(
        fs::read_to_string(&test_fb_file).unwrap(),
        "",
        "--test-cmd must not inherit prior attempt agent feedback"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ephemeral_ci_scratch_dir_baseline_allows_untouched_and_blocks_subagent_writes_exit_78() {
    use super::{OrchestrateOptions, execute_orchestrate};
    use std::process::Command;

    let tmp = non_tmp_scratch_dir("cx-scratch-guard");
    let repo = tmp.join("repo");
    let cortex_home = tmp.join("cortex-home");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join(".cortex-ci-out")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(repo.join(".cortex-ci-out/existing.sarif"), "{}\n").unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@cortex.local"][..],
        &["config", "user.name", "Test"][..],
        &["add", "src/lib.rs"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(Command::new("git").arg("-C").arg(&repo).args(args).status().unwrap().success());
    }
    let head_oid = String::from_utf8_lossy(
        &Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    // 1. Pre-existing untouched `.cortex-ci-out/existing.sarif` causes 0 false positives.
    let ok_rep = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        cmd: "printf 'pub fn clean() {}\n' >> src/lib.rs".to_string(),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: None,
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(ok_rep.exit_code, crate::exit_codes::EXIT_OK, "{ok_rep:?}");

    // 2. Subagent writing an untracked file inside `.cortex-ci-tmp/` (even without `.gitignore`)
    //    must halt immediately with EXIT 78 (`POLICY_TAMPER_DETECTED`).
    let file_rep = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        cmd: "mkdir -p .cortex-ci-tmp && printf '// ast-grep-ignore\n' > .cortex-ci-tmp/hidden.ts".to_string(),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 2,
        test_cmd: None,
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(
        file_rep.exit_code,
        crate::exit_codes::POLICY_TAMPER_DETECTED,
        "hidden write in .cortex-ci-tmp must fail closed EXIT 78: {file_rep:?}"
    );
    assert_eq!(file_rep.attempts_used, 1);
    let _ = fs::remove_dir_all(repo.join(".cortex-ci-tmp"));

    // 3. Even creating an empty `.cortex-tier2-out` directory triggers EXIT 78.
    let dir_rep = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        cmd: "mkdir -p .cortex-tier2-out".to_string(),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 1,
        test_cmd: None,
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(
        dir_rep.exit_code,
        crate::exit_codes::POLICY_TAMPER_DETECTED,
        "empty scratch dir creation must fail closed EXIT 78: {dir_rep:?}"
    );
    let _ = fs::remove_dir_all(repo.join(".cortex-tier2-out"));

    // 4. Case-variant `.CORTEX-CI-TMP` and scratch writes during `--test-cmd` trigger EXIT 78.
    let test_scratch_rep = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        cmd: "true".to_string(),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 1,
        test_cmd: Some("mkdir -p .CORTEX-CI-TMP && printf 'x' > .CORTEX-CI-TMP/sneak.txt".to_string()),
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(
        test_scratch_rep.exit_code,
        crate::exit_codes::POLICY_TAMPER_DETECTED,
        "case-variant scratch write during --test-cmd must fail closed EXIT 78: {test_scratch_rep:?}"
    );
    let _ = fs::remove_dir_all(repo.join(".CORTEX-CI-TMP"));

    // 5. Modifying pre-existing `.cortex-ci-out/existing.sarif` or planting a symlink triggers EXIT 78.
    let mod_rep = execute_orchestrate(&OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        cmd: "printf '{\"tampered\":true}\n' > .cortex-ci-out/existing.sarif".to_string(),
        base: Some(head_oid.clone()),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 1,
        test_cmd: None,
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(
        mod_rep.exit_code,
        crate::exit_codes::POLICY_TAMPER_DETECTED,
        "modifying pre-existing scratch file must fail closed EXIT 78: {mod_rep:?}"
    );
    fs::write(repo.join(".cortex-ci-out/existing.sarif"), "{}\n").unwrap();

    let sym_rep = execute_orchestrate(&OrchestrateOptions {
        workspace: repo,
        cortex_home,
        runner: "direct-test".to_string(),
        agent: None,
        cmd: "ln -s /etc/hosts .cortex-ci-out/link".to_string(),
        base: Some(head_oid),
        worktree: false,
        from_sarif: None,
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 1,
        test_cmd: None,
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: None,
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: true,
    });
    assert_eq!(
        sym_rep.exit_code,
        crate::exit_codes::POLICY_TAMPER_DETECTED,
        "symlink inside scratch dir must fail closed EXIT 78: {sym_rep:?}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn orchestrate_worktree_strictly_local_parity_for_barrier_and_from_sarif_adr_attribution() {
    use super::barrier::LoopAttemptCtx;
    use super::repair_loop::build_initial_sarif_feedback;
    use super::secret_proxy::SecretEnvSanitizer;
    use super::session_prepare::PreparedSandboxSession;
    use super::{OrchestrateOptions, format_ci_feedback};
    use cortex_core::policy_ratchet::{
        PolicyControls, compute_policy_lock, write_policy_lock_nofollow,
    };
    use cortex_core::{adr_frontmatter_signing_digest, parse_markdown_adr};

    let tmp = non_tmp_scratch_dir("orch-adr-attr-sl");
    let repo = tmp.join("repo");
    let cortex_home = tmp.join("cortex-home");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("docs/adr")).unwrap();
    fs::create_dir_all(repo.join(".cortex/rules")).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();

    let body = "## Decision\nBan forbidden_orch calls.";
    let stamp = blake3::hash(body.as_bytes()).to_hex().to_string();
    let fm = format!(
        "---\nuid: ADR-ORCH-1\ntitle: \"Orchestrate Verified ADR Title\"\nsensitivity: public\nreversibility: one_way_door\nvalid_from: 2026-01-01\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: {stamp}\n"
    );
    let parsed = parse_markdown_adr(&format!("{fm}---\n\n{body}\n")).unwrap();
    let bound = adr_frontmatter_signing_digest(&parsed.frontmatter, &stamp);
    fs::write(
        repo.join("docs/adr/ADR-ORCH-1.md"),
        format!("{fm}cortex_bound_blake3: {bound}\n---\n\n{body}\n"),
    )
    .unwrap();
    fs::write(
        repo.join(".cortex/rules/orch.yml"),
        "id: R-ORCH\nlanguage: Rust\nseverity: error\nenforces: [ADR-ORCH-1]\nmessage: ban orch\nrule:\n  pattern: forbidden_orch()\n",
    )
    .unwrap();
    fs::write(repo.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "test@cortex.local"][..],
        &["config", "user.name", "Test"][..],
        &["config", "commit.gpgsign", "false"][..],
        &["add", "-A"][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(
            std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
    let base_oid = String::from_utf8_lossy(
        &std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();

    let sarif_path = tmp.join("input.sarif");
    let sarif_doc = serde_json::json!({
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "test",
                    "rules": [{
                        "id": "R-ORCH",
                        "properties": {
                            "enforcedAdrs": [{
                                "uid": "ADR-ORCH-1",
                                "title": "External SARIF ADR Title",
                                "path": "docs/adr/ADR-ORCH-1.md"
                            }]
                        }
                    }]
                }
            },
            "results": [{
                "ruleId": "R-ORCH",
                "ruleIndex": 0,
                "level": "error",
                "message": { "text": "fix violation" },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": "src/lib.rs" },
                        "region": { "startLine": 1 }
                    }
                }]
            }]
        }]
    });
    fs::write(&sarif_path, serde_json::to_string_pretty(&sarif_doc).unwrap()).unwrap();
    let secret_sanitizer = SecretEnvSanitizer::from_process_env(&[]);

    let make_opts = |trace: &str| OrchestrateOptions {
        workspace: repo.clone(),
        cortex_home: cortex_home.clone(),
        runner: "direct-test".to_string(),
        agent: None,
        cmd: "true".to_string(),
        base: Some(base_oid.clone()),
        worktree: true,
        from_sarif: Some(sarif_path.clone()),
        resume_trace_id: None,
        redact_secrets: true,
        allow_secret_env: Vec::new(),
        base_scip: None,
        head_scip: None,
        max_retries: 0,
        test_cmd: None,
        srt_bin: None,
        container_use_bin: None,
        srt_settings_override: None,
        origin_trace_id: Some(trace.to_string()),
        db_path: None,
        candidate_utterances: Vec::new(),
        candidate_lang: None,
        json: false,
    };

    // 1. Non-strictly_local worktree session: BOTH barrier feedback (sarif_out: None) AND --from-sarif enrich titles/paths.
    let opts_cloud = make_opts("orch-adr-cloud-1");
    let session_cloud = PreparedSandboxSession::prepare_with_human_guard(&opts_cloud, |_| Ok(()))
        .expect("prepare cloud worktree session");
    assert!(!session_cloud.strictly_local);
    let sarif_fb_cloud =
        super::repair_loop::build_initial_sarif_feedback_with_env(
            &opts_cloud,
            &session_cloud,
            &secret_sanitizer,
            false,
        )
        .expect("cloud sarif feedback");
    assert!(
        sarif_fb_cloud
            .contains("ADR-ORCH-1 (\"External SARIF ADR Title\", docs/adr/ADR-ORCH-1.md)")
    );
    // `CORTEX_EGRESS_MODE=strictly_local` env parity suppresses `--from-sarif` even without a lockfile.
    let sarif_fb_env_sl = super::repair_loop::build_initial_sarif_feedback_with_env(
        &opts_cloud,
        &session_cloud,
        &secret_sanitizer,
        true,
    )
    .expect("env strictly_local sarif feedback");
    assert!(sarif_fb_env_sl.contains("[enforces: ADR-ORCH-1]"));
    assert!(!sarif_fb_env_sl.contains("External SARIF ADR Title"));
    assert!(!sarif_fb_env_sl.contains("docs/adr/ADR-ORCH-1.md"));
    fs::write(
        session_cloud.canon_workspace.join("src/lib.rs"),
        "pub fn bad() { forbidden_orch(); }\n",
    )
    .unwrap();
    let ctx_cloud = LoopAttemptCtx {
        opts: &opts_cloud,
        canon_workspace: &session_cloud.canon_workspace,
        runner_kind: session_cloud.runner_kind,
        trace_id: &session_cloud.trace_id,
        task_base_oid: &session_cloud.task_base_oid,
        ci_tier: session_cloud.ci_tier,
        max_attempts: session_cloud.max_attempts,
        staged_srt: &session_cloud.staged_srt,
        staged_test_srt: session_cloud.staged_test_srt.as_ref(),
        staged_cu_env: session_cloud.staged_cu_env.as_ref(),
        initial_orch_policy: &session_cloud.initial_orch_policy,
        ignored_baseline: &session_cloud.ignored_baseline,
        secret_sanitizer: &secret_sanitizer,
        strictly_local: session_cloud.strictly_local,
    };
    let mut last_oid = None;
    let mut hist = Vec::new();
    let (_oid, ci_cloud) = ctx_cloud
        .verify_post_step_barrier_and_ci(1, 0, None, false, &mut last_oid, &mut hist)
        .expect("cloud post-step barrier");
    assert_eq!(ci_cloud.exit_code, crate::exit_codes::EXIT_CI_VIOLATION);
    let barrier_fb_cloud = format_ci_feedback(&ci_cloud, session_cloud.strictly_local);
    assert!(
        barrier_fb_cloud
            .contains("ADR-ORCH-1 (\"Orchestrate Verified ADR Title\", docs/adr/ADR-ORCH-1.md)"),
        "non-strictly_local barrier feedback should enrich ADR, got: {barrier_fb_cloud}"
    );
    drop(session_cloud);

    // 2. Uncommitted caller-workspace `strictly_local` lockfile before `--worktree` checkout
    //    MUST suppress BOTH barrier `execute_ci_check` / `format_ci_feedback` AND `--from-sarif` to UID-only!
    let mut controls_sl = PolicyControls::minimal_solo_baseline(false, Default::default(), 1);
    controls_sl.egress_mode = "strictly_local".to_string();
    let lock_sl = compute_policy_lock(&repo, &controls_sl, &[]).unwrap();
    write_policy_lock_nofollow(&repo, &lock_sl).unwrap();

    let opts_sl = make_opts("orch-adr-sl-1");
    let session_sl = PreparedSandboxSession::prepare_with_human_guard(&opts_sl, |_| Ok(()))
        .expect("prepare strictly_local worktree session");
    assert!(session_sl.strictly_local);
    let sarif_fb_sl = build_initial_sarif_feedback(&opts_sl, &session_sl, &secret_sanitizer)
        .expect("strictly_local sarif feedback");
    assert!(sarif_fb_sl.contains("[enforces: ADR-ORCH-1]"));
    assert!(!sarif_fb_sl.contains("External SARIF ADR Title"));
    assert!(!sarif_fb_sl.contains("docs/adr/ADR-ORCH-1.md"));

    fs::write(
        session_sl.canon_workspace.join("src/lib.rs"),
        "pub fn bad() { forbidden_orch(); }\n",
    )
    .unwrap();
    let ctx_sl = LoopAttemptCtx {
        opts: &opts_sl,
        canon_workspace: &session_sl.canon_workspace,
        runner_kind: session_sl.runner_kind,
        trace_id: &session_sl.trace_id,
        task_base_oid: &session_sl.task_base_oid,
        ci_tier: session_sl.ci_tier,
        max_attempts: session_sl.max_attempts,
        staged_srt: &session_sl.staged_srt,
        staged_test_srt: session_sl.staged_test_srt.as_ref(),
        staged_cu_env: session_sl.staged_cu_env.as_ref(),
        initial_orch_policy: &session_sl.initial_orch_policy,
        ignored_baseline: &session_sl.ignored_baseline,
        secret_sanitizer: &secret_sanitizer,
        strictly_local: session_sl.strictly_local,
    };
    let mut last_oid_sl = None;
    let mut hist_sl = Vec::new();
    let (_oid_sl, ci_sl) = ctx_sl
        .verify_post_step_barrier_and_ci(1, 0, None, false, &mut last_oid_sl, &mut hist_sl)
        .expect("strictly_local post-step barrier");
    assert_eq!(ci_sl.exit_code, crate::exit_codes::EXIT_CI_VIOLATION);
    // Defense-in-depth: `barrier.rs` propagated `force_strictly_local`, so `CiCheckReport` itself is UID-only!
    assert_eq!(ci_sl.rule_adr_attributions["R-ORCH"][0].title, None);
    assert_eq!(ci_sl.rule_adr_attributions["R-ORCH"][0].path, None);
    let barrier_fb_sl = format_ci_feedback(&ci_sl, session_sl.strictly_local);
    assert!(barrier_fb_sl.contains("[enforces: ADR-ORCH-1]"));
    assert!(!barrier_fb_sl.contains("Orchestrate Verified ADR Title"));
    assert!(!barrier_fb_sl.contains("docs/adr/ADR-ORCH-1.md"));
    drop(session_sl);

    let _ = fs::remove_dir_all(&tmp);
}
