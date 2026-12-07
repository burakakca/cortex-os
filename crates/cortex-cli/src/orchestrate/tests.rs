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
