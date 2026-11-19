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
