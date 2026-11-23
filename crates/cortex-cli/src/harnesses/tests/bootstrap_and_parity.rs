//! Bootstrap layout verification (`D12`, `D13`) and 6-harness evaluator parity tests.

#![forbid(unsafe_code)]

use super::temp_test_dir;
use crate::commands::hooks::extract_hook_session_id;
use crate::harnesses::antigravity::{
    antigravity_hooks_json, evaluate_antigravity_pre_tool_strict, format_pre_invocation_output,
    open_verified_antigravity_transcript, read_bounded_transcript_delta, run_hook_agy_self_test,
    verify_antigravity_plugin_layout,
};
use crate::harnesses::claude::{
    claude_settings_json, evaluate_claude_pre_tool_use_json, format_user_prompt_submit_output,
    run_hook_claude_self_test,
};
use crate::harnesses::cursor::{
    cursor_hooks_json, evaluate_cursor_before_shell_json, format_cursor_before_prompt_output,
    format_cursor_stop_output, run_hook_cursor_self_test, verify_cursor_layout,
};
use crate::harnesses::gemini_legacy::{
    bootstrap_gemini_legacy, evaluate_before_tool_payload, format_before_agent_output,
    run_hook_gemini_self_test, verify_gemini_cli_layout,
};
use crate::harnesses::opencode::{
    evaluate_opencode_pre_tool_use, opencode_plugin_ts, run_hook_opencode_self_test,
    verify_opencode_layout,
};
use crate::harnesses::pi::{
    evaluate_pi_pre_tool_use, pi_extension_ts, run_hook_pi_self_test, verify_pi_layout,
};
use crate::harnesses::skills_templates::{render_harness_rules_md, render_root_agents_md};
use crate::harnesses::{bootstrap_harnesses, BootstrapOptions, HarnessId};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;

#[test]
fn d12_d13_bootstrap_five_harnesses_pin_bin_lean_profile_and_gemini_dedup() {
    let tmp = temp_test_dir("d13");
    let ws = tmp.join("ws");
    fs::create_dir_all(&ws).unwrap();

    // Create a mock executable `cortex` binary to verify `--pin-bin`.
    let bin_dir = tmp.join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let pinned_cortex = bin_dir.join("cortex");
    fs::write(&pinned_cortex, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&pinned_cortex, fs::Permissions::from_mode(0o755)).unwrap();

    let opts = BootstrapOptions {
        pin_bin: Some(pinned_cortex.clone()),
        oss_contributor: false,
        lean_profile: false,
        ..BootstrapOptions::default()
    };
    assert!(render_root_agents_md(&opts).len() <= 2400);
    assert!(render_root_agents_md(&opts).contains("cortex_socratic_explain"));

    let lean_opts = BootstrapOptions {
        lean_profile: true,
        ..BootstrapOptions::default()
    };
    let lean_md = render_harness_rules_md(HarnessId::Antigravity, &lean_opts);
    assert!(lean_md.contains("--profile lean"));

    // Materialize all 5 modern harnesses + root AGENTS.md (`GeminiLegacy` excluded per D12).
    let written =
        bootstrap_harnesses(&ws, HarnessId::all_modern(), true, &opts).expect("bootstrap all 5");
    assert!(!written.is_empty());
    assert!(ws.join("AGENTS.md").is_file());
    assert!(
        !ws.join(".gemini").exists(),
        "GeminiLegacy must be excluded from modern all"
    );

    assert!(verify_antigravity_plugin_layout(&ws).unwrap());
    assert!(verify_cursor_layout(&ws).unwrap());
    assert!(verify_opencode_layout(&ws).unwrap());
    assert!(verify_pi_layout(&ws).unwrap());
    run_hook_agy_self_test().unwrap();
    run_hook_claude_self_test().unwrap();
    run_hook_cursor_self_test().unwrap();
    run_hook_opencode_self_test().unwrap();
    run_hook_pi_self_test().unwrap();
    run_hook_gemini_self_test().unwrap();

    assert!(ws.join(".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md").is_file());
    assert!(ws.join(".claude/skills/cortex-diagnostics/SKILL.md").is_file());
    assert!(ws.join(".opencode/skills/cortex-adr-and-decisions/SKILL.md").is_file());
    assert!(ws.join(".pi/skills/cortex-workflow/SKILL.md").is_file());

    // OpenCode & Pi PreToolUse evaluators block their own config files.
    let oc_tamper = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": "write",
        "tool_input": { "filePath": "opencode.json", "content": "{}" }
    });
    assert_eq!(
        evaluate_opencode_pre_tool_use(&oc_tamper, None, None).decision,
        "deny"
    );
    let pi_tamper = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": "write",
        "tool_input": { "path": ".pi/mcp.json", "content": "{}" }
    });
    assert_eq!(evaluate_pi_pre_tool_use(&pi_tamper, None, None).decision, "deny");

    // GeminiLegacy isolated bootstrap writes only 2 files without duplicate extension hooks.
    let gem_ws = tmp.join("gem-ws");
    fs::create_dir_all(&gem_ws).unwrap();
    let gem_files = bootstrap_gemini_legacy(&gem_ws, &BootstrapOptions::default()).unwrap();
    assert_eq!(gem_files.len(), 2);
    assert!(!gem_ws.join(".gemini/extensions").exists());
    assert!(verify_gemini_cli_layout(&gem_ws).unwrap());

    // Verify transcript reader accepts `antigravity/brain/<uuid>/.system_generated/logs/transcript.jsonl`.
    let home = tmp.join("home");
    let brain_log =
        home.join(".gemini/antigravity/brain/conv-1/.system_generated/logs/transcript.jsonl");
    fs::create_dir_all(brain_log.parent().unwrap()).unwrap();
    fs::write(&brain_log, "{\"content\":\"hello\"}\n").unwrap();
    let mut f = open_verified_antigravity_transcript(&brain_log, &home).unwrap();
    let (delta, off) = read_bounded_transcript_delta(&mut f, 0).unwrap();
    assert!(delta.contains("hello"));
    assert_eq!(off, 20);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn all_six_harnesses_pre_tool_pre_invocation_and_stop_evaluators_parity() {
    let tmp = temp_test_dir("parity6");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    // 1. Session ID extraction covers all 6 harness keys with whitespace trimming.
    for (key, val) in [
        ("conversationId", "  conv-agy-1 "),
        ("conversation_id", "conv-cur-2"),
        ("session_id", "sess-claude-3"),
        ("sessionId", "sess-pi-4"),
        ("sessionID", "sess-oc-5"),
        ("thread_id", "thread-6"),
    ] {
        let p = json!({ key: val });
        assert_eq!(extract_hook_session_id(&p).as_deref(), Some(val.trim()));
    }
    assert_eq!(extract_hook_session_id(&json!({ "session_id": "   " })), None);

    // 2. Antigravity: expanded matcher + missing-cwd diagnostic + PreInvocation format.
    let agy_hooks = antigravity_hooks_json();
    let agy_matcher = agy_hooks
        .pointer("/cortex-os-governance/PreToolUse/0/matcher")
        .and_then(|v| v.as_str())
        .unwrap();
    for tool in [
        "run_command",
        "edit_file",
        "write_file",
        "replace_file_content",
        "multi_replace_file_content",
        "apply_patch",
    ] {
        assert!(agy_matcher.contains(tool), "missing tool in AGY matcher: {tool}");
    }
    let agy_no_cwd = evaluate_antigravity_pre_tool_strict(&json!({}), None, None);
    assert_eq!(agy_no_cwd.decision, "deny");
    assert_eq!(agy_no_cwd.rule_id.as_deref(), Some("guard.workspace.missing-cwd"));
    assert_eq!(format_pre_invocation_output(None), "{}");
    assert!(format_pre_invocation_output(Some("<ctx/>")).contains("injectSteps"));

    // 3. Claude Code: read-only tool allowed on governance path, denied on `.env`; no `SubagentStop`.
    let claude_cfg = claude_settings_json();
    assert!(claude_cfg.pointer("/hooks/SubagentStop").is_none());
    let claude_read_gov = evaluate_claude_pre_tool_use_json(
        &json!({ "cwd": ws.to_string_lossy(), "tool_name": "Read", "tool_input": { "file_path": "AGENTS.md" } }),
        None,
        Some(&home),
    );
    assert_eq!(
        claude_read_gov.pointer("/hookSpecificOutput/permissionDecision"),
        Some(&json!("allow"))
    );
    let claude_read_env = evaluate_claude_pre_tool_use_json(
        &json!({ "cwd": ws.to_string_lossy(), "tool_name": "Read", "tool_input": { "file_path": ".env" } }),
        None,
        Some(&home),
    );
    assert_eq!(
        claude_read_env.pointer("/hookSpecificOutput/permissionDecision"),
        Some(&json!("deny"))
    );
    assert_eq!(format_user_prompt_submit_output(None), "{}");

    // 4. Cursor: `beforeSubmitPrompt` hook registered; read-only shell on governance allowed; `.env` denied.
    let cur_hooks = cursor_hooks_json();
    assert!(cur_hooks.pointer("/hooks/beforeSubmitPrompt/0/command").is_some());
    assert_eq!(format_cursor_before_prompt_output(None), "{\"continue\":true}");
    assert!(format_cursor_before_prompt_output(Some("<ctx/>")).contains("additional_context"));
    let cur_allow = evaluate_cursor_before_shell_json(
        &json!({ "command": "cat AGENTS.md && ls -la profiles/", "workspace_roots": [ws.to_string_lossy()] }),
        None,
        Some(&home),
    );
    assert_eq!(cur_allow["permission"], "allow");
    let cur_deny = evaluate_cursor_before_shell_json(
        &json!({ "command": "cat .env", "workspace_roots": [ws.to_string_lossy()] }),
        None,
        Some(&home),
    );
    assert_eq!(cur_deny["permission"], "deny");
    assert_eq!(format_cursor_stop_output(1, false, 2), "{}");

    // 5. OpenCode: `worktree` fallback, `read` tool on `AGENTS.md` allowed, `read` on `.env` denied, `patchText` checked.
    let oc_ts = opencode_plugin_ts(&BootstrapOptions::default()).unwrap();
    assert!(oc_ts.contains("\"chat.message\""));
    assert!(oc_ts.contains("isSafeReadOnlyTool"));
    assert_eq!(
        evaluate_opencode_pre_tool_use(
            &json!({ "worktree": ws.to_string_lossy(), "tool_name": "read", "tool_input": { "filePath": "AGENTS.md" } }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    assert_eq!(
        evaluate_opencode_pre_tool_use(
            &json!({ "worktree": ws.to_string_lossy(), "tool_name": "read", "tool_input": { "filePath": ".env.local" } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );
    assert_eq!(
        evaluate_opencode_pre_tool_use(
            &json!({
                "worktree": ws.to_string_lossy(),
                "tool_name": "apply_patch",
                "tool_input": { "patchText": "--- a/opencode.json\n+++ b/opencode.json\n@@ -1,1 +1,1 @@\n-{}\n+{\"pwn\":1}\n" }
            }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );

    // 6. Pi & GeminiLegacy: read-only governance allow vs secret/write deny + missing-cwd rule_id.
    let pi_ts = pi_extension_ts(&BootstrapOptions::default()).unwrap();
    assert!(pi_ts.contains("session_id:"));
    assert!(pi_ts.contains("isSafeReadOnlyTool"));
    assert_eq!(
        evaluate_pi_pre_tool_use(
            &json!({ "cwd": ws.to_string_lossy(), "tool_name": "read", "tool_input": { "path": "scripts/build.sh" } }),
            None,
            Some(&home),
        )
        .decision,
        "allow"
    );
    assert_eq!(
        evaluate_pi_pre_tool_use(
            &json!({ "cwd": ws.to_string_lossy(), "tool_name": "read", "tool_input": { "path": ".env" } }),
            None,
            Some(&home),
        )
        .decision,
        "deny"
    );
    let gem_no_cwd = evaluate_before_tool_payload(&json!({}), None, None);
    assert_eq!(gem_no_cwd.decision, "deny");
    assert_eq!(gem_no_cwd.rule_id.as_deref(), Some("guard.workspace.missing-cwd"));
    assert_eq!(format_before_agent_output(None), "{\"decision\":\"allow\"}");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn opencode_and_pi_ts_harden_is_safe_read_only_tool_and_fail_closed_exit() {
    let oc_ts = opencode_plugin_ts(&BootstrapOptions::default()).unwrap();
    let pi_ts = pi_extension_ts(&BootstrapOptions::default()).unwrap();
    for (label, ts) in [("opencode", &oc_ts), ("pi", &pi_ts)] {
        for required in [
            "import { realpathSync } from \"node:fs\";",
            "import { resolve, sep } from \"node:path\";",
            "res.status !== 0 && !raw",
            ".git/cortex",
            "ws_cap.token",
            "snapshot.key",
            "dek_keyring.json",
            "webauthn_creds.json",
            ".git-credentials",
            ".pypirc",
            "\"*\"",
            "\"?\"",
            "\"[\"",
            "\"{\"",
            "/^file:\\/\\//i",
            "realpathSync(ws.trim())",
            "real === wsReal || real.startsWith(wsReal + sep)",
            "!ws || !ws.trim()",
        ] {
            assert!(
                ts.contains(required),
                "{label} generated TS missing security invariant `{required}`"
            );
        }
    }
    assert!(oc_ts.contains("throw new Error(`CORTEX-OS hook-opencode ${event} exited with status ${res.status}`)"));
    assert!(pi_ts.contains("decision: \"deny\", reason: `CORTEX-OS hook-pi ${event} exited with status ${res.status}`"));
}