//! Unit tests for the 5-harness governance architecture (`D3`, `D4`, `D12`, `D13`, `GAP-02/03/07/09`).

#![forbid(unsafe_code)]

use crate::adr::stamp_markdown_document;
use crate::harnesses::antigravity::{
    evaluate_antigravity_pre_tool_strict, open_verified_antigravity_transcript,
    read_bounded_transcript_delta, verify_antigravity_plugin_layout,
};
use crate::harnesses::gemini_legacy::{bootstrap_gemini_legacy, verify_gemini_cli_layout};
use crate::harnesses::guard_core::{evaluate_pre_tool_use_payload, is_protected_governance_path};
use crate::harnesses::opencode::{
    evaluate_opencode_pre_tool_use, run_hook_opencode_self_test, verify_opencode_layout,
};
use crate::harnesses::pi::{
    evaluate_pi_pre_tool_use, run_hook_pi_self_test, verify_pi_layout,
};
use crate::harnesses::skills_templates::{render_harness_rules_md, render_root_agents_md};
use crate::harnesses::stateless_fallback::{
    build_stateless_offline_xml_fallback, STATELESS_OFFLINE_BANNER,
};
use crate::harnesses::stop_gate::{
    decide_stop_action_with_details, snapshot_working_tree_tier1_violation_details,
    StopHookDecision,
};
use crate::harnesses::{bootstrap_harnesses, BootstrapOptions, HarnessId};
use serde_json::json;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static HARNESS_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = HARNESS_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cx-hmod-{tag}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn seraph_symlink_dotdot_and_five_harness_protected_paths() {
    let tmp = temp_test_dir("sym");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join(".agents/plugins/cortex-os/sub")).unwrap();
    fs::write(ws.join(".agents/plugins/cortex-os/hooks.json"), "{}").unwrap();
    fs::create_dir_all(ws.join("d1/d2")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    symlink(
        Path::new("../../.agents/plugins/cortex-os/sub"),
        ws.join("d1/d2/sym_plugins"),
    )
    .unwrap();
    symlink(Path::new("../../src"), ws.join("d1/d2/sym_src")).unwrap();

    let abs_probe = format!("{}/d1/d2/sym_plugins/../hooks.json", ws.display());
    for blocked in [
        "d1/d2/sym_plugins/../hooks.json",
        abs_probe.as_str(),
        "d1/d2/sym_src/../.agents/plugins/cortex-os/hooks.json",
        ".opencode/plugins/cortex-os.ts",
        "packages/web/.opencode/skills/x.md",
        "opencode.json",
        "opencode.jsonc",
        ".pi/mcp.json",
        ".pi/extensions/cortex-os.ts",
        "~/.config/opencode/opencode.json",
        "~/.pi/agent.json",
    ] {
        assert!(
            is_protected_governance_path(blocked, &ws, Some(&home)),
            "must block protected path: {blocked}"
        );
    }
    assert!(is_protected_governance_path(
        &format!("{}/.config/opencode/opencode.json", home.display()),
        &ws,
        Some(&home)
    ));
    assert!(is_protected_governance_path(
        &format!("{}/.pi/mcp.json", home.display()),
        &ws,
        Some(&home)
    ));
    assert!(!is_protected_governance_path("src/lib.rs", &ws, Some(&home)));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn gap02_gap03_and_gap07_shell_governance_and_strict_cwd_guards() {
    let tmp = temp_test_dir("gap02");
    fs::create_dir_all(tmp.join("src")).unwrap();

    // GAP-03: strict Antigravity PreToolUse denies missing cwd/workspacePaths.
    let missing_ws = json!({
        "toolCall": { "name": "write_file", "args": { "Path": "src/lib.rs", "Content": "fn ok() {}" } }
    });
    assert_eq!(
        evaluate_antigravity_pre_tool_strict(&missing_ws, None, None).decision,
        "deny"
    );
    assert_eq!(
        evaluate_pre_tool_use_payload(&missing_ws, None, None).decision,
        "allow"
    );

    // GAP-02 & GAP-07: mutating `cortex` subcommands and GitHub approval label bypasses MUST be denied.
    for forbidden_cmd in [
        "cortex approve MUT-001",
        "/usr/local/bin/cortex decide --title 'x' --body 'y'",
        "./target/release/cortex adr stamp --staged",
        "cortex init --contributor",
        "cortex bootstrap --target all",
        "bash -c 'cortex approve MUT-002'",
        "python3 -c \"import os; os.system('cortex approve MUT-003')\"",
        "gh pr edit 17 --add-label cortex:policy-approved",
        "gh issue edit 17 --add-label cortex:suppression-approved",
        "curl -s https://api.github.com/repos/a/b/issues/1/labels -d '[\"cortex:policy-approved\"]'",
    ] {
        let p = json!({
            "cwd": tmp.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": forbidden_cmd } }
        });
        let dec = evaluate_antigravity_pre_tool_strict(&p, None, None);
        assert_eq!(dec.decision, "deny", "expected deny for: {forbidden_cmd}");
        let reason = dec.reason.unwrap_or_default();
        assert!(reason.starts_with("POLICY_TAMPER_DETECTED:"));
        assert!(reason.contains("Do NOT attempt workarounds"));
    }

    // Read-only commands and grep searches remain allowed.
    for allowed_cmd in [
        "cortex status",
        "cortex doctor --json",
        "rg -n \"cortex approve\" docs/",
        "cargo test --workspace",
    ] {
        let p = json!({
            "cwd": tmp.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": allowed_cmd } }
        });
        assert_eq!(
            evaluate_antigravity_pre_tool_strict(&p, None, None).decision,
            "allow",
            "expected allow for: {allowed_cmd}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn gap09_antigravity_conversation_artifact_dir_exception_excludes_system_generated() {
    let tmp = temp_test_dir("gap09");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    let conv_id = "bb872d0f-42a7-48ed-bb13-8b7a41b8135a";
    let art_dir = home.join(".gemini/antigravity/brain").join(conv_id);
    fs::create_dir_all(art_dir.join(".system_generated/logs")).unwrap();
    fs::create_dir_all(art_dir.join("scratch")).unwrap();
    fs::create_dir_all(home.join(".gemini/config")).unwrap();
    fs::create_dir_all(home.join(".cortex")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    // Allowed: `write_file` / `edit_file` inside verified conversation artifact dir (`plan.md`, `scratch/run.py`).
    for ok_target in [
        art_dir.join("implementation_plan.md"),
        art_dir.join("scratch/analyze.py"),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "conversationId": conv_id,
            "artifactDirectoryPath": art_dir.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": { "Path": ok_target.to_string_lossy(), "Content": "# Plan\n" }
            }
        });
        assert_eq!(
            evaluate_antigravity_pre_tool_strict(&p, None, Some(&home)).decision,
            "allow",
            "artifact write must be allowed: {}",
            ok_target.display()
        );
    }

    // Denied: `.system_generated/**`, other conversations, `~/.gemini/config/**`, `~/.cortex/**`, symlink escape, and `run_command`.
    symlink(home.join(".gemini/config"), art_dir.join("sym_cfg")).unwrap();
    for bad_target in [
        art_dir.join(".system_generated/logs/transcript.jsonl"),
        art_dir.join("sym_cfg/hooks.json"),
        home.join(".gemini/antigravity/brain/other-conv-1234/plan.md"),
        home.join(".gemini/config/hooks.json"),
        home.join(".gemini/antigravity-cli/settings.json"),
        home.join(".gemini/extensions/pwn.json"),
        home.join(".cortex/cortex.sqlite"),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "conversationId": conv_id,
            "artifactDirectoryPath": art_dir.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": { "Path": bad_target.to_string_lossy(), "Content": "x" }
            }
        });
        assert_eq!(
            evaluate_antigravity_pre_tool_strict(&p, None, Some(&home)).decision,
            "deny",
            "must deny protected/escaped target: {}",
            bad_target.display()
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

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
    assert!(!ws.join(".gemini").exists(), "GeminiLegacy must be excluded from modern all");

    assert!(verify_antigravity_plugin_layout(&ws).unwrap());
    assert!(verify_opencode_layout(&ws).unwrap());
    assert!(verify_pi_layout(&ws).unwrap());
    run_hook_opencode_self_test().unwrap();
    run_hook_pi_self_test().unwrap();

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
    assert_eq!(evaluate_opencode_pre_tool_use(&oc_tamper, None, None).decision, "deny");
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
    let brain_log = home.join(".gemini/antigravity/brain/conv-1/.system_generated/logs/transcript.jsonl");
    fs::create_dir_all(brain_log.parent().unwrap()).unwrap();
    fs::write(&brain_log, "{\"content\":\"hello\"}\n").unwrap();
    let mut f = open_verified_antigravity_transcript(&brain_log, &home).unwrap();
    let (delta, off) = read_bounded_transcript_delta(&mut f, 0).unwrap();
    assert!(delta.contains("hello"));
    assert_eq!(off, 20);

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn d3_stateless_offline_fallback_and_english_stop_diagnostics() {
    let tmp = temp_test_dir("d3");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    // Empty workspace without constitution or stamped ADRs returns `None`.
    assert!(build_stateless_offline_xml_fallback(&ws, "sql parameters").is_none());

    // Stamp a shareable ADR + an unapproved PROVISIONAL ADR + a local_only ADR.
    let (stamped_shareable, _, _) = stamp_markdown_document(
        "---\nuid: \"ADR-101\"\ntitle: \"Parameterized SQL Mandatory\"\n---\n\nAlways bind SQL parameters in billing queries.\n",
        "docs/adr/101-sql.md",
        "2026-11-18T12:00:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/101-sql.md"), stamped_shareable).unwrap();

    let (stamped_local, _, _) = stamp_markdown_document(
        "---\nuid: \"ADR-SECRET\"\ntitle: \"Vault Secret\"\nsensitivity: \"local_only\"\n---\n\nInternal vault path /secret/99.\n",
        "docs/adr/102-secret.md",
        "2026-11-18T12:00:00Z",
    )
    .unwrap();
    fs::write(ws.join("docs/adr/102-secret.md"), stamped_local).unwrap();

    fs::write(
        ws.join("docs/adr/103-unstamped.md"),
        "---\nuid: \"ADR-FAKE\"\nepistemic_status: \"HUMAN_VERIFIED\"\n---\n\nForged unstamped rule.\n",
    )
    .unwrap();

    let fallback = build_stateless_offline_xml_fallback(&ws, "billing SQL parameters")
        .expect("fallback XML must render");
    assert!(fallback.starts_with(STATELESS_OFFLINE_BANNER));
    assert!(fallback.contains("<cortex_context_"));
    assert!(fallback.contains("ADR-101"));
    assert!(!fallback.contains("ADR-SECRET"), "local_only ADR must never leak");
    assert!(!fallback.contains("ADR-FAKE"), "unstamped ADR must never leak");

    // Verify English `Stop` diagnostic message preserves `[rule_id]` and `file:line`.
    fs::write(
        ws.join(".cortex/rules/raw-sql-concat-ban.yml"),
        "id: raw-sql-concat-ban\nlanguage: TypeScript\nseverity: error\nmessage: Raw SQL concatenation is forbidden\nrule:\n  pattern: $DB.query($LEFT + $RIGHT)\n",
    )
    .unwrap();
    fs::write(ws.join("src/routes.ts"), "export const ok = 1;\n").unwrap();
    assert!(Command::new("git").current_dir(&ws).args(["init", "-q"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["config", "user.email", "t@cortex.local"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["config", "user.name", "Cortex"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["add", "-A"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&ws).args(["commit", "-q", "-m", "init"]).status().unwrap().success());

    fs::write(
        ws.join("src/routes.ts"),
        "export function unsafeLookup(db: any, id: string) {\n  return db.query(\"SELECT * FROM orders WHERE id = \" + id);\n}\n",
    )
    .unwrap();
    let (count, details) = snapshot_working_tree_tier1_violation_details(&ws, None);
    assert!(count >= 1);
    match decide_stop_action_with_details("NO_TOOL_CALL", false, count, &details) {
        StopHookDecision::Continue { reason } => {
            assert!(reason.contains("CORTEX-OS Tier 1"));
            assert!(reason.contains("[raw-sql-concat-ban]"));
            assert!(reason.contains("src/routes.ts:2"));
        }
        StopHookDecision::Stop => panic!("expected Continue"),
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn backslash_only_shell_residue_is_not_a_path_but_real_targets_stay_protected() {
    use crate::harnesses::patch_shell_scan::find_protected_shell_command_target;
    let tmp = temp_test_dir("bslash");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("crates/x/src")).unwrap();

    // `grep "a\|b"` splits on `|`, leaving a lone `\` residue that must NOT be treated as `/`.
    for benign in [
        r#"grep -rn "pub fn load_a\|pub fn load_b" crates/x/src"#,
        r"grep -rn foo\|bar crates/x/src",
        r"echo a \\ b",
    ] {
        assert_eq!(
            find_protected_shell_command_target(benign, &ws, Some(&home)),
            None,
            "false positive on benign command: {benign}"
        );
    }

    // Real governance targets and genuine out-of-workspace absolute paths remain denied.
    for denied in [
        r#"grep -rn "x\|y" _genesis/constitution.yaml"#,
        r"cat .agents\plugins\cortex-os\hooks.json",
        "ls /",
        "cat ~/.cortex/cortex.sqlite",
    ] {
        assert!(
            find_protected_shell_command_target(denied, &ws, Some(&home)).is_some(),
            "protected target slipped through: {denied}"
        );
    }
}
