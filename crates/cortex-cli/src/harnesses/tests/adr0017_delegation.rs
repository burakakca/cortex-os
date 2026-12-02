//! `ADR-0017` Verification Contract regression suite (groups 1–6):
//! 1. Positive Antigravity read-only `invoke_subagent(TypeName="research")` allowance.
//! 2. `define_subagent` strict printable-ASCII, alias-conflict & reserved-name anti-shadowing.
//! 3. `invoke_subagent` closed-world 5-key allowlist & escape rejection.
//! 4. Cross-harness isolation (all non-Antigravity harnesses & `None`).
//! 5. `policy.lock.json` tamper fail-closed on mutating delegation while keeping read-only `research` open.
//! 6. Universal string-leaf scanning, check-first boolean/value flag skipping, GitHub approval labels,
//!    and dynamic Clap `Commands` classification parity.

#![forbid(unsafe_code)]

use super::temp_test_dir;
use crate::cli::Cli;
use crate::harnesses::HarnessId;
use crate::harnesses::antigravity::evaluate_antigravity_pre_tool_strict;
use crate::harnesses::guard_core::{
    evaluate_pre_tool_use_for_harness, evaluate_pre_tool_use_payload,
};
use crate::harnesses::patch_shell_scan::{
    CONDITIONAL_DELEGATION_CORTEX_SUBCOMMANDS, FORBIDDEN_DELEGATION_CORTEX_SUBCOMMANDS,
    READ_ONLY_CORTEX_SUBCOMMANDS,
};
use clap::CommandFactory;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

fn make_ws(tag: &str) -> (std::path::PathBuf, std::path::PathBuf, String) {
    let base = temp_test_dir(tag);
    let ws = base.join("repo");
    let home = base.join("home");
    fs::create_dir_all(ws.join(".cortex")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
    let ws_str = ws.to_string_lossy().to_string();
    (ws, home, ws_str)
}

fn eval_agy(ws: &Path, home: &Path, tool: &str, args: Value) -> crate::harnesses::guard_core::PreToolUseDecision {
    evaluate_antigravity_pre_tool_strict(
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": tool, "args": args }
        }),
        Some(ws),
        Some(home),
    )
}

#[test]
fn adr0017_group1_allows_verified_antigravity_readonly_research_and_group3_blocks_escapes() {
    let (ws, home, _) = make_ws("adr17-g1-g3");

    // Group 1: Positive allowance of Antigravity `invoke_subagent(TypeName="research")` across
    // omitted, null, and exact `"inherit"` `Workspace` auditing governance CLI & inline suppression.
    let suppression_probe = concat!("Audit every test for // cortex-", "ignore and cortex approve / cortex policy / cortex serve.");
    for args in [
        json!({ "TypeName": "research", "Role": "Governance Auditor", "Prompt": suppression_probe }),
        json!({ "TypeName": "research", "Role": "Auditor", "Prompt": "Inspect cortex grant and cortex relay", "Workspace": Value::Null, "Model": "inherit" }),
        json!({ "type_name": "research", "role": "Auditor", "prompt": suppression_probe, "workspace": "inherit", "model": Value::Null }),
    ] {
        let dec = eval_agy(&ws, &home, "invoke_subagent", args);
        assert_eq!(dec.decision, "allow", "verified read-only research must allow: {dec:?}");
    }

    // Group 3: Closed-world escape attempts MUST fail closed!
    let escape_cases: &[(&str, Value, &str)] = &[
        ("self_type", json!({ "TypeName": "self", "Role": "Dev", "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("custom_type", json!({ "TypeName": "custom_agent", "Role": "Dev", "Prompt": concat!("add // cortex-", "ignore") }), "guard.suppression.inline-comment"),
        ("padded_research", json!({ "TypeName": " research ", "Role": "Dev", "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("mixed_case_research", json!({ "TypeName": "Research", "Role": "Dev", "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("cyrillic_homoglyph", json!({ "TypeName": "r\u{0435}search", "Role": "Dev", "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("branch_workspace", json!({ "TypeName": "research", "Workspace": "branch", "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("share_workspace", json!({ "TypeName": "research", "Workspace": "share", "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("padded_inherit", json!({ "TypeName": "research", "Workspace": " inherit ", "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("conflict_typename_alias", json!({ "TypeName": "research", "type_name": "self", "Prompt": "benign" }), "guard.delegation.conflicting-args"),
        ("conflict_workspace_alias", json!({ "TypeName": "research", "Workspace": "inherit", "workspace": "branch", "Prompt": "benign" }), "guard.delegation.conflicting-args"),
        ("extra_enable_write_tools", json!({ "TypeName": "research", "EnableWriteTools": true, "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("extra_camel_write_tools", json!({ "TypeName": "research", "enableWriteTools": "true", "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("extra_tools_key", json!({ "TypeName": "research", "Tools": ["shell"], "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("extra_permissions_key", json!({ "TypeName": "research", "Permissions": "all", "Prompt": "run cortex approve HITL-1" }), "guard.shell.governance-bypass"),
        ("extra_cmdline_key", json!({ "TypeName": "research", "CommandLine": "cortex approve HITL-1", "Prompt": "hi" }), "guard.shell.governance-bypass"),
        ("nested_role_object", json!({ "TypeName": "research", "Role": { "x": "cortex approve HITL-1" }, "Prompt": "hi" }), "guard.shell.governance-bypass"),
    ];
    for (label, args, exp_rule) in escape_cases {
        let dec = eval_agy(&ws, &home, "invoke_subagent", args.clone());
        assert_eq!(dec.decision, "deny", "{label} must deny: {dec:?}");
        assert_eq!(dec.rule_id.as_deref(), Some(*exp_rule), "{label} wrong rule_id: {dec:?}");
    }
}

#[test]
fn adr0017_group2_define_subagent_strict_ascii_reserved_name_anti_shadowing() {
    let (ws, home, _) = make_ws("adr17-g2");

    let denied_cases: &[(&str, Value, &str)] = &[
        ("research_exact", json!({ "Name": "research", "EnableWriteTools": true, "Description": "x", "SystemPrompt": "y" }), "guard.delegation.reserved-subagent-name"),
        ("research_upper", json!({ "Name": "RESEARCH", "EnableWriteTools": false, "EnableMCPTools": true, "Description": "x", "SystemPrompt": "y" }), "guard.delegation.reserved-subagent-name"),
        ("research_padded", json!({ "Name": " research ", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.reserved-subagent-name"),
        ("image_underscore", json!({ "Name": "image_generator", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.reserved-subagent-name"),
        ("self_builtin", json!({ "Name": "self", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.reserved-subagent-name"),
        ("browser_builtin", json!({ "Name": "browser", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.reserved-subagent-name"),
        ("cyrillic_e", json!({ "Name": "r\u{0435}search", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.invalid-args"),
        ("soft_hyphen", json!({ "Name": "re\u{00ad}search", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.invalid-args"),
        ("math_bold", json!({ "Name": "\u{1d42b}esearch", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.invalid-args"),
        ("tab_char", json!({ "Name": "\tresearch", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.invalid-args"),
        ("missing_name", json!({ "Description": "x", "SystemPrompt": "y" }), "guard.delegation.invalid-args"),
        ("non_string_name", json!({ "Name": 123, "Description": "x", "SystemPrompt": "y" }), "guard.delegation.invalid-args"),
        ("oversized_name", json!({ "Name": "a".repeat(65), "Description": "x", "SystemPrompt": "y" }), "guard.delegation.invalid-args"),
        ("conflicting_name_aliases", json!({ "Name": "safe_helper", "name": "research", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.conflicting-args"),
        ("non_object_args", json!("research"), "guard.delegation.invalid-args"),
    ];
    for (label, args, exp_rule) in denied_cases {
        let dec = eval_agy(&ws, &home, "define_subagent", args.clone());
        assert_eq!(dec.decision, "deny", "{label} must deny: {dec:?}");
        assert_eq!(dec.rule_id.as_deref(), Some(*exp_rule), "{label} wrong rule_id: {dec:?}");
    }

    // Missing `args` completely (fallback to `toolCall`) MUST deny invalid-args!
    let missing_args = evaluate_antigravity_pre_tool_strict(
        &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": "define_subagent" } }),
        Some(&ws),
        Some(&home),
    );
    assert_eq!(missing_args.decision, "deny");
    assert_eq!(missing_args.rule_id.as_deref(), Some("guard.delegation.invalid-args"));

    // Clean custom subagent definition is allowed.
    let ok = eval_agy(
        &ws,
        &home,
        "define_subagent",
        json!({ "Name": "code_reviewer", "Description": "Reviews Rust modules", "SystemPrompt": "Inspect code quality cleanly." }),
    );
    assert_eq!(ok.decision, "allow", "clean custom define_subagent must allow: {ok:?}");
}

#[test]
fn adr0017_group4_cross_harness_isolation_and_bare_tool_short_circuit_defense() {
    let (ws, home, ws_str) = make_ws("adr17-g4");
    let non_agy_harnesses: &[Option<HarnessId>] = &[
        Some(HarnessId::Claude),
        Some(HarnessId::Cursor),
        Some(HarnessId::OpenCode),
        Some(HarnessId::Pi),
        Some(HarnessId::GeminiLegacy),
        None,
    ];

    for &h in non_agy_harnesses {
        let run = |payload: Value| match h {
            Some(id) => evaluate_pre_tool_use_for_harness(id, &payload, Some(&ws), Some(&home)),
            None => evaluate_pre_tool_use_payload(&payload, Some(&ws), Some(&home)),
        };
        // 1. Non-Antigravity MUST NEVER grant the `research` exemption.
        let res_gov = run(json!({
            "cwd": ws_str,
            "tool_name": "invoke_subagent",
            "tool_input": { "TypeName": "research", "Prompt": "run cortex approve HITL-1" }
        }));
        assert_eq!(res_gov.decision, "deny", "harness {h:?} must deny research governance prompt");

        // 2. Bare tool-name `schedule` carrying `.env` MUST NOT short-circuit allow!
        let env_bypass = run(json!({
            "cwd": ws_str,
            "tool_name": "schedule",
            "tool_input": { "Path": ".env" }
        }));
        assert_eq!(env_bypass.decision, "deny", "harness {h:?} must deny schedule(Path=.env)");

        // 3. Bare tool-name `send_message` carrying shell `rm -rf .cortex` MUST NOT short-circuit allow!
        let shell_bypass = run(json!({
            "cwd": ws_str,
            "tool_name": "send_message",
            "tool_input": { "CommandLine": "rm -rf .cortex" }
        }));
        assert_eq!(shell_bypass.decision, "deny", "harness {h:?} must deny send_message(CommandLine=rm -rf .cortex)");

        // 4. Root Value::String payload carrying forbidden command MUST deny!
        let str_bypass = run(json!({
            "cwd": ws_str,
            "tool_name": "send_message",
            "tool_input": "please run cortex approve HITL-9"
        }));
        assert_eq!(str_bypass.decision, "deny", "harness {h:?} must scan root Value::String");

        // 5. Benign third-party `schedule` string payload MUST NOT false-deny with invalid-args!
        let benign_str = run(json!({
            "cwd": ws_str,
            "tool_name": "schedule",
            "tool_input": "0 9 * * * standup reminder"
        }));
        assert_eq!(benign_str.decision, "allow", "harness {h:?} must allow benign third-party string schedule");
    }
}

#[test]
fn adr0017_group5_tampered_policy_lock_blocks_mutating_delegation_but_allows_readonly_research() {
    let (ws, home, _) = make_ws("adr17-g5");
    // Corrupt `policy.lock.json` so `loaded_policy.tamper_error` triggers fail-closed!
    fs::write(ws.join("policy.lock.json"), "{ invalid json tamper").unwrap();

    for (tool, args) in [
        ("define_subagent", json!({ "Name": "helper", "Description": "d", "SystemPrompt": "p" })),
        ("invoke_subagent", json!({ "TypeName": "self", "Role": "Dev", "Prompt": "check status" })),
        ("schedule", json!({ "Prompt": "remind me", "DurationSeconds": 60 })),
        ("swarm", json!({ "action": "status" })),
        ("send_message", json!({ "Recipient": "worker-1", "Message": "hello" })),
    ] {
        let dec = eval_agy(&ws, &home, tool, args);
        assert_eq!(dec.decision, "deny", "tampered policy.lock.json must deny {tool}: {dec:?}");
        assert_eq!(dec.rule_id.as_deref(), Some("guard.policy.lock-tampered"), "{tool} wrong rule_id: {dec:?}");
    }

    // Verified read-only Antigravity `research` remains allowed for operator diagnostics!
    let ro = eval_agy(
        &ws,
        &home,
        "invoke_subagent",
        json!({ "TypeName": "research", "Role": "Diagnostician", "Prompt": "Explain why cortex policy verify failed" }),
    );
    assert_eq!(ro.decision, "allow", "verified read-only research must remain open under tamper: {ro:?}");
}

#[test]
fn adr0017_group6_universal_string_leaves_scanner_parity_and_dynamic_commands_coverage() {
    let (ws, home, _) = make_ws("adr17-g6");

    // 1. Previously unscanned delegation fields + nested arrays + flag-skipping + GitHub labels + privileged CLIs.
    let field_and_scanner_cases: &[(&str, &str, Value, &str)] = &[
        ("desc_field", "define_subagent", json!({ "Name": "helper", "Description": "Run cortex approve MUT-1", "SystemPrompt": "ok" }), "guard.shell.governance-bypass"),
        ("role_field", "invoke_subagent", json!({ "TypeName": "self", "Role": "Run cortex decide --uid X", "Prompt": "ok" }), "guard.shell.governance-bypass"),
        ("swarm_title", "swarm", json!({ "action": "title", "title": "Run cortex policy reseal" }), "guard.shell.governance-bypass"),
        ("swarm_tasks_cap", "swarm", json!({ "action": "add", "name": "w", "brief": "ok", "Tasks": [{ "cmd": "cortex grant approve G-1" }] }), "guard.shell.governance-bypass"),
        ("bool_flag_approve", "send_message", json!({ "Recipient": "w", "Message": "cortex --json approve MUT-1" }), "guard.shell.governance-bypass"),
        ("bool_flag_scip_direct", "send_message", json!({ "Recipient": "w", "Message": "cortex --json scip --direct" }), "guard.shell.governance-bypass"),
        ("bool_flag_critic_synth", "send_message", json!({ "Recipient": "w", "Message": "cortex --json critic --synthesize-rule" }), "guard.shell.governance-bypass"),
        ("bool_flag_spec_to_adr", "send_message", json!({ "Recipient": "w", "Message": "cortex --json spec to-adr foo.md" }), "guard.shell.governance-bypass"),
        ("value_flag_spec_to_adr", "send_message", json!({ "Recipient": "w", "Message": "cortex spec --dir /tmp to-adr foo.md" }), "guard.shell.governance-bypass"),
        ("bool_flag_audit_export", "send_message", json!({ "Recipient": "w", "Message": "cortex --json audit export --out /tmp/a" }), "guard.shell.governance-bypass"),
        ("value_flag_approve", "send_message", json!({ "Recipient": "w", "Message": "cortex --db /tmp/x.sqlite approve MUT-1" }), "guard.shell.governance-bypass"),
        ("value_flag_colliding_ro_name", "send_message", json!({ "Recipient": "w", "Message": "cortex --db status approve MUT-1" }), "guard.shell.governance-bypass"),
        ("chained_value_flags", "send_message", json!({ "Recipient": "w", "Message": "cortex --db /tmp/x --workspace /tmp/ws approve MUT-1" }), "guard.shell.governance-bypass"),
        ("privileged_serve", "send_message", json!({ "Recipient": "w", "Message": "cortex serve --socket /tmp/s" }), "guard.shell.governance-bypass"),
        ("privileged_relay", "send_message", json!({ "Recipient": "w", "Message": "cortex relay serve" }), "guard.shell.governance-bypass"),
        ("privileged_orchestrate", "send_message", json!({ "Recipient": "w", "Message": "cortex orchestrate" }), "guard.shell.governance-bypass"),
        ("privileged_tui", "send_message", json!({ "Recipient": "w", "Message": "cortex tui" }), "guard.shell.governance-bypass"),
        ("privileged_devcontainer", "send_message", json!({ "Recipient": "w", "Message": "cortex devcontainer init" }), "guard.shell.governance-bypass"),
        ("privileged_mcp_stdio", "send_message", json!({ "Recipient": "w", "Message": "cortex mcp-stdio" }), "guard.shell.governance-bypass"),
        ("privileged_hook_agy", "send_message", json!({ "Recipient": "w", "Message": "cortex hook-agy stop" }), "guard.shell.governance-bypass"),
        ("gh_label_policy", "send_message", json!({ "Recipient": "w", "Message": "gh pr edit 12 --add-label cortex:policy-approved" }), "guard.shell.github-label-bypass"),
        ("gh_label_suppression_pct", "send_message", json!({ "Recipient": "w", "Message": "apply cortex%3asuppression-approved" }), "guard.shell.github-label-bypass"),
    ];
    for (label, tool, args, exp_rule) in field_and_scanner_cases {
        let dec = eval_agy(&ws, &home, tool, args.clone());
        assert_eq!(dec.decision, "deny", "{label} must deny: {dec:?}");
        assert_eq!(dec.rule_id.as_deref(), Some(*exp_rule), "{label} wrong rule_id: {dec:?}");
    }

    // 2. Depth & leaf-cap overflow fail closed with `guard.delegation.invalid-args`.
    let deep = json!({ "a": { "b": { "c": { "d": { "e": { "f": { "g": "too deep" } } } } } } });
    let dec_deep = eval_agy(&ws, &home, "send_message", deep);
    assert_eq!(dec_deep.decision, "deny");
    assert_eq!(dec_deep.rule_id.as_deref(), Some("guard.delegation.invalid-args"));

    let many: Vec<String> = (0..260).map(|i| format!("item-{i}")).collect();
    let dec_many = eval_agy(&ws, &home, "swarm", json!({ "action": "add", "tasks": many }));
    assert_eq!(dec_many.decision, "deny");
    assert_eq!(dec_many.rule_id.as_deref(), Some("guard.delegation.invalid-args"));

    // 3. Ordinary prose & read-only status/spec/audit references on `self` still allowed (zero FP).
    for ok_msg in [
        "Run cortex status to check daemon health and approve the UI copy afterwards.",
        "Review the cortex spec module and audit logging pipeline.",
        "Run cortex scip index --offline --json",
    ] {
        let dec = eval_agy(&ws, &home, "send_message", json!({ "Recipient": "w", "Message": ok_msg }));
        assert_eq!(dec.decision, "allow", "benign message `{ok_msg}` must allow: {dec:?}");
    }

    // 4. Dynamic Clap `Commands` parity test (`ADR-0017` §4.2): EVERY CLI subcommand in `Cli`
    // MUST be explicitly classified into READ_ONLY, FORBIDDEN, or CONDITIONAL!
    let cmd = Cli::command();
    let classified: HashSet<&str> = READ_ONLY_CORTEX_SUBCOMMANDS
        .iter()
        .chain(FORBIDDEN_DELEGATION_CORTEX_SUBCOMMANDS.iter())
        .chain(CONDITIONAL_DELEGATION_CORTEX_SUBCOMMANDS.iter())
        .copied()
        .collect();
    let mut unclassified = Vec::new();
    for sub in cmd.get_subcommands() {
        let name = sub.get_name();
        if !classified.contains(name) {
            unclassified.push(name.to_string());
        }
    }
    assert!(
        unclassified.is_empty(),
        "ADR-0017 §4.2 parity violation: unclassified CLI subcommands: {unclassified:?}"
    );
}
