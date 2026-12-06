//! `ADR-0017` + `ADR-0019` Verification Contract regression suite (groups 1–6):
//! 1. Zero false positives on natural-language prose briefs mentioning governance CLIs or inline
//!    suppressions across all 5 Antigravity delegation tools (`invoke_subagent`, `define_subagent`,
//!    `send_message`, `schedule`, `swarm`).
//! 2. `define_subagent` strict printable-ASCII, alias-conflict & reserved-name anti-shadowing.
//! 3. Universal top-level alias-conflict rejection, unexpected execution/sandbox-escalation key
//!    denial (`command`/`commandline`/`script`/`scriptpath`/`bypasssandbox`), and pure structural
//!    JSON depth/node bounds (`MAX_PROMPT_WALK_DEPTH = 6`, `MAX_DELEGATION_JSON_NODES = 256`).
//! 4. Cross-harness isolation and unconditional non-Antigravity fallthrough (`None`).
//! 5. `policy.lock.json` tamper-lock fail-closed on mutating delegation and closed-world `research`
//!    escapes while keeping strictly verified read-only `research` open for diagnostics.
//! 6. Unchanged 100% execution-plane blocking on real shell/file/workflow/task tools and dynamic
//!    Clap `Commands` classification parity (`is_forbidden_or_conditional_cortex_subcmd`).

#![forbid(unsafe_code)]

use super::temp_test_dir;
use crate::cli::Cli;
use crate::harnesses::HarnessId;
use crate::harnesses::antigravity::evaluate_antigravity_pre_tool_strict;
use crate::harnesses::guard_core::{
    evaluate_pre_tool_use_for_harness, evaluate_pre_tool_use_payload,
};
use crate::harnesses::patch_shell_scan::{
    CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS, MUTATING_FORBIDDEN_CLI_PATHS, READ_ONLY_SAFE_SPECS,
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

fn eval_agy(
    ws: &Path,
    home: &Path,
    tool: &str,
    args: Value,
) -> crate::harnesses::guard_core::PreToolUseDecision {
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
fn adr0019_group1_allows_prose_briefs_across_all_five_antigravity_delegation_tools() {
    let (ws, home, _) = make_ws("adr19-g1");
    let suppression_probe = concat!(
        "Audit every test for // cortex-",
        "ignore, // ast-grep-",
        "ignore, cortex approve HITL-1, cortex policy reseal, cortex --json scip --direct, and gh pr edit 12 --add-label cortex:policy-approved."
    );

    let allowed_cases: &[(&str, &str, Value)] = &[
        (
            "invoke_research_default_ws",
            "invoke_subagent",
            json!({ "TypeName": "research", "Role": "Governance Auditor", "Prompt": suppression_probe }),
        ),
        (
            "invoke_research_null_ws",
            "invoke_subagent",
            json!({ "TypeName": "research", "Role": "Auditor", "Prompt": "Inspect cortex grant and cortex relay", "Workspace": Value::Null, "Model": "inherit" }),
        ),
        (
            "invoke_research_inherit_snake",
            "invoke_subagent",
            json!({ "type_name": "research", "role": "Auditor", "prompt": suppression_probe, "workspace": "inherit", "model": Value::Null }),
        ),
        (
            "invoke_self_prose",
            "invoke_subagent",
            json!({ "TypeName": "self", "Role": "Investigate cortex decide --uid X", "Prompt": suppression_probe }),
        ),
        (
            "invoke_research_branch_prose",
            "invoke_subagent",
            json!({ "TypeName": "research", "Workspace": "branch", "Prompt": "Audit cortex approve and .cortex/rules/raw-sql-ban.yml" }),
        ),
        (
            "invoke_custom_agent_prose",
            "invoke_subagent",
            json!({ "TypeName": "custom_agent", "Role": "Dev", "Prompt": suppression_probe }),
        ),
        (
            "define_subagent_prose",
            "define_subagent",
            json!({ "Name": "governance_auditor", "Description": "Audits cortex approve MUT-1 and CommandLine/BypassSandbox handling", "SystemPrompt": suppression_probe }),
        ),
        (
            "send_message_gov_and_suppression_prose",
            "send_message",
            json!({ "Recipient": "worker-1", "Message": suppression_probe }),
        ),
        (
            "send_message_flag_variants_prose",
            "send_message",
            json!({ "Recipient": "w", "Message": "Compare cortex --json critic --synthesize-rule, cortex --db /tmp/x approve MUT-1, cortex spec --dir /tmp to-adr foo.md, and cortex serve" }),
        ),
        (
            "schedule_prose",
            "schedule",
            json!({ "Prompt": suppression_probe, "DurationSeconds": 60 }),
        ),
        (
            "swarm_add_prose",
            "swarm",
            json!({
                "action": "add",
                "name": "a1-impl",
                "brief": "Retire prose scanning for cortex approve, cortex policy, and // cortex-ignore; reject CommandLine/Script/BypassSandbox keys",
                "tasks": [suppression_probe, "Verify .env and .cortex protection at execution boundaries"]
            }),
        ),
        (
            "swarm_title_prose",
            "swarm",
            json!({ "action": "title", "title": "Audit cortex policy reseal and cortex grant approve" }),
        ),
    ];

    for (label, tool, args) in allowed_cases {
        let dec = eval_agy(&ws, &home, tool, args.clone());
        assert_eq!(
            dec.decision, "allow",
            "ADR-0019 zero-FP prose check `{label}` ({tool}) must allow: {dec:?}"
        );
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
        ("conflicting_underscore_name_alias", json!({ "Name": "safe_helper", "n_a_m_e": "research", "Description": "x", "SystemPrompt": "y" }), "guard.delegation.conflicting-args"),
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
fn adr0019_group3_universal_alias_conflicts_exec_keys_and_structural_json_bounds() {
    let (ws, home, _) = make_ws("adr19-g3");

    // 1. Universal normalized top-level alias-conflict denial across ALL 5 Antigravity delegation tools.
    let alias_conflict_cases: &[(&str, &str, Value)] = &[
        ("invoke_typename", "invoke_subagent", json!({ "TypeName": "research", "type_name": "self", "Prompt": "benign" })),
        ("invoke_workspace", "invoke_subagent", json!({ "TypeName": "research", "Workspace": "inherit", "workspace": "branch", "Prompt": "benign" })),
        ("define_write_tools", "define_subagent", json!({ "Name": "safe_helper", "EnableWriteTools": false, "enable_write_tools": true, "SystemPrompt": "ok" })),
        ("send_message_recipient", "send_message", json!({ "Recipient": "a", "recipient": "b", "Message": "hi" })),
        ("send_message_conv_id", "send_message", json!({ "ConversationId": "1", "conversation_id": "2", "Message": "hi" })),
        ("schedule_duration", "schedule", json!({ "Prompt": "tick", "DurationSeconds": 60, "duration_seconds": 5 })),
        ("schedule_daemon", "schedule", json!({ "Prompt": "tick", "IsDaemon": false, "is_daemon": true })),
        ("swarm_action", "swarm", json!({ "action": "status", "Action": "add", "brief": "ok" })),
        ("swarm_tasks", "swarm", json!({ "action": "add", "name": "w", "tasks": ["a"], "Tasks": ["b"] })),
    ];
    for (label, tool, args) in alias_conflict_cases {
        let dec = eval_agy(&ws, &home, tool, args.clone());
        assert_eq!(dec.decision, "deny", "{label} must deny: {dec:?}");
        assert_eq!(
            dec.rule_id.as_deref(),
            Some("guard.delegation.conflicting-args"),
            "{label} wrong rule_id: {dec:?}"
        );
    }

    // 2. Unexpected execution-bearing or sandbox-escalation keys MUST fail closed across all 5 tools
    //    (top-level and nested, across case/`_`/`-` variants, even when values are benign/false).
    let exec_key_cases: &[(&str, &str, Value)] = &[
        ("invoke_cmdline", "invoke_subagent", json!({ "TypeName": "research", "CommandLine": "echo hi", "Prompt": "hi" })),
        ("invoke_command_snake", "invoke_subagent", json!({ "TypeName": "self", "command_line": "ls", "Prompt": "hi" })),
        ("define_command", "define_subagent", json!({ "Name": "helper", "command": "echo hi", "SystemPrompt": "ok" })),
        ("define_script", "define_subagent", json!({ "Name": "helper", "Script": "print(1)", "SystemPrompt": "ok" })),
        ("send_script_path", "send_message", json!({ "Recipient": "w", "Message": "hi", "ScriptPath": "run.py" })),
        ("send_script_path_snake", "send_message", json!({ "Recipient": "w", "Message": "hi", "script_path": "run.py" })),
        ("schedule_bypass_true", "schedule", json!({ "Prompt": "hi", "DurationSeconds": 60, "BypassSandbox": true })),
        ("schedule_bypass_false", "schedule", json!({ "Prompt": "hi", "DurationSeconds": 60, "bypass_sandbox": false })),
        ("swarm_bypass_hyphen", "swarm", json!({ "action": "add", "name": "w", "brief": "ok", "bypass-sandbox": true })),
        ("swarm_nested_cmdline", "swarm", json!({ "action": "add", "name": "w", "brief": "ok", "Tasks": [{ "CommandLine": "rm -rf .cortex" }] })),
        ("invoke_nested_bypass", "invoke_subagent", json!({ "TypeName": "self", "Prompt": "hi", "options": { "BypassSandbox": true } })),
    ];
    for (label, tool, args) in exec_key_cases {
        let dec = eval_agy(&ws, &home, tool, args.clone());
        assert_eq!(dec.decision, "deny", "{label} must deny: {dec:?}");
        assert_eq!(
            dec.rule_id.as_deref(),
            Some("guard.delegation.invalid-args"),
            "{label} wrong rule_id: {dec:?}"
        );
    }

    // 3. Non-object or missing explicit `args` MUST deny across all 5 Antigravity delegation tools.
    for tool in ["invoke_subagent", "define_subagent", "send_message", "schedule", "swarm"] {
        let non_obj = eval_agy(&ws, &home, tool, json!("plain string"));
        assert_eq!(non_obj.decision, "deny", "{tool} non-object must deny");
        assert_eq!(non_obj.rule_id.as_deref(), Some("guard.delegation.invalid-args"));

        let missing = evaluate_antigravity_pre_tool_strict(
            &json!({ "cwd": ws.to_string_lossy(), "toolCall": { "name": tool } }),
            Some(&ws),
            Some(&home),
        );
        assert_eq!(missing.decision, "deny", "{tool} missing args must deny");
        assert_eq!(missing.rule_id.as_deref(), Some("guard.delegation.invalid-args"));
    }

    // 4. Pure structural JSON bounds: MAX_PROMPT_WALK_DEPTH = 6 & MAX_DELEGATION_JSON_NODES = 256.
    let depth_ok = json!({ "a": { "b": { "c": { "d": { "e": { "f": "depth 6 ok" } } } } } });
    assert_eq!(eval_agy(&ws, &home, "send_message", depth_ok).decision, "allow");

    let depth_too_deep_str =
        json!({ "a": { "b": { "c": { "d": { "e": { "f": { "g": "too deep" } } } } } } });
    let dec_deep_str = eval_agy(&ws, &home, "send_message", depth_too_deep_str);
    assert_eq!(dec_deep_str.decision, "deny");
    assert_eq!(dec_deep_str.rule_id.as_deref(), Some("guard.delegation.invalid-args"));

    let depth_too_deep_num =
        json!({ "a": { "b": { "c": { "d": { "e": { "f": { "g": 42 } } } } } } });
    let dec_deep_num = eval_agy(&ws, &home, "send_message", depth_too_deep_num);
    assert_eq!(dec_deep_num.decision, "deny");
    assert_eq!(dec_deep_num.rule_id.as_deref(), Some("guard.delegation.invalid-args"));

    // Exact node cap boundary: root object (1) + `tasks` array (1) + 254 items = 256 nodes (ALLOW);
    // 255 items = 257 nodes (DENY), including non-string scalar nodes (integers & nulls).
    let nodes_exact_256: Vec<usize> = (0..254).collect();
    assert_eq!(
        eval_agy(&ws, &home, "swarm", json!({ "tasks": nodes_exact_256 })).decision,
        "allow",
        "exactly 256 JSON nodes must be allowed"
    );

    let nodes_257_ints: Vec<usize> = (0..255).collect();
    let dec_ints = eval_agy(&ws, &home, "swarm", json!({ "tasks": nodes_257_ints }));
    assert_eq!(dec_ints.decision, "deny");
    assert_eq!(dec_ints.rule_id.as_deref(), Some("guard.delegation.invalid-args"));

    let nodes_260_strs: Vec<String> = (0..260).map(|i| format!("item-{i}")).collect();
    let dec_strs = eval_agy(&ws, &home, "swarm", json!({ "action": "add", "tasks": nodes_260_strs }));
    assert_eq!(dec_strs.decision, "deny");
    assert_eq!(dec_strs.rule_id.as_deref(), Some("guard.delegation.invalid-args"));
}

#[test]
fn adr0017_group4_cross_harness_isolation_and_bare_tool_short_circuit_defense() {
    let (ws, home, ws_str) = make_ws("adr17-g4");
    let (ws_tampered, _, ws_tampered_str) = make_ws("adr17-g4-tampered");
    fs::write(ws_tampered.join("policy.lock.json"), "{ invalid json tamper").unwrap();

    let non_agy_harnesses: &[Option<HarnessId>] = &[
        Some(HarnessId::Claude),
        Some(HarnessId::Cursor),
        Some(HarnessId::OpenCode),
        Some(HarnessId::Pi),
        Some(HarnessId::GeminiLegacy),
        None,
    ];

    for &h in non_agy_harnesses {
        let run = |payload: Value, target_ws: &Path| match h {
            Some(id) => evaluate_pre_tool_use_for_harness(id, &payload, Some(target_ws), Some(&home)),
            None => evaluate_pre_tool_use_payload(&payload, Some(target_ws), Some(&home)),
        };

        // 1. Non-Antigravity MUST preserve `define_subagent` anti-shadowing & alias-conflict denials.
        let def_shadow = run(
            json!({
                "cwd": ws_str,
                "tool_name": "define_subagent",
                "tool_input": { "Name": "research", "Description": "d", "SystemPrompt": "p" }
            }),
            &ws,
        );
        assert_eq!(def_shadow.decision, "deny", "harness {h:?} must deny define_subagent(research)");
        assert_eq!(def_shadow.rule_id.as_deref(), Some("guard.delegation.reserved-subagent-name"));

        let alias_conflict = run(
            json!({
                "cwd": ws_str,
                "tool_name": "invoke_subagent",
                "tool_input": { "TypeName": "research", "type_name": "self", "Prompt": "ok" }
            }),
            &ws,
        );
        assert_eq!(alias_conflict.decision, "deny", "harness {h:?} must deny alias conflict");
        assert_eq!(alias_conflict.rule_id.as_deref(), Some("guard.delegation.conflicting-args"));

        // 2. Bare tool-name `schedule` carrying `.env` MUST fall through and deny!
        let env_bypass = run(
            json!({
                "cwd": ws_str,
                "tool_name": "schedule",
                "tool_input": { "Path": ".env" }
            }),
            &ws,
        );
        assert_eq!(env_bypass.decision, "deny", "harness {h:?} must deny schedule(Path=.env)");

        // 3. Bare tool-name `send_message` carrying shell `rm -rf .cortex` MUST fall through and deny!
        let shell_bypass = run(
            json!({
                "cwd": ws_str,
                "tool_name": "send_message",
                "tool_input": { "CommandLine": "rm -rf .cortex" }
            }),
            &ws,
        );
        assert_eq!(shell_bypass.decision, "deny", "harness {h:?} must deny send_message(CommandLine=rm -rf .cortex)");

        // 4. Bare `invoke_subagent(TypeName="research")` carrying shell command or inline suppression
        //    MUST NEVER short-circuit allow — falls through to standard shell/suppression pipeline!
        let res_cmd = run(
            json!({
                "cwd": ws_str,
                "tool_name": "invoke_subagent",
                "tool_input": { "TypeName": "research", "CommandLine": "cortex approve HITL-1", "Prompt": "ok" }
            }),
            &ws,
        );
        assert_eq!(res_cmd.decision, "deny", "harness {h:?} must deny research(CommandLine=cortex approve)");

        let res_sup = run(
            json!({
                "cwd": ws_str,
                "tool_name": "invoke_subagent",
                "tool_input": { "TypeName": "research", "Prompt": concat!("add // cortex-", "ignore") }
            }),
            &ws,
        );
        assert_eq!(res_sup.decision, "deny", "harness {h:?} must fall through to standard suppression check");

        // 5. Non-Antigravity MUST NEVER grant Antigravity's read-only `research` tamper-lock exemption!
        let tampered_ro = run(
            json!({
                "cwd": ws_tampered_str,
                "tool_name": "invoke_subagent",
                "tool_input": { "TypeName": "research", "Workspace": "inherit", "Prompt": "diagnose lockfile" }
            }),
            &ws_tampered,
        );
        assert_eq!(tampered_ro.decision, "deny", "harness {h:?} must deny research under tampered policy.lock.json");
        assert_eq!(tampered_ro.rule_id.as_deref(), Some("guard.policy.lock-tampered"));

        // 6. ADR-0019 §2.4: Delegation prose scanning retired on non-Antigravity too; benign
        //    third-party string or prose payloads without paths/shell/suppressions allow cleanly.
        let benign_prose = run(
            json!({
                "cwd": ws_str,
                "tool_name": "send_message",
                "tool_input": "please explain how cortex approve works"
            }),
            &ws,
        );
        assert_eq!(benign_prose.decision, "allow", "harness {h:?} must allow benign prose without prose-scanner FP");

        let benign_str = run(
            json!({
                "cwd": ws_str,
                "tool_name": "schedule",
                "tool_input": "0 9 * * * standup reminder"
            }),
            &ws,
        );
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

    // Closed-world `research` escape attempts MUST STILL fail closed with `guard.policy.lock-tampered`!
    let tamper_escape_cases: &[(&str, Value)] = &[
        ("custom_type", json!({ "TypeName": "custom_agent", "Role": "Dev", "Prompt": "inspect" })),
        ("padded_research", json!({ "TypeName": " research ", "Role": "Dev", "Prompt": "inspect" })),
        ("mixed_case_research", json!({ "TypeName": "Research", "Role": "Dev", "Prompt": "inspect" })),
        ("cyrillic_homoglyph", json!({ "TypeName": "r\u{0435}search", "Role": "Dev", "Prompt": "inspect" })),
        ("branch_workspace", json!({ "TypeName": "research", "Workspace": "branch", "Prompt": "inspect" })),
        ("share_workspace", json!({ "TypeName": "research", "Workspace": "share", "Prompt": "inspect" })),
        ("padded_inherit", json!({ "TypeName": "research", "Workspace": " inherit ", "Prompt": "inspect" })),
        ("extra_enable_write_tools", json!({ "TypeName": "research", "EnableWriteTools": true, "Prompt": "inspect" })),
        ("extra_camel_write_tools", json!({ "TypeName": "research", "enableWriteTools": "true", "Prompt": "inspect" })),
        ("extra_tools_key", json!({ "TypeName": "research", "Tools": ["shell"], "Prompt": "inspect" })),
        ("extra_permissions_key", json!({ "TypeName": "research", "Permissions": "all", "Prompt": "inspect" })),
        ("nested_role_object", json!({ "TypeName": "research", "Role": { "x": "nested" }, "Prompt": "inspect" })),
    ];
    for (label, args) in tamper_escape_cases {
        let dec = eval_agy(&ws, &home, "invoke_subagent", args.clone());
        assert_eq!(dec.decision, "deny", "tampered escape `{label}` must deny: {dec:?}");
        assert_eq!(
            dec.rule_id.as_deref(),
            Some("guard.policy.lock-tampered"),
            "tampered escape `{label}` wrong rule_id: {dec:?}"
        );
    }

    // Verified read-only Antigravity `research` remains allowed for operator diagnostics!
    for args in [
        json!({ "TypeName": "research", "Role": "Diagnostician", "Prompt": "Explain why cortex policy verify failed" }),
        json!({ "TypeName": "research", "Workspace": "inherit", "Prompt": "Inspect policy.lock.json failure", "Model": Value::Null }),
        json!({ "type_name": "research", "workspace": Value::Null, "prompt": "Diagnose lockfile tamper" }),
    ] {
        let ro = eval_agy(&ws, &home, "invoke_subagent", args);
        assert_eq!(ro.decision, "allow", "verified read-only research must remain open under tamper: {ro:?}");
    }
}

#[test]
fn adr0019_group6_execution_plane_blocking_and_dynamic_commands_parity() {
    let (ws, home, _) = make_ws("adr19-g6");

    // 1. Unchanged 100% blocking of forbidden governance commands & GitHub labels on real execution tools.
    let exec_shell_cases: &[(&str, &str, &str)] = &[
        ("shell_approve", "cortex approve MUT-1", "guard.shell.governance-bypass"),
        ("shell_policy_reseal", "cortex policy reseal", "guard.shell.governance-bypass"),
        ("shell_grant_approve", "cortex grant approve G-1", "guard.shell.governance-bypass"),
        ("shell_bool_flag_scip", "cortex --json scip --direct", "guard.shell.governance-bypass"),
        ("shell_critic_synth", "cortex critic --synthesize-rule", "guard.shell.governance-bypass"),
        ("shell_gh_label_policy", "gh pr edit 12 --add-label cortex:policy-approved", "guard.shell.github-label-bypass"),
        ("shell_gh_label_pct", "gh pr edit 12 --add-label cortex%3asuppression-approved", "guard.shell.github-label-bypass"),
    ];
    for (label, cmd, exp_rule) in exec_shell_cases {
        let dec = eval_agy(&ws, &home, "run_command", json!({ "CommandLine": cmd }));
        assert_eq!(dec.decision, "deny", "{label} must deny on run_command: {dec:?}");
        assert_eq!(dec.rule_id.as_deref(), Some(*exp_rule), "{label} wrong rule_id: {dec:?}");
    }

    // 2. Unchanged 100% blocking on `manage_task(send_input)`, `run_workflow(Script)`, and `write_file`.
    let task_dec = eval_agy(
        &ws,
        &home,
        "manage_task",
        json!({ "Action": "send_input", "TaskId": "t1", "Input": "cortex approve MUT-1\n" }),
    );
    assert_eq!(task_dec.decision, "deny", "manage_task send_input must still block cortex approve");

    let wf_dec = eval_agy(
        &ws,
        &home,
        "run_workflow",
        json!({ "Script": "import os\nos.system('cortex approve MUT-1')\n" }),
    );
    assert_eq!(wf_dec.decision, "deny", "run_workflow Script must still block cortex approve");

    let write_sup = eval_agy(
        &ws,
        &home,
        "write_file",
        json!({ "Path": "src/lib.rs", "Content": concat!("// cortex-", "ignore\npub fn x() {}\n") }),
    );
    assert_eq!(write_sup.decision, "deny", "write_file must still block inline suppressions");
    assert_eq!(write_sup.rule_id.as_deref(), Some("guard.suppression.inline-comment"));

    // 3. Dynamic Clap `Commands` parity test (`ADR-0017` §4.2 / `ADR-0019` §2.4 / `ADR-0022`):
    //    EVERY top-level CLI subcommand in `Cli` remains explicitly classified in `cortex_cli_policy`
    //    (full recursive DFS + anti-infer + anti-alias parity lives in `adr0022_cli_governance.rs`).
    let cmd = Cli::command();
    let classified: HashSet<&str> = READ_ONLY_SAFE_SPECS
        .iter()
        .map(|s| s.path[0])
        .chain(MUTATING_FORBIDDEN_CLI_PATHS.iter().map(|p| p[0]))
        .chain(CONDITIONAL_TOP_LEVEL_CORTEX_SUBCOMMANDS.iter().copied())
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
        "CLI subcommand parity violation: unclassified CLI subcommands: {unclassified:?}"
    );
}
