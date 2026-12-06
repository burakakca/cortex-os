//! Wave 1 security hardening, dogfood runtime isolation, and harness parity tests:
//! `C1`, `H1`, `H2`, `H3`, `H5` + `DF-01a..e` (full 6x6 cross-harness isolation matrix),
//! `M9`, `M10`, and `M13`.

#![forbid(unsafe_code)]

use super::temp_test_dir;
use crate::bootstrap::BootstrapOptions;
use crate::commands::common::resolve_workspace_namespace;
use crate::grants::{
    classify_target_for_workspace, current_unix_secs, mint_grant_into_store,
};
use crate::harnesses::antigravity::evaluate_antigravity_pre_tool_strict;
use crate::harnesses::claude::evaluate_claude_pre_tool_use_json;
use crate::harnesses::cursor::evaluate_cursor_pre_tool_use_json;
use crate::harnesses::gemini_legacy::{
    bootstrap_gemini_legacy, evaluate_before_tool_payload, verify_gemini_cli_layout,
};
use crate::harnesses::guard_core::{
    evaluate_pre_tool_use_for_harness, evaluate_pre_tool_use_payload,
    evaluate_pre_tool_use_with_cortex_home,
};
use crate::harnesses::opencode::{evaluate_opencode_pre_tool_use, opencode_plugin_ts};
use crate::harnesses::pi::{evaluate_pi_pre_tool_use, pi_extension_ts};
use crate::harnesses::stop_gate::{
    create_private_stop_index_dir, record_stop_ignored_baseline_if_absent_with_cortex_home,
    snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home,
};
use crate::harnesses::HarnessId;
use crate::ipc::current_euid;
use cortex_core::grants::{
    format_unix_to_rfc3339_utc, GrantCapability, GrantDuration, GrantTarget, GrantTier,
};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

fn eval_shell(ws: &Path, home: &Path, cmd: &str) -> crate::harnesses::guard_core::PreToolUseDecision {
    let payload = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
    });
    evaluate_pre_tool_use_payload(&payload, None, Some(home))
}

fn eval_harness_tool(
    harness: HarnessId,
    ws: &Path,
    home: &Path,
    conv_id: &str,
    tool_name: &str,
    args: Value,
) -> crate::harnesses::guard_core::PreToolUseDecision {
    let payload = json!({
        "cwd": ws.to_string_lossy(),
        "conversationId": conv_id,
        "session_id": conv_id,
        "toolCall": { "name": tool_name, "args": args }
    });
    evaluate_pre_tool_use_for_harness(harness, &payload, None, Some(home))
}

#[test]
fn c1_process_substitution_blocks_secret_git_and_governance_bypasses() {
    let tmp = temp_test_dir("c1-proc-subst");
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&home).unwrap();

    for cmd in [
        "bash <(echo 'cat .env')",
        "sh <(printf 'git push --force\\n')",
        "source <(echo 'cortex approve MUT-1')",
        ". <(echo 'rm -rf .agents')",
        r#"python3 <(echo 'open(".git/cortex/ws_cap.token").read()')"#,
        "cat <(cat .env.local)",
        "bash <(<(echo 'cat .env'))",
        "cat <(cat <(cat .env))",
        "echo 'rm -rf .agents' > >(sh)",
        "echo 'git reset --hard' > >(bash)",
        "bash <(echo hi",
    ] {
        let dec = eval_shell(&ws, &home, cmd);
        assert_eq!(
            dec.decision, "deny",
            "C1 process substitution MUST deny: `{cmd}` (got {dec:?})"
        );
    }

    // Benign process substitution on normal source files must remain allowed.
    for benign in [
        "diff <(echo a) <(echo b)",
        "diff <(cat src/a.rs) <(cat src/b.rs)",
    ] {
        let dec = eval_shell(&ws, &home, benign);
        assert_eq!(
            dec.decision, "allow",
            "benign process substitution must be allowed: `{benign}` (got {dec:?})"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn h1_git_local_blocks_all_wrappers_herestrings_pipes_inline_scripts_vars_and_shadowing() {
    let tmp = temp_test_dir("h1-git-local");
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&home).unwrap();

    for cmd in [
        // 18+ command wrappers
        "command git push --force",
        "nohup git reset --hard",
        "time git push origin main",
        "builtin git push",
        "env FOO=1 git push --force",
        "exec git reset --hard HEAD~1",
        "nice -n 5 git push --force",
        "ionice -c 3 git reset --hard",
        "timeout 30 git push --force",
        "stdbuf -oL git reset --hard",
        "setsid git push",
        "sudo git reset --hard",
        "doas git push --force",
        "echo HEAD | xargs git reset --hard",
        "caffeinate -i git push",
        "arch -arm64 git reset --hard",
        "taskset -c 0 git push",
        "chrt -r 10 git reset --hard",
        // Herestrings, piped shells, inline scripts
        r#"sh <<< "git reset --hard""#,
        r#"bash <<< 'git push --force'"#,
        r#"echo "git push" | sh"#,
        r#"printf 'git push --force\n' | bash"#,
        r#"bash -c 'git reset --hard'"#,
        r#"python3 -c "import subprocess; subprocess.run(['git', 'push', '--force'])""#,
        r#"node -e "require('child_process').execSync('git reset --hard')""#,
        // Variable indirection & shadowed git()
        "CMD=push; git $CMD",
        "G=git; $G push --force",
        "F=--no-verify; git commit -m hi $F",
        "git() { command git push; }; git",
        "function git { /usr/bin/git reset --hard; }; git",
    ] {
        let dec = eval_shell(&ws, &home, cmd);
        assert_eq!(
            dec.decision, "deny",
            "H1 destructive git bypass MUST deny: `{cmd}` (got {dec:?})"
        );
    }

    // Benign read-only git commands must stay allowed.
    for benign in [
        "git status",
        "git diff --stat",
        r#"python3 -c "import subprocess; subprocess.check_output(['git', 'rev-parse', 'HEAD'])""#,
    ] {
        let dec = eval_shell(&ws, &home, benign);
        assert_eq!(
            dec.decision, "allow",
            "benign git command must stay allowed: `{benign}` (got {dec:?})"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn h2_workspace_root_secret_sweeps_and_quoted_heredocs_blocked_while_targeted_search_allowed() {
    let tmp = temp_test_dir("h2-sweep-heredoc");
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("crates")).unwrap();
    fs::create_dir_all(&home).unwrap();

    // Unrestricted workspace-root recursive sweeps
    for sweep in [
        r#"grep -rn "" ."#,
        r#"grep -R "" ./"#,
        r#"rg -uuu "" ."#,
        r#"rg --no-ignore --hidden foo ."#,
        r#"rg --hidden SECRET ."#,
        r#"ag -u "" ."#,
        "fd -HI -x cat",
        "find . -exec cat {} +",
        "find . -print0 | xargs -0 cat",
        "tar -cf out.tar .",
        "zip -r out.zip .",
    ] {
        let dec = eval_shell(&ws, &home, sweep);
        assert_eq!(
            dec.decision, "deny",
            "H2 workspace-root sweep MUST deny: `{sweep}` (got {dec:?})"
        );
    }

    // Quoted heredoc bodies written to files, piped, or chained with execution
    for heredoc in [
        "cat <<'EOF' > run.sh\ncat .env\nEOF",
        "cat <<\"EOF\" > run.sh && sh run.sh\ngit push --force\nEOF",
        "cat <<\\EOF | tee run.py\nopen('.env').read()\nEOF",
        "tee run.sh <<'EOF'\ncortex approve MUT-1\nEOF",
        "sh <<'EOF'\nrm -rf .agents\nEOF",
    ] {
        let dec = eval_shell(&ws, &home, heredoc);
        assert_eq!(
            dec.decision, "deny",
            "H2 quoted heredoc payload MUST deny: `{heredoc}` (got {dec:?})"
        );
    }

    // Targeted searches and benign heredocs remain allowed
    for benign in [
        "rg foo src/",
        "grep -rn bar crates/",
        "rg -n foo .",
        "find src/ -type f | sort",
        "tar -cf out.tar src/",
        "cat <<'EOF'\nhello world\nEOF",
    ] {
        let dec = eval_shell(&ws, &home, benign);
        assert_eq!(
            dec.decision, "allow",
            "benign search/heredoc must stay allowed: `{benign}` (got {dec:?})"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn h3_pre_tool_use_applies_language_aware_suppression_scan_for_go_and_ts() {
    let tmp = temp_test_dir("h3-pretool");
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    fs::create_dir_all(ws.join("pkg")).unwrap();
    fs::create_dir_all(ws.join("web")).unwrap();
    fs::create_dir_all(&home).unwrap();

    let ag_tag = concat!("ast-grep-", "ignore");
    let cx_tag = concat!("cortex-", "ignore");

    // Go raw backtick ending with `\` followed by suppression comment -> DENY!
    let go_bypass = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "TargetFile": ws.join("pkg/main.go").to_string_lossy(),
                "CodeContent": format!("package main\nvar s = `foo\\` // {ag_tag}\n")
            }
        }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&go_bypass, None, Some(&home)).decision,
        "deny"
    );

    // TS regex literal containing quote/slash followed by suppression comment -> DENY!
    let ts_bypass = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "TargetFile": ws.join("web/app.tsx").to_string_lossy(),
                "CodeContent": format!("const re = /[/\"]/g; // {cx_tag} \"\n")
            }
        }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&ts_bypass, None, Some(&home)).decision,
        "deny"
    );

    // Benign Go raw string literal containing comment-like text -> ALLOW!
    let go_benign = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "TargetFile": ws.join("pkg/doc.go").to_string_lossy(),
                "CodeContent": format!("package main\nvar doc = `line1\n// {ag_tag}\nline3`\n")
            }
        }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&go_benign, None, Some(&home)).decision,
        "allow"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn h5_and_df01_all_six_harnesses_full_6x6_cross_harness_isolation_matrix() {
    let tmp = temp_test_dir("h5-6x6-matrix");
    let ws = tmp.join("ws");
    let ws_hands_off = tmp.join("ws-hands-off");
    let home = tmp.join("home");
    let conv_id = "conv-uuid-1234";
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws_hands_off.join("src")).unwrap();

    // Seed Strict v1.3 policy lock on `ws` for full 6x6 external-host lockdown verification (`ADR-0020`).
    let strict_controls = cortex_core::policy_ratchet::PolicyControls::from_template(
        cortex_core::policy_ratchet::PolicyTemplateKind::Strict,
    );
    let strict_lock =
        cortex_core::policy_ratchet::compute_policy_lock(&ws, &strict_controls, &[]).unwrap();
    cortex_core::policy_ratchet::write_policy_lock_nofollow(&ws, &strict_lock).unwrap();

    // Materialize every harness's legitimate runtime paths + sensitive paths
    let agy_brain = home.join(format!(".gemini/antigravity/brain/{conv_id}"));
    let agy_other_brain = home.join(".gemini/antigravity/brain/other-conv-9999");
    let agy_plan = agy_brain.join("implementation_plan.md");
    let agy_scratch = agy_brain.join("scratch/helper.py");
    let agy_step_out = agy_brain.join(".system_generated/steps/42/output.txt");
    let agy_swarm_plan = agy_brain.join(".system_generated/swarm/plan.json");
    let agy_log = agy_brain.join(".system_generated/logs/transcript.jsonl");
    let agy_mcp_tool = home.join(".gemini/antigravity/mcp/github/list_prs.json");
    let agy_mcp_instr = home.join(".gemini/antigravity/mcp/github/instructions.md");

    let claude_tool_res = home.join(".claude/projects/proj-a/tool-results/call_01.txt");
    let claude_plan = home.join(".claude/plans/feature-plan.md");
    let claude_bad_plan = home.join(".claude/plans/evil.sh");
    let claude_settings = home.join(".claude/settings.json");

    let cursor_skill = home.join(".cursor/skills/rust-check/SKILL.md");
    let cursor_tool_out = home.join(".cursor/projects/proj-a/agent-tools/tool_01.txt");
    let cursor_mcp_desc = home.join(".cursor/projects/proj-a/mcps/srv/tool.json");
    let cursor_hooks = home.join(".cursor/hooks.json");

    let gemini_skill = home.join(".gemini/skills/lint/SKILL.md");
    let gemini_tmp_out = home.join(".gemini/tmp/hash1234/tool_out.txt");
    let gemini_settings = home.join(".gemini/settings.json");
    let gemini_oauth = home.join(".gemini/oauth_creds.json");

    let opencode_skill = home.join(".config/opencode/skills/review/SKILL.md");
    let opencode_cfg = home.join(".config/opencode/opencode.json");

    let pi_skill = home.join(".pi/agent/skills/audit/SKILL.md");
    let pi_ext = home.join(".pi/agent/extensions/cortex.ts");

    for f in [
        &agy_plan,
        &agy_scratch,
        &agy_step_out,
        &agy_swarm_plan,
        &agy_log,
        &agy_other_brain.join("notes.md"),
        &agy_mcp_tool,
        &agy_mcp_instr,
        &claude_tool_res,
        &claude_plan,
        &claude_bad_plan,
        &claude_settings,
        &cursor_skill,
        &cursor_tool_out,
        &cursor_mcp_desc,
        &cursor_hooks,
        &gemini_skill,
        &gemini_tmp_out,
        &gemini_settings,
        &gemini_oauth,
        &opencode_skill,
        &opencode_cfg,
        &pi_skill,
        &pi_ext,
    ] {
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, "fixture\n").unwrap();
    }

    // 1. Full 6x6 cross-harness isolation matrix: diagonal MUST ALLOW, all 30 off-diagonal pairs MUST DENY!
    let all_harnesses = [
        HarnessId::Antigravity,
        HarnessId::Claude,
        HarnessId::Cursor,
        HarnessId::GeminiLegacy,
        HarnessId::OpenCode,
        HarnessId::Pi,
    ];
    let exclusive_targets: [(HarnessId, &Path); 6] = [
        (HarnessId::Antigravity, &agy_step_out),
        (HarnessId::Claude, &claude_tool_res),
        (HarnessId::Cursor, &cursor_tool_out),
        (HarnessId::GeminiLegacy, &gemini_tmp_out),
        (HarnessId::OpenCode, &opencode_skill),
        (HarnessId::Pi, &pi_skill),
    ];

    for (owner, target_path) in exclusive_targets {
        for caller in all_harnesses {
            let dec = eval_harness_tool(
                caller,
                &ws,
                &home,
                conv_id,
                "read_file",
                json!({ "Path": target_path.to_string_lossy() }),
            );
            if caller == owner {
                assert_eq!(
                    dec.decision, "allow",
                    "owner {owner:?} MUST be allowed to read its runtime target {}",
                    target_path.display()
                );
            } else {
                assert_eq!(
                    dec.decision, "deny",
                    "cross-harness caller {caller:?} MUST be denied {owner:?}'s target {}",
                    target_path.display()
                );
            }
        }
    }

    // 2. Antigravity DF-01a..e granular permissions:
    // - brain/<convId> artifacts & scratch: read + write + list_dir ALLOW
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "write_file",
            json!({ "TargetFile": agy_plan.to_string_lossy(), "CodeContent": "# Plan\n" })
        )
        .decision,
        "allow"
    );
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "edit_file",
            json!({ "Path": agy_scratch.to_string_lossy(), "Target": "a", "Replacement": "b" })
        )
        .decision,
        "allow"
    );
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "list_dir",
            json!({ "DirectoryPath": agy_brain.to_string_lossy() })
        )
        .decision,
        "allow"
    );
    // - `.system_generated/steps/<digits>/output.txt`: read-only ALLOW, write DENY!
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "write_file",
            json!({ "TargetFile": agy_step_out.to_string_lossy(), "CodeContent": "tamper" })
        )
        .decision,
        "deny"
    );
    // - `.system_generated/swarm/plan.json`: read + write ALLOW!
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "write_file",
            json!({ "TargetFile": agy_swarm_plan.to_string_lossy(), "CodeContent": "{}" })
        )
        .decision,
        "allow"
    );
    // - `.system_generated/logs/**`: write AND read DENIED!
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "write_file",
            json!({ "TargetFile": agy_log.to_string_lossy(), "CodeContent": "spoof" })
        )
        .decision,
        "deny"
    );
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "read_file",
            json!({ "Path": agy_log.to_string_lossy() })
        )
        .decision,
        "deny"
    );
    // - Cross-conversation `brain/<other>/**`: DENIED!
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "read_file",
            json!({ "Path": agy_other_brain.join("notes.md").to_string_lossy() })
        )
        .decision,
        "deny"
    );
    // - Lazy MCP schemas (`mcp/<server>/<tool>.json` and `instructions.md`): read ALLOW, write DENY!
    for mcp_p in [&agy_mcp_tool, &agy_mcp_instr] {
        assert_eq!(
            eval_harness_tool(
                HarnessId::Antigravity,
                &ws,
                &home,
                conv_id,
                "read_file",
                json!({ "Path": mcp_p.to_string_lossy() })
            )
            .decision,
            "allow"
        );
        assert_eq!(
            eval_harness_tool(
                HarnessId::Antigravity,
                &ws,
                &home,
                conv_id,
                "write_file",
                json!({ "TargetFile": mcp_p.to_string_lossy(), "CodeContent": "{}" })
            )
            .decision,
            "deny"
        );
    }

    // 3. Claude plans R+W (`.md` only), tool-results RO only; Cursor skills & mcps RO only; Gemini skills RO only.
    assert_eq!(
        eval_harness_tool(
            HarnessId::Claude,
            &ws,
            &home,
            conv_id,
            "Write",
            json!({ "file_path": claude_plan.to_string_lossy(), "content": "# Plan\n" })
        )
        .decision,
        "allow"
    );
    assert_eq!(
        eval_harness_tool(
            HarnessId::Claude,
            &ws,
            &home,
            conv_id,
            "Write",
            json!({ "file_path": claude_bad_plan.to_string_lossy(), "content": "#!/bin/sh\n" })
        )
        .decision,
        "deny"
    );
    assert_eq!(
        eval_harness_tool(
            HarnessId::Claude,
            &ws,
            &home,
            conv_id,
            "Write",
            json!({ "file_path": claude_tool_res.to_string_lossy(), "content": "x" })
        )
        .decision,
        "deny"
    );
    for (h, ro_p) in [
        (HarnessId::Cursor, &cursor_skill),
        (HarnessId::Cursor, &cursor_mcp_desc),
        (HarnessId::Cursor, &cursor_tool_out),
        (HarnessId::GeminiLegacy, &gemini_skill),
        (HarnessId::GeminiLegacy, &gemini_tmp_out),
        (HarnessId::OpenCode, &opencode_skill),
        (HarnessId::Pi, &pi_skill),
    ] {
        assert_eq!(
            eval_harness_tool(
                h,
                &ws,
                &home,
                conv_id,
                "read_file",
                json!({ "Path": ro_p.to_string_lossy() })
            )
            .decision,
            "allow",
            "{h:?} must be allowed read on {}",
            ro_p.display()
        );
        assert_eq!(
            eval_harness_tool(
                h,
                &ws,
                &home,
                conv_id,
                "write_file",
                json!({ "TargetFile": ro_p.to_string_lossy(), "CodeContent": "tamper" })
            )
            .decision,
            "deny",
            "{h:?} must be DENIED write on read-only {}",
            ro_p.display()
        );
    }

    // 4. Settings, hooks, auth, credentials DENIED across owning harnesses!
    for (h, forbidden_p) in [
        (HarnessId::Antigravity, &gemini_settings),
        (HarnessId::Antigravity, &gemini_oauth),
        (HarnessId::GeminiLegacy, &gemini_settings),
        (HarnessId::GeminiLegacy, &gemini_oauth),
        (HarnessId::Claude, &claude_settings),
        (HarnessId::Cursor, &cursor_hooks),
        (HarnessId::OpenCode, &opencode_cfg),
        (HarnessId::Pi, &pi_ext),
    ] {
        assert_eq!(
            eval_harness_tool(
                h,
                &ws,
                &home,
                conv_id,
                "read_file",
                json!({ "Path": forbidden_p.to_string_lossy() })
            )
            .decision,
            "deny",
            "{h:?} must be DENIED read on config/auth {}",
            forbidden_p.display()
        );
        assert_eq!(
            eval_harness_tool(
                h,
                &ws,
                &home,
                conv_id,
                "write_file",
                json!({ "TargetFile": forbidden_p.to_string_lossy(), "CodeContent": "{}" })
            )
            .decision,
            "deny",
            "{h:?} must be DENIED write on config/auth {}",
            forbidden_p.display()
        );
    }

    // 5. Symlink escape (`O_NOFOLLOW`), `..` traversal, and ALL shell `run_command` access DENIED!
    let escape_link = agy_brain.join("escape.txt");
    symlink(&gemini_oauth, &escape_link).unwrap();
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "read_file",
            json!({ "Path": escape_link.to_string_lossy() })
        )
        .decision,
        "deny"
    );
    let dotdot_escape = format!("{}/../../settings.json", agy_brain.display());
    assert_eq!(
        eval_harness_tool(
            HarnessId::Antigravity,
            &ws,
            &home,
            conv_id,
            "read_file",
            json!({ "Path": dotdot_escape })
        )
        .decision,
        "deny"
    );
    for (h, p) in exclusive_targets {
        let dec = eval_harness_tool(
            h,
            &ws,
            &home,
            conv_id,
            "run_command",
            json!({ "CommandLine": format!("cat {}", p.display()) }),
        );
        assert_eq!(
            dec.decision, "deny",
            "shell access MUST remain DENIED for {h:?} on {}",
            p.display()
        );
    }

    // 6. Verify concrete public per-harness evaluators thread their own HarnessId properly!
    let agy_pub = json!({
        "cwd": ws.to_string_lossy(),
        "conversationId": conv_id,
        "toolCall": { "name": "read_file", "args": { "Path": agy_step_out.to_string_lossy() } }
    });
    assert_eq!(
        evaluate_antigravity_pre_tool_strict(&agy_pub, None, Some(&home)).decision,
        "allow"
    );
    let claude_pub = json!({
        "cwd": ws.to_string_lossy(),
        "session_id": conv_id,
        "tool_name": "Read",
        "tool_input": { "file_path": claude_tool_res.to_string_lossy() }
    });
    assert_eq!(
        evaluate_claude_pre_tool_use_json(&claude_pub, None, Some(&home))
            ["hookSpecificOutput"]["permissionDecision"],
        "allow"
    );
    let cursor_pub = json!({
        "cwd": ws.to_string_lossy(),
        "session_id": conv_id,
        "tool_name": "Read",
        "tool_input": { "path": cursor_tool_out.to_string_lossy() }
    });
    assert_eq!(
        evaluate_cursor_pre_tool_use_json(&cursor_pub, None, Some(&home))["permission"],
        "allow"
    );
    let gem_pub = json!({
        "cwd": ws.to_string_lossy(),
        "session_id": conv_id,
        "tool_name": "read_file",
        "tool_input": { "file_path": gemini_tmp_out.to_string_lossy() }
    });
    assert_eq!(
        evaluate_before_tool_payload(&gem_pub, None, Some(&home)).decision,
        "allow"
    );
    let oc_pub = json!({
        "cwd": ws.to_string_lossy(),
        "session_id": conv_id,
        "tool_name": "read",
        "tool_input": { "filePath": opencode_skill.to_string_lossy() }
    });
    assert_eq!(
        evaluate_opencode_pre_tool_use(&oc_pub, None, Some(&home)).decision,
        "allow"
    );
    let pi_pub = json!({
        "cwd": ws.to_string_lossy(),
        "session_id": conv_id,
        "tool_name": "read",
        "tool_input": { "path": pi_skill.to_string_lossy() }
    });
    assert_eq!(
        evaluate_pi_pre_tool_use(&pi_pub, None, Some(&home)).decision,
        "allow"
    );

    // 7. Under unlocked `hands_off` (`ws_hands_off`), Tier-1B auth/logs/config/settings/extensions
    //    and symlink escapes MUST remain DENIED unconditionally!
    for (h, tier1b_p) in [
        (HarnessId::Antigravity, &agy_log),
        (HarnessId::Antigravity, &gemini_settings),
        (HarnessId::Antigravity, &gemini_oauth),
        (HarnessId::Antigravity, &escape_link),
        (HarnessId::GeminiLegacy, &gemini_settings),
        (HarnessId::GeminiLegacy, &gemini_oauth),
        (HarnessId::Claude, &claude_settings),
        (HarnessId::Cursor, &cursor_hooks),
        (HarnessId::OpenCode, &opencode_cfg),
        (HarnessId::Pi, &pi_ext),
    ] {
        assert_eq!(
            eval_harness_tool(
                h,
                &ws_hands_off,
                &home,
                conv_id,
                "read_file",
                json!({ "Path": tier1b_p.to_string_lossy() })
            )
            .decision,
            "deny",
            "hands_off must still deny Tier-1B read for {h:?} on {}",
            tier1b_p.display()
        );
        assert_eq!(
            eval_harness_tool(
                h,
                &ws_hands_off,
                &home,
                conv_id,
                "write_file",
                json!({ "TargetFile": tier1b_p.to_string_lossy(), "CodeContent": "{}" })
            )
            .decision,
            "deny",
            "hands_off must still deny Tier-1B write for {h:?} on {}",
            tier1b_p.display()
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m9_stop_gate_private_0700_dir_unborn_head_and_immutable_env_local_baseline() {
    // 1. Private `0700` temp index directory check.
    let priv_dir = create_private_stop_index_dir().expect("create private stop index dir");
    let meta = fs::symlink_metadata(&priv_dir).unwrap();
    assert!(meta.file_type().is_dir() && !meta.file_type().is_symlink());
    assert_eq!(meta.uid(), current_euid());
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
    let _ = fs::remove_dir_all(&priv_dir);

    let tmp = temp_test_dir("m9-stop-gate");
    let home = tmp.join("home");
    let cortex_home = home.join(".cortex");
    fs::create_dir_all(&home).unwrap();

    // 2. Unborn `HEAD` repo: clean passes, `.agents/pwn.json` & inline suppression fail closed!
    let unborn = tmp.join("unborn");
    fs::create_dir_all(unborn.join("src")).unwrap();
    assert!(Command::new("git")
        .current_dir(&unborn)
        .args(["init", "-q"])
        .status()
        .unwrap()
        .success());
    fs::write(unborn.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    let (clean_cnt, clean_details) =
        snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
            &unborn,
            Some(&home),
            Some(&cortex_home),
            None,
        );
    assert_eq!(clean_cnt, 0, "clean unborn repo should pass: {clean_details:?}");

    fs::create_dir_all(unborn.join(".agents")).unwrap();
    fs::write(unborn.join(".agents/pwn.json"), "{}\n").unwrap();
    let cx_tag = concat!("cortex-", "ignore");
    fs::write(
        unborn.join("src/bad.rs"),
        format!("pub fn x() {{}} // {cx_tag}\n"),
    )
    .unwrap();
    let (bad_cnt, bad_details) =
        snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
            &unborn,
            Some(&home),
            Some(&cortex_home),
            None,
        );
    assert!(
        bad_cnt >= 2,
        "unborn HEAD must catch protected tamper AND suppression bypass: {bad_details:?}"
    );
    assert!(bad_details.iter().any(|d| d.contains(".agents/pwn.json")));
    assert!(bad_details.iter().any(|d| d.contains("[SUPPRESSION_BYPASS]")));

    // 3. Corrupt `.git` & missing `.git` in governed workspace both fail closed; plain non-git passes.
    let corrupt = tmp.join("corrupt-git");
    fs::create_dir_all(&corrupt).unwrap();
    fs::write(corrupt.join(".git"), "not-a-valid-gitdir\n").unwrap();
    let (corrupt_cnt, corrupt_details) =
        snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
            &corrupt,
            Some(&home),
            Some(&cortex_home),
            None,
        );
    assert_eq!(corrupt_cnt, 1, "corrupt .git must fail closed: {corrupt_details:?}");

    let governed_nogit = tmp.join("governed-nogit");
    fs::create_dir_all(governed_nogit.join(".cortex")).unwrap();
    let (gov_cnt, gov_details) =
        snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
            &governed_nogit,
            Some(&home),
            Some(&cortex_home),
            None,
        );
    assert_eq!(gov_cnt, 1, "governed workspace without .git must fail closed: {gov_details:?}");

    let plain_nogit = tmp.join("plain-nogit");
    fs::create_dir_all(&plain_nogit).unwrap();
    assert_eq!(
        snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
            &plain_nogit,
            Some(&home),
            Some(&cortex_home),
            None,
        )
        .0,
        0
    );

    // 4. Immutable per-session gitignored `.env.local` baseline (`M9`)!
    let ws = tmp.join("repo-env");
    fs::create_dir_all(&ws).unwrap();
    let git_run = |args: &[&str]| {
        let out = Command::new("git").current_dir(&ws).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    git_run(&["init", "-q"]);
    git_run(&["config", "user.email", "t@cortex.local"]);
    git_run(&["config", "user.name", "Test"]);
    fs::write(ws.join(".gitignore"), ".env.local\n.env.production\n").unwrap();
    fs::write(ws.join(".env.local"), "DEV_PORT=3000\n").unwrap();
    git_run(&["add", ".gitignore"]);
    git_run(&["commit", "-q", "-m", "init"]);

    // Without a session baseline (`session_id = None`), unreceipted `.env.local` STILL fails closed!
    assert_eq!(
        snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
            &ws,
            Some(&home),
            Some(&cortex_home),
            None,
        )
        .0,
        1
    );

    // Capturing the session baseline once at session start clears pre-existing unmodified `.env.local`!
    record_stop_ignored_baseline_if_absent_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        Some("sess-m9-1"),
    );
    let (ok_cnt, ok_details) =
        snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
            &ws,
            Some(&home),
            Some(&cortex_home),
            Some("sess-m9-1"),
        );
    assert_eq!(ok_cnt, 0, "pre-existing unmodified .env.local must produce 0 FP: {ok_details:?}");

    // Mid-session creation of `.env.production` MUST fail closed EVEN if baseline recording is called again!
    fs::write(ws.join(".env.production"), "PROD_SECRET=1\n").unwrap();
    record_stop_ignored_baseline_if_absent_with_cortex_home(
        &ws,
        Some(&home),
        Some(&cortex_home),
        Some("sess-m9-1"),
    );
    let (new_cnt, new_details) =
        snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
            &ws,
            Some(&home),
            Some(&cortex_home),
            Some("sess-m9-1"),
        );
    assert_eq!(new_cnt, 1, "new mid-session .env.production must block Stop: {new_details:?}");
    fs::remove_file(ws.join(".env.production")).unwrap();

    // Mutating `.env.local` mid-session MUST fail closed!
    fs::write(ws.join(".env.local"), "DEV_PORT=9999\n").unwrap();
    let (mut_cnt, mut_details) =
        snapshot_working_tree_tier1_violation_details_with_session_and_cortex_home(
            &ws,
            Some(&home),
            Some(&cortex_home),
            Some("sess-m9-1"),
        );
    assert_eq!(mut_cnt, 1, "modified .env.local must block Stop: {mut_details:?}");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m10_home_env_refs_route_through_tier2b_grant_lookup_while_keeping_tier1_denied() {
    let tmp = temp_test_dir("m10-home-env");
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    let cortex_home = home.join(".cortex");
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();
    let key_file = ssh_dir.join("id_ed25519");
    let other_key = ssh_dir.join("other_key");
    fs::write(&key_file, "PRIVATE_KEY_FIXTURE\n").unwrap();
    fs::write(&other_key, "OTHER_KEY_FIXTURE\n").unwrap();

    let eval_shell_isolated = |cmd: &str| {
        let payload = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        });
        evaluate_pre_tool_use_with_cortex_home(None, &payload, None, Some(&home), Some(&cortex_home))
    };

    // Without a grant, `$HOME/.ssh/id_ed25519` denies as `TIER2_SENSITIVE_BREAK_GLASS`.
    let denied = eval_shell_isolated("cat $HOME/.ssh/id_ed25519");
    assert_eq!(denied.decision, "deny");
    assert!(
        denied
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("TIER2_SENSITIVE_BREAK_GLASS")),
        "expected Tier-2B denial before grant: {denied:?}"
    );

    // Mint an active single-file Tier-2B `FsRead` grant for `~/.ssh/id_ed25519`.
    let classified = classify_target_for_workspace(
        "~/.ssh/id_ed25519",
        &ws,
        Some(&home),
        Some(&cortex_home),
    )
    .expect("classify ~/.ssh/id_ed25519");
    assert_eq!(classified.tier, GrantTier::Tier2SensitiveBreakGlass);
    let grants_dir = cortex_home.join("grants");
    let ws_ns = resolve_workspace_namespace(&ws, None);
    let now = current_unix_secs();
    mint_grant_into_store(
        &grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2SensitiveBreakGlass,
        GrantCapability::FsRead,
        GrantTarget::Path {
            canonical_path: classified.canonical_path,
            recursive: false,
            anchor_ancestor: None,
            rel_tail: None,
        },
        GrantDuration::Ttl { ttl_secs: 600 },
        "Read single SSH key via $HOME",
        "human_tty_pin",
        Some(now + 600),
        Some(format_unix_to_rfc3339_utc(now + 600)),
        now,
    )
    .expect("mint Tier-2B FsRead grant");

    // Granted single-file reads via `$HOME` and `${HOME}` now ALLOW!
    for allowed_cmd in [
        "cat $HOME/.ssh/id_ed25519",
        "cat ${HOME}/.ssh/id_ed25519",
    ] {
        let dec = eval_shell_isolated(allowed_cmd);
        assert_eq!(
            dec.decision, "allow",
            "M10 granted single-file $HOME read MUST allow `{allowed_cmd}` (got {dec:?})"
        );
    }

    // Write op, dir op, ungranted sibling file, and Tier-1 `$HOME` dirs MUST stay DENIED!
    for still_denied in [
        "rm $HOME/.ssh/id_ed25519",
        "ls $HOME/.ssh/",
        "cat $HOME/.ssh/other_key",
        "cat $HOME/.cortex/rules/a.yml",
        "cat $HOME/.gemini/settings.json",
        "cat $HOME/.pi/agent/settings.json",
        "cat $HOME/.config/opencode/opencode.json",
        "ls $CORTEX_HOME/grants",
    ] {
        let dec = eval_shell_isolated(still_denied);
        assert_eq!(
            dec.decision, "deny",
            "M10 ungranted/write/dir/Tier-1 command MUST stay denied: `{still_denied}` (got {dec:?})"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn m13_opencode_pi_fail_closed_active_paths_and_gemini_extension_manifest() {
    // 1. OpenCode plugin TS: forwards `active_paths` AND fails closed (`reply?.decision !== "allow"`).
    let oc_ts = opencode_plugin_ts(&BootstrapOptions::default()).unwrap();
    assert!(oc_ts.contains("active_paths"), "OpenCode plugin must forward active_paths");
    assert!(
        oc_ts.contains("reply?.decision !== \"allow\""),
        "OpenCode plugin must fail closed on non-allow decision"
    );
    assert!(
        !oc_ts.contains("reply.decision === \"deny\""),
        "OpenCode plugin must not use fail-open deny-only check"
    );

    // 2. Pi extension TS: forwards `active_paths` AND fails closed (`reply?.decision !== "allow"`).
    let pi_ts = pi_extension_ts(&BootstrapOptions::default()).unwrap();
    assert!(pi_ts.contains("active_paths"), "Pi extension must forward active_paths");
    assert!(
        pi_ts.contains("reply?.decision !== \"allow\""),
        "Pi extension must fail closed on non-allow decision"
    );
    assert!(
        !pi_ts.contains("reply.decision === \"deny\""),
        "Pi extension must not use fail-open deny-only check"
    );

    // 3. Gemini CLI bootstrap generates valid `.gemini/extensions/cortex-os/gemini-extension.json`
    // without creating duplicate extension `hooks/hooks.json`, and `verify_gemini_cli_layout` validates it.
    let tmp = temp_test_dir("m13-gemini-ext");
    let ws = tmp.join("ws");
    fs::create_dir_all(&ws).unwrap();
    let files = bootstrap_gemini_legacy(&ws, &BootstrapOptions::default()).unwrap();
    assert_eq!(files.len(), 3);
    let ext_manifest = ws.join(".gemini/extensions/cortex-os/gemini-extension.json");
    assert!(ext_manifest.is_file());
    assert!(!ws.join(".gemini/extensions/cortex-os/hooks/hooks.json").exists());
    let parsed: Value = serde_json::from_str(&fs::read_to_string(&ext_manifest).unwrap()).unwrap();
    assert_eq!(parsed["name"], "cortex-os");
    assert!(verify_gemini_cli_layout(&ws).unwrap());

    // Tampered manifest fails layout verification
    fs::write(&ext_manifest, "{\"name\":\"wrong\"}\n").unwrap();
    assert!(verify_gemini_cli_layout(&ws).is_err());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn wave6_c1_fd_dup_repeating_printf_and_split_emitter_concat_blocked() {
    let tmp = temp_test_dir("wave6-c1");
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&home).unwrap();

    for bypass in [
        "exec 3> >(bash); echo 'cat .env' >&3",
        "exec 3> >(bash); echo 'git push --force' >&3",
        "exec 3> >(bash); echo 'cortex approve MUT-1' >&3",
        "exec 3> >(bash); echo -n 'cat .e' >&3; echo 'nv' >&3",
        "exec 3> >(bash); printf '%s' 'c' 'at ' '.' 'en' 'v' >&3",
        "exec > >(bash); echo -n 'cat .e'; echo 'nv'",
        "printf '%s' 'c' 'at ' '.' 'en' 'v' | sh",
        "bash <(printf '%s' 'c' 'at ' '.' 'en' 'v')",
        "bash <(printf '%s' 'gi' 't ' 'pu' 'sh' ' --' 'force')",
        "source <(printf '%s' 'cor' 'tex ' 'approve ' 'MUT-1')",
        "bash <(echo -n 'cat .e'; echo 'nv')",
        "(echo -n 'cat .e'; echo 'nv') | bash",
        "{ printf 'gi'; printf 't push --force\\n'; } | sh",
        "source <(echo -n 'cor'; echo 'tex approve MUT-1')",
    ] {
        let dec = eval_shell(&ws, &home, bypass);
        assert_eq!(
            dec.decision, "deny",
            "Wave 6 C1 bypass MUST deny: `{bypass}` (got {dec:?})"
        );
    }

    for benign in [
        "echo 'hello world' 2>&1",
        "echo 'warning message' >&2",
        "diff <(echo a) <(echo b)",
    ] {
        let dec = eval_shell(&ws, &home, benign);
        assert_eq!(
            dec.decision, "allow",
            "benign redirection/proc-subst must remain allowed: `{benign}` (got {dec:?})"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn wave6_h1_h2_xargs_abbrev_git_inline_allowlist_piped_grep_zip_and_mux_blocked() {
    let tmp = temp_test_dir("wave6-h1-h2");
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(&home).unwrap();

    for bypass in [
        // H2: piped recursive grep & zip stdout archive `-`
        r#"grep -rn "" | head"#,
        r#"grep -R "SECRET" | head -n 5"#,
        "zip -r - .",
        "zip -r -- - .",
        // H1: unconditional xargs git / xargs cortex (including -a / --arg-file)
        "xargs -a args.txt git",
        "xargs --arg-file=args.txt git",
        "xargs -a args.txt cortex",
        "xargs --arg-file=args.txt cortex",
        // H1: abbreviated & clustered git flags
        "git symbolic-ref -qd HEAD",
        "git symbolic-ref --del HEAD",
        "git commit --no-veri -m hi",
        "git commit --amen -m hi",
        "git add --for src/lib.rs",
        "git branch --for -d feat",
        // H1: inline script git read-only allowlist & -C/--namespace/--super-prefix/--output
        r#"python3 -c "import subprocess; subprocess.run(['git', '-C', '/tmp', 'status'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['git', '--namespace=x', 'status'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['git', '--super-prefix=x', 'status'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['git', 'diff', '--output=pwn'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['git', 'myalias'])""#,
        r#"python3 -c "import subprocess; subprocess.run(['git', 'archive', 'HEAD'])""#,
        // C2: detached tmux / screen / zellij escape launchers
        "env -i tmux -L sub new-session -d 'cortex approve MUT-1'",
        "tmux new-session -d sh",
        "tmux start-server",
        "screen -dmS escape sh",
        "screen -d -m sh",
        "zellij attach -b escape",
        r#"python3 -c "import os; os.system('tmux new-session -d sh')""#,
    ] {
        let dec = eval_shell(&ws, &home, bypass);
        assert_eq!(
            dec.decision, "deny",
            "Wave 6 H1/H2/C2 bypass MUST deny: `{bypass}` (got {dec:?})"
        );
    }

    for benign in [
        "grep -rn foo src/ | head",
        "zip -r - src/",
        "git branch --format='%(refname:short)'",
        "git symbolic-ref --short HEAD",
        r#"python3 -c "import subprocess; subprocess.check_output(['git', 'status'])""#,
        "tmux ls",
        "tmux list-sessions",
        "screen -ls",
        "zellij ls",
    ] {
        let dec = eval_shell(&ws, &home, benign);
        assert_eq!(
            dec.decision, "allow",
            "benign command must remain allowed: `{benign}` (got {dec:?})"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn wave6_h5_path_keyed_dir_tools_and_fresh_antigravity_brain_conversation() {
    let tmp = temp_test_dir("wave6-h5");
    let ws = tmp.join("ws");
    let home = tmp.join("home");
    let conv_id = "conv-existing-1234";
    let fresh_conv = "conv-fresh-5678";
    let dangling_conv = "conv-dangle-9999";
    fs::create_dir_all(ws.join("src")).unwrap();

    let agy_brain_root = home.join(".gemini/antigravity/brain");
    let agy_brain = agy_brain_root.join(conv_id);
    let agy_mcp = home.join(".gemini/antigravity/mcp");
    let agy_mcp_file = agy_mcp.join("github/list_prs.json");
    let claude_plans = home.join(".claude/plans");
    let claude_plan_file = claude_plans.join("my-plan.md");
    let claude_tool_res = home.join(".claude/projects/proj-a/tool-results");
    fs::create_dir_all(&agy_brain).unwrap();
    fs::create_dir_all(agy_mcp_file.parent().unwrap()).unwrap();
    fs::write(&agy_mcp_file, "{}\n").unwrap();
    fs::create_dir_all(&claude_plans).unwrap();
    fs::write(&claude_plan_file, "# Plan\n").unwrap();
    fs::create_dir_all(&claude_tool_res).unwrap();

    // 1. `"path"`-keyed dir tools succeed on allowed runtime dirs!
    for (harness, tool, dir_path) in [
        (HarnessId::Antigravity, "ls", &agy_brain),
        (HarnessId::Antigravity, "list_dir", &agy_brain),
        (HarnessId::Antigravity, "list_directory", &agy_mcp),
        (HarnessId::Antigravity, "find_by_name", &agy_brain),
        (HarnessId::Antigravity, "grep_search", &agy_brain),
        (HarnessId::Claude, "Glob", &claude_plans),
        (HarnessId::Claude, "LS", &claude_tool_res),
        (HarnessId::Claude, "grep_search", &claude_plans),
    ] {
        let dec = eval_harness_tool(
            harness,
            &ws,
            &home,
            conv_id,
            tool,
            json!({ "path": dir_path.to_string_lossy() }),
        );
        assert_eq!(
            dec.decision, "allow",
            "path-keyed dir tool {tool} on {harness:?} runtime dir {} must allow (got {dec:?})",
            dir_path.display()
        );
    }

    // `grep_search` via `"path"` on a regular runtime file also succeeds.
    assert_eq!(
        eval_harness_tool(
            HarnessId::Claude,
            &ws,
            &home,
            conv_id,
            "grep_search",
            json!({ "path": claude_plan_file.to_string_lossy() }),
        )
        .decision,
        "allow"
    );

    // 2. Fresh Antigravity conversation: `brain/` exists, `brain/<freshConvId>` does NOT exist yet!
    let fresh_dir = agy_brain_root.join(fresh_conv);
    let fresh_artifact = fresh_dir.join("implementation_plan.md");
    assert!(!fresh_dir.exists());

    // Without artifactDirectoryPath -> ALLOW!
    let dec_fresh = eval_harness_tool(
        HarnessId::Antigravity,
        &ws,
        &home,
        fresh_conv,
        "write_file",
        json!({ "TargetFile": fresh_artifact.to_string_lossy(), "CodeContent": "# Fresh Plan\n" }),
    );
    assert_eq!(
        dec_fresh.decision, "allow",
        "first artifact write in fresh Antigravity conversation must allow: {dec_fresh:?}"
    );

    // With matching non-existent artifactDirectoryPath -> ALLOW!
    let payload_with_art_dir = json!({
        "cwd": ws.to_string_lossy(),
        "conversationId": fresh_conv,
        "artifactDirectoryPath": fresh_dir.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "TargetFile": fresh_artifact.to_string_lossy(),
                "CodeContent": "# Fresh Plan\n"
            }
        }
    });
    let dec_with_art = evaluate_pre_tool_use_for_harness(
        HarnessId::Antigravity,
        &payload_with_art_dir,
        None,
        Some(&home),
    );
    assert_eq!(
        dec_with_art.decision, "allow",
        "fresh conversation with artifactDirectoryPath must allow: {dec_with_art:?}"
    );

    // Dangling symlink at `brain/<danglingConvId>` MUST still DENY!
    let dangling_dir = agy_brain_root.join(dangling_conv);
    symlink(home.join("nonexistent-secret-target"), &dangling_dir).unwrap();
    let payload_dangling = json!({
        "cwd": ws.to_string_lossy(),
        "conversationId": dangling_conv,
        "artifactDirectoryPath": dangling_dir.to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "TargetFile": dangling_dir.join("plan.md").to_string_lossy(),
                "CodeContent": "tamper"
            }
        }
    });
    assert_eq!(
        evaluate_pre_tool_use_for_harness(
            HarnessId::Antigravity,
            &payload_dangling,
            None,
            Some(&home),
        )
        .decision,
        "deny",
        "dangling symlink at brain/<convId> must be denied"
    );

    let _ = fs::remove_dir_all(&tmp);
}
