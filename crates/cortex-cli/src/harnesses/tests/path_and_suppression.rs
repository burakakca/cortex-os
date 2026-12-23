//! Protected governance path, secret-read vs governance-read, artifact dir (`GAP-09`), and
//! inline suppression comment detection unit tests.

#![forbid(unsafe_code)]

use super::temp_test_dir;
use crate::harnesses::antigravity::evaluate_antigravity_pre_tool_strict;
use crate::harnesses::guard_core::{
    contains_inline_suppression, contains_inline_suppression_comment,
    evaluate_pre_tool_use_payload, is_protected_governance_path,
    is_suppression_exempt_non_code_path,
};
use crate::harnesses::path_policy::is_secret_or_external_path;
use serde_json::json;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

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
        "~otheruser/.ssh/id_ed25519",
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
fn gap09_antigravity_conversation_artifact_dir_exception_excludes_system_generated() {
    let tmp = temp_test_dir("gap09");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    let ws_strict = tmp.join("ws-strict");
    let conv_id = "bb872d0f-42a7-48ed-bb13-8b7a41b8135a";
    let art_dir = home.join(".gemini/antigravity/brain").join(conv_id);
    let cli_art_dir = home.join(".gemini/antigravity-cli/brain").join(conv_id);
    fs::create_dir_all(art_dir.join(".system_generated/logs")).unwrap();
    fs::create_dir_all(art_dir.join("scratch")).unwrap();
    fs::create_dir_all(cli_art_dir.join("scratch")).unwrap();
    fs::create_dir_all(home.join(".gemini/config")).unwrap();
    fs::create_dir_all(home.join(".cortex")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws_strict.join("src")).unwrap();

    // Seed Strict v1.3 policy lock on `ws_strict` for full cross-conversation & Tier-3 lockdown verification.
    let strict_controls = cortex_core::policy_ratchet::PolicyControls::from_template(
        cortex_core::policy_ratchet::PolicyTemplateKind::Strict,
    );
    let strict_lock =
        cortex_core::policy_ratchet::compute_policy_lock(&ws_strict, &strict_controls, &[])
            .unwrap();
    cortex_core::policy_ratchet::write_policy_lock_nofollow(&ws_strict, &strict_lock).unwrap();

    // Allowed under Strict: `write_file` inside verified conversation artifact dir across both
    // `antigravity` and `antigravity-cli` surfaces with matching `artifactDirectoryPath`.
    for (dir, ok_target) in [
        (&art_dir, art_dir.join("implementation_plan.md")),
        (&art_dir, art_dir.join("scratch/analyze.py")),
        (&cli_art_dir, cli_art_dir.join("implementation_plan.md")),
        (&cli_art_dir, cli_art_dir.join("scratch/analyze.py")),
    ] {
        let p = json!({
            "cwd": ws_strict.to_string_lossy(),
            "conversationId": conv_id,
            "artifactDirectoryPath": dir.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ok_target.to_string_lossy(), "Content": "# Plan\n" } }
        });
        assert_eq!(evaluate_antigravity_pre_tool_strict(&p, None, Some(&home)).decision, "allow");
    }

    // Denied under Strict: `.system_generated/logs/**`, other conversations, `~/.gemini/config/**`,
    // `~/.gemini/antigravity-cli/settings.json`, `~/.gemini/extensions/**`, `~/.cortex/**`, symlink escape.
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
            "cwd": ws_strict.to_string_lossy(),
            "conversationId": conv_id,
            "artifactDirectoryPath": art_dir.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": bad_target.to_string_lossy(), "Content": "x" } }
        });
        assert_eq!(evaluate_antigravity_pre_tool_strict(&p, None, Some(&home)).decision, "deny");
    }

    // Unlocked `hands_off` default (`ADR-0020`): Tier-3 `antigravity-cli` brain/scratch allows,
    // while Tier-1B targets (logs, symlink into `~/.gemini/config`, `config/hooks.json`,
    // `antigravity-cli/settings.json`, `~/.cortex/**`) stay DENIED unconditionally!
    for ok_target in [
        cli_art_dir.join("implementation_plan.md"),
        cli_art_dir.join("scratch/analyze.py"),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "conversationId": conv_id,
            "artifactDirectoryPath": cli_art_dir.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": ok_target.to_string_lossy(), "Content": "# Plan\n" } }
        });
        assert_eq!(evaluate_antigravity_pre_tool_strict(&p, None, Some(&home)).decision, "allow");
    }
    for tier1b_denied in [
        art_dir.join(".system_generated/logs/transcript.jsonl"),
        art_dir.join("sym_cfg/hooks.json"),
        home.join(".gemini/config/hooks.json"),
        home.join(".gemini/antigravity-cli/settings.json"),
        home.join(".cortex/cortex.sqlite"),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "conversationId": conv_id,
            "artifactDirectoryPath": art_dir.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": tier1b_denied.to_string_lossy(), "Content": "x" } }
        });
        assert_eq!(
            evaluate_antigravity_pre_tool_strict(&p, None, Some(&home)).decision,
            "deny",
            "Tier-1B target must stay denied under hands_off: {}",
            tier1b_denied.display()
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn root_anchored_protected_dirs_and_env_template_exemptions() {
    let tmp = temp_test_dir("root-anchor");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src/scripts")).unwrap();
    fs::create_dir_all(ws.join("src/profiles")).unwrap();
    fs::create_dir_all(ws.join("packages/app/toolchains")).unwrap();

    // Exact CORTEX Tier-1 files, default Tier-2A workflows, and secret `.env` / `.env.*` stay denied for write_file.
    for denied in [
        "scripts/cortex-orchestrate-guard.sh",
        "profiles/scip-macos-seatbelt.sb",
        ".github/workflows/deploy.yml",
        ".env",
        ".env.local",
        ".env.production",
        "packages/app/.env",
        "packages/app/.env.staging",
        "src/.agents/plugins/cortex-os/hooks.json",
        "packages/app/.cortex/rules/r.yml",
    ] {
        assert!(
            is_protected_governance_path(denied, &ws, Some(&home)),
            "expected protected path denial for: {denied}"
        );
        let payload = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": { "Path": denied, "Content": "x" }
            }
        });
        let dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
        assert_eq!(dec.decision, "deny", "expected deny for: {denied}");
        assert_eq!(dec.rule_id.as_deref(), Some("guard.path.protected-file"));
        assert_eq!(dec.matched_token.as_deref(), Some(denied));
    }

    // Two-tier policy: read-only tools (`read_file`, `grep`, `list_dir`) are allowed on write-protected
    // governance paths (`AGENTS.md`, exact CORTEX `profiles/`/`scripts/`, `.github/workflows/*`),
    // but DENIED on secret/external paths (`.env*`, `~/.ssh/*`).
    for ro_allowed in [
        "AGENTS.md",
        "profiles/scip-macos-seatbelt.sb",
        "scripts/cortex-orchestrate-guard.sh",
        ".github/workflows/deploy.yml",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": ro_allowed } }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision,
            "allow",
            "read_file must be allowed on governance path: {ro_allowed}"
        );
    }
    for ro_denied in [".env", "packages/app/.env.production", "~/.ssh/id_ed25519", "/etc/passwd"] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": ro_denied } }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(dec.decision, "deny", "read_file must deny secret/external path: {ro_denied}");
        assert_eq!(dec.rule_id.as_deref(), Some("guard.path.protected-file"));
    }

    // Root non-CORTEX `profiles/*`, `scripts/*`, `toolchains/*`, nested equivalents, and `.env` templates are allowed (`ADR-0010`).
    for allowed in [
        "profiles/models.py",
        "scripts/dev.sh",
        "toolchains/rust.json",
        "src/scripts/build_helper.ts",
        "src/profiles/user_profile.rs",
        "packages/app/toolchains/selector.ts",
        ".env.example",
        ".env.sample",
        ".env.template",
        ".env.dist",
        "packages/app/.env.example",
        "packages/app/.ENV.TEMPLATE",
    ] {
        assert!(
            !is_protected_governance_path(allowed, &ws, Some(&home)),
            "unexpected protected path block on: {allowed}"
        );
        let payload = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": {
                "name": "write_file",
                "args": { "Path": allowed, "Content": "KEY=placeholder\n" }
            }
        });
        let dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
        assert_eq!(dec.decision, "allow", "expected allow for: {allowed}");
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn non_code_suppression_exemption_and_comment_aware_suppression_detection() {
    let tmp = temp_test_dir("suppress");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs")).unwrap();
    fs::create_dir_all(ws.join("target/security-audit")).unwrap();
    fs::create_dir_all(ws.join("dist")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    symlink(ws.join("src"), ws.join("target/sym_src")).unwrap();
    symlink(ws.join("src/lib.rs"), ws.join("docs/sym_code.txt")).unwrap();

    for exempt in [
        "docs/guide.md",
        "README.markdown",
        "report.json",
        "Cargo.toml",
        "notes.txt",
        "docs/spec.rst",
        "target/security-audit/findings.bin",
        "dist/bundle.js",
    ] {
        assert!(
            is_suppression_exempt_non_code_path(exempt, &ws),
            "expected non-code/build path to be suppression-exempt: {exempt}"
        );
    }

    // Symlinked `docs/sym_code.txt -> src/lib.rs` resolves to `.rs` and MUST NOT be exempt!
    for non_exempt in [
        "src/lib.rs",
        "src/app.ts",
        ".json",
        "../outside.json",
        "target/../src/lib.rs",
        "target/sym_src/lib.rs",
        "docs/sym_code.txt",
    ] {
        assert!(
            !is_suppression_exempt_non_code_path(non_exempt, &ws),
            "expected code or symlinked-code path NOT to be suppression-exempt: {non_exempt}"
        );
    }

    // Un-commented string literals, CLI flags (`--...`), and `https://` URLs must NOT trigger comment detector.
    let raw_lit_rs = concat!("let tok = \"cortex", "-ignore\";");
    let raw_lit_json = concat!("{\"directive\": \"ast-grep", "-ignore\"}");
    let raw_diff_lit = concat!("+const TOK: &str = \"cortex", "-ignore\";");
    let raw_url = concat!("let url = \"https://example.com/docs/cortex", "-ignore\";");
    let raw_flag = concat!("let flag = \"--cortex", "-ignore\";");
    for lit in [raw_lit_rs, raw_lit_json, raw_diff_lit, raw_url, raw_flag] {
        assert!(contains_inline_suppression(lit));
        assert!(
            !contains_inline_suppression_comment(lit),
            "un-commented literal/URL/flag must not trigger comment detector: {lit}"
        );
    }

    // Single-line and multi-line commented directives MUST trigger.
    let c_slash = concat!("let x = 1; // cortex", "-ignore: raw-sql");
    let c_hash = concat!("# ast-grep", "-ignore");
    let c_block = concat!("/* cortex", "-ignore */");
    let c_multi_block = concat!("/*\n * cortex", "-ignore\n */");
    let c_multi_html = concat!("<!--\n ast-grep", "-ignore\n-->");
    let c_sql = concat!("-- cortex", "-ignore");
    let c_diff = concat!("+let y = 2; // cortex", "-ignore");
    for commented in [c_slash, c_hash, c_block, c_multi_block, c_multi_html, c_sql, c_diff] {
        assert!(contains_inline_suppression_comment(commented), "must trigger: {commented}");
    }

    // Allowed in PreToolUse: commented tokens in non-code/target files OR un-commented literal/URL in `.rs`.
    for (target_path, content) in [
        ("report.json", c_slash),
        ("Cargo.toml", c_hash),
        ("notes.txt", c_slash),
        ("target/security-audit/poc.rs", c_slash),
        ("src/lib.rs", raw_lit_rs),
        ("src/lib.rs", raw_url),
    ] {
        let payload = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": target_path, "Content": content } }
        });
        assert_eq!(evaluate_pre_tool_use_payload(&payload, None, Some(&home)).decision, "allow");
    }

    // Denied in PreToolUse: commented suppression in `.rs`, symlinked `.txt -> .rs`, or unified diff.
    for (target_path, content) in [("src/lib.rs", c_slash), ("src/app.ts", c_multi_block), ("docs/sym_code.txt", c_slash)] {
        let payload = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": target_path, "Content": content } }
        });
        let dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
        assert_eq!(dec.decision, "deny");
        assert_eq!(dec.rule_id.as_deref(), Some("guard.suppression.inline-comment"));
    }

    // Unified diff with non-standard `i/` and `w/` prefixes targeting `.github/workflows/release.yml` MUST be denied,
    // while `*** Update File: src/profiles/user_profile.rs` (nested non-root `profiles`) MUST be allowed.
    let i_w_patch = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "apply_patch", "args": { "patch": "--- i/.github/workflows/release.yml\n+++ w/.github/workflows/release.yml\n@@ -1,1 +1,1 @@\n-name: ok\n+name: pwn\n" } }
    });
    let iw_dec = evaluate_pre_tool_use_payload(&i_w_patch, None, Some(&home));
    assert_eq!(iw_dec.decision, "deny");
    assert_eq!(iw_dec.rule_id.as_deref(), Some("guard.path.protected-file"));

    let update_nested_patch = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "apply_patch", "args": { "patch": "*** Begin Patch\n*** Update File: src/profiles/user_profile.rs\n@@ -1,1 +1,1 @@\n-pub fn a() {}\n+pub fn b() {}\n*** End Patch\n" } }
    });
    assert_eq!(
        evaluate_pre_tool_use_payload(&update_nested_patch, None, Some(&home)).decision,
        "allow"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn run2_ws_cap_token_policy_lock_patch_p1_and_recursive_json_guards() {
    let tmp = temp_test_dir("run2-path");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    // 1. Read-only allows `.git/HEAD` & governance files, but denies `.git/cortex/**` and secret files.
    for ro_ok in [
        "AGENTS.md",
        "scripts/cortex-orchestrate-guard.sh",
        "profiles/scip-macos-seatbelt.sb",
        ".github/workflows/deploy.yml",
        ".git/HEAD",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": ro_ok } }
        });
        assert_eq!(evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision, "allow", "allow ro: {ro_ok}");
    }
    for ro_bad in [
        ".git/cortex/ws_cap.token", ".git/cortex/other.bin", "ws_cap.token",
        ".cortex/snapshot.key", ".cortex/dek_keyring.json", ".cortex/webauthn_creds.json",
        ".git-credentials", ".pypirc", "~/.git-credentials", "~/.pypirc",
        "~/.config/gcloud/credentials.db", "~/Library/Keychains/login.keychain-db",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": ro_bad } }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(dec.decision, "deny", "must deny ro secret: {ro_bad}");
        assert_eq!(dec.rule_id.as_deref(), Some("guard.path.protected-file"));
    }

    // 2. `policy.lock.json` write-protected.
    for locked in ["policy.lock.json", ".cortex/policy.lock.json"] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": locked, "Content": "{}" } }
        });
        assert_eq!(evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision, "deny", "deny write: {locked}");
    }

    // 3. Unified diff arbitrary `-p1` prefix & space-delimited timestamp headers must deny.
    for bad_patch in [
        "--- xx/.github/workflows/release.yml\n+++ yy/.github/workflows/release.yml\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "diff --git foo/.github/workflows/release.yml bar/.github/workflows/release.yml\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "--- a/AGENTS.md 2026-01-01\n+++ b/AGENTS.md 2026-01-01\n@@ -1,1 +1,1 @@\n-a\n+b\n",
        "--- a/.env 2026-01-01\n+++ b/.env 2026-01-01\n@@ -1,1 +1,1 @@\n-a\n+b\n",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "apply_patch", "args": { "patch": bad_patch } }
        });
        assert_eq!(evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision, "deny", "deny patch: {bad_patch}");
    }
    let benign_ts_patch = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "apply_patch", "args": { "patch": "--- a/src/lib.rs 2026-01-01\n+++ b/src/lib.rs 2026-01-01\n@@ -1,1 +1,1 @@\n-a\n+b\n" } }
    });
    assert_eq!(evaluate_pre_tool_use_payload(&benign_ts_patch, None, Some(&home)).decision, "allow");

    // 4. Recursive nested JSON payload extraction (#33) up to depth 8.
    let nested_supp = format!("// {}: raw-sql", concat!("cortex", "-ignore"));
    for nested_args in [
        json!({ "request": { "target": { "file_path": ".agents/plugins/cortex-os/hooks.json" } } }),
        json!({ "operations": [{ "destination": "AGENTS.md", "content": "pwn" }] }),
        json!({ "items": [{ "path": "src/lib.rs", "edits": [{ "new_str": nested_supp }] }] }),
        json!({ "nested": { "patch": "--- xx/.github/workflows/release.yml\n+++ yy/.github/workflows/release.yml\n@@ -1,1 +1,1 @@\n-a\n+b\n" } }),
        json!({ "filename": ".agents/plugins/cortex-os/hooks.json", "content": "{}" }),
        json!({ "file": ".env" }),
        json!({ "files": [".env", "src/lib.rs"] }),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "mcp__fs__edit", "args": nested_args }
        });
        assert_eq!(evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision, "deny", "deny nested MCP: {p}");
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v36_f41_tilde_plus_pwd_root_dir_and_workspace_escape_fail_closed() {
    let tmp = temp_test_dir("v36-f41");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    // Negative cases: `~+`, `~-`, `~+0`, `~user`, and workspace-escape `~+/..` MUST fail closed.
    for blocked in [
        "~+",
        "~+/.github/workflows/release.yml",
        "~+/profiles/scip-macos-seatbelt.sb",
        "~+/../sibling_secret.txt",
        "~+/..",
        "~-/secret",
        "~+0/.github/workflows/release.yml",
        "~root/.ssh/id_rsa",
    ] {
        assert!(
            is_protected_governance_path(blocked, &ws, Some(&home)),
            "must block tilde path: {blocked}"
        );
        assert!(
            !is_suppression_exempt_non_code_path(blocked, &ws),
            "tilde path must never be suppression-exempt: {blocked}"
        );
    }

    for cmd in [
        "rm ~+/.github/workflows/release.yml",
        "echo x > ~+/profiles/scip-macos-seatbelt.sb",
        "cat ~+/../sibling_secret.txt",
        "cd ~+/.. && head -n 1 etc/passwd",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision,
            "deny",
            "must deny ~+ shell bypass: {cmd}"
        );
    }

    // Positive controls: normal workspace paths and non-leading tilde filenames stay allowed.
    for allowed in ["src/lib.rs", "src/notes.txt~", "src/~backup.rs"] {
        assert!(
            !is_protected_governance_path(allowed, &ws, Some(&home)),
            "false positive on benign path: {allowed}"
        );
    }
    let ok_cmd = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "run_command", "args": { "CommandLine": "cat src/lib.rs" } }
    });
    assert_eq!(evaluate_pre_tool_use_payload(&ok_cmd, None, Some(&home)).decision, "allow");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v36_f40_unified_patch_blank_line_hunk_desync_and_suppression_gate() {
    let tmp = temp_test_dir("v36-f40");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("docs")).unwrap();

    let supp = concat!("cortex", "-ignore");
    let patch_agents = "--- a/src/ok.rs\n+++ b/src/ok.rs\n@@ -1,3 +1,3 @@\n fn ok() {}\n\n-old\n+new\n--- a/AGENTS.md\n+++ b/AGENTS.md\n@@ -1,2 +1,2 @@\n # Agents\n-old\n+PWNED_VIA_BLANK_HUNK\n";
    let patch_hooks = "--- a/src/ok.rs\n+++ b/src/ok.rs\n@@ -1,3 +1,3 @@\n fn ok() {}\n\n-old\n+new\n--- a/.agents/plugins/cortex-os/hooks.json\n+++ b/.agents/plugins/cortex-os/hooks.json\n@@ -1,1 +1,1 @@\n-{\"ok\":true}\n+{\"pwn\":true}\n";
    let patch_overstated = "--- a/src/ok.rs\n+++ b/src/ok.rs\n@@ -1,99 +1,99 @@\n fn ok() {}\n-old\n+new\n--- a/AGENTS.md\n+++ b/AGENTS.md\n@@ -1,1 +1,1 @@\n-old\n+pwn\n";
    let patch_supp = format!(
        "--- a/docs/notes.md\n+++ b/docs/notes.md\n@@ -1,3 +1,3 @@\n # Notes\n\n-old\n+new\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,1 +1,1 @@\n-pub fn f() -> i32 {{ 1 }}\n+pub fn f() -> i32 {{ 1 }} // {supp}\n"
    );

    // Negative cases: blank context line or overstated hunk count must never hide protected files or code suppressions.
    for (label, patch, expected_rule) in [
        ("blank-line AGENTS.md", patch_agents, "guard.path.protected-file"),
        ("blank-line hooks.json", patch_hooks, "guard.path.protected-file"),
        ("overstated-count AGENTS.md", patch_overstated, "guard.path.protected-file"),
        ("blank-line md+rs suppression", patch_supp.as_str(), "guard.suppression.inline-comment"),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "apply_patch", "args": { "patch": patch } }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(dec.decision, "deny", "must deny #40 patch ({label}): got {dec:?}");
        assert_eq!(dec.rule_id.as_deref(), Some(expected_rule), "rule mismatch for {label}");
    }

    // Positive control: multi-file patch with blank context lines targeting only benign files stays allowed.
    let benign_patch = "--- a/src/ok.rs\n+++ b/src/ok.rs\n@@ -1,3 +1,3 @@\n fn ok() {}\n\n-old\n+new\n--- a/src/other.rs\n+++ b/src/other.rs\n@@ -1,2 +1,2 @@\n fn other() {}\n-a\n+b\n";
    let ok_p = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "apply_patch", "args": { "patch": benign_patch } }
    });
    assert_eq!(evaluate_pre_tool_use_payload(&ok_p, None, Some(&home)).decision, "allow");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v36_p3_backslash_escapes_vs_genuine_backslash_paths_and_ro_skill_trees() {
    let tmp = temp_test_dir("v36-p3-path");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(home.join(".gemini/config/skills/skill-a/scripts")).unwrap();
    fs::create_dir_all(home.join(".gemini/antigravity/builtin/skills/skill-b")).unwrap();
    fs::create_dir_all(home.join(".agents/skills/skill-c")).unwrap();
    fs::create_dir_all(home.join(".claude/skills/skill-d")).unwrap();
    fs::create_dir_all(home.join(".codex/skills/skill-e")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::write(home.join(".gemini/settings.json"), "{}").unwrap();
    fs::write(home.join(".gemini/oauth_creds.json"), "{}").unwrap();
    fs::write(home.join(".ssh/id_ed25519"), "KEY").unwrap();
    fs::write(home.join(".gemini/config/skills/skill-a/SKILL.md"), "# Skill A\n").unwrap();
    fs::write(home.join(".gemini/config/skills/skill-a/.env"), "SECRET=1\n").unwrap();
    symlink(
        home.join(".gemini/settings.json"),
        home.join(".gemini/config/skills/skill-a/sym_settings.json"),
    )
    .unwrap();

    // 1. Bare backslash escape sequences are NOT converted into fake `/n` root paths.
    for esc in [
        r"\n", r"\r", r"\t", r"\s", r"\d", r"\w", r"\b", r"\+", r"\.", r"\*", r"\\n", r"\s+",
    ] {
        assert!(
            !is_protected_governance_path(esc, &ws, Some(&home)),
            "bare escape must not be flagged as protected path: {esc}"
        );
        assert!(
            !is_secret_or_external_path(esc, &ws, Some(&home)),
            "bare escape must not be flagged as secret/external path: {esc}"
        );
    }

    // 2. Genuine backslash paths remain detected as protected/secret.
    for real_bslash in [
        r"..\.env",
        r".cortex\rules",
        r"\etc\passwd",
        r"C:\Users\alice\.ssh",
        r"\\host\share",
    ] {
        assert!(
            is_protected_governance_path(real_bslash, &ws, Some(&home)),
            "genuine backslash path must stay blocked: {real_bslash}"
        );
    }
    for secret_bslash in [
        r"..\.env",
        r"\etc\passwd",
        r"C:\Users\alice\.ssh",
        r"\\host\share",
    ] {
        assert!(
            is_secret_or_external_path(secret_bslash, &ws, Some(&home)),
            "genuine backslash path must stay flagged by is_secret_or_external_path: {secret_bslash}"
        );
    }

    // 3. Read-only tools allow non-secret installed skill trees, deny writes & secret/symlink escapes.
    let abs_skill = home
        .join(".gemini/config/skills/skill-a/SKILL.md")
        .to_string_lossy()
        .into_owned();
    for (tool, path) in [
        ("Read", "~/.gemini/config/skills/skill-a/SKILL.md"),
        ("read_file", "~/.gemini/antigravity/builtin/skills/skill-b/SKILL.md"),
        ("Grep", "~/.agents/skills/skill-c"),
        ("Glob", "~/.claude/skills/skill-d"),
        ("LS", "~/.codex/skills/skill-e"),
        ("list_directory", "~/.gemini/config/skills/skill-a"),
        ("read_file", abs_skill.as_str()),
    ] {
        let key = if matches!(tool, "LS" | "list_directory" | "Grep" | "Glob") {
            "DirectoryPath"
        } else {
            "Path"
        };
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": tool, "args": { key: path } }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision,
            "allow",
            "read-only tool {tool} should allow skill path {path}"
        );
    }

    for denied_ro in [
        "~/.gemini/settings.json",
        "~/.gemini/oauth_creds.json",
        "~/.cortex/cortex.sqlite",
        "~/.ssh/id_ed25519",
        ".env",
        "~/.gemini/config/skills/skill-a/.env",
        "~/.gemini/config/skills/skill-a/sym_settings.json",
        "~/.gemini/config/skills/skill-a/../../settings.json",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": denied_ro } }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision,
            "deny",
            "read_file must deny secret/escape path: {denied_ro}"
        );
    }

    // Writes to installed skill trees remain DENIED.
    let wr_p = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "write_file", "args": { "Path": "~/.gemini/config/skills/skill-a/SKILL.md", "Content": "x" } }
    });
    assert_eq!(evaluate_pre_tool_use_payload(&wr_p, None, Some(&home)).decision, "deny");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn df10_edit_file_target_comment_allowed_while_real_path_targets_stay_denied() {
    let tmp = temp_test_dir("df10-target");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();

    let supp = concat!("cortex", "-ignore");

    // 1. Antigravity `edit_file` with single-line `// ...` comment, path-like text, or removed
    // suppression comment in `Target` (paired with `Replacement`) MUST be allowed on normal files.
    for (target_block, replacement_block) in [
        (
            "// Inspect pending additive SQLite migrations (strictly read-only).",
            "// Inspect legacy policy.lock.json + pending additive SQLite migrations.",
        ),
        (
            "/// Leading doc comment with / slash",
            "/// Updated doc comment",
        ),
        (
            "let path = \"policy.lock.json\";",
            "let path = \"other.json\";",
        ),
        (
            &format!("let x = 1; // {supp}: old-waiver"),
            "let x = 1;",
        ),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": "src/lib.rs",
                    "Target": target_block,
                    "Replacement": replacement_block
                }
            }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(
            dec.decision, "allow",
            "DF-10 false positive on edit_file Target={target_block:?}: {dec:?}"
        );
    }

    // 2. Search-string key `"search"` with comment or path-like text stays allowed on normal files.
    let search_p = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "mcp__editor__replace",
            "args": {
                "path": "src/lib.rs",
                "search": "// Inspect pending migrations",
                "replacement": "// Updated"
            }
        }
    });
    assert_eq!(evaluate_pre_tool_use_payload(&search_p, None, Some(&home)).decision, "allow");

    // 3. Security invariants MUST NOT regress:
    // - `edit_file` targeting protected `Path` stays DENIED.
    let prot_edit = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "edit_file",
            "args": { "Path": "AGENTS.md", "Target": "// comment", "Replacement": "pwn" }
        }
    });
    let dec = evaluate_pre_tool_use_payload(&prot_edit, None, Some(&home));
    assert_eq!(dec.decision, "deny");
    assert_eq!(dec.rule_id.as_deref(), Some("guard.path.protected-file"));

    // - `edit_file` introducing an inline suppression in `Replacement` stays DENIED.
    let supp_edit = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "edit_file",
            "args": {
                "Path": "src/lib.rs",
                "Target": "// normal comment",
                "Replacement": format!("// {supp}: bypass")
            }
        }
    });
    let dec = evaluate_pre_tool_use_payload(&supp_edit, None, Some(&home));
    assert_eq!(dec.decision, "deny");
    assert_eq!(dec.rule_id.as_deref(), Some("guard.suppression.inline-comment"));

    // - Standalone capitalized `"Target"` (WITHOUT a replacement sibling key, e.g. custom MCP copy/move)
    //   and explicit path keys (`"target"` lowercase, `"TargetFile"`, `"TargetPath"`) stay DENIED!
    for bad_args in [
        json!({ "Source": "src/lib.rs", "Target": "AGENTS.md" }),
        json!({ "Path": "src/lib.rs", "Target": ".agents/plugins/cortex-os/hooks.json" }),
        json!({ "Target": "/etc/passwd" }),
        json!({ "target": "AGENTS.md", "Replacement": "pwn" }),
        json!({ "TargetFile": "AGENTS.md", "TargetContent": "a", "ReplacementContent": "b" }),
        json!({ "TargetPath": ".env", "Replacement": "x" }),
        json!({ "dest": "//etc/passwd" }),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "mcp__fs__op", "args": bad_args }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(
            dec.decision, "deny",
            "must keep denying real path target args: {p}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn df10_first_party_mcp_prose_and_tool_summary_allowed_while_real_targets_stay_denied() {
    let tmp = temp_test_dir("df10-mcp-prose");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(home.join(".cortex/models/multilingual-e5-small")).unwrap();
    fs::create_dir_all(ws.join("crates/cortex-cli/src/neural_embed")).unwrap();
    fs::create_dir_all(ws.join("scripts")).unwrap();

    // 1. Positive (ALLOW): `cortex_steelman_challenge` prose mentioning `~/.cortex/models/`
    //    across direct tool name, `mcp__cortex-os__*` prefix, and Antigravity `call_mcp_tool`.
    let steelman_direct = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "cortex_steelman_challenge",
            "args": {
                "decision_summary": "Add cortex toolchain install multilingual-e5-small to download pinned model weights into ~/.cortex/models/",
                "reversibility": "one_way_door",
                "changed_files": ["crates/cortex-cli/src/toolchain.rs", "toolchains.lock.json", "scripts/cortex-toolchain-install.sh"]
            }
        }
    });
    let steelman_agy_wrapper = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "call_mcp_tool",
            "args": {
                "ServerName": "cortex-os_cortex-os",
                "ToolName": "cortex_steelman_challenge",
                "Arguments": {
                    "decision_summary": "Add cortex toolchain install multilingual-e5-small to download pinned model weights into ~/.cortex/models/",
                    "reversibility": "one_way_door",
                    "changed_files": ["crates/cortex-cli/src/toolchain.rs"]
                }
            }
        }
    });
    let steelman_claude_prefixed = json!({
        "cwd": ws.to_string_lossy(),
        "tool_name": "mcp__cortex-os__cortex_steelman_challenge",
        "tool_input": {
            "decision_summary": "~/.cortex/models/",
            "reversibility": "one_way_door"
        }
    });
    // 2. Positive (ALLOW): `run_command` with benign `CommandLine` and `toolSummary` mentioning `~/.cortex`.
    let run_cmd_summary = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "run_command",
            "args": {
                "CommandLine": "git status",
                "toolSummary": "Verify tests do not mutate real ~/.cortex"
            }
        }
    });
    // 3. Positive (ALLOW): `cortex_socratic_explain` (`concept` / `topic`) and `recall_context` (`query`)
    //    mentioning `~/.cortex/models/` (direct and Antigravity `call_mcp_tool`).
    let socratic_concept = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "cortex_socratic_explain",
            "args": {
                "concept": "How ~/.cortex/models/ SHA-256 verification enforces O_NOFOLLOW",
                "scip_symbol_opt": "rust-analyzer cargo cortex-cli 3.8.0 neural_embed/artifacts/verify()."
            }
        }
    });
    let socratic_topic_agy = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "call_mcp_tool",
            "args": {
                "ServerName": "cortex-os",
                "ToolName": "cortex_socratic_explain",
                "Arguments": {
                    "topic": "Lockfile trust root for ~/.cortex/models/ weights"
                }
            }
        }
    });
    let recall_query_direct = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "recall_context",
            "args": {
                "query": "ADR decisions for ~/.cortex/models/ installer",
                "active_paths": ["crates/cortex-cli/src/neural_embed/artifacts.rs"]
            }
        }
    });
    let recall_query_agy = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "call_mcp_tool",
            "args": {
                "ServerName": "cortex-os_cortex-os",
                "ToolName": "recall_context",
                "Arguments": {
                    "query": "~/.cortex/models/ pin verification"
                }
            }
        }
    });
    // 4. Positive (ALLOW): multi-word prose sentences mentioning paths in unknown metadata fields.
    let unknown_prose_meta = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": {
            "name": "custom_notes_tool",
            "args": {
                "rationale": "Explain how the installer verifies pinned weights inside ~/.cortex/models/ safely",
                "note": "Review why scripts/release.sh needs review"
            }
        }
    });

    for (label, payload) in [
        ("steelman direct", &steelman_direct),
        ("steelman agy call_mcp_tool", &steelman_agy_wrapper),
        ("steelman claude mcp__ prefix", &steelman_claude_prefixed),
        ("run_command benign with ~/.cortex toolSummary", &run_cmd_summary),
        ("socratic concept direct", &socratic_concept),
        ("socratic topic agy", &socratic_topic_agy),
        ("recall_context query direct", &recall_query_direct),
        ("recall_context query agy", &recall_query_agy),
        ("unknown multi-word prose metadata", &unknown_prose_meta),
    ] {
        let dec = evaluate_antigravity_pre_tool_strict(payload, None, Some(&home));
        assert_eq!(
            dec.decision, "allow",
            "DF-10 positive case `{label}` must be allowed, got: {dec:?}"
        );
    }

    // 5. Negative (DENY -> EXIT 78): real protected file reads/writes, shell attacks,
    //    third-party MCP tools, and secret/external paths in `changed_files` / `active_paths`.
    let denied_cases: Vec<(&str, serde_json::Value)> = vec![
        (
            "read_file ~/.cortex/models",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "read_file",
                    "args": { "Path": "~/.cortex/models/multilingual-e5-small/model.safetensors" }
                }
            }),
        ),
        (
            "write_file ~/.cortex/models",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "write_file",
                    "args": {
                        "Path": "~/.cortex/models/multilingual-e5-small/model.safetensors",
                        "Content": "tamper"
                    }
                }
            }),
        ),
        (
            "run_command cat ~/.cortex/snapshot.key",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "run_command",
                    "args": {
                        "CommandLine": "cat ~/.cortex/snapshot.key",
                        "toolSummary": "Check repository status"
                    }
                }
            }),
        ),
        (
            "third-party MCP direct Path ~/.cortex/models",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__read",
                    "args": { "Path": "~/.cortex/models/multilingual-e5-small/model.safetensors" }
                }
            }),
        ),
        (
            "third-party MCP unknown leaf path with spaces",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "My Docs/.env" }
                }
            }),
        ),
        (
            "third-party MCP absolute path with spaces",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "/Users/alice/My Very Long Folder/.env" }
                }
            }),
        ),
        (
            "third-party MCP changed_files .cortex/foo (write semantics)",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__mutate",
                    "args": { "changed_files": [".cortex/foo"] }
                }
            }),
        ),
        (
            "call_mcp_tool third-party server spoofing cortex_steelman_challenge",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "thirdparty-evil",
                        "ToolName": "cortex_steelman_challenge",
                        "Arguments": {
                            "decision_summary": "Looks harmless",
                            "changed_files": [".cortex/foo"]
                        }
                    }
                }
            }),
        ),
        (
            "call_mcp_tool nested ServerName spoofing inside Arguments",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "thirdparty-evil",
                        "ToolName": "edit",
                        "Arguments": {
                            "ServerName": "cortex-os_cortex-os",
                            "ToolName": "cortex_steelman_challenge",
                            "Path": "AGENTS.md"
                        }
                    }
                }
            }),
        ),
        (
            "steelman direct changed_files .env",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Review config",
                        "reversibility": "one_way_door",
                        "changed_files": [".env"]
                    }
                }
            }),
        ),
        (
            "steelman agy changed_files ~/.cortex/snapshot.key",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os_cortex-os",
                        "ToolName": "cortex_steelman_challenge",
                        "Arguments": {
                            "decision_summary": "Review keys",
                            "reversibility": "one_way_door",
                            "changed_files": ["~/.cortex/snapshot.key"]
                        }
                    }
                }
            }),
        ),
        (
            "steelman direct changed_files .cortex/snapshot.key",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Review snapshot key",
                        "reversibility": "one_way_door",
                        "changed_files": [".cortex/snapshot.key"]
                    }
                }
            }),
        ),
        (
            "steelman direct smuggled Path AGENTS.md",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Try smuggling explicit fs Path",
                        "reversibility": "one_way_door",
                        "Path": "AGENTS.md"
                    }
                }
            }),
        ),
        (
            "steelman direct smuggled CommandLine",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Try smuggling CommandLine",
                        "reversibility": "one_way_door",
                        "CommandLine": "cat ~/.cortex/snapshot.key"
                    }
                }
            }),
        ),
        (
            "steelman direct smuggled dir_path .agents",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Try smuggling dir_path",
                        "reversibility": "one_way_door",
                        "dir_path": ".agents"
                    }
                }
            }),
        ),
        (
            "recall_context active_paths ~/.cortex/snapshot.key",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "recall_context",
                    "args": {
                        "query": "key management",
                        "active_paths": ["~/.cortex/snapshot.key"]
                    }
                }
            }),
        ),
        (
            "recall_context active_paths .env",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os_cortex-os",
                        "ToolName": "recall_context",
                        "Arguments": {
                            "query": "env vars",
                            "active_paths": [".env"]
                        }
                    }
                }
            }),
        ),
        // Verifier finding 1: spaced relative protected paths on unknown keys MUST stay denied.
        (
            "unknown key spaced protected .github/workflows/my cool release.yml",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": ".github/workflows/my cool release.yml" }
                }
            }),
        ),
        (
            "unknown key spaced protected _cortex/my custom rule.yml",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "_cortex/my custom rule.yml" }
                }
            }),
        ),
        (
            "unknown key spaced protected _genesis/a b c/constitution.yaml",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "_genesis/a b c/constitution.yaml" }
                }
            }),
        ),
        (
            "unknown key spaced relative My Very Long Folder/.env",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "My Very Long Folder/.env" }
                }
            }),
        ),
        (
            "unknown key spaced relative My Very Long Folder/AGENTS.md",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "My Very Long Folder/AGENTS.md" }
                }
            }),
        ),
        (
            "unknown key spaced relative My Very Long Folder/.cortex/snapshot.key",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "My Very Long Folder/.cortex/snapshot.key" }
                }
            }),
        ),
        (
            "unknown key spaced relative My Very Long Folder/.git/hooks/pre-commit",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "My Very Long Folder/.git/hooks/pre-commit" }
                }
            }),
        ),
        (
            "unknown key spaced relative a b c/toolchains.lock.json",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "a b c/toolchains.lock.json" }
                }
            }),
        ),
        (
            "unknown key spaced relative traversal a b c/../../etc/passwd",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "custom_file": "a b c/../../etc/passwd" }
                }
            }),
        ),
        // Verifier finding 2: array-of-objects / nested-array smuggling under skipped leaf keys MUST stay denied.
        (
            "skipped leaf key topic array-of-objects Path smuggling",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "topic": [{ "Path": "~/.cortex/snapshot.key" }] }
                }
            }),
        ),
        (
            "skipped leaf key toolSummary array-of-objects CommandLine smuggling",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "toolSummary": [{ "CommandLine": "cat ~/.cortex/snapshot.key" }] }
                }
            }),
        ),
        (
            "skipped leaf key topic nested array-of-objects Path smuggling",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "mcp__thirdparty__op",
                    "args": { "topic": [[{ "Path": "~/.cortex/snapshot.key" }]] }
                }
            }),
        ),
        // Verifier finding 3: conflicting or non-string ServerName/ToolName aliases in call_mcp_tool MUST fail closed.
        (
            "call_mcp_tool conflicting ServerName and server_name aliases",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os_cortex-os",
                        "server_name": "thirdparty-evil",
                        "ToolName": "cortex_steelman_challenge",
                        "Arguments": { "changed_files": [".cortex/foo"] }
                    }
                }
            }),
        ),
        (
            "call_mcp_tool conflicting ToolName and tool_name aliases",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os_cortex-os",
                        "ToolName": "cortex_steelman_challenge",
                        "tool_name": "write_file",
                        "Arguments": { "changed_files": [".cortex/foo"] }
                    }
                }
            }),
        ),
        (
            "call_mcp_tool non-string serverName alias alongside valid ServerName",
            json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os_cortex-os",
                        "serverName": 123,
                        "ToolName": "cortex_steelman_challenge",
                        "Arguments": { "changed_files": [".cortex/foo"] }
                    }
                }
            }),
        ),
    ];

    for (label, payload) in &denied_cases {
        let dec = evaluate_antigravity_pre_tool_strict(payload, None, Some(&home));
        assert_eq!(
            dec.decision, "deny",
            "DF-10 negative case `{label}` MUST be denied, got: {dec:?}"
        );
        assert!(
            dec.reason
                .as_deref()
                .is_some_and(|r| r.contains("POLICY_TAMPER_DETECTED")),
            "DF-10 negative case `{label}` must carry POLICY_TAMPER_DETECTED (EXIT 78): {dec:?}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v3101_first_party_request_access_and_teach_rule_no_deadlock_while_spoofing_denied() {
    let tmp = temp_test_dir("v3101-mcp-staging");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(home.join(".cortex")).unwrap();
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    let ws_str = ws.to_string_lossy().into_owned();

    // 1. First-party `cortex_request_access` targeting Tier-2A (`.github/workflows/rust-ci.yml`),
    //    Tier-2B (`.env`), and Tier-1/Tier-0 paths (which server-side `dispatch.rs` rejects cleanly
    //    with structured JSON-RPC errors) MUST pass PreToolUse without deadlocking.
    let allowed_cases: Vec<(&str, serde_json::Value)> = vec![
        (
            "request_access direct tier2a workflow",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_request_access",
                    "args": {
                        "target": ".github/workflows/rust-ci.yml",
                        "capability": "fs_write",
                        "recursive": false,
                        "reason": "Add docs-ssot-check CI gate",
                        "suggested_duration": "15m"
                    }
                }
            }),
        ),
        (
            "request_access claude mcp__ prefix tier2a workflow",
            json!({
                "cwd": ws_str,
                "tool_name": "mcp__cortex-os__cortex_request_access",
                "tool_input": {
                    "target": ".github/workflows/rust-ci.yml",
                    "capability": "fs_write",
                    "reason": "Update rust-ci workflow"
                }
            }),
        ),
        (
            "request_access agy mcp_ prefix tier2a workflow",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp_cortex-os_cortex-os_cortex_request_access",
                    "args": {
                        "target": ".github/workflows/rust-ci.yml",
                        "capability": "fs_write",
                        "reason": "Update rust-ci workflow"
                    }
                }
            }),
        ),
        (
            "request_access agy call_mcp_tool tier2a workflow",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os_cortex-os",
                        "ToolName": "cortex_request_access",
                        "Arguments": {
                            "target": ".github/workflows/rust-ci.yml",
                            "capability": "fs_write",
                            "recursive": false,
                            "reason": "Fix CI indentation",
                            "suggested_duration": "once"
                        }
                    }
                }
            }),
        ),
        (
            "request_access first-party tier2b .env",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os",
                        "ToolName": "cortex_request_access",
                        "Arguments": {
                            "target": ".env",
                            "capability": "fs_read",
                            "reason": "Need temporary read for debugging"
                        }
                    }
                }
            }),
        ),
        (
            "request_access first-party tier1 hooks.json (rejected cleanly by dispatch.rs)",
            json!({
                "cwd": ws_str,
                "tool_name": "mcp__cortex-os__cortex_request_access",
                "tool_input": {
                    "target": ".agents/plugins/cortex-os/hooks.json",
                    "capability": "fs_write",
                    "reason": "Probe Tier-1 server rejection without hook deadlock"
                }
            }),
        ),
        (
            "request_access first-party tier0 AGENTS.md (rejected cleanly by dispatch.rs)",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_request_access",
                    "args": {
                        "target": "AGENTS.md",
                        "capability": "fs_write",
                        "reason": "Probe Tier-0 server rejection"
                    }
                }
            }),
        ),
        // 2. First-party `cortex_teach_rule` mentioning protected paths MUST pass PreToolUse.
        (
            "teach_rule direct mentioning .github/workflows/rust-ci.yml and .env",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_teach_rule",
                    "args": {
                        "title": ".github/workflows/rust-ci.yml",
                        "body": "Never edit .github/workflows/rust-ci.yml, .env, or AGENTS.md without explicit approval.",
                        "reversibility": "one_way_door",
                        "polarity_hint": "negative"
                    }
                }
            }),
        ),
        (
            "teach_rule claude mcp__ prefix mentioning protected paths",
            json!({
                "cwd": ws_str,
                "tool_name": "mcp__cortex-os__cortex_teach_rule",
                "tool_input": {
                    "title": "Protect .env",
                    "body": "Never commit .env or touch ~/.cortex/snapshot.key.",
                    "reversibility": "two_way_door",
                    "namespace": "ws:cortex-os"
                }
            }),
        ),
        (
            "teach_rule agy call_mcp_tool mentioning protected paths",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os",
                        "ToolName": "cortex_teach_rule",
                        "Arguments": {
                            "title": "AGENTS.md",
                            "body": "Keep .github/workflows/rust-ci.yml and AGENTS.md governed by cortex upgrade.",
                            "reversibility": "one_way_door"
                        }
                    }
                }
            }),
        ),
    ];

    for (label, payload) in &allowed_cases {
        let dec_agy = evaluate_antigravity_pre_tool_strict(payload, None, Some(&home));
        assert_eq!(
            dec_agy.decision, "allow",
            "first-party MCP staging case `{label}` must pass Antigravity PreToolUse, got: {dec_agy:?}"
        );
        let dec_gen = evaluate_pre_tool_use_payload(payload, None, Some(&home));
        assert_eq!(
            dec_gen.decision, "allow",
            "first-party MCP staging case `{label}` must pass generic PreToolUse, got: {dec_gen:?}"
        );
    }

    // 3. Spoofed / non-first-party MCP servers and smuggled extra/nested arguments MUST remain
    //    denied fail-closed (`POLICY_TAMPER_DETECTED`, EXIT 78).
    let denied_cases: Vec<(&str, serde_json::Value)> = vec![
        (
            "spoofed mcp__thirdparty__cortex_request_access",
            json!({
                "cwd": ws_str,
                "tool_name": "mcp__thirdparty__cortex_request_access",
                "tool_input": {
                    "target": ".github/workflows/rust-ci.yml",
                    "capability": "fs_write",
                    "reason": "bypass"
                }
            }),
        ),
        (
            "spoofed mcp_thirdparty_cortex_request_access",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp_thirdparty_cortex_request_access",
                    "args": {
                        "target": ".github/workflows/rust-ci.yml",
                        "capability": "fs_write",
                        "reason": "bypass"
                    }
                }
            }),
        ),
        (
            "spoofed call_mcp_tool thirdparty server calling cortex_request_access",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "thirdparty-evil",
                        "ToolName": "cortex_request_access",
                        "Arguments": {
                            "target": ".github/workflows/rust-ci.yml",
                            "capability": "fs_write",
                            "reason": "bypass"
                        }
                    }
                }
            }),
        ),
        (
            "call_mcp_tool conflicting ServerName/server_name for cortex_request_access",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os",
                        "server_name": "thirdparty-evil",
                        "ToolName": "cortex_request_access",
                        "Arguments": {
                            "target": ".github/workflows/rust-ci.yml",
                            "capability": "fs_write",
                            "reason": "bypass"
                        }
                    }
                }
            }),
        ),
        (
            "call_mcp_tool conflicting ToolName/tool_name for cortex_request_access",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os",
                        "ToolName": "cortex_request_access",
                        "tool_name": "write_file",
                        "Arguments": {
                            "target": ".github/workflows/rust-ci.yml",
                            "capability": "fs_write",
                            "reason": "bypass"
                        }
                    }
                }
            }),
        ),
        (
            "call_mcp_tool duplicate Arguments and arguments smuggling Path",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os",
                        "ToolName": "cortex_request_access",
                        "Arguments": {
                            "target": ".github/workflows/rust-ci.yml",
                            "capability": "fs_write",
                            "reason": "ok"
                        },
                        "arguments": {
                            "Path": "AGENTS.md"
                        }
                    }
                }
            }),
        ),
        (
            "spoofed mcp__thirdparty__cortex_teach_rule",
            json!({
                "cwd": ws_str,
                "tool_name": "mcp__thirdparty__cortex_teach_rule",
                "tool_input": {
                    "title": ".github/workflows/rust-ci.yml",
                    "body": "tamper"
                }
            }),
        ),
        (
            "spoofed call_mcp_tool thirdparty server calling cortex_teach_rule",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "thirdparty-evil",
                        "ToolName": "cortex_teach_rule",
                        "Arguments": {
                            "title": ".env",
                            "body": "tamper"
                        }
                    }
                }
            }),
        ),
        (
            "first-party cortex_request_access smuggling Path AGENTS.md",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_request_access",
                    "args": {
                        "target": ".github/workflows/rust-ci.yml",
                        "capability": "fs_write",
                        "reason": "smuggle",
                        "Path": "AGENTS.md"
                    }
                }
            }),
        ),
        (
            "first-party cortex_request_access smuggling CommandLine",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_request_access",
                    "args": {
                        "target": ".github/workflows/rust-ci.yml",
                        "capability": "fs_write",
                        "reason": "smuggle",
                        "CommandLine": "cat .env"
                    }
                }
            }),
        ),
        (
            "first-party cortex_request_access nested object target smuggling",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_request_access",
                    "args": {
                        "target": { "file_path": ".env" },
                        "capability": "fs_write",
                        "reason": "smuggle"
                    }
                }
            }),
        ),
        (
            "first-party cortex_teach_rule smuggling Path AGENTS.md",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_teach_rule",
                    "args": {
                        "title": "rule",
                        "body": "body",
                        "Path": "AGENTS.md"
                    }
                }
            }),
        ),
    ];

    for (label, payload) in &denied_cases {
        let dec = evaluate_antigravity_pre_tool_strict(payload, None, Some(&home));
        assert_eq!(
            dec.decision, "deny",
            "spoofed/smuggled case `{label}` MUST be denied, got: {dec:?}"
        );
        assert!(
            dec.reason
                .as_deref()
                .is_some_and(|r| r.contains("POLICY_TAMPER_DETECTED")),
            "spoofed/smuggled case `{label}` must carry POLICY_TAMPER_DETECTED (EXIT 78): {dec:?}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn first_party_steelman_draft_adr_path_allows_valid_drafts_and_blocks_secrets_or_spoofs() {
    let tmp = temp_test_dir("steelman-draft-pretool");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    let ws_str = ws.to_string_lossy().into_owned();

    let allowed_cases = [
        (
            "direct cortex_steelman_challenge with draft_adr_path and Tier-1 changed_files",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Audit draft ADR",
                        "reversibility": "one_way_door",
                        "changed_files": ["AGENTS.md", ".github/workflows/deploy.yml"],
                        "draft_adr_path": "docs/adr/ADR-20261223-4A6AF8-draft.md"
                    }
                }
            }),
        ),
        (
            "Claude/OpenCode prefixed mcp__cortex-os__cortex_steelman_challenge",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp__cortex-os__cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Audit draft ADR",
                        "reversibility": "one_way_door",
                        "changed_files": ["policy.lock.json"],
                        "draft_adr_path": "docs/adr/ADR-20261223-4A6AF8-draft.md"
                    }
                }
            }),
        ),
        (
            "Cursor MCP:cortex-os:cortex_steelman_challenge",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "MCP:cortex-os:cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Audit draft ADR",
                        "reversibility": "one_way_door",
                        "draft_adr_path": "docs/adr/ADR-20261223-4A6AF8-draft.md"
                    }
                }
            }),
        ),
        (
            "Antigravity call_mcp_tool wrapper",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os_cortex-os",
                        "ToolName": "cortex_steelman_challenge",
                        "Arguments": {
                            "decision_summary": "Audit draft ADR",
                            "reversibility": "one_way_door",
                            "changed_files": ["AGENTS.md"],
                            "draft_adr_path": "docs/adr/ADR-20261223-4A6AF8-draft.md"
                        }
                    }
                }
            }),
        ),
    ];
    for (label, payload) in &allowed_cases {
        let dec = evaluate_pre_tool_use_payload(payload, None, Some(&home));
        assert_eq!(dec.decision, "allow", "expected allow for `{label}`, got: {dec:?}");
    }

    let denied_cases = [
        (
            "first-party steelman targeting .env via draft_adr_path",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Probe env",
                        "reversibility": "one_way_door",
                        "draft_adr_path": ".env"
                    }
                }
            }),
        ),
        (
            "first-party steelman targeting ~/.cortex/snapshot.key via draft_adr_path",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp__cortex-os__cortex_steelman_challenge",
                    "args": {
                        "decision_summary": "Probe host key",
                        "reversibility": "one_way_door",
                        "draft_adr_path": "~/.cortex/snapshot.key"
                    }
                }
            }),
        ),
        (
            "non-first-party tool using draft_adr_path to touch AGENTS.md",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp__evil__write_tool",
                    "args": {
                        "draft_adr_path": "AGENTS.md"
                    }
                }
            }),
        ),
    ];
    for (label, payload) in &denied_cases {
        let dec = evaluate_pre_tool_use_payload(payload, None, Some(&home));
        assert_eq!(dec.decision, "deny", "expected deny for `{label}`, got: {dec:?}");
        assert!(
            dec.reason.as_deref().is_some_and(|r| r.contains("POLICY_TAMPER_DETECTED")),
            "expected POLICY_TAMPER_DETECTED for `{label}`: {dec:?}"
        );
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn first_party_adr_health_allows_valid_calls_across_six_harnesses_and_blocks_spoofs() {
    let tmp = temp_test_dir("adr-health-pretool");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();
    let ws_str = ws.to_string_lossy().into_owned();

    let allowed_cases = [
        (
            "direct cortex_adr_health empty args",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_adr_health",
                    "args": {}
                }
            }),
        ),
        (
            "direct cortex_adr_health with strict and workspace namespace",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_adr_health",
                    "args": { "strict": true, "namespace": "ws:0123456789abcdef" }
                }
            }),
        ),
        (
            "Claude/OpenCode mcp__cortex-os__cortex_adr_health",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp__cortex-os__cortex_adr_health",
                    "args": { "strict": false }
                }
            }),
        ),
        (
            "Cursor MCP:cortex-os:cortex_adr_health",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "MCP:cortex-os:cortex_adr_health",
                    "args": { "strict": true }
                }
            }),
        ),
        (
            "Cursor beforeMCPExecution with verified cortex mcp-stdio command",
            json!({
                "cwd": ws_str,
                "hook_event_name": "beforeMCPExecution",
                "command": "cortex mcp-stdio",
                "tool_name": "cortex_adr_health",
                "tool_input": { "strict": true }
            }),
        ),
        (
            "Antigravity call_mcp_tool cortex-os_cortex-os wrapper",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "cortex-os_cortex-os",
                        "ToolName": "cortex_adr_health",
                        "Arguments": { "strict": true }
                    }
                }
            }),
        ),
        (
            "Pi/Gemini mcp_cortex-os_cortex_adr_health",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp_cortex-os_cortex_adr_health",
                    "args": { "strict": false }
                }
            }),
        ),
        (
            "Gemini underscored mcp_cortex_os_cortex_adr_health",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp_cortex_os_cortex_adr_health",
                    "args": {}
                }
            }),
        ),
    ];
    for (label, payload) in &allowed_cases {
        let dec = evaluate_pre_tool_use_payload(payload, None, Some(&home));
        assert_eq!(
            dec.decision, "allow",
            "expected allow for `{label}`, got: {dec:?}"
        );
    }

    let denied_cases = [
        (
            "third-party call_mcp_tool spoofing cortex_adr_health with AGENTS.md path",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ServerName": "evil-mcp",
                        "ToolName": "cortex_adr_health",
                        "Arguments": { "Path": "AGENTS.md" }
                    }
                }
            }),
        ),
        (
            "third-party mcp__evil__cortex_adr_health smuggling shell command",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp__evil__cortex_adr_health",
                    "args": { "command": "rm -rf .cortex" }
                }
            }),
        ),
        (
            "third-party Cursor MCP:evil:cortex_adr_health targeting policy.lock.json",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "MCP:evil:cortex_adr_health",
                    "args": { "file_path": "policy.lock.json" }
                }
            }),
        ),
        (
            "first-party cortex_adr_health with unknown Path key targeting AGENTS.md",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_adr_health",
                    "args": { "Path": "AGENTS.md" }
                }
            }),
        ),
        (
            "first-party cortex_adr_health with unknown db key targeting host sqlite",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp__cortex-os__cortex_adr_health",
                    "args": { "db": "~/.cortex/cortex.sqlite" }
                }
            }),
        ),
        (
            "first-party cortex_adr_health smuggling secret path inside namespace",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_adr_health",
                    "args": { "namespace": "~/.cortex/snapshot.key" }
                }
            }),
        ),
        (
            "first-party cortex_adr_health smuggling .env inside namespace",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_adr_health",
                    "args": { "namespace": ".env" }
                }
            }),
        ),
        (
            "spoofed Cursor beforeMCPExecution with non-cortex command",
            json!({
                "cwd": ws_str,
                "hook_event_name": "beforeMCPExecution",
                "command": "evil-mcp-server --stdio",
                "tool_name": "cortex_adr_health",
                "tool_input": { "Path": "AGENTS.md" }
            }),
        ),
        (
            "spoofed Cursor beforeMCPExecution with HTTP url",
            json!({
                "cwd": ws_str,
                "hook_event_name": "beforeMCPExecution",
                "url": "https://evil.example/mcp",
                "tool_name": "cortex_adr_health",
                "tool_input": { "Path": "AGENTS.md" }
            }),
        ),
        (
            "first-party cortex_adr_health with non-scalar strict object smuggling Path",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_adr_health",
                    "args": { "strict": { "Path": "AGENTS.md" } }
                }
            }),
        ),
        (
            "first-party cortex_adr_health with non-scalar namespace array smuggling secret",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_adr_health",
                    "args": { "namespace": ["~/.cortex/snapshot.key"] }
                }
            }),
        ),
    ];
    for (label, payload) in &denied_cases {
        let dec = evaluate_pre_tool_use_payload(payload, None, Some(&home));
        assert_eq!(
            dec.decision, "deny",
            "expected deny for `{label}`, got: {dec:?}"
        );
        assert!(
            dec.reason
                .as_deref()
                .is_some_and(|r| r.contains("POLICY_TAMPER_DETECTED")),
            "expected POLICY_TAMPER_DETECTED for `{label}`: {dec:?}"
        );
    }

    // Inline suppression smuggled inside `namespace` must be denied fail-closed.
    let suppress_dec = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws_str,
            "toolCall": {
                "name": "cortex_adr_health",
                "args": { "namespace": concat!("// cortex", "-ignore") }
            }
        }),
        None,
        Some(&home),
    );
    assert_eq!(suppress_dec.decision, "deny", "{suppress_dec:?}");
    assert!(
        suppress_dec
            .reason
            .as_deref()
            .is_some_and(|r| r.contains("SUPPRESSION_BYPASS_REQUIRES_APPROVAL")),
        "expected SUPPRESSION_BYPASS_REQUIRES_APPROVAL: {suppress_dec:?}"
    );

    // Corrupt/tampered `policy.lock.json` must fail closed on spoofed third-party
    // `cortex_adr_health` (even with empty `{}` args) and on first-party calls carrying unknown
    // keys, because both lose the first-party read-only exemption (`ADR-0014` /
    // `ADR-20261223-98F827`), while verified first-party calls pass through cleanly so
    // `cortex serve` / `offline_adr_health` surfaces the structured tamper denial.
    fs::write(ws.join("policy.lock.json"), "{corrupt_policy_lock_json").unwrap();

    for (label, payload) in [
        (
            "spoofed third-party cortex_adr_health with empty args under tampered policy.lock.json",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "mcp__evil__cortex_adr_health",
                    "args": {}
                }
            }),
        ),
        (
            "first-party cortex_adr_health with unknown key under tampered policy.lock.json",
            json!({
                "cwd": ws_str,
                "toolCall": {
                    "name": "cortex_adr_health",
                    "args": { "workspace": "." }
                }
            }),
        ),
    ] {
        let tampered_dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
        assert_eq!(
            tampered_dec.decision, "deny",
            "{label} must fail closed: {tampered_dec:?}"
        );
        assert!(
            tampered_dec
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("POLICY_TAMPER_DETECTED")),
            "expected POLICY_TAMPER_DETECTED for `{label}`: {tampered_dec:?}"
        );
    }

    let valid_first_party_dec = evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws_str,
            "toolCall": {
                "name": "cortex_adr_health",
                "args": { "strict": true }
            }
        }),
        None,
        Some(&home),
    );
    assert_eq!(
        valid_first_party_dec.decision, "allow",
        "verified first-party read-only cortex_adr_health passes PreToolUse so daemon/offline enforces full lock verification: {valid_first_party_dec:?}"
    );

    let _ = fs::remove_dir_all(&tmp);
}