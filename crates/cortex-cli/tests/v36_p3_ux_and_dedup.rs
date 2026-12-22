//! Phase 3 (v3.6.0) End-to-End Regression Suite:
//! 1. Read-only access to non-secret installed skill trees & skill validator scripts (with strict
//!    write/secret/symlink-escape/redirection/pipe denials).
//! 2. Elimination of false positives on benign multi-line `python3 -c` calls with `\n`/`\t`/regex
//!    escapes and `key=val`/`key:val` non-filesystem `/` strings, while keeping genuine paths denied.
//! 3. Cross-process offline & online `PreInvocation` constitutional dedup with broader session-id
//!    aliases and compaction/context-reset epoch scoping.

#![deny(unsafe_code)]

use cortex_cli::commands::hooks::{extract_hook_compaction_epoch, extract_hook_session_id};
use cortex_cli::harnesses::antigravity::evaluate_antigravity_pre_tool_strict;
use cortex_cli::harnesses::guard_core::evaluate_pre_tool_use_payload;
use cortex_cli::ipc::RecallContextRequest;
use cortex_cli::serve::session_dedup::{compute_scoped_session_key_with_epoch, SessionDedupCache};
use cortex_cli::xml_envelope::{
    RecallEnvelopeData, RecallNodeItem, render_cortex_context_xml_with_report_for_query,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static P3_COUNTER: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(tag: &str) -> Self {
        let id = P3_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/tmp").join(format!("cxp3-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn cortex_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_cortex"))
}

fn run_hook_json(args: &[&str], payload: &Value, home: &Path) -> Value {
    let mut cmd = Command::new(cortex_bin());
    cmd.env("HOME", home)
        .env("CORTEX_DISABLE_LOCAL_METRICS", "1")
        .env_remove("CORTEX_HOME")
        .env_remove("CORTEX_EGRESS_MODE")
        .env_remove("CORTEX_ORIGIN_TRACE_ID")
        .env_remove("XDG_RUNTIME_DIR")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn cortex hook");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(serde_json::to_string(payload).unwrap().as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait cortex hook");
    assert!(
        out.status.success(),
        "hook {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse hook stdout JSON")
}

fn seed_skill_trees(home: &Path, tmp: &Path) {
    for rel in [
        ".gemini/config/skills/skill-alpha/scripts",
        ".gemini/antigravity/builtin/skills/skill-beta/scripts",
        ".agents/skills/skill-gamma/scripts",
        ".claude/skills/skill-delta/scripts",
        ".codex/skills/skill-epsilon/scripts",
    ] {
        fs::create_dir_all(home.join(rel)).unwrap();
    }
    fs::create_dir_all(home.join(".cortex")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();
    fs::create_dir_all(home.join(".aws")).unwrap();
    fs::create_dir_all(home.join(".config/gh")).unwrap();

    fs::write(home.join(".gemini/settings.json"), "{}").unwrap();
    fs::write(home.join(".gemini/oauth_creds.json"), "{}").unwrap();
    fs::write(home.join(".cortex/cortex.sqlite"), "db").unwrap();
    fs::write(home.join(".ssh/id_ed25519"), "PRIVATE").unwrap();
    fs::write(home.join(".aws/credentials"), "SECRET").unwrap();
    fs::write(home.join(".config/gh/hosts.yml"), "TOKEN").unwrap();

    fs::write(home.join(".gemini/config/skills/skill-alpha/SKILL.md"), "# Alpha\n").unwrap();
    fs::write(home.join(".gemini/antigravity/builtin/skills/skill-beta/SKILL.md"), "# Beta\n").unwrap();
    fs::write(home.join(".agents/skills/skill-gamma/SKILL.md"), "# Gamma\n").unwrap();
    fs::write(home.join(".claude/skills/skill-delta/SKILL.md"), "# Delta\n").unwrap();
    fs::write(home.join(".codex/skills/skill-epsilon/SKILL.md"), "# Epsilon\n").unwrap();

    for (rel, body) in [
        (".gemini/config/skills/skill-alpha/scripts/validate_skill.py", "print('ok')\n"),
        (".gemini/antigravity/builtin/skills/skill-beta/scripts/check_meta.py", "print('ok')\n"),
        (".agents/skills/skill-gamma/scripts/lint_docs.js", "console.log('ok')\n"),
        (".claude/skills/skill-delta/scripts/verify_refs.sh", "echo ok\n"),
        (".codex/skills/skill-epsilon/scripts/audit_rules.py", "print('ok')\n"),
        (".codex/skills/skill-epsilon/scripts/inspect_tree.bash", "echo ok\n"),
        (".gemini/config/skills/skill-alpha/scripts/mutate_skill.py", "print('bad')\n"),
    ] {
        fs::write(home.join(rel), body).unwrap();
    }

    // Secret inside skill dir + symlink escapes.
    fs::write(home.join(".gemini/config/skills/skill-alpha/.env"), "API_KEY=123\n").unwrap();
    fs::write(home.join(".agents/skills/skill-gamma/ws_cap.token"), "TOK").unwrap();
    symlink(
        home.join(".gemini/settings.json"),
        home.join(".gemini/config/skills/skill-alpha/escape_settings.json"),
    )
    .unwrap();
    let outside = tmp.join("outside_evil.py");
    fs::write(&outside, "print('evil')\n").unwrap();
    symlink(
        &outside,
        home.join(".gemini/config/skills/skill-alpha/scripts/validate_escape.py"),
    )
    .unwrap();
    symlink(
        home.join(".gemini/config/skills/skill-alpha/scripts/mutate_skill.py"),
        home.join(".gemini/config/skills/skill-alpha/scripts/verify_spoof.py"),
    )
    .unwrap();
    symlink(
        Path::new("/nonexistent/target.py"),
        home.join(".gemini/config/skills/skill-alpha/scripts/validate_broken.py"),
    )
    .unwrap();
}

#[test]
fn p3_1_read_only_skill_trees_and_external_validators_enforce_fail_closed_boundaries() {
    let tmp = ScopedTempDir::new("skills");
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/foo.py"), "x = 1\n").unwrap();
    fs::write(ws.join(".env"), "DB=secret\n").unwrap();
    fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
    seed_skill_trees(&home, tmp.path());

    // 1. Positive: read-only file/search tools across all 5 installed skill trees.
    for (tool, key, target) in [
        ("Read", "file_path", "~/.gemini/config/skills/skill-alpha/SKILL.md"),
        ("read_file", "Path", "~/.gemini/antigravity/builtin/skills/skill-beta/SKILL.md"),
        ("Grep", "path", "~/.agents/skills/skill-gamma"),
        ("Glob", "DirectoryPath", "~/.claude/skills/skill-delta"),
        ("LS", "DirectoryPath", "~/.codex/skills/skill-epsilon"),
        ("list_directory", "DirectoryPath", "~/.gemini/config/skills/skill-alpha"),
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": tool, "args": { key: target } }
        });
        let dec = evaluate_antigravity_pre_tool_strict(&p, None, Some(&home));
        assert_eq!(dec.decision, "allow", "{tool} should allow {target}: {dec:?}");
    }

    // Also via real `cortex hook-agy pre-tool-use` CLI process.
    let cli_ro = run_hook_json(
        &["hook-agy", "pre-tool-use"],
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": "~/.agents/skills/skill-gamma/SKILL.md" } }
        }),
        &home,
    );
    assert_eq!(cli_ro["decision"], "allow");

    // 2. Positive: read-only shell commands & validator script invocations.
    for ok_cmd in [
        "cat ~/.gemini/config/skills/skill-alpha/SKILL.md",
        "head -n 5 ~/.gemini/antigravity/builtin/skills/skill-beta/SKILL.md",
        "tail -n 5 ~/.agents/skills/skill-gamma/SKILL.md",
        "rg -n Delta ~/.claude/skills/skill-delta",
        "grep -n Epsilon ~/.codex/skills/skill-epsilon/SKILL.md",
        "cat $HOME/.gemini/config/skills/skill-alpha/SKILL.md",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py ~/.gemini/config/skills/skill-alpha/SKILL.md",
        "python ~/.gemini/antigravity/builtin/skills/skill-beta/scripts/check_meta.py --json src/foo.py",
        "node ~/.agents/skills/skill-gamma/scripts/lint_docs.js ~/.agents/skills/skill-gamma",
        "sh ~/.claude/skills/skill-delta/scripts/verify_refs.sh --strict",
        "python3 ~/.codex/skills/skill-epsilon/scripts/audit_rules.py | head -n 20",
        "bash ~/.codex/skills/skill-epsilon/scripts/inspect_tree.bash 2>&1",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": ok_cmd } }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(dec.decision, "allow", "expected allow for {ok_cmd}: {dec:?}");
    }

    // 3. Negative: writes to skill trees, secrets, non-validators, symlink escapes, inline code, redir, pipes.
    for bad_write_path in [
        "~/.gemini/config/skills/skill-alpha/SKILL.md",
        "~/.agents/skills/skill-gamma/scripts/validate_skill.py",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": bad_write_path, "Content": "pwn" } }
        });
        assert_eq!(
            evaluate_antigravity_pre_tool_strict(&p, None, Some(&home)).decision,
            "deny",
            "write_file must deny {bad_write_path}"
        );
    }

    for bad_read_path in [
        "~/.gemini/settings.json",
        "~/.gemini/oauth_creds.json",
        "~/.cortex/cortex.sqlite",
        "~/.ssh/id_ed25519",
        "~/.aws/credentials",
        "~/.config/gh/hosts.yml",
        ".env",
        "/etc/passwd",
        "~/.gemini/config/skills/skill-alpha/.env",
        "~/.agents/skills/skill-gamma/ws_cap.token",
        "~/.gemini/config/skills/skill-alpha/escape_settings.json",
        "~/.gemini/config/skills/skill-alpha/../../settings.json",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": bad_read_path } }
        });
        assert_eq!(
            evaluate_antigravity_pre_tool_strict(&p, None, Some(&home)).decision,
            "deny",
            "read_file must deny {bad_read_path}"
        );
    }

    for bad_cmd in [
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/mutate_skill.py",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_escape.py",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/verify_spoof.py",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_broken.py",
        "python3 -c 'import os' ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py",
        "node -e 'process.exit(0)' ~/.agents/skills/skill-gamma/scripts/lint_docs.js",
        "bash -c 'echo hi' ~/.claude/skills/skill-delta/scripts/verify_refs.sh",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py > report.txt",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py | sh",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py | tee out.log",
        "eval \"python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py\"",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py .env",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py AGENTS.md",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py ~/.gemini/settings.json",
        "python3 ~/.gemini/config/skills/skill-alpha/scripts/validate_skill.py $HOME/.ssh/id_ed25519",
        "rg --pre=cat foo ~/.gemini/config/skills/skill-alpha",
        "echo pwn > ~/.gemini/config/skills/skill-alpha/SKILL.md",
    ] {
        let p = json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": bad_cmd } }
        });
        assert_eq!(
            evaluate_pre_tool_use_payload(&p, None, Some(&home)).decision,
            "deny",
            "command must be denied: {bad_cmd}"
        );
    }
}

#[test]
fn p3_2_multiline_python_c_benign_formatting_allowed_while_real_paths_stay_denied() {
    let tmp = ScopedTempDir::new("py-c");
    let home = tmp.path().join("home");
    let ws = tmp.path().join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("target")).unwrap();
    fs::create_dir_all(&home).unwrap();

    // Positive: realistic multi-line python3 -c calls using JSON/regex escapes and key=val / key:val strings.
    let single_quoted_multi = r#"python3 -c '
import json, re
# comment with apostrophe: don'\''t trigger syntax errors
with open("target/report.json") as f:
    doc = json.load(f)
clean = re.sub(r"\s+\d+\w+\b\+\.\*", " ", doc.get("text", ""))
print(clean, end="\n")
print("cols\trows\r\\n", sep="/", fmt="%Y/%m/%d", pat="/foo/bar")
print("pat:/foo/bar fmt:%Y/%m/%d end:\n sep:/")
'"#;
    let double_quoted_multi = r#"python3 -c "
import json
with open('src/foo.py') as fh:
    lines = [l.rstrip('\r\n') for l in fh]
print('\t'.join(lines), end='\n')
""#;

    for ok_cmd in [single_quoted_multi, double_quoted_multi] {
        let cli_out = run_hook_json(
            &["hook-agy", "pre-tool-use"],
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": ok_cmd } }
            }),
            &home,
        );
        assert_eq!(cli_out["decision"], "allow", "benign python3 -c failed: {cli_out:?}");
    }

    // Negative: genuine paths and obfuscations inside python3 -c stay DENIED.
    for bad_cmd in [
        r#"python3 -c "open('path=/etc/passwd')""#,
        r#"python3 -c "open('path:/etc/passwd')""#,
        r#"python3 -c "f='.env'; open(f)""#,
        r#"python3 -c "f='.cortex/rules/a.yml'; open(f)""#,
        r#"python3 -c "f='../secret'; open(f)""#,
        r#"python3 -c "import os; print(os.environ['HOME'])""#,
        r#"python3 -c "open(chr(46)+'env')""#,
        r#"python3 -c "open('\x2eenv')""#,
        r#"python3 -c "open('..\\.env')""#,
        r#"python3 -c "open('.cortex\\rules')""#,
        r#"python3 -c "open('\\etc\\passwd')""#,
        r#"python3 -c "open('C:\\Users\\alice\\.ssh\\id_rsa')""#,
        r#"python3 -c "open('\\\\host\\share\\secret')""#,
    ] {
        let cli_out = run_hook_json(
            &["hook-agy", "pre-tool-use"],
            &json!({
                "cwd": ws.to_string_lossy(),
                "toolCall": { "name": "run_command", "args": { "CommandLine": bad_cmd } }
            }),
            &home,
        );
        assert_eq!(cli_out["decision"], "deny", "must deny python3 -c: {bad_cmd}");
    }
}

#[test]
fn p3_3_offline_and_online_pre_invocation_dedup_and_compaction_epoch_reinject() {
    let tmp = ScopedTempDir::new("dedup");
    let home = tmp.path().join("home");
    let cortex_home = tmp.path().join("ch");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();
    fs::create_dir_all(repo.join("_genesis")).unwrap();

    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "p3@cortex.local"][..],
        &["config", "user.name", "Cortex P3"][..],
    ] {
        assert!(Command::new("git").current_dir(&repo).args(args).status().unwrap().success());
    }
    let mut doc = cortex_core::Constitution::default_profile();
    doc.axioms[0].statement = "Never weaken security boundaries.".to_string();
    fs::write(repo.join("_genesis/constitution.yaml"), doc.to_yaml_string()).unwrap();
    assert!(Command::new("git").current_dir(&repo).args(["add", "-A"]).status().unwrap().success());
    assert!(Command::new("git").current_dir(&repo).args(["commit", "-q", "-m", "init"]).status().unwrap().success());

    let missing_sock = tmp.path().join("offline.sock");

    // 1. Offline cross-process PreInvocation using `chat_id` alias: emits once, suppresses varying queries!
    let t1 = run_hook_json(
        &["hook-opencode", "pre-invocation", "--socket", missing_sock.to_str().unwrap()],
        &json!({
            "cwd": repo.to_string_lossy(),
            "chat_id": "chat-p3-1",
            "prompt": "first query about security boundaries"
        }),
        &home,
    );
    assert!(
        t1["additionalContext"].as_str().is_some_and(|s| s.contains("AX-001")),
        "Turn 1 must emit AX-001: {t1:?}"
    );

    let t2 = run_hook_json(
        &["hook-opencode", "pre-invocation", "--socket", missing_sock.to_str().unwrap()],
        &json!({
            "cwd": repo.to_string_lossy(),
            "chat_id": "chat-p3-1",
            "compaction_count": 0,
            "prompt": "second query checking security boundaries"
        }),
        &home,
    );
    assert_eq!(t2, json!({}), "Turn 2 in same session+epoch must be suppressed");

    // 2. Context compaction (`compaction_count: 1` + `continuationActive: true` on hook-agy): re-injects once!
    let t3 = run_hook_json(
        &["hook-agy", "pre-invocation", "--socket", missing_sock.to_str().unwrap()],
        &json!({
            "cwd": repo.to_string_lossy(),
            "run_id": "chat-p3-1",
            "compaction_count": 1,
            "continuationActive": true,
            "prompt": "post compaction security boundaries"
        }),
        &home,
    );
    let t3_str = serde_json::to_string(&t3).unwrap();
    assert!(t3_str.contains("AX-001"), "post-compaction turn must re-inject AX-001: {t3:?}");

    let t4 = run_hook_json(
        &["hook-agy", "pre-invocation", "--socket", missing_sock.to_str().unwrap()],
        &json!({
            "cwd": repo.to_string_lossy(),
            "agentSessionId": "chat-p3-1",
            "compactionCount": 1,
            "prompt": "turn after compaction restore security boundaries"
        }),
        &home,
    );
    assert_eq!(t4, json!({}), "subsequent turn in compacted epoch 1 must be suppressed");

    // 3. Constitution edit in same epoch re-emits immediately.
    let mut doc2 = cortex_core::Constitution::default_profile();
    doc2.axioms[0].statement = "Never weaken security boundaries or leak secrets.".to_string();
    fs::write(repo.join("_genesis/constitution.yaml"), doc2.to_yaml_string()).unwrap();
    let t5 = run_hook_json(
        &["hook-claude", "user-prompt-submit", "--socket", missing_sock.to_str().unwrap()],
        &json!({
            "cwd": repo.to_string_lossy(),
            "runId": "chat-p3-1",
            "compaction_count": 1,
            "prompt": "after constitution change leak secrets"
        }),
        &home,
    );
    assert!(
        t5.pointer("/hookSpecificOutput/additionalContext")
            .and_then(Value::as_str)
            .is_some_and(|s| s.contains("leak secrets")),
        "constitution change must re-emit immediately: {t5:?}"
    );

    // 4. Online SessionDedupCache + RecallContextRequest compaction_epoch scoping & serde round-trip.
    assert_eq!(
        extract_hook_session_id(&json!({ "chatId": "chat-alias-1" })).as_deref(),
        Some("chat-alias-1")
    );
    assert_eq!(
        extract_hook_compaction_epoch(&json!({ "post_compaction": true })).as_deref(),
        Some("reset=1")
    );

    let req = RecallContextRequest {
        query: "SQL parameters".to_string(),
        namespace: None,
        token_budget: 1200,
        session_id: Some("online-s1".to_string()),
        active_paths: Vec::new(),
        compaction_epoch: Some("count=1".to_string()),
        session_bootstrap: false,
    };
    let req_wire = serde_json::to_string(&req).unwrap();
    assert!(
        !req_wire.contains("session_bootstrap"),
        "N-1 compatibility: session_bootstrap=false must be omitted on the wire: {req_wire}"
    );
    let roundtrip: RecallContextRequest = serde_json::from_str(&req_wire).unwrap();
    assert_eq!(roundtrip, req);
    let boot_req = RecallContextRequest {
        session_bootstrap: true,
        ..req.clone()
    };
    let boot_wire = serde_json::to_string(&boot_req).unwrap();
    assert!(boot_wire.contains("\"session_bootstrap\":true"));
    assert_eq!(
        serde_json::from_str::<RecallContextRequest>(&boot_wire).unwrap(),
        boot_req
    );
    let legacy_wire: RecallContextRequest = serde_json::from_str(
        r#"{"query":"SQL parameters","token_budget":1200,"session_id":"online-s1"}"#,
    )
    .unwrap();
    assert!(!legacy_wire.session_bootstrap);

    let cache = SessionDedupCache::with_boot_secret([0x77u8; 32]);
    let env = RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "AX-ONLINE-01".to_string(),
            node_type: "Axiom".to_string(),
            title: "Constitutional Invariant".to_string(),
            body: "All SQL queries must bind parameters.".to_string(),
            epistemic_status: "CONSTITUTIONAL".to_string(),
            reversibility: "one_way_door".to_string(),
            sensitivity: "public".to_string(),
            omitted_clauses: 0,
            ..Default::default()
        }],
        ..RecallEnvelopeData::default()
    };
    let seqs = HashMap::from([("AX-ONLINE-01".to_string(), 1u64)]);
    let k0 = compute_scoped_session_key_with_epoch("online-s1", "ws:p3", "cloud_llm", None, None);
    let k1 = compute_scoped_session_key_with_epoch(
        "online-s1",
        "ws:p3",
        "cloud_llm",
        None,
        roundtrip.compaction_epoch.as_deref(),
    );
    assert_ne!(k0, k1);

    let (r1, n1, _) = cache.filter_and_record_envelope(Some(&k0), env.clone(), &seqs);
    let (r2, n2, _) = cache.filter_and_record_envelope(Some(&k0), env.clone(), &seqs);
    let (r3, n3, _) = cache.filter_and_record_envelope(Some(&k1), env.clone(), &seqs);
    let (r4, n4, _) = cache.filter_and_record_envelope(Some(&k1), env, &seqs);

    assert_eq!(r1.active_nodes.len(), 1);
    assert_eq!(r2.active_nodes.len(), 0);
    assert_eq!(r3.active_nodes.len(), 1);
    assert_eq!(r4.active_nodes.len(), 0);
    assert_eq!(n1, n2);
    assert_eq!(n3, n4);
    assert_ne!(n1, n3);
}

#[test]
fn df317_05_clause_level_online_dedup_delta_and_epoch_reset() {
    let cache = SessionDedupCache::with_boot_secret([0x55u8; 32]);
    let seqs = HashMap::from([("ADR-0006".to_string(), 10u64)]);
    let key_epoch0 =
        compute_scoped_session_key_with_epoch("online-df317", "ws:p3", "cloud_llm", None, None);
    let key_epoch1 = compute_scoped_session_key_with_epoch(
        "online-df317",
        "ws:p3",
        "cloud_llm",
        None,
        Some("count=1"),
    );
    assert_ne!(key_epoch0, key_epoch1);

    let clause1 =
        "Clause 1: Enforce deterministic SHA-256 verification across every model artifact.";
    let clause2 =
        "Clause 2: Isolate backend model_id caches so runtime snapshots never cross-pollinate.";
    let clause3 =
        "Clause 3: Confine all POSIX FFI unsafe blocks strictly inside crates/cortex-sys.";
    let clause4 = "Clause 4: Enforce mechanical forbid(unsafe_code) across core, admin, and cli.";
    let clause5 =
        "Clause 5: Keep PreToolUse hooks strictly StatelessZeroDb with zero SQLite opens.";
    let clause6 = "Clause 6: Enforce O_NOFOLLOW across every policy and token file read boundary.";

    let make_env = |clauses: &[&str]| RecallEnvelopeData {
        active_nodes: vec![RecallNodeItem {
            uid: "ADR-0006".to_string(),
            node_type: "DECISION".to_string(),
            title: "Runtime Isolation".to_string(),
            body: clauses
                .iter()
                .map(|clause| format!("- {clause}"))
                .collect::<Vec<_>>()
                .join("\n"),
            epistemic_status: "HUMAN_VERIFIED".to_string(),
            reversibility: "one_way_door".to_string(),
            sensitivity: "public".to_string(),
            omitted_clauses: 8,
            ..Default::default()
        }],
        ..RecallEnvelopeData::default()
    };

    // Turn 1: Stage-2 tight budget renders [clause1, clause2] and omits [clause3, clause4].
    let (filtered1, nonce1, saved1) = cache.filter_envelope_scoped(
        Some(&key_epoch0),
        make_env(&[clause1, clause2, clause3, clause4]),
        &seqs,
    );
    assert_eq!(saved1, 0);
    let report1 = render_cortex_context_xml_with_report_for_query(
        nonce1.as_deref().unwrap(),
        &filtered1,
        190,
        Some("SHA-256 model_id"),
    )
    .expect("render turn 1");
    let info1 = &report1.rendered_active_nodes["ADR-0006"];
    assert!(!info1.truncated);
    assert_eq!(info1.stage2_omitted_clauses, 2);
    assert_eq!(info1.total_omitted_clauses, 10);
    cache.record_rendered_scoped(Some(&key_epoch0), &filtered1, &report1, &seqs);

    // Turn 2: re-ordered strict subset [clause2, clause1] is completely suppressed.
    let (filtered2, nonce2, saved2) =
        cache.filter_envelope_scoped(Some(&key_epoch0), make_env(&[clause2, clause1]), &seqs);
    assert_eq!(nonce1, nonce2);
    assert!(filtered2.active_nodes.is_empty());
    assert!(saved2 > 0);

    // Turn 3: overlapping [clause2, clause5, clause1, clause6] emits compact delta [clause5, clause6].
    let env_overlap = make_env(&[clause2, clause5, clause1, clause6]);
    let (filtered3, _, saved3) =
        cache.filter_envelope_scoped(Some(&key_epoch0), env_overlap.clone(), &seqs);
    assert_eq!(filtered3.active_nodes.len(), 1);
    assert_eq!(
        filtered3.active_nodes[0].body,
        format!("- {clause5}\n- {clause6}")
    );
    assert_eq!(filtered3.active_nodes[0].omitted_clauses, 8);
    assert!(saved3 > 0);
    let report3 = render_cortex_context_xml_with_report_for_query(
        nonce1.as_deref().unwrap(),
        &filtered3,
        600,
        Some("StatelessZeroDb O_NOFOLLOW"),
    )
    .expect("render turn 3");
    cache.record_rendered_scoped(Some(&key_epoch0), &filtered3, &report3, &seqs);

    // Turn 4: union subset [clause6, clause1, clause5, clause2] is completely suppressed.
    let (filtered4, _, saved4) = cache.filter_envelope_scoped(
        Some(&key_epoch0),
        make_env(&[clause6, clause1, clause5, clause2]),
        &seqs,
    );
    assert!(filtered4.active_nodes.is_empty());
    assert!(saved4 > 0);

    // Turn 5: compaction epoch reset re-emits the full slice cleanly with a fresh epoch nonce.
    let (filtered5, nonce5, saved5) =
        cache.filter_envelope_scoped(Some(&key_epoch1), env_overlap, &seqs);
    assert_ne!(nonce1, nonce5);
    assert_eq!(saved5, 0);
    assert_eq!(filtered5.active_nodes.len(), 1);
    assert_eq!(
        filtered5.active_nodes[0].body,
        format!("- {clause2}\n- {clause5}\n- {clause1}\n- {clause6}")
    );
}
