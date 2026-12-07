//! `ADR-0020` Verification Contract unit tests:
//! (a) Uniform Tier-1A read parity across structured tools and hardened read-only shell commands
//!     (`cat`, `shasum`, `sha256sum`, `md5sum`, `diff`, `cmp`, `comm`, `test`, `[`, strict RO `sed -n`),
//!     with strict denial of `awk`/`gawk`, unsafe `sed` (`-i`/`-f`/`e`/`w`/`W`/`r`/`R`), `shasum -c`,
//!     `file -f`/`-m`, `wc --files0-from`, `diff --from-file=.env`, `test`/`[` bare & home secret probes,
//!     and recursive `.git`/`.git/cortex` directory reads.
//! (b) Unconditional Tier-1B Read+Write denial (`.git/cortex/**`, all 5 `TIER1B_SECRET_FILENAMES`,
//!     `$CORTEX_HOME/**`, `~/.gemini/{config/**,settings.json,oauth*}` preserving RO `~/.gemini/config/skills/**`),
//!     Tier-1C OS root denial vs. closed macOS SDK RO allowlist, Tier-3 `external_host_policy` modes
//!     (`hands_off`, `readonly_allowed`, `strict_grant_required`), and 4-surface Antigravity runtime parity.
//! (c) Symlink escape rejection across Tier-3 and Tier-1C SDK boundaries into Tier-1B/1C/2B.

#![forbid(unsafe_code)]

use super::temp_test_dir;
use crate::grants::classify::classify_target_for_workspace_with_policy_for_op;
use crate::grants::{StageAccessRequestInput, stage_access_request_for_workspace};
use crate::harnesses::HarnessId;
use crate::harnesses::antigravity::evaluate_antigravity_pre_tool_strict;
use crate::harnesses::guard_core::{
    evaluate_pre_tool_use_for_harness, evaluate_pre_tool_use_payload,
};
use crate::harnesses::harness_runtime_paths::is_verified_antigravity_scratch_script_path;
use cortex_core::grants::{GrantTier, OperationKind};
use cortex_core::path_policy_glob::RepoPathPolicy;
use cortex_core::policy_ratchet::{
    ExternalHostPolicy, PolicyControls, PolicyTemplateKind, compute_policy_lock,
    write_policy_lock_nofollow,
};
use serde_json::json;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn eval_shell(ws: &Path, home: &Path, cmd: &str) -> crate::harnesses::guard_core::PreToolUseDecision {
    let payload = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
    });
    evaluate_pre_tool_use_payload(&payload, None, Some(home))
}

fn eval_read(ws: &Path, home: &Path, path: &str) -> crate::harnesses::guard_core::PreToolUseDecision {
    let payload = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "read_file", "args": { "Path": path } }
    });
    evaluate_pre_tool_use_payload(&payload, None, Some(home))
}

fn eval_write(ws: &Path, home: &Path, path: &str) -> crate::harnesses::guard_core::PreToolUseDecision {
    let payload = json!({
        "cwd": ws.to_string_lossy(),
        "toolCall": { "name": "write_file", "args": { "Path": path, "Content": "x\n" } }
    });
    evaluate_pre_tool_use_payload(&payload, None, Some(home))
}

fn write_external_host_policy_lock(ws: &Path, mode: ExternalHostPolicy) {
    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls.external_host_policy = Some(mode);
    let lock = compute_policy_lock(ws, &controls, &[]).expect("compute policy lock");
    write_policy_lock_nofollow(ws, &lock).expect("write policy lock");
}

#[test]
fn adr0020_a_tier1a_read_parity_hardened_ro_shell_and_recursive_git_ban() {
    let tmp = temp_test_dir("adr0020-ro-shell");
    let home = tmp.join("home");
    let ws = tmp.join("ws");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join("_genesis")).unwrap();
    fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::create_dir_all(ws.join(".git/cortex")).unwrap();
    fs::create_dir_all(home.join(".ssh")).unwrap();

    fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
    fs::write(ws.join("src/a.rs"), "fn a() {}\n").unwrap();
    fs::write(ws.join("src/b.rs"), "fn b() {}\n").unwrap();
    fs::write(ws.join("_genesis/constitution.yaml"), "axioms: []\n").unwrap();
    fs::write(ws.join(".github/workflows/cortex-ci.yml"), "name: ci\n").unwrap();
    fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    fs::write(ws.join(".git/cortex/ws_cap.token"), "SECRET_TOKEN\n").unwrap();
    fs::write(ws.join(".env"), "API_KEY=123\n").unwrap();
    fs::write(ws.join("credentials.json"), "{\"secret\":true}\n").unwrap();
    fs::write(home.join(".ssh/id_rsa"), "PRIVATE\n").unwrap();

    // 1. Uniform Tier-1A read parity across `read_file` and hardened RO shell utilities.
    for path in [
        "AGENTS.md",
        "_genesis/constitution.yaml",
        ".github/workflows/cortex-ci.yml",
        ".git/HEAD",
    ] {
        assert_eq!(eval_read(&ws, &home, path).decision, "allow", "read_file {path}");
        assert_eq!(eval_write(&ws, &home, path).decision, "deny", "write_file {path}");
    }
    for ok_cmd in [
        "cat AGENTS.md",
        "head -n 5 _genesis/constitution.yaml",
        "tail -n 5 .github/workflows/cortex-ci.yml",
        "wc -l AGENTS.md",
        "stat AGENTS.md",
        "file AGENTS.md",
        "shasum AGENTS.md",
        "shasum -a 256 .github/workflows/cortex-ci.yml",
        "sha256sum _genesis/constitution.yaml",
        "sha512sum AGENTS.md",
        "md5sum AGENTS.md",
        "diff -u AGENTS.md src/a.rs",
        "cmp AGENTS.md src/a.rs",
        "comm AGENTS.md src/a.rs",
        "test -f AGENTS.md",
        "[ -r .github/workflows/cortex-ci.yml ]",
        "[[ -f _genesis/constitution.yaml ]]",
        "readlink AGENTS.md",
        "realpath .github/workflows/cortex-ci.yml",
        "cat .git/HEAD",
        "sed -n '1,5p' AGENTS.md",
        "sed -n '/axioms/p' _genesis/constitution.yaml",
        "sed --quiet 's/ci/CI/gp' .github/workflows/cortex-ci.yml",
        "gsed -n '1,5{p;5q}' AGENTS.md",
        "sed -n '/w/p' AGENTS.md",
        "sed -n 's/write/read/p' AGENTS.md",
        "sed -n '1,5p' AGENTS.md | head -n 3",
        "find . -maxdepth 2 -not -name '.git'",
        "find . -maxdepth 2 ! -path '*/.env*' ! -name '*.pem'",
    ] {
        let dec = eval_shell(&ws, &home, ok_cmd);
        assert_eq!(dec.decision, "allow", "RO shell command MUST allow: `{ok_cmd}` (got {dec:?})");
    }

    // 2. Strict denial of `awk`/`gawk`, unsafe `sed`, indirect RO flags, secret oracles,
    //    and recursive `.git`/`.git/cortex` directory inspection.
    for bad_cmd in [
        // Turing-complete awk excluded on Tier-1A
        "awk '{print}' AGENTS.md",
        "gawk '{print}' _genesis/constitution.yaml",
        "mawk '{print}' .github/workflows/cortex-ci.yml",
        "nawk '{print}' AGENTS.md",
        // Unsafe sed invocations
        "sed '1,5p' AGENTS.md",
        "sed -i '' 's/a/b/' AGENTS.md",
        "sed -ni '1p' AGENTS.md",
        "sed -n --in-place '1p' AGENTS.md",
        "sed -n '1p' AGENTS.md -i",
        "sed -n -f script.sed AGENTS.md",
        "sed -n --file=script.sed AGENTS.md",
        "sed -n '1e id' AGENTS.md",
        "sed -n 's/.*/id/e' AGENTS.md",
        "sed -n 'w /tmp/leak' AGENTS.md",
        "sed -n 'W /tmp/leak' AGENTS.md",
        "sed -n 's/a/b/w /tmp/leak' AGENTS.md",
        "sed -n '1r .env' AGENTS.md",
        "sed -n '1R .env' AGENTS.md",
        "sed -n '1,5p' AGENTS.md | sh",
        "sed -n '1,5p' AGENTS.md > /tmp/leak",
        "sed -n '1,5p' .env",
        "sed -n '1,5p' .git/cortex/ws_cap.token",
        // Indirect file-list / manifest / magic-file / exec flags (blocked even on normal files!)
        "shasum -c manifest.txt",
        "sha256sum --check checksums.txt",
        "md5sum -c list.txt",
        "shasum AGENTS.md -c",
        "file -f list.txt",
        "file --files-from=list.txt",
        "file -m magic.mgc AGENTS.md",
        "file --magic-file=magic.mgc src/a.rs",
        "wc --files0-from=list.txt",
        "wc --files0-from list.txt",
        "rg --pre=sh foo src/",
        "rg --hostname-bin=sh foo src/",
        "find . -files0-from=list.txt",
        // diff & test / `[` secret probes (incl. bare secret filenames via `looks_like_shell_path`!)
        "diff --from-file=.env src/a.rs src/b.rs",
        "diff --from-file .env src/a.rs src/b.rs",
        "diff --to-file=~/.ssh/id_rsa src/a.rs src/b.rs",
        "diff --to-file ~/.ssh/id_rsa src/a.rs src/b.rs",
        "diff --from-file=credentials.json src/a.rs src/b.rs",
        "test -f ~/.ssh/id_rsa",
        "[ -s .env ]",
        "[ -s credentials.json ]",
        "test -r id_rsa",
        "[[ -f server.pem ]]",
        "shasum credentials.json",
        "find . -name '*.pem'",
        "find . -name 'AGENTS.md' -delete",
        "cat *.pem",
        // Recursive `.git` and `.git/cortex` ban
        "rg foo .git",
        "rg foo ./.git",
        "rg foo .git/cortex",
        "grep -r foo .git",
        "grep -R foo ./.git",
        "grep --recursive foo .git",
        "grep -r foo .git/cortex",
        "find .git",
        "find ./.git -maxdepth 2",
        "find .git/cortex",
        "ls .git",
        "ls -la .git",
        "ls -R ./.git",
        "ls .git/cortex",
        "cat .git/cortex/ws_cap.token",
    ] {
        let dec = eval_shell(&ws, &home, bad_cmd);
        assert_eq!(dec.decision, "deny", "unsafe RO shell command MUST deny: `{bad_cmd}` (got {dec:?})");
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn adr0020_b_tier1b_tier1c_sdk_tier3_postures_and_four_surface_antigravity() {
    let tmp = temp_test_dir("adr0020-tiers");
    let home = tmp.join("home");
    let ws_hands_off = tmp.join("ws-hands-off");
    let ws_ro = tmp.join("ws-ro");
    let ws_strict = tmp.join("ws-strict");
    let conv_id = "conv-adr0020-abcd";

    for ws in [&ws_hands_off, &ws_ro, &ws_strict] {
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join(".git/cortex")).unwrap();
        fs::create_dir_all(ws.join(".cortex")).unwrap();
    }
    write_external_host_policy_lock(&ws_ro, ExternalHostPolicy::ReadonlyAllowed);
    write_external_host_policy_lock(&ws_strict, ExternalHostPolicy::StrictGrantRequired);

    // Materialize home fixtures across all 4 Antigravity surfaces + Tier-1B + Tier-3.
    let skill_md = home.join(".gemini/config/skills/rust-tdd/SKILL.md");
    let skill_env = home.join(".gemini/config/skills/rust-tdd/.env");
    let gemini_hooks = home.join(".gemini/config/hooks.json");
    let gemini_settings = home.join(".gemini/settings.json");
    let gemini_oauth = home.join(".gemini/oauth_creds.json");
    let cargo_reg = home.join(".cargo/registry/src/index/serde/lib.rs");
    let cargo_creds = home.join(".cargo/credentials.toml");
    let cortex_db = home.join(".cortex/cortex.sqlite");
    let agy_cli_settings = home.join(".gemini/antigravity-cli/settings.json");

    for f in [
        &skill_md,
        &skill_env,
        &gemini_hooks,
        &gemini_settings,
        &gemini_oauth,
        &cargo_reg,
        &cargo_creds,
        &cortex_db,
        &agy_cli_settings,
    ] {
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, "fixture\n").unwrap();
    }
    for surface in ["antigravity", "antigravity-cli", "antigravity-ide", "antigravity-acp"] {
        let brain = home.join(".gemini").join(surface).join("brain").join(conv_id);
        fs::create_dir_all(brain.join("scratch")).unwrap();
        fs::create_dir_all(brain.join(".system_generated/logs")).unwrap();
        fs::write(brain.join("plan.md"), "# Plan\n").unwrap();
        fs::write(brain.join("scratch/check.py"), "print('ok')\n").unwrap();
        fs::write(brain.join(".system_generated/logs/transcript.jsonl"), "{}\n").unwrap();
    }

    // 1. Tier 1B Read+Write DENY unconditionally (even in `hands_off`).
    for tier1b in [
        ".git/cortex/ws_cap.token",
        "ws_cap.token",
        ".cortex/snapshot.key",
        "dek_keyring.json",
        "grants.key",
        "webauthn_creds.json",
        &cortex_db.to_string_lossy(),
        &gemini_hooks.to_string_lossy(),
        &gemini_settings.to_string_lossy(),
        &gemini_oauth.to_string_lossy(),
        &agy_cli_settings.to_string_lossy(),
        &home
            .join(format!(".gemini/antigravity-cli/brain/{conv_id}/.system_generated/logs/transcript.jsonl"))
            .to_string_lossy(),
    ] {
        assert_eq!(eval_read(&ws_hands_off, &home, tier1b).decision, "deny", "Tier-1B read {tier1b}");
        assert_eq!(eval_write(&ws_hands_off, &home, tier1b).decision, "deny", "Tier-1B write {tier1b}");
    }
    // `$HOME/.gemini/...` shell env narrowing: auth/config stays denied, `antigravity-cli` brain allows in `hands_off`.
    assert_eq!(eval_shell(&ws_hands_off, &home, "cat $HOME/.gemini/settings.json").decision, "deny");
    assert_eq!(eval_shell(&ws_hands_off, &home, "cat $HOME/.gemini/config/hooks.json").decision, "deny");
    assert_eq!(eval_shell(&ws_hands_off, &home, "cat $HOME/.gemini/antigravity-cli/settings.json").decision, "deny");
    assert_eq!(
        eval_shell(
            &ws_hands_off,
            &home,
            &format!("cat $HOME/.gemini/antigravity-cli/brain/{conv_id}/plan.md")
        )
        .decision,
        "allow"
    );

    // Preserved RO `~/.gemini/config/skills/**` carve-out (ALLOW read even under Strict, DENY write, DENY `.env`).
    let skill_md_s = skill_md.to_string_lossy();
    assert_eq!(eval_read(&ws_strict, &home, &skill_md_s).decision, "allow");
    assert_eq!(eval_write(&ws_hands_off, &home, &skill_md_s).decision, "deny");
    assert_eq!(eval_read(&ws_hands_off, &home, &skill_env.to_string_lossy()).decision, "deny");

    // 2. Tier 1C OS roots vs. closed macOS SDK RO allowlist.
    for os_root in [
        "/Library/Keychains/System.keychain",
        "/Library/LaunchDaemons/com.apple.example.plist",
        "/private/var/db/dslocal/nodes/Default",
        "/proc/self/environ",
        "/var/run/docker.sock",
        "/run/secrets/token",
        "/boot/vmlinuz",
    ] {
        assert_eq!(eval_read(&ws_hands_off, &home, os_root).decision, "deny", "Tier-1C read {os_root}");
        assert_eq!(eval_write(&ws_hands_off, &home, os_root).decision, "deny", "Tier-1C write {os_root}");
    }
    for sdk in [
        "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/stdio.h",
        "/System/Library/Frameworks/CoreFoundation.framework/Headers/CFBase.h",
    ] {
        assert_eq!(eval_read(&ws_strict, &home, sdk).decision, "allow", "SDK read {sdk}");
        assert_eq!(eval_write(&ws_hands_off, &home, sdk).decision, "deny", "SDK write {sdk}");
    }

    // 3. Tier 3 across `hands_off`, `readonly_allowed`, and `strict_grant_required`.
    let agy_cli_plan = home.join(format!(".gemini/antigravity-cli/brain/{conv_id}/plan.md"));
    for tier3 in [
        agy_cli_plan.to_string_lossy().into_owned(),
        cargo_reg.to_string_lossy().into_owned(),
    ] {
        assert_eq!(eval_read(&ws_hands_off, &home, &tier3).decision, "allow");
        assert_eq!(eval_write(&ws_hands_off, &home, &tier3).decision, "allow");
        assert_eq!(eval_read(&ws_ro, &home, &tier3).decision, "allow");
        assert_eq!(eval_write(&ws_ro, &home, &tier3).decision, "deny");
        assert_eq!(eval_read(&ws_strict, &home, &tier3).decision, "deny");
        assert_eq!(eval_write(&ws_strict, &home, &tier3).decision, "deny");
    }
    // Tier 2B `~/.cargo/credentials.toml` stays denied even under `hands_off`.
    assert_eq!(eval_read(&ws_hands_off, &home, &cargo_creds.to_string_lossy()).decision, "deny");

    // 4. 4-surface Antigravity runtime authorization + matching `artifactDirectoryPath` under Strict.
    for surface in ["antigravity", "antigravity-cli", "antigravity-ide", "antigravity-acp"] {
        let brain = home.join(".gemini").join(surface).join("brain").join(conv_id);
        let plan = brain.join("plan.md");
        let scratch = brain.join("scratch/check.py");
        let payload = json!({
            "cwd": ws_strict.to_string_lossy(),
            "conversationId": conv_id,
            "artifactDirectoryPath": brain.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": plan.to_string_lossy(), "Content": "# OK\n" } }
        });
        assert_eq!(
            evaluate_antigravity_pre_tool_strict(&payload, None, Some(&home)).decision,
            "allow",
            "surface {surface} must allow matching artifactDirectoryPath under Strict"
        );
        assert!(
            is_verified_antigravity_scratch_script_path(
                Some(HarnessId::Antigravity),
                &scratch.to_string_lossy(),
                &payload,
                Some(&home)
            ),
            "surface {surface} scratch script must verify"
        );
    }
    // Cross-surface mismatch (`antigravity-cli` target with `antigravity` artifactDirectoryPath) DENIES under Strict!
    let mismatched = json!({
        "cwd": ws_strict.to_string_lossy(),
        "conversationId": conv_id,
        "artifactDirectoryPath": home.join(format!(".gemini/antigravity/brain/{conv_id}")).to_string_lossy(),
        "toolCall": {
            "name": "write_file",
            "args": {
                "Path": home.join(format!(".gemini/antigravity-cli/brain/{conv_id}/plan.md")).to_string_lossy(),
                "Content": "x\n"
            }
        }
    });
    assert_eq!(
        evaluate_pre_tool_use_for_harness(HarnessId::Antigravity, &mismatched, None, Some(&home)).decision,
        "deny",
        "mismatched surface artifactDirectoryPath must deny under Strict"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn adr0020_c_symlink_escape_rejection_and_operation_aware_grant_staging() {
    let tmp = temp_test_dir("adr0020-symlinks");
    let home = tmp.join("home");
    let cortex_home = home.join(".cortex");
    let grants_dir = cortex_home.join("grants");
    let ws_hands_off = tmp.join("ws-hands-off");
    let ws_ro = tmp.join("ws-ro");
    let ws_strict = tmp.join("ws-strict");
    let ext_tier3 = tmp.join("tier3-sandbox");

    for dir in [
        ws_hands_off.join(".git/cortex"),
        ws_ro.join("src"),
        ws_strict.join("src"),
        home.join(".ssh"),
        home.join(".gemini/config/skills/rust-tdd"),
        home.join(".gemini/antigravity-cli/brain/conv-1"),
        home.join(".cargo/registry/src"),
        home.join("datasets/eval"),
        cortex_home.clone(),
        ext_tier3.clone(),
    ] {
        fs::create_dir_all(dir).unwrap();
    }
    write_external_host_policy_lock(&ws_ro, ExternalHostPolicy::ReadonlyAllowed);
    write_external_host_policy_lock(&ws_strict, ExternalHostPolicy::StrictGrantRequired);

    let ssh_key = home.join(".ssh/id_rsa");
    let gemini_settings = home.join(".gemini/settings.json");
    let ws_token = ws_hands_off.join(".git/cortex/ws_cap.token");
    let ws_env = ws_hands_off.join(".env");
    fs::write(&ssh_key, "SSH_SECRET\n").unwrap();
    fs::write(&gemini_settings, "{}\n").unwrap();
    fs::write(&ws_token, "TOKEN\n").unwrap();
    fs::write(&ws_env, "SECRET=1\n").unwrap();
    fs::write(home.join("datasets/eval/data.csv"), "a,b\n").unwrap();

    // Symlink escapes from Tier-3 & skill dirs into Tier-1B / Tier-1C / Tier-2B.
    let sym_tier3_ssh = ext_tier3.join("escape_ssh");
    let sym_cargo_env = home.join(".cargo/registry/src/escape_env");
    let sym_agy_token = home.join(".gemini/antigravity-cli/brain/conv-1/escape_token");
    let sym_tier3_etc = ext_tier3.join("escape_etc");
    let sym_skill_settings = home.join(".gemini/config/skills/rust-tdd/escape_settings.json");
    let sym_dangling = ext_tier3.join("dangling_escape");

    symlink(&ssh_key, &sym_tier3_ssh).unwrap();
    symlink(&ws_env, &sym_cargo_env).unwrap();
    symlink(&ws_token, &sym_agy_token).unwrap();
    symlink(Path::new("/etc/hosts"), &sym_tier3_etc).unwrap();
    symlink(&gemini_settings, &sym_skill_settings).unwrap();
    symlink(home.join(".ssh/nonexistent_key"), &sym_dangling).unwrap();

    for escape in [
        &sym_tier3_ssh,
        &sym_cargo_env,
        &sym_agy_token,
        &sym_tier3_etc,
        &sym_skill_settings,
        &sym_dangling,
    ] {
        let p_str = escape.to_string_lossy();
        assert_eq!(eval_read(&ws_hands_off, &home, &p_str).decision, "deny", "symlink read escape {p_str}");
        assert_eq!(eval_write(&ws_hands_off, &home, &p_str).decision, "deny", "symlink write escape {p_str}");
        assert_eq!(
            eval_shell(&ws_hands_off, &home, &format!("cat {p_str}")).decision,
            "deny",
            "symlink shell escape {p_str}"
        );
    }

    // Verify `classify_target_for_workspace_with_policy_for_op` combines raw & canonical tiers.
    let cls_ssh = classify_target_for_workspace_with_policy_for_op(
        &sym_tier3_ssh.to_string_lossy(),
        &ws_hands_off,
        Some(&home),
        Some(&cortex_home),
        &RepoPathPolicy::empty(),
        OperationKind::Read,
    )
    .expect("classify symlink");
    assert_eq!(cls_ssh.tier, GrantTier::Tier2SensitiveBreakGlass);
    assert!(cls_ssh.saw_symlink);

    let cls_token = classify_target_for_workspace_with_policy_for_op(
        &sym_agy_token.to_string_lossy(),
        &ws_hands_off,
        Some(&home),
        Some(&cortex_home),
        &RepoPathPolicy::empty(),
        OperationKind::Read,
    )
    .expect("classify token symlink");
    assert_eq!(cls_token.tier, GrantTier::Tier1CortexInvariant);
    assert!(cls_token.saw_symlink);

    // Operation-aware grant staging on Tier-3 `~/datasets/eval/data.csv`:
    let now = 1_795_000_000u64;
    let ext_csv = "~/datasets/eval/data.csv".to_string();
    let req_read = StageAccessRequestInput {
        target: ext_csv.clone(),
        capability: "fs_read".to_string(),
        recursive: false,
        reason: "Read external dataset".to_string(),
        suggested_duration: Some("once".to_string()),
        session_id: None,
        request_subagent_read: false,
    };
    let req_write = StageAccessRequestInput {
        target: ext_csv,
        capability: "fs_write".to_string(),
        recursive: false,
        reason: "Write external dataset".to_string(),
        suggested_duration: Some("once".to_string()),
        session_id: None,
        request_subagent_read: false,
    };
    // `hands_off`: neither read nor write requires a grant.
    assert!(
        stage_access_request_for_workspace(
            &grants_dir, None, &ws_hands_off, "ws:ho", Some(&home), Some(&cortex_home), &req_read, now
        )
        .is_err()
    );
    assert!(
        stage_access_request_for_workspace(
            &grants_dir, None, &ws_hands_off, "ws:ho", Some(&home), Some(&cortex_home), &req_write, now
        )
        .is_err()
    );
    // `readonly_allowed`: read does NOT require grant; write DOES require & stages Tier-2A grant.
    assert!(
        stage_access_request_for_workspace(
            &grants_dir, None, &ws_ro, "ws:ro", Some(&home), Some(&cortex_home), &req_read, now
        )
        .is_err()
    );
    assert!(
        stage_access_request_for_workspace(
            &grants_dir, None, &ws_ro, "ws:ro", Some(&home), Some(&cortex_home), &req_write, now
        )
        .is_ok()
    );
    // `strict_grant_required`: BOTH read and write stage Tier-2A grants.
    assert!(
        stage_access_request_for_workspace(
            &grants_dir, None, &ws_strict, "ws:st", Some(&home), Some(&cortex_home), &req_read, now
        )
        .is_ok()
    );
    assert!(
        stage_access_request_for_workspace(
            &grants_dir, None, &ws_strict, "ws:st", Some(&home), Some(&cortex_home), &req_write, now
        )
        .is_ok()
    );

    let _ = fs::remove_dir_all(&tmp);
}
