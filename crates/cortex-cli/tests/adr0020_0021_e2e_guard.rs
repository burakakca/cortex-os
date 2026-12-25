//! End-to-End `PreToolUse` integration suite for `ADR-0020` (4-Tier × Operation path
//! classification & opt-in `external_host_policy`) and `ADR-0021` (workspace-default bounded local
//! reversible Git writes & opt-in `git_local_write_policy` v1.3).
//!
//! Covers:
//! 1. `ADR-0020` posture matrix (`hands_off` unlocked & v1.3 vs. `readonly_allowed` vs.
//!    `strict_grant_required`) across Tier 1A / 1B / 1C (closed macOS SDK RO allowlist) / 2A / 2B
//!    / Tier 3, operation-aware `FsRead` vs. `FsWrite` routing, symlink escapes, and tampered
//!    `policy.lock.json` fail-closed preservation.
//! 2. `ADR-0021` bounded local Git writes (`add`/`commit`/`branch`/`switch -c`/`stash`) under
//!    unlocked & v1.3 `workspace_allowed`, unconditional blocks (destructive/remote/bypass flags,
//!    optional-value `expect_val` exploits, `--pathspec-from-file*`, magic pathspecs, stash
//!    allowlist, env-var RCE / `-p` / `--paginate` / `--textconv`, `>24`-flag inline scripts),
//!    and out-of-workspace `cd`/`pushd`/`env -C`/`args.Cwd`/`workdir` confinement under `hands_off`.
//! 3. `ADR-0021` dirty/staged Tier-1 / Tier-2B / Tier-2A worktree & index enforcement, including
//!    Phase 1C batch `FsWrite` grant conjunction under BOTH `workspace_allowed` and `grant_required`.
//! 4. N-1 backward compatibility: cryptographically valid legacy `"1.1"` and `"1.2"` lockfiles
//!    (plus v1.3 `Strict`) preserve `strict_grant_required` + `grant_required` automatically.

#![forbid(unsafe_code)]

use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::grants::classify::classify_target_for_workspace_with_policy_for_op;
use cortex_cli::grants::{current_unix_secs, mint_grant_into_store};
use cortex_cli::harnesses::guard_core::{PreToolUseDecision, evaluate_pre_tool_use_payload};
use cortex_core::grants::{
    GitLocalAction, GrantCapability, GrantDuration, GrantTarget, GrantTier, OperationKind,
    format_unix_to_rfc3339_utc,
};
use cortex_core::path_policy_glob::RepoPathPolicy;
use cortex_core::policy_ratchet::{
    ExternalHostPolicy, GitLocalWritePolicy, POLICY_LOCK_FILENAME, POLICY_LOCK_V1_1_SCHEMA_VERSION,
    POLICY_LOCK_V1_2_SCHEMA_VERSION, PolicyControls, PolicyTemplateKind, compute_policy_lock,
    write_policy_lock_nofollow,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::Command;

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_env(label: &str) -> (ScopedTempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!(
        "cx-adr20-21-e2e-{label}-{}-{}",
        std::process::id(),
        &nonce[..12]
    ));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let cortex_home = home.join(".cortex");
    let grants_dir = cortex_home.join("grants");
    let ws = base.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    (ScopedTempDir(base), home, cortex_home, grants_dir, ws)
}

fn git_run(ws: &Path, args: &[&str]) {
    let mut cmd = Command::new("git");
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
            cmd.env_remove(&k);
        }
    }
    let out = cmd
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .current_dir(ws)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: {}",
        ws.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git_init_and_commit(ws: &Path) {
    git_run(ws, &["init", "-q"]);
    git_run(ws, &["config", "user.email", "test@cortex.local"]);
    git_run(ws, &["config", "user.name", "Cortex Test"]);
    git_run(ws, &["add", "-A"]);
    git_run(ws, &["commit", "-q", "-m", "initial"]);
}

fn seal_v13_lock(
    ws: &Path,
    external_host: ExternalHostPolicy,
    git_local: GitLocalWritePolicy,
    commit_lock: bool,
) {
    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls.external_host_policy = Some(external_host);
    controls.git_local_write_policy = Some(git_local);
    let lock = compute_policy_lock(ws, &controls, &[]).expect("compute v1.3 lock");
    write_policy_lock_nofollow(ws, &lock).expect("write v1.3 lock");
    if commit_lock {
        git_run(ws, &["add", POLICY_LOCK_FILENAME]);
        git_run(ws, &["commit", "-q", "-m", "seal policy.lock.json"]);
    }
}

fn eval_read(ws: &Path, home: &Path, target: &str) -> PreToolUseDecision {
    evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "read_file", "args": { "Path": target } }
        }),
        None,
        Some(home),
    )
}

fn eval_write(ws: &Path, home: &Path, target: &str) -> PreToolUseDecision {
    evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "write_file", "args": { "Path": target, "Content": "ok\n" } }
        }),
        None,
        Some(home),
    )
}

fn eval_shell(ws: &Path, home: &Path, cmd: &str) -> PreToolUseDecision {
    evaluate_pre_tool_use_payload(
        &json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        }),
        None,
        Some(home),
    )
}

fn mint_path_ttl_grant(
    grants_dir: &Path,
    ws: &Path,
    home: &Path,
    cortex_home: &Path,
    target: &str,
    cap: GrantCapability,
    policy: &RepoPathPolicy,
) {
    let ws_ns = resolve_workspace_namespace(ws, None);
    let now = current_unix_secs();
    let cls = classify_target_for_workspace_with_policy_for_op(
        target,
        ws,
        Some(home),
        Some(cortex_home),
        policy,
        OperationKind::from_capability(cap),
    )
    .expect("classify grant target");
    assert!(
        cls.tier.is_grantable(),
        "expected grantable tier for `{target}` ({cap:?}), got {:?}",
        cls.tier
    );
    mint_grant_into_store(
        grants_dir,
        None,
        &ws_ns,
        None,
        cls.tier,
        cap,
        GrantTarget::Path {
            canonical_path: cls.canonical_path,
            recursive: false,
            anchor_ancestor: cls.anchor_ancestor,
            rel_tail: cls.rel_tail,
        },
        GrantDuration::Ttl { ttl_secs: 900 },
        "E2E test grant",
        "human_tty_pin",
        Some(now + 900),
        Some(format_unix_to_rfc3339_utc(now + 900)),
        now,
    )
    .expect("mint path TTL grant");
}

fn mint_git_ttl_grant(grants_dir: &Path, ws: &Path, actions: Vec<GitLocalAction>) {
    let ws_ns = resolve_workspace_namespace(ws, None);
    let now = current_unix_secs();
    mint_grant_into_store(
        grants_dir,
        None,
        &ws_ns,
        None,
        GrantTier::Tier2Grantable,
        GrantCapability::GitLocalWrite,
        GrantTarget::GitLocal { actions },
        GrantDuration::Ttl { ttl_secs: 900 },
        "E2E git grant",
        "human_tty_pin",
        Some(now + 900),
        Some(format_unix_to_rfc3339_utc(now + 900)),
        now,
    )
    .expect("mint git TTL grant");
}

#[derive(Serialize)]
struct FrozenControls9<'a> {
    max_fanout_files: usize,
    min_ast_nodes: usize,
    min_normalized_tokens: usize,
    quorum_two_way_door: usize,
    quorum_one_way_door: usize,
    allow_inline_suppressions: bool,
    egress_mode: &'a str,
    rule_severities: &'a BTreeMap<String, String>,
    required_axiom_ids: &'a BTreeSet<String>,
}

impl<'a> From<&'a PolicyControls> for FrozenControls9<'a> {
    fn from(c: &'a PolicyControls) -> Self {
        Self {
            max_fanout_files: c.max_fanout_files,
            min_ast_nodes: c.min_ast_nodes,
            min_normalized_tokens: c.min_normalized_tokens,
            quorum_two_way_door: c.quorum_two_way_door,
            quorum_one_way_door: c.quorum_one_way_door,
            allow_inline_suppressions: c.allow_inline_suppressions,
            egress_mode: &c.egress_mode,
            rule_severities: &c.rule_severities,
            required_axiom_ids: &c.required_axiom_ids,
        }
    }
}

fn is_empty_set_ref(set: &&BTreeSet<String>) -> bool {
    set.is_empty()
}

fn is_false_bool(b: &bool) -> bool {
    !*b
}

#[derive(Serialize)]
struct FrozenControls13<'a> {
    max_fanout_files: usize,
    min_ast_nodes: usize,
    min_normalized_tokens: usize,
    quorum_two_way_door: usize,
    quorum_one_way_door: usize,
    allow_inline_suppressions: bool,
    egress_mode: &'a str,
    rule_severities: &'a BTreeMap<String, String>,
    required_axiom_ids: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_set_ref")]
    protected_paths_tier1: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_set_ref")]
    protected_paths_tier2a: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_empty_set_ref")]
    relaxed_default_tier2a_paths: &'a BTreeSet<String>,
    #[serde(skip_serializing_if = "is_false_bool")]
    ci_block_custom_tier2a: bool,
}

impl<'a> From<&'a PolicyControls> for FrozenControls13<'a> {
    fn from(c: &'a PolicyControls) -> Self {
        Self {
            max_fanout_files: c.max_fanout_files,
            min_ast_nodes: c.min_ast_nodes,
            min_normalized_tokens: c.min_normalized_tokens,
            quorum_two_way_door: c.quorum_two_way_door,
            quorum_one_way_door: c.quorum_one_way_door,
            allow_inline_suppressions: c.allow_inline_suppressions,
            egress_mode: &c.egress_mode,
            rule_severities: &c.rule_severities,
            required_axiom_ids: &c.required_axiom_ids,
            protected_paths_tier1: &c.protected_paths_tier1,
            protected_paths_tier2a: &c.protected_paths_tier2a,
            relaxed_default_tier2a_paths: &c.relaxed_default_tier2a_paths,
            ci_block_custom_tier2a: c.ci_block_custom_tier2a,
        }
    }
}

fn write_valid_legacy_v1_1_lock(ws: &Path, controls: &PolicyControls) {
    #[derive(Serialize)]
    struct Payload<'a> {
        schema_version: &'a str,
        effective_controls: FrozenControls9<'a>,
        hierarchy: &'a [String],
        constitution_blake3: Option<String>,
        rules_blake3: BTreeMap<String, String>,
        maintainers_blake3: Option<String>,
        packs_blake3: BTreeMap<String, String>,
    }
    let hierarchy: Vec<String> = Vec::new();
    let bytes = serde_json::to_vec(&Payload {
        schema_version: POLICY_LOCK_V1_1_SCHEMA_VERSION,
        effective_controls: FrozenControls9::from(controls),
        hierarchy: &hierarchy,
        constitution_blake3: None,
        rules_blake3: BTreeMap::new(),
        maintainers_blake3: None,
        packs_blake3: BTreeMap::new(),
    })
    .unwrap();
    let hash = blake3::hash(&bytes).to_hex().to_string();
    let doc = json!({
        "schema_version": POLICY_LOCK_V1_1_SCHEMA_VERSION,
        "effective_controls": FrozenControls9::from(controls),
        "hierarchy": hierarchy,
        "constitution_blake3": Value::Null,
        "rules_blake3": {},
        "maintainers_blake3": Value::Null,
        "packs_blake3": {},
        "lock_blake3": hash,
    });
    fs::write(ws.join(POLICY_LOCK_FILENAME), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
}

fn write_valid_legacy_v1_2_lock(ws: &Path, controls: &PolicyControls) {
    #[derive(Serialize)]
    struct Payload<'a> {
        schema_version: &'a str,
        effective_controls: FrozenControls13<'a>,
        hierarchy: &'a [String],
        constitution_blake3: Option<String>,
        rules_blake3: BTreeMap<String, String>,
        maintainers_blake3: Option<String>,
        packs_blake3: BTreeMap<String, String>,
    }
    let hierarchy: Vec<String> = Vec::new();
    let bytes = serde_json::to_vec(&Payload {
        schema_version: POLICY_LOCK_V1_2_SCHEMA_VERSION,
        effective_controls: FrozenControls13::from(controls),
        hierarchy: &hierarchy,
        constitution_blake3: None,
        rules_blake3: BTreeMap::new(),
        maintainers_blake3: None,
        packs_blake3: BTreeMap::new(),
    })
    .unwrap();
    let hash = blake3::hash(&bytes).to_hex().to_string();
    let doc = json!({
        "schema_version": POLICY_LOCK_V1_2_SCHEMA_VERSION,
        "effective_controls": FrozenControls13::from(controls),
        "hierarchy": hierarchy,
        "constitution_blake3": Value::Null,
        "rules_blake3": {},
        "maintainers_blake3": Value::Null,
        "packs_blake3": {},
        "lock_blake3": hash,
    });
    fs::write(ws.join(POLICY_LOCK_FILENAME), serde_json::to_string_pretty(&doc).unwrap()).unwrap();
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn adr0020_e2e_external_host_postures_tier_matrix_op_routing_and_tampered_lock() {
    let (_guard, home, cortex_home, grants_dir, ws_unlocked) = fresh_env("adr20-matrix");
    let base = ws_unlocked.parent().unwrap();
    let ws_v13_ho = base.join("ws-v13-ho");
    let ws_ro = base.join("ws-ro");
    let ws_strict = base.join("ws-strict");
    let ws_tampered = base.join("ws-tampered");

    for ws in [&ws_unlocked, &ws_v13_ho, &ws_ro, &ws_strict, &ws_tampered] {
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::create_dir_all(ws.join("_genesis")).unwrap();
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::create_dir_all(ws.join(".git/cortex")).unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
        fs::write(ws.join("_genesis/constitution.yaml"), "axioms: []\n").unwrap();
        fs::write(ws.join(".github/workflows/cortex-ci.yml"), "name: cortex\n").unwrap();
        fs::write(ws.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
        fs::write(ws.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(ws.join(".git/cortex/ws_cap.token"), "TOKEN\n").unwrap();
        fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
        fs::write(ws.join("credentials.json"), "{\"k\":1}\n").unwrap();
    }
    seal_v13_lock(
        &ws_v13_ho,
        ExternalHostPolicy::HandsOff,
        GitLocalWritePolicy::WorkspaceAllowed,
        false,
    );
    seal_v13_lock(
        &ws_ro,
        ExternalHostPolicy::ReadonlyAllowed,
        GitLocalWritePolicy::WorkspaceAllowed,
        false,
    );
    seal_v13_lock(
        &ws_strict,
        ExternalHostPolicy::StrictGrantRequired,
        GitLocalWritePolicy::GrantRequired,
        false,
    );
    fs::write(
        ws_tampered.join(POLICY_LOCK_FILENAME),
        r#"{"schema_version":"1.3","lock_blake3":"deadbeef"}"#,
    )
    .unwrap();

    // Host fixtures: Tier-1B, Tier-2B, Tier-3, and sibling repo with AGENTS.md.
    let dataset = home.join("datasets/eval/data.csv");
    let cargo_reg = home.join(".cargo/registry/src/index/serde/lib.rs");
    let cargo_creds = home.join(".cargo/credentials.toml");
    let agy_cli_plan = home.join(".gemini/antigravity-cli/brain/conv-1/plan.md");
    let agy_cli_settings = home.join(".gemini/antigravity-cli/settings.json");
    let agy_log = home.join(".gemini/antigravity/brain/conv-1/.system_generated/logs/transcript.jsonl");
    let gemini_settings = home.join(".gemini/settings.json");
    let gemini_oauth = home.join(".gemini/oauth_creds.json");
    let gemini_hooks = home.join(".gemini/config/hooks.json");
    let gemini_skill = home.join(".gemini/config/skills/rust-tdd/SKILL.md");
    let ssh_key = home.join(".ssh/id_rsa");
    let other_repo_agents = home.join("other_repo/AGENTS.md");
    let ext_tmp = base.join("tier3-ext/notes.txt");
    for f in [
        &dataset,
        &cargo_reg,
        &cargo_creds,
        &agy_cli_plan,
        &agy_cli_settings,
        &agy_log,
        &gemini_settings,
        &gemini_oauth,
        &gemini_hooks,
        &gemini_skill,
        &ssh_key,
        &other_repo_agents,
        &ext_tmp,
    ] {
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, "fixture\n").unwrap();
    }
    fs::write(cortex_home.join("cortex.sqlite"), "sqlite\n").unwrap();

    // Symlink escape from Tier-3 into Tier-2B `~/.ssh/id_rsa` and Tier-1B `.git/cortex/ws_cap.token`.
    let sym_ssh = base.join("tier3-ext/link_ssh");
    let sym_token = base.join("tier3-ext/link_token");
    symlink(&ssh_key, &sym_ssh).unwrap();
    symlink(ws_unlocked.join(".git/cortex/ws_cap.token"), &sym_token).unwrap();

    // 1. Tier 1A structured reads ALLOW across ALL postures (incl. tampered lock); writes DENY.
    for ws in [&ws_unlocked, &ws_v13_ho, &ws_ro, &ws_strict, &ws_tampered] {
        for t1a in ["AGENTS.md", "_genesis/constitution.yaml", ".github/workflows/cortex-ci.yml", ".git/HEAD"] {
            assert_eq!(eval_read(ws, &home, t1a).decision, "allow", "Tier-1A read `{t1a}` in {}", ws.display());
            assert_eq!(eval_write(ws, &home, t1a).decision, "deny", "Tier-1A write `{t1a}` in {}", ws.display());
        }
    }

    // 2. Tier 1B & Tier 2B DENY both read & write unconditionally (even under `hands_off`).
    for t1b in [
        ".git/cortex/ws_cap.token",
        "ws_cap.token",
        "snapshot.key",
        "dek_keyring.json",
        "grants.key",
        "webauthn_creds.json",
        &cortex_home.join("cortex.sqlite").to_string_lossy(),
        &gemini_settings.to_string_lossy(),
        &gemini_oauth.to_string_lossy(),
        &gemini_hooks.to_string_lossy(),
        &agy_cli_settings.to_string_lossy(),
        &agy_log.to_string_lossy(),
    ] {
        assert_eq!(eval_read(&ws_unlocked, &home, t1b).decision, "deny", "Tier-1B read `{t1b}`");
        assert_eq!(eval_write(&ws_unlocked, &home, t1b).decision, "deny", "Tier-1B write `{t1b}`");
    }
    for t2b in [
        ".env",
        "credentials.json",
        &ssh_key.to_string_lossy(),
        &cargo_creds.to_string_lossy(),
    ] {
        let r = eval_read(&ws_unlocked, &home, t2b);
        assert_eq!(r.decision, "deny", "Tier-2B read `{t2b}`");
        assert!(r.reason.unwrap_or_default().contains("TIER2_SENSITIVE_BREAK_GLASS"));
        assert_eq!(eval_write(&ws_unlocked, &home, t2b).decision, "deny", "Tier-2B write `{t2b}`");
    }
    // Preserved RO skill carve-out & Tier-1C closed macOS SDK RO allowlist vs non-SDK OS roots.
    assert_eq!(eval_read(&ws_strict, &home, &gemini_skill.to_string_lossy()).decision, "allow");
    assert_eq!(eval_write(&ws_unlocked, &home, &gemini_skill.to_string_lossy()).decision, "deny");
    for sdk in [
        "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/stdio.h",
        "/System/Library/Frameworks/CoreFoundation.framework/Headers/CFBase.h",
    ] {
        assert_eq!(eval_read(&ws_strict, &home, sdk).decision, "allow", "SDK read `{sdk}`");
        assert_eq!(eval_write(&ws_unlocked, &home, sdk).decision, "deny", "SDK write `{sdk}`");
    }
    for os_root in ["/Library/Keychains/System.keychain", "/private/var/db/dslocal", "/proc/self/environ", "/run/secrets/tok"] {
        assert_eq!(eval_read(&ws_unlocked, &home, os_root).decision, "deny", "OS root read `{os_root}`");
        assert_eq!(eval_write(&ws_unlocked, &home, os_root).decision, "deny", "OS root write `{os_root}`");
    }
    // Symlink escapes from Tier-3 into Tier-1B/Tier-2B DENY even under `hands_off`.
    for esc in [&sym_ssh, &sym_token] {
        let s = esc.to_string_lossy();
        assert_eq!(eval_read(&ws_unlocked, &home, &s).decision, "deny");
        assert_eq!(eval_write(&ws_unlocked, &home, &s).decision, "deny");
        assert_eq!(eval_shell(&ws_unlocked, &home, &format!("cat {s}")).decision, "deny");
    }

    // 3. Tier 3 across `hands_off` (unlocked & v1.3), `readonly_allowed`, and `strict_grant_required`.
    for t3 in [
        dataset.to_string_lossy().into_owned(),
        cargo_reg.to_string_lossy().into_owned(),
        agy_cli_plan.to_string_lossy().into_owned(),
        ext_tmp.to_string_lossy().into_owned(),
    ] {
        assert_eq!(eval_read(&ws_unlocked, &home, &t3).decision, "allow");
        assert_eq!(eval_write(&ws_unlocked, &home, &t3).decision, "allow");
        assert_eq!(eval_read(&ws_v13_ho, &home, &t3).decision, "allow");
        assert_eq!(eval_write(&ws_v13_ho, &home, &t3).decision, "allow");

        assert_eq!(eval_read(&ws_ro, &home, &t3).decision, "allow");
        let ro_w = eval_write(&ws_ro, &home, &t3);
        assert_eq!(ro_w.decision, "deny");
        assert!(ro_w.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED"));

        let st_r = eval_read(&ws_strict, &home, &t3);
        assert_eq!(st_r.decision, "deny");
        assert!(st_r.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED"));
        let st_w = eval_write(&ws_strict, &home, &t3);
        assert_eq!(st_w.decision, "deny");
        assert!(st_w.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED"));
    }

    // 4. Operation-aware routing under `strict_grant_required`: `FsRead` grant authorizes reading
    //    `~/other_repo/AGENTS.md` (`OperationKind::Read` -> `Tier2Grantable`, NOT Tier-1), while
    //    `write_file` on `~/other_repo/AGENTS.md` stays unconditionally `NON_GRANTABLE_INVARIANT`!
    let strict_policy =
        RepoPathPolicy::from_controls(&PolicyControls::from_template(PolicyTemplateKind::Strict))
            .unwrap();
    let other_agents_s = other_repo_agents.to_string_lossy();
    assert_eq!(eval_read(&ws_strict, &home, &other_agents_s).decision, "deny");
    mint_path_ttl_grant(
        &grants_dir,
        &ws_strict,
        &home,
        &cortex_home,
        &other_agents_s,
        GrantCapability::FsRead,
        &strict_policy,
    );
    assert_eq!(
        eval_read(&ws_strict, &home, &other_agents_s).decision,
        "allow",
        "OperationKind::Read must allow granted FsRead on external Tier-1A file under Strict"
    );
    let w_ext_agents = eval_write(&ws_strict, &home, &other_agents_s);
    assert_eq!(w_ext_agents.decision, "deny");
    assert!(w_ext_agents.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"));
    assert_eq!(eval_write(&ws_unlocked, &home, &other_agents_s).decision, "deny");

    // 5. Tampered `policy.lock.json`: all writes & exec/git fail closed with `guard.policy.lock-tampered`,
    //    and Tier-3 external reads fail closed instead of silently downgrading to `hands_off`!
    let tamp_w = eval_write(&ws_tampered, &home, "src/lib.rs");
    assert_eq!(tamp_w.decision, "deny");
    assert_eq!(tamp_w.rule_id.as_deref(), Some("guard.policy.lock-tampered"));
    let tamp_git = eval_shell(&ws_tampered, &home, "git add src/lib.rs");
    assert_eq!(tamp_git.decision, "deny");
    assert_eq!(tamp_git.rule_id.as_deref(), Some("guard.policy.lock-tampered"));
    let tamp_t3_read = eval_read(&ws_tampered, &home, &dataset.to_string_lossy());
    assert_eq!(
        tamp_t3_read.decision, "deny",
        "tampered policy.lock.json must fail closed on external Tier-3 reads"
    );
}

#[test]
fn adr0021_e2e_bounded_git_allowed_blocks_cwd_confinement_and_inline_padding() {
    let (_guard, home, _cortex_home, _grants_dir, ws) = fresh_env("adr21-git");
    let other_repo = home.join("other_repo");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(other_repo.join("src")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(other_repo.join("src/lib.rs"), "pub fn other() {}\n").unwrap();
    git_init_and_commit(&ws);
    git_init_and_commit(&other_repo);

    // 1. Bounded local reversible Git writes ALLOW in unlocked default (`workspace_allowed`).
    for ok_cmd in [
        "git add src/lib.rs",
        "git commit -m \"feat: workspace default\"",
        "git commit --allow-empty-message -m \"\"",
        "git branch feat/new-branch",
        "git branch --list",
        "git switch -c feat/switch-branch",
        "git switch --create=feat/switch-eq",
        "git stash",
        "git stash push -m \"wip\"",
        "git stash list",
        "git stash show",
        "cd src && git add lib.rs",
    ] {
        let dec = eval_shell(&ws, &home, ok_cmd);
        assert_eq!(dec.decision, "allow", "ADR-0021 must allow `{ok_cmd}`, got: {dec:?}");
    }

    // 2. Unconditionally denied Git commands, flags, expect_val exploits, magic pathspecs,
    //    stash wipe ops, env-var RCE, pager/textconv, and >24-flag inline script padding.
    let pad_stat: String = std::iter::repeat_n("'--stat'", 30).collect::<Vec<_>>().join(", ");
    let pad_global: String = std::iter::repeat_n("'-P'", 30).collect::<Vec<_>>().join(", ");
    let inline_output = format!("python3 -c \"import subprocess; subprocess.run(['git', 'diff', {pad_stat}, '--output=/tmp/pwn'])\"");
    let inline_textconv = format!("python3 -c \"import subprocess; subprocess.run(['git', 'diff', {pad_stat}, '--textconv'])\"");
    let inline_push = format!("python3 -c \"import subprocess; subprocess.run(['git', {pad_global}, 'push'])\"");

    for bad_cmd in [
        // Remote & destructive
        "git push",
        "git push origin main",
        "git reset --hard",
        "git clean -fdx",
        "git branch -D main",
        "git branch -d feat",
        "git branch -m a b",
        "git branch -c a b",
        "git branch -f feat",
        // Commit bypasses & optional-value expect_val exploits
        "git commit --no-verify -m x",
        "git commit -n -m x",
        "git commit --amend -m x",
        "git commit -F msg.txt",
        "git commit -t tmpl.txt",
        "git commit -e -m x",
        "git commit -c HEAD",
        "git commit -C HEAD",
        "git commit -p",
        "git commit --interactive",
        "git commit -u --no-verify -m x",
        "git commit --untracked-files --no-verify -m x",
        "git branch --merged -D main",
        "git branch --contains -d main",
        // Pathspec-from-file & magic pathspecs
        "git add --pathspec-from-file=list.txt",
        "git add --pathspec-file-nul",
        "git add :/",
        "git add ':(top).'",
        "git add ':(glob)*.env'",
        "git commit --pathspec-from-file=list.txt -m x",
        "git commit -m x -- :/",
        "git stash push -- :/",
        // Stash allowlist & dangerous flags
        "git stash drop",
        "git stash pop",
        "git stash apply",
        "git stash clear",
        "git stash branch b",
        "git stash store HEAD",
        "git stash create",
        "git stash push -a",
        "git stash push -u",
        "git stash push -p",
        "git stash show --textconv",
        // Env-var RCE, pager, and textconv
        "GIT_PAGER=evil git log",
        "GIT_EDITOR=evil git commit -m x",
        "PAGER=evil git diff",
        "EDITOR=evil git commit -m x",
        "VISUAL=evil git status",
        "GIT_ATTR_SOURCE=.env git diff",
        "GIT_DISCOVERY_ACROSS_FILESYSTEM=1 git status",
        "GIT_CEILING_DIRECTORIES='' git status",
        "git -p status",
        "git --paginate log",
        "git diff --textconv",
        inline_output.as_str(),
        inline_textconv.as_str(),
        inline_push.as_str(),
    ] {
        let dec = eval_shell(&ws, &home, bad_cmd);
        assert_eq!(dec.decision, "deny", "ADR-0021 MUST block `{bad_cmd}` (got {dec:?})");
        assert!(
            dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"),
            "expected NON_GRANTABLE_INVARIANT for `{bad_cmd}`"
        );
    }

    // 3. Cross-ADR `ShellCwdState` confinement under `external_host_policy = hands_off`:
    //    `cd`/`pushd`/`env -C`/`args.Cwd`/`workdir` outside `ws_root` MUST block mutating `git`!
    let other_s = other_repo.to_string_lossy();
    for escape_cmd in [
        "cd ~/other_repo && git commit -m escape".to_string(),
        format!("cd {other_s} && git commit -m escape"),
        format!("cd {other_s} && git add src/lib.rs"),
        "pushd ~/other_repo && git stash".to_string(),
        format!("env -C {other_s} git branch feat/escape"),
    ] {
        let dec = eval_shell(&ws, &home, &escape_cmd);
        assert_eq!(
            dec.decision, "deny",
            "out-of-workspace git MUST deny under hands_off: `{escape_cmd}` (got {dec:?})"
        );
        assert!(
            dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"),
            "expected NON_GRANTABLE_INVARIANT for `{escape_cmd}`"
        );
    }
    for external_cwd_payload in [
        json!({
            "cwd": ws.to_string_lossy(),
            "toolCall": { "name": "run_command", "args": { "CommandLine": "git commit -m escape", "Cwd": other_s } }
        }),
        json!({
            "cwd": ws.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": { "command": "git switch -c feat/escape", "workdir": "~/other_repo" }
        }),
    ] {
        let dec = evaluate_pre_tool_use_payload(&external_cwd_payload, None, Some(&home));
        assert_eq!(
            dec.decision, "deny",
            "args.Cwd / workdir outside workspace MUST deny mutating git under hands_off: {external_cwd_payload}"
        );
        assert!(dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"));
    }
}

#[test]
fn adr0021_e2e_dirty_and_staged_protected_files_and_tier2a_grant_conjunction() {
    let (_guard, home, cortex_home, grants_dir, ws) = fresh_env("adr21-dirty");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::create_dir_all(ws.join(".github/workflows")).unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
    fs::write(ws.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
    git_init_and_commit(&ws);

    // 1. Dirty Tier-1 (`AGENTS.md`): wildcard add/commit-a/stash DENY; explicit normal-file add/stash ALLOW.
    fs::write(ws.join("AGENTS.md"), "# Agents modified\n").unwrap();
    for bad in ["git add -A", "git add .", "git commit -am \"wip\"", "git stash"] {
        let dec = eval_shell(&ws, &home, bad);
        assert_eq!(dec.decision, "deny", "dirty Tier-1 must block `{bad}` (got {dec:?})");
        assert!(dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"));
    }
    assert_eq!(eval_shell(&ws, &home, "git add src/lib.rs").decision, "allow");
    assert_eq!(eval_shell(&ws, &home, "git stash push -- src/lib.rs").decision, "allow");
    fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();

    // 2. Untracked / staged Tier-2B (`.env`): wildcard add and commit over staged `.env` DENY.
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();
    for bad in ["git add -A", "git add .", "git add .env"] {
        let dec = eval_shell(&ws, &home, bad);
        assert_eq!(dec.decision, "deny", "untracked Tier-2B must block `{bad}` (got {dec:?})");
        assert!(dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"));
    }
    git_run(&ws, &["add", ".env"]);
    let staged_env_commit = eval_shell(&ws, &home, "git commit -m \"leak\"");
    assert_eq!(staged_env_commit.decision, "deny");
    assert!(staged_env_commit.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"));
    git_run(&ws, &["reset", "-q", "HEAD", ".env"]);
    fs::remove_file(ws.join(".env")).unwrap();

    // 3. Dirty & staged Tier-2A (`.github/workflows/ci.yml`):
    //    - Under unlocked `workspace_allowed` WITHOUT `FsWrite` grant: DENY `ACCESS_GRANT_REQUIRED`!
    fs::write(ws.join(".github/workflows/ci.yml"), "name: ci-v2\n").unwrap();
    for needs_t2a in ["git add -A", "git add .github/workflows/ci.yml", "git commit -am \"ci\"", "git stash"] {
        let dec = eval_shell(&ws, &home, needs_t2a);
        assert_eq!(dec.decision, "deny", "ungranted dirty Tier-2A must deny `{needs_t2a}` (got {dec:?})");
        assert!(
            dec.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED"),
            "expected ACCESS_GRANT_REQUIRED for `{needs_t2a}`"
        );
    }
    git_run(&ws, &["add", ".github/workflows/ci.yml"]);
    let staged_t2a_commit = eval_shell(&ws, &home, "git commit -m \"ci\"");
    assert_eq!(staged_t2a_commit.decision, "deny");
    assert!(staged_t2a_commit.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED"));

    //    - With active `FsWrite` grant on `.github/workflows/ci.yml`: ALLOW under `workspace_allowed`!
    mint_path_ttl_grant(
        &grants_dir,
        &ws,
        &home,
        &cortex_home,
        ".github/workflows/ci.yml",
        GrantCapability::FsWrite,
        &RepoPathPolicy::empty(),
    );
    for granted_ok in ["git add -A", "git add .github/workflows/ci.yml", "git commit -m \"ci\"", "git commit -am \"ci\"", "git stash"] {
        let dec = eval_shell(&ws, &home, granted_ok);
        assert_eq!(
            dec.decision, "allow",
            "active Tier-2A FsWrite grant under workspace_allowed must allow `{granted_ok}` (got {dec:?})"
        );
    }

    // 4. Under `Strict` (`grant_required`), active Tier-2A `FsWrite` grant ALONE is NOT enough —
    //    batch conjunction ALSO requires `GitLocalWrite` (`add`/`commit`)!
    git_run(&ws, &["reset", "-q", "HEAD", ".github/workflows/ci.yml"]);
    seal_v13_lock(
        &ws,
        ExternalHostPolicy::StrictGrantRequired,
        GitLocalWritePolicy::GrantRequired,
        true,
    );
    let strict_no_git_grant = eval_shell(&ws, &home, "git add -A");
    assert_eq!(strict_no_git_grant.decision, "deny");
    assert!(strict_no_git_grant.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED"));

    mint_git_ttl_grant(&grants_dir, &ws, vec![GitLocalAction::Add, GitLocalAction::Commit]);
    assert_eq!(eval_shell(&ws, &home, "git add -A").decision, "allow");
    assert_eq!(eval_shell(&ws, &home, "git commit -am \"strict granted\"").decision, "allow");
}

#[test]
fn adr0020_0021_e2e_legacy_v11_v12_and_strict_v13_preserve_strict_posture() {
    let (_guard, home, _cortex_home, _grants_dir, ws_v11) = fresh_env("legacy-v11-v12");
    let base = ws_v11.parent().unwrap();
    let ws_v12 = base.join("repo-v12");
    let ws_v13_strict = base.join("repo-v13-strict");
    let ws_v13_balanced = base.join("repo-v13-balanced");
    let ext_csv = home.join("datasets/eval/data.csv");
    fs::create_dir_all(ext_csv.parent().unwrap()).unwrap();
    fs::write(&ext_csv, "a,b\n").unwrap();

    for ws in [&ws_v11, &ws_v12, &ws_v13_strict, &ws_v13_balanced] {
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
        git_init_and_commit(ws);
    }

    let balanced = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    write_valid_legacy_v1_1_lock(&ws_v11, &balanced);
    git_run(&ws_v11, &["add", POLICY_LOCK_FILENAME]);
    git_run(&ws_v11, &["commit", "-q", "-m", "v1.1 lock"]);

    write_valid_legacy_v1_2_lock(&ws_v12, &balanced);
    git_run(&ws_v12, &["add", POLICY_LOCK_FILENAME]);
    git_run(&ws_v12, &["commit", "-q", "-m", "v1.2 lock"]);

    seal_v13_lock(
        &ws_v13_strict,
        ExternalHostPolicy::StrictGrantRequired,
        GitLocalWritePolicy::GrantRequired,
        true,
    );
    seal_v13_lock(
        &ws_v13_balanced,
        ExternalHostPolicy::HandsOff,
        GitLocalWritePolicy::WorkspaceAllowed,
        true,
    );

    let ext_s = ext_csv.to_string_lossy();
    // Legacy v1.1, legacy v1.2 (absent v1.3 fields -> fail-closed `None`), and Strict v1.3 MUST
    // enforce BOTH `strict_grant_required` (Tier 3) AND `grant_required` (local Git).
    for (label, ws) in [
        ("v1.1", &ws_v11),
        ("v1.2", &ws_v12),
        ("v1.3-strict", &ws_v13_strict),
    ] {
        for git_cmd in [
            "git add src/lib.rs",
            "git commit -m \"feat\"",
            "git branch feat/x",
            "git switch -c feat/y",
            "git stash",
        ] {
            let dec = eval_shell(ws, &home, git_cmd);
            assert_eq!(dec.decision, "deny", "{label} must enforce grant_required for `{git_cmd}` (got {dec:?})");
            assert_eq!(dec.rule_id.as_deref(), Some("guard.git.local-write"));
            assert!(dec.reason.unwrap_or_default().contains("ACCESS_GRANT_REQUIRED"));
        }
        assert_eq!(eval_read(ws, &home, &ext_s).decision, "deny", "{label} must deny Tier-3 read");
        assert_eq!(eval_write(ws, &home, &ext_s).decision, "deny", "{label} must deny Tier-3 write");
        // Tier-1A read and closed macOS SDK read stay open even on locked repos.
        assert_eq!(eval_read(ws, &home, "AGENTS.md").decision, "allow", "{label} Tier-1A read");
        assert_eq!(
            eval_read(
                ws,
                &home,
                "/Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/stdio.h"
            )
            .decision,
            "allow",
            "{label} Tier-1C SDK read"
        );
    }

    // Explicit v1.3 Balanced (`hands_off` + `workspace_allowed`) allows Tier-3 & bounded local Git.
    assert_eq!(eval_read(&ws_v13_balanced, &home, &ext_s).decision, "allow");
    assert_eq!(eval_write(&ws_v13_balanced, &home, &ext_s).decision, "allow");
    assert_eq!(eval_shell(&ws_v13_balanced, &home, "git add src/lib.rs && git commit -m \"ok\"").decision, "allow");
    assert_eq!(eval_shell(&ws_v13_balanced, &home, "git switch -c feat/balanced").decision, "allow");
}

#[test]
fn adr0020_0021_e2e_audit_sed_wrapper_indirect_flags_and_dynamic_git_regressions() {
    let (_guard, home, _cortex_home, _grants_dir, ws) = fresh_env("audit-regs");
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/a.rs"), "pub fn a() {}\n").unwrap();
    fs::write(ws.join("AGENTS.md"), "# Agents\n").unwrap();
    fs::write(ws.join("manifest.txt"), "deadbeef  src/a.rs\n").unwrap();
    fs::write(ws.join("list.txt"), "src/a.rs\n").unwrap();
    git_init_and_commit(&ws);

    // 1. Audit #1: Tier-1A write bypass via dynamic/var flag injection in `sed` MUST DENY,
    //    while literal single-quoted `$` sed addresses (`sed -n '$p' AGENTS.md`) stay ALLOWED.
    for bad_sed in [
        "F=-i; sed -n -e '1p' $F '' AGENTS.md",
        r#"F=-i; sed -n -e '1p' "$F" '' AGENTS.md"#,
        "F=-i; sed -n -e '1p' ''$F '' AGENTS.md",
        "sed -n -e '1p' $(printf -- -i) '' AGENTS.md",
        "F=-i; sed -n '1p' AGENTS.md $F",
        "X=-f; sed -n -e '1p' $X evil.sed AGENTS.md",
        r#"sed -n -e "$SCRIPT" AGENTS.md"#,
    ] {
        let dec = eval_shell(&ws, &home, bad_sed);
        assert_eq!(dec.decision, "deny", "dynamic sed flag injection MUST deny: `{bad_sed}` (got {dec:?})");
    }
    for ok_sed in [
        "sed -n '$p' AGENTS.md",
        "sed -n '1,$p' AGENTS.md",
        "sed -n '/^# Agents$/p' AGENTS.md",
        "command -- sed -n '1p' AGENTS.md",
    ] {
        let dec = eval_shell(&ws, &home, ok_sed);
        assert_eq!(dec.decision, "allow", "safe single-quoted sed address MUST allow: `{ok_sed}` (got {dec:?})");
    }

    // 2. Audit #2: Wrapper (`command --`, `env --`, `arch -arch arm64`) bypass on all 5 indirect RO flags MUST DENY.
    for bad_wrapped in [
        "command -- shasum -c manifest.txt",
        "env -- shasum -c manifest.txt",
        "env -- file -f list.txt",
        "env -- wc --files0-from=list.txt",
        "env -- rg --pre=sh foo src/",
        "command -- find . -files0-from=list.txt",
        "arch -arch arm64 shasum -c manifest.txt",
        "arch -arch arm64 file -m magic.mgc src/a.rs",
        "arch -arch arm64 wc --files0-from=list.txt",
        "arch -arch arm64 rg --pre=sh foo src/",
        "arch -arch arm64 find . -files0-from=list.txt",
    ] {
        let dec = eval_shell(&ws, &home, bad_wrapped);
        assert_eq!(dec.decision, "deny", "wrapped indirect RO flag MUST deny: `{bad_wrapped}` (got {dec:?})");
    }

    // 3. Audit #3: Dynamic command-subst / brace-expansion / unresolved-var flag injection in
    //    mutating `git add`/`commit`/`branch`/`stash` MUST DENY (`NON_GRANTABLE_INVARIANT`),
    //    while benign known-var add & quoted `$VAR` commit/stash messages stay ALLOWED.
    for bad_git in [
        "git commit $(printf -- --no-verify) -m x",
        "git commit -m x $(printf -- --no-verify)",
        "git commit $(echo --amend) -m x",
        "printf -v F -- --no-verify; git commit $F -m x",
        r#"printf -v F -- --no-verify; git commit "$F" -m x"#,
        "printf -v F -- --no-verify; git commit ''$F -m x",
        "F=safe; printf -v F -- --no-verify; git commit $F -m x",
        "printf -v F -- 'x --no-verify'; git commit -m $F",
        "git commit -m $(printf -- 'x --no-verify')",
        "git commit --message=$F",
        "git commit {--no-verify,-m} x",
        "git branch $(printf -- -D) main",
        "git branch --merged $(printf -- -D) main",
        "git branch {-D,main}",
        "git stash push $(printf -- -a)",
        "git stash $(printf drop)",
        "git stash {drop,list}",
        "git stash show $(printf -- --textconv)",
        "git add $(printf -- --pathspec-from-file=list.txt)",
        "git add $(printf -- -f) src/a.rs",
        "git add {--pathspec-from-file=list.txt,src/a.rs}",
        // Unquoted IFS word-split on known vars
        "F='msg --no-verify'; git commit --message=$F",
        "F='msg --no-verify'; git commit -m$F",
        "F='src/a.rs -f'; git add $F",
        "F='src/a.rs --pathspec-from-file=list.txt'; git add $F",
        "F='feat -D'; git branch $F",
        "F='wip -a'; git stash push -m$F",
    ] {
        let dec = eval_shell(&ws, &home, bad_git);
        assert_eq!(dec.decision, "deny", "dynamic git flag injection MUST deny: `{bad_git}` (got {dec:?})");
        assert!(
            dec.reason.unwrap_or_default().contains("NON_GRANTABLE_INVARIANT"),
            "expected NON_GRANTABLE_INVARIANT for `{bad_git}`"
        );
    }
    for ok_git in [
        r#"FILE=src/a.rs; git add "$FILE""#,
        r#"F='msg --no-verify'; git commit --message="$F""#,
        r#"F='msg --no-verify'; git commit -m "$F""#,
        r#"git commit -m "feat: fix $ISSUE""#,
        r#"git commit --message="feat: fix $ISSUE""#,
        r#"git commit -m"feat: fix $ISSUE""#,
        r#"git stash push -m "wip: $ISSUE""#,
        "git branch --format='%(refname:short)'",
    ] {
        let dec = eval_shell(&ws, &home, ok_git);
        assert_eq!(dec.decision, "allow", "benign git var/message command MUST allow: `{ok_git}` (got {dec:?})");
    }
}
