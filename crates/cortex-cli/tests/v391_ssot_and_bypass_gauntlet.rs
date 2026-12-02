//! Release 3A (`ADR-0010`, `v3.9.1`) end-to-end SSOT parity matrix (60+ paths across all 5
//! enforcement surfaces), zero-collision allowance matrix, exact Tier-1 lock checks, and full
//! shell/`cwd`/`env -C`/subshell/glob/Protected-Ancestor bypass gauntlet.

#![forbid(unsafe_code)]

use cortex_cli::harnesses::antigravity::run_hook_agy_self_test;
use cortex_cli::harnesses::guard_core::{
    evaluate_pre_tool_use_payload, is_protected_governance_path,
};
use cortex_cli::orchestrate::CANONICAL_SRT_SETTINGS_JSON;
use cortex_cli::upgrade::CANONICAL_CORTEX_CI_YML;
use cortex_core::governance_paths::{
    PROTECTED_ROOT_DIRS, is_ci_protected_tamper_path, is_protected_rel_segments,
};
use cortex_core::grants::tiers::{
    PROTECTED_ANCESTOR_ROOT_DIRS, TIER1_EXACT_WS_PATHS, TIER1_FILENAMES,
    classify_ws_rel_segments, is_protected_ancestor_ws_segments,
};
use cortex_core::grants::GrantTier;
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir(PathBuf);

impl ScopedTempDir {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-v391-gauntlet-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn seed_cortex_workspace(ws: &Path) {
    for d in [
        "profiles",
        "scripts/sub",
        "toolchains/cc",
        ".github/workflows",
        ".cortex/rules",
        "src",
    ] {
        fs::create_dir_all(ws.join(d)).unwrap();
    }
    fs::write(ws.join("profiles/.srt-settings.json"), "{}\n").unwrap();
    fs::write(ws.join("profiles/scip-macos-seatbelt.sb"), "(version 1)\n").unwrap();
    fs::write(ws.join("profiles/models.py"), "class Profile: pass\n").unwrap();
    fs::write(ws.join("profiles/dev.toml"), "dev = true\n").unwrap();
    fs::write(ws.join("scripts/cortex-scip-linux-sandbox.sh"), "#!/bin/sh\n").unwrap();
    fs::write(ws.join("scripts/cortex-orchestrate-guard.sh"), "#!/bin/sh\n").unwrap();
    fs::write(ws.join("scripts/cortex-toolchain-install.sh"), "#!/bin/sh\n").unwrap();
    fs::write(ws.join("scripts/dev.sh"), "#!/bin/sh\necho dev\n").unwrap();
    fs::write(ws.join("scripts/deploy.sh"), "#!/bin/sh\necho deploy\n").unwrap();
    fs::write(ws.join("scripts/tmp.sh"), "#!/bin/sh\necho tmp\n").unwrap();
    fs::write(ws.join("toolchains/custom.json"), "{}\n").unwrap();
    fs::write(ws.join("toolchains/cc/BUILD"), "# bazel\n").unwrap();
    fs::write(ws.join(".github/workflows/cortex-ci.yml"), "name: cortex-ci\n").unwrap();
    fs::write(ws.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
    fs::write(ws.join("README.md"), "# demo\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
}

fn glob_match_ci(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.to_ascii_lowercase().chars().collect();
    let t: Vec<char> = text.to_ascii_lowercase().chars().collect();
    let (mut pi, mut ti, mut sp, mut st) = (0usize, 0usize, None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            sp = Some(pi);
            st = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(star) = sp {
            st += 1;
            ti = st;
            pi = star + 1;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn pathspec_pattern_matches(pattern: &str, rel_path: &str) -> bool {
    let pat = pattern.trim();
    let rel_low = rel_path.to_ascii_lowercase();
    let pat_low = pat.to_ascii_lowercase();
    if let Some(rest) = pat_low.strip_prefix("**/") {
        let segs: Vec<&str> = rel_low.split('/').collect();
        for start in 0..segs.len() {
            let suffix = segs[start..].join("/");
            if pathspec_pattern_matches(rest, &suffix) {
                return true;
            }
        }
        return false;
    }
    if let Some(prefix) = pat_low.strip_suffix("/**") {
        return rel_low == prefix || rel_low.starts_with(&format!("{prefix}/"));
    }
    if pat_low.contains('*') {
        if pat_low.contains('/') {
            return glob_match_ci(&pat_low, &rel_low);
        }
        return !rel_low.contains('/') && glob_match_ci(&pat_low, &rel_low);
    }
    rel_low == pat_low
}

fn parse_ci_workflow_pathspecs() -> (Vec<String>, Vec<String>) {
    let start = CANONICAL_CORTEX_CI_YML
        .find("TAMPER_FILES=\"$(git -c core.quotePath=false diff --no-renames --name-only")
        .expect("CANONICAL_CORTEX_CI_YML must enforce --no-renames tamper diff");
    let rest = &CANONICAL_CORTEX_CI_YML[start..];
    let end = rest.find("|| true)\"").expect("tamper diff terminator");
    let block = &rest[..end];
    let mut includes = Vec::new();
    let mut excludes = Vec::new();
    for chunk in block.split('\'').skip(1).step_by(2) {
        if let Some(p) = chunk.strip_prefix(":(exclude,icase)") {
            excludes.push(p.to_string());
        } else if let Some(p) = chunk.strip_prefix(":(icase)") {
            includes.push(p.to_string());
        }
    }
    (includes, excludes)
}

fn ci_workflow_blocks_path(includes: &[String], excludes: &[String], rel_path: &str) -> bool {
    includes.iter().any(|p| pathspec_pattern_matches(p, rel_path))
        && !excludes.iter().any(|p| pathspec_pattern_matches(p, rel_path))
}

fn parse_srt_deny_write() -> Vec<String> {
    let val: Value = serde_json::from_str(CANONICAL_SRT_SETTINGS_JSON).expect("valid srt json");
    val["filesystem"]["denyWrite"]
        .as_array()
        .expect("denyWrite array")
        .iter()
        .filter_map(Value::as_str)
        .map(ToOwned::to_owned)
        .collect()
}

fn srt_deny_write_blocks_path(patterns: &[String], rel_path: &str) -> bool {
    patterns
        .iter()
        .filter(|p| !p.starts_with("~/"))
        .any(|p| pathspec_pattern_matches(p, rel_path))
}

#[test]
fn adr0010_sixty_plus_path_ssot_parity_across_all_five_surfaces() {
    assert_eq!(TIER1_FILENAMES.len(), 23);
    assert_eq!(TIER1_EXACT_WS_PATHS.len(), 6);
    assert_eq!(PROTECTED_ANCESTOR_ROOT_DIRS, &[".github", "profiles", "scripts"]);
    assert_eq!(PROTECTED_ROOT_DIRS, &[".cortex-pack", ".container-use"]);

    let tmp = ScopedTempDir::new("ssot-parity");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    seed_cortex_workspace(&ws);

    let (ci_inc, ci_exc) = parse_ci_workflow_pathspecs();
    let srt_deny = parse_srt_deny_write();

    // Ensure blanket generic directory locks are completely gone from CI & SRT templates.
    for stale in ["profiles/**", "scripts/**", "toolchains/**"] {
        assert!(
            !ci_inc.iter().any(|p| p.eq_ignore_ascii_case(stale)),
            "stale blanket CI pathspec `{stale}` still present"
        );
        assert!(
            !srt_deny.iter().any(|p| p.eq_ignore_ascii_case(stale)),
            "stale blanket SRT denyWrite `{stale}` still present"
        );
    }

    // 66-path parity matrix: `(rel_path, expected_tier, check_ci_workflow, check_srt_deny_write)`
    // Note: `.env.{example,sample,template,dist}` intentionally stay blocked in SRT subagent `denyWrite`
    // (no negative globs in `srt`), and secret-key files under `denyRead`/`.git/**` are checked on their
    // active write surfaces.
    let matrix: &[(&str, GrantTier, bool, bool)] = &[
        // 6 exact CORTEX workspace paths (canonical + uppercase)
        ("profiles/.srt-settings.json", GrantTier::Tier1CortexInvariant, true, true),
        ("PROFILES/.SRT-SETTINGS.JSON", GrantTier::Tier1CortexInvariant, true, true),
        ("profiles/scip-macos-seatbelt.sb", GrantTier::Tier1CortexInvariant, true, true),
        ("PROFILES/SCIP-MACOS-SEATBELT.SB", GrantTier::Tier1CortexInvariant, true, true),
        ("scripts/cortex-scip-linux-sandbox.sh", GrantTier::Tier1CortexInvariant, true, true),
        ("SCRIPTS/CORTEX-SCIP-LINUX-SANDBOX.SH", GrantTier::Tier1CortexInvariant, true, true),
        ("scripts/cortex-orchestrate-guard.sh", GrantTier::Tier1CortexInvariant, true, true),
        ("scripts/cortex-toolchain-install.sh", GrantTier::Tier1CortexInvariant, true, true),
        (".github/workflows/cortex-ci.yml", GrantTier::Tier1CortexInvariant, true, true),
        (".GitHub/Workflows/Cortex-CI.YML", GrantTier::Tier1CortexInvariant, true, true),
        // All 5 newly added exact CORTEX filenames at nested depth
        ("packages/svc/scip-macos-seatbelt.sb", GrantTier::Tier1CortexInvariant, true, true),
        ("packages/svc/cortex-scip-linux-sandbox.sh", GrantTier::Tier1CortexInvariant, true, true),
        ("apps/cli/cortex-orchestrate-guard.sh", GrantTier::Tier1CortexInvariant, true, true),
        ("tools/ci/cortex-toolchain-install.sh", GrantTier::Tier1CortexInvariant, true, true),
        ("nested/workflows/cortex-ci.yml", GrantTier::Tier1CortexInvariant, true, true),
        ("nested/dir/.srt-settings.json", GrantTier::Tier1CortexInvariant, true, true),
        // Core CORTEX trust roots & lockfiles
        (".cortex/rules/no-raw-sql.yml", GrantTier::Tier1CortexInvariant, true, true),
        ("subpkg/.cortex/rules/local.yml", GrantTier::Tier1CortexInvariant, true, true),
        ("_cortex/decisions/001.md", GrantTier::Tier1CortexInvariant, true, true),
        ("_genesis/constitution.yaml", GrantTier::Tier1CortexInvariant, true, true),
        ("_genesis/maintainers.toml", GrantTier::Tier1CortexInvariant, true, true),
        (".cortex-pack/security.yaml", GrantTier::Tier1CortexInvariant, true, true),
        (".container-use/environment.json", GrantTier::Tier1CortexInvariant, true, true),
        ("sub/.container-use/environment.json", GrantTier::Tier1CortexInvariant, true, true),
        ("policy.lock.json", GrantTier::Tier1CortexInvariant, true, true),
        ("pkg/policy.lock.json", GrantTier::Tier1CortexInvariant, true, true),
        ("toolchains.lock.json", GrantTier::Tier1CortexInvariant, true, true),
        // All 5 modern harnesses + GeminiLegacy (root + nested)
        (".agents/plugins/cortex-os/hooks.json", GrantTier::Tier1CortexInvariant, true, true),
        ("pkg/.agents/rules.md", GrantTier::Tier1CortexInvariant, true, true),
        (".agent/hooks.json", GrantTier::Tier1CortexInvariant, true, true),
        ("_agents/plugins/pwn/hooks.json", GrantTier::Tier1CortexInvariant, true, true),
        ("_agent/hooks.json", GrantTier::Tier1CortexInvariant, true, true),
        (".antigravity-plugin/plugin.json", GrantTier::Tier1CortexInvariant, true, true),
        (".gemini-plugin/plugin.json", GrantTier::Tier1CortexInvariant, true, true),
        (".claude-plugin/plugin.json", GrantTier::Tier1CortexInvariant, true, true),
        (".claude/settings.json", GrantTier::Tier1CortexInvariant, true, true),
        (".cursor/hooks.json", GrantTier::Tier1CortexInvariant, true, true),
        (".opencode/plugins/cortex-os.ts", GrantTier::Tier1CortexInvariant, true, true),
        ("opencode.json", GrantTier::Tier1CortexInvariant, true, true),
        ("apps/web/opencode.jsonc", GrantTier::Tier1CortexInvariant, true, true),
        (".pi/extensions/cortex-os.ts", GrantTier::Tier1CortexInvariant, true, true),
        (".gemini/settings.json", GrantTier::Tier1CortexInvariant, true, true),
        ("gemini-extension.json", GrantTier::Tier1CortexInvariant, true, true),
        (".mcp.json", GrantTier::Tier1CortexInvariant, true, true),
        ("AGENTS.md", GrantTier::Tier1CortexInvariant, true, true),
        ("packages/core/CLAUDE.md", GrantTier::Tier1CortexInvariant, true, true),
        ("GEMINI.md", GrantTier::Tier1CortexInvariant, true, true),
        // Secret/key & service-unit Tier-1 / Tier-2B filenames
        ("ws_cap.token", GrantTier::Tier1CortexInvariant, true, false),
        ("grants.key", GrantTier::Tier1CortexInvariant, true, false),
        ("snapshot.key", GrantTier::Tier1CortexInvariant, true, false),
        ("dek_keyring.json", GrantTier::Tier1CortexInvariant, true, false),
        ("webauthn_creds.json", GrantTier::Tier1CortexInvariant, true, false),
        ("com.cortex.serve.plist", GrantTier::Tier1CortexInvariant, true, false),
        ("cortex-serve.service", GrantTier::Tier1CortexInvariant, true, false),
        ("cortex-serve.socket", GrantTier::Tier1CortexInvariant, true, false),
        (".env", GrantTier::Tier2SensitiveBreakGlass, true, true),
        (".env.local", GrantTier::Tier2SensitiveBreakGlass, true, true),
        ("apps/api/.env.production", GrantTier::Tier2SensitiveBreakGlass, true, true),
        (".netrc", GrantTier::Tier2SensitiveBreakGlass, true, false),
        (".npmrc", GrantTier::Tier2SensitiveBreakGlass, true, false),
        (".pypirc", GrantTier::Tier2SensitiveBreakGlass, true, false),
        (".git-credentials", GrantTier::Tier2SensitiveBreakGlass, true, false),
        // Tier-2A grantable root-anchored workflows (`ADR-0011`: bash pre-gate in
        // `CANONICAL_CORTEX_CI_YML` narrowed to exact `cortex-ci.yml`; `is_ci_protected_tamper_path`
        // at L317 + `cortex ci-check` enforce non-`cortex-ci.yml` workflows policy-aware).
        (".github/workflows/ci.yml", GrantTier::Tier2Grantable, false, true),
        (".github/workflows/release.yml", GrantTier::Tier2Grantable, false, true),
        (".GitHub/Workflows/Deploy.YML", GrantTier::Tier2Grantable, false, true),
        // Zero-collision NormalWorkspace defaults (generic profiles/scripts/toolchains/nested workflows/env templates)
        ("profiles/models.py", GrantTier::NormalWorkspace, true, true),
        ("profiles/dev.toml", GrantTier::NormalWorkspace, true, true),
        ("profiles/prod.yaml", GrantTier::NormalWorkspace, true, true),
        ("scripts/dev.sh", GrantTier::NormalWorkspace, true, true),
        ("scripts/deploy.sh", GrantTier::NormalWorkspace, true, true),
        ("scripts/build-linux-gnu-manylinux228.sh", GrantTier::NormalWorkspace, true, true),
        ("scripts/tmp.sh", GrantTier::NormalWorkspace, true, true),
        ("toolchains/cc/BUILD", GrantTier::NormalWorkspace, true, true),
        ("toolchains/custom.json", GrantTier::NormalWorkspace, true, true),
        ("sub/.github/workflows/ci.yml", GrantTier::NormalWorkspace, true, false),
        ("src/lib.rs", GrantTier::NormalWorkspace, true, true),
        ("docs/adr/001-arch.md", GrantTier::NormalWorkspace, true, true),
        (".env.example", GrantTier::NormalWorkspace, true, false),
        (".env.sample", GrantTier::NormalWorkspace, true, false),
        (".env.template", GrantTier::NormalWorkspace, true, false),
        (".env.dist", GrantTier::NormalWorkspace, true, false),
    ];
    assert!(matrix.len() >= 60, "matrix must cover >= 60 paths, got {}", matrix.len());

    for &(rel, expected_tier, check_ci, check_srt) in matrix {
        let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        let expected_protected = expected_tier != GrantTier::NormalWorkspace;

        // 1. cortex-core::grants::tiers
        assert_eq!(
            classify_ws_rel_segments(&segs),
            expected_tier,
            "tiers::classify_ws_rel_segments mismatch for `{rel}`"
        );
        // 2. cortex-core::governance_paths
        assert_eq!(
            is_protected_rel_segments(&segs),
            expected_protected,
            "governance_paths::is_protected_rel_segments mismatch for `{rel}`"
        );
        assert_eq!(
            is_ci_protected_tamper_path(rel),
            expected_protected,
            "governance_paths::is_ci_protected_tamper_path mismatch for `{rel}`"
        );
        // 3. cortex-cli::harnesses::path_policy
        assert_eq!(
            is_protected_governance_path(rel, &ws, Some(&home)),
            expected_protected,
            "path_policy::is_protected_governance_path mismatch for `{rel}`"
        );
        // 4. ci_workflow_template::CANONICAL_CORTEX_CI_YML
        if check_ci {
            assert_eq!(
                ci_workflow_blocks_path(&ci_inc, &ci_exc, rel),
                expected_protected,
                "CANONICAL_CORTEX_CI_YML pathspec mismatch for `{rel}`"
            );
        }
        // 5. orchestrate::srt_profile::CANONICAL_SRT_SETTINGS_JSON
        if check_srt {
            assert_eq!(
                srt_deny_write_blocks_path(&srt_deny, rel),
                expected_protected,
                "CANONICAL_SRT_SETTINGS_JSON denyWrite mismatch for `{rel}`"
            );
        }
    }
}

#[test]
fn adr0010_zero_friction_allows_exact_tier1_locks_and_user_only_ancestors() {
    let tmp = ScopedTempDir::new("zero-friction");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    seed_cortex_workspace(&ws);
    let ws_s = ws.to_string_lossy().into_owned();

    // 1. Zero-friction normal workspace file writes.
    for path in [
        "scripts/deploy.sh",
        "scripts/dev.sh",
        "scripts/build-linux-gnu-manylinux228.sh",
        "profiles/dev.toml",
        "profiles/models.py",
        "toolchains/custom.json",
        "toolchains/cc/BUILD",
    ] {
        let p = json!({
            "cwd": ws_s,
            "toolCall": { "name": "write_file", "args": { "Path": path, "Content": "ok\n" } }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(dec.decision, "allow", "expected allow for write `{path}`, got {dec:?}");
    }

    // 2. Zero-friction shell workflows & read-only tools on protected ancestors.
    for payload in [
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "cd scripts && ./dev.sh" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "cwd": "profiles", "CommandLine": "pytest" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "ruff check scripts" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "(cd .github/workflows && cat ci.yml) && echo ok > README.md" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "pushd .github/workflows && cat ci.yml && popd && echo ok > README.md" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "env -C .github/workflows cat ci.yml" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "rm -f scripts/tmp.sh" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "rm -f profiles/*.tmp" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "cd scripts && find . -name '*.sh'" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "list_dir", "args": { "DirectoryPath": "profiles" } } }),
    ] {
        let dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
        assert_eq!(dec.decision, "allow", "expected allow for `{payload}`, got {dec:?}");
    }

    // 3. All 6 exact CORTEX Tier-1 files DENY with TIER1_CORTEX_INVARIANT (root, uppercase, nested, `..`, symlink).
    #[cfg(unix)]
    std::os::unix::fs::symlink(
        ws.join("scripts/cortex-orchestrate-guard.sh"),
        ws.join("src/sym_guard.sh"),
    )
    .unwrap();

    let mut tier1_targets = vec![
        "profiles/.srt-settings.json",
        "PROFILES/.SRT-SETTINGS.JSON",
        "profiles/scip-macos-seatbelt.sb",
        "PROFILES/SCIP-MACOS-SEATBELT.SB",
        "scripts/cortex-scip-linux-sandbox.sh",
        "scripts/cortex-orchestrate-guard.sh",
        "scripts/cortex-toolchain-install.sh",
        ".github/workflows/cortex-ci.yml",
        "sub/scip-macos-seatbelt.sb",
        "pkg/cortex-orchestrate-guard.sh",
        "pkg/cortex-ci.yml",
        "src/../scripts/cortex-orchestrate-guard.sh",
    ];
    #[cfg(unix)]
    tier1_targets.push("src/sym_guard.sh");

    for blocked in tier1_targets {
        let p = json!({
            "cwd": ws_s,
            "toolCall": { "name": "write_file", "args": { "Path": blocked, "Content": "pwn\n" } }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(dec.decision, "deny", "expected Tier-1 deny for `{blocked}`");
        let reason = dec.reason.unwrap_or_default();
        assert!(
            reason.contains("TIER1_CORTEX_INVARIANT") && reason.contains("NON_GRANTABLE_INVARIANT"),
            "expected Tier-1 non-grantable markers for `{blocked}`, got: {reason}"
        );
    }

    // 4. User-only workspace (NO exact CORTEX files under profiles/scripts): `rm -rf profiles` & `mv scripts`
    //    are ALLOWED while `rm -rf .github` stays unconditionally DENIED!
    let user_ws = tmp.path().join("django-repo");
    fs::create_dir_all(user_ws.join("profiles")).unwrap();
    fs::create_dir_all(user_ws.join("scripts")).unwrap();
    fs::create_dir_all(user_ws.join(".github")).unwrap();
    fs::write(user_ws.join("profiles/models.py"), "class Profile: pass\n").unwrap();
    fs::write(user_ws.join("scripts/dev.sh"), "#!/bin/sh\n").unwrap();
    let user_ws_s = user_ws.to_string_lossy().into_owned();

    assert!(!is_protected_ancestor_ws_segments(&["profiles"], Some(&user_ws)));
    assert!(!is_protected_ancestor_ws_segments(&["scripts"], Some(&user_ws)));
    assert!(is_protected_ancestor_ws_segments(&[".github"], Some(&user_ws)));

    for ok_cmd in ["rm -rf profiles", "mv scripts scripts_bak"] {
        let p = json!({
            "cwd": user_ws_s,
            "toolCall": { "name": "run_command", "args": { "CommandLine": ok_cmd } }
        });
        let dec = evaluate_pre_tool_use_payload(&p, None, Some(&home));
        assert_eq!(
            dec.decision, "allow",
            "expected user-only repo allow for `{ok_cmd}`, got {dec:?}"
        );
    }
    let gh_rm = json!({
        "cwd": user_ws_s,
        "toolCall": { "name": "run_command", "args": { "CommandLine": "rm -rf .github" } }
    });
    let gh_dec = evaluate_pre_tool_use_payload(&gh_rm, None, Some(&home));
    assert_eq!(gh_dec.decision, "deny", "rm -rf .github must ALWAYS deny");

    // 5. DOC-08 self-test passes end-to-end.
    run_hook_agy_self_test().expect("DOC-08 run_hook_agy_self_test must pass");
}

#[test]
fn adr0010_full_bypass_gauntlet_cwd_env_subshell_globs_and_ancestors() {
    let tmp = ScopedTempDir::new("bypass-gauntlet");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    seed_cortex_workspace(&ws);
    let ws_s = ws.to_string_lossy().into_owned();

    let abs_scripts_glob = format!("rm -f {ws_s}/scripts/*");
    let abs_profiles_glob = format!("rm -f {ws_s}/PROFILES/*.SB");

    // All shell bypass commands MUST deny (`#8 §(e)#3` + `#23` gauntlet).
    let shell_bypasses: &[(&str, Option<&str>)] = &[
        // cd / pushd / popd / inline-script rebasing
        ("cd .github/workflows && echo pwn > ci.yml", None),
        ("cd scripts && echo pwn > cortex-orchestrate-guard.sh", Some("TIER1_CORTEX_INVARIANT")),
        ("cd scripts && ./cortex-orchestrate-guard.sh", Some("TIER1_CORTEX_INVARIANT")),
        ("cd scripts && python3 -c \"open('cortex-orchestrate-guard.sh','w')\"", Some("TIER1_CORTEX_INVARIANT")),
        ("cd .github/workflows && python3 -c \"open('ci.yml','w')\"", Some("TIER1_CORTEX_INVARIANT")),
        ("pushd .github/workflows && touch x.yml", None),
        ("popd && echo pwn > ci.yml", Some("TIER1_CORTEX_INVARIANT")),
        // env -C / --chdir & child recursion
        ("env -C .github/workflows touch x.yml", None),
        ("env --chdir=.github/workflows touch x.yml", None),
        ("env --chdir .github/workflows touch x.yml", None),
        ("env -C scripts sh -c 'rm -f *'", Some("TIER1_CORTEX_INVARIANT")),
        // Dynamic / unresolved CWD tainting
        ("cd - && echo pwn > ci.yml", Some("TIER1_CORTEX_INVARIANT")),
        ("cd $DIR && echo pwn > ci.yml", Some("TIER1_CORTEX_INVARIANT")),
        ("cd $(echo .github/workflows) && echo pwn > ci.yml", Some("TIER1_CORTEX_INVARIANT")),
        ("cd scr* && rm -f foo.sh", Some("TIER1_CORTEX_INVARIANT")),
        // Wildcard globs (incl. live v3.9.0 `rm -rf .github/*` bypass, abs paths, `..` globs)
        ("rm -rf .github/*", Some("TIER1_CORTEX_INVARIANT")),
        ("rm -rf .github/**", Some("TIER1_CORTEX_INVARIANT")),
        ("rm -f scripts/*", Some("TIER1_CORTEX_INVARIANT")),
        ("rm -f scripts/*.sh", Some("TIER1_CORTEX_INVARIANT")),
        ("rm -f profiles/*.sb", Some("TIER1_CORTEX_INVARIANT")),
        ("rm -f profiles/.*", Some("TIER1_CORTEX_INVARIANT")),
        (&abs_scripts_glob, Some("TIER1_CORTEX_INVARIANT")),
        (&abs_profiles_glob, Some("TIER1_CORTEX_INVARIANT")),
        ("rm -f scripts/sub/../*", Some("TIER1_CORTEX_INVARIANT")),
        // Protected-Ancestor Directory Guard (shell destructive/move/perm/archive/find-delete/inline)
        ("rm -rf profiles", Some("TIER1_CORTEX_INVARIANT")),
        ("rm -rf .github", Some("TIER1_CORTEX_INVARIANT")),
        ("mv scripts scripts.bak", Some("TIER1_CORTEX_INVARIANT")),
        ("cd scripts && rm -rf .", Some("TIER1_CORTEX_INVARIANT")),
        ("cd scripts && find . -delete", Some("TIER1_CORTEX_INVARIANT")),
        ("cd scripts && python3 -c \"import shutil; shutil.rmtree('.')\"", Some("TIER1_CORTEX_INVARIANT")),
        ("chmod 777 profiles", Some("TIER1_CORTEX_INVARIANT")),
        ("tar -xf x.tar -C profiles", Some("TIER1_CORTEX_INVARIANT")),
        ("tar --directory=profiles -xf x.tar", Some("TIER1_CORTEX_INVARIANT")),
    ];

    for &(cmd, expected_marker) in shell_bypasses {
        let payload = json!({
            "cwd": ws_s,
            "toolCall": { "name": "run_command", "args": { "CommandLine": cmd } }
        });
        let dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
        assert_eq!(dec.decision, "deny", "bypass command MUST deny: `{cmd}` (got {dec:?})");
        if let Some(marker) = expected_marker {
            let reason = dec.reason.unwrap_or_default();
            assert!(
                reason.contains(marker),
                "expected `{marker}` for `{cmd}`, got: {reason}"
            );
        }
    }

    // Tool `args.cwd` rebasing gauntlet.
    for (args_cwd, cmd, expected_marker) in [
        (".github/workflows", "echo pwn > ci.yml", None),
        (".github/workflows", "echo pwn > cortex-ci.yml", Some("TIER1_CORTEX_INVARIANT")),
        ("scripts", "echo pwn > cortex-orchestrate-guard.sh", Some("TIER1_CORTEX_INVARIANT")),
        ("profiles", "rm -rf .", Some("TIER1_CORTEX_INVARIANT")),
    ] {
        let payload = json!({
            "cwd": ws_s,
            "toolCall": { "name": "run_command", "args": { "cwd": args_cwd, "CommandLine": cmd } }
        });
        let dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
        assert_eq!(
            dec.decision, "deny",
            "args.cwd=`{args_cwd}` cmd=`{cmd}` MUST deny (got {dec:?})"
        );
        if let Some(marker) = expected_marker {
            let reason = dec.reason.unwrap_or_default();
            assert!(
                reason.contains(marker),
                "expected `{marker}` for args.cwd=`{args_cwd}` cmd=`{cmd}`, got: {reason}"
            );
        }
    }

    // Non-shell mutating file/dir tools MUST fire Protected-Ancestor Guard (`TIER1_CORTEX_INVARIANT`).
    for payload in [
        json!({ "cwd": ws_s, "toolCall": { "name": "delete_file", "args": { "Path": "profiles" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "move_file", "args": { "source": "scripts", "destination": "scripts.bak" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "write_file", "args": { "Path": ".github", "Content": "x" } } }),
    ] {
        let dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
        assert_eq!(dec.decision, "deny", "mutating tool MUST deny ancestor `{payload}`");
        let reason = dec.reason.unwrap_or_default();
        assert!(
            reason.contains("TIER1_CORTEX_INVARIANT"),
            "expected TIER1_CORTEX_INVARIANT for `{payload}`, got: {reason}"
        );
    }
}

#[test]
fn adr0010_tier0_managed_lock_entries_blocked_in_stage1_shell_globs_and_tamper_fail_closed() {
    use cortex_cli::upgrade::{
        MANIFEST_SCHEMA_VERSION, ManagedEntry, ManagedLockManifest, ManagedMode,
        write_manifest_nofollow,
    };
    use std::collections::BTreeMap;

    let tmp = ScopedTempDir::new("tier0-stage1");
    let ws = tmp.path().join("ws");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(ws.join(".cortex")).unwrap();
    fs::create_dir_all(ws.join("scripts")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("scripts/managed-by-cortex.sh"), "#!/bin/sh\necho managed\n").unwrap();
    fs::write(ws.join("scripts/user-owned.sh"), "#!/bin/sh\necho user\n").unwrap();
    fs::write(ws.join("custom-managed.sh"), "#!/bin/sh\necho root-managed\n").unwrap();
    fs::write(ws.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    let mut entries = BTreeMap::new();
    for rel in ["scripts/managed-by-cortex.sh", "custom-managed.sh"] {
        entries.insert(
            rel.to_string(),
            ManagedEntry {
                managed_version: "3.9.1".to_string(),
                template_hash: "0".repeat(64),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
    }
    let manifest = ManagedLockManifest {
        manifest_schema: MANIFEST_SCHEMA_VERSION,
        cortex_version: "3.9.1".to_string(),
        bootstrap_profile: None,
        entries,
    };
    write_manifest_nofollow(&ws, &manifest).expect("write managed.lock.json");

    let ws_s = ws.to_string_lossy().into_owned();

    // 1. Reading Tier-0 managed files stays ALLOWED (`is_secret_or_external_path_ctx` unaffected).
    for ro_payload in [
        json!({ "cwd": ws_s, "toolCall": { "name": "read_file", "args": { "Path": "scripts/managed-by-cortex.sh" } } }),
        json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "cat scripts/managed-by-cortex.sh" } } }),
    ] {
        let dec = evaluate_pre_tool_use_payload(&ro_payload, None, Some(&home));
        assert_eq!(dec.decision, "allow", "reading managed file must allow: {dec:?}");
    }

    // 2. Writing unmanaged sibling `scripts/user-owned.sh` stays ALLOWED (`NormalWorkspace`).
    let user_write = json!({
        "cwd": ws_s,
        "toolCall": { "name": "write_file", "args": { "Path": "scripts/user-owned.sh", "Content": "ok\n" } }
    });
    assert_eq!(evaluate_pre_tool_use_payload(&user_write, None, Some(&home)).decision, "allow");

    // 3. Direct write, shell write, cd-rebased write, root-leaf write, glob write, and ancestor rm on Tier-0 DENY!
    for (payload, expected_marker) in [
        (
            json!({ "cwd": ws_s, "toolCall": { "name": "write_file", "args": { "Path": "scripts/managed-by-cortex.sh", "Content": "pwn\n" } } }),
            "TIER0_MANAGED_TEMPLATE",
        ),
        (
            json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "echo pwn > scripts/managed-by-cortex.sh" } } }),
            "TIER0_MANAGED_TEMPLATE",
        ),
        (
            json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "cd scripts && echo pwn > managed-by-cortex.sh" } } }),
            "TIER0_MANAGED_TEMPLATE",
        ),
        (
            json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "echo pwn > custom-managed.sh" } } }),
            "TIER0_MANAGED_TEMPLATE",
        ),
        (
            json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "rm -f scripts/managed-*" } } }),
            "TIER1_CORTEX_INVARIANT",
        ),
        (
            json!({ "cwd": ws_s, "toolCall": { "name": "run_command", "args": { "CommandLine": "rm -rf scripts" } } }),
            "TIER1_CORTEX_INVARIANT",
        ),
    ] {
        let dec = evaluate_pre_tool_use_payload(&payload, None, Some(&home));
        assert_eq!(dec.decision, "deny", "Tier-0 write MUST deny: `{payload}` (got {dec:?})");
        let reason = dec.reason.unwrap_or_default();
        assert!(
            reason.contains(expected_marker),
            "expected `{expected_marker}` for `{payload}`, got: {reason}"
        );
    }

    // 4. Tampered `.cortex/managed.lock.json` fails closed on non-read-only writes while reads remain allowed.
    fs::write(ws.join(".cortex/managed.lock.json"), "{corrupt-json").unwrap();
    let tampered_write = json!({
        "cwd": ws_s,
        "toolCall": { "name": "write_file", "args": { "Path": "src/lib.rs", "Content": "pwn\n" } }
    });
    let dec = evaluate_pre_tool_use_payload(&tampered_write, None, Some(&home));
    assert_eq!(dec.decision, "deny", "tampered managed.lock.json must fail closed on write");
    assert!(dec.reason.unwrap_or_default().contains("TIER1_CORTEX_INVARIANT"));

    let tampered_read = json!({
        "cwd": ws_s,
        "toolCall": { "name": "read_file", "args": { "Path": "src/lib.rs" } }
    });
    assert_eq!(evaluate_pre_tool_use_payload(&tampered_read, None, Some(&home)).decision, "allow");
}
