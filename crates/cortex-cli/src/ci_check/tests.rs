//! Unit tests for `ci_check` submodules (`protected`, `git_batch`, `tier1`, `tier2`).

#![forbid(unsafe_code)]

use super::*;
use crate::exit_codes::CORTEX_ERR_SHALLOW_REPO;
use std::fs;
use std::path::Path;

#[test]
fn protected_tamper_predicate_covers_all_5_harness_pathspecs_and_spares_docs_adr() {
    let must_trigger = [
        ".cortex/rules/raw-sql-ban.yml",
        "_cortex/decisions/001.md",
        "_genesis/constitution.yaml",
        ".agents/plugins/cortex-os/hooks.json",
        "packages/api/.agents/hooks.json",
        ".agent/hooks.json",
        "packages/api/.agent/hooks.json",
        "_agents/plugins/pwn/hooks.json",
        "packages/api/_agents/plugins/pwn/hooks.json",
        "_agent/hooks.json",
        "packages/api/_agent/hooks.json",
        ".antigravity-plugin/plugin.json",
        "packages/api/.antigravity-plugin/plugin.json",
        ".gemini-plugin/plugin.json",
        "packages/api/.gemini-plugin/plugin.json",
        ".claude-plugin/plugin.json",
        "packages/api/.claude-plugin/plugin.json",
        "gemini-extension.json",
        "packages/api/gemini-extension.json",
        "GEMINI.md",
        "packages/app/GEMINI.md",
        "AGENTS.md",
        "packages/api/AGENTS.md",
        "CLAUDE.md",
        "packages/api/CLAUDE.md",
        ".mcp.json",
        "packages/api/.mcp.json",
        ".claude/settings.json",
        "packages/api/.claude/settings.json",
        ".cursor/rules/x.mdc",
        "packages/api/.cursor/rules/x.mdc",
        ".opencode/plugins/cortex-os.ts",
        "packages/api/.opencode/skills/cortex-workflow/SKILL.md",
        "opencode.json",
        "packages/api/opencode.json",
        "opencode.jsonc",
        "packages/api/opencode.jsonc",
        ".pi/mcp.json",
        ".pi/extensions/cortex-os.ts",
        "packages/api/.pi/skills/cortex-workflow/SKILL.md",
        ".github/workflows/cortex-ci.yml",
        ".srt-settings.json",
        "packages/api/.srt-settings.json",
        "profiles/.srt-settings.json",
        "profiles/scip-macos-seatbelt.sb",
        "scripts/cortex-scip-linux-sandbox.sh",
        "scripts/cortex-orchestrate-guard.sh",
        "scripts/cortex-toolchain-install.sh",
        ".cortex-pack/rust-safety.pack",
        "toolchains.lock.json",
        ".container-use/environment.json",
        ".env",
        ".env.production",
        "packages/app/.env",
        "packages/app/.env.local",
    ];
    for path in must_trigger {
        assert!(
            is_ci_protected_tamper_path(path),
            "expected `{path}` to match protected tamper lock"
        );
    }

    // `docs/adr/*.md` emits `PROVISIONAL` quarantine warning without triggering `EXIT 78`!
    assert!(!is_ci_protected_tamper_path("docs/adr/0001-architecture.md"));
    assert!(is_pr_frontmatter_quarantine_md_path(
        "docs/adr/0001-architecture.md"
    ));
    assert!(is_pr_frontmatter_quarantine_md_path(
        "_cortex/decisions/0002-choice.md"
    ));
    assert!(!is_ci_protected_tamper_path("src/routes/users.ts"));
    // Non-CORTEX files under root `profiles/`, `scripts/`, and `toolchains/` are NormalWorkspace (`ADR-0010`).
    assert!(!is_ci_protected_tamper_path("profiles/models.py"));
    assert!(!is_ci_protected_tamper_path("scripts/dev.sh"));
    assert!(!is_ci_protected_tamper_path("toolchains/cc/BUILD"));
    assert!(is_ci_protected_tamper_path(".cortex-ci-tmp/rename-map.tsv"));
    assert!(is_ci_protected_tamper_path(
        ".cortex-ci-out/cortex-tier1.sarif"
    ));
    assert!(is_ci_protected_tamper_path(".cortex-tier2-out/CLAUDE.md"));
}

#[test]
fn frontmatter_human_verified_detector_handles_yaml_and_quotes() {
    let md = "---\nid: ADR-001\nepistemic_status: \"HUMAN_VERIFIED\"\n---\n# Title\n";
    assert!(markdown_asserts_human_verified(md));

    let provisional = "---\nid: ADR-002\nepistemic_status: PROVISIONAL\n---\n# Title\n";
    assert!(!markdown_asserts_human_verified(provisional));

    // Track 2 #12: parity with md_sync / yaml_lite across all elevated encodings & fail-closed on malformed.
    let constitutional = "---\nuid: ADR-003\nepistemic_status: CONSTITUTIONAL\n---\nBody\n";
    assert!(markdown_asserts_human_verified(constitutional));

    let quoted_key = "---\nuid: ADR-004\n\"epistemic_status\": HUMAN_VERIFIED\n---\nBody\n";
    assert!(markdown_asserts_human_verified(quoted_key));

    let spaced_key = "---\nuid: ADR-005\nepistemic_status : HUMAN_VERIFIED\n---\nBody\n";
    assert!(markdown_asserts_human_verified(spaced_key));

    let mut bom_gt64 = String::from("\u{feff}---\nuid: ADR-006\n");
    for i in 0..70 {
        bom_gt64.push_str(&format!("# padding line {i}\n"));
    }
    bom_gt64.push_str("epistemic_status: HUMAN_VERIFIED\n---\nBody\n");
    assert!(markdown_asserts_human_verified(&bom_gt64));

    let block_scalar = "---\nuid: ADR-007\nepistemic_status: |-\n  HUMAN_VERIFIED\n---\nBody\n";
    assert!(markdown_asserts_human_verified(block_scalar));

    let malformed = "---\nuid: ADR-008\nepistemic_status: HUMAN_VERIFIED\nBody without closing";
    assert!(markdown_asserts_human_verified(malformed));

    let bom_provisional = "\u{feff}---\nuid: ADR-009\nepistemic_status: PROVISIONAL\n---\nBody\n";
    assert!(!markdown_asserts_human_verified(bom_provisional));
    assert!(!markdown_asserts_human_verified("# Plain Markdown without frontmatter\n"));
}

#[test]
fn markdown_prose_path_excludes_docs_and_spares_source_files() {
    assert!(is_markdown_prose_path("README.md"));
    assert!(is_markdown_prose_path("docs/mimari-ve-calisma-prensibi.md"));
    assert!(is_markdown_prose_path("docs/GUIDE.MARKDOWN"));
    assert!(!is_markdown_prose_path(".md"));
    assert!(!is_markdown_prose_path("docs/.md"));
    assert!(!is_markdown_prose_path("docs/readme.md/"));
    assert!(!is_markdown_prose_path("crates/cortex-cli/src/main.rs"));
    assert!(!is_markdown_prose_path("src/app.ts"));
    assert!(!is_markdown_prose_path("scripts/deploy.sh"));
}

#[test]
fn git_batch_blob_reader_reads_multiple_rules_and_sources_in_two_subprocesses() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let mut reader = GitBatchBlobReader::new(repo_root);
    let yaml_files = reader
        .list_yaml_files("HEAD", ".cortex/rules")
        .expect("list .cortex/rules in HEAD");
    assert!(!yaml_files.is_empty());

    for rel in &yaml_files {
        match reader.inspect_blob("HEAD", rel, cortex_core::MAX_POLICY_RULE_YAML_BYTES) {
            GitTreeBlobOutcome::RegularUtf8(content) => assert!(!content.is_empty()),
            other => panic!("expected RegularUtf8 for {rel}, got {other:?}"),
        }
    }
    match reader.inspect_blob("HEAD", "Cargo.toml", MAX_CI_SOURCE_BLOB_BYTES) {
        GitTreeBlobOutcome::RegularUtf8(cargo_toml) => {
            assert!(cargo_toml.contains("[workspace]"));
        }
        other => panic!("expected Cargo.toml RegularUtf8, got {other:?}"),
    }
    assert_eq!(
        reader.ls_tree_subprocess_count(),
        1,
        "must execute git ls-tree -r -z -l only once per revision"
    );
    assert_eq!(
        reader.cat_file_subprocess_count(),
        1,
        "must reuse a single persistent git cat-file --batch pipe across all blob reads"
    );
}

#[test]
fn json_scip_artifact_enforces_max_scip_index_bytes_ceiling() {
    let tmp_path = std::env::temp_dir().join(format!(
        "cortex-oversize-scip-{}.json",
        std::process::id()
    ));
    let payload = format!("{{\"documents\":[],\"pad\":\"{}\"}}", "a".repeat(512));
    fs::write(&tmp_path, payload.as_bytes()).expect("write temp json scip");

    // 1. With sufficient limit, valid JSON SCIP loads cleanly.
    let ok_res = tier2::load_scip_graph_checked_with_limit(&tmp_path, 4096);
    assert!(ok_res.is_ok(), "expected small JSON SCIP to load: {ok_res:?}");

    // 2. With 128-byte limit, JSON SCIP is rejected before reading unbounded bytes.
    let err_res = tier2::load_scip_graph_checked_with_limit(&tmp_path, 128);
    let _ = fs::remove_file(&tmp_path);
    let (code, msg) = err_res.expect_err("oversize JSON SCIP must fail");
    assert_eq!(code, CORTEX_ERR_SHALLOW_REPO);
    assert!(msg.contains("exceeds 128 byte limit"), "unexpected error: {msg}");
}

#[test]
fn ci_check_blocks_all_five_comment_suppression_bypasses_with_exit_79() {
    use crate::exit_codes::{EXIT_OK, SUPPRESSION_BYPASS_REQUIRES_APPROVAL};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    const CX: &str = concat!("cortex", "-ignore");
    const SG: &str = concat!("ast-grep", "-ignore");
    static SEQ: AtomicU64 = AtomicU64::new(1);

    let dir = std::env::temp_dir().join(format!(
        "cortex-ci-sup-bypasses-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(dir.join("src")).expect("create temp repo");
    let run_git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "ci-test@cortex.local"]);
    run_git(&["config", "user.name", "CI Test"]);
    fs::write(
        dir.join("src/app.rs"),
        "/*\n * pre-existing block comment\n */\npub fn ok() {}\n",
    )
    .expect("write base app.rs");
    fs::write(dir.join("src/script.py"), "def run():\n    pass\n").expect("write base script.py");
    fs::write(dir.join("src/query.sql"), "SELECT 1;\n").expect("write base query.sql");
    run_git(&["add", "-A"]);
    run_git(&["commit", "-q", "-m", "base"]);
    let base_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();

    let commit_and_check = |rel: &str, content: &str, label: &str| -> CiCheckReport {
        run_git(&["checkout", "-q", "--force", &base_oid]);
        fs::write(dir.join(rel), content).expect("write test file");
        run_git(&["add", "-A"]);
        run_git(&["commit", "-q", "-m", label]);
        let head_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();
        execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            base: Some(base_oid.clone()),
            head: Some(head_oid),
            skip_worktree_ignored_probe: true,
            ..Default::default()
        })
    };

    let bypass_cases: [(&str, &str, String); 6] = [
        ("1a_fake_scheme_label", "src/app.rs", format!("pub fn ok() {{ a:// {CX}\n}}\n")),
        ("1b_fake_scheme_let", "src/app.rs", format!("pub fn ok() {{ let x:// {SG}\n}}\n")),
        ("2_python_hash_no_space", "src/script.py", format!("def run():\n    pass# {CX}\n")),
        ("3_sql_dash_no_space_and_triple", "src/query.sql", format!("SELECT 1;\n--{CX}\n--- {SG}\n")),
        ("4_nested_rust_block_comment", "src/app.rs", format!("pub fn ok() {{ /* /* */ {CX} */ }}\n")),
        (
            "5_u0_preexisting_block_comment",
            "src/app.rs",
            format!("/*\n * pre-existing block comment\n * {SG}\n */\npub fn ok() {{}}\n"),
        ),
    ];

    for (label, rel, content) in &bypass_cases {
        let report = commit_and_check(rel, content, label);
        assert_eq!(
            report.exit_code, SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
            "bypass case `{label}` must fail with EXIT 79, got report: {report:?}"
        );
        assert!(
            !report.added_suppressions.is_empty(),
            "bypass case `{label}` must record added_suppressions"
        );
    }

    // Negative controls: real URL, quoted `#`, and CLI flag literals must pass (`EXIT 0`).
    let clean_rs = format!(
        "pub fn ok() -> [&'static str; 3] {{\n    [\n        \"https://example.com/{CX}\",\n        \"foo# {SG}\",\n        \"--{CX}\",\n    ]\n}}\n"
    );
    let clean_report = commit_and_check("src/app.rs", &clean_rs, "negative_controls");
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        clean_report.exit_code, EXIT_OK,
        "legitimate string/URL/flag literals must pass with EXIT 0, got: {clean_report:?}"
    );
}

#[test]
fn tier2_policy_dir_fails_closed_rejects_symlinks_and_loads_subdir_scip_rules() {
    use crate::exit_codes::{EXIT_CI_VIOLATION, POLICY_TAMPER_DETECTED};
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let dir = std::env::temp_dir().join(format!(
        "cortex-ci-t2-pdir-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/api")).expect("mkdir src/api");

    let run_git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    run_git(&["init", "-q"]);
    run_git(&["config", "user.email", "ci-test@cortex.local"]);
    run_git(&["config", "user.name", "CI Test"]);
    fs::write(dir.join("src/api/routes.ts"), "export const ok = true;\n").unwrap();
    run_git(&["add", "-A"]);
    run_git(&["commit", "-q", "-m", "base"]);
    let base_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();

    fs::write(
        dir.join("src/api/routes.ts"),
        "export function handler() { return createOrder(); }\n",
    )
    .unwrap();
    run_git(&["add", "-A"]);
    run_git(&["commit", "-q", "-m", "head"]);
    let head_oid = run_git(&["rev-parse", "HEAD"]).trim().to_string();

    let head_scip = dir.join("head.scip.json");
    fs::write(
        &head_scip,
        r#"{
          "documents": [
            {
              "relative_path": "src/api/routes.ts",
              "language": "TypeScript",
              "symbols": [
                {
                  "symbol": "ts . app 1.0 `routes.ts`/handler().",
                  "kind": "Function",
                  "display_name": "handler",
                  "relationships": [
                    {
                      "dst_symbol": "ts . app 1.0 `orders.ts`/createOrder().",
                      "dst_file_path": "src/orders.ts",
                      "rel_kind": "CALLS"
                    }
                  ]
                }
              ],
              "occurrences": []
            }
          ]
        }"#,
    )
    .unwrap();

    let run_t2 = |pdir: std::path::PathBuf| -> CiCheckReport {
        execute_ci_check(&CiCheckOptions {
            workspace: dir.clone(),
            tier: 2,
            base: Some(base_oid.clone()),
            head: Some(head_oid.clone()),
            policy_dir: Some(pdir),
            head_scip: Some(head_scip.clone()),
            skip_worktree_ignored_probe: true,
            ..Default::default()
        })
    };

    // 1. Missing explicit `--policy-dir` fails closed with EXIT 64 (`CORTEX_ERR_SHALLOW_REPO`).
    let missing_rep = run_t2(dir.join("missing-policy-dir"));
    assert_eq!(missing_rep.exit_code, CORTEX_ERR_SHALLOW_REPO);

    // 2. Non-directory file passed as `--policy-dir` fails closed with EXIT 64.
    let plain_file = dir.join("not-a-dir.yml");
    fs::write(&plain_file, "type: scip_path_assertion\n").unwrap();
    let nondir_rep = run_t2(plain_file);
    assert_eq!(nondir_rep.exit_code, CORTEX_ERR_SHALLOW_REPO);

    // 3. Symlinked `--policy-dir` and symlinked `.cortex` intermediate segment reject with EXIT 78.
    let real_policy = dir.join("real-policy");
    fs::create_dir_all(real_policy.join("security")).unwrap();
    let scip_rule_yaml = r#"id: T2-NESTED-AUTH
type: scip_path_assertion
severity: block
entrypoints:
  - file_glob: "src/api/**"
    symbol_glob: "*::handler*"
must_reach_any:
  - symbol_glob: "*::requireAuth*"
max_hops: 3
"#;
    let nested_rule = real_policy.join("security/t2-auth.yml");
    fs::write(&nested_rule, scip_rule_yaml).unwrap();

    let sym_pdir = dir.join("sym-policy-dir");
    symlink(&real_policy, &sym_pdir).unwrap();
    assert_eq!(run_t2(sym_pdir).exit_code, POLICY_TAMPER_DETECTED);

    let base_with_sym_dot_cortex = dir.join("base-sym-dot-cortex");
    fs::create_dir_all(&base_with_sym_dot_cortex).unwrap();
    symlink(&real_policy, base_with_sym_dot_cortex.join(".cortex")).unwrap();
    assert_eq!(
        run_t2(base_with_sym_dot_cortex).exit_code,
        POLICY_TAMPER_DETECTED
    );

    // 4. Valid nested subdirectory SCIP rule loads via `--policy-dir` and blocks missing guard.
    let nested_rep = run_t2(real_policy.clone());
    assert_eq!(nested_rep.rules_loaded, 1);
    assert_eq!(nested_rep.exit_code, EXIT_CI_VIOLATION);
    assert!(
        nested_rep
            .tier2_blocking_violations
            .iter()
            .any(|v| v.rule_id == "T2-NESTED-AUTH"),
        "expected T2-NESTED-AUTH violation, got: {:?}",
        nested_rep.tier2_blocking_violations
    );

    // 5. Symlinked rule inside subdirectory rejects with EXIT 78 (`POLICY_TAMPER_DETECTED`).
    symlink(&nested_rule, real_policy.join("security/evil-link.yml")).unwrap();
    assert_eq!(run_t2(real_policy).exit_code, POLICY_TAMPER_DETECTED);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn committed_ephemeral_ci_scratch_dirs_fail_closed_while_untracked_ignored_scratch_passes() {
    use std::fs;
    use std::process::Command;

    let nonce = format!(
        "cortex_ci_scratch_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let dir = std::env::temp_dir().join(nonce);
    fs::create_dir_all(&dir).unwrap();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };

    git(&["init"]);
    git(&["config", "user.email", "ci-test@example.com"]);
    git(&["config", "user.name", "CI Test"]);
    fs::write(
        dir.join(".gitignore"),
        ".cortex-ci-tmp/\n.cortex-ci-out/\n.cortex-tier2-out/\n",
    )
    .unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(dir.join("src/app.ts"), "export const ok = 1;\n").unwrap();
    git(&["add", ".gitignore", "src/app.ts"]);
    git(&["commit", "-m", "base"]);
    let base_oid = git(&["rev-parse", "HEAD"]);

    // Positive: untracked gitignored `.cortex-ci-tmp` / `.cortex-ci-out` scratch files on disk
    // must NOT fail a clean PR commit.
    fs::create_dir_all(dir.join(".cortex-ci-tmp")).unwrap();
    fs::write(dir.join(".cortex-ci-tmp/rename-map.tsv"), "").unwrap();
    fs::create_dir_all(dir.join(".cortex-ci-out")).unwrap();
    fs::write(dir.join(".cortex-ci-out/cortex-tier1.sarif"), "{}").unwrap();
    fs::write(dir.join("src/app.ts"), "export const ok = 2;\n").unwrap();
    git(&["add", "src/app.ts"]);
    git(&["commit", "-m", "clean change"]);
    let clean_oid = git(&["rev-parse", "HEAD"]);

    let clean_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(clean_oid),
        ..Default::default()
    });
    assert_eq!(
        clean_rep.exit_code, 0,
        "untracked gitignored scratch dirs should not fail clean PR: {clean_rep:?}"
    );
    assert!(clean_rep.tampered_paths.is_empty());

    // Negative 1: committing a file under `.cortex-ci-tmp/` must NOT be dropped and must fail with EXIT 78.
    let suppress_line = concat!("// cortex-", "ignore: test-reason\n");
    fs::write(
        dir.join(".cortex-ci-tmp/bad.ts"),
        format!("{suppress_line}export const x = 1;\n"),
    )
    .unwrap();
    git(&["add", "-f", ".cortex-ci-tmp/bad.ts"]);
    git(&["commit", "-m", "commit under ephemeral scratch dir"]);
    let tamper_oid = git(&["rev-parse", "HEAD"]);

    let tamper_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(tamper_oid.clone()),
        ..Default::default()
    });
    assert_eq!(
        tamper_rep.exit_code, POLICY_TAMPER_DETECTED,
        "committed .cortex-ci-tmp file must fail closed with EXIT 78: {tamper_rep:?}"
    );
    assert!(
        tamper_rep
            .tampered_paths
            .iter()
            .any(|p| p == ".cortex-ci-tmp/bad.ts"),
        "expected .cortex-ci-tmp/bad.ts in tampered_paths: {:?}",
        tamper_rep.tampered_paths
    );

    // Negative 2: even with `--policy-approved`, suppression directives committed under
    // `.cortex-ci-tmp/` must NOT be skipped and must fail with EXIT 79.
    let supp_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        base: Some(base_oid),
        head: Some(tamper_oid),
        policy_approved: true,
        ..Default::default()
    });
    assert_eq!(
        supp_rep.exit_code,
        crate::exit_codes::SUPPRESSION_BYPASS_REQUIRES_APPROVAL,
        "committed suppression under .cortex-ci-tmp must fail closed with EXIT 79: {supp_rep:?}"
    );
    assert!(
        supp_rep
            .added_suppressions
            .iter()
            .any(|h| h.file_path == ".cortex-ci-tmp/bad.ts"),
        "expected suppression hit in .cortex-ci-tmp/bad.ts: {:?}",
        supp_rep.added_suppressions
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn df314_39_git_batch_list_yaml_enforces_512_cap_depth_8_and_intermediate_dir_symlinks() {
    use crate::exit_codes::POLICY_TAMPER_DETECTED;
    use cortex_core::ast_synthesis::{MAX_POLICY_DIR_DEPTH, MAX_RULES_FILES_CAP};
    use std::os::unix::fs::symlink;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let make_repo = |tag: &str| {
        let dir = std::env::temp_dir().join(format!(
            "cortex-df314-39-gb-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".cortex/rules")).unwrap();
        for args in [
            &["init", "-q"][..],
            &["config", "user.email", "ci-test@cortex.local"][..],
            &["config", "user.name", "CI Test"][..],
        ] {
            let out = Command::new("git").arg("-C").arg(&dir).args(args).output().unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        }
        dir
    };
    let commit_all = |dir: &Path| {
        for args in [&["add", "-A"][..], &["commit", "-q", "-m", "snap"][..]] {
            let out = Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    };

    // 1. Depth == MAX_POLICY_DIR_DEPTH (8 subdirs) passes; depth == 9 fails with POLICY_TAMPER_DETECTED.
    {
        let dir = make_repo("depth");
        let mut d8 = dir.join(".cortex/rules");
        for i in 1..=MAX_POLICY_DIR_DEPTH {
            d8.push(format!("d{i}"));
        }
        fs::create_dir_all(&d8).unwrap();
        fs::write(d8.join("ok.yml"), "id: ok\n").unwrap();
        commit_all(&dir);

        let mut reader = GitBatchBlobReader::new(&dir);
        let listed = reader
            .list_yaml_files("HEAD", ".cortex/rules")
            .expect("depth == 8 must succeed");
        assert_eq!(listed.len(), 1);

        let d9 = d8.join("d9");
        fs::create_dir_all(&d9).unwrap();
        fs::write(d9.join("too_deep.yml"), "id: deep\n").unwrap();
        commit_all(&dir);

        let mut reader2 = GitBatchBlobReader::new(&dir);
        let (code, msg) = reader2
            .list_yaml_files("HEAD", ".cortex/rules")
            .expect_err("depth == 9 must fail closed");
        assert_eq!(code, POLICY_TAMPER_DETECTED);
        assert!(msg.contains("POLICY_TAMPER_DETECTED"), "{msg}");
        let _ = fs::remove_dir_all(&dir);
    }

    // 2. Intermediate directory symlink inside `.cortex/rules/` fails with POLICY_TAMPER_DETECTED.
    {
        let dir = make_repo("symdir");
        fs::create_dir_all(dir.join("outside")).unwrap();
        fs::write(dir.join("outside/evil.yml"), "id: evil\n").unwrap();
        symlink("../../outside", dir.join(".cortex/rules/linked_sub")).unwrap();
        commit_all(&dir);

        let mut reader = GitBatchBlobReader::new(&dir);
        let (code, msg) = reader
            .list_yaml_files("HEAD", ".cortex/rules")
            .expect_err("intermediate dir symlink must fail closed");
        assert_eq!(code, POLICY_TAMPER_DETECTED);
        assert!(msg.contains("POLICY_TAMPER_DETECTED"), "{msg}");
        let _ = fs::remove_dir_all(&dir);
    }

    // 3. 512 YAML files pass; 513th YAML file fails with POLICY_TAMPER_DETECTED.
    {
        let dir = make_repo("cap512");
        let rules_dir = dir.join(".cortex/rules");
        for i in 0..MAX_RULES_FILES_CAP {
            fs::write(rules_dir.join(format!("r_{i:04}.yml")), format!("id: r-{i}\n")).unwrap();
        }
        commit_all(&dir);

        let mut reader = GitBatchBlobReader::new(&dir);
        let listed = reader
            .list_yaml_files("HEAD", ".cortex/rules")
            .expect("512 YAML files must succeed");
        assert_eq!(listed.len(), MAX_RULES_FILES_CAP);

        fs::write(rules_dir.join("r_overflow.yml"), "id: overflow\n").unwrap();
        commit_all(&dir);

        let mut reader2 = GitBatchBlobReader::new(&dir);
        let (code, msg) = reader2
            .list_yaml_files("HEAD", ".cortex/rules")
            .expect_err("513 YAML files must fail closed");
        assert_eq!(code, POLICY_TAMPER_DETECTED);
        assert!(msg.contains("POLICY_TAMPER_DETECTED"), "{msg}");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn df314_39_tier1_snapshot_enforces_head_union_worktree_policy_lock_weakening_and_deletion() {
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        write_policy_lock_nofollow,
    };
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let dir = std::env::temp_dir().join(format!(
        "cortex-df314-39-head-lock-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join(".cortex/rules")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();

    let git = |args: &[&str]| -> String {
        let out = Command::new("git").arg("-C").arg(&dir).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "ci-test@cortex.local"]);
    git(&["config", "user.name", "CI Test"]);

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("head-union"));
    c.write_to_workspace_nofollow(&dir).unwrap();
    fs::write(
        dir.join(".cortex/rules/ban-todo.yml"),
        "id: ban-todo\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
    )
    .unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();

    let mut strict_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    strict_controls.max_fanout_files = 1;
    strict_controls.min_ast_nodes = 12;
    strict_controls.rule_severities.clear();
    strict_controls
        .rule_severities
        .insert("ban-todo".to_string(), "block".to_string());
    let head_lock = compute_policy_lock(&dir, &strict_controls, &[]).expect("head lock");
    write_policy_lock_nofollow(&dir, &head_lock).unwrap();

    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "base"]);
    let head_tree = git(&["rev-parse", "HEAD^{tree}"]);

    // 1. Clean HEAD + matching worktree passes.
    evaluate_tier1_snapshot_ast_diff(&dir, "HEAD", &head_tree)
        .expect("matching HEAD and worktree lock must pass");

    // 2. Weakening worktree `policy.lock.json` (self-rehashed with looser max_fanout_files & dropped rule)
    //    MUST still fail closed with POLICY_TAMPER_DETECTED!
    let mut weak_controls = strict_controls.clone();
    weak_controls.max_fanout_files = 200;
    weak_controls.rule_severities.clear();
    let weak_lock = compute_policy_lock(&dir, &weak_controls, &[]).expect("weak lock");
    write_policy_lock_nofollow(&dir, &weak_lock).unwrap();
    let weak_err = evaluate_tier1_snapshot_ast_diff(&dir, "HEAD", &head_tree)
        .expect_err("weakened worktree policy.lock.json must fail closed");
    assert!(
        weak_err.contains("POLICY_TAMPER_DETECTED"),
        "expected POLICY_TAMPER_DETECTED on weakened worktree lock: {weak_err}"
    );

    // 3. Deleting worktree `policy.lock.json` while HEAD has one MUST fail closed with POLICY_TAMPER_DETECTED!
    fs::remove_file(dir.join(POLICY_LOCK_FILENAME)).unwrap();
    let del_err = evaluate_tier1_snapshot_ast_diff(&dir, "HEAD", &head_tree)
        .expect_err("deleted worktree policy.lock.json must fail closed");
    assert!(
        del_err.contains("POLICY_TAMPER_DETECTED"),
        "expected POLICY_TAMPER_DETECTED on deleted worktree lock: {del_err}"
    );

    let _ = fs::remove_dir_all(&dir);
}
