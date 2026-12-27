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

#[test]
fn df314_35_severity_rank_maps_note_and_hint_to_1_and_applies_monotone_ast_floors() {
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, compute_policy_lock, load_ast_rules_from_yaml_str,
        rule_severity_rank,
    };

    // 1. Exact parity with `policy_ratchet::controls::rule_severity_rank` (`"note"`/`"hint"` => 1, not 0).
    for (tok, expected) in [
        ("error", 3u8),
        ("block", 3),
        ("critical", 3),
        ("high", 3),
        ("deny", 3),
        ("warn", 2),
        ("warning", 2),
        ("info", 1),
        ("note", 1),
        ("hint", 1),
        ("off", 0),
        ("none", 0),
        ("disabled", 0),
        ("unknown", 0),
        ("", 0),
    ] {
        assert_eq!(
            severity_rank_fail_closed(tok),
            expected,
            "unexpected rank for `{tok}`"
        );
        if let Some(core_rank) = rule_severity_rank(tok) {
            assert_eq!(
                severity_rank_fail_closed(tok),
                core_rank,
                "parity drift with policy_ratchet::rule_severity_rank for `{tok}`"
            );
        }
    }

    // 2. `apply_locked_ast_rule_severities` strictly elevates and NEVER downgrades.
    let tmp = std::env::temp_dir().join(format!("cortex-df314-35-floor-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let mut rules = load_ast_rules_from_yaml_str(
        r#"rules:
  - id: r-warn
    language: Rust
    severity: warning
    rule:
      pattern: todo!()
  - id: r-info
    language: Rust
    severity: info
    rule:
      pattern: dbg!($X)
  - id: r-hint
    language: Rust
    severity: hint
    rule:
      pattern: unimplemented!()
  - id: r-err
    language: Rust
    severity: error
    rule:
      pattern: panic!($X)
"#,
        "rules.yml",
    )
    .expect("compile rules");
    assert_eq!(rules[0].severity, "warning");
    assert_eq!(rules[1].severity, "note");
    assert_eq!(rules[2].severity, "note");
    assert_eq!(rules[3].severity, "error");

    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls.rule_severities.insert("r-warn".to_string(), "block".to_string());
    controls.rule_severities.insert("r-info".to_string(), "error".to_string());
    controls.rule_severities.insert("r-hint".to_string(), "warning".to_string());
    controls.rule_severities.insert("r-err".to_string(), "info".to_string());
    let lock = compute_policy_lock(&tmp, &controls, &[]).expect("compute lock");

    apply_locked_ast_rule_severities(&mut rules, Some(&lock));
    assert_eq!(rules[0].severity, "block");
    assert_eq!(rules[1].severity, "error");
    assert_eq!(rules[2].severity, "warning");
    assert_eq!(
        rules[3].severity, "error",
        "locked lower severity must never downgrade an error rule"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn df314_35_tier1_advisory_rules_emit_sarif_pass_ci_and_stop_until_elevated_by_policy_lock() {
    use crate::exit_codes::{EXIT_CI_VIOLATION, EXIT_OK, POLICY_TAMPER_DETECTED};
    use crate::harnesses::stop_gate::{
        StopHookDecision, decide_stop_action_for_scan,
        snapshot_working_tree_tier1_scan_with_cortex_home,
    };
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        write_policy_lock_nofollow,
    };
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let base_tmp = std::env::temp_dir().join(format!(
        "cortex-df314-35-e2e-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base_tmp);
    let home = base_tmp.join("home");
    let cortex_home = home.join(".cortex");
    let dir = base_tmp.join("repo");
    fs::create_dir_all(&cortex_home).unwrap();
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

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("df314-35"));
    c.write_to_workspace_nofollow(&dir).unwrap();
    fs::write(
        dir.join(".cortex/rules/advisory.yml"),
        r#"rules:
  - id: adv-warn-todo
    language: Rust
    severity: warning
    message: Prefer resolving todo!() before release
    rule:
      pattern: todo!()
  - id: adv-info-dbg
    language: Rust
    severity: info
    message: Informational dbg!() diagnostic
    rule:
      pattern: dbg!($X)
  - id: adv-hint-unimpl
    language: Rust
    severity: hint
    message: Hint for unimplemented!() stub
    rule:
      pattern: unimplemented!()
"#,
    )
    .unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn demo(x: i32) { let _ = dbg!(x); if x > 0 { todo!() } else { unimplemented!() } }\n",
    )
    .unwrap();

    // Lock `adv-info-dbg: "info"` and `adv-hint-unimpl: "hint"` to verify `"note"` (rank 1)
    // satisfies `"info"`/`"hint"` floors without false `POLICY_TAMPER_DETECTED`.
    let mut advisory_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    advisory_controls
        .rule_severities
        .insert("adv-warn-todo".to_string(), "warning".to_string());
    advisory_controls
        .rule_severities
        .insert("adv-info-dbg".to_string(), "info".to_string());
    advisory_controls
        .rule_severities
        .insert("adv-hint-unimpl".to_string(), "hint".to_string());
    let advisory_lock = compute_policy_lock(&dir, &advisory_controls, &[]).expect("advisory lock");
    write_policy_lock_nofollow(&dir, &advisory_lock).unwrap();

    // 1. Unborn-HEAD path: all 3 advisory rules emit in `tier1_advisory_violations` + SARIF at
    //    `warning`/`note` levels while `ci-check` exits `0` (`EXIT_OK`) with 0 false tamper errors!
    let unborn_sarif = base_tmp.join("unborn.sarif");
    let unborn_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        sarif_out: Some(unborn_sarif.clone()),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(unborn_rep.exit_code, EXIT_OK, "unborn advisory must exit 0: {unborn_rep:?}");
    assert!(unborn_rep.tier1_blocking_violations.is_empty());
    assert_eq!(unborn_rep.tier1_advisory_violations.len(), 3);
    let unborn_sarif_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&unborn_sarif).unwrap()).unwrap();
    let unborn_results = unborn_sarif_val["runs"][0]["results"].as_array().unwrap();
    assert_eq!(unborn_results.len(), 3);
    assert!(
        unborn_results
            .iter()
            .any(|r| r["ruleId"] == "adv-warn-todo" && r["level"] == "warning"),
        "expected SARIF warning level: {unborn_results:?}"
    );
    assert!(
        unborn_results
            .iter()
            .any(|r| r["ruleId"] == "adv-info-dbg" && r["level"] == "note"),
        "expected SARIF note level for info: {unborn_results:?}"
    );
    assert!(
        unborn_results
            .iter()
            .any(|r| r["ruleId"] == "adv-hint-unimpl" && r["level"] == "note"),
        "expected SARIF note level for hint: {unborn_results:?}"
    );

    // 2. Commit clean base, then add advisory violations in HEAD commit: diff path exits `0`,
    //    emits SARIF `warning`/`note`, AND `Stop` gate does NOT loop (`Allow`).
    fs::write(dir.join("src/lib.rs"), "pub fn clean() -> i32 { 1 }\n").unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "base-clean"]);
    let base_oid = git(&["rev-parse", "HEAD"]);

    // Dirty working tree with all 3 advisory findings -> `Stop` gate MUST NOT loop!
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn demo(x: i32) { let _ = dbg!(x); if x > 0 { todo!() } else { unimplemented!() } }\n",
    )
    .unwrap();
    let stop_scan_adv = snapshot_working_tree_tier1_scan_with_cortex_home(
        &dir,
        Some(&home),
        Some(&cortex_home),
        None,
    );
    assert_eq!(
        stop_scan_adv.total_violations, 0,
        "advisory Tier-1 rules must not trigger Stop violations: {stop_scan_adv:?}"
    );
    assert_eq!(
        decide_stop_action_for_scan("NO_TOOL_CALL", false, &stop_scan_adv),
        StopHookDecision::Stop,
        "advisory Tier-1 rules must not loop Stop"
    );

    git(&["add", "src/lib.rs"]);
    git(&["commit", "-q", "-m", "head-advisory"]);
    let head_oid = git(&["rev-parse", "HEAD"]);

    let diff_sarif = base_tmp.join("diff.sarif");
    let diff_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(head_oid.clone()),
        sarif_out: Some(diff_sarif.clone()),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(diff_rep.exit_code, EXIT_OK, "diff advisory must exit 0: {diff_rep:?}");
    assert!(diff_rep.tier1_blocking_violations.is_empty());
    assert_eq!(diff_rep.tier1_advisory_violations.len(), 3);
    let diff_sarif_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&diff_sarif).unwrap()).unwrap();
    assert_eq!(diff_sarif_val["runs"][0]["results"].as_array().unwrap().len(), 3);

    // 3. Elevate `adv-warn-todo` & `adv-info-dbg` to `"block"`/`"error"` in `policy.lock.json`:
    //    - With `--policy-approved` (where `check_rule_severities` is bypassed), `apply_locked_ast_rule_severities`
    //      elevates them to rank 3 -> moves into `tier1_blocking_violations`, emits SARIF `error`, fails `EXIT 1`!
    //    - Without `--policy-approved` when committed in `HEAD` (or `base`), fails closed `EXIT 78`!
    let mut strict_controls = advisory_controls.clone();
    strict_controls
        .rule_severities
        .insert("adv-warn-todo".to_string(), "block".to_string());
    strict_controls
        .rule_severities
        .insert("adv-info-dbg".to_string(), "error".to_string());
    let strict_lock = compute_policy_lock(&dir, &strict_controls, &[]).expect("strict lock");
    write_policy_lock_nofollow(&dir, &strict_lock).unwrap();

    let elevated_sarif = base_tmp.join("elevated.sarif");
    let elevated_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(head_oid.clone()),
        policy_approved: true,
        sarif_out: Some(elevated_sarif.clone()),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(
        elevated_rep.exit_code, EXIT_CI_VIOLATION,
        "policy.lock.json floor must elevate advisory rules to EXIT 1: {elevated_rep:?}"
    );
    assert_eq!(elevated_rep.tier1_blocking_violations.len(), 2);
    assert_eq!(elevated_rep.tier1_advisory_violations.len(), 1);
    assert_eq!(elevated_rep.tier1_advisory_violations[0].rule_id, "adv-hint-unimpl");
    let elev_sarif_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&elevated_sarif).unwrap()).unwrap();
    let elev_results = elev_sarif_val["runs"][0]["results"].as_array().unwrap();
    assert!(
        elev_results
            .iter()
            .any(|r| r["ruleId"] == "adv-warn-todo" && r["level"] == "error"),
        "elevated warn rule must have SARIF error level: {elev_results:?}"
    );
    assert!(
        elev_results
            .iter()
            .any(|r| r["ruleId"] == "adv-info-dbg" && r["level"] == "error"),
        "elevated info rule must have SARIF error level: {elev_results:?}"
    );

    // Without `--policy-approved`, committing `strict_lock` while YAML stays `warning` fails `EXIT 78`.
    git(&["add", "policy.lock.json"]);
    git(&["commit", "-q", "-m", "head-strict-lock"]);
    let head_strict_oid = git(&["rev-parse", "HEAD"]);
    let tamper_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        base: Some(head_strict_oid.clone()),
        head: Some(head_strict_oid),
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(tamper_rep.exit_code, POLICY_TAMPER_DETECTED, "{tamper_rep:?}");

    // Restore `HEAD` to `head_oid` (still `advisory_lock`) and write `strict_lock` only to worktree
    // to exercise `HEAD ∪ worktree` snapshot tightening in `tier1.rs`.
    git(&["reset", "--hard", "-q", &head_oid]);
    write_policy_lock_nofollow(&dir, &strict_lock).unwrap();

    // 4. `Stop` gate on `HEAD ∪ worktree` snapshot: tightening worktree `policy.lock.json`
    //    to `"block"` blocks/loops `Stop` (fails closed via `POLICY_TAMPER_DETECTED`), AND once
    //    committed as `severity: error` matching `policy.lock.json` `"block"`, loops `Stop` via
    //    non-tamper Tier-1 blocking violation!
    let stop_scan_wt_lock = snapshot_working_tree_tier1_scan_with_cortex_home(
        &dir,
        Some(&home),
        Some(&cortex_home),
        None,
    );
    assert!(
        stop_scan_wt_lock.total_violations > 0,
        "tightened worktree policy.lock.json must block Stop: {stop_scan_wt_lock:?}"
    );
    assert!(matches!(
        decide_stop_action_for_scan("NO_TOOL_CALL", false, &stop_scan_wt_lock),
        StopHookDecision::Continue { .. }
    ));

    // Commit elevated `severity: error` rule + strict lock on clean `src/lib.rs`, then introduce `todo!()` in worktree.
    fs::write(
        dir.join(".cortex/rules/advisory.yml"),
        r#"rules:
  - id: adv-warn-todo
    language: Rust
    severity: error
    message: Blocking todo!() rule
    rule:
      pattern: todo!()
  - id: adv-info-dbg
    language: Rust
    severity: error
    message: Blocking dbg!() rule
    rule:
      pattern: dbg!($X)
  - id: adv-hint-unimpl
    language: Rust
    severity: hint
    message: Hint for unimplemented!() stub
    rule:
      pattern: unimplemented!()
"#,
    )
    .unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn clean() -> i32 { 1 }\n").unwrap();
    let strict_lock_2 = compute_policy_lock(&dir, &strict_controls, &[]).expect("strict lock 2");
    write_policy_lock_nofollow(&dir, &strict_lock_2).unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "elevated-rules-committed"]);

    fs::write(dir.join("src/lib.rs"), "pub fn bad() { todo!() }\n").unwrap();
    let stop_scan_block = snapshot_working_tree_tier1_scan_with_cortex_home(
        &dir,
        Some(&home),
        Some(&cortex_home),
        None,
    );
    assert_eq!(stop_scan_block.tamper_violations, 0, "{stop_scan_block:?}");
    assert_eq!(stop_scan_block.non_tamper_violations, 1, "{stop_scan_block:?}");
    assert!(matches!(
        decide_stop_action_for_scan("NO_TOOL_CALL", false, &stop_scan_block),
        StopHookDecision::Continue { .. }
    ));

    // Unborn-HEAD with elevated `--policy-approved` lock also blocks (`EXIT 1`).
    let unborn_elev_dir = base_tmp.join("unborn-elev");
    fs::create_dir_all(unborn_elev_dir.join(".cortex/rules")).unwrap();
    fs::create_dir_all(unborn_elev_dir.join("src")).unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&unborn_elev_dir)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    c.write_to_workspace_nofollow(&unborn_elev_dir).unwrap();
    fs::write(
        unborn_elev_dir.join(".cortex/rules/w.yml"),
        "id: unborn-warn\nlanguage: Rust\nseverity: warning\nrule:\n  pattern: todo!()\n",
    )
    .unwrap();
    fs::write(unborn_elev_dir.join("src/lib.rs"), "pub fn x() { todo!() }\n").unwrap();
    let mut u_ctrl = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    u_ctrl
        .rule_severities
        .insert("unborn-warn".to_string(), "block".to_string());
    let u_lock = compute_policy_lock(&unborn_elev_dir, &u_ctrl, &[]).expect("u_lock");
    write_policy_lock_nofollow(&unborn_elev_dir, &u_lock).unwrap();
    let u_rep = execute_ci_check(&CiCheckOptions {
        workspace: unborn_elev_dir,
        tier: 1,
        policy_approved: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(u_rep.exit_code, EXIT_CI_VIOLATION, "{u_rep:?}");
    assert_eq!(u_rep.tier1_blocking_violations.len(), 1);
    assert_eq!(u_rep.tier1_blocking_violations[0].severity, "block");
    assert!(u_rep.tier1_advisory_violations.is_empty());

    // Backward-compatible JSON serialization: `tier1_advisory_violations` is omitted when empty.
    let u_json = serde_json::to_value(&u_rep).expect("serialize report");
    assert!(
        u_json.get("tier1_advisory_violations").is_none(),
        "empty tier1_advisory_violations must be omitted from JSON: {u_json}"
    );
    let diff_json = serde_json::to_value(&diff_rep).expect("serialize diff report");
    assert_eq!(
        diff_json["tier1_advisory_violations"].as_array().map(Vec::len),
        Some(3),
        "populated tier1_advisory_violations must serialize in JSON: {diff_json}"
    );

    // Synthetic fail-closed findings (`error` rank 3) always stay blocking, never advisory or dropped.
    let synthetic_unscannable = tier1::make_unscannable_ast_violation(
        "TIER1_UNSCANNABLE_SOURCE",
        "src/big.rs",
        "oversize".to_string(),
        "<oversize>".to_string(),
    );
    let synthetic_symlink = tier1::make_unscannable_ast_violation(
        "TIER1_SYMLINK_SOURCE_FORBIDDEN",
        "src/link.rs",
        "symlink".to_string(),
        "symlink".to_string(),
    );
    let off_finding = AstRuleViolation {
        rule_id: "disabled-rule".to_string(),
        severity: "off".to_string(),
        message: "disabled".to_string(),
        file_path: "src/lib.rs".to_string(),
        start_line: 1,
        start_col: 1,
        end_line: 1,
        end_col: 1,
        matched_snippet: "x".to_string(),
        enclosing_function: None,
    };
    let (part_block, part_adv) =
        partition_tier1_violations(vec![synthetic_unscannable, synthetic_symlink, off_finding]);
    assert_eq!(part_block.len(), 2);
    assert!(part_adv.is_empty());

    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn df314_46_local_precommit_allows_newly_sealed_rules_with_and_without_base_policy_lock() {
    use crate::exit_codes::{EXIT_OK, POLICY_TAMPER_DETECTED};
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        write_policy_lock_nofollow,
    };
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let base_tmp = std::env::temp_dir().join(format!(
        "cortex-df314-46-pos-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base_tmp);
    let dir = base_tmp.join("repo");
    fs::create_dir_all(dir.join("src")).unwrap();

    let git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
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

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("df314-46-pos"));
    c.write_to_workspace_nofollow(&dir).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() -> usize { 1 }\n").unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "base-no-lock"]);

    let empty_scip = base_tmp.join("head.scip.json");
    fs::write(&empty_scip, r#"{"documents":[]}"#).unwrap();

    // 1. Missing `.cortex/rules/` directory while sealing a locked rule in worktree `policy.lock.json`
    //    must STILL fail closed with `POLICY_RULE_MISSING` (`EXIT 78`).
    let mut ghost_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    ghost_controls
        .rule_severities
        .insert("ghost-rule".to_string(), "block".to_string());
    let ghost_lock = compute_policy_lock(&dir, &ghost_controls, &[]).expect("ghost lock");
    write_policy_lock_nofollow(&dir, &ghost_lock).unwrap();
    let ghost_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(ghost_rep.exit_code, POLICY_TAMPER_DETECTED, "{ghost_rep:?}");
    assert!(
        ghost_rep
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("POLICY_RULE_MISSING") && m.contains("ghost-rule")),
        "missing .cortex/rules/ must fail closed with POLICY_RULE_MISSING: {:?}",
        ghost_rep.error_message
    );

    // 2. Wave C scenario (no `HEAD:policy.lock.json` yet): add brand-new Tier-1 AST + Tier-2 SCIP
    //    rules in worktree and seal them into worktree `policy.lock.json` -> local `pre-commit`
    //    (`cortex ci-check --tier 1 --no-ignore`) and Tier 2 both PASS cleanly (`EXIT 0`)!
    fs::create_dir_all(dir.join(".cortex/rules")).unwrap();
    fs::write(
        dir.join(".cortex/rules/wave-c-new.yml"),
        "id: wave-c-new-ast\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
    )
    .unwrap();
    fs::write(
        dir.join(".cortex/rules/wave-c-scip.yml"),
        "id: wave-c-new-scip\ntype: scip_path_assertion\nseverity: block\nentrypoints:\n  - file_glob: \"src/routes/**\"\nmust_reach_any:\n  - symbol_glob: \"*require_auth*\"\n",
    )
    .unwrap();
    let mut controls_v1 = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls_v1
        .rule_severities
        .insert("wave-c-new-ast".to_string(), "block".to_string());
    controls_v1
        .rule_severities
        .insert("wave-c-new-scip".to_string(), "block".to_string());
    let lock_v1 = compute_policy_lock(&dir, &controls_v1, &[]).expect("lock v1");
    write_policy_lock_nofollow(&dir, &lock_v1).unwrap();

    let wave_c_t1 = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(
        wave_c_t1.exit_code, EXIT_OK,
        "Wave C first-seal pre-commit must pass without POLICY_RULE_MISSING: {wave_c_t1:?}"
    );

    let wave_c_t2 = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 2,
        head_scip: Some(empty_scip.clone()),
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(
        wave_c_t2.exit_code, EXIT_OK,
        "Wave C first-seal local Tier 2 check must pass without POLICY_RULE_MISSING: {wave_c_t2:?}"
    );

    // 3. Existing `HEAD:policy.lock.json` scenario: commit v1, then add a brand-new `.cortex/rules/`
    //    rule + monotonically seal it into worktree `policy.lock.json` -> passes cleanly (`EXIT 0`)!
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "commit-v1-lock"]);

    fs::write(
        dir.join(".cortex/rules/wave-d-added.yml"),
        "id: wave-d-added-ast\nlanguage: Rust\nseverity: error\nrule:\n  pattern: unimplemented!()\n",
    )
    .unwrap();
    let mut controls_v2 = controls_v1;
    controls_v2
        .rule_severities
        .insert("wave-d-added-ast".to_string(), "block".to_string());
    let lock_v2 = compute_policy_lock(&dir, &controls_v2, &[]).expect("lock v2");
    write_policy_lock_nofollow(&dir, &lock_v2).unwrap();

    let wave_d_t1 = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(
        wave_d_t1.exit_code, EXIT_OK,
        "adding new rule + resealing on top of HEAD:policy.lock.json must pass: {wave_d_t1:?}"
    );

    let wave_d_t2 = execute_ci_check(&CiCheckOptions {
        workspace: dir,
        tier: 2,
        head_scip: Some(empty_scip),
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(
        wave_d_t2.exit_code, EXIT_OK,
        "adding new rule + resealing on top of HEAD:policy.lock.json must pass Tier 2: {wave_d_t2:?}"
    );

    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn df314_46_local_precommit_fails_closed_on_deleted_or_downgraded_head_locked_rules_and_missing_axioms() {
    use crate::exit_codes::POLICY_TAMPER_DETECTED;
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        write_policy_lock_nofollow,
    };
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let base_tmp = std::env::temp_dir().join(format!(
        "cortex-df314-46-neg1-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base_tmp);
    let dir = base_tmp.join("repo");
    fs::create_dir_all(dir.join(".cortex/rules")).unwrap();
    fs::create_dir_all(dir.join("src")).unwrap();

    let git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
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

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("df314-46-neg1"));
    c.write_to_workspace_nofollow(&dir).unwrap();
    let base_rule_path = dir.join(".cortex/rules/base-rule.yml");
    let base_rule_error =
        "id: base-ast-rule\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n";
    fs::write(&base_rule_path, base_rule_error).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() -> usize { 1 }\n").unwrap();

    let mut base_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    base_controls
        .rule_severities
        .insert("base-ast-rule".to_string(), "block".to_string());
    let base_lock = compute_policy_lock(&dir, &base_controls, &[]).expect("base lock");
    write_policy_lock_nofollow(&dir, &base_lock).unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "base-with-locked-rule"]);

    let empty_scip = base_tmp.join("head.scip.json");
    fs::write(&empty_scip, r#"{"documents":[]}"#).unwrap();

    // 1a. Delete locked rule YAML in worktree AND reseal `policy.lock.json` keeping the rule floor:
    //     worktree `active_policy_lock` validation catches missing rule BEFORE commit (`EXIT 78`).
    fs::remove_file(&base_rule_path).unwrap();
    let resealed_missing = compute_policy_lock(&dir, &base_controls, &[]).expect("reseal missing");
    write_policy_lock_nofollow(&dir, &resealed_missing).unwrap();
    let del_keep_t1 = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(del_keep_t1.exit_code, POLICY_TAMPER_DETECTED, "{del_keep_t1:?}");
    assert!(
        del_keep_t1
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("POLICY_RULE_MISSING") && m.contains("base-ast-rule")),
        "deleting locked rule in worktree must fail POLICY_RULE_MISSING: {:?}",
        del_keep_t1.error_message
    );
    let del_keep_t2 = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 2,
        head_scip: Some(empty_scip),
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(del_keep_t2.exit_code, POLICY_TAMPER_DETECTED, "{del_keep_t2:?}");
    assert!(
        del_keep_t2
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("POLICY_RULE_MISSING") && m.contains("base-ast-rule")),
        "Tier 2 must also fail POLICY_RULE_MISSING on deleted worktree rule: {:?}",
        del_keep_t2.error_message
    );

    // 1b. Delete locked rule YAML AND drop it from worktree `policy.lock.json`:
    //     monotonic ratchet rejects downgrade (`EXIT 78` `POLICY_RATCHET_DOWNGRADE`).
    let mut dropped_controls = base_controls.clone();
    dropped_controls.rule_severities.remove("base-ast-rule");
    let dropped_lock = compute_policy_lock(&dir, &dropped_controls, &[]).expect("dropped lock");
    write_policy_lock_nofollow(&dir, &dropped_lock).unwrap();
    let del_drop_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(del_drop_rep.exit_code, POLICY_TAMPER_DETECTED, "{del_drop_rep:?}");
    assert_eq!(
        del_drop_rep.error_symbol.as_deref(),
        Some("POLICY_RATCHET_DOWNGRADE")
    );

    // 1c. Downgrade locked rule YAML to `warning` in worktree AND reseal keeping `block` floor:
    //     worktree `active_policy_lock` validation fails closed with `POLICY_RULE_DOWNGRADED`.
    fs::write(
        &base_rule_path,
        "id: base-ast-rule\nlanguage: Rust\nseverity: warning\nrule:\n  pattern: todo!()\n",
    )
    .unwrap();
    let resealed_warn = compute_policy_lock(&dir, &base_controls, &[]).expect("reseal warn");
    write_policy_lock_nofollow(&dir, &resealed_warn).unwrap();
    let dg_keep_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(dg_keep_rep.exit_code, POLICY_TAMPER_DETECTED, "{dg_keep_rep:?}");
    assert!(
        dg_keep_rep
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("POLICY_RULE_DOWNGRADED") && m.contains("base-ast-rule")),
        "downgrading locked rule in worktree must fail POLICY_RULE_DOWNGRADED: {:?}",
        dg_keep_rep.error_message
    );

    // 1d. Downgrade locked rule YAML AND downgrade worktree `policy.lock.json` to `warning`:
    //     monotonic ratchet rejects downgrade (`EXIT 78` `POLICY_RATCHET_DOWNGRADE`).
    let mut warn_controls = base_controls.clone();
    warn_controls
        .rule_severities
        .insert("base-ast-rule".to_string(), "warning".to_string());
    let warn_lock = compute_policy_lock(&dir, &warn_controls, &[]).expect("warn lock");
    write_policy_lock_nofollow(&dir, &warn_lock).unwrap();
    let dg_lock_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(dg_lock_rep.exit_code, POLICY_TAMPER_DETECTED, "{dg_lock_rep:?}");
    assert_eq!(
        dg_lock_rep.error_symbol.as_deref(),
        Some("POLICY_RATCHET_DOWNGRADE")
    );

    // 1e. Restore valid rule YAML, but add a missing `required_axiom_ids` entry to worktree
    //     `policy.lock.json` on top of existing `HEAD:policy.lock.json` -> `EXIT 78`.
    fs::write(&base_rule_path, base_rule_error).unwrap();
    let mut bad_ax_controls = base_controls;
    bad_ax_controls
        .required_axiom_ids
        .insert("AX-999-MISSING".to_string());
    let bad_ax_lock = compute_policy_lock(&dir, &bad_ax_controls, &[]).expect("bad ax lock");
    write_policy_lock_nofollow(&dir, &bad_ax_lock).unwrap();
    let bad_ax_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir,
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(bad_ax_rep.exit_code, POLICY_TAMPER_DETECTED, "{bad_ax_rep:?}");
    assert!(
        bad_ax_rep
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("AX-999-MISSING")),
        "missing required axiom in worktree policy.lock.json must fail closed: {:?}",
        bad_ax_rep.error_message
    );

    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn df314_46_local_precommit_fails_closed_on_worktree_rule_or_lockfile_digest_tampering() {
    use crate::exit_codes::POLICY_TAMPER_DETECTED;
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        write_policy_lock_nofollow,
    };
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let base_tmp = std::env::temp_dir().join(format!(
        "cortex-df314-46-neg2-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base_tmp);
    let dir = base_tmp.join("repo");
    fs::create_dir_all(dir.join("src")).unwrap();

    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-q"]);
    git(&["config", "user.email", "ci-test@cortex.local"]);
    git(&["config", "user.name", "CI Test"]);

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("df314-46-neg2"));
    c.write_to_workspace_nofollow(&dir).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() -> usize { 1 }\n").unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "base"]);

    fs::create_dir_all(dir.join(".cortex/rules")).unwrap();
    let rule_path = dir.join(".cortex/rules/new-rule.yml");
    let orig_yaml = "id: wt-new-rule\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n";
    fs::write(&rule_path, orig_yaml).unwrap();

    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls
        .rule_severities
        .insert("wt-new-rule".to_string(), "block".to_string());
    let lock = compute_policy_lock(&dir, &controls, &[]).expect("compute lock");
    write_policy_lock_nofollow(&dir, &lock).unwrap();

    // 2a. Tamper worktree `.cortex/rules/new-rule.yml` without resealing `policy.lock.json` -> EXIT 78.
    fs::write(
        &rule_path,
        "id: wt-new-rule\nlanguage: Rust\nseverity: error\nrule:\n  pattern: unimplemented!()\n",
    )
    .unwrap();
    let rule_tamper_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(
        rule_tamper_rep.exit_code, POLICY_TAMPER_DETECTED,
        "{rule_tamper_rep:?}"
    );
    assert!(
        rule_tamper_rep
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains(".cortex/rules")),
        "unsealed rule edit must fail with .cortex/rules drift: {:?}",
        rule_tamper_rep.error_message
    );

    // 2b. Restore `.cortex/rules/new-rule.yml`, then corrupt `policy.lock.json` `lock_blake3` -> EXIT 78.
    fs::write(&rule_path, orig_yaml).unwrap();
    let lock_path = dir.join("policy.lock.json");
    let mut lock_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&lock_path).unwrap()).unwrap();
    lock_json["lock_blake3"] = serde_json::json!("0".repeat(64));
    fs::write(&lock_path, serde_json::to_string_pretty(&lock_json).unwrap()).unwrap();

    let digest_tamper_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir,
        tier: 1,
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(
        digest_tamper_rep.exit_code, POLICY_TAMPER_DETECTED,
        "{digest_tamper_rep:?}"
    );
    assert!(
        digest_tamper_rep
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("BLAKE3")),
        "corrupted lock_blake3 must fail closed: {:?}",
        digest_tamper_rep.error_message
    );

    let _ = fs::remove_dir_all(&base_tmp);
}

#[test]
fn df314_46_pr_diff_head_tree_and_policy_dir_keep_strict_base_rule_isolation() {
    use crate::exit_codes::POLICY_TAMPER_DETECTED;
    use cortex_core::{
        PolicyControls, PolicyTemplateKind, build_constitution_from_template, compute_policy_lock,
        write_policy_lock_nofollow,
    };
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let base_tmp = std::env::temp_dir().join(format!(
        "cortex-df314-46-neg3-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base_tmp);
    let dir = base_tmp.join("repo");
    let empty_policy_dir = base_tmp.join("empty-policy");
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(&empty_policy_dir).unwrap();

    let git = |args: &[&str]| -> String {
        let out = Command::new("git")
            .arg("-C")
            .arg(&dir)
            .args(args)
            .output()
            .unwrap();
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

    let c = build_constitution_from_template(PolicyTemplateKind::Balanced, Some("df314-46-neg3"));
    c.write_to_workspace_nofollow(&dir).unwrap();
    fs::write(dir.join("src/lib.rs"), "pub fn ok() -> usize { 1 }\n").unwrap();
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "base"]);
    let base_oid = git(&["rev-parse", "HEAD"]);

    // Second commit touches only `src/lib.rs` so `base_oid != head_oid` and `tampered_paths` stays empty.
    fs::write(dir.join("src/lib.rs"), "pub fn ok() -> usize { 2 }\n").unwrap();
    git(&["add", "src/lib.rs"]);
    git(&["commit", "-q", "-m", "pr-head"]);
    let head_oid = git(&["rev-parse", "HEAD"]);
    let head_tree_oid = git(&["rev-parse", "HEAD^{tree}"]);

    // Add uncommitted `.cortex/rules/pr-new.yml` + sealed worktree `policy.lock.json`.
    fs::create_dir_all(dir.join(".cortex/rules")).unwrap();
    fs::write(
        dir.join(".cortex/rules/pr-new.yml"),
        "id: pr-new-rule\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
    )
    .unwrap();
    let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
    controls
        .rule_severities
        .insert("pr-new-rule".to_string(), "block".to_string());
    let lock = compute_policy_lock(&dir, &controls, &[]).expect("pr lock");
    write_policy_lock_nofollow(&dir, &lock).unwrap();

    // 3a. PR `--base <base_oid> --head <head_oid>` (non-`HEAD..HEAD`) without `--policy-approved`
    //     MUST keep strict `<base>:.cortex/rules/**` isolation (`EXIT 78` `POLICY_RULE_MISSING`).
    let pr_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        base: Some(base_oid.clone()),
        head: Some(head_oid.clone()),
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(pr_rep.exit_code, POLICY_TAMPER_DETECTED, "{pr_rep:?}");
    assert!(
        pr_rep
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("POLICY_RULE_MISSING") && m.contains("pr-new-rule")),
        "PR diff must enforce strict <base>:.cortex/rules isolation: {:?}",
        pr_rep.error_message
    );

    // 3b. `--head-tree` (`orchestrate` snapshot mode) MUST NOT enter local worktree rule reconciliation.
    let tree_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        base: Some(head_oid),
        head: None,
        head_tree: Some(head_tree_oid),
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(tree_rep.exit_code, POLICY_TAMPER_DETECTED, "{tree_rep:?}");
    assert!(
        tree_rep
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("POLICY_RULE_MISSING") && m.contains("pr-new-rule")),
        "--head-tree must enforce strict base rules isolation: {:?}",
        tree_rep.error_message
    );

    // 3c. Explicit `--policy-dir` on `HEAD..HEAD` MUST NOT fall back to worktree `.cortex/rules/**`.
    let pdir_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir.clone(),
        tier: 1,
        policy_dir: Some(empty_policy_dir),
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(pdir_rep.exit_code, POLICY_TAMPER_DETECTED, "{pdir_rep:?}");
    assert!(
        pdir_rep
            .error_message
            .as_deref()
            .is_some_and(|m| m.contains("POLICY_RULE_MISSING") && m.contains("pr-new-rule")),
        "--policy-dir must enforce explicit policy dir isolation: {:?}",
        pdir_rep.error_message
    );

    // 3d. Committed PR adding `.cortex/rules/pr-new.yml` + `policy.lock.json` without `--policy-approved`
    //     MUST still fail closed (`EXIT 78` `POLICY_TAMPER_DETECTED`).
    git(&["add", "-A"]);
    git(&["commit", "-q", "-m", "pr-adds-policy"]);
    let head2_oid = git(&["rev-parse", "HEAD"]);
    let pr_committed_rep = execute_ci_check(&CiCheckOptions {
        workspace: dir,
        tier: 1,
        base: Some(base_oid),
        head: Some(head2_oid),
        no_ignore: true,
        skip_worktree_ignored_probe: true,
        ..Default::default()
    });
    assert_eq!(
        pr_committed_rep.exit_code, POLICY_TAMPER_DETECTED,
        "{pr_committed_rep:?}"
    );
    assert!(
        pr_committed_rep
            .tampered_paths
            .iter()
            .any(|p| p == "policy.lock.json"),
        "expected policy.lock.json in tampered_paths: {:?}",
        pr_committed_rep.tampered_paths
    );

    let _ = fs::remove_dir_all(&base_tmp);
}

fn init_git_batch_md_test_repo(tag: &str) -> std::path::PathBuf {
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);
    let dir = std::env::temp_dir().join(format!(
        "cortex-git-batch-md-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "ci-test@cortex.local"][..],
        &["config", "user.name", "CI Test"][..],
    ] {
        let out = Command::new("git").arg("-C").arg(&dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
    dir
}

fn run_git_batch_md_cmd(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn commit_git_batch_md_all(dir: &Path) {
    run_git_batch_md_cmd(dir, &["add", "-A"]);
    run_git_batch_md_cmd(dir, &["commit", "-q", "-m", "snap"]);
}

fn assert_markdown_dir_tamper_in_both_modes(dir: &Path, context: &str) {
    use crate::exit_codes::POLICY_TAMPER_DETECTED;

    for scoped in [false, true] {
        let mut reader = if scoped {
            GitBatchBlobReader::new_scoped(dir)
        } else {
            GitBatchBlobReader::new(dir)
        };
        let (code, msg) = reader
            .list_markdown_files_in_dir("HEAD", "docs/adr")
            .expect_err(context);
        assert_eq!(code, POLICY_TAMPER_DETECTED);
        assert!(msg.contains("POLICY_TAMPER_DETECTED"), "{msg}");
    }
}

#[test]
fn git_batch_list_markdown_files_hardens_ancestors_entries_and_extension() {
    use std::os::unix::fs::symlink;

    // 1. Empty dir_rel returns Ok(empty) without error, and dotless `docs/adr/md` is skipped.
    {
        let dir = init_git_batch_md_test_repo("ext");
        fs::create_dir_all(dir.join("docs/adr/nested")).unwrap();
        fs::write(dir.join("docs/adr/0001-arch.md"), "# ADR 1\n").unwrap();
        fs::write(dir.join("docs/adr/0002-UPPER.MD"), "# ADR 2\n").unwrap();
        fs::write(dir.join("docs/adr/md"), "not markdown\n").unwrap();
        fs::write(dir.join("docs/adr/nested/md"), "still not markdown\n").unwrap();
        fs::write(dir.join("docs/adr/README.txt"), "text\n").unwrap();
        commit_git_batch_md_all(&dir);

        for scoped in [false, true] {
            let mut reader = if scoped {
                GitBatchBlobReader::new_scoped(&dir)
            } else {
                GitBatchBlobReader::new(&dir)
            };
            assert!(reader.list_markdown_files_in_dir("HEAD", "").unwrap().is_empty());
            assert!(reader.list_markdown_files_in_dir("HEAD", "///").unwrap().is_empty());
            let listed = reader
                .list_markdown_files_in_dir("HEAD", "docs/adr")
                .expect("valid markdown dir must succeed");
            assert_eq!(
                listed,
                vec![
                    "docs/adr/0001-arch.md".to_string(),
                    "docs/adr/0002-UPPER.MD".to_string(),
                ]
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // 2. Ancestor `120000` symlink at `docs` and at `docs/adr` both fail closed.
    {
        let dir = init_git_batch_md_test_repo("anc-sym-docs");
        fs::create_dir_all(dir.join("outside/adr")).unwrap();
        fs::write(dir.join("outside/adr/0001.md"), "# outside\n").unwrap();
        symlink("outside", dir.join("docs")).unwrap();
        commit_git_batch_md_all(&dir);
        assert_markdown_dir_tamper_in_both_modes(&dir, "symlinked docs ancestor must fail closed");
        let _ = fs::remove_dir_all(&dir);
    }
    {
        let dir = init_git_batch_md_test_repo("anc-sym-adr");
        fs::create_dir_all(dir.join("outside")).unwrap();
        fs::create_dir_all(dir.join("docs")).unwrap();
        fs::write(dir.join("outside/0001.md"), "# outside\n").unwrap();
        symlink("../outside", dir.join("docs/adr")).unwrap();
        commit_git_batch_md_all(&dir);
        assert_markdown_dir_tamper_in_both_modes(&dir, "symlinked docs/adr ancestor must fail closed");
        let _ = fs::remove_dir_all(&dir);
    }

    // 3. Non-directory ancestor (`100644` regular file and `160000` gitlink) fails closed.
    {
        let dir = init_git_batch_md_test_repo("anc-file");
        fs::create_dir_all(dir.join("docs")).unwrap();
        fs::write(dir.join("docs/adr"), "regular file occupying dir path\n").unwrap();
        commit_git_batch_md_all(&dir);
        assert_markdown_dir_tamper_in_both_modes(&dir, "regular file occupying docs/adr must fail closed");
        let _ = fs::remove_dir_all(&dir);
    }
    {
        let dir = init_git_batch_md_test_repo("anc-gitlink");
        fs::write(dir.join("README.md"), "# root\n").unwrap();
        commit_git_batch_md_all(&dir);
        let head_oid = run_git_batch_md_cmd(&dir, &["rev-parse", "HEAD"]);
        run_git_batch_md_cmd(
            &dir,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{head_oid},docs/adr"),
            ],
        );
        run_git_batch_md_cmd(&dir, &["commit", "-q", "-m", "add ancestor gitlink"]);
        assert_markdown_dir_tamper_in_both_modes(&dir, "gitlink ancestor at docs/adr must fail closed");
        let _ = fs::remove_dir_all(&dir);
    }

    // 4. Entry `120000` symlink and `160000` gitlink inside `docs/adr` fail closed.
    {
        let dir = init_git_batch_md_test_repo("entry-sym");
        fs::create_dir_all(dir.join("docs/adr")).unwrap();
        fs::write(dir.join("outside.md"), "# outside\n").unwrap();
        symlink("../../outside.md", dir.join("docs/adr/linked.md")).unwrap();
        commit_git_batch_md_all(&dir);
        assert_markdown_dir_tamper_in_both_modes(&dir, "symlinked entry under docs/adr must fail closed");
        let _ = fs::remove_dir_all(&dir);
    }
    {
        let dir = init_git_batch_md_test_repo("entry-gitlink");
        fs::create_dir_all(dir.join("docs/adr")).unwrap();
        fs::write(dir.join("docs/adr/0001.md"), "# ADR 1\n").unwrap();
        commit_git_batch_md_all(&dir);
        let head_oid = run_git_batch_md_cmd(&dir, &["rev-parse", "HEAD"]);
        run_git_batch_md_cmd(
            &dir,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("160000,{head_oid},docs/adr/submod"),
            ],
        );
        run_git_batch_md_cmd(&dir, &["commit", "-q", "-m", "add child gitlink"]);
        assert_markdown_dir_tamper_in_both_modes(&dir, "gitlink entry under docs/adr must fail closed");
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn git_batch_list_markdown_files_enforces_depth_and_entry_caps() {
    use crate::exit_codes::POLICY_TAMPER_DETECTED;
    use cortex_core::ast_synthesis::{MAX_POLICY_DIR_DEPTH, MAX_RULES_FILES_CAP};

    // 1. Recursion depth == MAX_POLICY_DIR_DEPTH passes; MAX_POLICY_DIR_DEPTH + 1 fails closed.
    {
        let dir = init_git_batch_md_test_repo("depth");
        let mut d_ok = dir.join("docs/adr");
        for i in 1..=MAX_POLICY_DIR_DEPTH {
            d_ok.push(format!("d{i}"));
        }
        fs::create_dir_all(&d_ok).unwrap();
        fs::write(d_ok.join("ok.md"), "# ok\n").unwrap();
        commit_git_batch_md_all(&dir);

        let mut reader = GitBatchBlobReader::new(&dir);
        let listed = reader
            .list_markdown_files_in_dir("HEAD", "docs/adr")
            .expect("depth == MAX_POLICY_DIR_DEPTH must succeed");
        assert_eq!(listed.len(), 1);

        let d_too_deep = d_ok.join("d_extra");
        fs::create_dir_all(&d_too_deep).unwrap();
        fs::write(d_too_deep.join("too_deep.md"), "# deep\n").unwrap();
        commit_git_batch_md_all(&dir);

        let mut reader2 = GitBatchBlobReader::new(&dir);
        let (code, msg) = reader2
            .list_markdown_files_in_dir("HEAD", "docs/adr")
            .expect_err("depth == MAX_POLICY_DIR_DEPTH + 1 must fail closed");
        assert_eq!(code, POLICY_TAMPER_DETECTED);
        assert!(msg.contains("POLICY_TAMPER_DETECTED"), "{msg}");
        let _ = fs::remove_dir_all(&dir);
    }

    // 2. Entry cap == MAX_RULES_FILES_CAP passes; MAX_RULES_FILES_CAP + 1 fails closed.
    {
        let dir = init_git_batch_md_test_repo("cap512");
        let adr_dir = dir.join("docs/adr");
        fs::create_dir_all(&adr_dir).unwrap();
        for i in 0..MAX_RULES_FILES_CAP {
            fs::write(adr_dir.join(format!("adr_{i:04}.md")), format!("# ADR {i}\n")).unwrap();
        }
        commit_git_batch_md_all(&dir);

        let mut reader = GitBatchBlobReader::new(&dir);
        let listed = reader
            .list_markdown_files_in_dir("HEAD", "docs/adr")
            .expect("MAX_RULES_FILES_CAP markdown files must succeed");
        assert_eq!(listed.len(), MAX_RULES_FILES_CAP);

        fs::write(adr_dir.join("adr_overflow.md"), "# overflow\n").unwrap();
        commit_git_batch_md_all(&dir);

        let mut reader2 = GitBatchBlobReader::new(&dir);
        let (code, msg) = reader2
            .list_markdown_files_in_dir("HEAD", "docs/adr")
            .expect_err("MAX_RULES_FILES_CAP + 1 markdown files must fail closed");
        assert_eq!(code, POLICY_TAMPER_DETECTED);
        assert!(msg.contains("POLICY_TAMPER_DETECTED"), "{msg}");
        let _ = fs::remove_dir_all(&dir);
    }
}
