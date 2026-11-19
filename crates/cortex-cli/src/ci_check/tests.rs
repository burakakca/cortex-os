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
        "profiles/scip-macos-seatbelt.sb",
        "scripts/cortex-scip-linux-sandbox.sh",
        ".cortex-pack/rust-safety.pack",
        "toolchains/scip",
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
    assert!(!is_ci_protected_tamper_path(
        ".cortex-ci-tmp/rename-map.tsv"
    ));
    assert!(!is_ci_protected_tamper_path(
        ".cortex-ci-out/cortex-tier1.sarif"
    ));
}

#[test]
fn frontmatter_human_verified_detector_handles_yaml_and_quotes() {
    let md = "---\nid: ADR-001\nepistemic_status: \"HUMAN_VERIFIED\"\n---\n# Title\n";
    assert!(markdown_asserts_human_verified(md));

    let provisional = "---\nid: ADR-002\nepistemic_status: PROVISIONAL\n---\n# Title\n";
    assert!(!markdown_asserts_human_verified(provisional));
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
