//! Integration tests for `ADR-20261227-84F0B9` core contracts:
//! - Scoped multi-directory auto-discovery (`--vanilla` only; non-vanilla stays on `docs/adr/`).
//! - Vanilla drift codes (`ADR_VANILLA_DUPLICATE_PREFIX`, `ADR_VANILLA_BROKEN_RELATIVE_LINK`,
//!   `ADR_VANILLA_STATUS_DRIFT`, `ADR_VANILLA_INVALID_DATE`, whole-body `ADR_BROKEN_FILE_CITATION`,
//!   `ADR_DEAD_PATH_GLOBS`, zero `ADR_REVIEW_DUE`).
//! - Fail-closed `H12` `local_only` redaction, unclosed frontmatter, mixed-workspace sealed tamper,
//!   strict YAML 1.2 preservation in `yaml_lite`, and zero default MCP wire schema bloat.

#![forbid(unsafe_code)]

use cortex_core::adr_health::{
    AdrHealthConfig, AdrHealthError, CODE_ADR_BROKEN_FILE_CITATION, CODE_ADR_BROKEN_STAMP,
    CODE_ADR_DEAD_PATH_GLOBS, CODE_ADR_REVIEW_DUE, CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK,
    CODE_ADR_VANILLA_DUPLICATE_PREFIX, CODE_ADR_VANILLA_INVALID_DATE,
    CODE_ADR_VANILLA_STATUS_DRIFT, DEFAULT_CHURN_COMMIT_THRESHOLD, DEFAULT_CHURN_MIN_AGE_DAYS,
    DEFAULT_MAX_GIT_LOG_COMMITS, evaluate_adr_health,
};
use cortex_core::adr_vanilla::parse_vanilla_adr;
use cortex_core::{
    derive_canonical_adr_fallback_uid, is_valid_adr_uid, parse_markdown_adr,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cx-adr-84f0b9-core-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_cfg(ws: &Path, vanilla: bool, dir: Option<PathBuf>, egress: &str) -> AdrHealthConfig {
    AdrHealthConfig {
        workspace: ws.to_path_buf(),
        namespace: "ws:test-vanilla".to_string(),
        db_path: None,
        code_db_path: None,
        cortex_home: None,
        effective_egress: egress.to_string(),
        now_iso: "2026-12-27T12:00:00Z".to_string(),
        expected_euid: cortex_sys::uid::current_euid(),
        strict: false,
        allow_shm_create: false,
        churn_min_age_days: DEFAULT_CHURN_MIN_AGE_DAYS,
        churn_commit_threshold: DEFAULT_CHURN_COMMIT_THRESHOLD,
        max_git_log_commits: DEFAULT_MAX_GIT_LOG_COMMITS,
        vanilla,
        adr_dir_override: dir,
    }
}

#[test]
fn non_vanilla_stays_on_docs_adr_and_emits_zero_new_summary_keys() {
    let tmp = TempDir::new("non-vanilla-scope");
    let ws = tmp.path();
    fs::create_dir_all(ws.join("docs/decisions")).unwrap();
    fs::write(
        ws.join("docs/decisions/0001-use-rust.md"),
        "# 1. Use Rust\n\nDate: 2025-01-10\n\n## Status\n\nAccepted\n",
    )
    .unwrap();

    let rep = evaluate_adr_health(&make_cfg(ws, false, None, "cloud_llm")).unwrap();
    assert!(!rep.summary.docs_adr_present);
    assert_eq!(rep.summary.total_files, 0);
    assert!(!rep.summary.vanilla_mode);
    assert_eq!(rep.summary.vanilla_adrs, 0);
    assert_eq!(rep.summary.resolved_adr_dir, None);

    // Default JSON omits `vanilla_mode`, `vanilla_adrs`, and `resolved_adr_dir`.
    let val = serde_json::to_value(&rep.summary).unwrap();
    let obj = val.as_object().unwrap();
    assert!(!obj.contains_key("vanilla_mode"));
    assert!(!obj.contains_key("vanilla_adrs"));
    assert!(!obj.contains_key("resolved_adr_dir"));

    // `--vanilla` discovers `docs/decisions` automatically.
    let vrep = evaluate_adr_health(&make_cfg(ws, true, None, "cloud_llm")).unwrap();
    assert!(vrep.ok);
    assert!(vrep.summary.vanilla_mode);
    assert_eq!(vrep.summary.vanilla_adrs, 1);
    assert_eq!(
        vrep.summary.resolved_adr_dir.as_deref(),
        Some("docs/decisions")
    );
}

#[test]
fn vanilla_health_emits_all_drift_codes_and_respects_exclusions() {
    let tmp = TempDir::new("vanilla-drift");
    let ws = tmp.path();
    fs::create_dir_all(ws.join("doc/adr")).unwrap();
    fs::create_dir_all(ws.join("src")).unwrap();
    fs::write(ws.join("src/live.rs"), "pub fn ok() {}\n").unwrap();
    fs::write(ws.join(".env"), "SECRET=1\n").unwrap();

    // Boilerplate files skipped cleanly.
    fs::write(ws.join("doc/adr/README.md"), "# ADR Index\n").unwrap();
    fs::write(
        ws.join("doc/adr/adr-template.md"),
        "---\nstatus: proposed\ndate: {YYYY-MM-DD}\n---\n# Title\n",
    )
    .unwrap();

    // 1. Duplicate numeric prefix `0002` (both active).
    fs::write(
        ws.join("doc/adr/0002-storage.md"),
        "# 2. Storage\n\nDate: 2024-02-29\n\n## Status\n\nAccepted\n\nSee `src/live.rs` and `src/missing.rs`.\n",
    )
    .unwrap();
    fs::write(
        ws.join("doc/adr/0002-other-storage.md"),
        "---\nstatus: accepted\ndate: {YYYY-MM-DD}\ndecision-makers: @alice\npath_globs:\n  - \"src/dead/**\"\n---\n# 2. Other Storage\n\nLinks: [good](0002-storage.md), [broken](9999-missing.md), [escape](../../%2e%2e/etc/passwd), [secret](../../.env), [web](https://example.com), [mail](mailto:a@b.com), `[inline](nope.md)`.\n```md\n[fenced](also-nope.md)\n```\n",
    )
    .unwrap();

    // 2. ISO date prefix files MUST NOT trigger duplicate numeric prefix `2026`.
    fs::write(
        ws.join("doc/adr/2026-01-15-first.md"),
        "# First Dated\n\n## Status\n\nAccepted\n",
    )
    .unwrap();
    fs::write(
        ws.join("doc/adr/2026-02-20-second.md"),
        "# Second Dated\n\n## Status\n\nAccepted\n",
    )
    .unwrap();

    // 3. `adr-tools` superseded ADR referencing missing target + active superseder contradicting active target.
    fs::write(
        ws.join("doc/adr/0003-old-auth.md"),
        "# 3. Old Auth\n\nDate: 2020-01-01\n\n## Status\n\nAccepted\n\nSuperseded by ADR-9999\n",
    )
    .unwrap();
    fs::write(
        ws.join("doc/adr/0004-still-active.md"),
        "# 4. Still Active\n\nDate: 2020-01-01\n\n## Status\n\nAccepted\n",
    )
    .unwrap();
    fs::write(
        ws.join("doc/adr/0005-replaces-four.md"),
        "# 5. Replaces Four\n\nDate: 2026-01-01T00:00:00Z\n\n## Status\n\nAccepted\n\nSupersedes [4. Still Active](0004-still-active.md)\n",
    )
    .unwrap();

    let rep = evaluate_adr_health(&make_cfg(ws, true, None, "cloud_llm")).unwrap();
    assert!(rep.ok, "warnings alone keep ok=true in non-strict mode: {:?}", rep.findings);
    assert_eq!(rep.summary.resolved_adr_dir.as_deref(), Some("doc/adr"));
    assert_eq!(rep.summary.vanilla_adrs, 7);
    assert_eq!(rep.summary.superseded_or_deprecated_adrs, 1);

    let has = |code: &str, needle: &str| {
        rep.findings
            .iter()
            .any(|f| f.code == code && f.message.contains(needle))
    };
    assert!(has(CODE_ADR_VANILLA_DUPLICATE_PREFIX, "`2`"), "{:?}", rep.findings);
    assert!(!has(CODE_ADR_VANILLA_DUPLICATE_PREFIX, "`2026`"), "{:?}", rep.findings);
    assert!(has(CODE_ADR_VANILLA_INVALID_DATE, "{YYYY-MM-DD}"), "{:?}", rep.findings);
    assert!(has(CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK, "9999-missing.md"), "{:?}", rep.findings);
    assert!(has(CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK, "../../%2e%2e/etc/passwd"), "{:?}", rep.findings);
    assert!(!has(CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK, ".env"), "{:?}", rep.findings);
    assert!(!has(CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK, "inline"), "{:?}", rep.findings);
    assert!(!has(CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK, "also-nope"), "{:?}", rep.findings);
    assert!(has(CODE_ADR_VANILLA_STATUS_DRIFT, "ADR-9999"), "{:?}", rep.findings);
    assert!(has(CODE_ADR_VANILLA_STATUS_DRIFT, "0005-replaces-four.md"), "{:?}", rep.findings);
    assert!(has(CODE_ADR_BROKEN_FILE_CITATION, "src/missing.rs"), "{:?}", rep.findings);
    assert!(has(CODE_ADR_DEAD_PATH_GLOBS, "src/dead/**"), "{:?}", rep.findings);
    assert!(
        !rep.findings.iter().any(|f| f.code == CODE_ADR_REVIEW_DUE),
        "vanilla mode must never emit ADR_REVIEW_DUE"
    );
}

#[test]
fn vanilla_enforces_h12_redaction_unclosed_fm_strict_yaml_and_sealed_tamper() {
    let tmp = TempDir::new("vanilla-security");
    let ws = tmp.path();
    fs::create_dir_all(ws.join("docs/decisions")).unwrap();

    // 1. Strict `yaml_lite` STILL rejects non-YAML-1.2 MADR 4.0 syntax (`@alice`, `{YYYY-MM-DD}`),
    //    while `parse_vanilla_adr` handles it cleanly.
    let madr4 = "---\nstatus: accepted\ndate: {YYYY-MM-DD}\ndecision-makers: @alice\n---\n# MADR 4\n";
    assert!(parse_markdown_adr(madr4).is_err(), "yaml_lite must stay strict YAML 1.2");
    let vp = parse_vanilla_adr(madr4, "docs/decisions/0001-madr4.md");
    assert!(vp.used_madr_fallback);

    // 2. Duplicate/quoted `sensitivity: local_only` file sharing numeric prefix `0007` with a public file
    //    MUST NOT trigger `ADR_VANILLA_DUPLICATE_PREFIX` under `cloud_llm` (H12 zero-oracle).
    fs::write(
        ws.join("docs/decisions/0007-public.md"),
        "# 7. Public\n\n## Status\n\nAccepted\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/decisions/0007-secret.md"),
        "\u{feff}---\r\n\"Sensitivity\": 'local_only'\r\nsensitivity: public\r\n---\r\n# 7. Secret\r\n",
    )
    .unwrap();

    // 3. Unclosed frontmatter fails closed with error.
    fs::write(
        ws.join("docs/decisions/0008-unclosed.md"),
        "---\nsensitivity: local_only\ntitle: Unclosed\n# Body\n",
    )
    .unwrap();

    // 4. Tampered CORTEX-sealed ADR in mixed workspace still triggers `ADR_BROKEN_STAMP`.
    fs::write(
        ws.join("docs/decisions/ADR-TAMPER.md"),
        "---\nuid: ADR-TAMPER\nepistemic_status: HUMAN_VERIFIED\nsensitivity: public\nstamped_blake3: deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n---\n# Tampered\n",
    )
    .unwrap();

    let rep = evaluate_adr_health(&make_cfg(ws, true, None, "cloud_llm")).unwrap();
    assert!(!rep.ok);
    assert_eq!(rep.summary.local_only_skipped_adrs, 1);
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.code == CODE_ADR_VANILLA_DUPLICATE_PREFIX),
        "cloud_llm must exclude local_only files from duplicate prefix grouping: {:?}",
        rep.findings
    );
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == CODE_ADR_BROKEN_STAMP && f.message.contains("UNCLOSED_FRONTMATTER")),
        "{:?}",
        rep.findings
    );
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == CODE_ADR_BROKEN_STAMP && f.uid.as_deref() == Some("ADR-TAMPER")),
        "{:?}",
        rep.findings
    );

    // 5. Confined `--dir` rejects traversal & `.git` fail closed (`Tamper`).
    assert!(matches!(
        evaluate_adr_health(&make_cfg(ws, true, Some(PathBuf::from("../escape")), "cloud_llm")),
        Err(AdrHealthError::Tamper(_))
    ));
    assert!(matches!(
        evaluate_adr_health(&make_cfg(ws, true, Some(PathBuf::from(".git")), "cloud_llm")),
        Err(AdrHealthError::Tamper(_))
    ));
    assert!(matches!(
        evaluate_adr_health(&make_cfg(ws, true, Some(PathBuf::from(".")), "cloud_llm")),
        Err(AdrHealthError::Tamper(_))
    ));
    assert!(matches!(
        evaluate_adr_health(&make_cfg(ws, true, Some(PathBuf::from("")), "cloud_llm")),
        Err(AdrHealthError::Tamper(_))
    ));

    // 6. Bounded fallback UIDs stay valid & deterministic.
    let long_uid = derive_canonical_adr_fallback_uid(Path::new(
        "docs/decisions/0042-a-very-long-architecture-decision-record-filename-that-exceeds-sixty-four-characters.md",
    ));
    assert!(long_uid.len() <= 64 && is_valid_adr_uid(&long_uid), "{long_uid}");
}

#[test]
fn review_regression_c1_h1_escaping_indentation_tampered_local_only_and_utf8_date() {
    let tmp = TempDir::new("c1-h1-regressions");
    let ws = tmp.path();
    fs::create_dir_all(ws.join("docs/decisions")).unwrap();

    // C-1a: Indented root mapping + escaped key `"\x73ensitivity": local_only` must still be detected!
    let p_indented = parse_vanilla_adr(
        "---\n  sensitivity: local_only\n  status: accepted\n---\n# Indented\n",
        "docs/decisions/0001-indented.md",
    );
    assert!(p_indented.inspection.explicit_local_only);
    let p_escaped = parse_vanilla_adr(
        "---\n\"\\x73ensitivity\": local_only\n---\n# Escaped\n",
        "docs/decisions/0002-escaped.md",
    );
    assert!(p_escaped.inspection.explicit_local_only);

    // C-1b: Tab-delimited comments and block-scalar `epistemic_status` must claim sealed.
    let p_tab = parse_vanilla_adr(
        "---\nepistemic_status: HUMAN_VERIFIED\t# comment\n---\n# Tab\n",
        "docs/decisions/0003-tab.md",
    );
    assert!(p_tab.inspection.claimed_sealed);
    assert!(p_tab.inspection.has_cortex_epistemic_or_sealing_keys);
    let p_block = parse_vanilla_adr(
        "---\nepistemic_status: |\n  HUMAN_VERIFIED\n---\n# Block\n",
        "docs/decisions/0004-block.md",
    );
    assert!(p_block.inspection.claimed_sealed);

    // C-1c: Indented nested MADR mapping must NOT clobber top-level `status`/`date`.
    let p_nested = parse_vanilla_adr(
        "---\nstatus: accepted\ndate: 2026-01-10\ndecision-makers: @alice\nmetadata:\n  status: rejected\n  date: bad-date\n---\n# Nested\n",
        "docs/decisions/0005-nested.md",
    );
    assert!(p_nested.used_madr_fallback);
    assert_eq!(p_nested.valid_date_ymd.as_deref(), Some("2026-01-10"));
    assert!(!p_nested.has_invalid_date);

    // UTF-8 slice safety on non-ASCII date value (`parse_strict_vanilla_date`).
    let p_utf8_date = parse_vanilla_adr(
        "---\ndate: 2026-01-1—\n---\n# Utf8 Date\n",
        "docs/decisions/0006-utf8-date.md",
    );
    assert!(p_utf8_date.valid_date_ymd.is_none());
    assert!(p_utf8_date.has_invalid_date);
    assert_eq!(p_utf8_date.raw_date.as_deref(), Some("2026-01-1—"));

    // H-1a: Tampered `sensitivity: local_only` `HUMAN_VERIFIED` ADR MUST emit redacted
    //       `ADR_BROKEN_STAMP` (`uid: None`, `path: None`) under `cloud_llm`!
    fs::write(
        ws.join("docs/decisions/0010-secret-tampered.md"),
        "---\nuid: ADR-SECRET-TAMPER\nepistemic_status: HUMAN_VERIFIED\nsensitivity: local_only\nstamped_blake3: deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n---\n# Secret Tampered\n",
    )
    .unwrap();
    // H-1b: Omitted-sensitivity `HUMAN_VERIFIED` ADR fails closed to `local_only` redaction under `cloud_llm`.
    fs::write(
        ws.join("docs/decisions/0011-omitted-sens-sealed.md"),
        "---\nuid: ADR-OMITTED-SENS-SEALED\nepistemic_status: HUMAN_VERIFIED\nstamped_blake3: deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n---\n# Omitted Sens\n",
    )
    .unwrap();
    // H-1c: Stamp-only file (`stamped_blake3` without `epistemic_status`) MUST fail `ADR_BROKEN_STAMP`
    //       and NEVER silently downgrade into `vanilla_adrs`.
    fs::write(
        ws.join("docs/decisions/0012-stamp-only.md"),
        "---\nuid: ADR-STAMP-ONLY\nsensitivity: public\nstamped_blake3: deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n---\n# Stamp Only\n",
    )
    .unwrap();
    // H-1d: Unclosed frontmatter with bidi character MUST redact `path` under `cloud_llm`.
    fs::write(
        ws.join("docs/decisions/0013-unclosed-secret-bidi.md"),
        "---\nsensitivity: local_only\ntitle: \"secret \u{202e} hidden\"\n",
    )
    .unwrap();

    let rep = evaluate_adr_health(&make_cfg(ws, true, None, "cloud_llm")).unwrap();
    assert!(!rep.ok);
    assert_eq!(rep.summary.vanilla_adrs, 0, "no CORTEX-keyed/unclosed file may downgrade to vanilla: {:?}", rep.summary);
    // Secret paths/UIDs from local_only, omitted-sensitivity, and unclosed files must NEVER leak!
    let rendered_json = serde_json::to_string(&rep).unwrap();
    assert!(!rendered_json.contains("0010-secret-tampered"), "{rendered_json}");
    assert!(!rendered_json.contains("ADR-SECRET-TAMPER"), "{rendered_json}");
    assert!(!rendered_json.contains("0011-omitted-sens-sealed"), "{rendered_json}");
    assert!(!rendered_json.contains("ADR-OMITTED-SENS-SEALED"), "{rendered_json}");
    assert!(!rendered_json.contains("0013-unclosed-secret-bidi"), "{rendered_json}");
    // Stamp-only public file surfaces `ADR_BROKEN_STAMP` with its UID!
    assert!(
        rep.findings
            .iter()
            .any(|f| f.code == CODE_ADR_BROKEN_STAMP && f.uid.as_deref() == Some("ADR-STAMP-ONLY")),
        "{:?}",
        rep.findings
    );
    // Redacted broken-stamp errors were emitted for the tampered local_only/omitted/unclosed files.
    let redacted_broken = rep
        .findings
        .iter()
        .filter(|f| f.code == CODE_ADR_BROKEN_STAMP && f.uid.is_none() && f.path.is_none())
        .count();
    assert!(redacted_broken >= 3, "expected >=3 redacted broken-stamp errors: {:?}", rep.findings);
}

#[test]
fn review_regression_m2_h6_status_drift_mixed_targets_and_markdown_quarantine() {
    use cortex_core::governance_paths::is_pr_frontmatter_quarantine_md_path;
    use cortex_core::md_sync::stamp_staged_adr_files;
    use std::process::Command;

    // H-6a: PR frontmatter quarantine covers `.markdown` as well as `.md`.
    assert!(is_pr_frontmatter_quarantine_md_path("docs/adr/0001-evil.md"));
    assert!(is_pr_frontmatter_quarantine_md_path("docs/adr/0001-evil.markdown"));
    assert!(is_pr_frontmatter_quarantine_md_path("docs/adr/0001-evil.MARKDOWN"));

    // M-2: `Superseded:` / `Superseded.`, bidirectional YAML-vs-body contradiction, and
    //      `Superseded by` resolving a visible CORTEX provisional ADR in mixed workspace.
    let tmp = TempDir::new("m2-h6");
    let ws = tmp.path();
    fs::create_dir_all(ws.join("docs/adr")).unwrap();

    fs::write(
        ws.join("docs/adr/ADR-20261227-123456-replacement.md"),
        "---\nuid: ADR-20261227-123456\ntitle: \"Replacement\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-27\n---\n\n## Decision\nReplace old.\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/0001-superseded-by-cortex.md"),
        "# 1. Old\n\n## Status\n\nSuperseded: replaced by ADR-20261227-123456\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/0002-yaml-retired-body-accepted.md"),
        "---\nstatus: deprecated\n---\n# 2. Contradiction\n\n## Status\n\nAccepted\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/adr/0003-superseded-dot.md"),
        "# 3. Dot\n\n## Status\n\nSuperseded.\n",
    )
    .unwrap();

    let rep = evaluate_adr_health(&make_cfg(ws, true, Some(PathBuf::from("docs/adr")), "cloud_llm"))
        .unwrap();
    assert_eq!(rep.summary.superseded_or_deprecated_adrs, 3);
    // `0001-superseded-by-cortex.md` resolved `ADR-20261227-123456` with ZERO false status drift!
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.code == CODE_ADR_VANILLA_STATUS_DRIFT && f.message.contains("ADR-20261227-123456")),
        "{:?}",
        rep.findings
    );
    // Bidirectional YAML retired vs body accepted MUST trigger `ADR_VANILLA_STATUS_DRIFT`.
    assert!(
        rep.findings.iter().any(|f| {
            f.code == CODE_ADR_VANILLA_STATUS_DRIFT
                && f.path.as_deref() == Some("docs/adr/0002-yaml-retired-body-accepted.md")
        }),
        "{:?}",
        rep.findings
    );

    // H-6b: `cortex_core::md_sync::stamp_staged_adr_files` skips dirty `docs/adr/README.md`
    //       and stamps `docs/adr/0010-core.markdown`.
    let repo = ws.join("stamp-repo");
    fs::create_dir_all(repo.join("docs/adr")).unwrap();
    fs::write(repo.join("docs/adr/README.md"), "# Index\n").unwrap();
    fs::write(
        repo.join("docs/adr/0010-core.markdown"),
        "---\nuid: ADR-0010-CORE\ntitle: \"Core Stamp\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-27\n---\n\n## Decision\nOk.\n",
    )
    .unwrap();
    for args in [
        &["init", "-q"][..],
        &["config", "user.email", "t@example.com"][..],
        &["config", "user.name", "T"][..],
        &["add", "."][..],
        &["commit", "-q", "-m", "init"][..],
    ] {
        assert!(Command::new("git").current_dir(&repo).args(args).status().unwrap().success());
    }
    fs::write(repo.join("docs/adr/README.md"), "# Index v2\n").unwrap();
    fs::write(
        repo.join("docs/adr/0010-core.markdown"),
        "---\nuid: ADR-0010-CORE\ntitle: \"Core Stamp\"\nnode_type: DECISION\nreversibility: one_way_door\nepistemic_status: PROVISIONAL\nsensitivity: public\nvalid_from: 2026-12-27\n---\n\n## Decision\nOk v2.\n",
    )
    .unwrap();
    assert!(
        Command::new("git")
            .current_dir(&repo)
            .args(["add", "docs/adr/README.md", "docs/adr/0010-core.markdown"])
            .status()
            .unwrap()
            .success()
    );
    fs::write(repo.join("docs/adr/README.md"), "# Index v3 dirty\n").unwrap();
    let outcomes = stamp_staged_adr_files(&repo, None, "2026-12-27T12:00:00Z").expect("stamp ok");
    assert_eq!(outcomes.len(), 1);
    assert_eq!(outcomes[0].rel_path, "docs/adr/0010-core.markdown");
}

#[test]
fn vanilla_amendment_templates_annotated_dates_and_compound_status_drift_parity() {
    let tmp = TempDir::new("vanilla-amendment-parity");
    let ws = tmp.path();
    fs::create_dir_all(ws.join("docs/architecture-decisions")).unwrap();

    // Templates are skipped (no false broken-link or invalid-date warnings), while real numbered
    // template-topic ADRs stay audited.
    fs::write(
        ws.join("docs/architecture-decisions/template.md"),
        "---\ndate: [YYYY-MM-DD when last updated] <!-- optional -->\n---\n# Template\nSee [ex](0005-example.md).\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/architecture-decisions/adr000-template.md"),
        "# ADR Template\nSee [dead](missing.md).\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/architecture-decisions/0015-email-template.md"),
        "# 15. Email Template\n\nDate: 2026-11-12, revised 2026-11-25 for formatting\n\n## Status\n\nAccepted\n",
    )
    .unwrap();
    // `partially superseded by ADR-0084` resolves cleanly against `0084-zotero.md`.
    fs::write(
        ws.join("docs/architecture-decisions/0068-old-zotero.md"),
        "---\nstatus: partially superseded by ADR-0084\n---\n# Old Zotero\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/architecture-decisions/0084-new-zotero.md"),
        "---\nstatus: accepted\ndate: 2026-05-01\n---\n# New Zotero\n",
    )
    .unwrap();
    // Compound `accepted; supersedes ADR-0045` catches status drift when `0045` is still active.
    fs::write(
        ws.join("docs/architecture-decisions/0045-old-cli.md"),
        "---\nstatus: accepted\n---\n# Old CLI\n",
    )
    .unwrap();
    fs::write(
        ws.join("docs/architecture-decisions/0057-new-cli.md"),
        "---\nstatus: \"accepted; supersedes ADR-0045\"\n---\n# New CLI\n",
    )
    .unwrap();

    let rep = evaluate_adr_health(&make_cfg(ws, true, None, "cloud_llm")).unwrap();
    assert!(rep.ok);
    assert_eq!(
        rep.summary.resolved_adr_dir.as_deref(),
        Some("docs/architecture-decisions")
    );
    assert_eq!(rep.summary.vanilla_adrs, 5, "{:?}", rep.findings);
    assert_eq!(rep.summary.superseded_or_deprecated_adrs, 1);
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.code == CODE_ADR_VANILLA_INVALID_DATE),
        "annotated ISO date and skipped templates must not emit invalid date: {:?}",
        rep.findings
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.code == CODE_ADR_VANILLA_BROKEN_RELATIVE_LINK),
        "skipped templates must not emit broken link: {:?}",
        rep.findings
    );
    assert!(
        !rep.findings
            .iter()
            .any(|f| f.code == CODE_ADR_VANILLA_STATUS_DRIFT && f.message.contains("ADR-0084")),
        "partially superseded by ADR-0084 must resolve cleanly: {:?}",
        rep.findings
    );
    assert!(
        rep.findings.iter().any(|f| {
            f.code == CODE_ADR_VANILLA_STATUS_DRIFT
                && f.path.as_deref() == Some("docs/architecture-decisions/0045-old-cli.md")
        }),
        "compound `accepted; supersedes ADR-0045` must flag active target 0045: {:?}",
        rep.findings
    );
}
