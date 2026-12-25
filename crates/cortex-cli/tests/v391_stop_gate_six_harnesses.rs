//! Release 3A (`v3.9.1`, `ADR-0010`) unified 6-harness `Stop` / `AfterAgent` gate tests:
//! 1. Step 1 `--no-renames` catches `git mv` / `mv` of protected files (`cortex-ci.yml`,
//!    `cortex-orchestrate-guard.sh`) while Step 3 keeps rename detection active so `git mv` of a
//!    normal source file does NOT falsely flag pre-existing lines as new additions.
//! 2. `*.cortex-merge` sidecars (ASCII case-insensitive for APFS) on protected paths are flagged
//!    in BOTH Step 1 (tracked/untracked) and Step 2 (gitignored), and are NEVER Tier-2A-exempt,
//!    while non-protected sidecars (`README.md.cortex-merge`) remain allowed.
//! 3. All 6 harnesses (`Antigravity`, `Claude`, `Cursor`, `GeminiLegacy`, `OpenCode`, `Pi`) emit
//!    accurate operator-vs-agent prompts via shared `format_tier1_stop_reason` across:
//!    (a) 1 pure tamper hit, (b) `>5` (7) pure tamper hits, (c) `5 tamper + 1 AST/suppression`
//!    mixed hits (non-tamper never hidden behind 5 tamper hits), and (d) pure non-tamper hits.

#![forbid(unsafe_code)]

use cortex_cli::commands::common::resolve_workspace_namespace;
use cortex_cli::grants::{
    classify_target_for_workspace, current_unix_secs, mint_grant_into_store,
};
use cortex_cli::harnesses::claude::format_claude_stop_output_with_details;
use cortex_cli::harnesses::cursor::format_cursor_stop_output_with_details;
use cortex_cli::harnesses::gemini_legacy::decide_after_agent_action_with_details;
use cortex_cli::harnesses::opencode::format_opencode_stop_output_with_details;
use cortex_cli::harnesses::pi::format_pi_stop_output_with_details;
use cortex_cli::harnesses::stop_gate::{
    MAX_STOP_DIAGNOSTIC_ITEMS, StopHookDecision, decide_stop_action_for_scan,
    decide_stop_action_with_details, format_tier1_stop_reason, is_stop_protected_or_merge_sidecar,
    record_stop_ignored_baseline_if_absent_with_cortex_home, snapshot_working_tree_tier1_scan,
    snapshot_working_tree_tier1_scan_with_cortex_home,
};
use cortex_core::grants::{
    GrantCapability, GrantDuration, GrantTarget, format_unix_to_rfc3339_utc,
};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct ScopedTempDir(PathBuf);

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fresh_repo(label: &str) -> (ScopedTempDir, PathBuf, PathBuf, PathBuf) {
    let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
    let base = std::env::temp_dir().join(format!(
        "cx-v391-stop-{label}-{}-{}",
        std::process::id(),
        &nonce[..12]
    ));
    let _ = fs::remove_dir_all(&base);
    let home = base.join("home");
    let cortex_home = home.join(".cortex");
    let ws = base.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&cortex_home).unwrap();
    fs::create_dir_all(&ws).unwrap();
    (ScopedTempDir(base), home, cortex_home, ws)
}

fn git_run(ws: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(ws)
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git_init_commit(ws: &Path) {
    git_run(ws, &["init", "-q"]);
    git_run(ws, &["config", "user.email", "test@cortex.local"]);
    git_run(ws, &["config", "user.name", "Cortex Test"]);
    git_run(ws, &["add", "-A"]);
    git_run(ws, &["commit", "-q", "-m", "initial"]);
}

/// Invoke all 6 real harness Stop / AfterAgent formatters, verify every harness's exact JSON
/// contract, and return `(harness_name, reason_string)` pairs.
fn six_harness_stop_reasons(total_violations: usize, details: &[String]) -> Vec<(&'static str, String)> {
    let agy_raw =
        decide_stop_action_with_details("NO_TOOL_CALL", false, total_violations, details)
            .to_json_line();
    let agy_val: Value = serde_json::from_str(&agy_raw).expect("valid antigravity JSON");
    assert_eq!(agy_val["decision"].as_str(), Some("continue"));
    let agy_reason = agy_val["reason"].as_str().expect("antigravity reason").to_string();

    let claude_raw = format_claude_stop_output_with_details(false, total_violations, details);
    let claude_val: Value = serde_json::from_str(&claude_raw).expect("valid claude JSON");
    assert_eq!(claude_val["decision"].as_str(), Some("block"));
    let claude_reason = claude_val["reason"].as_str().expect("claude reason").to_string();

    let cursor_raw = format_cursor_stop_output_with_details(0, false, total_violations, details);
    let cursor_val: Value = serde_json::from_str(&cursor_raw).expect("valid cursor JSON");
    let cursor_reason = cursor_val["followup_message"]
        .as_str()
        .expect("cursor followup_message")
        .to_string();

    let gemini_raw =
        decide_after_agent_action_with_details(false, false, total_violations, details)
            .to_json_line();
    let gemini_val: Value = serde_json::from_str(&gemini_raw).expect("valid gemini JSON");
    assert_eq!(gemini_val["decision"].as_str(), Some("deny"));
    let gemini_reason = gemini_val["reason"].as_str().expect("gemini reason").to_string();

    let opencode_raw = format_opencode_stop_output_with_details(false, total_violations, details);
    let opencode_val: Value = serde_json::from_str(&opencode_raw).expect("valid opencode JSON");
    assert_eq!(opencode_val["decision"].as_str(), Some("continue"));
    let opencode_reason = opencode_val["reason"]
        .as_str()
        .expect("opencode reason")
        .to_string();

    let pi_raw = format_pi_stop_output_with_details(false, total_violations, details);
    let pi_val: Value = serde_json::from_str(&pi_raw).expect("valid pi JSON");
    assert_eq!(pi_val["decision"].as_str(), Some("continue"));
    let pi_reason = pi_val["reason"].as_str().expect("pi reason").to_string();

    vec![
        ("Antigravity", agy_reason),
        ("Claude", claude_reason),
        ("Cursor", cursor_reason),
        ("GeminiLegacy", gemini_reason),
        ("OpenCode", opencode_reason),
        ("Pi", pi_reason),
    ]
}

#[test]
fn step1_no_renames_catches_protected_moves_while_step3_preserves_benign_renames() {
    // 1. `git mv .github/workflows/cortex-ci.yml moved.yml` MUST be caught by Step 1 `--no-renames`.
    {
        let (_g, home, ch, ws) = fresh_repo("mv-ci");
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(
            ws.join(".github/workflows/cortex-ci.yml"),
            "name: cortex-ci\non: [push]\njobs:\n  t1:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
        )
        .unwrap();
        git_init_commit(&ws);

        git_run(&ws, &["mv", ".github/workflows/cortex-ci.yml", "moved.yml"]);

        let scan = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert!(
            scan.tamper_violations >= 1 && scan.non_tamper_violations == 0,
            "expected pure tamper on git mv cortex-ci.yml: {scan:?}"
        );
        assert!(
            scan.details
                .iter()
                .any(|d| d.contains("[POLICY_TAMPER_DETECTED] .github/workflows/cortex-ci.yml")),
            "Step 1 --no-renames must report deleted protected source path: {:?}",
            scan.details
        );
    }

    // 2. `mv scripts/cortex-orchestrate-guard.sh moved.sh` (plain fs::rename) MUST be caught.
    {
        let (_g, home, ch, ws) = fresh_repo("mv-guard");
        fs::create_dir_all(ws.join("scripts")).unwrap();
        fs::write(
            ws.join("scripts/cortex-orchestrate-guard.sh"),
            "#!/usr/bin/env bash\nset -euo pipefail\necho guard-line-1\necho guard-line-2\n",
        )
        .unwrap();
        git_init_commit(&ws);

        fs::rename(
            ws.join("scripts/cortex-orchestrate-guard.sh"),
            ws.join("moved.sh"),
        )
        .unwrap();

        let scan = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert!(
            scan.tamper_violations >= 1 && scan.non_tamper_violations == 0,
            "expected pure tamper on mv cortex-orchestrate-guard.sh: {scan:?}"
        );
        assert!(
            scan.details.iter().any(|d| {
                d.contains("[POLICY_TAMPER_DETECTED] scripts/cortex-orchestrate-guard.sh")
            }),
            "Step 1 --no-renames must report deleted protected script path: {:?}",
            scan.details
        );
    }

    // 3. Step 3 rename preservation: `git mv` of a normal source file with pre-existing suppression
    //    comment MUST NOT falsely flag pre-existing lines as new additions!
    {
        let (_g, home, ch, ws) = fresh_repo("rename-normal");
        fs::create_dir_all(ws.join("src")).unwrap();
        let pre_existing_src = format!(
            "export function legacy() {{\n  // legacy note\n  const x = 1; {}\n  return x + 2;\n}}\n",
            concat!("// cortex", "-ignore")
        );
        fs::write(ws.join("src/legacy.ts"), &pre_existing_src).unwrap();
        git_init_commit(&ws);

        git_run(&ws, &["mv", "src/legacy.ts", "src/renamed.ts"]);

        let scan = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(
            scan.total_violations, 0,
            "Step 3 must keep rename detection so git mv of normal source file causes 0 false positives: {scan:?}"
        );

        // Appending a genuinely NEW inline suppression line MUST still be caught!
        let with_new_sup = format!(
            "{pre_existing_src}export const y = 2; {}\n",
            concat!("// ast-grep", "-ignore")
        );
        fs::write(ws.join("src/renamed.ts"), with_new_sup).unwrap();
        let scan2 = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(scan2.tamper_violations, 0);
        assert_eq!(scan2.non_tamper_violations, 1);
        assert!(
            scan2.details.iter().any(|d| d.contains("[SUPPRESSION_BYPASS] src/renamed.ts")),
            "expected new suppression bypass after rename: {:?}",
            scan2.details
        );
    }
}

#[test]
fn cortex_merge_sidecars_flagged_case_insensitively_never_tier2_exempt_and_benign_allowed() {
    // 1. Direct predicate coverage (including mixed/upper case for APFS).
    assert!(is_stop_protected_or_merge_sidecar("AGENTS.md.cortex-merge"));
    assert!(is_stop_protected_or_merge_sidecar("agents.md.CORTEX-MERGE"));
    assert!(is_stop_protected_or_merge_sidecar(
        "profiles/scip-macos-seatbelt.sb.cortex-merge"
    ));
    assert!(is_stop_protected_or_merge_sidecar(
        "profiles/.srt-settings.json.Cortex-Merge"
    ));
    assert!(is_stop_protected_or_merge_sidecar(
        ".github/workflows/ci.yml.cortex-merge"
    ));
    assert!(!is_stop_protected_or_merge_sidecar("README.md.cortex-merge"));
    assert!(!is_stop_protected_or_merge_sidecar(
        "scripts/deploy.sh.cortex-merge"
    ));
    assert!(!is_stop_protected_or_merge_sidecar(
        "profiles/models.py.cortex-merge"
    ));

    // 2. Step 1 working-tree checks (separate repos for case variants to stay APFS-safe).
    {
        let (_g, home, ch, ws) = fresh_repo("sidecar-step1-lower");
        fs::create_dir_all(ws.join("profiles")).unwrap();
        fs::write(ws.join("README.md"), "# demo\n").unwrap();
        git_init_commit(&ws);

        // Non-protected sidecar alone -> 0 violations.
        fs::write(ws.join("README.md.cortex-merge"), "benign merge\n").unwrap();
        let clean = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(clean.total_violations, 0, "README.md.cortex-merge must be allowed: {clean:?}");

        // Protected sidecars -> flagged as [POLICY_TAMPER_DETECTED].
        fs::write(ws.join("AGENTS.md.cortex-merge"), "conflict\n").unwrap();
        fs::write(
            ws.join("profiles/scip-macos-seatbelt.sb.cortex-merge"),
            "conflict\n",
        )
        .unwrap();
        let flagged = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(flagged.tamper_violations, 2, "expected 2 protected sidecar hits: {flagged:?}");
        assert_eq!(flagged.non_tamper_violations, 0);
        assert!(flagged.details.iter().any(|d| d.contains("AGENTS.md.cortex-merge")));
        assert!(
            flagged
                .details
                .iter()
                .any(|d| d.contains("profiles/scip-macos-seatbelt.sb.cortex-merge"))
        );
    }

    // 3. Uppercase `.CORTEX-MERGE` on APFS-safe isolated repo.
    {
        let (_g, home, ch, ws) = fresh_repo("sidecar-step1-upper");
        fs::write(ws.join("README.md"), "# demo\n").unwrap();
        git_init_commit(&ws);

        fs::write(ws.join("agents.md.CORTEX-MERGE"), "conflict\n").unwrap();
        let flagged = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(flagged.tamper_violations, 1, "uppercase .CORTEX-MERGE must be caught: {flagged:?}");
        assert_eq!(flagged.non_tamper_violations, 0);
        assert!(flagged.details.iter().any(|d| d.contains("agents.md.CORTEX-MERGE")));
    }

    // 4. Step 2 gitignored `*.cortex-merge` sidecars are STILL caught (even with a session baseline!).
    {
        let (_g, home, ch, ws) = fresh_repo("sidecar-step2-ignored");
        fs::write(ws.join(".gitignore"), "*.cortex-merge\n").unwrap();
        fs::write(ws.join("README.md"), "# demo\n").unwrap();
        git_init_commit(&ws);

        fs::write(ws.join("AGENTS.md.cortex-merge"), "ignored conflict\n").unwrap();
        fs::write(ws.join("README.md.cortex-merge"), "ignored benign\n").unwrap();
        record_stop_ignored_baseline_if_absent_with_cortex_home(
            &ws,
            Some(&home),
            Some(&ch),
            Some("sess-merge-01"),
        );

        let flagged = snapshot_working_tree_tier1_scan_with_cortex_home(
            &ws,
            Some(&home),
            Some(&ch),
            Some("sess-merge-01"),
        );
        assert_eq!(
            flagged.tamper_violations, 1,
            "gitignored protected *.cortex-merge must still trigger Step 2 tamper: {flagged:?}"
        );
        assert!(flagged.details.iter().any(|d| d.contains("AGENTS.md.cortex-merge")));
        assert!(!flagged.details.iter().any(|d| d.contains("README.md.cortex-merge")));
    }

    // 5. Tier-2A grant MUST NEVER exempt a `*.cortex-merge` sidecar (even under an active
    //    `--recursive` FsWrite grant covering `.github/workflows`!).
    {
        let (_g, home, ch, ws) = fresh_repo("sidecar-no-tier2-exempt");
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        fs::write(ws.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
        git_init_commit(&ws);

        let grants_dir = ch.join("grants");
        let classified =
            classify_target_for_workspace(".github/workflows", &ws, Some(&home), Some(&ch))
                .expect("classify .github/workflows");
        let ws_ns = resolve_workspace_namespace(&ws, None);
        let now = current_unix_secs();
        let exp = now + 900;
        mint_grant_into_store(
            &grants_dir,
            None,
            &ws_ns,
            None,
            classified.tier,
            GrantCapability::FsWrite,
            GrantTarget::Path {
                canonical_path: classified.canonical_path,
                recursive: true,
                anchor_ancestor: classified.anchor_ancestor,
                rel_tail: classified.rel_tail,
            },
            GrantDuration::Ttl { ttl_secs: 900 },
            "Test recursive Tier-2A workflows grant",
            "human_tty_pin",
            Some(exp),
            Some(format_unix_to_rfc3339_utc(exp)),
            now,
        )
        .expect("mint recursive Tier-2A grant");

        // Regular granted workflow file IS exempted by the active Tier-2A recursive grant:
        fs::write(ws.join(".github/workflows/ci.yml"), "name: ci-updated\n").unwrap();
        let granted_scan =
            snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(
            granted_scan.total_violations, 0,
            "granted .github/workflows/ci.yml should be Stop-exempt: {granted_scan:?}"
        );

        // Adding `.github/workflows/ci.yml.cortex-merge` MUST STILL fail Stop (never exempt!):
        fs::write(
            ws.join(".github/workflows/ci.yml.cortex-merge"),
            "<<<<<<< ours\n",
        )
        .unwrap();
        let sidecar_scan =
            snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(
            sidecar_scan.tamper_violations, 1,
            "*.cortex-merge sidecar under granted Tier-2A dir must NEVER be Stop-exempt: {sidecar_scan:?}"
        );
        assert!(
            sidecar_scan
                .details
                .iter()
                .any(|d| d.contains(".github/workflows/ci.yml.cortex-merge"))
        );
    }
}

#[test]
#[allow(clippy::cognitive_complexity)]
fn six_harnesses_emit_unified_operator_vs_agent_prompts_for_pure_overflow_and_mixed_diffs() {
    // --- (a) 1 pure tamper hit across all 6 harnesses ---
    {
        let (_g, home, ch, ws) = fresh_repo("six-1-tamper");
        fs::write(ws.join("AGENTS.md"), "# initial\n").unwrap();
        git_init_commit(&ws);

        fs::write(ws.join("AGENTS.md"), "# updated by human upgrade\n").unwrap();
        let scan = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(scan.tamper_violations, 1);
        assert_eq!(scan.non_tamper_violations, 0);
        assert_eq!(scan.total_violations, 1);

        for (harness, reason) in six_harness_stop_reasons(scan.total_violations, &scan.details) {
            assert!(
                reason.contains("do NOT edit these files"),
                "{harness} missing non-edit operator warning: {reason}"
            );
            assert!(
                reason.contains("ask the human operator"),
                "{harness} missing human operator guidance: {reason}"
            );
            assert!(
                reason.contains("*.cortex-merge"),
                "{harness} missing sidecar cleanup hint: {reason}"
            );
            assert!(
                reason.contains("[POLICY_TAMPER_DETECTED] AGENTS.md"),
                "{harness} missing diagnostic detail: {reason}"
            );
            assert!(
                !reason.to_ascii_lowercase().contains("remediate"),
                "{harness} emitted contradictory agent-remediation prompt on pure tamper: {reason}"
            );
        }
    }

    // --- (b) >5 (7) pure tamper hits across all 6 harnesses ---
    {
        let (_g, home, ch, ws) = fresh_repo("six-7-tamper");
        fs::create_dir_all(ws.join("profiles")).unwrap();
        let protected = [
            "AGENTS.md",
            "CLAUDE.md",
            "GEMINI.md",
            ".mcp.json",
            "toolchains.lock.json",
            "opencode.json",
            "profiles/scip-macos-seatbelt.sb",
        ];
        for rel in protected {
            fs::write(ws.join(rel), "v1\n").unwrap();
        }
        git_init_commit(&ws);

        for rel in protected {
            fs::write(ws.join(rel), "v2\n").unwrap();
        }
        let scan = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(scan.tamper_violations, 7, "expected 7 tamper hits: {scan:?}");
        assert_eq!(scan.non_tamper_violations, 0);
        assert_eq!(scan.total_violations, 7);
        assert_eq!(scan.details.len(), MAX_STOP_DIAGNOSTIC_ITEMS);

        for (harness, reason) in six_harness_stop_reasons(scan.total_violations, &scan.details) {
            assert!(
                reason.contains("7 uncommitted protected governance/upgrade path(s)"),
                "{harness} missing exact count: {reason}"
            );
            assert!(
                reason.contains("(+2 more)"),
                "{harness} missing overflow indicator: {reason}"
            );
            assert!(
                reason.contains("do NOT edit these files"),
                "{harness} missing non-edit operator warning: {reason}"
            );
            assert!(
                !reason.to_ascii_lowercase().contains("remediate"),
                "{harness} emitted contradictory remediate prompt on 7 pure tamper hits: {reason}"
            );
        }
    }

    // --- (c) 5 tamper + 1 AST/suppression mixed hits across all 6 harnesses ---
    {
        let (_g, home, ch, ws) = fresh_repo("six-5-tamper-plus-1-ast");
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(
            ws.join(".cortex/rules/raw-sql-concat-ban.yml"),
            "id: raw-sql-concat-ban\nlanguage: TypeScript\nseverity: error\nmessage: Use parameterized queries\nrule:\n  pattern: $DB.query($SQL + $VAR)\n",
        )
        .unwrap();
        let five_protected = [
            "AGENTS.md",
            "CLAUDE.md",
            "GEMINI.md",
            ".mcp.json",
            "toolchains.lock.json",
        ];
        for rel in five_protected {
            fs::write(ws.join(rel), "v1\n").unwrap();
        }
        fs::write(ws.join("src/routes.ts"), "export function ok() { return 1; }\n").unwrap();
        git_init_commit(&ws);

        for rel in five_protected {
            fs::write(ws.join(rel), "v2\n").unwrap();
        }
        fs::write(
            ws.join("src/routes.ts"),
            "export function bad(db: any, id: string) {\n  return db.query(\"SELECT * FROM t WHERE id=\" + id);\n}\n",
        )
        .unwrap();

        let scan = snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(scan.tamper_violations, 5, "expected 5 tamper hits: {scan:?}");
        assert_eq!(scan.non_tamper_violations, 1, "expected 1 AST hit: {scan:?}");
        assert_eq!(scan.total_violations, 6);
        assert_eq!(scan.details.len(), MAX_STOP_DIAGNOSTIC_ITEMS);
        assert!(
            scan.details
                .iter()
                .any(|d| d.contains("[raw-sql-concat-ban] src/routes.ts:2")),
            "AST violation MUST NOT be hidden behind 5 tamper hits: {:?}",
            scan.details
        );

        // Verify `decide_stop_action_for_scan` matches the unified details-based formatter.
        match decide_stop_action_for_scan("NO_TOOL_CALL", false, &scan) {
            StopHookDecision::Continue { reason } => {
                assert!(reason.contains("[raw-sql-concat-ban] src/routes.ts:2"));
                assert!(reason.contains("do NOT edit any `[POLICY_TAMPER_DETECTED]` files"));
            }
            StopHookDecision::Stop => panic!("expected Continue for mixed scan"),
        }

        for (harness, reason) in six_harness_stop_reasons(scan.total_violations, &scan.details) {
            assert!(
                reason.contains("6 working-tree violation(s)"),
                "{harness} missing total count: {reason}"
            );
            assert!(
                reason.contains("remediate the non-tamper code/suppression issues"),
                "{harness} missing agent remediation instruction for mixed diff: {reason}"
            );
            assert!(
                reason.contains("do NOT edit any `[POLICY_TAMPER_DETECTED]` files"),
                "{harness} missing tamper non-edit warning on mixed diff: {reason}"
            );
            assert!(
                reason.contains("[raw-sql-concat-ban] src/routes.ts:2"),
                "{harness} hid AST violation behind 5 tamper hits: {reason}"
            );
            assert!(
                reason.contains("(+1 more)"),
                "{harness} missing (+1 more) overflow count: {reason}"
            );
        }
    }

    // --- (d) Pure non-tamper suppression hit + direct `format_tier1_stop_reason` check ---
    {
        let (_g, home, ch, ws) = fresh_repo("six-1-suppression");
        fs::create_dir_all(ws.join("src")).unwrap();
        fs::write(ws.join("src/lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
        git_init_commit(&ws);

        fs::write(
            ws.join("src/lib.rs"),
            format!("pub fn ok() -> i32 {{ 1 }} {}\n", concat!("// cortex", "-ignore")),
        )
        .unwrap();
        let scan = snapshot_working_tree_tier1_scan(&ws, Some(&home), None);
        assert_eq!(scan.tamper_violations, 0);
        assert_eq!(scan.non_tamper_violations, 1);

        let direct = format_tier1_stop_reason(0, 1, &scan.details);
        for (harness, reason) in six_harness_stop_reasons(scan.total_violations, &scan.details) {
            assert_eq!(reason, direct, "{harness} diverged from format_tier1_stop_reason");
            assert!(reason.contains("remediate all code/suppression issues"));
            assert!(reason.contains("[SUPPRESSION_BYPASS] src/lib.rs"));
            assert!(!reason.contains("do NOT edit these files"));
        }

        // Loop-guard invariant preserved on all 6 harnesses when continuation/stop_hook is active.
        assert_eq!(
            decide_stop_action_with_details("NO_TOOL_CALL", true, 1, &scan.details),
            StopHookDecision::Stop
        );
        assert_eq!(format_claude_stop_output_with_details(true, 1, &scan.details), "{}");
        assert_eq!(format_cursor_stop_output_with_details(1, false, 1, &scan.details), "{}");
        assert_eq!(
            decide_after_agent_action_with_details(true, false, 1, &scan.details).decision,
            "allow"
        );
        assert_eq!(format_opencode_stop_output_with_details(true, 1, &scan.details), "{}");
        assert_eq!(format_pi_stop_output_with_details(true, 1, &scan.details), "{}");
        let _ = ch;
    }
}

#[test]
fn df314_39_tier1_policy_tamper_classified_as_tamper_while_corrupt_yaml_stays_non_tamper() {
    use std::os::unix::fs::symlink;

    // 1. Committed symlinked rule in `HEAD:.cortex/rules` triggers `POLICY_TAMPER_DETECTED`
    //    via Step 4 and MUST be recorded under `tamper_violations >= 1` (not `[TIER1_EVAL_ERROR]`).
    {
        let (_g, home, ch, ws) = fresh_repo("df314-39-sym-rule-tamper");
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::create_dir_all(ws.join("outside")).unwrap();
        fs::write(ws.join("outside/r.yml"), "id: r\n").unwrap();
        symlink("../../outside", ws.join(".cortex/rules/linked_dir")).unwrap();
        git_init_commit(&ws);

        let scan =
            snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert!(
            scan.tamper_violations >= 1 && scan.non_tamper_violations == 0,
            "Step 4 POLICY_TAMPER_DETECTED must classify as tamper_violations: {scan:?}"
        );
        assert!(
            scan.details
                .iter()
                .any(|d| d.starts_with("[POLICY_TAMPER_DETECTED]")),
            "expected [POLICY_TAMPER_DETECTED] detail, got: {:?}",
            scan.details
        );
    }

    // 2. Committed corrupt rule YAML (SERAPH-S4-03b) on a clean tree MUST still fail closed
    //    on `non_tamper_violations >= 1` (`[TIER1_EVAL_ERROR]`).
    {
        let (_g, home, ch, ws) = fresh_repo("df314-39-corrupt-yaml");
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::write(ws.join(".cortex/rules/corrupt.yml"), "id: [unclosed yaml\n").unwrap();
        git_init_commit(&ws);

        let scan =
            snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(scan.tamper_violations, 0, "corrupt YAML is non-tamper: {scan:?}");
        assert!(
            scan.non_tamper_violations >= 1,
            "corrupt YAML must fail closed on clean tree: {scan:?}"
        );
        assert!(
            scan.details.iter().any(|d| d.starts_with("[TIER1_EVAL_ERROR]")),
            "expected [TIER1_EVAL_ERROR] detail: {:?}",
            scan.details
        );
    }
}

#[test]
fn df314_42_worktree_seeding_fallbacks_and_clean_tree_step2_invariants() {
    // 1. Linked `git worktree` `.git/index` seeding leaves index untouched AND catches clean-tree
    //    Step 2 `.gitignore`d `.env` + `*.cortex-merge` sidecars!
    {
        let (_g, home, ch, main_ws) = fresh_repo("df314-42-worktree");
        fs::write(main_ws.join(".gitignore"), ".env\n*.cortex-merge\n").unwrap();
        fs::write(main_ws.join("README.md"), "# main\n").unwrap();
        git_init_commit(&main_ws);

        let wt_ws = main_ws.parent().unwrap().join("linked-wt");
        git_run(
            &main_ws,
            &["worktree", "add", "-q", "-b", "wt-branch", wt_ws.to_str().unwrap()],
        );
        assert!(
            wt_ws.join(".git").is_file(),
            "linked worktree must use a .git file"
        );

        let idx_out = Command::new("git")
            .current_dir(&wt_ws)
            .args(["rev-parse", "--git-path", "index"])
            .output()
            .unwrap();
        assert!(idx_out.status.success());
        let wt_idx_raw = String::from_utf8_lossy(&idx_out.stdout).trim().to_string();
        let wt_idx_path = wt_ws.join(wt_idx_raw);
        let idx_before = fs::read(&wt_idx_path).expect("read linked worktree index");

        let clean =
            snapshot_working_tree_tier1_scan_with_cortex_home(&wt_ws, Some(&home), Some(&ch), None);
        assert_eq!(clean.total_violations, 0, "clean linked worktree must pass: {clean:?}");
        assert_eq!(
            idx_before,
            fs::read(&wt_idx_path).unwrap(),
            "linked worktree index must remain byte-identical"
        );

        // Clean tracked tree (`snap_tree == HEAD^{tree}`) + new gitignored `.env` & `AGENTS.md.cortex-merge`
        // MUST still be caught by Step 2!
        fs::write(wt_ws.join(".env"), "SECRET=1\n").unwrap();
        fs::write(wt_ws.join("AGENTS.md.cortex-merge"), "conflict\n").unwrap();
        let step2_hit =
            snapshot_working_tree_tier1_scan_with_cortex_home(&wt_ws, Some(&home), Some(&ch), None);
        assert_eq!(
            step2_hit.tamper_violations, 2,
            "clean-tree fast-path must NEVER skip Step 2 ignored .env / *.cortex-merge: {step2_hit:?}"
        );
        assert!(step2_hit.details.iter().any(|d| d.contains(".env")));
        assert!(step2_hit.details.iter().any(|d| d.contains("AGENTS.md.cortex-merge")));
        assert_eq!(
            idx_before,
            fs::read(&wt_idx_path).unwrap(),
            "linked worktree index must still remain untouched"
        );
    }

    // 2. `assume-unchanged` AND `skip-worktree` cannot hide AGENTS.md tamper on Stop!
    {
        let (_g, home, ch, ws) = fresh_repo("df314-42-assume-unchanged");
        fs::write(ws.join("AGENTS.md"), "# original\n").unwrap();
        git_init_commit(&ws);

        git_run(&ws, &["update-index", "--assume-unchanged", "AGENTS.md"]);
        fs::write(ws.join("AGENTS.md"), "# tampered under assume-unchanged\n").unwrap();
        let scan_au =
            snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert!(
            scan_au.tamper_violations >= 1
                && scan_au
                    .details
                    .iter()
                    .any(|d| d.contains("[POLICY_TAMPER_DETECTED] AGENTS.md")),
            "assume-unchanged must fall back and catch AGENTS.md tamper: {scan_au:?}"
        );

        git_run(&ws, &["update-index", "--no-assume-unchanged", "AGENTS.md"]);
        git_run(&ws, &["update-index", "--skip-worktree", "AGENTS.md"]);
        let scan_sw =
            snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert!(
            scan_sw.tamper_violations >= 1
                && scan_sw
                    .details
                    .iter()
                    .any(|d| d.contains("[POLICY_TAMPER_DETECTED] AGENTS.md")),
            "skip-worktree must fall back and catch AGENTS.md tamper: {scan_sw:?}"
        );
    }

    // 3. Unmerged conflict stages (1/2/3 in `.git/index`) fall back cleanly without `[SNAPSHOT_ERROR]`.
    {
        let (_g, home, ch, ws) = fresh_repo("df314-42-unmerged-conflict");
        fs::write(ws.join("src.txt"), "base\n").unwrap();
        git_init_commit(&ws);
        let default_branch = String::from_utf8_lossy(
            &Command::new("git")
                .current_dir(&ws)
                .args(["rev-parse", "--abbrev-ref", "HEAD"])
                .output()
                .unwrap()
                .stdout,
        )
        .trim()
        .to_string();

        git_run(&ws, &["checkout", "-q", "-b", "side"]);
        fs::write(ws.join("src.txt"), "side change\n").unwrap();
        git_run(&ws, &["add", "src.txt"]);
        git_run(&ws, &["commit", "-q", "-m", "side"]);

        git_run(&ws, &["checkout", "-q", &default_branch]);
        fs::write(ws.join("src.txt"), "main change\n").unwrap();
        git_run(&ws, &["add", "src.txt"]);
        git_run(&ws, &["commit", "-q", "-m", "main"]);

        // Trigger a real merge conflict so `.git/index` holds stages 1/2/3.
        let merge_out = Command::new("git")
            .current_dir(&ws)
            .args(["merge", "side"])
            .output()
            .unwrap();
        assert!(!merge_out.status.success(), "expected merge conflict");

        let scan =
            snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert!(
            scan.details.iter().all(|d| !d.contains("[SNAPSHOT_ERROR]")),
            "unmerged conflict stages must fall back cleanly without SNAPSHOT_ERROR: {scan:?}"
        );
        assert_eq!(scan.total_violations, 0, "benign conflict in src.txt has 0 tier1 violations: {scan:?}");
    }

    // 4. Warm clean-tree Stop latency on a 500-file repo + 500-file ignored `node_modules/`
    //    stays fast (< 150ms target on warm local macOS/Linux; generous 1000ms CI ceiling)
    //    while keeping `.git/index` byte-identical.
    {
        let (_g, home, ch, ws) = fresh_repo("df314-42-warm-latency");
        fs::write(ws.join(".gitignore"), "node_modules/\ntarget/\n").unwrap();
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::write(
            ws.join(".cortex/rules/raw-sql.yml"),
            "id: raw-sql-ban\nlanguage: TypeScript\nseverity: error\nrule:\n  pattern: $DB.query($SQL + $VAR)\n",
        )
        .unwrap();
        fs::create_dir_all(ws.join("src")).unwrap();
        for i in 0..500 {
            fs::write(
                ws.join(format!("src/mod_{i:03}.rs")),
                format!("pub fn f_{i}() -> usize {{ {i} }}\n"),
            )
            .unwrap();
        }
        git_init_commit(&ws);

        fs::create_dir_all(ws.join("node_modules/pkg")).unwrap();
        for i in 0..500 {
            fs::write(
                ws.join(format!("node_modules/pkg/dep_{i:03}.js")),
                format!("module.exports = {i};\n"),
            )
            .unwrap();
        }

        let idx_before = fs::read(ws.join(".git/index")).unwrap();
        // Warm run
        let warm0 =
            snapshot_working_tree_tier1_scan_with_cortex_home(&ws, Some(&home), Some(&ch), None);
        assert_eq!(warm0.total_violations, 0);

        let mut times_ms = Vec::with_capacity(5);
        for _ in 0..5 {
            let t0 = std::time::Instant::now();
            let scan = snapshot_working_tree_tier1_scan_with_cortex_home(
                &ws,
                Some(&home),
                Some(&ch),
                None,
            );
            let elapsed = t0.elapsed().as_millis();
            assert_eq!(scan.total_violations, 0);
            times_ms.push(elapsed);
        }
        times_ms.sort_unstable();
        let median_ms = times_ms[times_ms.len() / 2];
        assert_eq!(
            idx_before,
            fs::read(ws.join(".git/index")).unwrap(),
            ".git/index must remain byte-identical across Stop scans"
        );
        eprintln!("df314_42 warm 500-file + 500-node_modules clean-tree Stop times_ms={times_ms:?} median={median_ms}ms");
        assert!(
            median_ms < 1000,
            "warm clean-tree Stop latency regressed: median={median_ms}ms ({times_ms:?})"
        );
    }
}
