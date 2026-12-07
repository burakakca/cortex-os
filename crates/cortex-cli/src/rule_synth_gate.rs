//! Blind Dual-Agent in-process `ast-grep-core` rule synthesis gate (`EXO-V33-03`, `§6.1`, `AC-04.1`, `AC-05.1`).
//!
//! Enforces strict separation between the rule producer/generator agent and the blind adversarial
//! test agent:
//! 1. `generator_agent_id` (`producer_agent_id`) and `blind_tester_agent_id` must be non-empty and distinct.
//! 2. Pattern-blind natural-language `blind_rule_description` must not leak `$METAVAR` / `$$$` syntax or
//!    the producer's literal `pattern:` string across the blind boundary.
//! 3. `must_catch` must contain `>= 3` structurally distinct AST variants (`compute_ast_structural_shape_fingerprint`),
//!    and `100%` of `must_catch` variants must match (`100%` recall).
//! 4. `must_pass` (`>= 1` snippet) plus optional clean repository files must produce `0` matches (`0` false positives).
//! 5. Validated candidate rules are staged into `.cortex/rules/<id>.yml` via `O_NOFOLLOW`.

#![forbid(unsafe_code)]

use cortex_core::ast_synthesis::{
    sanitize_synthesized_rule_slug, stage_synthesized_rule_yaml_nofollow,
};
use cortex_core::fs_safe::verify_no_symlink_chain_full;
use cortex_core::{
    BlindAdversarialTestSuite, BlindSynthesisGateReport, INVALID_YAML_RULE_SEVERITY,
    PolicyLockfile, ProducerRuleDraft, detect_ast_language_from_path,
    extract_yaml_rule_severities_from_str, verify_and_stage_blind_synthesized_rule,
    verify_blind_dual_agent_synthesis,
};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub const MIN_MUST_CATCH_VARIANTS: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DualAgentRuleBundle {
    #[serde(alias = "producer_agent_id")]
    pub generator_agent_id: String,
    pub blind_tester_agent_id: String,
    pub rule_yaml: String,
    #[serde(default, alias = "description")]
    pub blind_rule_description: Option<String>,
    #[serde(default)]
    pub observed_description: Option<String>,
    pub must_catch: Vec<String>,
    pub must_pass: Vec<String>,
}

/// Flexible JSON envelope accepted by `cortex synthesize-rule --bundle <file>`:
/// supports either `{ "draft": { ... }, "suite": { ... } }` or flat [`DualAgentRuleBundle`] fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum BlindSynthesisBundleEnvelope {
    Nested {
        draft: ProducerRuleDraft,
        suite: BlindAdversarialTestSuite,
    },
    Flat(DualAgentRuleBundle),
}

impl BlindSynthesisBundleEnvelope {
    pub fn into_draft_and_suite(
        self,
        fallback_description: Option<&str>,
    ) -> (ProducerRuleDraft, BlindAdversarialTestSuite) {
        match self {
            Self::Nested { draft, suite } => (draft, suite),
            Self::Flat(flat) => {
                let desc = flat
                    .blind_rule_description
                    .or_else(|| fallback_description.map(str::to_string))
                    .unwrap_or_default();
                let draft = ProducerRuleDraft {
                    producer_agent_id: flat.generator_agent_id,
                    rule_yaml: flat.rule_yaml,
                    blind_rule_description: desc,
                };
                let suite = BlindAdversarialTestSuite {
                    blind_tester_agent_id: flat.blind_tester_agent_id,
                    observed_description: flat.observed_description,
                    must_catch: flat.must_catch,
                    must_pass: flat.must_pass,
                };
                (draft, suite)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuleSynthesisReport {
    pub accepted: bool,
    pub rule_id: String,
    pub distinct_must_catch_count: usize,
    pub must_catch_matched: usize,
    pub must_pass_total: usize,
    pub must_pass_false_positives: usize,
    pub rejection_reasons: Vec<String>,
    pub staged_rule_path: Option<String>,
}

impl From<BlindSynthesisGateReport> for RuleSynthesisReport {
    fn from(core_rep: BlindSynthesisGateReport) -> Self {
        Self {
            accepted: core_rep.accepted,
            rule_id: core_rep.rule_id,
            distinct_must_catch_count: core_rep.distinct_ast_shapes,
            must_catch_matched: core_rep.must_catch_matched,
            must_pass_total: core_rep.must_pass_total,
            must_pass_false_positives: core_rep.must_pass_false_positives,
            rejection_reasons: core_rep.rejection_reasons,
            staged_rule_path: core_rep.staged_rule_path,
        }
    }
}

/// Verify that no rule across single-doc, multi-doc (`---`), or `rules: [...]` YAML weakens
/// a locked `policy.lock.json` `rule_severities` floor (`ADR-0003`, `ADR-0025` §2.4, `DF-314-37`).
/// Fails closed on malformed YAML documents or invalid empty/non-string `severity:` values.
pub(crate) fn check_draft_yaml_locked_rule_severities(
    policy_lock_opt: Option<&PolicyLockfile>,
    rule_yaml: &str,
) -> Result<(), String> {
    let Some(lock) = policy_lock_opt else {
        return Ok(());
    };
    let locked_severities = &lock.effective_controls.rule_severities;
    if locked_severities.is_empty() {
        return Ok(());
    }
    let extracted = extract_yaml_rule_severities_from_str(rule_yaml, "draft-rule.yml").map_err(
        |err| {
            format!(
                "POLICY_TAMPER_DETECTED: invalid draft rule YAML while policy.lock.json locks rule_severities: {err}"
            )
        },
    )?;
    let mut violations = Vec::new();
    for (id, actual_sev) in extracted {
        if actual_sev == INVALID_YAML_RULE_SEVERITY {
            violations.push(format!(
                "POLICY_RULE_SEVERITY_INVALID: rule `{id}` has invalid empty or non-string severity"
            ));
            continue;
        }
        let Some(req_sev) = locked_severities.get(&id) else {
            continue;
        };
        let Some(req_rank) = cortex_core::rule_severity_rank(req_sev) else {
            violations.push(format!(
                "POLICY_RULE_SEVERITY_INVALID: locked rule `{id}` has invalid severity `{req_sev}`"
            ));
            continue;
        };
        if req_rank == 0 {
            continue;
        }
        match cortex_core::rule_severity_rank(&actual_sev) {
            Some(actual_rank) if actual_rank < req_rank => violations.push(format!(
                "POLICY_RULE_DOWNGRADED: rule `{id}` severity `{actual_sev}` is below locked floor `{req_sev}`"
            )),
            None => violations.push(format!(
                "POLICY_RULE_SEVERITY_INVALID: rule `{id}` has invalid severity `{actual_sev}`"
            )),
            Some(_) => {}
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(format!("POLICY_TAMPER_DETECTED: {}", violations.join("; ")))
    }
}

fn bundle_to_draft_and_suite(
    bundle: &DualAgentRuleBundle,
) -> Result<(ProducerRuleDraft, BlindAdversarialTestSuite), RuleSynthesisReport> {
    // `H18`: Blind dual-agent verification (`verify_blind_dual_agent_synthesis`) is mandatory.
    // Fail closed whenever `blind_rule_description` is omitted or blank!
    let Some(desc) = bundle
        .blind_rule_description
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(RuleSynthesisReport {
            accepted: false,
            rule_id: String::new(),
            distinct_must_catch_count: 0,
            must_catch_matched: 0,
            must_pass_total: bundle.must_pass.len(),
            must_pass_false_positives: 0,
            rejection_reasons: vec![
                "POLICY_TAMPER_DETECTED: `blind_rule_description` is required; cannot bypass mandatory `verify_blind_dual_agent_synthesis` gate"
                    .to_string(),
            ],
            staged_rule_path: None,
        });
    };

    Ok((
        ProducerRuleDraft {
            producer_agent_id: bundle.generator_agent_id.clone(),
            rule_yaml: bundle.rule_yaml.clone(),
            blind_rule_description: desc.to_string(),
        },
        BlindAdversarialTestSuite {
            blind_tester_agent_id: bundle.blind_tester_agent_id.clone(),
            observed_description: bundle.observed_description.clone(),
            must_catch: bundle.must_catch.clone(),
            must_pass: bundle.must_pass.clone(),
        },
    ))
}

/// Validate a dual-agent `ast-grep` rule bundle strictly in-process (`0` subprocess calls),
/// enforcing case-insensitive distinct agent IDs, pattern blindness, and matched-subtree CST
/// structural shape diversity (`verify_blind_dual_agent_synthesis`).
pub fn validate_dual_agent_rule_bundle(bundle: &DualAgentRuleBundle) -> RuleSynthesisReport {
    match bundle_to_draft_and_suite(bundle) {
        Ok((draft, suite)) => verify_blind_dual_agent_synthesis(&draft, &suite, &[]).into(),
        Err(rejected) => rejected,
    }
}

pub(crate) fn validate_and_stage_rule_bundle_with_guard<F>(
    workspace_root: &Path,
    bundle: &DualAgentRuleBundle,
    subagent_guard: F,
) -> Result<RuleSynthesisReport, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    if let Err(msg) = subagent_guard("validate_and_stage_rule_bundle") {
        return Err(format!("POLICY_TAMPER_DETECTED: {msg}"));
    }
    let clean_files = collect_clean_corpus_files_nofollow(workspace_root)?;
    let (draft, suite) = match bundle_to_draft_and_suite(bundle) {
        Ok(pair) => pair,
        Err(rejected) => return Ok(rejected),
    };
    let core_rep =
        verify_and_stage_blind_synthesized_rule(workspace_root, &draft, &suite, &clean_files)?;
    Ok(core_rep.into())
}

/// Validate a dual-agent rule bundle against real workspace clean files and, ONLY if `100%` of
/// `must_catch` (`>= 3` variants) and `must_pass` + clean workspace files succeed (and
/// `CORTEX_ORIGIN_TRACE_ID` is unset), stage `.cortex/rules/<slug>.yml` via `O_NOFOLLOW`.
pub fn validate_and_stage_rule_bundle(
    workspace_root: &Path,
    bundle: &DualAgentRuleBundle,
) -> Result<RuleSynthesisReport, String> {
    validate_and_stage_rule_bundle_with_guard(
        workspace_root,
        bundle,
        crate::ipc::peer_process::ensure_human_non_subagent_process,
    )
}

/// Collect regular AST source files under `clean_dir` via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`
/// (capped at `256` files, `512 KiB` each) for `0`-false-positive corpus verification.
pub fn collect_clean_corpus_files_nofollow(
    clean_dir: &Path,
) -> Result<Vec<(String, String)>, String> {
    verify_no_symlink_chain_full(clean_dir)?;
    let meta = fs::symlink_metadata(clean_dir).map_err(|e| {
        format!(
            "failed inspecting `--clean-dir` `{}`: {e}",
            clean_dir.display()
        )
    })?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlinked `--clean-dir` `{}`",
            clean_dir.display()
        ));
    }
    if !meta.is_dir() {
        return Err(format!(
            "`--clean-dir` `{}` is not a directory",
            clean_dir.display()
        ));
    }

    let mut out = Vec::new();
    collect_clean_recursive(clean_dir, clean_dir, 0, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn collect_clean_recursive(
    root: &Path,
    cur: &Path,
    depth: usize,
    out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    if depth > 8 || out.len() >= 256 {
        return Ok(());
    }
    let mut entries = Vec::new();
    for entry_res in
        fs::read_dir(cur).map_err(|e| format!("failed reading `{}`: {e}", cur.display()))?
    {
        entries.push(entry_res.map_err(|e| format!("dir entry error: {e}"))?);
    }
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        if out.len() >= 256 {
            break;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git" | "target" | "node_modules" | ".cortex"
        ) {
            continue;
        }
        let ft = entry
            .file_type()
            .map_err(|e| format!("file_type error: {e}"))?;
        if ft.is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlink `{}` inside `--clean-dir`",
                entry.path().display()
            ));
        }
        let path = entry.path();
        if ft.is_dir() {
            collect_clean_recursive(root, &path, depth + 1, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            if detect_ast_language_from_path(&rel).is_none() {
                continue;
            }
            let mut opts = OpenOptions::new();
            opts.read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            let f = opts
                .open(&path)
                .map_err(|e| format!("failed opening `{}`: {e}", path.display()))?;
            let mut buf = Vec::new();
            f.take(512 * 1024 + 1)
                .read_to_end(&mut buf)
                .map_err(|e| format!("failed reading `{}`: {e}", path.display()))?;
            if buf.len() <= 512 * 1024
                && let Ok(text) = String::from_utf8(buf)
            {
                out.push((rel, text));
            }
        }
    }
    Ok(())
}

fn execute_blind_rule_synthesis_gate_with_guard<F>(
    workspace_root: &Path,
    out_dir_opt: Option<&Path>,
    no_stage: bool,
    draft: &ProducerRuleDraft,
    suite: &BlindAdversarialTestSuite,
    clean_repo_files: &[(String, String)],
    subagent_guard: F,
) -> Result<BlindSynthesisGateReport, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    if let Err(msg) = subagent_guard("execute_blind_rule_synthesis_gate") {
        return Err(format!("POLICY_TAMPER_DETECTED: {msg}"));
    }

    if no_stage {
        return Ok(verify_blind_dual_agent_synthesis(
            draft,
            suite,
            clean_repo_files,
        ));
    }

    if let Some(custom_out_dir) = out_dir_opt {
        if let Err((_, msg)) = crate::commands::common::validate_safe_cli_output_path(
            custom_out_dir,
            Some(workspace_root),
        ) {
            return Err(msg);
        }
        let mut report = verify_blind_dual_agent_synthesis(draft, suite, clean_repo_files);
        if !report.accepted {
            return Ok(report);
        }
        let slug = sanitize_synthesized_rule_slug(&report.rule_id)?;
        let full_path = stage_synthesized_rule_yaml_nofollow(
            workspace_root,
            custom_out_dir,
            &slug,
            &draft.rule_yaml,
        )?;
        report.staged_rule_path = Some(full_path.display().to_string());
        return Ok(report);
    }

    verify_and_stage_blind_synthesized_rule(workspace_root, draft, suite, clean_repo_files)
}

/// Execute the full Sprint 4 Blind Dual-Agent `cortex synthesize-rule` gate (`EXO-V33-03`).
///
/// When `no_stage` is `false` and `report.accepted == true`, stages `<slug>.yml` into `out_dir_opt`
/// (if provided) or `<workspace_root>/.cortex/rules/<slug>.yml` via `O_NOFOLLOW`.
pub fn execute_blind_rule_synthesis_gate(
    workspace_root: &Path,
    out_dir_opt: Option<&Path>,
    no_stage: bool,
    draft: &ProducerRuleDraft,
    suite: &BlindAdversarialTestSuite,
    clean_repo_files: &[(String, String)],
) -> Result<BlindSynthesisGateReport, String> {
    execute_blind_rule_synthesis_gate_with_guard(
        workspace_root,
        out_dir_opt,
        no_stage,
        draft,
        suite,
        clean_repo_files,
        crate::ipc::peer_process::ensure_human_non_subagent_process,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_agent_rule_gate_enforces_blind_variants_and_zero_false_positives() {
        let yaml = r#"id: ban-raw-sql-exec
language: Rust
rule:
  pattern: raw_sql_exec($QUERY)
message: Raw SQL execution is forbidden; use bound parameters.
"#;

        // 1. Only 2 must_catch variants -> rejected!
        let too_few = DualAgentRuleBundle {
            generator_agent_id: "rule-gen-alpha".to_string(),
            blind_tester_agent_id: "blind-adv-beta".to_string(),
            rule_yaml: yaml.to_string(),
            blind_rule_description: None,
            observed_description: None,
            must_catch: vec![
                "fn a() { raw_sql_exec(q); }".to_string(),
                "fn b() { let _ = raw_sql_exec(\"SELECT 1\"); }".to_string(),
            ],
            must_pass: vec!["fn safe() { prepared_query(q); }".to_string()],
        };
        let r1 = validate_dual_agent_rule_bundle(&too_few);
        assert!(!r1.accepted);

        // 2. Same agent ID for generator and tester -> rejected!
        let same_agent = DualAgentRuleBundle {
            generator_agent_id: "agent-same".to_string(),
            blind_tester_agent_id: "agent-same".to_string(),
            rule_yaml: yaml.to_string(),
            blind_rule_description: None,
            observed_description: None,
            must_catch: vec![
                "fn a() { raw_sql_exec(q); }".to_string(),
                "fn b() { let _ = raw_sql_exec(\"SELECT 1\"); }".to_string(),
                "fn c(x: &str) { if true { raw_sql_exec(&x); } }".to_string(),
            ],
            must_pass: vec!["fn safe() { prepared_query(q); }".to_string()],
        };
        assert!(!validate_dual_agent_rule_bundle(&same_agent).accepted);

        // 3. 3 distinct CST shapes + clean must_pass -> accepted!
        let valid = DualAgentRuleBundle {
            generator_agent_id: "rule-gen-alpha".to_string(),
            blind_tester_agent_id: "blind-adv-beta".to_string(),
            rule_yaml: yaml.to_string(),
            blind_rule_description: Some(
                "Forbid direct calls to raw_sql_exec in Rust database handlers; require parameterized queries."
                    .to_string(),
            ),
            observed_description: None,
            must_catch: vec![
                "fn a() { raw_sql_exec(q); }".to_string(),
                "fn b() { let _ = raw_sql_exec(\"SELECT 1\"); }".to_string(),
                "fn c(x: &str) { if true { raw_sql_exec(&x); } }".to_string(),
            ],
            must_pass: vec![
                "fn safe() { prepared_query(q); }".to_string(),
                "fn also_safe() { let raw_sql_exec_flag = false; }".to_string(),
            ],
        };
        let r3 = validate_dual_agent_rule_bundle(&valid);
        assert!(r3.accepted, "reasons: {:?}", r3.rejection_reasons);
        assert_eq!(r3.distinct_must_catch_count, 3);
        assert_eq!(r3.must_pass_false_positives, 0);

        // 4. Case-insensitive duplicate agent IDs & whitespace-duplicate must_catch rejected (`#36`)!
        let mut ci_same = valid.clone();
        ci_same.generator_agent_id = "  Rule-Gen-Alpha ".to_string();
        ci_same.blind_tester_agent_id = "rule-gen-alpha".to_string();
        assert!(!validate_dual_agent_rule_bundle(&ci_same).accepted);

        let mut ws_dups = valid.clone();
        ws_dups.must_catch = vec![
            "fn a() { raw_sql_exec(q); }".to_string(),
            "fn  a()  {   raw_sql_exec(q);  }".to_string(),
            "fn\ta()\n{\traw_sql_exec(q);\n}".to_string(),
        ];
        assert!(!validate_dual_agent_rule_bundle(&ws_dups).accepted);

        // 5. `H18`: Omitting or blanking `blind_rule_description` MUST fail closed!
        let mut no_desc = valid.clone();
        no_desc.blind_rule_description = None;
        let rep_none = validate_dual_agent_rule_bundle(&no_desc);
        assert!(
            !rep_none.accepted,
            "None blind_rule_description must fail closed"
        );
        assert!(
            rep_none
                .rejection_reasons
                .iter()
                .any(|r| r.contains("POLICY_TAMPER_DETECTED")),
            "{:?}",
            rep_none.rejection_reasons
        );

        let mut blank_desc = valid;
        blank_desc.blind_rule_description = Some("   \n\t  ".to_string());
        assert!(!validate_dual_agent_rule_bundle(&blank_desc).accepted);
    }

    #[test]
    fn df314_37_stage_checks_real_workspace_clean_files_subagent_guard_and_multidoc_severities() {
        use cortex_core::{PolicyControls, compute_policy_lock};

        let base = std::env::temp_dir().join(format!("cx-df37-gate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join("src")).unwrap();

        let yaml = r#"id: ban-raw-sql-exec
language: Rust
severity: error
rule:
  pattern: raw_sql_exec($QUERY)
message: Raw SQL execution is forbidden; use bound parameters.
"#;
        let bundle = DualAgentRuleBundle {
            generator_agent_id: "rule-gen-alpha".to_string(),
            blind_tester_agent_id: "blind-adv-beta".to_string(),
            rule_yaml: yaml.to_string(),
            blind_rule_description: Some(
                "Forbid direct calls to raw_sql_exec in Rust database handlers; require parameterized queries."
                    .to_string(),
            ),
            observed_description: None,
            must_catch: vec![
                "fn a(q: &str) { raw_sql_exec(q); }".to_string(),
                "fn b() { let _ = raw_sql_exec(\"SELECT 1\"); }".to_string(),
                "fn c(x: String) { if true { raw_sql_exec(&x); } }".to_string(),
            ],
            must_pass: vec!["fn safe(q: &str) { prepared_query(q); }".to_string()],
        };

        // 1. Real workspace file matching the draft rule causes `validate_and_stage_rule_bundle` to REJECT!
        fs::write(
            ws.join("src/existing.rs"),
            "pub fn bad(q: &str) { raw_sql_exec(q); }\n",
        )
        .unwrap();
        let rep_fp = validate_and_stage_rule_bundle_with_guard(&ws, &bundle, |_| Ok(()))
            .expect("validate with workspace clean files");
        assert!(!rep_fp.accepted, "workspace FP must reject staging");
        assert!(
            rep_fp
                .rejection_reasons
                .iter()
                .any(|r| r.contains("src/existing.rs")),
            "{:?}",
            rep_fp.rejection_reasons
        );
        assert!(!ws.join(".cortex/rules/ban-raw-sql-exec.yml").exists());

        // 2. Clean workspace file passes and stages atomically via O_NOFOLLOW!
        fs::write(
            ws.join("src/existing.rs"),
            "pub fn ok(q: &str) { prepared_query(q); }\n",
        )
        .unwrap();
        let rep_ok = validate_and_stage_rule_bundle_with_guard(&ws, &bundle, |_| Ok(()))
            .expect("stage on clean workspace");
        assert!(rep_ok.accepted, "reasons: {:?}", rep_ok.rejection_reasons);
        assert!(ws.join(".cortex/rules/ban-raw-sql-exec.yml").is_file());

        // 3. `execute_blind_rule_synthesis_gate` enforces subagent guard (`POLICY_TAMPER_DETECTED`)!
        let draft = ProducerRuleDraft {
            producer_agent_id: "rule-gen-alpha".to_string(),
            rule_yaml: yaml.to_string(),
            blind_rule_description: bundle.blind_rule_description.clone().unwrap(),
        };
        let suite = BlindAdversarialTestSuite {
            blind_tester_agent_id: "blind-adv-beta".to_string(),
            observed_description: None,
            must_catch: bundle.must_catch.clone(),
            must_pass: bundle.must_pass.clone(),
        };
        let sub_err = execute_blind_rule_synthesis_gate_with_guard(
            &ws,
            None,
            true,
            &draft,
            &suite,
            &[],
            |label| {
                Err(format!(
                    "SelfCorroborationForbidden: subagent blocked on `{label}`"
                ))
            },
        )
        .expect_err("subagent guard must reject execute_blind_rule_synthesis_gate");
        assert!(sub_err.contains("POLICY_TAMPER_DETECTED"), "{sub_err}");

        // 4. Shared multi-doc `check_draft_yaml_locked_rule_severities` catches downgrades in
        //    multi-doc `---`, `rules: [...]`, and omitted `severity:`.
        let mut controls = PolicyControls::default();
        controls
            .rule_severities
            .insert("LOCKED-R1".to_string(), "error".to_string());
        controls
            .rule_severities
            .insert("LOCKED-R2".to_string(), "warn".to_string());
        let lock = compute_policy_lock(&ws, &controls, &[]).expect("compute lock");

        let multidoc_downgrade = "\
id: OTHER-RULE
language: Rust
severity: error
rule:
  pattern: foo()
---
id: LOCKED-R1
language: Rust
severity: warning
rule:
  pattern: bar()
";
        let err_multi = check_draft_yaml_locked_rule_severities(Some(&lock), multidoc_downgrade)
            .expect_err("multi-doc second-doc downgrade must fail");
        assert!(err_multi.contains("POLICY_TAMPER_DETECTED"), "{err_multi}");

        let list_omitted_sev = "\
rules:
  - id: LOCKED-R2
    language: Rust
    rule:
      pattern: baz()
";
        let err_omit = check_draft_yaml_locked_rule_severities(Some(&lock), list_omitted_sev)
            .expect_err("omitted severity (defaults hint < warn) must fail");
        assert!(err_omit.contains("POLICY_TAMPER_DETECTED"), "{err_omit}");

        let valid_multidoc = "\
id: OTHER-RULE
language: Rust
severity: info
rule:
  pattern: foo()
---
id: LOCKED-R1
language: Rust
severity: error
rule:
  pattern: bar()
";
        check_draft_yaml_locked_rule_severities(Some(&lock), valid_multidoc)
            .expect("equal/stronger severity in multi-doc YAML must pass");

        let malformed_yaml = "id: LOCKED-R1\nrule: [unterminated\n";
        let err_malformed = check_draft_yaml_locked_rule_severities(Some(&lock), malformed_yaml)
            .expect_err("malformed YAML must fail closed when policy.lock.json locks severities");
        assert!(
            err_malformed.contains("POLICY_TAMPER_DETECTED"),
            "{err_malformed}"
        );

        // ADR-0025 §2.4: null severity defaults to `hint` for Tier-1 AST (< warn) and `block` for Tier-2 SCIP.
        let ast_null_sev =
            "id: LOCKED-R1\nlanguage: Rust\nseverity: null\nrule:\n  pattern: foo()\n";
        let err_ast_null = check_draft_yaml_locked_rule_severities(Some(&lock), ast_null_sev)
            .expect_err("Tier-1 AST null severity (defaults hint < warn) must fail closed");
        assert!(
            err_ast_null.contains("POLICY_TAMPER_DETECTED"),
            "{err_ast_null}"
        );

        let scip_omitted_sev = "id: LOCKED-R1\ntype: scip_path_assertion\nfrom:\n  symbol_pattern: a\nto:\n  symbol_pattern: b\n";
        check_draft_yaml_locked_rule_severities(Some(&lock), scip_omitted_sev)
            .expect("Tier-2 scip_path_assertion omitted severity defaults to `block` (>= warn)");

        let scip_null_sev = "id: LOCKED-R1\ntype: scip_path_assertion\nseverity: null\nfrom:\n  symbol_pattern: a\nto:\n  symbol_pattern: b\n";
        check_draft_yaml_locked_rule_severities(Some(&lock), scip_null_sev)
            .expect("Tier-2 scip_path_assertion null severity defaults to `block` (>= warn)");

        let blank_sev = "id: LOCKED-R1\nlanguage: Rust\nseverity: \"\"\nrule:\n  pattern: foo()\n";
        let err_blank = check_draft_yaml_locked_rule_severities(Some(&lock), blank_sev)
            .expect_err("blank severity must fail closed");
        assert!(
            err_blank.contains("POLICY_RULE_SEVERITY_INVALID"),
            "{err_blank}"
        );

        let non_string_sev =
            "id: LOCKED-R1\nlanguage: Rust\nseverity: 123\nrule:\n  pattern: foo()\n";
        let err_non_str = check_draft_yaml_locked_rule_severities(Some(&lock), non_string_sev)
            .expect_err("non-string severity must fail closed");
        assert!(
            err_non_str.contains("POLICY_RULE_SEVERITY_INVALID"),
            "{err_non_str}"
        );

        // 5. `collect_clean_corpus_files_nofollow` rejects symlinked ancestor directory.
        let sym_ws = base.join("sym_ws");
        std::os::unix::fs::symlink(&ws, &sym_ws).unwrap();
        let sym_err = collect_clean_corpus_files_nofollow(&sym_ws.join("src"))
            .expect_err("symlinked ancestor must fail closed");
        assert!(sym_err.contains("POLICY_TAMPER_DETECTED"), "{sym_err}");

        let _ = fs::remove_dir_all(&base);
    }
}
