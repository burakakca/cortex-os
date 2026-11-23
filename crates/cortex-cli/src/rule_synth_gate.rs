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

use ast_grep_config::{GlobalRules, from_yaml_string};
use ast_grep_language::{Language, SupportLang};
use cortex_core::{
    BlindAdversarialTestSuite, BlindSynthesisGateReport, ProducerRuleDraft,
    compute_ast_structural_shape_fingerprint, detect_ast_language_from_path,
    verify_and_stage_blind_synthesized_rule, verify_blind_dual_agent_synthesis,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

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

fn sanitize_rule_slug(rule_id: &str) -> Result<String, String> {
    let trimmed = rule_id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("rule id must be 1..=128 ASCII characters".to_string());
    }
    let mut slug = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
        } else {
            return Err(format!(
                "rule id '{trimmed}' contains disallowed character '{ch}'"
            ));
        }
    }
    Ok(slug)
}

/// Collapse ASCII/Unicode whitespace runs into single spaces so trivial whitespace-only
/// duplicates cannot inflate `must_catch` variant diversity (`#36`).
fn normalize_snippet_whitespace(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn check_agent_ids_distinct_ci(gen_raw: &str, tester_raw: &str, reasons: &mut Vec<String>) {
    let gen_id = gen_raw.trim();
    let tester_id = tester_raw.trim();
    if gen_id.is_empty() || tester_id.is_empty() {
        reasons.push("both generator_agent_id and blind_tester_agent_id must be non-empty".to_string());
    } else if gen_id.eq_ignore_ascii_case(tester_id) {
        reasons.push(format!(
            "dual-agent separation violated: generator '{gen_id}' and blind tester '{tester_id}' match case-insensitively"
        ));
    }
}

/// Validate a dual-agent `ast-grep` rule bundle strictly in-process (`0` subprocess calls),
/// enforcing case-insensitive distinct agent IDs, whitespace-normalized uniqueness, and
/// CST structural shape diversity (`compute_ast_structural_shape_fingerprint`).
pub fn validate_dual_agent_rule_bundle(bundle: &DualAgentRuleBundle) -> RuleSynthesisReport {
    let mut pre_reasons = Vec::new();
    check_agent_ids_distinct_ci(
        &bundle.generator_agent_id,
        &bundle.blind_tester_agent_id,
        &mut pre_reasons,
    );
    let distinct_ws: BTreeSet<String> = bundle
        .must_catch
        .iter()
        .map(|s| normalize_snippet_whitespace(s))
        .filter(|s| !s.is_empty())
        .collect();
    if distinct_ws.len() < MIN_MUST_CATCH_VARIANTS {
        pre_reasons.push(format!(
            "blind tester must supply >= {MIN_MUST_CATCH_VARIANTS} semantically distinct non-whitespace-duplicate must_catch variants (got {})",
            distinct_ws.len()
        ));
    }

    if let Some(ref desc) = bundle.blind_rule_description {
        let draft = ProducerRuleDraft {
            producer_agent_id: bundle.generator_agent_id.clone(),
            rule_yaml: bundle.rule_yaml.clone(),
            blind_rule_description: desc.clone(),
        };
        let suite = BlindAdversarialTestSuite {
            blind_tester_agent_id: bundle.blind_tester_agent_id.clone(),
            observed_description: bundle.observed_description.clone(),
            must_catch: bundle.must_catch.clone(),
            must_pass: bundle.must_pass.clone(),
        };
        let mut core_rep = verify_blind_dual_agent_synthesis(&draft, &suite, &[]);
        for r in pre_reasons {
            if !core_rep.rejection_reasons.contains(&r) {
                core_rep.rejection_reasons.push(r);
            }
            core_rep.accepted = false;
        }
        return RuleSynthesisReport {
            accepted: core_rep.accepted,
            rule_id: core_rep.rule_id,
            distinct_must_catch_count: core_rep.distinct_ast_shapes,
            must_catch_matched: core_rep.must_catch_matched,
            must_pass_total: core_rep.must_pass_total,
            must_pass_false_positives: core_rep.must_pass_false_positives,
            rejection_reasons: core_rep.rejection_reasons,
            staged_rule_path: core_rep.staged_rule_path,
        };
    }

    let mut reasons = pre_reasons;

    let globals = GlobalRules::<SupportLang>::default();
    let configs = match from_yaml_string::<SupportLang>(&bundle.rule_yaml, &globals) {
        Ok(cfgs) if cfgs.len() == 1 => cfgs,
        Ok(cfgs) => {
            reasons.push(format!(
                "candidate rule_yaml must define exactly 1 rule (found {})",
                cfgs.len()
            ));
            return RuleSynthesisReport {
                accepted: false,
                rule_id: String::new(),
                distinct_must_catch_count: 0,
                must_catch_matched: 0,
                must_pass_total: bundle.must_pass.len(),
                must_pass_false_positives: 0,
                rejection_reasons: reasons,
                staged_rule_path: None,
            };
        }
        Err(e) => {
            reasons.push(format!("invalid ast-grep rule_yaml: {e}"));
            return RuleSynthesisReport {
                accepted: false,
                rule_id: String::new(),
                distinct_must_catch_count: 0,
                must_catch_matched: 0,
                must_pass_total: bundle.must_pass.len(),
                must_pass_false_positives: 0,
                rejection_reasons: reasons,
                staged_rule_path: None,
            };
        }
    };

    let cfg = &configs[0];
    let rule_id = cfg.id.clone();
    if let Err(slug_err) = sanitize_rule_slug(&rule_id) {
        reasons.push(slug_err);
    }

    let mut distinct_catch_shapes = BTreeSet::new();
    let mut must_catch_matched = 0usize;
    for (idx, snippet) in bundle.must_catch.iter().enumerate() {
        let clean = snippet.trim();
        if clean.is_empty() {
            reasons.push(format!("must_catch[{idx}] is empty"));
            continue;
        }
        distinct_catch_shapes.insert(compute_ast_structural_shape_fingerprint(
            cfg.language,
            clean,
        ));
        let grep = cfg.language.ast_grep(clean);
        let hit_count = grep.root().find_all(&cfg.matcher).count();
        if hit_count > 0 {
            must_catch_matched += 1;
        } else {
            reasons.push(format!("must_catch[{idx}] was NOT matched by candidate rule"));
        }
    }

    let distinct_must_catch_count = distinct_catch_shapes.len();
    if distinct_must_catch_count < MIN_MUST_CATCH_VARIANTS {
        reasons.push(format!(
            "blind tester must supply >= {MIN_MUST_CATCH_VARIANTS} distinct must_catch AST variants (got {distinct_must_catch_count})"
        ));
    }

    if bundle.must_pass.is_empty() {
        reasons.push("blind tester must supply >= 1 must_pass snippet".to_string());
    }

    let mut must_pass_false_positives = 0usize;
    for (idx, snippet) in bundle.must_pass.iter().enumerate() {
        let clean = snippet.trim();
        if clean.is_empty() {
            reasons.push(format!("must_pass[{idx}] is empty"));
            continue;
        }
        let grep = cfg.language.ast_grep(clean);
        let hit_count = grep.root().find_all(&cfg.matcher).count();
        if hit_count > 0 {
            must_pass_false_positives += 1;
            reasons.push(format!(
                "must_pass[{idx}] triggered {hit_count} false-positive match(es)"
            ));
        }
    }

    let accepted = reasons.is_empty()
        && distinct_must_catch_count >= MIN_MUST_CATCH_VARIANTS
        && must_catch_matched == bundle.must_catch.len()
        && must_pass_false_positives == 0
        && !bundle.must_pass.is_empty();

    RuleSynthesisReport {
        accepted,
        rule_id,
        distinct_must_catch_count,
        must_catch_matched,
        must_pass_total: bundle.must_pass.len(),
        must_pass_false_positives,
        rejection_reasons: reasons,
        staged_rule_path: None,
    }
}

/// Validate a dual-agent rule bundle and, ONLY if `100%` of `must_catch` (`>= 3` variants)
/// and `must_pass` succeed (and `CORTEX_ORIGIN_TRACE_ID` is unset), stage `.cortex/rules/<slug>.yml`
/// inside `workspace_root` via `O_NOFOLLOW`.
pub fn validate_and_stage_rule_bundle(
    workspace_root: &Path,
    bundle: &DualAgentRuleBundle,
) -> Result<RuleSynthesisReport, String> {
    if std::env::var_os(crate::tty_challenge::CORTEX_ORIGIN_TRACE_ENV)
        .is_some_and(|v| !v.to_string_lossy().trim().is_empty())
    {
        return Err(
            "POLICY_TAMPER_DETECTED: SelfCorroborationForbidden: subagent sessions cannot stage synthesized rules"
                .to_string(),
        );
    }
    let mut report = validate_dual_agent_rule_bundle(bundle);
    if !report.accepted {
        return Ok(report);
    }

    let slug = sanitize_rule_slug(&report.rule_id)?;
    let rel_path = format!(".cortex/rules/{slug}.yml");
    let full_path: PathBuf = workspace_root.join(&rel_path);

    stage_rule_yaml_nofollow(&workspace_root.join(".cortex").join("rules"), &full_path, &bundle.rule_yaml)?;
    report.staged_rule_path = Some(rel_path);
    Ok(report)
}

fn verify_ancestors_nofollow(dir: &Path) -> Result<(), String> {
    let mut ancestors = Vec::new();
    let mut cur = Some(dir);
    while let Some(p) = cur {
        if matches!(p.to_str(), Some("/" | "/tmp" | "/var" | "/private" | "")) {
            break;
        }
        ancestors.push(p.to_path_buf());
        cur = p.parent();
    }
    ancestors.reverse();
    for anc in &ancestors {
        match fs::symlink_metadata(anc) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("POLICY_TAMPER_DETECTED: lstat `{}` failed: {e}", anc.display())),
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing to stage rule under symlink/non-dir `{}`",
                    anc.display()
                ));
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

fn stage_rule_yaml_nofollow(rules_dir: &Path, full_path: &Path, rule_yaml: &str) -> Result<(), String> {
    verify_ancestors_nofollow(rules_dir)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(rules_dir)
        .map_err(|e| format!("failed creating {}: {e}", rules_dir.display()))?;

    let rules_meta = fs::symlink_metadata(rules_dir)
        .map_err(|e| format!("symlink_metadata failed on {}: {e}", rules_dir.display()))?;
    if !rules_meta.is_dir() || rules_meta.file_type().is_symlink() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing to stage rule under symlinked `{}`",
            rules_dir.display()
        ));
    }
    if let Ok(meta) = fs::symlink_metadata(full_path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: refusing symlink/non-regular target `{}`",
            full_path.display()
        ));
    }

    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut f = opts.open(full_path).map_err(|e| {
        format!(
            "POLICY_TAMPER_DETECTED: failed opening {} with O_NOFOLLOW: {e}",
            full_path.display()
        )
    })?;
    f.write_all(rule_yaml.as_bytes())
        .map_err(|e| format!("failed writing {}: {e}", full_path.display()))?;
    f.sync_all()
        .map_err(|e| format!("failed syncing {}: {e}", full_path.display()))?;
    Ok(())
}

/// Collect regular AST source files under `clean_dir` via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`
/// (capped at `256` files, `512 KiB` each) for `0`-false-positive corpus verification.
pub fn collect_clean_corpus_files_nofollow(clean_dir: &Path) -> Result<Vec<(String, String)>, String> {
    let meta = fs::symlink_metadata(clean_dir)
        .map_err(|e| format!("failed inspecting `--clean-dir` `{}`: {e}", clean_dir.display()))?;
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
    let entries =
        fs::read_dir(cur).map_err(|e| format!("failed reading `{}`: {e}", cur.display()))?;
    for entry_res in entries {
        if out.len() >= 256 {
            break;
        }
        let entry = entry_res.map_err(|e| format!("dir entry error: {e}"))?;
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
    let mut extra_reasons = Vec::new();
    check_agent_ids_distinct_ci(
        &draft.producer_agent_id,
        &suite.blind_tester_agent_id,
        &mut extra_reasons,
    );
    let distinct_ws: BTreeSet<String> = suite
        .must_catch
        .iter()
        .map(|s| normalize_snippet_whitespace(s))
        .filter(|s| !s.is_empty())
        .collect();
    if distinct_ws.len() < MIN_MUST_CATCH_VARIANTS {
        extra_reasons.push(format!(
            "must_catch must contain >= {MIN_MUST_CATCH_VARIANTS} non-whitespace-duplicate variants (got {})",
            distinct_ws.len()
        ));
    }
    if !extra_reasons.is_empty() {
        let mut rep = verify_blind_dual_agent_synthesis(draft, suite, clean_repo_files);
        for r in extra_reasons {
            if !rep.rejection_reasons.contains(&r) {
                rep.rejection_reasons.push(r);
            }
        }
        rep.accepted = false;
        return Ok(rep);
    }

    if no_stage {
        return Ok(verify_blind_dual_agent_synthesis(
            draft,
            suite,
            clean_repo_files,
        ));
    }

    if let Some(custom_out_dir) = out_dir_opt {
        if let Err((_, msg)) =
            crate::commands::common::validate_safe_cli_output_path(custom_out_dir, Some(workspace_root))
        {
            return Err(msg);
        }
        let mut report = verify_blind_dual_agent_synthesis(draft, suite, clean_repo_files);
        if !report.accepted {
            return Ok(report);
        }
        let slug = sanitize_rule_slug(&report.rule_id)?;
        let full_path = custom_out_dir.join(format!("{slug}.yml"));
        stage_rule_yaml_nofollow(custom_out_dir, &full_path, &draft.rule_yaml)?;
        report.staged_rule_path = Some(full_path.display().to_string());
        return Ok(report);
    }

    verify_and_stage_blind_synthesized_rule(workspace_root, draft, suite, clean_repo_files)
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
                "fn c(x: &str) { if true { raw_sql_exec(x); } }".to_string(),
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
                "fn c(x: &str) { if true { raw_sql_exec(x); } }".to_string(),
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

        let mut ws_dups = valid;
        ws_dups.must_catch = vec![
            "fn a() { raw_sql_exec(q); }".to_string(),
            "fn  a()  {   raw_sql_exec(q);  }".to_string(),
            "fn\ta()\n{\traw_sql_exec(q);\n}".to_string(),
        ];
        assert!(!validate_dual_agent_rule_bundle(&ws_dups).accepted);
    }
}
