//! Dual-agent in-process `ast-grep-core` rule synthesis gate (`§6.1`, `AC-04.1`).
//!
//! Enforces strict separation between the rule generator agent and the blind adversarial
//! test agent:
//! 1. `generator_agent_id` and `blind_tester_agent_id` must be non-empty and distinct.
//! 2. `must_catch` must contain at least `3` distinct non-empty AST syntax variants, and
//!    every variant must match (`100%` recall).
//! 3. `must_pass` must contain at least `1` non-empty repository snippet, and every snippet
//!    must produce `0` matches (`100%` precision / `0` false positives).
//! 4. Validated candidate rules are staged into `.cortex/rules/<id>.yml` via `O_NOFOLLOW`.

#![forbid(unsafe_code)]

use ast_grep_config::{from_yaml_string, GlobalRules};
use ast_grep_language::{Language, SupportLang};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const MIN_MUST_CATCH_VARIANTS: usize = 3;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DualAgentRuleBundle {
    pub generator_agent_id: String,
    pub blind_tester_agent_id: String,
    pub rule_yaml: String,
    pub must_catch: Vec<String>,
    pub must_pass: Vec<String>,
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

fn collapse_whitespace_fingerprint(code: &str) -> String {
    code.split_whitespace().collect::<Vec<_>>().join(" ")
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

/// Validate a dual-agent `ast-grep` rule bundle strictly in-process (`0` subprocess calls).
pub fn validate_dual_agent_rule_bundle(bundle: &DualAgentRuleBundle) -> RuleSynthesisReport {
    let mut reasons = Vec::new();
    let gen_id = bundle.generator_agent_id.trim();
    let tester_id = bundle.blind_tester_agent_id.trim();

    if gen_id.is_empty() || tester_id.is_empty() {
        reasons.push("both generator_agent_id and blind_tester_agent_id must be non-empty".to_string());
    } else if gen_id == tester_id {
        reasons.push(format!(
            "dual-agent separation violated: generator and blind tester share id '{gen_id}'"
        ));
    }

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

    let mut distinct_catch_fps = BTreeSet::new();
    let mut must_catch_matched = 0usize;
    for (idx, snippet) in bundle.must_catch.iter().enumerate() {
        let clean = snippet.trim();
        if clean.is_empty() {
            reasons.push(format!("must_catch[{idx}] is empty"));
            continue;
        }
        distinct_catch_fps.insert(collapse_whitespace_fingerprint(clean));
        let grep = cfg.language.ast_grep(clean);
        let hit_count = grep.root().find_all(&cfg.matcher).count();
        if hit_count > 0 {
            must_catch_matched += 1;
        } else {
            reasons.push(format!("must_catch[{idx}] was NOT matched by candidate rule"));
        }
    }

    let distinct_must_catch_count = distinct_catch_fps.len();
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
/// and `must_pass` succeed, stage `.cortex/rules/<slug>.yml` inside `workspace_root` via `O_NOFOLLOW`.
pub fn validate_and_stage_rule_bundle(
    workspace_root: &Path,
    bundle: &DualAgentRuleBundle,
) -> Result<RuleSynthesisReport, String> {
    let mut report = validate_dual_agent_rule_bundle(bundle);
    if !report.accepted {
        return Ok(report);
    }

    let slug = sanitize_rule_slug(&report.rule_id)?;
    let rel_path = format!(".cortex/rules/{slug}.yml");
    let full_path: PathBuf = workspace_root.join(&rel_path);

    let cortex_dir = workspace_root.join(".cortex");
    if let Ok(meta) = fs::symlink_metadata(&cortex_dir) {
        if meta.file_type().is_symlink() {
            return Err("refusing to stage rule under symlinked .cortex directory".to_string());
        }
    }
    let rules_dir = cortex_dir.join("rules");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&rules_dir)
        .map_err(|e| format!("failed creating {}: {e}", rules_dir.display()))?;

    let rules_meta = fs::symlink_metadata(&rules_dir)
        .map_err(|e| format!("symlink_metadata failed on {}: {e}", rules_dir.display()))?;
    if !rules_meta.is_dir() || rules_meta.file_type().is_symlink() {
        return Err("refusing to stage rule under symlinked .cortex/rules directory".to_string());
    }

    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW);
    let mut f = opts
        .open(&full_path)
        .map_err(|e| format!("failed opening {} with O_NOFOLLOW: {e}", full_path.display()))?;
    f.write_all(bundle.rule_yaml.as_bytes())
        .map_err(|e| format!("failed writing {}: {e}", full_path.display()))?;
    f.sync_all()
        .map_err(|e| format!("failed syncing {}: {e}", full_path.display()))?;

    report.staged_rule_path = Some(rel_path);
    Ok(report)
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
            must_catch: vec![
                "fn a() { raw_sql_exec(q); }".to_string(),
                "fn b() { let _ = raw_sql_exec(\"SELECT 1\"); }".to_string(),
                "fn c(x: &str) { if true { raw_sql_exec(x); } }".to_string(),
            ],
            must_pass: vec!["fn safe() { prepared_query(q); }".to_string()],
        };
        assert!(!validate_dual_agent_rule_bundle(&same_agent).accepted);

        // 3. 3 distinct variants + clean must_pass -> accepted!
        let valid = DualAgentRuleBundle {
            generator_agent_id: "rule-gen-alpha".to_string(),
            blind_tester_agent_id: "blind-adv-beta".to_string(),
            rule_yaml: yaml.to_string(),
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
    }
}
