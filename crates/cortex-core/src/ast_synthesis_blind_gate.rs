//! Blind Dual-Agent `ast-grep` Rule Synthesis Gate (`EXO-V33-03`, Mimari Plan §6.1).
//!
//! Guarantees structural AST shape diversity (`>= 3` distinct CST shapes), pattern-blindness
//! isolation between Producer and Blind Adversarial Tester agents, zero false positives on
//! `must_pass` and clean repository files (including fail-closed TSX variant verification for
//! `TypeScript` rules), and `O_NOFOLLOW` staging into `.cortex/rules/<slug>.yml`.

use crate::ast_synthesis::{
    compile_tsx_variant_from_doc_val, detect_ast_language_from_path, rule_language_matches_file,
};
use ast_grep_config::{GlobalRules, from_yaml_string};
use ast_grep_core::{Doc, Node};
use ast_grep_language::{Language, SupportLang};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

/// Minimum number of structurally distinct AST variants required in `must_catch` (`§6.1`).
pub const MIN_BLIND_MUST_CATCH_SHAPES: usize = 3;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerRuleDraft {
    pub producer_agent_id: String,
    pub rule_yaml: String,
    /// Natural-language rule description handed across the blind wall to the adversarial tester.
    /// Must NOT leak raw `ast-grep` `$METAVAR` / `$$$` syntax or the literal `pattern:` string.
    pub blind_rule_description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindAdversarialTestSuite {
    pub blind_tester_agent_id: String,
    /// Echoed description proving the tester generated variants solely from the blind specification.
    #[serde(default)]
    pub observed_description: Option<String>,
    pub must_catch: Vec<String>,
    pub must_pass: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindSynthesisGateReport {
    pub accepted: bool,
    pub rule_id: String,
    pub language: String,
    pub pattern_blindness_verified: bool,
    pub total_must_catch: usize,
    pub must_catch_matched: usize,
    pub distinct_ast_shapes: usize,
    pub must_pass_total: usize,
    pub must_pass_false_positives: usize,
    pub repo_files_checked: usize,
    pub repo_false_positives: usize,
    pub rejection_reasons: Vec<String>,
    pub staged_rule_path: Option<String>,
}

fn write_structural_shape<D: Doc>(node: &Node<'_, D>, depth: usize, out: &mut String) {
    if depth > 48 || !node.is_named() {
        return;
    }
    let kind = node.kind();
    out.push_str(&kind);
    let named_children: Vec<Node<'_, D>> = node.children().filter(|c| c.is_named()).collect();
    if !named_children.is_empty() {
        out.push('(');
        for (idx, child) in named_children.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            write_structural_shape(child, depth + 1, out);
        }
        out.push(')');
    }
}

/// Compute a canonical CST structural shape fingerprint for `code`, abstracting away identifier
/// names and literal constants so trivial literal tweaks (`raw_sql("1")` vs `raw_sql("2")`)
/// collapse to a single shape while genuinely distinct AST constructs produce distinct shapes.
pub fn compute_ast_structural_shape_fingerprint(lang: SupportLang, code: &str) -> String {
    let grep = lang.ast_grep(code);
    let root = grep.root();
    let mut shape = String::with_capacity(256);
    write_structural_shape(&root, 0, &mut shape);
    shape
}

fn sanitize_synthesized_rule_slug(rule_id: &str) -> Result<String, String> {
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
                "rule id `{trimmed}` contains disallowed character `{ch}`"
            ));
        }
    }
    Ok(slug)
}

fn contains_ast_grep_metavar(desc: &str) -> bool {
    if desc.contains("$$$") {
        return true;
    }
    let bytes = desc.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'$' && bytes[i + 1].is_ascii_uppercase() {
            return true;
        }
    }
    false
}

fn extract_raw_patterns_from_yaml(rule_yaml: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in rule_yaml.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pattern:") {
            let unq = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if unq.len() >= 4 {
                out.push(unq.to_string());
            }
        }
    }
    out
}

/// Verify a Blind Dual-Agent `ast-grep` synthesis submission strictly in-process (`EXO-V33-03`):
/// 1. Distinct non-empty `producer_agent_id` and `blind_tester_agent_id`.
/// 2. Pattern-blind `blind_rule_description` (no `$METAVAR` / `$$$` or raw `pattern:` leakage).
/// 3. `100%` of `must_catch` snippets match AND yield `>= 3` distinct CST structural shapes.
/// 4. `0` false positives across `must_pass` (`>= 1` snippet) AND `clean_repo_files`.
pub fn verify_blind_dual_agent_synthesis(
    draft: &ProducerRuleDraft,
    suite: &BlindAdversarialTestSuite,
    clean_repo_files: &[(String, String)],
) -> BlindSynthesisGateReport {
    let mut reasons = Vec::new();

    let producer = draft.producer_agent_id.trim();
    let tester = suite.blind_tester_agent_id.trim();
    if producer.is_empty() || tester.is_empty() {
        reasons.push("both producer_agent_id and blind_tester_agent_id must be non-empty".to_string());
    } else if producer == tester {
        reasons.push(format!(
            "blind dual-agent separation violated: producer and tester share id `{producer}`"
        ));
    }

    let desc = draft.blind_rule_description.trim();
    let mut pattern_blindness_verified = true;
    if desc.len() < 12 {
        pattern_blindness_verified = false;
        reasons.push("blind_rule_description must be a meaningful natural-language specification (>= 12 chars)".to_string());
    }
    if contains_ast_grep_metavar(desc) {
        pattern_blindness_verified = false;
        reasons.push("blind boundary leak: blind_rule_description contains ast-grep `$METAVAR` / `$$$` syntax".to_string());
    }
    for pat in extract_raw_patterns_from_yaml(&draft.rule_yaml) {
        if desc.contains(&pat) {
            pattern_blindness_verified = false;
            reasons.push(format!(
                "blind boundary leak: blind_rule_description embeds producer's literal pattern `{pat}`"
            ));
        }
    }
    if let Some(obs) = suite.observed_description.as_deref()
        && obs.trim() != desc
    {
        pattern_blindness_verified = false;
        reasons.push("blind_tester observed_description does not match producer blind_rule_description".to_string());
    }

    let globals = GlobalRules::<SupportLang>::default();
    let cfgs = match from_yaml_string::<SupportLang>(&draft.rule_yaml, &globals) {
        Ok(c) if c.len() == 1 => c,
        Ok(c) => {
            reasons.push(format!(
                "draft rule_yaml must define exactly 1 ast-grep rule (found {})",
                c.len()
            ));
            return BlindSynthesisGateReport {
                accepted: false,
                rule_id: String::new(),
                language: String::new(),
                pattern_blindness_verified,
                total_must_catch: suite.must_catch.len(),
                must_catch_matched: 0,
                distinct_ast_shapes: 0,
                must_pass_total: suite.must_pass.len(),
                must_pass_false_positives: 0,
                repo_files_checked: clean_repo_files.len(),
                repo_false_positives: 0,
                rejection_reasons: reasons,
                staged_rule_path: None,
            };
        }
        Err(e) => {
            reasons.push(format!("invalid draft ast-grep rule_yaml: {e}"));
            return BlindSynthesisGateReport {
                accepted: false,
                rule_id: String::new(),
                language: String::new(),
                pattern_blindness_verified,
                total_must_catch: suite.must_catch.len(),
                must_catch_matched: 0,
                distinct_ast_shapes: 0,
                must_pass_total: suite.must_pass.len(),
                must_pass_false_positives: 0,
                repo_files_checked: clean_repo_files.len(),
                repo_false_positives: 0,
                rejection_reasons: reasons,
                staged_rule_path: None,
            };
        }
    };

    let cfg = &cfgs[0];
    let rule_id = cfg.id.clone();
    let language_str = format!("{:?}", cfg.language);
    if let Err(slug_err) = sanitize_synthesized_rule_slug(&rule_id) {
        reasons.push(slug_err);
    }

    let mut distinct_shapes = BTreeSet::new();
    let mut must_catch_matched = 0usize;
    for (idx, snippet) in suite.must_catch.iter().enumerate() {
        let trimmed = snippet.trim();
        if trimmed.is_empty() {
            reasons.push(format!("must_catch[{idx}] is empty"));
            continue;
        }
        let shape_fp = compute_ast_structural_shape_fingerprint(cfg.language, trimmed);
        distinct_shapes.insert(shape_fp);

        let grep = cfg.language.ast_grep(trimmed);
        let hits = grep.root().find_all(&cfg.matcher).count();
        if hits > 0 {
            must_catch_matched += 1;
        } else {
            reasons.push(format!("must_catch[{idx}] did not match draft rule `{rule_id}`"));
        }
    }

    let distinct_ast_shapes = distinct_shapes.len();
    if suite.must_catch.len() < MIN_BLIND_MUST_CATCH_SHAPES {
        reasons.push(format!(
            "must_catch must contain >= {MIN_BLIND_MUST_CATCH_SHAPES} variants (got {})",
            suite.must_catch.len()
        ));
    }
    if distinct_ast_shapes < MIN_BLIND_MUST_CATCH_SHAPES {
        reasons.push(format!(
            "must_catch requires >= {MIN_BLIND_MUST_CATCH_SHAPES} structurally distinct AST shapes (got {distinct_ast_shapes})"
        ));
    }

    if suite.must_pass.is_empty() {
        reasons.push("must_pass must contain >= 1 clean snippet".to_string());
    }

    let mut must_pass_false_positives = 0usize;
    for (idx, clean_snippet) in suite.must_pass.iter().enumerate() {
        let trimmed = clean_snippet.trim();
        if trimmed.is_empty() {
            reasons.push(format!("must_pass[{idx}] is empty"));
            continue;
        }
        let grep = cfg.language.ast_grep(trimmed);
        let hits = grep.root().find_all(&cfg.matcher).count();
        if hits > 0 {
            must_pass_false_positives += 1;
            reasons.push(format!(
                "must_pass[{idx}] triggered {hits} false-positive match(es)"
            ));
        }
    }

    let tsx_draft_cfg = if cfg.language == SupportLang::TypeScript {
        let first_doc = serde_yaml::Deserializer::from_str(&draft.rule_yaml).find_map(|doc_res| {
            match serde::Deserialize::deserialize(doc_res) {
                Ok(serde_yaml::Value::Null) => None,
                other => Some(other),
            }
        });
        match first_doc {
            Some(Ok(v)) => match compile_tsx_variant_from_doc_val(&v, &globals, &rule_id, "draft.rule_yaml") {
                Ok(tsx_cfg) => Some(tsx_cfg),
                Err(msg) => {
                    reasons.push(msg);
                    None
                }
            },
            Some(Err(e)) => {
                reasons.push(format!(
                    "failed compiling TSX variant for TypeScript rule '{rule_id}' in 'draft.rule_yaml': {e}"
                ));
                None
            }
            None => {
                reasons.push(format!(
                    "failed compiling TSX variant for TypeScript rule '{rule_id}' in 'draft.rule_yaml': empty YAML document"
                ));
                None
            }
        }
    } else {
        None
    };

    let mut repo_files_checked = 0usize;
    let mut repo_false_positives = 0usize;
    for (path, content) in clean_repo_files {
        let Some(file_lang) = detect_ast_language_from_path(path) else {
            continue;
        };
        if !rule_language_matches_file(cfg.language, file_lang, path) {
            continue;
        }
        repo_files_checked += 1;
        let hits = if cfg.language == SupportLang::TypeScript && file_lang == SupportLang::Tsx {
            let Some(tsx_cfg) = tsx_draft_cfg.as_ref() else {
                continue;
            };
            let grep = SupportLang::Tsx.ast_grep(content);
            grep.root().find_all(&tsx_cfg.matcher).count()
        } else {
            let grep = cfg.language.ast_grep(content);
            grep.root().find_all(&cfg.matcher).count()
        };
        if hits > 0 {
            repo_false_positives += 1;
            reasons.push(format!(
                "clean repo file `{path}` triggered {hits} false-positive match(es)"
            ));
        }
    }

    let accepted = reasons.is_empty()
        && pattern_blindness_verified
        && suite.must_catch.len() >= MIN_BLIND_MUST_CATCH_SHAPES
        && must_catch_matched == suite.must_catch.len()
        && distinct_ast_shapes >= MIN_BLIND_MUST_CATCH_SHAPES
        && !suite.must_pass.is_empty()
        && must_pass_false_positives == 0
        && repo_false_positives == 0;

    BlindSynthesisGateReport {
        accepted,
        rule_id,
        language: language_str,
        pattern_blindness_verified,
        total_must_catch: suite.must_catch.len(),
        must_catch_matched,
        distinct_ast_shapes,
        must_pass_total: suite.must_pass.len(),
        must_pass_false_positives,
        repo_files_checked,
        repo_false_positives,
        rejection_reasons: reasons,
        staged_rule_path: None,
    }
}

/// Run [`verify_blind_dual_agent_synthesis`] and, ONLY if `report.accepted == true`, stage the
/// rule into `<workspace_root>/.cortex/rules/<slug>.yml` via `O_NOFOLLOW`.
pub fn verify_and_stage_blind_synthesized_rule(
    workspace_root: &Path,
    draft: &ProducerRuleDraft,
    suite: &BlindAdversarialTestSuite,
    clean_repo_files: &[(String, String)],
) -> Result<BlindSynthesisGateReport, String> {
    let mut report = verify_blind_dual_agent_synthesis(draft, suite, clean_repo_files);
    if !report.accepted {
        return Ok(report);
    }

    let slug = sanitize_synthesized_rule_slug(&report.rule_id)?;
    let cortex_dir = workspace_root.join(".cortex");
    if let Ok(meta) = fs::symlink_metadata(&cortex_dir)
        && meta.file_type().is_symlink()
    {
        return Err("refusing to stage rule under symlinked .cortex directory".to_string());
    }
    let rules_dir = cortex_dir.join("rules");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&rules_dir)
        .map_err(|e| format!("failed creating `{}`: {e}", rules_dir.display()))?;

    let rules_meta = fs::symlink_metadata(&rules_dir)
        .map_err(|e| format!("symlink_metadata failed on `{}`: {e}", rules_dir.display()))?;
    if rules_meta.file_type().is_symlink() || !rules_meta.is_dir() {
        return Err("refusing to stage rule under symlinked .cortex/rules directory".to_string());
    }

    let rel_path = format!(".cortex/rules/{slug}.yml");
    let full_path = workspace_root.join(&rel_path);
    crate::fs_safe::write_atomic_nofollow_mode(&full_path, draft.rule_yaml.as_bytes(), 0o644, 0o755)
        .map_err(|e| format!("failed writing `{}` with O_NOFOLLOW: {e}", full_path.display()))?;

    report.staged_rule_path = Some(rel_path);
    Ok(report)
}
