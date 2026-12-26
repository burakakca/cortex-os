//! Blind Dual-Agent `ast-grep` Rule Synthesis Gate (`EXO-V33-03`, Mimari Plan §6.1).
//!
//! Guarantees structural AST shape diversity (`>= 3` distinct CST shapes), pattern-blindness
//! isolation between Producer and Blind Adversarial Tester agents, zero false positives on
//! `must_pass` and clean repository files (including fail-closed TSX variant verification for
//! `TypeScript` rules), and `O_NOFOLLOW` staging into `.cortex/rules/<slug>.yml`.

use crate::ast_synthesis::{
    compile_tsx_variant_from_doc_val, detect_ast_language_from_path, extract_string_list,
    rule_scope_applies_to_path,
};
use ast_grep_config::{GlobalRules, from_yaml_string};
use ast_grep_core::{Doc, Node};
use ast_grep_language::{Language, SupportLang};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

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

fn cst_has_syntax_error<D: Doc>(root: &Node<'_, D>) -> bool {
    root.dfs().any(|n| n.is_error() || n.kind() == "ERROR")
}

fn collapse_whitespace(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum BlindPatternCandidate {
    Literal(String),
    KindToken(String),
}

impl BlindPatternCandidate {
    fn as_str(&self) -> &str {
        match self {
            Self::Literal(s) | Self::KindToken(s) => s.as_str(),
        }
    }
}

fn contains_identifier_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    let mut offset = 0usize;
    while let Some(rel) = haystack[offset..].find(needle) {
        let start = offset + rel;
        let end = start + needle.len();
        let left_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        let right_ok = haystack[end..]
            .chars()
            .next()
            .is_none_or(|c| !c.is_alphanumeric() && c != '_');
        if left_ok && right_ok {
            return true;
        }
        offset = start + haystack[start..].chars().next().map_or(1, char::len_utf8);
    }
    false
}

fn push_blind_pattern_candidate(
    raw: &str,
    is_kind_token: bool,
    out: &mut BTreeSet<BlindPatternCandidate>,
) {
    let trimmed = raw.trim();
    if trimmed.len() < 4 {
        return;
    }
    if is_kind_token {
        if !trimmed.contains('_') {
            return;
        }
        out.insert(BlindPatternCandidate::KindToken(trimmed.to_string()));
    } else {
        out.insert(BlindPatternCandidate::Literal(trimmed.to_string()));
    }
}

fn collect_patterns_from_rule_value(
    val: &serde_yaml::Value,
    out: &mut BTreeSet<BlindPatternCandidate>,
) {
    match val {
        serde_yaml::Value::Mapping(map) => {
            for (k, v) in map {
                match k.as_str() {
                    Some("pattern") => match v {
                        serde_yaml::Value::String(s) => {
                            push_blind_pattern_candidate(s, false, out);
                        }
                        serde_yaml::Value::Mapping(pmap) => {
                            if let Some(ctx) = pmap
                                .get(serde_yaml::Value::String("context".to_string()))
                                .and_then(serde_yaml::Value::as_str)
                            {
                                push_blind_pattern_candidate(ctx, false, out);
                            }
                            if let Some(sel) = pmap
                                .get(serde_yaml::Value::String("selector".to_string()))
                                .and_then(serde_yaml::Value::as_str)
                            {
                                push_blind_pattern_candidate(sel, true, out);
                            }
                            for (pk, pv) in pmap {
                                if !matches!(pk.as_str(), Some("context" | "selector")) {
                                    collect_patterns_from_rule_value(pv, out);
                                }
                            }
                        }
                        _ => collect_patterns_from_rule_value(v, out),
                    },
                    Some("regex") => {
                        if let Some(s) = v.as_str() {
                            push_blind_pattern_candidate(s, false, out);
                        } else {
                            collect_patterns_from_rule_value(v, out);
                        }
                    }
                    Some("kind") => {
                        if let Some(s) = v.as_str() {
                            push_blind_pattern_candidate(s, true, out);
                        } else {
                            collect_patterns_from_rule_value(v, out);
                        }
                    }
                    _ => collect_patterns_from_rule_value(v, out),
                }
            }
        }
        serde_yaml::Value::Sequence(seq) => {
            for item in seq {
                collect_patterns_from_rule_value(item, out);
            }
        }
        _ => {}
    }
}

fn collect_patterns_from_rule_doc(
    doc_map: &serde_yaml::Mapping,
    out: &mut BTreeSet<BlindPatternCandidate>,
) {
    for section in ["rule", "constraints", "utils"] {
        if let Some(v) = doc_map.get(serde_yaml::Value::String(section.to_string())) {
            collect_patterns_from_rule_value(v, out);
        }
    }
}

/// Validate and normalize a synthesized rule ID into a safe lowercase filename slug.
pub fn sanitize_synthesized_rule_slug(rule_id: &str) -> Result<String, String> {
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

fn parse_non_null_yaml_docs(rule_yaml: &str) -> Vec<Result<serde_yaml::Value, serde_yaml::Error>> {
    serde_yaml::Deserializer::from_str(rule_yaml)
        .filter_map(
            |doc_res| match <serde_yaml::Value as Deserialize>::deserialize(doc_res) {
                Ok(serde_yaml::Value::Null) => None,
                other => Some(other),
            },
        )
        .collect()
}

fn extract_blind_pattern_candidates(
    parsed_docs: &[Result<serde_yaml::Value, serde_yaml::Error>],
) -> Vec<BlindPatternCandidate> {
    let mut out = BTreeSet::new();
    for doc_res in parsed_docs {
        let Ok(val) = doc_res else {
            continue;
        };
        if let Some(map) = val.as_mapping() {
            if let Some(seq) = map
                .get(serde_yaml::Value::String("rules".to_string()))
                .and_then(serde_yaml::Value::as_sequence)
            {
                for item in seq {
                    if let Some(sub) = item.as_mapping() {
                        collect_patterns_from_rule_doc(sub, &mut out);
                    }
                }
            } else {
                collect_patterns_from_rule_doc(map, &mut out);
            }
        }
    }
    out.into_iter().collect()
}

fn early_reject_report(
    pattern_blindness_verified: bool,
    suite: &BlindAdversarialTestSuite,
    repo_files_checked: usize,
    rejection_reasons: Vec<String>,
) -> BlindSynthesisGateReport {
    BlindSynthesisGateReport {
        accepted: false,
        rule_id: String::new(),
        language: String::new(),
        pattern_blindness_verified,
        total_must_catch: suite.must_catch.len(),
        must_catch_matched: 0,
        distinct_ast_shapes: 0,
        must_pass_total: suite.must_pass.len(),
        must_pass_false_positives: 0,
        repo_files_checked,
        repo_false_positives: 0,
        rejection_reasons,
        staged_rule_path: None,
    }
}

fn compile_sanitized_blind_draft_yaml(
    raw_yaml: &str,
    globals: &GlobalRules<SupportLang>,
) -> Result<(ast_grep_config::RuleConfig<SupportLang>, Option<serde_yaml::Value>), String> {
    let (sanitized_yaml, sanitized_docs) =
        crate::yaml_rule_severity::prepare_ast_grep_yaml_from_str(raw_yaml, "draft.rule_yaml")?;
    let mut cfgs = from_yaml_string::<SupportLang>(&sanitized_yaml, globals)
        .map_err(|e| format!("invalid draft ast-grep rule_yaml: {e}"))?;
    if cfgs.len() != 1 {
        return Err(format!(
            "draft rule_yaml must define exactly 1 ast-grep rule (found {})",
            cfgs.len()
        ));
    }
    Ok((cfgs.remove(0), sanitized_docs.into_iter().next()))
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
        reasons
            .push("both producer_agent_id and blind_tester_agent_id must be non-empty".to_string());
    } else if producer.eq_ignore_ascii_case(tester) {
        reasons.push(format!(
            "blind dual-agent separation violated: producer `{producer}` and tester `{tester}` match case-insensitively"
        ));
    }

    let parsed_docs = parse_non_null_yaml_docs(&draft.rule_yaml);
    let desc = draft.blind_rule_description.trim();
    let desc_collapsed = collapse_whitespace(desc);
    let mut pattern_blindness_verified = true;
    if desc.len() < 12 {
        pattern_blindness_verified = false;
        reasons.push(
            "blind_rule_description must be a meaningful natural-language specification (>= 12 chars)"
                .to_string(),
        );
    }
    if contains_ast_grep_metavar(desc) {
        pattern_blindness_verified = false;
        reasons.push(
            "blind boundary leak: blind_rule_description contains ast-grep `$METAVAR` / `$$$` syntax"
                .to_string(),
        );
    }
    for cand in extract_blind_pattern_candidates(&parsed_docs) {
        let leaked = match &cand {
            BlindPatternCandidate::KindToken(tok) => contains_identifier_token(desc, tok),
            BlindPatternCandidate::Literal(pat) => {
                let pat_collapsed = collapse_whitespace(pat);
                desc.contains(pat.as_str())
                    || (!pat_collapsed.is_empty() && desc_collapsed.contains(&pat_collapsed))
            }
        };
        if leaked {
            pattern_blindness_verified = false;
            reasons.push(format!(
                "blind boundary leak: blind_rule_description embeds producer's literal pattern `{}`",
                cand.as_str()
            ));
        }
    }
    if let Some(obs) = suite.observed_description.as_deref()
        && obs.trim() != desc
    {
        pattern_blindness_verified = false;
        reasons.push(
            "blind_tester observed_description does not match producer blind_rule_description"
                .to_string(),
        );
    }

    let globals = GlobalRules::<SupportLang>::default();
    let (cfg, sanitized_first_doc) =
        match compile_sanitized_blind_draft_yaml(&draft.rule_yaml, &globals) {
            Ok(res) => res,
            Err(msg) => {
                reasons.push(msg);
                return early_reject_report(
                    pattern_blindness_verified,
                    suite,
                    clean_repo_files.len(),
                    reasons,
                );
            }
        };
    let cfg = &cfg;
    let rule_id = cfg.id.clone();
    let language_str = format!("{:?}", cfg.language);
    if let Err(slug_err) = sanitize_synthesized_rule_slug(&rule_id) {
        reasons.push(slug_err);
    }

    let mut distinct_match_shapes = BTreeSet::new();
    let mut distinct_snippet_shapes = BTreeSet::new();
    let mut must_catch_matched = 0usize;
    for (idx, snippet) in suite.must_catch.iter().enumerate() {
        let trimmed = snippet.trim();
        if trimmed.is_empty() {
            reasons.push(format!("must_catch[{idx}] is empty"));
            continue;
        }
        let grep = cfg.language.ast_grep(trimmed);
        let root = grep.root();
        if cst_has_syntax_error(&root) {
            reasons.push(format!(
                "must_catch[{idx}] contains tree-sitter syntax ERROR/missing node"
            ));
            continue;
        }
        let mut snippet_shapes = BTreeSet::new();
        for m in root.find_all(&cfg.matcher) {
            let mut shape = String::with_capacity(128);
            write_structural_shape(&m, 0, &mut shape);
            if shape.is_empty() {
                shape.push_str(&m.kind());
            }
            distinct_match_shapes.insert(shape.clone());
            snippet_shapes.insert(shape);
        }
        if !snippet_shapes.is_empty() {
            must_catch_matched += 1;
            let joined = snippet_shapes.into_iter().collect::<Vec<_>>().join("|");
            distinct_snippet_shapes.insert(joined);
        } else {
            reasons.push(format!(
                "must_catch[{idx}] did not match draft rule `{rule_id}`"
            ));
        }
    }

    let distinct_ast_shapes = distinct_match_shapes
        .len()
        .min(distinct_snippet_shapes.len());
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
        let root = grep.root();
        if cst_has_syntax_error(&root) {
            reasons.push(format!(
                "must_pass[{idx}] contains tree-sitter syntax ERROR/missing node"
            ));
            continue;
        }
        let hits = root.find_all(&cfg.matcher).count();
        if hits > 0 {
            must_pass_false_positives += 1;
            reasons.push(format!(
                "must_pass[{idx}] triggered {hits} false-positive match(es)"
            ));
        }
    }

    let first_doc = parsed_docs.first();
    let (draft_files, draft_ignores) = match first_doc {
        Some(Ok(val)) => val.as_mapping().map_or_else(
            || (Vec::new(), Vec::new()),
            |map| {
                (
                    extract_string_list(map.get(serde_yaml::Value::String("files".to_string()))),
                    extract_string_list(map.get(serde_yaml::Value::String("ignores".to_string()))),
                )
            },
        ),
        _ => (Vec::new(), Vec::new()),
    };

    let tsx_draft_cfg = if cfg.language == SupportLang::TypeScript {
        match sanitized_first_doc.as_ref() {
            Some(v) => {
                match compile_tsx_variant_from_doc_val(v, &globals, &rule_id, "draft.rule_yaml") {
                    Ok(tsx_cfg) => Some(tsx_cfg),
                    Err(msg) => {
                        reasons.push(msg);
                        None
                    }
                }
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
        if !rule_scope_applies_to_path(cfg.language, &draft_files, &draft_ignores, path, file_lang)
        {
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

/// Stage `rule_yaml` into `<rules_dir>/<slug>.yml` with full ancestor `O_NOFOLLOW` verification
/// on `workspace_root`, `rules_dir`, and the final target path.
pub fn stage_synthesized_rule_yaml_nofollow(
    workspace_root: &Path,
    rules_dir: &Path,
    slug: &str,
    rule_yaml: &str,
) -> Result<PathBuf, String> {
    crate::fs_safe::verify_no_symlink_chain_full(workspace_root)?;
    crate::fs_safe::verify_no_symlink_chain_full(rules_dir)?;
    crate::fs_safe::create_dir_mode_nofollow(rules_dir, 0o755)
        .map_err(|e| format!("failed creating `{}`: {e}", rules_dir.display()))?;

    let full_path = rules_dir.join(format!("{slug}.yml"));
    crate::fs_safe::verify_no_symlink_chain_full(&full_path)?;
    crate::fs_safe::write_atomic_nofollow_mode(&full_path, rule_yaml.as_bytes(), 0o644, 0o755)
        .map_err(|e| {
            format!(
                "failed writing `{}` with O_NOFOLLOW: {e}",
                full_path.display()
            )
        })?;
    Ok(full_path)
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
    let rules_dir = workspace_root.join(".cortex").join("rules");
    stage_synthesized_rule_yaml_nofollow(workspace_root, &rules_dir, &slug, &draft.rule_yaml)?;

    report.staged_rule_path = Some(format!(".cortex/rules/{slug}.yml"));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    fn distinct_rust_suite(fn_name: &str) -> BlindAdversarialTestSuite {
        BlindAdversarialTestSuite {
            blind_tester_agent_id: "tester-beta".to_string(),
            observed_description: None,
            must_catch: vec![
                format!("fn a(q: &str) {{ {fn_name}(q); }}"),
                format!("fn b() {{ let _ = {fn_name}(\"SELECT 1\"); }}"),
                format!("fn c(v: String) {{ if true {{ {fn_name}(&v); }} }}"),
            ],
            must_pass: vec!["fn safe(q: &str) { bound_query(q); }".to_string()],
        }
    }

    #[test]
    fn df314_37_structural_yaml_extractor_catches_list_block_regex_kind_and_context_leaks() {
        // 1. List item `- pattern:` under `any:`
        let list_yaml = r#"id: ban-list-pattern
language: Rust
severity: error
message: Ban legacy sink
rule:
  any:
    - pattern: legacy_sink_exec()
    - pattern: alt_sink_exec($X)
"#;
        let list_draft = ProducerRuleDraft {
            producer_agent_id: "producer-a".to_string(),
            rule_yaml: list_yaml.to_string(),
            blind_rule_description: "Forbid calls matching legacy_sink_exec() across handlers."
                .to_string(),
        };
        let list_rep = verify_blind_dual_agent_synthesis(
            &list_draft,
            &distinct_rust_suite("alt_sink_exec"),
            &[],
        );
        assert!(!list_rep.accepted);
        assert!(!list_rep.pattern_blindness_verified);
        assert!(
            list_rep
                .rejection_reasons
                .iter()
                .any(|r| r.contains("blind boundary leak") && r.contains("legacy_sink_exec()")),
            "{:?}",
            list_rep.rejection_reasons
        );

        // 2. Multiline block scalar `pattern: |` caught via collapsed-whitespace comparison
        let block_yaml = r#"id: ban-block-pattern
language: Rust
severity: error
message: Ban block sequence
rule:
  pattern: |
    let tmp = unsafe_init();
    run_raw(tmp);
"#;
        let block_draft = ProducerRuleDraft {
            producer_agent_id: "producer-a".to_string(),
            rule_yaml: block_yaml.to_string(),
            blind_rule_description:
                "Reject code that executes let tmp = unsafe_init(); run_raw(tmp); directly."
                    .to_string(),
        };
        let block_rep =
            verify_blind_dual_agent_synthesis(&block_draft, &distinct_rust_suite("run_raw"), &[]);
        assert!(!block_rep.accepted);
        assert!(!block_rep.pattern_blindness_verified);

        // 3. `regex:` and `kind:` inside `constraints:` / `rule:`
        let regex_kind_yaml = r#"id: ban-regex-kind
language: Rust
severity: error
message: Ban secret prefix identifiers
rule:
  all:
    - kind: string_literal
    - regex: '^"secret_prefix_'
"#;
        let regex_draft = ProducerRuleDraft {
            producer_agent_id: "producer-a".to_string(),
            rule_yaml: regex_kind_yaml.to_string(),
            blind_rule_description: "Block literals matching ^\"secret_prefix_ in Rust modules."
                .to_string(),
        };
        let regex_rep =
            verify_blind_dual_agent_synthesis(&regex_draft, &distinct_rust_suite("x"), &[]);
        assert!(!regex_rep.pattern_blindness_verified);

        let kind_draft = ProducerRuleDraft {
            producer_agent_id: "producer-a".to_string(),
            rule_yaml: regex_kind_yaml.to_string(),
            blind_rule_description: "Reject hardcoded secret string_literal values in Rust."
                .to_string(),
        };
        let kind_rep =
            verify_blind_dual_agent_synthesis(&kind_draft, &distinct_rust_suite("x"), &[]);
        assert!(!kind_rep.pattern_blindness_verified);

        // 4. `pattern: { context, selector }` extracts both `context` and `selector`
        let ctx_yaml = r#"id: ban-go-ctx
language: Go
severity: error
message: Ban raw Go exec
rule:
  pattern:
    context: "func _() { rawGoExec() }"
    selector: "call_expression"
"#;
        let extracted: Vec<String> =
            extract_blind_pattern_candidates(&parse_non_null_yaml_docs(ctx_yaml))
                .into_iter()
                .map(|c| c.as_str().to_string())
                .collect();
        assert!(
            extracted.iter().any(|p| p == "func _() { rawGoExec() }"),
            "{extracted:?}"
        );
        assert!(
            extracted.iter().any(|p| p == "call_expression"),
            "{extracted:?}"
        );

        // 5. `constraints:` and `utils:` sections are also recursively traversed.
        let constr_utils_yaml = r#"id: ban-constr-utils
language: Rust
severity: error
message: Ban constrained raw SQL
utils:
  is-concat:
    pattern: $LHS + $RHS
rule:
  pattern: db_exec($SQL)
constraints:
  SQL:
    any:
      - pattern: format!($$$FMT)
      - kind: binary_expression
"#;
        let cu_extracted: Vec<String> =
            extract_blind_pattern_candidates(&parse_non_null_yaml_docs(constr_utils_yaml))
                .into_iter()
                .map(|c| c.as_str().to_string())
                .collect();
        assert!(
            cu_extracted.iter().any(|p| p == "$LHS + $RHS"),
            "{cu_extracted:?}"
        );
        assert!(
            cu_extracted.iter().any(|p| p == "format!($$$FMT)"),
            "{cu_extracted:?}"
        );
        assert!(
            cu_extracted.iter().any(|p| p == "binary_expression"),
            "{cu_extracted:?}"
        );

        // 6. Single-word tree-sitter `kind:` tokens (`string`/`match`/`return`) do NOT falsely reject
        //    natural-language prose, while underscore kinds (`string_literal`) require identifier boundaries.
        let single_word_kind_yaml = r#"id: ban-single-kind-fp
language: Rust
severity: error
message: Disallow match expressions in macros
rule:
  all:
    - kind: string
    - kind: match
    - kind: return
"#;
        let single_kind_extracted =
            extract_blind_pattern_candidates(&parse_non_null_yaml_docs(single_word_kind_yaml));
        assert!(
            single_kind_extracted.is_empty(),
            "single-word kind tokens must not trigger prose FPs: {single_kind_extracted:?}"
        );

        let kind_subword_draft = ProducerRuleDraft {
            producer_agent_id: "producer-a".to_string(),
            rule_yaml: regex_kind_yaml.to_string(),
            blind_rule_description:
                "Reject calls passing my_string_literal_helper values into query builders."
                    .to_string(),
        };
        let kind_subword_rep =
            verify_blind_dual_agent_synthesis(&kind_subword_draft, &distinct_rust_suite("x"), &[]);
        assert!(
            kind_subword_rep.pattern_blindness_verified,
            "underscore kind token must match identifier boundaries only: {:?}",
            kind_subword_rep.rejection_reasons
        );
    }

    #[test]
    fn df314_37_rejects_wrapper_only_diversity_error_nodes_and_ci_same_agent() {
        let yaml = r#"id: ban-raw-exec-df37
language: Rust
severity: error
message: Direct raw_exec is forbidden.
rule:
  pattern: raw_exec($SQL)
"#;
        let draft = ProducerRuleDraft {
            producer_agent_id: "Producer-Alpha".to_string(),
            rule_yaml: yaml.to_string(),
            blind_rule_description:
                "Forbid direct raw database execution helper invocations in Rust handlers."
                    .to_string(),
        };

        // 1. 3 distinct wrapper functions around 1 identical matched call shape -> collapses to 1 shape!
        let wrapper_only = BlindAdversarialTestSuite {
            blind_tester_agent_id: "tester-beta".to_string(),
            observed_description: Some(draft.blind_rule_description.clone()),
            must_catch: vec![
                "fn a(q: &str) { raw_exec(q); }".to_string(),
                "fn b(x: bool, p: &str) { if x { let _ = raw_exec(p); } }".to_string(),
                "fn c(opt: Option<&str>) { match opt { Some(v) => { raw_exec(v); } None => {} } }"
                    .to_string(),
            ],
            must_pass: vec!["fn safe(q: &str) { bound_exec(q); }".to_string()],
        };
        let r_wrap = verify_blind_dual_agent_synthesis(&draft, &wrapper_only, &[]);
        assert!(!r_wrap.accepted, "wrapper-only tweaks must fail diversity");
        assert_eq!(r_wrap.distinct_ast_shapes, 1);

        // 1b. Stuffing 3 shapes into 1 snippet while repeating 1 shape in the other 2 snippets MUST fail!
        let stuffed_one_snippet = BlindAdversarialTestSuite {
            blind_tester_agent_id: "tester-beta".to_string(),
            observed_description: Some(draft.blind_rule_description.clone()),
            must_catch: vec![
                "fn a(q: &str, v: String) { raw_exec(q); raw_exec(\"SELECT 1\"); raw_exec(&v); }"
                    .to_string(),
                "fn b(p: &str) { raw_exec(p); }".to_string(),
                "fn c(r: &str) { if true { raw_exec(r); } }".to_string(),
            ],
            must_pass: vec!["fn safe(q: &str) { bound_exec(q); }".to_string()],
        };
        let r_stuff = verify_blind_dual_agent_synthesis(&draft, &stuffed_one_snippet, &[]);
        assert!(
            !r_stuff.accepted,
            "stuffing all shapes in one snippet must fail diversity"
        );
        assert_eq!(r_stuff.distinct_ast_shapes, 2);

        // 2. Tree-sitter syntax ERROR in `must_catch` or `must_pass` -> rejected!
        let mut bad_catch = distinct_rust_suite("raw_exec");
        bad_catch.must_catch[1] = "fn broken( {{{ raw_exec(\"SELECT 1\");".to_string();
        let r_err_catch = verify_blind_dual_agent_synthesis(&draft, &bad_catch, &[]);
        assert!(!r_err_catch.accepted);
        assert!(
            r_err_catch
                .rejection_reasons
                .iter()
                .any(|r| r.contains("ERROR/missing")),
            "{:?}",
            r_err_catch.rejection_reasons
        );

        let mut bad_pass = distinct_rust_suite("raw_exec");
        bad_pass.must_pass = vec!["fn broken_clean( {{{ raw_exec(q)".to_string()];
        let r_err_pass = verify_blind_dual_agent_synthesis(&draft, &bad_pass, &[]);
        assert!(!r_err_pass.accepted);
        assert!(
            r_err_pass
                .rejection_reasons
                .iter()
                .any(|r| r.contains("must_pass[0]") && r.contains("ERROR/missing")),
            "{:?}",
            r_err_pass.rejection_reasons
        );

        // 3. ASCII case-insensitive producer/tester collision -> rejected!
        let mut ci_suite = distinct_rust_suite("raw_exec");
        ci_suite.blind_tester_agent_id = "producer-alpha".to_string();
        let r_ci = verify_blind_dual_agent_synthesis(&draft, &ci_suite, &[]);
        assert!(!r_ci.accepted);
        assert!(
            r_ci.rejection_reasons
                .iter()
                .any(|r| r.contains("match case-insensitively")),
            "{:?}",
            r_ci.rejection_reasons
        );
    }

    #[test]
    fn df314_37_honors_files_ignores_globs_and_full_ancestor_nofollow_staging() {
        let scoped_yaml = r#"id: ban-scoped-exec
language: Rust
severity: error
message: Disallow scoped_exec in src/handlers
files:
  - "src/handlers/**/*.rs"
ignores:
  - "src/handlers/legacy/**"
rule:
  pattern: scoped_exec($ARG)
"#;
        let draft = ProducerRuleDraft {
            producer_agent_id: "producer-a".to_string(),
            rule_yaml: scoped_yaml.to_string(),
            blind_rule_description:
                "Forbid calls to the legacy database helper inside request handlers.".to_string(),
        };
        let suite = distinct_rust_suite("scoped_exec");

        // Outside `files:` and inside `ignores:` must NOT trigger false positives.
        let skipped_files = vec![
            (
                "src/other/util.rs".to_string(),
                "fn util(x: &str) { scoped_exec(x); }".to_string(),
            ),
            (
                "src/handlers/legacy/old.rs".to_string(),
                "fn old(x: &str) { scoped_exec(x); }".to_string(),
            ),
            (
                "src/handlers/clean.rs".to_string(),
                "fn clean(x: &str) { bound_exec(x); }".to_string(),
            ),
        ];
        let r_ok = verify_blind_dual_agent_synthesis(&draft, &suite, &skipped_files);
        assert!(r_ok.accepted, "reasons: {:?}", r_ok.rejection_reasons);
        assert_eq!(r_ok.repo_files_checked, 1);
        assert_eq!(r_ok.repo_false_positives, 0);

        // Matching file inside `files:` and NOT ignored triggers a real FP rejection.
        let matching_fp = vec![(
            "src/handlers/active.rs".to_string(),
            "fn active(x: &str) { scoped_exec(x); }".to_string(),
        )];
        let r_fp = verify_blind_dual_agent_synthesis(&draft, &suite, &matching_fp);
        assert!(!r_fp.accepted);
        assert_eq!(r_fp.repo_files_checked, 1);
        assert_eq!(r_fp.repo_false_positives, 1);

        // Full ancestor O_NOFOLLOW rejects staging through a symlinked workspace ancestor.
        let base = std::env::temp_dir().join(format!("cx-df37-anc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_ws = base.join("real_ws");
        fs::create_dir_all(&real_ws).unwrap();
        let sym_ws = base.join("sym_ws");
        symlink(&real_ws, &sym_ws).unwrap();

        let err = verify_and_stage_blind_synthesized_rule(&sym_ws, &draft, &suite, &skipped_files)
            .expect_err("symlinked workspace ancestor must fail closed");
        assert!(err.contains("POLICY_TAMPER_DETECTED"), "got: {err}");

        let _ = fs::remove_dir_all(&base);
    }
}
