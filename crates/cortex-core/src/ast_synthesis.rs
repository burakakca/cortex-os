//! In-Process `ast-grep-core` Scanner (`--no-ignore` semantics) & Blind Dual-Agent Rule Synthesis
//! Verifier (`EXO-V33-03`, `AC-05.1`, Mimari Plan §6.1 & §6.3).
//!
//! Guarantees:
//! 1. **Zero Subprocess / `--no-ignore` Enforcement:** Evaluates `ast-grep-config` / `ast-grep-core`
//!    matchers directly in-process across `TypeScript`, `Tsx`, `JavaScript`, `Rust`, `Python`, and
//!    `Go`. Inline suppression directive comments are never honored.
//! 2. **Blind Dual-Agent Separation & Structural AST Shape Diversity:** Producer agent supplies a
//!    draft `ast-grep` YAML rule and a pattern-blind natural-language specification; a distinct
//!    Blind Adversarial Tester supplies `>= 3` structurally distinct AST variants (`must_catch`)
//!    plus clean `must_pass` snippets. Promotion succeeds ONLY when `100%` of `must_catch` match
//!    across `>= 3` distinct CST structural fingerprints AND `0` `must_pass` / clean repo files match.

use crate::critic::glob_matches_path;
use ast_grep_config::{GlobalRules, RuleConfig, Severity, from_yaml_string};
use ast_grep_core::{Doc, Node};
use ast_grep_language::{Language, SupportLang};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub use crate::ast_synthesis_blind_gate::{
    BlindAdversarialTestSuite, BlindSynthesisGateReport, MIN_BLIND_MUST_CATCH_SHAPES,
    ProducerRuleDraft, compute_ast_structural_shape_fingerprint, sanitize_synthesized_rule_slug,
    stage_synthesized_rule_yaml_nofollow, verify_and_stage_blind_synthesized_rule,
    verify_blind_dual_agent_synthesis,
};
pub use crate::yaml_rule_severity::{
    INVALID_YAML_RULE_SEVERITY, collect_yaml_rule_mappings, effective_yaml_rule_severity,
    extract_yaml_rule_severities_from_str, is_scip_path_assertion_mapping,
};

/// Upper bound (`256 KiB`) per `.cortex/rules/*.yml` policy file.
pub const MAX_POLICY_RULE_YAML_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstRuleViolation {
    pub rule_id: String,
    pub severity: String,
    pub message: String,
    pub file_path: String,
    /// 1-based line number (SARIF `2.1.0` compliant).
    pub start_line: usize,
    /// 1-based column number (SARIF `2.1.0` compliant).
    pub start_col: usize,
    /// 1-based end line number.
    pub end_line: usize,
    /// 1-based end column number.
    pub end_col: usize,
    pub matched_snippet: String,
    pub enclosing_function: Option<String>,
}

pub struct CompiledAstPolicyRule {
    pub id: String,
    pub language: SupportLang,
    pub severity: String,
    pub message: String,
    pub files: Vec<String>,
    pub ignores: Vec<String>,
    pub config: RuleConfig<SupportLang>,
    /// Pre-compiled `SupportLang::Tsx` matcher for `TypeScript` rules so `.tsx` files
    /// are parsed with the TSX grammar and matched with TSX node kind IDs (`H16`).
    tsx_config: Option<RuleConfig<SupportLang>>,
}

impl std::fmt::Debug for CompiledAstPolicyRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompiledAstPolicyRule")
            .field("id", &self.id)
            .field("language", &self.language)
            .field("severity", &self.severity)
            .field("files", &self.files)
            .finish()
    }
}

/// Detect [`SupportLang`] from a relative or absolute file path extension.
pub fn detect_ast_language_from_path(file_path: &str) -> Option<SupportLang> {
    let ext = Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())?
        .to_ascii_lowercase();
    match ext.as_str() {
        "ts" | "mts" | "cts" => Some(SupportLang::TypeScript),
        "tsx" => Some(SupportLang::Tsx),
        "js" | "mjs" | "cjs" | "jsx" => Some(SupportLang::JavaScript),
        "rs" => Some(SupportLang::Rust),
        "py" | "pyi" => Some(SupportLang::Python),
        "go" => Some(SupportLang::Go),
        _ => None,
    }
}

/// Parse a language name (`"TypeScript"`, `"Tsx"`, `"JavaScript"`, `"Rust"`, `"Python"`, `"Go"`)
/// into [`SupportLang`].
pub fn parse_support_lang_name(name: &str) -> Option<SupportLang> {
    match name.trim().to_ascii_lowercase().as_str() {
        "typescript" | "ts" => Some(SupportLang::TypeScript),
        "tsx" | "jsx" => Some(SupportLang::Tsx),
        "javascript" | "js" => Some(SupportLang::JavaScript),
        "rust" | "rs" => Some(SupportLang::Rust),
        "python" | "py" => Some(SupportLang::Python),
        "go" | "golang" => Some(SupportLang::Go),
        _ => None,
    }
}

fn severity_to_str(sev: &Severity) -> &'static str {
    match sev {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
        Severity::Hint => "note",
        Severity::Off => "none",
    }
}

pub(crate) fn extract_string_list(val: Option<&serde_yaml::Value>) -> Vec<String> {
    let Some(v) = val else {
        return Vec::new();
    };
    match v {
        serde_yaml::Value::Sequence(seq) => seq
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
        serde_yaml::Value::String(s) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn compile_single_rule_value(
    doc_val: &serde_yaml::Value,
    source_hint: &str,
) -> Result<Option<CompiledAstPolicyRule>, String> {
    let Some(map) = doc_val.as_mapping() else {
        return Ok(None);
    };

    // Skip Tier-2 `scip_path_assertion` YAML files cleanly when loading Tier-1 AST rules.
    if is_scip_path_assertion_mapping(map) {
        return Ok(None);
    }

    // Must contain `rule` and `language` to be an `ast-grep` rule definition.
    if !map.contains_key(serde_yaml::Value::String("rule".to_string())) {
        return Err(format!(
            "policy YAML `{source_hint}` is neither `scip_path_assertion` nor an `ast-grep` rule (missing `rule:`)"
        ));
    }

    if effective_yaml_rule_severity(map) == INVALID_YAML_RULE_SEVERITY {
        return Err(format!(
            "invalid `severity` in policy YAML `{source_hint}` (must be a non-empty string or omitted/null)"
        ));
    }

    let files = extract_string_list(map.get(serde_yaml::Value::String("files".to_string())));
    let ignores = extract_string_list(map.get(serde_yaml::Value::String("ignores".to_string())));

    // Strip explicit `severity: null` so `ast-grep-config` resolves omitted/null identically to `"hint"`.
    let cleaned_doc;
    let effective_doc = if matches!(
        map.get(serde_yaml::Value::String("severity".to_string())),
        Some(serde_yaml::Value::Null)
    ) {
        let mut cloned = map.clone();
        cloned.remove(serde_yaml::Value::String("severity".to_string()));
        cleaned_doc = serde_yaml::Value::Mapping(cloned);
        &cleaned_doc
    } else {
        doc_val
    };

    let normalized_yaml = serde_yaml::to_string(effective_doc)
        .map_err(|e| format!("failed re-serializing rule `{source_hint}`: {e}"))?;
    let globals = GlobalRules::<SupportLang>::default();
    let mut cfgs = from_yaml_string::<SupportLang>(&normalized_yaml, &globals)
        .map_err(|e| format!("invalid ast-grep rule in `{source_hint}`: {e}"))?;
    if cfgs.is_empty() {
        return Ok(None);
    }
    let cfg = cfgs.remove(0);
    let sev = severity_to_str(&cfg.severity).to_string();
    if sev == "none" {
        return Ok(None);
    }
    let msg = if cfg.message.trim().is_empty() {
        format!("AST policy violation on rule `{}`", cfg.id)
    } else {
        cfg.message.clone()
    };

    let tsx_config = if cfg.language == SupportLang::TypeScript {
        Some(compile_tsx_variant_from_doc_val(
            effective_doc,
            &globals,
            &cfg.id,
            source_hint,
        )?)
    } else {
        None
    };

    Ok(Some(CompiledAstPolicyRule {
        id: cfg.id.clone(),
        language: cfg.language,
        severity: sev,
        message: msg,
        files,
        ignores,
        config: cfg,
        tsx_config,
    }))
}

pub(crate) fn compile_tsx_variant_from_doc_val(
    doc_val: &serde_yaml::Value,
    globals: &GlobalRules<SupportLang>,
    id: &str,
    source_hint: &str,
) -> Result<RuleConfig<SupportLang>, String> {
    let mut tsx_doc = doc_val.clone();
    let tsx_map = tsx_doc.as_mapping_mut().ok_or_else(|| {
        format!("failed compiling TSX variant for TypeScript rule '{id}' in '{source_hint}': rule YAML is not a mapping")
    })?;
    tsx_map.insert(
        serde_yaml::Value::String("language".to_string()),
        serde_yaml::Value::String("Tsx".to_string()),
    );
    let tsx_yaml = serde_yaml::to_string(&tsx_doc).map_err(|e| {
        format!("failed compiling TSX variant for TypeScript rule '{id}' in '{source_hint}': {e}")
    })?;
    let mut cfgs = from_yaml_string::<SupportLang>(&tsx_yaml, globals).map_err(|e| {
        format!("failed compiling TSX variant for TypeScript rule '{id}' in '{source_hint}': {e}")
    })?;
    if cfgs.is_empty() {
        return Err(format!(
            "failed compiling TSX variant for TypeScript rule '{id}' in '{source_hint}': compiled to 0 rules"
        ));
    }
    Ok(cfgs.remove(0))
}

/// Compile one or more `ast-grep` YAML rules from text (supporting multi-doc `---` and `rules: [...]`
/// while cleanly skipping `type: "scip_path_assertion"` Tier-2 contracts).
pub fn load_ast_rules_from_yaml_str(
    raw_yaml: &str,
    source_hint: &str,
) -> Result<Vec<CompiledAstPolicyRule>, String> {
    if raw_yaml.len() > MAX_POLICY_RULE_YAML_BYTES {
        return Err(format!(
            "policy rule `{source_hint}` exceeds {} bytes limit",
            MAX_POLICY_RULE_YAML_BYTES
        ));
    }
    let mut compiled = Vec::new();
    for doc_res in serde_yaml::Deserializer::from_str(raw_yaml) {
        let val: serde_yaml::Value = serde::Deserialize::deserialize(doc_res)
            .map_err(|e| format!("YAML syntax error in `{source_hint}`: {e}"))?;
        if val.is_null() {
            continue;
        }
        if let Some(seq) = val
            .as_mapping()
            .and_then(|m| m.get(serde_yaml::Value::String("rules".to_string())))
            .and_then(|v| v.as_sequence())
        {
            for item in seq {
                if let Some(r) = compile_single_rule_value(item, source_hint)? {
                    compiled.push(r);
                }
            }
        } else if let Some(r) = compile_single_rule_value(&val, source_hint)? {
            compiled.push(r);
        }
    }
    Ok(compiled)
}

pub(crate) fn read_regular_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
    crate::fs_safe::read_to_string_nofollow(path, max_bytes)
}

pub const MAX_POLICY_DIR_DEPTH: usize = 8;

/// Hard upper bound on YAML policy files walked recursively from `.cortex/rules` (`L9`),
/// matching `cortex rules lint`'s `MAX_RULES_FILES_CAP`.
pub const MAX_RULES_FILES_CAP: usize = 512;

fn collect_policy_yaml_paths_recursive(
    cur_dir: &Path,
    depth: usize,
    yaml_paths: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let entries = fs::read_dir(cur_dir)
        .map_err(|e| format!("failed reading `{}`: {e}", cur_dir.display()))?;
    let mut children = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| format!("dir entry error: {e}"))?;
        children.push(entry.path());
    }
    children.sort();

    for p in children {
        let meta = fs::symlink_metadata(&p).map_err(|e| {
            format!("failed inspecting policy path `{}`: {e}", p.display())
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked policy rule `{}`",
                p.display()
            ));
        }
        if meta.is_dir() {
            if depth >= MAX_POLICY_DIR_DEPTH {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: policy directory recursion depth exceeds max {MAX_POLICY_DIR_DEPTH} at `{}`",
                    p.display()
                ));
            }
            collect_policy_yaml_paths_recursive(&p, depth + 1, yaml_paths)?;
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let is_yaml = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"));
        if is_yaml {
            if yaml_paths.len() >= MAX_RULES_FILES_CAP {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: policy rule file count exceeds {MAX_RULES_FILES_CAP} cap at `{}`",
                    p.display()
                ));
            }
            yaml_paths.push(p);
        }
    }
    Ok(())
}

pub(crate) fn read_policy_yaml_nofollow(path: &Path) -> Result<String, String> {
    read_regular_nofollow(path, MAX_POLICY_RULE_YAML_BYTES).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) {
            format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked policy rule `{}`: {e}",
                path.display()
            )
        } else {
            format!("failed reading `{}`: {e}", path.display())
        }
    })
}

pub(crate) fn resolve_policy_rules_dir_and_collect_yaml_nofollow(
    rules_dir: &Path,
) -> Result<Vec<PathBuf>, String> {
    match fs::symlink_metadata(rules_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(format!(
                "policy directory `{}` does not exist",
                rules_dir.display()
            ));
        }
        Err(e) => {
            return Err(format!(
                "failed inspecting policy directory `{}`: {e}",
                rules_dir.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked policy directory `{}`",
                    rules_dir.display()
                ));
            }
            if !meta.is_dir() {
                return Err(format!(
                    "policy path `{}` is not a directory",
                    rules_dir.display()
                ));
            }
        }
    }

    let dot_cortex = rules_dir.join(".cortex");
    match fs::symlink_metadata(&dot_cortex) {
        Ok(cm) if cm.file_type().is_symlink() => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: refusing symlinked `{}`",
                dot_cortex.display()
            ));
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => {
            return Err(format!(
                "failed inspecting `{}`: {e}",
                dot_cortex.display()
            ));
        }
        _ => {}
    }

    // Support passing either `<policy-base>` (containing `.cortex/rules`) or a direct rules directory.
    let nested_rules = dot_cortex.join("rules");
    let target_dir = match fs::symlink_metadata(&nested_rules) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked `{}`",
                    nested_rules.display()
                ));
            }
            if !m.is_dir() {
                return Err(format!(
                    "policy path `{}` is not a directory",
                    nested_rules.display()
                ));
            }
            nested_rules
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => rules_dir.to_path_buf(),
        Err(e) => {
            return Err(format!(
                "failed inspecting `{}`: {e}",
                nested_rules.display()
            ));
        }
    };

    let mut yaml_paths: Vec<PathBuf> = Vec::new();
    collect_policy_yaml_paths_recursive(&target_dir, 0, &mut yaml_paths)?;
    yaml_paths.sort();
    Ok(yaml_paths)
}

/// Load all Tier-1 `ast-grep` rules from `rules_dir` (e.g. `<policy-base>/.cortex/rules` or `--policy-dir`)
/// via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, failing closed on missing, non-directory, or symlinked
/// directories/files and recursively walking subdirectories up to depth 8.
pub fn load_ast_rules_from_dir_nofollow(
    rules_dir: &Path,
) -> Result<Vec<CompiledAstPolicyRule>, String> {
    let yaml_paths = resolve_policy_rules_dir_and_collect_yaml_nofollow(rules_dir)?;
    let mut out = Vec::new();
    for p in yaml_paths {
        let raw = read_policy_yaml_nofollow(&p)?;
        let mut parsed = load_ast_rules_from_yaml_str(&raw, &p.display().to_string())?;
        out.append(&mut parsed);
    }
    Ok(out)
}

fn is_function_like_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_declaration"
            | "function_item"
            | "function_definition"
            | "method_definition"
            | "method_declaration"
            | "arrow_function"
            | "function_expression"
            | "closure_expression"
    )
}

pub(crate) fn extract_function_name_from_node<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    if let Some(name_node) = node.field("name") {
        let t = name_node.text().trim().to_string();
        if !t.is_empty() {
            return Some(t);
        }
    }
    // Arrow function or function expression assigned to `const myFn = (...) => {}`
    if let Some(parent) = node.parent() {
        let pk = parent.kind();
        if (pk == "variable_declarator" || pk == "pair" || pk == "assignment_expression")
            && let Some(lhs) = parent
                .field("name")
                .or_else(|| parent.field("key"))
                .or_else(|| parent.field("left"))
        {
            let t = lhs.text().trim().to_string();
            if !t.is_empty() {
                return Some(t);
            }
        }
    }
    None
}

fn compact_scope_type_text(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn find_first_go_receiver_type<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    if matches!(node.kind().as_ref(), "type_identifier" | "qualified_type") {
        let t = node.text().trim().to_string();
        if !t.is_empty() {
            return Some(t);
        }
    }
    for child in node.children() {
        if let Some(found) = find_first_go_receiver_type(&child) {
            return Some(found);
        }
    }
    None
}

fn extract_binding_name_from_parent<D: Doc>(node: &Node<'_, D>) -> Option<String> {
    let parent = node.parent()?;
    let pk = parent.kind();
    if matches!(
        pk.as_ref(),
        "variable_declarator" | "pair" | "assignment_expression"
    ) && let Some(lhs) = parent
        .field("name")
        .or_else(|| parent.field("key"))
        .or_else(|| parent.field("left"))
    {
        let t = lhs.text().trim().to_string();
        if !t.is_empty() {
            return Some(t);
        }
    }
    None
}

/// Extract the enclosing class, `impl` block, `trait`, inline `mod`, or Go receiver type for a
/// function/method AST node (`H16`), returning `None` for top-level free functions.
pub(crate) fn extract_enclosing_type_or_impl<D: Doc>(func_node: &Node<'_, D>) -> Option<String> {
    let mut scopes = Vec::new();
    let mut go_receiver: Option<String> = None;

    if func_node.kind() == "method_declaration"
        && let Some(recv) = func_node.field("receiver")
    {
        go_receiver = find_first_go_receiver_type(&recv);
    }

    let is_object_member_fn = func_node.kind() == "method_definition"
        || func_node
            .parent()
            .is_some_and(|p| p.kind() == "pair");

    for anc in func_node.ancestors() {
        match anc.kind().as_ref() {
            "class_declaration" | "abstract_class_declaration" | "class_definition" => {
                let name = anc
                    .field("name")
                    .map(|n| n.text().trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("<anon_class@{}>", anc.start_pos().line() + 1));
                scopes.push(name);
            }
            "class" => {
                let name = anc
                    .field("name")
                    .map(|n| n.text().trim().to_string())
                    .filter(|s| !s.is_empty())
                    .or_else(|| extract_binding_name_from_parent(&anc))
                    .unwrap_or_else(|| format!("<anon_class@{}>", anc.start_pos().line() + 1));
                scopes.push(name);
            }
            "impl_item" => {
                let ty = anc
                    .field("type")
                    .map(|n| compact_scope_type_text(&n.text()))
                    .filter(|s| !s.is_empty());
                let tr = anc
                    .field("trait")
                    .map(|n| compact_scope_type_text(&n.text()))
                    .filter(|s| !s.is_empty());
                let scope = match (tr, ty) {
                    (Some(tr_name), Some(ty_name)) => format!("{ty_name}<{tr_name}>"),
                    (None, Some(ty_name)) => ty_name,
                    (Some(tr_name), None) => tr_name,
                    (None, None) => format!("<anon_impl@{}>", anc.start_pos().line() + 1),
                };
                scopes.push(scope);
            }
            "trait_item" | "mod_item" => {
                if let Some(name) = anc
                    .field("name")
                    .map(|n| n.text().trim().to_string())
                    .filter(|s| !s.is_empty())
                {
                    scopes.push(name);
                }
            }
            "object" if is_object_member_fn => {
                if let Some(name) = extract_binding_name_from_parent(&anc) {
                    scopes.push(name);
                }
            }
            _ => {}
        }
    }

    scopes.reverse();
    if let Some(recv) = go_receiver {
        scopes.push(recv);
    }
    if scopes.is_empty() {
        None
    } else {
        Some(scopes.join("::"))
    }
}

/// Format a function/method identifier with optional enclosing type/impl scope (`Type::method`).
pub(crate) fn format_scoped_function_name(scope: Option<&str>, fn_name: &str) -> String {
    match scope.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sc) => format!("{sc}::{fn_name}"),
        None => fn_name.to_string(),
    }
}

/// Split a scoped function name (`Type::method` or `mod::Type::method`) into
/// `(enclosing_type_or_impl, method_name)` (`("", fn_name)` for top-level functions).
pub(crate) fn split_scoped_function_name(scoped: &str) -> (&str, &str) {
    match scoped.rsplit_once("::") {
        Some((scope, method)) if !scope.is_empty() && !method.is_empty() => (scope, method),
        _ => ("", scoped),
    }
}

fn find_enclosing_function_name<D: Doc>(matched_node: &Node<'_, D>) -> Option<String> {
    if is_function_like_kind(&matched_node.kind())
        && let Some(n) = extract_function_name_from_node(matched_node)
    {
        let scope = extract_enclosing_type_or_impl(matched_node);
        return Some(format_scoped_function_name(scope.as_deref(), &n));
    }
    for anc in matched_node.ancestors() {
        if is_function_like_kind(&anc.kind()) {
            let fn_name = extract_function_name_from_node(&anc)
                .unwrap_or_else(|| format!("<anon@{}>", anc.start_pos().line() + 1));
            let scope = extract_enclosing_type_or_impl(&anc);
            return Some(format_scoped_function_name(scope.as_deref(), &fn_name));
        }
    }
    None
}

fn file_has_extension(file_path: &str, target_ext: &str) -> bool {
    Path::new(file_path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(target_ext))
}

pub(crate) fn rule_language_matches_file(
    rule_lang: SupportLang,
    file_lang: SupportLang,
    file_path: &str,
) -> bool {
    if rule_lang == file_lang {
        return true;
    }
    // `TypeScript` rules apply to both `.ts` and `.tsx` (`.tsx` is parsed with `SupportLang::Tsx`).
    if rule_lang == SupportLang::TypeScript && file_lang == SupportLang::Tsx {
        return true;
    }
    // Preserve explicit `Tsx` rules targeting `.jsx` files as well.
    if rule_lang == SupportLang::Tsx && file_has_extension(file_path, "jsx") {
        return true;
    }
    false
}

pub(crate) fn rule_scope_applies_to_path(
    rule_lang: SupportLang,
    files: &[String],
    ignores: &[String],
    file_path: &str,
    file_lang: SupportLang,
) -> bool {
    if !rule_language_matches_file(rule_lang, file_lang, file_path) {
        return false;
    }
    if ignores.iter().any(|g| glob_matches_path(g, file_path)) {
        return false;
    }
    if !files.is_empty() && !files.iter().any(|g| glob_matches_path(g, file_path)) {
        return false;
    }
    true
}

/// Evaluate `rules` in-process against `(file_path, source)` with strict `--no-ignore` semantics
/// (inline suppression directive comments never suppress findings).
pub fn scan_source_with_ast_rules(
    file_path: &str,
    source: &str,
    rules: &[CompiledAstPolicyRule],
) -> Vec<AstRuleViolation> {
    scan_source_with_ast_rules_filtered(file_path, source, rules, None)
}

/// Evaluate a subset of `rules` (optionally restricted to `allowed_rule_ids`) against `(file_path, source)`.
pub(crate) fn scan_source_with_ast_rules_filtered(
    file_path: &str,
    source: &str,
    rules: &[CompiledAstPolicyRule],
    allowed_rule_ids: Option<&std::collections::BTreeSet<&str>>,
) -> Vec<AstRuleViolation> {
    let Some(file_lang) = detect_ast_language_from_path(file_path) else {
        return Vec::new();
    };
    let applicable: Vec<&CompiledAstPolicyRule> = rules
        .iter()
        .filter(|r| {
            allowed_rule_ids.is_none_or(|ids| ids.contains(r.id.as_str()))
                && rule_scope_applies_to_path(r.language, &r.files, &r.ignores, file_path, file_lang)
        })
        .collect();
    if applicable.is_empty() {
        return Vec::new();
    }

    let grep = file_lang.ast_grep(source);
    let root = grep.root();
    let tsx_fallback_grep = (file_lang == SupportLang::JavaScript
        && applicable.iter().any(|r| r.language == SupportLang::Tsx))
    .then(|| SupportLang::Tsx.ast_grep(source));
    let mut violations = Vec::new();

    for rule in applicable {
        let (target_root, matcher) =
            if rule.language == SupportLang::TypeScript && file_lang == SupportLang::Tsx {
                let Some(tsx_cfg) = rule.tsx_config.as_ref() else {
                    continue;
                };
                (root.clone(), &tsx_cfg.matcher)
            } else if rule.language == SupportLang::Tsx && file_lang == SupportLang::JavaScript {
                let Some(tsx_grep) = tsx_fallback_grep.as_ref() else {
                    continue;
                };
                (tsx_grep.root(), &rule.config.matcher)
            } else {
                (root.clone(), &rule.config.matcher)
            };

        for m in target_root.find_all(matcher) {
            let start = m.start_pos();
            let end = m.end_pos();
            let snippet = crate::util::truncate_utf8_bytes_ellipsis(&m.text(), 240);

            violations.push(AstRuleViolation {
                rule_id: rule.id.clone(),
                severity: rule.severity.clone(),
                message: rule.message.clone(),
                file_path: file_path.to_string(),
                start_line: start.line() + 1,
                start_col: start.column(&m) + 1,
                end_line: (end.line() + 1).max(start.line() + 1),
                end_col: end.column(&m) + 1,
                matched_snippet: snippet,
                enclosing_function: find_enclosing_function_name(&m),
            });
        }
    }

    violations
}

/// Evaluate `rules` in parallel across multiple `(file_path, source)` pairs via `rayon`,
/// preserving deterministic output order by `(file_path, start_line, start_col, rule_id)`.
pub fn scan_files_with_ast_rules_parallel(
    files: &[(String, String)],
    rules: &[CompiledAstPolicyRule],
) -> Vec<AstRuleViolation> {
    let mut violations: Vec<AstRuleViolation> = files
        .par_iter()
        .flat_map_iter(|(path, src)| scan_source_with_ast_rules(path, src, rules))
        .collect();
    violations.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.start_col.cmp(&b.start_col))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    violations
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn policy_dir_fails_closed_on_missing_and_walks_subdirs_recursively() {
        let tmp = std::env::temp_dir().join(format!("cx-ast-pdir-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("nested/security")).unwrap();

        // 1. Missing directory fails closed (`Err`), never silently returns 0 rules.
        let missing = tmp.join("does-not-exist");
        assert!(load_ast_rules_from_dir_nofollow(&missing).is_err());

        // 2. Non-directory file fails closed (`Err`).
        let not_dir = tmp.join("plain.yml");
        fs::write(&not_dir, "id: x\nlanguage: Rust\nrule:\n  pattern: todo!()\n").unwrap();
        assert!(load_ast_rules_from_dir_nofollow(&not_dir).is_err());

        // 3. Recursive subdirectory `.yml` files are discovered deterministically.
        fs::write(
            tmp.join("nested/security/ban-todo.yml"),
            "id: ban-todo-nested\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
        )
        .unwrap();
        let loaded = load_ast_rules_from_dir_nofollow(&tmp.join("nested")).expect("load nested");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].id, "ban-todo-nested");

        // 4. Symlink inside subdirectory fails closed with POLICY_TAMPER_DETECTED.
        let sym_sub = tmp.join("nested/security/evil-link");
        symlink(tmp.join("nested/security/ban-todo.yml"), &sym_sub).unwrap();
        let err = load_ast_rules_from_dir_nofollow(&tmp.join("nested")).unwrap_err();
        assert!(err.contains("POLICY_TAMPER_DETECTED"), "got: {err}");
        fs::remove_file(&sym_sub).unwrap();

        // 5. Depth > 8 fails closed.
        let mut deep = tmp.join("nested");
        for i in 0..=9 {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        let deep_err = load_ast_rules_from_dir_nofollow(&tmp.join("nested")).unwrap_err();
        assert!(deep_err.contains("depth"), "got: {deep_err}");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn typescript_and_javascript_rules_match_tsx_and_jsx_components() {
        let ts_rule_yaml = r#"id: ban-raw-sql-ts
language: TypeScript
severity: error
message: Avoid rawSqlQuery in TS/TSX
rule:
  pattern: rawSqlQuery($$$ARGS)
"#;
        let js_rule_yaml = r#"id: ban-raw-sql-js
language: JavaScript
severity: error
message: Avoid rawSqlQuery in JS/JSX
rule:
  pattern: rawSqlQuery($$$ARGS)
"#;
        let mut rules = load_ast_rules_from_yaml_str(ts_rule_yaml, "ts.yml").expect("ts rule");
        rules.extend(load_ast_rules_from_yaml_str(js_rule_yaml, "js.yml").expect("js rule"));

        let tsx_src = r#"
import React from "react";
export function OrdersWidget({ db, id }: { db: any; id: string }) {
    const run = () => rawSqlQuery(db, id);
    return <button onClick={run}>Load</button>;
}
"#;
        assert_eq!(detect_ast_language_from_path("src/OrdersWidget.tsx"), Some(SupportLang::Tsx));
        let tsx_hits = scan_source_with_ast_rules("src/OrdersWidget.tsx", tsx_src, &rules);
        assert_eq!(tsx_hits.len(), 1, "TypeScript rule must hit .tsx: {tsx_hits:?}");
        assert_eq!(tsx_hits[0].rule_id, "ban-raw-sql-ts");

        let jsx_src = r#"
export function LegacyCard({ db, id }) {
    return <div onClick={() => rawSqlQuery(db, id)}>Card</div>;
}
"#;
        assert_eq!(detect_ast_language_from_path("src/LegacyCard.jsx"), Some(SupportLang::JavaScript));
        let jsx_hits = scan_source_with_ast_rules("src/LegacyCard.jsx", jsx_src, &rules);
        assert_eq!(jsx_hits.len(), 1, "JavaScript rule must hit .jsx: {jsx_hits:?}");
        assert_eq!(jsx_hits[0].rule_id, "ban-raw-sql-js");

        // `.mjs` and `.cjs` also match JavaScript rules.
        let mjs_hits = scan_source_with_ast_rules("src/helper.mjs", "rawSqlQuery(db, x);\n", &rules);
        assert_eq!(mjs_hits.len(), 1);
        assert_eq!(mjs_hits[0].rule_id, "ban-raw-sql-js");
        let cjs_hits = scan_source_with_ast_rules("src/helper.cjs", "rawSqlQuery(db, x);\n", &rules);
        assert_eq!(cjs_hits.len(), 1);
        assert_eq!(cjs_hits[0].rule_id, "ban-raw-sql-js");
    }

    #[test]
    fn policy_dir_enforces_max_512_rule_files_cap() {
        let tmp = std::env::temp_dir().join(format!("cx-ast-cap-512-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir cap dir");

        let rule_body = "id: cap-rule\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n";
        for i in 0..=MAX_RULES_FILES_CAP {
            fs::write(tmp.join(format!("rule_{i:04}.yml")), rule_body).expect("write rule");
        }

        let err = load_ast_rules_from_dir_nofollow(&tmp)
            .expect_err("directory with 513 YAML files must exceed MAX_RULES_FILES_CAP");
        assert!(
            err.contains("POLICY_TAMPER_DETECTED") && err.contains("512"),
            "unexpected cap error: {err}"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn df314_35_tsx_variant_compile_failure_fails_closed_and_repo_ts_rules_compile_cleanly() {
        // 1. A TypeScript rule using angle-bracket type assertion syntax (`<string>$X`) compiles
        //    under TypeScript grammar, but fails under TSX where `<string>` is an unclosed JSX tag.
        //    `load_ast_rules_from_yaml_str` MUST fail closed with an explicit error mentioning the
        //    rule ID and `"TSX"` instead of silently storing `tsx_config = None` and skipping `.tsx`.
        let ts_only_rule = r#"id: ts-angle-cast-only
language: TypeScript
severity: error
message: Disallow angle-bracket casts
rule:
  pattern: "<string>$X"
"#;
        let err = load_ast_rules_from_yaml_str(ts_only_rule, "angle-cast.yml")
            .expect_err("TSX-incompatible TypeScript rule must fail closed");
        assert!(
            err.contains("ts-angle-cast-only") && err.contains("TSX"),
            "expected explicit TSX compile error with rule ID, got: {err}"
        );

        // 2. Blind dual-agent synthesis gate must also propagate TSX compilation failure into
        //    `rejection_reasons` and reject the draft instead of silently skipping `.tsx` repo files.
        let draft = ProducerRuleDraft {
            producer_agent_id: "producer-ts-1".to_string(),
            rule_yaml: ts_only_rule.to_string(),
            blind_rule_description:
                "Disallow legacy angle-bracket string type assertions in TypeScript code."
                    .to_string(),
        };
        let suite = BlindAdversarialTestSuite {
            blind_tester_agent_id: "tester-ts-2".to_string(),
            observed_description: Some(draft.blind_rule_description.clone()),
            must_catch: vec![
                "const a = <string>rawVal;".to_string(),
                "function parse(v: unknown) { return <string>v; }".to_string(),
                "export class Box { read(v: unknown) { if (v) { return <string>v; } return ''; } }"
                    .to_string(),
            ],
            must_pass: vec!["const safe = rawVal as string;".to_string()],
        };
        let clean_repo = vec![(
            "src/Widget.tsx".to_string(),
            "export const Widget = () => <div>ok</div>;\n".to_string(),
        )];
        let report = verify_blind_dual_agent_synthesis(&draft, &suite, &clean_repo);
        assert!(
            !report.accepted,
            "blind synthesis must reject TSX-incompatible TypeScript rule: {report:?}"
        );
        assert!(
            report
                .rejection_reasons
                .iter()
                .any(|r| r.contains("ts-angle-cast-only") && r.contains("TSX")),
            "expected explicit TSX compile failure in rejection_reasons: {:?}",
            report.rejection_reasons
        );

        // 3. All live and benchmark TypeScript rules in this repository compile cleanly under
        //    BOTH `TypeScript` and `Tsx` (every compiled TypeScript rule has `tsx_config.is_some()`).
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        for rel in [
            ".cortex/rules/raw-sql-ban.yml",
            "eval/policy-rules/raw-sql-ban.yml",
            "eval/policy-rules/route-auth-guard.yml",
        ] {
            let full = repo_root.join(rel);
            let raw = fs::read_to_string(&full).expect("read repo rule yaml");
            let rules = load_ast_rules_from_yaml_str(&raw, rel)
                .unwrap_or_else(|e| panic!("repo rule `{rel}` must compile cleanly in TS+TSX: {e}"));
            let ts_rules: Vec<_> = rules
                .iter()
                .filter(|r| r.language == SupportLang::TypeScript)
                .collect();
            assert!(!ts_rules.is_empty(), "expected TypeScript rule in {rel}");
            for r in ts_rules {
                assert!(
                    r.tsx_config.is_some(),
                    "TypeScript rule `{}` in `{rel}` must have compiled tsx_config",
                    r.id
                );
            }
        }
    }
}
