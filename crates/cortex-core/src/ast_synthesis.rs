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
use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

/// Minimum number of structurally distinct AST variants required in `must_catch` (`§6.1`).
pub const MIN_BLIND_MUST_CATCH_SHAPES: usize = 3;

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

fn extract_string_list(val: Option<&serde_yaml::Value>) -> Vec<String> {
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
    if let Some(rule_type) = map
        .get(serde_yaml::Value::String("type".to_string()))
        .and_then(|v| v.as_str())
        && rule_type.eq_ignore_ascii_case("scip_path_assertion")
    {
        return Ok(None);
    }

    // Must contain `rule` and `language` to be an `ast-grep` rule definition.
    if !map.contains_key(serde_yaml::Value::String("rule".to_string())) {
        return Err(format!(
            "policy YAML `{source_hint}` is neither `scip_path_assertion` nor an `ast-grep` rule (missing `rule:`)"
        ));
    }

    let files = extract_string_list(map.get(serde_yaml::Value::String("files".to_string())));
    let ignores = extract_string_list(map.get(serde_yaml::Value::String("ignores".to_string())));

    let normalized_yaml = serde_yaml::to_string(doc_val)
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
        compile_tsx_variant_from_doc_val(doc_val, &globals)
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

fn compile_tsx_variant_from_doc_val(
    doc_val: &serde_yaml::Value,
    globals: &GlobalRules<SupportLang>,
) -> Option<RuleConfig<SupportLang>> {
    let mut tsx_doc = doc_val.clone();
    let tsx_map = tsx_doc.as_mapping_mut()?;
    tsx_map.insert(
        serde_yaml::Value::String("language".to_string()),
        serde_yaml::Value::String("Tsx".to_string()),
    );
    let tsx_yaml = serde_yaml::to_string(&tsx_doc).ok()?;
    let mut cfgs = from_yaml_string::<SupportLang>(&tsx_yaml, globals).ok()?;
    (!cfgs.is_empty()).then(|| cfgs.remove(0))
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

fn rule_language_matches_file(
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

fn rule_applies_to_path(rule: &CompiledAstPolicyRule, file_path: &str, file_lang: SupportLang) -> bool {
    if !rule_language_matches_file(rule.language, file_lang, file_path) {
        return false;
    }
    if rule.ignores.iter().any(|g| glob_matches_path(g, file_path)) {
        return false;
    }
    if !rule.files.is_empty() && !rule.files.iter().any(|g| glob_matches_path(g, file_path)) {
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
    let Some(file_lang) = detect_ast_language_from_path(file_path) else {
        return Vec::new();
    };
    let applicable: Vec<&CompiledAstPolicyRule> = rules
        .iter()
        .filter(|r| rule_applies_to_path(r, file_path, file_lang))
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

// ============================================================================
// Blind Dual-Agent `ast-grep` Rule Synthesis Gate (`EXO-V33-03`, §6.1)
// ============================================================================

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
        serde_yaml::from_str::<serde_yaml::Value>(&draft.rule_yaml)
            .ok()
            .and_then(|v| compile_tsx_variant_from_doc_val(&v, &globals))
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
}
