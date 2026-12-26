//! `cortex rules lint` (`StatelessZeroModel`) CLI handler checking duplicate rule IDs,
//! invalid `ast-grep` YAML, and conflicting Tier 2 `must_reach` / `must_not_reach` globs.

#![forbid(unsafe_code)]

pub use super::synth_export_cmd::{run_export_rule_cli, run_synthesize_rule_cli};

use super::common::{read_nofollow_utf8_with_tamper_code, resolve_workspace_or_cwd};
use crate::cli::{RulesArgs, RulesPackSubcommand, RulesSubcommand};
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use crate::runtime_init::verify_in_process_ast_engine;
use cortex_core::{
    INVALID_YAML_RULE_SEVERITY, MAX_POLICY_RULE_YAML_BYTES, MAX_SCIP_ASSERTION_HOPS,
    effective_yaml_rule_severity, is_scip_path_assertion_mapping, load_ast_rules_from_yaml_str,
    load_scip_assertions_from_yaml_str, scip_symbol_matches_glob,
};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MAX_RULES_WALK_DEPTH: usize = 8;
const MAX_RULES_FILES_CAP: usize = 512;

fn collect_rule_yaml_files_recursive(
    cur_dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
) -> Result<(), (ExitCode, String)> {
    let entries = fs::read_dir(cur_dir).map_err(|e| {
        (
            ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
            format!("cortex rules lint: failed reading {}: {e}", cur_dir.display()),
        )
    })?;
    let mut children: Vec<PathBuf> = Vec::new();
    for entry_res in entries {
        let entry = entry_res.map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                format!(
                    "cortex rules lint: failed reading entry in {}: {e}",
                    cur_dir.display()
                ),
            )
        })?;
        children.push(entry.path());
    }
    children.sort();

    for path in children {
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            (
                ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage),
                format!(
                    "cortex rules lint: failed inspecting {}: {e}",
                    path.display()
                ),
            )
        })?;
        if meta.file_type().is_symlink() {
            return Err((
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked rule path {}",
                    path.display()
                ),
            ));
        }
        if meta.is_dir() {
            if depth >= MAX_RULES_WALK_DEPTH {
                return Err((
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    format!(
                        "POLICY_TAMPER_DETECTED: `.cortex/rules` recursion depth exceeds {MAX_RULES_WALK_DEPTH} at {}",
                        path.display()
                    ),
                ));
            }
            collect_rule_yaml_files_recursive(&path, depth + 1, out)?;
            continue;
        }
        if meta.file_type().is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"))
        {
            if out.len() >= MAX_RULES_FILES_CAP {
                return Err((
                    ExitCode::from(CanonicalExitCode::PolicyTamperDetected),
                    format!(
                        "POLICY_TAMPER_DETECTED: `.cortex/rules` file count exceeds {MAX_RULES_FILES_CAP} cap at {}",
                        path.display()
                    ),
                ));
            }
            out.push(path);
        }
    }
    Ok(())
}

fn extract_yaml_selector_globs(val: Option<&serde_yaml::Value>) -> Vec<String> {
    let Some(seq) = val.and_then(serde_yaml::Value::as_sequence) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in seq {
        if let Some(s) = item.as_str() {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        } else if let Some(glob) = item
            .as_mapping()
            .and_then(|m| {
                m.get(serde_yaml::Value::String("symbol_glob".to_string()))
                    .or_else(|| m.get(serde_yaml::Value::String("symbol".to_string())))
                    .or_else(|| m.get(serde_yaml::Value::String("glob".to_string())))
            })
            .and_then(serde_yaml::Value::as_str)
        {
            let trimmed = glob.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn globs_conflict(must_reach_glob: &str, must_not_reach_glob: &str) -> bool {
    if must_reach_glob == must_not_reach_glob {
        return true;
    }
    let a_lit = must_reach_glob.trim_matches('*');
    let b_lit = must_not_reach_glob.trim_matches('*');
    scip_symbol_matches_glob(must_not_reach_glob, "", must_reach_glob, "")
        || scip_symbol_matches_glob(must_reach_glob, "", must_not_reach_glob, "")
        || (!a_lit.is_empty()
            && scip_symbol_matches_glob(must_not_reach_glob, "", a_lit, ""))
        || (!b_lit.is_empty() && scip_symbol_matches_glob(must_reach_glob, "", b_lit, ""))
}

fn lint_single_rule_mapping(
    map: &serde_yaml::Mapping,
    file_label: &str,
    seen_ids: &mut HashMap<String, String>,
    loaded_severities: &mut std::collections::BTreeMap<String, String>,
    errors: &mut Vec<String>,
) -> bool {
    let id_opt = map
        .get(serde_yaml::Value::String("id".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(rule_id) = id_opt else {
        errors.push(format!("{file_label}: rule document is missing non-empty `id`"));
        return false;
    };

    if let Some(prev_file) = seen_ids.insert(rule_id.to_string(), file_label.to_string()) {
        errors.push(format!(
            "{file_label}: duplicate rule ID `{rule_id}` (already defined in `{prev_file}`)"
        ));
    }
    let sev_str = effective_yaml_rule_severity(map);
    if sev_str == INVALID_YAML_RULE_SEVERITY {
        errors.push(format!(
            "{file_label} (`{rule_id}`): invalid empty or non-string `severity`"
        ));
    }
    loaded_severities.insert(rule_id.to_string(), sev_str);

    let is_tier2 = is_scip_path_assertion_mapping(map);

    let doc_yaml = match serde_yaml::to_string(&serde_yaml::Value::Mapping(map.clone())) {
        Ok(s) => s,
        Err(e) => {
            errors.push(format!("{file_label} (`{rule_id}`): YAML serialization error: {e}"));
            return false;
        }
    };

    if is_tier2 {
        let mut must_reach = extract_yaml_selector_globs(
            map.get(serde_yaml::Value::String("must_reach_any".to_string())),
        );
        must_reach.extend(extract_yaml_selector_globs(
            map.get(serde_yaml::Value::String("must_reach".to_string())),
        ));
        let must_not_reach = extract_yaml_selector_globs(
            map.get(serde_yaml::Value::String("must_not_reach".to_string())),
        );

        for mr in &must_reach {
            for mn in &must_not_reach {
                if globs_conflict(mr, mn) {
                    errors.push(format!(
                        "{file_label} (`{rule_id}`): conflicting Tier 2 `must_reach` (`{mr}`) and `must_not_reach` (`{mn}`) targets"
                    ));
                }
            }
        }

        match load_scip_assertions_from_yaml_str(&doc_yaml, file_label) {
            Ok(parsed_rules) => {
                for r in parsed_rules {
                    if r.entrypoints.is_empty() {
                        errors.push(format!("{file_label} (`{rule_id}`): Tier 2 `entrypoints` must not be empty"));
                    }
                    if r.max_hops == 0 || r.max_hops > MAX_SCIP_ASSERTION_HOPS {
                        errors.push(format!(
                            "{file_label} (`{rule_id}`): Tier 2 `max_hops`={} outside 1..={MAX_SCIP_ASSERTION_HOPS}",
                            r.max_hops
                        ));
                    }
                    if must_reach.is_empty() && must_not_reach.is_empty() {
                        errors.push(format!(
                            "{file_label} (`{rule_id}`): Tier 2 assertion must specify `must_reach_any` or `must_not_reach`"
                        ));
                    }
                }
            }
            Err(e) => errors.push(e),
        }
    } else {
        if !map.contains_key(serde_yaml::Value::String("rule".to_string())) {
            errors.push(format!(
                "{file_label} (`{rule_id}`): invalid ast-grep YAML (missing `rule:` mapping)"
            ));
            return false;
        }
        if let Err(e) = load_ast_rules_from_yaml_str(&doc_yaml, file_label) {
            errors.push(format!("{file_label} (`{rule_id}`): {e}"));
            return false;
        }
    }
    true
}

/// Structured rule-lint finding preserving the exact workspace-relative YAML file path.
#[derive(Debug, Clone)]
pub(crate) struct WorkspaceRuleLintFinding {
    pub(crate) rel_file: String,
    pub(crate) message: String,
}

/// Result of linting workspace `.cortex/rules/**` against an already-verified `policy.lock.json`.
pub(crate) struct WorkspaceRulesLintResult {
    pub(crate) present: bool,
    pub(crate) files_scanned: usize,
    pub(crate) rules_checked: usize,
    pub(crate) policy_tamper: bool,
    pub(crate) errors: Vec<String>,
    pub(crate) findings: Vec<WorkspaceRuleLintFinding>,
}

fn lint_rule_yaml_file(
    file_path: &Path,
    target_dir: &Path,
    seen_ids: &mut HashMap<String, String>,
    loaded_severities: &mut std::collections::BTreeMap<String, String>,
    errors: &mut Vec<String>,
) -> Result<usize, (CanonicalExitCode, String)> {
    let rel_label = file_path
        .strip_prefix(target_dir)
        .unwrap_or(file_path)
        .to_string_lossy()
        .replace('\\', "/");
    let label = if rel_label.is_empty() {
        "rule.yml"
    } else {
        rel_label.as_str()
    };
    let raw = read_nofollow_utf8_with_tamper_code(file_path, MAX_POLICY_RULE_YAML_BYTES as u64)
        .map_err(|(code, msg)| {
            let canon = if code == ExitCode::from(CanonicalExitCode::PolicyTamperDetected) {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            (canon, msg)
        })?;
    let mut rules_checked = 0usize;
    for doc_res in serde_yaml::Deserializer::from_str(&raw) {
        let val: serde_yaml::Value = match serde::Deserialize::deserialize(doc_res) {
            Ok(v) => v,
            Err(e) => {
                errors.push(format!("{label}: YAML syntax error: {e}"));
                break;
            }
        };
        if val.is_null() {
            continue;
        }
        let Some(map) = val.as_mapping() else {
            errors.push(format!("{label}: top-level YAML document must be a mapping"));
            continue;
        };
        if let Some(seq) = map
            .get(serde_yaml::Value::String("rules".to_string()))
            .and_then(serde_yaml::Value::as_sequence)
        {
            for item in seq {
                if let Some(sub) = item.as_mapping() {
                    rules_checked += 1;
                    let _ = lint_single_rule_mapping(
                        sub,
                        label,
                        seen_ids,
                        loaded_severities,
                        errors,
                    );
                } else {
                    errors.push(format!("{label}: item inside `rules:` must be a mapping"));
                }
            }
        } else {
            rules_checked += 1;
            let _ = lint_single_rule_mapping(map, label, seen_ids, loaded_severities, errors);
        }
    }
    Ok(rules_checked)
}

/// Lint workspace `.cortex/rules/**` read-only using an already-verified `policy.lock.json`,
/// preserving `O_NOFOLLOW` symlink rejection and locked rule-severity enforcement (`EXIT 78`).
pub(crate) fn lint_workspace_rules_dir_with_lock(
    ws: &Path,
    policy_lock_opt: Option<&cortex_core::PolicyLockfile>,
) -> Result<WorkspaceRulesLintResult, (CanonicalExitCode, String)> {
    if let Err(err) = verify_in_process_ast_engine() {
        return Err((
            CanonicalExitCode::SandboxUnavailable,
            format!("in-process AST engine error: {err}"),
        ));
    }
    if let Ok(cmeta) = fs::symlink_metadata(ws.join(".cortex"))
        && cmeta.file_type().is_symlink()
    {
        return Err((
            CanonicalExitCode::PolicyTamperDetected,
            "POLICY_TAMPER_DETECTED: refusing symlinked `.cortex` directory".to_string(),
        ));
    }
    let target_dir = ws.join(".cortex").join("rules");
    match fs::symlink_metadata(&target_dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let sev_errs = policy_lock_opt
                .map(|lock| {
                    cortex_core::check_rule_severities(
                        &lock.effective_controls,
                        &std::collections::BTreeMap::new(),
                    )
                })
                .unwrap_or_default();
            return Ok(WorkspaceRulesLintResult {
                present: false,
                files_scanned: 0,
                rules_checked: 0,
                policy_tamper: !sev_errs.is_empty(),
                findings: sev_errs
                    .iter()
                    .map(|m| WorkspaceRuleLintFinding {
                        rel_file: ".cortex/rules".to_string(),
                        message: m.clone(),
                    })
                    .collect(),
                errors: sev_errs,
            });
        }
        Err(e) => {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("failed inspecting {}: {e}", target_dir.display()),
            ));
        }
        Ok(m) if m.file_type().is_symlink() => {
            return Err((
                CanonicalExitCode::PolicyTamperDetected,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked rules directory {}",
                    target_dir.display()
                ),
            ));
        }
        Ok(m) if !m.is_dir() => {
            return Err((
                CanonicalExitCode::ShallowRepoOrUsage,
                format!("{} is not a directory", target_dir.display()),
            ));
        }
        Ok(_) => {}
    }

    let mut yaml_files: Vec<PathBuf> = Vec::new();
    collect_rule_yaml_files_recursive(&target_dir, 0, &mut yaml_files).map_err(|(code, msg)| {
        let canon = if code == ExitCode::from(CanonicalExitCode::PolicyTamperDetected) {
            CanonicalExitCode::PolicyTamperDetected
        } else {
            CanonicalExitCode::ShallowRepoOrUsage
        };
        (canon, msg)
    })?;
    yaml_files.sort();

    let mut seen_ids: HashMap<String, String> = HashMap::new();
    let mut loaded_severities = std::collections::BTreeMap::new();
    let mut errors = Vec::new();
    let mut findings = Vec::new();
    let mut rules_checked = 0usize;
    for file_path in &yaml_files {
        let rel = file_path
            .strip_prefix(&target_dir)
            .unwrap_or(file_path)
            .to_string_lossy()
            .replace('\\', "/");
        let ws_rel = if rel.is_empty() {
            ".cortex/rules".to_string()
        } else {
            format!(".cortex/rules/{rel}")
        };
        let before = errors.len();
        rules_checked += lint_rule_yaml_file(
            file_path,
            &target_dir,
            &mut seen_ids,
            &mut loaded_severities,
            &mut errors,
        )?;
        for msg in &errors[before..] {
            findings.push(WorkspaceRuleLintFinding {
                rel_file: ws_rel.clone(),
                message: msg.clone(),
            });
        }
    }

    let mut policy_tamper = false;
    if let Some(lock) = policy_lock_opt {
        let sev_errs =
            cortex_core::check_rule_severities(&lock.effective_controls, &loaded_severities);
        if !sev_errs.is_empty() {
            policy_tamper = true;
            for msg in &sev_errs {
                findings.push(WorkspaceRuleLintFinding {
                    rel_file: ".cortex/rules".to_string(),
                    message: msg.clone(),
                });
            }
            errors.extend(sev_errs);
        }
    }

    Ok(WorkspaceRulesLintResult {
        present: true,
        files_scanned: yaml_files.len(),
        rules_checked,
        policy_tamper,
        errors,
        findings,
    })
}

pub fn run_rules_cli(args: RulesArgs) -> ExitCode {
    match args.action {
        RulesSubcommand::Lint {
            workspace,
            rules_dir,
            json,
        } => {
            if let Err(err) = verify_in_process_ast_engine() {
                eprintln!("in-process AST engine error: {err}");
                return ExitCode::from(CanonicalExitCode::SandboxUnavailable);
            }
            let ws = match resolve_workspace_or_cwd(workspace) {
                Ok(w) => w,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
            };

            // `H18` / `M3`: Always verify `policy.lock.json` BEFORE checking `.cortex/rules`
            // existence (`NotFound`), and reject untrusted `--rules-dir` overrides when
            // `policy.lock.json` locks `.cortex/rules` digests or `rule_severities`.
            let policy_lock_opt = match cortex_core::verify_policy_lock_nofollow(&ws) {
                Ok(lock) => lock,
                Err(msg) => {
                    eprintln!("{msg}");
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            };

            let explicit_dir = rules_dir.is_some();
            let default_rules_dir = ws.join(".cortex").join("rules");
            if let Some(ref custom_dir) = rules_dir
                && let Some(ref lock) = policy_lock_opt
                && (!lock.rules_blake3.is_empty()
                    || !lock.effective_controls.rule_severities.is_empty())
            {
                let same_dir = fs::canonicalize(custom_dir)
                    .ok()
                    .zip(fs::canonicalize(&default_rules_dir).ok())
                    .is_some_and(|(a, b)| a == b);
                if !same_dir {
                    eprintln!(
                        "POLICY_TAMPER_DETECTED: refusing untrusted `--rules-dir` `{}` while `policy.lock.json` locks `.cortex/rules`",
                        custom_dir.display()
                    );
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
            }

            let target_dir = rules_dir.unwrap_or(default_rules_dir);
            if !explicit_dir
                && let Ok(cmeta) = fs::symlink_metadata(ws.join(".cortex"))
                && cmeta.file_type().is_symlink()
            {
                eprintln!("POLICY_TAMPER_DETECTED: refusing symlinked `.cortex` directory");
                return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
            }
            match fs::symlink_metadata(&target_dir) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if explicit_dir {
                        eprintln!("cortex rules lint: directory not found: {}", target_dir.display());
                        return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                    }
                    if let Some(ref lock) = policy_lock_opt {
                        let sev_errs = cortex_core::check_rule_severities(
                            &lock.effective_controls,
                            &std::collections::BTreeMap::new(),
                        );
                        if !sev_errs.is_empty() {
                            if json {
                                println!(
                                    "{}",
                                    json!({
                                        "ok": false,
                                        "files_scanned": 0,
                                        "rules_checked": 0,
                                        "errors": sev_errs,
                                    })
                                );
                            } else {
                                eprintln!(
                                    "POLICY_TAMPER_DETECTED: locked rules missing from `{}`: {}",
                                    target_dir.display(),
                                    sev_errs.join("; ")
                                );
                            }
                            return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                        }
                    }
                    if json {
                        println!("{}", json!({ "ok": true, "files_scanned": 0, "rules_checked": 0, "errors": [] }));
                    } else {
                        println!("cortex rules lint: OK (0 rule files)");
                    }
                    return ExitCode::from(EXIT_OK);
                }
                Err(e) => {
                    eprintln!("cortex rules lint failed inspecting {}: {e}", target_dir.display());
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
                Ok(m) if m.file_type().is_symlink() => {
                    eprintln!("POLICY_TAMPER_DETECTED: refusing symlinked rules directory {}", target_dir.display());
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
                Ok(m) if !m.is_dir() => {
                    eprintln!("cortex rules lint: {} is not a directory", target_dir.display());
                    return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
                }
                Ok(_) => {}
            }

            let mut yaml_files: Vec<PathBuf> = Vec::new();
            if let Err((code, msg)) = collect_rule_yaml_files_recursive(&target_dir, 0, &mut yaml_files) {
                eprintln!("{msg}");
                return code;
            }
            yaml_files.sort();

            let mut seen_ids: HashMap<String, String> = HashMap::new();
            let mut loaded_severities: std::collections::BTreeMap<String, String> =
                std::collections::BTreeMap::new();
            let mut errors: Vec<String> = Vec::new();
            let mut rules_checked = 0usize;

            for file_path in &yaml_files {
                let rel_label = file_path
                    .strip_prefix(&target_dir)
                    .unwrap_or(file_path)
                    .to_string_lossy()
                    .replace('\\', "/");
                let label = if rel_label.is_empty() {
                    "rule.yml"
                } else {
                    rel_label.as_str()
                };
                let raw = match read_nofollow_utf8_with_tamper_code(file_path, MAX_POLICY_RULE_YAML_BYTES as u64) {
                    Ok(s) => s,
                    Err((code, msg)) => {
                        eprintln!("{msg}");
                        return code;
                    }
                };
                for doc_res in serde_yaml::Deserializer::from_str(&raw) {
                    let val: serde_yaml::Value = match serde::Deserialize::deserialize(doc_res) {
                        Ok(v) => v,
                        Err(e) => {
                            errors.push(format!("{label}: YAML syntax error: {e}"));
                            break;
                        }
                    };
                    if val.is_null() {
                        continue;
                    }
                    let Some(map) = val.as_mapping() else {
                        errors.push(format!("{label}: top-level YAML document must be a mapping"));
                        continue;
                    };
                    if let Some(seq) = map
                        .get(serde_yaml::Value::String("rules".to_string()))
                        .and_then(serde_yaml::Value::as_sequence)
                    {
                        for item in seq {
                            if let Some(sub) = item.as_mapping() {
                                rules_checked += 1;
                                let _ = lint_single_rule_mapping(
                                    sub,
                                    label,
                                    &mut seen_ids,
                                    &mut loaded_severities,
                                    &mut errors,
                                );
                            } else {
                                errors.push(format!("{label}: item inside `rules:` must be a mapping"));
                            }
                        }
                    } else {
                        rules_checked += 1;
                        let _ = lint_single_rule_mapping(
                            map,
                            label,
                            &mut seen_ids,
                            &mut loaded_severities,
                            &mut errors,
                        );
                    }
                }
            }

            let mut policy_tamper = false;
            if let Some(ref lock) = policy_lock_opt {
                let sev_errs = cortex_core::check_rule_severities(
                    &lock.effective_controls,
                    &loaded_severities,
                );
                if !sev_errs.is_empty() {
                    policy_tamper = true;
                    errors.extend(sev_errs);
                }
            }

            let ok = errors.is_empty();
            if json {
                println!(
                    "{}",
                    json!({
                        "ok": ok,
                        "files_scanned": yaml_files.len(),
                        "rules_checked": rules_checked,
                        "errors": errors,
                    })
                );
            } else if ok {
                println!(
                    "cortex rules lint: OK (files={}, rules={})",
                    yaml_files.len(),
                    rules_checked
                );
            } else {
                eprintln!("cortex rules lint: FAILED ({} error(s)):", errors.len());
                for err in &errors {
                    eprintln!("  - {err}");
                }
            }

            if ok {
                ExitCode::from(EXIT_OK)
            } else if policy_tamper {
                ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
            } else {
                ExitCode::from(EXIT_CI_VIOLATION)
            }
        }
        RulesSubcommand::Pack { action } => match action {
            RulesPackSubcommand::List {
                workspace,
                builtin,
                installed,
                json,
            } => super::pack_cmd::run_rules_pack_list_cli(workspace, builtin, installed, json),
            RulesPackSubcommand::Verify {
                pack,
                builtin,
                workspace,
                require_signature,
                allow_unsigned,
                json,
            } => super::pack_cmd::run_rules_pack_verify_cli(
                pack,
                builtin,
                workspace,
                require_signature || !allow_unsigned,
                json,
            ),
            RulesPackSubcommand::Install {
                pack,
                builtin,
                workspace,
                rules_dir,
                adr_dir,
                force,
                require_signature,
                allow_unsigned,
                json,
            } => super::pack_cmd::run_rules_pack_install_cli(
                super::pack_cmd::PackInstallCliRequest {
                    pack_path: pack,
                    builtin_id: builtin,
                    workspace,
                    rules_dir,
                    adr_dir,
                    require_signature: require_signature || !allow_unsigned,
                    allow_overwrite: force,
                    origin_trace_id: None,
                    emit_json: json,
                },
            ),
            RulesPackSubcommand::Uninstall {
                pack_id,
                workspace,
                force,
                json,
            } => super::pack_cmd::run_rules_pack_uninstall_cli(pack_id, workspace, force, json),
            RulesPackSubcommand::Sign {
                pack,
                signer,
                sign_key,
                out,
                workspace,
                json,
            } => super::pack_cmd::run_rules_pack_sign_cli(
                pack, signer, sign_key, out, workspace, json,
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn recursive_rules_scan_discovers_nested_dirs_and_enforces_symlink_depth_and_cap() {
        let base = std::env::temp_dir().join(format!("cx_rules_cmd_rec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let rules_root = base.join("ok/.cortex/rules");
        fs::create_dir_all(rules_root.join("backend")).unwrap();
        fs::create_dir_all(rules_root.join("security/auth")).unwrap();
        fs::write(rules_root.join("root.yml"), "id: ROOT-1\n").unwrap();
        fs::write(rules_root.join("backend/sql.yaml"), "id: BE-SQL-1\n").unwrap();
        fs::write(rules_root.join("security/auth/jwt.yml"), "id: SEC-JWT-1\n").unwrap();
        fs::write(rules_root.join("security/README.md"), "# ignore\n").unwrap();

        let mut found = Vec::new();
        collect_rule_yaml_files_recursive(&rules_root, 0, &mut found).expect("recursive scan ok");
        let rels: Vec<String> = found
            .iter()
            .map(|p| {
                p.strip_prefix(&rules_root)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(rels, vec!["backend/sql.yaml", "root.yml", "security/auth/jwt.yml"]);

        // Symlinked nested file rejected with POLICY_TAMPER_DETECTED (EXIT 78)
        let outside = base.join("outside.yaml");
        fs::write(&outside, "id: EVIL\n").unwrap();
        symlink(&outside, rules_root.join("backend/evil.yaml")).unwrap();
        let mut sym_out = Vec::new();
        let (code, msg) = collect_rule_yaml_files_recursive(&rules_root, 0, &mut sym_out)
            .expect_err("symlinked nested rule must fail");
        assert_eq!(code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(msg.contains("POLICY_TAMPER_DETECTED"));
        fs::remove_file(rules_root.join("backend/evil.yaml")).unwrap();

        // Depth > 8 rejected
        let mut deep = base.join("deep/.cortex/rules");
        for i in 0..=MAX_RULES_WALK_DEPTH {
            deep = deep.join(format!("d{i}"));
        }
        fs::create_dir_all(&deep).unwrap();
        let mut deep_out = Vec::new();
        let (d_code, d_msg) = collect_rule_yaml_files_recursive(
            &base.join("deep/.cortex/rules"),
            0,
            &mut deep_out,
        )
        .expect_err("depth > 8 must fail");
        assert_eq!(d_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(d_msg.contains("recursion depth exceeds"));

        // File count > 512 rejected
        let cap_dir = base.join("cap/.cortex/rules/bulk");
        fs::create_dir_all(&cap_dir).unwrap();
        for i in 0..=MAX_RULES_FILES_CAP {
            fs::write(cap_dir.join(format!("r{i:04}.yaml")), "id: X\n").unwrap();
        }
        let mut cap_out = Vec::new();
        let (c_code, c_msg) = collect_rule_yaml_files_recursive(
            &base.join("cap/.cortex/rules"),
            0,
            &mut cap_out,
        )
        .expect_err("file count > 512 must fail");
        assert_eq!(c_code, ExitCode::from(CanonicalExitCode::PolicyTamperDetected));
        assert!(c_msg.contains("file count exceeds"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn h18_rules_lint_verifies_lock_before_missing_rules_dir_and_rejects_untrusted_override() {
        use cortex_core::{
            compute_policy_lock, write_policy_lock_nofollow, PolicyControls, PolicyTemplateKind,
        };

        let base = std::env::temp_dir().join(format!("cx_rules_h18_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(&ws).unwrap();

        // 1. Tampered `policy.lock.json` MUST fail closed (`EXIT 78`) even when `.cortex/rules` is absent!
        fs::write(ws.join("policy.lock.json"), "{ \"broken\": true }\n").unwrap();
        let code_missing_dir = run_rules_cli(RulesArgs {
            action: RulesSubcommand::Lint {
                workspace: Some(ws.clone()),
                rules_dir: None,
                json: true,
            },
        });
        assert_eq!(
            code_missing_dir,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );

        // 2. Valid `policy.lock.json` locking `.cortex/rules/r1.yml`: untrusted `--rules-dir` rejected (`EXIT 78`)!
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::write(
            ws.join(".cortex/rules/r1.yml"),
            "id: r1\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
        )
        .unwrap();
        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
        controls.rule_severities.clear();
        controls
            .rule_severities
            .insert("r1".to_string(), "block".to_string());
        let lock = compute_policy_lock(&ws, &controls, &[]).expect("lock");
        write_policy_lock_nofollow(&ws, &lock).unwrap();

        let alt_dir = base.join("alt-rules");
        fs::create_dir_all(&alt_dir).unwrap();
        fs::write(
            alt_dir.join("r1.yml"),
            "id: r1\nlanguage: Rust\nseverity: error\nrule:\n  pattern: todo!()\n",
        )
        .unwrap();
        let override_code = run_rules_cli(RulesArgs {
            action: RulesSubcommand::Lint {
                workspace: Some(ws),
                rules_dir: Some(alt_dir),
                json: true,
            },
        });
        assert_eq!(
            override_code,
            ExitCode::from(CanonicalExitCode::PolicyTamperDetected)
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df314_35_rules_lint_catches_invalid_tsx_variant_for_typescript_rule() {
        let base = std::env::temp_dir().join(format!("cx_rules_tsx_fail_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ws = base.join("ws");
        fs::create_dir_all(ws.join(".cortex/rules")).unwrap();
        fs::write(
            ws.join(".cortex/rules/ts-angle.yml"),
            "id: ts-angle-lint\nlanguage: TypeScript\nseverity: error\nrule:\n  pattern: \"<string>$X\"\n",
        )
        .unwrap();

        let code = run_rules_cli(RulesArgs {
            action: RulesSubcommand::Lint {
                workspace: Some(ws),
                rules_dir: None,
                json: true,
            },
        });
        assert_eq!(
            code,
            ExitCode::from(EXIT_CI_VIOLATION),
            "rules lint must fail closed on TSX-incompatible TypeScript rule"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
