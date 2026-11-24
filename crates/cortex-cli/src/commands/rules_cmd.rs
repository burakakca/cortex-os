//! `cortex rules lint` (`StatelessZeroModel`) CLI handler checking duplicate rule IDs,
//! invalid `ast-grep` YAML, and conflicting Tier 2 `must_reach` / `must_not_reach` globs.

#![forbid(unsafe_code)]

pub use super::synth_export_cmd::{run_export_rule_cli, run_synthesize_rule_cli};

use super::common::{read_nofollow_utf8_with_tamper_code, resolve_workspace_or_cwd};
use crate::cli::{RulesArgs, RulesPackSubcommand, RulesSubcommand};
use crate::exit_codes::{CanonicalExitCode, EXIT_CI_VIOLATION, EXIT_OK};
use crate::runtime_init::verify_in_process_ast_engine;
use ast_grep_config::{from_yaml_string, GlobalRules};
use ast_grep_language::SupportLang;
use cortex_core::{
    load_scip_assertions_from_yaml_str, scip_symbol_matches_glob, MAX_POLICY_RULE_YAML_BYTES,
    MAX_SCIP_ASSERTION_HOPS,
};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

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

    let is_tier2 = map
        .get(serde_yaml::Value::String("type".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .is_some_and(|t| t.eq_ignore_ascii_case("scip_path_assertion"));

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
        let globals = GlobalRules::<SupportLang>::default();
        if let Err(e) = from_yaml_string::<SupportLang>(&doc_yaml, &globals) {
            errors.push(format!("{file_label} (`{rule_id}`): invalid ast-grep rule: {e}"));
            return false;
        }
    }
    true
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
            let explicit_dir = rules_dir.is_some();
            let target_dir = rules_dir.unwrap_or_else(|| ws.join(".cortex").join("rules"));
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
            let Ok(entries) = fs::read_dir(&target_dir) else {
                eprintln!("cortex rules lint: failed reading {}", target_dir.display());
                return ExitCode::from(CanonicalExitCode::ShallowRepoOrUsage);
            };
            for entry_res in entries {
                let Ok(entry) = entry_res else { continue };
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_symlink() {
                    eprintln!("POLICY_TAMPER_DETECTED: refusing symlinked rule file {}", entry.path().display());
                    return ExitCode::from(CanonicalExitCode::PolicyTamperDetected);
                }
                let p = entry.path();
                if ft.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml"))
                {
                    yaml_files.push(p);
                }
            }
            yaml_files.sort();

            let mut seen_ids: HashMap<String, String> = HashMap::new();
            let mut errors: Vec<String> = Vec::new();
            let mut rules_checked = 0usize;

            for file_path in &yaml_files {
                let label = file_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("rule.yml");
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
                                let _ = lint_single_rule_mapping(sub, label, &mut seen_ids, &mut errors);
                            } else {
                                errors.push(format!("{label}: item inside `rules:` must be a mapping"));
                            }
                        }
                    } else {
                        rules_checked += 1;
                        let _ = lint_single_rule_mapping(map, label, &mut seen_ids, &mut errors);
                    }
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
            } else {
                ExitCode::from(EXIT_CI_VIOLATION)
            }
        }
        RulesSubcommand::Pack { action } => match action {
            RulesPackSubcommand::Verify {
                pack,
                workspace,
                require_signature,
                allow_unsigned,
                json,
            } => super::audit_pack_cmd::run_rules_pack_verify_cli_impl(
                pack,
                workspace,
                require_signature || !allow_unsigned,
                json,
            ),
            RulesPackSubcommand::Install {
                pack,
                workspace,
                rules_dir,
                adr_dir,
                require_signature,
                allow_unsigned,
                force,
                json,
            } => super::audit_pack_cmd::run_rules_pack_install_cli_with_force(
                pack,
                workspace,
                rules_dir,
                adr_dir,
                require_signature || !allow_unsigned,
                force,
                json,
            ),
        },
    }
}
