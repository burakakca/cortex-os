//! Single-pass clean-tree `.cortex/rules` YAML/schema/severity validator.
//!
//! Used by the `Stop` clean-tree fast path (`HEAD^{tree} == snap_tree`) so tamper, YAML syntax,
//! rule schema, BLAKE3 digest, and Tier-1 + Tier-2 locked-severity checks remain 100% fail-closed
//! without paying tree-sitter `ast-grep` pattern/TSX compilation cost when zero files changed.

#![forbid(unsafe_code)]

use super::git_batch::GitBatchBlobReader;
use super::tier1::load_git_policy_yaml_strict;
use crate::exit_codes::CORTEX_ERR_SHALLOW_REPO;
use ast_grep_language::SupportLang;
use cortex_core::exocortex::{Constitution, MAX_CONSTITUTION_BYTES};
use cortex_core::policy_ratchet::{
    MAX_POLICY_LOCK_BYTES, POLICY_LOCK_FILENAME, PolicyLockfile, merge_policy_ratchet,
    verify_policy_lock_str_canonical,
};
use std::collections::BTreeMap;
use std::str::FromStr;

pub(super) fn ensure_tamper_prefix(err: String) -> String {
    if err.contains("POLICY_TAMPER_DETECTED") {
        err
    } else {
        format!("POLICY_TAMPER_DETECTED: {err}")
    }
}

pub(super) fn load_git_policy_lock_strict(
    batch: &mut GitBatchBlobReader,
    base_oid: &str,
) -> Result<Option<PolicyLockfile>, String> {
    match batch.inspect_blob(base_oid, POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
        super::git_batch::GitTreeBlobOutcome::Missing => Ok(None),
        super::git_batch::GitTreeBlobOutcome::RegularUtf8(raw) => {
            verify_policy_lock_str_canonical(&raw).map(Some).map_err(ensure_tamper_prefix)
        }
        super::git_batch::GitTreeBlobOutcome::Symlink { target } => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:{POLICY_LOCK_FILENAME}` is a symlink (-> {target})"
        )),
        super::git_batch::GitTreeBlobOutcome::NonRegularObject { mode, kind } => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:{POLICY_LOCK_FILENAME}` is non-regular ({mode} {kind})"
        )),
        super::git_batch::GitTreeBlobOutcome::Oversize { size_bytes } => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:{POLICY_LOCK_FILENAME}` exceeds size cap ({size_bytes} bytes)"
        )),
        super::git_batch::GitTreeBlobOutcome::InvalidUtf8 { size_bytes } => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:{POLICY_LOCK_FILENAME}` is not valid UTF-8 ({size_bytes} bytes)"
        )),
        super::git_batch::GitTreeBlobOutcome::GitError { reason } => Err(format!(
            "POLICY_TAMPER_DETECTED: failed reading `{base_oid}:{POLICY_LOCK_FILENAME}`: {reason}"
        )),
    }
}

pub(super) fn load_git_constitution_for_lock(
    batch: &mut GitBatchBlobReader,
    base_oid: &str,
    head_lock: &PolicyLockfile,
) -> Result<Constitution, String> {
    if matches!(
        batch.inspect_blob(base_oid, "_genesis", 8192),
        super::git_batch::GitTreeBlobOutcome::Symlink { .. }
    ) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis` is a symlink"
        ));
    }
    match batch.inspect_blob(base_oid, "_genesis/constitution.yaml", MAX_CONSTITUTION_BYTES) {
        super::git_batch::GitTreeBlobOutcome::RegularUtf8(raw) => {
            let actual = blake3::hash(raw.as_bytes()).to_hex().to_string();
            let digest_ok = head_lock
                .constitution_blake3
                .as_deref()
                .is_some_and(|exp| crate::ipc::constant_time_eq(actual.as_bytes(), exp.as_bytes()));
            if !digest_ok {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis/constitution.yaml` drifted from committed policy.lock.json"
                ));
            }
            Constitution::from_yaml_str(&raw).map_err(|e| {
                format!(
                    "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis/constitution.yaml` parse failed: {e}"
                )
            })
        }
        super::git_batch::GitTreeBlobOutcome::Missing => {
            if head_lock.constitution_blake3.is_some() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis/constitution.yaml` missing under committed policy.lock.json"
                ));
            }
            Ok(Constitution::default_profile())
        }
        other => Err(format!(
            "POLICY_TAMPER_DETECTED: committed `{base_oid}:_genesis/constitution.yaml` unreadable ({other:?})"
        )),
    }
}

pub(super) fn check_worktree_lock_not_weakened(
    head_lock: &PolicyLockfile,
    wt_lock: &PolicyLockfile,
) -> Result<(), String> {
    let mut downgrades = Vec::new();
    if let Err(v) = merge_policy_ratchet(&head_lock.effective_controls, &wt_lock.effective_controls)
    {
        downgrades.extend(v);
    }
    if let Some(ref base_floor) = head_lock.parent_controls_floor {
        match wt_lock.parent_controls_floor.as_ref() {
            None => downgrades
                .push("parent_controls_floor was dropped from policy.lock.json".to_string()),
            Some(cand_floor) => {
                if let Err(v) = merge_policy_ratchet(base_floor, cand_floor) {
                    downgrades.extend(v);
                }
            }
        }
        if let Err(v) = merge_policy_ratchet(base_floor, &wt_lock.effective_controls) {
            downgrades.extend(v);
        }
    }
    if !downgrades.is_empty() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: working-tree policy.lock.json weakens committed base policy: {}",
            downgrades.join("; ")
        ));
    }
    Ok(())
}

fn is_scip_assertion_mapping(map: &serde_yaml::Mapping) -> bool {
    map.get(serde_yaml::Value::String("type".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("scip_path_assertion"))
}

fn validate_single_ast_rule_metadata(
    doc_val: &serde_yaml::Value,
    inherited_enforces: Option<&[String]>,
    source_hint: &str,
    loaded_sevs: &mut BTreeMap<String, String>,
) -> Result<(), (u8, String)> {
    let Some(map) = doc_val.as_mapping() else {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("invalid policy YAML `{source_hint}`: expected mapping"),
        ));
    };
    let _ = cortex_core::yaml_rule_severity::resolve_rule_enforces(
        map,
        inherited_enforces,
        source_hint,
    )
    .map_err(|e| (CORTEX_ERR_SHALLOW_REPO, e))?;
    if is_scip_assertion_mapping(map) {
        return Ok(());
    }
    let Some(rule_val) = map.get(serde_yaml::Value::String("rule".to_string())) else {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "policy YAML `{source_hint}` is neither `scip_path_assertion` nor an `ast-grep` rule (missing `rule:`)"
            ),
        ));
    };
    let Some(rule_map) = rule_val.as_mapping() else {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!("invalid ast-grep rule in `{source_hint}`: `rule:` must be a non-empty mapping"),
        ));
    };
    const VALID_RULE_KEYS: &[&str] = &[
        "pattern",
        "kind",
        "regex",
        "all",
        "any",
        "not",
        "matches",
        "has",
        "inside",
        "precedes",
        "follows",
        "nthChild",
        "range",
    ];
    let has_valid_matcher = VALID_RULE_KEYS.iter().any(|k| {
        rule_map
            .get(serde_yaml::Value::String((*k).to_string()))
            .is_some_and(|v| !v.is_null())
    });
    if rule_map.is_empty() || !has_valid_matcher {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "invalid ast-grep rule in `{source_hint}`: `rule:` must specify at least one non-null matcher key"
            ),
        ));
    }
    let id = map
        .get(serde_yaml::Value::String("id".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("invalid ast-grep rule in `{source_hint}`: missing non-empty `id`"),
            )
        })?;
    let lang_str = map
        .get(serde_yaml::Value::String("language".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                CORTEX_ERR_SHALLOW_REPO,
                format!("invalid ast-grep rule `{id}` in `{source_hint}`: missing `language`"),
            )
        })?;
    if SupportLang::from_str(lang_str).is_err() {
        return Err((
            CORTEX_ERR_SHALLOW_REPO,
            format!(
                "invalid ast-grep rule `{id}` in `{source_hint}`: unsupported language `{lang_str}`"
            ),
        ));
    }
    let sev = match map.get(serde_yaml::Value::String("severity".to_string())) {
        None | Some(serde_yaml::Value::Null) => "hint".to_string(),
        Some(serde_yaml::Value::String(s)) => {
            let low = s.trim().to_ascii_lowercase();
            match low.as_str() {
                "error" | "warning" | "info" | "hint" | "off" | "none" => low,
                _ => {
                    return Err((
                        CORTEX_ERR_SHALLOW_REPO,
                        format!(
                            "invalid `severity` `{s}` in policy YAML `{source_hint}` (expected error/warning/info/hint/off)"
                        ),
                    ));
                }
            }
        }
        Some(_) => {
            return Err((
                CORTEX_ERR_SHALLOW_REPO,
                format!(
                    "invalid `severity` in policy YAML `{source_hint}` (must be a non-empty string or omitted/null)"
                ),
            ));
        }
    };
    if sev != "none" && sev != "off" {
        super::record_rule_severity_fail_closed(loaded_sevs, id, &sev);
    }
    Ok(())
}

pub(crate) type CleanRulesMetadata = (BTreeMap<String, String>, BTreeMap<String, String>);

/// Validate all `<base_oid>:.cortex/rules/*.yml|*.yaml` blobs for symlinks, size, UTF-8, YAML
/// syntax, Tier-1 AST & Tier-2 SCIP rule schemas, BLAKE3 digests, and effective severities in a
/// single pass without compiling tree-sitter `ast-grep` patterns.
pub(crate) fn validate_clean_tree_rules_metadata_from_git(
    batch: &mut GitBatchBlobReader,
    base_oid: &str,
) -> Result<CleanRulesMetadata, (u8, String)> {
    let yaml_paths = batch.list_yaml_files(base_oid, ".cortex/rules")?;
    let mut rules_blake3 = BTreeMap::new();
    let mut loaded_sevs = BTreeMap::new();

    for rel in yaml_paths {
        let raw_yaml = load_git_policy_yaml_strict(batch, base_oid, &rel)?;
        let rule_key = rel.strip_prefix(".cortex/rules/").unwrap_or(&rel).to_string();
        rules_blake3.insert(rule_key, blake3::hash(raw_yaml.as_bytes()).to_hex().to_string());
        let hint = format!("{base_oid}:{rel}");
        if raw_yaml.len() > cortex_core::MAX_POLICY_RULE_YAML_BYTES {
            return Err((
                CORTEX_ERR_SHALLOW_REPO,
                format!(
                    "policy rule `{hint}` exceeds {} bytes limit",
                    cortex_core::MAX_POLICY_RULE_YAML_BYTES
                ),
            ));
        }
        let mut has_scip_doc = false;
        for doc_res in serde_yaml::Deserializer::from_str(&raw_yaml) {
            let val: serde_yaml::Value = serde::Deserialize::deserialize(doc_res)
                .map_err(|e| (CORTEX_ERR_SHALLOW_REPO, format!("YAML syntax error in `{hint}`: {e}")))?;
            if val.is_null() {
                continue;
            }
            if let Some(map) = val.as_mapping()
                && cortex_core::yaml_rule_severity::is_hybrid_rules_wrapper_mapping(map)
            {
                return Err((
                    CORTEX_ERR_SHALLOW_REPO,
                    format!(
                        "ambiguous policy YAML `{hint}` cannot mix wrapper `rules:` with standalone `rule`/`language`/`type: scip_path_assertion` fields"
                    ),
                ));
            }
            if let Some(map) = val.as_mapping()
                && let Some(rules_val) = map.get(serde_yaml::Value::String("rules".to_string()))
                && !rules_val.is_null()
            {
                let Some(seq) = rules_val.as_sequence() else {
                    return Err((
                        CORTEX_ERR_SHALLOW_REPO,
                        format!("`rules` in `{hint}` must be a YAML sequence"),
                    ));
                };
                let wrapper_enforces =
                    cortex_core::yaml_rule_severity::parse_rule_enforces_field(map, &hint)
                        .map_err(|e| (CORTEX_ERR_SHALLOW_REPO, e))?;
                for item in seq {
                    if item.as_mapping().is_some_and(is_scip_assertion_mapping) {
                        has_scip_doc = true;
                    } else {
                        validate_single_ast_rule_metadata(
                            item,
                            wrapper_enforces.as_deref(),
                            &hint,
                            &mut loaded_sevs,
                        )?;
                    }
                }
            } else if val.as_mapping().is_some_and(is_scip_assertion_mapping) {
                has_scip_doc = true;
            } else {
                validate_single_ast_rule_metadata(&val, None, &hint, &mut loaded_sevs)?;
            }
        }
        if has_scip_doc {
            let scip_rules = cortex_core::load_scip_assertions_from_yaml_str(&raw_yaml, &hint)
                .map_err(|e| (CORTEX_ERR_SHALLOW_REPO, e))?;
            for r in scip_rules {
                super::record_rule_severity_fail_closed(&mut loaded_sevs, &r.id, &r.severity);
            }
        }
    }
    Ok((rules_blake3, loaded_sevs))
}
