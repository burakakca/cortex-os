//! Single Source of Truth (SSOT) for YAML policy rule severity resolution and `rules: [...]`
//! sequence unwrapping across Tier-1 `ast-grep` rules and Tier-2 `scip_path_assertion` contracts
//! (`ADR-0025` §2.4).

#![forbid(unsafe_code)]

pub mod enforces;
pub mod inventory;

pub use enforces::{
    MAX_RULE_ENFORCES_UIDS, RuleEnforcementTier, classify_rule_enforcement_tier,
    collect_yaml_rule_entries_with_enforces, effective_rule_severity_with_lock,
    is_hybrid_rules_wrapper_mapping, parse_rule_enforces_field, prepare_ast_grep_yaml_from_str,
    resolve_rule_enforces, rule_enforcement_severity_rank, strip_cortex_keys_for_ast_grep,
};
pub use inventory::{
    MAX_RULE_INVENTORY_FILE_BYTES, MAX_RULE_INVENTORY_FILES_CAP, MAX_RULE_INVENTORY_WALK_DEPTH,
    RuleInventoryError, WorkspaceRuleItem, scan_workspace_rule_inventory_nofollow,
    scan_workspace_rule_inventory_nofollow_current_euid,
};

use serde::Deserialize;

/// Sentinel returned by [`effective_yaml_rule_severity`] when a YAML rule specifies an empty,
/// whitespace-only, or non-string `severity:` value so callers fail closed.
pub const INVALID_YAML_RULE_SEVERITY: &str = "<invalid>";

/// Return `true` iff `map` declares `type: scip_path_assertion` (case-insensitive).
pub fn is_scip_path_assertion_mapping(map: &serde_yaml::Mapping) -> bool {
    map.get(serde_yaml::Value::String("type".to_string()))
        .and_then(serde_yaml::Value::as_str)
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("scip_path_assertion"))
}

/// Resolve the canonical effective severity string for a YAML policy rule mapping (`ADR-0025` §2.4):
/// - Omitted (`None`) or explicit `null` (`Null`): `"block"` for Tier-2 `scip_path_assertion`,
///   otherwise `"hint"` for Tier-1 AST rules.
/// - Non-empty string: trimmed and ASCII-lowercased.
/// - Empty/whitespace-only string or non-string YAML value: [`INVALID_YAML_RULE_SEVERITY`] (`"<invalid>"`).
pub fn effective_yaml_rule_severity(map: &serde_yaml::Mapping) -> String {
    match map.get(serde_yaml::Value::String("severity".to_string())) {
        None | Some(serde_yaml::Value::Null) => {
            if is_scip_path_assertion_mapping(map) {
                "block".to_string()
            } else {
                "hint".to_string()
            }
        }
        Some(serde_yaml::Value::String(s)) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                INVALID_YAML_RULE_SEVERITY.to_string()
            } else {
                trimmed.to_ascii_lowercase()
            }
        }
        Some(_) => INVALID_YAML_RULE_SEVERITY.to_string(),
    }
}

/// Unwrap either a single YAML rule mapping or a wrapper mapping containing `rules: [...]`,
/// failing closed on hybrid wrapper/standalone mappings or non-sequence non-null `rules:`.
pub fn collect_yaml_rule_mappings<'a>(
    val: &'a serde_yaml::Value,
    source_hint: &str,
) -> Result<Vec<&'a serde_yaml::Mapping>, String> {
    if val.is_null() {
        return Ok(Vec::new());
    }
    let Some(map) = val.as_mapping() else {
        return Ok(Vec::new());
    };
    if is_hybrid_rules_wrapper_mapping(map) {
        return Err(format!(
            "ambiguous policy YAML `{source_hint}` cannot mix wrapper `rules:` with standalone `rule`/`language`/`type: scip_path_assertion` fields"
        ));
    }
    if let Some(rules_val) = map.get(serde_yaml::Value::String("rules".to_string()))
        && !rules_val.is_null()
    {
        let Some(seq) = rules_val.as_sequence() else {
            return Err(format!(
                "`rules` in `{source_hint}` must be a YAML sequence"
            ));
        };
        let mut out = Vec::with_capacity(seq.len());
        for item in seq {
            let Some(sub) = item.as_mapping() else {
                return Err(format!(
                    "item inside `rules:` in `{source_hint}` must be a YAML mapping"
                ));
            };
            out.push(sub);
        }
        Ok(out)
    } else {
        Ok(vec![map])
    }
}

/// Extract `(rule_id, effective_severity)` pairs across all YAML documents (`---`) and nested
/// `rules: [...]` sequences in `raw_yaml`, failing closed on malformed YAML.
pub fn extract_yaml_rule_severities_from_str(
    raw_yaml: &str,
    source_hint: &str,
) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for doc_res in serde_yaml::Deserializer::from_str(raw_yaml) {
        let val = serde_yaml::Value::deserialize(doc_res)
            .map_err(|e| format!("YAML syntax error in `{source_hint}`: {e}"))?;
        for map in collect_yaml_rule_mappings(&val, source_hint)? {
            let Some(id) = map
                .get(serde_yaml::Value::String("id".to_string()))
                .and_then(serde_yaml::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            out.push((id.to_string(), effective_yaml_rule_severity(map)));
        }
    }
    Ok(out)
}

pub(crate) fn normalize_scip_assertion_mapping(
    map: &serde_yaml::Mapping,
    source_hint: &str,
) -> Result<Option<serde_yaml::Value>, String> {
    if !is_scip_path_assertion_mapping(map) {
        return Ok(None);
    }
    let sev = effective_yaml_rule_severity(map);
    if sev == INVALID_YAML_RULE_SEVERITY {
        return Err(format!(
            "invalid `severity` in scip_path_assertion `{source_hint}`"
        ));
    }
    let mut norm = map.clone();
    norm.remove(serde_yaml::Value::String("enforces".to_string()));
    norm.insert(
        serde_yaml::Value::String("severity".to_string()),
        serde_yaml::Value::String(sev),
    );
    Ok(Some(serde_yaml::Value::Mapping(norm)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_map(raw: &str) -> serde_yaml::Mapping {
        serde_yaml::from_str::<serde_yaml::Value>(raw)
            .expect("yaml")
            .as_mapping()
            .expect("mapping")
            .clone()
    }

    #[test]
    fn omitted_null_blank_and_non_string_severities_resolve_deterministically() {
        assert_eq!(
            effective_yaml_rule_severity(&parse_map("id: r1\nlanguage: Rust\n")),
            "hint"
        );
        assert_eq!(
            effective_yaml_rule_severity(&parse_map("id: r1\nseverity: null\n")),
            "hint"
        );
        assert_eq!(
            effective_yaml_rule_severity(&parse_map("id: s1\ntype: scip_path_assertion\n")),
            "block"
        );
        assert_eq!(
            effective_yaml_rule_severity(&parse_map(
                "id: s1\ntype: scip_path_assertion\nseverity: ~\n"
            )),
            "block"
        );
        assert_eq!(
            effective_yaml_rule_severity(&parse_map("id: r1\nseverity: \"  ERROR \"\n")),
            "error"
        );
        for bad in [
            "id: r1\nseverity: \"\"\n",
            "id: r1\nseverity: \"   \"\n",
            "id: r1\nseverity: 42\n",
            "id: r1\nseverity: true\n",
            "id: r1\nseverity: [error]\n",
            "id: s1\ntype: scip_path_assertion\nseverity: \"  \"\n",
            "id: s1\ntype: scip_path_assertion\nseverity: 1\n",
        ] {
            assert_eq!(
                effective_yaml_rule_severity(&parse_map(bad)),
                INVALID_YAML_RULE_SEVERITY,
                "expected <invalid> for:\n{bad}"
            );
        }
    }

    #[test]
    fn extract_handles_multidoc_and_rules_sequence() {
        let yaml = "\
id: WRAPPER
rules:
  - id: R-AST-1
    language: Rust
  - id: R-SCIP-1
    type: scip_path_assertion
---
id: R-AST-2
language: Python
severity: Warning
";
        let pairs = extract_yaml_rule_severities_from_str(yaml, "combo.yml").expect("extract");
        assert_eq!(
            pairs,
            vec![
                ("R-AST-1".to_string(), "hint".to_string()),
                ("R-SCIP-1".to_string(), "block".to_string()),
                ("R-AST-2".to_string(), "warning".to_string()),
            ]
        );

        let hybrid = "id: OUTER\nlanguage: Rust\nrule:\n  pattern: a()\nrules:\n  - id: INNER\n    language: Rust\n";
        assert!(extract_yaml_rule_severities_from_str(hybrid, "hybrid.yml").is_err());

        let bad_rules = "id: BAD\nrules: not_a_seq\n";
        assert!(extract_yaml_rule_severities_from_str(bad_rules, "bad.yml").is_err());
    }
}
