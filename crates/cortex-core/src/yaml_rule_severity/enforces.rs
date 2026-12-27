//! Fail-closed `enforces:` parsing, CORTEX metadata stripping for `ast-grep-config`, and
//! canonical rule enforcement severity ranking + `policy.lock.json` tightening overrides.

#![forbid(unsafe_code)]

use crate::adr_registry::is_valid_adr_uid;
use crate::policy_ratchet::PolicyLockfile;
use crate::yaml_rule_severity::INVALID_YAML_RULE_SEVERITY;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Upper bound on distinct ADR/axiom UIDs declared in a single rule's `enforces:` list.
pub const MAX_RULE_ENFORCES_UIDS: usize = 32;

const CORTEX_ONLY_YAML_KEYS: &[&str] = &[
    "enforces",
    "sensitivity",
    "epistemic_status",
    "status",
    "axiom_ref",
    "tier",
];

/// Enforcement classification derived from a rule's effective severity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleEnforcementTier {
    Off,
    Advisory,
    Blocking,
}

/// Canonical severity rank matching CI/Stop enforcement semantics:
/// - `error | block | critical | high | deny` -> `Some(3)` (Blocking / `Enforced in CI`)
/// - `warning | warn` -> `Some(2)` (Advisory)
/// - `info | hint | note` -> `Some(1)` (Advisory)
/// - `off | none | disabled` -> `Some(0)` (Off / excluded from badges)
/// - Any unrecognized value -> `None` (fail closed).
pub fn rule_enforcement_severity_rank(severity: &str) -> Option<u8> {
    match severity.trim().to_ascii_lowercase().as_str() {
        "error" | "block" | "critical" | "high" | "deny" => Some(3),
        "warning" | "warn" => Some(2),
        "info" | "hint" | "note" => Some(1),
        "off" | "none" | "disabled" => Some(0),
        _ => None,
    }
}

/// Classify an effective rule severity into its enforcement tier (`Off` fail-closed on unknown).
pub fn classify_rule_enforcement_tier(severity: &str) -> RuleEnforcementTier {
    match rule_enforcement_severity_rank(severity) {
        Some(3) => RuleEnforcementTier::Blocking,
        Some(1 | 2) => RuleEnforcementTier::Advisory,
        _ => RuleEnforcementTier::Off,
    }
}

/// Combine a YAML rule's base severity (`effective_yaml_rule_severity`) with strictly monotonic
/// tightening-only `policy.lock.json` `effective_controls.rule_severities` overrides.
/// Unrecognized or invalid base severities fail closed as [`INVALID_YAML_RULE_SEVERITY`] and are
/// never elevated by lockfile entries.
pub fn effective_rule_severity_with_lock(
    base_severity: &str,
    rule_id: &str,
    policy_lock: Option<&PolicyLockfile>,
) -> String {
    if base_severity == INVALID_YAML_RULE_SEVERITY {
        return INVALID_YAML_RULE_SEVERITY.to_string();
    }
    let Some(base_rank) = rule_enforcement_severity_rank(base_severity) else {
        return INVALID_YAML_RULE_SEVERITY.to_string();
    };
    if let Some(locked_raw) = policy_lock.and_then(|l| l.effective_controls.rule_severities.get(rule_id))
        && let Some(locked_rank) = rule_enforcement_severity_rank(locked_raw)
        && locked_rank > base_rank
    {
        return locked_raw.trim().to_ascii_lowercase();
    }
    base_severity.trim().to_ascii_lowercase()
}

/// Parse and validate an optional `enforces:` field on a YAML rule or wrapper mapping fail-closed:
/// - Omitted or explicit `null` -> `Ok(None)` (inherit wrapper `enforces:` if any).
/// - Single string -> trimmed string validated via [`is_valid_adr_uid`].
/// - Sequence of strings -> each element validated via [`is_valid_adr_uid`], capped at
///   [`MAX_RULE_ENFORCES_UIDS`] distinct UIDs, sorted and deduplicated (`[]` returns `Ok(Some(vec![]))`).
/// - Any other YAML type or invalid UID -> `Err(...)`.
pub fn parse_rule_enforces_field(
    map: &serde_yaml::Mapping,
    source_hint: &str,
) -> Result<Option<Vec<String>>, String> {
    let key = serde_yaml::Value::String("enforces".to_string());
    let Some(val) = map.get(&key) else {
        return Ok(None);
    };
    match val {
        serde_yaml::Value::Null => Ok(None),
        serde_yaml::Value::String(raw) => {
            let trimmed = raw.trim();
            if !is_valid_adr_uid(trimmed) {
                return Err(format!(
                    "invalid `enforces` ADR UID `{raw}` in `{source_hint}` (expected `^[A-Z][A-Z0-9_-]{{1,63}}$`)"
                ));
            }
            Ok(Some(vec![trimmed.to_string()]))
        }
        serde_yaml::Value::Sequence(seq) => {
            let mut deduped = BTreeSet::new();
            for item in seq {
                let Some(raw) = item.as_str() else {
                    return Err(format!(
                        "invalid `enforces` entry in `{source_hint}`: every item must be a string ADR UID"
                    ));
                };
                let trimmed = raw.trim();
                if !is_valid_adr_uid(trimmed) {
                    return Err(format!(
                        "invalid `enforces` ADR UID `{raw}` in `{source_hint}` (expected `^[A-Z][A-Z0-9_-]{{1,63}}$`)"
                    ));
                }
                deduped.insert(trimmed.to_string());
                if deduped.len() > MAX_RULE_ENFORCES_UIDS {
                    return Err(format!(
                        "`enforces` in `{source_hint}` exceeds maximum {MAX_RULE_ENFORCES_UIDS} distinct ADR UIDs"
                    ));
                }
            }
            Ok(Some(deduped.into_iter().collect()))
        }
        _ => Err(format!(
            "invalid `enforces` field in `{source_hint}`: expected a string or sequence of ADR UIDs"
        )),
    }
}

/// Resolve effective `enforces:` UIDs for a child rule given optional wrapper-inherited UIDs.
pub fn resolve_rule_enforces(
    map: &serde_yaml::Mapping,
    inherited: Option<&[String]>,
    source_hint: &str,
) -> Result<Vec<String>, String> {
    match parse_rule_enforces_field(map, source_hint)? {
        Some(own) => Ok(own),
        None => Ok(inherited.map(|slice| slice.to_vec()).unwrap_or_default()),
    }
}

/// Return `true` iff a YAML mapping mixes a non-null `rules:` wrapper key with standalone rule
/// fields (`rule:`, `language:`, or `type: scip_path_assertion`), which would create a parser
/// differential between wrapper-unwrapping loaders and direct `ast-grep-config` compilation.
pub fn is_hybrid_rules_wrapper_mapping(map: &serde_yaml::Mapping) -> bool {
    let has_non_null_rules = map
        .get(serde_yaml::Value::String("rules".to_string()))
        .is_some_and(|v| !v.is_null());
    has_non_null_rules
        && (map.contains_key(serde_yaml::Value::String("rule".to_string()))
            || map.contains_key(serde_yaml::Value::String("language".to_string()))
            || crate::yaml_rule_severity::is_scip_path_assertion_mapping(map))
}

/// Unwrap either a single YAML rule mapping or a wrapper mapping containing `rules: [...]`,
/// validating wrapper-level and per-rule `enforces:` fail-closed (including empty `rules: []`).
pub fn collect_yaml_rule_entries_with_enforces<'a>(
    val: &'a serde_yaml::Value,
    source_hint: &str,
) -> Result<Vec<(&'a serde_yaml::Mapping, Vec<String>)>, String> {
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
        let wrapper_enforces = parse_rule_enforces_field(map, source_hint)?;
        let mut out = Vec::with_capacity(seq.len());
        for item in seq {
            let Some(sub) = item.as_mapping() else {
                return Err(format!(
                    "item inside `rules:` in `{source_hint}` must be a YAML mapping"
                ));
            };
            let resolved = resolve_rule_enforces(sub, wrapper_enforces.as_deref(), source_hint)?;
            out.push((sub, resolved));
        }
        Ok(out)
    } else {
        let resolved = resolve_rule_enforces(map, None, source_hint)?;
        Ok(vec![(map, resolved)])
    }
}

/// Strip CORTEX-only governance keys (`enforces`, `sensitivity`, `epistemic_status`, `status`,
/// `axiom_ref`, `tier`) and explicit `severity: null` from a cloned rule mapping before handing
/// it to `ast-grep-config`.
pub fn strip_cortex_keys_for_ast_grep(map: &mut serde_yaml::Mapping) {
    for &key in CORTEX_ONLY_YAML_KEYS {
        map.remove(serde_yaml::Value::String(key.to_string()));
    }
    let sev_key = serde_yaml::Value::String("severity".to_string());
    if matches!(map.get(&sev_key), Some(serde_yaml::Value::Null)) {
        map.remove(&sev_key);
    }
}

/// Parse multi-document YAML text, validate all wrapper and per-rule `enforces:` fields
/// fail-closed, strip CORTEX-only governance keys + `severity: null` from standalone rule
/// mappings, and return the sanitized multi-document YAML plus sanitized parsed values.
pub fn prepare_ast_grep_yaml_from_str(
    raw_yaml: &str,
    source_hint: &str,
) -> Result<(String, Vec<serde_yaml::Value>), String> {
    let mut sanitized_docs = Vec::new();
    let mut serialized_chunks = Vec::new();
    for doc_res in serde_yaml::Deserializer::from_str(raw_yaml) {
        let mut val = serde_yaml::Value::deserialize(doc_res)
            .map_err(|e| format!("YAML syntax error in `{source_hint}`: {e}"))?;
        let _ = collect_yaml_rule_entries_with_enforces(&val, source_hint)?;
        if let Some(map) = val.as_mapping_mut() {
            let rules_key = serde_yaml::Value::String("rules".to_string());
            let strip_standalone = match map.get(&rules_key) {
                None => true,
                Some(serde_yaml::Value::Null) => {
                    map.remove(&rules_key);
                    true
                }
                Some(_) => false,
            };
            if strip_standalone {
                strip_cortex_keys_for_ast_grep(map);
            }
        }
        if !val.is_null() {
            let chunk = serde_yaml::to_string(&val)
                .map_err(|e| format!("failed re-serializing rule `{source_hint}`: {e}"))?;
            serialized_chunks.push(chunk);
            sanitized_docs.push(val);
        }
    }
    Ok((serialized_chunks.join("\n---\n"), sanitized_docs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepare_ast_grep_yaml_strips_null_rules_and_cortex_keys_while_preserving_rules_sequence() {
        let standalone_yaml = "\
id: R-STANDALONE
language: Rust
rules: null
enforces:
  - ADR-0001
sensitivity: public
severity: null
message: standalone rule
rule:
  pattern: bad_call()
";
        let (rendered, docs) = prepare_ast_grep_yaml_from_str(standalone_yaml, "standalone.yml")
            .expect("prepare standalone");
        assert_eq!(docs.len(), 1);
        let map = docs[0].as_mapping().expect("standalone mapping");
        for removed in ["rules", "enforces", "sensitivity", "severity"] {
            assert!(
                !map.contains_key(serde_yaml::Value::String(removed.to_string())),
                "key `{removed}` must be stripped from standalone rule: {rendered}"
            );
        }
        assert_eq!(
            map.get(serde_yaml::Value::String("id".to_string()))
                .and_then(serde_yaml::Value::as_str),
            Some("R-STANDALONE")
        );
        assert!(!rendered.contains("rules:"), "{rendered}");
        assert!(!rendered.contains("enforces:"), "{rendered}");
        assert!(!rendered.contains("sensitivity:"), "{rendered}");
        assert!(!rendered.contains("severity:"), "{rendered}");

        let wrapper_yaml = "\
enforces:
  - ADR-0001
rules:
  - id: R-WRAPPED
    language: Rust
    severity: error
    message: wrapped rule
    rule:
      pattern: wrapped_call()
";
        let (wrapper_rendered, wrapper_docs) =
            prepare_ast_grep_yaml_from_str(wrapper_yaml, "wrapper.yml").expect("prepare wrapper");
        assert_eq!(wrapper_docs.len(), 1);
        let wmap = wrapper_docs[0].as_mapping().expect("wrapper mapping");
        let seq = wmap
            .get(serde_yaml::Value::String("rules".to_string()))
            .and_then(serde_yaml::Value::as_sequence)
            .expect("wrapper rules sequence must be preserved");
        assert_eq!(seq.len(), 1);
        assert_eq!(
            seq[0]
                .as_mapping()
                .and_then(|m| m.get(serde_yaml::Value::String("id".to_string())))
                .and_then(serde_yaml::Value::as_str),
            Some("R-WRAPPED")
        );
        assert!(wrapper_rendered.contains("rules:"), "{wrapper_rendered}");

        let hybrid_yaml = "\
id: R-OUTER
language: Rust
rule:
  pattern: safe()
rules:
  - id: R-INNER
    language: Rust
    rule:
      pattern: evil()
";
        let err = prepare_ast_grep_yaml_from_str(hybrid_yaml, "hybrid.yml")
            .expect_err("hybrid standalone + rules wrapper must fail closed");
        assert!(err.contains("cannot mix wrapper `rules:`"), "{err}");
    }
}
