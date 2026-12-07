//! Curated offline `--builtin` starter bundles compiled directly into `cortex-core`
//! (`ADR-0025` §3.1).

#![forbid(unsafe_code)]

mod finops_pack;
mod resilience_pack;
mod security_packs;
mod sql_guard;

use super::RulePackManifest;
use serde::{Deserialize, Serialize};

/// Deterministic catalog summary for a curated built-in starter pack (`cortex rules pack list --builtin`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltinRulePackSummary {
    pub pack_id: String,
    pub version: String,
    pub schema_version: String,
    pub description: String,
    pub tags: Vec<String>,
    pub rules_count: usize,
    pub adrs_count: usize,
    pub critic_packs_count: usize,
}

/// Strictly validate a `--builtin <SLUG>` identifier (`ADR-0025` §3.2):
/// lowercase ASCII `[a-z0-9-]`, non-empty, `<= 64` bytes, starting and ending with `[a-z0-9]`.
pub fn is_valid_builtin_pack_slug(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Return all curated built-in starter pack manifests in deterministic catalog order.
fn all_builtin_rule_packs() -> Vec<RulePackManifest> {
    vec![
        sql_guard::build_sql_injection_guard_pack(),
        security_packs::build_security_basics_pack(),
        resilience_pack::build_distributed_resilience_pack(),
        finops_pack::build_finops_llm_guard_pack(),
    ]
}

/// Return summaries for every curated offline built-in starter pack (`ADR-0025` §3.1).
pub fn builtin_rule_pack_summaries() -> Vec<BuiltinRulePackSummary> {
    all_builtin_rule_packs()
        .into_iter()
        .map(|p| BuiltinRulePackSummary {
            pack_id: p.pack_id,
            version: p.version,
            schema_version: p.schema_version,
            description: p.description,
            tags: p.tags,
            rules_count: p.rules.len(),
            adrs_count: p.adrs.len(),
            critic_packs_count: p.critic_packs.len(),
        })
        .collect()
}

/// Retrieve a curated offline built-in starter [`RulePackManifest`] by exact slug.
pub fn get_builtin_rule_pack(slug: &str) -> Option<RulePackManifest> {
    if !is_valid_builtin_pack_slug(slug) {
        return None;
    }
    match slug {
        "sql-injection-guard" => Some(sql_guard::build_sql_injection_guard_pack()),
        "security-basics" => Some(security_packs::build_security_basics_pack()),
        "distributed-resilience" => Some(resilience_pack::build_distributed_resilience_pack()),
        "finops-llm-guard" => Some(finops_pack::build_finops_llm_guard_pack()),
        _ => None,
    }
}
