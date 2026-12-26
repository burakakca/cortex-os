//! Rule-to-ADR `enforces:` health diagnostics (`RULE_DANGLING_ADR_LINK`,
//! `RULE_ENFORCES_RETIRED_ADR`, `RULE_ENFORCES_PROVISIONAL_ADR`, `ADR_VERIFIED_BY_MISMATCH`)
//! and `H12`-safe enforcement badge computation (`ADR-20261226-029805`).

#![forbid(unsafe_code)]

use super::db_sync::DbSyncOutcome;
use super::lifecycle::LedgerDeprecatedMeta;
use super::workspace_files::WorkspaceContext;
use super::{
    AdrEnforcementBadge, AdrHealthFinding, AdrHealthSeverity, CODE_ADR_VERIFIED_BY_MISMATCH,
    CODE_RULE_DANGLING_ADR_LINK, CODE_RULE_ENFORCES_PROVISIONAL_ADR,
    CODE_RULE_ENFORCES_RETIRED_ADR, DbSyncStatus, ParsedLocalAdr,
};
use crate::schema::{EpistemicStatus, Sensitivity};
use crate::yaml_rule_severity::{RuleEnforcementTier, WorkspaceRuleItem};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

pub(crate) struct EnforcementHealthInput<'a> {
    pub(crate) parsed_adrs: &'a [ParsedLocalAdr],
    pub(crate) visible_docs_adr_uids: &'a HashSet<String>,
    pub(crate) superseded_on_disk: &'a HashSet<String>,
    pub(crate) ledger_deprecated_visible_meta: &'a HashMap<String, LedgerDeprecatedMeta>,
    pub(crate) ws_ctx: &'a WorkspaceContext,
    pub(crate) db_outcome: &'a DbSyncOutcome,
    pub(crate) strictly_local: bool,
}

struct VisibleAdrPartitions {
    sealed_visible_docs_uids: HashSet<String>,
    unsealed_or_broken_docs_uids: HashSet<String>,
    active_sealed_uid_by_upper: HashMap<String, String>,
    axiom_uid_by_upper: HashMap<String, String>,
}

fn partition_visible_targets(input: &EnforcementHealthInput<'_>) -> VisibleAdrPartitions {
    let mut sealed_visible_docs_uids = HashSet::new();
    let mut unsealed_or_broken_docs_uids = HashSet::new();
    let mut active_sealed_uid_by_upper = HashMap::new();

    for item in input.parsed_adrs {
        if !input.strictly_local && item.effective_sensitivity == Sensitivity::LocalOnly {
            continue;
        }
        let up = item.uid.to_ascii_uppercase();
        let is_sealed_status = matches!(
            item.frontmatter.epistemic_status,
            Some(EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional)
        );
        if !item.has_broken_stamp && is_sealed_status {
            sealed_visible_docs_uids.insert(up.clone());
        } else {
            unsealed_or_broken_docs_uids.insert(up.clone());
        }
        if item.is_active_sealed {
            active_sealed_uid_by_upper
                .entry(up)
                .or_insert_with(|| item.uid.clone());
        }
    }

    let mut axiom_uid_by_upper = HashMap::new();
    for ax in &input.ws_ctx.constitution_axioms {
        let trimmed = ax.id.trim();
        if !trimmed.is_empty() {
            axiom_uid_by_upper
                .entry(trimmed.to_ascii_uppercase())
                .or_insert_with(|| trimmed.to_string());
        }
    }

    VisibleAdrPartitions {
        sealed_visible_docs_uids,
        unsealed_or_broken_docs_uids,
        active_sealed_uid_by_upper,
        axiom_uid_by_upper,
    }
}

fn is_visible_retired_target(
    target_up: &str,
    input: &EnforcementHealthInput<'_>,
) -> bool {
    input.ledger_deprecated_visible_meta.contains_key(target_up)
        || input.db_outcome.deprecated_or_archived_uids.contains(target_up)
        || (input.superseded_on_disk.contains(target_up)
            && (input.visible_docs_adr_uids.contains(target_up)
                || input.db_outcome.known_db_uids.contains(target_up)))
}

fn is_visible_provisional_or_broken_target(
    target_up: &str,
    parts: &VisibleAdrPartitions,
    input: &EnforcementHealthInput<'_>,
) -> bool {
    if parts.unsealed_or_broken_docs_uids.contains(target_up) {
        return true;
    }
    if input.ws_ctx.external_decision_uids.contains(target_up)
        && !parts.sealed_visible_docs_uids.contains(target_up)
        && !input.db_outcome.eligible_depends_on_db_uids.contains(target_up)
    {
        return true;
    }
    input.db_outcome.provisional_db_uids.contains(target_up)
        && !parts.sealed_visible_docs_uids.contains(target_up)
}

fn build_enforcement_badges(
    blocking_by_upper: BTreeMap<String, BTreeSet<String>>,
    advisory_by_upper: BTreeMap<String, BTreeSet<String>>,
    parts: &VisibleAdrPartitions,
    input: &EnforcementHealthInput<'_>,
) -> Vec<AdrEnforcementBadge> {
    let db_checked = input.db_outcome.status == DbSyncStatus::Checked;
    let all_targets: BTreeSet<String> = blocking_by_upper
        .keys()
        .chain(advisory_by_upper.keys())
        .cloned()
        .collect();

    let mut badges = Vec::new();
    for up in all_targets {
        if is_visible_retired_target(&up, input) {
            continue;
        }
        let display_uid = if let Some(u) = parts.active_sealed_uid_by_upper.get(&up) {
            u.clone()
        } else if let Some(ax) = parts.axiom_uid_by_upper.get(&up) {
            ax.clone()
        } else if db_checked {
            let Some(u) = input.db_outcome.eligible_decision_uid_by_upper.get(&up) else {
                continue;
            };
            u.clone()
        } else {
            continue;
        };

        let blocking_set = blocking_by_upper.get(&up).cloned().unwrap_or_default();
        let advisory_vec: Vec<String> = advisory_by_upper
            .get(&up)
            .into_iter()
            .flatten()
            .filter(|rid| !blocking_set.contains(*rid))
            .cloned()
            .collect();
        let enforcing_vec: Vec<String> = blocking_set.into_iter().collect();

        if enforcing_vec.is_empty() && advisory_vec.is_empty() {
            continue;
        }
        let (badge, status) = if !enforcing_vec.is_empty() {
            ("Enforced in CI".to_string(), "enforced_in_ci".to_string())
        } else {
            ("Advisory".to_string(), "advisory".to_string())
        };
        badges.push(AdrEnforcementBadge {
            uid: display_uid,
            badge,
            status,
            enforcing_rules: enforcing_vec,
            advisory_rules: advisory_vec,
        });
    }
    badges.sort_by(|a, b| a.uid.cmp(&b.uid));
    badges
}

fn check_verified_by_mismatches(
    parsed_adrs: &[ParsedLocalAdr],
    rules: &[WorkspaceRuleItem],
    findings: &mut Vec<AdrHealthFinding>,
) {
    let mut rules_by_id: HashMap<&str, Vec<&WorkspaceRuleItem>> = HashMap::new();
    for rule in rules {
        rules_by_id.entry(rule.id.as_str()).or_default().push(rule);
    }

    for adr in parsed_adrs {
        if !adr.is_active_sealed {
            continue;
        }
        for raw_rule_id in &adr.frontmatter.verified_by {
            let rule_id = raw_rule_id.trim();
            if rule_id.is_empty() {
                continue;
            }
            let Some(matching) = rules_by_id.get(rule_id) else {
                continue;
            };
            let enforced_by_active = matching.iter().any(|r| {
                r.enforcement_tier != RuleEnforcementTier::Off
                    && r.enforces
                        .iter()
                        .any(|u| u.eq_ignore_ascii_case(&adr.uid))
            });
            if enforced_by_active {
                continue;
            }
            let msg = if matching
                .iter()
                .all(|r| r.enforcement_tier == RuleEnforcementTier::Off)
            {
                format!(
                    "verified_by rule `{rule_id}` has disabled effective severity (`off`)"
                )
            } else {
                format!(
                    "verified_by rule `{rule_id}` does not declare active `enforces:` targeting `{}`",
                    adr.uid
                )
            };
            findings.push(AdrHealthFinding {
                code: CODE_ADR_VERIFIED_BY_MISMATCH.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(adr.uid.clone()),
                related_uid: Some(rule_id.to_string()),
                path: Some(adr.rel_path.clone()),
                message: msg,
            });
        }
    }
}

/// Evaluate rule `enforces:` links, ADR `verified_by:` parity, and active `Enforced in CI` /
/// `Advisory` coverage badges strictly against egress-visible targets (`H12` zero-oracle).
pub(crate) fn evaluate_rule_enforcement_health(
    input: &EnforcementHealthInput<'_>,
    findings: &mut Vec<AdrHealthFinding>,
) -> Vec<AdrEnforcementBadge> {
    let parts = partition_visible_targets(input);
    let db_checked = input.db_outcome.status == DbSyncStatus::Checked;
    let mut blocking_by_upper: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut advisory_by_upper: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for rule in &input.ws_ctx.rules {
        for target in &rule.enforces {
            let target_up = target.to_ascii_uppercase();
            if is_visible_retired_target(&target_up, input) {
                findings.push(AdrHealthFinding {
                    code: CODE_RULE_ENFORCES_RETIRED_ADR.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(rule.id.clone()),
                    related_uid: Some(target.clone()),
                    path: Some(rule.source_path.clone()),
                    message: format!(
                        "rule `{}` declares `enforces:` target `{target}` which is retired (superseded or deprecated)",
                        rule.id
                    ),
                });
                continue;
            }
            if is_visible_provisional_or_broken_target(&target_up, &parts, input) {
                findings.push(AdrHealthFinding {
                    code: CODE_RULE_ENFORCES_PROVISIONAL_ADR.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(rule.id.clone()),
                    related_uid: Some(target.clone()),
                    path: Some(rule.source_path.clone()),
                    message: format!(
                        "rule `{}` declares `enforces:` target `{target}` which is unsealed (PROVISIONAL), vetoed, or has a broken stamp",
                        rule.id
                    ),
                });
                continue;
            }
            let is_valid_active = parts.sealed_visible_docs_uids.contains(&target_up)
                || input.ws_ctx.constitution_axiom_ids.contains(&target_up)
                || input.db_outcome.eligible_depends_on_db_uids.contains(&target_up);
            if !is_valid_active {
                if db_checked || target_up.starts_with("ADR-") || target_up.starts_with("AX-") {
                    findings.push(AdrHealthFinding {
                        code: CODE_RULE_DANGLING_ADR_LINK.to_string(),
                        severity: AdrHealthSeverity::Warning,
                        uid: Some(rule.id.clone()),
                        related_uid: Some(target.clone()),
                        path: Some(rule.source_path.clone()),
                        message: format!(
                            "rule `{}` declares `enforces:` target `{target}` which does not resolve to any visible ADR or axiom",
                            rule.id
                        ),
                    });
                }
                continue;
            }
            match rule.enforcement_tier {
                RuleEnforcementTier::Blocking => {
                    blocking_by_upper
                        .entry(target_up)
                        .or_default()
                        .insert(rule.id.clone());
                }
                RuleEnforcementTier::Advisory => {
                    advisory_by_upper
                        .entry(target_up)
                        .or_default()
                        .insert(rule.id.clone());
                }
                RuleEnforcementTier::Off => {}
            }
        }
    }

    check_verified_by_mismatches(input.parsed_adrs, &input.ws_ctx.rules, findings);
    build_enforcement_badges(blocking_by_upper, advisory_by_upper, &parts, input)
}
