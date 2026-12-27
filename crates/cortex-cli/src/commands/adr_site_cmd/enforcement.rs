//! Rule-to-ADR enforcement badge projection and case-insensitive SQLite portal row merging
//! for `cortex adr site` (`ADR-20261226-029805`).

#![forbid(unsafe_code)]

use super::rules_io::escape_html;
use super::{PortalAdrItem, SqlitePortalRow, convert_sqlite_portal_row};
use cortex_admin::AdminRuleItem;
use cortex_core::yaml_rule_severity::{RuleEnforcementTier, classify_rule_enforcement_tier};
use std::collections::{BTreeMap, BTreeSet};

/// Merge verified SQLite rows into the portal ADR map case-insensitively:
/// - Ineligible SQLite rows (`DEPRECATED`, `PROVISIONAL`, `local_only`) exclude the UID and
///   evict any prior Markdown entry.
/// - Eligible SQLite rows upgrade any `UNVERIFIED_STAMP_ONLY` solo Markdown placeholder to
///   `HUMAN_VERIFIED` (`source: "sqlite"`), carrying over verified solo-ledger review/contest
///   badges when SQLite lacks them.
pub(super) fn merge_sqlite_portal_rows(
    rows: Vec<SqlitePortalRow>,
    solo_ledger_verified: bool,
    by_uid: &mut BTreeMap<String, PortalAdrItem>,
    excluded_upper_uids: &mut BTreeSet<String>,
) {
    for row in rows {
        let upper = row.uid.to_ascii_uppercase();
        if excluded_upper_uids.contains(&upper) {
            continue;
        }
        let row_uid = row.uid.clone();
        let row_lr = row.last_reviewed_at.clone();
        let row_cs = row.contest_status.clone();
        let row_horizon = row.review_horizon_days;
        let existing_key = by_uid
            .keys()
            .find(|k| k.eq_ignore_ascii_case(&row_uid))
            .cloned();
        if let Some(mut c) = convert_sqlite_portal_row(row) {
            match existing_key {
                Some(key) => {
                    let is_unverified_solo = by_uid
                        .get(&key)
                        .is_some_and(|e| e.epistemic_status == "UNVERIFIED_STAMP_ONLY");
                    if is_unverified_solo {
                        if let Some(prev) = by_uid.remove(&key)
                            && solo_ledger_verified
                        {
                            if c.last_reviewed_at.is_none() {
                                c.last_reviewed_at = prev.last_reviewed_at;
                            }
                            if c.contest_status.is_none() {
                                c.contest_status = prev.contest_status;
                            }
                        }
                        by_uid.insert(c.uid.clone(), c);
                    } else if let Some(existing) = by_uid.get_mut(&key) {
                        if existing.last_reviewed_at.is_none() {
                            existing.last_reviewed_at = row_lr;
                        }
                        if existing.contest_status.is_none() {
                            existing.contest_status = row_cs;
                        }
                        if existing.review_horizon_days == 180 && row_horizon != 180 {
                            existing.review_horizon_days = row_horizon;
                        }
                    }
                }
                None => {
                    by_uid.insert(c.uid.clone(), c);
                }
            }
        } else {
            excluded_upper_uids.insert(upper);
            by_uid.retain(|k, _| !k.eq_ignore_ascii_case(&row_uid));
        }
    }
}

/// Attach `Enforced in CI` (`enforced_in_ci`) and `Advisory` (`advisory`) badges onto every
/// non-`VETOED` portal ADR from visible `.cortex/rules/**` entries (`off`/`none` excluded).
pub(super) fn attach_portal_enforcement_badges(
    by_uid: &mut BTreeMap<String, PortalAdrItem>,
    rules: &[AdminRuleItem],
) {
    let mut blocking_by_upper: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut advisory_by_upper: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for rule in rules {
        let tier = classify_rule_enforcement_tier(&rule.severity);
        if tier == RuleEnforcementTier::Off {
            continue;
        }
        for target in &rule.enforces {
            let target_up = target.trim().to_ascii_uppercase();
            if target_up.is_empty() {
                continue;
            }
            match tier {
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

    for adr in by_uid.values_mut() {
        if adr.stage_status.eq_ignore_ascii_case("VETOED")
            || adr.stage_status.eq_ignore_ascii_case("DEPRECATED")
            || adr.stage_status.eq_ignore_ascii_case("SUPERSEDED")
            || adr.stage_status.eq_ignore_ascii_case("REJECTED")
            || adr.epistemic_status.eq_ignore_ascii_case("VETOED")
            || adr.epistemic_status.eq_ignore_ascii_case("VANILLA_UNVERIFIED")
        {
            continue;
        }
        let up = adr.uid.to_ascii_uppercase();
        let blocking_set = blocking_by_upper.get(&up).cloned().unwrap_or_default();
        let advisory_vec: Vec<String> = advisory_by_upper
            .get(&up)
            .into_iter()
            .flatten()
            .filter(|rid| !blocking_set.contains(*rid))
            .cloned()
            .collect();
        let enforcing_vec: Vec<String> = blocking_set.into_iter().collect();

        if !enforcing_vec.is_empty() {
            adr.enforcement_status = Some("enforced_in_ci".to_string());
        } else if !advisory_vec.is_empty() {
            adr.enforcement_status = Some("advisory".to_string());
        } else {
            adr.enforcement_status = None;
        }
        adr.enforcing_rules = enforcing_vec;
        adr.advisory_rules = advisory_vec;
    }
}

/// Render static HTML fallback enforcement badges for a portal ADR card.
pub(super) fn render_enforcement_badges_html(adr: &PortalAdrItem) -> String {
    let mut out = String::new();
    if !adr.enforcing_rules.is_empty() {
        out.push_str(&format!(
            "<span class=\"badge ok\">Enforced in CI: {}</span>",
            escape_html(&adr.enforcing_rules.join(", "))
        ));
    }
    if !adr.advisory_rules.is_empty() {
        out.push_str(&format!(
            "<span class=\"badge warn\">Advisory: {}</span>",
            escape_html(&adr.advisory_rules.join(", "))
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_adr(uid: &str, epistemic: &str, stage: &str) -> PortalAdrItem {
        PortalAdrItem {
            uid: uid.to_string(),
            title: uid.to_string(),
            body: String::new(),
            epistemic_status: epistemic.to_string(),
            stage_status: stage.to_string(),
            reversibility: "one_way_door".to_string(),
            sensitivity: "public".to_string(),
            valid_from: "2026-12-26".to_string(),
            review_horizon_days: 180,
            source: "sqlite".to_string(),
            last_reviewed_at: None,
            contest_status: None,
            enforcement_status: None,
            enforcing_rules: Vec::new(),
            advisory_rules: Vec::new(),
        }
    }

    #[test]
    fn vetoed_adr_never_gets_enforcement_badge_and_mixed_tier_duplicates_dedup() {
        let mut by_uid = BTreeMap::new();
        by_uid.insert("ADR-VETO".into(), mk_adr("ADR-VETO", "VETOED", "VETOED"));
        by_uid.insert("ADR-LIVE".into(), mk_adr("ADR-LIVE", "HUMAN_VERIFIED", "ACTIVE"));
        let rules = vec![
            AdminRuleItem {
                id: "R-DUP".into(),
                kind: "ast_grep".into(),
                severity: "error".into(),
                source_path: ".cortex/rules/a.yml".into(),
                summary: "blocking".into(),
                enforces: vec!["ADR-VETO".into(), "ADR-LIVE".into()],
            },
            AdminRuleItem {
                id: "R-DUP".into(),
                kind: "ast_grep".into(),
                severity: "warning".into(),
                source_path: ".cortex/rules/b.yml".into(),
                summary: "advisory dup".into(),
                enforces: vec!["ADR-LIVE".into()],
            },
            AdminRuleItem {
                id: "R-ADV".into(),
                kind: "ast_grep".into(),
                severity: "hint".into(),
                source_path: ".cortex/rules/c.yml".into(),
                summary: "advisory".into(),
                enforces: vec!["ADR-LIVE".into()],
            },
        ];
        attach_portal_enforcement_badges(&mut by_uid, &rules);
        let vetoed = &by_uid["ADR-VETO"];
        assert!(vetoed.enforcement_status.is_none());
        assert!(vetoed.enforcing_rules.is_empty());
        let live = &by_uid["ADR-LIVE"];
        assert_eq!(live.enforcement_status.as_deref(), Some("enforced_in_ci"));
        assert_eq!(live.enforcing_rules, vec!["R-DUP"]);
        assert_eq!(live.advisory_rules, vec!["R-ADV"]);
    }
}
