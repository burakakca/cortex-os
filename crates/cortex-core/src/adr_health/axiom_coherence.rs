//! Deterministic, zero-model constitutional axiom self-consistency scanner
//! (`AXIOM_DUPLICATE_ID`, `AXIOM_UNIT_CONFLICT`, `AXIOM_NEAR_DUPLICATE`) with zero static
//! natural-language lexicons.

#![forbid(unsafe_code)]

use super::conflicts::{
    UnitBearingClause, clauses_share_subject, extract_unit_bearing_clause_from_text,
    format_unit_set, sets_conflict_for_dimension,
};
use super::workspace_files::WorkspaceContext;
use super::{
    AdrHealthFinding, AdrHealthSeverity, CODE_AXIOM_DUPLICATE_ID, CODE_AXIOM_NEAR_DUPLICATE,
    CODE_AXIOM_UNIT_CONFLICT,
};
use crate::bpe_budget::extract_distill_tokens_with_flags;
use crate::exocortex::ConstitutionAxiom;
use crate::util::{nfc_cow, normalize_unicode_lower};
use std::collections::{BTreeMap, HashSet};

const CONSTITUTION_REL_PATH: &str = "_genesis/constitution.yaml";
const MIN_AXIOM_TOKEN_CHARS: usize = 4;
const MIN_NEAR_DUP_TOKENS: usize = 4;
const NEAR_DUP_JACCARD_THRESHOLD: f64 = 0.72;
const NEAR_DUP_CONTAINMENT_THRESHOLD: f64 = 0.85;
const NEAR_DUP_MIN_SHARED_CONTAINMENT: usize = 5;

fn extract_axiom_tokens(statement: &str) -> HashSet<String> {
    let nfc = nfc_cow(statement);
    let token_map = extract_distill_tokens_with_flags(&nfc);
    token_map
        .into_iter()
        .filter_map(|(tok, (is_code, _))| {
            (is_code || tok.chars().count() >= MIN_AXIOM_TOKEN_CHARS).then_some(tok)
        })
        .collect()
}

fn normalized_statement_key(statement: &str) -> String {
    normalize_unicode_lower(statement)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Evaluate self-consistency across axioms declared in `_genesis/constitution.yaml`.
///
/// Emits advisory `Warning` findings for case-insensitive duplicate axiom IDs, conflicting
/// duration (`ms`) or byte-size (`B`) parameters on overlapping subjects, and near-duplicate
/// statements without echoing full raw axiom prose.
pub(crate) fn check_axioms_coherence(
    axioms: &[ConstitutionAxiom],
    findings: &mut Vec<AdrHealthFinding>,
) {
    if axioms.len() < 2 {
        return;
    }

    // 1. Case-insensitive duplicate axiom IDs.
    let mut id_counts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for ax in axioms {
        let trimmed = ax.id.trim();
        if !trimmed.is_empty() {
            id_counts
                .entry(trimmed.to_ascii_uppercase())
                .or_default()
                .push(trimmed.to_string());
        }
    }
    for (upper_id, ids) in &id_counts {
        if ids.len() > 1 {
            findings.push(AdrHealthFinding {
                code: CODE_AXIOM_DUPLICATE_ID.to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(upper_id.clone()),
                related_uid: None,
                path: Some(CONSTITUTION_REL_PATH.to_string()),
                message: format!(
                    "duplicate constitutional axiom id `{upper_id}` declared {} times in {CONSTITUTION_REL_PATH}",
                    ids.len()
                ),
            });
        }
    }

    let unit_clauses: Vec<Option<UnitBearingClause>> = axioms
        .iter()
        .map(|ax| extract_unit_bearing_clause_from_text(&ax.statement))
        .collect();
    let token_sets: Vec<HashSet<String>> = axioms
        .iter()
        .map(|ax| extract_axiom_tokens(&ax.statement))
        .collect();
    let norm_keys: Vec<String> = axioms
        .iter()
        .map(|ax| normalized_statement_key(&ax.statement))
        .collect();

    // 2. Pairwise unit-parameter conflict and near-duplicate overlap checks.
    for i in 0..axioms.len() {
        for j in (i + 1)..axioms.len() {
            let id_a = axioms[i].id.trim();
            let id_b = axioms[j].id.trim();
            if id_a.is_empty() || id_b.is_empty() || id_a.eq_ignore_ascii_case(id_b) {
                continue;
            }

            let mut had_unit_conflict = false;
            if let (Some(ca), Some(cb)) = (&unit_clauses[i], &unit_clauses[j])
                && clauses_share_subject(ca, cb)
            {
                if sets_conflict_for_dimension("ms", &ca.ms_values, &cb.ms_values) {
                    had_unit_conflict = true;
                    findings.push(AdrHealthFinding {
                        code: CODE_AXIOM_UNIT_CONFLICT.to_string(),
                        severity: AdrHealthSeverity::Warning,
                        uid: Some(id_a.to_string()),
                        related_uid: Some(id_b.to_string()),
                        path: Some(CONSTITUTION_REL_PATH.to_string()),
                        message: format!(
                            "conflicting duration (ms) parameter between constitutional axioms `{id_a}` and `{id_b}` ({} vs {})",
                            format_unit_set(&ca.ms_values, "ms"),
                            format_unit_set(&cb.ms_values, "ms"),
                        ),
                    });
                }
                if sets_conflict_for_dimension("B", &ca.byte_values, &cb.byte_values) {
                    had_unit_conflict = true;
                    findings.push(AdrHealthFinding {
                        code: CODE_AXIOM_UNIT_CONFLICT.to_string(),
                        severity: AdrHealthSeverity::Warning,
                        uid: Some(id_a.to_string()),
                        related_uid: Some(id_b.to_string()),
                        path: Some(CONSTITUTION_REL_PATH.to_string()),
                        message: format!(
                            "conflicting byte-size (B) parameter between constitutional axioms `{id_a}` and `{id_b}` ({} vs {})",
                            format_unit_set(&ca.byte_values, "B"),
                            format_unit_set(&cb.byte_values, "B"),
                        ),
                    });
                }
            }

            if had_unit_conflict {
                continue;
            }

            let exact_match = !norm_keys[i].is_empty() && norm_keys[i] == norm_keys[j];
            let min_len = token_sets[i].len().min(token_sets[j].len());
            if exact_match {
                findings.push(AdrHealthFinding {
                    code: CODE_AXIOM_NEAR_DUPLICATE.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(id_a.to_string()),
                    related_uid: Some(id_b.to_string()),
                    path: Some(CONSTITUTION_REL_PATH.to_string()),
                    message: format!(
                        "constitutional axioms `{id_a}` and `{id_b}` have identical normalized statements (jaccard=1.00)"
                    ),
                });
                continue;
            }
            if min_len < MIN_NEAR_DUP_TOKENS {
                continue;
            }
            let shared = token_sets[i].intersection(&token_sets[j]).count();
            if shared == 0 {
                continue;
            }
            let union = token_sets[i].len() + token_sets[j].len() - shared;
            let jaccard = (shared as f64) / (union.max(1) as f64);
            let containment = (shared as f64) / (min_len as f64);
            if jaccard >= NEAR_DUP_JACCARD_THRESHOLD
                || (containment >= NEAR_DUP_CONTAINMENT_THRESHOLD
                    && shared >= NEAR_DUP_MIN_SHARED_CONTAINMENT)
            {
                findings.push(AdrHealthFinding {
                    code: CODE_AXIOM_NEAR_DUPLICATE.to_string(),
                    severity: AdrHealthSeverity::Warning,
                    uid: Some(id_a.to_string()),
                    related_uid: Some(id_b.to_string()),
                    path: Some(CONSTITUTION_REL_PATH.to_string()),
                    message: format!(
                        "near-duplicate overlap between constitutional axioms `{id_a}` and `{id_b}` (jaccard={jaccard:.2}, containment={containment:.2}, shared_tokens={shared})"
                    ),
                });
            }
        }
    }
}

pub(crate) fn check_constitution_axiom_coherence(
    ws_ctx: &WorkspaceContext,
    findings: &mut Vec<AdrHealthFinding>,
) {
    check_axioms_coherence(&ws_ctx.constitution_axioms, findings);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exocortex::Constitution;
    use crate::policy_ratchet::{
        ConstitutionPreset, PolicyTemplateKind, build_constitution_from_template_and_preset,
    };
    use crate::schema::Reversibility;

    fn mk_ax(id: &str, statement: &str) -> ConstitutionAxiom {
        ConstitutionAxiom {
            id: id.to_string(),
            statement: statement.to_string(),
            reversibility: Reversibility::OneWayDoor,
            weight: 0.95,
            review_horizon_days: 180,
        }
    }

    #[test]
    fn detects_duplicate_id_unit_conflict_and_near_duplicate_with_si_iec_equivalence() {
        let axioms = vec![
            mk_ax("AX-001", "HTTP gateway requests must time out after 500ms."),
            mk_ax("AX-002", "HTTP gateway requests must time out after 2000ms."),
            mk_ax("AX-003", "Request payload uploads must stay under 64 KB."),
            mk_ax("AX-004", "Request payload uploads must stay under 64 KiB."),
            mk_ax("AX-005", "Request payload uploads must stay under 256 KiB."),
            mk_ax(
                "AX-006",
                "Validate OIDC session tokens before executing tenant database queries.",
            ),
            mk_ax(
                "AX-007",
                "Validate OIDC session tokens before executing tenant database queries strictly.",
            ),
            mk_ax("ax-001", "Duplicate lowercase identifier."),
        ];
        let mut findings = Vec::new();
        check_axioms_coherence(&axioms, &mut findings);

        assert!(
            findings
                .iter()
                .any(|f| f.code == CODE_AXIOM_DUPLICATE_ID && f.uid.as_deref() == Some("AX-001")),
            "expected duplicate ID warning: {findings:?}"
        );
        assert!(
            findings.iter().any(|f| {
                f.code == CODE_AXIOM_UNIT_CONFLICT
                    && f.uid.as_deref() == Some("AX-001")
                    && f.related_uid.as_deref() == Some("AX-002")
            }),
            "expected ms conflict AX-001 vs AX-002: {findings:?}"
        );
        assert!(
            !findings.iter().any(|f| {
                f.code == CODE_AXIOM_UNIT_CONFLICT
                    && f.uid.as_deref() == Some("AX-003")
                    && f.related_uid.as_deref() == Some("AX-004")
            }),
            "SI/IEC nominal-equal 64 KB vs 64 KiB must not conflict: {findings:?}"
        );
        assert!(
            findings.iter().any(|f| {
                f.code == CODE_AXIOM_UNIT_CONFLICT
                    && f.uid.as_deref() == Some("AX-003")
                    && f.related_uid.as_deref() == Some("AX-005")
            }),
            "expected byte conflict AX-003 vs AX-005: {findings:?}"
        );
        assert!(
            findings.iter().any(|f| {
                f.code == CODE_AXIOM_NEAR_DUPLICATE
                    && f.uid.as_deref() == Some("AX-006")
                    && f.related_uid.as_deref() == Some("AX-007")
            }),
            "expected near-duplicate AX-006 vs AX-007: {findings:?}"
        );
    }

    #[test]
    fn zero_false_positives_across_all_builtin_presets_and_default_profile() {
        let mut findings = Vec::new();
        check_axioms_coherence(&Constitution::default_profile().axioms, &mut findings);
        assert!(findings.is_empty(), "default_profile false positives: {findings:?}");

        for preset in ConstitutionPreset::ALL {
            for tpl in [
                PolicyTemplateKind::Startup,
                PolicyTemplateKind::Balanced,
                PolicyTemplateKind::Strict,
            ] {
                let c = build_constitution_from_template_and_preset(tpl, preset, None);
                let mut f = Vec::new();
                check_axioms_coherence(&c.axioms, &mut f);
                assert!(
                    f.is_empty(),
                    "preset={preset:?} template={tpl:?} produced unexpected warnings: {f:?}"
                );
            }
        }
    }
}
