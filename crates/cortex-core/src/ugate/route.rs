//! Language-agnostic 4-outcome U-Gate v2 router (`ADR-0008` §4, amended by `ADR-0015`;
//! bans silent `ReinforceOnly` and raw-cosine non-identical `DropDuplicate`).

#![forbid(unsafe_code)]

use super::decision_head::{DecisionHead, DecisionHeadScore, IntentClass};
use super::ingest_stage::is_unit_normalized_verbatim_match_for_uid;
use super::prefilter_structural::{
    is_authorized_uid_prefix_for_target, strip_leading_bracketed_uid_prefix,
};
use super::units::{extract_canonical_unit_params, unit_params_conflict};
use crate::schema::Sensitivity;
use serde::{Deserialize, Serialize};

/// Diagnostic/telemetry similarity threshold retained for public API compatibility (`ADR-0015` §1:
/// never used as a silent `DropDuplicate` short-circuit without canonical verbatim equivalence).
pub const UGATE_V2_NEAR_VERBATIM_THRESHOLD: f32 = 0.96;
pub const UGATE_V2_CONFLICT_THRESHOLD: f32 = 0.65;

/// Remove the `multilingual-e5-small` anisotropy floor (`0.72` -> `0.0`, `1.00` -> `1.0`).
#[inline]
pub fn normalize_e5_anisotropic_cosine(raw_cos: f32) -> f32 {
    ((raw_cos - 0.72) / 0.28).clamp(0.0, 1.0)
}

/// Calibrate raw cosine similarity given an embedder's anisotropy baseline.
#[inline]
pub fn calibrate_embedder_similarity(raw_cos: f32, anisotropy_baseline: f32) -> f32 {
    ((raw_cos - anisotropy_baseline) / (1.0 - anisotropy_baseline).max(1e-6)).clamp(0.0, 1.0)
}

#[derive(Debug, Clone, PartialEq)]
pub struct UGateCandidateMatch {
    pub uid: String,
    pub rowid_id: i64,
    pub title: String,
    pub body: String,
    pub sensitivity: Sensitivity,
    pub s_hat_cos: f32,
}

type StaticReason = &'static str;

fn deserialize_static_reason<'de, D: serde::Deserializer<'de>>(d: D) -> Result<StaticReason, D::Error> {
    const KNOWN: &[&str] = &[
        "empty_or_non_prose", "question_punctuation", "short_ack", "short_ack_cjk",
        "high_symbol_density", "neural_e5_unavailable", "decision_head_question_explain",
        "decision_head_ephemeral_task", "decision_head_chatter_ack", "decision_head_below_margin",
    ];
    let s = String::deserialize(d)?;
    Ok(KNOWN.iter().copied().find(|&k| k == s).unwrap_or("other"))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UGateV2Decision {
    /// Dropped by prefilter, `!is_neural_e5()`, or `DecisionHead` (`0` writes).
    DropNoise { #[serde(deserialize_with = "deserialize_static_reason")] reason: StaticReason, rule_score: f32 },
    /// Exact BLAKE3 hash match or canonical unit-normalized verbatim equivalence (`s_hat >= 0.65` & compatible units; `0` writes; `ADR-0015` §1, `ADR-0030` §1).
    DropDuplicate { matched_uid: String, s_hat: f32 },
    /// Novel candidate (`max(s_hat) < 0.65`): staged in Tier-2 `shadow_rule_candidates`.
    ShadowStage { rule_score: f32 },
    /// High similarity (`s_hat >= 0.65`) with phrasing or unit divergence: fail-safe Tier-1 HITL.
    EscalateConflict { related_uid: String, s_hat: f32, unit_conflict: bool, rule_score: f32 },
}

impl UGateV2Decision {
    #[inline]
    pub fn is_dropped(&self) -> bool {
        matches!(self, Self::DropNoise { .. } | Self::DropDuplicate { .. })
    }
}

/// Pure language-agnostic 4-outcome U-Gate v2 router (`ADR-0008` §4).
pub fn route_ugate_v2(
    sentence: &str,
    head_score: &DecisionHeadScore,
    head: &DecisionHead,
    top_verified_candidates: &[UGateCandidateMatch],
) -> UGateV2Decision {
    if !head.admits_standing_rule(head_score) {
        let reason = match head_score.best_class {
            IntentClass::QuestionExplain => "decision_head_question_explain",
            IntentClass::EphemeralTaskDebug => "decision_head_ephemeral_task",
            IntentClass::ChatterAck => "decision_head_chatter_ack",
            IntentClass::StandingRule => "decision_head_below_margin",
        };
        return UGateV2Decision::DropNoise { reason, rule_score: head_score.rule_prob };
    }

    let raw_event_units = extract_canonical_unit_params(sentence);
    let uid_prefix = strip_leading_bracketed_uid_prefix(sentence);
    let stripped_event_units = uid_prefix.map(|(_, stripped)| extract_canonical_unit_params(stripped));
    let mut best: Option<(&UGateCandidateMatch, bool)> = None;
    for cand in top_verified_candidates.iter().take(5) {
        let eff_event_units = match (uid_prefix, stripped_event_units.as_deref()) {
            (Some((tag_uid, _)), Some(su)) if is_authorized_uid_prefix_for_target(tag_uid, &cand.uid) => su,
            _ => raw_event_units.as_slice(),
        };
        let cand_text = if cand.title.trim().is_empty() { cand.body.clone() } else { format!("{}. {}", cand.title, cand.body) };
        let conflict = unit_params_conflict(eff_event_units, &extract_canonical_unit_params(&cand_text));
        let replace = match best {
            None => true,
            Some((prev, prev_c)) => cand.s_hat_cos > prev.s_hat_cos || ((cand.s_hat_cos - prev.s_hat_cos).abs() <= f32::EPSILON && conflict && !prev_c),
        };
        if replace { best = Some((cand, conflict)); }
    }

    let Some((top, unit_conflict)) = best else { return UGateV2Decision::ShadowStage { rule_score: head_score.rule_prob }; };
    let verbatim_eq = top.s_hat_cos >= UGATE_V2_CONFLICT_THRESHOLD
        && is_unit_normalized_verbatim_match_for_uid(sentence, &top.uid, &top.title, &top.body);
    if verbatim_eq { return UGateV2Decision::DropDuplicate { matched_uid: top.uid.clone(), s_hat: top.s_hat_cos }; }
    if top.s_hat_cos >= UGATE_V2_CONFLICT_THRESHOLD {
        return UGateV2Decision::EscalateConflict { related_uid: top.uid.clone(), s_hat: top.s_hat_cos, unit_conflict, rule_score: head_score.rule_prob };
    }
    UGateV2Decision::ShadowStage { rule_score: head_score.rule_prob }
}
