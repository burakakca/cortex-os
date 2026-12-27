//! Language-agnostic U-Gate v2 (`ADR-0008`, `ADR-0029`, `ADR-0030`; `0` static language lexicons).

#![forbid(unsafe_code)]

pub mod decision_head;
mod decision_head_codec;
mod ingest;
mod ingest_conflict;
mod ingest_gemini;
mod ingest_stage;
pub mod prefilter;
pub(crate) mod prefilter_spans;
pub(crate) mod prefilter_structural;
mod prefilter_telemetry;
pub mod route;
pub mod session_provenance;
pub mod units;
mod verbatim_match;

#[cfg(test)]
mod tests;

use crate::db::ShadowUpsertOutcome;
use serde::{Deserialize, Serialize};

pub use decision_head::{
    DECISION_HEAD_INPUT_DIM, DECISION_HEAD_MLP_F16_BLAKE3, DECISION_HEAD_MLP_F16_BYTES,
    DECISION_HEAD_MLP_HIDDEN, DECISION_HEAD_NUM_CLASSES, DecisionHead, DecisionHeadHeader,
    DecisionHeadModel, DecisionHeadScore, IntentClass, PROTOTYPE_LOGIT_SCALE_DEFAULT,
    T_MARGIN_DEFAULT, T_RULE_DEFAULT, V2_ALPHA_BOOTSTRAP_PROTOTYPES, encode_f16_linear,
    encode_f16_mlp, expected_f16_byte_len, inspect_f16_header,
};
pub use ingest_conflict::{ConflictSuppressionReason, UGATE_MAX_CONFLICT_ESCALATIONS_PER_BLOCK};
pub use ingest_stage::UGATE_MAX_SHADOW_INSERTS_PER_BLOCK;
pub use prefilter::{
    PrefilterOutcome, count_prefilter_surviving_sentences, exact_dedup_hash,
    is_ingestible_transcript_turn, is_user_transcript_turn, prefilter_sentence,
    provisional_sentence_dedup_hash, sanitize_ugate_display_text, split_raw_sentences_for_ingest,
    split_sentences_for_ingest, strip_structural_non_prose,
};
pub use route::{
    UGATE_V2_CONFLICT_THRESHOLD, UGATE_V2_NEAR_VERBATIM_THRESHOLD, UGateCandidateMatch,
    UGateV2Decision, calibrate_embedder_similarity, normalize_e5_anisotropic_cosine,
    route_ugate_v2,
};
pub use session_provenance::{
    ALLOWED_ANTIGRAVITY_TRANSCRIPT_SURFACES, IngestOrigin, UNVERIFIED_CLI_TEXT_SESSION_ID,
    VERIFIED_TRANSCRIPT_KEY_DOMAIN, VerifiedTranscriptHarness, canonical_session_ids_equal,
    derive_verified_transcript_key, derive_verified_transcript_key_for_harness,
    derive_verified_transcript_key_for_harness_with_case_fold,
    derive_verified_transcript_key_with_case_fold, is_antigravity_transcript_surface_path,
    is_unverified_shadow_session_id, platform_canonical_paths_equal,
    platform_canonical_paths_equal_with_case_fold,
};
pub use units::{
    CanonicalUnitParam, canonicalize_units_for_verbatim_eq, extract_canonical_unit_params,
    unit_params_conflict,
};

fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UGateIngestOutcome {
    pub sentence: String,
    pub decision: UGateV2Decision,
    /// Set when `EscalateConflict` or cross-session `ShadowStage` corroboration creates a Tier-1 `PROVISIONAL` node.
    pub staged_node_uid: Option<String>,
    /// Set when `EscalateConflict` or cross-session `ShadowStage` corroboration creates a Tier-1 `PENDING` HITL mutation.
    pub hitl_mutation_id: Option<String>,
    /// Set when `ShadowStage` evaluates Tier-2 `shadow_rule_candidates` (or when `EscalateConflict` is subagent-quarantined).
    pub shadow_outcome: Option<ShadowUpsertOutcome>,
    /// Set when a non-retryable per-sentence staging constraint failure is isolated so transcript
    /// ingestion can continue advancing the watermark for subsequent sentences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_error: Option<String>,
    /// Set when passive `EscalateConflict` is suppressed by the 30-day rejection cooldown,
    /// per-block conflict burst cap, or a pre-existing verified/pending slot (`ADR-20261225-461687`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_suppression: Option<ConflictSuppressionReason>,
    /// Number of active `shadow_rule_candidates` rows skipped during Q8 cosine matching due to
    /// embedding dimension mismatch against the active embedder.
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub shadow_q8_decode_skips: usize,
}
