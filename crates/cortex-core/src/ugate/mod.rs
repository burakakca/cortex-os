//! Language-agnostic U-Gate v2 (`ADR-0008`, `ADR-0029`, `ADR-0030`; `0` static language lexicons).

#![forbid(unsafe_code)]

pub mod decision_head;
mod decision_head_codec;
mod ingest;
mod ingest_gemini;
mod ingest_stage;
pub mod prefilter;
mod prefilter_spans;
pub mod route;
pub mod units;

#[cfg(test)]
mod tests;

pub use decision_head::{
    DECISION_HEAD_INPUT_DIM, DECISION_HEAD_MLP_F16_BLAKE3, DECISION_HEAD_MLP_F16_BYTES,
    DECISION_HEAD_MLP_HIDDEN, DECISION_HEAD_NUM_CLASSES, DecisionHead, DecisionHeadHeader,
    DecisionHeadModel, DecisionHeadScore, IntentClass, PROTOTYPE_LOGIT_SCALE_DEFAULT,
    T_MARGIN_DEFAULT, T_RULE_DEFAULT, V2_ALPHA_BOOTSTRAP_PROTOTYPES, encode_f16_linear,
    encode_f16_mlp, expected_f16_byte_len, inspect_f16_header,
};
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
pub use units::{CanonicalUnitParam, canonicalize_units_for_verbatim_eq, extract_canonical_unit_params, unit_params_conflict};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum IngestOrigin {
    #[default]
    AutoIngestHook,
}

impl IngestOrigin {
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoIngestHook => "auto_ingest_hook",
        }
    }
}
