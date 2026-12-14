//! Compile-time pure-Rust E5 `DecisionHead` (`ADR-0008` §2, `ADR-0029` §2–§3,
//! `#![forbid(unsafe_code)]`, `0` external files, `0` platform `libm` calls).

#![forbid(unsafe_code)]

pub use super::decision_head_codec::{
    DecisionHeadHeader, encode_f16_linear, encode_f16_mlp, expected_f16_byte_len,
    inspect_f16_header,
};

use super::decision_head_codec::{DecodedHeadWeights, decode_f16_weights};
use crate::tensor::E5_HIDDEN_SIZE;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::sync::OnceLock;

pub const DECISION_HEAD_INPUT_DIM: usize = E5_HIDDEN_SIZE;
pub const DECISION_HEAD_MLP_HIDDEN: usize = 64;
pub const DECISION_HEAD_NUM_CLASSES: usize = 4;
pub const DECISION_HEAD_MLP_MAGIC: &[u8; 8] = b"CXUGMLP1";
pub const DECISION_HEAD_HEADER_LEN: usize = 24;
pub const DECISION_HEAD_MLP_F16_LEN: usize = DECISION_HEAD_HEADER_LEN
    + (DECISION_HEAD_MLP_HIDDEN * DECISION_HEAD_INPUT_DIM
        + DECISION_HEAD_MLP_HIDDEN
        + DECISION_HEAD_NUM_CLASSES * DECISION_HEAD_MLP_HIDDEN
        + DECISION_HEAD_NUM_CLASSES)
        * 2;
pub const DECISION_HEAD_MLP_F16_BYTES: &[u8] = include_bytes!("decision_head_mlp.f16");
/// Audited BLAKE3 digest of `decision_head_mlp.f16` verified once during `CALIBRATED_MLP_CACHE`
/// initialization (`ADR-0029` §2).
pub const DECISION_HEAD_MLP_F16_BLAKE3: &str =
    "8780a3d0cfb8cd719193930ab8c847e1a8ded34096ab0e580f10f24e5d2b1406";
pub const T_RULE_DEFAULT: f32 = 0.50;
pub const T_MARGIN_DEFAULT: f32 = 0.20;
pub const PROTOTYPE_LOGIT_SCALE_DEFAULT: f32 = 12.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum IntentClass {
    StandingRule = 0,
    QuestionExplain = 1,
    EphemeralTaskDebug = 2,
    ChatterAck = 3,
}

impl IntentClass {
    pub const ALL: [Self; DECISION_HEAD_NUM_CLASSES] = [
        Self::StandingRule,
        Self::QuestionExplain,
        Self::EphemeralTaskDebug,
        Self::ChatterAck,
    ];
    #[inline]
    pub const fn from_index(idx: usize) -> Self {
        match idx {
            0 => Self::StandingRule,
            1 => Self::QuestionExplain,
            2 => Self::EphemeralTaskDebug,
            _ => Self::ChatterAck,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DecisionHeadScore {
    pub rule_prob: f32,
    pub margin: f32,
    pub best_class: IntentClass,
    pub probs: [f32; DECISION_HEAD_NUM_CLASSES],
}

impl DecisionHeadScore {
    #[inline]
    pub fn is_standing_rule(&self, t_rule: f32, t_margin: f32) -> bool {
        self.best_class == IntentClass::StandingRule
            && self.rule_prob >= t_rule
            && self.margin >= t_margin
    }
}

#[derive(Debug, Clone)]
pub enum DecisionHeadModel {
    Prototype {
        prototypes: Cow<'static, [[f32; DECISION_HEAD_INPUT_DIM]]>,
        logit_scale: f32,
    },
    Mlp {
        w1: Cow<'static, [[f32; DECISION_HEAD_INPUT_DIM]]>,
        b1: Cow<'static, [f32]>,
        w2: Cow<'static, [[f32; DECISION_HEAD_MLP_HIDDEN]]>,
        b2: Cow<'static, [f32]>,
    },
    MlpDynamic {
        hidden_dim: usize,
        w1: Cow<'static, [[f32; DECISION_HEAD_INPUT_DIM]]>,
        b1: Cow<'static, [f32]>,
        w2_flat: Cow<'static, [f32]>,
        b2: Cow<'static, [f32]>,
    },
    Linear {
        weights: Cow<'static, [[f32; DECISION_HEAD_INPUT_DIM]]>,
        bias: Cow<'static, [f32]>,
    },
}

const fn build_v2_alpha_bootstrap_prototypes()
-> [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES] {
    const INV_SQRT_96: f32 = 0.102_062_07;
    let (mut protos, mut cls) = (
        [[0.0f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES],
        0usize,
    );
    while cls < DECISION_HEAD_NUM_CLASSES {
        let mut i = 0usize;
        while i < 96 {
            protos[cls][cls * 96 + i] = INV_SQRT_96;
            i += 1;
        }
        cls += 1;
    }
    protos
}

pub const V2_ALPHA_BOOTSTRAP_PROTOTYPES:
    [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES] =
    build_v2_alpha_bootstrap_prototypes();

static CALIBRATED_MLP_CACHE: OnceLock<(DecodedHeadWeights, u64)> = OnceLock::new();

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
const fn fnv_u8(h: u64, b: u8) -> u64 {
    (h ^ (b as u64)).wrapping_mul(FNV_PRIME)
}

#[inline]
const fn fnv_u32(mut h: u64, v: u32) -> u64 {
    let bytes = v.to_le_bytes();
    h = fnv_u8(h, bytes[0]);
    h = fnv_u8(h, bytes[1]);
    h = fnv_u8(h, bytes[2]);
    fnv_u8(h, bytes[3])
}

#[inline]
const fn fnv_f32(h: u64, v: f32) -> u64 {
    fnv_u32(h, v.to_bits())
}

const fn fingerprint_prototypes_const(
    prototypes: &[[f32; DECISION_HEAD_INPUT_DIM]],
    logit_scale: f32,
    t_rule: f32,
    t_margin: f32,
) -> u64 {
    let mut h = fnv_u8(FNV_OFFSET_BASIS, 1);
    h = fnv_f32(h, logit_scale);
    h = fnv_f32(h, t_rule);
    h = fnv_f32(h, t_margin);
    let mut r = 0usize;
    while r < prototypes.len() {
        let mut i = 0usize;
        while i < DECISION_HEAD_INPUT_DIM {
            h = fnv_f32(h, prototypes[r][i]);
            i += 1;
        }
        r += 1;
    }
    h
}

const fn fingerprint_mlp64_const(
    w1: &[[f32; DECISION_HEAD_INPUT_DIM]],
    b1: &[f32],
    w2: &[[f32; DECISION_HEAD_MLP_HIDDEN]],
    b2: &[f32],
    t_rule: f32,
    t_margin: f32,
) -> u64 {
    let mut h = fnv_u8(FNV_OFFSET_BASIS, 2);
    h = fnv_u32(h, DECISION_HEAD_MLP_HIDDEN as u32);
    h = fnv_f32(h, t_rule);
    h = fnv_f32(h, t_margin);
    let mut r = 0usize;
    while r < w1.len() {
        let mut i = 0usize;
        while i < DECISION_HEAD_INPUT_DIM {
            h = fnv_f32(h, w1[r][i]);
            i += 1;
        }
        r += 1;
    }
    let mut j = 0usize;
    while j < b1.len() {
        h = fnv_f32(h, b1[j]);
        j += 1;
    }
    let mut c = 0usize;
    while c < w2.len() {
        let mut k = 0usize;
        while k < DECISION_HEAD_MLP_HIDDEN {
            h = fnv_f32(h, w2[c][k]);
            k += 1;
        }
        c += 1;
    }
    let mut b = 0usize;
    while b < b2.len() {
        h = fnv_f32(h, b2[b]);
        b += 1;
    }
    h
}

fn fingerprint_mlp_dynamic_slices(
    hidden_dim: usize,
    w1: &[[f32; DECISION_HEAD_INPUT_DIM]],
    b1: &[f32],
    w2_flat: &[f32],
    b2: &[f32],
    t_rule: f32,
    t_margin: f32,
) -> u64 {
    let mut h = fnv_u8(FNV_OFFSET_BASIS, 3);
    h = fnv_u32(h, hidden_dim as u32);
    h = fnv_f32(h, t_rule);
    h = fnv_f32(h, t_margin);
    for row in w1 {
        for &v in row {
            h = fnv_f32(h, v);
        }
    }
    for &v in b1 {
        h = fnv_f32(h, v);
    }
    for &v in w2_flat {
        h = fnv_f32(h, v);
    }
    for &v in b2 {
        h = fnv_f32(h, v);
    }
    h
}

fn fingerprint_linear_slices(
    weights: &[[f32; DECISION_HEAD_INPUT_DIM]],
    bias: &[f32],
    t_rule: f32,
    t_margin: f32,
) -> u64 {
    let mut h = fnv_u8(FNV_OFFSET_BASIS, 4);
    h = fnv_f32(h, t_rule);
    h = fnv_f32(h, t_margin);
    for row in weights {
        for &v in row {
            h = fnv_f32(h, v);
        }
    }
    for &v in bias {
        h = fnv_f32(h, v);
    }
    h
}

fn compute_model_fingerprint(model: &DecisionHeadModel, t_rule: f32, t_margin: f32) -> u64 {
    match model {
        DecisionHeadModel::Prototype { prototypes, logit_scale } => {
            fingerprint_prototypes_const(prototypes, *logit_scale, t_rule, t_margin)
        }
        DecisionHeadModel::Mlp { w1, b1, w2, b2 } => {
            fingerprint_mlp64_const(w1, b1, w2, b2, t_rule, t_margin)
        }
        DecisionHeadModel::MlpDynamic { hidden_dim, w1, b1, w2_flat, b2 } => {
            fingerprint_mlp_dynamic_slices(*hidden_dim, w1, b1, w2_flat, b2, t_rule, t_margin)
        }
        DecisionHeadModel::Linear { weights, bias } => {
            fingerprint_linear_slices(weights, bias, t_rule, t_margin)
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecisionHead {
    version: &'static str,
    model: DecisionHeadModel,
    t_rule: f32,
    t_margin: f32,
    fingerprint: u64,
}

impl Default for DecisionHead {
    fn default() -> Self {
        Self::v2_calibrated_mlp()
    }
}

impl DecisionHead {
    /// Compile-time calibrated `multilingual-e5-small` head verified once against
    /// [`DECISION_HEAD_MLP_F16_BLAKE3`] (`ADR-0008` §2, `ADR-0029` §2–§3).
    pub fn v2_calibrated_mlp() -> Self {
        let (w, fingerprint) = CALIBRATED_MLP_CACHE.get_or_init(|| {
            let actual = blake3::hash(DECISION_HEAD_MLP_F16_BYTES).to_hex();
            assert_eq!(
                actual.as_str(),
                DECISION_HEAD_MLP_F16_BLAKE3,
                "embedded decision_head_mlp.f16 BLAKE3 integrity mismatch"
            );
            let decoded = decode_f16_weights(DECISION_HEAD_MLP_F16_BYTES)
                .expect("embedded decision_head_mlp.f16 must decode cleanly");
            let fp = match &decoded {
                DecodedHeadWeights::Mlp64(m) => {
                    fingerprint_mlp64_const(&m.w1, &m.b1, &m.w2, &m.b2, m.t_rule, m.t_margin)
                }
                DecodedHeadWeights::MlpDynamic {
                    hidden_dim, w1, b1, w2_flat, b2, t_rule, t_margin,
                } => fingerprint_mlp_dynamic_slices(
                    *hidden_dim, w1, b1, w2_flat, b2, *t_rule, *t_margin,
                ),
                DecodedHeadWeights::Linear { weights, bias, t_rule, t_margin } => {
                    fingerprint_linear_slices(weights, bias, *t_rule, *t_margin)
                }
            };
            (decoded, fp)
        });
        match w {
            DecodedHeadWeights::Mlp64(m) => Self {
                version: "v2-calibrated-mlp",
                model: DecisionHeadModel::Mlp {
                    w1: Cow::Borrowed(&m.w1),
                    b1: Cow::Borrowed(&m.b1),
                    w2: Cow::Borrowed(&m.w2),
                    b2: Cow::Borrowed(&m.b2),
                },
                t_rule: m.t_rule,
                t_margin: m.t_margin,
                fingerprint: *fingerprint,
            },
            DecodedHeadWeights::MlpDynamic {
                hidden_dim, w1, b1, w2_flat, b2, t_rule, t_margin,
            } => Self {
                version: "v2-calibrated-mlp",
                model: DecisionHeadModel::MlpDynamic {
                    hidden_dim: *hidden_dim,
                    w1: Cow::Borrowed(w1),
                    b1: Cow::Borrowed(b1),
                    w2_flat: Cow::Borrowed(w2_flat),
                    b2: Cow::Borrowed(b2),
                },
                t_rule: *t_rule,
                t_margin: *t_margin,
                fingerprint: *fingerprint,
            },
            DecodedHeadWeights::Linear { weights, bias, t_rule, t_margin } => Self {
                version: "v2-calibrated-linear",
                model: DecisionHeadModel::Linear {
                    weights: Cow::Borrowed(weights),
                    bias: Cow::Borrowed(bias),
                },
                t_rule: *t_rule,
                t_margin: *t_margin,
                fingerprint: *fingerprint,
            },
        }
    }

    pub const fn v2_alpha_bootstrap() -> Self {
        Self {
            version: "v2-alpha-bootstrap",
            model: DecisionHeadModel::Prototype {
                prototypes: Cow::Borrowed(&V2_ALPHA_BOOTSTRAP_PROTOTYPES),
                logit_scale: PROTOTYPE_LOGIT_SCALE_DEFAULT,
            },
            t_rule: T_RULE_DEFAULT,
            t_margin: T_MARGIN_DEFAULT,
            fingerprint: fingerprint_prototypes_const(
                &V2_ALPHA_BOOTSTRAP_PROTOTYPES,
                PROTOTYPE_LOGIT_SCALE_DEFAULT,
                T_RULE_DEFAULT,
                T_MARGIN_DEFAULT,
            ),
        }
    }

    pub fn from_prototypes(
        version: &'static str,
        prototypes: [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES],
        logit_scale: f32,
        t_rule: f32,
        t_margin: f32,
    ) -> Self {
        let model = DecisionHeadModel::Prototype {
            prototypes: Cow::Owned(prototypes.to_vec()),
            logit_scale,
        };
        let fingerprint = compute_model_fingerprint(&model, t_rule, t_margin);
        Self { version, model, t_rule, t_margin, fingerprint }
    }

    pub const fn from_static_mlp(
        version: &'static str,
        w1: &'static [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_MLP_HIDDEN],
        b1: &'static [f32; DECISION_HEAD_MLP_HIDDEN],
        w2: &'static [[f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES],
        b2: &'static [f32; DECISION_HEAD_NUM_CLASSES],
        t_rule: f32,
        t_margin: f32,
    ) -> Self {
        Self {
            version,
            model: DecisionHeadModel::Mlp {
                w1: Cow::Borrowed(w1),
                b1: Cow::Borrowed(b1),
                w2: Cow::Borrowed(w2),
                b2: Cow::Borrowed(b2),
            },
            t_rule,
            t_margin,
            fingerprint: fingerprint_mlp64_const(w1, b1, w2, b2, t_rule, t_margin),
        }
    }

    pub fn from_mlp(
        version: &'static str,
        w1: Vec<[f32; DECISION_HEAD_INPUT_DIM]>,
        b1: [f32; DECISION_HEAD_MLP_HIDDEN],
        w2: [[f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES],
        b2: [f32; DECISION_HEAD_NUM_CLASSES],
        t_rule: f32,
        t_margin: f32,
    ) -> Self {
        assert_eq!(
            w1.len(),
            DECISION_HEAD_MLP_HIDDEN,
            "MLP w1 must have {DECISION_HEAD_MLP_HIDDEN} rows"
        );
        let model = DecisionHeadModel::Mlp {
            w1: Cow::Owned(w1),
            b1: Cow::Owned(b1.to_vec()),
            w2: Cow::Owned(w2.to_vec()),
            b2: Cow::Owned(b2.to_vec()),
        };
        let fingerprint = compute_model_fingerprint(&model, t_rule, t_margin);
        Self { version, model, t_rule, t_margin, fingerprint }
    }

    pub fn from_dynamic_mlp(
        version: &'static str,
        w1: Vec<[f32; DECISION_HEAD_INPUT_DIM]>,
        b1: Vec<f32>,
        w2_flat: Vec<f32>,
        b2: [f32; DECISION_HEAD_NUM_CLASSES],
        t_rule: f32,
        t_margin: f32,
    ) -> Result<Self, &'static str> {
        let hidden_dim = w1.len();
        if hidden_dim == 0
            || hidden_dim > DECISION_HEAD_MLP_HIDDEN
            || b1.len() != hidden_dim
            || w2_flat.len() != DECISION_HEAD_NUM_CLASSES * hidden_dim
        {
            return Err("invalid dynamic MLP dimensions");
        }
        let model = DecisionHeadModel::MlpDynamic {
            hidden_dim,
            w1: Cow::Owned(w1),
            b1: Cow::Owned(b1),
            w2_flat: Cow::Owned(w2_flat),
            b2: Cow::Owned(b2.to_vec()),
        };
        let fingerprint = compute_model_fingerprint(&model, t_rule, t_margin);
        Ok(Self { version, model, t_rule, t_margin, fingerprint })
    }

    pub fn from_linear(
        version: &'static str,
        weights: [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES],
        bias: [f32; DECISION_HEAD_NUM_CLASSES],
        t_rule: f32,
        t_margin: f32,
    ) -> Self {
        let model = DecisionHeadModel::Linear {
            weights: Cow::Owned(weights.to_vec()),
            bias: Cow::Owned(bias.to_vec()),
        };
        let fingerprint = compute_model_fingerprint(&model, t_rule, t_margin);
        Self { version, model, t_rule, t_margin, fingerprint }
    }

    pub fn from_f16_bytes(version: &'static str, bytes: &[u8]) -> Result<Self, &'static str> {
        match decode_f16_weights(bytes)? {
            DecodedHeadWeights::Mlp64(m) => {
                Ok(Self::from_mlp(version, m.w1, m.b1, m.w2, m.b2, m.t_rule, m.t_margin))
            }
            DecodedHeadWeights::MlpDynamic { w1, b1, w2_flat, b2, t_rule, t_margin, .. } => {
                Self::from_dynamic_mlp(version, w1, b1, w2_flat, b2, t_rule, t_margin)
            }
            DecodedHeadWeights::Linear { weights, bias, t_rule, t_margin } => {
                let model = DecisionHeadModel::Linear {
                    weights: Cow::Owned(weights),
                    bias: Cow::Owned(bias.to_vec()),
                };
                let fingerprint = compute_model_fingerprint(&model, t_rule, t_margin);
                Ok(Self { version, model, t_rule, t_margin, fingerprint })
            }
        }
    }

    #[inline]
    pub const fn version(&self) -> &'static str {
        self.version
    }
    #[inline]
    pub const fn fingerprint(&self) -> u64 {
        self.fingerprint
    }
    #[inline]
    pub const fn t_rule(&self) -> f32 {
        self.t_rule
    }
    #[inline]
    pub const fn t_margin(&self) -> f32 {
        self.t_margin
    }
    #[inline]
    pub fn with_thresholds(mut self, t_rule: f32, t_margin: f32) -> Self {
        self.t_rule = t_rule;
        self.t_margin = t_margin;
        self.fingerprint = compute_model_fingerprint(&self.model, t_rule, t_margin);
        self
    }
    #[inline]
    pub fn admits_standing_rule(&self, score: &DecisionHeadScore) -> bool {
        score.is_standing_rule(self.t_rule, self.t_margin)
    }

    /// Score a `384`-dim L2-normalized E5 vector with deterministic pure-Rust IEEE-754 arithmetic
    /// (`0` platform `libm`, `0` `f32::mul_add`); fails closed on wrong dim or non-finite values.
    pub fn score(&self, embedding: &[f32]) -> DecisionHeadScore {
        if embedding.len() != DECISION_HEAD_INPUT_DIM || embedding.iter().any(|v| !v.is_finite()) {
            return DecisionHeadScore {
                rule_prob: 0.0,
                margin: -1.0,
                best_class: IntentClass::ChatterAck,
                probs: [0.0, 0.0, 0.0, 1.0],
            };
        }
        let mut logits = [0.0f32; DECISION_HEAD_NUM_CLASSES];
        match &self.model {
            DecisionHeadModel::Prototype { prototypes, logit_scale } => {
                for (c, proto) in prototypes.iter().take(DECISION_HEAD_NUM_CLASSES).enumerate() {
                    logits[c] = dot(proto, embedding) * *logit_scale;
                }
            }
            DecisionHeadModel::Mlp { w1, b1, w2, b2 } => {
                let mut hidden = [0.0f32; DECISION_HEAD_MLP_HIDDEN];
                for j in 0..DECISION_HEAD_MLP_HIDDEN {
                    hidden[j] = (b1[j] + dot(&w1[j], embedding)).max(0.0);
                }
                for c in 0..DECISION_HEAD_NUM_CLASSES {
                    logits[c] = b2[c] + dot(&w2[c], &hidden);
                }
            }
            DecisionHeadModel::MlpDynamic { hidden_dim, w1, b1, w2_flat, b2 } => {
                let h = (*hidden_dim).min(DECISION_HEAD_MLP_HIDDEN);
                let mut hidden = [0.0f32; DECISION_HEAD_MLP_HIDDEN];
                for j in 0..h {
                    hidden[j] = (b1[j] + dot(&w1[j], embedding)).max(0.0);
                }
                for c in 0..DECISION_HEAD_NUM_CLASSES {
                    let row = &w2_flat[c * h..(c + 1) * h];
                    logits[c] = b2[c] + dot(row, &hidden[..h]);
                }
            }
            DecisionHeadModel::Linear { weights, bias } => {
                for c in 0..DECISION_HEAD_NUM_CLASSES {
                    logits[c] = bias[c] + dot(&weights[c], embedding);
                }
            }
        }
        if logits.iter().any(|v| !v.is_finite()) {
            return DecisionHeadScore {
                rule_prob: 0.0,
                margin: -1.0,
                best_class: IntentClass::QuestionExplain,
                probs: [0.0, 1.0, 0.0, 0.0],
            };
        }
        let max_l = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let (mut exps, mut sum) = ([0.0f32; DECISION_HEAD_NUM_CLASSES], 0.0f32);
        for c in 0..DECISION_HEAD_NUM_CLASSES {
            exps[c] = exp_nonpos_f32(logits[c] - max_l);
            sum += exps[c];
        }
        let inv = 1.0 / sum.max(f32::MIN_POSITIVE);
        let (mut probs, mut best_idx, mut best_p) =
            ([0.0f32; DECISION_HEAD_NUM_CLASSES], 0usize, -1.0f32);
        for c in 0..DECISION_HEAD_NUM_CLASSES {
            probs[c] = exps[c] * inv;
            if probs[c] > best_p {
                best_p = probs[c];
                best_idx = c;
            }
        }
        let rule_prob = probs[IntentClass::StandingRule as usize];
        DecisionHeadScore {
            rule_prob,
            margin: rule_prob - probs[1].max(probs[2]).max(probs[3]),
            best_class: IntentClass::from_index(best_idx),
            probs,
        }
    }
}

/// Pure-Rust IEEE-754 range-reduced `exp(z)` for non-positive softmax inputs (`z <= 0.0`).
/// Achieves `<= 1 ULP` accuracy vs. `f64::exp` across the full `f32` normal and subnormal range
/// with zero platform `libm`, zero `unsafe`, and zero `mul_add` instructions (`ADR-0029` §3).
#[inline]
pub(crate) fn exp_nonpos_f32(z: f32) -> f32 {
    if z.is_nan() {
        return 0.0;
    }
    if z >= 0.0 {
        return 1.0;
    }
    if z <= -104.0 {
        return 0.0;
    }
    const INV_LN2: f64 = f64::from_bits(0x3ff7_1547_652b_82fe);
    const LN2_HI: f64 = f64::from_bits(0x3fe6_2e42_fefa_3000);
    const LN2_LO: f64 = f64::from_bits(0x3d53_de6a_f278_ece6);
    const C2: f64 = 1.0 / 2.0;
    const C3: f64 = 1.0 / 6.0;
    const C4: f64 = 1.0 / 24.0;
    const C5: f64 = 1.0 / 120.0;
    const C6: f64 = 1.0 / 720.0;
    const C7: f64 = 1.0 / 5_040.0;
    const C8: f64 = 1.0 / 40_320.0;
    const C9: f64 = 1.0 / 362_880.0;
    const C10: f64 = 1.0 / 3_628_800.0;
    const C11: f64 = 1.0 / 39_916_800.0;

    let x = f64::from(z);
    let k = (x * INV_LN2 - 0.5) as i64;
    let kf = k as f64;
    let r = (x - kf * LN2_HI) - kf * LN2_LO;
    let p = 1.0
        + r * (1.0
            + r * (C2
                + r * (C3
                    + r * (C4
                        + r * (C5
                            + r * (C6
                                + r * (C7
                                    + r * (C8 + r * (C9 + r * (C10 + r * C11))))))))));
    let scale = f64::from_bits(((1023i64 + k) as u64) << 52);
    (p * scale) as f32
}

/// Deterministic left-to-right IEEE-754 `f32` dot product without `f32::mul_add` (`ADR-0029` §3).
#[inline]
fn dot(a: &[f32], b: &[f32]) -> f32 {
    let mut acc = 0.0f32;
    let len = a.len().min(b.len());
    for i in 0..len {
        acc += a[i] * b[i];
    }
    acc
}
