//! Compile-time pure-Rust E5 `DecisionHead` (`ADR-0008` §2, `#![forbid(unsafe_code)]`, `0` external files).

#![forbid(unsafe_code)]

use crate::tensor::{E5_HIDDEN_SIZE, f16_bits_to_f32};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::sync::OnceLock;

pub const DECISION_HEAD_INPUT_DIM: usize = E5_HIDDEN_SIZE;
pub const DECISION_HEAD_MLP_HIDDEN: usize = 64;
pub const DECISION_HEAD_NUM_CLASSES: usize = 4;
pub const DECISION_HEAD_MLP_MAGIC: &[u8; 8] = b"CXUGMLP1";
pub const DECISION_HEAD_MLP_F16_LEN: usize = 24
    + (DECISION_HEAD_MLP_HIDDEN * DECISION_HEAD_INPUT_DIM + DECISION_HEAD_MLP_HIDDEN
        + DECISION_HEAD_NUM_CLASSES * DECISION_HEAD_MLP_HIDDEN + DECISION_HEAD_NUM_CLASSES) * 2;
pub const DECISION_HEAD_MLP_F16_BYTES: &[u8] = include_bytes!("decision_head_mlp.f16");
pub const T_RULE_DEFAULT: f32 = 0.50;
pub const T_MARGIN_DEFAULT: f32 = 0.20;
pub const PROTOTYPE_LOGIT_SCALE_DEFAULT: f32 = 12.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum IntentClass { StandingRule = 0, QuestionExplain = 1, EphemeralTaskDebug = 2, ChatterAck = 3 }

impl IntentClass {
    pub const ALL: [Self; DECISION_HEAD_NUM_CLASSES] = [
        Self::StandingRule, Self::QuestionExplain, Self::EphemeralTaskDebug, Self::ChatterAck,
    ];
    #[inline]
    pub const fn from_index(idx: usize) -> Self {
        match idx { 0 => Self::StandingRule, 1 => Self::QuestionExplain, 2 => Self::EphemeralTaskDebug, _ => Self::ChatterAck }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct DecisionHeadScore { pub rule_prob: f32, pub margin: f32, pub best_class: IntentClass, pub probs: [f32; DECISION_HEAD_NUM_CLASSES] }

impl DecisionHeadScore {
    #[inline]
    pub fn is_standing_rule(&self, t_rule: f32, t_margin: f32) -> bool {
        self.best_class == IntentClass::StandingRule && self.rule_prob >= t_rule && self.margin >= t_margin
    }
}

#[derive(Debug, Clone)]
pub enum DecisionHeadModel {
    Prototype { prototypes: Cow<'static, [[f32; DECISION_HEAD_INPUT_DIM]]>, logit_scale: f32 },
    Mlp {
        w1: Cow<'static, [[f32; DECISION_HEAD_INPUT_DIM]]>, b1: Cow<'static, [f32]>,
        w2: Cow<'static, [[f32; DECISION_HEAD_MLP_HIDDEN]]>, b2: Cow<'static, [f32]>,
    },
}

const fn build_v2_alpha_bootstrap_prototypes() -> [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES] {
    const INV_SQRT_96: f32 = 0.102_062_07;
    let (mut protos, mut cls) = ([[0.0f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES], 0usize);
    while cls < DECISION_HEAD_NUM_CLASSES {
        let mut i = 0usize;
        while i < 96 { protos[cls][cls * 96 + i] = INV_SQRT_96; i += 1; }
        cls += 1;
    }
    protos
}

pub const V2_ALPHA_BOOTSTRAP_PROTOTYPES: [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES] =
    build_v2_alpha_bootstrap_prototypes();

struct DecodedMlpWeights {
    w1: Vec<[f32; DECISION_HEAD_INPUT_DIM]>, b1: [f32; DECISION_HEAD_MLP_HIDDEN],
    w2: [[f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES], b2: [f32; DECISION_HEAD_NUM_CLASSES],
    t_rule: f32, t_margin: f32,
}

static CALIBRATED_MLP_CACHE: OnceLock<DecodedMlpWeights> = OnceLock::new();

fn decode_f16_mlp_weights(bytes: &[u8]) -> Result<DecodedMlpWeights, &'static str> {
    if bytes.len() != DECISION_HEAD_MLP_F16_LEN || &bytes[0..8] != DECISION_HEAD_MLP_MAGIC {
        return Err("invalid decision_head_mlp.f16 header or length");
    }
    let u16_at = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]);
    let f32_at = |o: usize| f32::from_bits(u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]]));
    if usize::from(u16_at(8)) != DECISION_HEAD_INPUT_DIM || usize::from(u16_at(10)) != DECISION_HEAD_MLP_HIDDEN || usize::from(u16_at(12)) != DECISION_HEAD_NUM_CLASSES {
        return Err("decision_head_mlp.f16 dimension mismatch");
    }
    let (t_rule, t_margin) = (f32_at(16), f32_at(20));
    if !t_rule.is_finite() || !t_margin.is_finite() || t_rule <= 0.0 || t_rule > 1.0 || !(0.0..=1.0).contains(&t_margin) {
        return Err("decision_head_mlp.f16 invalid thresholds");
    }
    let mut off = 24usize;
    let mut next_f16 = || -> Result<f32, &'static str> {
        let v = f16_bits_to_f32(u16_at(off));
        off += 2;
        if v.is_finite() { Ok(v) } else { Err("decision_head_mlp.f16 non-finite weight") }
    };
    let mut w1 = vec![[0.0f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_MLP_HIDDEN];
    for row in &mut w1 { for x in row.iter_mut() { *x = next_f16()?; } }
    let mut b1 = [0.0f32; DECISION_HEAD_MLP_HIDDEN];
    for x in &mut b1 { *x = next_f16()?; }
    let mut w2 = [[0.0f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES];
    for row in &mut w2 { for x in row.iter_mut() { *x = next_f16()?; } }
    let mut b2 = [0.0f32; DECISION_HEAD_NUM_CLASSES];
    for x in &mut b2 { *x = next_f16()?; }
    Ok(DecodedMlpWeights { w1, b1, w2, b2, t_rule, t_margin })
}

#[derive(Debug, Clone)]
pub struct DecisionHead { version: &'static str, model: DecisionHeadModel, t_rule: f32, t_margin: f32 }

impl Default for DecisionHead { fn default() -> Self { Self::v2_calibrated_mlp() } }

impl DecisionHead {
    /// Compile-time calibrated `multilingual-e5-small` `384 -> 64 (ReLU) -> 4 (Softmax)` MLP (`ADR-0008` §2).
    pub fn v2_calibrated_mlp() -> Self {
        let w = CALIBRATED_MLP_CACHE.get_or_init(|| decode_f16_mlp_weights(DECISION_HEAD_MLP_F16_BYTES).expect("embedded decision_head_mlp.f16 must decode cleanly"));
        Self { version: "v2-calibrated-mlp", model: DecisionHeadModel::Mlp { w1: Cow::Borrowed(&w.w1), b1: Cow::Borrowed(&w.b1), w2: Cow::Borrowed(&w.w2), b2: Cow::Borrowed(&w.b2) }, t_rule: w.t_rule, t_margin: w.t_margin }
    }
    pub const fn v2_alpha_bootstrap() -> Self {
        Self { version: "v2-alpha-bootstrap", model: DecisionHeadModel::Prototype { prototypes: Cow::Borrowed(&V2_ALPHA_BOOTSTRAP_PROTOTYPES), logit_scale: PROTOTYPE_LOGIT_SCALE_DEFAULT }, t_rule: T_RULE_DEFAULT, t_margin: T_MARGIN_DEFAULT }
    }
    pub fn from_prototypes(version: &'static str, prototypes: [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES], logit_scale: f32, t_rule: f32, t_margin: f32) -> Self {
        Self { version, model: DecisionHeadModel::Prototype { prototypes: Cow::Owned(prototypes.to_vec()), logit_scale }, t_rule, t_margin }
    }
    pub const fn from_static_mlp(
        version: &'static str, w1: &'static [[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_MLP_HIDDEN], b1: &'static [f32; DECISION_HEAD_MLP_HIDDEN],
        w2: &'static [[f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES], b2: &'static [f32; DECISION_HEAD_NUM_CLASSES], t_rule: f32, t_margin: f32,
    ) -> Self {
        Self { version, model: DecisionHeadModel::Mlp { w1: Cow::Borrowed(w1), b1: Cow::Borrowed(b1), w2: Cow::Borrowed(w2), b2: Cow::Borrowed(b2) }, t_rule, t_margin }
    }
    pub fn from_mlp(
        version: &'static str, w1: Vec<[f32; DECISION_HEAD_INPUT_DIM]>, b1: [f32; DECISION_HEAD_MLP_HIDDEN],
        w2: [[f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES], b2: [f32; DECISION_HEAD_NUM_CLASSES], t_rule: f32, t_margin: f32,
    ) -> Self {
        assert_eq!(w1.len(), DECISION_HEAD_MLP_HIDDEN, "MLP w1 must have {DECISION_HEAD_MLP_HIDDEN} rows");
        Self { version, model: DecisionHeadModel::Mlp { w1: Cow::Owned(w1), b1: Cow::Owned(b1.to_vec()), w2: Cow::Owned(w2.to_vec()), b2: Cow::Owned(b2.to_vec()) }, t_rule, t_margin }
    }
    pub fn from_f16_bytes(version: &'static str, bytes: &[u8]) -> Result<Self, &'static str> {
        let w = decode_f16_mlp_weights(bytes)?;
        Ok(Self::from_mlp(version, w.w1, w.b1, w.w2, w.b2, w.t_rule, w.t_margin))
    }

    #[inline] pub const fn version(&self) -> &'static str { self.version }
    #[inline] pub const fn t_rule(&self) -> f32 { self.t_rule }
    #[inline] pub const fn t_margin(&self) -> f32 { self.t_margin }
    #[inline] pub fn with_thresholds(mut self, t_rule: f32, t_margin: f32) -> Self { self.t_rule = t_rule; self.t_margin = t_margin; self }
    #[inline] pub fn admits_standing_rule(&self, score: &DecisionHeadScore) -> bool { score.is_standing_rule(self.t_rule, self.t_margin) }

    /// Score a `384`-dim L2-normalized E5 vector; fails closed on wrong dim or non-finite values.
    pub fn score(&self, embedding: &[f32]) -> DecisionHeadScore {
        if embedding.len() != DECISION_HEAD_INPUT_DIM || embedding.iter().any(|v| !v.is_finite()) {
            return DecisionHeadScore { rule_prob: 0.0, margin: -1.0, best_class: IntentClass::ChatterAck, probs: [0.0, 0.0, 0.0, 1.0] };
        }
        let mut logits = [0.0f32; DECISION_HEAD_NUM_CLASSES];
        match &self.model {
            DecisionHeadModel::Prototype { prototypes, logit_scale } => {
                for (c, proto) in prototypes.iter().take(DECISION_HEAD_NUM_CLASSES).enumerate() { logits[c] = dot(proto, embedding) * *logit_scale; }
            }
            DecisionHeadModel::Mlp { w1, b1, w2, b2 } => {
                let mut hidden = [0.0f32; DECISION_HEAD_MLP_HIDDEN];
                for j in 0..DECISION_HEAD_MLP_HIDDEN { hidden[j] = (b1[j] + dot(&w1[j], embedding)).max(0.0); }
                for c in 0..DECISION_HEAD_NUM_CLASSES { logits[c] = b2[c] + dot(&w2[c], &hidden); }
            }
        }
        let max_l = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let (mut exps, mut sum) = ([0.0f32; DECISION_HEAD_NUM_CLASSES], 0.0f32);
        for c in 0..DECISION_HEAD_NUM_CLASSES { exps[c] = (logits[c] - max_l).exp(); sum += exps[c]; }
        let inv = 1.0 / sum.max(f32::MIN_POSITIVE);
        let (mut probs, mut best_idx, mut best_p) = ([0.0f32; DECISION_HEAD_NUM_CLASSES], 0usize, -1.0f32);
        for c in 0..DECISION_HEAD_NUM_CLASSES {
            probs[c] = exps[c] * inv;
            if probs[c] > best_p { best_p = probs[c]; best_idx = c; }
        }
        let rule_prob = probs[IntentClass::StandingRule as usize];
        DecisionHeadScore { rule_prob, margin: rule_prob - probs[1].max(probs[2]).max(probs[3]), best_class: IntentClass::from_index(best_idx), probs }
    }
}

#[inline]
fn dot(a: &[f32], b: &[f32]) -> f32 { a.iter().zip(b.iter()).map(|(&x, &y)| x * y).sum() }
