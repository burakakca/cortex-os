//! Binary `CXUGMLP1` `.f16` header inspection, decoding, and encoding for `DecisionHead`
//! (`ADR-0029` §2–§3, `#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use super::decision_head::{
    DECISION_HEAD_HEADER_LEN, DECISION_HEAD_INPUT_DIM, DECISION_HEAD_MLP_HIDDEN,
    DECISION_HEAD_MLP_MAGIC, DECISION_HEAD_NUM_CLASSES,
};
use crate::tensor::{f16_bits_to_f32, f32_to_f16_bits};

/// Decoded binary header metadata for `decision_head_mlp.f16` (`ADR-0029` §2–§3).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DecisionHeadHeader {
    pub input_dim: usize,
    pub hidden_dim: usize,
    pub num_classes: usize,
    pub flags: u16,
    pub t_rule: f32,
    pub t_margin: f32,
}

pub(super) struct DecodedMlp64 {
    pub(super) w1: Vec<[f32; DECISION_HEAD_INPUT_DIM]>,
    pub(super) b1: [f32; DECISION_HEAD_MLP_HIDDEN],
    pub(super) w2: [[f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES],
    pub(super) b2: [f32; DECISION_HEAD_NUM_CLASSES],
    pub(super) t_rule: f32,
    pub(super) t_margin: f32,
}

pub(super) enum DecodedHeadWeights {
    Mlp64(Box<DecodedMlp64>),
    MlpDynamic {
        hidden_dim: usize,
        w1: Vec<[f32; DECISION_HEAD_INPUT_DIM]>,
        b1: Vec<f32>,
        w2_flat: Vec<f32>,
        b2: [f32; DECISION_HEAD_NUM_CLASSES],
        t_rule: f32,
        t_margin: f32,
    },
    Linear {
        weights: Vec<[f32; DECISION_HEAD_INPUT_DIM]>,
        bias: [f32; DECISION_HEAD_NUM_CLASSES],
        t_rule: f32,
        t_margin: f32,
    },
}

/// Exact expected byte length for an embedded `.f16` artifact given `hidden_dim` (`0` = linear
/// `384 -> 4`, `1..=64` = compact MLP `384 -> H (ReLU) -> 4`).
pub const fn expected_f16_byte_len(hidden_dim: usize) -> Option<usize> {
    if hidden_dim > DECISION_HEAD_MLP_HIDDEN {
        return None;
    }
    let payload_elems = if hidden_dim == 0 {
        DECISION_HEAD_NUM_CLASSES * DECISION_HEAD_INPUT_DIM + DECISION_HEAD_NUM_CLASSES
    } else {
        hidden_dim * DECISION_HEAD_INPUT_DIM
            + hidden_dim
            + DECISION_HEAD_NUM_CLASSES * hidden_dim
            + DECISION_HEAD_NUM_CLASSES
    };
    Some(DECISION_HEAD_HEADER_LEN + payload_elems * 2)
}

/// Inspect and validate the 24-byte `CXUGMLP1` header and total byte length without decoding weights.
pub fn inspect_f16_header(bytes: &[u8]) -> Result<DecisionHeadHeader, &'static str> {
    if bytes.len() < DECISION_HEAD_HEADER_LEN || &bytes[0..8] != DECISION_HEAD_MLP_MAGIC {
        return Err("invalid decision_head_mlp.f16 header or length");
    }
    let u16_at = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]);
    let f32_at = |o: usize| {
        f32::from_bits(u32::from_le_bytes([
            bytes[o],
            bytes[o + 1],
            bytes[o + 2],
            bytes[o + 3],
        ]))
    };
    let input_dim = usize::from(u16_at(8));
    let hidden_dim = usize::from(u16_at(10));
    let num_classes = usize::from(u16_at(12));
    let flags = u16_at(14);
    if input_dim != DECISION_HEAD_INPUT_DIM
        || num_classes != DECISION_HEAD_NUM_CLASSES
        || hidden_dim > DECISION_HEAD_MLP_HIDDEN
        || flags != 0
    {
        return Err("decision_head_mlp.f16 dimension or flags mismatch");
    }
    let Some(expected_len) = expected_f16_byte_len(hidden_dim) else {
        return Err("decision_head_mlp.f16 unsupported hidden width");
    };
    if bytes.len() != expected_len {
        return Err("invalid decision_head_mlp.f16 header or length");
    }
    let (t_rule, t_margin) = (f32_at(16), f32_at(20));
    if !t_rule.is_finite()
        || !t_margin.is_finite()
        || t_rule <= 0.0
        || t_rule > 1.0
        || !(0.0..=1.0).contains(&t_margin)
    {
        return Err("decision_head_mlp.f16 invalid thresholds");
    }
    Ok(DecisionHeadHeader {
        input_dim,
        hidden_dim,
        num_classes,
        flags,
        t_rule,
        t_margin,
    })
}

pub(super) fn decode_f16_weights(bytes: &[u8]) -> Result<DecodedHeadWeights, &'static str> {
    let hdr = inspect_f16_header(bytes)?;
    let u16_at = |o: usize| u16::from_le_bytes([bytes[o], bytes[o + 1]]);
    let mut off = DECISION_HEAD_HEADER_LEN;
    let mut next_f16 = || -> Result<f32, &'static str> {
        let v = f16_bits_to_f32(u16_at(off));
        off += 2;
        if v.is_finite() {
            Ok(v)
        } else {
            Err("decision_head_mlp.f16 non-finite weight")
        }
    };
    if hdr.hidden_dim == 0 {
        let mut weights = vec![[0.0f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES];
        for row in &mut weights {
            for x in row.iter_mut() {
                *x = next_f16()?;
            }
        }
        let mut bias = [0.0f32; DECISION_HEAD_NUM_CLASSES];
        for x in &mut bias {
            *x = next_f16()?;
        }
        return Ok(DecodedHeadWeights::Linear {
            weights,
            bias,
            t_rule: hdr.t_rule,
            t_margin: hdr.t_margin,
        });
    }
    let mut w1 = vec![[0.0f32; DECISION_HEAD_INPUT_DIM]; hdr.hidden_dim];
    for row in &mut w1 {
        for x in row.iter_mut() {
            *x = next_f16()?;
        }
    }
    if hdr.hidden_dim == DECISION_HEAD_MLP_HIDDEN {
        let mut b1 = [0.0f32; DECISION_HEAD_MLP_HIDDEN];
        for x in &mut b1 {
            *x = next_f16()?;
        }
        let mut w2 = [[0.0f32; DECISION_HEAD_MLP_HIDDEN]; DECISION_HEAD_NUM_CLASSES];
        for row in &mut w2 {
            for x in row.iter_mut() {
                *x = next_f16()?;
            }
        }
        let mut b2 = [0.0f32; DECISION_HEAD_NUM_CLASSES];
        for x in &mut b2 {
            *x = next_f16()?;
        }
        return Ok(DecodedHeadWeights::Mlp64(Box::new(DecodedMlp64 {
            w1,
            b1,
            w2,
            b2,
            t_rule: hdr.t_rule,
            t_margin: hdr.t_margin,
        })));
    }
    let mut b1 = vec![0.0f32; hdr.hidden_dim];
    for x in &mut b1 {
        *x = next_f16()?;
    }
    let mut w2_flat = vec![0.0f32; DECISION_HEAD_NUM_CLASSES * hdr.hidden_dim];
    for x in &mut w2_flat {
        *x = next_f16()?;
    }
    let mut b2 = [0.0f32; DECISION_HEAD_NUM_CLASSES];
    for x in &mut b2 {
        *x = next_f16()?;
    }
    Ok(DecodedHeadWeights::MlpDynamic {
        hidden_dim: hdr.hidden_dim,
        w1,
        b1,
        w2_flat,
        b2,
        t_rule: hdr.t_rule,
        t_margin: hdr.t_margin,
    })
}

fn push_f16_header(out: &mut Vec<u8>, hidden_dim: u16, t_rule: f32, t_margin: f32) {
    out.extend_from_slice(DECISION_HEAD_MLP_MAGIC);
    out.extend_from_slice(&(DECISION_HEAD_INPUT_DIM as u16).to_le_bytes());
    out.extend_from_slice(&hidden_dim.to_le_bytes());
    out.extend_from_slice(&(DECISION_HEAD_NUM_CLASSES as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&t_rule.to_bits().to_le_bytes());
    out.extend_from_slice(&t_margin.to_bits().to_le_bytes());
}

fn push_f16_finite(out: &mut Vec<u8>, v: f32) -> Result<(), &'static str> {
    if !v.is_finite() {
        return Err("decision_head_mlp.f16 non-finite weight");
    }
    let bits = f32_to_f16_bits(v);
    if (bits & 0x7C00) == 0x7C00 {
        return Err("decision_head_mlp.f16 weight overflows f16");
    }
    out.extend_from_slice(&bits.to_le_bytes());
    Ok(())
}

/// Encode a variable-width MLP (`1 <= hidden_dim <= 64`) in the canonical `CXUGMLP1` `.f16` format.
pub fn encode_f16_mlp(
    w1: &[[f32; DECISION_HEAD_INPUT_DIM]],
    b1: &[f32],
    w2_flat: &[f32],
    b2: &[f32; DECISION_HEAD_NUM_CLASSES],
    t_rule: f32,
    t_margin: f32,
) -> Result<Vec<u8>, &'static str> {
    let hidden_dim = w1.len();
    if hidden_dim == 0
        || hidden_dim > DECISION_HEAD_MLP_HIDDEN
        || b1.len() != hidden_dim
        || w2_flat.len() != DECISION_HEAD_NUM_CLASSES * hidden_dim
    {
        return Err("invalid MLP dimensions for CXUGMLP1 encoding");
    }
    let expected = expected_f16_byte_len(hidden_dim).ok_or("unsupported hidden width")?;
    let mut out = Vec::with_capacity(expected);
    push_f16_header(&mut out, hidden_dim as u16, t_rule, t_margin);
    for row in w1 {
        for &v in row {
            push_f16_finite(&mut out, v)?;
        }
    }
    for &v in b1 {
        push_f16_finite(&mut out, v)?;
    }
    for &v in w2_flat {
        push_f16_finite(&mut out, v)?;
    }
    for &v in b2 {
        push_f16_finite(&mut out, v)?;
    }
    inspect_f16_header(&out)?;
    Ok(out)
}

/// Encode a regularized linear classifier (`384 -> 4`, `hidden_dim = 0`) in `CXUGMLP1` `.f16` format.
pub fn encode_f16_linear(
    weights: &[[f32; DECISION_HEAD_INPUT_DIM]; DECISION_HEAD_NUM_CLASSES],
    bias: &[f32; DECISION_HEAD_NUM_CLASSES],
    t_rule: f32,
    t_margin: f32,
) -> Result<Vec<u8>, &'static str> {
    let expected = expected_f16_byte_len(0).ok_or("unsupported linear header")?;
    let mut out = Vec::with_capacity(expected);
    push_f16_header(&mut out, 0, t_rule, t_margin);
    for row in weights {
        for &v in row {
            push_f16_finite(&mut out, v)?;
        }
    }
    for &v in bias {
        push_f16_finite(&mut out, v)?;
    }
    inspect_f16_header(&out)?;
    Ok(out)
}
