//! Linux musl pure-Rust `tract-onnx 0.21.10` (`0` C++ FFI) `multilingual-e5-small` backend
//! (`MODEL_ID_TRACT_QINT8` — `ADR-0006` §1, zero-`mmap` `P3` crash safety).
//!
//! Loads SHA-256-verified unfused INT8 opset 13–14 ONNX bytes directly from memory via
//! `Cursor::new(verified_bytes)` -> `tract_onnx::onnx().model_for_read(...)` ->
//! symbolic sequence-length input facts -> `into_optimized()` -> `into_runnable()`,
//! followed by shared attention-masked mean pooling and L2 normalization.

#![forbid(unsafe_code)]

use super::artifacts::{VerifiedNeuralArtifacts, MAX_MODEL_WEIGHTS_BYTES};
use super::{
    map_onnx_input_names, masked_mean_pool_and_l2_normalize, OnnxInputSlot, XlmrConfig,
    E5_QUERY_MAX_SEQ_LEN,
};
use crate::runtime_init::InferencePermitPool;
use cortex_core::{
    read_file_verified_sha256_nofollow, Embedder, EncodedSequence, SpFairseqTokenizer,
    MAX_SENTENCEPIECE_MODEL_BYTES, MODEL_ID_TRACT_QINT8, XLMR_UNK_TOKEN_ID,
};
use std::io::Cursor;
use std::path::Path;
use tract_onnx::prelude::*;

type TractRunnablePlan = SimplePlan<TypedFact, Box<dyn TypedOp>, Graph<TypedFact, Box<dyn TypedOp>>>;

/// Pure-Rust `tract-onnx 0.21.10` neural `multilingual-e5-small` `Embedder` for static Linux musl.
pub struct TractXlmrEmbedder {
    plan: TractRunnablePlan,
    input_slots: Vec<OnnxInputSlot>,
    tokenizer: SpFairseqTokenizer,
    config: XlmrConfig,
    permits: InferencePermitPool,
}

impl TractXlmrEmbedder {
    /// Construct from pre-verified artifacts discovered by `artifacts::discover_neural_artifacts`.
    pub fn from_verified_artifacts(
        verified: VerifiedNeuralArtifacts,
        config: XlmrConfig,
    ) -> Result<Self, String> {
        Self::from_verified_buffers(&verified.weights_bytes, verified.tokenizer, config)
    }

    /// Load and optimize an unfused INT8 ONNX model from verified in-memory bytes (zero `mmap`),
    /// binding ONNX inputs strictly by node name (`input_ids`, `attention_mask`, `token_type_ids`).
    pub fn from_verified_buffers(
        onnx_bytes: &[u8],
        tokenizer: SpFairseqTokenizer,
        config: XlmrConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        let mut cursor = Cursor::new(onnx_bytes);
        let mut model = tract_onnx::onnx()
            .model_for_read(&mut cursor)
            .map_err(|e| format!("tract-onnx failed reading ONNX model bytes: {e}"))?;

        let input_names: Vec<String> = model
            .inputs
            .iter()
            .map(|outlet| model.node(outlet.node).name.clone())
            .collect();
        let input_name_refs: Vec<&str> = input_names.iter().map(String::as_str).collect();
        let input_slots = map_onnx_input_names(&input_name_refs)?;

        let seq_sym = model.symbols.sym("S");
        let input_fact = InferenceFact::dt_shape(
            i64::datum_type(),
            tvec!(TDim::from(1i64), seq_sym.to_dim()),
        );
        for (idx, name) in input_names.iter().enumerate() {
            model = model
                .with_input_fact(idx, input_fact.clone())
                .map_err(|e| format!("tract-onnx with_input_fact({idx}, `{name}`) failed: {e}"))?;
        }

        let plan = model
            .into_optimized()
            .map_err(|e| format!("tract-onnx into_optimized failed: {e}"))?
            .into_runnable()
            .map_err(|e| format!("tract-onnx into_runnable failed: {e}"))?;

        Ok(Self {
            plan,
            input_slots,
            tokenizer,
            config,
            permits: InferencePermitPool::for_host_parallelism(),
        })
    }

    /// Open and verify ONNX + SentencePiece files strictly via single-pass `O_NOFOLLOW` `SHA-256`.
    pub fn open_verified_files(
        onnx_path: &Path,
        expected_onnx_sha256: &str,
        tokenizer_path: &Path,
        expected_tokenizer_sha256: &str,
        config: XlmrConfig,
    ) -> Result<Self, String> {
        let onnx_bytes = read_file_verified_sha256_nofollow(
            onnx_path,
            expected_onnx_sha256,
            MAX_MODEL_WEIGHTS_BYTES,
        )?;
        let tok_bytes = read_file_verified_sha256_nofollow(
            tokenizer_path,
            expected_tokenizer_sha256,
            MAX_SENTENCEPIECE_MODEL_BYTES,
        )?;
        let tokenizer = SpFairseqTokenizer::from_sentencepiece_model_bytes(&tok_bytes)
            .map_err(|e| format!("failed parsing verified SentencePiece model: {e}"))?;
        Self::from_verified_buffers(&onnx_bytes, tokenizer, config)
    }

    /// Run pure-Rust `tract-onnx` inference on a pre-tokenized sequence -> masked mean pool + L2 norm.
    pub fn embed_encoded(&self, seq: &EncodedSequence) -> Result<Vec<f32>, String> {
        if seq.input_ids.is_empty() || seq.input_ids.len() != seq.attention_mask.len() {
            return Err("invalid EncodedSequence: empty or mismatched input_ids/attention_mask".into());
        }
        let seq_len = seq.input_ids.len().min(self.config.max_seq_len);
        let vocab_cap = self.config.vocab_size as u32;
        let fallback_unk = XLMR_UNK_TOKEN_ID.min(vocab_cap.saturating_sub(1));

        let ids_i64: Vec<i64> = seq.input_ids[..seq_len]
            .iter()
            .map(|&id| i64::from(if id < vocab_cap { id } else { fallback_unk }))
            .collect();
        let mask_i64: Vec<i64> = seq.attention_mask[..seq_len]
            .iter()
            .map(|&m| i64::from(u8::from(m != 0)))
            .collect();

        let mut inputs: TVec<TValue> = TVec::with_capacity(self.input_slots.len());
        for &slot in &self.input_slots {
            match slot {
                OnnxInputSlot::InputIds => {
                    let ids_tensor = Tensor::from_shape(&[1, seq_len], &ids_i64)
                        .map_err(|e| format!("tract input_ids tensor error: {e}"))?;
                    inputs.push(ids_tensor.into());
                }
                OnnxInputSlot::AttentionMask => {
                    let mask_tensor = Tensor::from_shape(&[1, seq_len], &mask_i64)
                        .map_err(|e| format!("tract attention_mask tensor error: {e}"))?;
                    inputs.push(mask_tensor.into());
                }
                OnnxInputSlot::TokenTypeIds => {
                    let type_ids = vec![0i64; seq_len];
                    let type_tensor = Tensor::from_shape(&[1, seq_len], &type_ids)
                        .map_err(|e| format!("tract token_type_ids tensor error: {e}"))?;
                    inputs.push(type_tensor.into());
                }
            }
        }

        let _permit = self.permits.acquire();
        let outputs = self
            .plan
            .run(inputs)
            .map_err(|e| format!("tract-onnx inference run failed: {e}"))?;
        let out_tensor = outputs
            .first()
            .ok_or_else(|| "tract-onnx produced zero output tensors".to_string())?;
        let shape = out_tensor.shape();
        let hidden_size = match shape {
            [1, s, h] if *s == seq_len => *h,
            [s, h] if *s == seq_len => *h,
            other => {
                return Err(format!(
                    "unexpected tract-onnx output tensor shape {:?} (expected [1, {seq_len}, {}])",
                    other, self.config.hidden_size
                ));
            }
        };
        if hidden_size != self.config.hidden_size {
            return Err(format!(
                "tract-onnx hidden_size mismatch: got {hidden_size}, expected {}",
                self.config.hidden_size
            ));
        }

        let hidden_slice = out_tensor
            .as_slice::<f32>()
            .map_err(|e| format!("tract-onnx output is not contiguous f32: {e}"))?;
        masked_mean_pool_and_l2_normalize(
            hidden_slice,
            &seq.attention_mask[..seq_len],
            hidden_size,
        )
    }
}

impl Embedder for TractXlmrEmbedder {
    fn dim(&self) -> usize {
        self.config.hidden_size
    }

    fn anisotropy_baseline(&self) -> f32 {
        0.72
    }

    fn is_neural_e5(&self) -> bool {
        true
    }

    fn model_id(&self) -> &str {
        MODEL_ID_TRACT_QINT8
    }

    fn embed_query(&self, query: &str) -> Vec<f32> {
        self.try_embed_query(query)
            .unwrap_or_else(|e| panic!("TractXlmrEmbedder::embed_query failed: {e}"))
    }

    fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
        self.try_embed_passage(title, body)
            .unwrap_or_else(|e| panic!("TractXlmrEmbedder::embed_passage failed: {e}"))
    }

    fn try_embed_query(&self, query: &str) -> anyhow::Result<Vec<f32>> {
        let query_max_len = self.config.max_seq_len.min(E5_QUERY_MAX_SEQ_LEN);
        let seq = self.tokenizer.encode_e5_query(query, query_max_len);
        self.embed_encoded(&seq).map_err(anyhow::Error::msg)
    }

    fn try_embed_passage(&self, title: &str, body: &str) -> anyhow::Result<Vec<f32>> {
        let seq = self
            .tokenizer
            .encode_e5_passage_with_title(title, body, self.config.max_seq_len);
        self.embed_encoded(&seq).map_err(anyhow::Error::msg)
    }
}
