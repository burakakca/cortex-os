//! macOS Accelerate BLAS `candle-core` + `candle-nn` full HuggingFace `BertModel` encoder
//! backend for `intfloat/multilingual-e5-small` (`MODEL_ID_CANDLE_F16` — `ADR-0006` §1,
//! zero-`mmap` `P3` crash safety).
//!
//! Architecture implemented verbatim from HuggingFace `intfloat/multilingual-e5-small`
//! (`BertModel` encoder paired with XLM-RoBERTa SentencePiece Fairseq `+1` tokenizer):
//! - `XlmrEmbeddings`: `word_embeddings` (`250_037 x 384`) + BERT 0-based `position_embeddings`
//!   (`0..seq_len`, `512 x 384`, NO `+2` RoBERTa offset) + `token_type_embeddings` (`2 x 384`)
//!   + `LayerNorm` (`eps = 1e-12`)
//! - `N` encoder layers (`12` by default): multi-head self-attention with additive padding mask,
//!   output projection + residual + `LayerNorm`, feed-forward (`dense` -> exact erf `GELU` -> `dense`)
//!   + residual + `LayerNorm`
//! - Loads `"bert."`-prefixed and unprefixed safetensors checkpoints (and optional `"roberta."`
//!   fallback only when `PositionIdScheme::RobertaPaddingOffset` is explicitly configured),
//!   upcasting `F16`/`BF16` weights cleanly to `F32` on CPU Accelerate.
//! - Attention-masked mean pooling over `last_hidden_state` followed by L2 normalization (`f32`).
//!
//! Weights are NEVER memory-mapped: bytes are read once via `read_file_verified_sha256_nofollow`
//! and deserialized via `candle_core::safetensors::load_buffer` -> `VarBuilder::from_tensors`.

#![forbid(unsafe_code)]

use super::artifacts::{VerifiedNeuralArtifacts, MAX_MODEL_WEIGHTS_BYTES};
use super::{
    bert_position_ids, masked_mean_pool_and_l2_normalize, roberta_position_ids, PositionIdScheme,
    XlmrConfig,
};
use candle_core::{DType, Device, Module, Tensor, D};
use candle_nn::{embedding, layer_norm, linear, Embedding, LayerNorm, Linear, VarBuilder};
use cortex_core::{
    read_file_verified_sha256_nofollow, Embedder, EncodedSequence, SpFairseqTokenizer,
    MAX_SENTENCEPIECE_MODEL_BYTES, MODEL_ID_CANDLE_F16, XLMR_UNK_TOKEN_ID,
};
use std::collections::HashMap;
use std::path::Path;

const ATTENTION_MASK_NEG_INF: f32 = -1.0e9;

struct XlmrEmbeddings {
    word_embeddings: Embedding,
    position_embeddings: Embedding,
    token_type_embeddings: Embedding,
    layer_norm: LayerNorm,
    pad_token_id: u32,
    max_position_embeddings: usize,
    position_id_scheme: PositionIdScheme,
}

impl XlmrEmbeddings {
    fn load(vb: VarBuilder, cfg: &XlmrConfig) -> candle_core::Result<Self> {
        let word_embeddings = embedding(cfg.vocab_size, cfg.hidden_size, vb.pp("word_embeddings"))?;
        let position_embeddings = embedding(
            cfg.max_position_embeddings,
            cfg.hidden_size,
            vb.pp("position_embeddings"),
        )?;
        let token_type_embeddings = embedding(
            cfg.type_vocab_size,
            cfg.hidden_size,
            vb.pp("token_type_embeddings"),
        )?;
        let layer_norm = layer_norm(cfg.hidden_size, cfg.layer_norm_eps, vb.pp("LayerNorm"))?;
        Ok(Self {
            word_embeddings,
            position_embeddings,
            token_type_embeddings,
            layer_norm,
            pad_token_id: cfg.pad_token_id,
            max_position_embeddings: cfg.max_position_embeddings,
            position_id_scheme: cfg.position_id_scheme,
        })
    }

    fn forward(&self, input_ids: &[u32], device: &Device) -> candle_core::Result<Tensor> {
        let seq_len = input_ids.len();
        let pos_ids = match self.position_id_scheme {
            PositionIdScheme::BertZeroBased => {
                bert_position_ids(seq_len, self.max_position_embeddings)
            }
            PositionIdScheme::RobertaPaddingOffset => {
                roberta_position_ids(input_ids, self.pad_token_id, self.max_position_embeddings)
            }
        };
        let type_ids = vec![0u32; seq_len];

        let input_t = Tensor::from_slice(input_ids, (1, seq_len), device)?;
        let pos_t = Tensor::from_slice(&pos_ids, (1, seq_len), device)?;
        let type_t = Tensor::from_slice(&type_ids, (1, seq_len), device)?;

        let word = self.word_embeddings.forward(&input_t)?;
        let pos = self.position_embeddings.forward(&pos_t)?;
        let tok_type = self.token_type_embeddings.forward(&type_t)?;

        let sum = ((word + pos)? + tok_type)?;
        self.layer_norm.forward(&sum)
    }
}

struct XlmrSelfAttention {
    query: Linear,
    key: Linear,
    value: Linear,
    num_attention_heads: usize,
    head_dim: usize,
    scale: f64,
}

impl XlmrSelfAttention {
    fn load(vb: VarBuilder, cfg: &XlmrConfig) -> candle_core::Result<Self> {
        let query = linear(cfg.hidden_size, cfg.hidden_size, vb.pp("query"))?;
        let key = linear(cfg.hidden_size, cfg.hidden_size, vb.pp("key"))?;
        let value = linear(cfg.hidden_size, cfg.hidden_size, vb.pp("value"))?;
        let head_dim = cfg.hidden_size / cfg.num_attention_heads;
        let scale = 1.0 / (head_dim as f64).sqrt();
        Ok(Self {
            query,
            key,
            value,
            num_attention_heads: cfg.num_attention_heads,
            head_dim,
            scale,
        })
    }

    fn transpose_for_scores(&self, xs: &Tensor) -> candle_core::Result<Tensor> {
        let (b, seq_len, _) = xs.dims3()?;
        xs.reshape((b, seq_len, self.num_attention_heads, self.head_dim))?
            .transpose(1, 2)?
            .contiguous()
    }

    fn forward(
        &self,
        hidden_states: &Tensor,
        extended_attention_mask: Option<&Tensor>,
    ) -> candle_core::Result<Tensor> {
        let (b, seq_len, hidden_size) = hidden_states.dims3()?;
        let q = self.transpose_for_scores(&self.query.forward(hidden_states)?)?;
        let k = self.transpose_for_scores(&self.key.forward(hidden_states)?)?;
        let v = self.transpose_for_scores(&self.value.forward(hidden_states)?)?;

        let k_t = k.transpose(D::Minus2, D::Minus1)?.contiguous()?;
        let mut scores = (q.matmul(&k_t)? * self.scale)?;
        if let Some(mask) = extended_attention_mask {
            scores = scores.broadcast_add(mask)?;
        }
        let probs = candle_nn::ops::softmax_last_dim(&scores.contiguous()?)?;
        let context = probs
            .matmul(&v)?
            .transpose(1, 2)?
            .contiguous()?
            .reshape((b, seq_len, hidden_size))?;
        Ok(context)
    }
}

struct XlmrSelfOutput {
    dense: Linear,
    layer_norm: LayerNorm,
}

impl XlmrSelfOutput {
    fn load(vb: VarBuilder, cfg: &XlmrConfig) -> candle_core::Result<Self> {
        let dense = linear(cfg.hidden_size, cfg.hidden_size, vb.pp("dense"))?;
        let layer_norm = layer_norm(cfg.hidden_size, cfg.layer_norm_eps, vb.pp("LayerNorm"))?;
        Ok(Self { dense, layer_norm })
    }

    fn forward(&self, hidden_states: &Tensor, residual: &Tensor) -> candle_core::Result<Tensor> {
        let projected = self.dense.forward(hidden_states)?;
        self.layer_norm.forward(&(projected + residual)?)
    }
}

struct XlmrAttention {
    self_attn: XlmrSelfAttention,
    output: XlmrSelfOutput,
}

impl XlmrAttention {
    fn load(vb: VarBuilder, cfg: &XlmrConfig) -> candle_core::Result<Self> {
        let self_attn = XlmrSelfAttention::load(vb.pp("self"), cfg)?;
        let output = XlmrSelfOutput::load(vb.pp("output"), cfg)?;
        Ok(Self { self_attn, output })
    }

    fn forward(
        &self,
        hidden_states: &Tensor,
        extended_attention_mask: Option<&Tensor>,
    ) -> candle_core::Result<Tensor> {
        let context = self
            .self_attn
            .forward(hidden_states, extended_attention_mask)?;
        self.output.forward(&context, hidden_states)
    }
}

struct XlmrIntermediate {
    dense: Linear,
}

impl XlmrIntermediate {
    fn load(vb: VarBuilder, cfg: &XlmrConfig) -> candle_core::Result<Self> {
        let dense = linear(cfg.hidden_size, cfg.intermediate_size, vb.pp("dense"))?;
        Ok(Self { dense })
    }

    fn forward(&self, hidden_states: &Tensor) -> candle_core::Result<Tensor> {
        self.dense.forward(hidden_states)?.gelu_erf()
    }
}

struct XlmrOutput {
    dense: Linear,
    layer_norm: LayerNorm,
}

impl XlmrOutput {
    fn load(vb: VarBuilder, cfg: &XlmrConfig) -> candle_core::Result<Self> {
        let dense = linear(cfg.intermediate_size, cfg.hidden_size, vb.pp("dense"))?;
        let layer_norm = layer_norm(cfg.hidden_size, cfg.layer_norm_eps, vb.pp("LayerNorm"))?;
        Ok(Self { dense, layer_norm })
    }

    fn forward(&self, intermediate: &Tensor, residual: &Tensor) -> candle_core::Result<Tensor> {
        let projected = self.dense.forward(intermediate)?;
        self.layer_norm.forward(&(projected + residual)?)
    }
}

struct XlmrEncoderLayer {
    attention: XlmrAttention,
    intermediate: XlmrIntermediate,
    output: XlmrOutput,
}

impl XlmrEncoderLayer {
    fn load(vb: VarBuilder, cfg: &XlmrConfig) -> candle_core::Result<Self> {
        let attention = XlmrAttention::load(vb.pp("attention"), cfg)?;
        let intermediate = XlmrIntermediate::load(vb.pp("intermediate"), cfg)?;
        let output = XlmrOutput::load(vb.pp("output"), cfg)?;
        Ok(Self {
            attention,
            intermediate,
            output,
        })
    }

    fn forward(
        &self,
        hidden_states: &Tensor,
        extended_attention_mask: Option<&Tensor>,
    ) -> candle_core::Result<Tensor> {
        let attn_out = self
            .attention
            .forward(hidden_states, extended_attention_mask)?;
        let inter = self.intermediate.forward(&attn_out)?;
        self.output.forward(&inter, &attn_out)
    }
}

struct XlmrEncoderModel {
    embeddings: XlmrEmbeddings,
    layers: Vec<XlmrEncoderLayer>,
    device: Device,
    config: XlmrConfig,
}

impl XlmrEncoderModel {
    fn from_safetensors_bytes(weights_bytes: &[u8], config: XlmrConfig) -> Result<Self, String> {
        config.validate()?;
        let device = Device::Cpu;
        // Zero-`mmap` buffer deserialization (preserves `P3` crash safety on macOS).
        let raw_tensors = candle_core::safetensors::load_buffer(weights_bytes, &device)
            .map_err(|e| format!("candle safetensors load_buffer failed: {e}"))?;
        // Explicitly cast `F16`/`BF16` checkpoint weights to `F32` on CPU for native Accelerate SGEMM.
        let mut f32_tensors: HashMap<String, Tensor> = HashMap::with_capacity(raw_tensors.len());
        for (name, tensor) in raw_tensors {
            let casted = match tensor.dtype() {
                DType::F32 => tensor,
                DType::F16 | DType::BF16 => tensor
                    .to_dtype(DType::F32)
                    .map_err(|e| format!("failed casting tensor `{name}` to F32: {e}"))?,
                _ => tensor,
            };
            f32_tensors.insert(name, casted);
        }
        let root_vb = VarBuilder::from_tensors(f32_tensors, DType::F32, &device);
        let vb = if root_vb.contains_tensor("bert.embeddings.word_embeddings.weight") {
            root_vb.pp("bert")
        } else if root_vb.contains_tensor("embeddings.word_embeddings.weight") {
            root_vb
        } else if config.position_id_scheme == PositionIdScheme::RobertaPaddingOffset
            && root_vb.contains_tensor("roberta.embeddings.word_embeddings.weight")
        {
            root_vb.pp("roberta")
        } else {
            root_vb
        };

        let embeddings = XlmrEmbeddings::load(vb.pp("embeddings"), &config)
            .map_err(|e| format!("failed loading BertModel embeddings: {e}"))?;
        let encoder_vb = vb.pp("encoder").pp("layer");
        let mut layers = Vec::with_capacity(config.num_hidden_layers);
        for layer_idx in 0..config.num_hidden_layers {
            let layer = XlmrEncoderLayer::load(encoder_vb.pp(layer_idx), &config)
                .map_err(|e| format!("failed loading BertModel encoder layer {layer_idx}: {e}"))?;
            layers.push(layer);
        }

        Ok(Self {
            embeddings,
            layers,
            device,
            config,
        })
    }

    fn forward_hidden_states(&self, seq: &EncodedSequence) -> Result<Vec<f32>, String> {
        if seq.input_ids.is_empty() || seq.input_ids.len() != seq.attention_mask.len() {
            return Err("invalid EncodedSequence: empty or mismatched input_ids/attention_mask".into());
        }
        let seq_len = seq.input_ids.len().min(self.config.max_seq_len);
        let vocab_cap = self.config.vocab_size as u32;
        let fallback_unk = XLMR_UNK_TOKEN_ID.min(vocab_cap.saturating_sub(1));
        let clamped_ids: Vec<u32> = seq.input_ids[..seq_len]
            .iter()
            .map(|&id| if id < vocab_cap { id } else { fallback_unk })
            .collect();

        let has_pad = seq.attention_mask[..seq_len].contains(&0);
        let extended_mask = if has_pad {
            let additive: Vec<f32> = seq.attention_mask[..seq_len]
                .iter()
                .map(|&m| if m == 0 { ATTENTION_MASK_NEG_INF } else { 0.0 })
                .collect();
            Some(
                Tensor::from_vec(additive, (1, 1, 1, seq_len), &self.device)
                    .map_err(|e| format!("failed building attention mask tensor: {e}"))?,
            )
        } else {
            None
        };

        let mut hidden = self
            .embeddings
            .forward(&clamped_ids, &self.device)
            .map_err(|e| format!("XLM-R embeddings forward failed: {e}"))?;
        for (idx, layer) in self.layers.iter().enumerate() {
            hidden = layer
                .forward(&hidden, extended_mask.as_ref())
                .map_err(|e| format!("XLM-R encoder layer {idx} forward failed: {e}"))?;
        }

        hidden
            .contiguous()
            .and_then(|t| t.flatten_all())
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(|e| format!("failed extracting final XLM-R hidden states: {e}"))
    }
}

/// Real macOS `candle-core` (`Accelerate`) + `candle-nn` XLM-RoBERTa `Embedder`.
pub struct CandleXlmrEmbedder {
    model: XlmrEncoderModel,
    tokenizer: SpFairseqTokenizer,
}

impl CandleXlmrEmbedder {
    /// Construct from pre-verified artifacts discovered by `artifacts::discover_neural_artifacts`.
    pub fn from_verified_artifacts(
        verified: VerifiedNeuralArtifacts,
        config: XlmrConfig,
    ) -> Result<Self, String> {
        Self::from_verified_buffers(&verified.weights_bytes, verified.tokenizer, config)
    }

    /// Construct directly from verified safetensors bytes and a parsed `SpFairseqTokenizer`.
    pub fn from_verified_buffers(
        weights_bytes: &[u8],
        tokenizer: SpFairseqTokenizer,
        config: XlmrConfig,
    ) -> Result<Self, String> {
        let model = XlmrEncoderModel::from_safetensors_bytes(weights_bytes, config)?;
        Ok(Self { model, tokenizer })
    }

    /// Load from disk strictly via single-pass `O_NOFOLLOW` `SHA-256` verification (zero `mmap`).
    pub fn open_verified_files(
        weights_path: &Path,
        expected_weights_sha256: &str,
        tokenizer_path: &Path,
        expected_tokenizer_sha256: &str,
        config: XlmrConfig,
    ) -> Result<Self, String> {
        let weights_bytes = read_file_verified_sha256_nofollow(
            weights_path,
            expected_weights_sha256,
            MAX_MODEL_WEIGHTS_BYTES,
        )?;
        let tok_bytes = read_file_verified_sha256_nofollow(
            tokenizer_path,
            expected_tokenizer_sha256,
            MAX_SENTENCEPIECE_MODEL_BYTES,
        )?;
        let tokenizer = SpFairseqTokenizer::from_sentencepiece_model_bytes(&tok_bytes)
            .map_err(|e| format!("failed parsing verified SentencePiece model: {e}"))?;
        Self::from_verified_buffers(&weights_bytes, tokenizer, config)
    }

    /// Execute the full XLM-R encoder + masked mean pooling + L2 norm on a pre-tokenized sequence.
    pub fn embed_encoded(&self, seq: &EncodedSequence) -> Result<Vec<f32>, String> {
        let seq_len = seq.input_ids.len().min(self.model.config.max_seq_len);
        let hidden = self.model.forward_hidden_states(seq)?;
        masked_mean_pool_and_l2_normalize(
            &hidden,
            &seq.attention_mask[..seq_len],
            self.model.config.hidden_size,
        )
    }

    #[inline]
    pub fn config(&self) -> &XlmrConfig {
        &self.model.config
    }
}

impl Embedder for CandleXlmrEmbedder {
    fn dim(&self) -> usize {
        self.model.config.hidden_size
    }

    fn anisotropy_baseline(&self) -> f32 {
        0.72
    }

    fn is_neural_e5(&self) -> bool {
        true
    }

    fn model_id(&self) -> &str {
        MODEL_ID_CANDLE_F16
    }

    fn embed_query(&self, query: &str) -> Vec<f32> {
        self.try_embed_query(query)
            .unwrap_or_else(|e| panic!("CandleXlmrEmbedder::embed_query failed: {e}"))
    }

    fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
        self.try_embed_passage(title, body)
            .unwrap_or_else(|e| panic!("CandleXlmrEmbedder::embed_passage failed: {e}"))
    }

    fn try_embed_query(&self, query: &str) -> anyhow::Result<Vec<f32>> {
        let seq = self
            .tokenizer
            .encode_e5_query(query, self.model.config.max_seq_len);
        self.embed_encoded(&seq).map_err(anyhow::Error::msg)
    }

    fn try_embed_passage(&self, title: &str, body: &str) -> anyhow::Result<Vec<f32>> {
        let seq = self
            .tokenizer
            .encode_e5_passage_with_title(title, body, self.model.config.max_seq_len);
        self.embed_encoded(&seq).map_err(anyhow::Error::msg)
    }
}
