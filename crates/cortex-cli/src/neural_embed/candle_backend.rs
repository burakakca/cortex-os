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
//!   keeping `word_embeddings.weight` in native `F16`/`BF16` for lookup-time `F32` casting
//!   (`-192 MiB` RSS, bit-identical) and upcasting encoder weights to `F32` on CPU Accelerate.
//! - Attention-masked mean pooling over `last_hidden_state` followed by L2 normalization (`f32`).
//!
//! Weights are NEVER memory-mapped: bytes are read once via `read_file_verified_sha256_nofollow`
//! and deserialized via `candle_core::safetensors::load_buffer` -> `VarBuilder::from_tensors`.

#![forbid(unsafe_code)]

use super::artifacts::{VerifiedNeuralArtifacts, MAX_MODEL_WEIGHTS_BYTES};
use super::gelu_op::apply_fast_gelu_erf;
use super::{
    bert_position_ids, masked_mean_pool_and_l2_normalize, roberta_position_ids, PositionIdScheme,
    XlmrConfig, E5_QUERY_MAX_SEQ_LEN,
};
use crate::runtime_init::InferencePermitPool;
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
    fn load(
        vb: VarBuilder,
        word_embeddings: Embedding,
        cfg: &XlmrConfig,
    ) -> candle_core::Result<Self> {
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
        let word = if word.dtype() == DType::F32 {
            word
        } else {
            word.to_dtype(DType::F32)?
        };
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
        // Scale `q` (`[B, H, L, D]`) prior to `matmul` rather than scaling `scores` (`[B, H, L, L]`),
        // and pass transposed `k_t` directly since BLAS/Accelerate `sgemm` handles `transa = 'T'`.
        let q = (self.transpose_for_scores(&self.query.forward(hidden_states)?)? * self.scale)?;
        let k = self.transpose_for_scores(&self.key.forward(hidden_states)?)?;
        let v = self.transpose_for_scores(&self.value.forward(hidden_states)?)?;

        let k_t = k.transpose(D::Minus2, D::Minus1)?;
        let mut scores = q.matmul(&k_t)?;
        if let Some(mask) = extended_attention_mask {
            scores = scores.broadcast_add(mask)?;
        }
        let probs = candle_nn::ops::softmax_last_dim(&scores)?;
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
        let projected = self.dense.forward(hidden_states)?;
        apply_fast_gelu_erf(&projected)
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
        let mut raw_tensors = candle_core::safetensors::load_buffer(weights_bytes, &device)
            .map_err(|e| format!("candle safetensors load_buffer failed: {e}"))?;
        let prefix = if raw_tensors.contains_key("bert.embeddings.word_embeddings.weight") {
            "bert."
        } else if raw_tensors.contains_key("embeddings.word_embeddings.weight") {
            ""
        } else if config.position_id_scheme == PositionIdScheme::RobertaPaddingOffset
            && raw_tensors.contains_key("roberta.embeddings.word_embeddings.weight")
        {
            "roberta."
        } else {
            ""
        };
        let word_emb_key = format!("{prefix}embeddings.word_embeddings.weight");
        let word_emb_tensor = raw_tensors.remove(&word_emb_key).ok_or_else(|| {
            format!("failed loading BertModel embeddings: missing tensor `{word_emb_key}`")
        })?;
        let (vocab_rows, emb_dim) = word_emb_tensor.dims2().map_err(|e| {
            format!(
                "failed loading BertModel embeddings: `{word_emb_key}` must be 2D [{}, {}]: {e}",
                config.vocab_size, config.hidden_size
            )
        })?;
        if vocab_rows != config.vocab_size || emb_dim != config.hidden_size {
            return Err(format!(
                "failed loading BertModel embeddings: `{word_emb_key}` shape mismatch: got [{vocab_rows}, {emb_dim}], expected [{}, {}]",
                config.vocab_size, config.hidden_size
            ));
        }
        if !matches!(
            word_emb_tensor.dtype(),
            DType::F16 | DType::BF16 | DType::F32
        ) {
            return Err(format!(
                "failed loading BertModel embeddings: `{word_emb_key}` unsupported dtype {:?}",
                word_emb_tensor.dtype()
            ));
        }
        // Keep `word_embeddings.weight` (`250_037 x 384`, 81.4% of model weights) in native
        // `F16`/`BF16` and cast only looked-up `(1, seq_len, hidden)` slices to `F32` (-192 MiB RSS).
        let word_embeddings = Embedding::new(word_emb_tensor, config.hidden_size);

        // Explicitly cast remaining `F16`/`BF16` weights to `F32` on CPU for native Accelerate SGEMM.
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
        let vb = match prefix {
            "bert." => root_vb.pp("bert"),
            "roberta." => root_vb.pp("roberta"),
            _ => root_vb,
        };

        let embeddings = XlmrEmbeddings::load(vb.pp("embeddings"), word_embeddings, &config)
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
            .flatten_all()
            .and_then(|t| t.to_vec1::<f32>())
            .map_err(|e| format!("failed extracting final XLM-R hidden states: {e}"))
    }
}

/// Real macOS `candle-core` (`Accelerate`) + `candle-nn` XLM-RoBERTa `Embedder`.
pub struct CandleXlmrEmbedder {
    model: XlmrEncoderModel,
    tokenizer: SpFairseqTokenizer,
    permits: InferencePermitPool,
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
        Ok(Self {
            model,
            tokenizer,
            permits: InferencePermitPool::for_host_parallelism(),
        })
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
        let _permit = self.permits.acquire();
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
        let query_max_len = self.model.config.max_seq_len.min(E5_QUERY_MAX_SEQ_LEN);
        let seq = self.tokenizer.encode_e5_query(query, query_max_len);
        self.embed_encoded(&seq).map_err(anyhow::Error::msg)
    }

    fn try_embed_passage(&self, title: &str, body: &str) -> anyhow::Result<Vec<f32>> {
        let seq = self
            .tokenizer
            .encode_e5_passage_with_title(title, body, self.model.config.max_seq_len);
        self.embed_encoded(&seq).map_err(anyhow::Error::msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::tensor::{f16_bits_to_f32, f32_to_f16_bits};
    use cortex_core::{
        cosine_similarity, encode_sentencepiece_model_proto, SP_PIECE_TYPE_CONTROL,
        SP_PIECE_TYPE_NORMAL, SP_PIECE_TYPE_UNKNOWN,
    };

    fn test_sp_tokenizer() -> SpFairseqTokenizer {
        let pieces: Vec<(&str, f32, u32)> = vec![
            ("<unk>", 0.0, SP_PIECE_TYPE_UNKNOWN),
            ("<s>", 0.0, SP_PIECE_TYPE_CONTROL),
            ("</s>", 0.0, SP_PIECE_TYPE_CONTROL),
            ("\u{2581}query", -1.0, SP_PIECE_TYPE_NORMAL),
            (":", -1.1, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}passage", -1.0, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}alpha", -1.2, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}beta", -1.2, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}gamma", -1.2, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}sql", -1.3, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}auth", -1.3, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}guard", -1.3, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}rust", -1.3, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}cache", -1.3, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}ödeme", -1.4, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}zaman", -1.4, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}", -2.5, SP_PIECE_TYPE_NORMAL),
        ];
        let proto = encode_sentencepiece_model_proto(&pieces);
        SpFairseqTokenizer::from_sentencepiece_model_bytes(&proto).expect("parse test sp model")
    }

    fn synth_safetensors(cfg: &XlmrConfig, seed: u64, as_f16: bool, quantize_f32_via_f16: bool) -> Vec<u8> {
        let mut st = seed;
        let mut next_vec = |len: usize, scale: f32, bias: f32| -> Vec<f32> {
            (0..len)
                .map(|_| {
                    st = st.wrapping_add(0x9E37_79B9_7F4A_7C15);
                    let mut z = st;
                    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                    z ^= z >> 31;
                    let u = ((z >> 40) as f32) / ((1u32 << 24) as f32);
                    let v = bias + (u * 2.0 - 1.0) * scale;
                    if quantize_f32_via_f16 {
                        f16_bits_to_f32(f32_to_f16_bits(v))
                    } else {
                        v
                    }
                })
                .collect()
        };

        let h = cfg.hidden_size;
        let inter = cfg.intermediate_size;
        let mut specs: Vec<(String, Vec<usize>, Vec<f32>)> = vec![
            (
                "bert.embeddings.word_embeddings.weight".into(),
                vec![cfg.vocab_size, h],
                next_vec(cfg.vocab_size * h, 0.25, 0.0),
            ),
            (
                "bert.embeddings.position_embeddings.weight".into(),
                vec![cfg.max_position_embeddings, h],
                next_vec(cfg.max_position_embeddings * h, 0.15, 0.0),
            ),
            (
                "bert.embeddings.token_type_embeddings.weight".into(),
                vec![cfg.type_vocab_size, h],
                next_vec(cfg.type_vocab_size * h, 0.05, 0.0),
            ),
            (
                "bert.embeddings.LayerNorm.weight".into(),
                vec![h],
                next_vec(h, 0.08, 1.0),
            ),
            (
                "bert.embeddings.LayerNorm.bias".into(),
                vec![h],
                next_vec(h, 0.03, 0.0),
            ),
        ];
        for i in 0..cfg.num_hidden_layers {
            let lp = format!("bert.encoder.layer.{i}");
            specs.extend([
                (format!("{lp}.attention.self.query.weight"), vec![h, h], next_vec(h * h, 0.2, 0.0)),
                (format!("{lp}.attention.self.query.bias"), vec![h], next_vec(h, 0.04, 0.0)),
                (format!("{lp}.attention.self.key.weight"), vec![h, h], next_vec(h * h, 0.2, 0.0)),
                (format!("{lp}.attention.self.key.bias"), vec![h], next_vec(h, 0.04, 0.0)),
                (format!("{lp}.attention.self.value.weight"), vec![h, h], next_vec(h * h, 0.2, 0.0)),
                (format!("{lp}.attention.self.value.bias"), vec![h], next_vec(h, 0.04, 0.0)),
                (format!("{lp}.attention.output.dense.weight"), vec![h, h], next_vec(h * h, 0.2, 0.0)),
                (format!("{lp}.attention.output.dense.bias"), vec![h], next_vec(h, 0.04, 0.0)),
                (format!("{lp}.attention.output.LayerNorm.weight"), vec![h], next_vec(h, 0.08, 1.0)),
                (format!("{lp}.attention.output.LayerNorm.bias"), vec![h], next_vec(h, 0.03, 0.0)),
                (format!("{lp}.intermediate.dense.weight"), vec![inter, h], next_vec(inter * h, 0.18, 0.0)),
                (format!("{lp}.intermediate.dense.bias"), vec![inter], next_vec(inter, 0.04, 0.0)),
                (format!("{lp}.output.dense.weight"), vec![h, inter], next_vec(h * inter, 0.18, 0.0)),
                (format!("{lp}.output.dense.bias"), vec![h], next_vec(h, 0.04, 0.0)),
                (format!("{lp}.output.LayerNorm.weight"), vec![h], next_vec(h, 0.08, 1.0)),
                (format!("{lp}.output.LayerNorm.bias"), vec![h], next_vec(h, 0.03, 0.0)),
            ]);
        }

        let dtype_tag = if as_f16 { "F16" } else { "F32" };
        let mut header_map = serde_json::Map::new();
        let mut data_buf = Vec::new();
        for (name, shape, values) in specs {
            let start = data_buf.len();
            if as_f16 {
                for v in values {
                    data_buf.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes());
                }
            } else {
                for v in values {
                    data_buf.extend_from_slice(&v.to_le_bytes());
                }
            }
            let end = data_buf.len();
            header_map.insert(
                name,
                serde_json::json!({
                    "dtype": dtype_tag,
                    "shape": shape,
                    "data_offsets": [start, end],
                }),
            );
        }
        let header_bytes =
            serde_json::to_vec(&serde_json::Value::Object(header_map)).expect("serialize header");
        let mut out = Vec::with_capacity(8 + header_bytes.len() + data_buf.len());
        out.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
        out.extend_from_slice(&header_bytes);
        out.extend_from_slice(&data_buf);
        out
    }

    #[test]
    fn native_f16_word_embeddings_match_f32_reference_bit_identically_and_halve_table_bytes() {
        let cfg = XlmrConfig {
            vocab_size: 64,
            hidden_size: 16,
            num_hidden_layers: 2,
            num_attention_heads: 2,
            intermediate_size: 32,
            max_position_embeddings: 64,
            type_vocab_size: 2,
            layer_norm_eps: 1e-12,
            pad_token_id: 0,
            max_seq_len: 64,
            position_id_scheme: PositionIdScheme::BertZeroBased,
        };
        let f16_bytes = synth_safetensors(&cfg, 0xDF31_4009, true, false);
        let f32_ref_bytes = synth_safetensors(&cfg, 0xDF31_4009, false, true);

        let emb_f16 = CandleXlmrEmbedder::from_verified_buffers(
            &f16_bytes,
            test_sp_tokenizer(),
            cfg.clone(),
        )
        .expect("load native F16 word_embeddings Candle model");
        let emb_f32 = CandleXlmrEmbedder::from_verified_buffers(
            &f32_ref_bytes,
            test_sp_tokenizer(),
            cfg.clone(),
        )
        .expect("load F32 reference Candle model");

        assert!(emb_f16.model.device.is_cpu(), "Candle must stay on Device::Cpu");
        let f16_table = emb_f16.model.embeddings.word_embeddings.embeddings();
        let f32_table = emb_f32.model.embeddings.word_embeddings.embeddings();
        assert_eq!(f16_table.dtype(), DType::F16, "word_embeddings must remain native F16");
        assert_eq!(f32_table.dtype(), DType::F32);
        assert_eq!(
            emb_f16.model.embeddings.position_embeddings.embeddings().dtype(),
            DType::F32,
            "encoder/position weights must stay F32 for Accelerate SGEMM"
        );
        assert_eq!(
            f16_table.elem_count() * f16_table.dtype().size_in_bytes() * 2,
            f32_table.elem_count() * f32_table.dtype().size_in_bytes(),
            "native F16 word_embeddings must occupy exactly half the memory of F32"
        );

        for sample in ["sql auth guard", "ödeme zaman", "rust cache alpha beta"] {
            let v_f16 = emb_f16.try_embed_query(sample).expect("f16 query");
            let v_f32 = emb_f32.try_embed_query(sample).expect("f32 query");
            let cos = cosine_similarity(&v_f16, &v_f32);
            let max_diff = v_f16
                .iter()
                .zip(v_f32.iter())
                .map(|(a, b)| (a - b).abs())
                .fold(0.0f32, f32::max);
            assert!(
                cos >= 0.99999,
                "F16 lookup vs F32 reference cosine parity failed for `{sample}`: cos={cos}"
            );
            assert!(
                max_diff < 1e-6,
                "F16 lookup vs F32 reference diverged for `{sample}`: max_diff={max_diff}"
            );
        }

        // Wrong vocab_size shape must still fail closed.
        let mut bad_cfg = cfg;
        bad_cfg.vocab_size = 32;
        let shape_err = CandleXlmrEmbedder::from_verified_buffers(
            &f16_bytes,
            test_sp_tokenizer(),
            bad_cfg,
        )
        .err()
        .expect("mismatched word_embeddings shape must fail closed");
        assert!(shape_err.contains("shape mismatch"), "got: {shape_err}");
    }

    #[test]
    fn query_embeddings_cap_at_256_tokens_while_passages_retain_512() {
        let cfg = XlmrConfig {
            vocab_size: 64,
            hidden_size: 16,
            num_hidden_layers: 1,
            num_attention_heads: 2,
            intermediate_size: 32,
            max_position_embeddings: 512,
            type_vocab_size: 2,
            layer_norm_eps: 1e-12,
            pad_token_id: 0,
            max_seq_len: 512,
            position_id_scheme: PositionIdScheme::BertZeroBased,
        };
        let bytes = synth_safetensors(&cfg, 0xDF31_4256, true, false);
        let emb = CandleXlmrEmbedder::from_verified_buffers(
            &bytes,
            test_sp_tokenizer(),
            cfg.clone(),
        )
        .expect("load 512-pos Candle model");

        let shared_prefix = "alpha ".repeat(280);
        let text_a = format!("{shared_prefix}sql auth guard rust cache");
        let text_b = format!("{shared_prefix}ödeme zaman beta gamma");

        let tok = test_sp_tokenizer();
        let uncapped_seq_a = tok.encode_e5_query(&text_a, 512);
        assert!(
            uncapped_seq_a.input_ids.len() > E5_QUERY_MAX_SEQ_LEN,
            "test input must exceed 256 tokens (got {})",
            uncapped_seq_a.input_ids.len()
        );

        // Queries are capped at E5_QUERY_MAX_SEQ_LEN (256), so differences past token 256 are truncated.
        let qa = emb.try_embed_query(&text_a).expect("query a");
        let qb = emb.try_embed_query(&text_b).expect("query b");
        let expected_q256 = emb
            .embed_encoded(&tok.encode_e5_query(&text_a, E5_QUERY_MAX_SEQ_LEN))
            .expect("explicit 256-token query");
        let q_diff = qa
            .iter()
            .zip(qb.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        let q_expected_diff = qa
            .iter()
            .zip(expected_q256.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(
            q_diff < 1e-6 && cosine_similarity(&qa, &qb) >= 0.99999,
            "queries diverging past token 256 must produce identical embeddings (diff={q_diff})"
        );
        assert!(
            q_expected_diff < 1e-6,
            "try_embed_query must match explicit 256-token encode (diff={q_expected_diff})"
        );

        // Passages retain full 512-token capacity, so differences past token 256 remain visible.
        let pa = emb.try_embed_passage("", &text_a).expect("passage a");
        let pb = emb.try_embed_passage("", &text_b).expect("passage b");
        let p_diff = pa
            .iter()
            .zip(pb.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(
            p_diff > 1e-4,
            "passages must retain full 512-token window so tail tokens differentiate embeddings (diff={p_diff})"
        );

        // Configs with max_seq_len < 256 continue to enforce the smaller config cap.
        let mut small_cfg = cfg;
        small_cfg.max_seq_len = 64;
        let emb_small = CandleXlmrEmbedder::from_verified_buffers(
            &bytes,
            test_sp_tokenizer(),
            small_cfg,
        )
        .expect("load 64-cap Candle model");
        let q_small = emb_small.try_embed_query(&text_a).expect("query 64-cap");
        let expected_q64 = emb_small
            .embed_encoded(&tok.encode_e5_query(&text_a, 64))
            .expect("explicit 64-token query");
        let small_diff = q_small
            .iter()
            .zip(expected_q64.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(
            small_diff < 1e-6,
            "config.max_seq_len < 256 must remain respected (diff={small_diff})"
        );
    }
}
