//! Linux GNU ONNX Runtime (`ort 2.0.0-rc.15`, `load-dynamic`) QInt8 `multilingual-e5-small`
//! backend (`MODEL_ID_ORT_QINT8` — `ADR-0006` §1).
//!
//! Security & resource invariants:
//! - `libonnxruntime.so` is verified via `verify_file_sha256_nofollow` BEFORE `ort::init_from`.
//! - `model_qint8.onnx` is read and `SHA-256`-verified in a single `O_NOFOLLOW` pass
//!   (`read_file_verified_sha256_nofollow`) and loaded via `commit_from_memory` (zero `mmap`).
//! - Intra-op threads are bounded to `ORT_MAX_INTRA_THREADS = 4` to keep daemon RAM bounded.

#![forbid(unsafe_code)]

use super::artifacts::{VerifiedNeuralArtifacts, MAX_MODEL_WEIGHTS_BYTES};
use super::{masked_mean_pool_and_l2_normalize, XlmrConfig, E5_QUERY_MAX_SEQ_LEN};
use cortex_core::{
    read_file_verified_sha256_nofollow, verify_file_sha256_nofollow, Embedder, EncodedSequence,
    SpFairseqTokenizer, MAX_SENTENCEPIECE_MODEL_BYTES, MODEL_ID_ORT_QINT8, XLMR_UNK_TOKEN_ID,
};
use ort::environment::Environment;
use ort::session::builder::GraphOptimizationLevel;
use ort::session::{Session, SessionInputValue};
use ort::value::Tensor;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

/// Bounded intra-op thread count (`<= 4` per `ADR-0006` §1).
pub const ORT_MAX_INTRA_THREADS: usize = 4;

static ORT_ENV: OnceLock<Arc<Environment>> = OnceLock::new();
static ORT_ENV_INIT_LOCK: Mutex<()> = Mutex::new(());

fn init_or_get_ort_env(verified_dylib_path: &Path) -> Result<Arc<Environment>, String> {
    if let Some(env) = ORT_ENV.get() {
        return Ok(Arc::clone(env));
    }
    let _guard = ORT_ENV_INIT_LOCK
        .lock()
        .map_err(|_| "ORT environment init mutex poisoned".to_string())?;
    if let Some(env) = ORT_ENV.get() {
        return Ok(Arc::clone(env));
    }
    let env = ort::init_from(verified_dylib_path)
        .map_err(|e| {
            format!(
                "ort::init_from(`{}`) failed: {e}",
                verified_dylib_path.display()
            )
        })?
        .with_name("cortex-e5")
        .with_telemetry(false)
        .build()
        .map_err(|e| format!("failed building ONNX Runtime environment: {e}"))?;
    let arc = Arc::new(env);
    let _ = ORT_ENV.set(Arc::clone(&arc));
    Ok(arc)
}

/// Linux GNU `ort 2.0.0-rc.15` (`load-dynamic`) neural `multilingual-e5-small` `Embedder`.
pub struct OrtXlmrEmbedder {
    _env: Arc<Environment>,
    session: Mutex<Session>,
    has_token_type_ids: bool,
    tokenizer: SpFairseqTokenizer,
    config: XlmrConfig,
}

impl OrtXlmrEmbedder {
    /// Construct from pre-verified artifacts discovered by `artifacts::discover_neural_artifacts`.
    pub fn from_verified_artifacts(
        verified: VerifiedNeuralArtifacts,
        config: XlmrConfig,
    ) -> Result<Self, String> {
        let dylib_path = verified.ort_dylib_path.as_deref().ok_or_else(|| {
            "Linux GNU ORT backend requires a SHA-256-verified `libonnxruntime.so` path".to_string()
        })?;
        Self::from_verified_parts(
            dylib_path,
            &verified.weights_bytes,
            verified.tokenizer,
            config,
        )
    }

    /// Open and verify `libonnxruntime.so`, `model_qint8.onnx`, and `sentencepiece.bpe.model`
    /// strictly via `O_NOFOLLOW` `SHA-256` before loading into ONNX Runtime.
    pub fn open_verified_files(
        dylib_path: &Path,
        expected_dylib_sha256: &str,
        onnx_path: &Path,
        expected_onnx_sha256: &str,
        tokenizer_path: &Path,
        expected_tokenizer_sha256: &str,
        config: XlmrConfig,
    ) -> Result<Self, String> {
        verify_file_sha256_nofollow(dylib_path, expected_dylib_sha256)?;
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
        Self::from_verified_parts(dylib_path, &onnx_bytes, tokenizer, config)
    }

    fn from_verified_parts(
        verified_dylib_path: &Path,
        onnx_bytes: &[u8],
        tokenizer: SpFairseqTokenizer,
        config: XlmrConfig,
    ) -> Result<Self, String> {
        config.validate()?;
        let env = init_or_get_ort_env(verified_dylib_path)?;
        let intra_threads = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(2)
            .clamp(1, ORT_MAX_INTRA_THREADS);
        let session = Session::builder(&env)
            .map_err(|e| format!("ort Session::builder failed: {e}"))?
            .with_optimization_level(GraphOptimizationLevel::Level3)
            .map_err(|e| format!("ort with_optimization_level failed: {e}"))?
            .with_intra_threads(intra_threads)
            .map_err(|e| format!("ort with_intra_threads({intra_threads}) failed: {e}"))?
            .with_inter_threads(1)
            .map_err(|e| format!("ort with_inter_threads(1) failed: {e}"))?
            .commit_from_memory(onnx_bytes)
            .map_err(|e| format!("ort commit_from_memory failed: {e}"))?;

        let has_token_type_ids = session
            .inputs()
            .iter()
            .any(|outlet| outlet.name() == "token_type_ids");

        Ok(Self {
            _env: env,
            session: Mutex::new(session),
            has_token_type_ids,
            tokenizer,
            config,
        })
    }

    /// Execute ONNX Runtime inference on a pre-tokenized sequence -> masked mean pool + L2 norm.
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

        let ids_tensor = Tensor::from_array(([1usize, seq_len], ids_i64))
            .map_err(|e| format!("ort input_ids tensor error: {e}"))?;
        let mask_tensor = Tensor::from_array(([1usize, seq_len], mask_i64))
            .map_err(|e| format!("ort attention_mask tensor error: {e}"))?;

        let mut inputs: Vec<(&str, SessionInputValue<'_>)> = Vec::with_capacity(3);
        inputs.push(("input_ids", SessionInputValue::from(ids_tensor)));
        inputs.push(("attention_mask", SessionInputValue::from(mask_tensor)));
        if self.has_token_type_ids {
            let type_tensor = Tensor::from_array(([1usize, seq_len], vec![0i64; seq_len]))
                .map_err(|e| format!("ort token_type_ids tensor error: {e}"))?;
            inputs.push(("token_type_ids", SessionInputValue::from(type_tensor)));
        }

        let mut session = self
            .session
            .lock()
            .map_err(|_| "ORT session mutex poisoned".to_string())?;
        let outputs = session
            .run(inputs)
            .map_err(|e| format!("ort session.run failed: {e}"))?;
        let fallback_val = if outputs.get("last_hidden_state").is_some() {
            None
        } else {
            Some(
                outputs
                    .values()
                    .next()
                    .ok_or_else(|| "ort session produced zero outputs".to_string())?,
            )
        };
        let out_val: &ort::value::Value = match outputs.get("last_hidden_state") {
            Some(v) => v,
            None => fallback_val
                .as_deref()
                .ok_or_else(|| "ort session produced zero outputs".to_string())?,
        };
        let (shape, data) = out_val
            .try_extract_tensor::<f32>()
            .map_err(|e| format!("ort try_extract_tensor::<f32> failed: {e}"))?;

        let dims: &[i64] = shape;
        let hidden_size = match dims {
            [1, s, h] if *s == seq_len as i64 && *h > 0 => *h as usize,
            [s, h] if *s == seq_len as i64 && *h > 0 => *h as usize,
            other => {
                return Err(format!(
                    "unexpected ort output tensor shape {:?} (expected [1, {seq_len}, {}])",
                    other, self.config.hidden_size
                ));
            }
        };
        if hidden_size != self.config.hidden_size {
            return Err(format!(
                "ort hidden_size mismatch: got {hidden_size}, expected {}",
                self.config.hidden_size
            ));
        }

        masked_mean_pool_and_l2_normalize(data, &seq.attention_mask[..seq_len], hidden_size)
    }
}

impl Embedder for OrtXlmrEmbedder {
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
        MODEL_ID_ORT_QINT8
    }

    fn embed_query(&self, query: &str) -> Vec<f32> {
        self.try_embed_query(query)
            .unwrap_or_else(|e| panic!("OrtXlmrEmbedder::embed_query failed: {e}"))
    }

    fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
        self.try_embed_passage(title, body)
            .unwrap_or_else(|e| panic!("OrtXlmrEmbedder::embed_passage failed: {e}"))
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
