//! Triple-target local neural `intfloat/multilingual-e5-small` embedding runtime
//! (`ADR-0006` §1, `C5`, `H14`).
//!
//! HuggingFace `intfloat/multilingual-e5-small` pairs an XLM-RoBERTa SentencePiece tokenizer
//! (`<s>=0, <pad>=1, </s>=2, <unk>=3`, Fairseq `+1`, `vocab_size = 250_037`) with a 12-layer
//! **`BertModel`** encoder (`hidden_size = 384`, `num_hidden_layers = 12`, `num_attention_heads = 12`,
//! `intermediate_size = 1536`, `max_position_embeddings = 512`, `type_vocab_size = 2`,
//! `layer_norm_eps = 1e-12`, 0-based `position_ids = 0..seq_len`, `"bert."` or unprefixed keys).
//!
//! - **macOS (`embed-runtime`):** `candle-core` + `candle-nn` (`Accelerate` BLAS), full
//!   12-layer `BertModel` encoder loaded strictly zero-`mmap` from SHA-256-verified safetensors
//!   (`MODEL_ID_CANDLE_F16`).
//! - **Linux GNU (`embed-runtime`):** `ort 2.0.0-rc.15` (`load-dynamic`) with SHA-256-verified
//!   `libonnxruntime.so` and QInt8 ONNX model, bounded to `<= 4` intra-op threads
//!   (`MODEL_ID_ORT_QINT8`).
//! - **Linux musl (`embed-runtime`):** pure-Rust `tract-onnx 0.21.10` (0 C++ FFI) loading
//!   SHA-256-verified unfused INT8 ONNX bytes via `Cursor` with strict named input binding
//!   (`MODEL_ID_TRACT_QINT8`).
//! - **Clean fallback / `--no-default-features`:** verified `PreadTableEmbedder`
//!   (`MODEL_ID_PREAD_TABLE`) or `DeterministicEmbedder` (`MODEL_ID_DETERMINISTIC`), while
//!   always failing closed on any SHA-256 tamper, symlink, or corrupt artifact.

#![forbid(unsafe_code)]

pub mod artifacts;
#[cfg(all(target_os = "macos", feature = "embed-runtime"))]
pub mod candle_backend;
#[cfg(all(target_os = "macos", feature = "embed-runtime"))]
pub mod gelu_op;
#[cfg(all(target_os = "linux", target_env = "gnu", feature = "embed-runtime"))]
pub mod ort_backend;
#[cfg(all(target_os = "linux", target_env = "musl", feature = "embed-runtime"))]
pub mod tract_backend;

#[cfg(test)]
mod tests;

use artifacts::{discover_neural_artifacts, try_resolve_pread_table_embedder, ArtifactDiscovery};
use clap::ValueEnum;
use cortex_core::{
    attention_masked_mean_pool, l2_normalize_in_place, DeterministicEmbedder, Embedder,
    E5_HIDDEN_SIZE, E5_MAX_LENGTH, E5_VOCAB_SIZE, MODEL_ID_CANDLE_F16, MODEL_ID_DETERMINISTIC,
    MODEL_ID_ORT_QINT8, MODEL_ID_PREAD_TABLE, MODEL_ID_TRACT_QINT8,
};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

/// Position-ID numbering scheme for encoder position embeddings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PositionIdScheme {
    /// Canonical HuggingFace `BertModel` (`intfloat/multilingual-e5-small`): 0-based
    /// `position_ids = [0, 1, 2, ..., seq_len - 1]` (no `+2` RoBERTa offset).
    #[default]
    BertZeroBased,
    /// Optional legacy RoBERTa / XLM-RoBERTa padding-aware offset (`pad_token_id + 1..`),
    /// retained only for explicitly configured non-E5 checkpoints.
    RobertaPaddingOffset,
}

/// Encoder architecture hyperparameters for HuggingFace `intfloat/multilingual-e5-small`
/// (`BertModel` paired with XLM-RoBERTa Fairseq `+1` SentencePiece tokenizer).
#[derive(Debug, Clone, PartialEq)]
pub struct XlmrConfig {
    pub vocab_size: usize,
    pub hidden_size: usize,
    pub num_hidden_layers: usize,
    pub num_attention_heads: usize,
    pub intermediate_size: usize,
    pub max_position_embeddings: usize,
    pub type_vocab_size: usize,
    pub layer_norm_eps: f64,
    pub pad_token_id: u32,
    pub max_seq_len: usize,
    pub position_id_scheme: PositionIdScheme,
}

impl XlmrConfig {
    /// Canonical HuggingFace `intfloat/multilingual-e5-small/config.json` (`BertModel`)
    /// hyperparameters (`vocab_size=250037`, `hidden_size=384`, `num_hidden_layers=12`,
    /// `num_attention_heads=12`, `intermediate_size=1536`, `max_position_embeddings=512`,
    /// `type_vocab_size=2`, `layer_norm_eps=1e-12`, `pad_token_id=0`, 0-based `position_ids`).
    #[inline]
    pub const fn multilingual_e5_small() -> Self {
        Self {
            vocab_size: E5_VOCAB_SIZE,
            hidden_size: E5_HIDDEN_SIZE,
            num_hidden_layers: 12,
            num_attention_heads: 12,
            intermediate_size: 1536,
            max_position_embeddings: E5_MAX_LENGTH,
            type_vocab_size: 2,
            layer_norm_eps: 1e-12,
            pad_token_id: 0,
            max_seq_len: E5_MAX_LENGTH,
            position_id_scheme: PositionIdScheme::BertZeroBased,
        }
    }

    /// Validate architectural invariants prior to allocating or binding weight tensors.
    pub fn validate(&self) -> Result<(), String> {
        if self.vocab_size < 4 {
            return Err(format!(
                "invalid XlmrConfig: vocab_size {} must be >= 4",
                self.vocab_size
            ));
        }
        if self.hidden_size == 0 || self.num_attention_heads == 0 {
            return Err("invalid XlmrConfig: hidden_size and num_attention_heads must be > 0".into());
        }
        if !self.hidden_size.is_multiple_of(self.num_attention_heads) {
            return Err(format!(
                "invalid XlmrConfig: hidden_size {} must be divisible by num_attention_heads {}",
                self.hidden_size, self.num_attention_heads
            ));
        }
        if self.intermediate_size == 0 {
            return Err("invalid XlmrConfig: intermediate_size must be > 0".into());
        }
        if self.max_seq_len < 2 || self.max_seq_len > E5_MAX_LENGTH {
            return Err(format!(
                "invalid XlmrConfig: max_seq_len {} must be in 2..={E5_MAX_LENGTH}",
                self.max_seq_len
            ));
        }
        match self.position_id_scheme {
            PositionIdScheme::BertZeroBased => {
                if self.max_position_embeddings < self.max_seq_len {
                    return Err(format!(
                        "invalid XlmrConfig: max_position_embeddings {} must be >= max_seq_len {} for BertModel",
                        self.max_position_embeddings, self.max_seq_len
                    ));
                }
            }
            PositionIdScheme::RobertaPaddingOffset => {
                if self.max_position_embeddings <= (self.pad_token_id as usize).saturating_add(2) {
                    return Err(format!(
                        "invalid XlmrConfig: max_position_embeddings {} too small for pad_token_id {}",
                        self.max_position_embeddings, self.pad_token_id
                    ));
                }
            }
        }
        if self.type_vocab_size == 0 {
            return Err("invalid XlmrConfig: type_vocab_size must be >= 1".into());
        }
        if !self.layer_norm_eps.is_finite() || self.layer_norm_eps <= 0.0 {
            return Err(format!(
                "invalid XlmrConfig: layer_norm_eps {} must be finite and > 0",
                self.layer_norm_eps
            ));
        }
        Ok(())
    }
}

impl Default for XlmrConfig {
    fn default() -> Self {
        Self::multilingual_e5_small()
    }
}

/// CLI / runtime embedder backend selection policy (`--embedder auto|neural|deterministic`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum EmbedderSelectionMode {
    /// Use verified neural weights if installed; otherwise fall back cleanly to `PreadTableEmbedder`
    /// (if present) or `DeterministicEmbedder`. Always fails closed on SHA-256 tamper!
    #[default]
    Auto,
    /// Require a verified local neural `multilingual-e5-small` runtime; fail with actionable
    /// install instructions if weights or `embed-runtime` support are absent.
    Neural,
    /// Force zero-weight offline `DeterministicEmbedder` (`deterministic-fnv1a-v1`).
    Deterministic,
}

impl EmbedderSelectionMode {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Neural => "neural",
            Self::Deterministic => "deterministic",
        }
    }
}

impl fmt::Display for EmbedderSelectionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EmbedderSelectionMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "neural" => Ok(Self::Neural),
            "deterministic" => Ok(Self::Deterministic),
            other => Err(format!(
                "unknown embedder mode '{other}' (expected one of: auto, neural, deterministic)"
            )),
        }
    }
}

/// Environment variable selecting the embedder backend (`auto`, `neural`, or `deterministic`).
pub const CORTEX_EMBEDDER_ENV: &str = "CORTEX_EMBEDDER";
/// Maximum sequence length for E5 `"query: "` recall embeddings (`DF-314-09`).
/// Passages keep full `XlmrConfig::max_seq_len` (`E5_MAX_LENGTH = 512`) while queries cap at
/// `256` tokens uniformly across `candle`, `ort`, and `tract` to avoid `O(L^2)` 512-token CPU
/// attention stalls on pasted terminal logs while preserving `ADR-0006` cross-target parity.
pub const E5_QUERY_MAX_SEQ_LEN: usize = 256;
/// Canonical prefix shared by all neural `multilingual-e5-small` model IDs (`ADR-0006`).
pub const NEURAL_E5_MODEL_ID_PREFIX: &str = "multilingual-e5-small-v1-";
/// Explicit user-facing notice when running a non-neural embedder (`ADR-0008:63`).
pub const PASSIVE_UGATE_DISABLED_NOTICE: &str = "passive U-Gate disabled (non-neural)";

/// Resolve the active [`EmbedderSelectionMode`] from an explicit CLI override and raw env string.
///
/// Precedence: explicit CLI flag > `CORTEX_EMBEDDER` env var > `Auto`.
/// Empty/whitespace env values default to `Auto`; unknown non-empty values return `Err`.
pub fn resolve_embedder_selection_mode_from_raw(
    explicit_cli: Option<EmbedderSelectionMode>,
    env_raw: Option<&str>,
) -> Result<EmbedderSelectionMode, String> {
    if let Some(mode) = explicit_cli {
        return Ok(mode);
    }
    match env_raw.map(str::trim) {
        None | Some("") => Ok(EmbedderSelectionMode::Auto),
        Some(raw) => raw.parse::<EmbedderSelectionMode>().map_err(|_| {
            format!(
                "invalid {CORTEX_EMBEDDER_ENV} value '{raw}' (expected one of: auto, neural, deterministic)"
            )
        }),
    }
}

/// Single SSOT resolver for [`EmbedderSelectionMode`] combining explicit CLI `--embedder` with
/// `CORTEX_EMBEDDER=auto|neural|deterministic` (CLI wins over env; invalid env returns `Err`).
pub fn resolve_embedder_selection_mode(
    explicit_cli: Option<EmbedderSelectionMode>,
) -> Result<EmbedderSelectionMode, String> {
    if let Some(mode) = explicit_cli {
        return Ok(mode);
    }
    let env_val = std::env::var(CORTEX_EMBEDDER_ENV).ok();
    resolve_embedder_selection_mode_from_raw(None, env_val.as_deref())
}

/// Returns `true` iff `model_id` is a recognized CORTEX-OS embedder profile (any canonical constant
/// or valid `multilingual-e5-small-v1-*` neural profile). Used by `HELLO` handshake validation so
/// clients/daemons under `CORTEX_EMBEDDER=deterministic|auto|neural` interoperate while rejecting
/// forged or unknown model IDs.
pub fn is_known_cortex_model_id(model_id: &str) -> bool {
    matches!(
        model_id,
        MODEL_ID_CANDLE_F16
            | MODEL_ID_ORT_QINT8
            | MODEL_ID_TRACT_QINT8
            | MODEL_ID_PREAD_TABLE
            | MODEL_ID_DETERMINISTIC
    ) || (model_id.starts_with(NEURAL_E5_MODEL_ID_PREFIX)
        && model_id.len() > NEURAL_E5_MODEL_ID_PREFIX.len()
        && model_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')))
}

/// Returns `true` iff `model_id` represents a genuine 12-layer neural `multilingual-e5-small`
/// runtime (`candle-f16`, `ort-qint8`, `tract-qint8`) capable of powering passive U-Gate (`ADR-0008`).
#[inline]
pub fn is_neural_e5_model_id(model_id: &str) -> bool {
    matches!(
        model_id,
        MODEL_ID_CANDLE_F16 | MODEL_ID_ORT_QINT8 | MODEL_ID_TRACT_QINT8
    )
}

/// Return [`PASSIVE_UGATE_DISABLED_NOTICE`] whenever `model_id` is non-neural (`ADR-0008:63`).
#[inline]
pub fn passive_ugate_notice_for_model_id(model_id: &str) -> Option<&'static str> {
    (!is_neural_e5_model_id(model_id)).then_some(PASSIVE_UGATE_DISABLED_NOTICE)
}

/// Transparent runtime classification of the active `Embedder` implementation (`H14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbedderKind {
    NeuralCandle,
    NeuralOrt,
    NeuralTract,
    PreadTable,
    Deterministic,
}

impl EmbedderKind {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NeuralCandle => "neural_candle",
            Self::NeuralOrt => "neural_ort",
            Self::NeuralTract => "neural_tract",
            Self::PreadTable => "pread_table",
            Self::Deterministic => "deterministic",
        }
    }

    /// Classify an active `Embedder` solely from its immutable canonical `model_id()`.
    pub fn from_model_id(model_id: &str) -> Self {
        match model_id {
            MODEL_ID_CANDLE_F16 => Self::NeuralCandle,
            MODEL_ID_ORT_QINT8 => Self::NeuralOrt,
            MODEL_ID_TRACT_QINT8 => Self::NeuralTract,
            MODEL_ID_PREAD_TABLE => Self::PreadTable,
            MODEL_ID_DETERMINISTIC => Self::Deterministic,
            _ => Self::Deterministic,
        }
    }
}

impl fmt::Display for EmbedderKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resolved workspace embedder paired with its immutable `model_id` and transparent `kind`.
pub struct ResolvedEmbedder {
    pub embedder: Arc<dyn Embedder>,
    pub kind: EmbedderKind,
    pub model_id: String,
}

/// Configuration options for [`resolve_workspace_embedder`] and [`resolve_workspace_embedder_detailed`].
#[derive(Debug, Clone)]
pub struct EmbedderResolveOptions {
    pub mode: EmbedderSelectionMode,
    pub cortex_home: PathBuf,
    pub model_dir_override: Option<PathBuf>,
    pub lockfile_path: Option<PathBuf>,
    pub db_parent_dir: Option<PathBuf>,
    pub xlmr_config: Option<XlmrConfig>,
}

impl EmbedderResolveOptions {
    pub fn for_cortex_home(cortex_home: PathBuf, mode: EmbedderSelectionMode) -> Self {
        Self {
            mode,
            cortex_home,
            model_dir_override: None,
            lockfile_path: None,
            db_parent_dir: None,
            xlmr_config: None,
        }
    }
}

/// HuggingFace `BertModel` 0-based position IDs (`intfloat/multilingual-e5-small`):
/// `[0, 1, 2, ..., seq_len - 1]` clamped to `max_position_embeddings - 1`.
/// Unlike RoBERTa, `BertModel` does NOT add a `+2` padding offset.
pub fn bert_position_ids(seq_len: usize, max_position_embeddings: usize) -> Vec<u32> {
    let max_pos = max_position_embeddings.saturating_sub(1) as u32;
    (0..seq_len).map(|i| (i as u32).min(max_pos)).collect()
}

/// Optional RoBERTa / XLM-RoBERTa padding-aware position IDs (`create_position_ids_from_input_ids`):
/// non-padding tokens receive cumulative positions starting at `pad_token_id + 1` (`2, 3, ...`),
/// while `<pad>` (`1`) positions remain fixed at `pad_token_id` (`1`).
pub fn roberta_position_ids(
    input_ids: &[u32],
    pad_token_id: u32,
    max_position_embeddings: usize,
) -> Vec<u32> {
    let max_pos = max_position_embeddings.saturating_sub(1) as u32;
    let mut cumulative: u32 = 0;
    let mut out = Vec::with_capacity(input_ids.len());
    for &tok in input_ids {
        if tok != pad_token_id {
            cumulative = cumulative.saturating_add(1);
            out.push(cumulative.saturating_add(pad_token_id).min(max_pos));
        } else {
            out.push(pad_token_id.min(max_pos));
        }
    }
    out
}

/// Canonical ONNX input tensor role resolved strictly by graph input node name (`C5`).
#[cfg(any(
    test,
    all(target_os = "linux", target_env = "musl", feature = "embed-runtime")
))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OnnxInputSlot {
    InputIds,
    AttentionMask,
    TokenTypeIds,
}

/// Map ONNX model input node names strictly by name (`input_ids`, `attention_mask`,
/// `token_type_ids`), never assuming positional order `(0, 1, 2)` (`C5`).
#[cfg(any(
    test,
    all(target_os = "linux", target_env = "musl", feature = "embed-runtime")
))]
pub(crate) fn map_onnx_input_names(names: &[&str]) -> Result<Vec<OnnxInputSlot>, String> {
    if names.len() < 2 {
        return Err(format!(
            "ONNX encoder expected at least 2 named inputs (input_ids, attention_mask), found {}",
            names.len()
        ));
    }
    let mut slots = Vec::with_capacity(names.len());
    let mut saw_ids = false;
    let mut saw_mask = false;
    let mut saw_types = false;
    for (idx, &raw_name) in names.iter().enumerate() {
        let slot = match raw_name.trim() {
            "input_ids" => {
                if saw_ids {
                    return Err(format!("duplicate ONNX input `input_ids` at slot {idx}"));
                }
                saw_ids = true;
                OnnxInputSlot::InputIds
            }
            "attention_mask" => {
                if saw_mask {
                    return Err(format!("duplicate ONNX input `attention_mask` at slot {idx}"));
                }
                saw_mask = true;
                OnnxInputSlot::AttentionMask
            }
            "token_type_ids" => {
                if saw_types {
                    return Err(format!("duplicate ONNX input `token_type_ids` at slot {idx}"));
                }
                saw_types = true;
                OnnxInputSlot::TokenTypeIds
            }
            other => {
                return Err(format!(
                    "unexpected ONNX input node `{other}` at slot {idx} (expected input_ids, attention_mask, or token_type_ids)"
                ));
            }
        };
        slots.push(slot);
    }
    if !saw_ids || !saw_mask {
        return Err(format!(
            "ONNX encoder missing required named input(s): input_ids={saw_ids}, attention_mask={saw_mask}"
        ));
    }
    Ok(slots)
}

/// Shared attention-masked mean pooling + L2 normalization over `[seq_len, hidden_size]` `f32`
/// hidden states returned by `candle`, `ort`, or `tract`.
pub fn masked_mean_pool_and_l2_normalize(
    hidden_states: &[f32],
    attention_mask: &[u32],
    hidden_size: usize,
) -> Result<Vec<f32>, String> {
    if hidden_size == 0 || attention_mask.is_empty() {
        return Err("cannot pool empty sequence or zero hidden_size".to_string());
    }
    let expected_len = attention_mask
        .len()
        .checked_mul(hidden_size)
        .ok_or_else(|| "hidden_states length overflow".to_string())?;
    if hidden_states.len() != expected_len {
        return Err(format!(
            "hidden_states length {} != seq_len({}) * hidden_size({})",
            hidden_states.len(),
            attention_mask.len(),
            hidden_size
        ));
    }
    if hidden_states.iter().any(|v| !v.is_finite()) {
        return Err("neural encoder produced non-finite (NaN/Inf) hidden state".to_string());
    }

    let mask_u8: Vec<u8> = attention_mask
        .iter()
        .map(|&m| u8::from(m != 0))
        .collect();
    if !mask_u8.contains(&1) {
        return Err("attention_mask has zero active tokens".to_string());
    }

    let mut pooled = attention_masked_mean_pool(hidden_states, &mask_u8, hidden_size);
    l2_normalize_in_place(&mut pooled);
    if pooled.iter().any(|v| !v.is_finite()) {
        return Err("L2-normalized embedding contains non-finite values".to_string());
    }
    Ok(pooled)
}

/// Resolve the active workspace [`Embedder`] respecting `EmbedderSelectionMode` and strict
/// fail-closed `toolchains.lock.json` SHA-256 verification.
pub fn resolve_workspace_embedder(
    opts: &EmbedderResolveOptions,
) -> Result<Arc<dyn Embedder>, String> {
    resolve_workspace_embedder_detailed(opts).map(|resolved| resolved.embedder)
}

/// Resolve the active workspace [`Embedder`] along with its explicit `kind` and `model_id`.
pub fn resolve_workspace_embedder_detailed(
    opts: &EmbedderResolveOptions,
) -> Result<ResolvedEmbedder, String> {
    cortex_core::db::enforce_ml_model_load_allowed("neural_embed::resolve_workspace_embedder")?;
    if opts.mode == EmbedderSelectionMode::Deterministic {
        let embedder: Arc<dyn Embedder> = Arc::new(DeterministicEmbedder::default());
        let model_id = embedder.model_id().to_string();
        return Ok(ResolvedEmbedder {
            kind: EmbedderKind::from_model_id(&model_id),
            model_id,
            embedder,
        });
    }

    let xlmr_config = opts
        .xlmr_config
        .clone()
        .unwrap_or_else(XlmrConfig::multilingual_e5_small);
    xlmr_config.validate()?;

    match discover_neural_artifacts(opts)? {
        ArtifactDiscovery::Ready(verified) => instantiate_neural_backend(verified, xlmr_config),
        ArtifactDiscovery::Absent(reason) => match opts.mode {
            EmbedderSelectionMode::Neural => Err(format!(
                "neural embedder required (`--embedder neural`), but local `multilingual-e5-small` weights are unavailable: {reason}. \
                 Run: cortex toolchain install multilingual-e5-small (or for air-gapped hosts: cortex toolchain install multilingual-e5-small --from-dir <DIR>) \
                 to install pinned `toolchains.lock.json` artifacts into `{}/models/{}`, \
                 or re-run with `--embedder auto` / `--embedder deterministic`.",
                opts.cortex_home.display(),
                artifacts::DEFAULT_MODEL_SUBDIR,
            )),
            EmbedderSelectionMode::Auto => {
                if let Some(pread) = try_resolve_pread_table_embedder(opts)? {
                    let model_id = pread.model_id().to_string();
                    return Ok(ResolvedEmbedder {
                        kind: EmbedderKind::from_model_id(&model_id),
                        model_id,
                        embedder: pread,
                    });
                }
                let embedder: Arc<dyn Embedder> = Arc::new(DeterministicEmbedder::default());
                let model_id = embedder.model_id().to_string();
                Ok(ResolvedEmbedder {
                    kind: EmbedderKind::from_model_id(&model_id),
                    model_id,
                    embedder,
                })
            }
            EmbedderSelectionMode::Deterministic => unreachable!(),
        },
    }
}

fn instantiate_neural_backend(
    verified: artifacts::VerifiedNeuralArtifacts,
    xlmr_config: XlmrConfig,
) -> Result<ResolvedEmbedder, String> {
    #[cfg(all(target_os = "macos", feature = "embed-runtime"))]
    {
        let emb = candle_backend::CandleXlmrEmbedder::from_verified_artifacts(verified, xlmr_config)?;
        let model_id = emb.model_id().to_string();
        Ok(ResolvedEmbedder {
            embedder: Arc::new(emb),
            kind: EmbedderKind::NeuralCandle,
            model_id,
        })
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", feature = "embed-runtime"))]
    {
        let emb = ort_backend::OrtXlmrEmbedder::from_verified_artifacts(verified, xlmr_config)?;
        let model_id = emb.model_id().to_string();
        Ok(ResolvedEmbedder {
            embedder: Arc::new(emb),
            kind: EmbedderKind::NeuralOrt,
            model_id,
        })
    }

    #[cfg(all(target_os = "linux", target_env = "musl", feature = "embed-runtime"))]
    {
        let emb = tract_backend::TractXlmrEmbedder::from_verified_artifacts(verified, xlmr_config)?;
        let model_id = emb.model_id().to_string();
        Ok(ResolvedEmbedder {
            embedder: Arc::new(emb),
            kind: EmbedderKind::NeuralTract,
            model_id,
        })
    }

    #[cfg(not(all(
        feature = "embed-runtime",
        any(
            target_os = "macos",
            all(target_os = "linux", target_env = "gnu"),
            all(target_os = "linux", target_env = "musl")
        )
    )))]
    {
        let _ = (verified, xlmr_config);
        Err(
            "neural embedding backend is not compiled into this binary (built with `--no-default-features` or unsupported target); rebuild with `--features embed-runtime` or pass `--embedder deterministic`."
                .to_string(),
        )
    }
}

#[cfg(test)]
mod query_cap_tests {
    use super::*;

    #[test]
    fn e5_query_max_seq_len_constant_is_256_and_bounded_by_passage_limit() {
        const {
            assert!(E5_QUERY_MAX_SEQ_LEN == 256);
            assert!(E5_QUERY_MAX_SEQ_LEN < E5_MAX_LENGTH);
        }
        let cfg = XlmrConfig::multilingual_e5_small();
        assert_eq!(cfg.max_seq_len, 512);
        assert_eq!(cfg.max_seq_len.min(E5_QUERY_MAX_SEQ_LEN), 256);
        assert_eq!(64usize.min(E5_QUERY_MAX_SEQ_LEN), 64);
    }
}
