//! Real-tensor XLM-RoBERTa forward-pass numerical parity, E5 prefix differentiation,
//! padding-mask invariance, fail-closed `SHA-256` tamper/symlink rejection, and
//! `StatelessZeroModel` zero-weight-load unit tests (`ADR-0006` §1, `C5`, `H14`).

#![forbid(unsafe_code)]

use super::*;
use crate::runtime_init::{CommandInitPolicy, SubcommandLazyResource};
use cortex_core::{E5_HIDDEN_SIZE, E5_MAX_LENGTH, E5_VOCAB_SIZE, MODEL_ID_DETERMINISTIC};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(prefix: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[test]
fn canonical_multilingual_e5_small_config_matches_hf_bert_model_and_named_onnx_inputs() {
    let cfg = XlmrConfig::multilingual_e5_small();
    assert_eq!(cfg.vocab_size, E5_VOCAB_SIZE);
    assert_eq!(cfg.vocab_size, 250_037);
    assert_eq!(cfg.hidden_size, E5_HIDDEN_SIZE);
    assert_eq!(cfg.hidden_size, 384);
    assert_eq!(cfg.num_hidden_layers, 12);
    assert_eq!(cfg.num_attention_heads, 12);
    assert_eq!(cfg.intermediate_size, 1536);
    assert_eq!(cfg.max_position_embeddings, E5_MAX_LENGTH);
    assert_eq!(cfg.max_position_embeddings, 512);
    assert_eq!(cfg.type_vocab_size, 2);
    assert!((cfg.layer_norm_eps - 1e-12).abs() < 1e-18);
    assert_eq!(cfg.pad_token_id, 0);
    assert_eq!(cfg.position_id_scheme, PositionIdScheme::BertZeroBased);
    cfg.validate().expect("canonical HF BertModel config must validate");

    // BertModel 0-based position IDs (NO +2 RoBERTa offset!) and clamping.
    assert_eq!(bert_position_ids(6, 512), vec![0, 1, 2, 3, 4, 5]);
    assert_eq!(bert_position_ids(6, 4), vec![0, 1, 2, 3, 3, 3]);

    // Optional RoBERTa padding-aware position IDs remain exact if explicitly requested.
    assert_eq!(
        roberta_position_ids(&[0, 15, 22, 2, 1, 1], 1, 514),
        vec![2, 3, 4, 5, 1, 1]
    );
    assert_eq!(roberta_position_ids(&[0, 5, 6, 7, 2], 1, 5), vec![2, 3, 4, 4, 4]);

    // tract-onnx input binding strictly follows ONNX node names (never positional 0/1/2).
    assert_eq!(
        map_onnx_input_names(&["input_ids", "attention_mask", "token_type_ids"]).unwrap(),
        vec![
            OnnxInputSlot::InputIds,
            OnnxInputSlot::AttentionMask,
            OnnxInputSlot::TokenTypeIds
        ]
    );
    assert_eq!(
        map_onnx_input_names(&["input_ids", "token_type_ids", "attention_mask"]).unwrap(),
        vec![
            OnnxInputSlot::InputIds,
            OnnxInputSlot::TokenTypeIds,
            OnnxInputSlot::AttentionMask
        ]
    );
    assert_eq!(
        map_onnx_input_names(&["attention_mask", "input_ids"]).unwrap(),
        vec![OnnxInputSlot::AttentionMask, OnnxInputSlot::InputIds]
    );
    assert!(map_onnx_input_names(&["input_ids", "token_type_ids"]).is_err());
    assert!(map_onnx_input_names(&["input_ids", "attention_mask", "input_ids"]).is_err());
    assert!(map_onnx_input_names(&["input_ids", "attention_mask", "position_ids"]).is_err());

    // Masked mean pooling ignores masked padding slots completely.
    let hidden = vec![
        1.0f32, 0.0, 0.0, 0.0, // token 0 (active)
        0.0, 1.0, 0.0, 0.0, // token 1 (active)
        999.0, -999.0, 500.0, -500.0, // token 2 (padded, must be ignored)
    ];
    let pooled = masked_mean_pool_and_l2_normalize(&hidden, &[1, 1, 0], 4).expect("pool");
    let inv_sqrt2 = std::f32::consts::FRAC_1_SQRT_2;
    assert!((pooled[0] - inv_sqrt2).abs() < 1e-6);
    assert!((pooled[1] - inv_sqrt2).abs() < 1e-6);
    assert!(pooled[2].abs() < 1e-6);
    assert!(pooled[3].abs() < 1e-6);

    // Non-finite hidden states fail closed.
    let err = masked_mean_pool_and_l2_normalize(&[1.0, f32::NAN, 0.0, 0.0], &[1], 4)
        .expect_err("NaN must fail closed");
    assert!(err.contains("non-finite"));
}

#[test]
fn clean_absence_auto_falls_back_neural_fails_actionably_and_stateless_loads_zero_weights() {
    let tmp = ScopedTempDir::new("cx-neural-absent");

    // 1. Clean absence in Auto mode -> DeterministicEmbedder (`deterministic-fnv1a-v1`).
    let auto_opts = EmbedderResolveOptions::for_cortex_home(
        tmp.path.clone(),
        EmbedderSelectionMode::Auto,
    );
    let resolved = resolve_workspace_embedder_detailed(&auto_opts).expect("auto fallback");
    assert_eq!(resolved.model_id, MODEL_ID_DETERMINISTIC);
    assert_eq!(resolved.kind, EmbedderKind::Deterministic);

    // 2. Explicit Deterministic mode -> DeterministicEmbedder (`deterministic-fnv1a-v1`).
    let det_opts = EmbedderResolveOptions::for_cortex_home(
        tmp.path.clone(),
        EmbedderSelectionMode::Deterministic,
    );
    let det = resolve_workspace_embedder_detailed(&det_opts).expect("deterministic");
    assert_eq!(det.model_id, MODEL_ID_DETERMINISTIC);
    assert_eq!(det.kind, EmbedderKind::Deterministic);

    // 3. Explicit Neural mode without weights -> actionable error with install commands.
    let neural_opts = EmbedderResolveOptions::for_cortex_home(
        tmp.path.clone(),
        EmbedderSelectionMode::Neural,
    );
    let err = resolve_workspace_embedder_detailed(&neural_opts)
        .err()
        .expect("neural mode must reject absent weights");
    assert!(
        err.contains("multilingual-e5-small")
            && err.contains("toolchains.lock.json")
            && err.contains(
                "Run: cortex toolchain install multilingual-e5-small (or for air-gapped hosts: cortex toolchain install multilingual-e5-small --from-dir <DIR>)"
            ),
        "expected actionable install guidance, got: {err}"
    );

    // 4. StatelessZeroDb & SqliteOnlyZeroModel runtime guards reject embedder init with 0 weight loads.
    {
        let stateless_gate: SubcommandLazyResource<()> =
            SubcommandLazyResource::new(CommandInitPolicy::StatelessZeroDb);
        let _scoped = stateless_gate.enter_scoped_policy();
        let gate_err = resolve_workspace_embedder_detailed(&auto_opts)
            .err()
            .expect("StatelessZeroDb must reject embedder init");
        assert!(gate_err.contains("RUNTIME_POLICY_VIOLATION"));
        assert_eq!(stateless_gate.init_call_count(), 0);
        assert!(!stateless_gate.is_initialized());
    }

    {
        let sqlite_only_gate: SubcommandLazyResource<()> =
            SubcommandLazyResource::new(CommandInitPolicy::SqliteOnlyZeroModel);
        let _scoped = sqlite_only_gate.enter_scoped_policy();
        let sqlite_only_err = resolve_workspace_embedder_detailed(&auto_opts)
            .err()
            .expect("SqliteOnlyZeroModel must reject embedder init");
        assert!(sqlite_only_err.contains("RUNTIME_POLICY_VIOLATION"));
        assert_eq!(sqlite_only_gate.init_call_count(), 0);
    }

    // 5. LazyStatefulAllowed gate permits embedder resolution cleanly.
    {
        let stateful_gate: SubcommandLazyResource<()> =
            SubcommandLazyResource::new(CommandInitPolicy::LazyStatefulAllowed);
        let _scoped = stateful_gate.enter_scoped_policy();
        let gated = resolve_workspace_embedder_detailed(&auto_opts).expect("stateful allowed");
        assert_eq!(gated.model_id, MODEL_ID_DETERMINISTIC);
    }
}

#[cfg(all(target_os = "macos", feature = "embed-runtime"))]
mod candle_parity_tests {
    use super::super::candle_backend::CandleXlmrEmbedder;
    use super::*;
    use cortex_core::tensor::f32_to_f16_bits;
    use cortex_core::{
        cosine_similarity, encode_sentencepiece_model_proto, sha256_hex, EncodedSequence,
        SpFairseqTokenizer, MODEL_ID_CANDLE_F16, SP_PIECE_TYPE_CONTROL, SP_PIECE_TYPE_NORMAL,
        SP_PIECE_TYPE_UNKNOWN,
    };
    use std::os::unix::fs::symlink;

    fn tiny_bert_config() -> XlmrConfig {
        XlmrConfig {
            vocab_size: 64,
            hidden_size: 16,
            num_hidden_layers: 2,
            num_attention_heads: 2,
            intermediate_size: 32,
            max_position_embeddings: 64,
            type_vocab_size: 2,
            layer_norm_eps: 1e-12,
            pad_token_id: 0,
            max_seq_len: 60,
            position_id_scheme: PositionIdScheme::BertZeroBased,
        }
    }

    fn build_test_sentencepiece_proto() -> Vec<u8> {
        let pieces: Vec<(&str, f32, u32)> = vec![
            ("<unk>", 0.0, SP_PIECE_TYPE_UNKNOWN),
            ("<s>", 0.0, SP_PIECE_TYPE_CONTROL),
            ("</s>", 0.0, SP_PIECE_TYPE_CONTROL),
            ("\u{2581}query", -1.0, SP_PIECE_TYPE_NORMAL),
            (":", -1.1, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}passage", -1.0, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}sql", -1.2, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}auth", -1.3, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}guard", -1.4, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}rust", -1.2, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}cache", -1.3, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}ödeme", -1.4, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}zaman", -1.5, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}aşımı", -1.5, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}token", -1.6, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}safe", -1.4, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}route", -1.5, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}", -2.5, SP_PIECE_TYPE_NORMAL),
            ("a", -3.0, SP_PIECE_TYPE_NORMAL),
            ("e", -3.0, SP_PIECE_TYPE_NORMAL),
            ("i", -3.0, SP_PIECE_TYPE_NORMAL),
            ("o", -3.0, SP_PIECE_TYPE_NORMAL),
            ("u", -3.0, SP_PIECE_TYPE_NORMAL),
            ("s", -3.0, SP_PIECE_TYPE_NORMAL),
            ("t", -3.0, SP_PIECE_TYPE_NORMAL),
            ("r", -3.0, SP_PIECE_TYPE_NORMAL),
        ];
        encode_sentencepiece_model_proto(&pieces)
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_f32(&mut self, scale: f32) -> f32 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let u = ((z >> 40) as f32) / ((1u32 << 24) as f32);
            (u * 2.0 - 1.0) * scale
        }

        fn vec(&mut self, len: usize, scale: f32) -> Vec<f32> {
            (0..len).map(|_| self.next_f32(scale)).collect()
        }
    }

    struct RefLayerWeights {
        q_w: Vec<f32>,
        q_b: Vec<f32>,
        k_w: Vec<f32>,
        k_b: Vec<f32>,
        v_w: Vec<f32>,
        v_b: Vec<f32>,
        attn_out_w: Vec<f32>,
        attn_out_b: Vec<f32>,
        attn_ln_w: Vec<f32>,
        attn_ln_b: Vec<f32>,
        inter_w: Vec<f32>,
        inter_b: Vec<f32>,
        out_w: Vec<f32>,
        out_b: Vec<f32>,
        out_ln_w: Vec<f32>,
        out_ln_b: Vec<f32>,
    }

    struct RefXlmrWeights {
        cfg: XlmrConfig,
        word_emb: Vec<f32>,
        pos_emb: Vec<f32>,
        type_emb: Vec<f32>,
        emb_ln_w: Vec<f32>,
        emb_ln_b: Vec<f32>,
        layers: Vec<RefLayerWeights>,
    }

    impl RefXlmrWeights {
        fn generate(cfg: XlmrConfig, seed: u64) -> Self {
            let mut rng = SplitMix64(seed);
            let h = cfg.hidden_size;
            let inter = cfg.intermediate_size;
            let word_emb = rng.vec(cfg.vocab_size * h, 0.25);
            let pos_emb = rng.vec(cfg.max_position_embeddings * h, 0.15);
            let type_emb = rng.vec(cfg.type_vocab_size * h, 0.05);
            let emb_ln_w: Vec<f32> = (0..h).map(|_| 1.0 + rng.next_f32(0.08)).collect();
            let emb_ln_b = rng.vec(h, 0.03);

            let mut layers = Vec::with_capacity(cfg.num_hidden_layers);
            for _ in 0..cfg.num_hidden_layers {
                layers.push(RefLayerWeights {
                    q_w: rng.vec(h * h, 0.22),
                    q_b: rng.vec(h, 0.04),
                    k_w: rng.vec(h * h, 0.22),
                    k_b: rng.vec(h, 0.04),
                    v_w: rng.vec(h * h, 0.22),
                    v_b: rng.vec(h, 0.04),
                    attn_out_w: rng.vec(h * h, 0.22),
                    attn_out_b: rng.vec(h, 0.04),
                    attn_ln_w: (0..h).map(|_| 1.0 + rng.next_f32(0.08)).collect(),
                    attn_ln_b: rng.vec(h, 0.03),
                    inter_w: rng.vec(inter * h, 0.20),
                    inter_b: rng.vec(inter, 0.04),
                    out_w: rng.vec(h * inter, 0.20),
                    out_b: rng.vec(h, 0.04),
                    out_ln_w: (0..h).map(|_| 1.0 + rng.next_f32(0.08)).collect(),
                    out_ln_b: rng.vec(h, 0.03),
                });
            }

            Self {
                cfg,
                word_emb,
                pos_emb,
                type_emb,
                emb_ln_w,
                emb_ln_b,
                layers,
            }
        }

        fn to_safetensors_bytes(&self, prefix: &str, as_f16: bool) -> Vec<u8> {
            let h = self.cfg.hidden_size;
            let inter = self.cfg.intermediate_size;
            let mut specs: Vec<(String, Vec<usize>, &[f32])> = vec![
                (
                    format!("{prefix}embeddings.word_embeddings.weight"),
                    vec![self.cfg.vocab_size, h],
                    &self.word_emb,
                ),
                (
                    format!("{prefix}embeddings.position_embeddings.weight"),
                    vec![self.cfg.max_position_embeddings, h],
                    &self.pos_emb,
                ),
                (
                    format!("{prefix}embeddings.token_type_embeddings.weight"),
                    vec![self.cfg.type_vocab_size, h],
                    &self.type_emb,
                ),
                (
                    format!("{prefix}embeddings.LayerNorm.weight"),
                    vec![h],
                    &self.emb_ln_w,
                ),
                (
                    format!("{prefix}embeddings.LayerNorm.bias"),
                    vec![h],
                    &self.emb_ln_b,
                ),
            ];
            for (i, l) in self.layers.iter().enumerate() {
                let lp = format!("{prefix}encoder.layer.{i}");
                specs.extend([
                    (format!("{lp}.attention.self.query.weight"), vec![h, h], l.q_w.as_slice()),
                    (format!("{lp}.attention.self.query.bias"), vec![h], l.q_b.as_slice()),
                    (format!("{lp}.attention.self.key.weight"), vec![h, h], l.k_w.as_slice()),
                    (format!("{lp}.attention.self.key.bias"), vec![h], l.k_b.as_slice()),
                    (format!("{lp}.attention.self.value.weight"), vec![h, h], l.v_w.as_slice()),
                    (format!("{lp}.attention.self.value.bias"), vec![h], l.v_b.as_slice()),
                    (
                        format!("{lp}.attention.output.dense.weight"),
                        vec![h, h],
                        l.attn_out_w.as_slice(),
                    ),
                    (
                        format!("{lp}.attention.output.dense.bias"),
                        vec![h],
                        l.attn_out_b.as_slice(),
                    ),
                    (
                        format!("{lp}.attention.output.LayerNorm.weight"),
                        vec![h],
                        l.attn_ln_w.as_slice(),
                    ),
                    (
                        format!("{lp}.attention.output.LayerNorm.bias"),
                        vec![h],
                        l.attn_ln_b.as_slice(),
                    ),
                    (
                        format!("{lp}.intermediate.dense.weight"),
                        vec![inter, h],
                        l.inter_w.as_slice(),
                    ),
                    (
                        format!("{lp}.intermediate.dense.bias"),
                        vec![inter],
                        l.inter_b.as_slice(),
                    ),
                    (format!("{lp}.output.dense.weight"), vec![h, inter], l.out_w.as_slice()),
                    (format!("{lp}.output.dense.bias"), vec![h], l.out_b.as_slice()),
                    (
                        format!("{lp}.output.LayerNorm.weight"),
                        vec![h],
                        l.out_ln_w.as_slice(),
                    ),
                    (
                        format!("{lp}.output.LayerNorm.bias"),
                        vec![h],
                        l.out_ln_b.as_slice(),
                    ),
                ]);
            }

            let dtype_tag = if as_f16 { "F16" } else { "F32" };
            let mut header_map = serde_json::Map::new();
            let mut data_buf: Vec<u8> = Vec::new();
            for (name, shape, values) in specs {
                let start = data_buf.len();
                if as_f16 {
                    for &v in values {
                        data_buf.extend_from_slice(&f32_to_f16_bits(v).to_le_bytes());
                    }
                } else {
                    for &v in values {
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
            let header_bytes = serde_json::to_vec(&serde_json::Value::Object(header_map))
                .expect("serialize safetensors header");
            let mut out = Vec::with_capacity(8 + header_bytes.len() + data_buf.len());
            out.extend_from_slice(&(header_bytes.len() as u64).to_le_bytes());
            out.extend_from_slice(&header_bytes);
            out.extend_from_slice(&data_buf);
            out
        }

        /// Independent pure-Rust reference forward pass (`f64` math) matching HuggingFace
        /// `BertModel` (`intfloat/multilingual-e5-small`, 0-based `position_ids`) or optional
        /// RoBERTa padding-aware offset when explicitly configured.
        fn reference_forward_embed(&self, seq: &EncodedSequence) -> Vec<f32> {
            let s = seq.input_ids.len();
            let h = self.cfg.hidden_size;
            let heads = self.cfg.num_attention_heads;
            let head_dim = h / heads;
            let inter = self.cfg.intermediate_size;
            let pos_ids = match self.cfg.position_id_scheme {
                PositionIdScheme::BertZeroBased => {
                    bert_position_ids(s, self.cfg.max_position_embeddings)
                }
                PositionIdScheme::RobertaPaddingOffset => roberta_position_ids(
                    &seq.input_ids,
                    self.cfg.pad_token_id,
                    self.cfg.max_position_embeddings,
                ),
            };

            // 1. Embeddings + LayerNorm
            let mut hidden = vec![0.0f64; s * h];
            for t in 0..s {
                let wid = seq.input_ids[t] as usize;
                let pid = pos_ids[t] as usize;
                for d in 0..h {
                    hidden[t * h + d] = f64::from(self.word_emb[wid * h + d])
                        + f64::from(self.pos_emb[pid * h + d])
                        + f64::from(self.type_emb[d]);
                }
                ref_layer_norm(
                    &mut hidden[t * h..(t + 1) * h],
                    &self.emb_ln_w,
                    &self.emb_ln_b,
                    self.cfg.layer_norm_eps,
                );
            }

            // 2. Encoder layers
            for layer in &self.layers {
                let q = ref_linear(&hidden, s, h, &layer.q_w, &layer.q_b, h);
                let k = ref_linear(&hidden, s, h, &layer.k_w, &layer.k_b, h);
                let v = ref_linear(&hidden, s, h, &layer.v_w, &layer.v_b, h);

                let scale = 1.0 / (head_dim as f64).sqrt();
                let mut ctx = vec![0.0f64; s * h];
                for hd in 0..heads {
                    let h_off = hd * head_dim;
                    for i in 0..s {
                        let mut scores = vec![0.0f64; s];
                        let mut max_score = f64::NEG_INFINITY;
                        for j in 0..s {
                            let mut dot = 0.0f64;
                            for d in 0..head_dim {
                                dot += q[i * h + h_off + d] * k[j * h + h_off + d];
                            }
                            let mut sc = dot * scale;
                            if seq.attention_mask[j] == 0 {
                                sc += -1.0e9;
                            }
                            scores[j] = sc;
                            if sc > max_score {
                                max_score = sc;
                            }
                        }
                        let mut sum_exp = 0.0f64;
                        for sc in &mut scores {
                            *sc = (*sc - max_score).exp();
                            sum_exp += *sc;
                        }
                        for j in 0..s {
                            let prob = scores[j] / sum_exp;
                            for d in 0..head_dim {
                                ctx[i * h + h_off + d] += prob * v[j * h + h_off + d];
                            }
                        }
                    }
                }

                // Self-attention output dense + residual + LayerNorm
                let mut attn_out = ref_linear(&ctx, s, h, &layer.attn_out_w, &layer.attn_out_b, h);
                for idx in 0..s * h {
                    attn_out[idx] += hidden[idx];
                }
                for t in 0..s {
                    ref_layer_norm(
                        &mut attn_out[t * h..(t + 1) * h],
                        &layer.attn_ln_w,
                        &layer.attn_ln_b,
                        self.cfg.layer_norm_eps,
                    );
                }

                // Intermediate dense + exact erf GELU
                let mut inter_out = ref_linear(&attn_out, s, h, &layer.inter_w, &layer.inter_b, inter);
                for x in &mut inter_out {
                    *x = ref_gelu_erf(*x);
                }

                // Output dense + residual + LayerNorm
                let mut next_hidden =
                    ref_linear(&inter_out, s, inter, &layer.out_w, &layer.out_b, h);
                for idx in 0..s * h {
                    next_hidden[idx] += attn_out[idx];
                }
                for t in 0..s {
                    ref_layer_norm(
                        &mut next_hidden[t * h..(t + 1) * h],
                        &layer.out_ln_w,
                        &layer.out_ln_b,
                        self.cfg.layer_norm_eps,
                    );
                }
                hidden = next_hidden;
            }

            let hidden_f32: Vec<f32> = hidden.into_iter().map(|v| v as f32).collect();
            masked_mean_pool_and_l2_normalize(&hidden_f32, &seq.attention_mask, h)
                .expect("reference pooling")
        }
    }

    fn ref_layer_norm(row: &mut [f64], w: &[f32], b: &[f32], eps: f64) {
        let n = row.len() as f64;
        let mean = row.iter().sum::<f64>() / n;
        let var = row.iter().map(|&x| (x - mean) * (x - mean)).sum::<f64>() / n;
        let inv_std = 1.0 / (var + eps).sqrt();
        for i in 0..row.len() {
            row[i] = (row[i] - mean) * inv_std * f64::from(w[i]) + f64::from(b[i]);
        }
    }

    fn ref_linear(
        x: &[f64],
        seq_len: usize,
        in_dim: usize,
        w: &[f32],
        b: &[f32],
        out_dim: usize,
    ) -> Vec<f64> {
        let mut out = vec![0.0f64; seq_len * out_dim];
        for t in 0..seq_len {
            let x_row = &x[t * in_dim..(t + 1) * in_dim];
            for o in 0..out_dim {
                let mut acc = f64::from(b[o]);
                let w_row = &w[o * in_dim..(o + 1) * in_dim];
                for i in 0..in_dim {
                    acc += x_row[i] * f64::from(w_row[i]);
                }
                out[t * out_dim + o] = acc;
            }
        }
        out
    }

    /// Accurate `erf(x)` (Abramowitz & Stegun 7.1.26, max error `< 1.5e-7`) for reference GELU.
    fn erf_f64(x: f64) -> f64 {
        let sign = if x < 0.0 { -1.0 } else { 1.0 };
        let ax = x.abs();
        let t = 1.0 / (1.0 + 0.3275911 * ax);
        let poly = t
            * (0.254829592
                + t * (-0.284496736
                    + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429))));
        sign * (1.0 - poly * (-ax * ax).exp())
    }

    fn ref_gelu_erf(x: f64) -> f64 {
        0.5 * x * (1.0 + erf_f64(x / std::f64::consts::SQRT_2))
    }

    fn max_abs_diff(a: &[f32], b: &[f32]) -> f32 {
        a.iter()
            .zip(b.iter())
            .map(|(x, y)| (x - y).abs())
            .fold(0.0f32, f32::max)
    }

    fn l2_norm(v: &[f32]) -> f32 {
        v.iter().map(|x| x * x).sum::<f32>().sqrt()
    }

    #[test]
    fn candle_bert_forward_pass_exact_numerical_parity_against_pure_rust_reference() {
        let cfg = tiny_bert_config();
        let weights = RefXlmrWeights::generate(cfg.clone(), 0xC077_E501);
        let st_unprefixed_f32 = weights.to_safetensors_bytes("", false);
        let st_bert_f16 = weights.to_safetensors_bytes("bert.", true);
        let st_roberta_only = weights.to_safetensors_bytes("roberta.", false);
        let sp_proto = build_test_sentencepiece_proto();

        let tok_f32 = SpFairseqTokenizer::from_sentencepiece_model_bytes(&sp_proto)
            .expect("parse sp proto");
        let tok_f16 = SpFairseqTokenizer::from_sentencepiece_model_bytes(&sp_proto)
            .expect("parse sp proto");
        let tok_rob_err = SpFairseqTokenizer::from_sentencepiece_model_bytes(&sp_proto)
            .expect("parse sp proto");

        // Under canonical BertZeroBased config, `"roberta."`-only checkpoints fail closed
        // instead of silently misapplying BERT position IDs to a RoBERTa model.
        assert!(
            CandleXlmrEmbedder::from_verified_buffers(&st_roberta_only, tok_rob_err, cfg.clone())
                .is_err(),
            "roberta.-prefixed weights must require explicit RobertaPaddingOffset config"
        );

        let embedder_f32 =
            CandleXlmrEmbedder::from_verified_buffers(&st_unprefixed_f32, tok_f32, cfg.clone())
                .expect("load unprefixed F32 candle BertModel");
        let embedder_f16 =
            CandleXlmrEmbedder::from_verified_buffers(&st_bert_f16, tok_f16, cfg.clone())
                .expect("load bert.-prefixed F16 candle BertModel");

        let tok_ref = SpFairseqTokenizer::from_sentencepiece_model_bytes(&sp_proto)
            .expect("parse sp proto");
        for sample in [
            "sql auth guard",
            "ödeme zaman aşımı",
            "rust cache safe route token",
        ] {
            let seq = tok_ref.encode_e5_query(sample, cfg.max_seq_len);
            let ref_vec = weights.reference_forward_embed(&seq);
            let candle_f32 = embedder_f32.embed_encoded(&seq).expect("candle f32");
            let candle_f16 = embedder_f16.embed_encoded(&seq).expect("candle f16");

            let diff_f32 = max_abs_diff(&ref_vec, &candle_f32);
            let cos_f32 = cosine_similarity(&ref_vec, &candle_f32);
            assert!(
                diff_f32 < 1e-4,
                "F32 BertModel parity failed for `{sample}`: max_abs_diff={diff_f32} >= 1e-4"
            );
            assert!(
                cos_f32 >= 0.9999,
                "F32 BertModel cosine parity failed for `{sample}`: cos={cos_f32} < 0.9999"
            );

            let cos_f16 = cosine_similarity(&ref_vec, &candle_f16);
            assert!(
                cos_f16 >= 0.9999,
                "F16 bert.-prefixed BertModel cosine parity failed for `{sample}`: cos={cos_f16} < 0.9999"
            );
        }
    }

    #[test]
    fn candle_e5_query_vs_passage_prefix_differentiation_and_l2_unit_norm() {
        let cfg = tiny_bert_config();
        let weights = RefXlmrWeights::generate(cfg.clone(), 0xE5_0002);
        let st_f32 = weights.to_safetensors_bytes("", false);
        let sp_proto = build_test_sentencepiece_proto();
        let tok = SpFairseqTokenizer::from_sentencepiece_model_bytes(&sp_proto)
            .expect("parse sp proto");

        let emb = CandleXlmrEmbedder::from_verified_buffers(&st_f32, tok, cfg)
            .expect("load candle BertModel");

        assert_eq!(emb.model_id(), MODEL_ID_CANDLE_F16);
        assert!(emb.is_neural_e5(), "CandleXlmrEmbedder must be allowlisted as neural E5");
        let dyn_emb: &dyn Embedder = &emb;
        assert!(dyn_emb.is_neural_e5());
        assert_eq!(emb.dim(), 16);
        assert_eq!(emb.anisotropy_baseline(), 0.72);

        let q = emb.embed_query("sql auth guard");
        let p = emb.embed_passage("", "sql auth guard");
        let p_titled = emb.embed_passage("ADR-0006", "sql auth guard");

        assert_eq!(q.len(), 16);
        assert_eq!(p.len(), 16);
        assert!((l2_norm(&q) - 1.0).abs() < 1e-5, "query norm={}", l2_norm(&q));
        assert!((l2_norm(&p) - 1.0).abs() < 1e-5, "passage norm={}", l2_norm(&p));
        assert!(
            (l2_norm(&p_titled) - 1.0).abs() < 1e-5,
            "titled passage norm={}",
            l2_norm(&p_titled)
        );

        let qp_diff = max_abs_diff(&q, &p);
        assert!(
            qp_diff > 1e-3,
            "E5 `query: ` and `passage: ` prefixes must produce distinct embeddings (diff={qp_diff})"
        );
        assert!(
            max_abs_diff(&p, &p_titled) > 1e-3,
            "passage title must influence E5 passage embedding"
        );
    }

    #[test]
    fn candle_bert_padding_mask_invariance() {
        let cfg = tiny_bert_config();
        let weights = RefXlmrWeights::generate(cfg.clone(), 0xBAD_0003);
        let st_f32 = weights.to_safetensors_bytes("bert.", false);
        let sp_proto = build_test_sentencepiece_proto();
        let tok = SpFairseqTokenizer::from_sentencepiece_model_bytes(&sp_proto)
            .expect("parse sp proto");

        let emb = CandleXlmrEmbedder::from_verified_buffers(&st_f32, tok, cfg)
            .expect("load candle BertModel");

        let unpadded = EncodedSequence {
            input_ids: vec![0, 7, 8, 9, 2],
            attention_mask: vec![1, 1, 1, 1, 1],
        };
        let padded = EncodedSequence {
            input_ids: vec![0, 7, 8, 9, 2, 1, 1, 1, 1, 1],
            attention_mask: vec![1, 1, 1, 1, 1, 0, 0, 0, 0, 0],
        };

        let v_unpadded = emb.embed_encoded(&unpadded).expect("unpadded");
        let v_padded = emb.embed_encoded(&padded).expect("padded");

        let diff = max_abs_diff(&v_unpadded, &v_padded);
        let cos = cosine_similarity(&v_unpadded, &v_padded);
        assert!(
            diff < 1e-5,
            "trailing <pad> tokens altered pooled embedding: max_abs_diff={diff}"
        );
        assert!(
            cos >= 0.99999,
            "padding invariance cosine mismatch: cos={cos}"
        );
    }

    #[test]
    fn sha256_tamper_symlink_and_placeholder_pin_always_fail_closed() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = ScopedTempDir::new("cx-neural-tamper");
        let models_root = tmp.path.join("models");
        let model_dir = models_root.join("multilingual-e5-small");
        fs::create_dir_all(&model_dir).expect("mkdir model dir");
        fs::set_permissions(&tmp.path, fs::Permissions::from_mode(0o700)).expect("chmod home");
        fs::set_permissions(&models_root, fs::Permissions::from_mode(0o700)).expect("chmod models");
        fs::set_permissions(&model_dir, fs::Permissions::from_mode(0o700)).expect("chmod model_dir");

        let cfg = tiny_bert_config();
        let weights = RefXlmrWeights::generate(cfg.clone(), 0x5A25_0004);
        let st_bytes = weights.to_safetensors_bytes("", false);
        let sp_bytes = build_test_sentencepiece_proto();

        let weights_path = model_dir.join(artifacts::WEIGHTS_FILE_CANDLE);
        let tok_path = model_dir.join(artifacts::TOKENIZER_FILE_PRIMARY);
        let lock_path = tmp.path.join("toolchains.lock.json");

        fs::write(&weights_path, &st_bytes).expect("write weights");
        fs::write(&tok_path, &sp_bytes).expect("write tokenizer");
        fs::set_permissions(&weights_path, fs::Permissions::from_mode(0o600)).expect("chmod weights");
        fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).expect("chmod tok");

        let weights_sha = sha256_hex(&st_bytes);
        let tok_sha = sha256_hex(&sp_bytes);
        let write_lock = |w_sha: &str, t_sha: &str| {
            let lock_json = serde_json::json!({
                "schema_version": "3.8.0",
                "install_root": "~/.cortex/toolchains",
                "tools": {},
                "models": {
                    "multilingual-e5-small": {
                        "version": "1.0.0",
                        "artifacts": {
                            "model.safetensors": {
                                "url": "https://huggingface.co/intfloat/multilingual-e5-small/resolve/main/model.safetensors",
                                "sha256": w_sha
                            },
                            "sentencepiece.bpe.model": {
                                "url": "https://huggingface.co/intfloat/multilingual-e5-small/resolve/main/sentencepiece.bpe.model",
                                "sha256": t_sha
                            }
                        }
                    }
                }
            });
            fs::write(&lock_path, serde_json::to_vec_pretty(&lock_json).unwrap())
                .expect("write lockfile");
            fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).expect("chmod lock");
        };

        let make_opts = |mode: EmbedderSelectionMode| EmbedderResolveOptions {
            mode,
            cortex_home: tmp.path.clone(),
            model_dir_override: None,
            lockfile_path: Some(lock_path.clone()),
            db_parent_dir: None,
            xlmr_config: Some(cfg.clone()),
        };

        // 1. Valid SHA-256 pins load real CandleXlmrEmbedder in BOTH Auto and Neural modes.
        write_lock(&weights_sha, &tok_sha);
        for mode in [EmbedderSelectionMode::Auto, EmbedderSelectionMode::Neural] {
            let res = resolve_workspace_embedder_detailed(&make_opts(mode))
                .expect("valid pinned weights must load");
            assert_eq!(res.kind, EmbedderKind::NeuralCandle);
            assert_eq!(res.model_id, MODEL_ID_CANDLE_F16);
            assert!(
                res.embedder.is_neural_e5(),
                "resolved CandleXlmrEmbedder must pass is_neural_e5() allowlist"
            );
            let vec = res.embedder.embed_query("sql auth guard");
            assert_eq!(vec.len(), cfg.hidden_size);
            assert!((l2_norm(&vec) - 1.0).abs() < 1e-5);
        }

        // 2. Mutating 1 byte of model.safetensors MUST fail closed in BOTH Auto and Neural modes!
        let mut tampered_st = st_bytes.clone();
        let last = tampered_st.len() - 1;
        tampered_st[last] ^= 0x01;
        fs::write(&weights_path, &tampered_st).expect("write tampered weights");
        for mode in [EmbedderSelectionMode::Auto, EmbedderSelectionMode::Neural] {
            let err = resolve_workspace_embedder_detailed(&make_opts(mode))
                .err()
                .expect("1-byte mutated safetensors must NEVER silently degrade");
            assert!(
                err.contains("CORTEX_ERR_CHECKSUM_MISMATCH"),
                "expected checksum mismatch in {mode} mode, got: {err}"
            );
        }
        fs::write(&weights_path, &st_bytes).expect("restore weights");

        // 3. Mutating 1 byte of sentencepiece.bpe.model MUST fail closed in BOTH Auto and Neural modes!
        let mut tampered_sp = sp_bytes.clone();
        tampered_sp[0] ^= 0x01;
        fs::write(&tok_path, &tampered_sp).expect("write tampered tokenizer");
        for mode in [EmbedderSelectionMode::Auto, EmbedderSelectionMode::Neural] {
            let err = resolve_workspace_embedder_detailed(&make_opts(mode))
                .err()
                .expect("1-byte mutated tokenizer must NEVER silently degrade");
            assert!(
                err.contains("CORTEX_ERR_CHECKSUM_MISMATCH"),
                "expected checksum mismatch in {mode} mode, got: {err}"
            );
        }
        fs::write(&tok_path, &sp_bytes).expect("restore tokenizer");

        // 4. Placeholder digest in toolchains.lock.json MUST fail closed!
        write_lock("REPLACE_WITH_SHA256_E5_SAFETENSORS", &tok_sha);
        for mode in [EmbedderSelectionMode::Auto, EmbedderSelectionMode::Neural] {
            let err = resolve_workspace_embedder_detailed(&make_opts(mode))
                .err()
                .expect("placeholder digest must fail closed");
            assert!(
                err.contains("CORTEX_ERR_CHECKSUM_MISMATCH"),
                "expected placeholder rejection in {mode} mode, got: {err}"
            );
        }
        write_lock(&weights_sha, &tok_sha);

        // 5. Symlinked model.safetensors MUST fail closed (`O_NOFOLLOW`)!
        let real_copy = tmp.path.join("real_weights.safetensors");
        fs::write(&real_copy, &st_bytes).expect("write external weights");
        fs::remove_file(&weights_path).expect("remove regular weights");
        symlink(&real_copy, &weights_path).expect("create symlink");
        for mode in [EmbedderSelectionMode::Auto, EmbedderSelectionMode::Neural] {
            let err = resolve_workspace_embedder_detailed(&make_opts(mode))
                .err()
                .expect("symlinked weights must fail closed");
            assert!(
                err.contains("POLICY_TAMPER_DETECTED"),
                "expected symlink tamper rejection in {mode} mode, got: {err}"
            );
        }
    }

    #[test]
    fn candle_bert_bf16_upcast_and_detect_expected_local_model_id() {
        // 1. Verify BF16 safetensors checkpoints upcast cleanly to F32 on CPU Accelerate.
        let cfg = tiny_bert_config();
        let weights = RefXlmrWeights::generate(cfg.clone(), 0xBF16_0005);
        let st_f32 = weights.to_safetensors_bytes("bert.", false);

        // Rewrite the generated safetensors header & payload from F32 -> BF16 (top 16 bits RNE).
        let header_len = u64::from_le_bytes(st_f32[0..8].try_into().unwrap()) as usize;
        let header_json: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&st_f32[8..8 + header_len]).expect("parse f32 header");
        let f32_payload = &st_f32[8 + header_len..];
        let mut bf16_header = serde_json::Map::new();
        let mut bf16_payload: Vec<u8> = Vec::with_capacity(f32_payload.len() / 2);
        for (name, entry) in header_json {
            let offsets = entry["data_offsets"].as_array().unwrap();
            let s = offsets[0].as_u64().unwrap() as usize;
            let e = offsets[1].as_u64().unwrap() as usize;
            let out_start = bf16_payload.len();
            for &chunk in f32_payload[s..e].as_chunks::<4>().0 {
                let bits = u32::from_le_bytes(chunk);
                // Round-to-nearest-even F32 -> BF16
                let lsb = (bits >> 16) & 1;
                let rounded = bits.wrapping_add(0x7FFF + lsb);
                let bf16 = (rounded >> 16) as u16;
                bf16_payload.extend_from_slice(&bf16.to_le_bytes());
            }
            let out_end = bf16_payload.len();
            bf16_header.insert(
                name,
                serde_json::json!({
                    "dtype": "BF16",
                    "shape": entry["shape"],
                    "data_offsets": [out_start, out_end],
                }),
            );
        }
        let bf16_header_bytes =
            serde_json::to_vec(&serde_json::Value::Object(bf16_header)).unwrap();
        let mut st_bf16 = Vec::with_capacity(8 + bf16_header_bytes.len() + bf16_payload.len());
        st_bf16.extend_from_slice(&(bf16_header_bytes.len() as u64).to_le_bytes());
        st_bf16.extend_from_slice(&bf16_header_bytes);
        st_bf16.extend_from_slice(&bf16_payload);

        let sp_proto = build_test_sentencepiece_proto();
        let tok_bf16 = SpFairseqTokenizer::from_sentencepiece_model_bytes(&sp_proto).unwrap();
        let tok_ref = SpFairseqTokenizer::from_sentencepiece_model_bytes(&sp_proto).unwrap();
        let emb_bf16 = CandleXlmrEmbedder::from_verified_buffers(&st_bf16, tok_bf16, cfg.clone())
            .expect("load BF16 bert.-prefixed BertModel");
        let seq = tok_ref.encode_e5_query("sql auth guard", cfg.max_seq_len);
        let ref_vec = weights.reference_forward_embed(&seq);
        let got_bf16 = emb_bf16.embed_encoded(&seq).expect("bf16 forward");
        let cos_bf16 = cosine_similarity(&ref_vec, &got_bf16);
        assert!(
            cos_bf16 >= 0.995,
            "BF16 checkpoint cosine parity failed: cos={cos_bf16}"
        );

        // 2. Verify metadata-only `detect_expected_local_model_id` tracks weights without I/O.
        use std::os::unix::fs::PermissionsExt;
        let tmp = ScopedTempDir::new("cx-detect-model-id");
        assert_eq!(
            artifacts::detect_expected_local_model_id(&tmp.path),
            MODEL_ID_DETERMINISTIC
        );
        let models_root = tmp.path.join("models");
        let model_dir = models_root.join(artifacts::DEFAULT_MODEL_SUBDIR);
        fs::create_dir_all(&model_dir).unwrap();
        fs::set_permissions(&tmp.path, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&models_root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&model_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let w = model_dir.join(artifacts::target_weights_filename());
        let t = model_dir.join(artifacts::TOKENIZER_FILE_PRIMARY);
        fs::write(&w, b"stub").unwrap();
        fs::write(&t, b"stub").unwrap();
        fs::set_permissions(&w, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&t, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            artifacts::detect_expected_local_model_id(&tmp.path),
            MODEL_ID_CANDLE_F16
        );
    }
}

#[test]
fn v381_artifacts_cwd_fallback_removed_arch_ort_pin_lookup_and_permission_tamper_checks() {
    use std::collections::BTreeMap;
    use std::os::unix::fs::{symlink, PermissionsExt};

    let tmp = ScopedTempDir::new("cx-v381-artifacts");
    let models_root = tmp.path.join("models");
    let model_dir = models_root.join(artifacts::DEFAULT_MODEL_SUBDIR);
    fs::create_dir_all(&model_dir).expect("mkdir model_dir");
    fs::set_permissions(&tmp.path, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&models_root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&model_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // 1. CWD `./toolchains.lock.json` fallback MUST NOT be returned when neither explicit,
    //    env, `<model_dir>/toolchains.lock.json`, nor `<cortex_home>/toolchains.lock.json` exist.
    let opts = EmbedderResolveOptions::for_cortex_home(tmp.path.clone(), EmbedderSelectionMode::Auto);
    if std::env::var_os(artifacts::CORTEX_TOOLCHAINS_LOCKFILE_ENV).is_none() {
        assert_eq!(
            artifacts::resolve_lockfile_path(&opts, &model_dir),
            None,
            "resolve_lockfile_path must never fall back to CWD ./toolchains.lock.json"
        );
    }

    // Precedence: `<model_dir>/toolchains.lock.json` wins over `<cortex_home>/toolchains.lock.json`.
    let home_lock = tmp.path.join("toolchains.lock.json");
    let model_lock = model_dir.join("toolchains.lock.json");
    fs::write(&home_lock, b"{}").unwrap();
    fs::set_permissions(&home_lock, fs::Permissions::from_mode(0o600)).unwrap();
    if std::env::var_os(artifacts::CORTEX_TOOLCHAINS_LOCKFILE_ENV).is_none() {
        assert_eq!(
            artifacts::resolve_lockfile_path(&opts, &model_dir).as_deref(),
            Some(home_lock.as_path())
        );
    }
    fs::write(&model_lock, b"{}").unwrap();
    fs::set_permissions(&model_lock, fs::Permissions::from_mode(0o600)).unwrap();
    if std::env::var_os(artifacts::CORTEX_TOOLCHAINS_LOCKFILE_ENV).is_none() {
        assert_eq!(
            artifacts::resolve_lockfile_path(&opts, &model_dir).as_deref(),
            Some(model_lock.as_path())
        );
    }

    // 2. Arch-qualified Linux GNU ORT pin lookup takes precedence over flat key, rejects
    //    placeholder arch-qualified pins fail-closed, and falls back to flat key when absent.
    let x64_sha = "1111111111111111111111111111111111111111111111111111111111111111";
    let arm_sha = "2222222222222222222222222222222222222222222222222222222222222222";
    let flat_sha = "3333333333333333333333333333333333333333333333333333333333333333";

    let mut pins = BTreeMap::new();
    pins.insert(artifacts::ORT_DYLIB_FILE.to_string(), flat_sha.to_string());
    pins.insert(
        artifacts::ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64.to_string(),
        x64_sha.to_string(),
    );
    pins.insert(
        artifacts::ORT_DYLIB_PIN_KEY_LINUX_GNU_ARM64.to_string(),
        arm_sha.to_string(),
    );
    assert_eq!(
        artifacts::lookup_ort_dylib_sha256(
            &pins,
            Some(artifacts::ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64),
            &model_lock
        )
        .unwrap(),
        x64_sha
    );
    assert_eq!(
        artifacts::lookup_ort_dylib_sha256(
            &pins,
            Some(artifacts::ORT_DYLIB_PIN_KEY_LINUX_GNU_ARM64),
            &model_lock
        )
        .unwrap(),
        arm_sha
    );
    // Removing arch-qualified x86_64 key falls back cleanly to flat `libonnxruntime.so`.
    pins.remove(artifacts::ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64);
    assert_eq!(
        artifacts::lookup_ort_dylib_sha256(
            &pins,
            Some(artifacts::ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64),
            &model_lock
        )
        .unwrap(),
        flat_sha
    );
    // Placeholder arch-qualified key MUST fail closed (never silently fall back to flat key).
    pins.insert(
        artifacts::ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64.to_string(),
        "REPLACE_WITH_SHA256_ORT_X64".to_string(),
    );
    let placeholder_err = artifacts::lookup_ort_dylib_sha256(
        &pins,
        Some(artifacts::ORT_DYLIB_PIN_KEY_LINUX_GNU_X86_64),
        &model_lock,
    )
    .expect_err("placeholder arch-qualified pin must fail closed");
    assert!(placeholder_err.contains("CORTEX_ERR_CHECKSUM_MISMATCH"));

    // 3. `has_local_neural_model_files` requires `libonnxruntime.so` on Linux GNU (`require_ort_dylib=true`).
    let onnx_path = model_dir.join(artifacts::WEIGHTS_FILE_ORT);
    let tok_path = model_dir.join(artifacts::TOKENIZER_FILE_PRIMARY);
    let ort_path = model_dir.join(artifacts::ORT_DYLIB_FILE);
    fs::write(&onnx_path, b"onnx").unwrap();
    fs::write(&tok_path, b"tok").unwrap();
    fs::set_permissions(&onnx_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&tok_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(artifacts::has_local_neural_model_files(
        &model_dir,
        artifacts::WEIGHTS_FILE_ORT,
        false
    ));
    assert!(
        !artifacts::has_local_neural_model_files(&model_dir, artifacts::WEIGHTS_FILE_ORT, true),
        "Linux GNU must require libonnxruntime.so presence"
    );
    fs::write(&ort_path, b"so").unwrap();
    fs::set_permissions(&ort_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(artifacts::has_local_neural_model_files(
        &model_dir,
        artifacts::WEIGHTS_FILE_ORT,
        true
    ));

    // 4. Bad permissions (`0644` file / `0755` dir) and symlinks fail closed with `POLICY_TAMPER_DETECTED`.
    let w_path = model_dir.join(artifacts::target_weights_filename());
    fs::write(&w_path, b"weights").unwrap();
    fs::set_permissions(&w_path, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_file_err = artifacts::discover_neural_artifacts(&opts)
        .err()
        .expect("0644 weights must fail closed");
    assert!(bad_file_err.contains("POLICY_TAMPER_DETECTED"), "got: {bad_file_err}");
    fs::set_permissions(&w_path, fs::Permissions::from_mode(0o600)).unwrap();

    fs::set_permissions(&model_lock, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_lock_err = artifacts::load_model_sha256_pins_nofollow(&model_lock)
        .expect_err("0644 lockfile must fail closed");
    assert!(bad_lock_err.contains("POLICY_TAMPER_DETECTED"), "got: {bad_lock_err}");
    fs::set_permissions(&model_lock, fs::Permissions::from_mode(0o600)).unwrap();

    fs::set_permissions(&model_dir, fs::Permissions::from_mode(0o755)).unwrap();
    let bad_dir_err = artifacts::discover_neural_artifacts(&opts)
        .err()
        .expect("0755 model_dir must fail closed");
    assert!(bad_dir_err.contains("POLICY_TAMPER_DETECTED"), "got: {bad_dir_err}");
    fs::set_permissions(&model_dir, fs::Permissions::from_mode(0o700)).unwrap();

    fs::set_permissions(&models_root, fs::Permissions::from_mode(0o755)).unwrap();
    let bad_models_err = artifacts::discover_neural_artifacts(&opts)
        .err()
        .expect("0755 models root must fail closed");
    assert!(bad_models_err.contains("POLICY_TAMPER_DETECTED"), "got: {bad_models_err}");
    fs::set_permissions(&models_root, fs::Permissions::from_mode(0o700)).unwrap();

    fs::set_permissions(&tmp.path, fs::Permissions::from_mode(0o755)).unwrap();
    let bad_home_err = artifacts::discover_neural_artifacts(&opts)
        .err()
        .expect("0755 CORTEX_HOME must fail closed");
    assert!(bad_home_err.contains("POLICY_TAMPER_DETECTED"), "got: {bad_home_err}");
    fs::set_permissions(&tmp.path, fs::Permissions::from_mode(0o700)).unwrap();

    // Symlinked ancestor (`models` -> real dir) fails closed even if model dir is absent.
    let sym_home = ScopedTempDir::new("cx-v381-sym-ancestor");
    fs::set_permissions(&sym_home.path, fs::Permissions::from_mode(0o700)).unwrap();
    let real_target = sym_home.path.join("real_models");
    fs::create_dir_all(&real_target).unwrap();
    symlink(&real_target, sym_home.path.join("models")).unwrap();
    let sym_opts =
        EmbedderResolveOptions::for_cortex_home(sym_home.path.clone(), EmbedderSelectionMode::Auto);
    let sym_err = artifacts::discover_neural_artifacts(&sym_opts)
        .err()
        .expect("symlinked models root must fail closed");
    assert!(sym_err.contains("POLICY_TAMPER_DETECTED"), "got: {sym_err}");
}

#[test]
fn adr0008_is_neural_e5_allowlist_denies_deterministic_and_pread_embedders() {
    use cortex_core::tensor::{PreadEmbeddingTable, QuantFormat};
    use cortex_core::{PreadTableEmbedder, MODEL_ID_PREAD_TABLE};

    // 1. `DeterministicEmbedder` stays default-deny (`false`), both directly and via dyn dispatch.
    let det = DeterministicEmbedder::default();
    assert!(!det.is_neural_e5(), "DeterministicEmbedder must return is_neural_e5() == false");
    let det_dyn: &dyn Embedder = &det;
    assert!(!det_dyn.is_neural_e5());

    // 2. `PreadTableEmbedder` (`pread-table-v1`) MUST remain default-deny (`false`) so static
    //    subword averages are never fed into the E5-calibrated U-Gate v2 DecisionHead (`ADR-0008` §3).
    let tmp = ScopedTempDir::new("cx-adr0008-pread-deny");
    let tc_dir = tmp.path.join("toolchains").join("multilingual-e5-small");
    fs::create_dir_all(&tc_dir).unwrap();
    let weights_path = tc_dir.join("word_embeddings.bin");
    let tok_path = tc_dir.join("tokenizer.model");
    let weights = vec![0.25f32; 8 * E5_HIDDEN_SIZE];
    PreadEmbeddingTable::write_atomic(&weights_path, QuantFormat::F16, 8, E5_HIDDEN_SIZE, &weights)
        .expect("write test pread table");
    fs::write(&tok_path, "<unk>\n<s>\n</s>\n\u{2581}rule\n\u{2581}sql\n").expect("write tokenizer");

    let pread = PreadTableEmbedder::open_nofollow(&weights_path, &tok_path)
        .expect("open PreadTableEmbedder");
    assert_eq!(pread.model_id(), MODEL_ID_PREAD_TABLE);
    assert!(
        !pread.is_neural_e5(),
        "PreadTableEmbedder must return is_neural_e5() == false per ADR-0008 §3"
    );
    let pread_dyn: &dyn Embedder = &pread;
    assert!(!pread_dyn.is_neural_e5());

    // 3. Auto-resolution fallback to `PreadTableEmbedder` and `DeterministicEmbedder` preserves `false`.
    let mut pread_opts = EmbedderResolveOptions::for_cortex_home(
        tmp.path.join("empty_home"),
        EmbedderSelectionMode::Auto,
    );
    pread_opts.db_parent_dir = Some(tmp.path.clone());
    let resolved_pread =
        resolve_workspace_embedder_detailed(&pread_opts).expect("resolve pread fallback");
    assert_eq!(resolved_pread.kind, EmbedderKind::PreadTable);
    assert_eq!(resolved_pread.model_id, MODEL_ID_PREAD_TABLE);
    assert!(!resolved_pread.embedder.is_neural_e5());

    let det_opts = EmbedderResolveOptions::for_cortex_home(
        tmp.path.join("empty_home"),
        EmbedderSelectionMode::Deterministic,
    );
    let resolved_det =
        resolve_workspace_embedder_detailed(&det_opts).expect("resolve deterministic");
    assert_eq!(resolved_det.kind, EmbedderKind::Deterministic);
    assert!(!resolved_det.embedder.is_neural_e5());
}
