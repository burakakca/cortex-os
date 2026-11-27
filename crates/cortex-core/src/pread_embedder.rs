//! `O_NOFOLLOW`-guarded `PreadTableEmbedder` wiring `multilingual-e5-small` `word_embeddings.bin`
//! + `tokenizer.model` into [`CortexEngine::open`] with automatic [`DeterministicEmbedder`] fallback (`D3`, `H14`).

#![forbid(unsafe_code)]

use crate::sha256_verify::{
    open_regular_file_nofollow, read_bounded_file_nofollow, read_file_verified_sha256_nofollow,
};
use crate::sp_proto::MAX_SENTENCEPIECE_MODEL_BYTES;
use crate::tensor::{
    DeterministicEmbedder, E5_HIDDEN_SIZE, E5_MAX_LENGTH, Embedder, MODEL_ID_PREAD_TABLE,
    PreadEmbeddingTable, SpFairseqTokenizer, XLMR_UNK_TOKEN_ID, attention_masked_mean_pool,
    format_e5_passage, format_e5_query, l2_normalize_in_place,
};
use anyhow::bail;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Environment variable overriding the `multilingual-e5-small` weights directory or `word_embeddings.bin` path.
pub const CORTEX_EMBED_WEIGHTS_ENV: &str = "CORTEX_EMBED_WEIGHTS_PATH";

/// `Embedder` backed by a disk-resident `pread` (`FileExt::read_at`) quantized embedding table
/// (`F32` / `F16` / `Q8_0`) and pure-Rust SentencePiece Fairseq `+1` tokenizer.
pub struct PreadTableEmbedder {
    table: PreadEmbeddingTable,
    tokenizer: SpFairseqTokenizer,
    model_id: String,
}

fn verify_regular_file_nofollow(path: &Path) -> io::Result<()> {
    let _ = open_regular_file_nofollow(path)?;
    Ok(())
}

fn parse_sp_tokenizer_bytes(raw: &[u8]) -> io::Result<SpFairseqTokenizer> {
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tokenizer.model is empty",
        ));
    }

    let is_plain_text = std::str::from_utf8(raw).ok().filter(|s| {
        !s.bytes()
            .any(|b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
    });

    if let Some(text) = is_plain_text {
        let mut pieces: Vec<&str> = text
            .lines()
            .map(|l| l.split('\t').next().unwrap_or("").trim())
            .filter(|l| !l.is_empty())
            .collect();
        if pieces.len() >= 3 && pieces[0] == "<unk>" && pieces[1] == "<s>" && pieces[2] == "</s>" {
            pieces.drain(0..3);
        }
        return Ok(SpFairseqTokenizer::from_sp_pieces(&pieces));
    }

    SpFairseqTokenizer::from_sentencepiece_model_bytes(raw)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
}

/// Parse SentencePiece `ModelProto` binary (`sentencepiece.bpe.model` / `tokenizer.model`)
/// OR newline-delimited UTF-8 piece vocabulary into `SpFairseqTokenizer`.
pub fn load_sp_tokenizer_model_nofollow(model_path: &Path) -> io::Result<SpFairseqTokenizer> {
    let raw = read_bounded_file_nofollow(model_path, MAX_SENTENCEPIECE_MODEL_BYTES)?;
    parse_sp_tokenizer_bytes(&raw)
}

impl PreadTableEmbedder {
    /// Open `word_embeddings.bin` + `tokenizer.model` strictly via `O_NOFOLLOW` regular-file checks.
    pub fn open_nofollow(weights_path: &Path, tokenizer_path: &Path) -> io::Result<Self> {
        verify_regular_file_nofollow(weights_path)?;
        let table = PreadEmbeddingTable::open(weights_path)?;
        if table.hidden_size() != E5_HIDDEN_SIZE || table.vocab_size() < 4 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "word_embeddings.bin hidden_size must equal 384 with vocab_size >= 4",
            ));
        }
        let tokenizer = load_sp_tokenizer_model_nofollow(tokenizer_path)?;
        Ok(Self {
            table,
            tokenizer,
            model_id: MODEL_ID_PREAD_TABLE.to_string(),
        })
    }

    /// Open `word_embeddings.bin` + `tokenizer.model` strictly via `O_NOFOLLOW`, enforcing
    /// zero-TOCTOU FIPS 180-4 `SHA-256` verification fail-closed before accepting weights (`H14`).
    pub fn open_verified_sha256(
        weights_path: &Path,
        expected_weights_sha256: &str,
        tokenizer_path: &Path,
        expected_tokenizer_sha256: Option<&str>,
    ) -> anyhow::Result<Self> {
        let table = PreadEmbeddingTable::open_verified_sha256(weights_path, expected_weights_sha256)?;
        if table.hidden_size() != E5_HIDDEN_SIZE || table.vocab_size() < 4 {
            bail!("word_embeddings.bin hidden_size must equal 384 with vocab_size >= 4");
        }
        let tokenizer = match expected_tokenizer_sha256 {
            Some(tok_sha) => {
                let raw = read_file_verified_sha256_nofollow(
                    tokenizer_path,
                    tok_sha,
                    MAX_SENTENCEPIECE_MODEL_BYTES,
                )
                .map_err(anyhow::Error::msg)?;
                parse_sp_tokenizer_bytes(&raw)?
            }
            None => load_sp_tokenizer_model_nofollow(tokenizer_path)?,
        };
        Ok(Self {
            table,
            tokenizer,
            model_id: MODEL_ID_PREAD_TABLE.to_string(),
        })
    }

    fn embed_formatted_checked(&self, formatted_text: &str) -> anyhow::Result<Vec<f32>> {
        let mut batch = self.tokenizer.encode(formatted_text, E5_MAX_LENGTH, None);
        let vmax = self.table.vocab_size() as u32;
        let fallback_unk = XLMR_UNK_TOKEN_ID.min(vmax.saturating_sub(1));
        for id in &mut batch.input_ids {
            if *id >= vmax {
                *id = fallback_unk;
            }
        }
        let seq = self
            .table
            .read_sequence(&batch.input_ids)
            .map_err(|e| anyhow::anyhow!("CORTEX_ERR_WEIGHT_IO_FAILURE: pread failed: {e}"))?;
        if seq.iter().any(|v| !v.is_finite()) {
            bail!("CORTEX_ERR_WEIGHT_CORRUPT: non-finite tensor value read from embedding table");
        }
        let mut pooled =
            attention_masked_mean_pool(&seq, &batch.attention_mask, self.table.hidden_size());
        if pooled.iter().all(|&v| v == 0.0) {
            pooled[0] = 1.0;
        }
        l2_normalize_in_place(&mut pooled);
        Ok(pooled)
    }

    /// Checked embedding propagating any `pread` I/O or weight corruption error (`H14`).
    pub fn embed_checked(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        let trimmed = text.trim();
        if trimmed.starts_with("query: ") || trimmed.starts_with("passage: ") {
            self.embed_formatted_checked(trimmed)
        } else {
            self.embed_formatted_checked(&format_e5_passage("", trimmed))
        }
    }

    /// Checked query embedding (`"query: "` prefix) propagating I/O errors (`H14`).
    pub fn embed_query_checked(&self, query: &str) -> anyhow::Result<Vec<f32>> {
        self.embed_formatted_checked(&format_e5_query(query))
    }

    /// Checked passage embedding (`"passage: "` prefix) propagating I/O errors (`H14`).
    pub fn embed_passage_checked(&self, title: &str, body: &str) -> anyhow::Result<Vec<f32>> {
        self.embed_formatted_checked(&format_e5_passage(title, body))
    }

    fn embed_formatted_fail_closed(&self, formatted_text: &str) -> Vec<f32> {
        self.embed_formatted_checked(formatted_text)
            .unwrap_or_else(|err| {
                panic!(
                    "PreadTableEmbedder fail-closed abort (refusing silent constant-vector fallback): {err}"
                )
            })
    }
}

impl Embedder for PreadTableEmbedder {
    fn anisotropy_baseline(&self) -> f32 {
        0.25
    }

    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn embed_query(&self, query: &str) -> Vec<f32> {
        self.embed_formatted_fail_closed(&format_e5_query(query))
    }

    fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
        self.embed_formatted_fail_closed(&format_e5_passage(title, body))
    }

    fn try_embed_query(&self, query: &str) -> anyhow::Result<Vec<f32>> {
        self.embed_query_checked(query)
    }

    fn try_embed_passage(&self, title: &str, body: &str) -> anyhow::Result<Vec<f32>> {
        self.embed_passage_checked(title, body)
    }
}

fn resolve_weights_pair_nofollow(candidate: &Path) -> Option<(PathBuf, PathBuf)> {
    let meta = fs::symlink_metadata(candidate).ok()?;
    if meta.file_type().is_symlink() {
        return None;
    }
    if meta.file_type().is_dir() {
        let w = candidate.join("word_embeddings.bin");
        let t = candidate.join("tokenizer.model");
        if verify_regular_file_nofollow(&w).is_ok() && verify_regular_file_nofollow(&t).is_ok() {
            return Some((w, t));
        }
    } else if meta.file_type().is_file() {
        let parent = candidate.parent()?;
        let t = parent.join("tokenizer.model");
        if verify_regular_file_nofollow(candidate).is_ok()
            && verify_regular_file_nofollow(&t).is_ok()
        {
            return Some((candidate.to_path_buf(), t));
        }
    }
    None
}

/// Resolve `CORTEX_EMBED_WEIGHTS_PATH` or `<db_parent>/toolchains/multilingual-e5-small/`
/// (`word_embeddings.bin` + `tokenizer.model`, `O_NOFOLLOW`), falling back cleanly to
/// [`DeterministicEmbedder::default()`] when local weights are not installed.
pub fn resolve_default_embedder_for_db_path(cortex_db_path: &Path) -> Arc<dyn Embedder> {
    if let Some(env_raw) = std::env::var_os(CORTEX_EMBED_WEIGHTS_ENV).filter(|v| !v.is_empty()) {
        let env_path = PathBuf::from(env_raw);
        if let Some((w, t)) = resolve_weights_pair_nofollow(&env_path)
            && let Ok(emb) = PreadTableEmbedder::open_nofollow(&w, &t)
        {
            return Arc::new(emb);
        }
    }

    if let Some(db_parent) = cortex_db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let tc_dir = db_parent.join("toolchains");
        let e5_dir = tc_dir.join("multilingual-e5-small");
        let tc_ok = fs::symlink_metadata(&tc_dir)
            .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
            .unwrap_or(false);
        if tc_ok
            && let Some((w, t)) = resolve_weights_pair_nofollow(&e5_dir)
            && let Ok(emb) = PreadTableEmbedder::open_nofollow(&w, &t)
        {
            return Arc::new(emb);
        }
    }

    Arc::new(DeterministicEmbedder::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sha256_verify::sha256_file_hex_nofollow;
    use crate::tensor::{MODEL_ID_DETERMINISTIC, QuantFormat};
    use std::fs::OpenOptions;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cx_pread_{tag}_{}_{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    fn resolves_pread_table_embedder_when_toolchain_weights_exist_and_falls_back_otherwise() {
        let dir = unique_tmp_dir("resolve");
        let e5_dir = dir.join("toolchains/multilingual-e5-small");
        fs::create_dir_all(&e5_dir).expect("mkdir e5");

        let db_path = dir.join("cortex.sqlite");
        // Before weights exist -> clean DeterministicEmbedder fallback with distinct model_id.
        let fb = resolve_default_embedder_for_db_path(&db_path);
        assert_eq!(fb.anisotropy_baseline(), 0.0);
        assert_eq!(fb.model_id(), MODEL_ID_DETERMINISTIC);

        // Write valid F16 `word_embeddings.bin` (8 tokens * 384 dims) + `tokenizer.model`.
        let mut weights = vec![0.1f32; 8 * E5_HIDDEN_SIZE];
        weights[4 * E5_HIDDEN_SIZE] = 0.9;
        PreadEmbeddingTable::write_atomic(
            &e5_dir.join("word_embeddings.bin"),
            QuantFormat::F16,
            8,
            E5_HIDDEN_SIZE,
            &weights,
        )
        .expect("write weights");
        fs::write(
            e5_dir.join("tokenizer.model"),
            "<unk>\n<s>\n</s>\n▁query:\n▁passage:\n▁sql\n▁safe\n",
        )
        .expect("write tokenizer");

        let wired = resolve_default_embedder_for_db_path(&db_path);
        assert_eq!(
            wired.anisotropy_baseline(),
            0.25,
            "must wire PreadTableEmbedder with static-table anisotropy baseline"
        );
        assert_eq!(wired.model_id(), MODEL_ID_PREAD_TABLE);
        let qv = wired.embed_query("sql safe");
        assert_eq!(qv.len(), E5_HIDDEN_SIZE);

        // `#18`: Crafted overflowing / misaligned Q8_0 weights file is rejected cleanly by `open_nofollow`.
        let bad_weights = e5_dir.join("bad_q8.bin");
        let mut hdr = vec![0u8; 32];
        hdr[0..8].copy_from_slice(b"CXEMB33\0");
        hdr[8] = QuantFormat::Q8_0 as u8;
        hdr[12..16].copy_from_slice(&8u32.to_le_bytes());
        hdr[16..20].copy_from_slice(&33u32.to_le_bytes()); // not divisible by 32
        fs::write(&bad_weights, &hdr).expect("write bad weights");
        assert!(
            PreadTableEmbedder::open_nofollow(&bad_weights, &e5_dir.join("tokenizer.model"))
                .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h14_open_verified_sha256_and_embed_checked_fail_closed_on_tamper_or_truncation() {
        let dir = unique_tmp_dir("h14");
        let w_path = dir.join("word_embeddings.bin");
        let t_path = dir.join("tokenizer.model");

        let mut weights = vec![0.15f32; 8 * E5_HIDDEN_SIZE];
        weights[6 * E5_HIDDEN_SIZE + 3] = 0.85;
        PreadEmbeddingTable::write_atomic(&w_path, QuantFormat::F16, 8, E5_HIDDEN_SIZE, &weights)
            .expect("write weights");
        fs::write(
            &t_path,
            "<unk>\n<s>\n</s>\n▁query:\n▁passage:\n▁sql\n▁safe\n",
        )
        .expect("write tokenizer");

        let w_sha = sha256_file_hex_nofollow(&w_path).expect("w_sha");
        let t_sha = sha256_file_hex_nofollow(&t_path).expect("t_sha");

        // Verified open succeeds when SHA-256 matches
        let emb = PreadTableEmbedder::open_verified_sha256(&w_path, &w_sha, &t_path, Some(&t_sha))
            .expect("verified open");
        assert_eq!(emb.model_id(), MODEL_ID_PREAD_TABLE);
        let v = emb.embed_checked("sql safe").expect("embed_checked");
        assert_eq!(v.len(), E5_HIDDEN_SIZE);

        // Tampered digest fails closed (never falls back silently)
        let bad_sha = format!(
            "{}{}",
            if w_sha.starts_with('0') { "1" } else { "0" },
            &w_sha[1..]
        );
        let err = PreadTableEmbedder::open_verified_sha256(&w_path, &bad_sha, &t_path, Some(&t_sha))
            .err()
            .expect("wrong weights sha must fail");
        assert!(err.to_string().contains("CORTEX_ERR_CHECKSUM_MISMATCH"));

        let err_tok =
            PreadTableEmbedder::open_verified_sha256(&w_path, &w_sha, &t_path, Some(&bad_sha))
                .err()
                .expect("wrong tokenizer sha must fail");
        assert!(err_tok.to_string().contains("CORTEX_ERR_CHECKSUM_MISMATCH"));

        // Truncate backing file AFTER open -> `embed_checked` / `try_embed_query` propagates Err,
        // and `embed_query` refuses to silently return `[1.0, 0.0, ...]`.
        {
            let f = OpenOptions::new().write(true).open(&w_path).expect("reopen w");
            f.set_len(32).expect("truncate weights");
        }
        let io_err = emb
            .embed_checked("sql safe")
            .expect_err("truncated weights must return Err");
        assert!(io_err.to_string().contains("CORTEX_ERR_WEIGHT_IO_FAILURE"));
        assert!(emb.try_embed_query("sql safe").is_err());

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = emb.embed_query("sql safe");
        }));
        assert!(
            panicked.is_err(),
            "infallible embed_query must fail closed rather than silently returning [1.0, 0.0, ...]"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
