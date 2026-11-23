//! `O_NOFOLLOW`-guarded `PreadTableEmbedder` wiring `multilingual-e5-small` `word_embeddings.bin`
//! + `tokenizer.model` into [`CortexEngine::open`] with automatic [`DeterministicEmbedder`] fallback (`D3`).

#![forbid(unsafe_code)]

use crate::tensor::{
    DeterministicEmbedder, E5_HIDDEN_SIZE, E5_MAX_LENGTH, Embedder, PreadEmbeddingTable,
    SpFairseqTokenizer, XLMR_UNK_TOKEN_ID, active_quant_profile_id, attention_masked_mean_pool,
    format_e5_passage, format_e5_query, l2_normalize_in_place,
};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Environment variable overriding the `multilingual-e5-small` weights directory or `word_embeddings.bin` path.
pub const CORTEX_EMBED_WEIGHTS_ENV: &str = "CORTEX_EMBED_WEIGHTS_PATH";

const MAX_TOKENIZER_MODEL_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap

/// `Embedder` backed by a disk-resident `pread` (`FileExt::read_at`) quantized embedding table
/// (`F32` / `F16` / `Q8_0`) and pure-Rust SentencePiece Fairseq `+1` tokenizer.
pub struct PreadTableEmbedder {
    table: PreadEmbeddingTable,
    tokenizer: SpFairseqTokenizer,
    model_id: String,
}

fn verify_regular_file_nofollow(path: &Path) -> io::Result<()> {
    let sym = fs::symlink_metadata(path)?;
    if sym.file_type().is_symlink() || !sym.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing symlink or non-regular model file",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "model artifact must be a regular file",
        ));
    }
    Ok(())
}

fn read_bounded_nofollow(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let sym = fs::symlink_metadata(path)?;
    if sym.file_type().is_symlink() || !sym.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing symlink or non-regular tokenizer.model",
        ));
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.len() > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tokenizer.model invalid or exceeds 16 MiB limit",
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file)
        .take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tokenizer.model read exceeded 16 MiB limit",
        ));
    }
    Ok(buf)
}

fn pb_read_varint(buf: &[u8], cursor: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *cursor < buf.len() && shift < 64 {
        let b = buf[*cursor];
        *cursor += 1;
        result |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
    }
    None
}

fn pb_skip_field(wire_type: u32, buf: &[u8], cursor: &mut usize) -> Option<()> {
    match wire_type {
        0 => {
            let _ = pb_read_varint(buf, cursor)?;
            Some(())
        }
        1 => {
            *cursor = cursor.checked_add(8)?;
            (*cursor <= buf.len()).then_some(())
        }
        2 => {
            let len = usize::try_from(pb_read_varint(buf, cursor)?).ok()?;
            *cursor = cursor.checked_add(len)?;
            (*cursor <= buf.len()).then_some(())
        }
        5 => {
            *cursor = cursor.checked_add(4)?;
            (*cursor <= buf.len()).then_some(())
        }
        _ => None,
    }
}

/// Parse SentencePiece `ModelProto` binary (`sentencepiece.bpe.model` / `tokenizer.model`)
/// OR newline-delimited UTF-8 piece vocabulary into `SpFairseqTokenizer`.
pub fn load_sp_tokenizer_model_nofollow(model_path: &Path) -> io::Result<SpFairseqTokenizer> {
    let raw = read_bounded_nofollow(model_path, MAX_TOKENIZER_MODEL_BYTES)?;
    if raw.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "tokenizer.model is empty",
        ));
    }

    let is_plain_text = std::str::from_utf8(&raw).ok().filter(|s| {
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

    // SentencePiece `ModelProto`: field 1 (wire 2) = `repeated SentencePiece pieces`,
    // inside `SentencePiece`: field 1 (wire 2) = `string piece`.
    let mut cursor = 0usize;
    let mut all_pieces: Vec<String> = Vec::new();
    while cursor < raw.len() {
        let tag = pb_read_varint(&raw, &mut cursor).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "malformed SentencePiece protobuf tag")
        })?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u32;
        if field_num == 1 && wire_type == 2 {
            let len_raw = pb_read_varint(&raw, &mut cursor).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed SentencePiece piece len")
            })?;
            let len = usize::try_from(len_raw).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "SentencePiece piece len overflow")
            })?;
            let end = cursor.checked_add(len).filter(|&e| e <= raw.len()).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated SentencePiece entry")
            })?;
            let sub = &raw[cursor..end];
            cursor = end;

            let mut sc = 0usize;
            let mut piece_opt = None;
            while sc < sub.len() {
                let stag = pb_read_varint(sub, &mut sc).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "malformed inner SentencePiece tag")
                })?;
                let sf = (stag >> 3) as u32;
                let sw = (stag & 0x07) as u32;
                if sf == 1 && sw == 2 {
                    let slen_raw = pb_read_varint(sub, &mut sc).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "malformed piece string len")
                    })?;
                    let slen = usize::try_from(slen_raw).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidData, "piece string len overflow")
                    })?;
                    let send = sc.checked_add(slen).filter(|&e| e <= sub.len()).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "truncated piece string")
                    })?;
                    let s = std::str::from_utf8(&sub[sc..send])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    piece_opt = Some(s.to_string());
                    sc = send;
                } else {
                    pb_skip_field(sw, sub, &mut sc).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "invalid SentencePiece wire type")
                    })?;
                }
            }
            if let Some(p) = piece_opt {
                all_pieces.push(p);
            }
        } else {
            pb_skip_field(wire_type, &raw, &mut cursor).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "unsupported ModelProto wire type")
            })?;
        }
    }

    if all_pieces.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SentencePiece ModelProto contains fewer than 4 pieces",
        ));
    }
    let slice_from_3: Vec<&str> = all_pieces[3..].iter().map(String::as_str).collect();
    Ok(SpFairseqTokenizer::from_sp_pieces(&slice_from_3))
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
            model_id: active_quant_profile_id().to_string(),
        })
    }

    fn embed_formatted(&self, formatted_text: &str) -> Vec<f32> {
        let mut batch = self.tokenizer.encode(formatted_text, E5_MAX_LENGTH, None);
        let vmax = self.table.vocab_size() as u32;
        let fallback_unk = XLMR_UNK_TOKEN_ID.min(vmax.saturating_sub(1));
        for id in &mut batch.input_ids {
            if *id >= vmax {
                *id = fallback_unk;
            }
        }
        match self.table.read_sequence(&batch.input_ids) {
            Ok(seq) => {
                let mut pooled =
                    attention_masked_mean_pool(&seq, &batch.attention_mask, self.table.hidden_size());
                if pooled.iter().all(|&v| v == 0.0) {
                    pooled[0] = 1.0;
                }
                l2_normalize_in_place(&mut pooled);
                pooled
            }
            Err(_) => {
                let mut fallback = vec![0.0f32; E5_HIDDEN_SIZE];
                fallback[0] = 1.0;
                fallback
            }
        }
    }
}

impl Embedder for PreadTableEmbedder {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn embed_query(&self, query: &str) -> Vec<f32> {
        self.embed_formatted(&format_e5_query(query))
    }

    fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
        self.embed_formatted(&format_e5_passage(title, body))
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
        if let Some((w, t)) = resolve_weights_pair_nofollow(&env_path) {
            if let Ok(emb) = PreadTableEmbedder::open_nofollow(&w, &t) {
                return Arc::new(emb);
            }
        }
    }

    if let Some(db_parent) = cortex_db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let tc_dir = db_parent.join("toolchains");
        let e5_dir = tc_dir.join("multilingual-e5-small");
        let tc_ok = fs::symlink_metadata(&tc_dir)
            .map(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
            .unwrap_or(false);
        if tc_ok {
            if let Some((w, t)) = resolve_weights_pair_nofollow(&e5_dir) {
                if let Ok(emb) = PreadTableEmbedder::open_nofollow(&w, &t) {
                    return Arc::new(emb);
                }
            }
        }
    }

    Arc::new(DeterministicEmbedder::default())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tensor::QuantFormat;

    #[test]
    fn resolves_pread_table_embedder_when_toolchain_weights_exist_and_falls_back_otherwise() {
        let dir = std::env::temp_dir().join(format!("cx_pread_emb_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let e5_dir = dir.join("toolchains/multilingual-e5-small");
        fs::create_dir_all(&e5_dir).expect("mkdir e5");

        let db_path = dir.join("cortex.sqlite");
        // Before weights exist -> clean DeterministicEmbedder fallback.
        let fb = resolve_default_embedder_for_db_path(&db_path);
        assert_eq!(fb.anisotropy_baseline(), 0.0);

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
        assert_eq!(wired.anisotropy_baseline(), 0.72, "must wire PreadTableEmbedder");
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
}
