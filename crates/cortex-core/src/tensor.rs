//! `intfloat/multilingual-e5-small` verified tensor physics, Fairseq `+1` token mapping,
//! `pread` (`FileExt::read_at`) `F32`/`F16`/`Q8_0` row lookup, attention-masked mean pooling,
//! L2 normalization, and cross-target quantization parity engine (`AC-01.1`).

use crate::sha256_verify::{
    open_regular_file_nofollow, read_bounded_file_nofollow, read_file_verified_sha256_nofollow,
    verify_open_file_sha256_pread,
};
use crate::sp_proto::{
    MAX_SENTENCEPIECE_MODEL_BYTES, ViterbiUnigramVocab, decode_sentencepiece_model_proto,
};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::Path;

pub const E5_VOCAB_SIZE: usize = 250_037;
pub const E5_HIDDEN_SIZE: usize = 384;
pub const E5_MAX_LENGTH: usize = 512;

/// Canonical backend-qualified `model_id` constants preventing silent vector-space collisions
/// across neural, pread-table, and deterministic backends (`ADR-0006` §1, `H14`).
pub const MODEL_ID_CANDLE_F16: &str = "multilingual-e5-small-v1-candle-f16";
pub const MODEL_ID_ORT_QINT8: &str = "multilingual-e5-small-v1-ort-qint8";
pub const MODEL_ID_TRACT_QINT8: &str = "multilingual-e5-small-v1-tract-qint8";
pub const MODEL_ID_PREAD_TABLE: &str = "pread-table-v1";
pub const MODEL_ID_DETERMINISTIC: &str = "deterministic-fnv1a-v1";

pub const XLMR_BOS_TOKEN_ID: u32 = 0; // <s>
pub const XLMR_PAD_TOKEN_ID: u32 = 1; // <pad>
pub const XLMR_EOS_TOKEN_ID: u32 = 2; // </s>
pub const XLMR_UNK_TOKEN_ID: u32 = 3; // <unk>

pub const Q8_0_BLOCK_ELEMS: usize = 32;
pub const Q8_0_BLOCK_BYTES: usize = 34; // 2B f16 scale + 32B int8 quants
const PREAD_TABLE_MAGIC: &[u8; 8] = b"CXEMB33\0";
const PREAD_HEADER_BYTES: usize = 32;
pub const MAX_PREAD_VOCAB_SIZE: usize = 2_000_000;
pub const MAX_PREAD_HIDDEN_SIZE: usize = 16_384;

/// Map SentencePiece raw vocab ID (`sentencepiece.bpe.model`: `0=<unk>, 1=<s>, 2=</s>, 3=","`)
/// to Fairseq / XLM-RoBERTa embedding indices (`0=<s>, 1=<pad>, 2=</s>, 3=<unk>, 4=","`).
#[inline]
pub const fn sp_to_xlmr_token_id(sp_id: u32) -> u32 {
    match sp_id {
        0 => 3,     // SP <unk> -> XLM-R <unk>
        1 => 0,     // SP <s>   -> XLM-R <s> (BOS)
        2 => 2,     // SP </s>  -> XLM-R </s> (EOS)
        n => n + 1, // Fairseq <pad>=1 offset shift (+1)
    }
}

/// Canonical quantization profile tag aligned with `MODEL_ID_{CANDLE_F16,ORT_QINT8,TRACT_QINT8}` (`ADR-0006`).
#[inline]
pub const fn active_quant_profile_id() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        MODEL_ID_CANDLE_F16
    }
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        MODEL_ID_ORT_QINT8
    }
    #[cfg(all(target_os = "linux", target_env = "musl"))]
    {
        MODEL_ID_TRACT_QINT8
    }
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "linux", target_env = "gnu"),
        all(target_os = "linux", target_env = "musl")
    )))]
    {
        "multilingual-e5-small-v1-unsupported"
    }
}

/// Asymmetric E5 query prefix (§3.3).
pub fn format_e5_query(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.starts_with("query: ") {
        trimmed.to_string()
    } else {
        format!("query: {trimmed}")
    }
}

/// Asymmetric E5 passage prefix (§3.3).
pub fn format_e5_passage(title: &str, body: &str) -> String {
    if title.trim().is_empty() {
        format!("passage: {}", body.trim())
    } else {
        format!("passage: {}\n{}", title.trim(), body.trim())
    }
}

/// IEEE-754 binary32 -> binary16 (`f16`) round-to-nearest-even conversion.
#[inline]
pub fn f32_to_f16_bits(val: f32) -> u16 {
    let bits = val.to_bits();
    let sign = ((bits >> 16) & 0x8000) as u16;
    let exp = ((bits >> 23) & 0xff) as i32;
    let mant = bits & 0x007f_ffff;

    if exp == 255 {
        return if mant != 0 {
            sign | 0x7e00 // quiet NaN
        } else {
            sign | 0x7c00 // Inf
        };
    }

    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7c00;
    }
    if unbiased < -25 {
        return sign;
    }
    if unbiased < -14 {
        let full_mant = mant | 0x0080_0000;
        let shift = (-14 - unbiased + 13) as u32;
        let round_bit = 1u32 << (shift - 1);
        let sticky_mask = round_bit - 1;
        let mut h_mant = full_mant >> shift;
        if (full_mant & round_bit) != 0 && ((full_mant & sticky_mask) != 0 || (h_mant & 1) != 0) {
            h_mant += 1;
        }
        return sign | (h_mant as u16);
    }

    let h_exp = ((unbiased + 15) as u16) << 10;
    let round_bit = 0x1000u32;
    let sticky_mask = 0x0fffu32;
    let mut h_mant = mant >> 13;
    if (mant & round_bit) != 0 && ((mant & sticky_mask) != 0 || (h_mant & 1) != 0) {
        h_mant += 1;
        if h_mant == 0x0400 {
            let next_exp = unbiased + 16;
            if next_exp > 30 {
                return sign | 0x7c00;
            }
            return sign | ((next_exp as u16) << 10);
        }
    }
    sign | h_exp | (h_mant as u16)
}

/// IEEE-754 binary16 (`f16`) -> binary32 (`f32`) exact conversion.
#[inline]
pub fn f16_bits_to_f32(h: u16) -> f32 {
    let sign = ((h as u32) & 0x8000) << 16;
    let exp = ((h >> 10) & 0x1f) as u32;
    let mant = (h & 0x03ff) as u32;

    if exp == 0 {
        if mant == 0 {
            return f32::from_bits(sign);
        }
        let mut m = mant;
        let mut e = 113u32;
        while (m & 0x0400) == 0 {
            m <<= 1;
            e -= 1;
        }
        m &= 0x03ff;
        return f32::from_bits(sign | (e << 23) | (m << 13));
    }
    if exp == 31 {
        return f32::from_bits(sign | 0x7f80_0000 | (mant << 13));
    }
    f32::from_bits(sign | ((exp + 112) << 23) | (mant << 13))
}

/// Encode a slice of `f32` (length divisible by `32`) into `Q8_0` blocks (`34` bytes per `32` dims).
pub fn quantize_row_q8_0(src: &[f32], dst_bytes: &mut [u8]) {
    assert_eq!(src.len() % Q8_0_BLOCK_ELEMS, 0);
    let blocks = src.len() / Q8_0_BLOCK_ELEMS;
    assert_eq!(dst_bytes.len(), blocks * Q8_0_BLOCK_BYTES);

    for b in 0..blocks {
        let chunk = &src[b * Q8_0_BLOCK_ELEMS..(b + 1) * Q8_0_BLOCK_ELEMS];
        let out = &mut dst_bytes[b * Q8_0_BLOCK_BYTES..(b + 1) * Q8_0_BLOCK_BYTES];
        let max_abs = chunk.iter().fold(0.0f32, |acc, &v| acc.max(v.abs()));
        let raw_scale = if max_abs == 0.0 { 0.0 } else { max_abs / 127.0 };
        let scale_f16 = f32_to_f16_bits(raw_scale);
        let eff_scale = f16_bits_to_f32(scale_f16);
        out[0..2].copy_from_slice(&scale_f16.to_le_bytes());

        if eff_scale == 0.0 {
            out[2..34].fill(0);
        } else {
            let inv = 1.0 / eff_scale;
            for (i, &v) in chunk.iter().enumerate() {
                let q = (v * inv).round().clamp(-127.0, 127.0) as i8;
                out[2 + i] = q as u8;
            }
        }
    }
}

/// Decode `Q8_0` blocks back into `f32`.
pub fn dequantize_row_q8_0(src_bytes: &[u8], dst: &mut [f32]) {
    assert_eq!(dst.len() % Q8_0_BLOCK_ELEMS, 0);
    let blocks = dst.len() / Q8_0_BLOCK_ELEMS;
    assert_eq!(src_bytes.len(), blocks * Q8_0_BLOCK_BYTES);

    for b in 0..blocks {
        let inp = &src_bytes[b * Q8_0_BLOCK_BYTES..(b + 1) * Q8_0_BLOCK_BYTES];
        let out = &mut dst[b * Q8_0_BLOCK_ELEMS..(b + 1) * Q8_0_BLOCK_ELEMS];
        let scale = f16_bits_to_f32(u16::from_le_bytes([inp[0], inp[1]]));
        for i in 0..Q8_0_BLOCK_ELEMS {
            out[i] = (inp[2 + i] as i8 as f32) * scale;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum QuantFormat {
    F32 = 0,
    F16 = 1,
    Q8_0 = 2,
}

impl QuantFormat {
    pub const fn row_stride_bytes(self, hidden_size: usize) -> usize {
        match self {
            Self::F32 => hidden_size * 4,
            Self::F16 => hidden_size * 2,
            Self::Q8_0 => (hidden_size / Q8_0_BLOCK_ELEMS) * Q8_0_BLOCK_BYTES,
        }
    }

    /// Checked row byte stride rejecting zero dimensions, unaligned `Q8_0`, and overflow (`#18`).
    pub fn checked_row_stride_bytes(self, hidden_size: usize) -> Option<usize> {
        if hidden_size == 0 {
            return None;
        }
        match self {
            Self::F32 => hidden_size.checked_mul(4),
            Self::F16 => hidden_size.checked_mul(2),
            Self::Q8_0 => {
                if !hidden_size.is_multiple_of(Q8_0_BLOCK_ELEMS) {
                    return None;
                }
                (hidden_size / Q8_0_BLOCK_ELEMS).checked_mul(Q8_0_BLOCK_BYTES)
            }
        }
    }

    fn from_u8(tag: u8) -> io::Result<Self> {
        match tag {
            0 => Ok(Self::F32),
            1 => Ok(Self::F16),
            2 => Ok(Self::Q8_0),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown QuantFormat tag: {other}"),
            )),
        }
    }
}

fn read_exact_at_offset(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short pread on embedding table",
                ));
            }
            Ok(n) => {
                buf = &mut buf[n..];
                offset += n as u64;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Zero-page-bloat `pread` (`FileExt::read_at`) word embedding lookup table (§2.4).
pub struct PreadEmbeddingTable {
    file: File,
    quant_format: QuantFormat,
    vocab_size: usize,
    hidden_size: usize,
    row_bytes: usize,
}

impl PreadEmbeddingTable {
    /// Atomically serialize a `[vocab_size, hidden_size]` `f32` embedding matrix to disk
    /// in `F32`, `F16`, or `Q8_0` format (`tmp` -> `sync_all` -> `rename`).
    pub fn write_atomic(
        path: &Path,
        quant_format: QuantFormat,
        vocab_size: usize,
        hidden_size: usize,
        weights_f32: &[f32],
    ) -> io::Result<()> {
        if hidden_size == 0
            || hidden_size > MAX_PREAD_HIDDEN_SIZE
            || vocab_size == 0
            || vocab_size > MAX_PREAD_VOCAB_SIZE
            || (quant_format == QuantFormat::Q8_0 && !hidden_size.is_multiple_of(Q8_0_BLOCK_ELEMS))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid vocab_size/hidden_size or Q8_0 alignment",
            ));
        }
        let expected_elems = vocab_size.checked_mul(hidden_size).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "vocab_size * hidden_size overflow")
        })?;
        if weights_f32.len() != expected_elems {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "weights_f32 length mismatch for vocab_size * hidden_size",
            ));
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }

        let tmp_path = path.with_extension("emb.tmp");
        {
            let raw_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)?;
            let mut writer = BufWriter::new(raw_file);

            let mut header = [0u8; PREAD_HEADER_BYTES];
            header[0..8].copy_from_slice(PREAD_TABLE_MAGIC);
            header[8] = quant_format as u8;
            header[12..16].copy_from_slice(&(vocab_size as u32).to_le_bytes());
            header[16..20].copy_from_slice(&(hidden_size as u32).to_le_bytes());
            writer.write_all(&header)?;

            let row_bytes = quant_format.row_stride_bytes(hidden_size);
            let mut row_buf = vec![0u8; row_bytes];
            for row_idx in 0..vocab_size {
                let row = &weights_f32[row_idx * hidden_size..(row_idx + 1) * hidden_size];
                match quant_format {
                    QuantFormat::F32 => {
                        for (i, &v) in row.iter().enumerate() {
                            row_buf[i * 4..(i + 1) * 4].copy_from_slice(&v.to_le_bytes());
                        }
                    }
                    QuantFormat::F16 => {
                        for (i, &v) in row.iter().enumerate() {
                            let h = f32_to_f16_bits(v);
                            row_buf[i * 2..(i + 1) * 2].copy_from_slice(&h.to_le_bytes());
                        }
                    }
                    QuantFormat::Q8_0 => {
                        quantize_row_q8_0(row, &mut row_buf);
                    }
                }
                writer.write_all(&row_buf)?;
            }
            let inner = writer.into_inner().map_err(io::IntoInnerError::into_error)?;
            inner.sync_all()?;
        }
        fs::rename(&tmp_path, path)?;
        if let Some(parent) = path.parent()
            && let Ok(dir_file) = File::open(parent)
        {
            let _ = dir_file.sync_all();
        }
        Ok(())
    }

    /// Open and validate a quantized `pread` embedding table from disk (`O_NOFOLLOW`, checked
    /// arithmetic, `Q8_0` 32-dim alignment, and header bounds `#18`).
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = open_regular_file_nofollow(path)?;
        Self::open_from_file(file)
    }

    /// Open and validate a quantized `pread` embedding table from disk after streaming FIPS 180-4
    /// `SHA-256` verification over the SAME open file descriptor (`O_NOFOLLOW`, zero TOCTOU, `H14`).
    pub fn open_verified_sha256(path: &Path, expected_sha256: &str) -> anyhow::Result<Self> {
        let file = open_regular_file_nofollow(path)
            .map_err(|e| anyhow::anyhow!("failed opening `{}`: {e}", path.display()))?;
        let label = path.display().to_string();
        verify_open_file_sha256_pread(&file, expected_sha256, &label)
            .map_err(anyhow::Error::msg)?;
        Self::open_from_file(file)
            .map_err(|e| anyhow::anyhow!("invalid PreadEmbeddingTable `{}`: {e}", path.display()))
    }

    fn open_from_file(file: File) -> io::Result<Self> {
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "embedding table must be a regular file",
            ));
        }
        if meta.len() < PREAD_HEADER_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "embedding table smaller than header",
            ));
        }

        let mut header = [0u8; PREAD_HEADER_BYTES];
        read_exact_at_offset(&file, &mut header, 0)?;
        if &header[0..8] != PREAD_TABLE_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid PreadEmbeddingTable magic",
            ));
        }
        let quant_format = QuantFormat::from_u8(header[8])?;
        let vocab_size_u32 = u32::from_le_bytes(header[12..16].try_into().unwrap());
        let hidden_size_u32 = u32::from_le_bytes(header[16..20].try_into().unwrap());
        let vocab_size = usize::try_from(vocab_size_u32).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "embedding table vocab_size overflow")
        })?;
        let hidden_size = usize::try_from(hidden_size_u32).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "embedding table hidden_size overflow")
        })?;
        if vocab_size == 0 || vocab_size > MAX_PREAD_VOCAB_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("embedding table vocab_size {vocab_size} out of bounds"),
            ));
        }
        if hidden_size == 0 || hidden_size > MAX_PREAD_HIDDEN_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("embedding table hidden_size {hidden_size} out of bounds"),
            ));
        }
        let row_bytes = quant_format
            .checked_row_stride_bytes(hidden_size)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid embedding hidden_size alignment or row stride overflow",
                )
            })?;
        let data_bytes = (vocab_size as u64)
            .checked_mul(row_bytes as u64)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "embedding table size overflow")
            })?;
        let expected_len = (PREAD_HEADER_BYTES as u64)
            .checked_add(data_bytes)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "embedding table length overflow")
            })?;
        if meta.len() != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "embedding table file size mismatch: got {}, expected {}",
                    meta.len(),
                    expected_len
                ),
            ));
        }

        Ok(Self {
            file,
            quant_format,
            vocab_size,
            hidden_size,
            row_bytes,
        })
    }

    pub const fn quant_format(&self) -> QuantFormat {
        self.quant_format
    }

    pub const fn vocab_size(&self) -> usize {
        self.vocab_size
    }

    pub const fn hidden_size(&self) -> usize {
        self.hidden_size
    }

    /// Read a single XLM-RoBERTa token embedding row directly via `FileExt::read_at` (`pread`).
    pub fn read_row(&self, xlmr_token_id: u32, out: &mut [f32]) -> io::Result<()> {
        if out.len() != self.hidden_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "output slice length must equal hidden_size",
            ));
        }
        let idx = xlmr_token_id as usize;
        if idx >= self.vocab_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("token_id {idx} out of bounds for vocab_size {}", self.vocab_size),
            ));
        }
        let offset = (idx as u64)
            .checked_mul(self.row_bytes as u64)
            .and_then(|bytes| (PREAD_HEADER_BYTES as u64).checked_add(bytes))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "embedding row offset overflow")
            })?;
        let mut raw = vec![0u8; self.row_bytes];
        read_exact_at_offset(&self.file, &mut raw, offset)?;

        match self.quant_format {
            QuantFormat::F32 => {
                for i in 0..self.hidden_size {
                    out[i] = f32::from_le_bytes(raw[i * 4..(i + 1) * 4].try_into().unwrap());
                }
            }
            QuantFormat::F16 => {
                for i in 0..self.hidden_size {
                    let h = u16::from_le_bytes(raw[i * 2..(i + 1) * 2].try_into().unwrap());
                    out[i] = f16_bits_to_f32(h);
                }
            }
            QuantFormat::Q8_0 => {
                dequantize_row_q8_0(&raw, out);
            }
        }
        Ok(())
    }

    /// Lookup an entire sequence of XLM-R token IDs (`[seq_len, hidden_size]`), zeroing `<pad>` rows.
    pub fn read_sequence(&self, xlmr_token_ids: &[u32]) -> io::Result<Vec<f32>> {
        let total_elems = xlmr_token_ids
            .len()
            .checked_mul(self.hidden_size)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "embedding sequence size overflow")
            })?;
        let mut out = vec![0.0f32; total_elems];
        for (pos, &tok_id) in xlmr_token_ids.iter().enumerate() {
            let slice = &mut out[pos * self.hidden_size..(pos + 1) * self.hidden_size];
            if tok_id == XLMR_PAD_TOKEN_ID {
                slice.fill(0.0);
            } else {
                self.read_row(tok_id, slice)?;
            }
        }
        Ok(out)
    }
}

/// Attention-masked mean pooling over `[seq_len, hidden_size]` hidden states (§2.4).
pub fn attention_masked_mean_pool(
    hidden_states: &[f32],
    attention_mask: &[u8],
    hidden_size: usize,
) -> Vec<f32> {
    assert_eq!(hidden_states.len(), attention_mask.len() * hidden_size);
    let mut pooled = vec![0.0f32; hidden_size];
    let mut active_tokens: usize = 0;

    for (pos, &mask) in attention_mask.iter().enumerate() {
        if mask == 0 {
            continue;
        }
        active_tokens += 1;
        let row = &hidden_states[pos * hidden_size..(pos + 1) * hidden_size];
        for (d, &val) in row.iter().enumerate() {
            pooled[d] += val;
        }
    }

    if active_tokens > 0 {
        let inv = 1.0 / (active_tokens as f32);
        for v in &mut pooled {
            *v *= inv;
        }
    }
    pooled
}

/// In-place L2 normalization (`||v||_2 = 1.0`, safe against zero vectors).
#[inline]
pub fn l2_normalize_in_place(vec: &mut [f32]) {
    let norm_sq: f32 = vec.iter().map(|&x| x * x).sum();
    if norm_sq > 1e-24 {
        let inv_norm = 1.0 / norm_sq.sqrt();
        for x in vec.iter_mut() {
            *x *= inv_norm;
        }
    }
}

/// Dot-product / cosine similarity between L2-normalized (or arbitrary) vectors.
#[inline]
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    debug_assert_eq!(a.len(), b.len());
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for (&x, &y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = (na * nb).sqrt();
    if denom <= 1e-24 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedXlmrBatch {
    pub input_ids: Vec<u32>,
    pub attention_mask: Vec<u8>,
}

/// Encoded XLM-RoBERTa sequence (`input_ids` + `u32` `attention_mask`, capped at `<= 512` tokens)
/// consumed directly by `candle-core`, `ort`, and `tract-onnx` neural backends (`ADR-0006` §1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedSequence {
    pub input_ids: Vec<u32>,
    pub attention_mask: Vec<u32>,
}

#[derive(Clone)]
enum SpTokenizerVocab {
    Greedy {
        sp_piece_to_id: HashMap<String, u32>,
        max_piece_chars: usize,
    },
    Viterbi(Box<ViterbiUnigramVocab>),
}

impl std::fmt::Debug for SpTokenizerVocab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Greedy {
                sp_piece_to_id,
                max_piece_chars,
            } => f
                .debug_struct("Greedy")
                .field("pieces", &sp_piece_to_id.len())
                .field("max_piece_chars", max_piece_chars)
                .finish(),
            Self::Viterbi(v) => f.debug_tuple("Viterbi").field(v).finish(),
        }
    }
}

/// Pure-Rust SentencePiece Unigram (`ModelProto` Viterbi) / greedy piece encoder paired with
/// Fairseq `+1` XLM-R framing (`BOS=0`, `PAD=1`, `EOS=2`, `UNK=3`, `MASK=250001`, `max_length=512`).
#[derive(Debug, Clone)]
pub struct SpFairseqTokenizer {
    vocab: SpTokenizerVocab,
    total_sp_pieces: usize,
}

/// Reference HuggingFace `tokenizer.json` XLM-RoBERTa vocabulary (`0=<s>, 1=<pad>, 2=</s>, 3=<unk>, >=4=piece`).
#[cfg(any(test, feature = "test-support"))]
pub struct HfXlmrReferenceTokenizer {
    xlmr_piece_to_id: HashMap<String, u32>,
    max_piece_chars: usize,
}

fn preprocess_sentencepiece_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut prev_ws = true;
    for ch in text.chars() {
        if ch.is_whitespace() {
            prev_ws = true;
        } else {
            if prev_ws {
                out.push('\u{2581}'); // SentencePiece metaspace `▁`
                prev_ws = false;
            }
            out.push(ch);
        }
    }
    out
}

fn greedy_segment_pieces(
    normalized: &str,
    vocab: &HashMap<String, u32>,
    unk_id: u32,
    max_piece_chars: usize,
) -> Vec<u32> {
    let chars: Vec<char> = normalized.chars().collect();
    let mut ids = Vec::with_capacity(chars.len() / 2 + 2);
    let mut pos = 0usize;
    while pos < chars.len() {
        let end_cap = (pos + max_piece_chars).min(chars.len());
        let mut matched: Option<(usize, u32)> = None;
        for end in (pos + 1..=end_cap).rev() {
            let sub: String = chars[pos..end].iter().collect();
            if let Some(&id) = vocab.get(&sub) {
                matched = Some((end, id));
                break;
            }
        }
        match matched {
            Some((next_pos, id)) => {
                ids.push(id);
                pos = next_pos;
            }
            None => {
                ids.push(unk_id);
                pos += 1;
            }
        }
    }
    ids
}

impl SpFairseqTokenizer {
    /// Construct from ordered SentencePiece pieces starting at `sp_id = 3`
    /// (`0 = <unk>, 1 = <s>, 2 = </s>` are fixed per `sentencepiece.bpe.model`).
    pub fn from_sp_pieces(pieces_from_id_3: &[&str]) -> Self {
        let mut sp_piece_to_id = HashMap::with_capacity(pieces_from_id_3.len() + 3);
        let mut max_piece_chars = 1usize;
        for (offset, &piece) in pieces_from_id_3.iter().enumerate() {
            let sp_id = (offset + 3) as u32;
            max_piece_chars = max_piece_chars.max(piece.chars().count());
            sp_piece_to_id.insert(piece.to_string(), sp_id);
        }
        Self {
            vocab: SpTokenizerVocab::Greedy {
                sp_piece_to_id,
                max_piece_chars,
            },
            total_sp_pieces: pieces_from_id_3.len() + 3,
        }
    }

    /// Parse a binary SentencePiece `ModelProto` (`sentencepiece.bpe.model`) wire buffer into a
    /// Viterbi Unigram Fairseq `+1` XLM-R tokenizer (`ADR-0006` §1).
    pub fn from_sentencepiece_model_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let entries = decode_sentencepiece_model_proto(bytes)?;
        let total_sp_pieces = entries.len();
        let viterbi = ViterbiUnigramVocab::from_entries(entries);
        Ok(Self {
            vocab: SpTokenizerVocab::Viterbi(Box::new(viterbi)),
            total_sp_pieces,
        })
    }

    /// Load a SentencePiece `ModelProto` file strictly via `O_NOFOLLOW | O_NONBLOCK` (`<= 16 MiB`),
    /// enforcing single-pass zero-TOCTOU FIPS 180-4 `SHA-256` verification when `expected_sha256`
    /// is provided (`ADR-0006` §1, `H14`).
    pub fn from_sentencepiece_model_file_nofollow(
        path: &Path,
        expected_sha256: Option<&str>,
    ) -> anyhow::Result<Self> {
        let bytes = match expected_sha256 {
            Some(expected) => {
                read_file_verified_sha256_nofollow(path, expected, MAX_SENTENCEPIECE_MODEL_BYTES)
                    .map_err(anyhow::Error::msg)?
            }
            None => read_bounded_file_nofollow(path, MAX_SENTENCEPIECE_MODEL_BYTES)
                .map_err(|e| anyhow::anyhow!("failed reading `{}`: {e}", path.display()))?,
        };
        Self::from_sentencepiece_model_bytes(&bytes)
    }

    pub fn vocab_size_xlmr(&self) -> usize {
        self.total_sp_pieces + 1
    }

    fn segment_normalized_sp_ids(&self, normalized: &str) -> Vec<u32> {
        match &self.vocab {
            SpTokenizerVocab::Greedy {
                sp_piece_to_id,
                max_piece_chars,
            } => greedy_segment_pieces(normalized, sp_piece_to_id, 0, *max_piece_chars),
            SpTokenizerVocab::Viterbi(viterbi) => viterbi.segment(normalized),
        }
    }

    /// Encode text via SentencePiece piece IDs -> `sp_to_xlmr_token_id`, adding `<s>=0`, `</s>=2`,
    /// truncating to `max_length` (default `512`), and optionally padding with `<pad>=1`.
    pub fn encode(&self, text: &str, max_length: usize, pad_to: Option<usize>) -> EncodedXlmrBatch {
        let cap = max_length.clamp(2, E5_MAX_LENGTH);
        let normalized = preprocess_sentencepiece_text(text);
        let raw_sp_ids = self.segment_normalized_sp_ids(&normalized);

        let max_body = cap - 2;
        let mut input_ids = Vec::with_capacity(cap);
        // BOS: SP `<s>` = 1 -> sp_to_xlmr_token_id(1) == 0
        input_ids.push(sp_to_xlmr_token_id(1));
        for &sp_id in raw_sp_ids.iter().take(max_body) {
            input_ids.push(sp_to_xlmr_token_id(sp_id));
        }
        // EOS: SP `</s>` = 2 -> sp_to_xlmr_token_id(2) == 2
        input_ids.push(sp_to_xlmr_token_id(2));

        let active_len = input_ids.len();
        let mut attention_mask = vec![1u8; active_len];

        if let Some(target_len) = pad_to {
            let bounded_pad = target_len.min(E5_MAX_LENGTH);
            while input_ids.len() < bounded_pad {
                input_ids.push(XLMR_PAD_TOKEN_ID);
                attention_mask.push(0u8);
            }
        }

        EncodedXlmrBatch {
            input_ids,
            attention_mask,
        }
    }

    /// Encode raw text into `EncodedSequence` (`Vec<u32>` `input_ids` and `attention_mask`)
    /// capped strictly at `<= E5_MAX_LENGTH` (`512`) tokens.
    pub fn encode_sequence(
        &self,
        text: &str,
        max_len: usize,
        pad_to: Option<usize>,
    ) -> EncodedSequence {
        let batch = self.encode(text, max_len, pad_to);
        EncodedSequence {
            input_ids: batch.input_ids,
            attention_mask: batch.attention_mask.into_iter().map(u32::from).collect(),
        }
    }

    /// Encode an E5 query (`"query: "` prefix applied idempotently), capped at `<= 512` tokens.
    pub fn encode_e5_query(&self, text: &str, max_len: usize) -> EncodedSequence {
        let formatted = format_e5_query(text);
        self.encode_sequence(&formatted, max_len, None)
    }

    /// Encode an E5 passage (`"passage: "` prefix applied idempotently), capped at `<= 512` tokens.
    pub fn encode_e5_passage(&self, text: &str, max_len: usize) -> EncodedSequence {
        let trimmed = text.trim();
        let formatted = if trimmed.starts_with("passage: ") {
            trimmed.to_string()
        } else {
            format!("passage: {trimmed}")
        };
        self.encode_sequence(&formatted, max_len, None)
    }

    /// Encode a titled E5 passage (`"passage: <title>\n<body>"`), capped at `<= 512` tokens.
    pub fn encode_e5_passage_with_title(
        &self,
        title: &str,
        body: &str,
        max_len: usize,
    ) -> EncodedSequence {
        let formatted = format_e5_passage(title, body);
        self.encode_sequence(&formatted, max_len, None)
    }
}

#[cfg(any(test, feature = "test-support"))]
impl HfXlmrReferenceTokenizer {
    /// Construct the exact HuggingFace `tokenizer.json` XLM-RoBERTa table corresponding to `pieces_from_id_3`
    /// (`0 = <s>, 1 = <pad>, 2 = </s>, 3 = <unk>, 4.. = pieces`).
    pub fn from_sp_pieces(pieces_from_id_3: &[&str]) -> Self {
        let mut xlmr_piece_to_id = HashMap::with_capacity(pieces_from_id_3.len() + 4);
        let mut max_piece_chars = 1usize;
        for (offset, &piece) in pieces_from_id_3.iter().enumerate() {
            let xlmr_id = (offset + 4) as u32;
            max_piece_chars = max_piece_chars.max(piece.chars().count());
            xlmr_piece_to_id.insert(piece.to_string(), xlmr_id);
        }
        Self {
            xlmr_piece_to_id,
            max_piece_chars,
        }
    }

    pub fn encode(&self, text: &str, max_length: usize, pad_to: Option<usize>) -> EncodedXlmrBatch {
        let cap = max_length.clamp(2, E5_MAX_LENGTH);
        let normalized = preprocess_sentencepiece_text(text);
        let body_ids = greedy_segment_pieces(
            &normalized,
            &self.xlmr_piece_to_id,
            XLMR_UNK_TOKEN_ID,
            self.max_piece_chars,
        );

        let max_body = cap - 2;
        let mut input_ids = Vec::with_capacity(cap);
        input_ids.push(XLMR_BOS_TOKEN_ID);
        input_ids.extend(body_ids.into_iter().take(max_body));
        input_ids.push(XLMR_EOS_TOKEN_ID);

        let active_len = input_ids.len();
        let mut attention_mask = vec![1u8; active_len];

        if let Some(target_len) = pad_to {
            let bounded_pad = target_len.min(E5_MAX_LENGTH);
            while input_ids.len() < bounded_pad {
                input_ids.push(XLMR_PAD_TOKEN_ID);
                attention_mask.push(0u8);
            }
        }

        EncodedXlmrBatch {
            input_ids,
            attention_mask,
        }
    }
}

/// Target execution backends verified by the `AC-01.1` cross-target cosine parity gate (`>= 0.992`).
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetQuantBackend {
    ReferenceF32,
    MacosAccelerateF16,
    LinuxGnuOrtInt8,
    LinuxMuslTractInt8,
}

/// Cross-target quantization parity engine executing `pread` embedding lookup + quantized
/// transformer projection + attention-masked mean pooling + L2 normalization.
#[cfg(any(test, feature = "test-support"))]
pub struct QuantParityEngine {
    tokenizer: SpFairseqTokenizer,
    table_f32: PreadEmbeddingTable,
    table_f16: PreadEmbeddingTable,
    table_q8: PreadEmbeddingTable,
    hidden_size: usize,
    proj_f32: Vec<f32>,
    /// Per-out-channel symmetric INT8 (`Linux GNU ORT` dynamic/static QLinearMatMul style).
    proj_ort_i8: Vec<i8>,
    proj_ort_scales: Vec<f32>,
    /// Unfused opset-14 block `Q8_0` (`Linux musl tract-onnx` style), quantized & dequantized via `Q8_0`.
    proj_tract_deq: Vec<f32>,
    proj_f16_deq: Vec<f32>,
    ln_gamma: Vec<f32>,
    ln_beta: Vec<f32>,
}

#[cfg(any(test, feature = "test-support"))]
fn splitmix64_unit_f32(state: &mut u64) -> f32 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let unit = ((z >> 40) as f32) / ((1u32 << 24) as f32);
    (unit * 2.0 - 1.0) * 0.12
}

#[cfg(any(test, feature = "test-support"))]
#[inline(always)]
fn dot_f32_slice(w: &[f32], x: &[f32]) -> f32 {
    debug_assert_eq!(w.len(), x.len());
    let len = w.len().min(x.len());
    let mut acc0 = 0.0f32;
    let mut acc1 = 0.0f32;
    let mut acc2 = 0.0f32;
    let mut acc3 = 0.0f32;
    let mut i = 0usize;
    while i + 8 <= len {
        acc0 += w[i] * x[i] + w[i + 4] * x[i + 4];
        acc1 += w[i + 1] * x[i + 1] + w[i + 5] * x[i + 5];
        acc2 += w[i + 2] * x[i + 2] + w[i + 6] * x[i + 6];
        acc3 += w[i + 3] * x[i + 3] + w[i + 7] * x[i + 7];
        i += 8;
    }
    let mut rem = 0.0f32;
    while i < len {
        rem += w[i] * x[i];
        i += 1;
    }
    (acc0 + acc1) + (acc2 + acc3) + rem
}

#[cfg(any(test, feature = "test-support"))]
#[inline(always)]
fn dot_i8_slice(w: &[i8], x: &[i8]) -> i32 {
    debug_assert_eq!(w.len(), x.len());
    let len = w.len().min(x.len());
    let mut acc0 = 0i32;
    let mut acc1 = 0i32;
    let mut acc2 = 0i32;
    let mut acc3 = 0i32;
    let mut i = 0usize;
    while i + 8 <= len {
        acc0 += (w[i] as i32) * (x[i] as i32) + (w[i + 4] as i32) * (x[i + 4] as i32);
        acc1 += (w[i + 1] as i32) * (x[i + 1] as i32) + (w[i + 5] as i32) * (x[i + 5] as i32);
        acc2 += (w[i + 2] as i32) * (x[i + 2] as i32) + (w[i + 6] as i32) * (x[i + 6] as i32);
        acc3 += (w[i + 3] as i32) * (x[i + 3] as i32) + (w[i + 7] as i32) * (x[i + 7] as i32);
        i += 8;
    }
    let mut rem = 0i32;
    while i < len {
        rem += (w[i] as i32) * (x[i] as i32);
        i += 1;
    }
    (acc0 + acc1) + (acc2 + acc3) + rem
}

#[cfg(any(test, feature = "test-support"))]
fn layer_norm_row(row: &mut [f32], gamma: &[f32], beta: &[f32]) {
    let n = row.len() as f32;
    let mean = row.iter().sum::<f32>() / n;
    let var = row.iter().map(|&x| (x - mean) * (x - mean)).sum::<f32>() / n;
    let inv_std = 1.0 / (var + 1e-5).sqrt();
    for i in 0..row.len() {
        row[i] = (row[i] - mean) * inv_std * gamma[i] + beta[i];
    }
}

#[cfg(any(test, feature = "test-support"))]
impl QuantParityEngine {
    /// Build deterministic `F32`, `F16` (`Accelerate`), `ORT INT8`, and `tract-onnx INT8`
    /// `pread` tables inside `dir` for `E5_HIDDEN_SIZE = 384` parity testing.
    pub fn build_in_dir(dir: &Path, tokenizer: SpFairseqTokenizer, seed: u64) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let vocab_size = tokenizer.vocab_size_xlmr();
        let hidden_size = E5_HIDDEN_SIZE;
        let mut rng = seed;

        let mut emb_f32 = vec![0.0f32; vocab_size * hidden_size];
        for tok in 0..vocab_size {
            if tok as u32 == XLMR_PAD_TOKEN_ID {
                continue;
            }
            for d in 0..hidden_size {
                emb_f32[tok * hidden_size + d] = splitmix64_unit_f32(&mut rng);
            }
        }

        let path_f32 = dir.join("word_embeddings.f32.bin");
        let path_f16 = dir.join("word_embeddings.f16.bin");
        let path_q8 = dir.join("word_embeddings.q8_0.bin");

        PreadEmbeddingTable::write_atomic(
            &path_f32,
            QuantFormat::F32,
            vocab_size,
            hidden_size,
            &emb_f32,
        )?;
        PreadEmbeddingTable::write_atomic(
            &path_f16,
            QuantFormat::F16,
            vocab_size,
            hidden_size,
            &emb_f32,
        )?;
        PreadEmbeddingTable::write_atomic(
            &path_q8,
            QuantFormat::Q8_0,
            vocab_size,
            hidden_size,
            &emb_f32,
        )?;

        let mut proj_f32 = vec![0.0f32; hidden_size * hidden_size];
        let scale = 1.0 / (hidden_size as f32).sqrt();
        for o in 0..hidden_size {
            for i in 0..hidden_size {
                let base = splitmix64_unit_f32(&mut rng) * scale * 4.0;
                proj_f32[o * hidden_size + i] = if o == i { 0.75 + base } else { base };
            }
        }

        let proj_f16_deq: Vec<f32> = proj_f32
            .iter()
            .map(|&v| f16_bits_to_f32(f32_to_f16_bits(v)))
            .collect();

        let mut proj_ort_i8 = vec![0i8; hidden_size * hidden_size];
        let mut proj_ort_scales = vec![0.0f32; hidden_size];
        for o in 0..hidden_size {
            let row = &proj_f32[o * hidden_size..(o + 1) * hidden_size];
            let max_abs = row.iter().fold(0.0f32, |m, &v| m.max(v.abs()));
            let sc = if max_abs == 0.0 { 1.0 } else { max_abs / 127.0 };
            proj_ort_scales[o] = sc;
            for i in 0..hidden_size {
                proj_ort_i8[o * hidden_size + i] =
                    (row[i] / sc).round().clamp(-127.0, 127.0) as i8;
            }
        }

        let row_q8_bytes = QuantFormat::Q8_0.row_stride_bytes(hidden_size);
        let mut proj_tract_q8_buf = vec![0u8; row_q8_bytes];
        let mut proj_tract_deq = vec![0.0f32; hidden_size * hidden_size];
        for o in 0..hidden_size {
            let src_row = &proj_f32[o * hidden_size..(o + 1) * hidden_size];
            quantize_row_q8_0(src_row, &mut proj_tract_q8_buf);
            let dst_row = &mut proj_tract_deq[o * hidden_size..(o + 1) * hidden_size];
            dequantize_row_q8_0(&proj_tract_q8_buf, dst_row);
        }

        let ln_gamma: Vec<f32> = (0..hidden_size)
            .map(|_| 1.0 + splitmix64_unit_f32(&mut rng) * 0.2)
            .collect();
        let ln_beta: Vec<f32> = (0..hidden_size)
            .map(|_| splitmix64_unit_f32(&mut rng) * 0.05)
            .collect();

        Ok(Self {
            tokenizer,
            table_f32: PreadEmbeddingTable::open(&path_f32)?,
            table_f16: PreadEmbeddingTable::open(&path_f16)?,
            table_q8: PreadEmbeddingTable::open(&path_q8)?,
            hidden_size,
            proj_f32,
            proj_ort_i8,
            proj_ort_scales,
            proj_tract_deq,
            proj_f16_deq,
            ln_gamma,
            ln_beta,
        })
    }

    /// Encode text on the specified target quantization backend using `pread` row reads.
    pub fn embed_sentence(
        &self,
        text: &str,
        backend: TargetQuantBackend,
        pad_to: Option<usize>,
    ) -> io::Result<Vec<f32>> {
        let batch = self.tokenizer.encode(text, E5_MAX_LENGTH, pad_to);
        let seq_len = batch.input_ids.len();
        let h = self.hidden_size;

        let mut hidden = match backend {
            TargetQuantBackend::ReferenceF32 => self.table_f32.read_sequence(&batch.input_ids)?,
            TargetQuantBackend::MacosAccelerateF16 => {
                self.table_f16.read_sequence(&batch.input_ids)?
            }
            TargetQuantBackend::LinuxGnuOrtInt8 | TargetQuantBackend::LinuxMuslTractInt8 => {
                self.table_q8.read_sequence(&batch.input_ids)?
            }
        };

        let mut transformed = vec![0.0f32; seq_len * h];
        let mut inp_f16 = [0.0f32; E5_HIDDEN_SIZE];
        let mut x_q = [0i8; E5_HIDDEN_SIZE];

        for pos in 0..seq_len {
            if batch.attention_mask[pos] == 0 {
                continue;
            }
            let inp = &mut hidden[pos * h..(pos + 1) * h];
            layer_norm_row(inp, &self.ln_gamma, &self.ln_beta);

            let out = &mut transformed[pos * h..(pos + 1) * h];
            match backend {
                TargetQuantBackend::ReferenceF32 => {
                    for (o, out_cell) in out.iter_mut().enumerate() {
                        let w = &self.proj_f32[o * h..(o + 1) * h];
                        let acc = dot_f32_slice(w, inp);
                        *out_cell = inp[o] + acc.tanh();
                    }
                }
                TargetQuantBackend::MacosAccelerateF16 => {
                    for (dst, &src) in inp_f16[..h].iter_mut().zip(inp.iter()) {
                        *dst = f16_bits_to_f32(f32_to_f16_bits(src));
                    }
                    let x16 = &inp_f16[..h];
                    for (o, out_cell) in out.iter_mut().enumerate() {
                        let w = &self.proj_f16_deq[o * h..(o + 1) * h];
                        let acc = dot_f32_slice(w, x16);
                        *out_cell = inp[o] + acc.tanh();
                    }
                }
                TargetQuantBackend::LinuxGnuOrtInt8 => {
                    let max_x = inp.iter().fold(0.0f32, |m, &v| m.max(v.abs()));
                    let x_scale = if max_x == 0.0 { 1.0 } else { max_x / 127.0 };
                    for (dst, &src) in x_q[..h].iter_mut().zip(inp.iter()) {
                        *dst = (src / x_scale).round().clamp(-127.0, 127.0) as i8;
                    }
                    let x_slice = &x_q[..h];
                    for (o, out_cell) in out.iter_mut().enumerate() {
                        let w = &self.proj_ort_i8[o * h..(o + 1) * h];
                        let acc_i32 = dot_i8_slice(w, x_slice);
                        let acc = (acc_i32 as f32) * self.proj_ort_scales[o] * x_scale;
                        *out_cell = inp[o] + acc.tanh();
                    }
                }
                TargetQuantBackend::LinuxMuslTractInt8 => {
                    for (o, out_cell) in out.iter_mut().enumerate() {
                        let w = &self.proj_tract_deq[o * h..(o + 1) * h];
                        let acc = dot_f32_slice(w, inp);
                        *out_cell = inp[o] + acc.tanh();
                    }
                }
            }
        }

        let mut pooled = attention_masked_mean_pool(&transformed, &batch.attention_mask, h);
        l2_normalize_in_place(&mut pooled);
        Ok(pooled)
    }
}

/// Pluggable text embedding trait (`384`-dim L2-normalized vectors) for `CortexEngine`.
pub trait Embedder: Send + Sync {
    fn dim(&self) -> usize {
        E5_HIDDEN_SIZE
    }
    /// Expected random-pair cosine anisotropy baseline (`0.72` for `multilingual-e5-small` §3.3).
    fn anisotropy_baseline(&self) -> f32 {
        0.72
    }
    fn model_id(&self) -> &str;
    /// Embed an arbitrary text string (defaults to `self.embed_passage("", text)`).
    fn embed(&self, text: &str) -> Vec<f32> {
        self.embed_passage("", text)
    }
    fn embed_query(&self, query: &str) -> Vec<f32>;
    fn embed_passage(&self, title: &str, body: &str) -> Vec<f32>;
    /// Fallible query embedding propagating backend/weight I/O errors (`H14`).
    fn try_embed_query(&self, query: &str) -> anyhow::Result<Vec<f32>> {
        Ok(self.embed_query(query))
    }
    /// Fallible passage embedding propagating backend/weight I/O errors (`H14`).
    fn try_embed_passage(&self, title: &str, body: &str) -> anyhow::Result<Vec<f32>> {
        Ok(self.embed_passage(title, body))
    }
}

/// Fast, deterministic, zero-external-weight `384`-dim multilingual subword + bilingual concept
/// embedder preserving `TR <-> EN` semantic alignment, `sp_to_xlmr_token_id` hashing, and L2 norm.
pub struct DeterministicEmbedder {
    model_id: String,
}

impl Default for DeterministicEmbedder {
    fn default() -> Self {
        Self {
            model_id: MODEL_ID_DETERMINISTIC.to_string(),
        }
    }
}

fn map_bilingual_concept_id(word: &str) -> Option<&'static str> {
    match word {
        "ödeme" | "odeme" | "payment" | "payments" | "billing" | "fatura" => {
            return Some("c:payment");
        }
        "timeout" | "timeouts" | "zaman" | "aşımı" | "asimi" | "deadline" => {
            return Some("c:timeout");
        }
        "önbellek" | "onbellek" | "cache" | "caches" | "caching" | "cached" | "ttl" => {
            return Some("c:cache");
        }
        "okuma" | "read" | "reads" | "reading" => return Some("c:read"),
        "yazma" | "write" | "writes" | "writing" => return Some("c:write"),
        "kalıcı" | "kalici" | "durable" | "persistent" | "persistence" => {
            return Some("c:durable");
        }
        "depolama" | "storage" | "store" | "stored" | "sakla" => return Some("c:storage"),
        "redis" => return Some("c:redis"),
        "memcached" => return Some("c:memcached"),
        "postgres" | "postgresql" => return Some("c:postgres"),
        "sqlite" | "sqlite3" | "wal" => return Some("c:sqlite"),
        "veritaban" | "veritabanı" | "veritabani" | "database" | "databases" | "db" => {
            return Some("c:database");
        }
        "kimlik" | "yetkilendirme" | "yetki" | "auth" | "authentication" | "authorization"
        | "iam" | "oidc" => return Some("c:auth"),
        "oturum" | "session" | "sessions" => return Some("c:session"),
        "anahtar" | "key" | "keys" | "idempotency" => return Some("c:key_idemp"),
        "sorgu" | "query" | "queries" | "sql" | "parametreli" | "parameter" | "parameterized"
        | "bound" => return Some("c:sql_query"),
        "yeniden" | "deneme" | "retry" | "retries" | "backoff" => return Some("c:retry"),
        "kuyruk" | "queue" | "queues" | "outbox" | "kafka" | "rabbitmq" => {
            return Some("c:queue");
        }
        "şifre" | "şifreleme" | "sifreleme" | "kripto" | "encryption" | "crypto" | "tls"
        | "mtls" => return Some("c:crypto"),
        "gizli" | "sır" | "secret" | "secrets" | "keychain" | "token" | "tokens" | "jeton"
        | "belirteç" => return Some("c:secret_token"),
        "kiracı" | "kiraci" | "tenant" | "tenants" | "bola" | "namespace" => {
            return Some("c:tenant");
        }
        "işlem" | "hareket" | "transaction" | "transactions" | "acid" | "atomik" | "atomic" => {
            return Some("c:tx");
        }
        "havuz" | "bağlantı" | "baglanti" | "pool" | "pools" | "connection" | "connections" => {
            return Some("c:pool");
        }
        "şema" | "sema" | "schema" | "schemas" | "ddl" | "göç" | "migrasyon" | "migration"
        | "migrations" => return Some("c:schema"),
        "dağıtık" | "dagitik" | "distributed" => return Some("c:distributed"),
        "kilit" | "kilitsiz" | "lock" | "locks" | "lockfree" | "rcu" | "mutex" => {
            return Some("c:lock");
        }
        "geri" | "rollback" | "reversibility" => return Some("c:rollback"),
        "günlük" | "log" | "logs" | "loglama" | "logging" | "audit" => return Some("c:logging"),
        "izleme" | "tracing" | "telemetry" | "opentelemetry" | "observability" | "metrik"
        | "metrics" | "prometheus" => return Some("c:observability"),
        "hız" | "limit" | "ratelimit" | "throttle" | "kota" | "quota" => {
            return Some("c:ratelimit");
        }
        "konteyner" | "docker" | "container" | "containers" | "kubernetes" | "k8s" | "alpine"
        | "musl" => return Some("c:container"),
        "bellek" | "ram" | "memory" | "rss" | "mmap" | "pread" => return Some("c:memory"),
        "dosya" | "dizin" | "file" | "files" | "path" | "paths" | "symlink" | "nofollow" => {
            return Some("c:fs");
        }
        "soket" | "socket" | "sockets" | "uds" | "ipc" | "launchd" | "systemd" => {
            return Some("c:ipc");
        }
        "imza" | "signature" | "signatures" | "hmac" | "blake3" | "sha256" => {
            return Some("c:signature");
        }
        "yasak" | "yasaktır" | "asla" | "forbidden" | "prohibited" | "never" => {
            return Some("c:deontic_forbid");
        }
        "zorunlu" | "zorunludur" | "şarttır" | "must" | "mandatory" | "required" | "require" => {
            return Some("c:deontic_must");
        }
        "iptal" | "vazgeçildi" | "kaldırıldı" | "deprecated" | "revoked" => {
            return Some("c:deprecated");
        }
        "doğrulama" | "dogrulama" | "validation" | "verify" | "verified" => {
            return Some("c:validation");
        }
        "hata" | "istisna" | "error" | "errors" | "exception" | "panic" => {
            return Some("c:error");
        }
        "izolasyon" | "yalıtım" | "isolation" | "sandbox" | "seatbelt" => {
            return Some("c:sandbox");
        }
        "bulut" | "cloud" | "egress" | "local" | "yerel" => return Some("c:egress"),
        "webhook" | "webhooks" | "endpoint" | "endpoints" | "http" | "https" | "grpc" | "rest"
        | "cors" => return Some("c:http_api"),
        "indeks" | "index" | "fts5" | "bm25" | "scip" | "sembol" | "symbol" | "symbols"
        | "vektör" | "vector" => return Some("c:index"),
        _ => {}
    }

    // Agglutinative Turkish prefix matching (handles consonant softening like `önbelleğinde`, `anahtarında`, etc.)
    const TR_CONCEPT_PREFIXES: &[(&str, &str)] = &[
        ("önbelle", "c:cache"),
        ("onbelle", "c:cache"),
        ("depolama", "c:storage"),
        ("saklan", "c:storage"),
        ("tutul", "c:storage"),
        ("okuma", "c:read"),
        ("yazma", "c:write"),
        ("kalıcı", "c:durable"),
        ("veritaban", "c:database"),
        ("oturum", "c:session"),
        ("belirte", "c:secret_token"),
        ("anahtar", "c:key_idemp"),
        ("sorgu", "c:sql_query"),
        ("kuyru", "c:queue"),
        ("kiracı", "c:tenant"),
        ("bağlantı", "c:pool"),
        ("şifrele", "c:crypto"),
        ("doğrula", "c:validation"),
        ("yasak", "c:deontic_forbid"),
        ("zorunlu", "c:deontic_must"),
        ("zaman", "c:timeout"),
        ("aşım", "c:timeout"),
        ("sembol", "c:index"),
        ("tablo", "c:schema"),
    ];
    for &(pref, concept) in TR_CONCEPT_PREFIXES {
        if word.starts_with(pref) {
            return Some(concept);
        }
    }
    None
}

impl DeterministicEmbedder {
    pub fn new(model_id: impl Into<String>) -> Self {
        Self {
            model_id: model_id.into(),
        }
    }

    fn embed_normalized_body(raw_body: &str) -> Vec<f32> {
        use crate::ugate::{EnProfile, LanguageProfile, TrProfile, infer_tr_or_en_iso};

        let mut vec = vec![0.0f32; E5_HIDDEN_SIZE];
        let is_tr = infer_tr_or_en_iso(raw_body) == "tr";
        let tr_prof = TrProfile;
        let en_prof = EnProfile;
        let lower = crate::ugate::normalize_tr_lower(raw_body);

        const STOPWORDS: &[&str] = &[
            "a", "an", "the", "in", "on", "at", "to", "for", "of", "with", "by", "from", "and",
            "or", "is", "are", "be", "use", "used", "using", "ve", "veya", "ile", "için", "bir",
            "bu", "her", "tüm", "olarak", "kullanılır", "kullanılmalıdır", "kullan",
        ];

        for raw_tok in lower.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '\'' && c != '’') {
            let trimmed = raw_tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '_');
            if trimmed.is_empty() || STOPWORDS.contains(&trimmed) {
                continue;
            }

            let stem = if is_tr {
                tr_prof.strip_tech_affixes(raw_tok)
            } else {
                en_prof.strip_tech_affixes(raw_tok)
            };

            let concept_opt =
                map_bilingual_concept_id(&stem).or_else(|| map_bilingual_concept_id(trimmed));

            let (stem_w, trigram_w) = if let Some(concept) = concept_opt {
                Self::accumulate_feature(&mut vec, concept.as_bytes(), 3.8);
                (0.75, 0.15)
            } else {
                (1.7, 0.40)
            };

            Self::accumulate_feature(&mut vec, stem.as_bytes(), stem_w);

            let chars: Vec<char> = stem.chars().collect();
            if chars.len() >= 3 {
                for win in chars.windows(3) {
                    let mut trigram = String::with_capacity(12);
                    for &c in win {
                        trigram.push(c);
                    }
                    Self::accumulate_feature(&mut vec, trigram.as_bytes(), trigram_w);
                }
            }
        }

        // Canonical unit features (`5 sn` == `5000 ms`, `2 MiB` == `2097152 B`) also align in vector space!
        for unit in crate::ugate::extract_canonical_unit_params(raw_body) {
            let feat = format!("unit:{}:{}", unit.base_unit, unit.base_value);
            Self::accumulate_feature(&mut vec, feat.as_bytes(), 2.0);
        }

        if vec.iter().all(|&v| v == 0.0) {
            vec[0] = 1.0;
        }
        l2_normalize_in_place(&mut vec);
        vec
    }

    fn accumulate_feature(vec: &mut [f32], feature: &[u8], weight: f32) {
        let hash = blake3::hash(feature);
        let bytes = hash.as_bytes();
        for slot in 0..4 {
            let base = slot * 8;
            let raw_sp_id = u32::from_le_bytes(bytes[base..base + 4].try_into().unwrap())
                % (E5_VOCAB_SIZE as u32 - 1);
            let xlmr_id = sp_to_xlmr_token_id(raw_sp_id);
            let dim = (xlmr_id as usize + slot * 97) % E5_HIDDEN_SIZE;
            let sign = if (bytes[base + 4] & 1) == 0 {
                1.0f32
            } else {
                -1.0f32
            };
            vec[dim] += sign * weight;
        }
    }
}

impl Embedder for DeterministicEmbedder {
    fn anisotropy_baseline(&self) -> f32 {
        0.0
    }

    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn embed_query(&self, query: &str) -> Vec<f32> {
        let formatted = format_e5_query(query);
        let body = formatted.strip_prefix("query: ").unwrap_or(&formatted);
        Self::embed_normalized_body(body)
    }

    fn embed_passage(&self, title: &str, body: &str) -> Vec<f32> {
        let formatted = format_e5_passage(title, body);
        let content = formatted.strip_prefix("passage: ").unwrap_or(&formatted);
        Self::embed_normalized_body(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pread_embedding_table_open_rejects_overflow_zero_and_misaligned_q8_headers() {
        let dir = std::env::temp_dir().join(format!("cx_tensor_bounds_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let write_header = |name: &str, qtag: u8, vocab: u32, hidden: u32, extra_len: usize| {
            let p = dir.join(name);
            let mut raw = vec![0u8; PREAD_HEADER_BYTES + extra_len];
            raw[0..8].copy_from_slice(PREAD_TABLE_MAGIC);
            raw[8] = qtag;
            raw[12..16].copy_from_slice(&vocab.to_le_bytes());
            raw[16..20].copy_from_slice(&hidden.to_le_bytes());
            fs::write(&p, &raw).expect("write crafted header");
            p
        };

        // 1. Wrapping multiplication overflow (`vocab * hidden * 4`) rejected cleanly.
        let p_ovf = write_header("ovf.bin", QuantFormat::F32 as u8, 0x4000_0001, 0x4000_0000, 0);
        assert!(PreadEmbeddingTable::open(&p_ovf).is_err());

        // 2. Zero dimensions rejected cleanly.
        let p_zero_h = write_header("zero_h.bin", QuantFormat::F16 as u8, 8, 0, 0);
        assert!(PreadEmbeddingTable::open(&p_zero_h).is_err());
        let p_zero_v = write_header("zero_v.bin", QuantFormat::F16 as u8, 0, 384, 0);
        assert!(PreadEmbeddingTable::open(&p_zero_v).is_err());

        // 3. `Q8_0` misaligned hidden_size (`16` -> previously truncated to `0` row_bytes; `33` -> panic on read!)
        let p_q8_16 = write_header("q8_16.bin", QuantFormat::Q8_0 as u8, 4, 16, 0);
        assert!(PreadEmbeddingTable::open(&p_q8_16).is_err());
        let p_q8_33 = write_header("q8_33.bin", QuantFormat::Q8_0 as u8, 2, 33, 2 * Q8_0_BLOCK_BYTES);
        assert!(PreadEmbeddingTable::open(&p_q8_33).is_err());

        // 4. Out-of-bounds `hidden_size` rejected before allocation.
        let p_big_h = write_header("big_h.bin", QuantFormat::F16 as u8, 1, (MAX_PREAD_HIDDEN_SIZE + 1) as u32, 0);
        assert!(PreadEmbeddingTable::open(&p_big_h).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h15_f32_to_f16_bits_mantissa_carry_boundaries_and_q8_0_roundtrip_zero_nan_inf() {
        // Explicit H15 mantissa-carry boundary values (`1.9995117`..`65504.0`), subnormals, and `-0.0`.
        let critical_cases: &[(f32, f32)] = &[
            (0.0, 0.0),
            (-0.0, -0.0),
            (1.9995117, 2.0),
            (-1.9995117, -2.0),
            (2.0, 2.0),
            (3.999, 4.0),
            (-3.999, -4.0),
            (7.999, 8.0),
            (15.999, 16.0),
            (31.999, 32.0),
            (63.999, 64.0),
            (1023.9, 1024.0),
            (32767.0, 32768.0),
            (65504.0, 65504.0),
            (-65504.0, -65504.0),
            (6.1035156e-5, 6.1035156e-5), // smallest positive normal f16 (2^-14)
            (5.9604645e-8, 5.9604645e-8), // smallest positive subnormal f16 (2^-24)
            (6.1005354e-5, 6.1035156e-5), // subnormal rounding up to smallest normal
        ];
        for &(input, expected) in critical_cases {
            let bits = f32_to_f16_bits(input);
            let out = f16_bits_to_f32(bits);
            assert!(
                out.is_finite(),
                "H15 finite input {input} produced non-finite f16 bits=0x{bits:04x} ({out})"
            );
            if input == 0.0 {
                assert_eq!(out.to_bits(), expected.to_bits(), "signed zero mismatch for {input:?}");
            } else {
                let rel_err = (out - expected).abs() / expected.abs().max(1e-12);
                assert!(
                    rel_err <= 1e-3,
                    "f32_to_f16_bits({input}) -> 0x{bits:04x} ({out}), expected {expected}"
                );
            }
        }

        // Exact overflow boundary: 65519.9 rounds down to 65504.0; 65520.0 overflows to +Inf.
        assert_eq!(f16_bits_to_f32(f32_to_f16_bits(65519.0)), 65504.0);
        assert!(f16_bits_to_f32(f32_to_f16_bits(65520.0)).is_infinite());
        assert!(f16_bits_to_f32(f32_to_f16_bits(-65520.0)).is_infinite());
        assert!(f16_bits_to_f32(f32_to_f16_bits(f32::NAN)).is_nan());

        // Exhaustive round-trip of ALL 63,488 finite IEEE-754 binary16 bit patterns + boundary nudges.
        for h in 0u16..=u16::MAX {
            let exp = (h >> 10) & 0x1f;
            if exp == 31 {
                continue;
            }
            let f = f16_bits_to_f32(h);
            assert!(f.is_finite());
            let reencoded = f32_to_f16_bits(f);
            assert_eq!(
                reencoded, h,
                "exact finite f16 bit pattern 0x{h:04x} ({f}) must round-trip losslessly"
            );
        }

        // Sweep mantissa-carry trigger points `(2^e - eps)` across every finite normal exponent `e in -13..=15`.
        for e in -13i32..=15i32 {
            let pow2 = (2.0f32).powi(e);
            let just_below = f32::from_bits(pow2.to_bits() - 1);
            for signed in [just_below, -just_below] {
                let bits = f32_to_f16_bits(signed);
                let out = f16_bits_to_f32(bits);
                assert!(
                    out.is_finite(),
                    "mantissa carry at 2^{e} ({signed}) overflowed to non-finite 0x{bits:04x}"
                );
                assert_eq!(out, if signed.is_sign_negative() { -pow2 } else { pow2 });
            }
        }

        // `Q8_0` quantize -> dequantize round-trips across scales hitting `raw_scale = max_abs / 127.0`
        // right on mantissa-carry boundaries (`1.9995117`, `3.999`, `15.999`, `511.9`, etc.).
        let test_scales: &[f32] = &[
            0.0,
            1e-6,
            1.9995117 * 127.0,
            2.0 * 127.0,
            3.999 * 127.0,
            15.999 * 127.0,
            255.9 * 127.0,
            512.0 * 127.0,
        ];
        for &amp in test_scales {
            let mut src = vec![0.0f32; E5_HIDDEN_SIZE];
            for (i, slot) in src.iter_mut().enumerate() {
                let phase = ((i as f32) * 0.37).sin();
                *slot = if i % 32 == 0 { amp } else { amp * phase };
            }
            let mut qbuf = vec![0u8; QuantFormat::Q8_0.row_stride_bytes(E5_HIDDEN_SIZE)];
            quantize_row_q8_0(&src, &mut qbuf);
            let mut decoded = vec![0.0f32; E5_HIDDEN_SIZE];
            dequantize_row_q8_0(&qbuf, &mut decoded);
            for (i, (&orig, &dec)) in src.iter().zip(decoded.iter()).enumerate() {
                assert!(
                    dec.is_finite(),
                    "Q8_0 round-trip produced NaN/Inf at amp={amp} idx={i} (orig={orig}, dec={dec})"
                );
                if amp > 1e-4 {
                    let tol = amp * 0.02 + 1e-3;
                    assert!(
                        (orig - dec).abs() <= tol,
                        "Q8_0 error too large at amp={amp} idx={i}: orig={orig}, dec={dec}"
                    );
                }
            }
        }
    }

    #[test]
    fn model_id_constants_are_distinct_and_deterministic_embedder_uses_canonical_id() {
        let ids = [
            MODEL_ID_CANDLE_F16,
            MODEL_ID_ORT_QINT8,
            MODEL_ID_TRACT_QINT8,
            MODEL_ID_PREAD_TABLE,
            MODEL_ID_DETERMINISTIC,
        ];
        let unique: std::collections::HashSet<&str> = ids.into_iter().collect();
        assert_eq!(unique.len(), 5, "all 5 backend model_id constants must be distinct");

        let det = DeterministicEmbedder::default();
        assert_eq!(det.model_id(), MODEL_ID_DETERMINISTIC);
        assert_eq!(det.model_id(), "deterministic-fnv1a-v1");
        assert_ne!(det.model_id(), MODEL_ID_PREAD_TABLE);
        assert_ne!(det.model_id(), MODEL_ID_CANDLE_F16);
        assert_eq!(det.embed("sql rules"), det.embed_passage("", "sql rules"));
    }

    #[test]
    fn sentencepiece_protobuf_viterbi_e5_prefixes_fairseq_offsets_and_sha256_file_loader() {
        use crate::sha256_verify::sha256_file_hex_nofollow;
        use crate::sp_proto::{
            SP_PIECE_TYPE_CONTROL, SP_PIECE_TYPE_NORMAL, SP_PIECE_TYPE_UNKNOWN,
            encode_sentencepiece_model_proto,
        };
        use std::os::unix::fs::symlink;

        let proto_bytes = encode_sentencepiece_model_proto(&[
            ("<unk>", 0.0, SP_PIECE_TYPE_UNKNOWN),            // sp=0 -> xlmr=3
            ("<s>", 0.0, SP_PIECE_TYPE_CONTROL),              // sp=1 -> xlmr=0
            ("</s>", 0.0, SP_PIECE_TYPE_CONTROL),             // sp=2 -> xlmr=2
            ("\u{2581}query:", -0.5, SP_PIECE_TYPE_NORMAL),   // sp=3 -> xlmr=4
            ("\u{2581}passage:", -0.5, SP_PIECE_TYPE_NORMAL), // sp=4 -> xlmr=5
            ("\u{2581}hello", -9.0, SP_PIECE_TYPE_NORMAL),    // sp=5 -> xlmr=6 (worse score)
            ("\u{2581}he", -1.2, SP_PIECE_TYPE_NORMAL),       // sp=6 -> xlmr=7
            ("llo", -1.3, SP_PIECE_TYPE_NORMAL),              // sp=7 -> xlmr=8
            ("\u{2581}sql", -1.0, SP_PIECE_TYPE_NORMAL),      // sp=8 -> xlmr=9
        ]);

        let tok = SpFairseqTokenizer::from_sentencepiece_model_bytes(&proto_bytes)
            .expect("load proto bytes");
        assert_eq!(tok.vocab_size_xlmr(), 10); // 9 SP pieces + 1 Fairseq <pad>

        let q = tok.encode_e5_query("hello sql", 512);
        // BOS(0), ▁query:(4), ▁he(7), llo(8), ▁sql(9), EOS(2)
        assert_eq!(q.input_ids, vec![XLMR_BOS_TOKEN_ID, 4, 7, 8, 9, XLMR_EOS_TOKEN_ID]);
        assert_eq!(q.attention_mask, vec![1, 1, 1, 1, 1, 1]);

        // Idempotent prefixing: already prefixed input is not double-prefixed
        let q_idemp = tok.encode_e5_query("query: hello sql", 512);
        assert_eq!(q_idemp, q);

        let p = tok.encode_e5_passage("hello sql", 512);
        assert_eq!(p.input_ids, vec![XLMR_BOS_TOKEN_ID, 5, 7, 8, 9, XLMR_EOS_TOKEN_ID]);
        assert_eq!(p.attention_mask, vec![1, 1, 1, 1, 1, 1]);
        assert_ne!(q.input_ids, p.input_ids, "E5 query vs passage prefixes must differ");

        // OOV characters collapse to Fairseq <unk>=3
        let unk_seq = tok.encode_e5_query("🚀🔥 sql", 512);
        assert_eq!(
            unk_seq.input_ids,
            vec![XLMR_BOS_TOKEN_ID, 4, XLMR_UNK_TOKEN_ID, 9, XLMR_EOS_TOKEN_ID]
        );

        // Hard 512-token cap even when caller passes max_len > 512
        let long_text = "sql ".repeat(700);
        let capped = tok.encode_e5_query(&long_text, 2048);
        assert_eq!(capped.input_ids.len(), E5_MAX_LENGTH);
        assert_eq!(capped.attention_mask.len(), E5_MAX_LENGTH);
        assert_eq!(capped.input_ids[0], XLMR_BOS_TOKEN_ID);
        assert_eq!(*capped.input_ids.last().unwrap(), XLMR_EOS_TOKEN_ID);

        // File loader with O_NOFOLLOW + SHA-256 verification
        let dir = std::env::temp_dir().join(format!("cx_sp_proto_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let model_path = dir.join("sentencepiece.bpe.model");
        fs::write(&model_path, &proto_bytes).expect("write model");
        let digest = sha256_file_hex_nofollow(&model_path).expect("sha256");

        let from_file =
            SpFairseqTokenizer::from_sentencepiece_model_file_nofollow(&model_path, Some(&digest))
                .expect("verified load");
        assert_eq!(from_file.encode_e5_query("hello sql", 512), q);

        // Tampered SHA-256 fails closed
        let mut wrong_digest = digest.clone();
        wrong_digest.replace_range(0..2, if digest.starts_with("00") { "ff" } else { "00" });
        assert!(
            SpFairseqTokenizer::from_sentencepiece_model_file_nofollow(
                &model_path,
                Some(&wrong_digest),
            )
            .is_err()
        );

        // Symlink fails closed
        let sym_path = dir.join("sym.model");
        symlink(&model_path, &sym_path).expect("symlink");
        assert!(SpFairseqTokenizer::from_sentencepiece_model_file_nofollow(&sym_path, None).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
