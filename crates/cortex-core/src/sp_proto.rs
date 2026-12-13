//! Pure-Rust SentencePiece `ModelProto` (`sentencepiece.bpe.model`) protobuf decoder and
//! Viterbi Unigram subword segmentation engine (`ADR-0006` §1).

#![forbid(unsafe_code)]

use anyhow::{Context, bail};
use std::collections::HashMap;

/// Hard upper bound (`16 MiB`) on `sentencepiece.bpe.model` reads (`ADR-0006` §1).
pub const MAX_SENTENCEPIECE_MODEL_BYTES: usize = 16 * 1024 * 1024;
const MAX_SENTENCEPIECE_VOCAB_ENTRIES: usize = 1_000_000;

/// SentencePiece `ModelProto.SentencePiece.Type` enum values (`sentencepiece_model.proto`).
pub const SP_PIECE_TYPE_NORMAL: u32 = 1;
pub const SP_PIECE_TYPE_UNKNOWN: u32 = 2;
pub const SP_PIECE_TYPE_CONTROL: u32 = 3;
pub const SP_PIECE_TYPE_USER_DEFINED: u32 = 4;
pub const SP_PIECE_TYPE_UNUSED: u32 = 5;
pub const SP_PIECE_TYPE_BYTE: u32 = 6;

/// Parsed entry from `ModelProto.pieces[]`.
#[derive(Debug, Clone, PartialEq)]
pub struct SpPieceEntry {
    pub piece: String,
    pub score: f32,
    pub piece_type: u32,
}

fn pb_read_varint(buf: &[u8], cursor: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    while *cursor < buf.len() && shift < 64 {
        let b = buf[*cursor];
        *cursor += 1;
        result |= u64::from(b & 0x7f) << shift;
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

fn pb_write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if v == 0 {
            break;
        }
    }
}

/// Encode `(piece, score, piece_type)` tuples into canonical SentencePiece `ModelProto` protobuf
/// wire bytes (`field 1` repeated `SentencePiece { 1: piece, 2: score (f32), 3: type (varint) }`).
pub fn encode_sentencepiece_model_proto(pieces: &[(&str, f32, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pieces.len() * 20);
    let mut entry = Vec::with_capacity(32);
    for &(piece, score, piece_type) in pieces {
        entry.clear();
        // field 1 (string piece): tag = (1 << 3) | 2 = 0x0a
        entry.push(0x0a);
        pb_write_varint(&mut entry, piece.len() as u64);
        entry.extend_from_slice(piece.as_bytes());
        // field 2 (float score): tag = (2 << 3) | 5 = 0x15
        entry.push(0x15);
        entry.extend_from_slice(&score.to_le_bytes());
        // field 3 (enum type): tag = (3 << 3) | 0 = 0x18
        if piece_type != SP_PIECE_TYPE_NORMAL {
            entry.push(0x18);
            pb_write_varint(&mut entry, u64::from(piece_type));
        }
        // outer field 1 (repeated SentencePiece pieces): tag = 0x0a
        out.push(0x0a);
        pb_write_varint(&mut out, entry.len() as u64);
        out.extend_from_slice(&entry);
    }
    out
}

/// Decode SentencePiece `ModelProto` binary wire bytes (`sentencepiece.bpe.model`) into ordered
/// `ModelProto.pieces[]` preserving exact raw SP IDs (`0=<unk>`, `1=<s>`, `2=</s>`, `>=3=pieces`).
pub fn decode_sentencepiece_model_proto(bytes: &[u8]) -> anyhow::Result<Vec<SpPieceEntry>> {
    if bytes.is_empty() {
        bail!("SentencePiece ModelProto buffer is empty");
    }
    let mut cursor = 0usize;
    let mut pieces = Vec::new();
    while cursor < bytes.len() {
        let tag = pb_read_varint(bytes, &mut cursor)
            .context("malformed SentencePiece ModelProto field tag")?;
        let field_num = (tag >> 3) as u32;
        let wire_type = (tag & 0x07) as u32;
        if field_num == 1 && wire_type == 2 {
            if pieces.len() >= MAX_SENTENCEPIECE_VOCAB_ENTRIES {
                bail!(
                    "SentencePiece ModelProto exceeds {} pieces safety cap",
                    MAX_SENTENCEPIECE_VOCAB_ENTRIES
                );
            }
            let len_raw = pb_read_varint(bytes, &mut cursor)
                .context("malformed SentencePiece entry length")?;
            let len = usize::try_from(len_raw).context("SentencePiece entry length overflow")?;
            let end = cursor
                .checked_add(len)
                .filter(|&e| e <= bytes.len())
                .context("truncated SentencePiece entry")?;
            let sub = &bytes[cursor..end];
            cursor = end;
            pieces.push(decode_single_piece(sub)?);
        } else {
            pb_skip_field(wire_type, bytes, &mut cursor)
                .context("malformed or unsupported SentencePiece ModelProto field")?;
        }
    }
    if pieces.len() < 4 {
        bail!(
            "SentencePiece ModelProto contains only {} piece(s); expected at least 4",
            pieces.len()
        );
    }
    Ok(pieces)
}

fn decode_single_piece(sub: &[u8]) -> anyhow::Result<SpPieceEntry> {
    let mut sc = 0usize;
    let mut piece_opt: Option<String> = None;
    let mut score = 0.0f32;
    let mut piece_type = SP_PIECE_TYPE_NORMAL;

    while sc < sub.len() {
        let stag = pb_read_varint(sub, &mut sc).context("malformed inner SentencePiece tag")?;
        let sf = (stag >> 3) as u32;
        let sw = (stag & 0x07) as u32;
        match (sf, sw) {
            (1, 2) => {
                let slen_raw =
                    pb_read_varint(sub, &mut sc).context("malformed SentencePiece string len")?;
                let slen =
                    usize::try_from(slen_raw).context("SentencePiece string len overflow")?;
                let send = sc
                    .checked_add(slen)
                    .filter(|&e| e <= sub.len())
                    .context("truncated SentencePiece piece string")?;
                let s = std::str::from_utf8(&sub[sc..send])
                    .context("invalid UTF-8 in SentencePiece piece")?;
                piece_opt = Some(s.to_string());
                sc = send;
            }
            (2, 5) => {
                let send = sc
                    .checked_add(4)
                    .filter(|&e| e <= sub.len())
                    .context("truncated SentencePiece f32 score")?;
                let raw = f32::from_le_bytes(sub[sc..send].try_into().unwrap());
                score = if raw.is_finite() { raw } else { -10.0 };
                sc = send;
            }
            (3, 0) => {
                let raw_ty =
                    pb_read_varint(sub, &mut sc).context("malformed SentencePiece type varint")?;
                piece_type = u32::try_from(raw_ty).unwrap_or(SP_PIECE_TYPE_NORMAL);
            }
            _ => {
                pb_skip_field(sw, sub, &mut sc)
                    .context("malformed inner SentencePiece wire type")?;
            }
        }
    }

    let piece = piece_opt.context("SentencePiece message missing required `piece` field")?;
    Ok(SpPieceEntry {
        piece,
        score,
        piece_type,
    })
}

fn parse_byte_piece_hex(piece: &str) -> Option<u8> {
    let inner = piece.strip_prefix("<0x")?.strip_suffix('>')?;
    if inner.len() != 2 {
        return None;
    }
    u8::from_str_radix(inner, 16).ok()
}

/// Zero-allocation-lookup Viterbi Unigram segmentation table built from `ModelProto.pieces[]`.
#[derive(Clone)]
pub(crate) struct ViterbiUnigramVocab {
    piece_to_info: HashMap<String, (u32, f32)>,
    first_char_max_len: HashMap<char, usize>,
    byte_pieces: Option<[u32; 256]>,
    unk_sp_id: u32,
    unk_score: f64,
    max_piece_chars: usize,
    metaspace_is_prefix_only: bool,
}

impl std::fmt::Debug for ViterbiUnigramVocab {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViterbiUnigramVocab")
            .field("active_pieces", &self.piece_to_info.len())
            .field("has_byte_fallback", &self.byte_pieces.is_some())
            .field("unk_sp_id", &self.unk_sp_id)
            .finish()
    }
}

impl ViterbiUnigramVocab {
    pub(crate) fn from_entries(entries: Vec<SpPieceEntry>) -> Self {
        let mut piece_to_info = HashMap::with_capacity(entries.len());
        let mut first_char_max_len: HashMap<char, usize> = HashMap::new();
        let mut byte_table = [0u32; 256];
        let mut byte_count = 0usize;
        let mut unk_sp_id = 0u32;
        let mut min_normal_score = 0.0f64;
        let mut saw_normal = false;
        let mut max_piece_chars = 1usize;
        let mut metaspace_is_prefix_only = true;

        for (idx, entry) in entries.into_iter().enumerate() {
            let sp_id = idx as u32;
            match entry.piece_type {
                SP_PIECE_TYPE_UNKNOWN => {
                    unk_sp_id = sp_id;
                }
                SP_PIECE_TYPE_CONTROL | SP_PIECE_TYPE_UNUSED => {}
                SP_PIECE_TYPE_BYTE => {
                    if let Some(b) = parse_byte_piece_hex(&entry.piece) {
                        byte_table[b as usize] = sp_id;
                        byte_count += 1;
                    }
                }
                SP_PIECE_TYPE_NORMAL | SP_PIECE_TYPE_USER_DEFINED => {
                    if sp_id < 3 {
                        // Reserve raw SP IDs 0=<unk>, 1=<s>, 2=</s> as special tokens.
                        continue;
                    }
                    if let Some(first_ch) = entry.piece.chars().next() {
                        let char_len = entry.piece.chars().count();
                        max_piece_chars = max_piece_chars.max(char_len);
                        if metaspace_is_prefix_only
                            && entry.piece.chars().skip(1).any(|c| c == '\u{2581}')
                        {
                            metaspace_is_prefix_only = false;
                        }
                        let slot = first_char_max_len.entry(first_ch).or_insert(0);
                        if char_len > *slot {
                            *slot = char_len;
                        }
                        if entry.piece_type == SP_PIECE_TYPE_NORMAL {
                            let s = f64::from(entry.score);
                            if !saw_normal || s < min_normal_score {
                                min_normal_score = s;
                                saw_normal = true;
                            }
                        }
                        let score = if entry.piece_type == SP_PIECE_TYPE_USER_DEFINED {
                            0.0f32
                        } else {
                            entry.score
                        };
                        piece_to_info.insert(entry.piece, (sp_id, score));
                    }
                }
                _ => {}
            }
        }

        let unk_score = (if saw_normal { min_normal_score } else { -10.0 }) - 10.0;
        let byte_pieces = if byte_count == 256 {
            Some(byte_table)
        } else {
            None
        };

        Self {
            piece_to_info,
            first_char_max_len,
            byte_pieces,
            unk_sp_id,
            unk_score,
            max_piece_chars,
            metaspace_is_prefix_only,
        }
    }

    /// Segment a Metaspace-normalized string into at most `max_tokens` raw SentencePiece IDs.
    ///
    /// When no vocabulary piece contains an interior metaspace (`\u{2581}` at char index `>= 1`),
    /// every `\u{2581}` is an exact Viterbi articulation boundary; streaming word chunks stops as
    /// soon as `max_tokens` IDs are produced with bit-exact parity against full-string DP while
    /// avoiding `O(N)` DP over huge trailing pasted logs.
    pub(crate) fn segment_bounded(&self, normalized: &str, max_tokens: usize) -> Vec<u32> {
        if max_tokens == 0 || normalized.is_empty() {
            return Vec::new();
        }
        if !self.metaspace_is_prefix_only {
            let mut full = self.segment(normalized);
            full.truncate(max_tokens);
            return full;
        }
        let mut out = Vec::with_capacity(max_tokens.min(64));
        let mut chunk_start = 0usize;
        let metaspace_len = '\u{2581}'.len_utf8();
        for (byte_idx, ch) in normalized.char_indices() {
            if ch == '\u{2581}' && byte_idx > chunk_start {
                self.segment_chunk_bounded(&normalized[chunk_start..byte_idx], max_tokens, &mut out);
                if out.len() >= max_tokens {
                    return out;
                }
                chunk_start = byte_idx;
            }
        }
        if chunk_start < normalized.len() && out.len() < max_tokens {
            let tail = &normalized[chunk_start..];
            // Single trailing metaspace without payload cannot happen from standard preprocessing,
            // but guard cleanly if invoked directly.
            if !tail.is_empty() && (tail.len() > metaspace_len || tail != "\u{2581}" || self.piece_to_info.contains_key("\u{2581}")) {
                self.segment_chunk_bounded(tail, max_tokens, &mut out);
            }
        }
        out
    }

    fn segment_chunk_bounded(&self, chunk: &str, max_tokens: usize, out: &mut Vec<u32>) {
        let remaining = max_tokens.saturating_sub(out.len());
        if remaining == 0 || chunk.is_empty() {
            return;
        }
        // Bound adversarial spaceless runs (e.g., minified JSON/base64 with zero spaces) to a safe
        // char prefix when byte fallback pieces exist (every byte emits >= 1 token). When
        // `byte_pieces` is absent, long OOV runs collapse to a single `<unk>`, so keep the full
        // chunk intact to preserve trailing tokens after OOV runs.
        let safe_char_limit = remaining
            .saturating_mul(self.max_piece_chars.max(1))
            .saturating_add(self.max_piece_chars.max(1));
        let bounded = if self.byte_pieces.is_some() && chunk.len() > safe_char_limit {
            match chunk.char_indices().nth(safe_char_limit) {
                Some((cut_byte, _)) => &chunk[..cut_byte],
                None => chunk,
            }
        } else {
            chunk
        };
        self.segment_into(bounded, max_tokens, out);
    }

    /// Segment a Metaspace-normalized string into raw SentencePiece token IDs via Viterbi DP
    /// maximizing total unigram log-probability (breaking ties by fewest tokens).
    pub(crate) fn segment(&self, normalized: &str) -> Vec<u32> {
        let mut out = Vec::new();
        self.segment_into(normalized, usize::MAX, &mut out);
        out
    }

    fn segment_into(&self, normalized: &str, max_tokens: usize, out: &mut Vec<u32>) {
        if normalized.is_empty() || out.len() >= max_tokens {
            return;
        }
        let mut chars = Vec::with_capacity(normalized.len());
        let mut char_offsets = Vec::with_capacity(normalized.len() + 1);
        for (byte_idx, ch) in normalized.char_indices() {
            chars.push(ch);
            char_offsets.push(byte_idx);
        }
        char_offsets.push(normalized.len());
        let n = chars.len();

        let mut best_score = vec![f64::NEG_INFINITY; n + 1];
        let mut best_tokens = vec![usize::MAX; n + 1];
        let mut best_prev = vec![(0usize, self.unk_sp_id); n + 1];
        best_score[0] = 0.0;
        best_tokens[0] = 0;

        for i in 0..n {
            let cur_score = best_score[i];
            if !cur_score.is_finite() {
                continue;
            }
            let cur_tokens = best_tokens[i];
            let mut has_single_char_match = false;

            if let Some(&max_len) = self.first_char_max_len.get(&chars[i]) {
                let limit = max_len.min(n - i);
                for len in 1..=limit {
                    let sub = &normalized[char_offsets[i]..char_offsets[i + len]];
                    if let Some(&(sp_id, piece_score)) = self.piece_to_info.get(sub) {
                        if len == 1 {
                            has_single_char_match = true;
                        }
                        let end = i + len;
                        let cand_score = cur_score + f64::from(piece_score);
                        let cand_tokens = cur_tokens + 1;
                        let prev_best = best_score[end];
                        let better = cand_score > prev_best + 1e-12
                            || ((cand_score - prev_best).abs() <= 1e-12
                                && cand_tokens < best_tokens[end]);
                        if better {
                            best_score[end] = cand_score;
                            best_tokens[end] = cand_tokens;
                            best_prev[end] = (i, sp_id);
                        }
                    }
                }
            }

            if !has_single_char_match {
                let end = i + 1;
                let cand_score = cur_score + self.unk_score;
                let cand_tokens = cur_tokens + 1;
                let prev_best = best_score[end];
                let better = cand_score > prev_best + 1e-12
                    || ((cand_score - prev_best).abs() <= 1e-12
                        && cand_tokens < best_tokens[end]);
                if better {
                    best_score[end] = cand_score;
                    best_tokens[end] = cand_tokens;
                    best_prev[end] = (i, self.unk_sp_id);
                }
            }
        }

        // Backtrack optimal path.
        let mut rev_spans: Vec<(usize, usize, u32)> = Vec::with_capacity(n / 2 + 2);
        let mut pos = n;
        while pos > 0 {
            let (prev, sp_id) = best_prev[pos];
            rev_spans.push((prev, pos, sp_id));
            if prev >= pos {
                break;
            }
            pos = prev;
        }
        rev_spans.reverse();

        for (start, end, sp_id) in rev_spans {
            if out.len() >= max_tokens {
                break;
            }
            if sp_id == self.unk_sp_id {
                if let Some(ref byte_table) = self.byte_pieces {
                    for &b in &normalized.as_bytes()[char_offsets[start]..char_offsets[end]] {
                        if out.len() >= max_tokens {
                            break;
                        }
                        out.push(byte_table[b as usize]);
                    }
                } else if out.last().copied() != Some(self.unk_sp_id) {
                    out.push(self.unk_sp_id);
                }
            } else {
                out.push(sp_id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_roundtrip_and_viterbi_unigram_selects_score_optimal_path() {
        let model_bytes = encode_sentencepiece_model_proto(&[
            ("<unk>", 0.0, SP_PIECE_TYPE_UNKNOWN),
            ("<s>", 0.0, SP_PIECE_TYPE_CONTROL),
            ("</s>", 0.0, SP_PIECE_TYPE_CONTROL),
            ("\u{2581}hello", -10.0, SP_PIECE_TYPE_NORMAL), // lower prob than split!
            ("\u{2581}he", -1.5, SP_PIECE_TYPE_NORMAL),
            ("llo", -1.5, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}world", -1.0, SP_PIECE_TYPE_NORMAL),
        ]);
        let decoded = decode_sentencepiece_model_proto(&model_bytes).expect("decode proto");
        assert_eq!(decoded.len(), 7);
        assert_eq!(decoded[0].piece, "<unk>");
        assert_eq!(decoded[0].piece_type, SP_PIECE_TYPE_UNKNOWN);
        assert_eq!(decoded[4].piece, "\u{2581}he");
        assert!((decoded[4].score - (-1.5)).abs() < 1e-6);

        let vocab = ViterbiUnigramVocab::from_entries(decoded);
        // Greedy longest-match would pick `▁hello` (sp_id=3, score=-10.0),
        // whereas Viterbi MUST pick `▁he` (4) + `llo` (5) (total score=-3.0 > -10.0)!
        let seg = vocab.segment("\u{2581}hello\u{2581}world");
        assert_eq!(seg, vec![4, 5, 6]);
    }

    #[test]
    fn rejects_empty_and_truncated_protobuf_inputs() {
        assert!(decode_sentencepiece_model_proto(&[]).is_err());
        assert!(decode_sentencepiece_model_proto(&[0x0a, 0x7f, 0x01]).is_err());
    }

    #[test]
    fn streaming_viterbi_segment_bounded_is_bit_exact_with_full_segment() {
        let model_bytes = encode_sentencepiece_model_proto(&[
            ("<unk>", 0.0, SP_PIECE_TYPE_UNKNOWN),
            ("<s>", 0.0, SP_PIECE_TYPE_CONTROL),
            ("</s>", 0.0, SP_PIECE_TYPE_CONTROL),
            ("\u{2581}hello", -10.0, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}he", -1.5, SP_PIECE_TYPE_NORMAL),
            ("llo", -1.5, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}world", -1.0, SP_PIECE_TYPE_NORMAL),
            ("\u{2581}", -4.0, SP_PIECE_TYPE_NORMAL),
            ("rust", -1.0, SP_PIECE_TYPE_NORMAL),
        ]);
        let decoded = decode_sentencepiece_model_proto(&model_bytes).expect("decode proto");
        let vocab = ViterbiUnigramVocab::from_entries(decoded);
        assert!(vocab.metaspace_is_prefix_only);

        let long_norm = format!(
            "\u{2581}hello\u{2581}world\u{2581}🚀\u{2581}🚀\u{2581}rust{}",
            "\u{2581}world".repeat(200)
        );
        let full = vocab.segment(&long_norm);
        for cap in [1usize, 3, 5, 16, 64] {
            let bounded = vocab.segment_bounded(&long_norm, cap);
            let expected: Vec<u32> = full.iter().copied().take(cap).collect();
            assert_eq!(bounded, expected, "parity mismatch at cap={cap}");
        }
    }
}
