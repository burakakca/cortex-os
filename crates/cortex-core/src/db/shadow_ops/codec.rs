//! Q8 embedding quantization, strict UTC timestamp canonicalization, deterministic ID hashing,
//! and reason-flag sanitization for `shadow_rule_candidates` (`ADR-0009` §2).

#![forbid(unsafe_code)]

use crate::db::migrations::msg_err_to_sqlite;
use crate::schema_v5::SHADOW_TTL_DAYS;
use crate::tensor::{Q8_0_BLOCK_BYTES, Q8_0_BLOCK_ELEMS, dequantize_row_q8_0, quantize_row_q8_0};
use crate::util::{format_utc_iso8601_from_unix_secs, parse_iso8601_unix_secs_and_nanos};

const SHADOW_TTL_SECS: i64 = SHADOW_TTL_DAYS * 86_400;

/// Sanitize a single-token metadata flag value embedded inside a promotion `reason` string so
/// delimiters, key/value separators, control characters, and whitespace cannot corrupt framing.
pub(crate) fn sanitize_reason_flag_value(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| {
            !c.is_whitespace() && !c.is_control() && !matches!(c, ',' | ')' | ']' | ';' | '=')
        })
        .collect()
}

/// Encode an `f32` embedding (length > 0 and multiple of `32`) into `Q8_0` bytes.
pub fn encode_embedding_q8(vec: &[f32]) -> rusqlite::Result<Vec<u8>> {
    if vec.is_empty() || !vec.len().is_multiple_of(Q8_0_BLOCK_ELEMS) {
        return Err(msg_err_to_sqlite(format!(
            "INVALID_EMBEDDING_DIM: shadow embedding dim {} must be non-empty multiple of {Q8_0_BLOCK_ELEMS}",
            vec.len()
        )));
    }
    if vec.iter().any(|v| !v.is_finite()) {
        return Err(msg_err_to_sqlite(
            "INVALID_EMBEDDING_VALUES: shadow embedding must contain only finite floats",
        ));
    }
    let mut out = vec![0u8; (vec.len() / Q8_0_BLOCK_ELEMS) * Q8_0_BLOCK_BYTES];
    quantize_row_q8_0(vec, &mut out);
    Ok(out)
}

/// Decode a `Q8_0` byte blob back into `f32` of length `expected_dim`, returning `None` on mismatch.
pub fn decode_embedding_q8(blob: &[u8], expected_dim: usize) -> Option<Vec<f32>> {
    if expected_dim == 0 || !expected_dim.is_multiple_of(Q8_0_BLOCK_ELEMS) {
        return None;
    }
    if blob.len() != (expected_dim / Q8_0_BLOCK_ELEMS) * Q8_0_BLOCK_BYTES {
        return None;
    }
    let mut out = vec![0.0f32; expected_dim];
    dequantize_row_q8_0(blob, &mut out);
    Some(out)
}

/// Decode any valid non-empty `Q8_0` byte blob by inferring its vector dimension from block length,
/// returning `None` on empty or misaligned blobs.
pub fn decode_embedding_q8_any_dim(blob: &[u8]) -> Option<Vec<f32>> {
    if blob.is_empty() || !blob.len().is_multiple_of(Q8_0_BLOCK_BYTES) {
        return None;
    }
    let dim = (blob.len() / Q8_0_BLOCK_BYTES).checked_mul(Q8_0_BLOCK_ELEMS)?;
    decode_embedding_q8(blob, dim)
}

/// Validate and canonicalize a UTC ISO-8601 timestamp into exact `YYYY-MM-DDTHH:MM:SSZ` format so
/// SQLite string TTL comparisons (`expires_at <= now_iso` / `expires_at > now_iso`) match exact UTC
/// second ordering. Accepts optional fractional seconds and `'T'` or `' '` date/time separators,
/// and rejects non-UTC offsets, non-existent calendar dates, and trailing garbage.
pub fn canonicalize_shadow_utc_iso(raw: &str) -> rusqlite::Result<String> {
    let trimmed = raw.trim();
    if trimmed.len() < 19 || !trimmed.as_bytes()[0..4].iter().all(u8::is_ascii_digit) {
        return Err(msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: invalid ISO-8601 UTC timestamp '{raw}'"
        )));
    }
    let (secs, _) = parse_iso8601_unix_secs_and_nanos(trimmed).ok_or_else(|| {
        msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: invalid ISO-8601 UTC timestamp '{raw}'"
        ))
    })?;
    let tail = &trimmed[19..];
    let tz_part = if let Some(after_dot) = tail.strip_prefix('.') {
        let digit_len = after_dot.bytes().take_while(u8::is_ascii_digit).count();
        if digit_len == 0 {
            return Err(msg_err_to_sqlite(format!(
                "INVALID_TIMESTAMP: empty fractional seconds in '{raw}'"
            )));
        }
        &after_dot[digit_len..]
    } else {
        tail
    };
    if !matches!(tz_part, "" | "Z" | "z") {
        return Err(msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: non-UTC offset or trailing suffix '{tz_part}' in '{raw}'; supply UTC '...Z'"
        )));
    }
    let canonical = format_utc_iso8601_from_unix_secs(secs);
    if canonical.len() != 20
        || canonical.as_bytes().get(0..10) != trimmed.as_bytes().get(0..10)
        || canonical.as_bytes().get(11..19) != trimmed.as_bytes().get(11..19)
    {
        return Err(msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: non-existent calendar date/time '{raw}'"
        )));
    }
    Ok(canonical)
}

pub(super) fn compute_shadow_expires_at(canon_now_iso: &str) -> rusqlite::Result<String> {
    let (secs, _) = parse_iso8601_unix_secs_and_nanos(canon_now_iso).ok_or_else(|| {
        msg_err_to_sqlite(format!(
            "INVALID_TIMESTAMP: invalid ISO-8601 UTC timestamp '{canon_now_iso}'"
        ))
    })?;
    let exp_secs = secs
        .checked_add(SHADOW_TTL_SECS)
        .ok_or_else(|| msg_err_to_sqlite("INVALID_TIMESTAMP: shadow expires_at overflow"))?;
    let exp_iso = format_utc_iso8601_from_unix_secs(exp_secs);
    if exp_iso.len() != 20 || !exp_iso.as_bytes()[0..4].iter().all(u8::is_ascii_digit) {
        return Err(msg_err_to_sqlite(
            "INVALID_TIMESTAMP: shadow expires_at exceeds 4-digit UTC year 9999",
        ));
    }
    Ok(exp_iso)
}

pub(crate) fn deterministic_shadow_id(domain: &str, namespace: &str, dedup_hash: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(namespace.as_bytes());
    hasher.update(b"\0");
    hasher.update(dedup_hash.as_bytes());
    hasher.finalize().to_hex().to_string()
}
