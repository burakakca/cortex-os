//! Bounded `CXSNAP37` binary sub-codec for active `adr_amendments` and all 8 fields of
//! `adr_epistemic_meta` (`ADR-20261222-BD73E9`, `ADR-20261222-9807F7` §3.1).

#![forbid(unsafe_code)]

use super::amendments::{IndexedAmendment, IndexedEpistemicMeta, SnapshotEpistemicState};
use crate::schema_v6::AdrAmendmentOrigin;
use std::io;

const MAX_SNAPSHOT_STR_BYTES: usize = 4 * 1024 * 1024;
const MAX_SNAPSHOT_LIST_ITEMS: usize = 4096;

fn put_str_v37(buf: &mut Vec<u8>, s: &str) -> io::Result<()> {
    let len = u32::try_from(s.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "snapshot string > u32::MAX"))?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(s.as_bytes());
    Ok(())
}

fn put_str_vec_v37(buf: &mut Vec<u8>, items: &[String]) -> io::Result<()> {
    let count = u32::try_from(items.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "snapshot list > u32::MAX"))?;
    buf.extend_from_slice(&count.to_le_bytes());
    for item in items {
        put_str_v37(buf, item)?;
    }
    Ok(())
}

fn put_opt_str_v37(buf: &mut Vec<u8>, opt: Option<&str>) -> io::Result<()> {
    match opt {
        None => {
            buf.push(0);
            Ok(())
        }
        Some(s) => {
            buf.push(1);
            put_str_v37(buf, s)
        }
    }
}

fn read_bytes_v37<'a>(buf: &'a [u8], cursor: &mut usize, n: usize) -> io::Result<&'a [u8]> {
    let end = cursor
        .checked_add(n)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "snapshot cursor overflow"))?;
    if end > buf.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin truncated epistemic payload",
        ));
    }
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_u8_v37(buf: &[u8], cursor: &mut usize) -> io::Result<u8> {
    Ok(read_bytes_v37(buf, cursor, 1)?[0])
}

fn read_u32_v37(buf: &[u8], cursor: &mut usize) -> io::Result<u32> {
    let b = read_bytes_v37(buf, cursor, 4)?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_v37(buf: &[u8], cursor: &mut usize) -> io::Result<u64> {
    let b = read_bytes_v37(buf, cursor, 8)?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

fn read_str_v37(buf: &[u8], cursor: &mut usize) -> io::Result<String> {
    let len = read_u32_v37(buf, cursor)? as usize;
    if len > MAX_SNAPSHOT_STR_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin string exceeds safety cap",
        ));
    }
    let raw = read_bytes_v37(buf, cursor, len)?;
    std::str::from_utf8(raw)
        .map(ToOwned::to_owned)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn read_opt_str_v37(buf: &[u8], cursor: &mut usize) -> io::Result<Option<String>> {
    match read_u8_v37(buf, cursor)? {
        0 => Ok(None),
        1 => Ok(Some(read_str_v37(buf, cursor)?)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid Option<String> presence tag in CXSNAP37",
        )),
    }
}

fn read_str_vec_v37(buf: &[u8], cursor: &mut usize) -> io::Result<Vec<String>> {
    let count = read_u32_v37(buf, cursor)? as usize;
    if count > MAX_SNAPSHOT_LIST_ITEMS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin epistemic list count exceeds cap",
        ));
    }
    let remaining = buf.len().saturating_sub(*cursor);
    if count.saturating_mul(4) > remaining {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin declared epistemic list count exceeds payload length",
        ));
    }
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        out.push(read_str_v37(buf, cursor)?);
    }
    Ok(out)
}

/// Deterministic `CXSNAP37` binary sub-encoder for active `adr_amendments` and all 8 fields of
/// `adr_epistemic_meta`.
pub(crate) fn encode_epistemic_state_v37(
    buf: &mut Vec<u8>,
    state: &SnapshotEpistemicState,
) -> io::Result<()> {
    let mut amendments: Vec<&IndexedAmendment> = state
        .amendments_by_src
        .values()
        .flat_map(|v| v.iter())
        .collect();
    amendments.sort_by(|a, b| {
        a.namespace
            .cmp(&b.namespace)
            .then_with(|| a.src_uid.cmp(&b.src_uid))
            .then_with(|| a.dst_uid.cmp(&b.dst_uid))
    });
    let am_count = u32::try_from(amendments.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "amendment count > u32::MAX"))?;
    buf.extend_from_slice(&am_count.to_le_bytes());
    for am in amendments {
        put_str_v37(buf, &am.namespace)?;
        put_str_v37(buf, &am.src_uid)?;
        put_str_v37(buf, &am.dst_uid)?;
        buf.push(match am.origin {
            AdrAmendmentOrigin::Frontmatter => 0,
            AdrAmendmentOrigin::CliDb => 1,
        });
        put_str_v37(buf, &am.valid_from)?;
        buf.extend_from_slice(&am.wal_seq.to_le_bytes());
    }

    let mut metas: Vec<&IndexedEpistemicMeta> = state.epistemic_meta.values().collect();
    metas.sort_by(|a, b| a.namespace.cmp(&b.namespace).then_with(|| a.uid.cmp(&b.uid)));
    let meta_count = u32::try_from(metas.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "epistemic count > u32::MAX"))?;
    buf.extend_from_slice(&meta_count.to_le_bytes());
    for m in metas {
        put_str_v37(buf, &m.namespace)?;
        put_str_v37(buf, &m.uid)?;
        put_str_vec_v37(buf, &m.assumptions)?;
        put_str_vec_v37(buf, &m.revisit_if)?;
        put_str_vec_v37(buf, &m.exclude_path_globs)?;
        put_str_vec_v37(buf, &m.verified_by)?;
        put_opt_str_v37(buf, m.last_reviewed_at.as_deref())?;
        let contest_tag: u8 = match m.contest_status.as_str() {
            "" | "none" => 0,
            "contested" => 1,
            "resolved" => 2,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid contest_status `{other}` in CXSNAP37"),
                ));
            }
        };
        buf.push(contest_tag);
        put_opt_str_v37(buf, m.contest_reason.as_deref())?;
        let rev_tag: u8 = match m.revocation_kind.as_deref() {
            None => 0,
            Some("superseded_by_evolution") => 1,
            Some("failed_in_production") => 2,
            Some("vetoed_security") => 3,
            Some("out_of_scope") => 4,
            Some(other) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid revocation_kind `{other}` in CXSNAP37"),
                ));
            }
        };
        buf.push(rev_tag);
        buf.extend_from_slice(&m.wal_seq.to_le_bytes());
    }
    Ok(())
}

/// Bounded `CXSNAP37` binary sub-decoder for active `adr_amendments` and all 8 fields of
/// `adr_epistemic_meta` (`min_meta_bytes = 36`).
pub(crate) fn decode_epistemic_state_v37(
    body: &[u8],
    cursor: &mut usize,
) -> io::Result<SnapshotEpistemicState> {
    let mut state = SnapshotEpistemicState::default();
    let am_count = read_u32_v37(body, cursor)? as usize;
    let remaining = body.len().saturating_sub(*cursor);
    let min_am_bytes = am_count
        .checked_mul(25)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "amendment count overflow"))?;
    if min_am_bytes > remaining {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin declared amendment count exceeds payload length",
        ));
    }
    for _ in 0..am_count {
        let namespace = read_str_v37(body, cursor)?;
        let src_uid = read_str_v37(body, cursor)?;
        let dst_uid = read_str_v37(body, cursor)?;
        let origin = match read_u8_v37(body, cursor)? {
            0 => AdrAmendmentOrigin::Frontmatter,
            1 => AdrAmendmentOrigin::CliDb,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid amendment origin tag in CXSNAP37",
                ));
            }
        };
        let valid_from = read_str_v37(body, cursor)?;
        let wal_seq = read_u64_v37(body, cursor)?;
        state.insert_amendment(IndexedAmendment {
            namespace,
            src_uid,
            dst_uid,
            origin,
            valid_from,
            wal_seq,
        });
    }

    let meta_count = read_u32_v37(body, cursor)? as usize;
    let remaining_after_am = body.len().saturating_sub(*cursor);
    let min_meta_bytes = meta_count
        .checked_mul(36)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "epistemic meta count overflow"))?;
    if min_meta_bytes > remaining_after_am {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "snapshot.bin declared epistemic_meta count exceeds payload length",
        ));
    }
    for _ in 0..meta_count {
        let namespace = read_str_v37(body, cursor)?;
        let uid = read_str_v37(body, cursor)?;
        let assumptions = read_str_vec_v37(body, cursor)?;
        let revisit_if = read_str_vec_v37(body, cursor)?;
        let exclude_path_globs = read_str_vec_v37(body, cursor)?;
        let verified_by = read_str_vec_v37(body, cursor)?;
        let last_reviewed_at = read_opt_str_v37(body, cursor)?;
        let contest_status = match read_u8_v37(body, cursor)? {
            0 => "none".to_string(),
            1 => "contested".to_string(),
            2 => "resolved".to_string(),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid contest_status tag in CXSNAP37",
                ));
            }
        };
        let contest_reason = read_opt_str_v37(body, cursor)?;
        let revocation_kind = match read_u8_v37(body, cursor)? {
            0 => None,
            1 => Some("superseded_by_evolution".to_string()),
            2 => Some("failed_in_production".to_string()),
            3 => Some("vetoed_security".to_string()),
            4 => Some("out_of_scope".to_string()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid revocation_kind tag in CXSNAP37",
                ));
            }
        };
        let wal_seq = read_u64_v37(body, cursor)?;
        state.upsert_meta(IndexedEpistemicMeta {
            namespace,
            uid,
            assumptions,
            revisit_if,
            exclude_path_globs,
            verified_by,
            last_reviewed_at,
            contest_status,
            contest_reason,
            revocation_kind,
            wal_seq,
        });
    }
    Ok(state)
}
