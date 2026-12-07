//! Canonical `BLAKE3` digest verification and bounded recursive `O_NOFOLLOW` `.cortex-pack`
//! loader (`ADR-0003`, `ADR-0025` §4.3–§4.5).

#![forbid(unsafe_code)]

use super::schema::{
    CortexPack, CriticPackError, MAX_PACK_DIR_DEPTH, MAX_PACK_FILE_BYTES, MAX_PACK_FILES_CAP,
    validate_cortex_pack_schema,
};
use crate::fs_safe::{read_to_string_nofollow, verify_no_symlink_chain_full};
use crate::ipc_auth::constant_time_eq;
use crate::util::write_canonical_json_bytes;
use crate::yaml_lite::from_yaml_str;
use serde_json::{Map, Value};
use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Compute canonical `blake3` hex digest over a `.pack` JSON/YAML [`Value`], stripping top-level
/// `"blake3"` / `"content_digest"` and serializing keys in deterministic `BTreeMap` ASCII order.
pub fn compute_pack_blake3_digest(val: &Value) -> Result<String, CriticPackError> {
    let obj = val
        .as_object()
        .ok_or_else(|| CriticPackError::InvalidSchema("pack root must be an object".to_string()))?;
    let mut cleaned: Map<String, Value> = obj.clone();
    cleaned.remove("blake3");
    cleaned.remove("content_digest");
    let canonical_val = Value::Object(cleaned);
    let mut bytes = Vec::with_capacity(4096);
    write_canonical_json_bytes(&canonical_val, &mut bytes);
    Ok(blake3::hash(&bytes).to_hex().to_string())
}

/// Validate `pack`, compute its fresh canonical `BLAKE3` digest, and serialize canonical pretty
/// JSON containing the freshly computed `"blake3"` field (`ADR-0025` §1.2).
pub fn compute_cortex_pack_canonical_json_and_digest(
    pack: &CortexPack,
) -> Result<(String, String), CriticPackError> {
    validate_cortex_pack_schema(pack, &pack.pack_id)?;
    let mut unsigned = pack.clone();
    unsigned.blake3 = None;
    let mut val = serde_json::to_value(&unsigned).map_err(|e| {
        CriticPackError::InvalidSchema(format!(
            "failed serializing cartridge `{}`: {e}",
            pack.pack_id
        ))
    })?;
    let digest = compute_pack_blake3_digest(&val)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("blake3".to_string(), Value::String(digest.clone()));
    }
    let mut rendered = serde_json::to_string_pretty(&val).map_err(|e| {
        CriticPackError::InvalidSchema(format!(
            "failed formatting cartridge `{}`: {e}",
            pack.pack_id
        ))
    })?;
    rendered.push('\n');
    Ok((rendered, digest))
}

/// Parse and verify a `.pack` cartridge from UTF-8 JSON or YAML-1.2 text.
/// When `verify_digest` is `true`, requires a non-empty `blake3` digest matching
/// [`compute_pack_blake3_digest`] in constant time (rejecting both tampered and stripped/unsigned packs).
pub fn parse_pack_str(
    raw: &str,
    source_hint: &str,
    verify_digest: bool,
) -> Result<CortexPack, CriticPackError> {
    if raw.len() > MAX_PACK_FILE_BYTES {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` exceeds {MAX_PACK_FILE_BYTES} bytes limit"
        )));
    }

    let trimmed = raw.trim_start();
    let val: Value = if trimmed.starts_with('{') {
        serde_json::from_str(raw).map_err(|e| CriticPackError::Parse {
            source_hint: source_hint.to_string(),
            reason: e.to_string(),
        })?
    } else {
        from_yaml_str(raw).map_err(|reason| CriticPackError::Parse {
            source_hint: source_hint.to_string(),
            reason,
        })?
    };

    if let Some(obj) = val.as_object()
        && obj.contains_key("blake3")
        && obj.contains_key("content_digest")
    {
        return Err(CriticPackError::InvalidSchema(format!(
            "pack `{source_hint}` specifies duplicate digest fields (`blake3` and `content_digest`)"
        )));
    }

    // Verify canonical BLAKE3 digest BEFORE deserializing untrusted payload fields so any
    // unsigned, stripped, or forged `.pack` file (even one with unknown/malformed fields)
    // fails closed with `DigestMismatch` (`EXIT 78`, tamper) rather than a generic parse error.
    if verify_digest {
        let actual = compute_pack_blake3_digest(&val)?;
        let obj = val.as_object().ok_or_else(|| {
            CriticPackError::InvalidSchema("pack root must be an object".to_string())
        })?;
        let raw_pack_id = obj
            .get("pack_id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(source_hint)
            .to_string();
        let Some(expected_raw) = obj
            .get("blake3")
            .or_else(|| obj.get("content_digest"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err(CriticPackError::DigestMismatch {
                pack_id: raw_pack_id,
                expected: "<missing blake3>".to_string(),
                actual,
            });
        };
        let expected = expected_raw.to_ascii_lowercase();
        if !constant_time_eq(expected.as_bytes(), actual.as_bytes()) {
            return Err(CriticPackError::DigestMismatch {
                pack_id: raw_pack_id,
                expected,
                actual,
            });
        }
    }

    let pack: CortexPack = serde_json::from_value(val).map_err(|e| CriticPackError::Parse {
        source_hint: source_hint.to_string(),
        reason: e.to_string(),
    })?;
    validate_cortex_pack_schema(&pack, source_hint)?;

    Ok(pack)
}

/// Read and verify a single `.pack` file using `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`.
pub fn load_pack_from_file_nofollow(path: &Path) -> Result<CortexPack, CriticPackError> {
    verify_no_symlink_chain_full(path)
        .map_err(|msg| CriticPackError::Io(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;
    let raw = read_to_string_nofollow(path, MAX_PACK_FILE_BYTES).map_err(|e| {
        if e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("exceed") {
            CriticPackError::InvalidSchema(format!(
                "pack `{}` exceeds {MAX_PACK_FILE_BYTES} bytes limit",
                path.display()
            ))
        } else if e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("non-UTF8") {
            CriticPackError::Parse {
                source_hint: path.display().to_string(),
                reason: "non-UTF8 pack file".to_string(),
            }
        } else {
            CriticPackError::Io(e)
        }
    })?;
    parse_pack_str(&raw, &path.display().to_string(), true)
}

fn walk_packs_dir_recursive_nofollow(
    root_dir: &Path,
    cur_dir: &Path,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), CriticPackError> {
    let mut children: Vec<PathBuf> = Vec::new();
    for entry_res in fs::read_dir(cur_dir)? {
        children.push(entry_res?.path());
    }
    children.sort();

    for p in children {
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() {
            return Err(CriticPackError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "POLICY_TAMPER_DETECTED: refusing symlinked entry inside `.cortex-pack`: {}",
                    p.display()
                ),
            )));
        }
        if meta.is_dir() {
            if depth >= MAX_PACK_DIR_DEPTH {
                return Err(CriticPackError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "POLICY_TAMPER_DETECTED: `.cortex-pack` recursion depth exceeds {MAX_PACK_DIR_DEPTH} at {}",
                        p.display()
                    ),
                )));
            }
            walk_packs_dir_recursive_nofollow(root_dir, &p, depth + 1, out)?;
            continue;
        }
        if !meta.file_type().is_file() {
            continue;
        }
        let is_pack = p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("pack"));
        if is_pack {
            if out.len() >= MAX_PACK_FILES_CAP {
                return Err(CriticPackError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "POLICY_TAMPER_DETECTED: `.cortex-pack` file count exceeds {MAX_PACK_FILES_CAP} cap at {}",
                        p.display()
                    ),
                )));
            }
            let rel = p
                .strip_prefix(root_dir)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, p));
        }
    }
    Ok(())
}

/// Bounded recursive `O_NOFOLLOW` collector for `.cortex-pack/**/*.pack` (`MAX_PACK_DIR_DEPTH = 8`,
/// `MAX_PACK_FILES_CAP = 512`), rejecting ANY symlink — including non-`.pack` symlinks — at every
/// depth and returning `(relative_posix_key, full_path)` pairs sorted deterministically by relative key.
/// Shared SSOT used by both [`load_packs_from_dir_nofollow`] and `policy_ratchet::io` (`ADR-0025` §4.5).
pub fn collect_pack_files_recursive_nofollow(
    packs_dir: &Path,
) -> Result<Vec<(String, PathBuf)>, CriticPackError> {
    verify_no_symlink_chain_full(packs_dir)
        .map_err(|msg| CriticPackError::Io(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;
    match fs::symlink_metadata(packs_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CriticPackError::Io(e)),
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CriticPackError::Io(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "POLICY_TAMPER_DETECTED: refusing symlinked .cortex-pack directory",
                )));
            }
            if !meta.is_dir() {
                return Ok(Vec::new());
            }
        }
    }
    let mut entries = Vec::new();
    walk_packs_dir_recursive_nofollow(packs_dir, packs_dir, 0, &mut entries)?;
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// Load all `.pack` cartridges recursively inside `packs_dir` (e.g. `<workspace>/.cortex-pack`) in
/// deterministic relative-path order, failing closed on any symlink at any depth, depth/count cap
/// violations, invalid schema/digest, or case-insensitive duplicate `pack_id` (`ADR-0025` §4.3–§4.5).
pub fn load_packs_from_dir_nofollow(packs_dir: &Path) -> Result<Vec<CortexPack>, CriticPackError> {
    let entries = collect_pack_files_recursive_nofollow(packs_dir)?;
    let mut packs = Vec::with_capacity(entries.len());
    let mut seen_ids_lower: HashSet<String> = HashSet::with_capacity(entries.len());
    for (_rel, p) in entries {
        let pack = load_pack_from_file_nofollow(&p)?;
        let key = pack.pack_id.to_ascii_lowercase();
        if !seen_ids_lower.insert(key) {
            return Err(CriticPackError::DuplicatePackId(pack.pack_id));
        }
        packs.push(pack);
    }
    Ok(packs)
}
