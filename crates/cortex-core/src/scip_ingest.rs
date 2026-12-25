//! Pure-Rust SCIP Binary (`index.scip`) & JSON Ingester (`AC-04.2`, `MF-V32-04`).
//!
//! Decodes Sourcegraph SCIP protobuf wire-format (`scip.Index`) and JSON test fixtures
//! without external `protoc` or C++ dependencies, enforces [`validate_scip_relative_path`]
//! on every document and relationship path prior to SQLite mutation, and populates
//! `cortex_code.sqlite` (`scip_meta`, `scip_symbols`, `scip_occurrences`, `scip_relationships`)
//! with composite `(file_path, symbol)` primary keys so file-scoped `'local 0'` symbols
//! across `src/a.rs` and `src/b.rs` never collide.

#![forbid(unsafe_code)]

use crate::ipc_auth::validate_scip_relative_path;
use crate::retrieval::normalize_retrieval_egress;
use crate::schema::Sensitivity;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

/// Upper bound (`256 MiB`) when reading an `index.scip` artifact from disk.
pub const MAX_SCIP_INDEX_BYTES: usize = 256 * 1024 * 1024;

/// Sentinel `dst_file_path` allowed by `cortex_code.sqlite` when a target symbol is external.
pub const SCIP_EXTERNAL_FILE_SENTINEL: &str = "<external>";

/// SCIP `Occurrence.symbol_roles` bitmask indicating a symbol definition (`0x1`).
pub const SCIP_ROLE_DEFINITION: i32 = 0x1;
/// SCIP `Occurrence.symbol_roles` bitmask indicating an import (`0x2`).
pub const SCIP_ROLE_IMPORT: i32 = 0x2;
/// SCIP `Occurrence.symbol_roles` bitmask indicating a write access (`0x4`).
const SCIP_ROLE_WRITE_ACCESS: i32 = 0x4;
/// SCIP `Occurrence.symbol_roles` bitmask indicating a read access (`0x8`).
pub const SCIP_ROLE_READ_ACCESS: i32 = 0x8;
/// SCIP `Occurrence.symbol_roles` bitmask indicating a forward definition (`0x40`).
pub const SCIP_ROLE_FORWARD_DEFINITION: i32 = 0x40;

#[derive(Debug)]
pub enum ScipIngestError {
    InvalidPath { path: String, reason: String },
    WireFormat(String),
    JsonFormat(String),
    InvalidSymbol(String),
    InvalidRelKind(String),
    Io(io::Error),
    Storage(rusqlite::Error),
}

impl std::fmt::Display for ScipIngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidPath { path, reason } => {
                write!(f, "SCIP path validation rejected `{path}`: {reason}")
            }
            Self::WireFormat(msg) => write!(f, "SCIP protobuf wire-format error: {msg}"),
            Self::JsonFormat(msg) => write!(f, "SCIP JSON fixture parse error: {msg}"),
            Self::InvalidSymbol(msg) => write!(f, "SCIP symbol validation error: {msg}"),
            Self::InvalidRelKind(msg) => write!(f, "SCIP relationship kind invalid: {msg}"),
            Self::Io(e) => write!(f, "SCIP I/O error: {e}"),
            Self::Storage(e) => write!(f, "SCIP SQLite error: {e}"),
        }
    }
}

impl std::error::Error for ScipIngestError {}

impl From<io::Error> for ScipIngestError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<rusqlite::Error> for ScipIngestError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipProtoRelationship {
    #[serde(alias = "symbol")]
    pub dst_symbol: String,
    #[serde(default)]
    pub is_reference: bool,
    #[serde(default)]
    pub is_implementation: bool,
    #[serde(default)]
    pub is_type_definition: bool,
    #[serde(default)]
    pub is_definition: bool,
    /// Optional explicit SQLite `rel_kind` (`CALLS`, `IMPLEMENTS`, `REFERENCES`, `TYPE_DEF`, `EXPORTS`)
    /// used by JSON test fixtures.
    #[serde(default)]
    pub rel_kind: Option<String>,
    /// Optional explicit destination relative path (or `"<external>"`) used by JSON fixtures.
    #[serde(default)]
    pub dst_file_path: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipParsedSymbol {
    pub symbol: String,
    #[serde(default = "default_symbol_kind")]
    pub kind: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub documentation: Vec<String>,
    #[serde(default)]
    pub enclosing_symbol: Option<String>,
    #[serde(default)]
    pub relationships: Vec<ScipProtoRelationship>,
}

fn default_symbol_kind() -> String {
    "UnspecifiedKind".to_string()
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipParsedOccurrence {
    #[serde(default)]
    pub range: Vec<i32>,
    #[serde(default)]
    pub enclosing_range: Vec<i32>,
    pub symbol: String,
    #[serde(default, alias = "role_flags")]
    pub symbol_roles: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipExplicitRelationship {
    pub src_symbol: String,
    #[serde(default)]
    pub dst_file_path: Option<String>,
    pub dst_symbol: String,
    pub rel_kind: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipParsedDocument {
    #[serde(alias = "file_path")]
    pub relative_path: String,
    #[serde(default)]
    pub language: String,
    #[serde(default)]
    pub symbols: Vec<ScipParsedSymbol>,
    #[serde(default)]
    pub occurrences: Vec<ScipParsedOccurrence>,
    #[serde(default)]
    pub relationships: Vec<ScipExplicitRelationship>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipParsedIndex {
    #[serde(default)]
    pub protocol_version: i32,
    #[serde(default)]
    pub scip_version: Option<String>,
    #[serde(default)]
    pub tool_name: Option<String>,
    #[serde(default)]
    pub tool_version: Option<String>,
    #[serde(default)]
    pub project_root: Option<String>,
    #[serde(default)]
    pub documents: Vec<ScipParsedDocument>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipIngestSummary {
    pub scip_version: String,
    pub commit_sha: String,
    pub documents_ingested: usize,
    pub symbols_upserted: usize,
    pub occurrences_upserted: usize,
    pub relationships_upserted: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipNeighborHit {
    pub changed_file: String,
    pub changed_symbol: String,
    pub neighbor_file: String,
    pub neighbor_symbol: String,
    pub neighbor_display_name: String,
    pub rel_kind: String,
    /// `"outgoing"`, `"incoming"`, or `"defined"`
    pub direction: String,
}

// ============================================================================
// Pure-Rust Protobuf Wire-Format Reader & Encoder (`scip.proto`)
// ============================================================================

fn read_varint(buf: &[u8], cursor: &mut usize) -> Result<u64, ScipIngestError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    for _ in 0..10 {
        if *cursor >= buf.len() {
            return Err(ScipIngestError::WireFormat(
                "unexpected EOF while decoding protobuf varint".to_string(),
            ));
        }
        let byte = buf[*cursor];
        *cursor += 1;
        if shift == 63 && byte > 1 {
            return Err(ScipIngestError::WireFormat(
                "protobuf varint overflow (> 64 bits)".to_string(),
            ));
        }
        result |= u64::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
    Err(ScipIngestError::WireFormat(
        "malformed protobuf varint (> 10 bytes)".to_string(),
    ))
}

fn read_len_slice<'a>(buf: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], ScipIngestError> {
    let len_u64 = read_varint(buf, cursor)?;
    let len = usize::try_from(len_u64)
        .map_err(|_| ScipIngestError::WireFormat("length-delimited field overflow".to_string()))?;
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| ScipIngestError::WireFormat("cursor overflow".to_string()))?;
    if end > buf.len() {
        return Err(ScipIngestError::WireFormat(format!(
            "truncated length-delimited field: needed {len} bytes, remaining {}",
            buf.len().saturating_sub(*cursor)
        )));
    }
    let slice = &buf[*cursor..end];
    *cursor = end;
    Ok(slice)
}

fn read_utf8_string(buf: &[u8], cursor: &mut usize) -> Result<String, ScipIngestError> {
    let slice = read_len_slice(buf, cursor)?;
    std::str::from_utf8(slice)
        .map(str::to_owned)
        .map_err(|_| ScipIngestError::WireFormat("invalid UTF-8 in protobuf string".to_string()))
}

fn skip_wire_field(wire_type: u32, buf: &[u8], cursor: &mut usize) -> Result<(), ScipIngestError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, cursor)?;
            Ok(())
        }
        1 => {
            let end = cursor
                .checked_add(8)
                .ok_or_else(|| ScipIngestError::WireFormat("64-bit skip overflow".to_string()))?;
            if end > buf.len() {
                return Err(ScipIngestError::WireFormat(
                    "truncated 64-bit wire field".to_string(),
                ));
            }
            *cursor = end;
            Ok(())
        }
        2 => {
            let _ = read_len_slice(buf, cursor)?;
            Ok(())
        }
        5 => {
            let end = cursor
                .checked_add(4)
                .ok_or_else(|| ScipIngestError::WireFormat("32-bit skip overflow".to_string()))?;
            if end > buf.len() {
                return Err(ScipIngestError::WireFormat(
                    "truncated 32-bit wire field".to_string(),
                ));
            }
            *cursor = end;
            Ok(())
        }
        other => Err(ScipIngestError::WireFormat(format!(
            "unsupported protobuf wire type {other}"
        ))),
    }
}

fn read_tag(buf: &[u8], cursor: &mut usize) -> Result<(u32, u32), ScipIngestError> {
    let raw = read_varint(buf, cursor)?;
    let field_num = u32::try_from(raw >> 3)
        .map_err(|_| ScipIngestError::WireFormat("protobuf field number overflow".to_string()))?;
    if field_num == 0 {
        return Err(ScipIngestError::WireFormat(
            "protobuf field number 0 is invalid".to_string(),
        ));
    }
    let wire_type = (raw & 0x07) as u32;
    Ok((field_num, wire_type))
}

use crate::scip_ingest_format::{
    derive_display_name, is_scip_parameter_descriptor, sanitize_scip_documentation,
    scip_kind_id_to_name, select_innermost_enclosing_def,
};
#[cfg(any(test, feature = "test-support"))]
use crate::scip_ingest_format::scip_kind_name_to_id;

fn decode_tool_info(buf: &[u8]) -> Result<(Option<String>, Option<String>), ScipIngestError> {
    let mut cursor = 0usize;
    let mut name = None;
    let mut version = None;
    while cursor < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut cursor)?;
        match (field_num, wire_type) {
            (1, 2) => name = Some(read_utf8_string(buf, &mut cursor)?),
            (2, 2) => version = Some(read_utf8_string(buf, &mut cursor)?),
            _ => skip_wire_field(wire_type, buf, &mut cursor)?,
        }
    }
    Ok((name, version))
}

fn decode_metadata(
    buf: &[u8],
    out: &mut ScipParsedIndex,
) -> Result<(), ScipIngestError> {
    let mut cursor = 0usize;
    while cursor < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut cursor)?;
        match (field_num, wire_type) {
            (1, 0) => {
                out.protocol_version = read_varint(buf, &mut cursor)? as i32;
            }
            (2, 2) => {
                let ti_slice = read_len_slice(buf, &mut cursor)?;
                let (name, version) = decode_tool_info(ti_slice)?;
                out.tool_name = name;
                out.tool_version = version;
            }
            (3, 2) => {
                out.project_root = Some(read_utf8_string(buf, &mut cursor)?);
            }
            _ => skip_wire_field(wire_type, buf, &mut cursor)?,
        }
    }
    Ok(())
}

fn decode_relationship(buf: &[u8]) -> Result<ScipProtoRelationship, ScipIngestError> {
    let mut cursor = 0usize;
    let mut rel = ScipProtoRelationship::default();
    while cursor < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut cursor)?;
        match (field_num, wire_type) {
            (1, 2) => rel.dst_symbol = read_utf8_string(buf, &mut cursor)?,
            (2, 0) => rel.is_reference = read_varint(buf, &mut cursor)? != 0,
            (3, 0) => rel.is_implementation = read_varint(buf, &mut cursor)? != 0,
            (4, 0) => rel.is_type_definition = read_varint(buf, &mut cursor)? != 0,
            (5, 0) => rel.is_definition = read_varint(buf, &mut cursor)? != 0,
            _ => skip_wire_field(wire_type, buf, &mut cursor)?,
        }
    }
    Ok(rel)
}

fn decode_symbol_info(buf: &[u8]) -> Result<ScipParsedSymbol, ScipIngestError> {
    let mut cursor = 0usize;
    let mut sym = ScipParsedSymbol {
        kind: default_symbol_kind(),
        ..Default::default()
    };
    while cursor < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut cursor)?;
        match (field_num, wire_type) {
            (1, 2) => sym.symbol = read_utf8_string(buf, &mut cursor)?,
            (3, 2) => sym.documentation.push(read_utf8_string(buf, &mut cursor)?),
            (4, 2) => {
                let rel_slice = read_len_slice(buf, &mut cursor)?;
                sym.relationships.push(decode_relationship(rel_slice)?);
            }
            (5, 0) => {
                let kind_id = read_varint(buf, &mut cursor)? as i32;
                sym.kind = scip_kind_id_to_name(kind_id).to_string();
            }
            (6, 2) => sym.display_name = read_utf8_string(buf, &mut cursor)?,
            (8, 2) => sym.enclosing_symbol = Some(read_utf8_string(buf, &mut cursor)?),
            _ => skip_wire_field(wire_type, buf, &mut cursor)?,
        }
    }
    if sym.symbol.starts_with("local ") && sym.kind == "UnspecifiedKind" {
        sym.kind = "Local".to_string();
    }
    Ok(sym)
}

fn decode_packed_int32(slice: &[u8], dst: &mut Vec<i32>) -> Result<(), ScipIngestError> {
    let mut c = 0usize;
    while c < slice.len() {
        let v = read_varint(slice, &mut c)? as i32;
        dst.push(v);
    }
    Ok(())
}

fn decode_occurrence(buf: &[u8]) -> Result<ScipParsedOccurrence, ScipIngestError> {
    let mut cursor = 0usize;
    let mut occ = ScipParsedOccurrence::default();
    while cursor < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut cursor)?;
        match (field_num, wire_type) {
            (1, 2) => {
                let packed = read_len_slice(buf, &mut cursor)?;
                decode_packed_int32(packed, &mut occ.range)?;
            }
            (1, 0) => {
                let v = read_varint(buf, &mut cursor)? as i32;
                occ.range.push(v);
            }
            (2, 2) => occ.symbol = read_utf8_string(buf, &mut cursor)?,
            (3, 0) => occ.symbol_roles = read_varint(buf, &mut cursor)? as i32,
            (7, 2) => {
                let packed = read_len_slice(buf, &mut cursor)?;
                decode_packed_int32(packed, &mut occ.enclosing_range)?;
            }
            (7, 0) => {
                let v = read_varint(buf, &mut cursor)? as i32;
                occ.enclosing_range.push(v);
            }
            _ => skip_wire_field(wire_type, buf, &mut cursor)?,
        }
    }
    Ok(occ)
}

fn decode_document(buf: &[u8]) -> Result<ScipParsedDocument, ScipIngestError> {
    let mut cursor = 0usize;
    let mut doc = ScipParsedDocument::default();
    while cursor < buf.len() {
        let (field_num, wire_type) = read_tag(buf, &mut cursor)?;
        match (field_num, wire_type) {
            (1, 2) => doc.relative_path = read_utf8_string(buf, &mut cursor)?,
            (2, 2) => {
                let occ_slice = read_len_slice(buf, &mut cursor)?;
                doc.occurrences.push(decode_occurrence(occ_slice)?);
            }
            (3, 2) => {
                let sym_slice = read_len_slice(buf, &mut cursor)?;
                doc.symbols.push(decode_symbol_info(sym_slice)?);
            }
            (4, 2) => doc.language = read_utf8_string(buf, &mut cursor)?,
            _ => skip_wire_field(wire_type, buf, &mut cursor)?,
        }
    }
    Ok(doc)
}

/// Pure-Rust wire-format decoder for Sourcegraph `scip.Index` (`index.scip`).
pub fn decode_scip_index_protobuf(bytes: &[u8]) -> Result<ScipParsedIndex, ScipIngestError> {
    if bytes.len() > MAX_SCIP_INDEX_BYTES {
        return Err(ScipIngestError::WireFormat(format!(
            "SCIP protobuf exceeds {} bytes limit",
            MAX_SCIP_INDEX_BYTES
        )));
    }
    let mut cursor = 0usize;
    let mut index = ScipParsedIndex::default();
    while cursor < bytes.len() {
        let (field_num, wire_type) = read_tag(bytes, &mut cursor)?;
        match (field_num, wire_type) {
            (1, 2) => {
                let meta_slice = read_len_slice(bytes, &mut cursor)?;
                decode_metadata(meta_slice, &mut index)?;
            }
            (2, 2) => {
                let doc_slice = read_len_slice(bytes, &mut cursor)?;
                index.documents.push(decode_document(doc_slice)?);
            }
            _ => skip_wire_field(wire_type, bytes, &mut cursor)?,
        }
    }
    Ok(index)
}

#[cfg(any(test, feature = "test-support"))]
fn push_varint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            break;
        }
        out.push(((v & 0x7F) as u8) | 0x80);
        v >>= 7;
    }
}

#[cfg(any(test, feature = "test-support"))]
fn push_tag(field_num: u32, wire_type: u32, out: &mut Vec<u8>) {
    push_varint(u64::from(field_num << 3) | u64::from(wire_type), out);
}

#[cfg(any(test, feature = "test-support"))]
fn push_bytes_field(field_num: u32, payload: &[u8], out: &mut Vec<u8>) {
    push_tag(field_num, 2, out);
    push_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

#[cfg(any(test, feature = "test-support"))]
fn push_string_field(field_num: u32, s: &str, out: &mut Vec<u8>) {
    if !s.is_empty() {
        push_bytes_field(field_num, s.as_bytes(), out);
    }
}

/// Pure-Rust wire-format encoder for `scip.Index` (`index.scip`), enabling zero-`protoc`
/// binary fixture generation in unit and CLI integration tests.
#[cfg(any(test, feature = "test-support"))]
pub fn encode_scip_index_protobuf(index: &ScipParsedIndex) -> Vec<u8> {
    let mut out = Vec::new();

    // 1: Metadata
    let mut meta_buf = Vec::new();
    if index.protocol_version != 0 {
        push_tag(1, 0, &mut meta_buf);
        push_varint(index.protocol_version as u32 as u64, &mut meta_buf);
    }
    if index.tool_name.is_some() || index.tool_version.is_some() {
        let mut ti_buf = Vec::new();
        if let Some(name) = &index.tool_name {
            push_string_field(1, name, &mut ti_buf);
        }
        if let Some(ver) = &index.tool_version {
            push_string_field(2, ver, &mut ti_buf);
        }
        push_bytes_field(2, &ti_buf, &mut meta_buf);
    }
    if let Some(root) = &index.project_root {
        push_string_field(3, root, &mut meta_buf);
    }
    if !meta_buf.is_empty() {
        push_bytes_field(1, &meta_buf, &mut out);
    }

    // 2: repeated Document
    for doc in &index.documents {
        let mut doc_buf = Vec::new();
        // Always write field 1 (relative_path) even if empty so round-trip fidelity holds,
        // and path validation tests can encode empty/traversal paths.
        push_bytes_field(1, doc.relative_path.as_bytes(), &mut doc_buf);
        push_string_field(4, &doc.language, &mut doc_buf);

        for occ in &doc.occurrences {
            let mut occ_buf = Vec::new();
            if !occ.range.is_empty() {
                let mut packed = Vec::new();
                for &v in &occ.range {
                    push_varint(v as i64 as u64, &mut packed);
                }
                push_bytes_field(1, &packed, &mut occ_buf);
            }
            push_string_field(2, &occ.symbol, &mut occ_buf);
            if occ.symbol_roles != 0 {
                push_tag(3, 0, &mut occ_buf);
                push_varint(occ.symbol_roles as i64 as u64, &mut occ_buf);
            }
            if !occ.enclosing_range.is_empty() {
                let mut packed = Vec::new();
                for &v in &occ.enclosing_range {
                    push_varint(v as i64 as u64, &mut packed);
                }
                push_bytes_field(7, &packed, &mut occ_buf);
            }
            push_bytes_field(2, &occ_buf, &mut doc_buf);
        }

        for sym in &doc.symbols {
            let mut sym_buf = Vec::new();
            push_string_field(1, &sym.symbol, &mut sym_buf);
            for d in &sym.documentation {
                push_string_field(3, d, &mut sym_buf);
            }
            for rel in &sym.relationships {
                let mut rel_buf = Vec::new();
                push_string_field(1, &rel.dst_symbol, &mut rel_buf);
                if rel.is_reference {
                    push_tag(2, 0, &mut rel_buf);
                    push_varint(1, &mut rel_buf);
                }
                if rel.is_implementation {
                    push_tag(3, 0, &mut rel_buf);
                    push_varint(1, &mut rel_buf);
                }
                if rel.is_type_definition {
                    push_tag(4, 0, &mut rel_buf);
                    push_varint(1, &mut rel_buf);
                }
                if rel.is_definition {
                    push_tag(5, 0, &mut rel_buf);
                    push_varint(1, &mut rel_buf);
                }
                push_bytes_field(4, &rel_buf, &mut sym_buf);
            }
            let kind_id = scip_kind_name_to_id(&sym.kind);
            if kind_id != 0 {
                push_tag(5, 0, &mut sym_buf);
                push_varint(kind_id, &mut sym_buf);
            }
            push_string_field(6, &sym.display_name, &mut sym_buf);
            if let Some(enc) = &sym.enclosing_symbol {
                push_string_field(8, enc, &mut sym_buf);
            }
            push_bytes_field(3, &sym_buf, &mut doc_buf);
        }

        push_bytes_field(2, &doc_buf, &mut out);
    }

    out
}

/// Parse a SCIP JSON test fixture into [`ScipParsedIndex`], enforcing `MAX_SCIP_INDEX_BYTES` (`#17`).
pub fn parse_scip_json_index(raw_json: &str) -> Result<ScipParsedIndex, ScipIngestError> {
    if raw_json.len() > MAX_SCIP_INDEX_BYTES {
        return Err(ScipIngestError::JsonFormat(format!(
            "SCIP JSON exceeds {} bytes limit",
            MAX_SCIP_INDEX_BYTES
        )));
    }
    serde_json::from_str::<ScipParsedIndex>(raw_json)
        .map_err(|e| ScipIngestError::JsonFormat(e.to_string()))
}

// ============================================================================
// Validation & Atomic `cortex_code.sqlite` Ingestion (`AC-04.2`, `MF-V32-04`)
// ============================================================================

fn normalize_validated_rel_path(raw: &str) -> Result<String, ScipIngestError> {
    validate_scip_relative_path(raw).map_err(|reason| ScipIngestError::InvalidPath {
        path: raw.to_string(),
        reason: reason.to_string(),
    })?;
    Ok(raw.to_string())
}

fn validate_dst_path(raw: &str) -> Result<String, ScipIngestError> {
    if raw == SCIP_EXTERNAL_FILE_SENTINEL {
        return Ok(SCIP_EXTERNAL_FILE_SENTINEL.to_string());
    }
    normalize_validated_rel_path(raw)
}

fn validate_symbol_len(sym: &str) -> Result<(), ScipIngestError> {
    if sym.is_empty() || sym.len() > 2048 {
        return Err(ScipIngestError::InvalidSymbol(format!(
            "SCIP symbol length {} outside 1..=2048 bytes",
            sym.len()
        )));
    }
    Ok(())
}

fn validate_rel_kind_str(raw: &str) -> Result<&'static str, ScipIngestError> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CALLS" => Ok("CALLS"),
        "IMPLEMENTS" => Ok("IMPLEMENTS"),
        "REFERENCES" => Ok("REFERENCES"),
        "TYPE_DEF" => Ok("TYPE_DEF"),
        "TYPE_REF" => Ok("TYPE_REF"),
        "EXPORTS" => Ok("EXPORTS"),
        other => Err(ScipIngestError::InvalidRelKind(other.to_string())),
    }
}

fn proto_rel_to_kinds(rel: &ScipProtoRelationship) -> Result<Vec<&'static str>, ScipIngestError> {
    if let Some(explicit) = &rel.rel_kind {
        return Ok(vec![validate_rel_kind_str(explicit)?]);
    }
    let mut kinds = Vec::new();
    if rel.is_implementation {
        kinds.push("IMPLEMENTS");
    }
    if rel.is_type_definition {
        kinds.push("TYPE_DEF");
    }
    if rel.is_definition {
        kinds.push("EXPORTS");
    }
    if rel.is_reference || kinds.is_empty() {
        kinds.push("REFERENCES");
    }
    Ok(kinds)
}

/// Classify a `ScipProtoRelationship` into SQLite/call-graph `rel_kind` labels (`H17`).
///
/// Since `scip.proto` `Relationship` has no `is_call` boolean (only `is_reference`,
/// `is_implementation`, `is_type_definition`, `is_definition`), an unqualified `is_reference`
/// relationship (`rel_kind: None`) is classified via [`classify_scip_occurrence_rel_kind`] so
/// callable-to-callable edges become `"CALLS"`, type targets become `"TYPE_REF"`, and
/// variable/field/constant targets remain `"REFERENCES"`. Explicit `rel_kind` overrides are
/// always preserved verbatim.
pub(crate) fn proto_rel_to_classified_kinds(
    src_sym: &str,
    src_kind: Option<&str>,
    rel: &ScipProtoRelationship,
    dst_kind: Option<&str>,
) -> Result<Vec<&'static str>, ScipIngestError> {
    if let Some(explicit) = &rel.rel_kind {
        return Ok(vec![validate_rel_kind_str(explicit)?]);
    }
    let mut kinds = Vec::new();
    if rel.is_implementation {
        kinds.push("IMPLEMENTS");
    }
    if rel.is_type_definition {
        kinds.push("TYPE_DEF");
    }
    if rel.is_definition {
        kinds.push("EXPORTS");
    }
    if rel.is_reference || kinds.is_empty() {
        let inferred = if kinds.is_empty() {
            classify_scip_occurrence_rel_kind(
                src_sym,
                src_kind,
                &rel.dst_symbol,
                dst_kind,
                0,
                false,
            )
        } else {
            "REFERENCES"
        };
        if !kinds.contains(&inferred) {
            kinds.push(inferred);
        }
    }
    Ok(kinds)
}

pub(crate) fn normalize_occ_range(range: &[i32]) -> (i64, i64, i64, i64) {
    match range {
        [sl, sc, ec] => {
            let s_line = i64::from((*sl).max(0));
            let s_col = i64::from((*sc).max(0));
            let e_col = i64::from((*ec).max(0));
            (s_line, s_col, s_line, e_col)
        }
        [sl, sc, el, ec, ..] => {
            let s_line = i64::from((*sl).max(0));
            let s_col = i64::from((*sc).max(0));
            let e_line = i64::from((*el).max(0)).max(s_line);
            let e_col = i64::from((*ec).max(0));
            (s_line, s_col, e_line, e_col)
        }
        _ => (0, 0, 0, 0),
    }
}

/// Return `true` iff `inner` SCIP occurrence span lies completely within `outer` `(line, col)` span.
pub(crate) fn range_contains_span(outer: &[i32], inner: &[i32]) -> bool {
    if outer.len() < 3 || inner.len() < 3 {
        return false;
    }
    let (osl, osc, oel, oec) = normalize_occ_range(outer);
    let (isl, isc, iel, iec) = normalize_occ_range(inner);
    (isl, isc) >= (osl, osc) && (iel, iec) <= (oel, oec)
}

fn is_scip_type_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Class"
            | "Struct"
            | "Interface"
            | "Trait"
            | "Protocol"
            | "TypeClass"
            | "Enum"
            | "Union"
            | "Type"
            | "TypeAlias"
            | "AssociatedType"
            | "TypeParameter"
    )
}

fn is_scip_callable_kind(kind: &str) -> bool {
    matches!(kind, "Function" | "Method" | "Constructor" | "Macro")
}

fn is_scip_non_callable_value_kind(kind: &str) -> bool {
    matches!(
        kind,
        "Field"
            | "Property"
            | "Variable"
            | "Constant"
            | "Parameter"
            | "Module"
            | "Namespace"
            | "Package"
            | "File"
            | "Local"
    )
}

fn symbol_descriptor_is_type(symbol: &str) -> bool {
    let s = symbol.trim();
    s.ends_with('#') || s.ends_with(']')
}

fn symbol_descriptor_is_callable(symbol: &str) -> bool {
    let s = symbol.trim();
    if s.ends_with("().") || s.ends_with("()") || s.ends_with('!') {
        return true;
    }
    if let Some(without_dot) = s.strip_suffix(").") {
        return without_dot
            .rsplit(['/', '#', ' ', ':'])
            .next()
            .is_some_and(|seg| seg.contains('('));
    }
    if let Some(without_paren) = s.strip_suffix(')') {
        return without_paren
            .rsplit(['/', '#', ' ', ':'])
            .next()
            .is_some_and(|seg| seg.contains('('));
    }
    false
}

/// Classify a non-definition SCIP occurrence inside an enclosing definition into a precise
/// `scip_relationships.rel_kind` (`CALLS`, `REFERENCES`, `TYPE_REF`, or `IMPLEMENTS`) (`H17`).
///
/// `IMPLEMENTS` requires an explicit SCIP `is_implementation` relationship (`is_impl_pair == true`)
/// so struct/class fields referencing a trait/interface type (`auth: Box<dyn AuthProvider>`)
/// classify accurately as `TYPE_REF` rather than bogus `IMPLEMENTS` edges.
pub(crate) fn classify_scip_occurrence_rel_kind(
    enc_sym: &str,
    enc_kind: Option<&str>,
    occ_sym: &str,
    occ_kind: Option<&str>,
    occ_roles: i32,
    is_impl_pair: bool,
) -> &'static str {
    if is_impl_pair {
        return "IMPLEMENTS";
    }

    let target_is_type = occ_kind.is_some_and(is_scip_type_kind)
        || (occ_kind.is_none_or(|k| {
            matches!(k, "UnspecifiedKind" | "Definition" | "Reference" | "Symbol")
        }) && symbol_descriptor_is_type(occ_sym));
    if target_is_type {
        return "TYPE_REF";
    }

    if (occ_roles & (SCIP_ROLE_WRITE_ACCESS | SCIP_ROLE_FORWARD_DEFINITION)) != 0 {
        return "REFERENCES";
    }

    if occ_kind.is_some_and(is_scip_non_callable_value_kind) {
        return "REFERENCES";
    }

    let enc_is_callable = enc_kind.is_some_and(is_scip_callable_kind)
        || (enc_kind.is_none_or(|k| matches!(k, "UnspecifiedKind" | "Definition" | "Symbol"))
            && symbol_descriptor_is_callable(enc_sym));
    let target_is_callable = occ_kind.is_some_and(is_scip_callable_kind)
        || (occ_kind.is_none_or(|k| {
            matches!(k, "UnspecifiedKind" | "Definition" | "Reference" | "Symbol")
        }) && symbol_descriptor_is_callable(occ_sym));

    if enc_is_callable && target_is_callable {
        "CALLS"
    } else {
        "REFERENCES"
    }
}

/// Atomically validate and ingest a parsed SCIP index into `cortex_code.sqlite` scoped to
/// `namespace` and tagged with `sensitivity` (`AC-04.2`, `MF-V32-04`, `#11`).
///
/// Pre-validates **every** document `relative_path` and explicit `dst_file_path` via
/// [`validate_scip_relative_path`] before opening the write transaction, guaranteeing
/// `0` partial rows if any poisoned path (`../`, `/abs`, `\`, NUL, `> 1024` B) is present.
/// Scopes stale-file deletion strictly to `(namespace, file_path)` so Repo B never overwrites
/// Repo A's symbols.
pub fn ingest_parsed_scip_index_for_namespace(
    conn: &Connection,
    namespace: &str,
    sensitivity: Sensitivity,
    index: &ScipParsedIndex,
    commit_sha: &str,
    indexed_at: &str,
) -> Result<ScipIngestSummary, ScipIngestError> {
    ingest_parsed_scip_index_for_namespace_with_prune(
        conn,
        namespace,
        sensitivity,
        index,
        commit_sha,
        indexed_at,
        false,
    )
}

type ValidatedScipPrepass = (Vec<String>, HashMap<String, String>, HashMap<String, String>);

fn prevalidate_scip_index_documents(
    conn: &Connection,
    namespace: &str,
    index: &ScipParsedIndex,
    prune_absent_files: bool,
) -> Result<ValidatedScipPrepass, ScipIngestError> {
    let mut validated_doc_paths = Vec::with_capacity(index.documents.len());
    let mut global_symbol_defs: HashMap<String, String> = HashMap::new();
    let mut global_symbol_kinds: HashMap<String, String> = HashMap::new();

    for doc in &index.documents {
        let rel_path = normalize_validated_rel_path(&doc.relative_path)?;
        for sym in &doc.symbols {
            validate_symbol_len(&sym.symbol)?;
            if !sym.symbol.starts_with("local ") {
                global_symbol_defs.entry(sym.symbol.clone()).or_insert_with(|| rel_path.clone());
                if sym.kind != "UnspecifiedKind" && sym.kind != "Reference" {
                    global_symbol_kinds.entry(sym.symbol.clone()).or_insert_with(|| sym.kind.clone());
                }
            }
            for r in &sym.relationships {
                validate_symbol_len(&r.dst_symbol)?;
                let _ = proto_rel_to_kinds(r)?;
                if let Some(dst_fp) = &r.dst_file_path {
                    let _ = validate_dst_path(dst_fp)?;
                }
            }
        }
        for occ in &doc.occurrences {
            if occ.symbol.is_empty() {
                continue;
            }
            validate_symbol_len(&occ.symbol)?;
            if (occ.symbol_roles & SCIP_ROLE_DEFINITION) != 0 && !occ.symbol.starts_with("local ") {
                global_symbol_defs.entry(occ.symbol.clone()).or_insert_with(|| rel_path.clone());
            }
        }
        for er in &doc.relationships {
            validate_symbol_len(&er.src_symbol)?;
            validate_symbol_len(&er.dst_symbol)?;
            let _ = validate_rel_kind_str(&er.rel_kind)?;
            if let Some(dst_fp) = &er.dst_file_path {
                let _ = validate_dst_path(dst_fp)?;
            }
        }
        validated_doc_paths.push(rel_path);
    }

    if !prune_absent_files {
        let mut existing_stmt = conn.prepare(
            "SELECT symbol, file_path, kind FROM scip_symbols \
             WHERE namespace = ?1 AND kind != 'Reference' AND symbol NOT LIKE 'local %'",
        )?;
        let rows = existing_stmt.query_map(params![namespace], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
        })?;
        for row in rows {
            let (sym, fp, kind) = row?;
            global_symbol_defs.entry(sym.clone()).or_insert(fp);
            if kind != "UnspecifiedKind" && kind != "Definition" {
                global_symbol_kinds.entry(sym).or_insert(kind);
            }
        }
    }
    Ok((validated_doc_paths, global_symbol_defs, global_symbol_kinds))
}

pub(crate) fn ingest_parsed_scip_index_for_namespace_with_prune(
    conn: &Connection,
    namespace: &str,
    sensitivity: Sensitivity,
    index: &ScipParsedIndex,
    commit_sha: &str,
    indexed_at: &str,
    prune_absent_files: bool,
) -> Result<ScipIngestSummary, ScipIngestError> {
    let (validated_doc_paths, global_symbol_defs, global_symbol_kinds) =
        prevalidate_scip_index_documents(conn, namespace, index, prune_absent_files)?;

    let scip_version = index
        .scip_version
        .clone()
        .or_else(|| {
            index.tool_name.as_ref().map(|n| match &index.tool_version {
                Some(v) => format!("{n}@{v} (proto:{})", index.protocol_version),
                None => format!("{n} (proto:{})", index.protocol_version),
            })
        })
        .unwrap_or_else(|| format!("scip-proto-{}", index.protocol_version));

    // Pass 2: Stage all validated symbols, stubs, occurrences, and edges into connection-local
    // `TEMP` tables outside any `main` write lock, then swap atomically in one `BEGIN IMMEDIATE`.
    let _stage_guard = crate::scip_stage::ScipTempStageGuard::create(conn)?;
    let mut explicit_syms_count = 0usize;
    let mut staged_occs_count = 0usize;

    {
        let stage_tx = conn.unchecked_transaction()?;
        {
            let mut stage_sym = stage_tx.prepare(
                "INSERT INTO temp._scip_stage_syms (
                     file_path, symbol, kind, display_name, doc_summary, sensitivity
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            let mut stage_stub = stage_tx.prepare(
                "INSERT INTO temp._scip_stage_stubs (
                     file_path, symbol, kind, display_name, sensitivity
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            let mut stage_occ = stage_tx.prepare(
                "INSERT INTO temp._scip_stage_occs (
                     file_path, symbol, start_line, start_col, end_line, end_col, role_flags
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            let mut stage_rel = stage_tx.prepare(
                "INSERT INTO temp._scip_stage_rels (
                     src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
                 ) VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;

            let resolve_dst_file =
                |src_file: &str, dst_sym: &str, explicit_opt: Option<&String>| -> String {
                    if let Some(exp) = explicit_opt {
                        return exp.clone();
                    }
                    if dst_sym.starts_with("local ") {
                        return src_file.to_string();
                    }
                    global_symbol_defs
                        .get(dst_sym)
                        .cloned()
                        .unwrap_or_else(|| SCIP_EXTERNAL_FILE_SENTINEL.to_string())
                };

            for (doc, rel_path) in index.documents.iter().zip(validated_doc_paths.iter()) {
                let doc_sensitivity = if crate::scip_prune::is_sensitive_scip_document_path(rel_path) {
                    sensitivity.inherit_max(Sensitivity::LocalOnly)
                } else {
                    sensitivity
                };
                let doc_sens_str = doc_sensitivity.as_str();
                for sym in &doc.symbols {
                    let display = derive_display_name(&sym.symbol, &sym.display_name);
                    if crate::scip_prune::is_synthetic_rust_slice_impl_symbol(
                        &sym.symbol,
                        &display,
                        &sym.kind,
                    ) {
                        continue;
                    }
                    let doc_summary = sanitize_scip_documentation(&sym.documentation);
                    stage_sym.execute(params![
                        rel_path,
                        &sym.symbol,
                        &sym.kind,
                        &display,
                        doc_summary,
                        doc_sens_str,
                    ])?;
                    explicit_syms_count += 1;
                }

                let mut doc_impl_pairs: HashSet<(&str, &str)> = HashSet::new();
                for sym in &doc.symbols {
                    for rel in &sym.relationships {
                        if rel.is_implementation
                            || rel
                                .rel_kind
                                .as_deref()
                                .is_some_and(|k| k.eq_ignore_ascii_case("IMPLEMENTS"))
                        {
                            doc_impl_pairs.insert((sym.symbol.as_str(), rel.dst_symbol.as_str()));
                        }
                    }
                }
                for er in &doc.relationships {
                    if er.rel_kind.eq_ignore_ascii_case("IMPLEMENTS") {
                        doc_impl_pairs.insert((er.src_symbol.as_str(), er.dst_symbol.as_str()));
                    }
                }

                let enclosing_defs: Vec<crate::scip_ingest_format::EnclosingDefSpan<'_>> = doc
                    .occurrences
                    .iter()
                    .filter(|o| {
                        !o.symbol.is_empty()
                            && !o.symbol.starts_with("local ")
                            && !is_scip_parameter_descriptor(&o.symbol)
                            && !crate::scip_prune::is_synthetic_rust_slice_impl_symbol(
                                &o.symbol, "", "",
                            )
                            && !global_symbol_kinds.get(&o.symbol).is_some_and(|k| {
                                matches!(
                                    k.as_str(),
                                    "Local" | "Parameter" | "TypeParameter" | "Field"
                                )
                            })
                            && (o.symbol_roles & SCIP_ROLE_DEFINITION) != 0
                            && o.enclosing_range.len() >= 3
                    })
                    .map(|o| {
                        (
                            o.symbol.as_str(),
                            o.enclosing_range.as_slice(),
                            normalize_occ_range(&o.enclosing_range),
                        )
                    })
                    .collect();

                for occ in &doc.occurrences {
                    if occ.symbol.is_empty()
                        || crate::scip_prune::is_synthetic_rust_slice_impl_symbol(&occ.symbol, "", "")
                    {
                        continue;
                    }
                    let stub_kind = if occ.symbol.starts_with("local ") {
                        "Local"
                    } else if is_scip_parameter_descriptor(&occ.symbol) {
                        "Parameter"
                    } else if (occ.symbol_roles & SCIP_ROLE_DEFINITION) != 0 {
                        "Definition"
                    } else {
                        "Reference"
                    };
                    let stub_display = derive_display_name(&occ.symbol, "");
                    stage_stub.execute(params![
                        rel_path,
                        &occ.symbol,
                        stub_kind,
                        &stub_display,
                        doc_sens_str,
                    ])?;

                    let (s_line, s_col, e_line, e_col) = normalize_occ_range(&occ.range);
                    stage_occ.execute(params![
                        rel_path,
                        &occ.symbol,
                        s_line,
                        s_col,
                        e_line,
                        e_col,
                        i64::from(occ.symbol_roles)
                    ])?;
                    staged_occs_count += 1;

                    if (occ.symbol_roles & SCIP_ROLE_DEFINITION) == 0
                        && !occ.symbol.starts_with("local ")
                    {
                        let occ_kind = global_symbol_kinds.get(&occ.symbol).map(String::as_str);
                        let innermost = select_innermost_enclosing_def(
                            &enclosing_defs,
                            &occ.symbol,
                            &occ.range,
                            range_contains_span,
                            |sym| {
                                global_symbol_kinds
                                    .get(sym)
                                    .map_or_else(|| symbol_descriptor_is_callable(sym), |k| is_scip_callable_kind(k))
                            },
                        );
                        if let Some(enc_sym) = innermost {
                            let enc_kind = global_symbol_kinds.get(enc_sym).map(String::as_str);
                            let is_impl_pair =
                                doc_impl_pairs.contains(&(enc_sym, occ.symbol.as_str()));
                            let rel_kind = classify_scip_occurrence_rel_kind(
                                enc_sym,
                                enc_kind,
                                &occ.symbol,
                                occ_kind,
                                occ.symbol_roles,
                                is_impl_pair,
                            );
                            let dst_fp = resolve_dst_file(rel_path, &occ.symbol, None);
                            stage_rel.execute(params![
                                rel_path,
                                enc_sym,
                                &dst_fp,
                                &occ.symbol,
                                rel_kind
                            ])?;
                        }
                    }
                }

                for sym in &doc.symbols {
                    let display = derive_display_name(&sym.symbol, &sym.display_name);
                    if crate::scip_prune::is_synthetic_rust_slice_impl_symbol(
                        &sym.symbol,
                        &display,
                        &sym.kind,
                    ) {
                        continue;
                    }
                    let src_kind = global_symbol_kinds
                        .get(&sym.symbol)
                        .map(String::as_str)
                        .or(Some(sym.kind.as_str()));
                    for rel in &sym.relationships {
                        let dst_fp = resolve_dst_file(
                            rel_path,
                            &rel.dst_symbol,
                            rel.dst_file_path.as_ref(),
                        );
                        let dst_kind =
                            global_symbol_kinds.get(&rel.dst_symbol).map(String::as_str);
                        for rk in
                            proto_rel_to_classified_kinds(&sym.symbol, src_kind, rel, dst_kind)?
                        {
                            stage_rel.execute(params![
                                rel_path,
                                &sym.symbol,
                                &dst_fp,
                                &rel.dst_symbol,
                                rk
                            ])?;
                        }
                    }
                }

                for er in &doc.relationships {
                    let stub_display = derive_display_name(&er.src_symbol, "");
                    stage_stub.execute(params![
                        rel_path,
                        &er.src_symbol,
                        "Symbol",
                        &stub_display,
                        doc_sens_str,
                    ])?;
                    let rk = validate_rel_kind_str(&er.rel_kind)?;
                    let dst_fp =
                        resolve_dst_file(rel_path, &er.dst_symbol, er.dst_file_path.as_ref());
                    stage_rel.execute(params![
                        rel_path,
                        &er.src_symbol,
                        &dst_fp,
                        &er.dst_symbol,
                        rk
                    ])?;
                }
            }
        }
        stage_tx.commit()?;
    }

    let counts = crate::scip_stage::commit_staged_scip_tables_immediate(
        conn,
        &crate::scip_stage::ScipSwapParams {
            namespace,
            scip_version: &scip_version,
            commit_sha,
            indexed_at,
            validated_doc_paths: &validated_doc_paths,
            prune_absent_files,
            explicit_syms_count,
            staged_occs_count,
        },
    )?;
    crate::db::bump_code_db_write_epoch();

    Ok(ScipIngestSummary {
        scip_version,
        commit_sha: commit_sha.to_string(),
        documents_ingested: validated_doc_paths.len(),
        symbols_upserted: counts.symbols_upserted,
        occurrences_upserted: counts.occurrences_upserted,
        relationships_upserted: counts.relationships_upserted,
    })
}

/// Decode a binary `index.scip` protobuf payload and ingest it scoped to `namespace` + `sensitivity`.
pub fn ingest_scip_protobuf_bytes_for_namespace(
    conn: &Connection,
    namespace: &str,
    sensitivity: Sensitivity,
    bytes: &[u8],
    commit_sha: &str,
    indexed_at: &str,
) -> Result<ScipIngestSummary, ScipIngestError> {
    let parsed = decode_scip_index_protobuf(bytes)?;
    ingest_parsed_scip_index_for_namespace(
        conn,
        namespace,
        sensitivity,
        &parsed,
        commit_sha,
        indexed_at,
    )
}

/// Parse a JSON SCIP fixture string and ingest it scoped to `namespace` + `sensitivity`.
pub fn ingest_scip_json_str_for_namespace(
    conn: &Connection,
    namespace: &str,
    sensitivity: Sensitivity,
    raw_json: &str,
    commit_sha: &str,
    indexed_at: &str,
) -> Result<ScipIngestSummary, ScipIngestError> {
    let parsed = parse_scip_json_index(raw_json)?;
    ingest_parsed_scip_index_for_namespace(
        conn,
        namespace,
        sensitivity,
        &parsed,
        commit_sha,
        indexed_at,
    )
}

/// Read an `index.scip` (or `.json` SCIP fixture) file from disk with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`,
/// auto-detect binary protobuf vs JSON fixture, validate all paths, and ingest scoped to `namespace` + `sensitivity`.
pub fn ingest_scip_file_nofollow_for_namespace(
    conn: &Connection,
    namespace: &str,
    sensitivity: Sensitivity,
    scip_path: &Path,
    commit_sha: &str,
    indexed_at: &str,
) -> Result<ScipIngestSummary, ScipIngestError> {
    crate::scip_prune::ingest_scip_file_nofollow_for_namespace_with_prune(
        conn,
        namespace,
        sensitivity,
        scip_path,
        commit_sha,
        indexed_at,
        false,
    )
}

/// Fast (`<= 15 ms` sub-budget) namespace- & egress-scoped 1-hop incoming & outgoing neighbor lookup
/// on `cortex_code.sqlite` for a set of changed workspace relative paths (`AC-04.1`, `#11`).
pub fn query_one_hop_neighbors_for_files_scoped(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    changed_files: &[String],
    limit: usize,
) -> rusqlite::Result<Vec<ScipNeighborHit>> {
    if changed_files.is_empty() || limit == 0 {
        return Ok(Vec::new());
    }

    let effective_egress = normalize_retrieval_egress(egress_mode);
    let mut hits = Vec::new();
    let mut seen = HashSet::new();

    let mut out_stmt = conn.prepare_cached(
        "SELECT r.src_file_path, r.src_symbol, r.dst_file_path, r.dst_symbol,
                COALESCE(dst.display_name, r.dst_symbol) AS dst_display, r.rel_kind
         FROM scip_relationships r
         JOIN scip_symbols src
           ON src.namespace = r.namespace
          AND src.file_path = r.src_file_path
          AND src.symbol = r.src_symbol
         LEFT JOIN scip_symbols dst
           ON dst.namespace = r.namespace
          AND dst.file_path = r.dst_file_path
          AND dst.symbol = r.dst_symbol
         WHERE r.namespace = ?1
           AND r.src_file_path = ?2
           AND (?3 = 'strictly_local' OR (
               src.sensitivity IN ('public', 'shareable')
               AND ((r.dst_file_path = '<external>' AND dst.sensitivity IS NULL)
                    OR dst.sensitivity IN ('public', 'shareable'))
           ))
         ORDER BY CASE WHEN r.dst_file_path = '<external>' THEN 1 ELSE 0 END,
                  r.dst_file_path, r.dst_symbol
         LIMIT ?4",
    )?;

    let mut in_stmt = conn.prepare_cached(
        "SELECT r.dst_file_path, r.dst_symbol, r.src_file_path, r.src_symbol,
                COALESCE(src.display_name, r.src_symbol) AS src_display, r.rel_kind
         FROM scip_relationships r
         JOIN scip_symbols src
           ON src.namespace = r.namespace
          AND src.file_path = r.src_file_path
          AND src.symbol = r.src_symbol
         LEFT JOIN scip_symbols dst
           ON dst.namespace = r.namespace
          AND dst.file_path = r.dst_file_path
          AND dst.symbol = r.dst_symbol
         WHERE r.namespace = ?1
           AND r.dst_file_path = ?2
           AND (?3 = 'strictly_local' OR (
               src.sensitivity IN ('public', 'shareable')
               AND dst.sensitivity IN ('public', 'shareable')
           ))
         LIMIT ?4",
    )?;

    let mut def_stmt = conn.prepare_cached(
        "SELECT file_path, symbol, display_name, kind
         FROM scip_symbols
         WHERE namespace = ?1
           AND file_path = ?2
           AND (?3 = 'strictly_local' OR sensitivity != 'local_only')
           AND kind != 'Reference'
           AND symbol NOT LIKE 'local %'
         LIMIT ?4",
    )?;

    for raw_cf in changed_files {
        if hits.len() >= limit {
            break;
        }
        let Ok(_) = validate_scip_relative_path(raw_cf) else {
            continue;
        };
        let rem_usize = limit - hits.len();
        let rem = rem_usize as i64;

        let mut out_batch = Vec::new();
        for row in out_stmt.query_map(params![namespace, raw_cf, effective_egress, rem], |r| {
            Ok(ScipNeighborHit {
                changed_file: r.get(0)?,
                changed_symbol: r.get(1)?,
                neighbor_file: r.get(2)?,
                neighbor_symbol: r.get(3)?,
                neighbor_display_name: r.get(4)?,
                rel_kind: r.get(5)?,
                direction: "outgoing".to_string(),
            })
        })? {
            out_batch.push(row?);
        }

        let mut in_batch = Vec::new();
        for row in in_stmt.query_map(params![namespace, raw_cf, effective_egress, rem], |r| {
            Ok(ScipNeighborHit {
                changed_file: r.get(0)?,
                changed_symbol: r.get(1)?,
                neighbor_file: r.get(2)?,
                neighbor_symbol: r.get(3)?,
                neighbor_display_name: r.get(4)?,
                rel_kind: r.get(5)?,
                direction: "incoming".to_string(),
            })
        })? {
            in_batch.push(row?);
        }

        // Balance outgoing and incoming edges so abundant `<external>` or stdlib outgoing edges
        // never starve workspace-internal incoming callers, while filling unused share seamlessly.
        let in_reserved = in_batch.len().min(rem_usize / 2);
        let out_quota = rem_usize.saturating_sub(in_reserved);
        let mut out_iter = out_batch.into_iter();
        let mut out_added = 0usize;
        for hit in out_iter.by_ref() {
            if hits.len() >= limit || out_added >= out_quota {
                break;
            }
            let key = (
                hit.changed_file.clone(),
                hit.neighbor_file.clone(),
                hit.neighbor_symbol.clone(),
                hit.direction.clone(),
            );
            if seen.insert(key) {
                hits.push(hit);
                out_added += 1;
            }
        }
        for hit in in_batch {
            if hits.len() >= limit {
                break;
            }
            let key = (
                hit.changed_file.clone(),
                hit.neighbor_file.clone(),
                hit.neighbor_symbol.clone(),
                hit.direction.clone(),
            );
            if seen.insert(key) {
                hits.push(hit);
            }
        }
        for hit in out_iter {
            if hits.len() >= limit {
                break;
            }
            let key = (
                hit.changed_file.clone(),
                hit.neighbor_file.clone(),
                hit.neighbor_symbol.clone(),
                hit.direction.clone(),
            );
            if seen.insert(key) {
                hits.push(hit);
            }
        }

        if hits.len() >= limit {
            break;
        }
        let rem_def = (limit - hits.len()) as i64;
        for row in def_stmt.query_map(params![namespace, raw_cf, effective_egress, rem_def], |r| {
            Ok(ScipNeighborHit {
                changed_file: r.get(0)?,
                changed_symbol: r.get(1)?,
                neighbor_file: r.get(0)?,
                neighbor_symbol: r.get(1)?,
                neighbor_display_name: r.get(2)?,
                rel_kind: r.get(3)?,
                direction: "defined".to_string(),
            })
        })? {
            let hit = row?;
            let key = (
                hit.changed_file.clone(),
                hit.neighbor_file.clone(),
                hit.neighbor_symbol.clone(),
                hit.direction.clone(),
            );
            if seen.insert(key) {
                hits.push(hit);
                if hits.len() >= limit {
                    break;
                }
            }
        }
    }

    Ok(hits)
}

/// Fast (`<= 15 ms` sub-budget) 1-hop incoming & outgoing neighbor lookup on `cortex_code.sqlite`
/// for a set of changed workspace relative paths (`AC-04.1` Tag Router & `AC-04.2`).
pub fn query_one_hop_neighbors_for_files(
    conn: &Connection,
    changed_files: &[String],
    limit: usize,
) -> rusqlite::Result<Vec<ScipNeighborHit>> {
    query_one_hop_neighbors_for_files_scoped(conn, "", "strictly_local", changed_files, limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{SqlitePool, search_code_symbols};

    #[test]
    fn scip_ingest_isolates_namespaces_same_file_path_and_egress_sensitivity() {
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");

        let idx_a = ScipParsedIndex {
            documents: vec![ScipParsedDocument {
                relative_path: "src/lib.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "cargo repo_a 0.1 alpha_secret_handler().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "alpha_secret_handler".to_string(),
                    documentation: vec!["Repo A local-only handler".to_string()],
                    ..Default::default()
                }],
                occurrences: vec![ScipParsedOccurrence {
                    range: vec![10, 0, 20],
                    enclosing_range: vec![10, 0, 20, 1],
                    symbol: "cargo repo_a 0.1 alpha_secret_handler().".to_string(),
                    symbol_roles: SCIP_ROLE_DEFINITION,
                }],
                relationships: vec![ScipExplicitRelationship {
                    src_symbol: "cargo repo_a 0.1 alpha_secret_handler().".to_string(),
                    dst_file_path: Some("<external>".to_string()),
                    dst_symbol: "std::env::var".to_string(),
                    rel_kind: "CALLS".to_string(),
                }],
            }],
            ..Default::default()
        };

        let idx_b = ScipParsedIndex {
            documents: vec![ScipParsedDocument {
                relative_path: "src/lib.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![ScipParsedSymbol {
                    symbol: "cargo repo_b 0.1 beta_public_handler().".to_string(),
                    kind: "Function".to_string(),
                    display_name: "beta_public_handler".to_string(),
                    documentation: vec!["Repo B shareable handler".to_string()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };

        ingest_parsed_scip_index_for_namespace(
            &conn,
            "ns-repo-a",
            Sensitivity::LocalOnly,
            &idx_a,
            "aaa111",
            "2026-11-18T00:00:00Z",
        )
        .expect("ingest repo A");

        // Ingesting Repo B with identical `src/lib.rs` MUST NOT wipe Repo A's symbols (`#11`)!
        ingest_parsed_scip_index_for_namespace(
            &conn,
            "ns-repo-b",
            Sensitivity::Shareable,
            &idx_b,
            "bbb222",
            "2026-11-18T00:01:00Z",
        )
        .expect("ingest repo B");

        let a_local =
            search_code_symbols(&conn, "ns-repo-a", "strictly_local", "alpha_secret_handler", 4)
                .expect("a local");
        assert_eq!(a_local.len(), 1);
        assert_eq!(a_local[0].display_name, "alpha_secret_handler");

        let a_cloud =
            search_code_symbols(&conn, "ns-repo-a", "cloud_llm", "alpha_secret_handler", 4)
                .expect("a cloud");
        assert!(a_cloud.is_empty(), "local_only SCIP symbol must not leak to cloud_llm");

        let b_cloud =
            search_code_symbols(&conn, "ns-repo-b", "cloud_llm", "beta_public_handler", 4)
                .expect("b cloud");
        assert_eq!(b_cloud.len(), 1);
        assert_eq!(b_cloud[0].display_name, "beta_public_handler");

        // Cross-namespace search returns empty.
        let b_cannot_see_a =
            search_code_symbols(&conn, "ns-repo-b", "strictly_local", "alpha_secret_handler", 4)
                .expect("cross ns");
        assert!(b_cannot_see_a.is_empty());

        // Per-namespace `scip_meta` isolation (`C4`): Repo B must NOT overwrite Repo A's metadata!
        let meta_a = crate::db::code_search::get_scip_meta_for_namespace(&conn, "ns-repo-a")
            .expect("meta A")
            .expect("repo A meta row");
        assert_eq!(meta_a.commit_sha, "aaa111");
        assert_eq!(meta_a.indexed_at, "2026-11-18T00:00:00Z");

        let meta_b = crate::db::code_search::get_scip_meta_for_namespace(&conn, "ns-repo-b")
            .expect("meta B")
            .expect("repo B meta row");
        assert_eq!(meta_b.commit_sha, "bbb222");
        assert_eq!(meta_b.indexed_at, "2026-11-18T00:01:00Z");

        // One-hop neighbor lookup also enforces namespace & egress_mode.
        let files = vec!["src/lib.rs".to_string()];
        assert!(
            query_one_hop_neighbors_for_files_scoped(&conn, "ns-repo-a", "cloud_llm", &files, 8)
                .expect("a cloud neigh")
                .is_empty()
        );
        assert!(
            !query_one_hop_neighbors_for_files_scoped(
                &conn,
                "ns-repo-a",
                "strictly_local",
                &files,
                8
            )
            .expect("a local neigh")
            .is_empty()
        );
    }

    #[test]
    fn scip_ingest_classifies_calls_references_type_ref_and_implements_accurately() {
        let pool = SqlitePool::open_code_in_memory(2).expect("code pool");
        let conn = pool.acquire().expect("conn");

        let sym_handler = "ts . app 1.0 `api.ts`/handler().";
        let sym_helper = "ts . app 1.0 `api.ts`/helper().";
        let sym_const = "ts . app 1.0 `api.ts`/MAX_LIMIT.";
        let sym_user_type = "ts . app 1.0 `api.ts`/User#";
        let sym_iface = "ts . app 1.0 `api.ts`/Repo#";
        let sym_impl = "ts . app 1.0 `api.ts`/PgRepo#";

        let index = ScipParsedIndex {
            documents: vec![ScipParsedDocument {
                relative_path: "src/api.ts".to_string(),
                language: "TypeScript".to_string(),
                symbols: vec![
                    ScipParsedSymbol {
                        symbol: sym_handler.to_string(),
                        kind: "Function".to_string(),
                        display_name: "handler".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: sym_helper.to_string(),
                        kind: "Function".to_string(),
                        display_name: "helper".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: sym_const.to_string(),
                        kind: "Constant".to_string(),
                        display_name: "MAX_LIMIT".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: sym_user_type.to_string(),
                        kind: "Struct".to_string(),
                        display_name: "User".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: sym_iface.to_string(),
                        kind: "Interface".to_string(),
                        display_name: "Repo".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: sym_impl.to_string(),
                        kind: "Class".to_string(),
                        display_name: "PgRepo".to_string(),
                        relationships: vec![ScipProtoRelationship {
                            dst_symbol: sym_iface.to_string(),
                            is_implementation: true,
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: "scip-rust cargo app 0.1.0 AuthProvider#".to_string(),
                        kind: "Trait".to_string(),
                        display_name: "AuthProvider".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: "scip-rust cargo app 0.1.0 PaymentService#".to_string(),
                        kind: "Struct".to_string(),
                        display_name: "PaymentService".to_string(),
                        ..Default::default()
                    },
                ],
                occurrences: vec![
                    ScipParsedOccurrence {
                        range: vec![1, 9, 16],
                        enclosing_range: vec![1, 0, 8, 1],
                        symbol: sym_handler.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    // Callable inside function -> CALLS
                    ScipParsedOccurrence {
                        range: vec![2, 4, 10],
                        enclosing_range: Vec::new(),
                        symbol: sym_helper.to_string(),
                        symbol_roles: SCIP_ROLE_READ_ACCESS,
                    },
                    // Write access to callable/var -> REFERENCES
                    ScipParsedOccurrence {
                        range: vec![3, 4, 13],
                        enclosing_range: Vec::new(),
                        symbol: sym_const.to_string(),
                        symbol_roles: SCIP_ROLE_READ_ACCESS,
                    },
                    // Type annotation inside function -> TYPE_REF
                    ScipParsedOccurrence {
                        range: vec![4, 10, 14],
                        enclosing_range: Vec::new(),
                        symbol: sym_user_type.to_string(),
                        symbol_roles: 0,
                    },
                    // Class with explicit `is_implementation: true` enclosing Interface -> IMPLEMENTS
                    ScipParsedOccurrence {
                        range: vec![10, 6, 12],
                        enclosing_range: vec![10, 0, 14, 1],
                        symbol: sym_impl.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    ScipParsedOccurrence {
                        range: vec![10, 24, 28],
                        enclosing_range: Vec::new(),
                        symbol: sym_iface.to_string(),
                        symbol_roles: 0,
                    },
                    // Struct field `auth: Box<dyn AuthProvider>` WITHOUT `is_implementation` -> TYPE_REF (NEVER IMPLEMENTS, `H17`)
                    ScipParsedOccurrence {
                        range: vec![20, 7, 21],
                        enclosing_range: vec![20, 0, 24, 1],
                        symbol: "scip-rust cargo app 0.1.0 PaymentService#".to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    ScipParsedOccurrence {
                        range: vec![21, 18, 30],
                        enclosing_range: Vec::new(),
                        symbol: "scip-rust cargo app 0.1.0 AuthProvider#".to_string(),
                        symbol_roles: 0,
                    },
                ],
                relationships: Vec::new(),
            }],
            ..Default::default()
        };

        ingest_parsed_scip_index_for_namespace(
            &conn,
            "ns-roles",
            Sensitivity::Shareable,
            &index,
            "ccc333",
            "2026-11-20T00:00:00Z",
        )
        .expect("ingest classified roles");

        let mut stmt = conn
            .prepare(
                "SELECT src_symbol, dst_symbol, rel_kind
                 FROM scip_relationships
                 WHERE namespace = 'ns-roles'
                 ORDER BY src_symbol, dst_symbol, rel_kind",
            )
            .expect("prepare rels");
        let rels: Vec<(String, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect");

        assert!(
            rels.contains(&(sym_handler.to_string(), sym_helper.to_string(), "CALLS".to_string())),
            "expected CALLS edge, got: {rels:?}"
        );
        assert!(
            rels.contains(&(sym_handler.to_string(), sym_const.to_string(), "REFERENCES".to_string())),
            "expected REFERENCES edge for constant, got: {rels:?}"
        );
        assert!(
            rels.contains(&(sym_handler.to_string(), sym_user_type.to_string(), "TYPE_REF".to_string())),
            "expected TYPE_REF edge for struct type, got: {rels:?}"
        );
        assert!(
            rels.contains(&(sym_impl.to_string(), sym_iface.to_string(), "IMPLEMENTS".to_string())),
            "expected IMPLEMENTS edge for class->interface with is_implementation=true, got: {rels:?}"
        );
        assert!(
            rels.contains(&(
                "scip-rust cargo app 0.1.0 PaymentService#".to_string(),
                "scip-rust cargo app 0.1.0 AuthProvider#".to_string(),
                "TYPE_REF".to_string()
            )),
            "struct field referencing trait must classify as TYPE_REF, got: {rels:?}"
        );
        assert!(
            !rels.contains(&(
                "scip-rust cargo app 0.1.0 PaymentService#".to_string(),
                "scip-rust cargo app 0.1.0 AuthProvider#".to_string(),
                "IMPLEMENTS".to_string()
            )),
            "struct field referencing trait MUST NEVER classify as IMPLEMENTS, got: {rels:?}"
        );
    }

    #[test]
    fn df314_03b_ingest_filters_synthetic_rust_slice_impl_symbols_without_fk_errors() {
        let pool = SqlitePool::open_code_in_memory(2).expect("open code pool");
        let conn = pool.acquire().expect("conn");

        let real_enum = "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/ProjectMarkerKind#";
        let synth_slice =
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/impl#[ProjectMarkerKind]";
        let synth_derived_bracket =
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/[AnonSlice]#";
        let real_method =
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/vec/impl#[`Vec<T, A>`]len().";

        let index = ScipParsedIndex {
            tool_name: Some("rust-analyzer".to_string()),
            tool_version: Some("0.4".to_string()),
            documents: vec![ScipParsedDocument {
                relative_path: "crates/cortex-cli/src/scip_runner/dirs.rs".to_string(),
                language: "rust".to_string(),
                symbols: vec![
                    ScipParsedSymbol {
                        symbol: real_enum.to_string(),
                        kind: "Enum".to_string(),
                        display_name: "ProjectMarkerKind".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: synth_slice.to_string(),
                        kind: "TypeAlias".to_string(),
                        display_name: "[ProjectMarkerKind]".to_string(),
                        relationships: vec![ScipProtoRelationship {
                            dst_symbol: real_enum.to_string(),
                            is_reference: true,
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: synth_derived_bracket.to_string(),
                        kind: "TypeAlias".to_string(),
                        display_name: String::new(),
                        relationships: vec![ScipProtoRelationship {
                            dst_symbol: real_enum.to_string(),
                            is_reference: true,
                            ..Default::default()
                        }],
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: real_method.to_string(),
                        kind: "Method".to_string(),
                        display_name: "len".to_string(),
                        ..Default::default()
                    },
                ],
                occurrences: vec![
                    ScipParsedOccurrence {
                        range: vec![1, 0, 10],
                        enclosing_range: vec![1, 0, 5, 1],
                        symbol: synth_slice.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    ScipParsedOccurrence {
                        range: vec![2, 0, 10],
                        enclosing_range: Vec::new(),
                        symbol: real_enum.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                ],
                relationships: Vec::new(),
            }],
            ..Default::default()
        };

        ingest_parsed_scip_index_for_namespace(
            &conn,
            "ns-synth",
            Sensitivity::Public,
            &index,
            "ddd444",
            "2026-12-06T00:00:00Z",
        )
        .expect("ingest should skip synthetic slice impl cleanly without FK errors");

        let mut stmt = conn
            .prepare("SELECT symbol FROM scip_symbols WHERE namespace = ?1 ORDER BY symbol ASC")
            .expect("prepare");
        let stored: Vec<String> = stmt
            .query_map(params!["ns-synth"], |r| r.get(0))
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect");

        assert!(stored.iter().any(|s| s == real_enum));
        assert!(stored.iter().any(|s| s == real_method));
        assert!(
            stored
                .iter()
                .all(|s| s != synth_slice && s != synth_derived_bracket),
            "synthetic slice-impl TypeAlias must be filtered at ingest: {stored:?}"
        );
    }

    #[test]
    fn derive_display_name_handles_impl_generics_params_disambiguators_and_backticks() {
        assert_eq!(
            derive_display_name(
                "rust-analyzer cargo cortex-core 3.19.0 db/impl#[SqlitePool]acquire().",
                ""
            ),
            "acquire"
        );
        assert_eq!(
            derive_display_name(
                "rust-analyzer cargo alloc 1.0.0 vec/impl#[`Vec<T, A>`]len().",
                ""
            ),
            "len"
        );
        assert_eq!(
            derive_display_name(
                "rust-analyzer cargo std 1.0.0 impl#[`std::vec::Vec<T>`]len().",
                ""
            ),
            "len"
        );
        assert_eq!(
            derive_display_name(
                "rust-analyzer cargo app 0.1.0 mod/impl#[Store][Display]fmt().",
                ""
            ),
            "fmt"
        );
        assert_eq!(
            derive_display_name(
                "rust-analyzer cargo cortex-cli 3.19.0 scip_runner/dirs/impl#[ProjectMarkerKind]",
                ""
            ),
            "[ProjectMarkerKind]"
        );
        assert_eq!(
            derive_display_name("scip-java maven pkg 1.0 Foo#bar(String, int).", ""),
            "bar"
        );
        assert_eq!(
            derive_display_name("scip-java maven pkg 1.0 Foo#bar(String[]).", ""),
            "bar"
        );
        assert_eq!(
            derive_display_name(
                "rust-analyzer cargo app 0.1.0 mod/verify_token().(user_id)",
                ""
            ),
            "user_id"
        );
        assert_eq!(
            derive_display_name("scip-typescript npm app 1.0 src/`my file.ts`/", ""),
            "my file.ts"
        );
        assert_eq!(
            derive_display_name("scip-ruby gem app 1.0 foo/bar:", ""),
            "bar"
        );
        assert_eq!(
            derive_display_name(
                "rust-analyzer cargo app 0.1.0 mod/impl#[MyType]Inner#method().",
                ""
            ),
            "method"
        );
    }

    #[test]
    fn scip_kind_mapping_covers_macro_methods_types_and_parameters() {
        assert_eq!(scip_kind_id_to_name(25), "Macro");
        assert_eq!(scip_kind_id_to_name(3), "AssociatedType");
        assert_eq!(scip_kind_id_to_name(42), "Protocol");
        assert_eq!(scip_kind_id_to_name(56), "TypeClass");
        assert_eq!(scip_kind_id_to_name(59), "Union");
        for method_id in [26, 66, 67, 68, 69, 70, 74, 76, 80] {
            assert_eq!(scip_kind_id_to_name(method_id), "Method");
        }
        for param_id in [37, 44, 52] {
            assert_eq!(scip_kind_id_to_name(param_id), "Parameter");
        }
        for field_id in [15, 77, 79] {
            assert_eq!(scip_kind_id_to_name(field_id), "Field");
        }
        for prop_id in [18, 41, 45, 81] {
            assert_eq!(scip_kind_id_to_name(prop_id), "Property");
        }
        assert_eq!(scip_kind_id_to_name(82), "Variable");
    }

    #[test]
    fn sanitize_scip_documentation_strips_signature_fences_dangling_headings_and_links() {
        // Leading signature fence dropped when prose entry follows.
        let ts_doc = vec![
            "```ts\nexport function verify(token: string): boolean\n```".to_string(),
            "Validates a signed JWT token against active keys.".to_string(),
        ];
        assert_eq!(
            sanitize_scip_documentation(&ts_doc).as_deref(),
            Some("Validates a signed JWT token against active keys.")
        );

        // Signature-only entry unwraps outer fence without leaking ```ts.
        let sig_only = vec!["```ts\nexport function verify(token: string): boolean\n```".to_string()];
        assert_eq!(
            sanitize_scip_documentation(&sig_only).as_deref(),
            Some("export function verify(token: string): boolean")
        );

        // Dangling `# Examples` above a 4-backtick fence is dropped; intra-doc links & footers cleaned.
        let rust_doc = vec![
            "Parse duration via [`Parser`](crate::Parser) and [`Mode`][mode_ref].\n\n\
             # Examples\n\n\
             ````rust\n\
             ```not_a_closer\n\
             parse(\"5s\");\n\
             ````\n\n\
             # Safety\n\n\
             Caller must pass valid UTF-8 and literal `[`]` inside ticks.\n\n\
             [mode_ref]: crate::Mode"
                .to_string(),
        ];
        let cleaned = sanitize_scip_documentation(&rust_doc).expect("cleaned doc");
        assert!(cleaned.contains("Parse duration via `Parser` and `Mode`."));
        assert!(!cleaned.contains("Examples:"));
        assert!(!cleaned.contains("parse(\"5s\")"));
        assert!(cleaned.contains("Safety: Caller must pass valid UTF-8 and literal `[`]` inside ticks."));
        assert!(!cleaned.contains("mode_ref"));

        // Signature fallback survives when sibling entry has only link-ref or fenced examples.
        let sig_plus_ref = vec![
            "```rust\npub fn verify(x: u8) -> bool\n```".to_string(),
            "[x]: crate::X".to_string(),
        ];
        assert_eq!(
            sanitize_scip_documentation(&sig_plus_ref).as_deref(),
            Some("pub fn verify(x: u8) -> bool")
        );

        // Unclosed fence still falls back to inner text instead of returning None.
        let unclosed = vec!["```rust\npub fn truncated_sig()".to_string()];
        assert_eq!(
            sanitize_scip_documentation(&unclosed).as_deref(),
            Some("pub fn truncated_sig()")
        );

        // Prose line starting with `[...]` and double-backtick literal link stay intact.
        let tricky_prose = vec![
            "[`Parser`] returns [`Error`]: E_INVALID\nUse ``[`Foo`](crate::Foo)`` syntax\n[ref]: https://example.test \"Title\""
                .to_string(),
        ];
        let tricky_clean = sanitize_scip_documentation(&tricky_prose).expect("tricky prose");
        assert!(tricky_clean.contains("`Parser` returns `Error`: E_INVALID"));
        assert!(tricky_clean.contains("Use ``[`Foo`](crate::Foo)`` syntax"));
        assert!(!tricky_clean.contains("example.test"));
    }

    #[test]
    fn enclosing_defs_picks_innermost_primary_and_ignores_closures_and_fields() {
        let pool = crate::db::SqlitePool::open_code_in_memory(1).expect("open");
        let conn = pool.acquire().expect("conn");

        let mod_sym = "rust-analyzer cargo app 0.1.0 auth/";
        let fn_sym = "rust-analyzer cargo app 0.1.0 auth/handle().";
        let closure_local = "local 3";
        let helper_sym = "rust-analyzer cargo app 0.1.0 auth/verify_sig().";
        let struct_sym = "rust-analyzer cargo app 0.1.0 auth/PaymentService#";
        let field_sym = "rust-analyzer cargo app 0.1.0 auth/PaymentService#provider.";
        let trait_sym = "rust-analyzer cargo app 0.1.0 auth/AuthProvider#";

        let index = ScipParsedIndex {
            documents: vec![ScipParsedDocument {
                relative_path: "src/auth.rs".to_string(),
                symbols: vec![
                    ScipParsedSymbol {
                        symbol: mod_sym.to_string(),
                        kind: "Module".to_string(),
                        display_name: "auth".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: fn_sym.to_string(),
                        kind: "Function".to_string(),
                        display_name: "handle".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: helper_sym.to_string(),
                        kind: "Function".to_string(),
                        display_name: "verify_sig".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: struct_sym.to_string(),
                        kind: "Struct".to_string(),
                        display_name: "PaymentService".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: field_sym.to_string(),
                        kind: "Field".to_string(),
                        display_name: "provider".to_string(),
                        ..Default::default()
                    },
                    ScipParsedSymbol {
                        symbol: trait_sym.to_string(),
                        kind: "Trait".to_string(),
                        display_name: "AuthProvider".to_string(),
                        ..Default::default()
                    },
                ],
                occurrences: vec![
                    // Outer module encloses everything.
                    ScipParsedOccurrence {
                        range: vec![0, 0, 10],
                        enclosing_range: vec![0, 0, 50, 0],
                        symbol: mod_sym.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    // Function inside module encloses closure + call.
                    ScipParsedOccurrence {
                        range: vec![5, 3, 9],
                        enclosing_range: vec![5, 0, 15, 1],
                        symbol: fn_sym.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    // Anonymous local closure inside function must NOT steal the call edge.
                    ScipParsedOccurrence {
                        range: vec![7, 10, 14],
                        enclosing_range: vec![7, 10, 10, 5],
                        symbol: closure_local.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    // Call inside closure -> attributes to `handle()` (NOT `auth/` and NOT `local 3`).
                    ScipParsedOccurrence {
                        range: vec![8, 8, 18],
                        enclosing_range: Vec::new(),
                        symbol: helper_sym.to_string(),
                        symbol_roles: SCIP_ROLE_READ_ACCESS,
                    },
                    // Struct enclosing a Field definition + trait type ref.
                    ScipParsedOccurrence {
                        range: vec![20, 7, 21],
                        enclosing_range: vec![20, 0, 25, 1],
                        symbol: struct_sym.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    // Field definition must NOT steal `TYPE_REF` away from `PaymentService#`.
                    ScipParsedOccurrence {
                        range: vec![21, 4, 12],
                        enclosing_range: vec![21, 4, 21, 40],
                        symbol: field_sym.to_string(),
                        symbol_roles: SCIP_ROLE_DEFINITION,
                    },
                    ScipParsedOccurrence {
                        range: vec![21, 22, 34],
                        enclosing_range: Vec::new(),
                        symbol: trait_sym.to_string(),
                        symbol_roles: 0,
                    },
                ],
                relationships: Vec::new(),
                ..Default::default()
            }],
            ..Default::default()
        };

        ingest_parsed_scip_index_for_namespace(
            &conn,
            "ns-inner",
            Sensitivity::Public,
            &index,
            "eee555",
            "2026-12-21T00:00:00Z",
        )
        .expect("ingest nested defs");

        let mut stmt = conn
            .prepare(
                "SELECT src_symbol, dst_symbol, rel_kind
                 FROM scip_relationships
                 WHERE namespace = 'ns-inner'
                 ORDER BY src_symbol, dst_symbol, rel_kind",
            )
            .expect("prepare");
        let edges: Vec<(String, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect");

        assert!(
            edges.contains(&(fn_sym.to_string(), helper_sym.to_string(), "CALLS".to_string())),
            "closure call must attribute to enclosing function: {edges:?}"
        );
        assert!(
            !edges.iter().any(|(src, dst, _)| src == mod_sym && dst == helper_sym),
            "outer module must not absorb inner function calls: {edges:?}"
        );
        assert!(
            !edges.iter().any(|(src, _, _)| src == closure_local),
            "anonymous local closure must not own attributed edges: {edges:?}"
        );
        assert!(
            edges.contains(&(
                struct_sym.to_string(),
                trait_sym.to_string(),
                "TYPE_REF".to_string()
            )),
            "field type ref must attribute to enclosing struct: {edges:?}"
        );
    }
}
