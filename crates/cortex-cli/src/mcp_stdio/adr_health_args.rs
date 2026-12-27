//! Strict argument parsing, exact-workspace namespace validation, `cloud_llm` host-path
//! sanitization, bounded response framing (`<= 128` findings, `<= 256 KiB`), and anchored
//! JSON-RPC error mapping for `cortex_adr_health` (`ADR-20261223-98F827`).

#![forbid(unsafe_code)]

use super::McpBridgeConfig;
use super::dispatch::{tool_ok, validate_allowed_argument_keys};
use super::framing::jsonrpc_err;
use super::{JSONRPC_INTERNAL_ERROR, JSONRPC_INVALID_PARAMS, JSONRPC_PERMISSION_DENIED};
use crate::ipc::{AdrHealthRequest, AdrHealthResponse, IpcResponse, current_euid};
use cortex_core::adr_health::AdrHealthSeverity;
use cortex_core::util::truncate_utf8_bytes_ellipsis;
use serde_json::{Value, json};
use std::cmp::Reverse;
use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};

/// Hard cap on findings returned in an MCP / UDS `AdrHealthResponse`.
pub(crate) const MAX_MCP_ADR_HEALTH_FINDINGS: usize = 128;

/// Conservative serialized `IpcResponse::AdrHealth` wire-frame ceiling (`256 KiB < 1 MiB`).
pub(crate) const MAX_ADR_HEALTH_PAYLOAD_BYTES: usize = 256 * 1024;

/// Maximum UTF-8 byte length per individual finding message or summary detail string (`2 KiB`).
pub(crate) const MAX_ADR_HEALTH_TEXT_BYTES: usize = 2048;

/// Maximum byte length of a `cortex_adr_health` `namespace` argument.
pub(crate) const MAX_ADR_HEALTH_NAMESPACE_BYTES: usize = 256;

const MAX_FINDING_CODE_BYTES: usize = 128;
const MAX_FINDING_UID_BYTES: usize = 256;
const MAX_FINDING_PATH_BYTES: usize = 512;

const ADR_HEALTH_ALLOWED_KEYS: &[&str] = &["strict", "namespace"];

const PERMISSION_CODES: &[&str] = &[
    "POLICY_TAMPER_DETECTED",
    "POLICY_EGRESS_DENIED",
    "NAMESPACE_BOLA_DENIED",
    "PERMISSION_DENIED",
];
const INVALID_PARAMS_CODES: &[&str] = &["CLI_USAGE_ERROR", "INVALID_PARAMS", "INVALID_REQUEST"];
const INTERNAL_CODES: &[&str] = &["ADR_HEALTH_BACKEND_ERROR", "TimedOut", "TransportError"];

/// Candidate host directory / DB file prefixes redacted under `cloud_llm` egress.
#[derive(Default, Clone, Copy)]
pub(crate) struct HostPathSanitizeCtx<'a> {
    pub cortex_home: Option<&'a Path>,
    pub workspace: Option<&'a Path>,
    pub home_override: Option<&'a Path>,
    pub db_path: Option<&'a Path>,
    pub code_db_path: Option<&'a Path>,
}

/// Strictly parse MCP `cortex_adr_health` arguments (`additionalProperties: false`).
pub(crate) fn parse_adr_health_call_args(args: &Value) -> Result<AdrHealthRequest, String> {
    validate_allowed_argument_keys(args, ADR_HEALTH_ALLOWED_KEYS, "cortex_adr_health")?;
    let strict = match args.get("strict") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("cortex_adr_health `strict` must be a boolean".to_string()),
    };
    let namespace = match args.get("namespace") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            if s.len() > MAX_ADR_HEALTH_NAMESPACE_BYTES || s.chars().any(char::is_control) {
                return Err(format!(
                    "cortex_adr_health `namespace` must be <= {MAX_ADR_HEALTH_NAMESPACE_BYTES} bytes with no control characters"
                ));
            }
            Some(s.clone())
        }
        Some(_) => return Err("cortex_adr_health `namespace` must be a string".to_string()),
    };
    Ok(AdrHealthRequest { strict, namespace })
}

/// Enforce exact-workspace namespace confinement for `cortex_adr_health`: accepts only `None`,
/// `Some("")`, or exact `bound_namespace`; rejects `<bound_ns>::*`, oversized, or control-char
/// namespaces with `CLI_USAGE_ERROR` and foreign namespaces with `NAMESPACE_BOLA_DENIED`.
pub(crate) fn validate_exact_workspace_namespace(
    bound_namespace: &str,
    requested: Option<&str>,
) -> Result<(), (&'static str, String)> {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(());
    };
    if raw.len() > MAX_ADR_HEALTH_NAMESPACE_BYTES || raw.chars().any(char::is_control) {
        return Err((
            "CLI_USAGE_ERROR",
            format!(
                "cortex_adr_health `namespace` must be <= {MAX_ADR_HEALTH_NAMESPACE_BYTES} bytes with no control characters"
            ),
        ));
    }
    if raw == bound_namespace {
        return Ok(());
    }
    if raw
        .strip_prefix(bound_namespace)
        .is_some_and(|rest| rest.starts_with("::"))
    {
        let preview = cap_text_bytes(raw, 64);
        return Err((
            "CLI_USAGE_ERROR",
            format!(
                "cortex_adr_health is workspace-root-scoped to `{bound_namespace}`; sub-namespace `{preview}` is not supported"
            ),
        ));
    }
    Err((
        "NAMESPACE_BOLA_DENIED",
        "requested namespace is outside authenticated workspace boundary".to_string(),
    ))
}

/// UTF-8-safe cap guaranteeing the returned string is strictly `<= max_bytes`.
fn cap_text_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        s.to_string()
    } else if max_bytes <= 3 {
        truncate_utf8_bytes_ellipsis(s, 0)
            .chars()
            .take(max_bytes)
            .collect()
    } else {
        truncate_utf8_bytes_ellipsis(s, max_bytes - 3)
    }
}

/// UTF-8-safe cap guaranteeing the returned string is strictly `<= MAX_ADR_HEALTH_TEXT_BYTES` (`2 KiB`).
pub(crate) fn cap_text_2kib(s: &str) -> String {
    cap_text_bytes(s, MAX_ADR_HEALTH_TEXT_BYTES)
}

fn sqlite_uri_percent_encode_path(s: &str) -> Option<String> {
    if !s.bytes().any(|b| matches!(b, b' ' | b'%' | b'?' | b'#')) {
        return None;
    }
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3F"),
            '#' => out.push_str("%23"),
            ' ' => out.push_str("%20"),
            other => out.push(other),
        }
    }
    Some(out)
}

#[cfg(target_os = "macos")]
fn macos_private_alias(s: &str) -> Option<String> {
    let low = s.to_ascii_lowercase();
    for (priv_p, pub_p) in [
        ("/private/var/", "/var/"),
        ("/private/tmp/", "/tmp/"),
        ("/private/etc/", "/etc/"),
    ] {
        if low.starts_with(priv_p) {
            return Some(format!("{pub_p}{}", &s[priv_p.len()..]));
        }
        if low.starts_with(pub_p) {
            return Some(format!("{priv_p}{}", &s[pub_p.len()..]));
        }
    }
    for (priv_eq, pub_eq) in [
        ("/private/var", "/var"),
        ("/private/tmp", "/tmp"),
        ("/private/etc", "/etc"),
    ] {
        if low == priv_eq {
            return Some(pub_eq.to_string());
        }
        if low == pub_eq {
            return Some(priv_eq.to_string());
        }
    }
    None
}

fn push_prefix_variants(
    map: &mut HashMap<String, (&'static str, u8)>,
    path: &Path,
    placeholder: &'static str,
    priority: u8,
) {
    let mut cands: Vec<String> = vec![path.to_string_lossy().into_owned()];
    if let Ok(canon) = std::fs::canonicalize(path) {
        let cs = canon.to_string_lossy().into_owned();
        if !cands.contains(&cs) {
            cands.push(cs);
        }
    }
    #[cfg(target_os = "macos")]
    {
        let extra: Vec<String> = cands.iter().filter_map(|s| macos_private_alias(s)).collect();
        for e in extra {
            if !cands.contains(&e) {
                cands.push(e);
            }
        }
    }
    let encoded: Vec<String> = cands
        .iter()
        .filter_map(|s| sqlite_uri_percent_encode_path(s))
        .collect();
    cands.extend(encoded);

    for cand in cands {
        let norm = cand.trim_end_matches('/');
        if norm.len() < 2 {
            continue;
        }
        #[cfg(target_os = "macos")]
        let key = norm.to_ascii_lowercase();
        #[cfg(not(target_os = "macos"))]
        let key = norm.to_string();
        map.entry(key)
            .and_modify(|existing| {
                if priority > existing.1 {
                    *existing = (placeholder, priority);
                }
            })
            .or_insert((placeholder, priority));
    }
}

#[inline]
fn is_path_prefix_leading_boundary(bytes: &[u8], start: usize) -> bool {
    if start == 0 {
        return true;
    }
    let prev = bytes[start - 1];
    if !prev.is_ascii_alphanumeric() && !matches!(prev, b'_' | b'-' | b'.' | b'/' | b'\\') {
        return true;
    }
    let before = &bytes[..start];
    if before.len() >= 7 && before[before.len() - 7..].eq_ignore_ascii_case(b"file://") {
        return true;
    }
    before.len() >= 16 && before[before.len() - 16..].eq_ignore_ascii_case(b"file://localhost")
}

#[inline]
fn is_path_prefix_trailing_boundary(bytes: &[u8], end: usize) -> bool {
    match bytes.get(end).copied() {
        None | Some(b'/') | Some(b'\\') => true,
        Some(b'.') => {
            if bytes.get(end..end + 3) == Some(b"...") {
                return true;
            }
            !matches!(
                bytes.get(end + 1).copied(),
                Some(n) if n.is_ascii_alphanumeric() || matches!(n, b'_' | b'-' | b'.' | b'/' | b'\\')
            )
        }
        Some(b) => !b.is_ascii_alphanumeric() && !matches!(b, b'_' | b'-'),
    }
}

fn replace_path_prefix_bounded(input: &str, prefix: &str, placeholder: &str) -> String {
    if prefix.is_empty() {
        return input.to_string();
    }
    #[cfg(target_os = "macos")]
    let haystack_owned = input.to_ascii_lowercase();
    #[cfg(target_os = "macos")]
    let haystack: &str = &haystack_owned;
    #[cfg(not(target_os = "macos"))]
    let haystack: &str = input;

    if !haystack.contains(prefix) {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let plen = prefix.len();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while let Some(rel) = haystack[cursor..].find(prefix) {
        let start = cursor + rel;
        let end = start + plen;
        let before_ok = is_path_prefix_leading_boundary(bytes, start);
        let after_ok = is_path_prefix_trailing_boundary(bytes, end);
        if before_ok && after_ok {
            out.push_str(&input[cursor..start]);
            out.push_str(placeholder);
            cursor = end;
        } else {
            out.push_str(&input[cursor..end]);
            cursor = end;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

/// Redact raw `$CORTEX_HOME`, `$WORKSPACE`, custom `$CORTEX_DB`/`$CORTEX_CODE_DB` (and parents),
/// and `$HOME` host directory prefixes (resolving `$HOME` via override -> `HOME` env ->
/// `cortex_sys::uid::home_dir_for_uid` for `launchd` environments) longest-prefix-first for
/// `cloud_llm` diagnostics.
pub(crate) fn sanitize_host_paths_for_cloud_llm(text: &str, ctx: HostPathSanitizeCtx<'_>) -> String {
    let mut map: HashMap<String, (&'static str, u8)> = HashMap::new();
    if let Some(ch) = ctx.cortex_home {
        push_prefix_variants(&mut map, ch, "$CORTEX_HOME", 5);
    }
    if let Some(ws) = ctx.workspace {
        push_prefix_variants(&mut map, ws, "$WORKSPACE", 4);
    }
    if let Some(db) = ctx.db_path {
        push_prefix_variants(&mut map, db, "$CORTEX_DB", 3);
        if let Some(parent) = db.parent().filter(|p| !p.as_os_str().is_empty()) {
            push_prefix_variants(&mut map, parent, "$CORTEX_DB_DIR", 2);
        }
    }
    if let Some(cdb) = ctx.code_db_path {
        push_prefix_variants(&mut map, cdb, "$CORTEX_CODE_DB", 3);
        if let Some(parent) = cdb.parent().filter(|p| !p.as_os_str().is_empty()) {
            push_prefix_variants(&mut map, parent, "$CORTEX_CODE_DB_DIR", 2);
        }
    }
    if let Some(h) = ctx.home_override {
        push_prefix_variants(&mut map, h, "$HOME", 1);
    }
    if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        push_prefix_variants(&mut map, Path::new(&h), "$HOME", 1);
    }
    if let Some(h) = cortex_sys::uid::home_dir_for_uid(current_euid()) {
        push_prefix_variants(&mut map, &h, "$HOME", 1);
    }
    let mut entries: Vec<(String, &'static str)> = map
        .into_iter()
        .map(|(k, (placeholder, _))| (k, placeholder))
        .collect();
    entries.sort_by(|a, b| Reverse(a.0.len()).cmp(&Reverse(b.0.len())).then_with(|| a.0.cmp(&b.0)));

    let mut out = text.to_string();
    for (prefix, placeholder) in entries {
        out = replace_path_prefix_bounded(&out, &prefix, placeholder);
    }
    out
}

fn severity_sort_rank(sev: AdrHealthSeverity) -> u8 {
    match sev {
        AdrHealthSeverity::Error => 0,
        AdrHealthSeverity::Warning => 1,
        AdrHealthSeverity::Info => 2,
    }
}

fn serialized_adr_health_wire_len(resp: &AdrHealthResponse) -> usize {
    serde_json::to_vec(&IpcResponse::AdrHealth(resp.clone()))
        .map(|v| v.len())
        .unwrap_or(usize::MAX)
}

const MAX_MCP_ADR_HEALTH_BADGES: usize = 256;
const MAX_BADGE_RULE_ID_BYTES: usize = 128;

fn sanitize_and_cap_enforcement_badges(
    resp: &mut AdrHealthResponse,
    is_cloud_llm: bool,
    ctx: HostPathSanitizeCtx<'_>,
) {
    for badge in &mut resp.report.enforcement_badges {
        if is_cloud_llm {
            badge.uid = sanitize_host_paths_for_cloud_llm(&badge.uid, ctx);
        }
        badge.uid = cap_text_bytes(&badge.uid, MAX_FINDING_UID_BYTES);
        badge.badge = cap_text_bytes(&badge.badge, MAX_FINDING_CODE_BYTES);
        badge.status = cap_text_bytes(&badge.status, MAX_FINDING_CODE_BYTES);
        for r in &mut badge.enforcing_rules {
            if is_cloud_llm {
                *r = sanitize_host_paths_for_cloud_llm(r, ctx);
            }
            *r = cap_text_bytes(r, MAX_BADGE_RULE_ID_BYTES);
        }
        for r in &mut badge.advisory_rules {
            if is_cloud_llm {
                *r = sanitize_host_paths_for_cloud_llm(r, ctx);
            }
            *r = cap_text_bytes(r, MAX_BADGE_RULE_ID_BYTES);
        }
    }
    resp.report.enforcement_badges.sort_by(|a, b| a.uid.cmp(&b.uid));
    if resp.report.enforcement_badges.len() > MAX_MCP_ADR_HEALTH_BADGES {
        resp.report.enforcement_badges.truncate(MAX_MCP_ADR_HEALTH_BADGES);
    }
}

fn truncate_enforcement_badges_to_wire_budget(resp: &mut AdrHealthResponse) {
    if !resp.report.enforcement_badges.is_empty()
        && serialized_adr_health_wire_len(resp) > MAX_ADR_HEALTH_PAYLOAD_BYTES
    {
        let full_badges = std::mem::take(&mut resp.report.enforcement_badges);
        let mut lo = 0usize;
        let mut hi = full_badges.len();
        let mut best = 0usize;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            resp.report.enforcement_badges = full_badges[..mid].to_vec();
            if serialized_adr_health_wire_len(resp) <= MAX_ADR_HEALTH_PAYLOAD_BYTES {
                best = mid;
                lo = mid + 1;
            } else if mid == 0 {
                best = 0;
                break;
            } else {
                hi = mid - 1;
            }
        }
        resp.report.enforcement_badges = full_badges[..best].to_vec();
    }
}

/// Sanitize (`cloud_llm` host paths), defensively sort findings, cap every field UTF-8-safely
/// (`message <= 2 KiB`, `uid`/`related_uid <= 256 B`, `path <= 512 B`, `code <= 128 B`), and
/// enforce the bounded findings (`<= 128`), badges (`<= 256`), and full wire-frame (`<= 256 KiB`)
/// ceiling while preserving exact untruncated `report.summary` counts, `report.ok`, and `>= 1` finding.
pub(crate) fn finalize_adr_health_response(
    mut resp: AdrHealthResponse,
    is_cloud_llm: bool,
    ctx: HostPathSanitizeCtx<'_>,
) -> AdrHealthResponse {
    if is_cloud_llm {
        if let Some(d) = resp.report.summary.db_detail.take() {
            resp.report.summary.db_detail = Some(sanitize_host_paths_for_cloud_llm(&d, ctx));
        }
        if let Some(d) = resp.report.summary.scip_detail.take() {
            resp.report.summary.scip_detail = Some(sanitize_host_paths_for_cloud_llm(&d, ctx));
        }
        for f in &mut resp.report.findings {
            f.message = sanitize_host_paths_for_cloud_llm(&f.message, ctx);
            if let Some(p) = f.path.take() {
                f.path = Some(sanitize_host_paths_for_cloud_llm(&p, ctx));
            }
        }
    }

    if let Some(d) = resp.report.summary.db_detail.take() {
        resp.report.summary.db_detail = Some(cap_text_2kib(&d));
    }
    if let Some(d) = resp.report.summary.scip_detail.take() {
        resp.report.summary.scip_detail = Some(cap_text_2kib(&d));
    }
    for f in &mut resp.report.findings {
        f.code = cap_text_bytes(&f.code, MAX_FINDING_CODE_BYTES);
        if let Some(u) = f.uid.take() {
            f.uid = Some(cap_text_bytes(&u, MAX_FINDING_UID_BYTES));
        }
        if let Some(ru) = f.related_uid.take() {
            f.related_uid = Some(cap_text_bytes(&ru, MAX_FINDING_UID_BYTES));
        }
        if let Some(p) = f.path.take() {
            f.path = Some(cap_text_bytes(&p, MAX_FINDING_PATH_BYTES));
        }
        f.message = cap_text_2kib(&f.message);
    }

    resp.report.findings.sort_by(|a, b| {
        severity_sort_rank(a.severity)
            .cmp(&severity_sort_rank(b.severity))
            .then_with(|| a.code.cmp(&b.code))
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.uid.cmp(&b.uid))
            .then_with(|| a.related_uid.cmp(&b.related_uid))
            .then_with(|| a.message.cmp(&b.message))
    });

    let original_len = resp.report.findings.len();
    resp.total_findings_before_cap = original_len;
    if resp.report.findings.len() > MAX_MCP_ADR_HEALTH_FINDINGS {
        resp.report.findings.truncate(MAX_MCP_ADR_HEALTH_FINDINGS);
    }
    resp.findings_truncated = resp.report.findings.len() < original_len;

    sanitize_and_cap_enforcement_badges(&mut resp, is_cloud_llm, ctx);

    if resp.report.findings.len() > 1
        && serialized_adr_health_wire_len(&resp) > MAX_ADR_HEALTH_PAYLOAD_BYTES
    {
        let full_findings = std::mem::take(&mut resp.report.findings);
        resp.findings_truncated = true;
        let mut lo = 1usize;
        let mut hi = full_findings.len() - 1;
        let mut best = 1usize;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            resp.report.findings = full_findings[..mid].to_vec();
            if serialized_adr_health_wire_len(&resp) <= MAX_ADR_HEALTH_PAYLOAD_BYTES {
                best = mid;
                lo = mid + 1;
            } else if mid == 1 {
                best = 1;
                break;
            } else {
                hi = mid - 1;
            }
        }
        resp.report.findings = full_findings[..best].to_vec();
    }

    truncate_enforcement_badges_to_wire_budget(&mut resp);

    if !resp.report.findings.is_empty()
        && serialized_adr_health_wire_len(&resp) > MAX_ADR_HEALTH_PAYLOAD_BYTES
    {
        resp.report.findings[0].message = cap_text_bytes(&resp.report.findings[0].message, 256);
    }

    resp
}

/// Format a finalized `AdrHealthResponse` into a standard MCP `tools/call` success envelope.
pub(crate) fn adr_health_tool_ok(id: Value, resp: &AdrHealthResponse) -> Value {
    let rendered = serde_json::to_string(resp).unwrap_or_else(|_| "{}".to_string());
    let structured = serde_json::to_value(resp).unwrap_or(Value::Null);
    tool_ok(id, rendered, structured)
}

/// Sanitize raw host paths in an MCP JSON-RPC `/error/message` under `cloud_llm` egress.
pub(crate) fn sanitize_jsonrpc_error_for_cloud_llm(
    mut reply: Value,
    cfg: &McpBridgeConfig,
) -> Value {
    if cfg.effective_egress_mode() != "strictly_local"
        && let Some(msg) = reply.pointer("/error/message").and_then(Value::as_str)
    {
        let ch_env = std::env::var_os("CORTEX_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let sock_parent = cfg.socket_path.parent();
        let ctx = HostPathSanitizeCtx {
            cortex_home: ch_env.as_deref().or(sock_parent),
            workspace: Some(&cfg.workspace_dir),
            home_override: None,
            db_path: None,
            code_db_path: None,
        };
        let clean = sanitize_host_paths_for_cloud_llm(msg, ctx);
        if let Some(slot) = reply.pointer_mut("/error/message") {
            *slot = Value::String(clean);
        }
    }
    reply
}

fn extract_leading_anchored_code(msg: &str) -> Option<&str> {
    let rest = msg.strip_prefix("adr_health failed (")?;
    let (code, _) = rest.split_once("):")?;
    Some(code)
}

/// Map a UDS `adr_health` `io::Error` to symmetric JSON-RPC error codes, prioritizing explicit
/// transport `io::ErrorKind` (`TimedOut` / `TransportError`) and strictly anchored
/// `adr_health failed (<CODE>):` daemon prefixes (zero unanchored body-substring matching).
pub(crate) fn adr_health_uds_error_to_jsonrpc(
    id: Value,
    err: &io::Error,
    cfg: &McpBridgeConfig,
) -> Value {
    let raw_msg = err.to_string();
    let msg = if cfg.effective_egress_mode() != "strictly_local" {
        let ch_env = std::env::var_os("CORTEX_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        sanitize_host_paths_for_cloud_llm(
            &raw_msg,
            HostPathSanitizeCtx {
                cortex_home: ch_env.as_deref(),
                workspace: Some(&cfg.workspace_dir),
                home_override: None,
                db_path: None,
                code_db_path: None,
            },
        )
    } else {
        raw_msg
    };

    match err.kind() {
        io::ErrorKind::TimedOut => {
            return jsonrpc_err(
                id,
                JSONRPC_INTERNAL_ERROR,
                format!("cortex_adr_health failed: {msg}"),
                Some(json!({ "code": "TimedOut" })),
            );
        }
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected => {
            return jsonrpc_err(
                id,
                JSONRPC_INTERNAL_ERROR,
                format!("cortex_adr_health failed: {msg}"),
                Some(json!({ "code": "TransportError" })),
            );
        }
        _ => {}
    }

    if let Some(code) = extract_leading_anchored_code(&msg) {
        if let Some(&matched) = PERMISSION_CODES.iter().find(|&&c| c == code) {
            return jsonrpc_err(
                id,
                JSONRPC_PERMISSION_DENIED,
                format!("cortex_adr_health failed: {msg}"),
                Some(json!({ "code": matched })),
            );
        }
        if let Some(&matched) = INVALID_PARAMS_CODES.iter().find(|&&c| c == code) {
            return jsonrpc_err(
                id,
                JSONRPC_INVALID_PARAMS,
                format!("cortex_adr_health failed: {msg}"),
                Some(json!({ "code": matched })),
            );
        }
        let internal_code = INTERNAL_CODES
            .iter()
            .copied()
            .find(|&c| c == code)
            .unwrap_or("ADR_HEALTH_BACKEND_ERROR");
        return jsonrpc_err(
            id,
            JSONRPC_INTERNAL_ERROR,
            format!("cortex_adr_health failed: {msg}"),
            Some(json!({ "code": internal_code })),
        );
    }

    jsonrpc_err(
        id,
        JSONRPC_INTERNAL_ERROR,
        format!("cortex_adr_health failed: {msg}"),
        Some(json!({ "code": "ADR_HEALTH_BACKEND_ERROR" })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::adr_health::{
        AdrHealthFinding, AdrHealthReport, AdrHealthSummary, DbSyncStatus, ScipHealthStatus,
    };
    use std::time::Duration;

    fn dummy_cfg() -> McpBridgeConfig {
        McpBridgeConfig {
            socket_path: PathBuf::from("/tmp/cortex.sock"),
            workspace_dir: PathBuf::from("/tmp/ws"),
            env_egress_mode: None,
            local_endpoint_verified: false,
            env_origin_trace_id: None,
            rpc_timeout: Duration::from_secs(1),
        }
    }

    #[test]
    fn parse_args_enforces_additional_properties_false_bounds_and_types() {
        let ok_empty = parse_adr_health_call_args(&json!({})).expect("empty args ok");
        assert!(!ok_empty.strict);
        assert!(ok_empty.namespace.is_none());

        let ok_full = parse_adr_health_call_args(&json!({
            "strict": true,
            "namespace": "ws:abc123"
        }))
        .expect("valid args ok");
        assert!(ok_full.strict);
        assert_eq!(ok_full.namespace.as_deref(), Some("ws:abc123"));

        let oversized_ns = "a".repeat(MAX_ADR_HEALTH_NAMESPACE_BYTES + 1);
        for bad in [
            json!({ "workspace": "/etc" }),
            json!({ "db": "/tmp/x.sqlite" }),
            json!({ "strict": "true" }),
            json!({ "namespace": 123 }),
            json!({ "namespace": oversized_ns }),
            json!({ "namespace": "ws:abc\nINJECT" }),
        ] {
            assert!(parse_adr_health_call_args(&bad).is_err(), "must reject {bad}");
        }
    }

    #[test]
    fn exact_namespace_validator_distinguishes_subnamespace_empty_sub_and_bola() {
        assert!(validate_exact_workspace_namespace("ws:1111222233334444", None).is_ok());
        assert!(validate_exact_workspace_namespace("ws:1111222233334444", Some("")).is_ok());
        assert!(
            validate_exact_workspace_namespace("ws:1111222233334444", Some("ws:1111222233334444"))
                .is_ok()
        );
        for sub in ["ws:1111222233334444::payments", "ws:1111222233334444::"] {
            let (code, msg) =
                validate_exact_workspace_namespace("ws:1111222233334444", Some(sub)).unwrap_err();
            assert_eq!(code, "CLI_USAGE_ERROR", "sub={sub}");
            assert!(!msg.starts_with("CLI_USAGE_ERROR:"), "no double prefix: {msg}");
        }
        let huge = format!("ws:1111222233334444::{}", "x".repeat(400));
        let (huge_code, huge_msg) =
            validate_exact_workspace_namespace("ws:1111222233334444", Some(&huge)).unwrap_err();
        assert_eq!(huge_code, "CLI_USAGE_ERROR");
        assert!(huge_msg.len() < 256, "oversized error message: {huge_msg}");

        let (bola_code, _) =
            validate_exact_workspace_namespace("ws:1111222233334444", Some("ws:9999888877776666"))
                .unwrap_err();
        assert_eq!(bola_code, "NAMESPACE_BOLA_DENIED");
    }

    #[test]
    fn host_path_sanitizer_handles_prefixes_boundaries_custom_db_uris_and_uid_home() {
        let home = Path::new("/Users/alice");
        let ch = Path::new("/Users/alice/.cortex");
        let ws = Path::new("/Users/alice/My Work/repo");
        let custom_db = Path::new("/opt/cortex_data/custom_main.sqlite");
        let custom_code = Path::new("/opt/cortex_data/custom_code.sqlite");
        let ctx = HostPathSanitizeCtx {
            cortex_home: Some(ch),
            workspace: Some(ws),
            home_override: Some(home),
            db_path: Some(custom_db),
            code_db_path: Some(custom_code),
        };

        let raw = "pin /Users/alice/.cortex/pins/abc.json & /Users/alice/.cortex... & /Users/alice/.cortex. ws=/Users/alice/My Work/repo/docs/adr uri=file:///Users/alice/My%20Work/repo/a.md db=/opt/cortex_data/custom_main.sqlite dir=/opt/cortex_data/other tmp=/Users/alice/tmp sibling=/Users/alice2/other /Users/alice.bak/x";
        let clean = sanitize_host_paths_for_cloud_llm(raw, ctx);
        assert!(clean.contains("$CORTEX_HOME/pins/abc.json"), "{clean}");
        assert!(clean.contains("$CORTEX_HOME..."), "{clean}");
        assert!(clean.contains("$CORTEX_HOME."), "{clean}");
        assert!(clean.contains("ws=$WORKSPACE/docs/adr"), "{clean}");
        assert!(clean.contains("uri=file://$WORKSPACE/a.md"), "{clean}");
        assert!(clean.contains("db=$CORTEX_DB"), "{clean}");
        assert!(clean.contains("dir=$CORTEX_DB_DIR/other") || clean.contains("dir=$CORTEX_CODE_DB_DIR/other"), "{clean}");
        assert!(clean.contains("tmp=$HOME/tmp"), "{clean}");
        assert!(clean.contains("sibling=/Users/alice2/other"), "{clean}");
        assert!(clean.contains("/Users/alice.bak/x"), "{clean}");
        assert!(!clean.contains("/Users/alice/.cortex"), "{clean}");
        assert!(!clean.contains("/opt/cortex_data"), "{clean}");

        // Leading boundary prevents short container `$HOME` (`/app`) from corrupting relative paths.
        let container_ctx = HostPathSanitizeCtx {
            home_override: Some(Path::new("/app")),
            ..Default::default()
        };
        let rel = sanitize_host_paths_for_cloud_llm(
            "docs/app/config.rs and /app/config.rs",
            container_ctx,
        );
        assert_eq!(rel, "docs/app/config.rs and $HOME/config.rs");

        // Unset `home_override` still resolves POSIX OS home via `home_dir_for_uid` (`launchd`).
        if let Some(uid_home) = cortex_sys::uid::home_dir_for_uid(current_euid()) {
            let sample = format!("failed at {}/secret/file.txt", uid_home.display());
            let redacted =
                sanitize_host_paths_for_cloud_llm(&sample, HostPathSanitizeCtx::default());
            assert!(
                redacted.contains("$HOME/secret/file.txt"),
                "expected uid home redaction, got: {redacted}"
            );
            assert!(!redacted.contains(&uid_home.display().to_string()), "{redacted}");
        }

        // macOS APFS case-insensitive & bidirectional `/var` <-> `/private/var` coverage.
        #[cfg(target_os = "macos")]
        {
            let mac_ctx = HostPathSanitizeCtx {
                workspace: Some(Path::new("/var/nonexistent_cortex_ws_98f827")),
                home_override: Some(Path::new("/Users/Alice")),
                ..Default::default()
            };
            let mac_clean = sanitize_host_paths_for_cloud_llm(
                "at /private/var/nonexistent_cortex_ws_98f827/docs and /users/alice/tmp",
                mac_ctx,
            );
            assert!(mac_clean.contains("$WORKSPACE/docs"), "{mac_clean}");
            assert!(mac_clean.contains("$HOME/tmp"), "{mac_clean}");
        }
    }

    #[test]
    fn finalize_sorts_caps_all_finding_fields_and_bounds_single_and_many_findings() {
        let mut findings = Vec::new();
        // Deliberately push a Warning first and Error second to prove defensive sorting.
        for i in 0..160 {
            findings.push(AdrHealthFinding {
                code: if i == 159 {
                    "ADR_BROKEN_STAMP".to_string()
                } else {
                    "ADR_DEAD_PATH_GLOBS".to_string()
                },
                severity: if i == 159 {
                    AdrHealthSeverity::Error
                } else {
                    AdrHealthSeverity::Warning
                },
                uid: Some(format!("ADR-{i:04}-{}", "U".repeat(500))),
                related_uid: Some("R".repeat(500)),
                path: Some(format!("docs/adr/ADR-{i:04}-{}.md", "p".repeat(700))),
                message: format!("/Users/bob/.cortex/pin.json {}", "x".repeat(4000)),
            });
        }
        let resp = AdrHealthResponse {
            report: AdrHealthReport {
                ok: false,
                strict: true,
                summary: AdrHealthSummary {
                    docs_adr_present: true,
                    total_files: 160,
                    active_sealed_adrs: 159,
                    provisional_adrs: 0,
                    superseded_or_deprecated_adrs: 0,
                    local_only_skipped_adrs: 0,
                    enforced_in_ci_adrs: 0,
                    advisory_enforced_adrs: 0,
                    error_count: 1,
                    warning_count: 159,
                    info_count: 0,
                    db_sync_status: DbSyncStatus::Checked,
                    scip_status: ScipHealthStatus::Fresh,
                    git_log_truncated: false,
                    shallow_repo: false,
                    scip_detail: Some(format!("/Users/bob/.cortex/scip {}", "s".repeat(3000))),
                    scip_timed_out: false,
                    scip_timeout_cause: None,
                    db_detail: Some(format!("/Users/bob/.cortex/db {}", "d".repeat(3000))),
                    vanilla_mode: false,
                    vanilla_adrs: 0,
                    resolved_adr_dir: None,
                },
                findings,
                enforcement_badges: Vec::new(),
            },
            effective_egress_mode: "cloud_llm".to_string(),
            bound_namespace: "ws:test".to_string(),
            findings_truncated: false,
            total_findings_before_cap: 0,
            offline_stateless: false,
            offline_advisory: None,
            total_latency_us: 1000,
        };
        let out = finalize_adr_health_response(
            resp,
            true,
            HostPathSanitizeCtx {
                cortex_home: Some(Path::new("/Users/bob/.cortex")),
                workspace: Some(Path::new("/Users/bob/repo")),
                home_override: Some(Path::new("/Users/bob")),
                ..Default::default()
            },
        );
        assert!(out.findings_truncated);
        assert_eq!(out.total_findings_before_cap, 160);
        assert_eq!(out.report.summary.error_count, 1);
        assert_eq!(out.report.summary.warning_count, 159);
        assert!(!out.report.ok);
        assert!(!out.report.findings.is_empty());
        assert!(out.report.findings.len() <= MAX_MCP_ADR_HEALTH_FINDINGS);
        assert_eq!(out.report.findings[0].code, "ADR_BROKEN_STAMP");
        assert!(out.report.findings[0].message.len() <= MAX_ADR_HEALTH_TEXT_BYTES);
        assert!(out.report.findings[0].uid.as_deref().unwrap().len() <= MAX_FINDING_UID_BYTES);
        assert!(
            out.report.findings[0]
                .related_uid
                .as_deref()
                .unwrap()
                .len()
                <= MAX_FINDING_UID_BYTES
        );
        assert!(out.report.findings[0].path.as_deref().unwrap().len() <= MAX_FINDING_PATH_BYTES);
        assert!(!out.report.findings[0].message.contains("/Users/bob"));
        assert!(out.report.findings[0].message.contains("$CORTEX_HOME"));
        assert!(
            serialized_adr_health_wire_len(&out) <= MAX_ADR_HEALTH_PAYLOAD_BYTES,
            "wire frame exceeded 256 KiB cap"
        );
    }

    #[test]
    fn uds_error_mapping_prioritizes_io_error_kind_and_strict_anchored_codes() {
        let cfg = dummy_cfg();

        let to = adr_health_uds_error_to_jsonrpc(
            json!(1),
            &io::Error::new(io::ErrorKind::TimedOut, "IPC recv timed out"),
            &cfg,
        );
        assert_eq!(to["error"]["code"], JSONRPC_INTERNAL_ERROR);
        assert_eq!(to["error"]["data"]["code"], "TimedOut");

        let eof = adr_health_uds_error_to_jsonrpc(
            json!(2),
            &io::Error::new(io::ErrorKind::UnexpectedEof, "daemon closed stream"),
            &cfg,
        );
        assert_eq!(eof["error"]["code"], JSONRPC_INTERNAL_ERROR);
        assert_eq!(eof["error"]["data"]["code"], "TransportError");

        let rep = adr_health_uds_error_to_jsonrpc(
            json!(3),
            &io::Error::new(
                io::ErrorKind::InvalidInput,
                "adr_health failed (CLI_USAGE_ERROR): body mentions (POLICY_TAMPER_DETECTED)",
            ),
            &cfg,
        );
        assert_eq!(rep["error"]["code"], JSONRPC_INVALID_PARAMS);
        assert_eq!(rep["error"]["data"]["code"], "CLI_USAGE_ERROR");

        // Unanchored error without `adr_health failed (<CODE>):` prefix fails closed to backend error
        // rather than letting body substrings hijack the error class.
        let unanchored = adr_health_uds_error_to_jsonrpc(
            json!(4),
            &io::Error::other("unexpected message mentioning POLICY_TAMPER_DETECTED"),
            &cfg,
        );
        assert_eq!(unanchored["error"]["code"], JSONRPC_INTERNAL_ERROR);
        assert_eq!(unanchored["error"]["data"]["code"], "ADR_HEALTH_BACKEND_ERROR");
    }

    #[test]
    fn finalize_bounds_large_enforcement_badges_under_256kib_even_with_zero_findings() {
        let mut badges = Vec::new();
        for i in 0..320 {
            badges.push(cortex_core::adr_health::AdrEnforcementBadge {
                uid: format!("ADR-{i:04}"),
                badge: "Enforced in CI".to_string(),
                status: "enforced_in_ci".to_string(),
                enforcing_rules: (0..25)
                    .map(|j| format!("RULE-{i:04}-{j:02}-{}", "R".repeat(90)))
                    .collect(),
                advisory_rules: Vec::new(),
            });
        }
        let resp = AdrHealthResponse {
            report: AdrHealthReport {
                ok: true,
                strict: false,
                summary: AdrHealthSummary {
                    docs_adr_present: true,
                    total_files: 320,
                    active_sealed_adrs: 320,
                    provisional_adrs: 0,
                    superseded_or_deprecated_adrs: 0,
                    local_only_skipped_adrs: 0,
                    enforced_in_ci_adrs: 320,
                    advisory_enforced_adrs: 0,
                    error_count: 0,
                    warning_count: 0,
                    info_count: 0,
                    db_sync_status: DbSyncStatus::Checked,
                    scip_status: ScipHealthStatus::Fresh,
                    git_log_truncated: false,
                    shallow_repo: false,
                    scip_detail: None,
                    scip_timed_out: false,
                    scip_timeout_cause: None,
                    db_detail: None,
                    vanilla_mode: false,
                    vanilla_adrs: 0,
                    resolved_adr_dir: None,
                },
                findings: Vec::new(),
                enforcement_badges: badges,
            },
            effective_egress_mode: "cloud_llm".to_string(),
            bound_namespace: "ws:test".to_string(),
            findings_truncated: false,
            total_findings_before_cap: 0,
            offline_stateless: false,
            offline_advisory: None,
            total_latency_us: 100,
        };
        let out = finalize_adr_health_response(
            resp,
            true,
            HostPathSanitizeCtx {
                cortex_home: None,
                workspace: None,
                home_override: None,
                db_path: None,
                code_db_path: None,
            },
        );
        assert!(
            serialized_adr_health_wire_len(&out) <= MAX_ADR_HEALTH_PAYLOAD_BYTES,
            "large enforcement_badges with 0 findings must stay <= 256 KiB"
        );
        assert!(out.report.enforcement_badges.len() <= MAX_MCP_ADR_HEALTH_BADGES);
        assert_eq!(
            out.report.summary.enforced_in_ci_adrs, 320,
            "untruncated summary badge count must be preserved"
        );
    }

    #[test]
    fn finalize_sanitizes_host_paths_inside_enforcement_badge_rule_ids_under_cloud_llm() {
        let resp = AdrHealthResponse {
            report: AdrHealthReport {
                ok: true,
                strict: false,
                summary: AdrHealthSummary {
                    docs_adr_present: true,
                    total_files: 1,
                    active_sealed_adrs: 1,
                    provisional_adrs: 0,
                    superseded_or_deprecated_adrs: 0,
                    local_only_skipped_adrs: 0,
                    enforced_in_ci_adrs: 1,
                    advisory_enforced_adrs: 0,
                    error_count: 0,
                    warning_count: 0,
                    info_count: 0,
                    db_sync_status: DbSyncStatus::Checked,
                    scip_status: ScipHealthStatus::Fresh,
                    git_log_truncated: false,
                    shallow_repo: false,
                    scip_detail: None,
                    scip_timed_out: false,
                    scip_timeout_cause: None,
                    db_detail: None,
                    vanilla_mode: false,
                    vanilla_adrs: 0,
                    resolved_adr_dir: None,
                },
                findings: Vec::new(),
                enforcement_badges: vec![cortex_core::adr_health::AdrEnforcementBadge {
                    uid: "ADR-0001 /Users/bob/repo".to_string(),
                    badge: "Enforced in CI".to_string(),
                    status: "enforced_in_ci".to_string(),
                    enforcing_rules: vec!["RULE:/Users/bob/.cortex/rules/a.yml".to_string()],
                    advisory_rules: vec!["/Users/bob/repo/rules/b.yml".to_string()],
                }],
            },
            effective_egress_mode: "cloud_llm".to_string(),
            bound_namespace: "ws:test".to_string(),
            findings_truncated: false,
            total_findings_before_cap: 0,
            offline_stateless: false,
            offline_advisory: None,
            total_latency_us: 100,
        };
        let out = finalize_adr_health_response(
            resp,
            true,
            HostPathSanitizeCtx {
                cortex_home: Some(Path::new("/Users/bob/.cortex")),
                workspace: Some(Path::new("/Users/bob/repo")),
                home_override: Some(Path::new("/Users/bob")),
                ..Default::default()
            },
        );
        let b = &out.report.enforcement_badges[0];
        assert!(!b.uid.contains("/Users/bob"), "{}", b.uid);
        assert!(b.uid.contains("$WORKSPACE"), "{}", b.uid);
        assert!(!b.enforcing_rules[0].contains("/Users/bob"), "{}", b.enforcing_rules[0]);
        assert!(b.enforcing_rules[0].contains("$CORTEX_HOME"), "{}", b.enforcing_rules[0]);
        assert!(!b.advisory_rules[0].contains("/Users/bob"), "{}", b.advisory_rules[0]);
        assert!(b.advisory_rules[0].contains("$WORKSPACE"), "{}", b.advisory_rules[0]);
    }

    #[test]
    fn finalize_truncates_findings_before_enforcement_badges_under_wire_budget() {
        let findings: Vec<AdrHealthFinding> = (0..128)
            .map(|i| AdrHealthFinding {
                code: "ADR_DEAD_PATH_GLOBS".to_string(),
                severity: AdrHealthSeverity::Warning,
                uid: Some(format!("ADR-{i:04}")),
                related_uid: None,
                path: Some(format!("docs/adr/ADR-{i:04}.md")),
                message: format!("finding {i:04}: {}", "m".repeat(2000)),
            })
            .collect();
        let badges: Vec<cortex_core::adr_health::AdrEnforcementBadge> = (0..10)
            .map(|i| cortex_core::adr_health::AdrEnforcementBadge {
                uid: format!("ADR-BADGE-{i:02}"),
                badge: "Enforced in CI".to_string(),
                status: "enforced_in_ci".to_string(),
                enforcing_rules: vec![format!("RULE-{i:02}")],
                advisory_rules: Vec::new(),
            })
            .collect();
        let resp = AdrHealthResponse {
            report: AdrHealthReport {
                ok: false,
                strict: false,
                summary: AdrHealthSummary {
                    docs_adr_present: true,
                    total_files: 128,
                    active_sealed_adrs: 128,
                    provisional_adrs: 0,
                    superseded_or_deprecated_adrs: 0,
                    local_only_skipped_adrs: 0,
                    enforced_in_ci_adrs: 10,
                    advisory_enforced_adrs: 0,
                    error_count: 0,
                    warning_count: 128,
                    info_count: 0,
                    db_sync_status: DbSyncStatus::Checked,
                    scip_status: ScipHealthStatus::Fresh,
                    git_log_truncated: false,
                    shallow_repo: false,
                    scip_detail: None,
                    scip_timed_out: false,
                    scip_timeout_cause: None,
                    db_detail: None,
                    vanilla_mode: false,
                    vanilla_adrs: 0,
                    resolved_adr_dir: None,
                },
                findings,
                enforcement_badges: badges,
            },
            effective_egress_mode: "cloud_llm".to_string(),
            bound_namespace: "ws:test".to_string(),
            findings_truncated: false,
            total_findings_before_cap: 0,
            offline_stateless: false,
            offline_advisory: None,
            total_latency_us: 100,
        };
        assert!(
            serialized_adr_health_wire_len(&resp) > MAX_ADR_HEALTH_PAYLOAD_BYTES,
            "fixture must exceed 256 KiB before finalization"
        );

        let out = finalize_adr_health_response(resp, true, HostPathSanitizeCtx::default());
        assert!(out.findings_truncated, "findings must be truncated first");
        assert!(
            !out.report.findings.is_empty() && out.report.findings.len() < 128,
            "expected findings count in 1..128, got {}",
            out.report.findings.len()
        );
        assert_eq!(
            out.report.enforcement_badges.len(),
            10,
            "all 10 compact enforcement badges must be preserved when findings truncation satisfies wire cap"
        );
        for (i, badge) in out.report.enforcement_badges.iter().enumerate().take(10) {
            assert_eq!(badge.uid, format!("ADR-BADGE-{i:02}"));
        }
        assert!(
            serialized_adr_health_wire_len(&out) <= MAX_ADR_HEALTH_PAYLOAD_BYTES,
            "final wire frame must stay <= 256 KiB"
        );
    }
}
