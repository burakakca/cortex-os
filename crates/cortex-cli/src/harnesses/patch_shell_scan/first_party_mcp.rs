//! First-party CORTEX-OS MCP tool identification, out-of-band `mcp_server_name` anti-spoofing,
//! and strict `additionalProperties: false` schema checks matching `mcp_stdio/dispatch.rs`.

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::verify_cortex_bin_spec_for_workspace;
use serde_json::Value;

pub(crate) const INVALID_MCP_SERVER_SENTINEL: &str = "__invalid_mcp_server__";

const SERVER_NAME_ALIASES: &[&str] = &[
    "mcp_server_name",
    "server_name",
    "serverName",
    "mcpServerName",
    "server",
    "ServerName",
    "mcp_server",
    "mcpServer",
];

const RECALL_SCALAR_KEYS: &[&str] = &["query", "namespace", "token_budget"];
const RECALL_ARRAY_KEYS: &[&str] = &["active_paths", "activePaths"];
const STEELMAN_SCALAR_KEYS: &[&str] = &[
    "decision_summary",
    "reversibility",
    "namespace",
    "draft_adr_path",
];
const STEELMAN_ARRAY_KEYS: &[&str] = &["changed_files", "changedFiles"];
const SOCRATIC_SCALAR_KEYS: &[&str] = &["concept", "topic", "scip_symbol_opt", "namespace"];
const REQUEST_ACCESS_SCALAR_KEYS: &[&str] = &[
    "target",
    "capability",
    "recursive",
    "reason",
    "suggested_duration",
    "request_subagent_read",
];
const TEACH_RULE_SCALAR_KEYS: &[&str] = &[
    "title",
    "body",
    "reversibility",
    "namespace",
    "supersedes_uid",
    "polarity_hint",
];
const ADR_HEALTH_SCALAR_KEYS: &[&str] = &["strict", "namespace"];

pub(crate) fn is_first_party_cortex_server(server: &str) -> bool {
    matches!(
        server.trim().to_ascii_lowercase().as_str(),
        "cortex-os" | "cortex_os" | "cortex-os_cortex-os" | "cortex_os_cortex_os"
    )
}

fn server_names_match_normalized(a: &str, b: &str) -> bool {
    a.trim()
        .replace('-', "_")
        .eq_ignore_ascii_case(&b.trim().replace('-', "_"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FirstPartyMcpTool {
    RecallContext,
    Steelman,
    Socratic,
    AdrHealth,
    RequestAccess,
    TeachRule,
}

impl FirstPartyMcpTool {
    pub(super) fn is_read_only_epistemic(self) -> bool {
        matches!(
            self,
            Self::RecallContext | Self::Steelman | Self::Socratic | Self::AdrHealth
        )
    }

    pub(super) fn is_staging(self) -> bool {
        matches!(self, Self::RequestAccess | Self::TeachRule)
    }
}

fn classify_first_party_mcp_tool_name(tool: &str) -> Option<FirstPartyMcpTool> {
    match tool.trim().to_ascii_lowercase().as_str() {
        "recall_context" => Some(FirstPartyMcpTool::RecallContext),
        "cortex_steelman_challenge" => Some(FirstPartyMcpTool::Steelman),
        "cortex_socratic_explain" => Some(FirstPartyMcpTool::Socratic),
        "cortex_adr_health" => Some(FirstPartyMcpTool::AdrHealth),
        "cortex_request_access" => Some(FirstPartyMcpTool::RequestAccess),
        "cortex_teach_rule" => Some(FirstPartyMcpTool::TeachRule),
        _ => None,
    }
}

fn all_present_aliases_agree_and_match(
    map: &serde_json::Map<String, Value>,
    keys: &[&str],
    pred: fn(&str) -> bool,
) -> Option<String> {
    let mut first: Option<String> = None;
    for &k in keys {
        if let Some(v) = map.get(k) {
            let norm = v.as_str()?.trim().to_ascii_lowercase();
            if !pred(&norm) {
                return None;
            }
            match &first {
                Some(prev) if prev != &norm => return None,
                Some(_) => {}
                None => first = Some(norm),
            }
        }
    }
    first
}

fn has_forbidden_before_mcp_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| b < 0x20 || b == 0x7F || matches!(b, b';' | b'&' | b'|' | b'`' | b'<' | b'>'))
}

fn strip_matching_outer_quotes(s: &str) -> Result<&str, ()> {
    let t = s.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
        (!inner.contains(['"', '\\'])).then_some(inner).ok_or(())
    } else if let Some(inner) = t.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) {
        (!inner.contains('\'')).then_some(inner).ok_or(())
    } else if t.contains(['"', '\'']) {
        Err(())
    } else {
        Ok(t)
    }
}

fn split_first_before_mcp_token(cmd: &str) -> Result<(&str, &str), ()> {
    let t = cmd.trim();
    let first = *t.as_bytes().first().ok_or(())?;
    if first == b'"' || first == b'\'' {
        let q = first as char;
        let close = t[1..].find(q).ok_or(())?;
        let token = &t[1..1 + close];
        let after = &t[2 + close..];
        if token.is_empty()
            || (q == '"' && token.contains('\\'))
            || (!after.is_empty() && !after.starts_with(char::is_whitespace))
        {
            return Err(());
        }
        Ok((token, after.trim()))
    } else {
        let split_at = t.find(char::is_whitespace).unwrap_or(t.len());
        let token = &t[..split_at];
        if token.contains(['"', '\'']) {
            return Err(());
        }
        Ok((token, t[split_at..].trim()))
    }
}

fn paths_match_workspace(candidate: &std::path::Path, allowed: &std::path::Path) -> bool {
    let norm = |p: &std::path::Path| {
        let s = p.to_string_lossy().replace('\\', "/");
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() && s.starts_with('/') { "/".to_string() } else { trimmed.to_string() }
    };
    norm(candidate) == norm(allowed)
        || matches!(
            (std::fs::canonicalize(candidate), std::fs::canonicalize(allowed)),
            (Ok(a), Ok(b)) if a == b
        )
}

fn is_valid_before_mcp_workspace_arg(
    ws_arg: &str,
    obj: &serde_json::Map<String, Value>,
    workspace_root: Option<&std::path::Path>,
) -> bool {
    let t = ws_arg.trim();
    if t.is_empty() || t.starts_with('-') || has_forbidden_before_mcp_chars(t) {
        return false;
    }
    if t == "${workspaceFolder}" {
        return true;
    }
    if t.contains('$')
        || t.contains(" --")
        || t.contains("\t-")
        || std::path::Path::new(t)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    let cand = std::path::Path::new(t);
    let mut allowed: Vec<&std::path::Path> = workspace_root.into_iter().collect();
    if let Some(arr) = obj
        .get("workspace_roots")
        .or_else(|| obj.get("workspaceRoots"))
        .and_then(Value::as_array)
    {
        allowed.extend(
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(std::path::Path::new),
        );
    }
    allowed.is_empty() || allowed.into_iter().any(|r| paths_match_workspace(cand, r))
}

fn verify_before_mcp_stdio_command(
    obj: &serde_json::Map<String, Value>,
    cmd_val: &Value,
    workspace_root: Option<&std::path::Path>,
) -> Result<(), ()> {
    let cmd_str = cmd_val.as_str().map(str::trim).filter(|s| !s.is_empty()).ok_or(())?;
    if has_forbidden_before_mcp_chars(cmd_str) {
        return Err(());
    }
    let (bin, tail) = split_first_before_mcp_token(cmd_str)?;
    verify_cortex_bin_spec_for_workspace(bin, workspace_root).map_err(|_| ())?;
    let arr_tail: Option<Vec<&str>> = match obj.get("args") {
        Some(Value::Array(arr)) => {
            Some(arr.iter().map(Value::as_str).collect::<Option<Vec<&str>>>().ok_or(())?)
        }
        _ => None,
    };
    if !tail.is_empty() {
        if arr_tail.as_ref().is_some_and(|a| !a.is_empty()) {
            return Err(());
        }
        if tail == "mcp-stdio" {
            return Ok(());
        }
        let after_sub = tail.strip_prefix("mcp-stdio").ok_or(())?;
        if !after_sub.starts_with(char::is_whitespace) {
            return Err(());
        }
        let after_ws = after_sub.trim_start().strip_prefix("--workspace").ok_or(())?;
        if !after_ws.starts_with(char::is_whitespace) {
            return Err(());
        }
        let ws_arg = strip_matching_outer_quotes(after_ws.trim())?;
        is_valid_before_mcp_workspace_arg(ws_arg, obj, workspace_root).then_some(()).ok_or(())
    } else {
        let args = arr_tail.ok_or(())?;
        let valid = matches!(args.as_slice(), ["mcp-stdio"])
            || (args.len() == 3
                && args[0] == "mcp-stdio"
                && args[1] == "--workspace"
                && is_valid_before_mcp_workspace_arg(args[2], obj, workspace_root));
        valid.then_some(()).ok_or(())
    }
}

fn collect_server_aliases_from_obj<'a>(
    obj: &'a serde_json::Map<String, Value>,
    first: &mut Option<&'a str>,
    workspace_root: Option<&std::path::Path>,
) -> Result<(), ()> {
    for key in SERVER_NAME_ALIASES {
        if let Some(v) = obj.get(*key) {
            if v.is_null() {
                continue;
            }
            let trimmed = v.as_str().map(str::trim).filter(|s| !s.is_empty()).ok_or(())?;
            match *first {
                Some(prev) if !prev.eq_ignore_ascii_case(trimmed) => return Err(()),
                Some(_) => {}
                None => *first = Some(trimmed),
            }
        }
    }
    // First-party CORTEX-OS is stdio-only; HTTP/SSE transport URL indicates a third-party server.
    for url_key in ["url", "mcp_server_url", "mcpServerUrl"] {
        if let Some(v) = obj.get(url_key)
            && !v.is_null()
        {
            return Err(());
        }
    }
    // Cursor `beforeMCPExecution` carries the stdio server `command`; reject non-cortex commands
    // and treat a verified first-party `cortex mcp-stdio` command as verified server identity when
    // no explicit `mcp_server_name` alias is supplied.
    let is_before_mcp = obj
        .get("hook_event_name")
        .or_else(|| obj.get("hookEventName"))
        .and_then(Value::as_str)
        .is_some_and(|e| e.eq_ignore_ascii_case("beforeMCPExecution"));
    if is_before_mcp
        && let Some(cmd_val) = obj.get("command")
        && !cmd_val.is_null()
    {
        verify_before_mcp_stdio_command(obj, cmd_val, workspace_root)?;
        if first.is_none() {
            *first = Some("cortex-os");
        }
    }
    Ok(())
}

/// Extract MCP server identity aliases out-of-band from top-level `payload` and nested `toolCall`.
/// Returns `Err(())` fail-closed on non-string, empty, or disagreeing aliases, HTTP/SSE `url`
/// markers, or non-`cortex mcp-stdio` `beforeMCPExecution` commands.
pub(crate) fn extract_top_level_mcp_server_name<'a>(
    payload: &'a Value,
    workspace_root: Option<&std::path::Path>,
) -> Result<Option<&'a str>, ()> {
    let Some(map) = payload.as_object() else {
        return Ok(None);
    };
    let mut first: Option<&str> = None;
    collect_server_aliases_from_obj(map, &mut first, workspace_root)?;
    if let Some(tc_map) = map.get("toolCall").and_then(Value::as_object) {
        collect_server_aliases_from_obj(tc_map, &mut first, workspace_root)?;
    }
    Ok(first)
}

/// Narrowly recognize first-party CORTEX-OS MCP tools across direct names, Cursor
/// `MCP:<server>:<tool>` / `MCP:<tool>`, `mcp__<server>__<tool>` / `mcp_<server>_<tool>` prefixes,
/// and `call_mcp_tool` envelopes. Hard-rejects any non-first-party `mcp_server_name` first.
pub(super) fn resolve_first_party_cortex_mcp_tool(
    tool_name: &str,
    args: &Value,
    mcp_server_name: Option<&str>,
    require_verified_server_for_bare_staging: bool,
) -> Option<(FirstPartyMcpTool, bool)> {
    if let Some(srv) = mcp_server_name
        && !is_first_party_cortex_server(srv)
    {
        return None;
    }

    let low = tool_name.trim().to_ascii_lowercase();
    if let Some(rest) = low.strip_prefix("mcp:") {
        if let Some((srv, tool)) = rest.split_once(':') {
            if tool.contains(':')
                || srv != srv.trim()
                || tool != tool.trim()
                || !is_first_party_cortex_server(srv)
            {
                return None;
            }
            if let Some(top_srv) = mcp_server_name
                && !srv.eq_ignore_ascii_case(top_srv.trim())
            {
                return None;
            }
            return classify_first_party_mcp_tool_name(tool).map(|k| (k, false));
        }
        if rest != rest.trim() {
            return None;
        }
        let kind = classify_first_party_mcp_tool_name(rest)?;
        return if kind.is_read_only_epistemic() || mcp_server_name.is_some() {
            Some((kind, false))
        } else {
            None
        };
    }
    if let Some(kind) = classify_first_party_mcp_tool_name(&low) {
        if kind.is_staging() && require_verified_server_for_bare_staging && mcp_server_name.is_none()
        {
            return None;
        }
        return Some((kind, false));
    }
    if let Some(rest) = low.strip_prefix("mcp__")
        && let Some((srv, tool)) = rest.split_once("__")
    {
        if !is_first_party_cortex_server(srv) {
            return None;
        }
        if let Some(top_srv) = mcp_server_name
            && !server_names_match_normalized(srv, top_srv)
        {
            return None;
        }
        return classify_first_party_mcp_tool_name(tool).map(|k| (k, false));
    }
    for (prefix, prefix_srv) in [
        ("mcp_cortex-os_cortex-os_", "cortex-os_cortex-os"),
        ("mcp_cortex-os_", "cortex-os"),
        ("mcp_cortex_os_cortex_os_", "cortex_os_cortex_os"),
        ("mcp_cortex_os_", "cortex_os"),
    ] {
        if let Some(tool) = low.strip_prefix(prefix) {
            if let Some(top_srv) = mcp_server_name
                && !server_names_match_normalized(prefix_srv, top_srv)
            {
                return None;
            }
            return classify_first_party_mcp_tool_name(tool).map(|k| (k, false));
        }
    }
    if low == "call_mcp_tool" && !require_verified_server_for_bare_staging {
        let map = args.as_object()?;
        let inner_srv = all_present_aliases_agree_and_match(
            map,
            SERVER_NAME_ALIASES,
            is_first_party_cortex_server,
        )?;
        if let Some(top_srv) = mcp_server_name
            && !inner_srv.eq_ignore_ascii_case(top_srv.trim())
        {
            return None;
        }
        let agreed = all_present_aliases_agree_and_match(
            map,
            &["ToolName", "toolName", "tool_name"],
            |t| classify_first_party_mcp_tool_name(t).is_some(),
        )?;
        return classify_first_party_mcp_tool_name(&agreed).map(|k| (k, true));
    }
    None
}

fn unwrap_mcp_arg_object(
    args: &Value,
    is_top_level_payload: bool,
    is_call_mcp_tool: bool,
) -> Option<Option<&serde_json::Map<String, Value>>> {
    if is_top_level_payload {
        return None;
    }
    let map = args.as_object()?;
    if !is_call_mcp_tool {
        return Some(Some(map));
    }
    let mut arg_obj: Option<&serde_json::Map<String, Value>> = None;
    for (k, v) in map {
        let ks = k.as_str();
        if SERVER_NAME_ALIASES.contains(&ks) || matches!(ks, "ToolName" | "toolName" | "tool_name")
        {
            continue;
        }
        if matches!(ks, "Arguments" | "arguments" | "args") && arg_obj.is_none() {
            arg_obj = Some(v.as_object()?);
            continue;
        }
        return None;
    }
    Some(arg_obj)
}

/// Validate that a first-party MCP call contains ONLY its exact `additionalProperties: false`
/// schema keys (matching `mcp_stdio/dispatch.rs`), rejecting any smuggled keys or unexpected
/// nested containers.
pub(super) fn has_strict_first_party_schema_args(
    kind: FirstPartyMcpTool,
    args: &Value,
    is_top_level_payload: bool,
    is_call_mcp_tool: bool,
) -> bool {
    let Some(inner_opt) = unwrap_mcp_arg_object(args, is_top_level_payload, is_call_mcp_tool)
    else {
        return false;
    };
    let Some(inner) = inner_opt else {
        return true;
    };
    let (scalar_keys, str_array_keys): (&[&str], &[&str]) = match kind {
        FirstPartyMcpTool::RecallContext => (RECALL_SCALAR_KEYS, RECALL_ARRAY_KEYS),
        FirstPartyMcpTool::Steelman => (STEELMAN_SCALAR_KEYS, STEELMAN_ARRAY_KEYS),
        FirstPartyMcpTool::Socratic => (SOCRATIC_SCALAR_KEYS, &[]),
        FirstPartyMcpTool::AdrHealth => (ADR_HEALTH_SCALAR_KEYS, &[]),
        FirstPartyMcpTool::RequestAccess => (REQUEST_ACCESS_SCALAR_KEYS, &[]),
        FirstPartyMcpTool::TeachRule => (TEACH_RULE_SCALAR_KEYS, &[]),
    };
    inner.iter().all(|(k, v)| {
        let ks = k.as_str();
        if scalar_keys.contains(&ks) {
            !v.is_object() && !v.is_array()
        } else if str_array_keys.contains(&ks) {
            v.as_array().is_some_and(|arr| arr.iter().all(Value::is_string))
        } else {
            false
        }
    })
}
