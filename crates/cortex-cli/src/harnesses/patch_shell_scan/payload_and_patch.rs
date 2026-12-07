//! Tool-argument target/content extraction, unified diff hunk header parser, and
//! boundary-aware single/multi-line inline suppression comment detection.

#![forbid(unsafe_code)]

use serde_json::Value;

const INLINE_SUPPRESS_TOK_CORTEX: &str = concat!("cortex-", "ignore");
const INLINE_SUPPRESS_TOK_AST_GREP: &str = concat!("ast-grep-", "ignore");
const MAX_JSON_COLLECT_DEPTH: usize = 8;

/// Collect every non-empty command line string across all command aliases
/// (`"CommandLine" | "command" | "cmd" | "script"`) recursively up to `MAX_JSON_COLLECT_DEPTH`.
pub fn collect_run_command_strings(args: &Value) -> Vec<&str> {
    fn walk<'a>(val: &'a Value, depth: usize, out: &mut Vec<&'a str>) {
        if depth > MAX_JSON_COLLECT_DEPTH {
            return;
        }
        match val {
            Value::Array(arr) => {
                for item in arr {
                    walk(item, depth + 1, out);
                }
            }
            Value::Object(map) => {
                for (k, v) in map {
                    if matches!(k.as_str(), "CommandLine" | "command" | "cmd" | "script")
                        && let Some(s) = v.as_str().map(str::trim).filter(|s| !s.is_empty())
                    {
                        out.push(s);
                        continue;
                    }
                    if v.is_object() || v.is_array() {
                        walk(v, depth + 1, out);
                    }
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(args, 0, &mut out);
    out
}

/// Extract the first command line string from `run_command`-style tool arguments
/// (`"CommandLine" | "command" | "cmd" | "script"`).
pub fn extract_run_command_string(args: &Value) -> Option<&str> {
    collect_run_command_strings(args).into_iter().next()
}

/// Detect forbidden inline AST/policy suppression directives (case-insensitive).
pub fn contains_inline_suppression(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains(INLINE_SUPPRESS_TOK_CORTEX) || lower.contains(INLINE_SUPPRESS_TOK_AST_GREP)
}

/// Detect forbidden inline AST/policy suppression directives when inside a single-line comment
/// (`//`, `#`, `-- `) or multi-line block comment (`/* ... */`, `<!-- ... -->`) at syntactic
/// boundaries (ignoring `://` URL schemes and `--flag` options).
pub fn contains_inline_suppression_comment(text: &str) -> bool {
    cortex_core::text_has_inline_suppression_comment(text)
}

fn parse_patch_hunk_range_count(spec: &str) -> Option<usize> {
    if let Some((start, count)) = spec.split_once(',') {
        let _ = start.parse::<usize>().ok()?;
        count.parse::<usize>().ok()
    } else {
        let _ = spec.parse::<usize>().ok()?;
        Some(1)
    }
}

fn parse_patch_unified_hunk_counts(line: &str) -> Option<(usize, usize)> {
    let rest = line.strip_prefix("@@ -")?;
    let end_idx = rest.find(" @@")?;
    let (old_spec, new_spec) = rest[..end_idx].split_once(" +")?;
    Some((parse_patch_hunk_range_count(old_spec)?, parse_patch_hunk_range_count(new_spec)?))
}

fn push_patch_path(
    paths: &mut Vec<String>,
    hdr: &str,
    allow_p1_strip: bool,
    ws_root_opt: Option<&std::path::Path>,
) {
    let trimmed = hdr.trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return;
    }
    if !paths.iter().any(|p| p == trimmed) {
        paths.push(trimmed.to_string());
    }
    // Check `-p1` stripped path for non-absolute `prefix/rest` on unified diff headers
    // (`--- `, `+++ `, `diff --git `) ONLY when the raw path does not exist on disk,
    // while keeping `*** Update File: ...` unstripped (`allow_p1_strip = false`).
    let raw_exists_on_disk = !trimmed.starts_with(['/', '~'])
        && ws_root_opt.is_some_and(|ws| std::fs::symlink_metadata(ws.join(trimmed)).is_ok());
    if allow_p1_strip
        && !raw_exists_on_disk
        && !trimmed.starts_with(['/', '~'])
        && let Some((_, rest)) = trimmed.split_once('/')
        && !rest.is_empty()
        && !paths.iter().any(|p| p == rest)
    {
        paths.push(rest.to_string());
    }
}

/// Extract hunk-aware file target paths from unified diff / patch payloads.
/// Denies quoted `"..."` path headers fail-closed (`POLICY_TAMPER_DETECTED`).
pub fn extract_unified_patch_target_paths(patch_text: &str) -> Result<Vec<String>, &'static str> {
    extract_unified_patch_target_paths_inner(patch_text, None)
}

/// Workspace-aware variant of [`extract_unified_patch_target_paths`] that strips `-p1` (`a/` / `b/` / etc.)
/// prefixes ONLY when the raw header path does not exist on disk in `ws_root`.
pub(crate) fn extract_unified_patch_target_paths_for_ws(
    patch_text: &str,
    ws_root: &std::path::Path,
) -> Result<Vec<String>, &'static str> {
    extract_unified_patch_target_paths_inner(patch_text, Some(ws_root))
}

fn extract_unified_patch_target_paths_inner(
    patch_text: &str,
    ws_root_opt: Option<&std::path::Path>,
) -> Result<Vec<String>, &'static str> {
    let mut paths = Vec::new();
    let (mut rem_old, mut rem_new) = (0usize, 0usize);
    let lines: Vec<&str> = patch_text
        .lines()
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    for (idx, &line) in lines.iter().enumerate() {
        // Hard file-header boundary lookahead (`--- ` + `+++ ` + `@@ -... +... @@`) prevents
        // overstated or desynchronized hunk counts from hiding subsequent file headers (#40).
        if line.starts_with("--- ")
            && lines.get(idx + 1).is_some_and(|l| l.starts_with("+++ "))
            && lines
                .get(idx + 2)
                .is_some_and(|l| parse_patch_unified_hunk_counts(l).is_some())
        {
            rem_old = 0;
            rem_new = 0;
        }
        if rem_old > 0 || rem_new > 0 {
            if line.starts_with('\\') { continue; }
            if line.starts_with('+') && rem_new > 0 { rem_new -= 1; continue; }
            if line.starts_with('-') && rem_old > 0 { rem_old -= 1; continue; }
            if (line.is_empty() || line.starts_with(' ')) && rem_old > 0 && rem_new > 0 {
                rem_old -= 1;
                rem_new -= 1;
                continue;
            }
            if line.starts_with("diff --git ") || line.starts_with("@@ -") { rem_old = 0; rem_new = 0; }
        }
        if let Some((old_cnt, new_cnt)) = parse_patch_unified_hunk_counts(line) {
            rem_old = old_cnt;
            rem_new = new_cnt;
            continue;
        }
        if let Some(rest) = line.strip_prefix("--- ").or_else(|| line.strip_prefix("+++ ")) {
            let hdr = rest.split('\t').next().unwrap_or(rest);
            if hdr.contains('"') {
                return Err(
                    "POLICY_TAMPER_DETECTED: quoted file path header in unified patch/diff is forbidden. Do NOT attempt workarounds; ask the human user to apply governance changes in their terminal.",
                );
            }
            push_patch_path(&mut paths, hdr, true, ws_root_opt);
            if let Some(first_tok) = hdr.split_whitespace().next() && first_tok != hdr.trim() {
                push_patch_path(&mut paths, first_tok, true, ws_root_opt);
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if rest.contains('"') {
                return Err(
                    "POLICY_TAMPER_DETECTED: quoted file path header in diff --git is forbidden. Do NOT attempt workarounds; ask the human user to apply governance changes in their terminal.",
                );
            }
            if let Some((left, right)) = rest.split_once(" b/") {
                push_patch_path(&mut paths, left, true, ws_root_opt);
                push_patch_path(&mut paths, right, true, ws_root_opt);
            } else {
                let mut parts = rest.split_whitespace();
                if let (Some(left), Some(right), None) = (parts.next(), parts.next(), parts.next()) {
                    push_patch_path(&mut paths, left, true, ws_root_opt);
                    push_patch_path(&mut paths, right, true, ws_root_opt);
                }
            }
            continue;
        }
        for prefix in [
            "rename from ", "rename to ", "copy from ", "copy to ",
            "*** Update File: ", "*** Add File: ", "*** Delete File: ", "*** Move to: ",
        ] {
            if let Some(rest) = line.strip_prefix(prefix) {
                if rest.contains('"') {
                    return Err(
                        "POLICY_TAMPER_DETECTED: quoted file path header in patch metadata is forbidden. Do NOT attempt workarounds; ask the human user to apply governance changes in their terminal.",
                    );
                }
                push_patch_path(&mut paths, rest, false, ws_root_opt);
            }
        }
    }
    Ok(paths)
}

use cortex_core::util::strip_file_uri_prefix;

fn is_windows_drive_prefix(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'/' | b'\\')
}

fn has_prose_space_around_separator(s: &str) -> bool {
    s.contains(" ~/")
        || s.contains(" /")
        || s.contains("/ ")
        || s.contains(" \\")
        || s.contains("\\ ")
}

/// Return `true` iff a non-root-prefixed string containing `/` or `\` is a multi-word prose
/// sentence mentioning a path (e.g. `"Verify tests do not mutate real ~/.cortex"`), rather than
/// a relative filesystem path or short command (`DF-10`).
fn is_multi_word_prose_sentence(s: &str) -> bool {
    let mut total_words = 0usize;
    let mut non_path_words = 0usize;
    for w in s.split_whitespace() {
        total_words += 1;
        if !w.contains(['/', '\\']) {
            non_path_words += 1;
        }
    }
    if total_words < 3 {
        return false;
    }
    non_path_words >= 2
        || s.split(['/', '\\'])
            .any(|seg| seg.split_whitespace().count() >= 3)
        || has_prose_space_around_separator(s)
}

fn looks_like_leaf_path(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 || s.contains(['\n', '\r']) {
        return false;
    }
    let low = s.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") {
        return false;
    }
    if low.starts_with("file://")
        || s.starts_with(['/', '~', '.', '\\'])
        || is_windows_drive_prefix(s)
    {
        return true;
    }
    if s.contains(['/', '\\']) {
        // Never misclassify a real spaced relative path targeting a protected segment, traversal,
        // or smuggled encoding (e.g. `scripts/my cool release.sh`, `My Very Long Folder/.env`)
        // as prose when no prose-style whitespace sits adjacent to a path separator.
        if !has_prose_space_around_separator(s) {
            let segs: Vec<&str> = s
                .split(['/', '\\'])
                .filter(|seg| !seg.is_empty() && *seg != ".")
                .collect();
            if crate::harnesses::path_policy::is_protected_segments(&segs)
                || segs.contains(&"..")
                || low.contains("%2e")
                || low.contains("%2f")
                || low.contains("%5c")
                || low.contains("%00")
                || cortex_core::grants::contains_confusable_path_homoglyph(s)
            {
                return true;
            }
        }
        return !is_multi_word_prose_sentence(s);
    }
    cortex_core::grants::tiers::TIER1_FILENAMES
        .iter()
        .any(|f| low == *f)
        || cortex_core::grants::tiers::PROTECTED_ANCESTOR_ROOT_DIRS
            .iter()
            .any(|d| low == *d)
        || cortex_core::grants::tiers::is_tier2b_secret_filename(&low)
}

fn looks_like_leaf_path_with_policy(s: &str, policy: &cortex_core::RepoPathPolicy) -> bool {
    if looks_like_leaf_path(s) {
        return true;
    }
    if !policy.has_custom_protected_paths() || s.is_empty() || s.len() > 512 || s.contains(['\n', '\r']) {
        return false;
    }
    let low = s.to_ascii_lowercase();
    if low.starts_with("http://") || low.starts_with("https://") {
        return false;
    }
    if !s.contains(['/', '\\']) {
        return policy.matches_single_segment_or_custom_root(s)
            || policy.is_strict_proper_ancestor_of_custom(&[s]);
    }
    if !has_prose_space_around_separator(s) {
        let segs: Vec<&str> = s
            .split(['/', '\\'])
            .filter(|seg| !seg.is_empty() && *seg != ".")
            .collect();
        if cortex_core::grants::tiers::classify_ws_rel_segments_with_policy(&segs, policy)
            != cortex_core::grants::GrantTier::NormalWorkspace
            || policy.is_strict_proper_ancestor_of_custom(&segs)
        {
            return true;
        }
    }
    false
}

fn is_skipped_leaf_key(ks: &str) -> bool {
    matches!(
        ks,
        "workspacePaths" | "workspace_roots" | "workspaceRoots"
            | "conversationId" | "conversation_id" | "artifactDirectoryPath"
            | "session_id" | "sessionId" | "sessionID" | "thread_id"
            | "tool_name" | "toolName" | "ToolName" | "name" | "tool" | "event"
            | "ServerName" | "serverName" | "server_name"
            | "hook_event_name" | "hookEventName" | "pattern" | "regex"
            | "query" | "Query" | "SearchTerm" | "search" | "old_str" | "old_string"
            | "oldString" | "oldText" | "TargetContent" | "description"
            | "message" | "summary" | "reason" | "Instruction"
            | "toolSummary" | "tool_summary" | "decision_summary" | "topic" | "concept"
            | "scip_symbol_opt"
    )
}

fn is_first_party_cortex_server(server: &str) -> bool {
    matches!(
        server.trim().to_ascii_lowercase().as_str(),
        "cortex-os" | "cortex_os" | "cortex-os_cortex-os" | "cortex_os_cortex_os"
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FirstPartyMcpTool { ReadOnlyEpistemic, RequestAccess, TeachRule }

fn classify_first_party_mcp_tool_name(tool: &str) -> Option<FirstPartyMcpTool> {
    match tool.trim().to_ascii_lowercase().as_str() {
        "cortex_steelman_challenge" | "cortex_socratic_explain" | "recall_context" => {
            Some(FirstPartyMcpTool::ReadOnlyEpistemic)
        }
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

/// Narrowly recognize first-party CORTEX-OS MCP tools (`DF-10` read-only epistemic tools plus
/// `cortex_request_access` / `cortex_teach_rule` governance staging tools) across direct names,
/// `mcp__<server>__<tool>` / `mcp_<server>_<tool>` prefixes, and Antigravity `call_mcp_tool`
/// `ServerName`/`ToolName` envelopes. Never matches third-party MCP servers or conflicting /
/// non-string alias keys.
fn resolve_first_party_cortex_mcp_tool(
    tool_name: &str,
    args: &Value,
) -> Option<(FirstPartyMcpTool, bool)> {
    let low = tool_name.trim().to_ascii_lowercase();
    if let Some(kind) = classify_first_party_mcp_tool_name(&low) {
        return Some((kind, false));
    }
    if let Some(rest) = low.strip_prefix("mcp__")
        && let Some((srv, tool)) = rest.split_once("__")
    {
        return is_first_party_cortex_server(srv)
            .then(|| classify_first_party_mcp_tool_name(tool).map(|k| (k, false)))
            .flatten();
    }
    for prefix in [
        "mcp_cortex-os_cortex-os_",
        "mcp_cortex-os_",
        "mcp_cortex_os_cortex_os_",
        "mcp_cortex_os_",
    ] {
        if let Some(tool) = low.strip_prefix(prefix) {
            return classify_first_party_mcp_tool_name(tool).map(|k| (k, false));
        }
    }
    if low == "call_mcp_tool" {
        let map = args.as_object()?;
        all_present_aliases_agree_and_match(
            map,
            &["ServerName", "serverName", "server_name"],
            is_first_party_cortex_server,
        )?;
        let agreed = all_present_aliases_agree_and_match(
            map,
            &["ToolName", "toolName", "tool_name"],
            |t| classify_first_party_mcp_tool_name(t).is_some(),
        )?;
        return classify_first_party_mcp_tool_name(&agreed).map(|k| (k, true));
    }
    None
}

/// Validate that a first-party governance-staging MCP call (`cortex_request_access` or
/// `cortex_teach_rule`) contains ONLY its exact `additionalProperties: false` scalar argument
/// keys (matching `mcp_stdio/dispatch.rs`), rejecting any smuggled keys or nested containers.
fn has_strict_first_party_staging_args(
    args: &Value,
    is_top_level_payload: bool,
    is_call_mcp_tool: bool,
    allowed_keys: &[&str],
) -> bool {
    if is_top_level_payload {
        return false;
    }
    let Some(map) = args.as_object() else { return false; };
    let inner = if is_call_mcp_tool {
        let mut arg_obj: Option<&serde_json::Map<String, Value>> = None;
        for (k, v) in map {
            match k.as_str() {
                "ServerName" | "serverName" | "server_name"
                | "ToolName" | "toolName" | "tool_name" => {}
                "Arguments" | "arguments" | "args" if arg_obj.is_none() => {
                    arg_obj = Some(match v.as_object() { Some(o) => o, None => return false });
                }
                _ => return false,
            }
        }
        match arg_obj { Some(o) => o, None => return true }
    } else {
        map
    };
    inner.iter().all(|(k, v)| allowed_keys.contains(&k.as_str()) && !v.is_object() && !v.is_array())
}

/// Recognize capitalized `"Target"` as an old-code search block ONLY when paired with a
/// replacement sibling key in the same tool-argument object (e.g. Antigravity `edit_file`:
/// `{ "Path": "...", "Target": "...", "Replacement": "..." }`).
/// Standalone `"Target"` (e.g. a custom copy/move MCP tool) and lowercase `"target"` /
/// `"TargetFile"` / `"TargetPath"` remain strict file-path targets (`DF-10`).
fn is_edit_search_target_key(ks: &str, map: &serde_json::Map<String, Value>) -> bool {
    ks == "Target"
        && (map.contains_key("Replacement")
            || map.contains_key("replacement")
            || map.contains_key("ReplacementContent")
            || map.contains_key("new_str")
            || map.contains_key("new_string")
            || map.contains_key("newString")
            || map.contains_key("newText")
            || map.contains_key("replace"))
}

const REQUEST_ACCESS_ALLOWED_KEYS: &[&str] = &[
    "target",
    "capability",
    "recursive",
    "reason",
    "suggested_duration",
    "request_subagent_read",
];
const TEACH_RULE_ALLOWED_KEYS: &[&str] =
    &["title", "body", "reversibility", "namespace", "supersedes_uid", "polarity_hint"];

fn is_claude_prose_prompt_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "agent" | "task" | "webfetch"
    )
}

struct CollectSink<'a, 'b> {
    is_top_level_payload: bool,
    skip_prose_prompt_leaf: bool,
    targets: &'b mut Vec<&'a str>,
    dir_targets: &'b mut Vec<&'a str>,
    contents: &'b mut Vec<&'a str>,
    patch_texts: &'b mut Vec<&'a str>,
    shell_cmds: &'b mut Vec<&'a str>,
    has_non_mcp_fs_target: bool,
    policy: &'b cortex_core::RepoPathPolicy,
}

fn collect_skipped_array_nested<'a>(
    arr: &'a [Value],
    depth: usize,
    sink: &mut CollectSink<'a, '_>,
) {
    if depth > MAX_JSON_COLLECT_DEPTH {
        return;
    }
    for item in arr {
        match item {
            Value::Object(_) => collect_inner(item, depth + 1, sink),
            Value::Array(inner) => collect_skipped_array_nested(inner, depth + 1, sink),
            _ => {}
        }
    }
}

fn collect_inner<'a>(val: &'a Value, depth: usize, sink: &mut CollectSink<'a, '_>) {
    if depth > MAX_JSON_COLLECT_DEPTH {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                if let Some(s) = item.as_str() {
                    let trimmed = s.trim();
                    if looks_like_leaf_path_with_policy(trimmed, sink.policy) {
                        sink.targets.push(strip_file_uri_prefix(trimmed));
                        sink.has_non_mcp_fs_target = true;
                    }
                    if contains_inline_suppression_comment(s) {
                        sink.contents.push(s);
                    }
                } else {
                    collect_inner(item, depth + 1, sink);
                }
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let ks = k.as_str();
                if let Some(s) = v.as_str() {
                    let mut matched_known = false;
                    if matches!(ks, "CommandLine" | "command" | "cmd" | "script") {
                        matched_known = true;
                        let trimmed = s.trim();
                        if !trimmed.is_empty() {
                            sink.shell_cmds.push(trimmed);
                        }
                    }
                    if matches!(ks, "cwd" | "Cwd" | "worktree") {
                        matched_known = true;
                        if !(sink.is_top_level_payload && depth == 0) {
                            let cleaned = strip_file_uri_prefix(s);
                            if !cleaned.is_empty() {
                                sink.dir_targets.push(cleaned);
                            }
                        }
                    }
                    if matches!(
                        ks,
                        "Path" | "TargetFile" | "FilePath" | "file_path" | "target_file" | "path"
                            | "filePath" | "filename" | "file_name" | "fileName" | "file"
                            | "notebook_path" | "AbsolutePath" | "TargetPath" | "targetPath"
                            | "target" | "source" | "src" | "from" | "to" | "destination" | "dest"
                            | "src_path" | "sourcePath" | "dest_path" | "destPath" | "old_path"
                            | "new_path" | "output" | "output_path" | "outputPath" | "out_path"
                            | "outPath" | "uri"
                    ) {
                        matched_known = true;
                        let cleaned = strip_file_uri_prefix(s);
                        if !cleaned.is_empty() {
                            sink.targets.push(cleaned);
                            sink.has_non_mcp_fs_target = true;
                        }
                    }
                    if matches!(
                        ks,
                        "dir_path" | "directory" | "cwd_override" | "workdir" | "dirPath" | "folder"
                            | "SearchPath" | "DirectoryPath"
                    ) {
                        matched_known = true;
                        let cleaned = strip_file_uri_prefix(s);
                        if !cleaned.is_empty() {
                            sink.dir_targets.push(cleaned);
                        }
                    }
                    if matches!(
                        ks,
                        "Content" | "Replacement" | "ReplacementContent" | "content"
                            | "replacement" | "new_str" | "new_string" | "newString"
                            | "new_source" | "newText" | "CodeContent" | "body" | "text"
                            | "contents" | "data" | "code" | "patch" | "patchText"
                            | "diff" | "unified_diff"
                    ) {
                        matched_known = true;
                        sink.contents.push(s);
                    }
                    if matches!(ks, "patch" | "patchText" | "diff" | "unified_diff")
                        && !s.trim().is_empty()
                    {
                        sink.patch_texts.push(s);
                    }
                    if !matched_known
                        && !is_skipped_leaf_key(ks)
                        && !is_edit_search_target_key(ks, map)
                        && !(sink.skip_prose_prompt_leaf
                            && depth == 0
                            && ks.eq_ignore_ascii_case("prompt"))
                    {
                        let trimmed = s.trim();
                        if looks_like_leaf_path_with_policy(trimmed, sink.policy) {
                            sink.targets.push(strip_file_uri_prefix(trimmed));
                            sink.has_non_mcp_fs_target = true;
                        }
                        if contains_inline_suppression_comment(s) {
                            sink.contents.push(s);
                        }
                    }
                } else if let Value::Array(arr) = v {
                    if is_skipped_leaf_key(ks) {
                        collect_skipped_array_nested(arr, depth + 1, sink);
                        continue;
                    }
                    let is_mcp_path_array = matches!(
                        ks,
                        "changed_files" | "changedFiles" | "active_paths" | "activePaths"
                    );
                    if is_mcp_path_array
                        || matches!(
                            ks,
                            "paths" | "files" | "file_paths" | "target_files" | "targets" | "uris"
                                | "destinations"
                        )
                    {
                        for item in arr {
                            if let Some(s) = item.as_str() {
                                let cleaned = strip_file_uri_prefix(s);
                                if !cleaned.is_empty() {
                                    sink.targets.push(cleaned);
                                    if !is_mcp_path_array {
                                        sink.has_non_mcp_fs_target = true;
                                    }
                                }
                            } else {
                                collect_inner(item, depth + 1, sink);
                            }
                        }
                    } else {
                        collect_inner(v, depth + 1, sink);
                    }
                } else if v.is_object() {
                    collect_inner(v, depth + 1, sink);
                }
            }
        }
        _ => {}
    }
}

/// Collect targets, directory targets, contents, patches, and shell commands from `args`.
/// Returns `true` iff `tool_name`/`args` names a narrow first-party CORTEX-OS MCP tool:
/// either a read-only epistemic tool (`cortex_steelman_challenge`, `cortex_socratic_explain`,
/// `recall_context`) with zero non-MCP filesystem/dir/shell/patch/content arguments (`DF-10`),
/// or a governance-staging tool (`cortex_request_access`, `cortex_teach_rule`) carrying strictly
/// its `additionalProperties: false` scalar argument keys (preventing PreToolUse deadlock).
#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_file_targets_and_contents_with_cmds<'a>(
    tool_name: &str,
    args: &'a Value,
    is_top_level_payload: bool,
    is_claude_harness: bool,
    targets: &mut Vec<&'a str>,
    dir_targets: &mut Vec<&'a str>,
    contents: &mut Vec<&'a str>,
    patch_texts: &mut Vec<&'a str>,
    shell_cmds: &mut Vec<&'a str>,
    policy: &cortex_core::RepoPathPolicy,
) -> bool {
    let first_party = resolve_first_party_cortex_mcp_tool(tool_name, args);
    if let Some((kind, is_call_mcp_tool)) = first_party {
        let staging_keys = match kind {
            FirstPartyMcpTool::RequestAccess => Some(REQUEST_ACCESS_ALLOWED_KEYS),
            FirstPartyMcpTool::TeachRule => Some(TEACH_RULE_ALLOWED_KEYS),
            FirstPartyMcpTool::ReadOnlyEpistemic => None,
        };
        if let Some(allowed) = staging_keys
            && has_strict_first_party_staging_args(args, is_top_level_payload, is_call_mcp_tool, allowed)
        {
            return true;
        }
    }
    let mut sink = CollectSink {
        is_top_level_payload,
        skip_prose_prompt_leaf: is_claude_harness
            && !is_top_level_payload
            && is_claude_prose_prompt_tool(tool_name),
        targets,
        dir_targets,
        contents,
        patch_texts,
        shell_cmds,
        has_non_mcp_fs_target: false,
        policy,
    };
    collect_inner(args, 0, &mut sink);
    matches!(first_party, Some((FirstPartyMcpTool::ReadOnlyEpistemic, _)))
        && !sink.has_non_mcp_fs_target
        && sink.dir_targets.is_empty()
        && sink.shell_cmds.is_empty()
        && sink.patch_texts.is_empty()
        && sink.contents.is_empty()
}

pub fn collect_file_targets_and_contents<'a>(
    args: &'a Value,
    targets: &mut Vec<&'a str>,
    dir_targets: &mut Vec<&'a str>,
    contents: &mut Vec<&'a str>,
    patch_texts: &mut Vec<&'a str>,
) {
    let mut ignored_cmds = Vec::new();
    let empty_policy = cortex_core::RepoPathPolicy::empty();
    let mut sink = CollectSink {
        is_top_level_payload: false,
        skip_prose_prompt_leaf: false,
        targets,
        dir_targets,
        contents,
        patch_texts,
        shell_cmds: &mut ignored_cmds,
        has_non_mcp_fs_target: false,
        policy: &empty_policy,
    };
    collect_inner(args, 0, &mut sink);
}