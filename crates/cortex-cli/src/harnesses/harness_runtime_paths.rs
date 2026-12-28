//! Strict per-harness `$HOME` runtime-path authorization (`H5`, `DF-01a`..`DF-01e`, and
//! 6-harness dogfood parity across Antigravity, Claude Code, Cursor, Gemini CLI, OpenCode, and Pi).
//!
//! Security invariants:
//! - Strictly isolated by explicit [`HarnessId`]: zero cross-harness leakage (e.g., Claude cannot
//!   access Antigravity `brain/` or Cursor `agent-tools/`).
//! - Never applies to shell commands (`run_command`, `Bash`, `run_shell_command`, etc.) or
//!   workspace-relative directories (`.claude/**`, `.cursor/**`, `.gemini/**`, `.opencode/**`, `.pi/**`).
//! - Enforces `O_NOFOLLOW | O_NONBLOCK`, component-by-component `lstat` symlink rejection, EUID
//!   ownership checks, canonical containment, and secret/config filename carve-outs.

#![forbid(unsafe_code)]

use crate::harnesses::HarnessId;
use crate::harnesses::agy_transcript::ALLOWED_ANTIGRAVITY_SURFACES;
use crate::harnesses::guard_core::is_read_only_tool_name;
use crate::harnesses::io_safe::{HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK};
use crate::harnesses::path_namei::{
    normalize_lexical_abs, resolve_kernel_abs_preserving_tail, strip_path_prefix,
};
use crate::harnesses::path_policy::{
    is_other_user_tilde_path, is_secret_segments, is_windows_drive_path,
};
use crate::ipc::current_euid;
use serde_json::Value;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

const MAX_RUNTIME_SEG_DEPTH: usize = 64;

const FORBIDDEN_RUNTIME_FILENAMES: &[&str] = &[
    "settings.json",
    "settings.local.json",
    "hooks.json",
    "mcp.json",
    "mcp_config.json",
    "cli-config.json",
    "argv.json",
    "opencode.json",
    "opencode.jsonc",
    "oauth_creds.json",
    "google_accounts.json",
    ".credentials.json",
    "credentials.json",
    "auth.json",
    "claude.md",
    "gemini.md",
    "agents.md",
    "ws_cap.token",
    "snapshot.key",
    "grants.key",
    "dek_keyring.json",
    "webauthn_creds.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git-credentials",
];

fn is_valid_id_slug(s: &str, min_len: usize, max_len: usize) -> bool {
    let bytes = s.as_bytes();
    (min_len..=max_len).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !s.contains("..")
}

fn is_valid_conversation_slug(conv_id: &str) -> bool {
    let bytes = conv_id.as_bytes();
    (8..=64).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_safe_runtime_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.starts_with('.')
        && !s.contains("..")
        && !s.contains(['*', '?', '[', '{', '/', '\\', '\0'])
        && !s.chars().any(char::is_control)
}

fn is_digits_slug(s: &str) -> bool {
    (1..=12).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn contains_forbidden_runtime_secret_or_config(segs: &[String]) -> bool {
    let refs: Vec<&str> = segs.iter().map(String::as_str).collect();
    if is_secret_segments(&refs) {
        return true;
    }
    for seg in segs {
        let low = seg.to_ascii_lowercase();
        if matches!(low.as_str(), ".git" | ".cortex" | ".ssh" | ".aws" | ".gnupg" | ".kube" | ".docker")
            || FORBIDDEN_RUNTIME_FILENAMES.contains(&low.as_str())
            || low == ".env"
            || (low.starts_with(".env.") && !cortex_core::is_env_template_filename(&low))
            || low.starts_with("oauth")
            || low.starts_with(".credentials")
        {
            return true;
        }
    }
    false
}

fn is_harness_write_tool(harness: HarnessId, tool_name: &str) -> bool {
    let low = tool_name.trim().to_ascii_lowercase();
    match harness {
        HarnessId::Antigravity => matches!(
            low.as_str(),
            "write_file" | "edit_file" | "replace_file_content" | "multi_replace_file_content"
        ),
        HarnessId::Claude => matches!(
            low.as_str(),
            "write" | "edit" | "multiedit" | "write_file" | "edit_file"
        ),
        HarnessId::Cursor | HarnessId::GeminiLegacy | HarnessId::OpenCode | HarnessId::Pi => false,
    }
}

fn has_percent_smuggling(s: &str) -> bool {
    let low = s.to_ascii_lowercase();
    low.contains("%2e") || low.contains("%2f") || low.contains("%5c") || low.contains("%00")
}

/// Extract relative segments under `home` after rejecting traversal, smuggled encodings,
/// symlinks on `$HOME`, and UID mismatches.
fn parse_home_relative_target(
    raw_target: &str,
    home: &Path,
) -> Option<(u32, PathBuf, Vec<String>)> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty()
        || trimmed.len() > 1024
        || trimmed.chars().any(char::is_control)
        || has_percent_smuggling(trimmed)
        || cortex_core::grants::contains_confusable_path_homoglyph(trimmed)
    {
        return None;
    }
    let stripped = cortex_core::grants::strip_file_uri_prefix(trimmed);
    if is_other_user_tilde_path(stripped) || is_windows_drive_path(stripped) {
        return None;
    }

    let euid = current_euid();
    let hmeta = fs::symlink_metadata(home).ok()?;
    if hmeta.file_type().is_symlink() || !hmeta.is_dir() || hmeta.uid() != euid {
        return None;
    }
    let canon_home = fs::canonicalize(home).ok()?;
    let norm = stripped.replace('\\', "/");

    let expanded = if let Some(after) = norm.strip_prefix("~/") {
        home.join(after)
    } else if norm.starts_with('/') {
        PathBuf::from(&norm)
    } else {
        return None;
    };

    if !expanded.is_absolute()
        || expanded
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return None;
    }

    let rel = expanded
        .strip_prefix(home)
        .or_else(|_| expanded.strip_prefix(&canon_home))
        .ok()?;
    let mut segs = Vec::new();
    for comp in rel.components() {
        let Component::Normal(os) = comp else {
            return None;
        };
        let s = os.to_str()?;
        if s.is_empty()
            || s.contains(['*', '?', '[', '{', '\0'])
            || s.chars().any(char::is_control)
        {
            return None;
        }
        segs.push(s.to_string());
    }
    if segs.is_empty() || segs.len() > MAX_RUNTIME_SEG_DEPTH {
        return None;
    }
    Some((euid, canon_home, segs))
}

/// Walk `home/segs[..]` component-by-component with `lstat` + `O_NOFOLLOW | O_NONBLOCK` + EUID check,
/// requiring at least `min_existing_prefix_len` directory components to exist on disk as real EUID-owned
/// directories and verifying canonical containment strictly beneath `canon_home/segs[..min_existing_prefix_len]`.
fn verify_home_chain_nofollow_euid(
    home: &Path,
    canon_home: &Path,
    euid: u32,
    segs: &[String],
    min_existing_prefix_len: usize,
) -> bool {
    if segs.len() < min_existing_prefix_len || min_existing_prefix_len == 0 {
        return false;
    }
    let mut cur = home.to_path_buf();
    let mut deepest_existing_dir: Option<PathBuf> = None;

    for (idx, seg) in segs.iter().enumerate() {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || meta.uid() != euid {
                    return false;
                }
                if idx < min_existing_prefix_len || idx + 1 < segs.len() {
                    if !meta.is_dir() {
                        return false;
                    }
                    deepest_existing_dir = Some(cur.clone());
                } else if meta.is_dir() {
                    deepest_existing_dir = Some(cur.clone());
                } else if !meta.is_file() {
                    return false;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if idx < min_existing_prefix_len {
                    return false;
                }
                break;
            }
            Err(_) => return false,
        }
    }

    // Open the verified root prefix (or leaf if existing) with `O_NOFOLLOW | O_NONBLOCK` and verify EUID.
    let anchor_dir = deepest_existing_dir.unwrap_or_else(|| {
        let mut p = home.to_path_buf();
        for s in &segs[..min_existing_prefix_len] {
            p.push(s);
        }
        p
    });
    let mut open_opts = OpenOptions::new();
    open_opts
        .read(true)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let Ok(fd) = open_opts.open(&anchor_dir) else {
        return false;
    };
    let Ok(fd_meta) = fd.metadata() else {
        return false;
    };
    if !fd_meta.is_dir() || fd_meta.uid() != euid {
        return false;
    }

    // Verify canonical path containment inside the required prefix root.
    let canon_home_str = normalize_lexical_abs(&canon_home.to_string_lossy().replace('\\', "/"));
    let expected_prefix = format!(
        "{canon_home_str}/{}",
        segs[..min_existing_prefix_len].join("/")
    );
    let raw_abs = format!(
        "{}/{}",
        normalize_lexical_abs(&home.to_string_lossy().replace('\\', "/")),
        segs.join("/")
    );
    let Some(canon_target) = resolve_kernel_abs_preserving_tail(&raw_abs) else {
        return false;
    };
    canon_target == expected_prefix
        || strip_path_prefix(&canon_target, &expected_prefix).is_some()
}

struct RuntimeVerifyCtx<'a> {
    tool_name: &'a str,
    payload: &'a Value,
    is_ro: bool,
    is_write_edit: bool,
    is_dir_target: bool,
    home: &'a Path,
    canon_home: &'a Path,
    euid: u32,
}

fn is_existing_dir_under(home: &Path, segs: &[String]) -> bool {
    let mut p = home.to_path_buf();
    for s in segs {
        p.push(s);
    }
    fs::symlink_metadata(&p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
}

fn verify_antigravity_runtime_target(segs: &[String], v: &RuntimeVerifyCtx<'_>) -> bool {
    let (tool_name, payload, is_ro, is_write_edit, is_dir_target, home, canon_home, euid) = (
        v.tool_name,
        v.payload,
        v.is_ro,
        v.is_write_edit,
        v.is_dir_target,
        v.home,
        v.canon_home,
        v.euid,
    );
    if segs.len() < 3
        || segs[0] != ".gemini"
        || !ALLOWED_ANTIGRAVITY_SURFACES.contains(&segs[1].as_str())
    {
        return false;
    }
    match segs[2].as_str() {
        "brain" => {
            let Some(conv_id) = payload
                .get("conversationId")
                .or_else(|| payload.get("conversation_id"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| is_valid_conversation_slug(s))
            else {
                return false;
            };
            if segs.get(3).map(String::as_str) != Some(conv_id) {
                return false;
            }
            // If `artifactDirectoryPath` is supplied in the payload, it MUST verify strictly
            // (`O_NOFOLLOW`, EUID, exact match). For the first write in a fresh conversation where
            // `brain/<convId>` does not exist yet, verify `brain/` via `O_NOFOLLOW`/EUID and confirm
            // `art_path` is not a dangling symlink.
            if let Some(raw_art_dir) = payload
                .get("artifactDirectoryPath")
                .or_else(|| payload.get("artifact_directory_path"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let art_path = Path::new(raw_art_dir);
                if !art_path.is_absolute()
                    || art_path
                        .components()
                        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
                {
                    return false;
                }
                let mut opts = OpenOptions::new();
                opts.read(true)
                    .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
                let expected_brain = canon_home.join(".gemini").join(&segs[1]).join("brain");
                let expected_canon = expected_brain.join(conv_id);
                match opts.open(art_path) {
                    Ok(fd) => {
                        let Ok(meta) = fd.metadata() else {
                            return false;
                        };
                        if !meta.is_dir() || meta.uid() != euid {
                            return false;
                        }
                        let Ok(actual_canon) = fs::canonicalize(art_path) else {
                            return false;
                        };
                        if actual_canon != expected_canon {
                            return false;
                        }
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::NotFound
                            && is_write_edit
                            && !is_dir_target =>
                    {
                        // Reject dangling symlink at `art_path`.
                        if fs::symlink_metadata(art_path).is_ok() {
                            return false;
                        }
                        if art_path.file_name().and_then(|s| s.to_str()) != Some(conv_id) {
                            return false;
                        }
                        let Some(art_parent) = art_path.parent() else {
                            return false;
                        };
                        let Ok(pfd) = opts.open(art_parent) else {
                            return false;
                        };
                        let Ok(pmeta) = pfd.metadata() else {
                            return false;
                        };
                        if !pmeta.is_dir() || pmeta.uid() != euid {
                            return false;
                        }
                        let Ok(parent_canon) = fs::canonicalize(art_parent) else {
                            return false;
                        };
                        if parent_canon != expected_brain {
                            return false;
                        }
                    }
                    Err(_) => return false,
                }
            }

            // Allow creating the first artifact in a fresh Antigravity conversation when `brain/`
            // exists (`O_NOFOLLOW` + EUID verified) and `<convId>` does not exist yet (`H5`).
            let min_existing = if is_write_edit && !is_dir_target { 3 } else { 4 };
            if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, min_existing) {
                return false;
            }

            let tail = &segs[4..];
            if tail.is_empty() {
                return is_ro && is_dir_target;
            }
            if tail[0].eq_ignore_ascii_case(".system_generated") {
                // DF-01a: Read-only on `.system_generated/steps/<digits>/output.txt`.
                if tail.len() == 4
                    && tail[1] == "steps"
                    && is_digits_slug(&tail[2])
                    && tail[3] == "output.txt"
                {
                    let ro_file_tool = matches!(
                        tool_name.trim().to_ascii_lowercase().as_str(),
                        "read_file" | "view_file" | "read"
                    );
                    return is_ro && ro_file_tool && !is_dir_target;
                }
                // ADR-0014 §1 (DF-K): Read-only on `.system_generated/tasks/<safe-slug>.log`.
                if tail.len() == 3 && tail[1] == "tasks" {
                    let leaf = &tail[2];
                    let slug_ok = !leaf.starts_with('.')
                        && leaf.ends_with(".log")
                        && leaf
                            .strip_suffix(".log")
                            .is_some_and(|stem| is_valid_id_slug(stem, 1, 128))
                        && !contains_forbidden_runtime_secret_or_config(&tail[1..])
                        && !is_existing_dir_under(home, segs);
                    let ro_file_tool = matches!(
                        tool_name.trim().to_ascii_lowercase().as_str(),
                        "read_file" | "view_file" | "read"
                    );
                    return is_ro && ro_file_tool && !is_dir_target && slug_ok;
                }
                // DF-01b: Read+write on `.system_generated/swarm/plan.json` (while `.system_generated/logs/**` stays DENIED!).
                if tail.len() == 3 && tail[1] == "swarm" && tail[2] == "plan.json" {
                    let ok_leaf = !is_dir_target || (is_ro && !is_existing_dir_under(home, segs));
                    return (is_ro || is_write_edit) && ok_leaf;
                }
                return false;
            }
            if contains_forbidden_runtime_secret_or_config(tail) {
                return false;
            }
            if is_ro {
                return true;
            }
            is_write_edit && !is_dir_target
        }
        "mcp" => {
            // DF-01c: Read-only lazy MCP tool schemas (`mcp/<server>/<tool>.json` and `instructions.md`).
            if !is_ro {
                return false;
            }
            if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 3) {
                return false;
            }
            let tail = &segs[3..];
            if tail.is_empty() {
                return is_dir_target;
            }
            if !is_safe_runtime_slug(&tail[0]) {
                return false;
            }
            if tail.len() == 1 {
                return is_dir_target;
            }
            if tail.len() == 2 && (!is_dir_target || !is_existing_dir_under(home, segs)) {
                let leaf = &tail[1];
                if leaf.starts_with('.') || contains_forbidden_runtime_secret_or_config(tail) {
                    return false;
                }
                let low = leaf.to_ascii_lowercase();
                return low == "instructions.md" || low.ends_with(".json");
            }
            false
        }
        _ => false,
    }
}

fn verify_claude_runtime_target(
    segs: &[String],
    is_ro: bool,
    is_write_edit: bool,
    is_dir_target: bool,
    home: &Path,
    canon_home: &Path,
    euid: u32,
) -> bool {
    if segs.len() < 2 || segs[0] != ".claude" {
        return false;
    }
    match segs[1].as_str() {
        "projects" => {
            // Read-only truncated large-tool output spillover: `~/.claude/projects/<project>/tool-results/**`
            if !is_ro || segs.len() < 4 || !is_safe_runtime_slug(&segs[2]) || segs[3] != "tool-results" {
                return false;
            }
            if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 4) {
                return false;
            }
            let tail = &segs[4..];
            if tail.is_empty() {
                return is_dir_target;
            }
            !tail.iter().any(|s| s.starts_with('.'))
                && !contains_forbidden_runtime_secret_or_config(tail)
        }
        "plans" => {
            // Read+write on `~/.claude/plans/<plan>.md` (Claude Plan Mode); read-only list on `~/.claude/plans`.
            if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 2) {
                return false;
            }
            let tail = &segs[2..];
            if tail.is_empty() {
                return is_ro && is_dir_target;
            }
            if tail.len() != 1 || (is_dir_target && (!is_ro || is_existing_dir_under(home, segs))) {
                return false;
            }
            let leaf = &tail[0];
            !leaf.starts_with('.')
                && leaf.to_ascii_lowercase().ends_with(".md")
                && !contains_forbidden_runtime_secret_or_config(tail)
                && (is_ro || is_write_edit)
        }
        _ => false,
    }
}

fn verify_cursor_runtime_target(
    segs: &[String],
    is_ro: bool,
    is_dir_target: bool,
    home: &Path,
    canon_home: &Path,
    euid: u32,
) -> bool {
    if !is_ro || segs.len() < 3 || segs[0] != ".cursor" {
        return false;
    }
    match segs[1].as_str() {
        "skills" => {
            if !is_safe_runtime_slug(&segs[2]) {
                return false;
            }
            if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 3) {
                return false;
            }
            !contains_forbidden_runtime_secret_or_config(&segs[2..])
        }
        "projects" => {
            if segs.len() < 4 || !is_safe_runtime_slug(&segs[2]) {
                return false;
            }
            match segs[3].as_str() {
                "agent-tools" => {
                    if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 4) {
                        return false;
                    }
                    let tail = &segs[4..];
                    if tail.is_empty() {
                        return is_dir_target;
                    }
                    !tail.iter().any(|s| s.starts_with('.'))
                        && !contains_forbidden_runtime_secret_or_config(tail)
                }
                "mcps" => {
                    if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 4) {
                        return false;
                    }
                    let tail = &segs[4..];
                    if tail.iter().any(|s| s.starts_with('.'))
                        || contains_forbidden_runtime_secret_or_config(tail)
                    {
                        return false;
                    }
                    if is_dir_target {
                        return true;
                    }
                    tail.last()
                        .is_some_and(|leaf| leaf.to_ascii_lowercase().ends_with(".json"))
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn verify_gemini_cli_runtime_target(
    segs: &[String],
    is_ro: bool,
    is_dir_target: bool,
    home: &Path,
    canon_home: &Path,
    euid: u32,
) -> bool {
    if !is_ro || segs.len() < 3 || segs[0] != ".gemini" {
        return false;
    }
    match segs[1].as_str() {
        "skills" => {
            if !is_safe_runtime_slug(&segs[2]) {
                return false;
            }
            if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 3) {
                return false;
            }
            !contains_forbidden_runtime_secret_or_config(&segs[2..])
        }
        "tmp" => {
            if !is_valid_id_slug(&segs[2], 8, 64) {
                return false;
            }
            if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 3) {
                return false;
            }
            let tail = &segs[3..];
            if tail.is_empty() {
                return is_dir_target;
            }
            !tail.iter().any(|s| s.starts_with('.'))
                && !contains_forbidden_runtime_secret_or_config(tail)
        }
        _ => false,
    }
}

fn verify_opencode_runtime_target(
    segs: &[String],
    is_ro: bool,
    home: &Path,
    canon_home: &Path,
    euid: u32,
) -> bool {
    if !is_ro
        || segs.len() < 4
        || segs[0] != ".config"
        || segs[1] != "opencode"
        || segs[2] != "skills"
        || !is_safe_runtime_slug(&segs[3])
    {
        return false;
    }
    if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 4) {
        return false;
    }
    !contains_forbidden_runtime_secret_or_config(&segs[3..])
}

fn verify_pi_runtime_target(
    segs: &[String],
    is_ro: bool,
    home: &Path,
    canon_home: &Path,
    euid: u32,
) -> bool {
    if !is_ro
        || segs.len() < 4
        || segs[0] != ".pi"
        || segs[1] != "agent"
        || segs[2] != "skills"
        || !is_safe_runtime_slug(&segs[3])
    {
        return false;
    }
    if !verify_home_chain_nofollow_euid(home, canon_home, euid, segs, 4) {
        return false;
    }
    !contains_forbidden_runtime_secret_or_config(&segs[3..])
}

/// Return `true` iff `raw_target` is an EUID-verified, `O_NOFOLLOW`-checked, harness-isolated
/// internal runtime path authorized for `harness` and `tool_name` (`H5`, `DF-01a`..`DF-01e`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn is_authorized_harness_runtime_target(
    harness_opt: Option<HarnessId>,
    raw_target: &str,
    tool_name: &str,
    payload: &Value,
    read_only_tool: bool,
    is_dir_target: bool,
    home_dir_opt: Option<&Path>,
) -> bool {
    let Some(harness) = harness_opt else { return false; };
    let Some(home) = home_dir_opt else { return false; };
    let Some((euid, canon_home, segs)) = parse_home_relative_target(raw_target, home) else { return false; };
    let is_ro = read_only_tool && is_read_only_tool_name(tool_name);
    let is_write_edit = !read_only_tool && is_harness_write_tool(harness, tool_name);
    if !is_ro && !is_write_edit { return false; }
    let vctx = RuntimeVerifyCtx {
        tool_name, payload, is_ro, is_write_edit, is_dir_target, home, canon_home: &canon_home, euid,
    };
    match harness {
        HarnessId::Antigravity => verify_antigravity_runtime_target(&segs, &vctx),
        HarnessId::Claude => verify_claude_runtime_target(&segs, is_ro, is_write_edit, is_dir_target, home, &canon_home, euid),
        HarnessId::Cursor => verify_cursor_runtime_target(&segs, is_ro, is_dir_target, home, &canon_home, euid),
        HarnessId::GeminiLegacy => verify_gemini_cli_runtime_target(&segs, is_ro, is_dir_target, home, &canon_home, euid),
        HarnessId::OpenCode => verify_opencode_runtime_target(&segs, is_ro, home, &canon_home, euid),
        HarnessId::Pi => verify_pi_runtime_target(&segs, is_ro, home, &canon_home, euid),
    }
}

/// Resolve and verify an authorized Antigravity conversation runtime scratch script path
/// (`~/.gemini/antigravity/brain/<conversationId>/scratch/**`, non-secret, `O_NOFOLLOW`, EUID)
/// permitted as `run_workflow(ScriptPath=...)` input (`ADR-0014` §1), returning the canonical
/// `$HOME`-expanded `PathBuf` so `~/...` inputs are never mis-joined onto workspace `Cwd`.
pub(crate) fn resolve_verified_antigravity_scratch_script_path(
    harness_opt: Option<HarnessId>,
    raw_target: &str,
    payload: &Value,
    home_dir_opt: Option<&Path>,
) -> Option<PathBuf> {
    if harness_opt != Some(HarnessId::Antigravity) {
        return None;
    }
    let home = home_dir_opt?;
    let (euid, canon_home, segs) = parse_home_relative_target(raw_target, home)?;
    if segs.len() < 6
        || segs[0] != ".gemini"
        || !ALLOWED_ANTIGRAVITY_SURFACES.contains(&segs[1].as_str())
        || segs[2] != "brain"
        || segs[4] != "scratch"
    {
        return None;
    }
    let conv_id = payload
        .get("conversationId")
        .or_else(|| payload.get("conversation_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| is_valid_conversation_slug(s))?;
    if segs[3] != conv_id {
        return None;
    }
    let tail = &segs[4..];
    if tail.iter().any(|s| s.starts_with('.')) || contains_forbidden_runtime_secret_or_config(tail) {
        return None;
    }
    if !verify_home_chain_nofollow_euid(home, &canon_home, euid, &segs, 5) {
        return None;
    }
    let mut resolved = canon_home;
    for seg in &segs {
        resolved.push(seg);
    }
    Some(resolved)
}

/// Return `true` iff `raw_target` is an authorized Antigravity conversation runtime scratch script
/// (`~/.gemini/antigravity/brain/<conversationId>/scratch/**`, non-secret, `O_NOFOLLOW`, EUID)
/// permitted as `run_workflow(ScriptPath=...)` input (`ADR-0014` §1).
#[cfg(test)]
pub(crate) fn is_verified_antigravity_scratch_script_path(
    harness_opt: Option<HarnessId>,
    raw_target: &str,
    payload: &Value,
    home_dir_opt: Option<&Path>,
) -> bool {
    resolve_verified_antigravity_scratch_script_path(harness_opt, raw_target, payload, home_dir_opt)
        .is_some()
}

/// Return `true` iff `raw_target` is an authorized non-code prose/JSON runtime artifact (e.g.
/// Antigravity `brain/<conv>/plan.md` or `.system_generated/swarm/plan.json`, or Claude
/// `~/.claude/plans/my-plan.md`) so prose references to suppression tokens do not false-positive.
pub(crate) fn is_suppression_exempt_runtime_artifact(
    harness_opt: Option<HarnessId>,
    raw_target: &str,
    tool_name: &str,
    payload: &Value,
    home_dir_opt: Option<&Path>,
) -> bool {
    if !is_authorized_harness_runtime_target(harness_opt, raw_target, tool_name, payload, false, false, home_dir_opt) {
        return false;
    }
    let ext = Path::new(raw_target.trim()).extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    matches!(ext.as_deref(), Some("md" | "markdown" | "json" | "txt" | "rst"))
}
