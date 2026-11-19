//! Stateless Read-Only Offline XML Fallback (`D3`, `GAP-08`).
//!
//! When `cortex serve` UDS socket is unreachable, reads `_genesis/constitution.yaml` and verified
//! stamped `docs/adr/*.md` / `_cortex/decisions/*.md` files directly from Git working tree via
//! `O_NOFOLLOW` (`0` SQLite connections, `0` embedding models) and emits a compact
//! `<cortex_context_<nonce>>` XML envelope prefixed with
//! `[CORTEX-OS: daemon offline — stateless Git snapshot active]`.

#![forbid(unsafe_code)]

use crate::adr::split_markdown_frontmatter;
use crate::harnesses::io_safe::{read_regular_utf8_nofollow, verify_dir_chain_nofollow};
use crate::ipc::constant_time_eq;
use crate::xml_envelope::{
    generate_csprng_nonce_128, render_cortex_context_xml, RecallEnvelopeData, RecallNodeItem,
};
use cortex_core::{parse_markdown_adr, Constitution, EpistemicStatus, Sensitivity};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

/// Canonical prefix banner emitted when `cortex serve` is offline and stateless fallback activates.
pub const STATELESS_OFFLINE_BANNER: &str =
    "[CORTEX-OS: daemon offline — stateless Git snapshot active]";

/// Once-per-session diagnostic emitted when `cortex serve` is offline and no local stamped fallback exists (`GAP-08`).
pub const OFFLINE_DAEMON_SESSION_WARNING: &str =
    "[CORTEX-OS WARNING: cortex serve offline — memory recall skipped; using stateless hooks only]";

/// Return `true` only when `workspace_root` is initialized with at least one CORTEX-OS directory
/// (`_genesis`, `_cortex`, `.cortex`, or `docs/adr`), avoiding spurious banners in bare repositories.
pub fn workspace_has_cortex_markers(workspace_root: &Path) -> bool {
    let Ok(ws_meta) = fs::symlink_metadata(workspace_root) else {
        return false;
    };
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return false;
    }
    for dir in ["_genesis", "_cortex", ".cortex"] {
        if fs::symlink_metadata(workspace_root.join(dir))
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            return true;
        }
    }
    matches!(verify_dir_chain_nofollow(workspace_root, &["docs", "adr"]), Ok(true))
}

/// Emit [`OFFLINE_DAEMON_SESSION_WARNING`] at most once per `session_key` (bounded to `256` tracked sessions).
pub fn format_offline_notice_once(session_key_opt: Option<&str>) -> Option<&'static str> {
    static SEEN: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let key = session_key_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default-session")
        .to_string();
    let cell = SEEN.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = cell.lock().unwrap_or_else(|e| e.into_inner());
    if guard.contains(&key) {
        return None;
    }
    if guard.len() >= 256 {
        guard.clear();
    }
    guard.insert(key);
    Some(OFFLINE_DAEMON_SESSION_WARNING)
}

/// Emit [`OFFLINE_DAEMON_SESSION_WARNING`] at most once per `(workspace, session)` even across
/// separate short-lived CLI hook processes, and only when the workspace has CORTEX-OS markers.
pub fn format_offline_notice_once_for_workspace(
    workspace_root: &Path,
    session_key_opt: Option<&str>,
) -> Option<&'static str> {
    if !workspace_has_cortex_markers(workspace_root) {
        return None;
    }
    let session = session_key_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default-session");
    let canonical_ws = fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());
    let mut hasher = blake3::Hasher::new();
    hasher.update(canonical_ws.to_string_lossy().as_bytes());
    hasher.update(b"\0");
    hasher.update(session.as_bytes());
    let scope_hex = hasher.finalize().to_hex();
    format_offline_notice_once(Some(scope_hex.as_str()))?;

    let marker = std::env::temp_dir().join(format!("cortex-offline-notice-{}.seen", &scope_hex[..24]));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(&marker) {
        Ok(_) => Some(OFFLINE_DAEMON_SESSION_WARNING),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => None,
        Err(_) => Some(OFFLINE_DAEMON_SESSION_WARNING),
    }
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

fn tokenize_query_keywords(query: &str) -> Vec<String> {
    let mut toks: Vec<String> = query
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .map(|s| s.trim().to_lowercase())
        .filter(|s| s.len() >= 2)
        .collect();
    toks.sort();
    toks.dedup();
    toks
}

fn score_node_against_keywords(node: &RecallNodeItem, keywords: &[String]) -> usize {
    if keywords.is_empty() {
        return if node.node_type == "Axiom" { 2 } else { 1 };
    }
    let hay = format!(
        "{} {} {}",
        node.uid.to_lowercase(),
        node.title.to_lowercase(),
        node.body.to_lowercase()
    );
    let hits = keywords.iter().filter(|kw| hay.contains(kw.as_str())).count();
    hits * 4 + usize::from(node.node_type == "Axiom")
}

fn verify_stamped_adr_markdown(raw: &str, fallback_stem: &str) -> Option<RecallNodeItem> {
    let (_fm_opt, raw_body_after_fm) = split_markdown_frontmatter(raw);
    let parsed = parse_markdown_adr(raw).ok()?;
    let stamp = parsed
        .frontmatter
        .cortex_stamp
        .as_deref()
        .map(str::trim)
        .filter(|s| s.len() == 64)?;

    let trimmed_body = raw_body_after_fm.trim_start_matches(['\r', '\n']);
    let hash_trimmed = blake3::hash(trimmed_body.as_bytes()).to_hex();
    let hash_parsed = blake3::hash(parsed.body.as_bytes()).to_hex();
    if !constant_time_eq(stamp.as_bytes(), hash_trimmed.as_str().as_bytes())
        && !constant_time_eq(stamp.as_bytes(), hash_parsed.as_str().as_bytes())
    {
        return None;
    }

    let status = parsed.frontmatter.epistemic_status?;
    if !matches!(
        status,
        EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
    ) {
        return None;
    }
    let sens = parsed.frontmatter.sensitivity.unwrap_or(Sensitivity::Shareable);
    if sens == Sensitivity::LocalOnly {
        // Enforce fail-closed `cloud_llm` privacy wall even in offline mode.
        return None;
    }

    let uid = parsed
        .frontmatter
        .uid
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("ADR-{}", fallback_stem.to_ascii_uppercase()));
    let title = parsed
        .frontmatter
        .title
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            parsed
                .body
                .lines()
                .find_map(|l| l.trim().strip_prefix("# "))
                .unwrap_or(&uid)
                .to_string()
        });
    let rev = parsed
        .frontmatter
        .reversibility
        .map(|r| r.as_str().to_string())
        .unwrap_or_else(|| "one_way_door".to_string());

    Some(RecallNodeItem {
        uid,
        node_type: "Decision".to_string(),
        title,
        body: truncate_utf8_bytes(parsed.body.trim(), 320),
        epistemic_status: status.as_str().to_string(),
        reversibility: rev,
        sensitivity: sens.as_str().to_string(),
    })
}

fn collect_stamped_adrs_in_dir(
    workspace_root: &Path,
    rel_segments: &[&str],
    out: &mut Vec<RecallNodeItem>,
) {
    if !matches!(verify_dir_chain_nofollow(workspace_root, rel_segments), Ok(true)) {
        return;
    }
    let mut dir = workspace_root.to_path_buf();
    for seg in rel_segments {
        dir.push(seg);
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let mut md_paths: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
        .collect();
    md_paths.sort();

    for path in md_paths.into_iter().take(64) {
        let Ok(raw) = read_regular_utf8_nofollow(&path, 256 * 1024, "stateless ADR") else {
            continue;
        };
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("adr");
        if let Some(item) = verify_stamped_adr_markdown(&raw, stem) {
            out.push(item);
        }
    }
}

/// Build a compact `<cortex_context_<nonce>>` XML snapshot from `_genesis/constitution.yaml` and
/// verified stamped ADR `.md` files (`O_NOFOLLOW`, `0` SQLite opens), or `None` when the workspace
/// has neither an on-disk constitution nor stamped shareable ADRs.
pub fn build_stateless_offline_xml_fallback(workspace_root: &Path, query: &str) -> Option<String> {
    let ws_meta = fs::symlink_metadata(workspace_root).ok()?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() {
        return None;
    }

    let mut candidates: Vec<RecallNodeItem> = Vec::new();

    // 1. Read `_genesis/constitution.yaml` strictly when present on disk without symlinks.
    if matches!(verify_dir_chain_nofollow(workspace_root, &["_genesis"]), Ok(true)) {
        let const_path = workspace_root.join("_genesis/constitution.yaml");
        if read_regular_utf8_nofollow(&const_path, 50 * 1024, "_genesis/constitution.yaml").is_ok() {
            if let Ok((doc, true)) = Constitution::load_from_workspace(workspace_root) {
                for ax in doc.axioms {
                    let title = format!("Constitutional Axiom {}", ax.id);
                    candidates.push(RecallNodeItem {
                        uid: ax.id,
                        node_type: "Axiom".to_string(),
                        title,
                        body: truncate_utf8_bytes(&ax.statement, 320),
                        epistemic_status: "CONSTITUTIONAL".to_string(),
                        reversibility: ax.reversibility.as_str().to_string(),
                        sensitivity: "public".to_string(),
                    });
                }
            }
        }
    }

    // 2. Read BLAKE3-stamped `HUMAN_VERIFIED` ADRs (`docs/adr/*.md` and `_cortex/decisions/*.md`).
    collect_stamped_adrs_in_dir(workspace_root, &["docs", "adr"], &mut candidates);
    collect_stamped_adrs_in_dir(workspace_root, &["_cortex", "decisions"], &mut candidates);

    if candidates.is_empty() {
        return None;
    }

    let keywords = tokenize_query_keywords(query);
    candidates.sort_by(|a, b| {
        let sb = score_node_against_keywords(b, &keywords);
        let sa = score_node_against_keywords(a, &keywords);
        sb.cmp(&sa).then_with(|| a.uid.cmp(&b.uid))
    });
    candidates.truncate(8);

    let nonce = generate_csprng_nonce_128().ok()?;
    let env_data = RecallEnvelopeData {
        active_nodes: candidates,
        ..RecallEnvelopeData::default()
    };
    let xml = render_cortex_context_xml(&nonce, &env_data, 800).ok()?;
    Some(format!("{STATELESS_OFFLINE_BANNER}\n{xml}"))
}
