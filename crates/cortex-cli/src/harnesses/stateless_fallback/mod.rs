//! Stateless Read-Only Offline XML Fallback (`D3`, `GAP-08`).
//!
//! Reads `_genesis/constitution.yaml` and BLAKE3-stamped `docs/adr/*.md` / `_cortex/decisions/*.md`
//! directly from disk via `O_NOFOLLOW` (`0` SQLite, `0` models) when `cortex serve` is offline.

#![forbid(unsafe_code)]

mod dedup;

pub use dedup::{
    build_stateless_offline_xml_fallback_deduped, format_offline_notice_once,
    format_offline_notice_once_for_workspace, StatelessFallbackOutcome,
    OFFLINE_DAEMON_SESSION_WARNING, STATELESS_DEDUP_TTL_SECS,
};

use crate::adr::split_markdown_frontmatter;
use crate::harnesses::io_safe::{read_regular_utf8_nofollow, verify_dir_chain_nofollow};
use crate::ipc::constant_time_eq;
use crate::serve::monotonic_iso8601_utc;
use crate::xml_envelope::{
    generate_csprng_nonce_128, render_cortex_context_xml_with_report, RecallEnvelopeData,
    RecallNodeItem,
};
use cortex_core::{
    parse_markdown_adr, verify_adr_signature, Constitution, EpistemicStatus, MaintainersRegistry,
    Sensitivity,
};
use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::path::Path;

/// Canonical prefix banner emitted when `cortex serve` is offline and stateless fallback activates.
pub const STATELESS_OFFLINE_BANNER: &str =
    "[CORTEX-OS: daemon offline — stateless Git snapshot active]";

/// Return `true` only when `workspace_root` contains at least one CORTEX-OS marker directory
/// (`_genesis`, `_cortex`, `.cortex`, or `docs/adr`), avoiding spurious banners in bare repos.
pub fn workspace_has_cortex_markers(workspace_root: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(workspace_root) else { return false };
    if meta.file_type().is_symlink() || !meta.is_dir() { return false; }
    for dir in ["_genesis", "_cortex", ".cortex"] {
        if fs::symlink_metadata(workspace_root.join(dir))
            .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        {
            return true;
        }
    }
    matches!(verify_dir_chain_nofollow(workspace_root, &["docs", "adr"]), Ok(true))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes { return s.to_string(); }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) { end -= 1; }
    format!("{}...", &s[..end])
}

fn is_stopword(w: &str) -> bool {
    matches!(
        w,
        "the" | "and" | "for" | "that" | "this" | "with" | "from" | "are" | "was" | "were"
            | "have" | "has" | "had" | "not" | "but" | "you" | "your" | "our" | "all" | "can"
            | "will" | "just" | "into" | "out" | "about" | "use" | "using" | "bir" | "icin"
            | "için" | "ile" | "ama" | "fakat" | "veya" | "gibi" | "daha" | "olan" | "olarak"
            | "kadar" | "sonra" | "once" | "önce" | "bunu" | "bunun" | "nasil" | "nasıl"
            | "neden" | "hangi" | "her" | "cok" | "çok"
    )
}

fn tokenize_words(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .filter(|s| s.chars().count() >= 3 && !is_stopword(s))
}

fn tokenize_query_keywords(query: &str) -> Vec<String> {
    let mut toks: Vec<String> = tokenize_words(query).collect();
    toks.sort();
    toks.dedup();
    toks
}

fn count_keyword_hits(node: &RecallNodeItem, keywords: &[String]) -> usize {
    if keywords.is_empty() { return 0; }
    let mut node_tokens: HashSet<String> = tokenize_words(&node.uid).collect();
    node_tokens.extend(tokenize_words(&node.title));
    node_tokens.extend(tokenize_words(&node.body));
    keywords.iter().filter(|kw| node_tokens.contains(kw.as_str())).count()
}

fn verify_stamped_adr_markdown(ws: &Path, raw: &str, fallback_stem: &str) -> Option<RecallNodeItem> {
    let (_, raw_body_after_fm) = split_markdown_frontmatter(raw);
    let parsed = parse_markdown_adr(raw).ok()?;
    let stamp = parsed
        .frontmatter
        .cortex_stamp
        .as_deref()
        .or(parsed.frontmatter.stamped_blake3.as_deref())
        .map(str::trim)
        .filter(|s| s.len() == 64)?;
    let stamp_lower = stamp.to_ascii_lowercase();

    let trimmed_body = raw_body_after_fm.trim_start_matches(['\r', '\n']);
    let hash_trimmed = blake3::hash(trimmed_body.as_bytes()).to_hex();
    let hash_parsed = blake3::hash(parsed.body.as_bytes()).to_hex();
    if !constant_time_eq(stamp_lower.as_bytes(), hash_trimmed.as_str().as_bytes())
        && !constant_time_eq(stamp_lower.as_bytes(), hash_parsed.as_str().as_bytes())
    {
        return None;
    }

    // Always reject `Constitutional` and `Provisional` in Markdown ADRs; axioms come strictly from `_genesis/constitution.yaml`.
    let status = parsed.frontmatter.epistemic_status?;
    if status != EpistemicStatus::HumanVerified {
        return None;
    }
    let sens = parsed.frontmatter.sensitivity.unwrap_or(Sensitivity::Shareable);
    if sens == Sensitivity::LocalOnly { return None; } // Fail-closed `cloud_llm` privacy wall.

    let uid = parsed.frontmatter.uid.filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("ADR-{}", fallback_stem.to_ascii_uppercase()));

    // When `_genesis/maintainers.toml` exists (or `_genesis` is tampered), require a valid maintainer signature fail-closed.
    match verify_dir_chain_nofollow(ws, &["_genesis"]) {
        Err(_) => return None,
        Ok(false) => {}
        Ok(true) => match fs::symlink_metadata(ws.join("_genesis").join("maintainers.toml")) {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            _ => {
                let Ok(Some(reg)) = MaintainersRegistry::load_from_workspace_nofollow(ws) else {
                    return None;
                };
                let sig = parsed
                    .frontmatter
                    .cortex_sig
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())?;
                let now_iso = monotonic_iso8601_utc();
                let ref_iso = parsed
                    .frontmatter
                    .stamped_at
                    .as_deref()
                    .or(parsed.frontmatter.valid_from.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(now_iso.as_str());
                verify_adr_signature(
                    &reg,
                    &uid,
                    &stamp_lower,
                    sig,
                    parsed.frontmatter.cortex_signer.as_deref(),
                    ref_iso,
                )?;
            }
        },
    }

    let title = parsed.frontmatter.title.filter(|s| !s.trim().is_empty()).unwrap_or_else(|| {
        parsed.body.lines().find_map(|l| l.trim().strip_prefix("# ")).unwrap_or(&uid).to_string()
    });
    let rev = parsed.frontmatter.reversibility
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

fn collect_stamped_adrs_in_dir(ws: &Path, rel: &[&str], out: &mut Vec<RecallNodeItem>) {
    if !matches!(verify_dir_chain_nofollow(ws, rel), Ok(true)) { return; }
    let dir = rel.iter().fold(ws.to_path_buf(), |p, seg| p.join(seg));
    let Ok(entries) = fs::read_dir(&dir) else { return };
    let mut md_paths: Vec<_> = entries.flatten().map(|e| e.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("md"))
        .collect();
    md_paths.sort();

    for path in md_paths.into_iter().take(64) {
        if let Ok(raw) = read_regular_utf8_nofollow(&path, 256 * 1024, "stateless ADR") {
            let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("adr");
            if let Some(item) = verify_stamped_adr_markdown(ws, &raw, stem) {
                out.push(item);
            }
        }
    }
}

pub(super) fn collect_stateless_fallback_candidates(ws: &Path, query: &str) -> Option<Vec<RecallNodeItem>> {
    let ws_meta = fs::symlink_metadata(ws).ok()?;
    if ws_meta.file_type().is_symlink() || !ws_meta.is_dir() { return None; }

    let mut candidates = Vec::new();
    // 1. Read `_genesis/constitution.yaml` once (load_from_workspace enforces O_NOFOLLOW + UID checks).
    if matches!(verify_dir_chain_nofollow(ws, &["_genesis"]), Ok(true))
        && let Ok((doc, true)) = Constitution::load_from_workspace(ws)
    {
        for ax in doc.axioms {
            candidates.push(RecallNodeItem {
                title: format!("Constitutional Axiom {}", ax.id),
                uid: ax.id,
                node_type: "Axiom".to_string(),
                body: truncate_utf8_bytes(&ax.statement, 320),
                epistemic_status: "CONSTITUTIONAL".to_string(),
                reversibility: ax.reversibility.as_str().to_string(),
                sensitivity: "public".to_string(),
            });
        }
    }

    // 2. Read BLAKE3-stamped `HUMAN_VERIFIED` ADRs (`docs/adr/*.md` and `_cortex/decisions/*.md`).
    collect_stamped_adrs_in_dir(ws, &["docs", "adr"], &mut candidates);
    collect_stamped_adrs_in_dir(ws, &["_cortex", "decisions"], &mut candidates);
    if candidates.is_empty() { return None; }

    let keywords = tokenize_query_keywords(query);
    let small_pool = candidates.len() <= 3;
    let mut scored: Vec<(usize, RecallNodeItem)> = candidates
        .into_iter()
        .filter_map(|item| {
            let hits = count_keyword_hits(&item, &keywords);
            let is_const = item.epistemic_status == "CONSTITUTIONAL";
            (is_const || hits >= 1 || small_pool).then_some((hits * 4 + usize::from(is_const), item))
        })
        .collect();
    if scored.is_empty() { return None; }

    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.uid.cmp(&b.1.uid)));
    scored.truncate(8);

    // Canonicalize selected candidates by `uid` so ordering never oscillates across turns.
    let mut selected: Vec<RecallNodeItem> = scored.into_iter().map(|(_, item)| item).collect();
    selected.sort_by(|a, b| a.uid.cmp(&b.uid));
    Some(selected)
}

pub(super) fn render_stateless_fallback_xml_with_report(
    candidates: Vec<RecallNodeItem>,
) -> Option<(String, Vec<String>)> {
    let nonce = generate_csprng_nonce_128().ok()?;
    let env_data = RecallEnvelopeData { active_nodes: candidates, ..RecallEnvelopeData::default() };
    let report = render_cortex_context_xml_with_report(&nonce, &env_data, 800).ok()?;
    if report.rendered_active_uids.is_empty() {
        return None;
    }
    Some((
        format!("{STATELESS_OFFLINE_BANNER}\n{}", report.xml),
        report.rendered_active_uids,
    ))
}

/// Build a compact `<cortex_context_<nonce>>` XML snapshot from `_genesis/constitution.yaml` and
/// verified stamped ADR `.md` files (`O_NOFOLLOW`, `0` SQLite opens).
pub fn build_stateless_offline_xml_fallback(workspace_root: &Path, query: &str) -> Option<String> {
    let candidates = collect_stateless_fallback_candidates(workspace_root, query)?;
    render_stateless_fallback_xml_with_report(candidates).map(|(xml, _)| xml)
}