//! `128-bit` OS CSPRNG `<cortex_context_<nonce>>` XML boundary framing, attribute (`& < > " '`)
//! and XML 1.0 §2.4 element-text (`& < >`) escaping, TR-aware BPE token budget estimation, and
//! strict section quotas (`<= 20%` `<revoked_decisions>`, `>= 65%` `<active_decisions>`,
//! `15%..=25%` adaptive multi-target `<code_symbols>` & `<review_reminders>`) for prompt-injection
//! and starvation defense.

#![forbid(unsafe_code)]

mod grants;
mod render;
mod symbols;
#[cfg(test)]
mod tests;

pub use grants::{
    RecallGrantsVisibility, is_grant_item_visible_to_subagent, is_grant_visible_to_subagent,
    load_recall_grants_for_workspace, load_recall_grants_for_workspace_with_visibility,
};
pub use render::{
    render_cortex_context_xml, render_cortex_context_xml_with_report,
    render_cortex_context_xml_with_report_for_query,
};
#[cfg(test)]
pub(crate) use symbols::truncate_symbol_summary_clean;

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

static URANDOM_HANDLE: OnceLock<Mutex<File>> = OnceLock::new();

/// Fixed BPE token overhead for the opening/closing `<cortex_context_<32hex>>` nonce boundary pair + preamble.
pub const ENVELOPE_NONCE_OVERHEAD_TOKENS: usize = cortex_core::HEX_NONCE_PAIR_TOKENS;
/// Maximum number of `<revoked_decisions>` items rendered per XML envelope (`D4` / `RISK-S09`).
pub const MAX_REVOKED_DECISIONS_ITEMS: usize = 4;
/// Maximum UTF-8 byte length for each revoked decision body snippet (`char-boundary` safe).
pub const MAX_REVOKED_BODY_SNIPPET_BYTES: usize = 240;
/// Maximum number of `<active_grants>` items rendered per XML envelope (`ADR-0002` §4).
pub const MAX_ACTIVE_GRANTS_ITEMS: usize = 6;
/// Maximum char length for `<grant scope="...">` display (`ADR-0002` §4).
pub const MAX_ACTIVE_GRANT_SCOPE_CHARS: usize = 64;
/// Minimum clamped byte cap for `<active_grants>` when other sections exist.
pub const MIN_ACTIVE_GRANTS_BYTES: usize = 160;
/// Maximum byte cap for `<active_grants>` (`ADR-0002` §4).
pub const MAX_ACTIVE_GRANTS_BYTES: usize = 480;
/// Maximum post-escape UTF-8 byte length for the XML `amended_by="..."` attribute value.
pub const MAX_AMENDED_BY_ATTR_BYTES: usize = 160;
/// Maximum post-escape UTF-8 byte length for the XML `conflicts_with="..."` attribute value.
pub const MAX_CONFLICTS_WITH_ATTR_BYTES: usize = cortex_core::MAX_CONFLICTS_WITH_ATTR_BYTES;
const MULTI_TARGET_MIN_TOKEN_BUDGET: usize = 600;

pub(super) fn open_urandom_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// Generate a fresh `128-bit` (`16` bytes -> `32` lowercase hex chars) nonce
/// directly from the kernel CSPRNG (`/dev/urandom`) using zero `unsafe` code (`L13`).
pub fn generate_csprng_nonce_128() -> io::Result<String> {
    let mutex = if let Some(handle) = URANDOM_HANDLE.get() {
        handle
    } else {
        let file = open_urandom_nofollow(Path::new("/dev/urandom"))?;
        let _ = URANDOM_HANDLE.set(Mutex::new(file));
        URANDOM_HANDLE
            .get()
            .ok_or_else(|| io::Error::other("failed to initialize /dev/urandom handle"))?
    };

    let mut guard = mutex
        .lock()
        .map_err(|_| io::Error::other("/dev/urandom mutex poisoned"))?;
    let mut bytes = [0u8; 16];
    guard.read_exact(&mut bytes)?;

    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

/// Escape all five XML special characters (`&`, `<`, `>`, `"`, `'`) for XML attributes.
pub fn escape_xml(raw: &str) -> String {
    cortex_core::xml_safe::xml_escape(raw)
}

/// Escape the three structural XML character-data delimiters (`&`, `<`, `>`) for XML element text
/// bodies per XML 1.0 §2.4, preserving literal `'` and `"` inside Markdown code spans and prose.
pub fn escape_xml_text(raw: &str) -> String {
    cortex_core::xml_safe::xml_escape_text(raw)
}

/// Truncate `text` to at most `max_bytes` UTF-8 bytes without ever splitting a multi-byte
/// UTF-8 codepoint (e.g. Turkish `ç`, `ğ`, `ı`, `İ`, `ö`, `ş`, `ü`).
pub fn truncate_utf8_at_char_boundary(text: &str, max_bytes: usize) -> &str {
    cortex_core::util::truncate_utf8_bytes(text, max_bytes)
}

/// Normalize whitespace and truncate `text` to at most `max_bytes` UTF-8 bytes on a clean
/// UTF-8 word boundary with trailing `"..."` when truncated, never cutting mid-word.
/// The result NEVER exceeds `max_bytes`: 3 bytes are reserved for the ellipsis.
pub(super) fn truncate_body_word_boundary_bytes(text: &str, max_bytes: usize) -> String {
    let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.len() <= max_bytes {
        return normalized;
    }
    let content_budget = max_bytes.saturating_sub(3);
    let max_chars = cortex_core::util::truncate_utf8_bytes(&normalized, content_budget)
        .chars()
        .count();
    cortex_core::util::truncate_utf8_word_boundary(&normalized, max_chars)
}

/// Truncate `text` to at most `max_chars` Unicode scalar values without splitting UTF-8 codepoints.
pub fn truncate_chars_at_boundary(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        let end = text
            .char_indices()
            .nth(max_chars)
            .map_or(text.len(), |(idx, _)| idx);
        return text[..end].to_string();
    }
    let end = text
        .char_indices()
        .nth(max_chars - 3)
        .map_or(text.len(), |(idx, _)| idx);
    format!("{}...", &text[..end])
}

pub(super) fn validate_nonce_hex(nonce_hex: &str) -> Result<(), &'static str> {
    if nonce_hex.len() < 32
        || !nonce_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("CSPRNG nonce must be >= 32 lowercase hex characters (>= 128 bits)");
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokedDecisionItem {
    pub uid: String,
    pub title: String,
    pub body: String,
    pub sensitivity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_kind: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecallNodeItem {
    pub uid: String,
    pub node_type: String,
    pub title: String,
    pub body: String,
    pub epistemic_status: String,
    pub reversibility: String,
    pub sensitivity: String,
    #[serde(default)]
    pub omitted_clauses: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub review_due: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amended_by: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts_with: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_reviewed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contest_status: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CodeSymbolItem {
    pub file_path: String,
    pub symbol: String,
    pub kind: String,
    pub display_name: String,
    pub doc_summary: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outgoing_relations: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReviewReminderItem {
    pub uid: String,
    pub title: String,
    pub review_horizon_days: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGrantItem {
    pub grant_id: String,
    pub tier: String,  // "2a" | "2b"
    pub cap: String,   // "fs_read" | "fs_write" | "git_local_write"
    pub scope: String, // workspace-relative or bounded display path (<= 64 chars)
    pub mode: String,  // "once" | "ttl" | "session" | "permanent"
    pub expires_at: Option<String>,
    pub status: String, // "active" | "consumed" | "expired" | "revoked"
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_subagents: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecallEnvelopeData {
    pub revoked_decisions: Vec<RevokedDecisionItem>,
    pub active_nodes: Vec<RecallNodeItem>,
    pub code_symbols: Vec<CodeSymbolItem>,
    pub review_reminders: Vec<ReviewReminderItem>,
    #[serde(default)]
    pub active_grants: Vec<ActiveGrantItem>,
}

#[derive(Debug, Clone, Default)]
pub struct LoadedRecallGrants {
    pub active: Vec<ActiveGrantItem>,
    pub inactive: HashMap<String, ActiveGrantItem>,
}

/// Per-node Stage-2 rendering details for an active decision actually serialized into `xml`,
/// allowing `SessionDedupCache` to track exact rendered clauses (`DF-317-05`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderedActiveNodeInfo {
    pub rendered_body: String,
    pub truncated: bool,
    pub stage2_omitted_clauses: usize,
    pub total_omitted_clauses: usize,
}

/// Per-symbol rendering completeness metadata for an item serialized into `<code_symbols>`,
/// allowing `SessionDedupCache` to distinguish header-only or budget-clipped symbols from full
/// deliveries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RenderedSymbolInfo {
    pub rendered_summary_bytes: usize,
    pub rendered_relation_count: u8,
    pub is_full_delivery: bool,
}

/// Post-budget rendering report listing ONLY items actually serialized into `xml`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderedEnvelopeReport {
    pub xml: String,
    pub rendered_active_uids: Vec<String>,
    pub rendered_revoked_uids: Vec<String>,
    pub rendered_symbols: Vec<(String, String)>,
    pub rendered_grant_ids: Vec<String>,
    pub active_truncated_count: usize,
    pub active_omitted_clauses_total: usize,
    /// UIDs of rendered active nodes that had `> 0` omitted clauses (from Stage 1 and/or Stage 2)
    /// so `SessionDedupCache` never marks a partially rendered ADR as fully delivered (`R2-1`).
    pub rendered_partial_active_uids: HashSet<String>,
    /// Stage-2 rendered body and omission counts keyed by UID strictly for active nodes that fit
    /// within budget (`DF-317-05`).
    pub rendered_active_nodes: HashMap<String, RenderedActiveNodeInfo>,
    /// Per-symbol rendered summary length and completeness keyed by `(file_path, raw_symbol)`
    /// strictly for symbols included within budget.
    pub rendered_symbol_states: HashMap<(String, String), RenderedSymbolInfo>,
}

/// Compute the maximum UTF-8 body byte budget for `data` under `token_budget` using the unified
/// `cortex_core::bpe_budget` SSOT estimator (`ENVELOPE_NONCE_OVERHEAD_TOKENS` + TR/EN density; `DF-314-33`).
pub fn compute_tr_aware_body_byte_budget(data: &RecallEnvelopeData, token_budget: usize) -> usize {
    let effective_tokens = token_budget.max(64);
    let body_tokens = effective_tokens
        .saturating_sub(ENVELOPE_NONCE_OVERHEAD_TOKENS)
        .max(24);
    let mut sample = cortex_core::bpe_budget::BpeSampleCounter::default();
    for rev in data
        .revoked_decisions
        .iter()
        .take(MAX_REVOKED_DECISIONS_ITEMS)
    {
        sample.push(&rev.title);
        let stripped_rev = cortex_core::strip_node_metadata_headers(&rev.body);
        sample.push(truncate_utf8_at_char_boundary(
            &stripped_rev,
            MAX_REVOKED_BODY_SNIPPET_BYTES,
        ));
    }
    for node in &data.active_nodes {
        sample.push(&node.title);
        if !node.amended_by.is_empty() {
            let am = cortex_core::format_amended_by_attr_xml_escaped(
                &node.amended_by,
                MAX_AMENDED_BY_ATTR_BYTES,
            );
            sample.push(&am);
        }
        if !node.conflicts_with.is_empty() {
            let cf = cortex_core::format_conflicts_with_attr_xml_escaped(
                &node.conflicts_with,
                MAX_CONFLICTS_WITH_ATTR_BYTES,
            );
            sample.push(&cf);
        }
        let stripped_body = cortex_core::strip_node_metadata_headers(&node.body);
        sample.push(&stripped_body);
    }
    for sym in &data.code_symbols {
        sample.push(&sym.display_name);
        if let Some(ref doc) = sym.doc_summary {
            sample.push(doc);
        }
        if !sym.outgoing_relations.is_empty() {
            for label in cortex_core::compact_scip_relation_labels(&sym.outgoing_relations, 3) {
                sample.push(&label);
            }
        }
    }
    for grant in data.active_grants.iter().take(MAX_ACTIVE_GRANTS_ITEMS) {
        sample.push(&grant.grant_id);
        sample.push(&grant.scope);
    }
    sample.max_xml_body_bytes(body_tokens)
}

fn count_distinct_symbol_files(symbols: &[CodeSymbolItem]) -> usize {
    let mut files: HashSet<String> = HashSet::with_capacity(symbols.len());
    for sym in symbols {
        let norm = cortex_core::util::lower_token(&sym.file_path.trim().replace('\\', "/"));
        if !norm.is_empty() {
            files.insert(norm);
        }
    }
    files.len()
}

pub(super) fn compute_multi_target_slots(
    token_budget: usize,
    query_opt: Option<&str>,
    symbols: &[CodeSymbolItem],
) -> (usize, usize) {
    let distinct_symbol_files = count_distinct_symbol_files(symbols);
    if token_budget < MULTI_TARGET_MIN_TOKEN_BUDGET || distinct_symbol_files < 2 {
        return (0, distinct_symbol_files);
    }
    let Some(query) = query_opt.map(str::trim).filter(|val| !val.is_empty()) else {
        return (0, distinct_symbol_files);
    };
    let sym_refs: Vec<(&str, &str, &str)> = symbols
        .iter()
        .map(|sym| {
            (
                sym.file_path.as_str(),
                sym.symbol.as_str(),
                sym.display_name.as_str(),
            )
        })
        .collect();
    let matched_explicit_targets =
        cortex_core::scip_prune::count_matched_explicit_scip_targets(query, &sym_refs);
    if matched_explicit_targets < 2 {
        return (0, distinct_symbol_files);
    }
    let multi_target_slots = matched_explicit_targets
        .min(distinct_symbol_files)
        .clamp(2, 4);
    (multi_target_slots, distinct_symbol_files)
}

/// Compute the effective `<active_decisions>` budget percentage (`85%` default; `78%` for 2
/// matched explicit multi-file SCIP targets; `75%` for 3+) so Step-1 standing-rule packing
/// (`serve/rpc_handlers.rs`, `DF-314-45`) and XML envelope rendering stay synchronized (`DF-317-04`).
pub(crate) fn effective_active_budget_pct(
    token_budget: usize,
    query_opt: Option<&str>,
    code_symbols: &[CodeSymbolItem],
) -> usize {
    let (multi_target_slots, _) = compute_multi_target_slots(token_budget, query_opt, code_symbols);
    if multi_target_slots >= 3 {
        75
    } else if multi_target_slots == 2 {
        78
    } else {
        85
    }
}

/// Compute tail byte reserve for `<active_grants>`, `<code_symbols>`, and `<review_reminders>`:
/// defaults to `15%`, scales to `22%` (2 explicit multi-file targets) or `25%` (3+) when
/// `token_budget >= 600`, and hard-clamps so `<active_decisions>` NEVER drops below `65%`
/// (even when `<revoked_decisions>` consumes its full `20%` quota). The reserve is also floored
/// at the header-inclusive bytes of the first symbol (or every protected multi-target slot), still
/// clamped by the `65%` active floor, so the inner header can never starve `<code_symbols>` to
/// zero entries on tight budgets.
pub(super) fn compute_tail_reserve_bytes(
    data: &RecallEnvelopeData,
    token_budget: usize,
    available_body_bytes: usize,
    revoked_used: usize,
    multi_target_slots: usize,
) -> usize {
    let has_tail = !data.code_symbols.is_empty()
        || !data.review_reminders.is_empty()
        || !data.active_grants.is_empty();
    if !has_tail {
        return 0;
    }
    let base_reserve_15pct = (available_body_bytes * 15) / 100;
    let active_floor_65pct = (available_body_bytes * 65) / 100;
    let max_tail_preserving_active = available_body_bytes
        .saturating_sub(revoked_used)
        .saturating_sub(active_floor_65pct);
    let multi = multi_target_slots >= 2 && token_budget >= MULTI_TARGET_MIN_TOKEN_BUDGET;
    let floor_slots = if multi { multi_target_slots } else { 1 };
    let symbol_floor = symbols::header_aware_symbol_floor_bytes(&data.code_symbols, floor_slots)
        .min(max_tail_preserving_active);
    if !multi {
        return base_reserve_15pct.max(symbol_floor);
    }
    let desired_pct = if multi_target_slots >= 3 { 25 } else { 22 };
    let desired_bytes = (available_body_bytes * desired_pct) / 100;
    desired_bytes
        .max(symbol_floor)
        .min(max_tail_preserving_active)
        .max(base_reserve_15pct)
}
