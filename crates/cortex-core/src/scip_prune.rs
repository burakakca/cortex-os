//! Opt-in full-snapshot SCIP deleted-file pruning and file-based ingestion wrapper (`Track 1`).
//!
//! Keeps additive / multi-shard SCIP ingestion (`prune_absent_files = false`) intact by default,
//! while allowing authoritative full-workspace SCIP snapshots (`prune_absent_files = true`) to
//! atomically remove ghost symbols, occurrences, relationships, and FTS entries belonging to
//! deleted or renamed files strictly within the target `namespace`.

#![forbid(unsafe_code)]

use crate::db::CodeContextSymbolHit;
use crate::exocortex::Constitution;
use crate::policy_ratchet::{PolicyLockfile, policy_lock_egress_strictly_local};
use crate::schema::Sensitivity;
use crate::scip_ingest::{
    MAX_SCIP_INDEX_BYTES, ScipIngestError, ScipIngestSummary, decode_scip_index_protobuf,
    ingest_parsed_scip_index_for_namespace_with_prune, parse_scip_json_index,
};
use rusqlite::{Connection, Transaction, params};
use std::borrow::Borrow;
use std::collections::HashSet;
use std::hash::Hash;
use std::io::Read;
use std::path::Path;

pub use crate::scip_ingest_format::{
    truncate_symbol_summary_clean, truncate_symbol_summary_clean_at_limit,
};
pub use crate::scip_query::count_matched_explicit_scip_targets;
pub(crate) use crate::scip_query::{
    CodeSearchQuerySpec, analyze_code_search_query, extract_path_segments_for_df,
    for_each_display_name_token_for_df, is_test_scip_symbol, query_has_code_shaped_token,
};
#[cfg(test)]
pub(crate) use crate::scip_query::{
    MAX_SCIP_QUERY_TOKENS, extract_code_search_tokens, extract_display_name_tokens_for_df,
};

/// Strip the SCIP scheme/manager/package/version header prefix (e.g.
/// `"rust-analyzer cargo cortex-core 3.16.0 "`) and return the compact descriptor tail
/// (e.g. `"rcu/RcuIndex#"`), preserving backticked segments containing spaces.
pub fn strip_scip_symbol_prefix(symbol: &str) -> &str {
    let trimmed = symbol.trim();
    if trimmed.is_empty() {
        return trimmed;
    }
    if trimmed.starts_with("rust-analyzer ") || trimmed.starts_with("scip-") {
        let (mut spaces, mut in_ticks, bytes, mut i) = (0usize, false, trimmed.as_bytes(), 0usize);
        while i < bytes.len() {
            match bytes[i] {
                b'`' => in_ticks = !in_ticks,
                b' ' if !in_ticks => {
                    while i < bytes.len() && bytes[i] == b' ' {
                        i += 1;
                    }
                    spaces += 1;
                    if spaces == 4 {
                        return trimmed[i..].trim();
                    }
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
    }
    let (mut in_ticks, mut angle_depth, mut bracket_depth, mut last_space_end) =
        (false, 0usize, 0usize, None);
    let mut prev_ch = '\0';
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '`' => in_ticks = !in_ticks,
            '<' if !in_ticks => angle_depth += 1,
            '>' if !in_ticks && !matches!(prev_ch, '-' | '=') => {
                angle_depth = angle_depth.saturating_sub(1);
            }
            '[' if !in_ticks => bracket_depth += 1,
            ']' if !in_ticks => bracket_depth = bracket_depth.saturating_sub(1),
            ' ' if !in_ticks && angle_depth == 0 && bracket_depth == 0 => {
                last_space_end = Some(idx + 1);
            }
            _ => {}
        }
        prev_ch = ch;
    }
    match last_space_end {
        Some(pos) if pos < trimmed.len() => trimmed[pos..].trim(),
        _ => trimmed,
    }
}

/// Returns `true` when `(symbol, display_name, kind)` represents a synthetic `rust-analyzer`
/// slice/blanket `impl#[Type]` `TypeAlias` descriptor (e.g. `.../impl#[ProjectMarkerKind]` or
/// `display_name = "[ProjectMarkerKind]"` with `kind = "TypeAlias"`) that duplicates the real
/// type definition without identifying a real member (`DF-314-03b`).
///
/// Preserves real methods/items inside generic `impl` blocks such as
/// `.../impl#[`Vec<T, A>`]len().` (`display_name = "len"`, `kind = "Method"`).
pub fn is_synthetic_rust_slice_impl_symbol(symbol: &str, display_name: &str, kind: &str) -> bool {
    let disp = display_name.trim();
    if kind.trim().eq_ignore_ascii_case("TypeAlias")
        && disp.starts_with('[')
        && disp.ends_with(']')
        && disp.len() >= 3
    {
        return true;
    }
    let stripped = strip_scip_symbol_prefix(symbol)
        .trim()
        .trim_end_matches(['.', '#', ':']);
    (stripped.contains("/impl#[") || stripped.starts_with("impl#[")) && stripped.ends_with(']')
}

fn parse_scip_relation_parts(raw: &str) -> (&str, &str, &str, bool) {
    let trimmed = raw.trim();
    if let Some((k, r)) = trimmed.split_once(" -> ") {
        let rhs = r.trim();
        let (dst_file, dst_sym) = rhs
            .split_once("::")
            .map_or(("", rhs), |(f, s)| (f.trim(), s.trim()));
        return (k.trim(), dst_file, dst_sym, true);
    }
    for prefix in [
        "CALLS ",
        "REFERENCES ",
        "IMPLEMENTS ",
        "EXPORTS ",
        "TYPE_DEF ",
        "TYPE_REF ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let target = rest.trim();
            if !target.is_empty() {
                return (prefix.trim(), "", target, false);
            }
        }
    }
    ("", "", trimmed, false)
}

/// Returns `true` when `rel` (`"REL_KIND -> DST_FILE::DST_SYMBOL"`) points to an `<external>`
/// ubiquitous language-runtime / standard-library target (`core`/`alloc`/`std`, TS `lib.es*`,
/// Python `stdlib`/`builtins`, Go `github.com/golang/go`/`std`/`builtin`) that creates high-volume
/// noise in `<code_symbols>` and `code_anchors`. Preserves ALL in-workspace relations and
/// non-stdlib third-party crates/modules/packages.
pub fn is_noisy_stdlib_external_relation(rel: &str) -> bool {
    let (_, dst_file, dst_sym, _) = parse_scip_relation_parts(rel);
    if dst_file != "<external>" {
        return false;
    }
    let lower = dst_sym.to_ascii_lowercase();
    lower.contains("rust-lang/rust/library/core")
        || lower.contains("rust-lang/rust/library/alloc")
        || lower.contains("rust-lang/rust/library/std")
        || lower.starts_with("rust-analyzer cargo core ")
        || lower.starts_with("rust-analyzer cargo alloc ")
        || lower.starts_with("rust-analyzer cargo std ")
        || lower.starts_with("rust-analyzer cargo proc_macro ")
        || lower.starts_with("rust-analyzer cargo test ")
        || lower.starts_with("rust-analyzer cargo std_detect ")
        || lower.starts_with("scip-rust cargo core ")
        || lower.starts_with("scip-rust cargo alloc ")
        || lower.starts_with("scip-rust cargo std ")
        || lower.starts_with("scip-rust cargo proc_macro ")
        || lower.starts_with("scip-rust cargo test ")
        || lower.starts_with("scip-rust cargo std_detect ")
        || lower.starts_with("core/")
        || lower.starts_with("alloc/")
        || lower.starts_with("std/")
        || lower.starts_with("std::")
        || (lower.contains("lib.es") && lower.contains(".d.ts"))
        || (lower.contains("lib.dom") && lower.contains(".d.ts"))
        || lower.contains("typescript/lib/lib.")
        || lower.starts_with("builtins/")
        || lower.contains("/builtins/")
        || lower.starts_with("scip-python python stdlib ")
        || (lower.starts_with("scip-python python python ") && lower.contains(" builtins/"))
        || lower.starts_with("scip-go gomod github.com/golang/go ")
        || lower.starts_with("scip-go gomod std ")
        || lower.starts_with("builtin/")
}

fn replace_hash_outside_ticks(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    let mut in_ticks = false;
    for ch in s.chars() {
        match ch {
            '`' => {
                in_ticks = !in_ticks;
                out.push(ch);
            }
            '#' if !in_ticks => out.push_str("::"),
            _ => out.push(ch),
        }
    }
    out
}

/// Rewrite Rust SCIP `impl#[Type]member()` / `impl#[`Vec<T, A>`]len()` / `impl#[Type][Trait]m()`
/// segments into idiomatic `Type::member()` form (or `Type` when no member follows `]`),
/// preserving nested brackets and replacing remaining non-impl `#` outside backticks with `::`.
fn format_descriptor_tail(tail: &str) -> String {
    let mut out = String::with_capacity(tail.len() + 8);
    let bytes = tail.as_bytes();
    let mut in_ticks = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if !in_ticks
            && tail[i..].starts_with("impl#[")
            && (i == 0 || matches!(bytes[i - 1], b'/' | b'#' | b':'))
        {
            let open_bracket = i + "impl#".len();
            if let Some(close_bracket) =
                crate::scip_ingest_format::find_matching_close_bracket_outside_ticks(
                    tail,
                    open_bracket,
                )
            {
                let raw_type = &tail[open_bracket + 1..close_bracket];
                let clean_type = crate::scip_ingest_format::unwrap_scip_backticks(raw_type);
                out.push_str(&clean_type);
                let mut cursor = close_bracket + 1;
                while cursor < bytes.len() && bytes[cursor] == b'[' {
                    if let Some(next_close) =
                        crate::scip_ingest_format::find_matching_close_bracket_outside_ticks(
                            tail, cursor,
                        )
                    {
                        cursor = next_close + 1;
                    } else {
                        break;
                    }
                }
                let rest = &tail[cursor..];
                if !clean_type.is_empty()
                    && !rest.is_empty()
                    && !rest.starts_with('/')
                    && !rest.starts_with('#')
                    && !rest.starts_with("::")
                {
                    out.push_str("::");
                }
                i = cursor;
                continue;
            }
        }
        let ch = tail[i..].chars().next().unwrap_or('\0');
        match ch {
            '`' => {
                in_ticks = !in_ticks;
                out.push(ch);
            }
            '#' if !in_ticks => out.push_str("::"),
            _ => out.push(ch),
        }
        i += ch.len_utf8();
    }
    out
}

fn shorten_scip_descriptor(desc: &str) -> String {
    let clean = desc.trim_end_matches(['.', '#', ':']);
    let mut slash_positions = Vec::new();
    let mut in_ticks = false;
    let mut bracket_depth = 0usize;
    for (idx, ch) in clean.char_indices() {
        match ch {
            '`' => in_ticks = !in_ticks,
            '[' if !in_ticks => bracket_depth += 1,
            ']' if !in_ticks => bracket_depth = bracket_depth.saturating_sub(1),
            '/' if !in_ticks && bracket_depth == 0 => slash_positions.push(idx),
            _ => {}
        }
    }
    let tail = if slash_positions.len() >= 2 {
        &clean[slash_positions[slash_positions.len() - 2] + 1..]
    } else {
        clean
    };
    if tail.contains("impl#[") {
        format_descriptor_tail(tail)
    } else {
        replace_hash_outside_ticks(tail)
    }
}

fn is_low_signal_relation_target(short_sym: &str) -> bool {
    let trimmed = short_sym.trim();
    if trimmed.is_empty()
        || !trimmed.chars().any(char::is_alphanumeric)
        || trimmed.starts_with("local ")
        || trimmed.chars().all(|c| c.is_ascii_digit())
    {
        return true;
    }
    matches!(
        trimmed.trim_end_matches('/').to_ascii_lowercase().as_str(),
        "value" | "self" | "crate" | "super" | "item" | "other" | "args" | "arg"
    )
}

fn compact_scip_relation_label(raw: &str) -> String {
    let single_line = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let (rel_kind, _, dst_sym, is_raw_arrow) = parse_scip_relation_parts(&single_line);
    let trimmed_dst = dst_sym.trim();
    if trimmed_dst.starts_with("local ") {
        return String::new();
    }
    let desc = if is_raw_arrow
        || trimmed_dst.starts_with("rust-analyzer ")
        || trimmed_dst.starts_with("scip-")
    {
        strip_scip_symbol_prefix(trimmed_dst)
    } else {
        trimmed_dst
    };
    let short_sym = shorten_scip_descriptor(desc);
    let clean_sym = short_sym.split_whitespace().collect::<Vec<_>>().join(" ");
    if is_low_signal_relation_target(&clean_sym) {
        String::new()
    } else if rel_kind.is_empty() {
        clean_sym
    } else {
        format!("{rel_kind} {clean_sym}")
    }
}

/// Extract compact, workspace-first, stdlib-filtered, deduplicated SCIP relation labels
/// (up to `max_items`) without joining or byte-truncating them.
pub fn compact_scip_relation_labels(outgoing: &[String], max_items: usize) -> Vec<String> {
    if outgoing.is_empty() || max_items == 0 {
        return Vec::new();
    }
    let mut workspace_rels = Vec::new();
    let mut external_rels = Vec::new();
    for raw in outgoing {
        if is_noisy_stdlib_external_relation(raw) {
            continue;
        }
        let (_, dst_file, _, _) = parse_scip_relation_parts(raw);
        if dst_file != "<external>" {
            workspace_rels.push(raw.as_str());
        } else {
            external_rels.push(raw.as_str());
        }
    }

    let mut labels = Vec::with_capacity(max_items);
    let mut seen = HashSet::new();
    for raw in workspace_rels.into_iter().chain(external_rels) {
        let label = compact_scip_relation_label(raw);
        if !label.is_empty() && seen.insert(label.clone()) {
            labels.push(label);
            if labels.len() >= max_items {
                break;
            }
        }
    }
    labels
}

/// Format outgoing SCIP relations into a compact, workspace-first, stdlib-filtered summary string
/// (`""` when empty, otherwise `"relations: <label1>, <label2>, ..."` capped to `max_items` and
/// `max_bytes` UTF-8 bytes).
pub fn format_compact_scip_relations(
    outgoing: &[String],
    max_items: usize,
    max_bytes: usize,
) -> String {
    if outgoing.is_empty() || max_items == 0 || max_bytes == 0 {
        return String::new();
    }
    let labels = compact_scip_relation_labels(outgoing, max_items);
    if labels.is_empty() {
        return String::new();
    }
    // Pack relations whole-entry-at-a-time: keep whole labels while the joined string fits
    // `max_bytes`; the first label that does not fit as a whole terminates packing (and an
    // empty result when not even the first fits). Never slice mid-identifier (no
    // `overview_for_namespac...` / dangling `CALLS...` from a flat byte cut). Deliberate
    // trade-off: packing BREAKS at the first non-fitting label rather than skipping it to try a
    // shorter later label — this preserves the workspace-first ranking order (a high-priority
    // relation is never reordered behind a low-priority one just to squeeze in an extra label).
    let mut joined = String::from("relations: ");
    let mut packed = 0usize;
    for label in &labels {
        let extra = if packed == 0 {
            label.len()
        } else {
            label.len() + 2
        };
        if joined.len() + extra > max_bytes {
            break;
        }
        if packed > 0 {
            joined.push_str(", ");
        }
        joined.push_str(label);
        packed += 1;
    }
    if packed == 0 {
        String::new()
    } else {
        joined
    }
}

/// Format a SCIP symbol hit as a compact, workspace-first Socratic `code_anchors` entry without
/// verbose raw `<external>` stdlib URIs (`"{display_name} ({kind}) @ {file_path}"` + optional
/// `" -> [{<=3 compact labels}]"`).
pub fn format_socratic_code_anchor(sym: &CodeContextSymbolHit) -> String {
    let compact = format_compact_scip_relations(&sym.outgoing_relations, 3, 160);
    let rel_list = compact.strip_prefix("relations: ").unwrap_or(&compact).trim();
    if rel_list.is_empty() {
        format!("{} ({}) @ {}", sym.display_name, sym.kind, sym.file_path)
    } else {
        format!(
            "{} ({}) @ {} -> [{}]",
            sym.display_name, sym.kind, sym.file_path, rel_list
        )
    }
}

/// Resolve the repository's fail-closed SCIP egress sensitivity ceiling (`ADR-0013` §1,
/// amended by `ADR-20261225-3DE7CC`).
///
/// Whenever a verified `policy.lock.json` locks `egress_mode` to canonical `"strictly_local"`
/// or carries any non-canonical/unrecognized `egress_mode` in either `effective_controls` or
/// `parent_controls_floor` (`policy_lock_egress_strictly_local(lock).unwrap_or(true)`), the
/// ceiling is unconditionally forced fail-closed to [`Sensitivity::LocalOnly`].
/// Otherwise, returns `constitution.scip_sensitivity` or defaults fail-closed to
/// [`Sensitivity::LocalOnly`].
pub fn effective_repo_scip_ceiling(
    constitution: Option<&Constitution>,
    policy_lock: Option<&PolicyLockfile>,
) -> Sensitivity {
    if policy_lock.is_some_and(|lock| policy_lock_egress_strictly_local(lock).unwrap_or(true)) {
        return Sensitivity::LocalOnly;
    }
    constitution
        .and_then(|c| c.scip_sensitivity)
        .unwrap_or(Sensitivity::LocalOnly)
}

/// Resolve the effective SCIP ingestion sensitivity from an optional CLI/IPC override and the
/// verified repository ceiling (`ADR-0013` §2).
///
/// Under the monotonic lattice `Public < Shareable < LocalOnly`:
/// - `None` inherits `repo_ceiling`.
/// - `Some(req)` with `req < repo_ceiling` (loosening above the repo ceiling) fails closed.
/// - `Some(req)` with `req >= repo_ceiling` (equal or stricter tightening) succeeds.
pub fn resolve_effective_scip_sensitivity(
    requested: Option<Sensitivity>,
    repo_ceiling: Sensitivity,
) -> std::result::Result<Sensitivity, String> {
    match requested {
        None => Ok(repo_ceiling),
        Some(req) if req < repo_ceiling => Err(format!(
            "POLICY_TAMPER_DETECTED: requested SCIP sensitivity `{req}` relaxes repository ceiling `{repo_ceiling}` \
             (set `scip_sensitivity: {req}` in Tier-1 `_genesis/constitution.yaml` in a human terminal)"
        )),
        Some(req) => Ok(req.inherit_max(repo_ceiling)),
    }
}

/// Case-insensitive path & filename classifier identifying secret, governance, harness, or
/// credential SCIP document paths that MUST be clamped to [`Sensitivity::LocalOnly`] (`ADR-0013` §3).
pub fn is_sensitive_scip_document_path(rel_path: &str) -> bool {
    let mut last_seg_lower: Option<String> = None;
    for raw_seg in rel_path.split(['/', '\\']) {
        if raw_seg.is_empty() {
            continue;
        }
        let seg = raw_seg.to_ascii_lowercase();
        if matches!(
            seg.as_str(),
            ".git"
                | ".cortex"
                | "_cortex"
                | "_genesis"
                | ".agents"
                | ".agent"
                | "_agents"
                | "_agent"
                | ".claude"
                | ".cursor"
                | ".opencode"
                | ".pi"
                | ".gemini"
                | ".ssh"
                | ".aws"
                | ".gnupg"
                | ".kube"
                | ".docker"
                | ".azure"
                | ".container-use"
        ) {
            return true;
        }
        last_seg_lower = Some(seg);
    }

    let Some(file) = last_seg_lower else {
        return false;
    };
    file == ".env"
        || file.starts_with(".env.")
        || file.ends_with(".pem")
        || file.ends_with(".key")
        || file.ends_with(".p12")
        || file.ends_with(".pfx")
        || file.ends_with(".jks")
        || file.starts_with("id_rsa")
        || file.starts_with("id_ed25519")
        || file == "credentials"
        || file.starts_with("credentials.")
        || matches!(
            file.as_str(),
            ".netrc"
                | ".npmrc"
                | ".pypirc"
                | "ws_cap.token"
                | "snapshot.key"
                | "grants.key"
                | "dek_keyring.json"
        )
}

/// Truncate a SCIP symbol `doc_summary` to at most `max_bytes` UTF-8 bytes, snapping cleanly to
/// a word boundary when possible and appending `"..."` whenever truncated.
pub fn truncate_doc_summary_utf8(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        return raw.to_string();
    }
    if max_bytes <= 3 {
        let mut end = max_bytes.min(raw.len());
        while end > 0 && !raw.is_char_boundary(end) {
            end -= 1;
        }
        return raw[..end].to_string();
    }
    let limit = max_bytes - 3;
    let mut end = limit.min(raw.len());
    while end > 0 && !raw.is_char_boundary(end) {
        end -= 1;
    }
    let mid_word = raw[end..]
        .chars()
        .next()
        .is_some_and(|ch| !ch.is_whitespace());
    let mut slice = &raw[..end];
    if mid_word
        && let Some(ws_idx) = slice.rfind(char::is_whitespace)
        && ws_idx >= limit / 2
    {
        slice = &slice[..ws_idx];
    }
    let trimmed = slice.trim_end();
    let mut out = String::with_capacity(trimmed.len() + 3);
    out.push_str(trimmed);
    out.push_str("...");
    out
}

/// Prune `scip_symbols` rows in `namespace` whose `file_path` is absent from `present_paths`.
///
/// Safety invariants:
/// - Empty `present_paths` returns `Ok(0)` immediately so an empty/failed index can never wipe a
///   populated namespace.
/// - Uses strictly static SQL (`security-stride #3`: zero dynamic `IN (...)` parameter lists).
/// - `DELETE FROM scip_symbols` cascades via `ON DELETE CASCADE` to `scip_occurrences` and
///   outgoing `scip_relationships` (`PRAGMA foreign_keys = ON`) and via `trg_scip_symbols_fts_ad`
///   to `scip_symbols_fts`; an additional static `DELETE` cleans any incoming `scip_relationships`
///   referencing the pruned `dst_file_path`.
pub(crate) fn prune_absent_scip_files_in_tx<S>(
    tx: &Transaction<'_>,
    namespace: &str,
    present_paths: &HashSet<S>,
) -> rusqlite::Result<usize>
where
    S: Borrow<str> + Eq + Hash,
{
    if present_paths.is_empty() {
        return Ok(0);
    }

    let stale_paths: Vec<String> = {
        let mut stmt =
            tx.prepare("SELECT DISTINCT file_path FROM scip_symbols WHERE namespace = ?1")?;
        let rows = stmt.query_map(params![namespace], |r| r.get::<_, String>(0))?;
        let mut stale = Vec::new();
        for row in rows {
            let fp = row?;
            if !present_paths.contains(fp.as_str()) {
                stale.push(fp);
            }
        }
        stale
    };

    if stale_paths.is_empty() {
        return Ok(0);
    }

    let mut del_sym =
        tx.prepare("DELETE FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2")?;
    let mut del_dst_rel =
        tx.prepare("DELETE FROM scip_relationships WHERE namespace = ?1 AND dst_file_path = ?2")?;

    let mut pruned_files = 0usize;
    for stale_path in &stale_paths {
        del_sym.execute(params![namespace, stale_path])?;
        del_dst_rel.execute(params![namespace, stale_path])?;
        pruned_files += 1;
    }
    Ok(pruned_files)
}

/// Read an `index.scip` (or `.json` SCIP fixture) file from disk with
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, auto-detect binary protobuf vs JSON fixture, validate
/// all paths, and ingest scoped to `namespace` + `sensitivity` with optional full-snapshot
/// stale-file pruning (`prune_absent_files`).
pub(crate) fn ingest_scip_file_nofollow_for_namespace_with_prune(
    conn: &Connection,
    namespace: &str,
    sensitivity: Sensitivity,
    scip_path: &Path,
    commit_sha: &str,
    indexed_at: &str,
    prune_absent_files: bool,
) -> Result<ScipIngestSummary, ScipIngestError> {
    let mut file = crate::fs_safe::open_read_nofollow(scip_path)?;
    let meta = file.metadata()?;
    if meta.len() > MAX_SCIP_INDEX_BYTES as u64 {
        return Err(ScipIngestError::WireFormat(format!(
            "SCIP file exceeds {MAX_SCIP_INDEX_BYTES} bytes limit"
        )));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file)
        .take((MAX_SCIP_INDEX_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SCIP_INDEX_BYTES {
        return Err(ScipIngestError::WireFormat(format!(
            "SCIP file read exceeded {MAX_SCIP_INDEX_BYTES} bytes limit"
        )));
    }

    let is_json = scip_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        || buf
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace())
            .is_some_and(|b| b == b'{');

    let parsed = if is_json {
        let raw_json = std::str::from_utf8(&buf)
            .map_err(|_| ScipIngestError::JsonFormat("non-UTF8 JSON SCIP file".to_string()))?;
        parse_scip_json_index(raw_json)?
    } else {
        decode_scip_index_protobuf(&buf)?
    };

    ingest_parsed_scip_index_for_namespace_with_prune(
        conn,
        namespace,
        sensitivity,
        &parsed,
        commit_sha,
        indexed_at,
        prune_absent_files,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constitution_scip_sensitivity_preserves_canonical_blake3_when_none_and_roundtrips_yaml() {
        let base = Constitution::default_profile();
        assert_eq!(base.scip_sensitivity, None);

        let serialized_json = serde_json::to_string(&base).expect("serialize json");
        assert!(
            !serialized_json.contains("scip_sensitivity"),
            "None scip_sensitivity must be omitted from JSON so canonical_blake3 stays byte-identical"
        );
        let mut manual_hasher = blake3::Hasher::new();
        manual_hasher.update(b"cortex-constitution-genesis-v1\0");
        manual_hasher.update(serialized_json.as_bytes());
        assert_eq!(
            base.canonical_blake3(),
            manual_hasher.finalize().to_hex().to_string()
        );

        let base_yaml = base.to_yaml_string();
        assert!(!base_yaml.contains("scip_sensitivity"));
        let reparsed_base = Constitution::from_yaml_str(&base_yaml).expect("parse base yaml");
        assert_eq!(reparsed_base.scip_sensitivity, None);
        assert_eq!(reparsed_base.canonical_blake3(), base.canonical_blake3());

        for level in [
            Sensitivity::Shareable,
            Sensitivity::Public,
            Sensitivity::LocalOnly,
        ] {
            let mut c = base.clone();
            c.scip_sensitivity = Some(level);
            assert_ne!(
                c.canonical_blake3(),
                base.canonical_blake3(),
                "setting scip_sensitivity must change canonical_blake3 for policy.lock sealing"
            );
            let yaml = c.to_yaml_string();
            assert!(
                yaml.contains(&format!("scip_sensitivity: \"{}\"", level.as_str())),
                "expected serialized scip_sensitivity in yaml:\n{yaml}"
            );
            let parsed = Constitution::from_yaml_str(&yaml).expect("roundtrip yaml");
            assert_eq!(parsed.scip_sensitivity, Some(level));

            // Also verify unquoted human-edited YAML (`scip_sensitivity: shareable`) parses cleanly.
            let unquoted_yaml = base_yaml.replacen(
                "identity:\n",
                &format!("scip_sensitivity: {}\nidentity:\n", level.as_str()),
                1,
            );
            let parsed_unquoted =
                Constitution::from_yaml_str(&unquoted_yaml).expect("parse unquoted yaml");
            assert_eq!(parsed_unquoted.scip_sensitivity, Some(level));
        }
    }

    #[test]
    fn effective_repo_scip_ceiling_and_resolve_sensitivity_enforce_monotonic_lattice() {
        use crate::policy_ratchet::{PolicyControls, PolicyTemplateKind};
        use std::collections::BTreeMap;

        let mock_lock = |eff_egress: &str, floor_egress: Option<&str>| {
            let mut effective_controls = PolicyControls::from_template(PolicyTemplateKind::Balanced);
            effective_controls.egress_mode = eff_egress.to_string();
            let parent_controls_floor = floor_egress.map(|floor| {
                let mut f = PolicyControls::from_template(PolicyTemplateKind::Balanced);
                f.egress_mode = floor.to_string();
                f
            });
            PolicyLockfile {
                schema_version: "1.3".to_string(),
                effective_controls,
                hierarchy: vec!["template:balanced".to_string()],
                constitution_blake3: None,
                rules_blake3: BTreeMap::new(),
                maintainers_blake3: None,
                packs_blake3: BTreeMap::new(),
                parent_controls_floor,
                lock_blake3: "0".repeat(64),
            }
        };

        assert_eq!(
            effective_repo_scip_ceiling(None, None),
            Sensitivity::LocalOnly
        );

        let mut c = Constitution::default_profile();
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), None),
            Sensitivity::LocalOnly
        );

        let cloud_no_floor = mock_lock("cloud_llm", None);
        let cloud_with_cloud_floor = mock_lock("cloud_llm", Some("cloud_llm"));
        c.scip_sensitivity = Some(Sensitivity::Shareable);
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), None),
            Sensitivity::Shareable
        );
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), Some(&cloud_no_floor)),
            Sensitivity::Shareable
        );
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), Some(&cloud_with_cloud_floor)),
            Sensitivity::Shareable
        );

        c.scip_sensitivity = Some(Sensitivity::Public);
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), None),
            Sensitivity::Public
        );
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), Some(&cloud_no_floor)),
            Sensitivity::Public
        );

        // Canonical `strictly_local` in either `effective_controls` or `parent_controls_floor`,
        // or any non-canonical/unrecognized egress string in either field, fails closed to LocalOnly.
        for (eff, floor) in [
            ("strictly_local", None),
            ("strictly_local", Some("cloud_llm")),
            ("cloud_llm", Some("strictly_local")),
            ("STRICTLY_LOCAL", None),
            (" STRICTLY_LOCAL ", None),
            ("CLOUD_LLM", None),
            ("bogus", None),
            ("cloud_llm", Some("STRICTLY_LOCAL")),
            ("cloud_llm", Some("CLOUD_LLM")),
            ("cloud_llm", Some("bogus")),
        ] {
            let lock = mock_lock(eff, floor);
            assert_eq!(
                effective_repo_scip_ceiling(Some(&c), Some(&lock)),
                Sensitivity::LocalOnly,
                "expected LocalOnly for eff={eff:?}, floor={floor:?}"
            );
        }

        // Inherit ceiling when omitted.
        assert_eq!(
            resolve_effective_scip_sensitivity(None, Sensitivity::LocalOnly),
            Ok(Sensitivity::LocalOnly)
        );
        assert_eq!(
            resolve_effective_scip_sensitivity(None, Sensitivity::Shareable),
            Ok(Sensitivity::Shareable)
        );
        assert_eq!(
            resolve_effective_scip_sensitivity(None, Sensitivity::Public),
            Ok(Sensitivity::Public)
        );

        // Equal or stricter tightening succeeds.
        assert_eq!(
            resolve_effective_scip_sensitivity(
                Some(Sensitivity::LocalOnly),
                Sensitivity::Shareable
            ),
            Ok(Sensitivity::LocalOnly)
        );
        assert_eq!(
            resolve_effective_scip_sensitivity(Some(Sensitivity::Shareable), Sensitivity::Public),
            Ok(Sensitivity::Shareable)
        );
        assert_eq!(
            resolve_effective_scip_sensitivity(
                Some(Sensitivity::Shareable),
                Sensitivity::Shareable
            ),
            Ok(Sensitivity::Shareable)
        );

        // Loosening above ceiling fails closed.
        assert!(
            resolve_effective_scip_sensitivity(
                Some(Sensitivity::Shareable),
                Sensitivity::LocalOnly
            )
            .is_err()
        );
        assert!(
            resolve_effective_scip_sensitivity(Some(Sensitivity::Public), Sensitivity::LocalOnly)
                .is_err()
        );
        assert!(
            resolve_effective_scip_sensitivity(Some(Sensitivity::Public), Sensitivity::Shareable)
                .is_err()
        );
    }

    #[test]
    fn is_sensitive_scip_document_path_classifies_secrets_governance_and_normal_paths() {
        for sensitive in [
            ".env",
            ".env.prod",
            "SUBDIR\\.ENV.LOCAL",
            ".git/config",
            ".cortex/rules.yml",
            "_cortex/decisions/d1.md",
            "_genesis/constitution.yaml",
            ".agents/a.rs",
            ".agent/a.rs",
            "_agents/a.rs",
            "_agent/a.rs",
            ".claude/hook.sh",
            ".cursor/rules.mdc",
            ".opencode/cfg.json",
            ".pi/cfg.json",
            ".gemini/ext.json",
            ".ssh/id_ed25519",
            ".aws/config",
            ".gnupg/secring.gpg",
            ".kube/config",
            ".docker/config.json",
            ".azure/profile.json",
            ".container-use/env.json",
            "certs/server.pem",
            "tls/private.KEY",
            "certs/bundle.p12",
            "certs/bundle.pfx",
            "certs/store.jks",
            "keys/id_rsa",
            "keys/id_ed25519.pub",
            ".netrc",
            ".npmrc",
            ".pypirc",
            "config/credentials",
            "credentials.toml",
            "nested/ws_cap.token",
            "nested/snapshot.key",
            "nested/grants.key",
            "sub\\dek_keyring.json",
        ] {
            assert!(
                is_sensitive_scip_document_path(sensitive),
                "expected sensitive path classification for `{sensitive}`"
            );
        }

        for normal in [
            "src/lib.rs",
            "crates/cortex-cli/src/ipc.rs",
            "docs/architecture-and-internals.md",
        ] {
            assert!(
                !is_sensitive_scip_document_path(normal),
                "normal source path must NOT be classified sensitive: `{normal}`"
            );
        }
    }

    #[test]
    fn truncate_doc_summary_utf8_respects_byte_budget_word_boundary_and_multibyte_utf8() {
        assert_eq!(truncate_doc_summary_utf8("short doc", 200), "short doc");

        let tr_text = "Güvenlik sınırlarını koruyan çğıİöşü açıklaması ve protokol bütünlüğü denetimi.";
        let cut = truncate_doc_summary_utf8(tr_text, 40);
        assert!(cut.len() <= 40);
        assert!(cut.ends_with("..."));
        assert!(!cut.contains("açıklamas..."));

        let tiny = truncate_doc_summary_utf8("çğı", 3);
        assert!(tiny.len() <= 3);
    }

    #[test]
    fn extract_code_search_tokens_is_language_agnostic_prioritizes_code_and_gates_prose_prefix() {
        // Long content words (`>= 6` chars) outrank 5-char and 4-char filler words language-agnostically.
        let (t1, prefix1) = extract_code_search_tokens("do we have still dogfood bugs");
        assert_eq!(t1, vec!["dogfood", "still", "have", "bugs", "do", "we"]);
        assert!(
            !prefix1,
            "multi-word prose without code-shaped tokens must disable prefix wildcards"
        );

        let (t2, prefix2) = extract_code_search_tokens("for now i want to continue locally");
        assert_eq!(t2, vec!["continue", "locally", "want", "for", "now", "to"]);
        assert!(!prefix2);

        // Non-English prose (Turkish) receives identical structural treatment (zero static lexicons)
        // and retains all 7 words (no premature 6-token cliff).
        let (t_tr, prefix_tr) =
            extract_code_search_tokens("bu konuda simdi yerel olarak devam edelim");
        assert_eq!(t_tr.len(), 7);
        assert_eq!(t_tr[0], "konuda");
        assert!(!prefix_tr);

        // Long prose prompt preserves tail domain keywords (`security`, `hallucination`,
        // `intervention`, `antigravity`, `hooks`) instead of dropping everything after word 6 (`Wave 1 / DF-B`).
        let long_prompt = "i want you do understand the cortex codebase. mean while we are experiencing cortex itself using it. mostly i am using antigravity ecosystem for hooks intervention and security concerns and hallucination accuracy measurement";
        let (t_long, prefix_long) = extract_code_search_tokens(long_prompt);
        assert!(!prefix_long);
        assert!(t_long.len() <= MAX_SCIP_QUERY_TOKENS);
        for expected in ["hallucination", "intervention", "antigravity", "security", "accuracy"] {
            assert!(
                t_long.iter().any(|tok| tok == expected),
                "expected tail domain token `{expected}` in {t_long:?}"
            );
        }
        assert!(
            !t_long.iter().any(|tok| tok == "mean" || tok == "want"),
            "4-char filler words must not crowd out long domain keywords: {t_long:?}"
        );

        // Short explicit code queries (`< 4` words) retain prefix wildcards for `>= 4`-char tokens
        // while keeping 2-3 char tokens (`rcu`, `db`, `io`) available for exact FTS5 match.
        let (t_short, prefix_short) = extract_code_search_tokens("rcu db");
        assert_eq!(t_short, vec!["rcu", "db"]);
        assert!(prefix_short);

        let (t3, prefix3) = extract_code_search_tokens("go ipc rcu db sql scip");
        assert_eq!(t3, vec!["scip", "go", "ipc", "rcu", "db", "sql"]);
        assert!(
            !prefix3,
            "6 plain words without code-shaped syntax use exact tokens (no prefix explosion)"
        );

        let (t4, prefix4) =
            extract_code_search_tokens("check why execute_macos_seatbelt_scip failed in exec.rs");
        assert_eq!(t4[0], "execute_macos_seatbelt_scip");
        assert_eq!(t4[1], "exec");
        assert!(prefix4, "code-shaped token enables prefix wildcards");

        let (t5, prefix5) = extract_code_search_tokens("for_namespace do_work");
        assert_eq!(t5, vec!["for_namespace", "do_work"]);
        assert!(prefix5);

        // `query_has_code_shaped_token` covers `_`, `::`, `/`, digits, dotted paths/extensions,
        // and mixed-case `CamelCase`, while NOT firing on plain or ALL-CAPS conversational prose.
        for code_q in [
            "execute_macos_seatbelt_scip",
            "std::vec::Vec",
            "crates/cortex-cli/src/exec.rs",
            "check exec.rs.",
            "RcuIndex",
            "verifySession",
            "doc08",
            "req.query",
            ".env",
        ] {
            assert!(
                query_has_code_shaped_token(code_q),
                "expected code-shaped detection for `{code_q}`"
            );
        }
        for prose_q in [
            "ok thanks",
            "OK THANKS",
            "do we have still dogfood bugs",
            "for now i want to continue locally.",
            "tamam tesekkurler harika oldu",
            "e.g. continue locally",
        ] {
            assert!(
                !query_has_code_shaped_token(prose_q),
                "plain prose must NOT trigger code-shaped detection: `{prose_q}`"
            );
        }
    }

    #[test]
    fn stdlib_noise_filter_compact_relations_and_socratic_anchor_handle_backtick_generics() {
        for noisy in [
            "TYPE_REF -> <external>::rust-analyzer cargo core 1.100.0 option/Option#None.",
            "CALLS -> <external>::rust-analyzer cargo alloc https://github.com/rust-lang/rust/library/alloc vec/impl#[`Vec<T, A>`]push().",
            "CALLS -> <external>::rust-analyzer cargo std 1.100.0 fs/read_to_string().",
            "CALLS -> <external>::std::vec::Vec",
            "TYPE_REF -> <external>::core/option/Option#",
            "TYPE_REF -> <external>::typescript/lib/lib.es2022.d.ts::Array#",
            "CALLS -> <external>::scip-python python stdlib 3.12 builtins/len().",
            "CALLS -> <external>::builtin/append().",
        ] {
            assert!(
                is_noisy_stdlib_external_relation(noisy),
                "expected stdlib noise filter to match `{noisy}`"
            );
        }

        for keep in [
            "CALLS -> crates/cortex-core/src/db.rs::rust-analyzer cargo cortex-core 3.11.2 db/SqlitePool#acquire().",
            "IMPLEMENTS -> <external>::sqlx::query_as",
            "CALLS -> <external>::rust-analyzer cargo rusqlite 0.32.0 Connection#prepare().",
            "CALLS -> <external>::ext/call().",
            "CALLS -> crates/cortex-core/src/std_helper.rs::std/my_local_fn().",
        ] {
            assert!(
                !is_noisy_stdlib_external_relation(keep),
                "signal relation must NOT be filtered: `{keep}`"
            );
        }

        let mixed = vec![
            "CALLS -> <external>::rust-analyzer cargo alloc https://github.com/rust-lang/rust/library/alloc vec/impl#[`Vec<T, A>`]push().".to_string(),
            "IMPLEMENTS -> <external>::sqlx::query_as".to_string(),
            "CALLS -> crates/cortex-cli/src/scip_runner/exec.rs::rust-analyzer cargo cortex-cli 3.11.2 scip_runner/vec/impl#[`Vec<T, A>`]len().".to_string(),
            "CALLS -> crates/cortex-core/src/db.rs::rust-analyzer cargo cortex-core 3.11.2 db/SqlitePool#acquire().".to_string(),
        ];

        let compact = format_compact_scip_relations(&mixed, 3, 200);
        assert!(compact.starts_with("relations: "));
        assert!(
            compact.contains("vec/Vec<T, A>::len()"),
            "generic impl descriptor must format cleanly with spaces preserved: {compact}"
        );
        assert!(!compact.contains("impl::["));
        assert!(!compact.contains("rust-lang/rust/library/alloc"));
        let ws_pos = compact.find("db/SqlitePool::acquire()").expect("ws rel");
        let ext_pos = compact.find("sqlx::query_as").expect("ext rel");
        assert!(
            ws_pos < ext_pos,
            "workspace relations must precede non-stdlib external relations: {compact}"
        );

        // Only stdlib relations -> empty string.
        let stdlib_only = vec![
            "TYPE_REF -> <external>::rust-analyzer cargo core 1.100.0 option/Option#None.".to_string(),
        ];
        assert!(format_compact_scip_relations(&stdlib_only, 3, 160).is_empty());

        let sym = CodeContextSymbolHit {
            file_path: "crates/cortex-core/src/rcu.rs".to_string(),
            symbol: "rust-analyzer cargo cortex-core 3.11.2 rcu/RcuIndex#".to_string(),
            kind: "Struct".to_string(),
            display_name: "RcuIndex".to_string(),
            doc_summary: None,
            outgoing_relations: mixed,
        };
        let anchor = format_socratic_code_anchor(&sym);
        assert!(anchor.starts_with("RcuIndex (Struct) @ crates/cortex-core/src/rcu.rs -> ["));
        assert!(!anchor.contains("rust-lang/rust/library/alloc"));
        assert!(anchor.contains("db/SqlitePool::acquire()"));
    }

    #[test]
    fn whole_relation_packing_never_slices_mid_identifier() {
        let long_rels = vec![
            "CALLS -> crates/x.rs::rust-analyzer cargo app 0.1.0 queries/impl#[AdminReadStore]overview_for_namespace().".to_string(),
            "REFERENCES -> crates/x.rs::rust-analyzer cargo app 0.1.0 queries/impl#[AdminReadStore]overview_for_namespace_detailed().".to_string(),
            "CALLS -> crates/y.rs::rust-analyzer cargo app 0.1.0 db/SqlitePool#acquire().".to_string(),
        ];
        // At the 110 B with-doc cap only the first whole label fits; the rest drop whole.
        let compact = format_compact_scip_relations(&long_rels, 3, 110);
        assert!(compact.starts_with("relations: "));
        assert!(
            compact.contains("queries/AdminReadStore::overview_for_namespace()"),
            "first whole relation must survive: {compact}"
        );
        assert!(
            !compact.contains("impl::["),
            "Rust impl descriptor must not leak impl::[ syntax: {compact}"
        );
        assert!(
            !compact.contains("detailed"),
            "non-fitting trailing relation must drop whole: {compact}"
        );
        assert!(
            !compact.contains("...") && !compact.contains("AdminReadSt..."),
            "no flat ellipsis / mid-identifier cut: {compact}"
        );
        assert!(compact.len() <= 110);
        // When not even the first relation fits, return empty rather than a mid-identifier slice.
        assert!(format_compact_scip_relations(&long_rels, 3, 20).is_empty());
    }

    #[test]
    fn cross_language_stdlib_filter_drops_go_ts_py_stdlib_and_preserves_third_party_and_workspace() {
        for noisy in [
            "CALLS -> <external>::scip-go gomod github.com/golang/go go1.23.4 fmt/Println().",
            "TYPE_REF -> <external>::scip-go gomod std go1.23.4 context/Context#",
            "CALLS -> <external>::builtin/append().",
            "TYPE_REF -> <external>::scip-typescript npm typescript 5.6.3 lib/`lib.es5.d.ts`/Promise#",
            "CALLS -> <external>::scip-python python stdlib 3.12 builtins/len().",
        ] {
            assert!(
                is_noisy_stdlib_external_relation(noisy),
                "expected cross-language stdlib filter to drop `{noisy}`"
            );
        }

        for keep in [
            "TYPE_REF -> <external>::scip-go gomod github.com/jackc/pgx/v5 v5.7.0 pgx/Conn#",
            "CALLS -> <external>::scip-go gomod golang.org/x/sync v0.10.0 errgroup/Group#Go().",
            "CALLS -> internal/server/handler.go::scip-go gomod github.com/golang/go go1.23.4 handler/Serve().",
            "CALLS -> <external>::scip-typescript npm zod 3.23.8 `index.d.ts`/z/object().",
            "CALLS -> <external>::scip-python python requests 2.32.3 requests/api/get().",
        ] {
            assert!(
                !is_noisy_stdlib_external_relation(keep),
                "third-party or in-workspace relation must NOT be filtered: `{keep}`"
            );
        }

        let go_mixed = vec![
            "CALLS -> <external>::scip-go gomod github.com/golang/go go1.23.4 fmt/Println().".to_string(),
            "TYPE_REF -> <external>::scip-go gomod std go1.23.4 context/Context#".to_string(),
            "TYPE_REF -> <external>::scip-go gomod github.com/jackc/pgx/v5 v5.7.0 pgx/Conn#".to_string(),
            "CALLS -> <external>::scip-go gomod golang.org/x/sync v0.10.0 errgroup/Group#Go().".to_string(),
        ];
        assert_eq!(
            format_compact_scip_relations(&go_mixed, 3, 200),
            "relations: TYPE_REF pgx/Conn, CALLS errgroup/Group::Go()"
        );

        let ts_py_mixed = vec![
            "TYPE_REF -> <external>::scip-typescript npm typescript 5.6.3 lib/`lib.es5.d.ts`/Promise#".to_string(),
            "CALLS -> <external>::scip-typescript npm zod 3.23.8 `index.d.ts`/z/object().".to_string(),
            "CALLS -> <external>::scip-python python stdlib 3.12 builtins/len().".to_string(),
            "CALLS -> <external>::scip-python python requests 2.32.3 requests/api/get().".to_string(),
        ];
        assert_eq!(
            format_compact_scip_relations(&ts_py_mixed, 3, 200),
            "relations: CALLS z/object(), CALLS api/get()"
        );
    }

    #[test]
    fn test_symbol_exclusion_and_multiword_prose_distinct_token_coherence_are_language_agnostic() {
        for (fp, sym) in [
            ("tests/adr0013_scip_egress_sensitivity.rs", "rust-analyzer cargo app 0.1.0 fn()."),
            ("crates/cortex-cli/tests/v311_dogfood.rs", "rust-analyzer cargo cli 0.1.0 df02c()."),
            ("crates/cortex-cli/src/scip_runner/tests.rs", "rust-analyzer cargo cli 0.1.0 t()."),
            ("pkg/auth/login_test.go", "scip-go gomod app . auth/TestLogin()."),
            ("src/ui/button.test.tsx", "scip-typescript npm app 1.0 `button.test.tsx`/t()."),
            ("src/ui/button.spec.ts", "scip-typescript npm app 1.0 `button.spec.ts`/t()."),
            (
                "crates/cortex-core/src/scip_prune.rs",
                "rust-analyzer cargo cortex-core 3.11.2 scip_prune/tests/unit_case().",
            ),
            (
                "crates/cortex-cli/src/commands/adr_site_cmd/mod.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 commands/adr_site_cmd/h11_tests/h11_solo_mode_allows_verified_sqlite().",
            ),
            (
                "crates/cortex-cli/src/harnesses/patch_shell_scan/governance_bypass.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 harnesses/patch_shell_scan/governance_bypass/policy_isolation_tests/blocks_policy().",
            ),
        ] {
            assert!(
                is_test_scip_symbol(fp, sym),
                "expected test symbol classification for ({fp}, {sym})"
            );
        }
        for (fp, sym) in [
            ("crates/cortex-core/src/attestation.rs", "rust-analyzer cargo cortex-core 3.11.2 attestation/verify()."),
            ("crates/cortex-cli/src/scip_runner/exec.rs", "rust-analyzer cargo cortex-cli 3.11.2 scip_runner/exec/execute_macos_seatbelt_scip()."),
            ("crates/cortex-cli/src/harnesses/antigravity.rs", "rust-analyzer cargo cortex-cli 3.12.0 harnesses/antigravity/run_hook_agy_self_test()."),
        ] {
            assert!(
                !is_test_scip_symbol(fp, sym),
                "production symbol must NOT be classified as test: ({fp}, {sym})"
            );
        }

        // Ubiquitous workspace path prefix (`cortex`, `crates`, `src`) must NOT combine with a
        // single incidental English word (`mean`) to pass multi-word coherence (`Wave 1 / DF-B`).
        let ubiq: HashSet<String> = ["crates", "cortex", "src", "rs"]
            .into_iter()
            .map(ToOwned::to_owned)
            .collect();
        let cortex_mean_spec = analyze_code_search_query("understand cortex codebase mean while", &[]);
        assert!(
            !cortex_mean_spec.candidate_passes_with_ubiquitous(
                "crates/cortex-core/src/tensor.rs",
                "rust-analyzer cargo cortex-core 3.12.0 tensor/attention_masked_mean_pool().",
                "attention_masked_mean_pool",
                &ubiq,
            ),
            "ubiquitous repo prefix `cortex` + single word `mean` must NOT pass coherence"
        );

        // Pure multi-word prose excludes test symbols and single incidental sub-word matches.
        let dogfood_spec = analyze_code_search_query("do we have still dogfood bugs", &[]);
        assert!(dogfood_spec.is_multiword_non_code_prose);
        assert!(!dogfood_spec.allow_test_symbols);
        assert!(!dogfood_spec.candidate_passes(
            "crates/cortex-cli/tests/v311_dogfood.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 v311_dogfood/df02c_dogfood_bugs_do_not_false_fire().",
            "df02c_dogfood_bugs_do_not_false_fire",
        ));
        assert!(!dogfood_spec.candidate_passes(
            "crates/cortex-cli/src/router.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 router/route_args_have_auth_guard().",
            "route_args_have_auth_guard",
        ));

        // Casual prose mentioning "unit tests" (`P8`) MUST NOT globally enable test symbols or
        // leak unrelated `tests.rs` helpers; explicit test file paths, `active_paths`, or exact
        // code-shaped test symbol names still allow the targeted test symbol (`Step 5`).
        let casual_test_prose =
            analyze_code_search_query("Add unit tests for formatting durations in milliseconds", &[]);
        assert!(!casual_test_prose.allow_test_symbols);
        assert!(!casual_test_prose.candidate_passes(
            "crates/cortex-cli/src/ipc/peer_process/tests.rs",
            "rust-analyzer cargo cortex-cli 3.14.0 ipc/peer_process/tests/c2_macos_return_clean().",
            "c2_macos_return_clean",
        ));

        let explicit_test_path =
            analyze_code_search_query("inspect tests/v311_dogfood.rs for dogfood bugs", &[]);
        assert!(explicit_test_path.allow_test_symbols);
        assert!(explicit_test_path.candidate_passes(
            "crates/cortex-cli/tests/v311_dogfood.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 v311_dogfood/df02c_dogfood_bugs_do_not_false_fire().",
            "df02c_dogfood_bugs_do_not_false_fire",
        ));
        let active_test_path = analyze_code_search_query(
            "inspect dogfood bugs",
            &["crates/cortex-cli/tests/v311_dogfood.rs".to_string()],
        );
        assert!(active_test_path.allow_test_symbols);
        let bare_test_mod = analyze_code_search_query("inspect peer_process::tests", &[]);
        assert!(bare_test_mod.allow_test_symbols);
        let prod_self_test =
            analyze_code_search_query("debug antigravity::run_hook_agy_self_test", &[]);
        assert!(
            !prod_self_test.allow_test_symbols,
            "production *_self_test helper must not enable test symbols globally"
        );
        let direct_code_test = analyze_code_search_query("df02c_dogfood_bugs_do_not_false_fire", &[]);
        assert!(direct_code_test.candidate_passes(
            "crates/cortex-cli/tests/v311_dogfood.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 v311_dogfood/df02c_dogfood_bugs_do_not_false_fire().",
            "df02c_dogfood_bugs_do_not_false_fire",
        ));

        // Multi-word technical prose matching >= 2 distinct segments passes (snake_case & CamelCase).
        let seatbelt_spec = analyze_code_search_query("macos seatbelt", &[]);
        assert!(seatbelt_spec.is_multiword_non_code_prose);
        assert!(seatbelt_spec.candidate_passes(
            "crates/cortex-cli/src/scip_runner/exec.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 scip_runner/exec/execute_macos_seatbelt_scip().",
            "execute_macos_seatbelt_scip",
        ));
        assert!(!seatbelt_spec.candidate_passes(
            "crates/cortex-cli/src/scip_runner/exec.rs",
            "rust-analyzer cargo cortex-cli 3.11.2 scip_runner/exec/detect_macos_version().",
            "detect_macos_version",
        ));

        // Hyphenated package/CLI tokens (`ast-grep`) stay code-shaped (Case A).
        assert!(query_has_code_shaped_token("ast-grep postgres"));

        // `Wave 4 / DF-N`: Standalone numeric tokens (`"15"`, `"2026"`) are NOT code identifiers
        // and MUST NOT bypass test-file exclusion to leak `security_15_...` integration tests.
        let df_n_spec = analyze_code_search_query(
            "okey, i verified with another session for these adrs and splited the adr 15 to the two adrs",
            &[],
        );
        assert!(df_n_spec.is_multiword_non_code_prose);
        assert!(!df_n_spec.allow_test_symbols);
        assert!(
            !df_n_spec.candidate_passes(
                "crates/cortex-cli/tests/ep01_ipc_and_cli_integration.rs",
                "rust-analyzer cargo cortex-cli 3.12.0 security_15_and_61_subagent_child_env_spoofing_and_shutdown_denied().",
                "security_15_and_61_subagent_child_env_spoofing_and_shutdown_denied",
            ),
            "DF-N: standalone numeric token `15` must not leak integration test symbols"
        );
        // Alphanumeric code tokens with digits (`sha256`, `ADR-0015`, `f16`) still stay code-shaped.
        assert!(query_has_code_shaped_token("verify sha256 digest"));
        assert!(query_has_code_shaped_token("check ADR-0015 routing"));
        assert!(!query_has_code_shaped_token("split adr 15 into two"));
        let ast_spec = analyze_code_search_query("ast-grep postgres", &[]);
        assert!(!ast_spec.is_multiword_non_code_prose);
    }

    #[test]
    fn p11_df_q3_strips_value_colon_noise_and_decodes_enum_member_and_file_kinds() {
        let noisy_rels = vec![
            "REFERENCES -> crates/cortex-cli/src/cli.rs::rust-analyzer cargo cortex-cli 3.12.0 value:".to_string(),
            "REFERENCES -> crates/cortex-cli/src/lib.rs::rust-analyzer cargo cortex-cli 3.12.0 crate/".to_string(),
            "CALLS -> crates/cortex-cli/src/hooks.rs::rust-analyzer cargo cortex-cli 3.12.0 hooks/run_pre_invocation_flow().".to_string(),
        ];
        let compact = format_compact_scip_relations(&noisy_rels, 4, 200);
        assert!(
            !compact.contains("value"),
            "DF-Q3: must strip mangled `REFERENCES value:` noise: {compact}"
        );
        assert!(
            !compact.contains("crate/"),
            "DF-Q20b: must strip trailing-slash `REFERENCES crate/` noise: {compact}"
        );
        assert!(compact.contains("hooks/run_pre_invocation_flow()"));

        let parsed = crate::scip_ingest::ScipParsedIndex {
            tool_name: Some("rust-analyzer".to_string()),
            tool_version: Some("0.3".to_string()),
            documents: vec![crate::scip_ingest::ScipParsedDocument {
                relative_path: "src/cli.rs".to_string(),
                symbols: vec![
                    crate::scip_ingest::ScipParsedSymbol {
                        symbol: "rust-analyzer cargo demo 0.1.0 cli/HookEvent#PreInvocation.".to_string(),
                        kind: "EnumMember".to_string(),
                        display_name: "PreInvocation".to_string(),
                        ..Default::default()
                    },
                    crate::scip_ingest::ScipParsedSymbol {
                        symbol: "rust-analyzer cargo demo 0.1.0 cli/".to_string(),
                        kind: "File".to_string(),
                        display_name: "cli.rs".to_string(),
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
            ..Default::default()
        };
        let encoded = crate::scip_ingest::encode_scip_index_protobuf(&parsed);
        let decoded = crate::scip_ingest::decode_scip_index_protobuf(&encoded).expect("decode");
        assert_eq!(decoded.documents[0].symbols[0].kind, "EnumMember");
        assert_eq!(decoded.documents[0].symbols[1].kind, "File");
    }

    #[test]
    fn strip_scip_symbol_prefix_and_synthetic_slice_impl_exports_work() {
        assert_eq!(
            strip_scip_symbol_prefix("rust-analyzer cargo cortex-core 3.16.0 rcu/RcuIndex#"),
            "rcu/RcuIndex#"
        );
        assert_eq!(
            strip_scip_symbol_prefix(
                "rust-analyzer cargo alloc 1.0.0 vec/impl#[`Vec<T, A>`]push()."
            ),
            "vec/impl#[`Vec<T, A>`]push()."
        );
        assert_eq!(
            strip_scip_symbol_prefix("scip-typescript npm app 1.0.0 src/`hook file.ts`/run()."),
            "src/`hook file.ts`/run()."
        );
        assert!(is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/impl#[ProjectMarkerKind]",
            "[ProjectMarkerKind]",
            "TypeAlias",
        ));
        assert!(!is_synthetic_rust_slice_impl_symbol(
            "rust-analyzer cargo cortex-cli 3.14.1 scip_runner/dirs/ProjectMarkerKind#",
            "ProjectMarkerKind",
            "Enum",
        ));
    }

    #[test]
    fn relation_pruning_drops_local_handles_nested_impl_brackets_and_parses_compact_inputs() {
        // Local relations must be filtered before prefix stripping (never rendering `REFERENCES 0`).
        let locals = vec![
            "REFERENCES -> src/a.rs::local 0".to_string(),
            "CALLS -> src/a.rs::local 42".to_string(),
        ];
        assert!(format_compact_scip_relations(&locals, 3, 160).is_empty());

        // Real scip-python and scip-rust stdlib formats must be filtered.
        for noisy in [
            "CALLS -> <external>::scip-python python python 3.12 builtins/str#",
            "CALLS -> <external>::scip-rust cargo std 1.80.0 fs/read().",
            "CALLS -> <external>::scip-rust cargo core 1.80.0 option/Option#",
            "CALLS -> <external>::rust-analyzer cargo std_detect 1.80.0 arch/detect().",
            "CALLS -> <external>::rust-analyzer cargo test 1.80.0 bench/black_box().",
        ] {
            assert!(
                is_noisy_stdlib_external_relation(noisy),
                "expected stdlib filter to match `{noisy}`"
            );
        }

        // Nested impl brackets, trait impls, bare impls, and compact strings without `->`.
        assert_eq!(
            shorten_scip_descriptor("core/slice/impl#[[T]]iter()."),
            "slice/[T]::iter()"
        );
        assert_eq!(
            shorten_scip_descriptor("my/impl#[`Buf<[u8; 32]>`]verify()."),
            "my/Buf<[u8; 32]>::verify()"
        );
        assert_eq!(
            shorten_scip_descriptor("queries/impl#[AdminReadStore][Display]fmt()."),
            "queries/AdminReadStore::fmt()"
        );
        assert_eq!(
            shorten_scip_descriptor("mod/impl#[AdminReadStore]"),
            "mod/AdminReadStore"
        );
        assert_eq!(
            compact_scip_relation_label("CALLS db/SqlitePool::acquire()"),
            "CALLS db/SqlitePool::acquire()"
        );
        // Idempotent compaction on already-compact generic relations containing spaces.
        assert_eq!(
            compact_scip_relation_label("CALLS vec/Vec<T, A>::len()"),
            "CALLS vec/Vec<T, A>::len()"
        );
        assert_eq!(
            compact_scip_relation_label("CALLS my/Buf<[u8; 32]>::verify()"),
            "CALLS my/Buf<[u8; 32]>::verify()"
        );
        // Avoid double colons and nested-bracket slash splitting.
        assert_eq!(
            shorten_scip_descriptor("mod/impl#[Foo]#bar()"),
            "mod/Foo::bar()"
        );
        assert_eq!(
            shorten_scip_descriptor("mod/impl#[Foo]::bar()"),
            "mod/Foo::bar()"
        );
        assert_eq!(
            shorten_scip_descriptor("a/b/impl#[crate/sub/Type]run()."),
            "b/crate/sub/Type::run()"
        );
        assert_eq!(
            shorten_scip_descriptor("mod/impl#[`Foo` + `Bar`]m()"),
            "mod/`Foo` + `Bar`::m()"
        );
    }

    #[test]
    fn truncate_symbol_summary_clean_balances_delimiters_and_strips_connectors() {
        // Collapses newlines even when already under max_bytes.
        assert_eq!(
            truncate_symbol_summary_clean("Line 1\n\n  Line 2", 200),
            "Line 1 Line 2"
        );
        // Parens inside inline backticks must not be counted as unclosed parens.
        assert_eq!(
            truncate_symbol_summary_clean(
                "Matches opening `(` delimiter and processes all tokens",
                35
            ),
            "Matches opening `(` delimiter..."
        );
        // Unclosed inline code span walks back cleanly before the opening backtick.
        let backed = truncate_symbol_summary_clean(
            "Validates `long_code_span with spaces` across nodes",
            28,
        );
        assert_eq!(backed, "Validates...");
        assert_eq!(backed.bytes().filter(|&b| b == b'`').count() % 2, 0);

        // Leading unclosed backtick span closes cleanly within exact max_bytes bound.
        let closed = truncate_symbol_summary_clean("`very_long_code span` more text", 20);
        assert!(closed.len() <= 20, "overflowed 20 bytes: {closed:?}");
        assert_eq!(closed.bytes().filter(|&b| b == b'`').count() % 2, 0);
        assert_eq!(closed, "`very_long_code`...");

        // Single-loop trailing connector cleanup eliminates `....`, `,...`, `: -...`.
        assert_eq!(
            truncate_symbol_summary_clean("Enforces strict checks: - foo bar baz", 28),
            "Enforces strict checks..."
        );
        assert_eq!(
            truncate_symbol_summary_clean("First sentence. (see details in docs)", 24),
            "First sentence..."
        );
        // CJK spaceless prose truncates cleanly instead of dropping to empty.
        let jp = "日本語のトークン処理を実行し、すべての構成要素を検証してから結果を返す関数です。";
        let jp_cut = truncate_symbol_summary_clean(jp, 60);
        assert!(!jp_cut.is_empty(), "CJK summary must not drop to empty");
        assert!(jp_cut.len() <= 60, "CJK summary overflowed: {jp_cut:?}");
        assert!(jp_cut.ends_with("..."));
        // Unbroken ASCII identifier longer than budget still drops cleanly (no mid-ident cut).
        assert_eq!(truncate_symbol_summary_clean(&"x".repeat(240), 200), "");
    }
}
