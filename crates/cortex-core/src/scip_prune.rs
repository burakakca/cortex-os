//! Opt-in full-snapshot SCIP deleted-file pruning and file-based ingestion wrapper (`Track 1`).
//!
//! Keeps additive / multi-shard SCIP ingestion (`prune_absent_files = false`) intact by default,
//! while allowing authoritative full-workspace SCIP snapshots (`prune_absent_files = true`) to
//! atomically remove ghost symbols, occurrences, relationships, and FTS entries belonging to
//! deleted or renamed files strictly within the target `namespace`.

#![forbid(unsafe_code)]

use crate::exocortex::Constitution;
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

/// Resolve the repository's fail-closed SCIP egress sensitivity ceiling (`ADR-0013` §1).
///
/// Whenever a verified `policy.lock.json` locks `egress_mode` to `"strictly_local"`
/// (case-insensitive, trimmed), the ceiling is unconditionally forced to [`Sensitivity::LocalOnly`].
/// Otherwise, returns `constitution.scip_sensitivity` or defaults fail-closed to
/// [`Sensitivity::LocalOnly`].
pub fn effective_repo_scip_ceiling(
    constitution: Option<&Constitution>,
    locked_egress_mode: Option<&str>,
) -> Sensitivity {
    if locked_egress_mode
        .map(str::trim)
        .is_some_and(|m| m.eq_ignore_ascii_case("strictly_local"))
    {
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
        assert_eq!(
            effective_repo_scip_ceiling(None, None),
            Sensitivity::LocalOnly
        );

        let mut c = Constitution::default_profile();
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), None),
            Sensitivity::LocalOnly
        );

        c.scip_sensitivity = Some(Sensitivity::Shareable);
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), None),
            Sensitivity::Shareable
        );
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), Some("cloud_llm")),
            Sensitivity::Shareable
        );

        c.scip_sensitivity = Some(Sensitivity::Public);
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), None),
            Sensitivity::Public
        );
        // `policy.lock.json` `strictly_local` floor unconditionally forces LocalOnly.
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), Some("strictly_local")),
            Sensitivity::LocalOnly
        );
        assert_eq!(
            effective_repo_scip_ceiling(Some(&c), Some(" STRICTLY_LOCAL ")),
            Sensitivity::LocalOnly
        );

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
}
