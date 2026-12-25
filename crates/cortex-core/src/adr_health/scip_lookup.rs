//! Bounded SCIP symbol lookup cache and freshness metadata helpers shared by
//! `adr_health::scip_drift` and `adr_health::steelman_drift`.
//!
//! Propagates [`ScipProbeAborted`] on SQLite deadline interrupts (`SQLITE_INTERRUPT`) and
//! transient lock contention (`SQLITE_BUSY`/`SQLITE_LOCKED`) across every query site so callers
//! never cache empty/false entries or emit false `ADR_DRIFTED_SYMBOLS`.

#![forbid(unsafe_code)]

use super::scip_probes::SymbolProbe;
use crate::db::code_search_store::{is_sqlite_busy_or_locked, is_sqlite_interrupted};
use crate::scip_prune::strip_scip_symbol_prefix;
use rusqlite::{Connection, OptionalExtension, params};
use std::collections::{HashMap, HashSet};

const SQL_SCIP_META_BY_NS: &str =
    "SELECT commit_sha, indexed_at FROM scip_meta WHERE namespace = ?1";
const SQL_SCIP_META_LEGACY: &str = "SELECT commit_sha, indexed_at FROM scip_meta LIMIT 1";
pub(super) const SQL_HAS_CLOUD_VISIBLE_SCIP: &str = "SELECT EXISTS(
     SELECT 1 FROM scip_symbols
     WHERE namespace = ?1 AND sensitivity IN ('public', 'shareable')
 )";
pub(super) const SQL_HAS_LOCAL_ONLY_SCIP: &str = "SELECT EXISTS(
     SELECT 1 FROM scip_symbols
     WHERE namespace = ?1 AND sensitivity = 'local_only'
 )";

/// Exact 3-column index seek over `idx_scip_sym_ns_kind_lower_dn(namespace, kind, lower(display_name))`.
pub(super) const SQL_FIND_SCIP_DEF_BY_LOWER_DN: &str = "SELECT symbol, kind, display_name, file_path
     FROM scip_symbols
     WHERE namespace = ?1
       AND kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','EnumMember','Property','Constant','Field','Module',
         'Namespace','Package','Object','StaticMethod','TraitMethod',
         'AbstractMethod','ExtensionMethod','SingletonMethod','Variable',
         'Symbol','UnspecifiedKind'
       )
       AND lower(display_name) = ?2
       AND (?3 = 'strictly_local' OR sensitivity IN ('public', 'shareable'))
     LIMIT 64";

/// File-scoped fallback over `scip_symbols` PK `(namespace, file_path, symbol)` for ubiquitous
/// display names exceeding `SCIP_DN_CACHE_LIMIT`, pushing optional `owner_lower` (`?5`) into SQL.
pub(super) const SQL_FIND_SCIP_DEF_IN_FILE_BY_LOWER_DN: &str = "SELECT symbol, display_name
     FROM scip_symbols
     WHERE namespace = ?1
       AND file_path = ?2
       AND kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','EnumMember','Property','Constant','Field','Module',
         'Namespace','Package','Object','StaticMethod','TraitMethod',
         'AbstractMethod','ExtensionMethod','SingletonMethod','Variable',
         'Symbol','UnspecifiedKind'
       )
       AND lower(display_name) = ?3
       AND (?4 = 'strictly_local' OR sensitivity IN ('public', 'shareable'))
       AND (?5 = '' OR instr(lower(symbol), ?5) > 0)
     LIMIT 16";

/// Single-query outgoing `scip_relationships` check from `src_file_path` to any visible
/// definition-kind `dst` matching `lower(dst.display_name) = ?3` and optional `owner_lower` (`?5`),
/// enforcing sensitivity on both `src` and `dst`.
pub(super) const SQL_FIND_SCIP_OUTGOING_REL_BY_LOWER_DN: &str = "SELECT dst.symbol, dst.display_name
     FROM scip_relationships r
     INNER JOIN scip_symbols src
       ON src.namespace = r.namespace
      AND src.file_path = r.src_file_path
      AND src.symbol = r.src_symbol
     INNER JOIN scip_symbols dst
       ON dst.namespace = r.namespace
      AND dst.file_path = r.dst_file_path
      AND dst.symbol = r.dst_symbol
     WHERE r.namespace = ?1
       AND r.src_file_path = ?2
       AND dst.kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','EnumMember','Property','Constant','Field','Module',
         'Namespace','Package','Object','StaticMethod','TraitMethod',
         'AbstractMethod','ExtensionMethod','SingletonMethod','Variable',
         'Symbol','UnspecifiedKind'
       )
       AND lower(dst.display_name) = ?3
       AND (?4 = 'strictly_local'
            OR (src.sensitivity IN ('public', 'shareable')
                AND dst.sensitivity IN ('public', 'shareable')))
       AND (?5 = '' OR instr(lower(dst.symbol), ?5) > 0)
     LIMIT 16";

const SQL_FIND_SCIP_DEF_BY_LOWER_DN_AND_OWNER: &str = "SELECT symbol, kind, display_name
     FROM scip_symbols
     WHERE namespace = ?1
       AND kind IN (
         'Function','Method','Struct','Class','Trait','Interface','Protocol',
         'TypeClass','Enum','Union','Type','TypeAlias','AssociatedType','Macro',
         'Constructor','EnumMember','Property','Constant','Field','Module',
         'Namespace','Package','Object','StaticMethod','TraitMethod',
         'AbstractMethod','ExtensionMethod','SingletonMethod','Variable',
         'Symbol','UnspecifiedKind'
       )
       AND lower(display_name) = ?2
       AND (?3 = 'strictly_local' OR sensitivity IN ('public', 'shareable'))
       AND instr(lower(symbol), ?4) > 0
     LIMIT 16";

const SCIP_DN_CACHE_LIMIT: usize = 64;

/// Strictly Type/Module/Namespace owner check using `idx_scip_sym_ns_kind_lower_dn` so local
/// variables or struct fields (`body`, `meta`, `path`, `value`) never masquerade as symbol owners.
pub(super) const SQL_HAS_SCIP_OWNER_DEF: &str = "SELECT 1
     FROM scip_symbols
     WHERE namespace = ?1
       AND kind IN (
         'Struct','Class','Trait','Interface','Protocol','TypeClass',
         'Enum','Union','Type','TypeAlias','Module','Namespace','Package','Object'
       )
       AND lower(display_name) = ?2
       AND (?3 = 'strictly_local' OR sensitivity IN ('public', 'shareable'))
     LIMIT 1";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ScipProbeAborted {
    Timeout,
    Busy,
    Unreadable(String),
}

impl ScipProbeAborted {
    pub(super) fn from_rusqlite(err: &rusqlite::Error) -> Option<Self> {
        if is_sqlite_interrupted(err) {
            Some(Self::Timeout)
        } else if is_sqlite_busy_or_locked(err) {
            Some(Self::Busy)
        } else {
            None
        }
    }

    pub(super) fn from_err(err: &rusqlite::Error) -> Self {
        Self::from_rusqlite(err).unwrap_or_else(|| Self::Unreadable(err.to_string()))
    }
}

pub(super) enum ScipMetaError {
    Aborted(ScipProbeAborted),
    Other(String),
}

pub(super) fn is_ascii_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn commit_shas_match(indexed_sha: &str, head_sha: &str) -> bool {
    let a = indexed_sha.trim();
    let b = head_sha.trim();
    if !is_ascii_hex(a) || !is_ascii_hex(b) {
        return false;
    }
    let shared = a.len().min(b.len());
    (a.len() == b.len() || shared >= 7)
        && a.as_bytes()[..shared].eq_ignore_ascii_case(&b.as_bytes()[..shared])
}

pub(super) fn query_scip_meta(
    conn: &Connection,
    namespace: &str,
) -> Result<Option<(String, String)>, ScipMetaError> {
    let parse_row =
        |r: &rusqlite::Row<'_>| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?));
    match conn
        .query_row(SQL_SCIP_META_BY_NS, params![namespace], parse_row)
        .optional()
    {
        Ok(m) => Ok(m),
        Err(e) => {
            if let Some(aborted) = ScipProbeAborted::from_rusqlite(&e) {
                return Err(ScipMetaError::Aborted(aborted));
            }
            if e.to_string().contains("no such column") {
                conn.query_row(SQL_SCIP_META_LEGACY, params![], parse_row)
                    .optional()
                    .map_err(|le| match ScipProbeAborted::from_rusqlite(&le) {
                        Some(aborted) => ScipMetaError::Aborted(aborted),
                        None => ScipMetaError::Other(format!("query legacy scip_meta failed: {le}")),
                    })
            } else if e.to_string().contains("no such table") {
                Ok(None)
            } else {
                Err(ScipMetaError::Other(format!("query scip_meta failed: {e}")))
            }
        }
    }
}

pub(super) struct ScipLookupCache<'a> {
    conn: &'a Connection,
    namespace: &'a str,
    egress: &'a str,
    rows_by_dn: HashMap<String, Vec<(String, String, String, String)>>,
    owner_def_cache: HashMap<String, bool>,
}

impl<'a> ScipLookupCache<'a> {
    pub(super) fn new(conn: &'a Connection, namespace: &'a str, egress: &'a str) -> Self {
        Self {
            conn,
            namespace,
            egress,
            rows_by_dn: HashMap::new(),
            owner_def_cache: HashMap::new(),
        }
    }

    pub(super) fn has_owner_def(&mut self, owner_lower: &str) -> Result<bool, ScipProbeAborted> {
        if let Some(&cached) = self.owner_def_cache.get(owner_lower) {
            return Ok(cached);
        }
        let mut stmt = self
            .conn
            .prepare_cached(SQL_HAS_SCIP_OWNER_DEF)
            .map_err(|e| ScipProbeAborted::from_err(&e))?;
        let found = stmt
            .query_row(params![self.namespace, owner_lower, self.egress], |_| {
                Ok(true)
            })
            .optional()
            .map_err(|e| ScipProbeAborted::from_err(&e))?
            .unwrap_or(false);
        self.owner_def_cache.insert(owner_lower.to_string(), found);
        Ok(found)
    }

    fn lookup_lower(
        &mut self,
        lower_dn: &str,
    ) -> Result<&[(String, String, String, String)], ScipProbeAborted> {
        if !self.rows_by_dn.contains_key(lower_dn) {
            let mut rows = Vec::new();
            let mut stmt = self
                .conn
                .prepare_cached(SQL_FIND_SCIP_DEF_BY_LOWER_DN)
                .map_err(|e| ScipProbeAborted::from_err(&e))?;
            let iter = stmt
                .query_map(params![self.namespace, lower_dn, self.egress], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })
                .map_err(|e| ScipProbeAborted::from_err(&e))?;
            for row_res in iter {
                let item = row_res.map_err(|e| ScipProbeAborted::from_err(&e))?;
                rows.push(item);
            }
            self.rows_by_dn.insert(lower_dn.to_string(), rows);
        }
        Ok(self
            .rows_by_dn
            .get(lower_dn)
            .map(Vec::as_slice)
            .unwrap_or(&[]))
    }

    pub(super) fn has_symbol(&mut self, lower_dn: &str) -> Result<bool, ScipProbeAborted> {
        Ok(!self.lookup_lower(lower_dn)?.is_empty())
    }

    fn descriptor_has_owner(sym: &str, owner_lower: &str) -> bool {
        let stripped = strip_scip_symbol_prefix(sym).to_ascii_lowercase();
        stripped
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|seg| seg == owner_lower)
    }

    pub(super) fn has_qualified_member(
        &mut self,
        owner_lower: &str,
        member_lower: &str,
    ) -> Result<bool, ScipProbeAborted> {
        let rows = self.lookup_lower(member_lower)?;
        if rows.is_empty() {
            return Ok(false);
        }
        if rows.iter().any(|(sym, _, dn, _)| {
            dn.eq_ignore_ascii_case(member_lower) && Self::descriptor_has_owner(sym, owner_lower)
        }) {
            return Ok(true);
        }
        if rows.len() >= SCIP_DN_CACHE_LIMIT {
            let mut stmt = self
                .conn
                .prepare_cached(SQL_FIND_SCIP_DEF_BY_LOWER_DN_AND_OWNER)
                .map_err(|e| ScipProbeAborted::from_err(&e))?;
            let iter = stmt
                .query_map(
                    params![self.namespace, member_lower, self.egress, owner_lower],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(2)?)),
                )
                .map_err(|e| ScipProbeAborted::from_err(&e))?;
            for row_res in iter {
                let (sym, dn) = row_res.map_err(|e| ScipProbeAborted::from_err(&e))?;
                if dn.eq_ignore_ascii_case(member_lower)
                    && Self::descriptor_has_owner(&sym, owner_lower)
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(super) fn has_file_anchored_symbol(
        &mut self,
        file_path: &str,
        owner_lower: Option<&str>,
        ident_lower: &str,
    ) -> Result<bool, ScipProbeAborted> {
        let rows_len = {
            let rows = self.lookup_lower(ident_lower)?;
            if rows.is_empty() {
                return Ok(false);
            }
            for (sym, _, dn, fp) in rows {
                if fp == file_path
                    && dn.eq_ignore_ascii_case(ident_lower)
                    && owner_lower.is_none_or(|o| Self::descriptor_has_owner(sym, o))
                {
                    return Ok(true);
                }
            }
            rows.len()
        };

        let owner_filter = owner_lower.unwrap_or("");
        let matches_sql = |sql: &str| -> Result<bool, ScipProbeAborted> {
            let mut stmt = self
                .conn
                .prepare_cached(sql)
                .map_err(|e| ScipProbeAborted::from_err(&e))?;
            let iter = stmt
                .query_map(
                    params![
                        self.namespace,
                        file_path,
                        ident_lower,
                        self.egress,
                        owner_filter
                    ],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .map_err(|e| ScipProbeAborted::from_err(&e))?;
            for row_res in iter {
                let (sym, dn) = row_res.map_err(|e| ScipProbeAborted::from_err(&e))?;
                if dn.eq_ignore_ascii_case(ident_lower)
                    && owner_lower.is_none_or(|o| Self::descriptor_has_owner(&sym, o))
                {
                    return Ok(true);
                }
            }
            Ok(false)
        };

        if rows_len >= SCIP_DN_CACHE_LIMIT && matches_sql(SQL_FIND_SCIP_DEF_IN_FILE_BY_LOWER_DN)? {
            return Ok(true);
        }
        matches_sql(SQL_FIND_SCIP_OUTGOING_REL_BY_LOWER_DN)
    }
}

/// Evaluate a single extracted [`SymbolProbe`] against `cache` and return its display string when
/// drifted (missing or disconnected from its anchored file). Propagates [`ScipProbeAborted`] on
/// SQLite timeout/busy so callers never emit false `ADR_DRIFTED_SYMBOLS`.
pub(super) fn probe_drifted_display(
    cache: &mut ScipLookupCache<'_>,
    probe: &SymbolProbe,
    tracked_file_stems_lower: &HashSet<String>,
) -> Result<Option<String>, ScipProbeAborted> {
    match probe {
        SymbolProbe::Qualified {
            display,
            owner_lower,
            member_lower,
            has_outer_path_prefix,
        } => {
            let owner_in_ws = if *has_outer_path_prefix {
                cache.has_owner_def(owner_lower)?
            } else {
                cache.has_owner_def(owner_lower)?
                    || (display.contains("::") && tracked_file_stems_lower.contains(owner_lower))
            };
            Ok((owner_in_ws && !cache.has_qualified_member(owner_lower, member_lower)?)
                .then(|| display.clone()))
        }
        SymbolProbe::FileAnchored {
            display,
            file_path,
            owner_lower,
            ident_lower,
        } => Ok((!cache.has_file_anchored_symbol(
            file_path,
            owner_lower.as_deref(),
            ident_lower,
        )?)
        .then(|| display.clone())),
        SymbolProbe::Direct {
            display,
            ident_lower,
        } => Ok((!cache.has_symbol(ident_lower)?).then(|| display.clone())),
    }
}
