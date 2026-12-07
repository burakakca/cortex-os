//! `active_paths` normalization, direct active-file SCIP definition lookup (`DF-Q5b`), and
//! exact-symbol lookup (`cortex_socratic_explain`) split from `db/code_search.rs`.

#![forbid(unsafe_code)]

use super::code_search::{
    CodeContextSymbolHit, SELECT_OUTGOING_RELS_SQL, collect_outgoing_rels,
    is_synthetic_rust_crate_placeholder, search_code_symbols,
};
use crate::retrieval::normalize_retrieval_egress;
use rusqlite::{Connection, params};
use std::collections::HashSet;

pub(crate) fn normalize_rel_path(path: &str) -> String {
    let mut s = path.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s.trim_start_matches('/').to_string()
}

pub(crate) fn active_path_boost_rank(hit_path: &str, active_paths: &[String]) -> u8 {
    let norm_hit = normalize_rel_path(hit_path);
    let hit_dir = norm_hit.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    let mut best = 2u8;
    for ap in active_paths {
        if ap.is_empty() {
            continue;
        }
        if norm_hit == *ap
            || norm_hit.ends_with(&format!("/{ap}"))
            || ap.ends_with(&format!("/{norm_hit}"))
        {
            return 0;
        }
        let ap_dir = ap.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        if !hit_dir.is_empty()
            && !ap_dir.is_empty()
            && (hit_dir == ap_dir
                || hit_dir.starts_with(&format!("{ap_dir}/"))
                || ap_dir.starts_with(&format!("{hit_dir}/")))
        {
            best = best.min(1);
        }
    }
    best
}

/// Directly query top-level definitions inside `norm_active` files (strictly enforcing namespace
/// and `local_only` egress isolation, excluding `Reference`/synthetic Rust `crate`/test symbols
/// unless test symbols are permitted) so `active_paths` surfaces live file definitions even when
/// FTS5 primary-code tokens matched symbols in other files (`DF-Q5b`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_symbols_for_active_paths(
    conn: &Connection,
    namespace: &str,
    effective_egress: &str,
    norm_active: &[String],
    allow_test_symbols: bool,
    rel_stmt: &mut rusqlite::Statement<'_>,
    seen: &mut HashSet<(String, String)>,
    hits: &mut Vec<CodeContextSymbolHit>,
    max_total: usize,
) -> rusqlite::Result<()> {
    if norm_active.is_empty() || max_total == 0 || hits.len() >= max_total {
        return Ok(());
    }
    let mut stmt = conn.prepare(
        "SELECT file_path, symbol, kind, display_name, doc_summary
         FROM scip_symbols
         WHERE namespace = ?1
           AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
           AND kind NOT IN ('Reference', 'Field', 'Parameter', 'Local', 'Variable')
           AND symbol NOT LIKE 'local %'
           AND symbol NOT LIKE '%/impl#[%]'
           AND NOT (lower(display_name) = 'crate'
             AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
           AND (file_path = ?3 OR file_path LIKE ?4)
         ORDER BY
           CASE kind
             WHEN 'Function' THEN 0
             WHEN 'Struct' THEN 1
             WHEN 'Trait' THEN 2
             WHEN 'Enum' THEN 3
             WHEN 'Method' THEN 4
             ELSE 5
           END ASC,
           rowid ASC
         LIMIT ?5",
    )?;

    let per_path_cap = max_total.clamp(1, 4) as i64;
    for ap in norm_active {
        if hits.len() >= max_total {
            break;
        }
        let suffix_like = format!("%/{ap}");
        let rows = stmt
            .query_map(
                params![namespace, effective_egress, ap, suffix_like, per_path_cap],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, Option<String>>(4)?,
                    ))
                },
            )?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for (file_path, symbol, kind, display_name, doc_summary) in rows {
            if hits.len() >= max_total {
                break;
            }
            if is_synthetic_rust_crate_placeholder(&symbol, &display_name)
                || crate::scip_prune::is_synthetic_rust_slice_impl_symbol(
                    &symbol,
                    &display_name,
                    &kind,
                )
            {
                continue;
            }
            if !allow_test_symbols && crate::scip_prune::is_test_scip_symbol(&file_path, &symbol) {
                continue;
            }
            if !seen.insert((file_path.clone(), symbol.clone())) {
                continue;
            }
            let rels =
                collect_outgoing_rels(rel_stmt, namespace, &file_path, &symbol, effective_egress)?;
            hits.push(CodeContextSymbolHit {
                file_path,
                symbol,
                kind,
                display_name,
                doc_summary,
                outgoing_relations: rels,
            });
        }
    }
    Ok(())
}

/// Look up an exact SCIP symbol (`symbol` or `display_name`) within `namespace` + `egress_mode`
/// if provided, supplemented up to `limit` by token search on `concept` (`cortex_socratic_explain`,
/// `AC-03.3`, `#11`).
pub fn lookup_scip_symbol_exact_or_query(
    conn: &Connection,
    namespace: &str,
    egress_mode: &str,
    scip_symbol_opt: Option<&str>,
    concept: &str,
    limit: usize,
) -> rusqlite::Result<Vec<CodeContextSymbolHit>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let effective_egress = normalize_retrieval_egress(egress_mode);
    let mut hits = Vec::new();
    let mut seen = HashSet::new();

    if let Some(exact_sym) = scip_symbol_opt.map(str::trim).filter(|s| !s.is_empty()) {
        let mut exact_stmt = conn.prepare(
            "SELECT file_path, symbol, kind, display_name, doc_summary
             FROM scip_symbols
             WHERE namespace = ?1
               AND (?2 = 'strictly_local' OR sensitivity != 'local_only')
               AND kind != 'Reference'
               AND symbol NOT LIKE '%/impl#[%]'
               AND NOT (lower(display_name) = 'crate'
                 AND (symbol LIKE 'rust-analyzer %' OR symbol LIKE 'scip-rust %'))
               AND (symbol = ?3 OR display_name = ?3)
             LIMIT ?4",
        )?;
        let mut rel_stmt = conn.prepare(SELECT_OUTGOING_RELS_SQL)?;
        let rows = exact_stmt.query_map(
            params![namespace, effective_egress, exact_sym, limit as i64],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                ))
            },
        )?;
        for row in rows {
            let (file_path, symbol, kind, display_name, doc_summary) = row?;
            if is_synthetic_rust_crate_placeholder(&symbol, &display_name)
                || crate::scip_prune::is_synthetic_rust_slice_impl_symbol(
                    &symbol,
                    &display_name,
                    &kind,
                )
            {
                continue;
            }
            if !seen.insert((file_path.clone(), symbol.clone())) {
                continue;
            }
            let rels =
                collect_outgoing_rels(&mut rel_stmt, namespace, &file_path, &symbol, effective_egress)?;
            hits.push(CodeContextSymbolHit {
                file_path,
                symbol,
                kind,
                display_name,
                doc_summary,
                outgoing_relations: rels,
            });
        }
    }

    if hits.len() < limit {
        let extra =
            search_code_symbols(conn, namespace, effective_egress, concept, limit - hits.len())?;
        for item in extra {
            if seen.insert((item.file_path.clone(), item.symbol.clone())) {
                hits.push(item);
                if hits.len() >= limit {
                    break;
                }
            }
        }
    }

    Ok(hits)
}
