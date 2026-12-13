//! Connection-local SQLite `TEMP TABLE` staging for atomic single-commit SCIP ingestion.
//!
//! Stages all validated `scip_symbols`, stub symbols, `scip_occurrences`, and `scip_relationships`
//! into connection-local `TEMP` tables outside any `main` write lock so `cortex_code.sqlite`
//! readers never block while Rust normalizes protobuf symbols, ranges, and enclosing edges.
//! The subsequent `BEGIN IMMEDIATE` transaction executes strictly fast bulk `DELETE` + `INSERT ... SELECT`
//! statements and cleans up `TEMP` tables deterministically on drop.

#![forbid(unsafe_code)]

use rusqlite::{Connection, Transaction, TransactionBehavior, params};
use std::collections::HashSet;

pub(crate) struct ScipTempStageGuard<'a> {
    conn: &'a Connection,
}

impl<'a> ScipTempStageGuard<'a> {
    pub(crate) fn create(conn: &'a Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "DROP TABLE IF EXISTS temp._scip_stage_syms;
             DROP TABLE IF EXISTS temp._scip_stage_stubs;
             DROP TABLE IF EXISTS temp._scip_stage_occs;
             DROP TABLE IF EXISTS temp._scip_stage_rels;
             CREATE TEMP TABLE _scip_stage_syms (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 file_path TEXT NOT NULL,
                 symbol TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 display_name TEXT NOT NULL,
                 doc_summary TEXT,
                 sensitivity TEXT NOT NULL
             );
             CREATE TEMP TABLE _scip_stage_stubs (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 file_path TEXT NOT NULL,
                 symbol TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 display_name TEXT NOT NULL,
                 sensitivity TEXT NOT NULL
             );
             CREATE TEMP TABLE _scip_stage_occs (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 file_path TEXT NOT NULL,
                 symbol TEXT NOT NULL,
                 start_line INTEGER NOT NULL,
                 start_col INTEGER NOT NULL,
                 end_line INTEGER NOT NULL,
                 end_col INTEGER NOT NULL,
                 role_flags INTEGER NOT NULL
             );
             CREATE TEMP TABLE _scip_stage_rels (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 src_file_path TEXT NOT NULL,
                 src_symbol TEXT NOT NULL,
                 dst_file_path TEXT NOT NULL,
                 dst_symbol TEXT NOT NULL,
                 rel_kind TEXT NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }
}

impl Drop for ScipTempStageGuard<'_> {
    fn drop(&mut self) {
        let _ = self.conn.execute_batch(
            "DROP TABLE IF EXISTS temp._scip_stage_syms;
             DROP TABLE IF EXISTS temp._scip_stage_stubs;
             DROP TABLE IF EXISTS temp._scip_stage_occs;
             DROP TABLE IF EXISTS temp._scip_stage_rels;",
        );
    }
}

pub(crate) struct ScipSwapCounts {
    pub(crate) symbols_upserted: usize,
    pub(crate) occurrences_upserted: usize,
    pub(crate) relationships_upserted: usize,
}

pub(crate) struct ScipSwapParams<'a> {
    pub(crate) namespace: &'a str,
    pub(crate) scip_version: &'a str,
    pub(crate) commit_sha: &'a str,
    pub(crate) indexed_at: &'a str,
    pub(crate) validated_doc_paths: &'a [String],
    pub(crate) prune_absent_files: bool,
    pub(crate) explicit_syms_count: usize,
    pub(crate) staged_occs_count: usize,
}

/// Execute the single atomic `BEGIN IMMEDIATE` swap from connection-local `TEMP` staging tables
/// into `main` (`scip_meta`, `scip_symbols`, `scip_occurrences`, `scip_relationships`).
pub(crate) fn commit_staged_scip_tables_immediate(
    conn: &Connection,
    swap: &ScipSwapParams<'_>,
) -> rusqlite::Result<ScipSwapCounts> {
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;

    tx.execute(
        "INSERT INTO scip_meta (namespace, scip_version, commit_sha, indexed_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(namespace) DO UPDATE SET
             scip_version = excluded.scip_version,
             commit_sha = excluded.commit_sha,
             indexed_at = excluded.indexed_at",
        params![swap.namespace, swap.scip_version, swap.commit_sha, swap.indexed_at],
    )?;

    let mut cleared_paths = HashSet::with_capacity(swap.validated_doc_paths.len());
    for rel_path in swap.validated_doc_paths {
        if cleared_paths.insert(rel_path.as_str()) {
            tx.execute(
                "DELETE FROM scip_symbols WHERE namespace = ?1 AND file_path = ?2",
                params![swap.namespace, rel_path],
            )?;
        }
    }
    if swap.prune_absent_files {
        crate::scip_prune::prune_absent_scip_files_in_tx(&tx, swap.namespace, &cleared_paths)?;
    }

    tx.execute(
        "INSERT INTO scip_symbols (
             namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity
         )
         SELECT ?1, file_path, symbol, kind, display_name, doc_summary, sensitivity
         FROM temp._scip_stage_syms
         ORDER BY seq ASC
         ON CONFLICT(namespace, file_path, symbol) DO UPDATE SET
             kind = excluded.kind,
             display_name = excluded.display_name,
             doc_summary = COALESCE(excluded.doc_summary, scip_symbols.doc_summary),
             sensitivity = excluded.sensitivity",
        params![swap.namespace],
    )?;

    let inserted_stubs = tx.execute(
        "INSERT OR IGNORE INTO scip_symbols (
             namespace, file_path, symbol, kind, display_name, doc_summary, sensitivity
         )
         SELECT ?1, file_path, symbol, kind, display_name, NULL, sensitivity
         FROM temp._scip_stage_stubs
         ORDER BY seq ASC",
        params![swap.namespace],
    )?;

    tx.execute(
        "INSERT INTO scip_occurrences (
             namespace, file_path, symbol, start_line, start_col, end_line, end_col, role_flags
         )
         SELECT ?1, file_path, symbol, start_line, start_col, end_line, end_col, role_flags
         FROM temp._scip_stage_occs
         ORDER BY seq ASC
         ON CONFLICT(namespace, file_path, symbol, start_line, start_col) DO UPDATE SET
             end_line = excluded.end_line,
             end_col = excluded.end_col,
             role_flags = excluded.role_flags",
        params![swap.namespace],
    )?;

    let relationships_upserted = tx.execute(
        "INSERT INTO scip_relationships (
             namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
         )
         SELECT ?1, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind
         FROM temp._scip_stage_rels
         ORDER BY seq ASC
         ON CONFLICT(namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind) DO NOTHING",
        params![swap.namespace],
    )?;

    tx.commit()?;
    Ok(ScipSwapCounts {
        symbols_upserted: swap.explicit_syms_count + inserted_stubs,
        occurrences_upserted: swap.staged_occs_count,
        relationships_upserted,
    })
}
