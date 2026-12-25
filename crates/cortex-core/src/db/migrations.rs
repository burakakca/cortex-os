//! Schema migration runner for `cortex.sqlite` (`D2`, `D3`, `ADR-0005` §1 `C4`).
//!
//! Supports additive migrations `1..=3` and crash-safe Migration v4 (`CORTEX_SCHEMA_VERSION =
//! "3.4.0-FINAL"`, `PRAGMA user_version = 4`, `UNIQUE(namespace, uid)`, namespace-scoped
//! `node_revisions` / `pending_hitl_mutations`, `PRAGMA auto_vacuum = INCREMENTAL`, and verified
//! `0600` `O_NOFOLLOW` pre-v4 SQLite Online Backup + `restore_pre_v4_backup` rollback).

#![forbid(unsafe_code)]

use crate::schema::CORTEX_SCHEMA_USER_VERSION;
use rusqlite::backup::Backup;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

static BACKUP_NONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Bootstrap DDL for the additive migration tracking table.
pub const SCHEMA_MIGRATIONS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
);
"#;

/// Migration 1: Multi-reviewer / signed HITL approval ledger (`hitl_approvals`).
pub const MIGRATION_001_HITL_APPROVALS_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS hitl_approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mutation_id TEXT NOT NULL,
    reviewer_id TEXT NOT NULL,
    channel TEXT NOT NULL,
    signature TEXT,
    approved_at TEXT NOT NULL,
    UNIQUE(mutation_id, reviewer_id)
);
CREATE INDEX IF NOT EXISTS idx_hitl_approvals_mutation
    ON hitl_approvals(mutation_id);
"#;

/// Migration 2 (`#16`): Harden `nodes` HITL triggers (guard `PROVISIONAL -> HUMAN_VERIFIED/CONSTITUTIONAL`,
/// `namespace`/`node_type`/`rev_seq` mutations, `DEPRECATED <-> ARCHIVED` transitions, and raw verified `INSERT`).
pub const MIGRATION_002_HARDEN_NODES_HITL_TRIGGERS_DDL: &str = r#"
DROP TRIGGER IF EXISTS trg_nodes_guard_verified_insert;
DROP TRIGGER IF EXISTS trg_nodes_guard_verified_hitl;
DROP TRIGGER IF EXISTS trg_nodes_monotonic_valid_from;
DROP TRIGGER IF EXISTS trg_nodes_archive_revision;

CREATE TRIGGER IF NOT EXISTS trg_nodes_guard_verified_insert
BEFORE INSERT ON nodes
WHEN NEW.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
BEGIN
    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE NOT EXISTS (
        SELECT 1
        FROM hitl_approvals a
        WHERE a.mutation_id = 'INSERT:' || NEW.uid
          AND a.channel IN (
              'tty_pin_verified',
              'webauthn_verified',
              'maintainer_sshsig',
              'constitution_seed',
              'relay_quorum_verified'
          )
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_guard_verified_hitl
BEFORE UPDATE OF namespace, node_type, rev_seq, title, body, reversibility, sensitivity, stage_status, epistemic_status ON nodes
BEGIN
    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'HUMAN_VERIFIED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'PROMOTE_TEACH_RULE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'CONSTITUTIONAL'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'ARCHIVED')
      AND NEW.stage_status = 'DEPRECATED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEPRECATE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'DEPRECATED')
      AND NEW.stage_status = 'ARCHIVED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'ARCHIVE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            (OLD.epistemic_status = 'CONSTITUTIONAL' AND NEW.epistemic_status != 'CONSTITUTIONAL')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'PROVISIONAL')
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEMOTE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            OLD.namespace IS NOT NEW.namespace
         OR OLD.node_type IS NOT NEW.node_type
         OR OLD.title IS NOT NEW.title
         OR OLD.body IS NOT NEW.body
         OR OLD.reversibility IS NOT NEW.reversibility
         OR (OLD.rev_seq IS NOT NEW.rev_seq AND NOT (
                NEW.rev_seq = OLD.rev_seq + 1
            AND OLD.wal_seq IS NOT NEW.wal_seq
            AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
            AND EXISTS (
                SELECT 1
                FROM node_revisions r
                WHERE r.node_uid = OLD.uid
                  AND r.rev_seq = OLD.rev_seq
            )
         ))
         OR (OLD.stage_status IN ('DEPRECATED', 'ARCHIVED') AND NEW.stage_status = 'ACTIVE')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'CONSTITUTIONAL')
         OR (OLD.epistemic_status = 'CONSTITUTIONAL' AND OLD.sensitivity IS NOT NEW.sensitivity)
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND (
                (OLD.sensitivity = 'local_only' AND NEW.sensitivity != 'local_only')
             OR (OLD.sensitivity = 'shareable' AND NEW.sensitivity = 'public')
         ))
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_monotonic_valid_from
BEFORE UPDATE OF namespace, node_type, title, body, reversibility, epistemic_status, stage_status, sensitivity, model_id ON nodes
WHEN (
    OLD.namespace IS NOT NEW.namespace
    OR OLD.node_type IS NOT NEW.node_type
    OR OLD.title IS NOT NEW.title
    OR OLD.body IS NOT NEW.body
    OR OLD.reversibility IS NOT NEW.reversibility
    OR OLD.epistemic_status IS NOT NEW.epistemic_status
    OR OLD.stage_status IS NOT NEW.stage_status
    OR OLD.sensitivity IS NOT NEW.sensitivity
    OR OLD.model_id IS NOT NEW.model_id
)
AND NEW.valid_from <= OLD.valid_from
BEGIN
    SELECT RAISE(ABORT, 'NON_MONOTONIC_VALID_FROM');
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_archive_revision
AFTER UPDATE OF namespace, node_type, title, body, reversibility, epistemic_status, stage_status, sensitivity, model_id ON nodes
WHEN (
    OLD.namespace IS NOT NEW.namespace
    OR OLD.node_type IS NOT NEW.node_type
    OR OLD.title IS NOT NEW.title
    OR OLD.body IS NOT NEW.body
    OR OLD.reversibility IS NOT NEW.reversibility
    OR OLD.epistemic_status IS NOT NEW.epistemic_status
    OR OLD.stage_status IS NOT NEW.stage_status
    OR OLD.sensitivity IS NOT NEW.sensitivity
    OR OLD.model_id IS NOT NEW.model_id
)
BEGIN
    INSERT INTO node_revisions (
        node_uid, rev_seq, title, body, reversibility, epistemic_status, stage_status,
        sensitivity, model_id, valid_from, valid_until, wal_seq, change_reason, archived_at
    ) VALUES (
        OLD.uid, OLD.rev_seq, OLD.title, OLD.body, OLD.reversibility, OLD.epistemic_status, OLD.stage_status,
        OLD.sensitivity, OLD.model_id, OLD.valid_from, NEW.valid_from, OLD.wal_seq,
        COALESCE(NEW.change_reason, 'unspecified_mutation'), NEW.updated_at
    );

    UPDATE nodes
    SET rev_seq = OLD.rev_seq + 1,
        wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1),
        change_reason = NULL
    WHERE rowid_id = NEW.rowid_id;

    UPDATE cortex_meta
    SET next_wal_seq = next_wal_seq + 1
    WHERE id = 1;
END;
"#;

/// Migration 3 (`v3.6.0`): Close residual `trg_nodes_guard_verified_hitl` gaps by guarding `uid`,
/// `model_id`, `valid_from`, `valid_until`, `wal_seq`, `origin_trace_id`, `review_horizon_days`, and
/// every `HUMAN_VERIFIED`/`CONSTITUTIONAL` `sensitivity` transition (including narrowing) on verified nodes.
/// Only `trg_nodes_archive_revision` `rev_seq`/`wal_seq` bumps, the insert-time `wal_seq` assignment,
/// and `APPROVED` HITL-backed mutations pass.
pub const MIGRATION_003_GUARD_VERIFIED_HITL_RESIDUAL_COLUMNS_DDL: &str = r#"
DROP TRIGGER IF EXISTS trg_nodes_guard_verified_hitl;

CREATE TRIGGER IF NOT EXISTS trg_nodes_guard_verified_hitl
BEFORE UPDATE OF uid, namespace, node_type, rev_seq, wal_seq, title, body, reversibility, sensitivity, stage_status, epistemic_status, model_id, valid_from, valid_until, origin_trace_id, review_horizon_days ON nodes
BEGIN
    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'HUMAN_VERIFIED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'PROMOTE_TEACH_RULE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'CONSTITUTIONAL'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'ARCHIVED')
      AND NEW.stage_status = 'DEPRECATED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEPRECATE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'DEPRECATED')
      AND NEW.stage_status = 'ARCHIVED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'ARCHIVE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            (OLD.epistemic_status = 'CONSTITUTIONAL' AND NEW.epistemic_status != 'CONSTITUTIONAL')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'PROVISIONAL')
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEMOTE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            OLD.uid IS NOT NEW.uid
         OR OLD.namespace IS NOT NEW.namespace
         OR OLD.node_type IS NOT NEW.node_type
         OR OLD.title IS NOT NEW.title
         OR OLD.body IS NOT NEW.body
         OR OLD.reversibility IS NOT NEW.reversibility
         OR OLD.sensitivity IS NOT NEW.sensitivity
         OR OLD.model_id IS NOT NEW.model_id
         OR OLD.valid_until IS NOT NEW.valid_until
         OR OLD.origin_trace_id IS NOT NEW.origin_trace_id
         OR OLD.review_horizon_days IS NOT NEW.review_horizon_days
         OR (OLD.rev_seq IS NOT NEW.rev_seq AND NOT (
                NEW.rev_seq = OLD.rev_seq + 1
            AND OLD.wal_seq IS NOT NEW.wal_seq
            AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
            AND EXISTS (
                SELECT 1
                FROM node_revisions r
                WHERE r.node_uid = OLD.uid
                  AND r.rev_seq = OLD.rev_seq
            )
         ))
         OR (OLD.wal_seq IS NOT NEW.wal_seq AND NOT (
                (
                    NEW.rev_seq = OLD.rev_seq + 1
                AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
                AND EXISTS (
                    SELECT 1
                    FROM node_revisions r
                    WHERE r.node_uid = OLD.uid
                      AND r.rev_seq = OLD.rev_seq
                )
                )
             OR (
                    OLD.wal_seq = 0
                AND NEW.rev_seq = OLD.rev_seq
                AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
                AND NOT EXISTS (
                    SELECT 1
                    FROM node_revisions r
                    WHERE r.node_uid = OLD.uid
                )
                )
         ))
         OR (OLD.valid_from IS NOT NEW.valid_from AND NOT (
                OLD.namespace IS NOT NEW.namespace
             OR OLD.node_type IS NOT NEW.node_type
             OR OLD.title IS NOT NEW.title
             OR OLD.body IS NOT NEW.body
             OR OLD.reversibility IS NOT NEW.reversibility
             OR OLD.epistemic_status IS NOT NEW.epistemic_status
             OR OLD.stage_status IS NOT NEW.stage_status
         ))
         OR (OLD.stage_status IN ('DEPRECATED', 'ARCHIVED') AND NEW.stage_status = 'ACTIVE')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'CONSTITUTIONAL')
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );
END;
"#;

/// Migration 4 (`ADR-0005` §1, `C4`): Namespace-scoped `UNIQUE(namespace, uid)` triggers & indexes.
/// Applied together with the transactional `nodes_v4` / `node_revisions_v4` /
/// `pending_hitl_mutations_v4` / `edges_v4` table rebuild when upgrading from `user_version < 4`.
pub const MIGRATION_004_V4_TRIGGERS_AND_INDEXES_DDL: &str = r#"
DROP TRIGGER IF EXISTS trg_nodes_prevent_physical_delete;
DROP TRIGGER IF EXISTS trg_nodes_guard_verified_insert;
DROP TRIGGER IF EXISTS trg_nodes_guard_verified_hitl;
DROP TRIGGER IF EXISTS trg_nodes_monotonic_valid_from;
DROP TRIGGER IF EXISTS trg_nodes_assign_wal_seq_insert;
DROP TRIGGER IF EXISTS trg_nodes_archive_revision;
DROP TRIGGER IF EXISTS trg_nodes_fts_ai;
DROP TRIGGER IF EXISTS trg_nodes_fts_au;
DROP TRIGGER IF EXISTS trg_pending_hitl_mutations_check_target;
DROP TRIGGER IF EXISTS trg_pending_hitl_mutations_backfill_ns;
DROP TRIGGER IF EXISTS trg_edges_check_endpoints;
DROP TRIGGER IF EXISTS trg_edges_prevent_physical_delete;
DROP TRIGGER IF EXISTS trg_edges_monotonic_valid_from;
DROP TRIGGER IF EXISTS trg_edges_assign_wal_seq_insert;
DROP TRIGGER IF EXISTS trg_edges_archive_revision;

CREATE INDEX IF NOT EXISTS idx_nodes_ns_stage_sens
    ON nodes(namespace, stage_status, epistemic_status, sensitivity);
CREATE INDEX IF NOT EXISTS idx_nodes_uid
    ON nodes(uid);
CREATE INDEX IF NOT EXISTS idx_nodes_wal_seq
    ON nodes(wal_seq);

CREATE INDEX IF NOT EXISTS idx_hitl_lookup
    ON pending_hitl_mutations(target_uid, target_rev_seq, status);
CREATE INDEX IF NOT EXISTS idx_hitl_ns_lookup
    ON pending_hitl_mutations(target_namespace, target_uid, target_rev_seq, status);
CREATE INDEX IF NOT EXISTS idx_hitl_ns_status
    ON pending_hitl_mutations(target_namespace, status, target_uid);

CREATE INDEX IF NOT EXISTS idx_edges_ns_src ON edges(namespace, src_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_edges_ns_dst ON edges(namespace, dst_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_edges_wal_seq ON edges(wal_seq);

CREATE TRIGGER IF NOT EXISTS trg_pending_hitl_mutations_check_target
BEFORE INSERT ON pending_hitl_mutations
BEGIN
    SELECT RAISE(ABORT, 'FOREIGN KEY constraint failed')
    WHERE (NEW.target_namespace != ''
           AND NOT EXISTS (
               SELECT 1 FROM nodes n
               WHERE n.namespace = NEW.target_namespace
                 AND n.uid = NEW.target_uid
           ))
       OR (NEW.target_namespace = ''
           AND NOT EXISTS (
               SELECT 1 FROM nodes n
               WHERE n.uid = NEW.target_uid
           ));

    SELECT RAISE(ABORT, 'AMBIGUOUS_TARGET_UID_NAMESPACE_REQUIRED')
    WHERE NEW.target_namespace = ''
      AND (SELECT COUNT(*) FROM nodes n WHERE n.uid = NEW.target_uid) > 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_pending_hitl_mutations_backfill_ns
AFTER INSERT ON pending_hitl_mutations
WHEN NEW.target_namespace = ''
BEGIN
    UPDATE pending_hitl_mutations
    SET target_namespace = (SELECT n.namespace FROM nodes n WHERE n.uid = NEW.target_uid LIMIT 1)
    WHERE mutation_id = NEW.mutation_id
      AND target_namespace = ''
      AND (SELECT COUNT(*) FROM nodes n WHERE n.uid = NEW.target_uid) = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_prevent_physical_delete
BEFORE DELETE ON nodes
BEGIN
    SELECT RAISE(ABORT, 'PHYSICAL_DELETE_FORBIDDEN');
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_guard_verified_insert
BEFORE INSERT ON nodes
WHEN NEW.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
BEGIN
    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE NOT EXISTS (
        SELECT 1
        FROM hitl_approvals a
        WHERE (
              a.mutation_id = 'INSERT:' || NEW.namespace || ':' || NEW.uid
           OR (
                  a.mutation_id = 'INSERT:' || NEW.uid
              AND NOT EXISTS (
                  SELECT 1 FROM nodes existing WHERE existing.uid = NEW.uid
              )
           )
        )
          AND a.channel IN (
              'tty_pin_verified',
              'webauthn_verified',
              'maintainer_sshsig',
              'constitution_seed',
              'relay_quorum_verified'
          )
    );
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_guard_verified_hitl
BEFORE UPDATE OF uid, namespace, node_type, rev_seq, wal_seq, title, body, reversibility, sensitivity, stage_status, epistemic_status, model_id, valid_from, valid_until, origin_trace_id, review_horizon_days ON nodes
BEGIN
    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'HUMAN_VERIFIED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_namespace = OLD.namespace
            AND m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'PROMOTE_TEACH_RULE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status = 'PROVISIONAL'
      AND NEW.epistemic_status = 'CONSTITUTIONAL'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_namespace = OLD.namespace
            AND m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'ARCHIVED')
      AND NEW.stage_status = 'DEPRECATED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_namespace = OLD.namespace
            AND m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEPRECATE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND OLD.stage_status IN ('ACTIVE', 'DEPRECATED')
      AND NEW.stage_status = 'ARCHIVED'
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_namespace = OLD.namespace
            AND m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'ARCHIVE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            (OLD.epistemic_status = 'CONSTITUTIONAL' AND NEW.epistemic_status != 'CONSTITUTIONAL')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'PROVISIONAL')
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_namespace = OLD.namespace
            AND m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'DEMOTE'
      );

    SELECT RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')
    WHERE OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')
      AND (
            OLD.uid IS NOT NEW.uid
         OR OLD.namespace IS NOT NEW.namespace
         OR OLD.node_type IS NOT NEW.node_type
         OR OLD.title IS NOT NEW.title
         OR OLD.body IS NOT NEW.body
         OR OLD.reversibility IS NOT NEW.reversibility
         OR OLD.sensitivity IS NOT NEW.sensitivity
         OR OLD.model_id IS NOT NEW.model_id
         OR OLD.valid_until IS NOT NEW.valid_until
         OR OLD.origin_trace_id IS NOT NEW.origin_trace_id
         OR OLD.review_horizon_days IS NOT NEW.review_horizon_days
         OR (OLD.rev_seq IS NOT NEW.rev_seq AND NOT (
                NEW.rev_seq = OLD.rev_seq + 1
            AND OLD.wal_seq IS NOT NEW.wal_seq
            AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
            AND EXISTS (
                SELECT 1
                FROM node_revisions r
                WHERE r.namespace = OLD.namespace
                  AND r.node_uid = OLD.uid
                  AND r.rev_seq = OLD.rev_seq
            )
         ))
         OR (OLD.wal_seq IS NOT NEW.wal_seq AND NOT (
                (
                    NEW.rev_seq = OLD.rev_seq + 1
                AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
                AND EXISTS (
                    SELECT 1
                    FROM node_revisions r
                    WHERE r.namespace = OLD.namespace
                      AND r.node_uid = OLD.uid
                      AND r.rev_seq = OLD.rev_seq
                )
                )
             OR (
                    OLD.wal_seq = 0
                AND NEW.rev_seq = OLD.rev_seq
                AND NEW.wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
                AND NOT EXISTS (
                    SELECT 1
                    FROM node_revisions r
                    WHERE r.namespace = OLD.namespace
                      AND r.node_uid = OLD.uid
                )
                )
         ))
         OR (OLD.valid_from IS NOT NEW.valid_from AND NOT (
                OLD.namespace IS NOT NEW.namespace
             OR OLD.node_type IS NOT NEW.node_type
             OR OLD.title IS NOT NEW.title
             OR OLD.body IS NOT NEW.body
             OR OLD.reversibility IS NOT NEW.reversibility
             OR OLD.epistemic_status IS NOT NEW.epistemic_status
             OR OLD.stage_status IS NOT NEW.stage_status
         ))
         OR (OLD.stage_status IN ('DEPRECATED', 'ARCHIVED') AND NEW.stage_status = 'ACTIVE')
         OR (OLD.epistemic_status = 'HUMAN_VERIFIED' AND NEW.epistemic_status = 'CONSTITUTIONAL')
      )
      AND NOT EXISTS (
          SELECT 1
          FROM pending_hitl_mutations m
          WHERE m.target_namespace = OLD.namespace
            AND m.target_uid = OLD.uid
            AND m.target_rev_seq = OLD.rev_seq
            AND m.status = 'APPROVED'
            AND m.requested_action = 'MODIFY_CONSTITUTIONAL'
      );
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_monotonic_valid_from
BEFORE UPDATE OF namespace, node_type, title, body, reversibility, epistemic_status, stage_status, sensitivity, model_id ON nodes
WHEN (
    OLD.namespace IS NOT NEW.namespace
    OR OLD.node_type IS NOT NEW.node_type
    OR OLD.title IS NOT NEW.title
    OR OLD.body IS NOT NEW.body
    OR OLD.reversibility IS NOT NEW.reversibility
    OR OLD.epistemic_status IS NOT NEW.epistemic_status
    OR OLD.stage_status IS NOT NEW.stage_status
    OR OLD.sensitivity IS NOT NEW.sensitivity
    OR OLD.model_id IS NOT NEW.model_id
)
AND NEW.valid_from <= OLD.valid_from
BEGIN
    SELECT RAISE(ABORT, 'NON_MONOTONIC_VALID_FROM');
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_assign_wal_seq_insert
AFTER INSERT ON nodes
BEGIN
    UPDATE nodes
    SET wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
    WHERE rowid_id = NEW.rowid_id;

    UPDATE cortex_meta
    SET next_wal_seq = next_wal_seq + 1
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_archive_revision
AFTER UPDATE OF namespace, node_type, title, body, reversibility, epistemic_status, stage_status, sensitivity, model_id ON nodes
WHEN (
    OLD.namespace IS NOT NEW.namespace
    OR OLD.node_type IS NOT NEW.node_type
    OR OLD.title IS NOT NEW.title
    OR OLD.body IS NOT NEW.body
    OR OLD.reversibility IS NOT NEW.reversibility
    OR OLD.epistemic_status IS NOT NEW.epistemic_status
    OR OLD.stage_status IS NOT NEW.stage_status
    OR OLD.sensitivity IS NOT NEW.sensitivity
    OR OLD.model_id IS NOT NEW.model_id
)
BEGIN
    INSERT INTO node_revisions (
        namespace, node_uid, rev_seq, title, body, reversibility, epistemic_status, stage_status,
        sensitivity, model_id, valid_from, valid_until, wal_seq, change_reason, archived_at
    ) VALUES (
        OLD.namespace, OLD.uid, OLD.rev_seq, OLD.title, OLD.body, OLD.reversibility, OLD.epistemic_status, OLD.stage_status,
        OLD.sensitivity, OLD.model_id, OLD.valid_from, NEW.valid_from, OLD.wal_seq,
        COALESCE(NEW.change_reason, 'unspecified_mutation'), NEW.updated_at
    );

    UPDATE nodes
    SET rev_seq = OLD.rev_seq + 1,
        wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1),
        change_reason = NULL
    WHERE rowid_id = NEW.rowid_id;

    UPDATE cortex_meta
    SET next_wal_seq = next_wal_seq + 1
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_fts_ai
AFTER INSERT ON nodes
BEGIN
    INSERT INTO nodes_fts(rowid, uid, namespace, title, body)
    VALUES (NEW.rowid_id, NEW.uid, NEW.namespace, NEW.title, NEW.body);
END;

CREATE TRIGGER IF NOT EXISTS trg_nodes_fts_au
AFTER UPDATE OF namespace, title, body ON nodes
WHEN (
    OLD.namespace IS NOT NEW.namespace
    OR OLD.title IS NOT NEW.title
    OR OLD.body IS NOT NEW.body
)
BEGIN
    INSERT INTO nodes_fts(nodes_fts, rowid, uid, namespace, title, body)
    VALUES ('delete', OLD.rowid_id, OLD.uid, OLD.namespace, OLD.title, OLD.body);

    INSERT INTO nodes_fts(rowid, uid, namespace, title, body)
    VALUES (NEW.rowid_id, NEW.uid, NEW.namespace, NEW.title, NEW.body);
END;

CREATE TRIGGER IF NOT EXISTS trg_edges_check_endpoints
BEFORE INSERT ON edges
BEGIN
    SELECT RAISE(ABORT, 'FOREIGN KEY constraint failed')
    WHERE (NEW.namespace != '' AND (
           NOT EXISTS (SELECT 1 FROM nodes n WHERE n.namespace = NEW.namespace AND n.uid = NEW.src_uid)
        OR NOT EXISTS (SELECT 1 FROM nodes n WHERE n.namespace = NEW.namespace AND n.uid = NEW.dst_uid)))
       OR (NEW.namespace = '' AND (
           NOT EXISTS (SELECT 1 FROM nodes n WHERE n.uid = NEW.src_uid)
        OR NOT EXISTS (SELECT 1 FROM nodes n WHERE n.uid = NEW.dst_uid)
        OR NOT EXISTS (SELECT 1 FROM nodes s JOIN nodes d ON s.namespace = d.namespace WHERE s.uid = NEW.src_uid AND d.uid = NEW.dst_uid)));
    SELECT RAISE(ABORT, 'AMBIGUOUS_EDGE_UID_NAMESPACE_REQUIRED')
    WHERE NEW.namespace = ''
      AND ((SELECT COUNT(*) FROM nodes n WHERE n.uid = NEW.src_uid) > 1
        OR (SELECT COUNT(*) FROM nodes n WHERE n.uid = NEW.dst_uid) > 1);
END;
CREATE TRIGGER IF NOT EXISTS trg_edges_backfill_ns
AFTER INSERT ON edges
WHEN NEW.namespace = ''
BEGIN
    UPDATE edges SET namespace = (SELECT n.namespace FROM nodes n WHERE n.uid = NEW.src_uid LIMIT 1)
    WHERE edge_id = NEW.edge_id AND namespace = '' AND (SELECT COUNT(*) FROM nodes n WHERE n.uid = NEW.src_uid) = 1;
END;
CREATE TRIGGER IF NOT EXISTS trg_edges_prevent_physical_delete
BEFORE DELETE ON edges
BEGIN SELECT RAISE(ABORT, 'PHYSICAL_DELETE_FORBIDDEN'); END;
CREATE TRIGGER IF NOT EXISTS trg_edges_monotonic_valid_from
BEFORE UPDATE OF relation, weight, stage_status ON edges
WHEN (OLD.relation IS NOT NEW.relation OR OLD.weight IS NOT NEW.weight OR OLD.stage_status IS NOT NEW.stage_status) AND NEW.valid_from <= OLD.valid_from
BEGIN SELECT RAISE(ABORT, 'NON_MONOTONIC_VALID_FROM'); END;
CREATE TRIGGER IF NOT EXISTS trg_edges_assign_wal_seq_insert
AFTER INSERT ON edges
BEGIN
    UPDATE edges SET wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1) WHERE edge_id = NEW.edge_id;
    UPDATE cortex_meta SET next_wal_seq = next_wal_seq + 1 WHERE id = 1;
END;
CREATE TRIGGER IF NOT EXISTS trg_edges_archive_revision
AFTER UPDATE OF relation, weight, stage_status ON edges
WHEN (OLD.relation IS NOT NEW.relation OR OLD.weight IS NOT NEW.weight OR OLD.stage_status IS NOT NEW.stage_status)
BEGIN
    INSERT INTO edge_revisions (edge_id, rev_seq, relation, weight, stage_status, valid_from, valid_until, wal_seq, change_reason, archived_at)
    VALUES (OLD.edge_id, OLD.rev_seq, OLD.relation, OLD.weight, OLD.stage_status, OLD.valid_from, NEW.valid_from, OLD.wal_seq, COALESCE(NEW.change_reason, 'unspecified_edge_mutation'), NEW.updated_at);
    UPDATE edges SET rev_seq = OLD.rev_seq + 1, wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1), change_reason = NULL WHERE edge_id = NEW.edge_id;
    UPDATE cortex_meta SET next_wal_seq = next_wal_seq + 1 WHERE id = 1;
END;
"#;

struct MigrationSpec {
    version: i64,
    name: &'static str,
    ddl: &'static str,
}

const CORTEX_MIGRATIONS: &[MigrationSpec] = &[
    MigrationSpec {
        version: 1,
        name: "hitl_approvals",
        ddl: MIGRATION_001_HITL_APPROVALS_DDL,
    },
    MigrationSpec {
        version: 2,
        name: "harden_nodes_hitl_triggers",
        ddl: MIGRATION_002_HARDEN_NODES_HITL_TRIGGERS_DDL,
    },
    MigrationSpec {
        version: 3,
        name: "guard_verified_hitl_residual_columns",
        ddl: MIGRATION_003_GUARD_VERIFIED_HITL_RESIDUAL_COLUMNS_DDL,
    },
    MigrationSpec {
        version: 4,
        name: "namespace_scoped_nodes_v4",
        ddl: MIGRATION_004_V4_TRIGGERS_AND_INDEXES_DDL,
    },
    MigrationSpec {
        version: 5,
        name: "schema_v5_shadow_and_supersedes",
        ddl: crate::schema_v5::SHADOW_RULE_CANDIDATES_DDL,
    },
    MigrationSpec { version: 6, name: "schema_v6_adr_amendments_and_epistemic_meta", ddl: crate::schema_v6::SCHEMA_V6_DDL },
];

pub(crate) fn io_err_to_sqlite(err: io::Error) -> rusqlite::Error {
    rusqlite::Error::ToSqlConversionFailure(Box::new(err))
}

pub(crate) fn msg_err_to_sqlite(msg: impl Into<String>) -> rusqlite::Error {
    io_err_to_sqlite(io::Error::other(msg.into()))
}

fn main_database_file_path(conn: &Connection) -> Option<PathBuf> {
    let mut stmt = conn.prepare("PRAGMA database_list;").ok()?;
    let mut rows = stmt.query([]).ok()?;
    while let Ok(Some(row)) = rows.next() {
        let name: String = row.get(1).ok()?;
        if name == "main" {
            let file: String = row.get(2).ok()?;
            if !file.trim().is_empty() {
                return Some(PathBuf::from(file));
            }
        }
    }
    None
}

pub(crate) fn sqlite_table_exists(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    let mut stmt = conn.prepare_cached(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1)",
    )?;
    stmt.query_row(params![table], |r| r.get(0))
}

fn sqlite_table_sql(conn: &Connection, table: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
        params![table],
        |r| r.get::<_, Option<String>>(0),
    )
    .optional()
    .map(Option::flatten)
}

fn sqlite_table_columns(conn: &Connection, table: &str) -> rusqlite::Result<HashSet<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table});"))?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(1))?;
    let mut out = HashSet::new();
    for r in rows {
        out.insert(r?);
    }
    Ok(out)
}

pub(crate) fn sqlite_user_version(conn: &Connection) -> rusqlite::Result<i32> {
    conn.query_row("PRAGMA user_version;", [], |r| r.get(0))
}

pub(crate) fn verify_sqlite_integrity_check(conn: &Connection) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare("PRAGMA integrity_check;")?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if rows.len() == 1 && rows[0].eq_ignore_ascii_case("ok") {
        Ok(())
    } else {
        Err(msg_err_to_sqlite(format!(
            "PRAGMA integrity_check failed: {}",
            rows.join("; ")
        )))
    }
}

pub(crate) fn verify_sqlite_foreign_key_check(conn: &Connection) -> rusqlite::Result<()> {
    let mut stmt = conn.prepare("PRAGMA foreign_key_check;")?;
    let mut rows = stmt.query([])?;
    let mut violations = Vec::new();
    while let Some(row) = rows.next()? {
        let table: String = row.get(0)?;
        let rowid: Option<i64> = row.get(1)?;
        let parent: String = row.get(2)?;
        violations.push(format!("{table}(rowid={rowid:?}) -> {parent}"));
        if violations.len() >= 8 {
            break;
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(msg_err_to_sqlite(format!(
            "PRAGMA foreign_key_check failed: {}",
            violations.join(", ")
        )))
    }
}

fn ensure_private_backups_dir(backups_dir: &Path) -> io::Result<()> {
    crate::rule_packs::verify_no_symlink_chain(backups_dir)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    let euid = cortex_sys::uid::current_euid();
    match fs::symlink_metadata(backups_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(backups_dir)?;
            fs::set_permissions(backups_dir, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(e) => Err(e),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != euid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing symlink, non-directory, or foreign-owned backups dir `{}`",
                        backups_dir.display()
                    ),
                ));
            }
            fs::set_permissions(backups_dir, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
    }
}

fn compact_utc_timestamp() -> String {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    crate::grants::format_unix_to_rfc3339_utc(unix)
        .replace(['-', ':'], "")
}

/// Create a verified `0600` (`O_NOFOLLOW`) SQLite Online Backup snapshot under
/// `<db_dir>/backups/cortex-pre-v4-<utc-ts>.sqlite` before executing Migration v4 (`ADR-0005` §1).
pub fn backup_sqlite_pre_v4(source_conn: &Connection, db_path: &Path) -> rusqlite::Result<PathBuf> {
    let db_dir = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let backups_dir = db_dir.join("backups");
    ensure_private_backups_dir(&backups_dir).map_err(io_err_to_sqlite)?;

    let ts = compact_utc_timestamp();
    let euid = cortex_sys::uid::current_euid();
    let mut backup_path = backups_dir.join(format!("cortex-pre-v4-{ts}.sqlite"));
    for attempt in 0..64u64 {
        if attempt > 0 {
            let seq = BACKUP_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
            backup_path = backups_dir.join(format!("cortex-pre-v4-{ts}-{seq}.sqlite"));
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&backup_path)
        {
            Ok(_created) => break,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_err_to_sqlite(e)),
        }
    }

    let meta = fs::symlink_metadata(&backup_path).map_err(io_err_to_sqlite)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() || meta.uid() != euid {
        let _ = fs::remove_file(&backup_path);
        return Err(io_err_to_sqlite(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pre-v4 backup target failed O_NOFOLLOW regular-file EUID verification",
        )));
    }
    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))
        .map_err(io_err_to_sqlite)?;

    let mut dst_conn = Connection::open_with_flags(
        &backup_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    {
        let backup = Backup::new(source_conn, &mut dst_conn)?;
        backup.run_to_completion(100, Duration::from_millis(5), None)?;
    }
    verify_sqlite_integrity_check(&dst_conn)?;
    drop(dst_conn);

    fs::set_permissions(&backup_path, fs::Permissions::from_mode(0o600))
        .map_err(io_err_to_sqlite)?;
    Ok(backup_path)
}

/// Atomically restore `db_path` from a verified `0600` pre-v4 backup (`ADR-0005` §1 rollback).
/// Verifies `O_NOFOLLOW` + EUID + `PRAGMA integrity_check == ok` on `backup_path` before replacing
/// `db_path`, stages through a sibling `0600` temp file via `rusqlite::backup::Backup`, removes
/// stale `-wal`/`-shm` sidecars, and renames atomically into place.
pub fn restore_pre_v4_backup(db_path: &Path, backup_path: &Path) -> rusqlite::Result<()> {
    crate::rule_packs::verify_no_symlink_chain(backup_path)
        .map_err(|msg| io_err_to_sqlite(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;
    crate::rule_packs::verify_no_symlink_chain(db_path)
        .map_err(|msg| io_err_to_sqlite(io::Error::new(io::ErrorKind::PermissionDenied, msg)))?;

    let euid = cortex_sys::uid::current_euid();
    let bmeta = fs::symlink_metadata(backup_path).map_err(io_err_to_sqlite)?;
    if bmeta.file_type().is_symlink() || !bmeta.file_type().is_file() || bmeta.uid() != euid {
        return Err(io_err_to_sqlite(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "pre-v4 backup path must be a regular non-symlink file owned by current EUID",
        )));
    }
    if let Ok(dmeta) = fs::symlink_metadata(db_path)
        && (dmeta.file_type().is_symlink() || !dmeta.file_type().is_file())
    {
        return Err(io_err_to_sqlite(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "target cortex.sqlite path must not be a symlink or non-regular file",
        )));
    }

    let src_conn = Connection::open_with_flags(
        backup_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    verify_sqlite_integrity_check(&src_conn)?;

    let seq = BACKUP_NONCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.restore-v4.{}.{seq}.tmp",
        db_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("cortex.sqlite"),
        std::process::id(),
    );
    let tmp_path = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(io_err_to_sqlite)?;

    let stage_res = (|| -> rusqlite::Result<()> {
        let mut dst_conn = Connection::open_with_flags(
            &tmp_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        {
            let backup = Backup::new(&src_conn, &mut dst_conn)?;
            backup.run_to_completion(100, Duration::from_millis(5), None)?;
        }
        verify_sqlite_integrity_check(&dst_conn)?;
        Ok(())
    })();

    if let Err(err) = stage_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    drop(src_conn);

    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))
        .map_err(io_err_to_sqlite)?;

    // Clear stale WAL/SHM sidecars so SQLite never replays post-v4 frames onto the restored v3 DB.
    let mut wal_os = db_path.as_os_str().to_os_string();
    wal_os.push("-wal");
    let _ = fs::remove_file(PathBuf::from(wal_os));
    let mut shm_os = db_path.as_os_str().to_os_string();
    shm_os.push("-shm");
    let _ = fs::remove_file(PathBuf::from(shm_os));

    fs::rename(&tmp_path, db_path).map_err(io_err_to_sqlite)?;
    Ok(())
}

fn needs_v4_table_rebuild(conn: &Connection) -> rusqlite::Result<bool> {
    if !sqlite_table_exists(conn, "nodes")? {
        return Ok(false);
    }
    let nodes_sql = sqlite_table_sql(conn, "nodes")?.unwrap_or_default();
    let nodes_v4_ok = nodes_sql.contains("UNIQUE(namespace, uid)");

    let rev_cols = sqlite_table_columns(conn, "node_revisions")?;
    let rev_v4_ok = rev_cols.is_empty() || rev_cols.contains("namespace");

    let hitl_cols = sqlite_table_columns(conn, "pending_hitl_mutations")?;
    let hitl_sql = sqlite_table_sql(conn, "pending_hitl_mutations")?.unwrap_or_default();
    let hitl_v4_ok = hitl_cols.is_empty()
        || (hitl_cols.contains("target_namespace") && !hitl_sql.contains("REFERENCES nodes(uid)"));

    let edges_cols = sqlite_table_columns(conn, "edges")?;
    let edges_sql = sqlite_table_sql(conn, "edges")?.unwrap_or_default();
    let edges_v4_ok = edges_sql.is_empty()
        || (edges_cols.contains("namespace") && !edges_sql.contains("REFERENCES nodes(uid)"));

    Ok(!(nodes_v4_ok && rev_v4_ok && hitl_v4_ok && edges_v4_ok))
}

fn execute_v4_migration_steps_in_tx(conn: &Connection) -> rusqlite::Result<()> {
    let rebuild = needs_v4_table_rebuild(conn)?;
    if rebuild {
        // 1. Rebuild `nodes` -> `nodes_v4` with `UNIQUE(namespace, uid)`, preserving all `rowid_id`s.
        conn.execute_batch(
            "DROP TABLE IF EXISTS nodes_v4;
             CREATE TABLE nodes_v4 (
                 rowid_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 uid TEXT NOT NULL,
                 namespace TEXT NOT NULL,
                 node_type TEXT NOT NULL CHECK (node_type IN ('DECISION','RULE','AXIOM','CONVENTION','GOTCHA','ANTI_PATTERN')),
                 title TEXT NOT NULL,
                 body TEXT NOT NULL,
                 reversibility TEXT NOT NULL CHECK (reversibility IN ('one_way_door','two_way_door')),
                 epistemic_status TEXT NOT NULL CHECK (epistemic_status IN ('PROVISIONAL','HUMAN_VERIFIED','CONSTITUTIONAL')),
                 stage_status TEXT NOT NULL CHECK (stage_status IN ('ACTIVE','DEPRECATED','ARCHIVED')),
                 sensitivity TEXT NOT NULL DEFAULT 'local_only' CHECK (sensitivity IN ('public','shareable','local_only')),
                 model_id TEXT NOT NULL,
                 rev_seq INTEGER NOT NULL DEFAULT 1,
                 wal_seq INTEGER NOT NULL DEFAULT 0,
                 valid_from TEXT NOT NULL,
                 valid_until TEXT,
                 origin_trace_id TEXT,
                 review_horizon_days INTEGER NOT NULL DEFAULT 180,
                 change_reason TEXT,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 UNIQUE(namespace, uid)
             );
             INSERT INTO nodes_v4 (
                 rowid_id, uid, namespace, node_type, title, body, reversibility,
                 epistemic_status, stage_status, sensitivity, model_id, rev_seq,
                 wal_seq, valid_from, valid_until, origin_trace_id, review_horizon_days,
                 change_reason, created_at, updated_at
             )
             SELECT
                 rowid_id, uid, namespace, node_type, title, body, reversibility,
                 epistemic_status, stage_status, sensitivity, model_id, rev_seq,
                 wal_seq, valid_from, valid_until, origin_trace_id, review_horizon_days,
                 change_reason, created_at, updated_at
             FROM nodes;",
        )?;

        // 2. Rebuild `node_revisions` -> `node_revisions_v4` scoped by `(namespace, node_uid, rev_seq)`.
        if sqlite_table_exists(conn, "node_revisions")? {
            let rev_cols = sqlite_table_columns(conn, "node_revisions")?;
            let rev_ns_select = if rev_cols.contains("namespace") {
                "COALESCE(r.namespace, COALESCE((SELECT n.namespace FROM nodes n WHERE n.uid = r.node_uid LIMIT 1), ''))"
            } else {
                "COALESCE((SELECT n.namespace FROM nodes n WHERE n.uid = r.node_uid LIMIT 1), '')"
            };
            conn.execute_batch(&format!(
                "DROP TABLE IF EXISTS node_revisions_v4;
                 CREATE TABLE node_revisions_v4 (
                     namespace TEXT NOT NULL DEFAULT '',
                     node_uid TEXT NOT NULL,
                     rev_seq INTEGER NOT NULL,
                     title TEXT NOT NULL,
                     body TEXT NOT NULL,
                     reversibility TEXT NOT NULL CHECK (reversibility IN ('one_way_door','two_way_door')),
                     epistemic_status TEXT NOT NULL,
                     stage_status TEXT NOT NULL,
                     sensitivity TEXT NOT NULL CHECK (sensitivity IN ('public','shareable','local_only')),
                     model_id TEXT NOT NULL,
                     valid_from TEXT NOT NULL,
                     valid_until TEXT NOT NULL,
                     wal_seq INTEGER NOT NULL,
                     change_reason TEXT NOT NULL,
                     archived_at TEXT NOT NULL,
                     PRIMARY KEY (namespace, node_uid, rev_seq),
                     FOREIGN KEY (namespace, node_uid) REFERENCES nodes(namespace, uid),
                     CHECK (valid_until > valid_from)
                 );
                 INSERT INTO node_revisions_v4 (
                     namespace, node_uid, rev_seq, title, body, reversibility,
                     epistemic_status, stage_status, sensitivity, model_id,
                     valid_from, valid_until, wal_seq, change_reason, archived_at
                 )
                 SELECT
                     {rev_ns_select}, r.node_uid, r.rev_seq, r.title, r.body, r.reversibility,
                     r.epistemic_status, r.stage_status, r.sensitivity, r.model_id,
                     r.valid_from, r.valid_until, r.wal_seq, r.change_reason, r.archived_at
                 FROM node_revisions r;"
            ))?;
        }

        // 3. Rebuild `pending_hitl_mutations` -> `pending_hitl_mutations_v4` with `target_namespace`.
        if sqlite_table_exists(conn, "pending_hitl_mutations")? {
            let hitl_cols = sqlite_table_columns(conn, "pending_hitl_mutations")?;
            let hitl_ns_select = if hitl_cols.contains("target_namespace") {
                "CASE WHEN m.target_namespace != '' THEN m.target_namespace ELSE COALESCE((SELECT n.namespace FROM nodes n WHERE n.uid = m.target_uid LIMIT 1), '') END"
            } else {
                "COALESCE((SELECT n.namespace FROM nodes n WHERE n.uid = m.target_uid LIMIT 1), '')"
            };
            conn.execute_batch(&format!(
                "DROP TABLE IF EXISTS pending_hitl_mutations_v4;
                 CREATE TABLE pending_hitl_mutations_v4 (
                     mutation_id TEXT PRIMARY KEY,
                     target_namespace TEXT NOT NULL DEFAULT '',
                     target_uid TEXT NOT NULL,
                     target_rev_seq INTEGER NOT NULL,
                     requested_action TEXT NOT NULL CHECK (
                         requested_action IN ('DEPRECATE','ARCHIVE','DEMOTE','MODIFY_CONSTITUTIONAL','PROMOTE_TEACH_RULE')
                     ),
                     status TEXT NOT NULL CHECK (status IN ('PENDING','APPROVED','REJECTED','EXPIRED')),
                     actor TEXT NOT NULL,
                     reason TEXT NOT NULL,
                     created_at TEXT NOT NULL,
                     resolved_at TEXT
                 );
                 INSERT INTO pending_hitl_mutations_v4 (
                     mutation_id, target_namespace, target_uid, target_rev_seq, requested_action,
                     status, actor, reason, created_at, resolved_at
                 )
                 SELECT
                     m.mutation_id, {hitl_ns_select}, m.target_uid, m.target_rev_seq, m.requested_action,
                     m.status, m.actor, m.reason, m.created_at, m.resolved_at
                 FROM pending_hitl_mutations m;"
            ))?;
        }

        // 4. Rebuild `edges` -> `edges_v4` adding `namespace TEXT NOT NULL DEFAULT ''` and removing
        //    legacy `REFERENCES nodes(uid)` so `nodes` enforces `UNIQUE(namespace, uid)` cleanly.
        if sqlite_table_exists(conn, "edges")? {
            let edges_cols = sqlite_table_columns(conn, "edges")?;
            let edge_ns_select = if edges_cols.contains("namespace") {
                "CASE WHEN e.namespace != '' THEN e.namespace ELSE COALESCE((SELECT n.namespace FROM nodes n WHERE n.uid = e.src_uid LIMIT 1), '') END"
            } else {
                "COALESCE((SELECT n.namespace FROM nodes n WHERE n.uid = e.src_uid LIMIT 1), '')"
            };
            conn.execute_batch(&format!(
                "DROP TABLE IF EXISTS edges_v4;
                 CREATE TABLE edges_v4 (
                     edge_id TEXT PRIMARY KEY,
                     namespace TEXT NOT NULL DEFAULT '',
                     src_uid TEXT NOT NULL,
                     dst_uid TEXT NOT NULL,
                     relation TEXT NOT NULL CHECK (relation IN ('SUPERSEDES','DEPENDS_ON','CONFLICTS_WITH','DERIVES_FROM','GOVERNED_BY')),
                     weight REAL NOT NULL DEFAULT 1.0,
                     stage_status TEXT NOT NULL CHECK (stage_status IN ('ACTIVE','DEPRECATED')),
                     rev_seq INTEGER NOT NULL DEFAULT 1,
                     wal_seq INTEGER NOT NULL DEFAULT 0,
                     valid_from TEXT NOT NULL,
                     valid_until TEXT,
                     change_reason TEXT,
                     updated_at TEXT NOT NULL
                 );
                 INSERT INTO edges_v4 (
                     edge_id, namespace, src_uid, dst_uid, relation, weight, stage_status,
                     rev_seq, wal_seq, valid_from, valid_until, change_reason, updated_at
                 )
                 SELECT
                     e.edge_id, {edge_ns_select}, e.src_uid, e.dst_uid, e.relation, e.weight, e.stage_status,
                     e.rev_seq, e.wal_seq, e.valid_from, e.valid_until, e.change_reason, e.updated_at
                 FROM edges e;"
            ))?;
        }

        // 5. Drop old triggers and swap rebuilt tables into place.
        conn.execute_batch(
            "DROP TRIGGER IF EXISTS trg_nodes_prevent_physical_delete;
             DROP TRIGGER IF EXISTS trg_nodes_guard_verified_insert;
             DROP TRIGGER IF EXISTS trg_nodes_guard_verified_hitl;
             DROP TRIGGER IF EXISTS trg_nodes_monotonic_valid_from;
             DROP TRIGGER IF EXISTS trg_nodes_assign_wal_seq_insert;
             DROP TRIGGER IF EXISTS trg_nodes_archive_revision;
             DROP TRIGGER IF EXISTS trg_nodes_fts_ai;
             DROP TRIGGER IF EXISTS trg_nodes_fts_au;
             DROP TRIGGER IF EXISTS trg_pending_hitl_mutations_check_target;
             DROP TRIGGER IF EXISTS trg_pending_hitl_mutations_backfill_ns;
             DROP TRIGGER IF EXISTS trg_edges_check_endpoints;
             DROP TRIGGER IF EXISTS trg_edges_backfill_ns;
             DROP TRIGGER IF EXISTS trg_edges_prevent_physical_delete;
             DROP TRIGGER IF EXISTS trg_edges_monotonic_valid_from;
             DROP TRIGGER IF EXISTS trg_edges_assign_wal_seq_insert;
             DROP TRIGGER IF EXISTS trg_edges_archive_revision;",
        )?;

        if sqlite_table_exists(conn, "node_revisions_v4")? {
            conn.execute_batch(
                "DROP TABLE node_revisions;
                 ALTER TABLE node_revisions_v4 RENAME TO node_revisions;",
            )?;
        }
        if sqlite_table_exists(conn, "pending_hitl_mutations_v4")? {
            conn.execute_batch(
                "DROP TABLE pending_hitl_mutations;
                 ALTER TABLE pending_hitl_mutations_v4 RENAME TO pending_hitl_mutations;",
            )?;
        }
        if sqlite_table_exists(conn, "edges_v4")? {
            conn.execute_batch(
                "DROP TABLE edges;
                 ALTER TABLE edges_v4 RENAME TO edges;",
            )?;
        }
        conn.execute_batch(
            "DROP TABLE nodes;
             ALTER TABLE nodes_v4 RENAME TO nodes;",
        )?;
    }

    // 6. Recreate all v4 indexes and triggers scoped to `(namespace, uid)`.
    conn.execute_batch(MIGRATION_004_V4_TRIGGERS_AND_INDEXES_DDL)?;

    // 7. Rebuild FTS5 index so content_rowid stays 100% synced with `nodes.rowid_id`.
    if rebuild && sqlite_table_exists(conn, "nodes_fts")? {
        conn.execute_batch("INSERT INTO nodes_fts(nodes_fts) VALUES ('rebuild');")?;
    }

    // 8. Verify foreign-key integrity and database page integrity BEFORE committing.
    verify_sqlite_foreign_key_check(conn)?;
    verify_sqlite_integrity_check(conn)?;

    // 9. Advance `cortex_meta.schema_version` to `"3.4.0-FINAL"` and `PRAGMA user_version = 4`.
    if sqlite_table_exists(conn, "cortex_meta")? {
        conn.execute(
            "UPDATE cortex_meta SET schema_version = ?1 WHERE id = 1",
            params!["3.4.0-FINAL"],
        )?;
    }
    conn.execute_batch("PRAGMA user_version = 4;")?;
    Ok(())
}

struct ForeignKeysRestoreGuard<'a> {
    conn: &'a Connection,
    restore_on: bool,
}

impl Drop for ForeignKeysRestoreGuard<'_> {
    fn drop(&mut self) {
        if self.restore_on {
            let _ = self.conn.execute_batch("PRAGMA foreign_keys = ON;");
        }
    }
}

fn ensure_incremental_auto_vacuum_if_autocommit(conn: &Connection) -> rusqlite::Result<()> {
    if !conn.is_autocommit() {
        return Ok(());
    }
    let av_mode: i64 = conn.query_row("PRAGMA auto_vacuum;", [], |r| r.get(0))?;
    if av_mode != 2 {
        conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL; VACUUM;")?;
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigrationRecord {
    pub version: i64,
    pub name: String,
    pub applied_at: String,
}

/// Metadata describing an additive migration that has not yet been applied to `cortex.sqlite`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMigrationInfo {
    pub version: i64,
    pub name: String,
}

/// Strictly read-only inspection returning all additive `cortex.sqlite` migrations not yet present
/// in `schema_migrations`. Performs zero writes (safe for `cortex upgrade --dry-run`).
pub fn pending_migrations(conn: &Connection) -> rusqlite::Result<Vec<PendingMigrationInfo>> {
    let table_exists: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')",
        [],
        |r| r.get(0),
    )?;
    if !table_exists {
        return Ok(CORTEX_MIGRATIONS
            .iter()
            .map(|m| PendingMigrationInfo {
                version: m.version,
                name: m.name.to_string(),
            })
            .collect());
    }
    let mut pending = Vec::new();
    for mig in CORTEX_MIGRATIONS {
        let already: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
            params![mig.version],
            |r| r.get(0),
        )?;
        if !already {
            pending.push(PendingMigrationInfo {
                version: mig.version,
                name: mig.name.to_string(),
            });
        }
    }
    Ok(pending)
}

/// Apply all pending `cortex.sqlite` migrations atomically inside a single `BEGIN IMMEDIATE`
/// transaction with an explicit `busy_timeout` (`5000ms`), returning the list of migrations
/// applied during this invocation (empty when already up to date).
///
/// When Migration v4 is pending on a pre-existing file-backed database (`PRAGMA user_version < 4`),
/// creates a verified `0600` (`O_NOFOLLOW`) backup via `rusqlite::backup::Backup` under
/// `<db_dir>/backups/cortex-pre-v4-<utc-ts>.sqlite` before starting the migration transaction and
/// transitions `PRAGMA auto_vacuum = INCREMENTAL` post-commit (`ADR-0005` §1).
pub fn apply_pending_migrations(conn: &Connection) -> rusqlite::Result<Vec<PendingMigrationInfo>> {
    apply_pending_migrations_internal(conn, false)
}

pub(crate) fn apply_pending_migrations_internal(
    conn: &Connection,
    is_fresh_db: bool,
) -> rusqlite::Result<Vec<PendingMigrationInfo>> {
    conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
    let uv = sqlite_user_version(conn)?;
    if uv > CORTEX_SCHEMA_USER_VERSION {
        return Err(msg_err_to_sqlite(format!(
            "UNSUPPORTED_FUTURE_SCHEMA: cortex.sqlite PRAGMA user_version={uv} exceeds binary maximum {CORTEX_SCHEMA_USER_VERSION}; upgrade cortex before opening this database"
        )));
    }
    let pending_before = pending_migrations(conn)?;
    if !is_fresh_db && uv >= CORTEX_SCHEMA_USER_VERSION && pending_before.is_empty() {
        return Ok(Vec::new());
    }
    let needs_v4 = pending_before.iter().any(|m| m.version == 4) || uv < 4 || needs_v4_table_rebuild(conn)?;
    let needs_v5 = pending_before.iter().any(|m| m.version == 5) || uv < 5 || super::migration_v5::needs_v5_schema_upgrade(conn)?;
    let needs_v6 = pending_before.iter().any(|m| m.version == 6) || uv < 6 || super::migration_v6::needs_v6_schema_upgrade(conn)?;
    if pending_before.is_empty() && !needs_v4 && !needs_v5 && !needs_v6 { return Ok(Vec::new()); }

    let db_path_opt = main_database_file_path(conn);
    let mut pre_v4_backup: Option<PathBuf> = None;
    let mut pre_v5_backup: Option<PathBuf> = None;
    let mut pre_v6_backup: Option<PathBuf> = None;
    if !is_fresh_db && sqlite_table_exists(conn, "nodes")? && let Some(ref db_path) = db_path_opt {
        if needs_v4 && uv < 4 { pre_v4_backup = Some(backup_sqlite_pre_v4(conn, db_path)?); }
        else if needs_v5 && uv < 5 { pre_v5_backup = Some(super::migration_v5::backup_sqlite_pre_v5(conn, db_path)?); }
        else if needs_v6 && uv < 6 { pre_v6_backup = Some(super::migration_v6::backup_sqlite_pre_v6(conn, db_path)?); }
    }
    let restore_any = || {
        if let Some(db_path) = &db_path_opt {
            if let Some(b) = &pre_v6_backup { let _ = super::migration_v6::restore_pre_v6_backup(db_path, b); }
            else if let Some(b) = &pre_v5_backup { let _ = super::migration_v5::restore_pre_v5_backup(db_path, b); }
            else if let Some(b) = &pre_v4_backup { let _ = restore_pre_v4_backup(db_path, b); }
        }
    };

    if needs_v4 && needs_v4_table_rebuild(conn)? && !conn.is_autocommit()
        && conn.query_row("PRAGMA foreign_keys;", [], |r| r.get::<_, i64>(0))? != 0
    {
        return Err(msg_err_to_sqlite("MIGRATION_V4_REQUIRES_AUTOCOMMIT: PRAGMA foreign_keys = OFF must execute outside any active transaction before v3->v4 table rebuild"));
    }
    let fk_guard = if needs_v4 && conn.is_autocommit() {
        let prev_fk: i64 = conn.query_row("PRAGMA foreign_keys;", [], |r| r.get(0))?;
        conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
        Some(ForeignKeysRestoreGuard { conn, restore_on: prev_fk != 0 })
    } else { None };

    let use_savepoint = !conn.is_autocommit();
    conn.execute_batch(if use_savepoint { "SAVEPOINT cortex_apply_migs;" } else { "BEGIN IMMEDIATE;" })?;
    let tx_res = (|| -> rusqlite::Result<Vec<PendingMigrationInfo>> {
        conn.execute_batch(SCHEMA_MIGRATIONS_DDL)?;
        let mut applied = Vec::new();
        for mig in CORTEX_MIGRATIONS {
            let done: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = ?1)",
                params![mig.version], |r| r.get(0),
            )?;
            if done { continue; }
            match mig.version {
                4 => execute_v4_migration_steps_in_tx(conn)?,
                5 => super::migration_v5::execute_v5_migration_steps_in_tx(conn)?,
                6 => super::migration_v6::execute_v6_migration_steps_in_tx(conn)?,
                _ => conn.execute_batch(mig.ddl)?,
            }
            conn.execute(
                "INSERT OR IGNORE INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))",
                params![mig.version, mig.name],
            )?;
            applied.push(PendingMigrationInfo { version: mig.version, name: mig.name.to_string() });
        }
        if sqlite_user_version(conn)? < 4 || needs_v4_table_rebuild(conn)? { execute_v4_migration_steps_in_tx(conn)?; }
        if sqlite_user_version(conn)? < 5 || super::migration_v5::needs_v5_schema_upgrade(conn)? { super::migration_v5::execute_v5_migration_steps_in_tx(conn)?; }
        if sqlite_user_version(conn)? < 6 || super::migration_v6::needs_v6_schema_upgrade(conn)? { super::migration_v6::execute_v6_migration_steps_in_tx(conn)?; }
        Ok(applied)
    })();
    let committed = match tx_res {
        Ok(applied) => {
            conn.execute_batch(if use_savepoint { "RELEASE SAVEPOINT cortex_apply_migs;" } else { "COMMIT;" })?;
            Ok(applied)
        }
        Err(err) => {
            let _ = conn.execute_batch(if use_savepoint {
                "ROLLBACK TO SAVEPOINT cortex_apply_migs; RELEASE SAVEPOINT cortex_apply_migs;"
            } else { "ROLLBACK;" });
            Err(err)
        }
    };
    drop(fk_guard);
    let applied = match committed {
        Ok(a) => a,
        Err(err) => { if !use_savepoint { restore_any(); } return Err(err); }
    };
    if (needs_v4 || needs_v5 || needs_v6) && !use_savepoint {
        let post_res = (|| -> rusqlite::Result<()> {
            if needs_v4 { ensure_incremental_auto_vacuum_if_autocommit(conn)?; }
            verify_sqlite_foreign_key_check(conn)?;
            verify_sqlite_integrity_check(conn)
        })();
        if let Err(err) = post_res { restore_any(); return Err(err); }
    }
    Ok(applied)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitlApprovalRecord {
    pub id: i64,
    pub mutation_id: String,
    pub reviewer_id: String,
    pub channel: String,
    pub signature: Option<String>,
    pub approved_at: String,
}

/// Apply all pending `cortex.sqlite` migrations idempotently (`1..=4`).
/// Returns the count of newly applied migrations in this call (`0` when already up to date).
pub fn run_cortex_migrations(conn: &Connection) -> rusqlite::Result<usize> {
    Ok(apply_pending_migrations_internal(conn, false)?.len())
}

pub(crate) fn run_cortex_migrations_fresh(conn: &Connection) -> rusqlite::Result<usize> {
    Ok(apply_pending_migrations_internal(conn, true)?.len())
}

/// List all applied `schema_migrations` ordered by `version ASC`.
pub fn list_applied_migrations(conn: &Connection) -> rusqlite::Result<Vec<SchemaMigrationRecord>> {
    let mut stmt = conn.prepare(
        "SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok(SchemaMigrationRecord {
            version: r.get(0)?,
            name: r.get(1)?,
            applied_at: r.get(2)?,
        })
    })?;
    rows.collect()
}

/// Record a reviewer approval on `hitl_approvals` (`UNIQUE(mutation_id, reviewer_id)`).
/// Returns `Ok(true)` if newly inserted, `Ok(false)` if this reviewer already approved `mutation_id`.
pub fn record_hitl_approval(
    conn: &Connection,
    mutation_id: &str,
    reviewer_id: &str,
    channel: &str,
    signature: Option<&str>,
    approved_at: &str,
) -> rusqlite::Result<bool> {
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO hitl_approvals (
            mutation_id, reviewer_id, channel, signature, approved_at
        ) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![mutation_id, reviewer_id, channel, signature, approved_at],
    )?;
    Ok(inserted > 0)
}

/// List recorded reviewer approvals for `mutation_id` ordered by `id ASC`.
pub fn list_hitl_approvals_for_mutation(
    conn: &Connection,
    mutation_id: &str,
) -> rusqlite::Result<Vec<HitlApprovalRecord>> {
    let mut stmt = conn.prepare(
        "SELECT id, mutation_id, reviewer_id, channel, signature, approved_at
         FROM hitl_approvals
         WHERE mutation_id = ?1
         ORDER BY id ASC",
    )?;
    let rows = stmt.query_map(params![mutation_id], |r| {
        Ok(HitlApprovalRecord {
            id: r.get(0)?,
            mutation_id: r.get(1)?,
            reviewer_id: r.get(2)?,
            channel: r.get(3)?,
            signature: r.get(4)?,
            approved_at: r.get(5)?,
        })
    })?;
    rows.collect()
}

/// Count distinct reviewer approvals recorded for `mutation_id`.
pub fn count_hitl_approvals_for_mutation(
    conn: &Connection,
    mutation_id: &str,
) -> rusqlite::Result<usize> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM hitl_approvals WHERE mutation_id = ?1",
        params![mutation_id],
        |r| r.get(0),
    )?;
    Ok(n.max(0) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{SqlitePool, read_cortex_meta};
    use crate::schema::CORTEX_SCHEMA_VERSION;

    #[test]
    fn migrations_are_idempotent_and_preserve_frozen_schema_version() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("open cortex pool");
        let conn = pool.acquire().expect("acquire");

        let meta = read_cortex_meta(&conn).expect("meta");
        assert_eq!(meta.schema_version, CORTEX_SCHEMA_VERSION);
        assert_eq!(meta.schema_version, "3.6.0");
        assert_eq!(meta.model_id, crate::tensor::active_quant_profile_id());
        let uv: i32 = conn.query_row("PRAGMA user_version;", [], |r| r.get(0)).expect("uv");
        assert_eq!(uv, CORTEX_SCHEMA_USER_VERSION);
        assert_eq!(uv, 6);
        let av: i64 = conn.query_row("PRAGMA auto_vacuum;", [], |r| r.get(0)).expect("av");
        assert_eq!(av, 2, "fresh cortex.sqlite must enable PRAGMA auto_vacuum = INCREMENTAL");

        // Running migrations again is a no-op (`0` newly applied).
        assert_eq!(run_cortex_migrations(&conn).expect("re-run"), 0);

        let migs = list_applied_migrations(&conn).expect("list migrations");
        assert_eq!(migs.len(), 6);
        assert_eq!(migs[0].version, 1);
        assert_eq!(migs[0].name, "hitl_approvals");
        assert_eq!(migs[1].version, 2);
        assert_eq!(migs[1].name, "harden_nodes_hitl_triggers");
        assert_eq!(migs[2].version, 3);
        assert_eq!(migs[2].name, "guard_verified_hitl_residual_columns");
        assert_eq!(migs[3].version, 4);
        assert_eq!(migs[3].name, "namespace_scoped_nodes_v4");
        assert_eq!(migs[4].version, 5);
        assert_eq!(migs[4].name, "schema_v5_shadow_and_supersedes");
        assert_eq!(migs[5].version, 6);
        assert_eq!(migs[5].name, "schema_v6_adr_amendments_and_epistemic_meta");

        assert!(
            record_hitl_approval(
                &conn,
                "HITL-001",
                "alice",
                "tty_pin",
                Some("sig-a"),
                "2026-11-18T12:00:00Z",
            )
            .expect("first approval")
        );
        // Duplicate `(mutation_id, reviewer_id)` is ignored cleanly.
        assert!(
            !record_hitl_approval(
                &conn,
                "HITL-001",
                "alice",
                "tty_pin",
                Some("sig-a2"),
                "2026-11-18T12:01:00Z",
            )
            .expect("duplicate approval")
        );
        assert_eq!(
            count_hitl_approvals_for_mutation(&conn, "HITL-001").expect("count"),
            1
        );
    }

    fn seed_test_cortex_meta(conn: &Connection) {
        conn.execute(
            "INSERT OR IGNORE INTO cortex_meta (id, schema_version, model_id, next_wal_seq, snapshot_epoch)
             VALUES (1, '3.3.0-FINAL', ?1, 1, 0)",
            params![crate::tensor::active_quant_profile_id()],
        )
        .expect("seed cortex_meta");
    }

    #[test]
    fn migration_v2_upgrades_legacy_v1_triggers_and_enforces_insert_guard() {
        let conn = Connection::open_in_memory().expect("open mem");
        crate::db::apply_connection_init_hook(&conn).expect("pragmas");
        conn.execute_batch(crate::schema::CORTEX_SQLITE_DDL).expect("ddl");
        seed_test_cortex_meta(&conn);
        // Simulate legacy v1 database where v1 ran, v2..v4 have NOT run, and old triggers exist.
        conn.execute_batch(SCHEMA_MIGRATIONS_DDL).expect("mig table");
        conn.execute_batch(MIGRATION_001_HITL_APPROVALS_DDL).expect("mig 1");
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'hitl_approvals', '2026-11-01T00:00:00Z')",
            [],
        )
        .expect("mark v1");
        conn.execute_batch("DROP TRIGGER IF EXISTS trg_nodes_guard_verified_insert;")
            .expect("drop insert trigger");

        let newly_applied = run_cortex_migrations(&conn).expect("upgrade to v6");
        assert_eq!(newly_applied, 5);

        let err = conn
            .execute(
                "INSERT INTO nodes (
                    uid, namespace, node_type, title, body, reversibility,
                    epistemic_status, stage_status, sensitivity, model_id,
                    valid_from, created_at, updated_at
                ) VALUES (
                    'MIG-V2-BYPASS', 'ns', 'AXIOM', 'T', 'B', 'one_way_door',
                    'CONSTITUTIONAL', 'ACTIVE', 'public', 'm1',
                    '2026-11-18T00:00:00Z', '2026-11-18T00:00:00Z', '2026-11-18T00:00:00Z'
                )",
                [],
            )
            .unwrap_err()
            .to_string();
        assert!(err.contains("HITL_APPROVAL_REQUIRED"), "{err}");
    }

    fn seed_verified_node(conn: &Connection, uid: &str, epistemic: &str, sensitivity: &str) {
        record_hitl_approval(
            conn,
            &format!("INSERT:{uid}"),
            "seed",
            "constitution_seed",
            None,
            "2026-01-01T00:00:00Z",
        )
        .expect("seed insert approval");
        conn.execute(
            "INSERT INTO nodes (
                uid, namespace, node_type, title, body, reversibility,
                epistemic_status, stage_status, sensitivity, model_id,
                valid_from, created_at, updated_at
            ) VALUES (
                ?1, 'ns', 'RULE', 'T', 'B', 'one_way_door',
                ?2, 'ACTIVE', ?3, 'm1',
                '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z'
            )",
            params![uid, epistemic, sensitivity],
        )
        .expect("seed verified node");
    }

    fn approve(conn: &Connection, mutation_id: &str, uid: &str, action: &str) {
        let rev_seq: i64 = conn
            .query_row("SELECT rev_seq FROM nodes WHERE uid = ?1", params![uid], |r| r.get(0))
            .expect("rev_seq");
        conn.execute(
            "INSERT INTO pending_hitl_mutations (
                mutation_id, target_uid, target_rev_seq, requested_action, status, actor, reason, created_at
            ) VALUES (?1, ?2, ?3, ?4, 'APPROVED', 'tester', 'test', '2026-01-02T00:00:00Z')",
            params![mutation_id, uid, rev_seq, action],
        )
        .expect("approved mutation");
    }

    fn node_state(conn: &Connection, uid: &str) -> (String, i64, i64, String, String) {
        conn.query_row(
            "SELECT model_id, rev_seq, wal_seq, valid_from, sensitivity FROM nodes WHERE uid = ?1",
            params![uid],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .expect("node state")
    }

    const RESIDUAL_TAMPER_SQL: &[&str] = &[
        "UPDATE nodes SET model_id = 'tampered-model', valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'AX-C6'",
        "UPDATE nodes SET valid_from = '9999-12-31T00:00:00Z' WHERE uid = 'AX-C6'",
        "UPDATE nodes SET wal_seq = 0 WHERE uid = 'AX-C6'",
        "UPDATE nodes SET valid_until = '2026-03-01T00:00:00Z' WHERE uid = 'AX-C6'",
        "UPDATE nodes SET origin_trace_id = 'forged-trace' WHERE uid = 'AX-C6'",
        "UPDATE nodes SET review_horizon_days = 999999 WHERE uid = 'AX-C6'",
        "UPDATE nodes SET uid = 'HV-C6-HIJACKED' WHERE uid = 'HV-C6-FRESH'",
        "UPDATE nodes SET sensitivity = 'local_only', valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'HV-C6-PUB'",
        "UPDATE nodes SET sensitivity = 'local_only', valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'HV-C6-FRESH'",
    ];

    fn assert_residual_tamper_blocked(conn: &Connection) {
        seed_verified_node(conn, "AX-C6", "CONSTITUTIONAL", "public");
        seed_verified_node(conn, "HV-C6-PUB", "HUMAN_VERIFIED", "public");
        seed_verified_node(conn, "HV-C6-FRESH", "HUMAN_VERIFIED", "shareable");
        let before: Vec<_> = ["AX-C6", "HV-C6-PUB", "HV-C6-FRESH"]
            .iter()
            .map(|u| node_state(conn, u))
            .collect();

        for sql in RESIDUAL_TAMPER_SQL {
            let err = conn.execute(sql, []).unwrap_err().to_string();
            assert!(err.contains("HITL_APPROVAL_REQUIRED"), "{sql}: {err}");
        }

        let after: Vec<_> = ["AX-C6", "HV-C6-PUB", "HV-C6-FRESH"]
            .iter()
            .map(|u| node_state(conn, u))
            .collect();
        assert_eq!(before, after, "unapproved residual updates must not mutate nodes");
        let revisions: i64 = conn
            .query_row("SELECT COUNT(*) FROM node_revisions", [], |r| r.get(0))
            .expect("revision count");
        assert_eq!(revisions, 0);
    }

    #[test]
    fn migration_v5_trigger_matches_frozen_schema_ddl() {
        let idx = crate::schema_v5::MIGRATION_005_GUARD_VERIFIED_HITL_TRIGGER_DDL
            .find("CREATE TRIGGER IF NOT EXISTS trg_nodes_guard_verified_hitl")
            .expect("v5 guard trigger");
        let body = crate::schema_v5::MIGRATION_005_GUARD_VERIFIED_HITL_TRIGGER_DDL[idx..].trim();
        assert!(crate::schema::CORTEX_SQLITE_DDL.contains(body));
    }

    #[test]
    fn guard_verified_hitl_blocks_unapproved_residual_column_updates() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("open cortex pool");
        let conn = pool.acquire().expect("acquire");
        assert_residual_tamper_blocked(&conn);
    }

    #[test]
    fn migration_v3_upgrades_legacy_v2_trigger_and_blocks_residual_updates() {
        let conn = Connection::open_in_memory().expect("open mem");
        crate::db::apply_connection_init_hook(&conn).expect("pragmas");
        conn.execute_batch(crate::schema::CORTEX_SQLITE_DDL).expect("ddl");
        seed_test_cortex_meta(&conn);
        conn.execute_batch(SCHEMA_MIGRATIONS_DDL).expect("mig table");
        conn.execute_batch(MIGRATION_001_HITL_APPROVALS_DDL).expect("mig 1");
        // Simulate a v3.5.0 database: migration 2 applied with its legacy (gapped) trigger.
        conn.execute_batch(MIGRATION_002_HARDEN_NODES_HITL_TRIGGERS_DDL).expect("mig 2");
        conn.execute_batch(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES
                (1, 'hitl_approvals', '2026-11-01T00:00:00Z'),
                (2, 'harden_nodes_hitl_triggers', '2026-11-01T00:00:00Z');",
        )
        .expect("mark v1+v2");

        assert_eq!(run_cortex_migrations(&conn).expect("upgrade to v6"), 4);
        assert_residual_tamper_blocked(&conn);
    }

    #[test]
    fn guard_verified_hitl_allows_approved_and_internal_mutations() {
        let pool = SqlitePool::open_cortex_in_memory(1).expect("open cortex pool");
        let conn = pool.acquire().expect("acquire");
        seed_verified_node(&conn, "AX-OK", "CONSTITUTIONAL", "public");
        seed_verified_node(&conn, "HV-OK", "HUMAN_VERIFIED", "public");
        seed_verified_node(&conn, "HV-DEP", "HUMAN_VERIFIED", "shareable");
        // Insert-time `wal_seq` assignment succeeded for verified rows.
        assert!(node_state(&conn, "AX-OK").2 > 0);

        // Approved MODIFY_CONSTITUTIONAL: model_id + review horizon + valid_from, with archive bump.
        approve(&conn, "MOD-AX-OK", "AX-OK", "MODIFY_CONSTITUTIONAL");
        let (_, rev0, wal0, _, _) = node_state(&conn, "AX-OK");
        conn.execute(
            "UPDATE nodes SET model_id = 'm2', review_horizon_days = 365, valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'AX-OK'",
            [],
        )
        .expect("approved model_id update");
        let (model, rev1, wal1, valid_from, _) = node_state(&conn, "AX-OK");
        assert_eq!(model, "m2");
        assert_eq!(rev1, rev0 + 1);
        assert!(wal1 > wal0);
        assert_eq!(valid_from, "2026-02-01T00:00:00Z");

        // Approved MODIFY_CONSTITUTIONAL: HUMAN_VERIFIED sensitivity narrowing.
        approve(&conn, "MOD-HV-OK", "HV-OK", "MODIFY_CONSTITUTIONAL");
        conn.execute(
            "UPDATE nodes SET sensitivity = 'local_only', valid_from = '2026-02-01T00:00:00Z', updated_at = '2026-02-01T00:00:00Z' WHERE uid = 'HV-OK'",
            [],
        )
        .expect("approved sensitivity narrowing");
        assert_eq!(node_state(&conn, "HV-OK").4, "local_only");

        // Approved DEPRECATE: stage + valid_from change passes, archive revision bumps rev/wal.
        approve(&conn, "DEP-HV", "HV-DEP", "DEPRECATE");
        let (_, rev_d0, _, _, _) = node_state(&conn, "HV-DEP");
        crate::db::deprecate_node(&conn, "HV-DEP", "2026-03-01T00:00:00Z", "retired")
            .expect("approved deprecate");
        assert_eq!(node_state(&conn, "HV-DEP").1, rev_d0 + 1);
    }

    #[test]
    fn c4_v3_to_v4_migration_creates_0600_backup_enables_incremental_vacuum_isolates_namespaces_and_rolls_back() {
        let dir = std::env::temp_dir().join(format!("cx_mig_v4_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let db_path = dir.join("cortex.sqlite");

        // 1. Seed a genuine legacy v3 (`3.3.0-FINAL`, `user_version = 0`, `auto_vacuum = NONE`,
        //    global `uid TEXT NOT NULL UNIQUE`, legacy FKs `REFERENCES nodes(uid)`).
        {
            let conn = Connection::open(&db_path).expect("open legacy v3");
            crate::db::apply_connection_init_hook(&conn).expect("pragmas");
            conn.execute_batch(
                "CREATE TABLE cortex_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    schema_version TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    next_wal_seq INTEGER NOT NULL DEFAULT 1,
                    snapshot_epoch INTEGER NOT NULL DEFAULT 0
                );
                INSERT INTO cortex_meta (id, schema_version, model_id, next_wal_seq, snapshot_epoch)
                VALUES (1, '3.3.0-FINAL', 'legacy-model-v3', 10, 2);

                CREATE TABLE nodes (
                    rowid_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    uid TEXT NOT NULL UNIQUE,
                    namespace TEXT NOT NULL,
                    node_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    reversibility TEXT NOT NULL,
                    epistemic_status TEXT NOT NULL,
                    stage_status TEXT NOT NULL,
                    sensitivity TEXT NOT NULL DEFAULT 'local_only',
                    model_id TEXT NOT NULL,
                    rev_seq INTEGER NOT NULL DEFAULT 1,
                    wal_seq INTEGER NOT NULL DEFAULT 0,
                    valid_from TEXT NOT NULL,
                    valid_until TEXT,
                    origin_trace_id TEXT,
                    review_horizon_days INTEGER NOT NULL DEFAULT 180,
                    change_reason TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE pending_hitl_mutations (
                    mutation_id TEXT PRIMARY KEY,
                    target_uid TEXT NOT NULL REFERENCES nodes(uid),
                    target_rev_seq INTEGER NOT NULL,
                    requested_action TEXT NOT NULL,
                    status TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    resolved_at TEXT
                );
                CREATE TABLE hitl_approvals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    mutation_id TEXT NOT NULL,
                    reviewer_id TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    signature TEXT,
                    approved_at TEXT NOT NULL,
                    UNIQUE(mutation_id, reviewer_id)
                );
                CREATE TABLE node_revisions (
                    node_uid TEXT NOT NULL REFERENCES nodes(uid),
                    rev_seq INTEGER NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    reversibility TEXT NOT NULL,
                    epistemic_status TEXT NOT NULL,
                    stage_status TEXT NOT NULL,
                    sensitivity TEXT NOT NULL,
                    model_id TEXT NOT NULL,
                    valid_from TEXT NOT NULL,
                    valid_until TEXT NOT NULL,
                    wal_seq INTEGER NOT NULL,
                    change_reason TEXT NOT NULL,
                    archived_at TEXT NOT NULL,
                    PRIMARY KEY (node_uid, rev_seq),
                    CHECK (valid_until > valid_from)
                );
                CREATE VIRTUAL TABLE nodes_fts USING fts5(
                    uid UNINDEXED, namespace UNINDEXED, title, body,
                    content='nodes', content_rowid='rowid_id',
                    tokenize='unicode61 remove_diacritics 2'
                );
                CREATE TABLE edges (
                    edge_id TEXT PRIMARY KEY,
                    src_uid TEXT NOT NULL REFERENCES nodes(uid),
                    dst_uid TEXT NOT NULL REFERENCES nodes(uid),
                    relation TEXT NOT NULL,
                    weight REAL NOT NULL DEFAULT 1.0,
                    stage_status TEXT NOT NULL,
                    rev_seq INTEGER NOT NULL DEFAULT 1,
                    wal_seq INTEGER NOT NULL DEFAULT 0,
                    valid_from TEXT NOT NULL,
                    valid_until TEXT,
                    change_reason TEXT,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE edge_revisions (
                    edge_id TEXT NOT NULL REFERENCES edges(edge_id),
                    rev_seq INTEGER NOT NULL,
                    relation TEXT NOT NULL,
                    weight REAL NOT NULL,
                    stage_status TEXT NOT NULL,
                    valid_from TEXT NOT NULL,
                    valid_until TEXT NOT NULL,
                    wal_seq INTEGER NOT NULL,
                    change_reason TEXT NOT NULL,
                    archived_at TEXT NOT NULL,
                    PRIMARY KEY (edge_id, rev_seq)
                );
                CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    name TEXT NOT NULL,
                    applied_at TEXT NOT NULL
                );
                INSERT INTO schema_migrations VALUES
                    (1, 'hitl_approvals', '2026-01-01T00:00:00Z'),
                    (2, 'harden_nodes_hitl_triggers', '2026-01-01T00:00:00Z'),
                    (3, 'guard_verified_hitl_residual_columns', '2026-01-01T00:00:00Z');

                INSERT INTO nodes (
                    rowid_id, uid, namespace, node_type, title, body, reversibility,
                    epistemic_status, stage_status, sensitivity, model_id, rev_seq, wal_seq,
                    valid_from, created_at, updated_at
                ) VALUES
                    (42, 'AX-001', 'ws:repo-a', 'AXIOM', 'Repo A Axiom 1', 'Repo A strict invariant',
                     'one_way_door', 'CONSTITUTIONAL', 'ACTIVE', 'public', 'legacy-model-v3', 2, 5,
                     '2026-01-02T00:00:00Z', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z'),
                    (43, 'DEC-001', 'ws:repo-a', 'DECISION', 'Repo A Decision 1', 'Parameterized SQL required',
                     'one_way_door', 'HUMAN_VERIFIED', 'ACTIVE', 'shareable', 'legacy-model-v3', 1, 6,
                     '2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z');

                INSERT INTO node_revisions (
                    node_uid, rev_seq, title, body, reversibility, epistemic_status, stage_status,
                    sensitivity, model_id, valid_from, valid_until, wal_seq, change_reason, archived_at
                ) VALUES (
                    'AX-001', 1, 'Repo A Axiom 1 old', 'Old body', 'one_way_door', 'CONSTITUTIONAL',
                    'ACTIVE', 'public', 'legacy-model-v3', '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z',
                    1, 'initial_update', '2026-01-02T00:00:00Z'
                );
                INSERT INTO pending_hitl_mutations (
                    mutation_id, target_uid, target_rev_seq, requested_action, status, actor, reason, created_at
                ) VALUES (
                    'MUT-LEGACY-1', 'DEC-001', 1, 'DEPRECATE', 'PENDING', 'alice', 'review', '2026-01-03T00:00:00Z'
                );
                INSERT INTO edges (
                    edge_id, src_uid, dst_uid, relation, weight, stage_status, rev_seq, wal_seq,
                    valid_from, updated_at
                ) VALUES (
                    'EDGE-LEGACY-1', 'DEC-001', 'AX-001', 'GOVERNED_BY', 1.0, 'ACTIVE', 1, 7,
                    '2026-01-02T00:00:00Z', '2026-01-02T00:00:00Z'
                );",
            )
            .expect("seed legacy v3");
        }

        // 2. Opening via `SqlitePool::open_cortex` automatically creates verified `0600` pre-v4 backup
        //    and migrates atomically to v4 (`3.4.0-FINAL`, `user_version = 4`, `auto_vacuum = INCREMENTAL`).
        let pool = SqlitePool::open_cortex(&db_path, 2).expect("open & migrate to v4");
        let backups_dir = dir.join("backups");
        let backup_files: Vec<PathBuf> = fs::read_dir(&backups_dir)
            .expect("backups dir created")
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("cortex-pre-v4-") && n.ends_with(".sqlite"))
            })
            .collect();
        assert_eq!(backup_files.len(), 1, "expected exactly 1 pre-v4 backup file");
        let backup_path = &backup_files[0];
        let bmode = fs::symlink_metadata(backup_path)
            .expect("stat backup")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(bmode, 0o600, "pre-v4 backup must be mode 0600");

        {
            let conn = pool.acquire().expect("conn");
            let meta = read_cortex_meta(&conn).expect("meta");
            assert_eq!(meta.schema_version, "3.6.0");
            assert_eq!(meta.model_id, "legacy-model-v3", "existing model_id must be preserved");
            assert_eq!(sqlite_user_version(&conn).expect("uv"), 6);
            let av: i64 = conn.query_row("PRAGMA auto_vacuum;", [], |r| r.get(0)).expect("av");
            assert_eq!(av, 2, "migrated DB must enable PRAGMA auto_vacuum = INCREMENTAL");
            verify_sqlite_foreign_key_check(&conn).expect("fk check");
            verify_sqlite_integrity_check(&conn).expect("integrity check");

            // Preserved rowid_id=42, revisions, edges, and backfilled pending_hitl_mutations.target_namespace.
            let ax_a = crate::db::get_node_by_namespace_and_uid(&conn, "ws:repo-a", "AX-001")
                .expect("get ax a")
                .expect("ax a present");
            assert_eq!(ax_a.rowid_id, 42);
            assert_eq!(ax_a.rev_seq, 2);

            let rev_ns: String = conn
                .query_row(
                    "SELECT namespace FROM node_revisions WHERE node_uid = 'AX-001' AND rev_seq = 1",
                    [],
                    |r| r.get(0),
                )
                .expect("rev ns");
            assert_eq!(rev_ns, "ws:repo-a");

            let mut_ns: String = conn
                .query_row(
                    "SELECT target_namespace FROM pending_hitl_mutations WHERE mutation_id = 'MUT-LEGACY-1'",
                    [],
                    |r| r.get(0),
                )
                .expect("mut ns");
            assert_eq!(mut_ns, "ws:repo-a");

            // Workspace B can now insert its OWN `AX-001` cleanly without colliding with Workspace A!
            let ax_b = crate::db::insert_node_attested(
                &conn,
                &crate::schema::NewNode {
                    uid: "AX-001".to_string(),
                    namespace: "ws:repo-b".to_string(),
                    node_type: crate::schema::NodeType::Axiom,
                    title: "Repo B Axiom 1".to_string(),
                    body: "Repo B independent invariant".to_string(),
                    reversibility: crate::schema::Reversibility::OneWayDoor,
                    epistemic_status: crate::schema::EpistemicStatus::Constitutional,
                    stage_status: crate::schema::StageStatus::Active,
                    sensitivity: Some(crate::schema::Sensitivity::Public),
                    model_id: None,
                    valid_from: "2026-01-05T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-05T00:00:00Z".to_string(),
                },
                &crate::db::ApprovalAttestation::ConstitutionGenesis {
                    constitution_blake3: "bb".repeat(32),
                },
            )
            .expect("insert ws:repo-b AX-001");
            assert_eq!(ax_b.namespace, "ws:repo-b");
            assert_ne!(ax_b.rowid_id, 42);

            // Re-running migration on already-v4 DB is a strict no-op.
            assert_eq!(run_cortex_migrations(&conn).expect("idempotent"), 0);
        }
        drop(pool);

        // 3. Rollback helper restores the exact pre-v4 v3.3.0-FINAL database cleanly!
        restore_pre_v4_backup(&db_path, backup_path).expect("restore pre-v4 backup");
        {
            let restored = Connection::open(&db_path).expect("open restored");
            verify_sqlite_integrity_check(&restored).expect("restored integrity ok");
            let meta = read_cortex_meta(&restored).expect("restored meta");
            assert_eq!(meta.schema_version, "3.3.0-FINAL");
            assert_eq!(sqlite_user_version(&restored).expect("restored uv"), 0);
            let count: i64 = restored
                .query_row("SELECT COUNT(*) FROM nodes", [], |r| r.get(0))
                .expect("restored nodes count");
            assert_eq!(count, 2, "rollback must restore original pre-v4 row set");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
