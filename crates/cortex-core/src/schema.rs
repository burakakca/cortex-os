//! Frozen SQLite schemas (`cortex.sqlite` & `cortex_code.sqlite`), PRAGMA hooks, and domain models.
//! Matches CORTEX-OS `v3.5.0-FINAL` (Migration v5, `ADR-0009`) with `(namespace, uid)` isolation.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub const CORTEX_SCHEMA_VERSION: &str = "3.5.0-FINAL";
pub const CORTEX_SCHEMA_USER_VERSION: i32 = 5;

/// Mandatory per-connection SQLite PRAGMA hook (§4.2).
/// Must run on EVERY connection acquired from the pool.
pub const CONNECTION_INIT_PRAGMAS: &str = "\
PRAGMA foreign_keys = ON;
PRAGMA recursive_triggers = OFF;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
";

/// Frozen `cortex.sqlite` v4 DDL (`ADR-0005` §1: `UNIQUE(namespace, uid)`, namespace-scoped
/// `node_revisions` and `pending_hitl_mutations`, dynamic `cortex_meta.model_id` seeding).
pub const CORTEX_SQLITE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS cortex_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version TEXT NOT NULL,
    model_id TEXT NOT NULL,
    next_wal_seq INTEGER NOT NULL DEFAULT 1,
    snapshot_epoch INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS nodes (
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

CREATE INDEX IF NOT EXISTS idx_nodes_ns_stage_sens
    ON nodes(namespace, stage_status, epistemic_status, sensitivity);
CREATE INDEX IF NOT EXISTS idx_nodes_uid
    ON nodes(uid);
CREATE INDEX IF NOT EXISTS idx_nodes_wal_seq
    ON nodes(wal_seq);

CREATE TABLE IF NOT EXISTS pending_hitl_mutations (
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
    resolved_at TEXT,
    supersedes_uid TEXT,
    related_candidates_json TEXT
);

CREATE INDEX IF NOT EXISTS idx_hitl_lookup
    ON pending_hitl_mutations(target_uid, target_rev_seq, status);
CREATE INDEX IF NOT EXISTS idx_hitl_ns_lookup
    ON pending_hitl_mutations(target_namespace, target_uid, target_rev_seq, status);
CREATE INDEX IF NOT EXISTS idx_hitl_ns_status
    ON pending_hitl_mutations(target_namespace, status, target_uid);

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

CREATE TABLE IF NOT EXISTS pending_compaction_ops (
    op_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_epoch INTEGER NOT NULL,
    op_kind TEXT NOT NULL CHECK (op_kind IN ('UPSERT_ACTIVE', 'TOMBSTONE_DEPRECATED')),
    rowid_id INTEGER NOT NULL,
    node_uid TEXT NOT NULL,
    wal_seq INTEGER NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_pending_compaction_epoch
    ON pending_compaction_ops(snapshot_epoch, op_seq);

CREATE TABLE IF NOT EXISTS node_access_counts (
    rowid_id INTEGER PRIMARY KEY,
    access_count INTEGER NOT NULL DEFAULT 0 CHECK (access_count >= 0),
    updated_at TEXT NOT NULL
);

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
      )
      AND NOT (
          OLD.epistemic_status = 'HUMAN_VERIFIED' AND OLD.stage_status = 'ACTIVE'
          AND EXISTS (
              SELECT 1 FROM pending_hitl_mutations m
              WHERE m.target_namespace = OLD.namespace AND m.supersedes_uid = OLD.uid
                AND m.target_uid != OLD.uid AND m.status = 'APPROVED'
                AND m.requested_action = 'PROMOTE_TEACH_RULE'
          )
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

CREATE TABLE IF NOT EXISTS node_revisions (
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

CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(
    uid UNINDEXED,
    namespace UNINDEXED,
    title,
    body,
    content='nodes',
    content_rowid='rowid_id',
    tokenize='unicode61 remove_diacritics 2'
);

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

CREATE TABLE IF NOT EXISTS edges (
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
CREATE INDEX IF NOT EXISTS idx_edges_ns_src ON edges(namespace, src_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_edges_ns_dst ON edges(namespace, dst_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_edges_wal_seq ON edges(wal_seq);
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
CREATE TABLE IF NOT EXISTS edge_revisions (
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
    PRIMARY KEY (edge_id, rev_seq),
    CHECK (valid_until > valid_from)
);
CREATE TRIGGER IF NOT EXISTS trg_edges_archive_revision
AFTER UPDATE OF relation, weight, stage_status ON edges
WHEN (OLD.relation IS NOT NEW.relation OR OLD.weight IS NOT NEW.weight OR OLD.stage_status IS NOT NEW.stage_status)
BEGIN
    INSERT INTO edge_revisions (edge_id, rev_seq, relation, weight, stage_status, valid_from, valid_until, wal_seq, change_reason, archived_at)
    VALUES (OLD.edge_id, OLD.rev_seq, OLD.relation, OLD.weight, OLD.stage_status, OLD.valid_from, NEW.valid_from, OLD.wal_seq, COALESCE(NEW.change_reason, 'unspecified_edge_mutation'), NEW.updated_at);
    UPDATE edges SET rev_seq = OLD.rev_seq + 1, wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1), change_reason = NULL WHERE edge_id = NEW.edge_id;
    UPDATE cortex_meta SET next_wal_seq = next_wal_seq + 1 WHERE id = 1;
END;

CREATE TABLE IF NOT EXISTS outbox_queue (
    outbox_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('NOVELTY_QUEUE','MUTATION_QUEUE','RULE_CANDIDATE')),
    payload_json TEXT NOT NULL,
    sensitivity TEXT NOT NULL CHECK (sensitivity IN ('public','shareable','local_only')),
    origin_trace_id TEXT,
    status TEXT NOT NULL CHECK (status IN ('PENDING','PROCESSING','COMPLETED','FAILED')),
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_outbox_poll ON outbox_queue(status, created_at);

CREATE TABLE IF NOT EXISTS transcript_watermarks (
    conversation_id TEXT NOT NULL,
    namespace TEXT NOT NULL,
    transcript_path TEXT NOT NULL,
    byte_offset INTEGER NOT NULL DEFAULT 0 CHECK (byte_offset >= 0),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (conversation_id, namespace)
);
"#;

/// Frozen `cortex_code.sqlite` DDL (§4.4) with namespace & egress sensitivity isolation (`#11`, `C4`, `H17`).
pub const CORTEX_CODE_SQLITE_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS scip_meta (
    namespace TEXT PRIMARY KEY NOT NULL,
    scip_version TEXT NOT NULL,
    commit_sha TEXT NOT NULL,
    indexed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scip_symbols (
    namespace TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL CHECK (
        length(file_path) > 0
        AND length(file_path) <= 1024
        AND substr(file_path, 1, 1) != '/'
        AND file_path != '..'
        AND file_path NOT LIKE '../%'
        AND file_path NOT LIKE '%/../%'
        AND file_path NOT LIKE '%/..'
        AND instr(file_path, char(92)) = 0
        AND instr(file_path, char(0)) = 0
    ),
    symbol TEXT NOT NULL CHECK (length(symbol) > 0 AND length(symbol) <= 2048),
    kind TEXT NOT NULL,
    display_name TEXT NOT NULL CHECK (length(display_name) <= 512),
    doc_summary TEXT,
    sensitivity TEXT NOT NULL DEFAULT 'local_only' CHECK (sensitivity IN ('public','shareable','local_only')),
    PRIMARY KEY (namespace, file_path, symbol)
);

CREATE INDEX IF NOT EXISTS idx_scip_sym_ns_sens
    ON scip_symbols(namespace, sensitivity, file_path);
CREATE INDEX IF NOT EXISTS idx_scip_sym_ns_kind_lower_dn
    ON scip_symbols(namespace, kind, lower(display_name));

CREATE TABLE IF NOT EXISTS scip_relationships (
    namespace TEXT NOT NULL DEFAULT '',
    src_file_path TEXT NOT NULL CHECK (
        length(src_file_path) > 0
        AND length(src_file_path) <= 1024
        AND substr(src_file_path, 1, 1) != '/'
        AND src_file_path != '..'
        AND src_file_path NOT LIKE '../%'
        AND src_file_path NOT LIKE '%/../%'
        AND src_file_path NOT LIKE '%/..'
        AND instr(src_file_path, char(92)) = 0
        AND instr(src_file_path, char(0)) = 0
    ),
    src_symbol TEXT NOT NULL CHECK (length(src_symbol) > 0 AND length(src_symbol) <= 2048),
    dst_file_path TEXT NOT NULL CHECK (
        dst_file_path = '<external>'
        OR (
            length(dst_file_path) > 0
            AND length(dst_file_path) <= 1024
            AND substr(dst_file_path, 1, 1) != '/'
            AND dst_file_path != '..'
            AND dst_file_path NOT LIKE '../%'
            AND dst_file_path NOT LIKE '%/../%'
            AND dst_file_path NOT LIKE '%/..'
            AND instr(dst_file_path, char(92)) = 0
            AND instr(dst_file_path, char(0)) = 0
        )
    ),
    dst_symbol TEXT NOT NULL CHECK (length(dst_symbol) > 0 AND length(dst_symbol) <= 2048),
    rel_kind TEXT NOT NULL CHECK (rel_kind IN ('CALLS','IMPLEMENTS','REFERENCES','TYPE_DEF','TYPE_REF','EXPORTS')),
    PRIMARY KEY (namespace, src_file_path, src_symbol, dst_file_path, dst_symbol, rel_kind),
    FOREIGN KEY (namespace, src_file_path, src_symbol)
        REFERENCES scip_symbols(namespace, file_path, symbol)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scip_rel_src
    ON scip_relationships(namespace, src_file_path, src_symbol);
CREATE INDEX IF NOT EXISTS idx_scip_rel_dst
    ON scip_relationships(namespace, dst_file_path, dst_symbol);

CREATE TABLE IF NOT EXISTS scip_occurrences (
    namespace TEXT NOT NULL DEFAULT '',
    file_path TEXT NOT NULL CHECK (
        length(file_path) > 0
        AND length(file_path) <= 1024
        AND substr(file_path, 1, 1) != '/'
        AND file_path != '..'
        AND file_path NOT LIKE '../%'
        AND file_path NOT LIKE '%/../%'
        AND file_path NOT LIKE '%/..'
        AND instr(file_path, char(92)) = 0
        AND instr(file_path, char(0)) = 0
    ),
    symbol TEXT NOT NULL,
    start_line INTEGER NOT NULL CHECK (start_line >= 0),
    start_col INTEGER NOT NULL CHECK (start_col >= 0),
    end_line INTEGER NOT NULL CHECK (end_line >= start_line),
    end_col INTEGER NOT NULL CHECK (end_col >= 0),
    role_flags INTEGER NOT NULL,
    PRIMARY KEY (namespace, file_path, symbol, start_line, start_col),
    FOREIGN KEY (namespace, file_path, symbol)
        REFERENCES scip_symbols(namespace, file_path, symbol)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_scip_occ_sym
    ON scip_occurrences(namespace, symbol, file_path);
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NodeType {
    Decision,
    Rule,
    Axiom,
    Convention,
    Gotcha,
    AntiPattern,
}

impl NodeType {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Decision => "DECISION",
            Self::Rule => "RULE",
            Self::Axiom => "AXIOM",
            Self::Convention => "CONVENTION",
            Self::Gotcha => "GOTCHA",
            Self::AntiPattern => "ANTI_PATTERN",
        }
    }
}

impl fmt::Display for NodeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for NodeType {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "DECISION" => Ok(Self::Decision),
            "RULE" => Ok(Self::Rule),
            "AXIOM" => Ok(Self::Axiom),
            "CONVENTION" => Ok(Self::Convention),
            "GOTCHA" => Ok(Self::Gotcha),
            "ANTI_PATTERN" => Ok(Self::AntiPattern),
            other => Err(format!("invalid node_type: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    OneWayDoor,
    TwoWayDoor,
}

impl Reversibility {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::OneWayDoor => "one_way_door",
            Self::TwoWayDoor => "two_way_door",
        }
    }
}

impl fmt::Display for Reversibility {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Reversibility {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "one_way_door" => Ok(Self::OneWayDoor),
            "two_way_door" => Ok(Self::TwoWayDoor),
            other => Err(format!("invalid reversibility: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EpistemicStatus {
    Provisional,
    HumanVerified,
    Constitutional,
}

impl EpistemicStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Provisional => "PROVISIONAL",
            Self::HumanVerified => "HUMAN_VERIFIED",
            Self::Constitutional => "CONSTITUTIONAL",
        }
    }

    pub const fn is_recall_eligible(&self) -> bool {
        matches!(self, Self::HumanVerified | Self::Constitutional)
    }
}

impl fmt::Display for EpistemicStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EpistemicStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "PROVISIONAL" => Ok(Self::Provisional),
            "HUMAN_VERIFIED" => Ok(Self::HumanVerified),
            "CONSTITUTIONAL" => Ok(Self::Constitutional),
            other => Err(format!("invalid epistemic_status: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StageStatus {
    Active,
    Deprecated,
    Archived,
}

impl StageStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Deprecated => "DEPRECATED",
            Self::Archived => "ARCHIVED",
        }
    }
}

impl fmt::Display for StageStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for StageStatus {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ACTIVE" => Ok(Self::Active),
            "DEPRECATED" => Ok(Self::Deprecated),
            "ARCHIVED" => Ok(Self::Archived),
            other => Err(format!("invalid stage_status: {other}")),
        }
    }
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Sensitivity {
    Public = 0,
    Shareable = 1,
    #[default]
    LocalOnly = 2,
}

impl Sensitivity {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Shareable => "shareable",
            Self::LocalOnly => "local_only",
        }
    }

    /// Sensitivity inheritance rule (§4.3): `public < shareable < local_only`.
    pub fn inherit_max(self, other: Self) -> Self {
        if self >= other {
            self
        } else {
            other
        }
    }

    /// Returns true if allowed under the resolved client egress mode.
    /// Fail-closed: ONLY verified `"strictly_local"` may observe `local_only`.
    pub fn is_allowed_for_egress(&self, egress_mode: &str) -> bool {
        if egress_mode == "strictly_local" {
            true
        } else {
            !matches!(self, Self::LocalOnly)
        }
    }
}

impl fmt::Display for Sensitivity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Sensitivity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "public" => Ok(Self::Public),
            "shareable" => Ok(Self::Shareable),
            "local_only" => Ok(Self::LocalOnly),
            other => Err(format!("invalid sensitivity: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EdgeRelation {
    Supersedes,
    DependsOn,
    ConflictsWith,
    DerivesFrom,
    GovernedBy,
}

impl EdgeRelation {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Supersedes => "SUPERSEDES",
            Self::DependsOn => "DEPENDS_ON",
            Self::ConflictsWith => "CONFLICTS_WITH",
            Self::DerivesFrom => "DERIVES_FROM",
            Self::GovernedBy => "GOVERNED_BY",
        }
    }
}

impl fmt::Display for EdgeRelation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EdgeRelation {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "SUPERSEDES" => Ok(Self::Supersedes),
            "DEPENDS_ON" => Ok(Self::DependsOn),
            "CONFLICTS_WITH" => Ok(Self::ConflictsWith),
            "DERIVES_FROM" => Ok(Self::DerivesFrom),
            "GOVERNED_BY" => Ok(Self::GovernedBy),
            other => Err(format!("invalid edge relation: {other}")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HitlAction {
    Deprecate,
    Archive,
    Demote,
    ModifyConstitutional,
    PromoteTeachRule,
}

impl HitlAction {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Deprecate => "DEPRECATE",
            Self::Archive => "ARCHIVE",
            Self::Demote => "DEMOTE",
            Self::ModifyConstitutional => "MODIFY_CONSTITUTIONAL",
            Self::PromoteTeachRule => "PROMOTE_TEACH_RULE",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub rowid_id: i64,
    pub uid: String,
    pub namespace: String,
    pub node_type: NodeType,
    pub title: String,
    pub body: String,
    pub reversibility: Reversibility,
    pub epistemic_status: EpistemicStatus,
    pub stage_status: StageStatus,
    pub sensitivity: Sensitivity,
    pub model_id: String,
    pub rev_seq: i64,
    pub wal_seq: i64,
    pub valid_from: String,
    pub valid_until: Option<String>,
    pub origin_trace_id: Option<String>,
    pub review_horizon_days: i64,
    pub change_reason: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewNode {
    pub uid: String,
    pub namespace: String,
    pub node_type: NodeType,
    pub title: String,
    pub body: String,
    pub reversibility: Reversibility,
    pub epistemic_status: EpistemicStatus,
    pub stage_status: StageStatus,
    /// When `None`, SQLite `DEFAULT 'local_only'` is exercised directly.
    pub sensitivity: Option<Sensitivity>,
    pub model_id: Option<String>,
    pub valid_from: String,
    pub origin_trace_id: Option<String>,
    pub review_horizon_days: Option<i64>,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EdgeRecord {
    pub edge_id: String,
    #[serde(default)]
    pub namespace: String,
    pub src_uid: String,
    pub dst_uid: String,
    pub relation: EdgeRelation,
    pub weight: f64,
    pub stage_status: StageStatus,
    pub rev_seq: i64,
    pub wal_seq: i64,
    pub valid_from: String,
    pub valid_until: Option<String>,
    pub change_reason: Option<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewEdge {
    pub edge_id: String,
    pub src_uid: String,
    pub dst_uid: String,
    pub relation: EdgeRelation,
    pub weight: f64,
    pub stage_status: StageStatus,
    pub valid_from: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipSymbol {
    pub file_path: String,
    pub symbol: String,
    pub kind: String,
    pub display_name: String,
    pub doc_summary: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipRelationship {
    pub src_file_path: String,
    pub src_symbol: String,
    pub dst_file_path: String,
    pub dst_symbol: String,
    pub rel_kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScipOccurrence {
    pub file_path: String,
    pub symbol: String,
    pub start_line: i64,
    pub start_col: i64,
    pub end_line: i64,
    pub end_col: i64,
    pub role_flags: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CortexMeta {
    pub schema_version: String,
    pub model_id: String,
    pub next_wal_seq: u64,
    pub snapshot_epoch: u64,
}
