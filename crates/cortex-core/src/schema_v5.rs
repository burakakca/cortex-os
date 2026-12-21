//! SQLite Schema v5 additive DDL, constants, and `trg_nodes_guard_verified_hitl` trigger
//! contract (`CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `PRAGMA user_version = 5`, `ADR-0009`).
//!
//! Zero destructive drops in MINOR `v3.9.0`: `node_access_counts` and `outbox_queue` remain
//! dormant until `v4.0.0`. All DDL statements are compile-time static SQL constants
//! (`security-stride #3`).

#![forbid(unsafe_code)]

/// Maximum active rows retained per verified namespace in `shadow_rule_candidates` (`ADR-0009` §2).
pub const SHADOW_MAX_ROWS_PER_NAMESPACE: usize = 256;

/// Maximum uncorroborated (`hit_count = 1`, unpromoted) rows a single session may hold in
/// `shadow_rule_candidates` per namespace before newcomer-aware eviction or cap skipping applies.
pub const SHADOW_MAX_UNCORROBORATED_PER_SESSION: usize = 32;

/// Retention TTL in days for unpromoted and terminal promoted rows in `shadow_rule_candidates`
/// (`ADR-0009` §2, `ADR-20261219-DF5688` §3); live-`PENDING` promoted rows refresh `expires_at`
/// to `now + SHADOW_TTL_DAYS` during pruning.
pub const SHADOW_TTL_DAYS: i64 = 14;

/// Minimum calibrated query-to-query Q8 cosine similarity required for cross-session corroboration
/// in `shadow_rule_candidates` (`ADR-20261219-DF5688` §1).
pub const SHADOW_CORROBORATION_COSINE_THRESHOLD: f32 = 0.93;

/// Cross-session corroboration threshold (`hit_count >= 2`) to promote a shadow candidate to HITL.
pub const SHADOW_PROMOTE_HIT_THRESHOLD: i64 = 2;

/// Maximum number of top similar active `HUMAN_VERIFIED` rules returned by `cortex_teach_rule`.
pub const MAX_RELATED_RULE_CANDIDATES: usize = 3;

/// Tier-2 `shadow_rule_candidates` corroboration buffer table & index (`ADR-0009` §2).
pub const SHADOW_RULE_CANDIDATES_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS shadow_rule_candidates (
    candidate_id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    dedup_hash TEXT NOT NULL,
    text TEXT NOT NULL,
    decision_score REAL NOT NULL,
    embedding_q8 BLOB NOT NULL,
    first_session_id TEXT NOT NULL,
    last_session_id TEXT NOT NULL,
    hit_count INTEGER NOT NULL DEFAULT 1 CHECK (hit_count >= 1),
    promoted_mutation_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(namespace, dedup_hash)
);

CREATE INDEX IF NOT EXISTS idx_shadow_ns_exp
    ON shadow_rule_candidates(namespace, expires_at);
"#;

/// Static additive column DDL adding nullable `supersedes_uid` to `pending_hitl_mutations`.
pub const MIGRATION_005_ADD_SUPERSEDES_UID_SQL: &str =
    "ALTER TABLE pending_hitl_mutations ADD COLUMN supersedes_uid TEXT;";

/// Static additive column DDL adding nullable `related_candidates_json` to `pending_hitl_mutations`.
pub const MIGRATION_005_ADD_RELATED_CANDIDATES_JSON_SQL: &str =
    "ALTER TABLE pending_hitl_mutations ADD COLUMN related_candidates_json TEXT;";

/// Static `PRAGMA user_version = 5` statement for Migration v5.
pub const MIGRATION_005_SET_USER_VERSION_SQL: &str = "PRAGMA user_version = 5;";

/// Migration 5 (`ADR-0009` §3.2): Recreate `trg_nodes_guard_verified_hitl` so `OLD.epistemic_status =
/// 'HUMAN_VERIFIED'` transitioning `ACTIVE -> DEPRECATED` is authorized by either an `APPROVED`
/// `DEPRECATE` mutation for `(OLD.namespace, OLD.uid, OLD.rev_seq)` OR an `APPROVED`
/// `PROMOTE_TEACH_RULE` mutation where `m.target_namespace = OLD.namespace AND m.supersedes_uid =
/// OLD.uid AND m.target_uid != OLD.uid`.
///
/// **`OLD.epistemic_status = 'CONSTITUTIONAL'` remains strictly immune** to `PROMOTE_TEACH_RULE`
/// supersession (only `DEPRECATE` / `MODIFY_CONSTITUTIONAL` can touch `CONSTITUTIONAL`).
pub const MIGRATION_005_GUARD_VERIFIED_HITL_TRIGGER_DDL: &str = r#"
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
"#;
