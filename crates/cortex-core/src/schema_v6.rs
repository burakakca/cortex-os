//! Strictly additive SQLite Schema v6 DDL, triggers, and domain models
//! (`CORTEX_SCHEMA_VERSION = "3.6.0"`, `PRAGMA user_version = 6`, `ADR-20261222-BD73E9`).
//!
//! Zero destructive `DROP TABLE` statements (`edges`, `edge_revisions`, and all v1..v5
//! tables remain untouched). All SQL statements are compile-time static literals.

#![forbid(unsafe_code)]

use crate::schema::StageStatus;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Static `PRAGMA user_version = 6` statement for Migration v6.
pub const MIGRATION_006_SET_USER_VERSION_SQL: &str = "PRAGMA user_version = 6;";

/// Additive Schema v6 DDL: `adr_amendments`, append-only `adr_amendment_revisions`,
/// `adr_epistemic_meta` (with pre-provisioned nullable/defaulted lifecycle columns),
/// indexes, physical-delete prevention triggers, monotonic `valid_from` & `wal_seq` triggers.
pub const SCHEMA_V6_DDL: &str = r#"
CREATE TABLE IF NOT EXISTS adr_amendments (
    namespace TEXT NOT NULL,
    src_uid TEXT NOT NULL,
    dst_uid TEXT NOT NULL,
    origin TEXT NOT NULL DEFAULT 'frontmatter' CHECK (origin IN ('frontmatter','cli_db')),
    stage_status TEXT NOT NULL CHECK (stage_status IN ('ACTIVE','DEPRECATED')),
    rev_seq INTEGER NOT NULL DEFAULT 1 CHECK (rev_seq >= 1),
    wal_seq INTEGER NOT NULL DEFAULT 0 CHECK (wal_seq >= 0),
    valid_from TEXT NOT NULL,
    valid_until TEXT,
    change_reason TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (namespace, src_uid, dst_uid),
    FOREIGN KEY (namespace, src_uid) REFERENCES nodes(namespace, uid),
    FOREIGN KEY (namespace, dst_uid) REFERENCES nodes(namespace, uid),
    CHECK (lower(src_uid) != lower(dst_uid))
);

CREATE INDEX IF NOT EXISTS idx_adr_amendments_ns_dst
    ON adr_amendments(namespace, dst_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_adr_amendments_ns_src
    ON adr_amendments(namespace, src_uid, stage_status);
CREATE INDEX IF NOT EXISTS idx_adr_amendments_wal_seq
    ON adr_amendments(wal_seq);

CREATE TABLE IF NOT EXISTS adr_amendment_revisions (
    namespace TEXT NOT NULL,
    src_uid TEXT NOT NULL,
    dst_uid TEXT NOT NULL,
    origin TEXT NOT NULL CHECK (origin IN ('frontmatter','cli_db')),
    rev_seq INTEGER NOT NULL CHECK (rev_seq >= 1),
    stage_status TEXT NOT NULL CHECK (stage_status IN ('ACTIVE','DEPRECATED')),
    valid_from TEXT NOT NULL,
    valid_until TEXT NOT NULL,
    wal_seq INTEGER NOT NULL,
    change_reason TEXT NOT NULL,
    archived_at TEXT NOT NULL,
    PRIMARY KEY (namespace, src_uid, dst_uid, rev_seq),
    FOREIGN KEY (namespace, src_uid, dst_uid) REFERENCES adr_amendments(namespace, src_uid, dst_uid),
    CHECK (valid_until > valid_from)
);

CREATE INDEX IF NOT EXISTS idx_adr_amendment_revisions_ns_ts
    ON adr_amendment_revisions(namespace, archived_at DESC, wal_seq DESC);

CREATE TRIGGER IF NOT EXISTS trg_adr_amendments_prevent_physical_delete
BEFORE DELETE ON adr_amendments
BEGIN
    SELECT RAISE(ABORT, 'PHYSICAL_DELETE_FORBIDDEN');
END;

CREATE TRIGGER IF NOT EXISTS trg_adr_amendments_monotonic_valid_from
BEFORE UPDATE OF stage_status ON adr_amendments
WHEN OLD.stage_status IS NOT NEW.stage_status
 AND NEW.valid_from <= OLD.valid_from
BEGIN
    SELECT RAISE(ABORT, 'NON_MONOTONIC_VALID_FROM');
END;

CREATE TRIGGER IF NOT EXISTS trg_adr_amendments_assign_wal_seq_insert
AFTER INSERT ON adr_amendments
BEGIN
    UPDATE adr_amendments
    SET wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
    WHERE namespace = NEW.namespace AND src_uid = NEW.src_uid AND dst_uid = NEW.dst_uid;

    UPDATE cortex_meta
    SET next_wal_seq = next_wal_seq + 1
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_adr_amendments_assign_wal_seq_origin
AFTER UPDATE OF origin ON adr_amendments
WHEN OLD.origin IS NOT NEW.origin
 AND OLD.stage_status = NEW.stage_status
BEGIN
    UPDATE adr_amendments
    SET wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
    WHERE namespace = NEW.namespace AND src_uid = NEW.src_uid AND dst_uid = NEW.dst_uid;

    UPDATE cortex_meta
    SET next_wal_seq = next_wal_seq + 1
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_adr_amendments_archive_revision
AFTER UPDATE OF stage_status ON adr_amendments
WHEN OLD.stage_status IS NOT NEW.stage_status
BEGIN
    INSERT INTO adr_amendment_revisions (
        namespace, src_uid, dst_uid, origin, rev_seq, stage_status,
        valid_from, valid_until, wal_seq, change_reason, archived_at
    ) VALUES (
        OLD.namespace, OLD.src_uid, OLD.dst_uid, OLD.origin, OLD.rev_seq, OLD.stage_status,
        OLD.valid_from, NEW.valid_from, OLD.wal_seq,
        COALESCE(NEW.change_reason, 'unspecified_amendment_mutation'),
        NEW.updated_at
    );

    UPDATE adr_amendments
    SET rev_seq = OLD.rev_seq + 1,
        wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1),
        change_reason = NULL
    WHERE namespace = NEW.namespace AND src_uid = NEW.src_uid AND dst_uid = NEW.dst_uid;

    UPDATE cortex_meta
    SET next_wal_seq = next_wal_seq + 1
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_adr_amendment_revisions_prevent_physical_delete
BEFORE DELETE ON adr_amendment_revisions
BEGIN
    SELECT RAISE(ABORT, 'PHYSICAL_DELETE_FORBIDDEN');
END;

CREATE TRIGGER IF NOT EXISTS trg_adr_amendment_revisions_prevent_update
BEFORE UPDATE ON adr_amendment_revisions
BEGIN
    SELECT RAISE(ABORT, 'APPEND_ONLY_REVISION_IMMUTABLE');
END;

CREATE TABLE IF NOT EXISTS adr_epistemic_meta (
    namespace TEXT NOT NULL,
    uid TEXT NOT NULL,
    assumptions_json TEXT NOT NULL DEFAULT '[]',
    revisit_if_json TEXT NOT NULL DEFAULT '[]',
    exclude_path_globs_json TEXT NOT NULL DEFAULT '[]',
    verified_by_json TEXT NOT NULL DEFAULT '[]',
    last_reviewed_at TEXT,
    contest_status TEXT NOT NULL DEFAULT 'none' CHECK (contest_status IN ('none','contested','resolved')),
    contest_reason TEXT,
    revocation_kind TEXT CHECK (revocation_kind IS NULL OR revocation_kind IN ('superseded_by_evolution','failed_in_production','vetoed_security','out_of_scope')),
    wal_seq INTEGER NOT NULL DEFAULT 0 CHECK (wal_seq >= 0),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (namespace, uid),
    FOREIGN KEY (namespace, uid) REFERENCES nodes(namespace, uid)
);

CREATE INDEX IF NOT EXISTS idx_adr_epistemic_meta_wal_seq
    ON adr_epistemic_meta(wal_seq);

CREATE TRIGGER IF NOT EXISTS trg_adr_epistemic_meta_prevent_physical_delete
BEFORE DELETE ON adr_epistemic_meta
BEGIN
    SELECT RAISE(ABORT, 'PHYSICAL_DELETE_FORBIDDEN');
END;

CREATE TRIGGER IF NOT EXISTS trg_adr_epistemic_meta_assign_wal_seq_insert
AFTER INSERT ON adr_epistemic_meta
BEGIN
    UPDATE adr_epistemic_meta
    SET wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
    WHERE namespace = NEW.namespace AND uid = NEW.uid;

    UPDATE cortex_meta
    SET next_wal_seq = next_wal_seq + 1
    WHERE id = 1;
END;

CREATE TRIGGER IF NOT EXISTS trg_adr_epistemic_meta_assign_wal_seq_update
AFTER UPDATE OF assumptions_json, revisit_if_json, exclude_path_globs_json, verified_by_json, last_reviewed_at, contest_status, contest_reason, revocation_kind ON adr_epistemic_meta
WHEN OLD.assumptions_json IS NOT NEW.assumptions_json
  OR OLD.revisit_if_json IS NOT NEW.revisit_if_json
  OR OLD.exclude_path_globs_json IS NOT NEW.exclude_path_globs_json
  OR OLD.verified_by_json IS NOT NEW.verified_by_json
  OR OLD.last_reviewed_at IS NOT NEW.last_reviewed_at
  OR OLD.contest_status IS NOT NEW.contest_status
  OR OLD.contest_reason IS NOT NEW.contest_reason
  OR OLD.revocation_kind IS NOT NEW.revocation_kind
BEGIN
    UPDATE adr_epistemic_meta
    SET wal_seq = (SELECT next_wal_seq FROM cortex_meta WHERE id = 1)
    WHERE namespace = NEW.namespace AND uid = NEW.uid;

    UPDATE cortex_meta
    SET next_wal_seq = next_wal_seq + 1
    WHERE id = 1;
END;
"#;

/// Provenance origin of an `adr_amendments` edge (`ADR-20261222-BD73E9` §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdrAmendmentOrigin {
    Frontmatter,
    CliDb,
}

impl AdrAmendmentOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Frontmatter => "frontmatter",
            Self::CliDb => "cli_db",
        }
    }
}

impl fmt::Display for AdrAmendmentOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AdrAmendmentOrigin {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "frontmatter" => Ok(Self::Frontmatter),
            "cli_db" => Ok(Self::CliDb),
            other => Err(format!("invalid adr_amendments origin: {other}")),
        }
    }
}

/// Typed `adr_amendments` row (`ADR-20261222-BD73E9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrAmendmentRecord {
    pub namespace: String,
    pub src_uid: String,
    pub dst_uid: String,
    pub origin: AdrAmendmentOrigin,
    pub stage_status: StageStatus,
    pub rev_seq: i64,
    pub wal_seq: i64,
    pub valid_from: String,
    pub valid_until: Option<String>,
    pub change_reason: Option<String>,
    pub updated_at: String,
}

/// Typed `adr_epistemic_meta` row (`ADR-20261222-BD73E9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrEpistemicMetaRecord {
    pub namespace: String,
    pub uid: String,
    pub assumptions: Vec<String>,
    pub revisit_if: Vec<String>,
    pub exclude_path_globs: Vec<String>,
    pub verified_by: Vec<String>,
    pub last_reviewed_at: Option<String>,
    pub contest_status: String,
    pub contest_reason: Option<String>,
    pub revocation_kind: Option<String>,
    pub wal_seq: i64,
    pub updated_at: String,
}

impl AdrEpistemicMetaRecord {
    /// Returns `true` when all four frontmatter-managed epistemic lists are empty.
    pub fn is_empty_frontmatter_meta(&self) -> bool {
        self.assumptions.is_empty()
            && self.revisit_if.is_empty()
            && self.exclude_path_globs.is_empty()
            && self.verified_by.is_empty()
    }
}
