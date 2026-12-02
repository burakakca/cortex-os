//! Embedded canonical `.github/workflows/cortex-ci.yml` template (`ADR-0001`, `L6`).
//!
//! Compiled directly from the single canonical on-disk source (`.github/workflows/cortex-ci.yml`)
//! via `include_str!` so `upgrade/catalog.rs` never self-reads from `workspace_root` at runtime
//! and zero duplicate workflow YAML strings can drift.

#![forbid(unsafe_code)]

/// Canonical embedded `.github/workflows/cortex-ci.yml` template (stateless Tier-1 AST +
/// policy tamper gate and isolated Tier-2 SCIP assertion gate).
///
/// Image references MUST be configured via immutable digest-pinned repository variables
/// (`vars.CORTEX_CI_IMAGE` and `vars.CORTEX_SCIP_IMAGE` matching `<image>@sha256:<64-hex>`);
/// unset or unpinned values fail closed with `CHECKSUM_MISMATCH` (`exit 74`).
pub const CANONICAL_CORTEX_CI_YML: &str =
    include_str!("../../../../.github/workflows/cortex-ci.yml");
