---
uid: ADR-20261225-3DE7CC
title: Honor policy.lock.json parent_controls_floor and exact canonical egress ranks in effective_repo_scip_ceiling
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-25
review_horizon_days: 180
amends:
  - ADR-0013
  - ADR-20261224-1C58C2
assumptions:
  - "`policy_lock_egress_strictly_local(lock)` in `crates/cortex-core/src/policy_ratchet/lockfile.rs` is the authoritative fail-closed predicate evaluating both `effective_controls.egress_mode` and `parent_controls_floor.egress_mode` via exact canonical egress ranks (`ADR-0026`)."
  - "`cortex-core` is an internal workspace crate (`publish = false` per `ADR-0011` §4), so `effective_repo_scip_ceiling` can cleanly migrate its second parameter from `Option<&str>` to `Option<&PolicyLockfile>` across all workspace callers without maintaining a duplicate wrapper."
revisit_if:
  - "A future `policy.lock.json` schema version removes `parent_controls_floor` or introduces an explicit independent SCIP egress control field."
path_globs:
  - crates/cortex-core/src/scip_prune.rs
  - crates/cortex-core/src/policy_ratchet/lockfile.rs
  - crates/cortex-cli/src/serve.rs
  - crates/cortex-cli/src/serve/backend_ops.rs
  - crates/cortex-cli/src/serve/steelman_ops.rs
  - crates/cortex-cli/src/commands/scip_critic_cmd.rs
  - crates/cortex-cli/src/doctor/scip_checks.rs
  - crates/cortex-cli/src/eval_quality/scip_natural.rs
risk_tags:
  - security
  - privacy
  - egress
  - governance
  - one_way_door
cortex_stamp: 982356ab9670d4c6449426b7172bdbed11260e705c52fba8109e2b60794415bf
stamped_blake3: 982356ab9670d4c6449426b7172bdbed11260e705c52fba8109e2b60794415bf
stamped_at: 2026-12-25T19:46:02.575717000Z
cortex_bound_blake3: 45a6ff75c31bc9b7369f5f80febc05b60fdfa4b3bfa3fb2274163313f5a54129
---

# ADR-20261225-3DE7CC: Honor `parent_controls_floor` and Exact Canonical Egress Ranks in `effective_repo_scip_ceiling`

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Narrow, single-axis `one_way_door` fail-closed egress-enforcement amendment to `ADR-0013` (§1, §4) and `ADR-20261224-1C58C2` (§7) (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `PRAGMA user_version = 6` unchanged; `0` `policy.lock.json` `"1.3"`, `CXSNAP37`, `managed.lock.json`, or UDS `PROTOCOL_VERSION` changes; `0` new external crates; `0` `unsafe` code; `0` edits to sealed `ADR-0013` or `ADR-20261224-1C58C2`).
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261225-3DE7CC`, `active_pack_ids: ["rust-governance-kernel"]`, anchored to `AX-002`, `AX-003`, `AX-004`, `ADR-0013`, `ADR-20261224-1C58C2`, `ADR-0002` -> `ADR-20261223-812C58`, and SCIP 1-hop dependencies `crates/cortex-core/src/db.rs` and `crates/cortex-core/src/db/code_search.rs`). Answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0013` §1 defined `effective_repo_scip_ceiling(constitution: Option<&Constitution>, locked_egress_mode: Option<&str>) -> Sensitivity` to clamp a repository's SCIP sensitivity ceiling to `Sensitivity::LocalOnly` whenever `policy.lock.json` sets `effective_controls.egress_mode == "strictly_local"`. `ADR-0011` §1 (`schema_version = "1.2"`) introduced `PolicyLockfile.parent_controls_floor`, `ADR-0024` added `v1.3` floor materialization and preservation in `cortex init --write-policy-lock`, and `ADR-0026` introduced exact canonical egress-rank validation via `policy_lock_egress_strictly_local(lock: &PolicyLockfile) -> Result<bool, String>` (`crates/cortex-core/src/policy_ratchet/lockfile.rs`), which evaluates **both** `effective_controls.egress_mode` and `parent_controls_floor.egress_mode` and fails closed on unrecognized or non-canonical values.

Currently, `effective_repo_scip_ceiling` in `crates/cortex-core/src/scip_prune.rs` accepts only `locked_egress_mode: Option<&str>` (extracted from `effective_controls.egress_mode`) and checks ASCII case-insensitive `"strictly_local"`, ignoring `parent_controls_floor.egress_mode` and non-canonical/unrecognized egress strings (such as `"CLOUD_LLM"` or `"bogus"`). As a result:
1. If a verified `policy.lock.json` carries `parent_controls_floor.egress_mode = "strictly_local"` or a non-canonical/unrecognized `egress_mode` in either control block while `effective_controls.egress_mode` is `"cloud_llm"` (or another non-`"strictly_local"` string), `cortex serve` `HELLO` egress enforcement (`policy_lock_egress_strictly_local`) and `cortex init --full-power` treat the repo as `strictly_local`, yet `effective_repo_scip_ceiling` still returns `Shareable`/`Public` at SCIP ingestion and read time.
2. `DOC-05` (`crates/cortex-cli/src/doctor/scip_checks.rs`) had to warn about the discrepancy while stating `"SCIP visibility follows effective_controls"` (`ADR-20261224-1C58C2` §7), and its `local_only(...)` reason classifier only checked ASCII case-insensitive `"strictly_local"` when `effective_rank.is_err()`, causing any other invalid `effective_controls.egress_mode` to fall through to `"default"` once clamped.

## Decision

### 1. Migrate `effective_repo_scip_ceiling` to `Option<&PolicyLockfile>` and Delegate to `policy_lock_egress_strictly_local`

- Update the internal signature in `crates/cortex-core/src/scip_prune.rs` (`cortex-core` is `publish = false` per `ADR-0011` §4) from `effective_repo_scip_ceiling(constitution: Option<&Constitution>, locked_egress_mode: Option<&str>) -> Sensitivity` to:
  `pub fn effective_repo_scip_ceiling(constitution: Option<&Constitution>, policy_lock: Option<&PolicyLockfile>) -> Sensitivity`
- Inside `effective_repo_scip_ceiling`, evaluate:
  `if policy_lock.is_some_and(|lock| crate::policy_ratchet::policy_lock_egress_strictly_local(lock).unwrap_or(true)) { return Sensitivity::LocalOnly; }`
  so **both** `Ok(true)` (canonical `"strictly_local"` in either `effective_controls` or `parent_controls_floor`) **and** `Err(_)` (any unrecognized or non-canonical egress value in either field, such as `"STRICTLY_LOCAL"`, `"CLOUD_LLM"`, or `"bogus"`) fail closed to `Sensitivity::LocalOnly` regardless of `_genesis/constitution.yaml`'s `scip_sensitivity`.
- Migrate all six workspace caller modules (each already holding or constructing `Option<&PolicyLockfile>`) to pass `Option<&PolicyLockfile>` directly:
  - `crates/cortex-cli/src/serve.rs` (`resolve_verified_repo_scip_ceiling_and_sync_constitution`)
  - `crates/cortex-cli/src/serve/backend_ops.rs` (`verify_hello_policy_lock_cached`, `resolve_verified_repo_scip_ceiling`, `exec_socratic`)
  - `crates/cortex-cli/src/serve/steelman_ops.rs` (`exec_steelman`)
  - `crates/cortex-cli/src/commands/scip_critic_cmd.rs` (`cortex scip index` / `cortex scip ingest`)
  - `crates/cortex-cli/src/doctor/scip_checks.rs` (`DOC-05` `inspect_scip_sensitivity_advisory`)
  - `crates/cortex-cli/src/eval_quality/scip_natural.rs` (SCIP sensitivity evaluation helper)

### 2. Align `DOC-05` Warning Copy & `local_only` Reason Classification (`crates/cortex-cli/src/doctor/scip_checks.rs`)

- Retain `lock_opt: Option<PolicyLockfile>` in `inspect_scip_sensitivity_advisory` and pass `lock_opt.as_ref()` to `effective_repo_scip_ceiling(Some(&constitution), lock_opt.as_ref())`.
- Keep the existing `DOC-05` `warn` diagnostic and `LOCK_FLOOR_INCONSISTENT_REMEDIATION` (preserving first-warning remediation precedence), and update the `floor_only_strict` warning copy to remove the stale `"SCIP visibility follows effective_controls"` claim, accurately reporting that `parent_controls_floor` is `strictly_local` or invalid while `effective_controls` is looser and SCIP visibility is clamped fail-closed to `local_only`.
- Branch the `scip_sensitivity=local_only(<reason>; hidden under cloud_llm)` reason label deterministically across all clamping causes so invalid or floor-clamped locks never fall through to `"default"`:
  1. Canonical `effective_controls.egress_mode == "strictly_local"` (`effective_rank` `Ok(rank)` with `rank >= 2`): `"locked strictly_local by policy.lock.json"`
  2. Any invalid or non-canonical `effective_controls.egress_mode` (`effective_rank.as_ref().is_some_and(Result::is_err)` — covering `"STRICTLY_LOCAL"`, `"CLOUD_LLM"`, `"bogus"`, etc., not only case-insensitive `"strictly_local"`): `"clamped by non-canonical egress_mode in policy.lock.json"`
  3. `floor_only_strict` (`parent_controls_floor.egress_mode` is `"strictly_local"` or invalid/non-canonical while `effective_controls.egress_mode` is canonical `"cloud_llm"`): `"clamped by policy.lock.json parent_controls_floor"`
  4. Explicit `constitution.scip_sensitivity == Some(Sensitivity::LocalOnly)`: `"explicit"`
  5. Otherwise: `"default"` (attaching the contextual opt-in remediation only via `get_or_insert_with` so earlier warnings are never overwritten).

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendment only: YAML `supersedes` is omitted and sealed `ADR-0013` and `ADR-20261224-1C58C2` stay byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0013`** (§1, §4) | Migrates `effective_repo_scip_ceiling` from `Option<&str>` (`effective_controls.egress_mode == "strictly_local"`) to `Option<&PolicyLockfile>` delegating to `policy_lock_egress_strictly_local(lock).unwrap_or(true)` (honoring both `effective_controls` and `parent_controls_floor` plus fail-closed rejection of any non-canonical egress value) across all ingestion and read-time callers. | Fail-closed `local_only` default when `scip_sensitivity` is omitted, tightening-only CLI `--sensitivity`, three-layer subagent quarantine, per-document secret-path `LocalOnly` clamping, and zero-window read-time revocation. |
| **`ADR-20261224-1C58C2`** (§7) | Aligns `DOC-05`'s warning copy and `local_only(<reason>)` classifier with the hardened read-time ceiling so a `strictly_local` or invalid `parent_controls_floor` or any non-canonical `effective_controls.egress_mode` is reported as actively clamping SCIP visibility to `local_only` while retaining the regenerate-lock warning. | Opt-in Full-Power Setup harness coverage, PIN-confirmed `/dev/tty` write in unlocked solo repos, non-fatal `multilingual-e5-small` install, and `DOC-05` setup hints. |

## Alternatives Considered

1. **Keep `effective_repo_scip_ceiling` checking only `effective_controls` and rely on `DOC-05` warnings:** Rejected (`AX-003`) — leaves an active read-time and ingestion-time privacy gap whenever an out-of-sync or legacy lockfile has a stricter `parent_controls_floor` or non-canonical egress value, contradicting `policy_lock_egress_strictly_local` used by `cortex serve` `HELLO` and `cortex init --full-power`.
2. **Add a parallel `effective_repo_scip_ceiling_from_lock` function while keeping the old `Option<&str>` signature:** Rejected (`AX-005`) — leaves a footgun API in an internal (`publish = false`) crate where future callers could accidentally pass only `effective_controls.egress_mode` and reintroduce the exact floor-bypass bug.
3. **Reject mismatched `parent_controls_floor` during `verify_policy_lock_nofollow` with `EXIT 78`:** Rejected — would break read-only diagnostics (`cortex doctor`, `cortex status`) and N-1 lockfiles generated prior to `ADR-0024` v1.3 floor materialization; fail-closed clamping to `Sensitivity::LocalOnly` preserves full availability while guaranteeing zero cloud egress leaks.

## Steelman Coverage

Counter-thesis (`AX-002`, `AX-003`, `AX-004`, `ADR-0013`, `ADR-20261224-1C58C2`, `ADR-0002` -> `ADR-20261223-812C58`) and live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: AX-002]` Zero agent/subagent self-approval** | This ADR remains `PROVISIONAL` until a human seals it via `/dev/tty`; the runtime change strictly tightens (never relaxes) egress enforcement and requires zero modifications to sealed ADRs or lockfile schemas. |
| **`[2: AX-003]` Fail-closed `cloud_llm` and SCIP isolation** | Directly strengthens `AX-003` by ensuring an inherited organizational `parent_controls_floor = "strictly_local"` or any malformed/non-canonical egress string in either control block can never leak `shareable`/`public` SCIP symbols to `cloud_llm` sessions or allow non-`local_only` SCIP ingestion. |
| **`[3: ADR-0002 -> ADR-20261223-812C58]` Orthogonal grant boundary preservation** | Preserves all 4-tier path/grant invariants untouched; SCIP sensitivity clamping remains strictly independent of workspace access grants. |
| **`[rust-governance-kernel #1]` Symlink / `O_NOFOLLOW` / `fstat` / parameterized SQL** | Reuses existing `verify_policy_lock_nofollow` and read-only bundle loading with zero new filesystem or SQL paths. |
| **`[rust-governance-kernel #2]` Anti-self-approval without `/dev/tty` or `SSHSIG`** | Zero relaxation of `/dev/tty` or SSHSIG requirements; strictly tighter fail-closed enforcement. |
| **`[rust-governance-kernel #3]` Fail-closed `cloud_llm` & zero `local_only` leaks** | Closes the last remaining divergence between `policy_lock_egress_strictly_local` and `effective_repo_scip_ceiling`, guaranteeing `local_only` suppression under `cloud_llm` across `serve.rs`, `backend_ops.rs`, `steelman_ops.rs`, `scip_critic_cmd.rs`, `doctor/scip_checks.rs`, and `eval_quality/scip_natural.rs`. |
| **`[rust-governance-kernel #4]` Zero `unsafe`, `CommandInitPolicy`, modularity ceilings** | Single-function delegation inside `scip_prune.rs` with zero `unsafe`, zero new runtime dependencies, and net reduction in duplicated egress-parsing logic. |
| **`[rust-governance-kernel #5]` N-1 compatibility across schemas, lockfiles & archived hashes** | Zero SQLite, `policy.lock.json`, `CXSNAP37`, `managed.lock.json`, or archived template hash changes; lockfiles without `parent_controls_floor` (v1.1/v1.2) continue behaving identically for canonical `"cloud_llm"` and `"strictly_local"` values. |
| **`[SCIP 1-hop dependencies]` `db.rs` & `db/code_search.rs`** | `effective_repo_scip_ceiling` returns the existing `Sensitivity` enum without altering `db.rs` or `code_search.rs` query contracts; clamping to `Sensitivity::LocalOnly` automatically suppresses `code_search` under `cloud_llm` via existing `ADR-0013` §4 guards. |

## Consequences

- **One-way-door commitments:** `effective_repo_scip_ceiling` migrates its second argument from `Option<&str>` to `Option<&PolicyLockfile>` across all six workspace caller modules and delegates lockfile egress evaluation to `policy_lock_egress_strictly_local(lock).unwrap_or(true)`, unconditionally clamping SCIP ingestion and read-time visibility to `Sensitivity::LocalOnly` whenever a verified `policy.lock.json` sets `"strictly_local"` or any non-canonical/unrecognized egress string in either `effective_controls` or `parent_controls_floor`. `DOC-05` keeps warning operators to regenerate inconsistent/invalid lockfiles while reporting the true clamped `local_only` runtime visibility and accurate clamping reason (never falling through to `"default"`).
- **Verification contract:** Upon human approval, update `doc05_strictly_local_explicit_and_inconsistent_floor_locks` in `crates/cortex-cli/src/doctor/scip_checks.rs` (asserting `scip_sensitivity=local_only(clamped by policy.lock.json parent_controls_floor; hidden under cloud_llm)` alongside `warn == true` and `LOCK_FLOOR_INCONSISTENT_REMEDIATION`), update the existing ceiling unit/eval tests in `scip_prune.rs` and `eval_quality/scip_natural.rs` to pass `Option<&PolicyLockfile>`, and add unit tests verifying: (1) `effective_repo_scip_ceiling` returns `Sensitivity::LocalOnly` when `constitution.scip_sensitivity = Some(Shareable)` and `policy.lock.json` has `effective_controls.egress_mode = "cloud_llm"` + `parent_controls_floor.egress_mode = "strictly_local"`, or non-canonical/unrecognized values (`"STRICTLY_LOCAL"`, `"CLOUD_LLM"`, `"bogus"`) in either field; (2) `effective_repo_scip_ceiling` continues returning `Shareable`/`Public` when both fields are canonical `"cloud_llm"` (or when `parent_controls_floor` is `None` in N-1 lockfiles); and (3) `DOC-05` reports accurate non-`"default"` clamped `local_only` reasons for both `floor_only_strict` and arbitrary invalid `effective_controls.egress_mode` values (such as `"CLOUD_LLM"` and `"bogus"`) while preserving first-warning remediation precedence.
