---
uid: ADR-20261225-4142C7
title: Align ExistingHumanVerifiedUnchanged quorum checks to node risk and reject unsigned drafts on team DB-sync adr stamp
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-25
review_horizon_days: 180
amends:
  - ADR-20261225-3CBE7C
assumptions:
  - "Under `ADR-20261225-3CBE7C` §3.1 DB-before-Markdown recovery semantics, re-running `cortex adr stamp --staged` on a `two_way_door` ADR whose SQLite commit already succeeded hits `ExistingHumanVerifiedUnchanged` in both preflight (`adr_stamp_cmd.rs`) and DB sync (`adr_sync.rs`)."
  - "Repositories with `_genesis/maintainers.toml` require cryptographic maintainer SSHSIG authority (`ADR-0004`) rather than unsigned `/dev/tty` stamping, supporting both multi-sig `cortex_sigs` and legacy scalar `cortex_sig`/`cortex_signer`."
revisit_if:
  - "`policy.lock.json` introduces a separate recovery exemption or changes high-risk quorum classification away from `(OneWayDoor || Axiom || Constitutional)`."
  - "Team default DB-sync mode adopts an explicit subcommand or flag for staging unsigned draft proposals separately from `cortex adr stamp --staged`."
path_globs:
  - crates/cortex-cli/src/commands/adr_stamp_preflight.rs
  - crates/cortex-cli/src/commands/adr_stamp_cmd.rs
  - crates/cortex-cli/src/commands/adr_sync.rs
  - crates/cortex-cli/src/commands/adr_review_card.rs
  - crates/cortex-cli/src/commands/adr_stamp_cmd_tests.rs
risk_tags:
  - governance
  - security
  - cli
  - one_way_door
cortex_stamp: 2e406878278872fba3c582d5178aae24566413a90f3a4ce34f9a17780d62b728
stamped_blake3: 2e406878278872fba3c582d5178aae24566413a90f3a4ce34f9a17780d62b728
stamped_at: 2026-12-25T19:46:02.575717000Z
cortex_bound_blake3: 66178252b1b959a8bfd8c513229aecce8d95b40ac37ea2b16108e708b00ffd71
---

# ADR-20261225-4142C7: Risk-Aligned `ExistingHumanVerifiedUnchanged` Quorum & Team Unsigned-Draft Guard for `cortex adr stamp --staged`

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Narrow, single-axis `one_way_door` authority-boundary amendment to `ADR-20261225-3CBE7C` (§3.1) for `cortex adr stamp --staged` default DB-sync mode (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `PRAGMA user_version = 6` unchanged; `0` `CXSNAP37`, `policy.lock.json` `"1.3"`, `managed.lock.json`, UDS `PROTOCOL_VERSION`, or CLI flag changes; `0` `unsafe` code; `0` edits to sealed `ADR-20261225-3CBE7C` or any other sealed ADR). Leaves `--no-db` behavior, solo non-locked stamping, `RestampHumanVerified` high-risk protection, and all other `cortex adr` subcommands untouched.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261225-4142C7`, `active_pack_ids: ["rust-governance-kernel"]`, anchored to `AX-002`, `ADR-20261225-3CBE7C`, `ADR-20261223-63CB25`, SCIP callers `run_adr_cli` in `crates/cortex-cli/src/commands/adr_cmd.rs` and `post_pin_toctou_detects_staged_blob_change_and_governance_creation` in `crates/cortex-cli/src/commands/adr_review_card.rs`). Answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-20261225-3CBE7C` flipped `cortex adr stamp --staged` to DB-before-Markdown synchronization by default and added pre-PIN authority checks. Two narrow boundary discrepancies remain between `ADR-20261225-3CBE7C` §3.1 and `ADR-0004` / `ADR-20261225-3CBE7C` recovery invariants:

1. **Over-broad high-risk classification on `ExistingHumanVerifiedUnchanged` breaks `two_way_door` recovery in preflight and destructively downgrades live rows in DB sync:** Under a solo `balanced` `policy.lock.json` (where `effective_quorum_floor(..., is_high_risk = true) > 1` while `effective_quorum_floor(..., is_high_risk = false) == 1`) or a team registry with `quorum_two_way_door = 1` and `quorum_one_way_door = 2`, a `two_way_door` `Decision` ADR can be legitimately sealed at quorum `1`. If the DB commit succeeds and the subsequent Markdown write fails (or an unchanged `two_way_door` ADR is re-synced), re-running `cortex adr stamp --staged` hits `CollisionVerdict::ExistingHumanVerifiedUnchanged(existing)`. Today, **both** `enforce_solo_db_verdict_quorum` (`adr_stamp_cmd.rs`) and the shared `ExistingHumanVerifiedUnchanged | RestampHumanVerified` match arm in `sync_and_approve_locally_stamped_adr_from_raw` (`adr_sync.rs`) unconditionally treat `ExistingHumanVerifiedUnchanged` as `is_high_risk = true` (whereas `PromoteProvisional` and `InsertNew` classify risk from node type and reversibility). In solo repos this bricks recovery pre-PIN (`EXIT 78`); even if preflight passed, `adr_sync.rs`'s hardcoded `eval_authority(true, ...)` would immediately execute `downgrade_existing_verified_node_on_tx` and destructively downgrade the sealed `two_way_door` node to `PROVISIONAL` (`ADR_SYNC_DOWNGRADE`) in both solo and team repositories. By contrast, `RestampHumanVerified` mutates an already-sealed node (`HitlAction::ModifyConstitutional`) and must intentionally remain unconditionally high-risk.
2. **Unsigned drafts on team default DB-sync mode silently stage unverified rows instead of failing closed:** Under `ADR-20261225-3CBE7C` §2.3, team `--no-db` requires `--signer` + `--sign-key` whenever `_genesis/maintainers.toml` is active so unsigned files are never stamped. On the default DB-sync path (`no_db == false`), however, running `cortex adr stamp --staged` without `--signer`/`--sign-key` on a fresh unsigned `PROVISIONAL` draft, a `Veto`-only file, or a modified `--allow-restamp` file whose prior signature no longer matches the current canonical digest currently bypasses pre-PIN rejection and stages unverified `PendingQuorum` rows, contradicting `ADR-0004`'s uniform team SSHSIG requirement.

## Decision

Narrowly amend `ADR-20261225-3CBE7C` §3.1 with two symmetric authority-check refinements across `adr_stamp_preflight.rs`, `adr_stamp_cmd.rs`, `adr_sync.rs`, and `adr_review_card.rs`:

### 1. Risk-Aligned Quorum Evaluation on `ExistingHumanVerifiedUnchanged` (Preserving Unconditional High-Risk on `RestampHumanVerified`)

- **Solo pre-PIN preflight (`crates/cortex-cli/src/commands/adr_stamp_cmd.rs`):** In `enforce_solo_db_verdict_quorum`, align `ExistingHumanVerifiedUnchanged(existing)` with `PromoteProvisional(existing)` by evaluating:
  `let existing_high_risk = existing.reversibility == Reversibility::OneWayDoor || existing.node_type == NodeType::Axiom || existing.epistemic_status == EpistemicStatus::Constitutional;`
  and checking `effective_quorum_floor(&lock.effective_controls, existing_high_risk) > 1` (while continuing to check staged frontmatter `is_high_risk_frontmatter` independently). Keep `RestampHumanVerified { .. }` unconditionally `db_high_risk = true`.
- **SQLite sync authority evaluation (`crates/cortex-cli/src/commands/adr_sync.rs`):** Split `ExistingHumanVerifiedUnchanged(existing)` from `RestampHumanVerified { .. }` when computing `is_high_risk` for `eval_authority(is_high_risk, is_constitutional, existing_epistemic_differs)`:
  - For `ExistingHumanVerifiedUnchanged(existing)`: compute `(is_high_risk, is_constitutional)` via `classify_adr_risk_flags(node_type, eff_rev, &incoming.risk_tags, Some((existing.node_type, existing.reversibility)))` (also forcing high-risk/constitutional if `existing.epistemic_status == EpistemicStatus::Constitutional`), then call `eval_authority(is_high_risk, is_constitutional, existing_epistemic_differs)`. This preserves idempotent recovery and re-sync of unchanged `two_way_door` `Decision` ADRs in **both** solo (`balanced` lockfile) and team (`quorum_two_way_door = 1, quorum_one_way_door = 2`) repositories without triggering destructive `ADR_SYNC_DOWNGRADE`.
  - For `RestampHumanVerified { .. }`: intentionally retain `eval_authority(true, is_constitutional, existing_epistemic_differs)` unconditionally, preserving high-risk quorum enforcement for in-place mutations of already-sealed ADRs (`HitlAction::ModifyConstitutional`).

### 2. Reject Unsigned Drafts in Team Default DB-Sync Mode (`ADR-0004` Uniformity)

- **Pre-stamp signature verification (`crates/cortex-cli/src/commands/adr_stamp_preflight.rs` & `adr_review_card.rs`):** Add `has_verified_team_approver: bool` to `PreStampStagedEntry` (`adr_review_card.rs`), computed in `preflight_and_lint_staged_adrs` whenever `_genesis/maintainers.toml` is active (`maintainers.is_some()`). Compute `has_verified_team_approver` by delegating to `verify_adr_signatures_against_policy` against the staged file's **current** canonical body hash (`verify_body_digest_matches` matching `stamped_blake3`/`cortex_stamp`) and current `adr_frontmatter_signing_digest` (`bound_digest`, verified against `cortex_bound_blake3` when present), covering **both** multi-sig `cortex_sigs` and legacy scalar `cortex_sig` + `cortex_signer` (`ADR-0004` §2.1), across both `HUMAN_VERIFIED` and pre-signed `PROVISIONAL` (`1/N` `PendingQuorum`) staged files. Set `has_verified_team_approver = !audit.verdict.is_vetoed() && !audit.verified_approvers.is_empty()`, strictly requiring at least one verified `decision == Approve` signature from an active, scope-eligible maintainer at `now_iso`.
- **Fail-closed pre-TTY team gate (`crates/cortex-cli/src/commands/adr_stamp_cmd.rs`):** In `validate_stamp_policy_prerequisites`, when `_genesis/maintainers.toml` is present and `no_db == false`, require every staged entry to either:
  (a) be accompanied by active, paired `--signer <ID>` + `--sign-key <PATH>` arguments (which generate a fresh `cortex-adr-v1` SSHSIG during stamping), **or**
  (b) have `entry.has_verified_team_approver == true` (allowing local SQLite synchronization of an already-signed `N/N` sealed ADR or a `1/N` already-signed `PendingQuorum` team ADR checked out from Git without requiring the operator to hold a signing key again).
- If any staged entry has `has_verified_team_approver == false` (fresh unsigned `PROVISIONAL` draft, `Veto`-only draft, revoked/ineligible signer, or modified `--allow-restamp` draft whose prior signature no longer matches the current canonical digest) and `--signer`/`--sign-key` are omitted, fail closed pre-TTY with `EXIT 78` (`POLICY_TAMPER_DETECTED`) instructing the operator to pass `--signer <ID> --sign-key <PATH>`.

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendment only: YAML `supersedes` is omitted and sealed `ADR-20261225-3CBE7C` stays byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-20261225-3CBE7C`** (§3.1) | Aligns `ExistingHumanVerifiedUnchanged` quorum evaluation in both `adr_stamp_cmd.rs` and `adr_sync.rs` to node risk `(OneWayDoor \|\| Axiom \|\| Constitutional)` (leaving `RestampHumanVerified` unconditionally high-risk), and rejects staged team drafts lacking `--signer`+`--sign-key` and lacking any current-digest verified `Approve` SSHSIG (`cortex_sigs` or legacy scalar `cortex_sig`/`cortex_signer`) pre-TTY with `EXIT 78` in default DB-sync mode. | Default DB-sync flip, explicit `--no-db` zero-SQLite-open purity, DB-before-Markdown commit ordering, canonical default-DB `DB_THRASH_GUARD`, bare-relative `--db` sibling `events.sqlite` resolution, uniform `--allow-restamp`, and `PendingQuorum`/`DowngradedPendingQuorum` reporting. |

## Alternatives Considered

1. **Keep `ExistingHumanVerifiedUnchanged` unconditionally high-risk in `adr_stamp_cmd.rs` or `adr_sync.rs`:** Rejected — either bricks `two_way_door` DB-before-Markdown write-failure recovery pre-PIN (`adr_stamp_cmd.rs`) or destructively downgrades already-sealed `two_way_door` ADRs to `PROVISIONAL` (`adr_sync.rs`) in solo `balanced` and team `quorum_two_way_door = 1` repositories.
2. **Relax `RestampHumanVerified` alongside `ExistingHumanVerifiedUnchanged`:** Rejected (`AX-002`) — mutating an already-sealed `HUMAN_VERIFIED` ADR in place (`--allow-restamp`, `HitlAction::ModifyConstitutional`) is an irreversible history mutation and must stay unconditionally high-risk.
3. **Allow unsigned `PROVISIONAL` drafts in team default DB-sync mode to keep creating `PendingQuorum` rows:** Rejected (`AX-002`, `ADR-0004`) — permits unauthenticated local `/dev/tty` runs to stage unverified rows in team repositories where `_genesis/maintainers.toml` mandates cryptographic maintainer SSHSIG provenance.
4. **Require `--signer` + `--sign-key` unconditionally on team default DB-sync even when valid `Approve` SSHSIGs already exist:** Rejected — blocks operators from syncing an already quorum-signed (or `1/N` co-signed `PendingQuorum`) Git ADR into their local SQLite DB without re-signing it.

## Steelman Coverage

Counter-thesis (`AX-002`, `ADR-20261225-3CBE7C`, `ADR-20261223-63CB25`) and live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: AX-002]` Zero agent/subagent self-approval** | Strengthens `AX-002`: closes the team unsigned-draft loop by failing closed (`EXIT 78`) pre-TTY whenever `_genesis/maintainers.toml` is active and neither active `--signer`/`--sign-key` nor a current-digest verified `Approve` maintainer SSHSIG exists (blocking unsigned drafts, `Veto`-only files, and modified `--allow-restamp` edits lacking `--sign-key`). For `ExistingHumanVerifiedUnchanged`, `/dev/tty` 4-digit PIN, `ensure_human_non_subagent_process`, and `ADR-0022` `MutatingForbidden` remain enforced; any `OneWayDoor`/`Axiom`/`Constitutional` record and every `RestampHumanVerified` mutation stay blocked at `quorum > 1`. |
| **`[2: ADR-20261225-3CBE7C]` Upholding DB-before-Markdown recovery & `--no-db` premises** | Upholds `ADR-20261225-3CBE7C`'s recovery contract across both preflight (`adr_stamp_cmd.rs`) and transaction sync (`adr_sync.rs`) so re-running `cortex adr stamp --staged` after a disk write error on a `two_way_door` ADR succeeds idempotently instead of failing closed or downgrading the DB row, while keeping `--no-db` and all collision-preflight invariants intact. |
| **`[3: ADR-20261223-63CB25]` Consistency with team SSHSIG enforcement** | Aligns `cortex adr stamp --staged` default DB-sync with `cortex adr conflict` and `cortex adr amend`, which already require verified maintainer SSHSIG provenance whenever `_genesis/maintainers.toml` is present. |
| **`[rust-governance-kernel #1]` Symlink / `O_NOFOLLOW` / `fstat` / parameterized SQL** | Zero change to `O_NOFOLLOW` reads/writes, `events.sqlite` symlink preflight, post-PIN TOCTOU re-checks, or parameterized SQL queries. |
| **`[rust-governance-kernel #2]` Anti-self-approval without `/dev/tty` or `SSHSIG`** | Both checks execute pre-TTY and pre-write; team repos strictly require verified Ed25519 SSHSIGs (`decision == Approve`, active scope-eligible maintainer, bound to current canonical digest) via either fresh `--signer`+`--sign-key` or pre-existing verified `cortex_sigs` / legacy `cortex_sig`+`cortex_signer`. |
| **`[rust-governance-kernel #3]` Fail-closed `cloud_llm` & zero `local_only` leaks** | Sensitivity classification and `cloud_llm` egress visibility are completely unaffected. |
| **`[rust-governance-kernel #4]` Zero `unsafe`, `CommandInitPolicy`, modularity ceilings** | Zero `unsafe` code, zero `CommandInitPolicy` tier changes, and compact edits across `adr_stamp_preflight.rs`, `adr_stamp_cmd.rs`, `adr_sync.rs`, and `adr_review_card.rs` within modularity ceilings. |
| **`[rust-governance-kernel #5]` N-1 compatibility across schemas, lockfiles & archived hashes** | Zero SQLite, `CXSNAP37`, `policy.lock.json`, `managed.lock.json`, or archived template hash changes; legacy scalar `cortex_sig`+`cortex_signer` ADRs (`ADR-0004` §2.1) remain fully supported. |
| **`[SCIP 1-hop callers]` `run_adr_cli` (`adr_cmd.rs`) & `post_pin_toctou_*` (`adr_review_card.rs`)** | Preserves the exact `run_adr_stamp_cli` entrypoint signature and `verify_staged_adrs_and_governance_post_pin` contract; adding `has_verified_team_approver: bool` to internal `PreStampStagedEntry` keeps post-PIN TOCTOU checks intact. |

## Consequences

- **One-way-door commitments:** In both preflight (`adr_stamp_cmd.rs`) and DB sync (`adr_sync.rs`), `ExistingHumanVerifiedUnchanged` classifies risk from node attributes `(OneWayDoor || Axiom || Constitutional)` rather than treating unchanged `two_way_door` `Decision` ADRs as unconditionally high-risk, while `RestampHumanVerified` remains unconditionally high-risk. In team repos (`_genesis/maintainers.toml` present), `cortex adr stamp --staged` (default DB-sync mode) rejects any staged file pre-TTY (`EXIT 78`) unless paired `--signer` + `--sign-key` are supplied or the file already carries at least one active, scope-eligible `Approve` maintainer SSHSIG (`cortex_sigs` or legacy scalar `cortex_sig`/`cortex_signer`) verified against its current canonical digest (explicitly allowing `1/N` pre-signed `PendingQuorum` and `N/N` sealed team ADRs to sync locally without re-signing).
- **Verification contract:** Upon human approval, update `adr_stamp_cmd_tests.rs` (replacing the pre-existing test assertion that permitted unsigned team DB-sync without `--signer`/`--sign-key`) and add unit/integration tests covering: (1) solo `balanced` lockfile (`high_risk quorum = 2`, `two_way_door quorum = 1`) permitting `ExistingHumanVerifiedUnchanged` recovery in **both** `enforce_solo_db_verdict_quorum` and `sync_and_approve_locally_stamped_adr_from_raw` for a `two_way_door` `Decision` without `ADR_SYNC_DOWNGRADE`, while rejecting `one_way_door`, `Axiom`, `Constitutional`, and any `RestampHumanVerified` (`EXIT 78`); (2) team `quorum_two_way_door = 1, quorum_one_way_door = 2` re-syncing an unchanged 1-sig `two_way_door` `Decision` without `ADR_SYNC_DOWNGRADE`; (3) team default DB-sync rejecting an unsigned `PROVISIONAL` draft, a `Veto`-only file, and a modified `--allow-restamp` file without `--signer`/`--sign-key` (`EXIT 78`, zero SQLite/Markdown writes); and (4) team default DB-sync succeeding without `--sign-key` when the staged file already carries a current-digest verified `Approve` SSHSIG (both `1/N` `PendingQuorum` `cortex_sigs`, `N/N` `cortex_sigs`, and legacy scalar `cortex_sig`/`cortex_signer`).
