---
uid: ADR-20261225-3CBE7C
title: "Default SQLite synchronization for cortex adr stamp --staged, explicit stateless --no-db mode, and DB-before-Markdown commit ordering"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-25
review_horizon_days: 180
amends:
  - ADR-0006
  - ADR-0022
  - ADR-20261215-2C9408
  - ADR-20261223-80D037
assumptions:
  - "Interactive local human sealing targets the active `$CORTEX_HOME/cortex.sqlite` (falling back to `$HOME/.cortex/cortex.sqlite`) read by `cortex serve` and `cortex adr health`."
  - "Multi-maintainer Git-only co-signing and headless non-DB workflows remain supported via explicit `--no-db` rather than implicit omission of `--db`."
revisit_if:
  - "Online daemon recall (`cortex serve`) adopts automatic verified synchronization of signed Git ADRs directly from `docs/adr/`."
  - "CORTEX-OS replaces per-host `$CORTEX_HOME/cortex.sqlite` with strictly per-repository embedded storage."
path_globs:
  - crates/cortex-cli/src/cli/args_adr.rs
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/adr.rs
  - crates/cortex-cli/src/commands/adr_cmd.rs
  - "crates/cortex-cli/src/commands/adr_stamp_*.rs"
  - crates/cortex-cli/src/commands/adr_sync.rs
  - crates/cortex-cli/src/commands/adr_sync_guard.rs
  - crates/cortex-cli/src/commands/adr_review_card.rs
  - crates/cortex-cli/src/commands/common.rs
  - crates/cortex-cli/src/runtime_init.rs
  - crates/cortex-cli/src/harnesses/skills_templates.rs
  - crates/cortex-cli/src/harnesses/git_hooks.rs
  - crates/cortex-cli/src/mcp_prompts.rs
risk_tags:
  - governance
  - security
  - cli
  - storage
  - one_way_door
cortex_stamp: 9b2381e2fe1b1263487cd6d8ca46e84577d32c5d3a84e2a50a52ddfce2ab56be
stamped_blake3: 9b2381e2fe1b1263487cd6d8ca46e84577d32c5d3a84e2a50a52ddfce2ab56be
stamped_at: 2026-12-25T12:20:06.402302000Z
cortex_bound_blake3: 4b0837912a4a45677ae952f4531d4fa81a476da6a221bbddc8df6422173276ce
---

# ADR-20261225-3CBE7C: Default SQLite Synchronization for `cortex adr stamp --staged`, Explicit Stateless `--no-db` Mode, and DB-Before-Markdown Commit Ordering

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_bound_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` CLI and commit-ordering contract for `cortex adr stamp --staged` (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `PRAGMA user_version = 6` unchanged; `0` `CXSNAP37`, `policy.lock.json` `"1.3"`, `managed.lock.json`, UDS `PROTOCOL_VERSION`, or `cortex-admin` DTO changes; `0` new external crates; `0` `unsafe` outside `crates/cortex-sys`; `0` edits to previously sealed `docs/adr/*.md` files or archived digests in `crates/cortex-cli/assets/historical_template_hashes.json`). Narrowly amends `ADR-0006` (§2), `ADR-0022` (§1–§2), `ADR-20261215-2C9408` (§2.4, §3.2), and `ADR-20261223-80D037` (§5). CLI surfaces and workflows of other `cortex adr` subcommands remain unchanged; shared canonical default-DB detection (`common.rs`) and bare-relative `--db` sibling `events.sqlite` resolution (`adr_cmd.rs`) harden all callers uniformly.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261225-3CBE7C`, `active_pack_ids: ["rust-governance-kernel"]`, anchored to `AX-002`, `AX-005`, `ADR-0022`, `ADR-20261215-2C9408`, `ADR-0005` -> `ADR-20261223-80D037`, SCIP caller `crates/cortex-cli/src/bootstrap.rs`, and SCIP dependency `crates/cortex-admin/src/dto.rs`). Answered in [Steelman Coverage](#steelman-coverage).

## Context

Previously, `cortex adr stamp --staged` overloaded omitting `--db <PATH>` to mean Git-only stamping (`StatelessZeroDb`), while full sealing required manually passing `--db ~/.cortex/cortex.sqlite`. End-to-end inspection identified five structural hazards:

1. **Silent half-seal and harness invisibility:** Running `cortex adr stamp --staged` rewrites and re-stages the file as `HUMAN_VERIFIED` while writing nothing to `cortex.sqlite` and skipping `/dev/tty` PIN confirmation, Pre-Seal Review Cards, and DB collision preflight. Because online `cortex serve` recall reads SQLite/RCU exclusively with no automatic `docs/adr/` sync, the ADR is invisible to every online harness and triggers `ADR_SYNC_DRIFT` in `cortex adr health`. In solo repositories without `_genesis/maintainers.toml`, passive `md_sync` downgrades unsigned BLAKE3-stamped ADRs lacking prior SQLite HITL lineage to `PROVISIONAL` (`AX-002`, `ADR-0004`, `ADR-20261223-80D037`) and stateless offline fallback skips ADR scanning entirely — leaving solo no-DB stamped ADRs invisible both online and offline. Team signed ADRs suffer an online/offline inversion (invisible while `cortex serve` runs, visible only when offline).
2. **Hardcoded `~/.cortex/cortex.sqlite` drift and bypassed guards:** Documenting `--db ~/.cortex/cortex.sqlite` diverges from `$CORTEX_HOME/cortex.sqlite` whenever `CORTEX_HOME` is customized. `open_local_cli_engine_in_cortex_home` computes `is_default_db` from `explicit_db.is_none() && targets_default_home` rather than canonical target equality, bypassing `check_local_cli_embedder_db_thrash` on explicit `--db ~/.cortex/cortex.sqlite`; `canonical_db_target` fails on bare-relative paths (empty parent); and `DB_THRASH_GUARD` runs before `guard_default_db_migration_while_daemon_active` using a raw SQLite open. Separately, bare-relative `--db <filename>` splits `ADR_STAMP` (`$CORTEX_HOME/events.sqlite`) from `ADR_SYNC_*` (`<cwd>/events.sqlite`), and first-time default-DB stamps silently drop `ADR_STAMP` when `resolve_audit_events_db_if_available(None)` runs before `cortex.sqlite` exists.
3. **Impure `StatelessZeroDb` side effects:** Without `--db`, `adr stamp` still calls `resolve_workspace_namespace` (creating `<common_git_dir>/cortex/ws_cap.token`) and opens `$CORTEX_HOME/events.sqlite` via `AuditLedgerStore`, contradicting `0`-SQLite-open guarantees.
4. **Markdown-before-DB failure asymmetry:** On the DB-sync path, `stamp_verified_adr_batch_with_sig` mutates and re-stages disk files *before* opening `CortexEngine` or syncing SQLite, leaving staged `HUMAN_VERIFIED` files on disk whenever downstream DB/migration/authority checks fail.
5. **Inconsistent pre-seal gates on the Git-only branch:** Omitting `--db` skips `ensure_registry_has_active_maintainers`, omits solo `policy.lock.json` quorum-floor and registry/signing-key checks enforced by `verify_local_human_verified_adr`, and exempts modified sealed ADRs from `--allow-restamp` when `--sign-key` is supplied.

## Decision

### 1. Default SQLite Synchronization & Explicit `--no-db` CLI Contract (`args_adr.rs`, `cli.rs`)

1. **Flip Default to Full Sealed Sync:** `cortex adr stamp --staged` (without `--no-db`) resolves `target_db` upfront before `/dev/tty` acquisition: explicit `--db <PATH>`, or canonical `$CORTEX_HOME/cortex.sqlite` (falling back to `$HOME/.cortex/cortex.sqlite` via `try_resolve_cortex_home_dir`, failing closed `EXIT 64` before `/dev/tty` if both are unset — never silently falling back to `/tmp/cortex-home-uid-*`). For explicit `--db <PATH>` when both `CORTEX_HOME` and `HOME` are unset, `open_local_cli_engine_in_cortex_home` uses the UID-scoped fallback home (`uid_scoped_fallback_cortex_home`, never CWD or shared `/tmp`, preserving `ADR-0007` §2.3). Passing `Some(&target_db)` uniformly through `HumanTty::acquire_for_db`, `preflight_db_collisions_readonly`, `build_stamp_review_card_lines`, and `verify_staged_adrs_and_governance_post_pin`, the command runs the full human seal: non-subagent ancestry verification, `policy.lock.json` / `_genesis/maintainers.toml` `O_NOFOLLOW` verification, `_cortex/adr.lock` quarantine and preflight lint, active-maintainers and policy/key parity checks, `/dev/tty` acquisition (action label `cortex adr stamp --staged`), zero-sidecar read-only collision preflight, lossless `<U+XXXX>`-escaped Pre-Seal Adversarial Review Card (`---- Pre-Seal Adversarial Review Card (cortex adr stamp --staged) ----`) + 4-digit CSPRNG PIN, post-PIN TOCTOU verification, DB-before-Markdown sync, snapshot persistence, default-DB daemon WAL notification, disk stamping + `git add`, and `events.sqlite` `ADR_STAMP` recording.
2. **Add Human-Only `--no-db` Flag (`ADR-0022` Narrow Amendment):** Add `#[arg(long = "no-db", conflicts_with = "db")] pub no_db: bool` (default `false`, zero Clap aliases) to `AdrSubcommand::Stamp`. Passing both `--no-db` and `--db` fails closed in Clap (`EXIT 64`). `AdrSubcommand::Stamp` stays unconditionally `MutatingForbidden` in `ADR-0022` shell classification and retains binary `ensure_human_non_subagent_process`.
3. **Updated `CommandInitPolicy` (`ADR-0006` §2 Narrow Amendment):** `AdrSubcommand::Stamp { no_db: true, .. }` -> `StatelessZeroDb`; `no_db: false` -> `LazyStatefulAllowed`.

### 2. Strict Zero-DB, Zero-Sidecar Purity & Policy Parity for `--no-db`

When `--no-db` is explicitly supplied (`StatelessZeroDb`):

1. **Literal Zero SQLite Opens (`ADR-20261223-80D037` §5 Narrow Amendment):** Skip `AuditLedgerStore::open` (`audit_events_db = None`). Regardless of `CORTEX_HOME` or existing `cortex.sqlite`, `--no-db` performs strictly `0` SQLite opens (`cortex.sqlite`, `cortex_code.sqlite`, `events.sqlite`) and `0` ML model loads.
2. **Zero `.git/cortex/` Writes:** Skip `resolve_workspace_namespace`, avoiding `.git/cortex/` or `ws_cap.token` creation.
3. **Uniform Governance & `verify_local_human_verified_adr` Parity (`adr_stamp_preflight.rs`):**
   - Enforce `ensure_registry_has_active_maintainers` identically in default and `--no-db` modes (`EXIT 78`).
   - Enforce solo `policy.lock.json` quorum floor (`effective_quorum_floor > 1` for `one_way_door` or `node_type: AXIOM` when `_genesis/maintainers.toml` is absent) identically in both modes (`EXIT 78`).
   - Enforce registry/signing-key consistency: with `_genesis/maintainers.toml` active under `--no-db`, require `--signer` and `--sign-key` (`EXIT 78` if omitted) so team stateless stamps always carry a cryptographic Ed25519 SSHSIG trail in Git rather than writing unsigned `HUMAN_VERIFIED` files rejected by `cortex adr lint` / `cortex adr health`; without `_genesis/maintainers.toml`, reject `--sign-key` (`EXIT 78`) in both modes so unverifiable signatures are never written.
   - Enforce `--allow-restamp` uniformly for modified sealed `HUMAN_VERIFIED` ADRs in both modes, removing the `--sign-key` bypass while preserving `is_unchanged_team_denied` for unchanged pending-quorum co-signing.
   - Preserve read-only lifecycle warning (`warn_if_restamped_uids_in_ledger` on `_cortex/adr_lifecycle.json`, `0` SQLite opens) on `--allow-restamp` in both modes.
4. **Operator Visibility Notice:** Emit a concise stderr notice stating SQLite was not synced and online `cortex serve` / harnesses will not observe the ADR until synced without `--no-db`.

### 3. DB-Before-Markdown Commit Ordering, Canonical DB Guards & Daemon Coherence

When `no_db == false` (default or explicit `--db <PATH>`):

1. **Two-Stage Preparation, Pre-Validated Authority & DB-Before-Markdown Write Order (`adr.rs`, `adr_stamp_cmd.rs`, `adr_sync.rs`):**
   - Split in-memory preparation (`prepare_stamped_adr_batch_with_sig`: frontmatter, digests, UID uniqueness, optional SSHSIG — `0` disk writes) from disk mutation (`write_and_stage_stamped_adr_batch`: atomic `O_NOFOLLOW` write of all files first, then `git add` of all files, returning distinct write-phase vs. `git add`-phase errors). Map `PermissionDenied` / `ELOOP` / `POLICY_TAMPER_DETECTED` uniformly to `EXIT 78`.
   - Pre-validate batch-wide authority before PIN: in solo repos, fail closed (`EXIT 78`) whenever `policy.lock.json` `effective_quorum_floor > 1` applies either to staged frontmatter (`one_way_door` / `AXIOM`) OR to existing SQLite collision verdicts (`ExistingHumanVerifiedUnchanged`, `RestampHumanVerified`, or `PromoteProvisional` with high-risk existing node).
   - Preflight `verify_no_symlink_chain_full` on the target `events.sqlite` path **before** opening `CortexEngine` or mutating SQLite/disk (`EXIT 78` on tamper with zero writes).
   - Commit order: (a) `open_local_cli_engine` (mapping `POLICY_TAMPER_DETECTED` to `EXIT 78`), resolving authoritative `events.sqlite` from the opened connection (`resolve_events_db_path_for_conn`, fallback `resolve_audit_events_db_if_available(Some(&target_db))`); (b) per-file transactional SQLite sync (`ADR_SYNC_*`), reusing an existing `PENDING` `PromoteTeachRule` mutation for `(namespace, uid, rev_seq)` on unmet-quorum `PromoteProvisional` retries (`INSERT OR IGNORE` on `hitl_approvals`, zero duplicate `PENDING` rows); (c) `engine.persist_snapshot()` (stderr warning on failure), drop `CortexEngine`, and call `notify_running_daemon_wal_sync` if `target_db` canonically matches the default DB; (d) `write_and_stage_stamped_adr_batch`; (e) append `ADR_STAMP` to connection-resolved `events.sqlite` per stamped file (`EXIT 78` on error), preventing phantom audit entries on disk failure (matching `adr supersede` and `adr amend`).
   - **Failure & Recovery Semantics:** Failures in (a)–(b) on the first file leave Markdown and Git index untouched. On multi-file partial SQLite commit (file `k >= 1` fails after earlier commits), persist snapshot best-effort, drop engine, notify daemon WAL if default DB, and report committed vs. failed UID(s) in stderr so the operator can fix/unstage the failed file and re-run with the original flags. If (d) fails on file write, advise re-running the **exact original command** (preserving `--allow-restamp`/`--signer`/`--sign-key`/`--db`): new/unchanged ADRs hit `ExistingHumanVerifiedUnchanged`, modified sealed ADRs complete with `--allow-restamp`, team `1/N` retries reuse the existing `PENDING` mutation, and team `1/N` `--allow-restamp` follows `ADR-20261223-80D037` `H8` downgrade (`PROVISIONAL`) until quorum is restored. If (d) fails on `git add` after disk writes succeeded, list the stamped paths and instruct `git add <paths>` directly (avoiding `PARTIAL_STAGING_DETECTED`).
2. **Canonical Default-DB Detection, Safe Guard Ordering & Daemon Notification (`common.rs`, `adr_stamp_cmd.rs`):**
   - Anchor relative paths to `cwd` and normalize empty `parent()` to `"."` in `canonical_db_target` and `open_local_cli_engine_in_cortex_home` `parent_dir`, while rejecting empty, `:memory:`, directory, and symlinked leaf DB targets (`POLICY_TAMPER_DETECTED` on symlink) in `resolve_cortex_db_path`.
   - Compute `is_default_db` from canonical target equality and Unix `(dev, ino)` inode equality against `$CORTEX_HOME/cortex.sqlite` (catching hardlinks, leaf symlinks, and APFS case variants, while yielding `false` when `CORTEX_HOME`+`HOME` are unset under explicit `--cortex-home`/`--db`), closing `DB_THRASH_GUARD` bypasses for `--db ~/.cortex/cortex.sqlite` and `--cortex-home <alt> --db ~/.cortex/cortex.sqlite`.
   - Execute `guard_default_db_migration_while_daemon_active(&db_path)?` *before* embedder resolution and `DB_THRASH_GUARD`, and open `db_path` inside `DB_THRASH_GUARD` via `open_sqlite_readonly_wal_safe(&db_path, current_euid(), false)` (`O_NOFOLLOW`, zero `-shm`), failing closed on `Tamper`, `Unreadable`, `SandboxRestricted`, and `read_cortex_meta` errors.
   - Invoke `notify_running_daemon_wal_sync` whenever `target_db` canonically matches the default DB (matching the daemon WAL notification pattern of `adr supersede|amend|review|conflict|revoke` while also covering explicit `--db` targeting `$CORTEX_HOME/cortex.sqlite`).
3. **Bare-Relative `--db` Sibling Resolution (`adr_cmd.rs`):** Accept non-empty explicit paths with a `file_name()` in `resolve_audit_events_db_if_available`, mapping empty `parent()` to `"."` (`./events.sqlite`) instead of falling through to `CORTEX_HOME`/`HOME`.
4. **Transparent Sync Outcome Reporting (`adr_sync.rs`, `adr_stamp_cmd.rs`):** Return typed `AdrSyncOutcome` (`Promoted`, `Refreshed`, `Unchanged`, `PendingQuorum`, `DowngradedPendingQuorum`) and explicitly report `PendingQuorum` and `H8` `DowngradedPendingQuorum` UIDs.

### 4. Template, Prompt & Documentation Parity (`ADR-0001`, `ADR-0018`)

- Update managed templates (`SKILL_CORTEX_ADR_MD` in `crates/cortex-cli/src/harnesses/skills_templates.rs`, `CURSOR_ADR_MDC <= 2048 B` in `crates/cortex-cli/src/harnesses/git_hooks.rs`) and MCP prompts (`crates/cortex-cli/src/mcp_prompts.rs`) to standardize on `cortex adr stamp --staged` (removing hardcoded `--db ~/.cortex/cortex.sqlite` and colliding `cortex decide + cortex adr stamp` guidance; documenting `--no-db` strictly for stateless Git-only co-signing and `--db <PATH>` as custom override).
- Align living docs (`docs/features-and-cli-guide.md`, `docs/epistemic-acceptance-gates.md` including correcting its `HUMAN_VERIFIED` sensitivity default description for `adr stamp`, `docs/product-overview-and-getting-started.md`, `docs/team-and-multi-discipline-governance.md`, and `docs/README.md`) as `two_way_door` SSOT parity alongside immutable archived release digests in `crates/cortex-cli/assets/historical_template_hashes.json`.

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0006`** (§2) | Reclassifies `AdrSubcommand::Stamp`: `no_db: true` is `StatelessZeroDb` (literally `0` SQLite opens incl. `events.sqlite`); `no_db: false` is `LazyStatefulAllowed`. | Three-tier runtime capability guard, `PreToolUse` `EventsStore` exemption, triple-target neural runtime, `#![forbid(unsafe_code)]` outside `crates/cortex-sys`. |
| **`ADR-0022`** (§1, §2) | Adds human-only `--no-db` (`conflicts_with = "db"`, zero aliases) on `AdrSubcommand::Stamp`, preserving `MutatingForbidden` and recursive Clap parity. | `READ_ONLY_SAFE_SPECS` allowlist, `!infer_subcommands`/`!infer_long_args`, zero aliases, shell redirection/expansion blocks, binary `/dev/tty` checks. |
| **`ADR-20261215-2C9408`** (§2.4, §3.2) | Replaces managed ADR skill command guidance (§2.4) and default stamping workflow (§3.2) so `cortex adr stamp --staged` syncs the resolved default DB, adds `--no-db`, adopts DB-before-Markdown ordering, and enforces `--allow-restamp` uniformly across default and `--no-db`. | `ADR-YYYYMMDD-<6HEX>` identity, `new-id`, `suggested_adr_uid`, `ADR_UID_COLLISION:` state machine, canonical stored-body trailers, `_cortex/adr.lock` precedence, `CURSOR_ADR_MDC <= 2048 B`, post-stamp `one_way_door`/`shareable` defaults. |
| **`ADR-20261223-80D037`** (§5) | Extends §5's narrow file-only `StatelessZeroDb` audit-ledger exemption to explicit `cortex adr stamp --staged --no-db`, requiring `ADR_STAMP` + `ADR_SYNC_*` on all default and `--db` stamps. | Composite `UNIQUE(namespace, uid)`, `scip_meta(namespace)`, `PRAGMA auto_vacuum = INCREMENTAL`, atomic `H8` downgrade, `relay_sync` immunity, typed `ApprovalAttestation`, fail-closed `BLAKE3` `AuditLedgerStore` elsewhere. |

## Alternatives Considered

1. **Keep Bare `cortex adr stamp --staged` Git-Only and Add `--sync`:** Rejected — keeps the shortest command as a silent half-seal skipping `/dev/tty`, breaking online recall, triggering `ADR_SYNC_DRIFT`, and unhealable by `md_sync` in solo repos.
2. **Keep `events.sqlite` Opens Inside `--no-db`:** Rejected — contradicts `StatelessZeroDb`'s zero-SQLite-open contract and implicitly creates `CORTEX_HOME` state during Git-only stamping.
3. **Auto-Sync `docs/adr/` Inside `cortex serve`:** Rejected (`AX-002`, `ADR-0004`) — passive daemon ingestion cannot promote unkeyed solo Markdown ADRs to `HUMAN_VERIFIED` without physical `/dev/tty` confirmation.
4. **Retain Markdown-Before-DB Ordering:** Rejected — DB/migration/authority failures mutate staged Git files without SQLite state; DB-before-Markdown fails cleanly with zero working-tree mutations, avoids phantom `ADR_STAMP` entries, and gives deterministic recovery (`ExistingHumanVerifiedUnchanged` / `--allow-restamp` / reused `PENDING` mutation / `git add <paths>`).

## Steelman Coverage

Counter-thesis (`AX-002`, `ADR-0022`, `ADR-20261215-2C9408`, `ADR-0005` -> `ADR-20261223-80D037`) and live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: AX-002]` Zero agent/subagent self-approval** | Defaulting to DB-synced sealing strengthens `AX-002`: `/dev/tty` Pre-Seal Review Cards, 4-digit PIN, post-PIN TOCTOU verification, and `ADR-0004` M-of-N SSHSIG quorum run by default. Both default and `--no-db` stay `MutatingForbidden` (`ADR-0022`) and enforce `ensure_human_non_subagent_process` (`EXIT 78`), active-maintainers, solo quorum parity, registry/key parity, and uniform `--allow-restamp`. |
| **`[2: AX-005]` Zero premature abstractions & N-1 compatibility** | Fixes five observed production defects with one boolean flag (`--no-db`) and zero new frameworks. Preserves `0` SQLite DDL (`3.6.0`, `user_version = 6`), `CXSNAP37`, `policy.lock.json` (`1.3`), or `managed.lock.json` schema changes and untouched `historical_template_hashes.json`. |
| **`[3: ADR-0005 -> ADR-20261223-80D037]` Storage isolation, `H8`, `ApprovalAttestation`, `AuditLedgerStore`** | Preserves `(namespace, uid)` isolation, atomic `H8` downgrade, and typed `ApprovalAttestation` verbatim. Under `--no-db`, team repos require verified Ed25519 SSHSIGs (`--signer` + `--sign-key`, making Git history + SSHSIG the immutable audit trail), while solo `--no-db` carries zero recall/enforcement authority in `cortex serve`, `md_sync`, or `stateless_fallback` until sealed interactively via `/dev/tty` without `--no-db` (`ADR-0022` denies agent invocation). On default/`--db`, pre-commit `events.sqlite` symlink checks, post-write `ADR_STAMP`, and connection-derived `events.sqlite` strengthen audit integrity. |
| **`[rust-governance-kernel #1]` Symlink / `O_NOFOLLOW` / `fstat` / parameterized SQL** | Preserves `O_NOFOLLOW` reads/writes, `ELOOP` -> `EXIT 78`, pre-commit DB and `events.sqlite` full symlink checks, zero-sidecar collision preflight and `DB_THRASH_GUARD` via `open_sqlite_readonly_wal_safe(..., false)`, `POLICY_TAMPER_DETECTED` -> `EXIT 78` on engine open, and parameterized SQL. |
| **`[rust-governance-kernel #2]` Anti-self-approval without `/dev/tty` or `SSHSIG`** | Default requires `/dev/tty` PIN, enforces quorum-1 unsigned-TTY closure with `_genesis/maintainers.toml`, requires `--signer` + `--sign-key` on team `--no-db`, and surfaces `PendingQuorum` / `DowngradedPendingQuorum` explicitly. |
| **`[rust-governance-kernel #3]` Fail-closed `cloud_llm` & zero `local_only` leaks** | Preserves post-stamp `shareable` default with `/dev/tty` review-card visibility highlight (`ADR_OMITTED_SENSITIVITY` on `--no-db`), never emits `local_only` to stdout/cloud envelopes, and aligns `docs/epistemic-acceptance-gates.md`. |
| **`[rust-governance-kernel #4]` Zero `unsafe`, `CommandInitPolicy`, `<= 500/800` LOC** | Zero `unsafe` outside `crates/cortex-sys`; `--no-db` achieves literal `0` SQLite opens and `0` `.git/cortex/` writes; stamp orchestration extracts from legacy `crates/cortex-cli/src/commands/adr_cmd.rs` into sibling `adr_stamp_cmd.rs` keeping `adr_stamp_cmd.rs`, `common.rs`, `adr_sync.rs`, and `adr_stamp_preflight.rs` strictly within non-test LOC ceilings. |
| **`[rust-governance-kernel #5]` N-1 schemas, lockfiles & archived hashes** | Zero schema/lockfile drift; `CURSOR_ADR_MDC <= 2048 B`; untouched `historical_template_hashes.json`; `check-historical-hashes` and `docs-ssot-check` stay green. |
| **`[SCIP 1-hop]` `crates/cortex-cli/src/bootstrap.rs` & `crates/cortex-admin/src/dto.rs`** | Adding `no_db: bool` exclusively on `AdrSubcommand::Stamp` leaves `BootstrapArgs`, `Commands::Bootstrap`, and `cortex-admin` DTOs untouched. |

## Consequences

- **One-way-door commitments:** `cortex adr stamp --staged` resolves `target_db` upfront (`--db` or `$CORTEX_HOME/cortex.sqlite` / `$HOME/.cortex/cortex.sqlite`, failing closed before `/dev/tty` if both env vars are unset) under `LazyStatefulAllowed` with Pre-Seal Review Card, 4-digit PIN, zero-sidecar collision preflight, pre-commit `events.sqlite` symlink verification, DB-before-Markdown ordering (`SQLite + ADR_SYNC_* -> snapshot + daemon WAL notify -> atomic Markdown write + git add -> ADR_STAMP`), reused `PENDING` mutations on team `1/N` retry, explicit `PendingQuorum`/`DowngradedPendingQuorum` reporting, canonical `is_default_db` `DB_THRASH_GUARD` (after migration guard via `open_sqlite_readonly_wal_safe`), and bare-relative `--db` sibling `events.sqlite` resolution. Explicit `--no-db` (`conflicts_with = "db"`, zero aliases, `MutatingForbidden`) runs under `StatelessZeroDb` with literally `0` SQLite opens, `0` `.git/cortex/` writes, uniform active-maintainers + solo quorum + registry/key parity, uniform `--allow-restamp`, and preserved lifecycle ledger warnings.
- **Migration & ergonomics:** Headless/Git-only co-signers pass `--no-db` explicitly (with `--signer` + `--sign-key` in team repos); human operators seal and sync into live daemon recall in one command (`git add <adr> && cortex adr stamp --staged`) honoring `CORTEX_HOME`.
- **Verification contract:** Verify via unit/integration suites: (1) Clap & `ADR-0022` parity (`--no-db` boolean/zero aliases, `--no-db`+`--db` `EXIT 64`, `StatelessZeroDb` iff `no_db`, `MutatingForbidden`); (2) default `cortex adr stamp --staged` honors `CORTEX_HOME`/`HOME`, fails closed pre-TTY if both unset, renders review card + PIN, syncs SQLite/RCU/snapshot/daemon WAL/`ADR_STAMP` (incl. first stamp), and yields `0` `ADR_SYNC_DRIFT`; (3) `--no-db` writes `0` SQLite files and `0` `.git/cortex/` files, enforces active maintainers, solo `quorum > 1`, team `--sign-key`, solo no-`--sign-key` (`EXIT 78`), and uniform `--allow-restamp` (`EXIT 64`); (4) DB-before-Markdown leaves `.md` untouched on DB/authority/tamper failure, emits `0` phantom `ADR_STAMP` on disk failure, deduplicates `PENDING` mutations on `1/N` retry, surfaces `PendingQuorum`/`DowngradedPendingQuorum`, and separates `WriteFailed`/`GitAddFailed` recovery; (5) canonical `is_default_db` enforces `DB_THRASH_GUARD` on explicit/bare-relative default DBs, orders migration guard first, and maps bare-relative `--db foo.sqlite` to `./events.sqlite`; (6) `docs-ssot-check`, `check-historical-hashes`, `check-modularity`, `--no-default-features`, and `clippy -D warnings` pass.
