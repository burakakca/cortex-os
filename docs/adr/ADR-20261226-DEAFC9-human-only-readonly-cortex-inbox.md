---
uid: ADR-20261226-DEAFC9
title: "Human-only strictly read-only cortex inbox (SqliteOnlyZeroModel, MutatingForbidden, zero-sidecar reads)"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-26
review_horizon_days: 180
amends:
  - ADR-0022
  - ADR-0006
assumptions:
  - "Existing SQLite Schema v6 (`3.6.0`, `PRAGMA user_version = 6`), `CXSNAP37`, `policy.lock.json` (`1.3`), `managed.lock.json`, and UDS `PROTOCOL_VERSION` remain frozen with zero migrations."
  - "`cortex inbox` aggregates private operator-only queues (`local_only` pending HITL rules, Tier-2/2B grant targets, unstamped `PROVISIONAL` ADRs, and raw unpromoted user-transcript shadow candidates) and therefore stays unconditionally `MutatingForbidden` in agent shells alongside binary OS process-ancestry quarantine."
  - "All write/approval actions remain strictly delegated to existing `/dev/tty` PIN-attested commands (`cortex approve`, `cortex reject`, `cortex grant approve|review|revoke`, `cortex adr stamp`, `cortex consolidate --stage-shadow|--dismiss-shadow`); `cortex inbox` never mutates governance state."
revisit_if:
  - "A future workflow requires an agent-callable read-only pending-count summary outside `cortex status`, which would require a separate `cloud_llm`-redacted `ADR-0022` amendment rather than exposing `cortex inbox`."
  - "Additional operator approval queues outside `pending_hitl_mutations`, `$CORTEX_HOME/grants/`, `docs/adr/` (`_cortex/decisions/`), and `shadow_rule_candidates` are introduced and need strict read-only zero-sidecar parity."
path_globs:
  - crates/cortex-cli/src/cli.rs
  - crates/cortex-cli/src/cli/args_daemon.rs
  - crates/cortex-cli/src/commands/mod.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy_table.rs
  - crates/cortex-cli/src/harnesses/tests/adr0022_cli_governance.rs
risk_tags:
  - security
  - governance
  - cli
  - one_way_door
cortex_stamp: 2a490a95ff7239776b3256892cad4fc6a10ddd56ddcab5d0d9bfda248288b7bf
stamped_blake3: 2a490a95ff7239776b3256892cad4fc6a10ddd56ddcab5d0d9bfda248288b7bf
stamped_at: 2026-12-26T09:09:51.678895000Z
cortex_bound_blake3: 365bb75b80ba5d3befdc4a191422dbf6fa7e9187a0496fce8e1b88872be55f79
---

# ADR-20261226-DEAFC9: Human-Only Strictly Read-Only `cortex inbox` (`SqliteOnlyZeroModel`, `MutatingForbidden`, Zero-Sidecar Reads)

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` operator-CLI governance and runtime-capability amendment to `ADR-0022` (§1–§2) and `ADR-0006` (§2) (`0` SQLite DDL migrations — `CORTEX_SCHEMA_VERSION = "3.6.0"`, `PRAGMA user_version = 6` unchanged; `0` `policy.lock.json` or `managed.lock.json` schema changes; `0` new external Cargo dependencies; `0` `unsafe` code outside `crates/cortex-sys`; `0` relaxation of agent-shell `MutatingForbidden` boundaries; `0` edits to sealed `ADR-0022`, `ADR-0006`, or any other sealed ADR). Presentation layout details (table alignment, TTY colors, prose phrasing) and grouped `cortex --help` ergonomics remain `two_way_door` concerns outside this contract.
- **Steelman:** Anchored to `AX-001`..`AX-005`, `ADR-0006`, `ADR-0009`, `ADR-0022`, `ADR-0027`, `ADR-20261223-44AC36`, `ADR-20261223-812C58`, and `ADR-20261226-DFBCAB`, audited via `cortex adr lint`, `cortex adr health`, and independent unprimed adversarial review passes prior to sealing. Every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Human operators currently must invoke four separate commands across distinct storage layers to see every governance item awaiting their review in a workspace:

1. Pending HITL rule/decision mutations (`pending_hitl_mutations` in `cortex.sqlite`, normally inspected via `cortex tui` or `cortex ui`).
2. Pending Tier-2 access requests and overdue `--permanent` standing grants (`$CORTEX_HOME/grants/`, normally inspected via `cortex grant list` or `cortex doctor`).
3. Unstamped `PROVISIONAL` ADRs (`docs/adr/**/*.md` and `_cortex/decisions/**/*.md`, surfaced across `cortex status` and `cortex doctor`).
4. Corroborated (`hits >= 2`) active unpromoted shadow candidates (`shadow_rule_candidates` in `cortex.sqlite`, inspected via `cortex consolidate`).

Introducing a unified top-level `cortex inbox` subcommand creates three irreversible (`one_way_door`) security and runtime boundaries that must be locked before implementation:

- **Agent-Shell Exfiltration Risk (`ADR-0022`, `AX-003`):** Aggregating unpromoted HITL rule drafts (`local_only` bodies), Tier-2/2B grant request targets (potentially including break-glass secret file paths), unstamped `PROVISIONAL` ADRs, and raw user-transcript shadow candidates in a single command creates a high-value privacy target if callable from coding-agent or subagent shells.
- **Hidden Write Side-Effects & Fallback Traps on Read-Only Flows (`ADR-0006`, `ADR-20261223-812C58`, `AX-001`):** Calling `resolve_workspace_namespace()` creates `.git/cortex/ws_cap.token`; calling `resolve_cortex_home_dir()` silently falls back to `/tmp/cortex-home-uid-<euid>` when `CORTEX_HOME` and `HOME` are unset (violating `ADR-20261223-812C58` zero-`/tmp` grant-store isolation); calling `SqlitePool::open_cortex_readonly()` can create `-shm` sidecars on cold WAL databases; and opening a database with a hot `-journal` rollback file under `?mode=ro&immutable=1` silently reads an unrecovered database.
- **Symlink-Chain, Sidecar, Tamper-Swallowing & Terminal-Spoofing Surfaces (`AX-001`, `AX-003`):** Accepting custom `--workspace`, `--cortex-home`, or `--db` paths without anchored ancestor symlink verification, delegating ADR scans to infallible helpers that silently skip symlinked `.md` files or tampered `_cortex/adr.lock`, or omitting `audit_reauth_store_readonly` weakens fail-closed tamper guarantees, while printing untrusted titles, reasons, paths, or transcript excerpts raw risks ANSI/bidi terminal spoofing or copy-paste command injection.

## Decision

### 1. CLI Surface, Zero Aliases & `ADR-0022` `MutatingForbidden` Registration (`cli.rs`, `args_daemon.rs`, `cortex_cli_policy_table.rs`, `cortex_cli_policy.rs`)

Register a new top-level `Commands::Inbox(InboxArgs)` subcommand named `"inbox"`:

- **Zero Aliases & Zero Short Flags (`ADR-0022` §2.5):** Declare zero Clap subcommand aliases, zero flag aliases, zero short flags (other than built-in `-h`/`--help`), zero positional operands, `!is_infer_subcommands_set()`, and `!is_infer_long_args_set()`.
- **Minimal Read-Only Flag Surface (`InboxArgs`):**
  - `--workspace <PATH>`: optional workspace root override (defaults to current working directory).
  - `--db <PATH>`: optional explicit `cortex.sqlite` override (defaults strictly to `<effective_cortex_home>/cortex.sqlite` with zero directory creation).
  - `--cortex-home <PATH>`: optional `$CORTEX_HOME` override for both the grants store (`<effective_cortex_home>/grants`) and default SQLite resolution (`<effective_cortex_home>/cortex.sqlite`). When omitted, resolves strictly via `try_resolve_cortex_home_dir()` (`CORTEX_HOME` else `$HOME/.cortex`), failing closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`) when both `CORTEX_HOME` and `HOME` are unset — **zero `/tmp` fallback** (`ADR-20261223-812C58`).
  - `--json`: emit structured JSON output (compact single-line when piped, pretty on TTY).
  - `InboxArgs` MUST NOT declare any mutating flags (`--approve`, `--reject`, `--stage`, `--dismiss`, `--prune`, `--all-namespaces`, or bypass switches).
- **Unconditional `MutatingForbidden` Classification (`ADR-0022` §1):**
  - Add `&["inbox"]` unconditionally to `MUTATING_FORBIDDEN_CLI_PATHS` in `cortex_cli_policy_table.rs` and NEVER to `READ_ONLY_SAFE_SPECS`.
  - Synchronize `cortex_args_look_mutating` (`cortex_cli_policy.rs`) so unresolved dynamic command words paired with `"inbox"` fail closed even when subsequent arguments contain dynamic shell expansions (e.g., `$(get_bin) inbox $VAR`), alongside `is_forbidden_or_conditional_cortex_subcmd("inbox")`, denying `cortex inbox` unconditionally across shell, quoted/case-folded, wrapped, host-language inline-script, workflow, and PTY-input invocations in all six harnesses (`guard.shell.governance-bypass`, Tier-1 non-grantable).
- **Unconditional Binary Subagent Quarantine (`EXIT 78`):**
  - As the first operation in `run_inbox_cli` — ahead of workspace resolution, `--db`/`--cortex-home` stat checks, SQLite opens, grant-store reads, or ADR scans — unconditionally invoke `ensure_human_non_subagent_process("cortex inbox")`.
  - Any detected `CORTEX_ORIGIN_TRACE_ID` or unverified OS process ancestry (`PeerTraceInspection::FoundTrace` or `PeerTraceInspection::Unverified`) fails closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`), emitting structured JSON error output on `stdout` when `--json` is set.
  - Because `cortex inbox` is strictly read-only, it does NOT require interactive `/dev/tty` PIN entry (matching `cortex consolidate` dry-run and `cortex grant list`), allowing human operators to inspect or pipe `cortex inbox --json` in verified non-subagent local terminals.

### 2. Runtime Capability Tier & Strictly Zero-Sidecar Read-Only Architecture (`ADR-0006` §2)

- **Runtime Capability Tier (`ADR-0006` §2):** Classify `Commands::Inbox(_)` strictly under `CommandInitPolicy::SqliteOnlyZeroModel` (`0` neural model weight loads enforced by `enforce_ml_model_load_allowed`, `0` `CortexEngine` opens, `0` embedder initialization, `0` `snapshot.bin` or `snapshot.key` opens/creations). Although `open_sqlite_readonly_wal_safe` opens `rusqlite::Connection` directly rather than via `SqlitePool::open*`, classifying `Commands::Inbox` as `SqliteOnlyZeroModel` honestly documents its SQLite read capability (distinct from `StatelessZeroDb`) while mechanically forbidding any neural runtime initialization. `cortex inbox` executes offline when `cortex serve` is stopped and when neural weights are absent or `CORTEX_EMBEDDER=none`.
- **Strict Path Validation & Anchored Root-to-Leaf Symlink-Chain Defense (`AX-001`):**
  - Validate `--workspace`, `--cortex-home`, and `--db` up front: reject empty strings, `"${workspaceFolder}"` placeholders, NUL bytes, and `..` (`Component::ParentDir`) traversal fail-closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`).
  - Anchor every relative `--workspace`, `--cortex-home`, and `--db` path to `std::env::current_dir()` first (failing closed if `current_dir()` fails) and walk every ancestor-to-leaf component via `fs::symlink_metadata`:
    - Preserve macOS OS root symlinks (`/tmp`, `/var`, `/etc`); tolerate `NotFound` only on uncreated default leaves (`<effective_cortex_home>`, `<effective_cortex_home>/grants`, default `<effective_cortex_home>/cortex.sqlite`).
    - Route OS sandbox `EPERM` (`is_os_sandbox_eperm_io`) cleanly to `EXIT 77` (`SandboxUnavailable`).
    - Fail closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`) on any user symlink component, `ELOOP`, non-directory ancestor (`ENOTDIR`), or unexpected non-`EPERM` stat failure (never swallowing ancestor metadata errors silently).
  - Require `--workspace` (explicit or `cwd`) to be an existing real non-symlink directory (`EXIT 64` if missing/non-directory; `EXIT 78` if symlink/tamper), then derive its logical namespace strictly via `compute_workspace_namespace_readonly(&workspace)` — NEVER `resolve_workspace_namespace()` — guaranteeing `0` `.git/cortex/ws_cap.token` writes.
- **Zero-Sidecar WAL-Safe & Hot-Journal-Safe SQLite Read (`cortex.sqlite`):**
  - Inspect `<db>-journal` via `fs::symlink_metadata` before opening SQLite:
    - Symlink, non-regular file (e.g. FIFO), foreign EUID, or `ELOOP` -> fail closed `POLICY_TAMPER_DETECTED` (`EXIT 78`).
    - OS sandbox `EPERM` -> `db_status: "sandbox_restricted"` (`EXIT 77`).
    - Existing regular EUID-owned `<db>-journal` (hot unrecovered rollback journal) -> NEVER pass through to `?mode=ro&immutable=1`; fail closed with `0` writes to `db_status: "unreadable"` (`EXIT 64`), advising the operator to recover via `cortex serve`.
  - Open SQLite strictly via `cortex_core::adr_health::open_sqlite_readonly_wal_safe(&db_path, current_euid(), false)` (`allow_shm_create = false`) — NEVER calling `SqlitePool::open_cortex`, `SqlitePool::open_cortex_readonly`, `ensure_private_dir`, or `load_or_create_snapshot_key`:
    - When `-wal`, `-shm`, and `-journal` are all absent, opens via `?mode=ro&immutable=1` (`0` sidecars created).
    - When both `-wal` and `-shm` already exist (live daemon), opens via `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON` (`0` new sidecars created).
    - When `-wal` exists without `-shm` (cold uncheckpointed WAL), `allow_shm_create = false` refuses to create `-shm` (`0` files created) and returns `OpenRoOutcome::Unreadable`, which `cortex inbox` reports explicitly as `db_status: "unreadable"` (`EXIT 64`) alongside surviving flat-file/workspace sections without pretending `0` pending DB items exist.
    - When default `<effective_cortex_home>/cortex.sqlite` is absent (`OpenRoOutcome::Absent`), report clean baseline `db_status: "absent"` (`0` pending HITL items, `0` corroborated shadow candidates, `EXIT 0`). When an explicit `--db <PATH>` override is absent, fail closed with usage error `EXIT 64` so mistyped paths never masquerade as an empty inbox.

### 3. Bounded Four-Queue Read Contract, N-1 Schema Safety, Privacy Invariants & Exit-Code Precedence

All four sections are scoped strictly to the verified workspace, read with `0` disk writes, and serialized through dedicated sanitized inbox DTOs:

1. **Pending HITL Mutations (`pending_hitl_mutations` + `nodes` in `cortex.sqlite`):**
   - Probe `sqlite_master` (`sqlite_table_exists`) and optional v5 columns (`supersedes_uid`, `related_candidates_json`, `hitl_approvals`) before querying so pre-v5 N-1 databases (`AX-005`) degrade gracefully without failing `EXIT 64`.
   - Execute parameterized `rusqlite` `params![]` queries strictly filtering `m.status = 'PENDING'` with identical `INNER JOIN nodes n ON n.namespace = m.target_namespace AND n.uid = m.target_uid` on both the row query and `COUNT(*)` total query, scoped to the workspace namespace boundary (`m.target_namespace = ?1` or sub-namespace prefix `LENGTH(m.target_namespace) > LENGTH(?1) + 2 AND SUBSTR(m.target_namespace, 1, LENGTH(?1) + 2) = (?1 || '::')`, zero `LIKE` wildcard injection), bounded to `<= 256` items with exact `total_count` and `truncated` flag.
   - Surface `stale: bool` (`m.target_rev_seq != n.rev_seq`) and `approvals_count: usize` (when `hitl_approvals` exists).
   - Detect team governance mode read-only via `MaintainersRegistry::load_from_workspace_nofollow(&workspace)` (routing `is_os_sandbox_eperm_io` to `EXIT 77` and failing closed `EXIT 78` on symlink/parse tamper). Emit accurate copy-pasteable commands:
     - Approvable (`PROMOTE_TEACH_RULE`, `DEPRECATE`, `ARCHIVE`) and `!stale`: solo `cortex approve <MUT_ID>` (noting `--sensitivity shareable` for cloud recall on `PROMOTE_TEACH_RULE`) or team `cortex approve <MUT_ID> --reviewer <HANDLE> --sign-key <SSH_KEY>`, alongside `cortex reject <MUT_ID> --reason '<REASON>'` (adding `--signer <HANDLE> --sign-key <SSH_KEY>` in team mode).
     - Stale (`stale == true`) or non-approvable via `cortex approve` (`MODIFY_CONSTITUTIONAL`, `DEMOTE`): recommend `cortex reject <MUT_ID> --reason '<REASON>'` (adding `--signer <HANDLE> --sign-key <SSH_KEY>` in team mode) — never recommend a failing `cortex approve` command.
2. **Pending & Overdue Tier-2 Access Grants (`<effective_cortex_home>/grants/`):**
   - Audit strictly read-only via `audit_grants_store_readonly(&grants_dir, &workspace_ns)` AND `audit_reauth_store_readonly(&grants_dir)` (`ADR-0027` / `DOC-12` parity), plus `list_pending_requests(&grants_dir, &workspace_ns, now_unix)` (zero locks, zero writes, zero directory creation).
   - Discriminate `GrantStoreError::Io` strictly via `is_os_sandbox_eperm_msg(&err.to_string())` -> `grants_status: "sandbox_restricted"` (`EXIT 77`); every non-`EPERM` `GrantStoreError::Io` (including `ELOOP`/`EACCES`) and every `Tampered` / `RollbackDetected` error fails closed `POLICY_TAMPER_DETECTED` (`EXIT 78`).
   - Emit accurate copy-pasteable handoff commands:
     - Tier-2A (`GrantTier::Tier2Grantable`) pending request: `cortex grant approve <REQ_ID>`.
     - Tier-2B (`GrantTier::Tier2SensitiveBreakGlass`) pending request: `cortex grant approve <REQ_ID> --ack-secret-risk`.
     - Overdue `--permanent` standing grant (`is_standing_grant_overdue`): `cortex grant review <GRANT_ID>` (adding `--signer <HANDLE> --sign-key <SSH_KEY>` when `_genesis/maintainers.toml` is active) and `cortex grant revoke <GRANT_ID>`.
   - Serialize exclusively through dedicated sanitized inbox DTOs that strictly omit `PendingGrantRequest.session_id`, `ActiveGrant.mac_hex`, `grants.key`, and `ws_cap.token`.
3. **Unstamped `PROVISIONAL` ADRs (`docs/adr/**/*.md` and `_cortex/decisions/**/*.md`):**
   - Use a dedicated fail-closed `Result`-returning recursive `O_NOFOLLOW` scanner (never silently swallowing symlink/tamper errors):
     - Load `_cortex/adr.lock` (when present) via `AdrLockfile::load_nofollow`, failing closed `EXIT 78` on symlink/non-regular/malformed tamper (and `EXIT 77` on OS sandbox `EPERM`).
     - Verify `docs/adr` and `_cortex/decisions` directory chains and every traversed subdirectory and `.md`/`.markdown` entry via `fs::symlink_metadata` + `O_NOFOLLOW | O_NONBLOCK` regular-file + current-EUID ownership (`EXIT 78` on symlink/non-regular/foreign EUID/`ELOOP`; `EXIT 77` on OS sandbox `EPERM`), enforcing the canonical `64 KiB` (`MAX_ADR_FILE_BYTES`) per-file read ceiling and bounded traversal caps.
     - Construct shell-safe single-quoted copy-paste commands directly (`git add '<PATH>' && cortex adr stamp --staged`, appending `--signer <HANDLE> --sign-key <SSH_KEY>` when `_genesis/maintainers.toml` is active, or quarantined `_cortex/decisions/` adoption guidance).
4. **Corroborated (`hits >= 2`) Active Unpromoted Shadow Candidates (`shadow_rule_candidates` in `cortex.sqlite`):**
   - Probe `sqlite_table_exists(&conn, "shadow_rule_candidates")` first for N-1 Schema v4 safety (`AX-005`).
   - Query strictly active (`expires_at > ?2`), unpromoted (`promoted_mutation_id IS NULL`) rows in exact workspace-root `namespace` (`ADR-0009` §2) directly in parameterized SQL (so already-promoted rows never consume the `SHADOW_MAX_ROWS_PER_NAMESPACE = 256` cap, with zero TTL pruning), partitioning `hit_count >= 2` (displayed) vs. `hit_count < 2` (`single_hit_shadow_count`).
   - Serialize exclusively through a dedicated sanitized DTO omitting raw `first_session_id`, `last_session_id`, and `embedding_q8` (`ADR-20261223-44AC36` §3), exposing `candidate_id`, `hit_count`, `verified`, `decision_score`, `expires_at`, excerpt, and copy-paste commands (`cortex consolidate --show-shadow <ID>`, `--stage-shadow <ID>`, `--dismiss-shadow <ID>`).

- **Terminal-Spoofing, Copy-Paste Safety & JSON Degradation Contract:**
  - Every untrusted string rendered on human `stdout` (titles, reasons, actors, grant targets, ADR paths, shadow excerpts) MUST pass through `escape_for_terminal_review` (`<U+XXXX>` for C0/DEL/C1/ANSI/bidi/invisible characters); `--json` carries raw valid UTF-8 strings without ANSI escapes. Suggested shell commands single-quote untrusted path operands safely (`'` escaped as `'\''`).
  - On `EXIT 78` (`POLICY_TAMPER_DETECTED`), short-circuit immediately and emit standardized error JSON via `emit_cli_json_error_with_fields` (preserving `"error": "POLICY_TAMPER_DETECTED"`) when `--json` is set.
  - On `EXIT 77` (sandbox `EPERM`) or `EXIT 64` (unreadable cold `-wal`-without-`-shm` / hot `-journal` / corrupt DB), emit the structured inbox JSON report with `ok: false`, per-section status (`db_status`, `grants_status`), error detail, and surviving readable sections populated (while CLI argument/missing-explicit-`--db`/invalid-workspace usage errors emit `emit_cli_json_error`).
- **Deterministic Exit-Code Precedence:** `EXIT 78` (`POLICY_TAMPER_DETECTED`: subagent quarantine, unset `CORTEX_HOME`+`HOME`, symlink/EUID/sidecar tamper, grant/reauth store tamper/rollback, tampered `maintainers.toml` or `adr.lock`, symlinked/foreign-EUID ADR dir/file) `>` `EXIT 77` (`SandboxUnavailable`: OS sandbox `EPERM` on SQLite, grants, `maintainers.toml`, or ADR scan) `>` `EXIT 64` (`ShallowRepoOrUsage`: invalid/missing workspace, missing explicit `--db`, hot `-journal`, cold `-wal` without `-shm`, corrupt SQLite) `>` `EXIT 0` (`EXIT_OK`: clean read-only inspection whether empty or populated).

## Relationship to Prior ADRs / Amended Clauses

Narrow additive amendment only: YAML `supersedes` is omitted and all previously sealed ADRs stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0022`** (§1, §2) | Registers `&["inbox"]` unconditionally in `MUTATING_FORBIDDEN_CLI_PATHS` (zero Clap aliases, zero short flags, zero positional args, never in `READ_ONLY_SAFE_SPECS`), extends `cortex_args_look_mutating` for dynamic `"inbox"` invocations, and enforces unconditional binary `ensure_human_non_subagent_process("cortex inbox")` quarantine (`EXIT 78`). | Recursive `Cli::command()` DFS parity lock, `!is_infer_subcommands_set()`, `!is_infer_long_args_set()`, zero Clap aliases, file-redirection/dynamic-expansion blocks, `ReadOnlySafe` allowlist discipline, and `MutatingForbidden` quarantine on all other privileged/private subcommands. |
| **`ADR-0006`** (§2) | Classifies `Commands::Inbox` under `CommandInitPolicy::SqliteOnlyZeroModel` (`0` ML model weight loads via `enforce_ml_model_load_allowed`, `0` `CortexEngine` opens, strictly read-only zero-sidecar SQLite access via `open_sqlite_readonly_wal_safe(..., false)`). | Triple-target neural runtime, three-tier capability guard enforcement, `EventsStore` audit boundary, and `#![forbid(unsafe_code)]` across all crates outside `crates/cortex-sys`. |

## Alternatives Considered

1. **Expose `cortex inbox` in `ADR-0022` `READ_ONLY_SAFE_SPECS` Because It Is Read-Only:** Rejected (`AX-003`, `ADR-20261223-44AC36`, `ADR-20261226-DFBCAB`) — read-only does not mean agent-safe; `cortex inbox` surfaces `local_only` pending HITL rule bodies, Tier-2/2B grant request targets, and raw unpromoted user-transcript shadow candidates. Keeping `cortex inbox` unconditionally `MutatingForbidden` + binary subagent-quarantined preserves zero-leakage boundaries while giving human operators one unified review queue.
2. **Reuse `resolve_cortex_home_dir()`, `scan_pending_provisional_adrs_nofollow()`, or `open_sqlite_readonly_wal_safe(..., true)`:** Rejected (`AX-001`, `ADR-20261223-812C58`) — `resolve_cortex_home_dir()` falls back to `/tmp`, `scan_pending_provisional_adrs_nofollow()` silently swallows symlinked `.md` files and tampered `_cortex/adr.lock` under a non-canonical `512 KiB` cap, and `allow_shm_create = true` creates `-shm` sidecars on cold WAL DBs. Enforcing `try_resolve_cortex_home_dir()`, a fail-closed `64 KiB` recursive `O_NOFOLLOW` scanner, hot `-journal` refusal, and `allow_shm_create = false` guarantees zero writes and fail-closed tamper detection across every queue.
3. **Require Interactive `/dev/tty` 4-Digit PIN Entry on `cortex inbox`:** Rejected (`AX-004`) — `cortex inbox` performs `0` writes and `0` approvals; gating read-only inspection behind a 4-digit PIN adds friction and breaks local human `cortex inbox --json` workflows without adding security beyond `MutatingForbidden` + `ensure_human_non_subagent_process`, while all actual approvals remain strictly PIN-gated in `cortex approve`, `cortex grant approve`, and `cortex adr stamp`.

## Steelman Coverage

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-003)]` Exfiltration of `local_only` rules, Tier-2B secret paths, session IDs, or raw user transcripts** | `&["inbox"]` is unconditionally classified `MutatingForbidden` in `ADR-0022` (denied across shell, inline-script, workflow, dynamic-command, and PTY `PreToolUse` in all six harnesses) AND unconditionally gated at binary entry by `ensure_human_non_subagent_process("cortex inbox")` (`EXIT 78` before any disk/DB I/O). Dedicated sanitized DTOs omit `session_id`, `mac_hex`, `grants.key`, `ws_cap.token`, `first_session_id`, `last_session_id`, and `embedding_q8`. |
| **`[2: Axiom Tension (AX-001)]` Hidden disk writes, `-shm` creation, hot `-journal` corruption, `/tmp` fallback, symlink traversal, or omitted reauth/ADR tamper checks** | Resolves `cortex_home` strictly via `--cortex-home` else `try_resolve_cortex_home_dir()` (zero `/tmp` fallback); derives default DB strictly as `<effective_cortex_home>/cortex.sqlite`; anchors and verifies full root-to-leaf symlink chains on `--workspace`, `--cortex-home`, and `--db` without swallowing stat errors; uses `compute_workspace_namespace_readonly`; refuses hot `-journal` and cold `-wal`-without-`-shm` (`EXIT 64`, `0` writes) via `open_sqlite_readonly_wal_safe(..., false)`; audits both `audit_grants_store_readonly` and `audit_reauth_store_readonly` (discriminating `EPERM` strictly via `is_os_sandbox_eperm_msg`); replaces infallible ADR scanning with a fail-closed `64 KiB` recursive `O_NOFOLLOW` scanner checking `_cortex/adr.lock` and file EUID; and elevates `EXIT 78` above `77 > 64 > 0`. |
| **`[3: Axiom Tension (AX-002)]` Zero governance mutation, accurate `/dev/tty` handoffs & self-approval quarantine** | Strictly read-only (`0` writes, `0` locks, `0` mutating flags); surfaces stale/non-approvable HITL actions (`MODIFY_CONSTITUTIONAL`, `DEMOTE`, `target_rev_seq != rev_seq`) with `cortex reject --reason` instead of broken `cortex approve`; distinguishes Tier-2B (`--ack-secret-risk`) and team signing flags (`--reviewer` on `approve`, `--signer` on `reject`/`adr stamp`/`grant review`); delegates all state transitions exclusively to `/dev/tty` PIN-attested commands. |
| **`[4: Axiom Tension (AX-004, AX-005)]` Zero `unsafe`, `SqliteOnlyZeroModel`, N-1 Schema v4 safety & terminal escaping** | Classified strictly `SqliteOnlyZeroModel` (`0` ML model weight loads via `enforce_ml_model_load_allowed`, `0` `CortexEngine` opens); `#![forbid(unsafe_code)]`; `0` new external crates; probes `sqlite_master` and v5 columns for N-1 Schema v4 compatibility; filters `promoted_mutation_id IS NULL` directly in SQL so tombstones never consume the `256` cap; escapes all human `stdout` untrusted text via `escape_for_terminal_review` with single-quoted path operands. |
| **`[5: Precedent Parity (ADR-0022, ADR-0027, ADR-20261223-44AC36)]` Zero Clap DFS, dynamic-arg, or red-team drift** | Recursive `Cli::command()` DFS parity test in `adr0022_cli_governance.rs` mechanically verifies `&["inbox"]` classification, zero Clap aliases, zero short flags, `!is_infer_subcommands_set()`, `!is_infer_long_args_set()`, `cortex_args_look_mutating` dynamic-arg blocking (`$(get_bin) inbox $VAR`), and unconditional `PreToolUse` denial across shell and inline-script red-team suites. |

## Consequences

- **One-way-door commitments:**
  1. `cortex inbox` is registered as a zero-alias, zero-short-flag top-level subcommand classified strictly under `CommandInitPolicy::SqliteOnlyZeroModel` (`ADR-0006` §2) and `ADR-0022` `MutatingForbidden` (`MUTATING_FORBIDDEN_CLI_PATHS` + `cortex_args_look_mutating`), unconditionally guarded at binary entry by `ensure_human_non_subagent_process("cortex inbox")` (`EXIT 78`).
  2. `cortex inbox` enforces strict `ADR-20261223-812C58` `try_resolve_cortex_home_dir()` resolution (zero `/tmp` fallback; default DB `<effective_cortex_home>/cortex.sqlite`), anchored root-to-leaf symlink-chain validation on `--workspace`/`--cortex-home`/`--db`, zero-write zero-sidecar reads (`compute_workspace_namespace_readonly`, hot `-journal` refusal + `open_sqlite_readonly_wal_safe(..., false)`, `audit_grants_store_readonly` + `audit_reauth_store_readonly` + `list_pending_requests`, fail-closed `64 KiB` recursive `O_NOFOLLOW` ADR scanner), N-1 Schema v4 table/column probing, sanitized DTOs omitting raw session IDs/MACs/embedding blobs, `<U+XXXX>` human-stdout escaping with single-quoted shell path hints, and deterministic exit-code precedence (`78 > 77 > 64 > 0`).
- **Verification contract:** Permanent unit and integration tests verify:
  1. Recursive `Cli::command()` DFS parity, zero aliases/short flags, `CommandInitPolicy::SqliteOnlyZeroModel` classification, and `PreToolUse` unconditional denial of `cortex inbox` across shell, wrapped, dynamic (`$(which cortex) inbox`, `$(get_bin) inbox $VAR`), inline-script, and `--json` invocations.
  2. Binary `ensure_human_non_subagent_process("cortex inbox")` quarantine (`EXIT 78`, including structured `--json` error output) before workspace/DB/grant I/O, plus `EXIT 78` fail-closed when both `CORTEX_HOME` and `HOME` are unset without `--cortex-home`.
  3. Zero-write purity: `0` `.git/cortex/ws_cap.token` files created, `0` `-wal`/`-shm` sidecars created on cold WAL DBs (with explicit `EXIT 64` + `ok: false` + `db_status: "unreadable"` when `-wal` exists without `-shm` or a regular `-journal` exists), `0` `$CORTEX_HOME/grants/` directory/lock creations, `--cortex-home` routing both grants and default DB, and `0` neural model loads.
  4. Full tamper rejection (`EXIT 78`) on symlinked `--workspace`/`--cortex-home`/`--db` ancestor or leaf, symlinked/non-regular/foreign-EUID `-wal`/`-shm`/`-journal`, `..` traversal, tampered grant or reauth store/rollback (with `EPERM` cleanly mapped to `EXIT 77` and non-`EPERM` `Io` like `ELOOP` mapped to `EXIT 78`), tampered `_genesis/maintainers.toml` or `_cortex/adr.lock`, and symlinked/foreign-EUID `.md` files or subdirs under `docs/adr/`, plus `EXIT 78` preemption over `77 > 64 > 0`.
  5. N-1 Schema v4 graceful reads, workspace namespace isolation (zero cross-namespace BOLA leakage; exact `INNER JOIN` HITL count parity; `promoted_mutation_id IS NULL` SQL shadow filter), accurate handoff commands for stale/non-approvable HITL rows (`cortex reject --reason`), Tier-2B requests (`--ack-secret-risk`), and team repos (`--reviewer` vs. `--signer`), omission of `session_id`/`mac_hex`/`first_session_id`/`last_session_id`/`embedding_q8` in `--json`, and `<U+XXXX>` terminal escaping with single-quoted ADR path hints.
