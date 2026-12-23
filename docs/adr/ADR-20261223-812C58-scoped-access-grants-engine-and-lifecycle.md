---
uid: ADR-20261223-812C58
title: "Scoped access grants engine, keyed-MAC local store, lifecycle bounds, two-phase enforcement, and DOC-12 audit"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-23
review_horizon_days: 180
supersedes:
  - ADR-0002
path_globs:
  - crates/cortex-core/src/grants/mod.rs
  - crates/cortex-core/src/grants/types.rs
  - crates/cortex-core/src/grants/mac.rs
  - "crates/cortex-cli/src/grants/**"
  - crates/cortex-cli/src/harnesses/guard_phase2.rs
  - crates/cortex-cli/src/harnesses/stop_gate.rs
  - crates/cortex-cli/src/doctor/grants_checks.rs
  - crates/cortex-cli/src/xml_envelope/grants.rs
risk_tags:
  - security
  - governance
  - grants
  - one_way_door
assumptions:
  - "Tier x Operation path classification remains governed by `ADR-0010` and `ADR-0020`, workspace-default local Git writes by `ADR-0021`, and opt-in Tier-2A read-only subagent grants plus PID-1 orphan parent re-authentication by `ADR-0027` and `ADR-20261222-29EB87`."
  - "Scoped access grants remain strictly workstation-local (`local_only`) under `$CORTEX_HOME` and never synchronize via Git, Cortex Relay, or `cortex.sqlite`."
revisit_if:
  - "Access grant storage migrates beyond `GRANT_STORE_SCHEMA_VERSION = 1` or introduces a cross-workstation team grant-federation protocol."
  - "Remote `cortex ci-check` ever transitions away from its strictly grant-blind enforcement posture."
cortex_stamp: d7602f4b9c010e41363fd30b6213ba3c87187e49ecd1a48c7f3cc3e6ddc67149
stamped_blake3: d7602f4b9c010e41363fd30b6213ba3c87187e49ecd1a48c7f3cc3e6ddc67149
stamped_at: 2026-12-23T20:41:55.154846000Z
cortex_bound_blake3: d60246a9369a28380947614f10b3ea0933d9d8064ec238fc72bc1fb228f88bf1
---

# ADR-20261223-812C58: Scoped Access Grants Engine, Keyed-MAC Local Store, Lifecycle Bounds, Two-Phase Enforcement & `DOC-12` Audit

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Pure single-axis `one_way_door` contract-extraction ADR superseding unscoped `ADR-0002` (`0` Rust edits, `0` SQLite schema migrations, `0` `policy.lock.json` changes, `0` managed template changes): preserves the live Scoped Access Grants engine — non-grantable Tier-1/Tier-0 floor, five Tier-2B ephemeral break-glass guardrails, minimal 3-capability x 4-lifecycle model (`GRANT_STORE_SCHEMA_VERSION = 1`), hybrid `$CORTEX_HOME/events.sqlite::access_grants` + `$CORTEX_HOME/grants/` `BLAKE3_keyed` projection, two-phase multi-target `PreToolUse` + `HEAD`-bound `Stop` write receipts + grant-blind `cortex ci-check`, updated human `/dev/tty` `cortex grant` CLI, `cortex_request_access` MCP staging, `DOC-12` read-only audit, and bounded `<active_grants>` context injection — scoped narrowly to the grant engine files while retiring `ADR-0002`'s superseded flat path table, broken `grants.rs` file citation, deleted `READ_ONLY_CORTEX_SUBCOMMANDS` reference, and stale provisional status prose.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261223-812C58`, `rust-governance-kernel` active, anchored to `AX-001`..`AX-005`, `ADR-0027`, `ADR-0010`, and 143 incoming SCIP callers across 50 external files); every blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0002` established the scoped human-approved access grants architecture (`cortex grant`) alongside an initial flat 4-tier path table. Subsequent single-axis decisions refined and replaced its surrounding path, Git, and caller-identity defaults: `ADR-0010` collapsed path classification onto one `cortex-core` SSOT and removed generic `profiles/*` and `scripts/*` locks; `ADR-0011` added `policy.lock.json` repo path ratchets; `ADR-0020` introduced the explicit `Tier x Operation` (`Read` vs. `Write`) matrix and hands-off Tier-3 default; `ADR-0021` made bounded reversible local Git writes workspace-default unless locked; `ADR-0022` replaced flat `READ_ONLY_CORTEX_SUBCOMMANDS` with recursive Clap-derived shell classification; and `ADR-0027` plus `ADR-20261222-29EB87` introduced opt-in Tier-2A `FsRead --allow-subagents` grants and start-time-pinned PID-1 orphan parent re-authentication (`cortex grant reauth-session`).

Meanwhile, `ADR-0002` carried zero `path_globs` (causing global unscoped recall competition), referenced the removed monolithic `crates/cortex-core/src/grants.rs` path, contained stale provisional status prose and phased-rollout checklists, and surfaced outdated path-tier and subagent rules contradicting newer sealed ADRs. Superseding `ADR-0002` with a narrowly scoped replacement ADR retires all superseded defaults while keeping every live grant-engine invariant explicitly anchored.

## Decision

### 1. Non-Grantable Tier-1/Tier-0 Floor & Five Tier-2B Break-Glass Guardrails

- **Delegated Path Classification, Fixed Precedence Floor (`types.rs`, `mac.rs`):** Exact path-to-tier mapping is governed by `ADR-0010`, `ADR-0020`, and `ADR-0021`, evaluated with strict fail-closed precedence (`GrantTier::max_precedence`):
  `Tier1CortexInvariant > Tier0ManagedTemplate > Tier2SensitiveBreakGlass > Tier2Grantable > NormalWorkspace`.
  - **Tier 1 (`NON_GRANTABLE_INVARIANT`, `EXIT 78`)** and **Tier 0 (`MANAGED_BY_CORTEX_UPGRADE`, `EXIT 78`, dynamically owned by `.cortex/managed.lock.json` per `ADR-0001`)** are **unconditionally non-grantable**: `GrantTier::is_grantable()` returns `false`, `cortex grant` and `cortex_request_access` refuse to mint or stage them, `PreToolUse` evaluates them before consulting the grant store, and Tier-1 / Tier-0 / Tier-2B paths are always carved out even inside recursive Tier-2A directory grants (`check_and_consume_grants_for_batch_with_caller` and `grant_matches_req_target_and_cap`, with static grant invariants enforced by `validate_grant_invariants`).
- **General Tier-2A Target-Scope & Raw-Path Hygiene (`crates/cortex-core/src/grants/mod.rs`):** Across all grant targets (not merely Tier-2B, `Standing`, or `--allow-subagents`), `validate_raw_grant_target`, `is_broad_os_top_level_dir`, and `validate_canonical_target_scope` reject `/`, bare `$HOME` (`~`), workspace root `.`, broad OS top-level directories (`/Users`, `/tmp`, `/etc`, `/opt`, `/var`, `/private/{tmp,var,etc}`, etc.), glob wildcards (`*`, `?`, `[`, `{`), `..` traversal, other-user tilde (`~user`), Windows drive/UNC paths, percent-encoded traversal/separators (`%2e`, `%2f`, `%5c`, `%00`), forbidden terminal/Bidi control characters, and Unicode confusable path homoglyphs (`contains_confusable_path_homoglyph`), and require external Tier-2A targets to be at least `2` segments beneath `$HOME` or `/` (only single-file Tier-2B dotfiles such as `~/.zshrc` or `~/.netrc` may be `1` segment beneath `$HOME`).
- **Five Non-Negotiable Tier-2B Break-Glass Guardrails (`Tier2SensitiveBreakGlass`):**
  1. **Single exact canonical file ONLY:** Recursive directory grants (`recursive == true`) and glob wildcards are forbidden (`EXIT 78`); the target MUST resolve to a single canonical file.
  2. **Ephemeral ONLY:** Strictly `--once` (`<= 10m` / `600s` idle) or `--ttl` (`<= 30m` / `1_800s` hard cap, `TIER2B_TTL_MAX_SECS`). `--session` and `--permanent` are unconditionally forbidden (`EXIT 78`).
  3. **High-friction physical `/dev/tty` confirmation:** Requires a 4-digit CSPRNG PIN, explicit `--ack-secret-risk`, verbatim typing of the canonical target path, and unconditionally printing the `cloud_llm` exfiltration warning banner (`egress_mode` defaults to `cloud_llm`).
  4. **Zero subagent or OS-sandbox inheritance:** Tier-2B grants NEVER inherit into subagents (`CORTEX_ORIGIN_TRACE_ID`), unverified orphans, or OS sandboxes (`srt`, `container-use`, macOS Seatbelt, Linux `bwrap`). Opt-in `--allow-subagents` delegation (`ADR-0027`) is strictly limited to ephemeral Tier-2A `FsRead` canonical path grants — never Tier-2B, never `FsWrite`, and never `GitLocalWrite`.
  5. **Dedicated audit trail:** Every issuance, use, consumption, expiry, and revocation is recorded as `BREAK_GLASS_GRANT_*` in the `BLAKE3`-chained `audit_ledger`.

### 2. Minimal 3-Capability x 4-Lifecycle Model (`GRANT_STORE_SCHEMA_VERSION = 1`)

`crates/cortex-core/src/grants/types.rs` and `crates/cortex-core/src/grants/mac.rs` enforce a fixed, zero-DSL capability and lifecycle contract (`#![forbid(unsafe_code)]`, zero new external dependencies):

- **Three Capabilities (`GrantCapability`):**
  1. `FsRead`: Non-mutating read/inspection access (`OperationKind::Read`); never authorizes file writes or command execution.
  2. `FsWrite`: Write/modify access (`OperationKind::Write`) to a canonicalized Tier-2 path (implies `FsRead` on that target).
  3. `GitLocalWrite`: Bounded safe local git sub-actions (`GitLocalAction`: `add`, `commit`, `branch`, `stash`, with flag-free `switch -c` / `--create` mapped to `Branch` per `ADR-0011` / `ADR-0021`) without raw `.git/**` access; required when `policy.lock.json` sets `git_local_write_policy = "grant_required"` (`ADR-0021`); `--permanent` is disallowed.
- **Four Lifecycles (`GrantDuration`) & Hard Bounds:**

| Variant | CLI Flag | Structural Bounds & Expiry | Consumption & Concurrency | Physical `/dev/tty` Gate |
| :--- | :--- | :--- | :--- | :--- |
| **`Once`** | `--once` | Hard max idle `600s` (`10m`, `ONCE_GRANT_MAX_IDLE_SECS`). | Atomic `O_CREAT \| O_EXCL` (`create_new(true)`) `consumed/<grant_id>.used` under `flock(LOCK_EX)` before returning `allow`; zero post-fail refund. | 4-digit CSPRNG PIN (+ `--ack-secret-risk` & verbatim path for Tier 2B). |
| **`Ttl`** | `--ttl <dur>` | `60s..=28_800s` (`1m..=8h`, `TTL_GRANT_MIN_SECS..=TTL_GRANT_MAX_SECS`); Tier 2B capped at `1_800s` (`30m`); `--allow-subagents` capped at `7_200s` (`2h`, `SUBAGENT_RO_TTL_MAX_SECS`). | Reusable until `expires_at_unix`; fails closed on clock rollback (`CLOCK_ROLLBACK_TOLERANCE_SECS = 5`). | 4-digit CSPRNG PIN (+ `--ack-secret-risk` & verbatim path for Tier 2B). |
| **`Session`** | `--session` | Top-level harness `session_id` + `43_200s` (`12h`, `SESSION_GRANT_HARD_CAP_SECS`) hard cap. **Tier 2A only.** | Fails closed if `session_id` is absent, sentinel, or rotated; never reads LLM-controlled `tool_input.session_id`. | 4-digit CSPRNG PIN. |
| **`Standing`** | `--permanent` *(alias `--standing`)* | Mandatory `review_horizon_days` in `1..=90` (`STANDING_REVIEW_MIN_DAYS..=STANDING_REVIEW_MAX_DAYS`, default `30`), enforced as hard soft-expiry (`STANDING_GRANT_REVIEW_OVERDUE`). **Tier 2A canonical paths only; never `GitLocalWrite`, never broad OS top-level dirs.** | Strictly local-only in `$CORTEX_HOME` (never Git or Relay); renewed via `cortex grant review`; surfaced by `DOC-12`. | 2-step `/dev/tty`: 4-digit PIN + verbatim canonical target typing + Ed25519/ECDSA SSHSIG (`CORTEX_STANDING_GRANT_SSHSIG_NAMESPACE = "cortex-grant-standing-v1"`, `10s` `ssh-keygen` timeout) whenever `_genesis/maintainers.toml` is active. |

### 3. Hybrid Local Store, Keyed-MAC Integrity & Strict `$CORTEX_HOME` Isolation (`store.rs`, `runtime_audit.rs`)

- **Strict `$CORTEX_HOME` & `local_only` Non-Sync Wall:** `resolve_strict_cortex_home_with_env` fails closed (`GrantStoreError::MissingCortexHome`) whenever both `CORTEX_HOME` and `HOME` are unset — **zero `/tmp/.cortex` fallback**. Grants are strictly workstation-local and NEVER enter `cortex.sqlite`, Git commits, Cortex Relay, `md_sync`, or `audit export`.
- **Durable Audit & Relational Store (`$CORTEX_HOME/events.sqlite`):** Additive `access_grants` table + `BLAKE3` hash-chained `audit_ledger` rows written inside `BEGIN IMMEDIATE` transactions (`TransactionBehavior::Immediate`) using strictly parameterized `rusqlite::params!` (`EventsStore::open` enforces root-to-leaf `verify_no_symlink_chain_full` + `create_dir_0700_nofollow`, and `ON CONFLICT(grant_id) DO UPDATE` refreshes `duration_json`, `status`, `reason`, `approved_by`, lifecycle columns, and `mac_hex` per `ADR-20261223-80D037`).
- **Authenticated Flat-File Store (`$CORTEX_HOME/grants/`):**
  - Enforces `0700` private directories, `0600` regular files, `O_NOFOLLOW | O_NONBLOCK` on key/data/receipt file opens (`O_NOFOLLOW` on `grants.lock` so blocking `flock(LOCK_EX)` works cleanly), EUID ownership, `(mode & 0o077) == 0` (`verify_private_dir_strict`), and exclusive `flock(LOCK_EX)` via `grants.lock` (`GrantsFileLock`, `#![forbid(unsafe_code)]`).
  - Dedicated `0600` 256-bit CSPRNG key (`grants.key`, strictly separate from `snapshot.key`) authenticates every record via `BLAKE3_keyed` under `GRANT_MAC_DOMAIN = b"cortex-grants-v1\0"` binding canonical `workspace_ns` (`ws:<blake3>`), `store_generation`, capabilities, targets, and expiry.
  - Per-workspace files enforce hard bounds (`MAX_GRANT_STORE_BYTES = 64 KiB`, `MAX_ACTIVE_GRANTS_PER_WS = 32`, `MAX_REVOKED_TOMBSTONES = 256`, `MAX_WRITE_RECEIPTS_PER_WS = 128`, `MAX_PENDING_REQUESTS_PER_WS = 16`, `MAX_PENDING_REQUESTS_GLOBAL = 64`, `PENDING_REQUEST_TTL_SECS = 600`), written via atomic temp + `fsync` + `rename`:
    - `<ws_blake3>.grants.json`: signed workspace grant snapshot;
    - `epoch.lock`: MAC-authenticated per-workspace monotonic `store_generation` map preventing whole-store rollback (`GrantStoreError::RollbackDetected`);
    - `consumed/<grant_id>.used`: kernel-atomic `O_CREAT | O_EXCL` MAC'd `--once` receipts;
    - `<ws_blake3>.receipts.json`: `HEAD`-bound MAC'd write receipts for `Stop`;
    - `<ws_blake3>.pending.json`: staged `PROVISIONAL` request queue.
  - Any permission violation, symlink, foreign UID, `epoch.lock` mismatch, or MAC failure fails closed (`deny`).
- **Hot-Path I/O & Runtime Audit Persistence:** `NormalWorkspace` evaluations perform **zero SQLite opens and zero grant-store I/O** (lazy store load strictly on Tier-2 hits), and `DOC-12` performs **zero SQLite opens and zero filesystem writes** (strictly read-only grant/reauth store verification). When a Tier-2 grant actually matches, consumes, or expires during `PreToolUse`, `persist_grant_runtime_audit` (`crates/cortex-cli/src/grants/runtime_audit.rs`) records the lifecycle event with caller attribution into **both** the lock-free `O_APPEND` `$CORTEX_HOME/queue/events.jsonl` queue and `events.sqlite::audit_ledger` (`open_runtime_events_store`, failing closed on tamper).

### 4. Two-Phase Multi-Target Enforcement, `Stop` Receipts, Grant-Blind CI & `<active_grants>` Context

- **Two-Phase Multi-Target `PreToolUse` (`guard_phase2.rs`, `consume.rs`, `classify.rs`):**
  - **Phase 1 (Deny-Overrides-Allow):** Collects every file, directory, nested `cwd`, patch hunk, and shell hit into bounded `Vec<ShellTargetHit>` (failing closed on overflow) and evaluates inline suppressions, governance CLI/label bypasses, hardlinks (`ln`/`os.link`) and symlinks (`ln -s`/`os.symlink`) on granted paths, and all Tier-1 / Tier-0 predicates against both raw and `namei`-canonicalized paths (APFS ASCII case-insensitivity + Unicode NFC). Any Phase-1 violation denies immediately with zero grants consumed.
  - **Phase 2 (`evaluate_tier2_grant_phase2` & `check_and_consume_grants_for_batch_with_caller`):** Classifies caller identity via the 4-state `ADR-0027` matrix (`VerifiedHumanParent`, `ReauthenticatedOrphanParent`, `QuarantinedSubagent`, `UnverifiedOrphan`), verifies the signed store and `epoch.lock`, re-walks pre-creation `anchor_ancestor` paths via `lstat`, enforces **strict all-targets-must-pass conjunction** (preferring reusable `Ttl`/`Session`/`Standing` grants over burning `--once`), atomically claims `--once` receipts under `flock(LOCK_EX)`, records `HEAD`-bound MAC'd write receipts for workspace `FsWrite` targets (when caller is human/re-authenticated parent), and emits `allow`.
- **`Stop` Hook Parity vs. Grant-Blind Remote CI (`stop_gate.rs`, `classify.rs`):**
  - `stop_gate.rs` invokes `has_valid_stop_receipt_or_grant_with_policy` (gated by `is_current_process_allowed_for_stop_receipts`) to honor active Tier-2 grants and `HEAD`-bound MAC'd write receipts strictly for Tier-2 workspace edits — while unconditionally blocking Tier-1, Tier-0, `*.cortex-merge` sidecars, unreceipted Tier-2 edits, inline suppressions, and AST rule violations.
  - Remote `cortex ci-check` and managed Git hooks remain **100% grant-blind** (PRs modifying protected workflows or governance paths still require `CODEOWNERS` / `cortex:policy-approved`).
- **Bounded `<active_grants>` Context Injection (`xml_envelope/grants.rs`, `xml_envelope/mod.rs`):**
  - Rendered inside the 128-bit CSPRNG `<cortex_context_<nonce>>` envelope, XML-escaped, strictly omitting free-form `reason`, **omitted (`0` bytes) when empty**, and capped at **`<= 10%` of body byte budget clamped to `[160, 480]` bytes** (`MIN_ACTIVE_GRANTS_BYTES = 160`, `MAX_ACTIVE_GRANTS_BYTES = 480`, `MAX_ACTIVE_GRANTS_ITEMS = 6`, `MAX_ACTIVE_GRANT_SCOPE_CHARS = 64`), preserving `<active_decisions>` (`>= 65%`) and `<revoked_decisions>` (`<= 20%`).
  - Applies 3-state `RecallGrantsVisibility` (`AllWorkspaceGrants`, `SubagentReadOnlyOnly`, `None` per `ADR-0027` and `ADR-20261222-29EB87`) across daemon recall, offline `stateless_fallback`, and `SessionDedupCache` one-shot turn deltas.

### 5. Human `/dev/tty` CLI, `cortex_request_access` MCP Staging & `DOC-12` Audit

- **Human CLI (`cortex grant`):**
  Exposes `approve`, `add`, `review`, `list`, `revoke` (`<GRANT_ID> | --all`), `prune`, and `reauth-session` (`--pid`/`--ttl`/`--revoke`/`--revoke-all` per `ADR-0027`), supporting `--once`, `--ttl`, `--session`, `--permanent`, `--review-days <1..=90>`, `--signer`/`--sign-key`/`--sig`, `--ack-secret-risk`, and `--allow-subagents`. All 7 subcommands are classified `MutatingForbidden` for agent shells under `ADR-0022`. Every mutating subcommand enforces `ensure_human_non_subagent_process` with zero production environment-variable bypasses; `approve`, `add`, `review`, `revoke`, and `reauth-session` additionally require physical `/dev/tty` (`O_RDWR | O_NOFOLLOW` character device) 4-digit CSPRNG PIN confirmation (`prune` is non-interactive human-only GC; `list` is read-only). `revoke` immediately purges matching `consumed/<grant_id>.used` and `<ws_blake3>.receipts.json` entries (and `revoke --all` atomically revokes workspace `reauth_sessions` per `ADR-0027`).
- **MCP Tool (`cortex_request_access` via `stage_access_request_for_workspace`):**
  Stages `PROVISIONAL` Tier-2 requests ONLY (`0` authority until human `/dev/tty` approval). Tier-C caller-ancestry enforcement runs at the MCP/daemon dispatch boundary (`crates/cortex-cli/src/mcp_stdio/dispatch.rs` and `crates/cortex-cli/src/serve/lifecycle/dispatch.rs` per `ADR-20261222-29EB87`, admitting `VerifiedHumanParent` and `CleanEnvOrphan` while rejecting `QuarantinedSubagent` and `Unverified` peers) prior to calling `stage_access_request_for_workspace`. Staging accepts `suggested_duration` strictly in `once | 15m | 1h | session` (agents may NEVER request `permanent`), enforces `MAX_GRANT_REASON_CHARS = 200` with ANSI/CR/Bidi terminal-control sanitization (`sanitize_grant_reason`), enforces `16`/workspace and `64`/global `10m`-TTL queue caps, and rejects Tier-1 / Tier-0 targets immediately with permission denied.
- **Read-Only `DOC-12` Audit & Status Reporting (`crates/cortex-cli/src/doctor/grants_checks.rs`, `commands/daemon.rs`):**
  `run_doc12_access_grants_check` runs strictly `StatelessZeroDb` (opens zero SQLite DBs, creates zero files), audits both the grant store (`audit_grants_store_readonly`) and reauth store (`audit_reauth_store_readonly`), fails closed (`status = "fail"`, `EXIT 78` `GRANT_STORE_TAMPERED`) on any permission, `O_NOFOLLOW`, UID, MAC, or `epoch.lock` violation (reporting `sandbox_restricted` cleanly on OS sandbox `EPERM`), and emits non-blocking `status = "warn"` (`EXIT 0`) for active or overdue `--permanent` standing grants with exact `cortex grant review` / `revoke` commands. `cortex status` surfaces active, standing, overdue, and pending workspace grants via `summarize_workspace_active_grants`.

## Relationship to Superseded ADR

Full supersession of `ADR-0002` (`supersedes: [ADR-0002]`); `ADR-0002` remains byte-immutable on disk as historical record.

| Prior ADR | Supersession Disposition |
| :--- | :--- |
| **`ADR-0002`** | **Fully superseded:** Preserves the non-grantable Tier-1/Tier-0 floor, general Tier-2A target-scope & raw-path hygiene bounds, 5 Tier-2B break-glass guardrails, 3-capability x 4-lifecycle contract (`GRANT_STORE_SCHEMA_VERSION = 1`), hybrid `events.sqlite::access_grants` + `$CORTEX_HOME/grants/` keyed-MAC store, two-phase multi-target `PreToolUse` + `Stop` write receipts + grant-blind `ci-check`, updated `cortex grant` CLI (`review`, `reauth-session`, `--allow-subagents`), `cortex_request_access`, `DOC-12`, and `<active_grants>` budget cap under scoped grant-engine `path_globs`. Retires the superseded §1 flat path table (`profiles/*`, `scripts/*`, default-deny external host, grant-required local git, blanket zero-subagent-inheritance — now governed by `ADR-0010`, `ADR-0011`, `ADR-0020`, `ADR-0021`, `ADR-0027`, and `ADR-20261222-29EB87`), broken `crates/cortex-core/src/grants.rs` citation, deleted `READ_ONLY_CORTEX_SUBCOMMANDS` token, and stale provisional status prose. |

## Alternatives Considered

1. **Leave `ADR-0002` Active With Only Prose Amendments in Later ADRs:** Rejected — keeps an unscoped ADR competing globally across unrelated recalls, retains the repo's only `adr lint` warning plus two `adr_health` warnings (`ADR_BROKEN_FILE_CITATION` and `ADR_SYNC_DRIFT`), and injects reversed §1 rules alongside newer ADRs.
2. **Retire `ADR-0002` Without a Replacement ADR:** Rejected — `ADR-0010`, `ADR-0020`, `ADR-0021`, and `ADR-0027` all explicitly leave the grant store crypto, `--once` atomic locking, Tier-2B break-glass guardrails, `Stop` write receipts, grant-blind CI, `DOC-12`, and `<active_grants>` byte cap anchored in `ADR-0002`; retiring it without replacement would leave the entire grant engine unanchored.
3. **Include `tiers.rs` and `tiers_host.rs` in This ADR's `path_globs`:** Rejected — path-tier classification is already cleanly owned by `ADR-0010` and `ADR-0020`; scoping this ADR strictly to grant types, MACs, store/CLI, Phase-2/Stop consumption, `DOC-12`, and `<active_grants>` avoids duplicate recall overlap.

## Steelman Coverage

Counter-thesis (`AX-001`, `ADR-0027`, `ADR-0010`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`, `rust-governance-kernel` active, plus 143 incoming SCIP callers across 50 external files):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-001)]` Fail-closed `PreToolUse`, `Stop`, `O_NOFOLLOW`, `fstat`/UID & parameterized SQL** | Preserves every `AX-001` check verbatim: `PreToolUse` Phase 1 runs deny-overrides-allow before Phase 2 grant evaluation; `$CORTEX_HOME/grants/` enforces `0700`/`0600`/`O_NOFOLLOW \| O_NONBLOCK`/EUID/`(mode & 0o077) == 0`, `epoch.lock`, and `BLAKE3_keyed` MACs failing closed on any I/O, symlink, or parse error; `EventsStore::open` enforces root-to-leaf `verify_no_symlink_chain_full` and strictly parameterized `rusqlite::params!`; `Stop` and `ci-check` remain fail-closed (`0` code changes). |
| **`[2: Secondary Axiom (AX-002)]` Zero agent/subagent self-approval across ADRs and grants** | Drafted strictly `PROVISIONAL` (`0` code edits) awaiting human `/dev/tty` sealing (`cortex adr stamp` + `cortex adr supersede`). All `cortex grant` subcommands remain `MutatingForbidden` in agent shells (`ADR-0022`); all mutating subcommands enforce `ensure_human_non_subagent_process`, and `approve`/`add`/`review`/`revoke`/`reauth-session` require physical `/dev/tty` 4-digit PIN (+ SSHSIG on standing grants when `maintainers.toml` is active); `cortex_request_access` stages `PROVISIONAL` requests with zero authority and never suggests `--permanent`. |
| **`[3: Secondary Precedent (ADR-0027)]` Full compatibility with opt-in Tier-2A subagent reads & orphan re-auth** | Explicitly preserves `ADR-0027` alignment: `reauth.rs` shares identical `$CORTEX_HOME/grants/` storage/MAC/lock invariants (`grants.key`, `grants.lock`, `0700`/`0600`, `O_NOFOLLOW \| O_NONBLOCK`), `validate_grant_invariants` / `is_grant_eligible_for_subagent_read` lock `--allow-subagents` strictly to ephemeral (`<= 2h`) Tier-2A `FsRead` canonical path grants, `DOC-12` audits `audit_reauth_store_readonly`, and `<active_grants>` enforces 3-state `RecallGrantsVisibility`. |
| **`[rust-governance-kernel #1–#5]` Symlink/SQL fail-closed, anti-self-approval, `cloud_llm` privacy, zero `unsafe`/modularity, N-1 compatibility** | Pure contract-extraction ADR (`0` Rust edits): `#![forbid(unsafe_code)]`, `StatelessZeroDb` zero-DB hot path on `NormalWorkspace` and `DOC-12`, strict `local_only` grant isolation (zero cloud/Relay sync + unconditional `cloud_llm` Tier-2B exfiltration warning), `GRANT_STORE_SCHEMA_VERSION = 1`, `0` SQLite/lockfile/manifest changes, and `0` LOC growth. |
| **`[SCIP 1-hop callers & Fanout]` `commands/daemon.rs`, `commands/hooks_payload.rs` (`is_verified_session_id`), `commands/prose_paths.rs` & 143 callers across 50 files** | Zero Rust types, function signatures, constants, or serialization formats change (`0` code edits); all 143 incoming callers across `daemon.rs`, `hooks_payload.rs`, `prose_paths.rs`, and harness modules retain 100% binary and behavioral compatibility. *(Unrelated `ADR-0011` dead-glob drift on `path_policy_glob.rs` is outside this ADR's axis and untouched.)* |

## Consequences

- **One-way-door commitments:** The non-grantable Tier-1/Tier-0 floor, 5 Tier-2B ephemeral break-glass guardrails, `GRANT_STORE_SCHEMA_VERSION = 1` 3-capability x 4-lifecycle contract, strict `$CORTEX_HOME` isolation with zero `/tmp/.cortex` fallback, hybrid `events.sqlite::access_grants` + `BLAKE3_keyed` `$CORTEX_HOME/grants/` store with `epoch.lock` rollback defense and atomic `O_CREAT | O_EXCL` `--once` receipts, two-phase multi-target `PreToolUse` + `HEAD`-bound `Stop` write receipts + grant-blind `cortex ci-check`, human `/dev/tty` `cortex grant` CLI, `DOC-12` read-only audit, and bounded `[160, 480]`-byte `<active_grants>` injection remain durable architectural contracts.
- **Recall, lint & health impact:** Replaces unscoped `ADR-0002` with a focused 21-file (`~2.7%`) ADR footprint, clears `ADR-0002`'s broken `grants.rs` citation, `ADR_SYNC_DRIFT`, and stale `Status: Provisional` lint warning, and introduces zero new `adr_health` warnings (including zero `ADR_DANGLING_LINK` findings).
- **Verification contract:** Existing unit and integration suites (`crates/cortex-core/src/grants/tests.rs`, `crates/cortex-cli/src/grants/cli/tests.rs`, `crates/cortex-cli/tests/v37_adr0002_access_grants.rs`, `crates/cortex-cli/tests/v37_p1_access_grants.rs`, and `crates/cortex-cli/tests/v310_pretool_stop_grants_policy.rs`) continue enforcing every invariant as blocking CI regression gates.
