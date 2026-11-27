---
uid: ADR-0005
title: "SQLite Migration v4 namespace isolation, strict governance contracts, layered OS peer ancestry, and per-harness internal path boundaries"
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
path_globs:
  - crates/cortex-core/src/schema.rs
  - "crates/cortex-core/src/db/**"
  - crates/cortex-core/src/md_sync.rs
  - crates/cortex-core/src/relay_sync.rs
  - crates/cortex-core/src/audit_ledger.rs
  - crates/cortex-core/src/exocortex.rs
  - crates/cortex-core/src/scip_ingest.rs
  - "crates/cortex-cli/src/ipc/peer_process/**"
  - "crates/cortex-cli/src/harnesses/**"
risk_tags:
  - security
  - storage
  - governance
  - schema_migration
  - one_way_door
cortex_stamp: fe358e0f609c7368d3ff8b40bae454ffb226f5ca076eecd4f582f754ff94c2cb
stamped_blake3: fe358e0f609c7368d3ff8b40bae454ffb226f5ca076eecd4f582f754ff94c2cb
stamped_at: 2026-11-27T08:53:20.720640000Z
cortex_bound_blake3: 16bd0f959a02294778d41124cf974708a0ea09ebd34a31852bc304f2970408c2
---

# ADR-0005: SQLite Migration v4 Namespace Isolation, Strict Governance Contracts, Layered OS Peer Ancestry & Per-Harness Internal Path Boundaries

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `cortex_stamp`, `stamped_at`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Covers the irreversible (`one_way_door`) storage schema, epistemic authority, process-ancestry quarantine, and per-harness trust-boundary contracts for `v3.8.0`: SQLite Migration v4 (`UNIQUE(namespace, uid)`, namespace-keyed `scip_meta`, `PRAGMA auto_vacuum = INCREMENTAL`, atomic pre-migration backup & rollback, `CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"`), strict governance contracts (`md_sync` atomic downgrade, `relay_sync` constitutional protection & egress check, mandatory typed `ApprovalAttestation` in `db::nodes::insert_node`, end-to-end `AuditLedgerStore` wiring), layered OS peer ancestry validation against multi-hop clean-env PID-1 reparenting, and strictly harness-scoped internal path boundaries across all six supported harnesses under `ADR-0002`. The triple-target neural embedding runtime and `crates/cortex-sys` FFI extraction are governed separately in `ADR-0006`; `two_way_door` bugfixes, CLI ergonomics, and documentation updates remain outside this ADR.
- **Steelman:** `cortex_steelman_challenge` Challenge 1 (Migration v4 and strict governance contracts) and Challenge 2 (layered OS peer ancestry and per-harness path boundaries) run against the `v3.7.1` (`be4e094`) audit snapshot, anchored to `ADR-0001`..`ADR-0004` with cartridges `security-stride`, `distributed-sre`, and `finops-llm` active. Every blind spot raised is answered directly in [Steelman Coverage](#steelman-coverage).

## Context

An adversarial codebase audit of `CORTEX-OS` (`v3.7.1`, `commit be4e094`, `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`) combined with live dogfooding inside Antigravity (`DF-01a`–`DF-01e`) exposed four structural storage, epistemic, and trust-boundary defects that cannot be closed reversibly without explicit schema and security-boundary commitments:

1. **Multi-Workspace Global `UNIQUE(uid)` Collision & Singleton `scip_meta` (`C4`, `M14`):**
   - `crates/cortex-core/src/schema.rs:34` constrains `nodes.uid` as globally `UNIQUE` rather than per-workspace `UNIQUE(namespace, uid)`. When two repositories share a single `$CORTEX_HOME/cortex.sqlite`, Workspace B's constitutional axioms (`AX-001`..`AX-003`) or identically numbered ADRs collide with or overwrite Workspace A's rows; `exocortex.rs:1554-1664` resolves axioms via unscoped `get_node_by_uid`, compounding cross-workspace state contamination.
   - `crates/cortex-core/src/schema.rs:505-510` defines `cortex_code.sqlite::scip_meta` as a single row (`id INTEGER PRIMARY KEY CHECK (id = 1)`), causing SCIP indexing on Repo B to overwrite Repo A's commit SHA and index metadata.
   - `crates/cortex-cli/src/commands/consolidate_cmd.rs:297-336` queries `nodes` without namespace isolation and caps `existing_pending` deduplication at 500 rows, while pre-existing `cortex.sqlite` databases lack `PRAGMA auto_vacuum = INCREMENTAL` (making `db/maintenance.rs:98` incremental vacuum a no-op).
2. **Epistemic Downgrade, Relay Constitutional, Auto-Forged Approval & Audit Ledger Gaps (`H8`, `H9`, `H13`, `M7`):**
   - `crates/cortex-core/src/md_sync.rs:890-1049` never downgrades an already-synced `HUMAN_VERIFIED` ADR when the Markdown source is later vetoed (`cortex-adr-veto-v1`), modified post-stamp, falls below quorum, or has its signer revoked (`revoked_after`), leaving stale `HUMAN_VERIFIED` records active in both `cortex.sqlite` and `RcuIndex`.
   - `crates/cortex-core/src/relay_sync.rs:1029-1057` allows incoming remote `RelaySyncEvent::UpsertNode` payloads to mutate or downgrade local `CONSTITUTIONAL` axioms with zero approvals, and `crates/cortex-cli/src/commands/relay_cmd.rs:296,586` (`sync push` / `sync shred`) ignores `policy.lock.json` `egress_mode = "strictly_local"`.
   - `crates/cortex-core/src/db/nodes.rs:104-122` automatically inserts unsigned `hitl_approvals` rows (`reviewer_id = 'cortex_engine_verified'`, `channel = 'tty_pin_verified'`, `signature = NULL`) inside `insert_node` whenever `epistemic_status != Provisional`, weakening the cryptographic provenance guarantee of `trg_nodes_guard_verified_insert`.
   - `AuditLedgerStore::append_entry` (`crates/cortex-core/src/audit_ledger.rs`) is not wired into HITL approvals/rejections, ADR stamp/veto/supersede/downgrade flows, or grant lifecycle events (`GRANT_REQUESTED`, `GRANT_APPROVED`, `GRANT_REVOKED`, `BREAK_GLASS_GRANT_USED/CONSUMED/EXPIRED`), while `events_store.rs:495-500` omits `duration_json`, `approved_by`, and MAC recomputation on conflict and `grants/cli_cmd.rs` swallows persistence errors.
3. **Multi-Hop Clean-Env OS Peer Ancestry Quarantine Bypass (`C2`):**
   - `crates/cortex-cli/src/ipc/peer_process/ancestry.rs:223-232, 277-278` returns `Unverified` when `cur_pid <= 1` *only* at `hop == 1`. At `hop >= 2`, reaching PID 1 sets `reached_verified_root = true` and returns `PeerTraceInspection::Clean`. A quarantined subagent (`CORTEX_ORIGIN_TRACE_ID` set) can spawn `launcher (exits) -> clean-env helper (reparented to PID 1) -> cortex client`, hitting PID 1 at `hop == 2` and evading quarantine entirely.
4. **Over-Blocked Own-Runtime Paths & Cross-Harness Exemption Leakage (`H5`, `DF-01a`–`DF-01e`):**
   - `crates/cortex-cli/src/harnesses/agy_transcript.rs:37-48` exempts only write/edit tools under `~/.gemini/antigravity/brain/**`, creating a write-only paradox that blocks Antigravity from reading its own artifacts (`DF-01d`), truncated step outputs (`DF-01a`), swarm overview `plan.json` (`DF-01b`), and lazy MCP tool schemas (`DF-01c`).
   - Simultaneously, `crates/cortex-cli/src/harnesses/guard_core.rs:487, 507-524` applies that Antigravity exemption across **all six harnesses** without checking `harness == HarnessId::Antigravity` (`DF-01e`), while the remaining five harnesses (`Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`) lack tightly isolated, harness-scoped internal runtime path boundaries separated cleanly from Tier-1 settings, hooks, credentials, and workspace files.

## Decision

### 1. SQLite Migration v4 (`CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"`) & Namespace Isolation

1. **Atomic Pre-Migration Backup & Verification:**
   - Before executing Migration v4 on any existing database with `PRAGMA user_version < 4`, open a verified `0600` backup at `$CORTEX_HOME/backups/cortex-pre-v4-<utc-ts>.sqlite` (`O_NOFOLLOW` parent and target verification, EUID ownership) via the SQLite Online Backup API (`rusqlite::backup::Backup`), and assert `PRAGMA integrity_check` returns `"ok"` on the backup before opening the migration transaction.
   - Refuse migration while an active `cortex serve` daemon holds the workspace UDS lock so schema rebuilds never contend with concurrent daemon writers.
2. **Single-Transaction `nodes` Rebuild & `PRAGMA auto_vacuum = INCREMENTAL`:**
   - Temporarily disable foreign-key checks (`PRAGMA foreign_keys = OFF`) strictly outside the active transaction before beginning the rebuild, then inside one `BEGIN IMMEDIATE` transaction (with explicit `busy_timeout`):
     - Enable `PRAGMA auto_vacuum = INCREMENTAL` (followed by a single post-commit `VACUUM` whenever transitioning an existing database from `auto_vacuum = NONE` so page-reclaim metadata takes effect).
     - Create `nodes_v4` replacing global `uid TEXT NOT NULL UNIQUE` with composite **`UNIQUE(namespace, uid)`**, preserving every existing `rowid_id`, column value, revision sequence, and `wal_seq`.
     - Scope dependent foreign keys, indexes, `nodes_fts`, `edges` (`namespace TEXT NOT NULL DEFAULT ''`), and triggers (`trg_nodes_prevent_physical_delete`, `trg_nodes_guard_verified_insert`, `trg_nodes_guard_verified_hitl`, `trg_nodes_monotonic_valid_from`, `trg_nodes_archive_revision`, `trg_nodes_fts_ai`, `trg_nodes_fts_au`) consistently by `(namespace, uid)` so `ws:aaa`/`AX-001` and `ws:bbb`/`AX-001` coexist cleanly without colliding in `nodes`, `node_revisions`, `pending_hitl_mutations`, `hitl_approvals`, or `edges`.
     - Swap `nodes_v4` into `nodes`, bump `PRAGMA user_version = 4`, and advance `cortex_meta.schema_version` and `CORTEX_SCHEMA_VERSION` from `"3.3.0-FINAL"` to **`"3.4.0-FINAL"`**.
     - Immediately after committing, re-enable `PRAGMA foreign_keys = ON` and assert both `PRAGMA foreign_key_check` (0 violations) and `PRAGMA integrity_check` (`"ok"`).
   - Any DDL, foreign-key, or post-commit integrity error aborts the migration and automatically restores the verified pre-v4 backup via `restore_pre_v4_backup` (which also serves as the programmatic pre-v4 recovery helper for `$CORTEX_HOME/backups/cortex-pre-v4-<utc-ts>.sqlite`). Re-running startup on an already-migrated (`user_version >= 4`) database is a strict no-op.
3. **Namespace-Keyed `cortex_code.sqlite::scip_meta` & Scoped Queries:**
   - Migrate `scip_meta` from singleton `id INTEGER PRIMARY KEY CHECK (id = 1)` to **`namespace TEXT PRIMARY KEY`** (`namespace`, `scip_version`, `commit_sha`, `indexed_at`), migrating any pre-existing row under its bound workspace namespace.
   - Replace unscoped lookups across `exocortex.rs` (`db::get_node_by_namespace_and_uid`, `WHERE namespace = ?1 AND uid = ?2`), `consolidate_cmd.rs` (namespace-scoped `nodes` selection and indexed `(namespace, target_uid)` pending dedup removing the arbitrary 500-row cap), `md_sync.rs`, and `relay_sync.rs` so every read/write is strictly bound to the verified session/workspace `ws:<blake3>` namespace.

### 2. Strict Governance & Epistemic Contracts

1. **`md_sync` Atomic Downgrade on Veto, Edit, or Key Revocation (`H8`):**
   - Whenever `md_sync` evaluates a Markdown ADR whose existing SQLite row has `epistemic_status == HUMAN_VERIFIED` and the file is now cryptographically vetoed (`cortex-adr-veto-v1`), edited post-stamp (digest mismatch), fails policy/quorum checks, or relies on a signer revoked at trusted UTC `now_iso`:
     - Execute an atomic SQLite transaction downgrading the node (`HUMAN_VERIFIED -> PROVISIONAL`, and marking stage `DEPRECATED` when backed by a verified `cortex-adr-veto-v1` signature), recording the downgrade/veto provenance in `hitl_approvals` and `audit_ledger`, and returning the mutated `NodeRecord` so `RcuIndex` is updated immediately.
   - Update `trg_nodes_guard_verified_hitl` to authorize verified downgrade/veto transitions backed by a recorded downgrade/veto attestation while preserving `PHYSICAL_DELETE_FORBIDDEN`.
   - `cortex adr veto` (classified under `CommandInitPolicy::LazyStatefulAllowed` per `ADR-0006` §2 so SQLite downgrade and `--db` sync execute fail-closed instead of hitting `StatelessZeroDb`) and `adr_sync` immediately apply the downgrade into `cortex.sqlite` and trigger daemon WAL synchronization so live recall never serves vetoed ADRs as `HUMAN_VERIFIED`.
2. **`relay_sync` Constitutional Protection & `sync push` Egress Enforcement (`H9`):**
   - `relay_sync` **unconditionally rejects** any incoming remote `RelaySyncEvent::UpsertNode` whose target `(namespace, uid)` resolves to a local `CONSTITUTIONAL` node or `NodeType::Axiom` (`RelayApplyError::ConstitutionalMutationForbidden`). Constitutional axioms are governed exclusively by L2 Git `_genesis/constitution.yaml` sealed under `policy.lock.json`, never by remote relay peers.
   - `cortex sync push` and `cortex sync shred` verify `policy.lock.json` via `verify_policy_lock_nofollow` and enforce `effective_controls.egress_mode`: whenever `egress_mode == "strictly_local"` and the configured relay endpoint is non-loopback, fail closed (`EXIT 78`).
   - `cortex sync shred` shreds local DEK material strictly *after* receiving a confirmed `200 OK` acknowledgment from the remote relay (`AX-001` crash-safe side effect).
3. **Mandatory Typed `ApprovalAttestation` in `db::nodes::insert_node` (`H13`):**
   - Eliminate all automatic synthesis of `'cortex_engine_verified'` / `'tty_pin_verified'` rows inside `crates/cortex-core/src/db/nodes.rs`.
   - Require every caller of `db::nodes::insert_node` to supply an explicit typed `attestation: &ApprovalAttestation`:
     - `ApprovalAttestation::Provisional`
     - `ApprovalAttestation::TtyPin { reviewer_id, pin_nonce_hash }` *(maps to `'tty_pin_verified'`)*
     - `ApprovalAttestation::SshSig { reviewer_id, signature, namespace }` *(maps to `'maintainer_sshsig'`)*
     - `ApprovalAttestation::WebAuthn { reviewer_id, assertion_digest }` *(maps to `'webauthn_verified'`)*
     - `ApprovalAttestation::ConstitutionGenesis { constitution_blake3 }` *(maps to `'constitution_seed'`)*
     - `ApprovalAttestation::RelayQuorum { event_id, verified_signers }` *(maps to `'relay_quorum_verified'`)*
     - `#[cfg(test)] ApprovalAttestation::TestSynthetic { reviewer_id }`
   - Any attempt to insert a `HUMAN_VERIFIED` or `CONSTITUTIONAL` node with `ApprovalAttestation::Provisional` fails closed immediately with `ApprovalAttestationRequired` before touching SQLite. Production callers (`approve_tx`, `decide`, `md_sync`, `relay_sync`, `exocortex`, `promote`) persist the genuine channel and cryptographic signature/digest into `hitl_approvals` keyed by `(namespace, uid)`.
4. **End-to-End `AuditLedgerStore` Persistence (`M7`):**
   - Wire `AuditLedgerStore::append_entry` (`events.sqlite::audit_ledger` `BLAKE3` hash chain) across every HITL promotion/rejection, ADR stamp/veto/supersede/downgrade, and grant lifecycle event (`GRANT_REQUESTED`, `GRANT_APPROVED`, `GRANT_REVOKED`, `BREAK_GLASS_GRANT_USED`, `BREAK_GLASS_GRANT_CONSUMED`, `BREAK_GLASS_GRANT_EXPIRED`).
   - Route `EventsStore::record_grant_audit_entry` through `AuditLedgerStore::append_entry` (enforcing NUL-byte rejection, full ancestor-chain symlink checks, and unbroken hash-chain linkage).
   - Fix `events_store.rs` `ON CONFLICT` upserts to refresh `duration_json`, `approved_by`, and recompute the grant MAC on `grant review`, and remove `let _ =` swallowing of audit persistence errors in `grants/cli_cmd.rs`.

### 3. Layered OS Peer Ancestry Quarantine Against Multi-Hop Reparenting

Replace the single-hop `hop == 1` PID-1 check in `crates/cortex-cli/src/ipc/peer_process/ancestry.rs` with layered, metadata-backed ancestry validation powered by `cortex-sys::proc` (`ADR-0006`):

1. **Per-Hop Inspection (`0..=MAX_PEER_ANCESTOR_HOPS`):** At every ancestor hop, inspect both environment variables (`read_proc_environ` -> immediate `FoundTrace` if `CORTEX_ORIGIN_TRACE_ID` is present, catching subagent-spawned `tmux` servers that inherit environment variables) and OS process metadata (`ProcInfo { pid, ppid, pgid, sid, uid, exe_path, has_controlling_tty }`).
2. **Strict PID-1 Termination Classification:**
   - **`hop == 1` (`ppid <= 1`):** Always `Unverified` (direct reparenting or daemonization).
   - **`hop >= 2` (ancestor `A` has `ppid == 1`):** Never blindly `Clean`. Return `Clean` *only* if `A` is verified as a legitimate user session root:
     - **macOS:** `A` is a `launchd`-spawned trusted session/terminal/IDE root (`loginwindow`, `WindowServer`, `Terminal`, `iTerm2`, `WezTerm`, `Alacritty`, `kitty`, `Ghostty`, `tmux`, `screen`, `sshd`, `Cursor`, `Code`, `Antigravity`) whose `proc_pidpath` resolves under verified system/application prefixes (`/System/`, `/Applications/`, `/usr/`, `/opt/homebrew/`, `/nix/store/`) AND either `A.pid == A.sid` or `A` (or a same-session ancestor) owns a real `/dev/ttys*` controlling terminal.
     - **Linux:** `A` is `systemd --user`, `sshd`, `login`, `tmux`, `screen`, or a session leader (`A.pid == A.sid`) whose `/proc/<pid>/exe` resolves under `/usr/bin/`, `/bin/`, or `/usr/lib/systemd/` — explicitly rejecting arbitrary `/tmp`, workspace binaries, or `sh`/`bash`/`python`/`node` helpers reparented to PID 1.
   - **Detached Orphan / `setsid` Rejection:** If `peer_pid` or `hop == 1` invoked `setsid()` with no controlling terminal (`has_controlling_tty == false`) and reparented to PID 1, return `Unverified("detached orphan session")`.
3. **Zero Env-Var Bypass & Defense-in-Depth Pairing:** Trusted session-root rules are compiled/system-owned only — never overridable via ambient environment variables (`AX-002`). Layered ancestry is paired with closing `PreToolUse` process-substitution `<(...)` (`C1`) and workspace-root recursive dump / quoted heredoc (`H2`) leaks of `.git/cortex/ws_cap.token`.

### 4. Per-Harness Safe Internal Path Boundaries Across All Six Harnesses

`ADR-0002` remains the single source of truth for the 4-Tier Deny-Overrides-Allow model (`toolchains.lock.json` and `profiles/**` remain unconditionally **Tier 1 — Non-Grantable Invariant**). To eliminate harness self-blocking (`DF-01a`–`DF-01d`) while closing cross-harness leakage (`DF-01e`), `guard_core::evaluate_pre_tool_use` threads `harness: HarnessId` explicitly and enforces strict **owning-harness-only** internal runtime path boundaries verified via `O_NOFOLLOW`, EUID ownership, canonical path containment (rejecting `..` traversal and symlink escapes), and file-tool restriction (**zero shell `run_command` exemptions**):

| Harness (`HarnessId`) | Strictly Scoped Internal Runtime Allowlist *(Owning Harness ONLY)* | Unconditionally Tier-1 Denied *(All Harnesses, Read & Write)* |
| :--- | :--- | :--- |
| **`Antigravity`** | **Read+Write+List:** `$HOME/.gemini/antigravity/brain/<conversationId>/**` *(excl. `.system_generated/**` by default)* and `.system_generated/swarm/plan.json`. **Read-Only:** `.system_generated/steps/<digits>/output.txt`, `$HOME/.gemini/antigravity/mcp/<server>/<tool>.json`, `$HOME/.gemini/antigravity/mcp/<server>/instructions.md`, and skill dirs. | `$HOME/.gemini/config/**` *(excl. read-only skills)*, `$HOME/.gemini/settings.json`, `$HOME/.gemini/oauth*`, `.system_generated/logs/**` writes, cross-conversation `brain/<other-id>/**`, workspace `.agents/**` & `.gemini/**`. |
| **`Claude`** | **Read-Only:** `$HOME/.claude/skills/**`, `$HOME/.claude/projects/<project>/tool-results/**` *(truncated tool-output spillover)*. **Read+Write:** `$HOME/.claude/plans/**` *(Plan Mode ephemeral plans)*. | `$HOME/.claude/settings*.json`, `$HOME/.claude/hooks/**`, `$HOME/.claude/.credentials*`, `$HOME/.claude/CLAUDE.md`, workspace `.claude/**`. |
| **`Cursor`** | **Read-Only:** `$HOME/.cursor/skills/**`, `$HOME/.cursor/projects/<project>/agent-tools/**` *(truncated tool spillover)*, `$HOME/.cursor/projects/<project>/mcps/**/*.json` *(lazy MCP descriptors)*. | `$HOME/.cursor/hooks.json`, `$HOME/.cursor/mcp.json`, `$HOME/.cursor/cli-config.json`, workspace `.cursor/**`. |
| **`Gemini`** *(CLI)* | **Read-Only:** `$HOME/.gemini/skills/**`, scoped `$HOME/.gemini/tmp/<hash>/**` runtime scratch/tool-outputs. | `$HOME/.gemini/settings.json`, `$HOME/.gemini/oauth_creds.json`, `$HOME/.gemini/GEMINI.md`, `$HOME/.gemini/antigravity/**`, workspace `.gemini/**`. |
| **`OpenCode`** | **Read-Only:** `$HOME/.config/opencode/skills/**`. | `$HOME/.config/opencode/opencode.json*`, plugins, auth/credentials, workspace `.opencode/**`. |
| **`Pi`** | **Read-Only:** `$HOME/.pi/agent/skills/**`. | `$HOME/.pi/agent/extensions/**`, `settings.json`, auth/credentials, workspace `.pi/**`. |

Cross-harness access (for example, `Claude` accessing Antigravity `brain/` or `Cursor` `agent-tools/`) is unconditionally denied (`TIER1_CORTEX_INVARIANT`, `EXIT 78`) and verified by a 6x6 cross-harness isolation test matrix.

## Alternatives Considered

1. **Prefixing node UIDs with workspace hashes (`ws:<hash>:AX-001`) instead of Migration v4:** Rejected — breaks human-readable `AX-001` / `ADR-0005` UIDs across Git frontmatter, `md_sync`, `relay_sync`, and CLI commands, while leaving singleton `scip_meta` and missing `PRAGMA auto_vacuum = INCREMENTAL` unresolved.
2. **Rejecting every ancestor chain terminating at PID 1 (`hop >= 1`) without session-root classification:** Rejected — causes false-positive lockouts for legitimate human operators using `tmux`, `screen`, `Terminal.app` / `iTerm2` under `launchd`, or `systemd --user` desktop terminals.
3. **Keeping `md_sync` promote-only (no automatic downgrade) or permitting remote Relay constitutional edits:** Rejected — allows vetoed, tampered, or revoked ADRs to remain permanently authoritative in live recall and lets remote relay peers subvert local L2 Git axioms.
4. **Maintaining a shared cross-harness exemption for `~/.gemini/antigravity/**` or moving harness internals to Tier 2A grants:** Rejected — cross-harness exemptions violate least privilege (`DF-01e`), while forcing humans to manually grant every truncated tool output or MCP schema JSON creates severe consent fatigue and breaks basic harness operability.

## Steelman Coverage

Every blind spot raised across `cortex_steelman_challenge` Challenge 1 (Migration v4 and strict governance) and Challenge 2 (layered OS peer ancestry and per-harness path boundaries), anchored to `ADR-0001`..`ADR-0004` with `security-stride`, `distributed-sre`, and `finops-llm` active, is explicitly mitigated:

| Blind Spot | Architectural Answer |
| :--- | :--- |
| **`[Challenge 1 — AX-001 / distributed-sre]` Partial storage failure, exclusive table lock, crash-after-commit replay & rollback without schema lock-in** | Before Migration v4 opens any DDL transaction, CORTEX-OS creates a `0600` `O_NOFOLLOW` backup at `$CORTEX_HOME/backups/cortex-pre-v4-<utc-ts>.sqlite` using `rusqlite::backup::Backup` and verifies `PRAGMA integrity_check = ok`. Migration refuses to run while `cortex serve` holds the UDS lock, disables `PRAGMA foreign_keys = OFF` outside the active transaction, executes the entire rebuild (`nodes_v4` & namespace-scoped `edges` copy -> index & trigger rebuild -> `PRAGMA user_version = 4`) inside a single `BEGIN IMMEDIATE` transaction, then immediately re-enables `PRAGMA foreign_keys = ON` and verifies `PRAGMA foreign_key_check` and `PRAGMA integrity_check`. Re-execution on `user_version >= 4` is idempotent; any DDL, foreign-key, or post-commit integrity error triggers automatic backup restoration via `restore_pre_v4_backup` (from the verified `0600` snapshot in `$CORTEX_HOME/backups/`). |
| **`[Challenge 1 — STRICT / AX-002]` Cross-tenant identifier leakage & bypassing session-bound `namespace` (BOLA)** | Every read/write across `nodes`, `scip_meta`, `consolidate`, `md_sync`, `relay_sync`, and `audit_ledger` derives `namespace` strictly from canonical workspace/UDS session binding (`ws:<blake3>` computed from `<common_git_dir>/cortex/ws_cap.token` or canonical non-git root digest) — never from untrusted client fields, unsigned `constitution.yaml` `project_id`, or unscoped `""` fallback queries. |
| **`[Challenge 2 — AX-002 / ADR-0002]` Blast radius of OS peer ancestry changes & per-harness path exemptions** | Layered ancestry is verified against a full matrix covering direct shells, `tmux`, `screen`, `launchd`, and `systemd --user` (`Clean`) versus 1-, 2-, and 3-hop clean-env reparented subagents and detached `setsid` orphans (`Unverified`), with zero env-var overrides (`AX-002`). Per-harness runtime exemptions require exact `HarnessId` ownership + `O_NOFOLLOW` + EUID check + canonical containment + non-shell tool verification, validated by a 6x6 cross-harness isolation test suite; `toolchains.lock.json`, `profiles/**`, settings, hooks, credentials, and `.system_generated/logs/**` writes stay unconditionally Tier-1 denied. |
| **`[security-stride]` Symlink ancestor resolution, `O_NOFOLLOW` & zero dynamic SQL concatenation** | Pre-migration backups, `audit_ledger` opens (full ancestor walk to root), `md_sync` reads, and all six harness internal path checks enforce `O_NOFOLLOW | O_NONBLOCK` and full ancestor symlink validation. All Migration v4 queries, typed `ApprovalAttestation` inserts, and `AuditLedgerStore` appends use strictly parameterized `rusqlite::params!` with zero dynamic SQL string concatenation. |
| **`[AX-003]` Premature abstraction & operational economics** | Grounded in four concrete audited production failure classes: (a) cross-workspace `AX-001` / `scip_meta` collisions (`C4`), (b) stale vetoed ADRs, remote constitutional downgrades, auto-forged `tty_pin_verified` rows, and unwired audit chains (`H8`, `H9`, `H13`, `M7`), (c) 2-hop clean-env reparenting quarantine escape (`C2`), and (d) live Antigravity self-blocking and cross-harness exemption leakage (`H5`, `DF-01a`–`DF-01e`). Zero new external dependencies or policy DSLs are introduced. |
| **`[finops-llm]` Hot-path latency, token multiplier, fail-closed `cloud_llm` egress & idempotency** | Zero LLM calls or recall token inflation (`MAX_ACTIVE_PACKS = 2` and `max_retries = 2` remain frozen). `egress_mode = "strictly_local"` is enforced fail-closed on `cortex sync push` and `sync shred` (blocking non-loopback relays), and local DEK shredding waits for remote `200 OK` ACK. `md_sync` downgrades, `audit_ledger` entries (`UNIQUE(entry_id)`), and Migration v4 are strictly idempotent under retries. |

## Consequences

- **One-way-door commitments:** The `3.4.0-FINAL` SQLite schema (`UNIQUE(namespace, uid)`, namespace-keyed `scip_meta`, `PRAGMA auto_vacuum = INCREMENTAL`), typed `ApprovalAttestation` API contract on `db::nodes::insert_node`, unconditional rejection of remote `CONSTITUTIONAL` relay mutations, atomic `md_sync` downgrade semantics, layered PID-1 ancestry validation, and strict 6-harness internal path isolation are durable architectural contracts.
- **Upgrade & compatibility impact:** Pre-`3.4.0` binaries refuse to write to a `user_version = 4` database with a clear upgrade prompt (`N-1` safety), while `v3.8.0+` binaries upgrade existing `3.3.0-FINAL` databases automatically with a verified `0600` pre-v4 backup and rollback path.
- **Operational benefits:** Multi-repository workstations sharing `$CORTEX_HOME` achieve true workspace isolation across both `cortex.sqlite` and `cortex_code.sqlite`, vetoed/tampered ADRs can no longer persist as `HUMAN_VERIFIED`, every governance transition leaves an unbroken `BLAKE3` audit trail, multi-hop subagent reparenting no longer defeats quarantine, and all six coding harnesses operate without self-blocking or cross-harness privilege leakage.

## Human Sealing

```sh
git add docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md && cortex adr stamp --staged
git add docs/adr/ADR-0005-schema-v4-strict-governance-and-layered-ancestry.md && git commit -m 'docs(adr): seal ADR-0005 schema v4, strict governance, layered ancestry, and 6-harness boundaries'
```
