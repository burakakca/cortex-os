---
uid: ADR-0027
title: Opt-in read-only Tier-2A subagent grants and start-time-pinned PID-1 orphan parent re-authentication
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-07
review_horizon_days: 180
path_globs:
  - crates/cortex-sys/src/proc.rs
  - crates/cortex-core/src/grants/types.rs
  - crates/cortex-core/src/grants/mac.rs
  - crates/cortex-core/src/grants/mod.rs
  - crates/cortex-cli/src/grants/store.rs
  - crates/cortex-cli/src/grants/reauth.rs
  - crates/cortex-cli/src/grants/consume.rs
  - crates/cortex-cli/src/grants/cli/approve.rs
  - crates/cortex-cli/src/grants/cli/mod.rs
  - crates/cortex-cli/src/ipc/peer_process/ancestry.rs
  - crates/cortex-cli/src/ipc/peer_process/trusted_roots.rs
  - crates/cortex-cli/src/harnesses/guard_phase2.rs
  - crates/cortex-cli/src/harnesses/stop_gate.rs
  - crates/cortex-cli/src/serve/rpc_handlers.rs
  - crates/cortex-cli/src/xml_envelope/grants.rs
  - crates/cortex-cli/src/cli/args_governance.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/cortex_cli_policy.rs
risk_tags:
  - security
  - governance
  - grants
  - quarantine
  - process-ancestry
  - one_way_door
cortex_stamp: 93193492aa4284fe182075512a36904768dad9eb7edc5775404d7b3855159ce5
stamped_blake3: 93193492aa4284fe182075512a36904768dad9eb7edc5775404d7b3855159ce5
stamped_at: 2026-12-07T18:14:11.545765000Z
cortex_bound_blake3: a8a79830837be447dd48f88fa8dc522efce0139179c97e1ad08590ed734c9ede
---

# ADR-0027: Opt-In Read-Only Tier-2A Subagent Grants and Start-Time-Pinned PID-1 Orphan Parent Re-Authentication

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` grant-use authorization and OS process-ancestry contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5`, `policy.lock.json` `schema_version = "1.3"`, and `GRANT_STORE_SCHEMA_VERSION = 1` remain backward-compatible; existing `allow_subagents: false` grants remain byte-identical and verifiable): narrows the blanket `grant_use` quarantine in `ADR-0002` and `ADR-0005` along two strictly bounded, human `/dev/tty`-confirmed carve-outs — (1) explicit opt-in `allow_subagents` delegation strictly limited to ephemeral Tier-2A (`Tier2Grantable`) `FsRead` canonical path grants, and (2) explicit `/dev/tty` PIN-confirmed, kernel-start-time-pinned parent-session re-authentication (`cortex grant reauth-session`) for legitimate top-level sessions reparented to PID 1 (or Linux `systemd --user`) after a mid-session harness server restart. Workspace path tiers remain governed by **`ADR-0020`**; local Git writes remain governed by **`ADR-0021`**; shell CLI classification remains governed by **`ADR-0022`**. Sealed `ADR-0001`..`ADR-0026` remain strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, anchored to `AX-001`..`AX-005`, `ADR-0011`, `ADR-0013`, `DEC-49AF277CBD37`, and `rust-governance-kernel` cartridge invariants); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Under `ADR-0002` and `ADR-0005`, `PreToolUse` Phase 2 (`guard_phase2.rs`) and `Stop` write-receipt acceptance (`stop_gate.rs`) invoke `check_non_subagent_for_grant_use()` -> `ensure_human_non_subagent_process("grant_use")`, which fails closed with `SelfCorroborationForbidden` whenever OS ancestry inspection detects either a subagent trace (`CORTEX_ORIGIN_TRACE_ID`) or an unverified PID-1 orphan chain (`verify_pid1_root_chain`). While `ADR-0020`'s default `external_host_policy = "hands_off"` removes grant friction for non-secret external paths in unlocked workspaces, two concrete operational deadlocks persist whenever repositories enforce strict external-host containment (`strict_grant_required` / `readonly_allowed`) or custom Tier-2A path protections:

1. **Zero Read-Only Grant Path for Subagents in Locked Workspaces:** Multi-agent research and audit workflows running in locked workspaces cannot read human-preapproved Tier-2A reference directories (such as prior audit outputs or workspace-protected workflow specs) from subagent sessions, even when a human operator is willing to grant time-bounded, strictly read-only access via `/dev/tty`.
2. **Unrecoverable Post-Restart PID-1 Orphan Parent Lockout:** When an IDE or agent harness server (including `node`/`bun`-hosted harnesses) restarts mid-session, the surviving top-level parent session is reparented to PID 1 (`ppid == 1`, `tty_nr == 0`) or Linux `systemd --user`. Because `verify_pid1_root_chain` must reject unattested detached orphans to block double-fork/`setsid()` subagent escapes, the legitimate parent session loses all `grant_use` capability with zero in-session recovery path short of abandoning and restarting the entire session.

Weakening PID-1 rejection globally, allowing subagents to inherit parent write/secret grants, or trusting environment variables would open trivial quarantine escapes. Explicit `/dev/tty` opt-in delegation for ephemeral Tier-2A `FsRead` grants and kernel-birth-pinned parent-session attestations close both deadlocks while preserving fail-closed `ADR-0002` / `ADR-0005` security walls.

## Decision

### 1. Opt-In Read-Only Tier-2A Subagent Grants (`allow_subagents`)

1. **Additive N-1 Grant Model & Domain-Separated MAC (`crates/cortex-core/src/grants/{types,mac}.rs`):**
   - Add `#[serde(default, skip_serializing_if = "std::ops::Not::not")] pub allow_subagents: bool` to `ActiveGrant` (default `false`).
   - Optionally add `#[serde(default, skip_serializing_if = "std::ops::Not::not")] pub request_subagent_read: bool` on `PendingGrantRequest` strictly as an untrusted `PROVISIONAL` advisory hint — it holds **zero** authority unless the human explicitly confirms `--allow-subagents` in physical `/dev/tty`.
   - Preserve `GRANT_STORE_SCHEMA_VERSION = 1` and N-1 byte-identical verification: in `compute_grant_mac`, when `grant.allow_subagents == false`, hash the exact existing v1 byte sequence so every pre-existing grant validates with zero store churn; when `grant.allow_subagents == true`, append the domain-separated suffix `b"allow_subagents:1\0"` prior to finalization. Flipping `allow_subagents` between `false` and `true` on disk therefore fails `verify_grant_mac` in constant time.
2. **Fail-Closed Structural Guardrails (`validate_grant_invariants`):**
   - Define `pub const SUBAGENT_RO_TTL_MAX_SECS: u64 = 7_200;` (`2h`).
   - Whenever `grant.allow_subagents == true`, ALL of the following MUST hold (otherwise `validate_grant_invariants` fails closed with `POLICY_TAMPER_DETECTED`):
     - `grant.tier == GrantTier::Tier2Grantable` — **never** `Tier2SensitiveBreakGlass` (Tier-2B secrets), Tier 1, or Tier 0.
     - `grant.capability == GrantCapability::FsRead` and `GrantTarget::Path { .. }` — **never** `FsWrite` or `GitLocalWrite`.
     - `grant.duration` is strictly `GrantDuration::Once { .. }` (`<= 10m`) OR `GrantDuration::Ttl { ttl_secs }` with `TTL_GRANT_MIN_SECS <= ttl_secs <= SUBAGENT_RO_TTL_MAX_SECS` (`<= 2h`) and matching `expires_at_unix` — **never** `Standing` (`--permanent`) and **never** `Session`.
     - Canonical target path rejects broad OS top-level directories (`!is_broad_os_top_level_dir(canonical_path)`), zero glob wildcards, and full `O_NOFOLLOW` canonical containment. Tier-1, Tier-0, and Tier-2B Deny-Overrides-Allow carve-outs remain unconditional even inside recursive Tier-2A subtrees.
3. **Human `/dev/tty` Minting & Subagent Context Filtering:**
   - Add opt-in `--allow-subagents` flag to `cortex grant approve` and `cortex grant add` (both remain strictly `MutatingForbidden` for agents under `ADR-0022`, with zero Clap aliases). Combining `--allow-subagents` with `--mode write`, `--git-local`, `--permanent`, `--session`, TTL `> 2h`, or any non-Tier-2A target fails closed (`CLI_USAGE_ERROR` `EXIT 64` or `POLICY_TAMPER_DETECTED` `EXIT 78`).
   - Physical `/dev/tty` confirmation explicitly renders `Subagent Read-Only: ENABLED (Tier-2A FsRead only; writes/Tier-2B/secrets remain blocked)` prior to 4-digit PIN acceptance.
   - In `rpc_handlers.rs` / `xml_envelope/grants.rs`, when `origin_trace_id.is_some()`, `<active_grants>` MUST be filtered strictly to active `Tier2Grantable` + `FsRead` grants where `allow_subagents == true` (never exposing write, `GitLocalWrite`, Tier-2B, or parent-only grant targets, and never emitting grant `reason`).

### 2. Kernel-Birth-Pinned PID-1 Orphan Parent-Session Re-Authentication

1. **Kernel Process Birth Identity (`crates/cortex-sys/src/proc.rs`, Zero New `unsafe` Blocks):**
   - Extend `ProcInfo` with `pub start_time_token: Option<u64>`:
     - **macOS:** Populate from the existing `libc::proc_bsdinfo` returned by `proc_pidinfo(PROC_PIDTBSDINFO)` via `pbi_start_tvsec.saturating_mul(1_000_000).saturating_add(pbi_start_tvusec)` (**zero** new `unsafe` blocks and zero extra syscalls; `PROC_PIDT_SHORTBSDINFO` fallback yields `None`, failing closed for attestation).
     - **Linux:** Parse `/proc/<pid>/stat` field 22 (`starttime` in kernel clock ticks since boot) inside existing `parse_linux_proc_stat` (**zero** `unsafe` and zero extra syscalls).
2. **MAC-Protected, Anti-Rollback Local Attestation Store (`crates/cortex-cli/src/grants/reauth.rs`):**
   - Store attestations in `$CORTEX_HOME/grants/reauth_sessions.json` paired with a monotonic anti-rollback counter in `$CORTEX_HOME/grants/reauth_epoch.lock`, keeping `grants/store.rs` and `epoch.lock` v1 format untouched.
   - Enforce identical `ADR-0002` storage invariants: `0700` dir, `0600` regular files, `O_NOFOLLOW | O_NONBLOCK`, EUID ownership, `(mode & 0o077) == 0`, `flock(LOCK_EX)` via `grants.lock`, and `BLAKE3_keyed` MACs using `grants.key` with distinct domain tags (`b"cortex-grants-v1\0reauth_session\0"`, `b"cortex-grants-v1\0reauth_store\0"`, `b"cortex-grants-v1\0reauth_epoch\0"`).
   - Hard operational bounds: `MAX_REAUTH_SESSIONS = 8`, `MAX_REAUTH_STORE_BYTES = 16_384` (`16 KiB`), `REAUTH_TTL_MIN_SECS = 60`, `REAUTH_TTL_DEFAULT_SECS = 7_200` (`2h`), `REAUTH_TTL_MAX_SECS = 28_800` (`8h`), and `CLOCK_ROLLBACK_TOLERANCE_SECS = 5`.
   - Each `ReauthSessionAttestation` binds `(attestation_id, workspace_ns, pid, start_time_token, uid, canonical_exe_path, created_at_unix, expires_at_unix, mac_hex)`.
3. **Human `/dev/tty` Re-Auth CLI & Kill-Switch (`cortex grant reauth-session`):**
   - Add `GrantSubcommand::ReauthSession` (`--pid <PID>`, optional `--ttl <DURATION>`, `--revoke <ID>`, `--revoke-all`, `--workspace`, `--json`), classified strictly as **`MutatingForbidden`** under `ADR-0022` (verified by recursive Clap parity tests).
   - Minting requires the invoking CLI process to pass `ensure_human_non_subagent_process("grant_reauth_session")` AND physical `/dev/tty` 4-digit PIN confirmation displaying `pid`, `comm`, `canonical_exe_path`, `start_time_token`, `workspace_ns`, and `ttl`.
   - Before minting, validate target `<PID>` fail-closed:
     - Reject `pid <= 1` or `pid == std::process::id()`.
     - Read live `ProcInfo`: require `info.uid == current_euid()`, `info.start_time_token.is_some()`, and `info.exe_path` present, clean (absolute, no `..`, no NUL, no `" (deleted)"` suffix), and basename `!= "cortex"`.
     - Inspect `<PID>`'s live environment and ancestry (`inspect_peer_process_origin_trace(pid)`): if `CORTEX_ORIGIN_TRACE_ID` is found on `<PID>` or any ancestor (`FoundTrace`), **refuse fail-closed** with `SelfCorroborationForbidden` (`EXIT 78`).
   - Every mint and revocation appends an authenticated entry to `events.sqlite` (`audit_ledger`) and increments `reauth_epoch.lock`.
   - `cortex grant revoke --all` atomically revokes **both** active workspace grants and active workspace `reauth_sessions` (bumping `reauth_epoch.lock` under the same `grants.lock`).

### 3. Unified Runtime Enforcement Matrix (`guard_phase2.rs`, `grants/consume.rs`, `stop_gate.rs`)

Replace the binary `check_non_subagent_for_grant_use()` decision at `grant_use` sites with a four-state `GrantCallerIdentity` classifier evaluated strictly against the verified OS ancestry chain:

| `GrantCallerIdentity` | Ancestry Condition | `PreToolUse` `grant_use` (`guard_phase2.rs`) | `Stop` Write Receipts (`stop_gate.rs`) | Human Governance CLI (`approve`/`decide`/`adr`/`grant`/`policy`) |
| :--- | :--- | :--- | :--- | :--- |
| **`VerifiedHumanParent`** | `PeerTraceInspection::Clean` (zero `CORTEX_ORIGIN_TRACE_ID`, verified session root) | Full verified `grant_use` (Tier-2A/2B, Read/Write/GitLocal) | Allowed | Allowed (with `/dev/tty` + PIN / SSHSIG) |
| **`ReauthenticatedOrphanParent`** | `PeerTraceInspection::Unverified` at PID 1 / `systemd --user`, **zero** `CORTEX_ORIGIN_TRACE_ID` anywhere in `chain[0..=root]`, AND `root_ancestor` (or `child_under_systemd` on Linux) matches an active, unexpired, MAC-verified `ReauthSessionAttestation` for the current `workspace_ns` on exact `(pid, start_time_token, uid, canonical_exe_path)` | Full verified `grant_use` strictly for `workspace_ns` | Allowed strictly for `workspace_ns` | **Unconditionally DENIED** (`SelfCorroborationForbidden`) |
| **`QuarantinedSubagent`** | `PeerTraceInspection::FoundTrace(trace)` anywhere in `chain` (ALWAYS takes precedence over any attested ancestor!) | **ONLY** when EVERY batch target is `Tier2Grantable` + `FsRead` AND covered by an active grant with `allow_subagents == true` (all-targets conjunction `TM-13`, `lstat` re-walk `TM-07`, `audit_ledger` tagged with `trace`) | **Unconditionally DENIED** | **Unconditionally DENIED** (`SelfCorroborationForbidden`) |
| **`UnverifiedOrphan`** | `PeerTraceInspection::Unverified` with no valid matching attestation (or PID/start-time/exe/workspace/MAC/epoch mismatch) | **Unconditionally DENIED** (never eligible for `allow_subagents` grants either) | **Unconditionally DENIED** | **Unconditionally DENIED** (`SelfCorroborationForbidden`) |

Key anti-laundering invariant: if a re-authenticated parent harness later spawns a subagent carrying `CORTEX_ORIGIN_TRACE_ID`, `FoundTrace` is detected at the subagent hop **before** reaching the attested parent root, so the subagent is strictly classified as `QuarantinedSubagent` and NEVER inherits parent write/secret grants.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0026` remain strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0002`** (Scoped Human-Approved Access Grants & 4-Tier Model) | Adds opt-in `allow_subagents: bool` (default `false`) on `ActiveGrant` strictly for ephemeral Tier-2A `FsRead` canonical path grants; narrows §4 subagent `<active_grants>` stripping to allow only `allow_subagents == true` Tier-2A `FsRead` entries. | 4-Tier Deny-Overrides-Allow precedence, Tier-1/Tier-0 unconditional non-grantability, Tier-2B single-file ephemeral break-glass & `--ack-secret-risk`, physical `/dev/tty` 4-digit PIN confirmation, `O_NOFOLLOW` `lstat` re-walk, all-targets batch conjunction (`TM-13`), atomic `--once` consumption (`TM-18`), `BLAKE3_keyed` MACs, and `GRANT_STORE_SCHEMA_VERSION = 1` compatibility. |
| **`ADR-0005`** (Layered OS Peer Ancestry & Subagent Quarantine) | Adds start-time-pinned `/dev/tty` `ReauthSessionAttestation` resolution exclusively for `grant_use` (`guard_phase2.rs` & `stop_gate.rs`) when a legitimate PID-1 / `systemd --user` orphan parent matches `(pid, start_time_token, uid, canonical_exe_path, workspace_ns)` with zero `CORTEX_ORIGIN_TRACE_ID` in the ancestry chain. | Default fail-closed rejection of unattested PID-1 / `setsid()` / `systemd --user` orphans, 8-hop ancestry walk, zero env-var bypasses, `SelfCorroborationForbidden` across all human governance CLI commands (`approve`, `decide`, `reject`, `adr`, `grant`, `policy`, `orchestrate`), and root-owned `/etc/cortex/trusted_session_roots`. |
| **`ADR-0006`** (`crates/cortex-sys` FFI Boundary) | Extends `cortex_sys::proc::ProcInfo` with `start_time_token: Option<u64>` read from already-fetched macOS `proc_bsdinfo` and Linux `/proc/<pid>/stat` with zero new `unsafe` blocks. | `#![forbid(unsafe_code)]` outside `crates/cortex-sys`, zero new `unsafe` blocks, and `StatelessZeroDb` runtime tiers. |
| **`ADR-0022`** (Clap-Derived Shell CLI Governance Boundary) | Classifies new `GrantSubcommand::ReauthSession` strictly as `MutatingForbidden` and adds `--allow-subagents` (no alias) to `MutatingForbidden` `grant approve` / `grant add`. | Exhaustive recursive Clap parity CI test and zero relaxation of read-only allowlists. |

## Alternatives Considered

1. **Globally Allow Detached PID-1 Orphans or Generic `node`/`bun` Roots in `trusted_roots.rs`:** Rejected — permits any subagent to escape quarantine via double-fork + `setsid()` + `env -u CORTEX_ORIGIN_TRACE_ID` under a generic interpreter process.
2. **Allow Subagents to Inherit All Parent Tier-2A Grants Automatically (Including Writes or Standing Grants):** Rejected — violates least privilege and `AX-002` by exposing repository workflow edits (`.github/workflows/**`), local git writes, and long-lived standing grants to untrusted delegated subagents without explicit human consent.
3. **Authenticate Orphan Parent Sessions via an Environment Variable Token:** Rejected — environment variables are trivially copied or forged across child/subagent processes, violating `ADR-0005`'s zero-env-var-bypass guarantee.
4. **Docs-Only Parent-Proxy Pattern With Zero Code Changes:** Rejected by owner — leaves multi-agent subagents blocked in `Strict` (`strict_grant_required`) workspaces and leaves reparented parent sessions permanently stranded after mid-session harness restarts.

## Steelman Coverage

Counter-thesis (`AX-002`, `ADR-0011`, `ADR-0013`, `DEC-49AF277CBD37`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-002)]` Human-only authority vs. subagent/orphan grant use** | Agents and subagents can never self-approve grants, flip `allow_subagents`, or mint `reauth_sessions`: every delegation and every orphan parent attestation requires a verified non-subagent human operator at physical `/dev/tty` with a 4-digit PIN, and `grant_use` remains strictly decoupled from human governance mutations (`approve`/`decide`/`adr`/`grant`/`policy` stay unconditionally denied for both subagents and re-authenticated orphans). |
| **`[2: Guardian Scope (STRICT)]` Secret containment & zero-leakage egress (`AX-003`, `ADR-0011`)** | `allow_subagents` is structurally forbidden on Tier-2B secrets, Tier-1/Tier-0 invariants, `FsWrite`, `GitLocalWrite`, `Standing`, `Session`, broad OS directories, and globs (`validate_grant_invariants` + Deny-Overrides-Allow carve-outs on recursive subtrees); subagent `<active_grants>` strips all non-`allow_subagents` / write / Tier-2B entries; `cloud_llm` default egress isolation and `local_only` memory/SCIP walls remain 100% untouched. |
| **`[3: Revoked Precedent (DEC-49AF277CBD37)]` Unified fail-closed enforcement across planes** | One single `GrantCallerIdentity` classifier governs both `guard_phase2.rs` and `stop_gate.rs`, strictly enforcing `FoundTrace` precedence over any attested parent ancestor so child subagents can never be laundered through a re-authenticated parent harness, and unifying revocation under `cortex grant revoke --all` + monotonic `reauth_epoch.lock`. |
| **`[rust-governance-kernel]` Symlink/SQL safety, zero-`unsafe`, modularity, N-1 compatibility (`AX-001`/`AX-004`/`AX-005`)** | `$CORTEX_HOME/grants/reauth_sessions.json` and `reauth_epoch.lock` enforce `0700`/`0600`, `O_NOFOLLOW \| O_NONBLOCK`, EUID checks, `flock(LOCK_EX)`, `BLAKE3_keyed` MACs, `<= 8` entries / `<= 16 KiB` bounds, and parameterized `events.sqlite` audit appends; `start_time_token` adds zero `unsafe` blocks in `crates/cortex-sys/src/proc.rs`; new reauth logic lives in dedicated `crates/cortex-cli/src/grants/reauth.rs` (`<= 500` non-test LOC, zero growth on `grants/store.rs`); and `GRANT_STORE_SCHEMA_VERSION = 1` + v1 `compute_grant_mac` stay 100% N-1 byte-identical for `allow_subagents == false` grants. |

## Consequences

- **One-way-door commitments:** `ActiveGrant` gains opt-in `allow_subagents: bool` (default `false`, N-1 byte-identical v1 MAC when `false`, domain-separated `b"allow_subagents:1\0"` MAC suffix when `true`) restricted by `validate_grant_invariants` exclusively to `Tier2Grantable` + `FsRead` + `GrantTarget::Path` + ephemeral `Once` (`<= 10m`) or `Ttl` (`<= 2h`) without broad OS top-level dirs; `cortex_sys::proc::ProcInfo` gains `start_time_token: Option<u64>` (zero new `unsafe` blocks); `$CORTEX_HOME/grants/{reauth_sessions.json,reauth_epoch.lock}` stores bounded (`<= 8` entries, `<= 16 KiB`, TTL `<= 8h`), `BLAKE3_keyed` MAC-authenticated, anti-rollback parent attestations minted strictly via `/dev/tty` PIN `cortex grant reauth-session` (`MutatingForbidden` under `ADR-0022`) and atomically revoked by `cortex grant revoke --all`; `GrantCallerIdentity` enforces strict `FoundTrace` precedence over attested ancestors, denies `UnverifiedOrphan` unconditionally, limits `QuarantinedSubagent` strictly to all-`Tier2Grantable` all-`FsRead` `allow_subagents == true` batches with `origin_trace_id` audit attribution, and scopes `ReauthenticatedOrphanParent` strictly to `grant_use` (`guard_phase2.rs` + `stop_gate.rs`) for its attested `workspace_ns` while keeping all human governance CLI mutations unconditionally blocked.
- **Verification contract:** Verify via unit and integration tests: (1) existing v1 grants (`allow_subagents: false`) verify byte-identically under `verify_grant_mac`, while flipping `allow_subagents` `false -> true` or `true -> false` fails MAC verification; (2) `validate_grant_invariants` and `cortex grant approve`/`add --allow-subagents` reject Tier-2B, Tier-1, Tier-0, `FsWrite`, `GitLocalWrite`, `Standing`, `Session`, TTL `> 7200s`, broad OS directories, and globs fail-closed; (3) `QuarantinedSubagent` passes `guard_phase2.rs` for an all-`FsRead` Tier-2A batch covered by an `allow_subagents == true` grant (recording `origin_trace_id` in `audit_ledger`), fails closed on any mixed batch containing `FsWrite`, Tier-2B, Tier-1, symlink component (`TM-07`), or parent-only grant without consuming `--once` pads, fails closed on `stop_gate.rs`, and sees strictly `allow_subagents == true` Tier-2A `FsRead` grants in `<active_grants>`; (4) `ProcInfo::start_time_token` populates accurately on macOS and Linux with zero new `unsafe` blocks, `ReauthSessionAttestation` passes `guard_phase2.rs` and `stop_gate.rs` ONLY on exact `(pid, start_time_token, uid, canonical_exe_path, workspace_ns)` match, fails closed on PID-reuse (`start_time_token` or `exe_path` change), workspace mismatch, clock rollback, TTL expiry, `reauth_epoch.lock` rollback, or `cortex grant revoke --all`, refuses to mint on a subagent PID carrying `CORTEX_ORIGIN_TRACE_ID`, never launders a child subagent spawned under an attested parent, and never bypasses `ensure_human_non_subagent_process` on human governance CLI commands; and (5) `ADR-0022` recursive Clap parity tests confirm `cortex grant reauth-session` is `MutatingForbidden` with zero aliases.
