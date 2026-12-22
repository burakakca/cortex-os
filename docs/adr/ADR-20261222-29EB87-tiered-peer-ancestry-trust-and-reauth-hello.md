---
uid: ADR-20261222-29EB87
title: "Decoupled 3-tier OS peer ancestry trust, live daemon reauth alignment, and authoritative getpwuid_r home resolution"
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-22
review_horizon_days: 180
path_globs:
  - crates/cortex-sys/src/uid.rs
  - crates/cortex-cli/src/ipc/peer_process/mod.rs
  - crates/cortex-cli/src/ipc/peer_process/ancestry.rs
  - crates/cortex-cli/src/ipc/peer_process/trusted_roots.rs
  - crates/cortex-cli/src/ipc/peer_process/tests.rs
  - crates/cortex-cli/src/serve.rs
  - crates/cortex-cli/src/serve/backend_ops.rs
  - crates/cortex-cli/src/serve/recall_grants.rs
  - crates/cortex-cli/src/serve/lifecycle/mod.rs
  - crates/cortex-cli/src/serve/lifecycle/dispatch.rs
  - crates/cortex-cli/src/serve/rpc_handlers.rs
  - crates/cortex-cli/src/serve/rpc_admin/mod.rs
  - crates/cortex-cli/src/serve/rpc_admin/promote.rs
  - crates/cortex-cli/src/harnesses/stateless_fallback/mod.rs
  - crates/cortex-cli/src/mcp_stdio/dispatch.rs
  - crates/cortex-cli/src/mcp_stdio/offline.rs
  - crates/cortex-cli/src/commands/daemon.rs
  - crates/cortex-cli/src/commands/memory.rs
risk_tags:
  - security
  - governance
  - process-ancestry
  - grants
  - one_way_door
cortex_stamp: c376b5e420a546b1e1d938367581b959f5a83cad1c8a1eca47f16ac0c4e29778
stamped_blake3: c376b5e420a546b1e1d938367581b959f5a83cad1c8a1eca47f16ac0c4e29778
stamped_at: 2026-12-22T08:32:38.115598000Z
cortex_bound_blake3: 14777edb987f8c4fc3775f36b292976ebcf8af1f1d6294621f20b9e47e8d4d16
---

# ADR-20261222-29EB87: Decoupled 3-Tier OS Peer Ancestry Trust, Live Daemon Reauth Alignment, and Authoritative `getpwuid_r` Home Resolution

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` OS peer-ancestry trust classification and daemon-session alignment contract (`0` SQLite DDL migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` frozen; `0` IPC wire-protocol breaking changes; `0` `policy.lock.json`, `managed.lock.json`, or `grants` v1 store format changes; `0` external Cargo dependencies; `0` Apple framework FFI; `#![forbid(unsafe_code)]` preserved outside `crates/cortex-sys`): narrowly amends `ADR-0005` §3 (layered OS peer ancestry), `ADR-0006` §3 (`crates/cortex-sys/src/uid.rs` POSIX `libc` FFI inventory), and `ADR-0027` §3 (aligning daemon `HELLO` + `RecallContext` `<active_grants>` visibility and offline recall monotonic downgrade with live-verified `ReauthSessionAttestation`). All previously sealed ADRs in `docs/adr/` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `suggested_adr_uid: ADR-20261222-29EB87`, `requires_checklist_coverage: true`, `active_pack_ids: ["rust-governance-kernel"]`, watched domain `Unsafe FFI Boundary, Deterministic Runtime Tiers & N-1 Schema Compatibility (HIGH)`, matched axioms `AX-001`..`AX-005`, matched verified records `ADR-0005` and `ADR-0027`, and SCIP 1-hop callers `crates/cortex-cli/src/ipc.rs` and `crates/cortex-cli/src/neural_embed/artifacts.rs`). Every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

Under `ADR-0005` §3, `inspect_peer_process_origin_trace` walks up to `MAX_PEER_ANCESTOR_HOPS` (`8`) ancestors inspecting kernel process environments for `CORTEX_ORIGIN_TRACE_ID` (`FoundTrace`), and rejects any chain terminating at `PID 1` (or Linux `systemd --user`) unless the root ancestor matches a compiled allowlist in `trusted_roots.rs` or root-owned `/etc/cortex/trusted_session_roots`. While the kernel environment walk reliably blocks `env -u CORTEX_ORIGIN_TRACE_ID` quarantine evasion, enforcing one monolithic PID-1 allowlist across every operation creates four concrete architectural defects across macOS and Linux:

1. **Cross-Harness, Cross-OS Whack-a-Mole on `PROVISIONAL`-Only Inputs:** Modern AI coding harnesses install into user-writable directories (`$HOME/.local/bin/agy`, in-place auto-update backups `agy.<digits>.old`, `$HOME/.local/bin/claude`, `~/.nvm`/`~/.bun`, Linux Cursor AppImages under `/tmp/.mount_*`, Remote SSH hosts) or run inside terminal multiplexers (`tmux`, `screen`, `zellij`) and detached client-server daemons (`agy`, `opencode`). Whenever any of these reparents under `PID 1` or `systemd --user`, `serve/lifecycle/mod.rs` converts `PeerTraceInspection::Unverified` into `origin_trace_id = Some("__unverified_ancestry__:*")`, silently quarantining passive `Stop` transcript ingestion (`subagent_quarantined`), rejecting `cortex_teach_rule`, and rejecting `cortex_request_access` — even though every one of those operations can strictly produce `PROVISIONAL` workspace-bound records (never `HUMAN_VERIFIED` authority) and `Stop` transcript sync is already confined by `ADR-20261219-BF757B` to `$HOME` `O_NOFOLLOW` BOLA-verified `User`-only transcripts.
2. **Security Inversion Between `ADR-0027` and Daemon `HELLO`:** Under `ADR-0027` §3, a human `/dev/tty` PIN-attested `ReauthenticatedOrphanParent` is trusted to consume active Tier-2A and Tier-2B break-glass secret grants in `PreToolUse` (`guard_phase2.rs`), accept write receipts in `Stop` (`stop_gate.rs`), and see workspace grants in offline recall (`stateless_fallback/mod.rs`). Yet daemon `HELLO` (`serve/lifecycle/mod.rs`) never consults `ReauthSessionAttestation` and stamps `__unverified_ancestry__:*`, denying that same attested parent session `<active_grants>` visibility over UDS as well as lower-risk `PROVISIONAL`-only RPCs.
3. **Premature Client-Side Stamping in `mcp-stdio`:** `commands/daemon.rs` (`run_mcp_stdio_cli`, `run_recall_cli`) and `commands/memory.rs` (`run_ingest_hook_cli`) call `inspect_current_process_origin_trace()` at process startup, locking `env_origin_trace_id = Some("__unverified_ancestry__:*")` on clean-env detached hosts. That blocks `cortex_teach_rule` and `cortex_request_access` before reaching the daemon and prevents a later `/dev/tty` `cortex grant reauth-session` attestation from taking effect on an already-running `mcp-stdio` session.
4. **Ambient `HOME` Environment Variable Trust in Peer Ancestry (`AX-002` Violation) & Unset `HOME` Under `launchd`:** `ipc/peer_process/ancestry.rs` resolves `home_dir` via `std::env::var_os("HOME")`, violating `ADR-0005` §3's zero-env-var-trust rule: a caller setting `HOME=/tmp/attacker` in local CLI or hook invocations can redirect `is_trusted_macos_user_root_path` away from the OS user's real home directory, `verify_user_owned_non_symlink_exe` omits a non-world-writable mode check (`(mode & 0o002) == 0`), and `launchd`-spawned `cortex serve` runs with `HOME` unset.

Meanwhile, `CORTEX_ORIGIN_TRACE_ID` is injected exclusively by `cortex orchestrate` (`orchestrate/runners.rs`), whose production runners (`srt` and `container-use`) already enforce sandbox-level isolation from host `daemon.sock` and `.git/cortex/ws_cap.token` (`profiles/.srt-settings.json` and `doctor/srt_domains.rs` forbid `allowUnixSockets`/`allowAllUnixSockets`, `inject_dynamic_cortex_home_deny_read` denies `$CORTEX_HOME/**`, and `HARNESS_V34_ADDITIVE_DENY_READ` denies `**/.git/cortex/ws_cap.token`). Decoupling OS peer-ancestry enforcement into three explicit risk tiers fixes all active harnesses across macOS and Linux with zero platform-specific framework FFI and without relaxing `HUMAN_VERIFIED` or Tier-2 grant boundaries.

## Decision

### 1. Authoritative OS Home Lookup (`crates/cortex-sys/src/uid.rs`, `ancestry.rs`, `trusted_roots.rs`)

- **Bounded POSIX `getpwuid_r` Helper (`crates/cortex-sys/src/uid.rs`):**
  Add `pub fn home_dir_for_uid(uid: u32) -> Option<PathBuf>` inside `crates/cortex-sys/src/uid.rs` alongside unchanged `current_euid() -> u32`:
  - Uses `MaybeUninit::<libc::passwd>::zeroed()` and exactly **1 audited `unsafe` block** invoking POSIX `libc::getpwuid_r` and copying `CStr::from_ptr((*result).pw_dir).to_bytes().to_vec()` while the buffer is live (`#![deny(unsafe_op_in_unsafe_fn)]`, explicit `// SAFETY:` invariant comment, zero external Cargo dependencies).
  - Retries `libc::EINTR` up to a hard bound of `4` retries without doubling the buffer.
  - Starts with a `1024`-byte heap buffer and handles `ERANGE` defensively (both direct return `libc::ERANGE` and `rc == -1` with `errno == libc::ERANGE`), doubling up to and including a hard `65_536`-byte (`64 KiB`) cap before failing closed (`None`); fails closed (`None`) on any other non-zero `rc`, `result.is_null()`, or `pwd.pw_dir.is_null()`.
  - Converts copied bytes via `OsStr::from_bytes`, and returns `Some(PathBuf)` strictly when non-empty, `Path::is_absolute()`, and containing zero `Component::ParentDir` (`..`) segments.
  - Non-Unix targets fail closed (`None`).
- **Zero Ambient `HOME` Trust in Production Ancestry (`ancestry.rs`, `trusted_roots.rs`):**
  - Production `inspect_peer_process_ancestry(peer_pid)` resolves `home_dir` **authoritatively and exclusively via `cortex_sys::uid::home_dir_for_uid(expected_uid)`** — never reading `std::env::var_os("HOME")` in production. `home_dir: Option<&Path>` remains strictly a `#[cfg(test)]` injection parameter (`inspect_ancestry_with_home`).
  - `verify_user_owned_non_symlink_exe` in `trusted_roots.rs` additionally enforces `(meta.mode() & 0o002) == 0` (non-world-writable) on `home`, every walked intermediate directory, and the `O_NOFOLLOW | O_NONBLOCK` opened leaf file.
  - In daemon RPC handlers where `launchd` leaves `HOME` unset (`serve/recall_grants.rs` for `execute_recall_context`, `serve/rpc_handlers.rs` for `execute_request_access`, and `serve/backend_ops.rs` for `exec_ingest_transcript`), fall back to `home_dir_for_uid(current_euid())` only when both `home_dir_override` and `HOME` are unset, preserving test override precedence and keeping `resolve_strict_cortex_home_with_env(None, None)` fail-closed per `ADR-0002` `TM-29`.

### 2. Explicit 4-State `PeerAncestryTier` Classification (`crates/cortex-cli/src/ipc/peer_process/ancestry.rs`)

Define a single authoritative OS peer-ancestry classification enum derived strictly from `PeerAncestryInspection`:

```rust
pub enum PeerAncestryTier {
    VerifiedHumanParent,
    CleanEnvOrphan { root_candidate: ProcInfo },
    QuarantinedSubagent { trace_id: String },
    Unverified { reason: String },
}
```

- **Fail-Closed Classification Rules (`classify_peer_ancestry_tier`):**
  1. `PeerTraceInspection::FoundTrace(trace)` ALWAYS maps to `PeerAncestryTier::QuarantinedSubagent { trace_id: trace }` (unconditional highest precedence).
  2. `PeerTraceInspection::Clean` maps to `PeerAncestryTier::VerifiedHumanParent`.
  3. `PeerTraceInspection::Unverified(reason)` maps to `PeerAncestryTier::CleanEnvOrphan { root_candidate }` **strictly when ALL five invariants hold**:
     - `inspection.all_hops_env_clean == true` (every same-UID hop up to `PID 1`, daemon PID, or UID `0` succeeded `read_info` AND `read_origin_trace == Ok(None)`; always `false` on `> 8` hops, cycles, `> 256 KiB` env errors, `EACCES`, foreign non-root UIDs, or invalid PIDs);
     - `let Some(peer) = inspection.chain.first()`;
     - `let Some(root_candidate) = inspection.orphan_reauth_candidate.clone()` (guaranteeing `root_candidate.pid > 1`, `root_candidate.uid == expected_uid`, and `root_candidate.start_time_token.is_some()`);
     - **`root_candidate.pid != peer.pid`** (rejecting direct `hop == 1` reparenting of the client process itself to `PID 1` — `chain.len() < 2` — and direct reparenting of the client process itself to Linux `systemd --user` — `chain.len() < 3`); AND
     - `root_candidate.exe_path.as_deref().is_some_and(|p| !has_unsafe_exe_path(p))` (rejecting missing, relative, NUL-containing, `..`, or `" (deleted)"` executable paths).
  4. Every other `Unverified(reason)` outcome maps to `PeerAncestryTier::Unverified { reason }`.
- **Single-Eval Deduplication, Tier-C Helpers & `ADR-0027` Parity (`ancestry.rs`, `peer_process/mod.rs`):**
  - Deduplicate `verify_pid1_root_chain` so `is_trusted_session_root_with_home` executes at most once per distinct `ProcInfo` node.
  - Keep `ensure_human_non_subagent_process`, `inspect_current_process_origin_trace`, and `grants/caller.rs::classify_ancestry_for_grant_use` **strictly unchanged** (Tier A stays `PeerTraceInspection::Clean` only, and `ADR-0027` direct-PID orphan attestation tests remain 100% compatible).
  - Export `inspect_current_process_tier_c_origin_trace() -> Option<String>` and `ensure_tier_c_provisional_process(cmd_label: &str) -> Result<(), String>`, both deriving strictly from `classify_peer_ancestry_tier(&inspect_current_process_ancestry())` (preserving in-process `CORTEX_ORIGIN_TRACE_ID` precedence before ancestor walking):
    - `VerifiedHumanParent` | `CleanEnvOrphan { .. }` -> `None` / `Ok(())`;
    - `QuarantinedSubagent { trace_id }` -> `Some(trace_id)` / `Err("SelfCorroborationForbidden: ...")`;
    - `Unverified { reason }` -> `Some("__unverified_ancestry__:<reason>")` / `Err("SelfCorroborationForbidden: ...")`.

### 3. Risk-Decoupled 3-Tier Enforcement, Live Daemon Reauth Alignment & Offline Monotonic Downgrade

Replace single-gate `peer_privilege_verified` overloading across `serve.rs`, `serve/recall_grants.rs`, `serve/lifecycle/{mod,dispatch}.rs`, `serve/rpc_handlers.rs`, `serve/rpc_admin/{mod,promote}.rs`, `harnesses/stateless_fallback/mod.rs`, `mcp_stdio/{dispatch,offline}.rs`, `commands/daemon.rs`, and `commands/memory.rs` with three explicit risk tiers backed by `AuthenticatedSession.peer_tier: PeerAncestryTier` and `AuthenticatedSession::allows_tier_a_human_admin(&self) -> bool`:

| Peer Session State | Tier A: `HUMAN_VERIFIED` CLI, `rpc_admin`, `Shutdown`, Privileged `RunScip` | Tier B: Active Tier-2 Grants & Daemon/Offline `<active_grants>` | Tier C: `PROVISIONAL`-Only Inputs (`IngestTranscript`, `TeachRule`, `RequestAccess`) |
| :--- | :--- | :--- | :--- |
| **`VerifiedHumanParent`** *(no client trace)* | **ALLOWED** (`allows_tier_a_human_admin() == true` + `/dev/tty` PIN / `SSHSIG` where required) | **`AllWorkspaceGrants`** | **ALLOWED** (UDS UID + live PID + `ws_cap.token` + workspace BOLA) |
| **`CleanEnvOrphan`** *(no client trace, live-verified `ADR-0027` `ReauthSessionAttestation`)* | **DENIED** (`allows_tier_a_human_admin() == false`) | **`AllWorkspaceGrants`** *(live-verified per call; immediately revoked on expiry, rename/exit, or `grant revoke --all`)* | **ALLOWED** (UDS UID + live PID + `ws_cap.token` + workspace BOLA) |
| **`CleanEnvOrphan`** *(no client trace, NOT attested)* | **DENIED** (`allows_tier_a_human_admin() == false`) | **`None`** *(0 grants visible, 0 grants usable)* | **ALLOWED** (UDS UID + live PID + `ws_cap.token` + workspace BOLA) |
| **`CleanEnvOrphan`** *(with non-reserved client `origin_trace_id`)* | **DENIED** (`allows_tier_a_human_admin() == false`) | **`SubagentReadOnlyOnly` ONLY if live-attested `ReauthenticatedOrphanParent`; otherwise `None` (both online and offline!)** | **DENIED** (`is_subagent() == true`) |
| **`QuarantinedSubagent`** *(OS `FoundTrace` or `VerifiedHumanParent` + non-reserved client trace)* | **DENIED** | **`SubagentReadOnlyOnly`** *(strictly `allow_subagents == true` Tier-2A `FsRead`)* | **DENIED** (`SelfCorroborationForbidden` / `subagent_quarantined`) |
| **`Unverified`** *(missing `peer_creds`, `all_hops_env_clean == false`, direct `hop == 1` self-reparenting, `> 8` hops, cycles, `> 256 KiB` env, foreign UID, or reserved client trace prefix)* | **DENIED** | **`None`** *(overrides any spoofed `HelloFrame.origin_trace_id` -> 0 grants)* | **DENIED** |

1. **Daemon `HELLO` Precedence & Reserved Internal Trace Prefixes (`serve/lifecycle/mod.rs`, `serve/recall_grants.rs`):**
   - Define reserved internal trace-scope prefixes (`is_reserved_internal_trace_prefix`): **`"__unverified_ancestry__:"`**, **`"__reauth__:"`**, and **`"__reauth_sub__:"`**. Any client supplying a reserved prefix in `HelloFrame.origin_trace_id` (or MCP `_meta.origin_trace_id` / `arguments.origin_trace_id`) is unconditionally downgraded to `PeerAncestryTier::Unverified` -> `RecallGrantsVisibility::None` scoped under `"__unverified_ancestry__:reserved_client_trace"`, preventing cross-tier `SessionDedupCache` key and XML nonce collisions.
   - `validate_hello_frame_with_peer` runs `inspect_peer_process_ancestry(pid)` and derives `os_tier = classify_peer_ancestry_tier(&inspection)` (missing `peer_creds` or `peer_pid == None` yields `PeerAncestryTier::Unverified { reason: "missing_peer_pid" }`):
     - OS `Unverified { reason }` unconditionally overrides `HelloFrame.origin_trace_id` (`origin_trace_id = Some("__unverified_ancestry__:<reason>")`, `peer_privilege_verified = false`, `peer_tier = Unverified`).
     - OS `QuarantinedSubagent { trace_id }` unconditionally overrides `HelloFrame.origin_trace_id` (`origin_trace_id = Some(trace_id)`, `peer_privilege_verified = false`, `peer_tier = QuarantinedSubagent`).
     - OS `CleanEnvOrphan { root_candidate }` sets `peer_privilege_verified = false` and:
       - If `client_trace` is `None`: sets `peer_tier = CleanEnvOrphan { root_candidate }`, `origin_trace_id = None`.
       - If `client_trace` is `Some(t)` matching a reserved prefix: sets `peer_tier = Unverified`, `origin_trace_id = Some("__unverified_ancestry__:reserved_client_trace")`.
       - If `client_trace` is `Some(t)` (non-reserved explicit subagent trace): retains `peer_tier = CleanEnvOrphan { root_candidate }` and sets `origin_trace_id = Some(t)` so Tier A and Tier C stay unconditionally denied while Tier B grants `SubagentReadOnlyOnly` **exclusively** if `root_candidate` passes live `ReauthSessionAttestation` verification.
     - OS `VerifiedHumanParent` sets `peer_privilege_verified = true` when `client_trace.is_none()`, downgrades to `Unverified` if `client_trace` carries a reserved prefix, or downgrades to `QuarantinedSubagent` (`peer_privilege_verified = false`) when `client_trace` is a non-reserved subagent trace.
2. **Live Per-Call Tier-B `ReauthSessionAttestation` Resolution (`crates/cortex-cli/src/serve/recall_grants.rs`):**
   - Extract live Tier-B reauth/grants visibility, `grants_dir` resolution, and `SessionDedupCache` scope-key computation into dedicated module `crates/cortex-cli/src/serve/recall_grants.rs` (keeping `serve/rpc_handlers.rs` well below the `800` non-test LOC hard ceiling).
   - On every `RecallContext` call for `PeerAncestryTier::CleanEnvOrphan { root_candidate }`:
     - Strictly verify `grants_dir` (`verify_private_dir_strict`).
     - Re-read live `cortex_sys::proc::read_proc_info(root_candidate.pid)` (with injectable test reader) and fail closed unless `(pid, start_time_token, uid, exe_path)` match `root_candidate` identically (blocking PID reuse, exited hosts, and post-`HELLO` `execve` — note that an in-place binary rename such as `agy -> agy.<digits>.old` occurring *after* `HELLO` or *after* `reauth-session` intentionally fails closed to `RecallGrantsVisibility::None` until reconnect / re-attestation).
     - Verify an active, unexpired, MAC- and `reauth_epoch.lock`-verified `ReauthSessionAttestation` for `session.bound_namespace` via `find_matching_reauth_attestation`.
     - **Immediate Activation, Immediate Revocation & Disjoint Dedup Scopes:**
       - Attested + `origin_trace_id.is_none()` -> `RecallGrantsVisibility::AllWorkspaceGrants`, dedup scope `"__reauth__:<attestation_id>"`.
       - Attested + non-reserved `origin_trace_id == Some(t)` -> `RecallGrantsVisibility::SubagentReadOnlyOnly`, dedup scope `"__reauth_sub__:<attestation_id>:<t>"`.
       - Unattested (or any live-proc / attestation failure) -> `RecallGrantsVisibility::None`, dedup scope **always** `"__unverified_ancestry__:unattested_orphan"` (ignoring `session.origin_trace_id` so an unattested orphan can never pollute a real subagent's dedup bucket).
3. **Tier-A Enforcement, Tier-C Dispatch, Client Bridges & Offline Recall Monotonic Downgrade:**
   - **Tier A (`serve.rs`, `serve/rpc_admin/{mod,promote}.rs`, `serve/lifecycle/dispatch.rs`):** Define `AuthenticatedSession::allows_tier_a_human_admin(&self) -> bool` returning `self.peer_privilege_verified && matches!(self.peer_tier, PeerAncestryTier::VerifiedHumanParent) && !self.is_subagent()`. Wire `rpc_admin/mod.rs`, `rpc_admin/promote.rs`, `Shutdown`, and privileged `RunScip` (`custom_cmd`, `timeout > 180s`, non-`local_only` sensitivity) to `allows_tier_a_human_admin()`, and pass `Some("__unverified_ancestry__:unprivileged_peer")` into `exec_run_scip_with_shutdown` for any non-Tier-A session so `backend_ops_scip.rs` remains fail-closed in depth.
   - **Tier C (`serve/lifecycle/dispatch.rs`, `mcp_stdio/dispatch.rs`, `commands/daemon.rs`, `commands/memory.rs`):**
     - `TeachRule` and `RequestAccess` in `serve/lifecycle/dispatch.rs` enforce `require_tier_c_provisional_session(sess, peer_creds, op_label)`: requires `sess.allows_tier_c_provisional_input()` (`VerifiedHumanParent | CleanEnvOrphan` with `origin_trace_id.is_none()`) AND `verify_privileged_human_peer(peer_creds, sess.origin_trace_id.as_deref())`.
     - `IngestTranscript` in `serve/lifecycle/dispatch.rs` passes `None` iff `sess.allows_tier_c_provisional_input() && !sess.is_subagent()`, and otherwise passes `sess.origin_trace_id.as_deref().or(Some("__unverified_ancestry__:unprivileged_peer"))` (fail-closed `subagent_quarantined = 1`).
     - `commands/daemon.rs` (`run_mcp_stdio_cli`, `run_recall_cli`, preserving `<= 800` non-test LOC) and `commands/memory.rs` (`run_ingest_hook_cli`) use `inspect_current_process_tier_c_origin_trace()`; `mcp_stdio/dispatch.rs` gates both `cortex_teach_rule` and `cortex_request_access` with `ensure_tier_c_provisional_process` after checking `effective_trace`.
   - **Offline Recall Monotonic Downgrade (`harnesses/stateless_fallback/mod.rs`, `mcp_stdio/offline.rs`):**
     - `resolve_offline_recall_grants_visibility` MUST **always** evaluate `classify_current_process_for_grant_use(valid_grants_dir, workspace_ns, now_unix)` **first**, and treat `origin_trace_override` strictly as a **monotonic downgrade**:
       - If OS classification is `UnverifiedOrphan { reason }` -> ALWAYS return `(RecallGrantsVisibility::None, Some("__unverified_ancestry__:<reason>"))`, ignoring any non-empty `origin_trace_override` so an unattested `CleanEnvOrphan` passing `params._meta.origin_trace_id = "forged-sub"` during `DaemonOffline` can NEVER escalate to `SubagentReadOnlyOnly`!
       - If OS classification is `QuarantinedSubagent { origin_trace_id }` -> return `SubagentReadOnlyOnly` (or `None` if `origin_trace_id` / override carries a reserved prefix).
       - If OS classification is `VerifiedHumanParent` or `ReauthenticatedOrphanParent` -> return `AllWorkspaceGrants` when `origin_trace_override` is `None`, `None` when `origin_trace_override` carries a reserved prefix, or `SubagentReadOnlyOnly` when `origin_trace_override` is a non-reserved subagent trace.

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all sealed ADRs remain strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0005`** (§3 Layered OS Peer Ancestry) | Decouples §3 enforcement into explicit Tiers A, B, and C via `PeerAncestryTier`, admitting verified clean-env non-self orphans (`CleanEnvOrphan`) strictly for Tier-C `PROVISIONAL`-only workspace-bound agent inputs (`IngestTranscript`, `TeachRule`, `RequestAccess`), and replaces ambient `HOME` env reads in `inspect_peer_process_ancestry` with authoritative `getpwuid_r` plus `(mode & 0o002) == 0` hardening. | Kernel `read_proc_environ` 8-hop ancestor walk, unconditional `FoundTrace` quarantine, Tier-A strict `PeerTraceInspection::Clean` gate on all human governance CLI mutations, `rpc_admin`, `Shutdown`, and privileged `RunScip`, zero env-var bypasses (`AX-002`), root-owned `/etc/cortex/trusted_session_roots`, Migration v4/v5 namespace isolation (§1), `ApprovalAttestation` (§2), and 6x6 per-harness path boundaries (§4). |
| **`ADR-0006`** (§3 `crates/cortex-sys` FFI Boundary) | Adds one minimal flat-`libc` helper `home_dir_for_uid(uid: u32) -> Option<PathBuf>` (`1` audited `unsafe` block calling `libc::getpwuid_r` with bounded `EINTR` and `64 KiB` `ERANGE` retry) inside `crates/cortex-sys/src/uid.rs`. | `#![forbid(unsafe_code)]` across `cortex-core`, `cortex-admin`, and `cortex-cli`; `#![deny(unsafe_op_in_unsafe_fn)]` in `crates/cortex-sys`; zero external FFI crates; `StatelessZeroDb` runtime tiers; and triple-target neural runtime. |
| **`ADR-0027`** (§3 Unified Runtime Enforcement Matrix) | Aligns daemon `HELLO` + `RecallContext` `<active_grants>` visibility with `ReauthenticatedOrphanParent` via live per-call `find_matching_reauth_attestation` + `read_proc_info` verification and disjoint `SessionDedupCache` scopes, and enforces monotonic-downgrade offline recall visibility in `stateless_fallback/mod.rs`. | 4-state `GrantCallerIdentity` in `guard_phase2.rs` / `stop_gate.rs` / `grants/caller.rs`, `FoundTrace` precedence, `UnverifiedOrphan` zero-grant denial, `/dev/tty` PIN minting, `reauth_sessions.json` + `reauth_epoch.lock` v1 format and MACs, `cortex grant revoke --all`, and `allow_subagents` Tier-2A `FsRead` invariants. |

## Alternatives Considered

1. **Per-Harness macOS `Security.framework` Code-Signature Allowlist (`~/.local/bin/agy` only):** Rejected — fixes only one binary on one OS (leaving Linux `agy`, `tmux`/`zellij`, Linux Cursor AppImage, Remote SSH, and detached `opencode`/`claude`/`pi` broken), introduces complex CoreFoundation/Security.framework ref-counted FFI inside `crates/cortex-sys`, leaves `~/Applications/*.app` and `iTermServer-*` asymmetric, and depends on un-namespaced vendor identifiers (`"cli"`).
2. **Requiring Manual `/etc/cortex/trusted_session_roots` Entries for User-Writable Harnesses:** Rejected — trusts mutable path strings in user-writable directories, breaks on in-place self-update renames (`agy.<digits>.old`), and imposes per-workstation `sudo` configuration on every affected user.
3. **Ambient Environment Variable Session Token for Interactive Parents:** Rejected (`AX-002`) — child processes inherit environment variables by default, making ambient tokens trivially leaked or copied to subagents across closed-source harnesses.
4. **Weakening Tier A or Tier B to Accept Unattested Orphans:** Rejected (`AX-002`, `ADR-0027`) — `HUMAN_VERIFIED` mutations, `Shutdown`, arbitrary `RunScip` commands, and active Tier-2A/2B grant consumption must never be granted to unattested PID-1 orphans.

## Steelman Coverage

Counter-thesis (`AX-005`, `ADR-0027`, `ADR-0005`) and all 10/10 live blind spots (`cortex_steelman_challenge`, `one_way_door`, `rust-governance-kernel` active, watched domain `Unsafe FFI Boundary, Deterministic Runtime Tiers & N-1 Schema Compatibility (HIGH)`, plus 2 SCIP 1-hop callers):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-005)]` Rule-of-Three & N-1 compatibility** | Grounded in more than three concrete, recurring production harness topologies broken by `ADR-0005` §3's single PID-1 allowlist: (1) macOS and Linux Antigravity CLI (`$HOME/.local/bin/agy` + `agy.<digits>.old`), (2) terminal multiplexers (`tmux`, `screen`, `zellij`) across macOS and Linux, (3) Linux Cursor AppImages and Remote SSH / detached `opencode`, `claude`, `pi`, and `codex` hosts, and (4) `ADR-0027`-attested orphan parents locked out of daemon `<active_grants>`. Introduces zero generic frameworks, zero SQLite DDL migrations, zero wire-protocol breaks, and zero lockfile/manifest schema changes. |
| **`[2: Guardian Scope (HIGH)]` Unsafe FFI boundary, runtime tiers & `<active_grants>` filtering (`ADR-0027`)** | Adds only `1` flat-`libc` `unsafe` block (`libc::getpwuid_r` with bounded `EINTR` and `64 KiB` `ERANGE` retry) inside `crates/cortex-sys/src/uid.rs`, preserving `#![forbid(unsafe_code)]` everywhere else and `StatelessZeroDb` (`0` SQLite/model opens in hooks). Across both online daemon `RecallContext` and offline `stateless_fallback` recall, unattested `CleanEnvOrphan` and `Unverified` sessions receive `RecallGrantsVisibility::None`, reserved client trace prefixes (`__unverified_ancestry__:`, `__reauth__:`, `__reauth_sub__:`) fail closed without dedup/nonce collision, and an LLM/MCP client on an unattested orphan can never escalate to `SubagentReadOnlyOnly` via `HelloFrame.origin_trace_id` or `_meta.origin_trace_id`. *(Pre-existing `ADR-0027` host boundary acknowledged honestly: an unsandboxed same-UID local process that controls its own OS environment can set `CORTEX_ORIGIN_TRACE_ID` at `hop == 0` to classify as `QuarantinedSubagent` (`SubagentReadOnlyOnly`, still zero writes, zero Tier-2B secrets, zero Tier A, and zero Tier C).)* |
| **`[3: Secondary Precedent (ADR-0005)]` Per-hop env walk & residual unsandboxed-orphan boundary** | Every same-UID ancestor hop (`0..=8`) still runs `read_proc_info` + `read_proc_environ`, immediately failing closed on `FoundTrace`, `> 8` hops, cycles, `> 256 KiB` env errors, `EACCES`, foreign non-root UIDs, or direct `hop == 1` self-reparenting. Production `cortex orchestrate` runners (`srt` and `container-use`) already enforce sandbox-level isolation from host `daemon.sock` and `.git/cortex/ws_cap.token` (`allowUnixSockets: []`, `allowAllUnixSockets: false`, `denyRead` on `$CORTEX_HOME/**` and `**/.git/cortex/ws_cap.token`). Residual boundary acknowledged honestly: an *unsandboxed* process outside `srt`/`container-use` that holds host read access to `.git/cortex/ws_cap.token` and `daemon.sock` could perform a 2-hop clean-env reparenting to call Tier-C `PROVISIONAL`-only endpoints (bounded review-queue staging only — zero `HUMAN_VERIFIED` escalation, zero Tier-2 grant use, zero `<active_grants>` visibility, and `IngestTranscript` remains bounded to `$HOME` `O_NOFOLLOW` BOLA-verified `User`-only transcripts under `ADR-20261219-BF757B`). Native harness subagents lacking `CORTEX_ORIGIN_TRACE_ID` remain outside OS ancestry separation, unchanged from `ADR-0005`. |
| **`[rust-governance-kernel #1]` Symlink / `O_NOFOLLOW` / `fstat` / SQL fail-closed** | Authoritative `getpwuid_r` home resolution (rejecting `..` and relative paths) eliminates `HOME=/tmp/evil` symlink/path redirection; `verify_user_owned_non_symlink_exe` adds `(mode & 0o002) == 0` alongside `O_NOFOLLOW | O_NONBLOCK` and EUID checks; daemon `RecallContext` verifies `grants_dir` via `verify_private_dir_strict` and live `read_proc_info(root_candidate.pid)` before reading `reauth_sessions.json` (`0` SQL changes). |
| **`[rust-governance-kernel #2]` Anti-self-approval across all tiers** | Tier A (`approve`, `decide`, `reject`, `adr`, `grant`, `policy`, `orchestrate`, `rpc_admin`, `Shutdown`, privileged `RunScip`) remains unconditionally locked to `VerifiedHumanParent` (`allows_tier_a_human_admin()` / `PeerTraceInspection::Clean`) plus physical `/dev/tty` PIN / `SSHSIG`. Neither `CleanEnvOrphan` nor `ReauthenticatedOrphanParent` can approve any `PROVISIONAL` rule, ADR, grant, or policy lockfile. |
| **`[rust-governance-kernel #3]` `cloud_llm` default & zero `local_only` leakage** | Egress ceiling enforcement (`HELLO` `resolve_client_egress_mode`, `policy.lock.json` floor, `enforce_epistemic_and_egress_wall_with_visibility`), `local_only` memory/SCIP/transcript isolation, and `teach_rule` response redaction are 100% untouched. |
| **`[rust-governance-kernel #4]` Zero `unsafe` outside `cortex-sys`, runtime tiers & modularity** | Only `crates/cortex-sys/src/uid.rs` adds `1` `unsafe` block (`libc::getpwuid_r`); all `cortex-cli` modules preserve `#![forbid(unsafe_code)]`; `StatelessZeroDb` hooks remain `0` SQLite/model opens; live Tier-B reauth/grants resolution is extracted into dedicated `crates/cortex-cli/src/serve/recall_grants.rs` so `serve/rpc_handlers.rs`, `commands/daemon.rs`, and `mcp_stdio/dispatch.rs` all stay strictly within `check-modularity`'s `800` non-test LOC hard ceiling. |
| **`[rust-governance-kernel #5]` N-1 compatibility across SQLite, policy & manifests** | `0` SQLite schema changes (`3.5.0-FINAL`, `user_version = 5`), `0` `policy.lock.json` v1.1/v1.2/v1.3 digest or schema changes, `0` `managed.lock.json` or template-hash changes, and `0` `grants` / `reauth_sessions.json` v1 format changes. |
| **`[SCIP 1-hop caller #1]` `crates/cortex-cli/src/ipc.rs` (`current_euid`)** | `cortex_sys::uid::current_euid() -> u32` signature, path, and behavior are 100% preserved; `home_dir_for_uid` is strictly additive. |
| **`[SCIP 1-hop caller #2]` `crates/cortex-cli/src/neural_embed/artifacts.rs` (`artifacts`)** | Existing `use cortex_sys::uid::current_euid;` import and call sites compile and behave identically with zero changes required. |

## Consequences

- **One-way-door commitments:** `crates/cortex-sys/src/uid.rs` exports `home_dir_for_uid(uid: u32) -> Option<PathBuf>` via bounded `libc::getpwuid_r` (`<= 4` `EINTR` retries, `<= 64 KiB` `ERANGE` cap, zero `..` segments), and production `inspect_peer_process_ancestry` never reads `HOME` from the environment; `ipc::peer_process::ancestry` exports the 4-state `PeerAncestryTier` classifier (`VerifiedHumanParent`, `CleanEnvOrphan { root_candidate }`, `QuarantinedSubagent { trace_id }`, `Unverified { reason }`) requiring `all_hops_env_clean == true`, `root_candidate.pid != peer.pid`, and safe non-deleted `exe_path` for `CleanEnvOrphan`; `AuthenticatedSession` carries explicit `peer_tier: PeerAncestryTier` and `allows_tier_a_human_admin()` decoupling Tier A (`VerifiedHumanParent` only across `rpc_admin`, `Shutdown`, privileged `RunScip`, and governance CLI), Tier B (live per-call `ADR-0027` `ReauthSessionAttestation` + live `read_proc_info` verification in `serve/recall_grants.rs` with reserved-prefix rejection and disjoint `SessionDedupCache` scopes, plus monotonic-downgrade offline recall visibility in `stateless_fallback/mod.rs`), and Tier C (`PROVISIONAL`-only `IngestTranscript`, `TeachRule`, `RequestAccess` allowed for `VerifiedHumanParent` and `CleanEnvOrphan` with `origin_trace_id == None`, unconditionally denied for `QuarantinedSubagent` and `Unverified`).
- **Verification contract:** Unit and integration tests verify: (1) `home_dir_for_uid(current_euid())` returns an existing absolute directory free of `..` independent of a mutated/forged `HOME` env var, and world-writable `$HOME` paths fail closed in `verify_user_owned_non_symlink_exe`; (2) `classify_peer_ancestry_tier` classifies `Clean` -> `VerifiedHumanParent`, `FoundTrace` -> `QuarantinedSubagent`, clean-env `hop >= 2` PID-1 / `hop >= 3` Linux `systemd --user` orphans (including `agy`, `agy.<digits>.old`, `tmux`, Cursor AppImage) -> `CleanEnvOrphan`, and direct `hop == 1` self-reparenting, Linux direct `systemd --user` self-reparenting, `> 8` hops, cycles, `> 256 KiB` env errors, deleted `exe_path`, foreign UIDs, and missing `peer_creds` -> `Unverified`; (3) on daemon UDS and `mcp-stdio`, `CleanEnvOrphan` (with `origin_trace_id == None`) succeeds on `IngestTranscript`, `TeachRule`, and `RequestAccess`, fails closed on Tier A (`Shutdown`, privileged `RunScip`, `rpc_admin`, and `ensure_human_non_subagent_process`), and receives `RecallGrantsVisibility::None` (`0` grants) when unattested — even if it spoofs `HelloFrame.origin_trace_id`; (4) offline `mcp-stdio` `recall_context` from an unattested `CleanEnvOrphan` supplying `params._meta.origin_trace_id = "forged-sub"` returns `0` `<active_grants>` (proving monotonic downgrade in `stateless_fallback/mod.rs`); (5) a client supplying a reserved prefix (`HelloFrame.origin_trace_id = "__reauth__:<att_id>"` or `"__reauth_sub__:..."`) downgrades to `Unverified` / `RecallGrantsVisibility::None` with a distinct `SessionDedupCache` key and XML nonce from the attested parent; (6) minting a live `ADR-0027` `ReauthSessionAttestation` immediately promotes an existing `CleanEnvOrphan` daemon session to `RecallGrantsVisibility::AllWorkspaceGrants` (with isolated `SessionDedupCache` key), while `cortex grant revoke --all`, TTL expiry, or `root_candidate` exit/rename/PID-reuse immediately drops it back to `RecallGrantsVisibility::None`; and (7) `QuarantinedSubagent` (`FoundTrace`) and `Unverified` remain unconditionally denied across Tier C (`subagent_quarantined = 1` / `PERMISSION_DENIED`) and Tier A, with `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `check-modularity` passing cleanly.
