# CORTEX-OS Security Hardening & Trust Boundaries

- **Document Scope:** Threat Model, Principal Separation, Mandatory `/dev/tty` Human Presence & Ed25519 SSHSIG M-of-N Quorum, `ADR-0003` Enforcement vs. Cognitive Plane Separation & `policy.lock.json` v1.1 (`9/9` Controls, `DOC-13`), `ADR-0004` Domain-Scoped RBAC/Veto, Multi-Sig `cortex_sigs` & Uniform Quorum-1 Unsigned-TTY Closure Across All 10 Surfaces, SQLite `Migration v2 & v3` HITL Triggers, OS Peer Ancestry & Cryptographic `ws:<blake3>` IPC Binding, `cortex_code.sqlite` Isolation, Track A/B Hook Shell/Path/Suppression Guards, Hardened `cortex ui` / `cortex tui` / `Cortex Relay`, Default-On Allowlist Secret Proxy & `--clearenv` SCIP Sandboxes, and Fail-Closed Supply-Chain & CI Gates (`DOC-01..DOC-13`)
- **Product / Schema Version:** `v3.7.1` (`CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`)
- **Navigation:** [Home (`README.md`)](../README.md) · [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) · [Architecture](./architecture-and-internals.md) · [Features & CLI Reference](./features-and-cli-guide.md) · [Integrations & Isolation](./integrations-and-isolation.md) · [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) · [Changelog](../CHANGELOG.md)

---

## 1. Threat Model & Trust Boundaries

CORTEX-OS assumes that **coding agents, subagents, untrusted PR diffs, external ADRs, third-party MCP servers, and shell-invoked build tools can be compromised by indirect prompt injection or supply-chain tampering**. Security controls therefore operate **out-of-band from the LLM**, failing closed at the OS, SQLite, filesystem, IPC, and CI layers.

```mermaid
flowchart TD
    subgraph HumanZone["Trusted Human Principal (Physical /dev/tty or Bound WebAuthn UV)"]
        TTY["Local Operator Terminal (/dev/tty O_RDWR | O_NOFOLLOW)"]
        KEYS["Maintainer Keys (_genesis/maintainers.toml Ed25519 SSHSIG)"]
        UI["Loopback Web UI (127.0.0.1 + X-Cortex-CSRF + WebAuthn P-256)"]
    end

    subgraph AgentZone["Untrusted / Quarantined Agent & Subagent Principal"]
        HARNESS["6 Harnesses (Antigravity / Claude / Cursor / OpenCode / Pi / Gemini Legacy)"]
        SUB["Subagents (CORTEX_ORIGIN_TRACE_ID + OS Ancestry Check)"]
        PR["Untrusted PR Worktree / External ADRs / Rule Packs / MCP Configs"]
    end

    subgraph KernelBoundary["CORTEX-OS Deterministic Enforcement Boundary"]
        HOOK["PreToolUse / Stop Hooks (< 15 ms Shell Lexer + 2-Tier Path Guard + Dedup)"]
        UDS["0600 UDS IPC (EUID + PID Ancestry + ws:<blake3> Capability Token)"]
        DB["Dual-SQLite (Migration v2 & v3 HITL Triggers + Code Namespace Wall)"]
        SAND["OS Isolation (Allowlist Secret Proxy + Seatbelt / bwrap --clearenv)"]
        CI["Stateless CI & Supply-Chain Gates (policy.lock.json v1.1 + DOC-05/09/12/13 + adr audit)"]
    end

    subgraph NetworkBoundary["Self-Hosted Team Sync Boundary (AX-003)"]
        RELAY["Cortex Relay (HTTPS Non-Loopback + Strict HTTP/1.1 + E2EE + Quorum Shred)"]
    end

    TTY & KEYS & UI --> DB
    HARNESS & SUB --> HOOK --> UDS --> DB
    HARNESS & SUB --> SAND
    PR --> CI
    DB <--> RELAY
```

### Core Security Invariants
1. **No Agent Epistemic Self-Promotion:** AI agents and subagents can only stage `PROVISIONAL` + `local_only` candidates. They cannot mint `HUMAN_VERIFIED` or `CONSTITUTIONAL` nodes, alter `namespace`/`sensitivity`, or physically delete records.
2. **Fail-Closed Defaults Everywhere:**
   - `cortex decide`, `cortex approve`, and `cortex adr adopt` default to `--sensitivity local_only`.
   - Unverified daemon clients default strictly to `egress_mode = "cloud_llm"`, blocking `local_only` rows at the SQLite query boundary.
   - `cortex orchestrate` runs with strict child-environment allowlist secret redaction (`--redact-secrets`) enabled **by default**.
   - `cortex rules pack verify|install` requires an active maintainer signature **by default** (`--allow-unsigned` must be passed explicitly to opt out).
   - Non-loopback `Cortex Relay` clients reject cleartext `http://` URLs (`RELAY_CLEARTEXT_FORBIDDEN`) and require `https://`.
3. **Zero Symlink Traversal (`O_NOFOLLOW`):** Every governance config, ADR, lockfile, keyring, token file, checkpoint, SARIF export, and audit export validates ancestor directories (`verify_dir_chain_nofollow` / `verify_no_symlink_chain`) and opens regular files with `O_NOFOLLOW` (and `O_NONBLOCK` where appropriate).

---

## 2. Principal Separation, `/dev/tty` Presence & HITL Quorum

### 2.1 Mandatory Physical `/dev/tty` PIN (Zero Production Bypass) & Uniform Quorum-1 Closure (`ADR-0004`)
Every local mutating governance command (`cortex approve`, `cortex reject`, `cortex decide`, `cortex calibrate`, `cortex grant`, `cortex service start|stop|restart|install|uninstall`, `cortex upgrade`, `cortex adr stamp|veto|supersede|adopt|revoke|add`) enforces physical operator presence:
- Opens `/dev/tty` directly as a real character device using `O_RDWR | O_NOFOLLOW`.
- Generates an unbiased 4-digit CSPRNG PIN from `/dev/urandom` (`O_NOFOLLOW | O_NONBLOCK`) and compares the operator's response in constant time.
- **Zero Production Environment Bypass:** Production binaries contain no environment-variable or temp-DB bypass path. If `/dev/tty` is absent, non-interactive, or `CORTEX_ORIGIN_TRACE_ID` is non-empty, the command fails closed with `EXIT 78` (`POLICY_TAMPER_DETECTED`).
- **Uniform Quorum-1 Unsigned-TTY Closure Across All 10 Surfaces (`ADR-0004`):** Whenever `_genesis/maintainers.toml` is present, unsigned `/dev/tty` (`local_human_tty` / `tty_pin`) **never** satisfies any quorum (even quorum 1) across `approve`, `decide`, `reject`, `adr stamp/adopt/revoke/sync`, `tui`, `serve` RPC `promote`/`reject`, `stateless_fallback`, `md_sync`, `adr site`, and `relay_sync`. Solo repos without `_genesis/maintainers.toml` allow unsigned `/dev/tty` only when `policy.lock.json` effective quorum floor `<= 1` and no `required_roles` exist.

### 2.2 Ed25519 SSHSIG, Domain-Scoped RBAC/Veto, Multi-Sig ADRs & Bound WebAuthn M-of-N Quorum
- **Maintainer Cryptographic Authentication & Domain-Separated Namespaces:** Supports Ed25519 SSHSIG (`--signer` + `--sign-key` / `--sig` / `--sig-file` via `ssh-keygen -Y sign|verify`) across distinct cryptographic domains so signatures cannot replay across operations: Git ADR approve (`cortex-adr-v1`), Git ADR veto (`cortex-adr-veto-v1`), SQLite HITL decide (`cortex-hitl-decide-v1`), SQLite HITL reject/veto (`cortex-hitl-reject-v1`), and `Cortex Relay` sync (`cortex-relay-v1`).
- **Domain-Scoped RBAC & Veto Policies (`_genesis/maintainers.toml`, `ADR-0004`):** Strict parser allowlist rejects unknown keys/tables (`<= 64 KiB`, `O_NOFOLLOW | O_NONBLOCK`, `<= 64` policies/scopes/globs). Optional `scopes` on `[[maintainers]]` (default `["**"]`) and `[[approval_policies]]` (`path_globs`, `risk_tags`, `min_quorum`, `required_roles`, `veto_roles`) evaluate via one shared `cortex-core` policy engine enforcing unscoped-matches-all, symmetric glob overlap, asymmetric maintainer containment, trusted wall-clock `now_iso` revocation, distinct-signer deduplication, and deny-overrides-allow veto precedence. CLI `--quorum <M>` can **only raise** the required threshold above `_genesis/maintainers.toml` and `policy.lock.json`.
- **Multi-Sig Git ADRs (`cortex_sigs`) & Cross-Domain `SUPERSEDES`:** Supports additive YAML block sequence `cortex_sigs` (`MAX_ADR_SIGNATURES = 64` with pre-filtering of unknown/revoked/duplicate/ineligible signers before spawning `ssh-keygen`), conditional digest binding of non-empty `path_globs`, `risk_tags`, and `supersedes` (preserving bit-for-bit compatibility with `ADR-0001..ADR-0003`), and cross-domain RBAC conjunction across both source and target ADRs on `SUPERSEDES` edges.
- **Bound WebAuthn Level 2 (`cortex ui`) & Atomic `BEGIN IMMEDIATE` Transitions:** Browser-based HITL mutations bind challenges strictly to mutation target, loopback origin, and P-256 hardware User Verification (`UV`) credentials (`0600` `O_NOFOLLOW` store). Approvals and signed HITL vetoes (`maintainer_veto_sshsig` / `webauthn_veto`) record distinct reviewer attestations in `hitl_approvals` inside `BEGIN IMMEDIATE` transactions (preventing TOCTOU races and requiring zero SQLite `v4` migration).

### 2.3 SQLite Structural Enforcement (`schema_migrations` `v1..v3`)
While preserving backward compatibility on `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`, `Migration v2` (`MIGRATION_002_HARDEN_NODES_HITL_TRIGGERS_DDL`) and `Migration v3` (`MIGRATION_003_GUARD_VERIFIED_HITL_RESIDUAL_COLUMNS_DDL`) harden both `INSERT` and `UPDATE` paths directly inside `cortex.sqlite`:

| SQLite Trigger | Operation Guarded | Invariant Enforced |
| :--- | :--- | :--- |
| `trg_nodes_guard_verified_insert` | `BEFORE INSERT ON nodes` (`HUMAN_VERIFIED` \| `CONSTITUTIONAL`) | Aborts (`HITL_APPROVAL_REQUIRED`) unless `hitl_approvals` contains a verified `INSERT:<uid>` attestation from `tty_pin_verified`, `webauthn_verified`, `maintainer_sshsig`, `constitution_seed`, or `relay_quorum_verified`. |
| `trg_nodes_guard_verified_hitl` *(v2 & v3)* | `BEFORE UPDATE OF uid, namespace, node_type, rev_seq, wal_seq, title, body, reversibility, sensitivity, stage_status, epistemic_status, model_id, valid_from, valid_until, origin_trace_id, review_horizon_days ON nodes` | Aborts (`HITL_APPROVAL_REQUIRED`) on unauthorized `PROVISIONAL -> HUMAN_VERIFIED/CONSTITUTIONAL`, `ACTIVE/ARCHIVED <-> DEPRECATED/ARCHIVED`, demotion, any `sensitivity` change (including narrowing), or residual-column tampering on verified nodes unless a single-use `APPROVED` row exists in `pending_hitl_mutations` matching `(OLD.uid, OLD.rev_seq, requested_action)` (or internal archive/insert `rev_seq`/`wal_seq` bumps). |
| `PHYSICAL_DELETE_FORBIDDEN` | `BEFORE DELETE ON nodes` / `edges` | Permanently blocks physical record deletion; obsoleted rules transition strictly to `DEPRECATED` / `ARCHIVED`. |

---

## 3. UDS IPC, OS Peer Ancestry & Dual-SQLite Isolation

### 3.1 Kernel Peer Verification & Process Ancestry (`CORTEX_ORIGIN_TRACE_ID`)
Every connection to the `0600` Unix Domain Socket (`~/.cortex/run/daemon.sock`) passes three kernel-backed checks:
1. **Effective UID Match:** `LOCAL_PEERCRED` (macOS) / `SO_PEERCRED` (Linux) verifies `peer_uid == geteuid()`.
2. **Kernel Peer PID & Liveness:** Extracts the peer PID via `LOCAL_PEERPID` (macOS) / `SO_PEERCRED.pid` (Linux) and probes process liveness.
3. **OS Ancestor Environment Walk (`ancestry.rs`):** Rather than trusting a client-declared JSON field, `cortex serve` walks the peer process and up to `MAX_PEER_ANCESTOR_HOPS = 8` parent processes (via `/proc/<pid>/environ` on Linux and `sysctl` `KERN_PROCARGS2` on macOS, capped at `MAX_PEER_ENV_BYTES = 256 KiB`) to detect any non-empty `CORTEX_ORIGIN_TRACE_ID`.
   - `FoundTrace` -> locks the session as a subagent principal (blocking `cortex_teach_rule` and privileged mutations).
   - `Unverified` -> fails closed and denies privileged human RPCs.

### 3.2 Cryptographic Workspace Namespace Binding (`ws:<blake3>`)
- Each workspace authenticates with a `0600` capability token at `.git/cortex/ws_cap.token` verified in constant time.
- The daemon binds the authenticated session to a deterministic cryptographic workspace namespace (`ws:<blake3>`) derived from the token/workspace binding; clients may only query `<bound_ns>` or explicit sub-namespaces `<bound_ns>::<sub>`, blocking cross-workspace BOLA reads.

### 3.3 `cortex_code.sqlite` Namespace & Egress Isolation
`crates/cortex-core/src/db/code_migrations.rs` applies an idempotent `SAVEPOINT`-wrapped upgrade to existing pre-namespace `cortex_code.sqlite` databases so all SCIP symbol tables (`scip_symbols`, `scip_relationships`, `scip_occurrences`) enforce:
- Composite `(namespace, file_path, symbol)` primary and foreign keys isolating code graphs per workspace namespace.
- Fail-closed `sensitivity DEFAULT 'local_only'` filtering so `cloud_llm` sessions never leak `local_only` SCIP symbols across egress boundaries.

---

## 4. Hook Layer Hardening: Shell Lexer, Two-Tier Path Guard, Dedup & Suppression Scanner

### 4.1 Hardened `PreToolUse` Shell Lexer & Payload Extraction
`crates/cortex-cli/src/harnesses/patch_shell_scan/` provides `< 15 ms` stateless inspection across all 6 harnesses (`StatelessZeroModel`):
- **Shell Lexing & Deobfuscation:** Correctly parses ANSI-C / locale-translated quotes (`$'...'`, `$"..."`), normalizes heredoc `CR` (`\r\n`) terminators, tracks `>&<file>` redirects, detects GNU `sed -i` in-place mutations, catches shell function shadowing (`function cortex() { ... }`), propagates pipeline targets across `(...)` subshells and `{ ...; }` command groups, resolves wrapper command-position arguments (`env`, `sudo`, `command`, `sh -c`, `xargs`, etc.), and expands XDG/`$HOME` environment references.
- **Unified Patch Inspection (`-p1`):** Extracts and validates file targets from unified diffs (`--- a/...`, `+++ b/...`) including `-p1` path stripping and recursive JSON tool-payload extraction across nested MCP tool arguments.
- **Governance Bypass Blocking (`GAP-02` / `GAP-07`):** Denies agent shell invocations of mutating `cortex` subcommands (`approve`, `reject`, `decide`, `calibrate`, `adr`, `grant`, `init`, `bootstrap`, `upgrade`, `service`, `rules pack install`, `consolidate --stage`, `sync push|shred`) and GitHub label bypass commands carrying `cortex:policy-approved` or `cortex:suppression-approved`.

### 4.2 Two-Tier Secret Read Protection vs. Governance Write Protection
`crates/cortex-cli/src/harnesses/path_policy.rs` and `path_namei.rs` resolve parent symlinks (`POSIX namei`) and separate two distinct protection classes:
1. **Tier 1 — Secret & Credential Paths (Read & Write Blocked):** `.env` and `.env.*` (excluding safe templates such as `.env.example` / `.env.sample` / `.env.template`), `.git/cortex/ws_cap.token`, `snapshot.key`, `dek_keyring.json`, `webauthn_creds.json`, `.netrc`, `.npmrc`, `.git-credentials`, `.pypirc`, `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `~/.config/{opencode,gh,gcloud}`, `~/Library/Keychains`, and `~<other_user>/` tilde escapes.
2. **Tier 2 — Governance & Harness Paths (Write Blocked):** `.git`, `.cortex`, `_cortex`, `_genesis`, `.agents`, `.claude`, `.cursor`, `.opencode`, `opencode.json`, `opencode.jsonc`, `.pi`, `.gemini`, `.cortex-pack`, `.container-use`, `profiles/`, `scripts/`, `toolchains/`, `.github/workflows/`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `toolchains.lock.json`, `policy.lock.json`.

### 4.3 Expanded 6-Harness MCP & Cursor `PreToolUse` Matchers
| Harness | Wired Pre-Execution Gate Coverage |
| :--- | :--- |
| **Google Antigravity** | `PreToolUse`: `run_command\|edit_file\|write_file\|replace_file_content\|multi_replace_file_content\|apply_patch\|read_file\|view_file\|view_file_outline\|view_code_item\|grep_search\|find_by_name\|list_dir\|call_mcp_tool\|mcp__.*\|mcp_.*` |
| **Claude Code** | `PreToolUse`: `Bash\|Edit\|Write\|MultiEdit\|NotebookEdit\|Read\|Grep\|Glob\|LS\|mcp__.*` |
| **Cursor** | `beforeSubmitPrompt` (`before-prompt`), `beforeShellExecution` (`before-shell`, `failClosed: true`), `beforeMCPExecution` (`pre-tool-use`, `failClosed: true`), `preToolUse` (`pre-tool-use`, `failClosed: true`), `stop` |
| **OpenCode** | `pre-invocation`, `tool.execute.before` (`pre-tool-use`), `stop` |
| **Pi Coding Agent** | `before_agent_start`, `tool_call` (`pre-tool-use`, including bash/write/edit/read/MCP), `agent_end` |
| **Gemini Legacy** | `BeforeTool`: `run_shell_command\|write_file\|replace\|edit_file\|patch\|read_file\|read_many_files\|grep_search\|glob\|list_directory\|mcp__.*\|mcp_.*` |

### 4.4 Post-Budget `PreInvocation` Deduplication & Fail-Closed Online/Offline Boundary
- **Online `SessionDedupCache` (`serve/session_dedup.rs`):** Bounded to `MAX_SESSION_DEDUP_ENTRIES = 512` sessions (`<= 512` tracked items/session). Dedup state and deterministic 128-bit XML boundary nonces (`BLAKE3_keyed(daemon_boot_secret, scoped_key)`) are isolated by a collision-free BLAKE3 scope key over `(session_id, bound_namespace, effective_egress_mode, origin_trace_id)` and applied **after** BPE budget selection so evicted items are never falsely marked seen.
- **Stateless Offline `.seen` Dedup (`stateless_fallback/dedup.rs`):** Stores user-private `0700` HMAC-authenticated (`BLAKE3_keyed`) `.seen` markers (bounded to `512` marker files, `256` UIDs/session, `STATELESS_DEDUP_TTL_SECS = 1800` / 30 min) using `O_NOFOLLOW | O_NONBLOCK`.
- **Fail-Closed Online Auth/Timeout vs. Offline Fallback (`commands/hooks_common.rs`):** Prompt hooks fall back to stateless offline Git snapshot recall **only** when the daemon socket path is missing or `UnixStream::connect` returns `NotFound`/`ConnectionRefused`. Online authentication failures (`ws_cap.token` / EUID mismatch) or `500 ms` IPC timeouts fail closed instead of silently downgrading to offline context.

### 4.5 Comment-Aware Inline Suppression Scanner (`suppression_scan.rs`)
`crates/cortex-core/src/suppression_scan.rs` powers `EXIT 79` (`ci-check`) and `EXIT 80` (`orchestrate`):
- Parses single-line (`//`, `#`, `--`) and nested/multi-line (`/* ... */`, `<!-- ... -->`) comments while sparing quoted string literals, Rust raw strings, CLI flags, and known URI schemes (`http://`, `https://`, `postgres://`, etc.).
- Resolves `-U0` unified diff hunks against the Git `<head_ref>` blob (capped at `4 MiB`) so inline suppression directives placed inside multi-line block comments started on earlier lines cannot evade `-U0` scanning.

---

## 5. Admin Surfaces, Relay & Subprocess Sandboxes

### 5.1 Hardened `cortex ui` & `cortex tui`
- **`cortex ui` (`ui/http/`):**
  - Loopback-only bind (`127.0.0.1` / `::1`), bounded to `MAX_ACTIVE_UI_CONNECTIONS = 64`, `MAX_HTTP_REQUEST_BYTES = 64 KiB`, `HTTP_TOTAL_REQUEST_DEADLINE = 5s`, and HTTP `400` rejection on duplicate headers.
  - DNS-rebinding `Host` and `Origin` validation on loopback origins.
  - **Authenticated `GET` & `POST /api/*`:** Every `/api/*` endpoint requires the process-ephemeral, memory-only CSRF/Bearer token (`X-Cortex-CSRF` or `Authorization: Bearer`) checked in constant time; never persisted to disk.
  - Strict response headers: `Content-Security-Policy` (`default-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Resource-Policy: same-origin`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **`cortex tui` (`tui/sanitize.rs`):** Sanitizes all rendered database/event text by stripping ANSI CSI/OSC/DCS/SOS/PM/APC escape sequences, C0/DEL/C1 control codes, and Unicode Bidi override/isolate controls (`U+061C`, `U+200E..U+200F`, `U+2028..U+202E`, `U+2066..U+2069`).

### 5.2 Hardened Self-Hosted `Cortex Relay` & `cortex sync`
- **Mandatory HTTPS for Non-Loopback Hosts (`relay/http_framing.rs`):** `RelayClient` rejects cleartext `http://` for any non-loopback host (`RELAY_CLEARTEXT_FORBIDDEN`); only explicit loopback (`127.0.0.1`, `localhost`, `[::1]`) may use `http://`.
- **Strict HTTP/1.1 Framing:** Rejects ASCII control/CRLF characters in URLs, headers, tokens, and `project_id`s, validates strict `Content-Length` framing without request/response smuggling, and bounds requests to `1 MiB` (`4 MiB` response cap, `10s` timeout).
- **Secret-Safe Token Loading (`--token-file` / `CORTEX_RELAY_TOKENS`):** Prefer `--token-file <PATH>` (enforcing `O_NOFOLLOW`, owner `EUID`, `0600` mode, `<= 64 KiB`) or `CORTEX_RELAY_TOKENS` env var over deprecated CLI `--token` argv (which is visible in `ps` process listings).
- **Quorumed `RedactedTombstone` & `local_only` Wall:** Cryptographic shredding (`cortex sync shred`) supports maintainer signatures on `RedactedTombstone` notices so remote peers verify shred authority before deprecating nodes. `local_only` nodes remain unconditionally blocked at push, relay ingest, and pull boundaries (`LOCAL_ONLY_EGRESS_FORBIDDEN`).

### 5.3 Default-On Allowlist Secret Proxy (`orchestrate`) & `--clearenv` SCIP Sandboxes
- **`cortex orchestrate` (`orchestrate/secret_proxy.rs` & `redactor.rs`):** `--redact-secrets` is **ON by default**. Child subagent processes start from `Command::env_clear()` and receive only `SAFE_SYSTEM_KEYS` plus explicit `--allow-secret-env <KEY>` overrides. Both captured non-allowlisted secret values and well-known high-entropy credential patterns are redacted (`[REDACTED_SECRET]`) across bounded, UTF-8-safe stdout/stderr and repair feedback buffers.
- **`cortex scip` (`scip_runner/exec.rs`):** Both macOS `sandbox-exec` (`Seatbelt Mode A` with `(deny default)` allowlist, `setsid` session isolation, isolated `CARGO_HOME`, and canonicalized `-D` parameters) and Linux `bwrap + OverlayFS` (`--clearenv`) clear the parent environment via `Command::env_clear()` and forward only minimal non-secret toolchain keys (`SAFE_SCIP_MACOS_ENV_KEYS` / `SAFE_SCIP_LINUX_ENV_KEYS`).

---

## 6. Supply-Chain & CI Fail-Closed Gates

| Gate / Subcommand | Fail-Closed Security Guarantee | Failure Exit |
| :--- | :--- | :---: |
| **`cortex ci-check` (`Tier 1` & `Tier 2`)** | Verifies `policy.lock.json` `schema_version: "1.1"` (`O_NOFOLLOW`, `BLAKE3` digests, unborn-`HEAD` handling, verified base `lock_blake3`, all 9/9 `PolicyControls` incl. `allow_inline_suppressions: false` blocking `--suppression-approved`, `rule_severities` floors, and `required_axiom_ids`) when present; loads recursive `.cortex/rules/**` strictly from `--policy-dir` (`O_NOFOLLOW` ancestor check) or trusted `<base>` Git blobs (`git cat-file --batch`); enforces 6-harness protected paths, comment-aware suppression scanning with `-U0` head-blob lookup, bounded `4 MiB` source blobs / `256 MiB` SCIP graphs, and `O_NOFOLLOW` SARIF writes. | `1` / `64` / `78` / `79` |
| **`cortex doctor` (`DOC-05`)** | Verifies `~/.cortex/scip-cache` (`0700`), Node runtime, and `toolchains.lock.json` `SHA-256` pinned artifacts read-only. | `64` / `74` / `78` |
| **`cortex doctor` (`DOC-09`)** | Scans all harness MCP configs (`mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`, `.gemini/settings.json`, `opencode.json`, `opencode.jsonc` with comment stripping, `.pi/mcp.json`) via `O_NOFOLLOW`; verifies `<cortex_home>/mcp_pins.json` `BLAKE3` pins against rug-pull changes, validates genuine first-party `cortex mcp-stdio` specs, and flags prompt injection, Bidi/zero-width obfuscation, floating package runners, and secret-exfiltration strings. | `78` |
| **`cortex doctor` (`DOC-10` / `DOC-11`)** | `DOC-10` detects managed template drift and same-version canonical template updates against `.cortex/managed.lock.json` and passively surfaces unstamped `PROVISIONAL` ADRs in `docs/adr/`; `DOC-11` detects `PATH` shadowing from duplicate `cortex` binaries. | `0` *(warn)* |
| **`cortex doctor` (`DOC-12`)** | Audits `$CORTEX_HOME/grants/` (`0700` dir / `0600` files), `grants.key` `BLAKE3_keyed` MAC integrity, expired or overdue standing (`--permanent`) grants (`> 90d` review horizon), and `HEAD`-bound `Stop` receipts. | `0` *(warn)* / `78` *(tamper)* |
| **`cortex doctor` (`DOC-13`)** | Verifies `policy.lock.json` `schema_version: "1.1"` (`O_NOFOLLOW`, `constitution_blake3`, recursive `rules_blake3`, `maintainers_blake3`, `packs_blake3`), parse-validates `_genesis/maintainers.toml`, checks `required_axiom_ids` against `_genesis/constitution.yaml`, and rejects tampered or legacy `1.0` lockfiles (directing users to `cortex upgrade` or `cortex init --write-policy-lock`). | `78` |
| **`cortex rules pack verify\|install`** | Requires a verified active maintainer signature from `_genesis/maintainers.toml` **by default** (`--allow-unsigned` must be explicitly specified to opt out), enforces `<= 512 KiB`, runs `ast-grep-core` `must_catch`/`must_pass` fixtures, blocks `CORTEX_ORIGIN_TRACE_ID` on install, and quarantines installed ADRs as `PROVISIONAL`. | `78` / `1` |
| **`cortex adr audit`** | Verifies `_cortex/adr.lock` `BLAKE3` digests via `O_NOFOLLOW` and runs full `adr lint` checks (Bidi/zero-width, prompt-injection, `<= 64 KiB`, UID validation) fail-closed. | `78` |
| **`cortex audit verify\|export`** | Validates contiguous `seq = 1..N`, `sqlite_sequence` high-water marks, `prev_hash` links, and `BLAKE3` `entry_hash` digests in `events.sqlite` before exporting `0600` `O_NOFOLLOW` SIEM JSONL. | `78` |

---

## 7. v3.6.0 Hardening Additions (`run-3` Audit Closure & UX Isolation)
- **HITL, Quorum, SSHSIG & Namespace Binding:** Closed residual verified-HITL SQLite trigger gaps, enforced atomic hook/override writes, scoped `outbox resolve` namespaces (removing unsigned `project_id` hijacking), pinned trusted `ssh-keygen` binary discovery, and hardened signed ADR frontmatter verification.
- **PreToolUse Read-Matchers & False-Positive Isolation:** Extended harness `PreToolUse` matchers to cover secret-read tools while separating safe read-only skill/validator commands, eliminating false positives on benign multi-line `python3 -c` snippets, and making `PreInvocation` session deduplication compaction-aware.
- **Hardened `one_way_door` Governance Templates:** Always-loaded harness rules (`<= 2.4 KB`) and `cortex-adr-and-decisions` `SKILL.md` enforce a hard stop after drafting a `PROVISIONAL` ADR in `docs/adr/` until explicit human approval, and prohibit agent shells from invoking `cortex upgrade` or `cortex service`.

---

## 8. v3.7.0 Scoped Human-Approved Access Grants (`ADR-0002`, `TM-01..TM-34`)
- **4-Tier Deny-Overrides-Allow Model:** Separates `TIER0_MANAGED_TEMPLATE` (never grantable; human `cortex upgrade` only), `TIER1_CORTEX_INVARIANT` (never grantable; `_genesis/**`, `.cortex/**`, harness plugins, `$CORTEX_HOME/**`), `TIER2_GRANTABLE` (operational paths like `.github/workflows/**`, `scripts/**`, `toolchains.lock.json`, `profiles/**` + bounded `GitLocalWrite` covering exact actions `add`, `commit`, `branch`, `stash`), and `TIER2_SENSITIVE_BREAK_GLASS` (non-CORTEX user secrets/persistence default-denied; requires 5 break-glass guardrails: single-file only, non-recursive, short ephemeral TTL, never `--permanent`, mandatory `--ack-secret-risk`).
- **Cryptographic Storage & Atomic Single-Use Enforcement:** Grants persist across `events.sqlite` and `$CORTEX_HOME/grants/` (`0700` dir / `0600` files) authenticated by `BLAKE3_keyed` MAC (`grants.key`), serialized with `epoch.lock`, enforcing atomic `O_CREAT|O_EXCL` + `flock` consumption for `--once` grants and emitting `HEAD`-bound `Stop` receipts.
- **Standing Grants, Multi-Hit Scanner & `DOC-12`:** `--permanent` standing grants require 2-step `/dev/tty` confirmation, Ed25519 SSHSIG verification when maintainers are configured, and `<= 90d` review horizons (`cortex grant review`). The `PreToolUse` shell scanner evaluates bounded multi-hit `Vec<ShellTargetHit>` (`<= 64` targets, fail-closed overflow `guard.shell.max-targets-exceeded`) and blocks link creation, `eval`, inline scripts, obfuscated globs, and nested depth escapes from grant bypasses. `UNSAFE_READ_TOKENS` in OpenCode and Pi plugins additionally guard `.git` and `grants.key`, and all 34 red-team threats (`TM-01..TM-34`) are regression-tested.

---

## 9. v3.7.1+ Multi-Developer Governance & Cryptographic Hardening (`ADR-0003` & `ADR-0004`)
- **Enforcement Plane vs. Non-Authoritative Personal Cognitive Plane (`ADR-0003`):** Separates Git/lockfile-sealed normative rules (`_genesis/constitution.yaml`, `_genesis/maintainers.toml`, `policy.lock.json` v1.1, recursive `.cortex/rules/**`, `.cortex-pack/*.pack`) from workstation-local `$CORTEX_HOME/profile.yaml` (`PersonalProfile` with `#[serde(deny_unknown_fields)]`, `<= 32 KiB`, `verify_no_symlink_chain` + `O_NOFOLLOW`, owner EUID check, read-only per-request overlay in `cortex serve` carrying only `identity` + `mastery`/`active_growth` — structurally unable to alter `guardian_watch`, `axioms`, or `project_id`).
- **`policy.lock.json` `schema_version: "1.1"`, `9/9` Runtime Controls & `DOC-13` (`ADR-0003`):** Adds `maintainers_blake3` and `packs_blake3`, enforces all 9/9 `PolicyControls` fail-closed across `serve` (`egress_mode = "strictly_local"` rejecting `cloud_llm`), `ci-check` (`allow_inline_suppressions: false`, `rule_severities`, `required_axiom_ids`, AST/fanout thresholds), `approve`/`decide`/`md_sync`/`relay_sync` (quorum floors), `rules lint`, `critic`, `stop_gate`, and `doctor` (`DOC-13`). Intact legacy `1.0` lockfiles migrate non-destructively via `cortex upgrade` (`AdditiveSchemaMigration`, backed up under `$CORTEX_HOME/upgrades/<ws_stem>/` with byte-identical rollback).
- **Non-Evictable `STRICT` Security Slot & Workspace-Scoped SCIP 1-Hop (`ADR-0003`):** Preserves `MAX_ACTIVE_PACKS = 2` while capping per-pack changed-file scores (`80`/`36`), guaranteeing Slot 1 for matched `STRICT` Security/Compliance cartridges, surfacing overflow via `dropped_packs`/`dropped_pack_ids`, and scoping SCIP 1-hop neighbor queries (`limit = 32`) strictly to `(authorized_namespace, effective_egress_mode)`.
- **Domain-Scoped RBAC/Veto, Multi-Sig `cortex_sigs` & Uniform Quorum-1 Closure (`ADR-0004`):** Enforces `_genesis/maintainers.toml` `scopes` and `[[approval_policies]]` (`required_roles`, `veto_roles`, deny-overrides-allow, anti-bypass unscoped-matches-all & symmetric glob overlap & asymmetric scope containment), multi-sig `cortex_sigs` (`MAX_ADR_SIGNATURES = 64`, pre-filtered before `ssh-keygen`), domain-separated approve vs. veto namespaces (`cortex-adr-v1`, `cortex-adr-veto-v1`, `cortex-hitl-reject-v1`), cross-domain `SUPERSEDES` authorization, and uniform rejection of unsigned `/dev/tty` (including quorum 1) across all 10 governance surfaces whenever `_genesis/maintainers.toml` exists. See [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) for full schemas.
