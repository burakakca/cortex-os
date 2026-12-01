# CORTEX-OS Security Hardening & Trust Boundaries

- **Document Scope:** Threat Model, Principal Separation, Mandatory `/dev/tty` Human Presence & Ed25519 SSHSIG M-of-N Quorum, `ADR-0002` 4-Tier Scoped Access Grants, `ADR-0003` Enforcement vs. Cognitive Plane Separation & `policy.lock.json` v1.1 (`9/9` Controls, `DOC-13`), `ADR-0004` Domain-Scoped RBAC/Veto, Multi-Sig `cortex_sigs` & Uniform Quorum-1 Unsigned-TTY Closure Across All 10 Surfaces, `ADR-0005` SQLite Migration v4 (`3.4.0-FINAL`), Typed `ApprovalAttestation`, Layered OS Peer Ancestry & 6-Harness Owning-Harness Runtime Isolation, `ADR-0006` `crates/cortex-sys` FFI Isolation (`#![forbid(unsafe_code)]`) & SHA-256 Model Verification, `strictly_local` Prompt-Hook Notice (`H7`), Hardened `cortex ui` / `cortex tui` / `Cortex Relay`, Default-On Allowlist Secret Proxy & `--clearenv` SCIP Sandboxes, and Fail-Closed Supply-Chain & CI Gates (`DOC-01..DOC-13`)
- **Product / Schema Version:** `v3.8.0` (`CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"`)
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
        HOOK["PreToolUse / Stop Hooks (< 15 ms Shell Lexer + 4-Tier & 6-Harness Path Guard + Dedup)"]
        UDS["0600 UDS IPC (EUID + Layered PID Ancestry + ws:<blake3> Capability Token)"]
        DB["Dual-SQLite (Migration v2..v4 HITL Triggers + ApprovalAttestation + Code Namespace Wall)"]
        SAND["OS Isolation (Allowlist Secret Proxy + Seatbelt / bwrap --clearenv)"]
        CI["Stateless CI & Supply-Chain Gates (policy.lock.json v1.1 + DOC-05/09/12/13 + adr audit)"]
    end

    subgraph NetworkBoundary["Self-Hosted Team Sync Boundary (Local-First Open-Core)"]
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
- **Maintainer Cryptographic Authentication & Domain-Separated Namespaces:** Supports Ed25519 SSHSIG (`--signer` + `--sign-key` / `--sig` / `--sig-file` via `ssh-keygen -Y sign|verify`) across distinct cryptographic domains so signatures cannot replay across operations: Git ADR approve (`cortex-adr-v1`), Git ADR veto (`cortex-adr-veto-v1`), SQLite HITL approve (`cortex-hitl-approve-v1`), SQLite HITL decide (`cortex-hitl-decide-v1`), SQLite HITL reject/veto (`cortex-hitl-reject-v1`), and `policy.lock.json` ratchet ratification (`cortex-policy-ratchet-v1`). For `Cortex Relay` sync events (`relay_sync.rs`), `"cortex-relay-v1"` (`RELAY_SIGNING_NAMESPACE`) is the **BLAKE3 domain-separation preimage** used to compute the canonical signing digest, while SSHSIG signs and verifies relay approvals/tombstones under **`cortex-adr-v1`** and relay vetoes under **`cortex-adr-veto-v1`** (matching [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)).
- **Domain-Scoped RBAC & Veto Policies (`_genesis/maintainers.toml`, `ADR-0004`):** Strict parser allowlist rejects unknown keys/tables (`<= 64 KiB`, `O_NOFOLLOW | O_NONBLOCK`, `<= 64` policies/scopes/globs). Optional `scopes` on `[[maintainers]]` (default `["**"]`) and `[[approval_policies]]` (`path_globs`, `risk_tags`, `min_quorum`, `required_roles`, `veto_roles`) evaluate via one shared `cortex-core` policy engine (`crates/cortex-core/src/maintainers/`) enforcing unscoped-matches-all, symmetric glob overlap, asymmetric maintainer containment, trusted wall-clock `now_iso` revocation, distinct-signer deduplication, and deny-overrides-allow veto precedence. CLI `--quorum <M>` can **only raise** the required threshold above `_genesis/maintainers.toml` and `policy.lock.json`.
- **Multi-Sig Git ADRs (`cortex_sigs`), Atomic `md_sync` Downgrade (`H8`) & Cross-Domain `SUPERSEDES`:** Supports additive YAML block sequence `cortex_sigs` (`MAX_ADR_SIGNATURES = 64` with pre-filtering of unknown/revoked/duplicate/ineligible signers before spawning `ssh-keygen`), conditional digest binding of non-empty `path_globs`, `risk_tags`, and `supersedes` (preserving bit-for-bit compatibility with `ADR-0001..ADR-0003`), atomic `HUMAN_VERIFIED -> PROVISIONAL/DEPRECATED` downgrade + immediate `RcuIndex` update in `md_sync` whenever a previously verified ADR is later vetoed, modified post-stamp, falls below quorum, or has its signer revoked (`H8`), and cross-domain RBAC conjunction + `/dev/tty` + real DB vetoer verification across both source and target ADRs on `SUPERSEDES` edges (`M4`).
- **Bound WebAuthn Level 2 (`cortex ui`), Typed `ApprovalAttestation` (`H13`) & End-to-End `AuditLedgerStore` (`M7`):** Browser-based HITL mutations bind challenges strictly to mutation target, loopback origin, and P-256 hardware User Verification (`UV`) credentials (`0600` `O_NOFOLLOW` store, async `flock` + pinned `openssl`). `db::nodes::insert_node` requires a typed `ApprovalAttestation` (`Provisional`, `TtyPin`, `SshSig`, `WebAuthn`, `ConstitutionGenesis`, `RelayQuorum`, or `#[cfg(test)] TestSynthetic`), eliminating all unsigned `'cortex_engine_verified'` auto-inserts. Approvals, signed HITL vetoes (`maintainer_veto_sshsig` / `webauthn_veto`), ADR transitions, and grant lifecycle events record inside `BEGIN IMMEDIATE` / `SAVEPOINT` transactions and append fail-closed to the `BLAKE3` hash-chained `audit_ledger` in `events.sqlite`.

### 2.3 SQLite Structural Enforcement (`schema_migrations` `v1..v4`, `CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"`)
`Migration v4` (`ADR-0005` §1, `PRAGMA user_version = 4`, `CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"`) upgrades `cortex.sqlite` atomically after creating a verified `0600` `O_NOFOLLOW` Online Backup (`$CORTEX_HOME/backups/cortex-pre-v4-<utc-ts>.sqlite`) and asserting `PRAGMA integrity_check = ok`, enforcing composite **`UNIQUE(namespace, uid)`**, `PRAGMA auto_vacuum = INCREMENTAL`, and `(namespace, uid)`-scoped `node_revisions`, `pending_hitl_mutations`, and HITL triggers (`v2..v4`):

| SQLite Trigger | Operation Guarded | Invariant Enforced |
| :--- | :--- | :--- |
| `trg_nodes_guard_verified_insert` | `BEFORE INSERT ON nodes` (`HUMAN_VERIFIED` \| `CONSTITUTIONAL`) | Aborts (`HITL_APPROVAL_REQUIRED`) unless `hitl_approvals` contains a verified `INSERT:<uid>` attestation (supplied via typed `ApprovalAttestation`) from `tty_pin_verified`, `webauthn_verified`, `maintainer_sshsig`, `constitution_seed`, or `relay_quorum_verified`. |
| `trg_nodes_guard_verified_hitl` *(v2..v4)* | `BEFORE UPDATE OF uid, namespace, node_type, rev_seq, wal_seq, title, body, reversibility, sensitivity, stage_status, epistemic_status, model_id, valid_from, valid_until, origin_trace_id, review_horizon_days ON nodes` | Aborts (`HITL_APPROVAL_REQUIRED`) on unauthorized `PROVISIONAL -> HUMAN_VERIFIED/CONSTITUTIONAL`, `ACTIVE/ARCHIVED <-> DEPRECATED/ARCHIVED`, demotion, any `sensitivity` change (including narrowing), or residual-column tampering on verified nodes unless a single-use `APPROVED` row exists in `pending_hitl_mutations` matching `(OLD.namespace, OLD.uid, OLD.rev_seq, requested_action)` (or verified `md_sync` downgrade/veto attestation / internal archive `rev_seq`/`wal_seq` bumps). |
| `PHYSICAL_DELETE_FORBIDDEN` | `BEFORE DELETE ON nodes` / `edges` | Permanently blocks physical record deletion; obsoleted rules transition strictly to `DEPRECATED` / `ARCHIVED`. |

---

## 3. UDS IPC, Layered OS Peer Ancestry, `crates/cortex-sys` & Dual-SQLite Isolation

### 3.1 Memory-Safety Boundary (`crates/cortex-sys`) & Layered Process Ancestry Quarantine (`C2`, `ADR-0005` §3, `ADR-0006` §3)
- **Compiler-Enforced `#![forbid(unsafe_code)]`:** `cortex-core`, `cortex-admin`, and `cortex-cli` all compile under `#![forbid(unsafe_code)]` with **zero `unsafe` blocks**. All 40 OS-FFI `unsafe` blocks (`uid`, `uds`, `proc`, `tty`; `42` total `unsafe` items incl. `1` `unsafe extern "C"` and `1` private `unsafe fn`) live exclusively inside the audited `crates/cortex-sys` crate (`#![deny(unsafe_op_in_unsafe_fn)]`, mandatory `// SAFETY:` proofs, zero parser/SQL/network/ML logic).
- **Kernel Peer Verification & Layered Ancestry (`ancestry.rs`, `trusted_roots.rs`):** Every connection to the `0600` Unix Domain Socket (`~/.cortex/run/daemon.sock` inside a `0700` parent directory) passes three kernel-backed checks via `cortex-sys`:
  1. **Effective UID Match:** `LOCAL_PEERCRED` (macOS) / `SO_PEERCRED` (Linux) verifies `peer_uid == geteuid()`.
  2. **Kernel Peer PID & Liveness:** Extracts peer PID via `LOCAL_PEERPID` / `SO_PEERCRED.pid` and verifies process liveness.
  3. **Layered Per-Hop Ancestry & Strict PID-1 Classification (`C2`):** Across up to `MAX_PEER_ANCESTOR_HOPS = 8` ancestor hops, `cortex serve` inspects both environment variables (`cortex_sys::proc::read_proc_environ`, capped at `256 KiB` -> immediate `FoundTrace` on `CORTEX_ORIGIN_TRACE_ID`) and OS process metadata (`ProcInfo { pid, ppid, pgid, sid, uid, exe_path, has_controlling_tty }`):
     - **`hop == 1` (`ppid <= 1`):** Always `Unverified` (direct reparenting or daemonization).
     - **`hop >= 2` (`ppid == 1`):** Never blindly `Clean`. Returns `Clean` **only** when the PID-1 child is a verified user session/terminal/IDE root (macOS `launchd`-spawned `loginwindow`, `WindowServer`, `Terminal`, `iTerm2`, `WezTerm`, `Alacritty`, `kitty`, `Ghostty`, `tmux`, `screen`, `sshd`, `Cursor`, `Code`, `Antigravity` under verified prefixes `/System/`, `/Applications/`, `/usr/`, `/opt/homebrew/`, `/nix/store/` with session leadership or a real `/dev/ttys*`; Linux `systemd --user`, `sshd`, `login`, `tmux`, `screen`, or session leader under `/usr/bin/`, `/bin/`, `/usr/lib/systemd/`). Arbitrary `/tmp` or workspace `sh`/`bash`/`python`/`node` helpers reparented to PID 1 and detached `setsid` orphans (`has_controlling_tty == false`) return `Unverified` and fail closed. Trusted session-root rules are compiled-in only — zero ambient environment-variable overrides.

### 3.2 Cryptographic Workspace Namespace Binding (`ws:<blake3>`)
- Each workspace authenticates with a `0600` capability token at `.git/cortex/ws_cap.token` verified in constant time.
- The daemon binds the authenticated session to a deterministic cryptographic workspace namespace (`ws:<blake3>`) derived from the token/workspace binding; clients may only query `<bound_ns>` or explicit sub-namespaces `<bound_ns>::<sub>`, blocking cross-workspace BOLA reads.

### 3.3 `cortex_code.sqlite` Namespace & Egress Isolation
`crates/cortex-core/src/db/code_migrations.rs` applies an idempotent `SAVEPOINT`-wrapped upgrade to `cortex_code.sqlite` so all SCIP tables (`scip_meta`, `scip_symbols`, `scip_relationships`, `scip_occurrences`) enforce:
- Per-namespace **`scip_meta(namespace TEXT PRIMARY KEY)`** (`C4`, preventing Repo B SCIP indexing from overwriting Repo A's commit SHA/metadata) and composite `(namespace, file_path, symbol)` primary and foreign keys isolating code graphs per workspace namespace.
- Distinct edge classification (`CALLS`, `REFERENCES`, `TYPE_REF`, `IMPLEMENTS`, `H17`) with `CALLS`-only BFS by default and fail-closed `sensitivity DEFAULT 'local_only'` filtering so `cloud_llm` sessions never leak `local_only` SCIP symbols across egress boundaries.

---

## 4. Hook Layer Hardening: Shell Lexer, Path Protection, 6-Harness Runtime Isolation, Dedup & Suppression Scanner

> [!IMPORTANT]
> **Terminology Disambiguation (Three Orthogonal Taxonomies):**
> - **CI Gate Tiers (`cortex ci-check`):** **CI Gate Tier 1** = stateless in-process `ast-grep` + policy-tamper + suppression + route-guard gate (`--tier 1`); **CI Gate Tier 2** = `RISK-019-SCIP` multi-hop call-graph reachability gate (`--tier 2`).
> - **Access Grant Tiers (`ADR-0002` — §8 below):** **Access Tier 1** (`TIER1_CORTEX_INVARIANT`, non-grantable), **Access Tier 0** (`TIER0_MANAGED_TEMPLATE`, `cortex upgrade` only), **Access Tier 2B** (`TIER2_SENSITIVE_BREAK_GLASS`, ephemeral single-file break-glass), and **Access Tier 2A** (`TIER2_GRANTABLE`, scoped operational grants).
> - **Hook Path Protection Classes (§4.2 below):** **Class A (Read & Write Blocked — Secrets/Credentials)** vs. **Class B (Write Blocked — Governance/Harness Paths)** evaluated alongside the `ADR-0002` 4-Tier classifier.

### 4.1 Hardened `PreToolUse` Shell Lexer & Payload Extraction
`crates/cortex-cli/src/harnesses/patch_shell_scan/` provides `< 15 ms` stateless inspection across all 6 harnesses (`StatelessZeroDb`):
- **Shell Lexing & Deobfuscation (`C1`, `H1`, `H2`):** Correctly parses ANSI-C / locale-translated quotes (`$'...'`, `$"..."`), process substitutions (`<(...)` / `>(...)`, `C1`), herestrings (`<<<`), quoted heredocs and workspace-root recursive dumps (`H2`), heredoc `CR` (`\r\n`) terminators, `>&<file>` redirects, GNU `sed -i` in-place mutations, shell function shadowing (`function cortex() { ... }`), `(...)` subshells and `{ ...; }` command groups, wrapper/inline-script command positions (`env`, `sudo`, `command`, `sh -c`, `xargs`, `git_local.rs` wrappers, `H1`), and XDG/`$HOME` environment references.
- **Unified Patch Inspection (`-p1`):** Extracts and validates file targets from unified diffs (`--- a/...`, `+++ b/...`) including `-p1` path stripping and recursive JSON tool-payload extraction across nested MCP tool arguments.
- **Governance Bypass Blocking (`GAP-02` / `GAP-07`):** Denies agent shell invocations of mutating `cortex` subcommands (`approve`, `reject`, `decide`, `calibrate`, `adr`, `grant`, `init`, `bootstrap`, `upgrade`, `service`, `rules pack install`, `consolidate --stage`, `sync push|shred`) and GitHub label bypass commands carrying `cortex:policy-approved` or `cortex:suppression-approved`.

### 4.2 Path Protection Classes: Secret Read/Write Wall vs. Governance Write Protection
`crates/cortex-cli/src/harnesses/path_policy.rs` and `path_namei.rs` resolve parent symlinks (`POSIX namei`) and separate two operational path-blocking classes (orthogonal to **CI Gate Tier 1/2** and mapped onto **Access Tiers 0/1/2A/2B** in §8):
1. **Class A — Secret & Credential Paths (Read & Write Blocked):** `.env` and `.env.*` (excluding safe templates such as `.env.example` / `.env.sample` / `.env.template`), `.git/cortex/ws_cap.token`, `snapshot.key`, `dek_keyring.json`, `grants.key`, `webauthn_creds.json`, `.netrc`, `.npmrc`, `.git-credentials`, `.pypirc`, `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `~/.config/{opencode,gh,gcloud}`, `~/Library/Keychains`, and `~<other_user>/` tilde escapes. *(CORTEX secret artifacts stay Access Tier 1 Non-Grantable; non-CORTEX user secrets route to Access Tier 2B Break-Glass.)*
2. **Class B — Governance & Harness Paths (Write Blocked, `ADR-0010` Exact SSOT):** `.git`, `.cortex`, `_cortex`, `_genesis`, `.agents`, `.claude`, `.cursor`, `.opencode`, `opencode.json`, `opencode.jsonc`, `.pi`, `.gemini`, `.cortex-pack`, `.container-use`, `.github/workflows/`, exact CORTEX files (`profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`), `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `toolchains.lock.json`, `policy.lock.json`, plus the write-only Protected-Ancestor Guard (`rm`/`mv` of `.github`, `profiles`, or `scripts` containing protected children). Generic `profiles/`, `scripts/`, and `toolchains/` application files outside those exact CORTEX filenames are `NormalWorkspace`. *(See §8 for exact Access Tier 1 vs. Tier 0 vs. Tier 2A boundaries under `ADR-0002` & `ADR-0010`.)*

### 4.2.1 6-Harness Owning-Harness-Only Internal Runtime Path Policy (`H5`, `DF-01a`–`DF-01e`, `ADR-0005` §4)
To eliminate harness self-blocking on own runtime artifacts while closing cross-harness leakage, `crates/cortex-cli/src/harnesses/harness_runtime_paths.rs` threads `harness: HarnessId` explicitly and grants strictly **owning-harness-only** internal runtime access verified via `O_NOFOLLOW | O_NONBLOCK`, component-by-component `lstat` symlink rejection, EUID ownership, canonical containment, and **non-shell file tools only** (zero `run_command`/`Bash` exemptions; validated by a 6x6 cross-harness isolation test matrix):

| Harness (`HarnessId`) | Strictly Scoped Internal Runtime Allowlist *(Owning Harness ONLY)* | Unconditionally Access Tier-1 Denied *(All Harnesses, Read & Write)* |
| :--- | :--- | :--- |
| **`Antigravity`** | **Read+Write+List:** `$HOME/.gemini/antigravity/brain/<conversationId>/**` *(excl. `.system_generated/**` by default)* and `.system_generated/swarm/plan.json`. **Read-Only:** `.system_generated/steps/<digits>/output.txt`, `$HOME/.gemini/antigravity/mcp/<server>/{<tool>.json,instructions.md}`, and skill dirs. | `$HOME/.gemini/config/**` *(excl. read-only skills)*, `$HOME/.gemini/settings.json`, `$HOME/.gemini/oauth*`, `.system_generated/logs/**` writes, cross-conversation `brain/<other-id>/**`, workspace `.agents/**` & `.gemini/**`. |
| **`Claude`** | **Read-Only:** `$HOME/.claude/skills/**`, `$HOME/.claude/projects/<project>/tool-results/**`. **Read+Write:** `$HOME/.claude/plans/<plan>.md` *(read-only list on `plans/`)*. | `$HOME/.claude/settings*.json`, `$HOME/.claude/hooks/**`, `$HOME/.claude/.credentials*`, `$HOME/.claude/CLAUDE.md`, workspace `.claude/**`. |
| **`Cursor`** | **Read-Only:** `$HOME/.cursor/skills/**`, `$HOME/.cursor/projects/<project>/agent-tools/**`, `$HOME/.cursor/projects/<project>/mcps/**/*.json`. | `$HOME/.cursor/hooks.json`, `$HOME/.cursor/mcp.json`, `$HOME/.cursor/cli-config.json`, workspace `.cursor/**`. |
| **`Gemini`** *(CLI)* | **Read-Only:** `$HOME/.gemini/skills/**`, scoped `$HOME/.gemini/tmp/<hash>/**` runtime scratch/tool outputs. | `$HOME/.gemini/settings.json`, `$HOME/.gemini/oauth_creds.json`, `$HOME/.gemini/GEMINI.md`, `$HOME/.gemini/antigravity/**`, workspace `.gemini/**`. |
| **`OpenCode`** | **Read-Only:** `$HOME/.config/opencode/skills/**`. | `$HOME/.config/opencode/opencode.json*`, plugins, auth/credentials, workspace `.opencode/**`. |
| **`Pi`** | **Read-Only:** `$HOME/.pi/agent/skills/**`. | `$HOME/.pi/agent/extensions/**`, `settings.json`, auth/credentials, workspace `.pi/**`. |

Cross-harness access (e.g., `Claude` accessing Antigravity `brain/` or `Cursor` `agent-tools/`) is unconditionally denied (`TIER1_CORTEX_INVARIANT`, `EXIT 78`).

### 4.3 Expanded 6-Harness MCP & Cursor `PreToolUse` Matchers
| Harness | Wired Pre-Execution Gate Coverage |
| :--- | :--- |
| **Google Antigravity** | `PreToolUse`: `run_command\|edit_file\|write_file\|replace_file_content\|multi_replace_file_content\|apply_patch\|read_file\|view_file\|view_file_outline\|view_code_item\|grep_search\|find_by_name\|list_dir\|call_mcp_tool\|mcp__.*\|mcp_.*` |
| **Claude Code** | `PreToolUse`: `Bash\|Edit\|Write\|MultiEdit\|NotebookEdit\|Read\|Grep\|Glob\|LS\|mcp__.*` |
| **Cursor** | `beforeSubmitPrompt` (`before-prompt`), `beforeShellExecution` (`before-shell`, `failClosed: true`), `beforeMCPExecution` (`pre-tool-use`, `failClosed: true`), `preToolUse` (`pre-tool-use`, `failClosed: true`), `stop` |
| **OpenCode** | `pre-invocation`, `tool.execute.before` (`pre-tool-use`), `stop` |
| **Pi Coding Agent** | `before_agent_start`, `tool_call` (`pre-tool-use`, including bash/write/edit/read/MCP), `agent_end` |
| **Gemini Legacy** | `BeforeTool`: `run_shell_command\|write_file\|replace\|edit_file\|patch\|read_file\|read_many_files\|grep_search\|glob\|list_directory\|mcp__.*\|mcp_.*` |

### 4.4 Post-Budget `PreInvocation` Deduplication, `strictly_local` Prompt Notice (`H7`) & Fail-Closed Online/Offline Boundary
- **Online `SessionDedupCache` (`serve/session_dedup.rs`):** Bounded to `MAX_SESSION_DEDUP_ENTRIES = 512` sessions (`<= 512` tracked items/session). Dedup state and deterministic 128-bit XML boundary nonces (`BLAKE3_keyed(daemon_boot_secret, scoped_key)`) are isolated by a collision-free BLAKE3 scope key over `(session_id, bound_namespace, effective_egress_mode, origin_trace_id)` and applied **after** BPE budget selection so evicted items are never falsely marked seen.
- **Stateless Offline `.seen` Dedup & Tamper Banner (`stateless_fallback/`, `H12`):** Stores user-private `0700` HMAC-authenticated (`BLAKE3_keyed`) `.seen` markers (bounded to `512` marker files, `256` UIDs/session, `STATELESS_DEDUP_TTL_SECS = 1800` / 30 min) using `O_NOFOLLOW | O_NONBLOCK`. If `policy.lock.json` or `_genesis/maintainers.toml` fails offline verification, `stateless_fallback` emits a loud tamper warning banner with **zero workspace ADR/memory injection** (`H12`).
- **`strictly_local` Prompt-Hook Notice Semantics (`H7`):** Local endpoint verification (`verify_local_endpoint_from_config`) inspects a `0600` EUID-owned `O_NOFOLLOW` loopback endpoint config with **zero ambient environment-variable trust**. When `policy.lock.json` locks `egress_mode = "strictly_local"` on an unverified cloud LLM host harness, prompt hooks fail closed cleanly (`EXIT 0`) with zero `local_only` or private context leaked, emitting a CSPRNG-delimited `<policy_notice mode="strictly_local" egress="suppressed">strictly_local: cloud egress suppressed; local governance guards remain active</policy_notice>` envelope.
- **Fail-Closed Online Auth/Timeout vs. Offline Fallback (`commands/hooks_common.rs`):** Prompt hooks fall back to stateless offline Git snapshot recall **only** when the daemon socket path is missing or `UnixStream::connect` returns `NotFound`/`ConnectionRefused`. Online authentication failures (`ws_cap.token` / EUID mismatch) or `500 ms` IPC timeouts fail closed instead of silently downgrading to offline context.

### 4.5 Comment-Aware Inline Suppression Scanner (`suppression_scan.rs`)
`crates/cortex-core/src/suppression_scan.rs` powers `EXIT 79` (`ci-check`) and `EXIT 80` (`orchestrate`):
- Parses single-line (`//`, `#`, `--`) and nested/multi-line (`/* ... */`, `<!-- ... -->`) comments with language-aware Rust/Go/JS/TS lexical parsing (`H3`) while sparing quoted string literals, Rust raw strings (`r#"..."#`), Go backticks, JS/TS template literals, CLI flags, and known URI schemes (`http://`, `https://`, `postgres://`, etc.).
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
- **Quorumed `RedactedTombstone`, Constitutional Lock & `local_only` Wall (`H9`):** Cryptographic shredding (`cortex sync shred`) shreds local DEK material strictly *after* confirmed remote `200 OK` ACK and supports maintainer signatures on `RedactedTombstone` notices so remote peers verify shred authority before deprecating nodes. `cortex sync push` and `sync shred` verify `policy.lock.json` (`egress_mode = "strictly_local"` blocks non-loopback relays with `EXIT 78`). `relay_sync` unconditionally rejects incoming remote mutations targeting local `CONSTITUTIONAL` or `NodeType::Axiom` nodes (`ConstitutionalMutationForbidden`), and `local_only` nodes remain unconditionally blocked at push, relay ingest, and pull boundaries (`LOCAL_ONLY_EGRESS_FORBIDDEN`).

### 5.3 Default-On Allowlist Secret Proxy (`orchestrate`) & `--clearenv` SCIP Sandboxes
- **`cortex orchestrate` (`orchestrate/secret_proxy.rs` & `redactor.rs`):** `--redact-secrets` is **ON by default**. Child subagent processes start from `Command::env_clear()` and receive only `SAFE_SYSTEM_KEYS` plus explicit `--allow-secret-env <KEY>` overrides. Both captured non-allowlisted secret values and well-known high-entropy credential patterns are redacted (`[REDACTED_SECRET]`) across bounded, UTF-8-safe stdout/stderr and repair feedback buffers; `/tmp/**` workspaces and `run_dir`s are rejected (`M11`/`L14`).
- **`cortex scip` (`scip_runner/exec.rs`):** Both macOS `sandbox-exec` (`Seatbelt Mode A` with `(deny default)` allowlist, APFS case-insensitive `.env*` & `~/.cargo/credentials*` / shell-history bans (`M13-APFS`), `setsid` session isolation, isolated `CARGO_HOME`, and canonicalized `-D` parameters) and Linux `bwrap + OverlayFS` (`--clearenv`, read-only `/workspace` binds (`H4`)) clear the parent environment via `Command::env_clear()` and forward only minimal non-secret toolchain keys (`SAFE_SCIP_MACOS_ENV_KEYS` / `SAFE_SCIP_LINUX_ENV_KEYS`).

---

## 6. Supply-Chain & CI Fail-Closed Gates

| Gate / Subcommand | Fail-Closed Security Guarantee | Failure Exit |
| :--- | :--- | :---: |
| **`cortex ci-check` (`CI Gate Tier 1` & `Tier 2`)** | Verifies `policy.lock.json` `schema_version: "1.1" | "1.2"` (`O_NOFOLLOW`, `BLAKE3` digests, 5-key v1.2 anti-smuggling in v1.0/v1.1, unborn-`HEAD` handling, base `policy.lock.json` monotonic ratchet with `cortex-policy-ratchet-v1` quorum verification (`H6`) and 2-step `parent_controls_floor` defense, all `13` `PolicyControls` incl. `allow_inline_suppressions: false`, `rule_severities` floors, `required_axiom_ids`, custom Tier-1 hard tamper, custom Tier-2A `CORTEX-CUSTOM-TIER2A-AUDIT` SARIF / `ci_block_custom_tier2a` hard block, and policy-aware non-`cortex-ci.yml` `.github/workflows/**` checks) when present; loads recursive `.cortex/rules/**` strictly from `--policy-dir` (`O_NOFOLLOW` ancestor check) or trusted `<base>` Git blobs (`git cat-file --batch`); enforces 6-harness protected paths, comment-aware suppression scanning with `-U0` head-blob lookup, bounded `4 MiB` source blobs / `256 MiB` SCIP graphs, and `O_NOFOLLOW` SARIF writes. | `1` / `64` / `78` / `79` |
| **`cortex doctor` (`DOC-05`)** | Verifies `~/.cortex/scip-cache` (`0700`), `Node.js >= 18 LTS` minimum runtime (`M15`), zero-ML `CORTEX_EMBEDDER=auto|neural|deterministic` validity (`heavy_inits == 0`, surfacing `passive U-Gate disabled (non-neural)` when non-neural), and `toolchains.lock.json` / `$CORTEX_HOME/models/` `SHA-256` pinned artifacts read-only. | `64` / `74` / `78` |
| **`cortex doctor` (`DOC-09`)** | Scans all harness MCP configs (`mcp_config.json`, `.mcp.json`, `.cursor/mcp.json`, `.gemini/settings.json`, `opencode.json`, `opencode.jsonc` with comment stripping, `.pi/mcp.json`) via `O_NOFOLLOW`; verifies `<cortex_home>/mcp_pins.json` `BLAKE3` pins against rug-pull changes, validates genuine first-party `cortex mcp-stdio` specs, and flags prompt injection, Bidi/zero-width obfuscation, floating package runners, and secret-exfiltration strings. | `78` |
| **`cortex doctor` (`DOC-10` / `DOC-11`)** | `DOC-10` detects managed template drift and same-version canonical template updates against `.cortex/managed.lock.json` and passively surfaces unstamped `PROVISIONAL` ADRs in `docs/adr/`; `DOC-11` detects `PATH` shadowing from duplicate `cortex` binaries. | `0` *(warn)* |
| **`cortex doctor` (`DOC-12`)** | Audits `$CORTEX_HOME/grants/` (`0700` dir / `0600` files), `grants.key` `BLAKE3_keyed` MAC integrity, expired or overdue standing (`--permanent`) grants (`> 90d` review horizon), and `HEAD`-bound `Stop` receipts. | `0` *(warn)* / `78` *(tamper)* |
| **`cortex doctor` (`DOC-13`)** | Verifies `policy.lock.json` `schema_version: "1.1" | "1.2"` (`O_NOFOLLOW`, `constitution_blake3`, recursive `rules_blake3`, `maintainers_blake3`, `packs_blake3`, `parent_controls_floor`, custom path-tier counts), parse-validates `_genesis/maintainers.toml`, checks `required_axiom_ids` against `_genesis/constitution.yaml`, and rejects tampered or legacy `1.0` lockfiles (directing users to `cortex upgrade`, `cortex policy verify`/`reseal`, or `cortex init --write-policy-lock`). | `78` |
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
- **4-Tier Deny-Overrides-Allow Access Model (`crates/cortex-core/src/grants/tiers.rs`, `ADR-0002` & `ADR-0010`):** Strictly separates **Access Tier 0 (`TIER0_MANAGED_TEMPLATE`)** (never grantable; human `cortex upgrade` only), **Access Tier 1 (`TIER1_CORTEX_INVARIANT`)** (unconditionally non-grantable: `_genesis/**`, `.cortex/**`, `_cortex/**`, harness plugins/configs, `$CORTEX_HOME/**`, `toolchains.lock.json`, `policy.lock.json`, `.container-use/**`, the 6 exact CORTEX files `profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`, `.git/hooks/*`, `.git/config`, CORTEX secret keys, and write-only Protected-Ancestor Guard on `.github`/`profiles`/`scripts` containing protected children), **Access Tier 2A (`TIER2_GRANTABLE`)** (root-anchored repo-specific `.github/workflows/**` excl. `cortex-ci.yml`, non-secret external host paths, plus bounded `GitLocalWrite` covering exact actions `add`, `commit`, `branch`, `stash`; generic `profiles/`, `scripts/`, and `toolchains/` application files are `NormalWorkspace`), and **Access Tier 2B (`TIER2_SENSITIVE_BREAK_GLASS`)** (non-CORTEX user secrets/persistence default-denied; requires 5 break-glass guardrails: single-file only, non-recursive, short ephemeral TTL `<= 30m` / `--once`, never `--permanent`/`--session`, mandatory `--ack-secret-risk`).
- **Cryptographic Storage & Atomic Single-Use Enforcement:** Grants persist across `events.sqlite` (and end-to-end `audit_ledger`) and `$CORTEX_HOME/grants/` (`0700` dir / `0600` files) authenticated by `BLAKE3_keyed` MAC (`grants.key`), serialized with `epoch.lock`, enforcing atomic `O_CREAT|O_EXCL` + `flock` consumption for `--once` grants and emitting `HEAD`-bound `Stop` receipts.
- **Standing Grants, Multi-Hit Scanner & `DOC-12`:** `--permanent` standing grants require 2-step `/dev/tty` confirmation, Ed25519 SSHSIG verification when maintainers are configured, and `<= 90d` review horizons (`cortex grant review`). The `PreToolUse` shell scanner evaluates bounded multi-hit `Vec<ShellTargetHit>` (`<= 64` targets, fail-closed overflow `guard.shell.max-targets-exceeded`) and blocks link creation, `eval`, inline scripts, obfuscated globs, and nested depth escapes from grant bypasses. `UNSAFE_READ_TOKENS` in OpenCode and Pi plugins additionally guard `.git` and `grants.key`, and all 34 red-team threats (`TM-01..TM-34`) are regression-tested.

---

## 9. v3.7.1+ Multi-Developer Governance & Cryptographic Hardening (`ADR-0003` & `ADR-0004`)
- **Enforcement Plane vs. Non-Authoritative Personal Cognitive Plane (`ADR-0003`):** Separates Git/lockfile-sealed normative rules (`_genesis/constitution.yaml`, `_genesis/maintainers.toml`, `policy.lock.json` v1.1, recursive `.cortex/rules/**`, `.cortex-pack/*.pack`) from workstation-local `$CORTEX_HOME/profile.yaml` (`PersonalProfile` with `#[serde(deny_unknown_fields)]`, `<= 32 KiB`, `verify_no_symlink_chain` + `O_NOFOLLOW`, owner EUID check, read-only per-request overlay in `cortex serve` carrying only `identity` + `mastery`/`active_growth` — structurally unable to alter `guardian_watch`, `axioms`, or `project_id`).
- **`policy.lock.json` `schema_version: "1.1"`, `9/9` Runtime Controls & `DOC-13` (`ADR-0003`):** Adds `maintainers_blake3` and `packs_blake3`, enforces all 9/9 `PolicyControls` fail-closed across `serve` (`egress_mode = "strictly_local"` rejecting `cloud_llm`), `ci-check` (`allow_inline_suppressions: false`, `rule_severities`, `required_axiom_ids`, AST/fanout thresholds, base lockfile ratchet), `approve`/`decide`/`md_sync`/`relay_sync` (quorum floors), `rules lint`, `critic`, `stop_gate`, and `doctor` (`DOC-13`). Intact legacy `1.0` lockfiles migrate non-destructively via `cortex upgrade` (`AdditiveSchemaMigration`, backed up under `$CORTEX_HOME/upgrades/<ws_stem>/` with byte-identical rollback).
- **Non-Evictable `STRICT` Security Slot & Workspace-Scoped SCIP 1-Hop (`ADR-0003`):** Preserves `MAX_ACTIVE_PACKS = 2` while capping per-pack changed-file scores (`80`/`36`), guaranteeing Slot 1 for matched `STRICT` Security/Compliance cartridges, surfacing overflow via `dropped_packs`/`dropped_pack_ids`, and scoping SCIP 1-hop neighbor queries (`limit = 32`) strictly to `(authorized_namespace, effective_egress_mode)`.
- **Domain-Scoped RBAC/Veto, Multi-Sig `cortex_sigs` & Uniform Quorum-1 Closure (`ADR-0004`):** Enforces `_genesis/maintainers.toml` `scopes` and `[[approval_policies]]` (`required_roles`, `veto_roles`, deny-overrides-allow, anti-bypass unscoped-matches-all & symmetric glob overlap & asymmetric scope containment), multi-sig `cortex_sigs` (`MAX_ADR_SIGNATURES = 64`, pre-filtered before `ssh-keygen`), domain-separated approve vs. veto namespaces (`cortex-adr-v1`, `cortex-adr-veto-v1`, `cortex-hitl-reject-v1`), cross-domain `SUPERSEDES` authorization, and uniform rejection of unsigned `/dev/tty` (including quorum 1) across all 10 governance surfaces whenever `_genesis/maintainers.toml` exists. See [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) for full schemas.

---

## 10. v3.8.0 Architectural Security & Supply-Chain Hardening (`ADR-0005` & `ADR-0006`)
- **Isolated FFI & Genuine `#![forbid(unsafe_code)]` (`H20`, `ADR-0006` §3):** Isolated all 40 OS-FFI `unsafe` blocks (`42` total `unsafe` items) into `crates/cortex-sys`; `cortex-core`, `cortex-admin`, and `cortex-cli` now mechanically enforce `#![forbid(unsafe_code)]`.
- **SQLite Migration v4 & Typed Governance Provenance (`C4`, `H8`, `H9`, `H13`, `M7`, `ADR-0005` §1–2):** Composite `UNIQUE(namespace, uid)` + per-namespace `scip_meta`, mandatory typed `ApprovalAttestation` in `db::nodes::insert_node`, atomic `md_sync` downgrade/veto into SQLite & `RcuIndex`, unconditional `relay_sync` `ConstitutionalMutationForbidden` + `strictly_local` egress check + post-`200 OK` DEK shred, and end-to-end `BLAKE3` `AuditLedgerStore` wiring.
- **Layered Peer Ancestry, 6-Harness Runtime Isolation & `strictly_local` Hook Semantics (`C1`, `C2`, `H1–H5`, `H7`, `ADR-0005` §3–4):** Closes multi-hop clean-env PID-1 reparenting (`cortex-sys::proc`), process-substitution `<(...)` and wrapper/heredoc/workspace-sweep shell bypasses, cross-harness runtime path leaks (6x6 isolation matrix), and ambient-env `strictly_local` spoofing.
- **SHA-256 Neural Weight Verification & 3-Tier Runtime Capability Guard (`C5`, `H14`, `M2`, `ADR-0006` §1–2):** Pure-Rust FIPS 180-4 `O_NOFOLLOW | O_NONBLOCK` SHA-256 verification against Tier-1 `toolchains.lock.json` (failing closed on tamper or placeholder sentinels, zero `mmap` on macOS, zero silent `[1.0, 0.0, ...]` fallback), backend-qualified `MODEL_ID_*` vector-space isolation, and an active `AtomicU8` runtime capability guard (`StatelessZeroDb` / `SqliteOnlyZeroModel` / `LazyStatefulAllowed`).

---

## 11. v3.10.0 User-Configurable Repo Path Policy (`policy.lock.json` v1.2), Bounded `git switch -c` & Self-Hosting Ergonomics (`ADR-0011`)
- **`PolicyControls v1.2`, Anti-Smuggling & 2-Step Ratchet Floor (`policy_ratchet/*`, `path_policy_glob/*`):** Extends `PolicyControls` with 4 additive, `O_NOFOLLOW`-sealed path-policy fields (`protected_paths_tier1`, `protected_paths_tier2a`, `relaxed_default_tier2a_paths`, `ci_block_custom_tier2a`) plus `PolicyLockfile.parent_controls_floor` (`schema_version: "1.2"`). Raw-JSON anti-smuggling unconditionally rejects all 5 v1.2 keys in `"1.0"` or `"1.1"` lockfiles (`EXIT 78`); glob-subsumption ratchets enforce monotonic `parent -> child` inheritance (promoting Tier-2A to Tier-1 strips subsumed Tier-2A globs; `relaxed_default_tier2a_paths` ratchets via inverted logical-AND intersection and can never relax `.github/workflows/cortex-ci.yml` or Tier-1 invariants); `parent_controls_floor` defeats 2-step solo-or-team ratchet weakening across upgrades and reseals.
- **Read-vs-Write Invariant, Stage-1 Single-Segment Hardening & `Stop`-Hook `HEAD ∪ worktree` Union:** `load_verified_repo_path_policy_fast` (`< 0.2 ms`, `O_NOFOLLOW` + canonical `lock_blake3`, zero tree walk) wires `RepoPathPolicy` **strictly** into write/exec predicates (`PreToolUse`, `Grants/MCP`, `Stop`) and **never** into secret read-denial (`is_secret_or_external_path_ctx`), keeping custom `billing/**`/`migrations/**` paths readable while blocking writes. Stage-1 shell/payload/glob scanners catch bare single-segment custom targets (`echo x >> Dockerfile`, `rm -rf billing`, `mv infra infra_bak`, `rm -f Docker*`), and the `Stop` hook combines `HEAD:policy.lock.json` and worktree `policy.lock.json` via `RepoPathPolicy::strictest_union` (logical-AND relaxations) so agents cannot relax path rules mid-turn.
- **Human-Only `cortex policy` CLI & `orchestrate` Quarantine:** `"policy"` is excluded from `READ_ONLY_CORTEX_SUBCOMMANDS` and blocked in agent shells (`EXIT 78`). Weakening operations (`protect remove`, `relax-default add`, `ci-block-tier2a off`) enforce physical `/dev/tty` 4-digit PIN (plus Ed25519 SSHSIG co-signing when `_genesis/maintainers.toml` exists), and solo repos without a lockfile synthesize `PolicyControls::minimal_solo_baseline` rather than silently enabling `Strict`. Inside `cortex orchestrate`, custom Tier-1 & Tier-2A paths are injected into SRT `denyWrite` AND `orchestrate/barrier.rs` aborts `EXIT 78` if a subagent modifies any custom Tier-2A path even when `ci_block_custom_tier2a == false`.
- **Bounded `git switch -c` Allowlist:** Under `GitLocalWrite` (`branch`), only literal flag-free `git switch -c <branch>`, `git switch --create <branch>`, and `git switch --create=<branch>` (validating branch names against strict allowlist rules with zero shell expansions, extra flags, or start-points) are grantable; `git switch <existing>`, `git checkout -b`, and inline scripts remain Tier-1 `NON_GRANTABLE_INVARIANT`.
- **Self-Hosting Ergonomics (`--restart-service` & `CORTEX_EMBEDDER`):** `cortex upgrade --restart-service` runs under a single `/dev/tty` PIN with 0-side-effect `--dry-run`, `O_NOFOLLOW` bounded (`<= 64 KiB`) service-unit binary inspection, read-only UDS `HELLO` mismatch probing (`VERSION_MISMATCH`/`BUILD_HASH_MISMATCH`/`SCHEMA_VERSION_MISMATCH`), pre-PIN standalone daemon refusal, major-upgrade confirmation before stopping the daemon, and success-only service restart. `CORTEX_EMBEDDER=auto|neural|deterministic` unifies embedder selection (`EXIT 64` on invalid values, DB-thrash guard refusing mismatched overrides on default `cortex.sqlite` while `cortex serve` is live, `HELLO` known-prefix acceptance + `HelloAck.active_model_id`, and explicit `passive U-Gate disabled (non-neural)` visibility in `cortex status` / zero-ML `cortex doctor`).
- **Mandatory `CORTEX_CI_IMAGE` Rollout Order:** Upgrade pinned `vars.CORTEX_CI_IMAGE` in GitHub Actions to `v3.10.0+` **BEFORE** committing a `v1.2` `policy.lock.json` (and before narrowing `.github/workflows/cortex-ci.yml` from blanket `.github/workflows/**` to exact `.github/workflows/cortex-ci.yml`), because `v3.9.x` CI images reject `v1.2` lockfiles fail-closed with `EXIT 78`.
