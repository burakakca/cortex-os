# CORTEX-OS Security Hardening & Trust Boundaries

- **Document Scope:** Threat Model & Trust Boundaries, Principal Separation, Mandatory `/dev/tty` Human Presence & Ed25519 SSHSIG / WebAuthn M-of-N Quorum, SQLite Structural Triggers & Typed `ApprovalAttestation`, UDS IPC, Layered OS Peer Ancestry & `crates/cortex-sys` (`#![forbid(unsafe_code)]`), Hardened `PreToolUse` Shell Lexer & Bypass Hardening, 4-Tier Deny-Overrides-Allow Access Model (`23` `TIER1_FILENAMES`, `6` `TIER1_EXACT_WS_PATHS`, Protected-Ancestor Guard, `TM-01..TM-34`), Hardened `cortex ui` / `cortex tui` / `Cortex Relay`, Default-On Allowlist Secret Proxy & `--clearenv` SCIP Sandboxes, and Fail-Closed Supply-Chain & CI Gates
- **Version & Schema SSOT:** See [Versioning & Release Architecture](./versioning-and-release-architecture.md#2-two-axis-versioning-single-source-of-truth).
- **Navigation:** [Home (`README.md`)](../README.md) · [Docs Index & ADR Registry](./README.md#sealed-architecture-decision-records) · [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) · [Architecture](./architecture-and-internals.md) · [Features & CLI Reference](./features-and-cli-guide.md) · [Integrations & Isolation](./integrations-and-isolation.md) · [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md) · [Changelog](../CHANGELOG.md)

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
        DB["Dual-SQLite (Migration v2..v5 HITL Triggers + ApprovalAttestation + Code Namespace Wall)"]
        SAND["OS Isolation (Allowlist Secret Proxy + Seatbelt / bwrap --clearenv)"]
        CI["Stateless CI & Supply-Chain Gates (policy.lock.json v1.1/v1.2 + DOC-05/09/12/13 + adr audit)"]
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

### Parser, RBAC, RCU Isolation, Future-Schema & First-Party MCP Hardening
- **YAML/ADR NUL, Control-Character & Duplicate-Key Rejection (`[C1]`):** `yaml_lite.rs`, `md_sync.rs`, and `maintainers/sigs.rs` fail closed on raw or escaped NUL (`0x00`), disallowed ASCII control bytes (`< 0x20` except `\n`/`\r`/`\t`, plus `0x7f` DEL), and duplicate YAML mapping keys across mappings and sequence-mapping items, eliminating frontmatter/digest smuggling while keeping sealed ADR digests bit-for-bit stable.
- **Target `dst_node` `risk_tags` RBAC Persistence & Fail-Closed Future-Schema Guard (`[H3]`, `[C2-guard]`):** `md_sync.rs` persists canonical `risk_tags: [...]` headers into `nodes.body` so cross-domain `SUPERSEDES` RBAC evaluates destination-node `risk_tags` policies, and `db/migrations.rs` aborts fail-closed with `UNSUPPORTED_FUTURE_SCHEMA` whenever SQLite `PRAGMA user_version > CORTEX_SCHEMA_USER_VERSION`.
- **Namespace-Scoped `RcuIndex` 2-Hop Traversal, `CXSNAP35` & RPC Lookup (`[H4]`):** `EdgeRecord` and `IndexedEdge` propagate SQLite `edges.namespace` into `CXSNAP35` snapshots (rejecting legacy `CXSNAP34` frames to trigger a deterministic SQLite rebuild with zero SQLite migration), `expand_2hop_neighbors` filters both `adj_out` and `adj_in` by `edge.namespace == namespace` before degree budgeting, and `serve/rpc_handlers.rs` resolves live node `wal_seq` strictly via `find_live_node_in_namespace`.
- **Schema-Gated First-Party `cortex_request_access` & `cortex_teach_rule` `PreToolUse` Allowlist:** `harnesses/patch_shell_scan/payload_and_patch.rs` exempts verified first-party `cortex-os` MCP calls to `cortex_request_access` and `cortex_teach_rule` from generic JSON path-tamper deadlocks only when strict `is_first_party_cortex_server`, alias-agreement, and strict argument-schema validation gates pass; third-party/spoofed servers and non-conforming payloads still fail closed (`EXIT 78`).

---

## 2. Principal Separation, `/dev/tty` Presence & HITL Quorum

### 2.1 Mandatory Physical `/dev/tty` PIN (Zero Production Bypass) & Uniform Quorum-1 Closure (`ADR-0004`)
Every local mutating governance command (`cortex approve`, `cortex reject`, `cortex decide`, `cortex calibrate`, `cortex grant`, `cortex policy` weakening ops `protect remove`/`relax-default add`/`ci-block-tier2a off` plus human non-subagent guards on all `policy` subcommands, `cortex service start|stop|restart|install|uninstall`, `cortex upgrade [--restart-service]`, `cortex adr stamp|veto|supersede|adopt|revoke|add`) enforces physical operator presence:
- Opens `/dev/tty` directly as a real character device using `O_RDWR | O_NOFOLLOW`.
- Generates an unbiased 4-digit CSPRNG PIN from `/dev/urandom` (`O_NOFOLLOW | O_NONBLOCK`) and compares the operator's response in constant time.
- **Zero Production Environment Bypass:** Production binaries contain no environment-variable or temp-DB bypass path. If `/dev/tty` is absent, non-interactive, or `CORTEX_ORIGIN_TRACE_ID` is non-empty, the command fails closed with `EXIT 78` (`POLICY_TAMPER_DETECTED`).
- **Uniform Quorum-1 Unsigned-TTY Closure Across All 10 Surfaces (`ADR-0004`):** Whenever `_genesis/maintainers.toml` is present, unsigned `/dev/tty` (`local_human_tty` / `tty_pin`) **never** satisfies any quorum (even quorum 1) across `approve`, `decide`, `reject`, `adr stamp/adopt/revoke/sync`, `tui`, `serve` RPC `promote`/`reject`, `stateless_fallback`, `md_sync`, `adr site`, and `relay_sync`. Solo repos without `_genesis/maintainers.toml` allow unsigned `/dev/tty` only when `policy.lock.json` effective quorum floor `<= 1` and no `required_roles` exist.

### 2.2 Ed25519 SSHSIG, Domain-Scoped RBAC/Veto, Multi-Sig ADRs & Bound WebAuthn M-of-N Quorum
- **Maintainer Cryptographic Authentication & Domain-Separated Namespaces:** Supports Ed25519 SSHSIG (`--signer` + `--sign-key` / `--sig` / `--sig-file` via `ssh-keygen -Y sign|verify`) across distinct cryptographic domains so signatures cannot replay across operations: Git ADR approve (`cortex-adr-v1`), Git ADR veto (`cortex-adr-veto-v1`), SQLite HITL approve (`cortex-hitl-approve-v1`), SQLite HITL decide (`cortex-hitl-decide-v1`), SQLite HITL reject/veto (`cortex-hitl-reject-v1`), and `policy.lock.json` ratchet ratification (`cortex-policy-ratchet-v1`). For `Cortex Relay` sync events (`relay_sync.rs`), `"cortex-relay-v1"` (`RELAY_SIGNING_NAMESPACE`) is the **BLAKE3 domain-separation preimage** used to compute the canonical signing digest, while SSHSIG signs and verifies relay approvals/tombstones under **`cortex-adr-v1`** and relay vetoes under **`cortex-adr-veto-v1`** (matching [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)).
- **Domain-Scoped RBAC & Veto Policies (`_genesis/maintainers.toml`, `ADR-0004`):** Strict parser allowlist rejects unknown keys/tables (`<= 64 KiB`, `O_NOFOLLOW | O_NONBLOCK`, `<= 64` policies/scopes/globs). Optional `scopes` on `[[maintainers]]` (default `["**"]`) and `[[approval_policies]]` (`path_globs`, `risk_tags`, `min_quorum`, `required_roles`, `veto_roles`) evaluate via one shared `cortex-core` policy engine (`crates/cortex-core/src/maintainers/`) enforcing unscoped-matches-all, symmetric glob overlap, asymmetric maintainer containment, trusted wall-clock `now_iso` revocation, distinct-signer deduplication, and deny-overrides-allow veto precedence. CLI `--quorum <M>` can **only raise** the required threshold above `_genesis/maintainers.toml` and `policy.lock.json`.
- **Multi-Sig Git ADRs (`cortex_sigs`), Atomic `md_sync` Downgrade (`H8`) & Cross-Domain `SUPERSEDES`:** Supports additive YAML block sequence `cortex_sigs` (`MAX_ADR_SIGNATURES = 64` with pre-filtering of unknown/revoked/duplicate/ineligible signers before spawning `ssh-keygen`), conditional digest binding of non-empty `path_globs`, `risk_tags`, and `supersedes` (preserving bit-for-bit compatibility with `ADR-0001..ADR-0003`), atomic `HUMAN_VERIFIED -> PROVISIONAL/DEPRECATED` downgrade + immediate `RcuIndex` update in `md_sync` whenever a previously verified ADR is later vetoed, modified post-stamp, falls below quorum, or has its signer revoked (`H8`), and cross-domain RBAC conjunction + `/dev/tty` + real DB vetoer verification across both source and target ADRs on `SUPERSEDES` edges (`M4`).
- **Bound WebAuthn Level 2 (`cortex ui`), Typed `ApprovalAttestation` (`H13`) & End-to-End `AuditLedgerStore` (`M7`):** Browser-based HITL mutations bind challenges strictly to mutation target, loopback origin, and P-256 hardware User Verification (`UV`) credentials (`0600` `O_NOFOLLOW` store, async `flock` + pinned `openssl`). `db::nodes::insert_node` requires a typed `ApprovalAttestation` (`Provisional`, `TtyPin`, `SshSig`, `WebAuthn`, `ConstitutionGenesis`, `RelayQuorum`, or `#[cfg(test)] TestSynthetic`), eliminating all unsigned `'cortex_engine_verified'` auto-inserts. Approvals, signed HITL vetoes (`maintainer_veto_sshsig` / `webauthn_veto`), ADR transitions, and grant lifecycle events record inside `BEGIN IMMEDIATE` / `SAVEPOINT` transactions and append fail-closed to the `BLAKE3` hash-chained `audit_ledger` in `events.sqlite`.

### 2.3 SQLite Structural Enforcement (`schema_migrations` `v1..v5`, `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5`)
Building on `Migration v4` (`ADR-0005` §1, `PRAGMA user_version = 4`, `CORTEX_SCHEMA_VERSION = "3.4.0-FINAL"` — which created a verified `0600` `O_NOFOLLOW` Online Backup `$CORTEX_HOME/backups/cortex-pre-v4-<utc-ts>.sqlite`, asserted `PRAGMA integrity_check = ok`, and enforced composite `UNIQUE(namespace, uid)`, `PRAGMA auto_vacuum = INCREMENTAL`, and `(namespace, uid)`-scoped `node_revisions` / `pending_hitl_mutations`), **`Migration v5` (`ADR-0009`, `PRAGMA user_version = 5`, `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`)** upgrades `cortex.sqlite` with strictly additive DDL inside one `BEGIN IMMEDIATE` transaction after refusing active `daemon.sock` locks and writing a verified `0600` `O_NOFOLLOW` Online Backup (`$CORTEX_HOME/backups/cortex-pre-v5-<utc-ts>.sqlite`), auto-restoring on error (`restore_pre_v5_backup`). Migration v5 adds namespace-isolated `shadow_rule_candidates` (`256`/ns, `14`-day TTL, `AC-06.1` subagent quarantine), `pending_hitl_mutations.{supersedes_uid, related_candidates_json}` with fail-closed non-`strictly_local` egress redaction, and unified 4-path atomic `SUPERSEDES` promotion (`db/promote_tx.rs`) while keeping `CONSTITUTIONAL` nodes immune and leaving `node_access_counts` & `outbox_queue` dormant until `v4.0.0`:

| SQLite Trigger | Operation Guarded | Invariant Enforced |
| :--- | :--- | :--- |
| `trg_nodes_guard_verified_insert` | `BEFORE INSERT ON nodes` (`HUMAN_VERIFIED` \| `CONSTITUTIONAL`) | Aborts (`HITL_APPROVAL_REQUIRED`) unless `hitl_approvals` contains a verified `INSERT:<uid>` attestation (supplied via typed `ApprovalAttestation`) from `tty_pin_verified`, `webauthn_verified`, `maintainer_sshsig`, `constitution_seed`, or `relay_quorum_verified`. |
| `trg_nodes_guard_verified_hitl` *(v2..v5)* | `BEFORE UPDATE OF uid, namespace, node_type, rev_seq, wal_seq, title, body, reversibility, sensitivity, stage_status, epistemic_status, model_id, valid_from, valid_until, origin_trace_id, review_horizon_days ON nodes` | Aborts (`HITL_APPROVAL_REQUIRED`) on unauthorized `PROVISIONAL -> HUMAN_VERIFIED/CONSTITUTIONAL`, `ACTIVE/ARCHIVED <-> DEPRECATED/ARCHIVED`, demotion, any `sensitivity` change (including narrowing), or residual-column tampering on verified nodes unless a single-use `APPROVED` row exists in `pending_hitl_mutations` matching `(OLD.namespace, OLD.uid, OLD.rev_seq, requested_action)` (including Migration v5 `HUMAN_VERIFIED ACTIVE -> DEPRECATED` via same-namespace `PROMOTE_TEACH_RULE` `supersedes_uid`, keeping `CONSTITUTIONAL` strictly immune, or verified `md_sync` downgrade/veto attestation / internal archive `rev_seq`/`wal_seq` bumps). |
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
> - **Access Grant Tiers (`ADR-0002` — §7 below):** **Access Tier 1** (`TIER1_CORTEX_INVARIANT`, non-grantable), **Access Tier 0** (`TIER0_MANAGED_TEMPLATE`, `cortex upgrade` only), **Access Tier 2B** (`TIER2_SENSITIVE_BREAK_GLASS`, ephemeral single-file break-glass), and **Access Tier 2A** (`TIER2_GRANTABLE`, scoped operational grants).
> - **Hook Path Protection Classes (§4.2 below):** **Class A (Read & Write Blocked — Secrets/Credentials)** vs. **Class B (Write Blocked — Governance/Harness Paths)** evaluated alongside the `ADR-0002` 4-Tier classifier.

### 4.1 Hardened `PreToolUse` Shell Lexer & Payload Extraction
`crates/cortex-cli/src/harnesses/patch_shell_scan/` provides `< 15 ms` stateless inspection across all 6 harnesses (`StatelessZeroDb`):
- **Shell Lexing & Deobfuscation (`C1`, `H1`, `H2`, `ADR-0010`, `ADR-0011`):** Correctly parses ANSI-C / locale-translated quotes (`$'...'`, `$"..."`), process substitutions (`<(...)` / `>(...)`, `C1`), herestrings (`<<<`), quoted heredocs and workspace-root recursive dumps (`H2`), heredoc `CR` (`\r\n`) terminators, `>&<file>` redirects, GNU `sed -i` in-place mutations, shell function shadowing (`function cortex() { ... }`), `(...)` subshells and `{ ...; }` command groups, `cd`/`pushd`/`popd`/`env -C`/subshell/`args.cwd` rebasing (tainting dynamic `cd` fail-closed on write/glob), `PathContext`-aware wildcard globs (`rm -rf .github/*`, `rm -f scripts/*`, `..`-folded globs), Stage-1 bare custom targets (`Dockerfile`, `billing/**`), wrapper/inline-script command positions (`env`, `sudo`, `command`, `sh -c`, `xargs`, `git_local.rs` wrappers, `H1`), and XDG/`$HOME` environment references.
- **Unified Patch Inspection (`-p1`):** Extracts and validates file targets from unified diffs (`--- a/...`, `+++ b/...`) including `-p1` path stripping and recursive JSON tool-payload extraction across nested MCP tool arguments.
- **Governance Bypass Blocking (`GAP-02` / `GAP-07` / `ADR-0011`):** Denies agent shell invocations of mutating `cortex` subcommands (`approve`, `reject`, `decide`, `calibrate`, `adr`, `grant`, `policy`, `init`, `bootstrap`, `upgrade`, `service`, `rules pack install`, `consolidate --stage`, `sync push|shred`) and GitHub label bypass commands carrying `cortex:policy-approved` or `cortex:suppression-approved`.

### 4.2 Path Protection Classes: Secret Read/Write Wall vs. Governance Write Protection
`crates/cortex-cli/src/harnesses/path_policy.rs` and `path_namei.rs` resolve parent symlinks (`POSIX namei`) and separate two operational path-blocking classes (orthogonal to **CI Gate Tier 1/2** and mapped onto **Access Tiers 0/1/2A/2B** in §7):
1. **Class A — Secret & Credential Paths (Read & Write Blocked):** `.env` and `.env.*` (excluding safe templates such as `.env.example` / `.env.sample` / `.env.template`), `.git/cortex/ws_cap.token`, `snapshot.key`, `dek_keyring.json`, `grants.key`, `webauthn_creds.json`, `.netrc`, `.npmrc`, `.git-credentials`, `.pypirc`, `.ssh`, `.aws`, `.gnupg`, `.kube`, `.docker`, `~/.config/{opencode,gh,gcloud}`, `~/Library/Keychains`, and `~<other_user>/` tilde escapes. *(CORTEX secret artifacts stay Access Tier 1 Non-Grantable; non-CORTEX user secrets route to Access Tier 2B Break-Glass.)*
2. **Class B — Governance & Harness Paths (Write Blocked, `ADR-0010` Exact SSOT + `ADR-0011` `RepoPathPolicy`):** `.git`, `.cortex`, `_cortex`, `_genesis`, `.agents`, `.claude`, `.cursor`, `.opencode`, `opencode.json`, `opencode.jsonc`, `.pi`, `.gemini`, `.cortex-pack`, `.container-use`, unrelaxed `.github/workflows/`, `23` `TIER1_FILENAMES`, `6` `TIER1_EXACT_WS_PATHS` (`profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`), `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `toolchains.lock.json`, `policy.lock.json`, repo-custom `protected_paths_tier1` / `protected_paths_tier2a` (wired strictly into write/exec predicates — never blocking reads), plus the write-only Protected-Ancestor Guard (`rm`/`mv` of `.github`, `profiles`, `scripts`, or strict proper ancestors of custom protected paths). Generic `profiles/`, `scripts/`, and `toolchains/` application files outside those exact CORTEX filenames are `NormalWorkspace` unless opted in via `policy.lock.json` v1.2. *(See §7 for exact Access Tier 1 vs. Tier 0 vs. Tier 2A boundaries under `ADR-0002`, `ADR-0010`, and `ADR-0011`.)*

### 4.3 Owning-Harness Runtime Isolation (`H5`) & 6-Harness Pre-Execution Coverage
- **Owning-Harness-Only Internal Runtime Boundary (`crates/cortex-cli/src/harnesses/harness_runtime_paths.rs`, `ADR-0005` §4):** Every `$HOME` harness runtime exemption threads `harness: HarnessId` explicitly and enforces `O_NOFOLLOW | O_NONBLOCK`, component-by-component `lstat` symlink rejection, EUID ownership, canonical containment, and **non-shell file tools only** (zero `run_command`/`Bash` exemptions). Validated by a 6x6 cross-harness isolation test matrix; any cross-harness access is unconditionally denied (`TIER1_CORTEX_INVARIANT`, `EXIT 78`).
- **6-Harness Read/Write/MCP Matchers & Template Hard-Stop:** All 6 harnesses wire pre-execution matchers covering shell, file write/edit, MCP, and secret-read tools (while keeping safe read-only skill/validator commands and benign multi-line `python3 -c` snippets free of false positives), and always-loaded rules (`<= 2400 B`) enforce a hard stop after drafting a `PROVISIONAL` ADR in `docs/adr/` until explicit human approval. For the complete 6-harness allowlist table and exact per-harness matcher definitions, see [Integrations & Isolation](./integrations-and-isolation.md).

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
| **`cortex ci-check` (`CI Gate Tier 1` & `Tier 2`)** | Loads recursive `.cortex/rules/**` strictly from `--policy-dir` (`O_NOFOLLOW`) or trusted `<base>` Git blobs (`git cat-file --batch`); verifies `policy.lock.json` v1.1/v1.2 digests, 5-key raw-JSON anti-smuggling, base-to-head monotonic ratchet (`policy.lock.json.sigs` + `parent_controls_floor`), and all `13` `PolicyControls` (see [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md)); enforces 4-tier protected paths, comment-aware suppression scanning with `-U0` head-blob lookup, bounded `4 MiB` source blobs / `256 MiB` SCIP graphs, and `O_NOFOLLOW` SARIF writes. | `1` / `64` / `78` / `79` |
| **`cortex doctor` (`DOC-01..DOC-13`)** | Read-only `StatelessZeroDb` (`heavy_inits == 0`) preflight auditing OS sandboxes, `0600` UDS/key perms, `toolchains.lock.json` / model `SHA-256` digests, MCP `BLAKE3` rug-pull pins & tool-poisoning (`DOC-09`), managed template drift (`DOC-10`), `PATH` shadowing (`DOC-11`), grant MACs/receipts (`DOC-12`), and `policy.lock.json` v1.1/v1.2 integrity (`DOC-13`). See the full check matrix in [Integrations & Isolation](./integrations-and-isolation.md). | `64` / `74` / `78` |
| **Neural Weights & Runtime Capability Guard (`ADR-0006` / `ADR-0007`)** | Pure-Rust FIPS 180-4 `O_NOFOLLOW \| O_NONBLOCK` `SHA-256` verification of `$CORTEX_HOME/models/<id>/` against the compile-time embedded `toolchains.lock.json` trust root (`schema_version: "3.8.0"`, zero `mmap` on macOS, zero silent placeholder fallback, `/dev/tty` PIN on custom `--lockfile`), paired with an `AtomicU8` 3-tier runtime guard (`StatelessZeroDb` / `SqliteOnlyZeroModel` / `LazyStatefulAllowed`) and backend-qualified `MODEL_ID_*` vector-space isolation. | `74` / `78` |
| **`cortex rules pack verify\|install`** | Requires a verified active maintainer signature from `_genesis/maintainers.toml` **by default** (`--allow-unsigned` must be explicitly specified to opt out), enforces `<= 512 KiB`, runs `ast-grep-core` `must_catch`/`must_pass` fixtures, blocks `CORTEX_ORIGIN_TRACE_ID` on install, and quarantines installed ADRs as `PROVISIONAL`. | `78` / `1` |
| **`cortex adr audit`** | Verifies `_cortex/adr.lock` `BLAKE3` digests via `O_NOFOLLOW` and runs full `adr lint` checks (Bidi/zero-width, prompt-injection, `<= 64 KiB`, UID validation) fail-closed. | `78` |
| **`cortex audit verify\|export`** | Validates contiguous `seq = 1..N`, `sqlite_sequence` high-water marks, `prev_hash` links, and `BLAKE3` `entry_hash` digests in `events.sqlite` before exporting `0600` `O_NOFOLLOW` SIEM JSONL. | `78` |

---

## 7. 4-Tier Scoped Access Grants (`ADR-0002`, `TM-01..TM-34`) & Exact Path-Policy Hardening (`ADR-0010` & `ADR-0011`)

- **4-Tier Deny-Overrides-Allow Access Model (`crates/cortex-core/src/grants/tiers.rs`):** One repo-agnostic SSOT (zero generic `profiles/**`/`scripts/**`/`toolchains/**` collisions, zero `is_cortex_os_repo` backdoors) strictly separates four access tiers:
  1. **Access Tier 0 (`TIER0_MANAGED_TEMPLATE`):** Never grantable; modified exclusively by human `cortex upgrade` (`.cortex/managed.lock.json` + protected `*.cortex-merge` conflict sidecars).
  2. **Access Tier 1 (`TIER1_CORTEX_INVARIANT`):** Unconditionally non-grantable: `_genesis/**`, `.cortex/**`, `_cortex/**`, harness plugins/configs, `$CORTEX_HOME/**`, `toolchains.lock.json`, `policy.lock.json`, `.container-use/**`, **`23` `TIER1_FILENAMES`**, the **`6` exact `TIER1_EXACT_WS_PATHS`** (`profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`), `.git/hooks/*`, `.git/config`, CORTEX secret keys, repo-custom `protected_paths_tier1`, and the **write-only Protected-Ancestor Guard** blocking destructive `rm`/`mv` of `.github`, `profiles`, `scripts`, or strict proper ancestors of custom protected paths.
  3. **Access Tier 2A (`TIER2_GRANTABLE`):** Unrelaxed root-anchored repo-specific `.github/workflows/**` (excl. `cortex-ci.yml`), repo-custom `protected_paths_tier2a`, non-secret external host paths, plus bounded `GitLocalWrite` covering exact actions `add`, `commit`, `branch`, and `stash`. Generic `profiles/`, `scripts/`, and `toolchains/` application files are `NormalWorkspace` unless opted in via `policy.lock.json` v1.2.
  4. **Access Tier 2B (`TIER2_SENSITIVE_BREAK_GLASS`):** Non-CORTEX user secrets/persistence default-denied; requires 5 break-glass guardrails: single-file only, non-recursive, short ephemeral TTL `<= 30m` / `--once`, never `--permanent`/`--session`, mandatory `--ack-secret-risk`.
- **Cryptographic Grant Storage, Standing Grants & Multi-Hit Scanner (`TM-01..TM-34`):** Grants persist across `events.sqlite` (`audit_ledger`) and `$CORTEX_HOME/grants/` (`0700` dir / `0600` files) authenticated by `BLAKE3_keyed` MAC (`grants.key`), serialized with `epoch.lock`, enforcing atomic `O_CREAT|O_EXCL` + `flock` consumption for `--once` grants and emitting `HEAD`-bound `Stop` receipts. `--permanent` standing grants require 2-step `/dev/tty` confirmation, Ed25519 SSHSIG verification when maintainers are configured, and `<= 90d` review horizons (`cortex grant review`). The `PreToolUse` shell scanner evaluates bounded multi-hit `Vec<ShellTargetHit>` (`<= 64` targets, fail-closed overflow `guard.shell.max-targets-exceeded`), blocks link creation, `eval`, inline scripts, obfuscated globs, and nested depth escapes, guards `.git` and `grants.key` via `UNSAFE_READ_TOKENS` in OpenCode/Pi plugins, and regression-tests all 34 red-team threats (`TM-01..TM-34`).
- **Custom Path-Policy Security Invariants (`ADR-0010` & `ADR-0011`):**
  - **Read-vs-Write Separation:** `< 0.2 ms` `load_verified_repo_path_policy_fast` (`O_NOFOLLOW` + canonical `lock_blake3`, zero tree walk) wires `RepoPathPolicy` strictly into write/exec predicates (`PreToolUse`, `Grants/MCP`, `Stop`) and **never** into secret read-denial (`is_secret_or_external_path_ctx`), keeping custom `billing/**` / `migrations/**` readable while blocking writes.
  - **Stage-1 Single-Segment Hardening & `Stop` `HEAD ∪ worktree` Union:** Shell/payload/glob scanners catch bare single-segment custom targets (`echo x >> Dockerfile`, `rm -rf billing`, `mv infra infra_bak`, `rm -f Docker*`); unified 6-harness `Stop` enforces `--no-renames` tamper diffing and evaluates `RepoPathPolicy::strictest_union` across `HEAD:policy.lock.json` and worktree `policy.lock.json` (logical-AND relaxations) so agents cannot weaken path rules mid-turn.
  - **Agent-Shell `cortex policy` Block & `orchestrate` Quarantine:** `"policy"` is excluded from `READ_ONLY_CORTEX_SUBCOMMANDS` and blocked in all agent shells (`EXIT 78`). Inside `cortex orchestrate`, custom Tier-1 & Tier-2A paths are injected into SRT `denyWrite` and `orchestrate/barrier.rs` aborts `EXIT 78` if a subagent modifies any custom Tier-2A path even when `ci_block_custom_tier2a == false`.
  - **Bounded `git switch -c` Allowlist:** Under `GitLocalWrite` (`branch`), only literal flag-free `git switch -c <branch>`, `git switch --create <branch>`, and `git switch --create=<branch>` (validated branch names with zero shell expansions, extra flags, or start-points) are grantable; `git switch <existing>`, `git checkout -b`, and inline scripts remain Tier-1 `NON_GRANTABLE_INVARIANT`.

---

## 8. Governing ADRs & Related SSOT Guides

- **Governing Architecture Decision Records:** Complete index of all sealed `ADR-0001..ADR-0011` records lives in [Sealed Architecture Decision Records](./README.md#sealed-architecture-decision-records).
- **Org Governance, `policy.lock.json` v1.2 (`13` Controls & Ratchet) & `ADR-0004` RBAC:** See [Team & Multi-Discipline Governance](./team-and-multi-discipline-governance.md) (including `parent_controls_floor`, glob-subsumption ratchet, 5-key anti-smuggling, and mandatory `CORTEX_CI_IMAGE` rollout order).
- **CLI Subcommands, Flags & Environment Variables (`cortex policy`, `cortex grant`, `--restart-service`, `CORTEX_EMBEDDER`):** See [Features & CLI Reference](./features-and-cli-guide.md).
- **6-Harness Layouts, Runtime Allowlists, OS Sandboxes & `DOC-01..DOC-13` Matrix:** See [Integrations & Isolation](./integrations-and-isolation.md).
- **Epistemic Trust Tiers, `U-Gate v2` Default-Deny Policy & `shadow_rule_candidates` Quarantine:** See [Epistemic Acceptance Gates](./epistemic-acceptance-gates.md).
