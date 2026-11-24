---
uid: ADR-0002
title: Scoped human-approved access grants (cortex grant) with 4-tier deny-overrides-allow model
epistemic_status: HUMAN_VERIFIED
sensitivity: public
reversibility: one_way_door
cortex_stamp: 44ea28a9971aeac30141d2b1075bc970b1bee29a4a9d7e104aae366585e611b7
stamped_blake3: 44ea28a9971aeac30141d2b1075bc970b1bee29a4a9d7e104aae366585e611b7
stamped_at: 2026-11-24T16:21:54.497351000Z
---

# ADR-0002: Scoped Human-Approved Access Grants (`cortex grant`)

- **Status:** Provisional — pending human `/dev/tty` decision (`cortex decide`) and `cortex adr stamp --staged`.
- **Target release:** v3.7.0 (zero runtime code changes in v3.6.0; `ADR-0001` ships cleanly first).
- **Steelman:** `cortex_steelman_challenge` run 2026-11-24 19:13 (+03:00), anchored to `DEC-40EE15A55178` / `ADR-0001`. Every blind spot is answered in [Steelman coverage](#steelman-coverage).

## Context

`CORTEX-OS` enforces a stateless, zero-model `PreToolUse` and `Stop` tamper boundary (`< 15 ms`, `heavy_inits == 0`, `#![forbid(unsafe_code)]`) across six coding harnesses (Antigravity, Claude Code, Cursor, OpenCode, Pi, Gemini Legacy). Today, path protection is binary: legitimate operational work — editing repo-specific CI workflows (`.github/workflows/rust-ci.yml`, `release.yml`), updating non-managed project scripts (`scripts/*`), accessing non-secret external host directories, running bounded local `git` commands, or conducting human-supervised ephemeral debugging on `.env.local` or `~/.kube/config` — hits a hard wall with no audited, scoped exception path.

Without a narrow, human-authorized capability lease, operators face consent fatigue and resort to unsafe workarounds: ad-hoc scripts, manual copy-paste, or weakening static allowlists. `ADR-0001` established `.cortex/managed.lock.json` for Cortex-managed templates (`cortex upgrade`). `ADR-0002` introduces a strictly disjoint, local-only **4-Tier Deny-Overrides-Allow** access grant architecture that preserves `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`, remote CI parity (`cortex ci-check`), OS sandbox isolation, and subagent quarantine.

## Decision

### 1. 4-Tier Deny-Overrides-Allow Model

Every path and action is evaluated in strict fail-closed precedence order:

```text
Tier 1 (TIER1_CORTEX_INVARIANT)        --> UNCONDITIONAL DENY (EXIT 78; never grantable)
  > Tier 0 (TIER0_MANAGED_TEMPLATE)    --> UNCONDITIONAL DENY (EXIT 78; cortex upgrade only)
  > Tier 2B (TIER2_SENSITIVE_BREAK_GLASS) --> 100% DENIED BY DEFAULT (EXIT 78; ephemeral single-file break-glass only)
  > Tier 2A (TIER2_GRANTABLE)          --> DENIED BY DEFAULT (scoped human /dev/tty grant)
  > Normal Workspace                   --> ALLOW (0 grant-store I/O; existing rules apply)
```

Neither lexical nor canonicalized paths may ever bypass a higher tier.

| Tier | Classification | Exact Scope & Mutability | Default Policy & Grant Rules |
| :--- | :--- | :--- | :--- |
| **Tier 0** | `TIER0_MANAGED_TEMPLATE` | All paths listed in `.cortex/managed.lock.json` (`ADR-0001`), updated exclusively via human `cortex upgrade`. | **NEVER grantable** (`MANAGED_BY_CORTEX_UPGRADE`, `EXIT 78`). Carved out even inside recursive Tier-2A directory grants. |
| **Tier 1** | `TIER1_CORTEX_INVARIANT` | Strictly CORTEX-OS self-preservation & trust roots: `.cortex/**`, `_cortex/**`, `_genesis/**`, `~/.cortex/**`, `$CORTEX_HOME/**`, `.git/cortex`, `ws_cap.token`, `snapshot.key`, `dek_keyring.json`, `grants.key`, `policy.lock.json`, `toolchains.lock.json`, all 5 harness hook/plugin/MCP configs (`.agents/**`, `.agent/**`, `_agents/**`, `_agent/**`, `.antigravity-plugin/**`, `.gemini-plugin/**`, `.claude-plugin/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `opencode.json*`, `.pi/**`, `.gemini/**`, `gemini-extension.json`, `.mcp.json`), `profiles/*`, `.container-use/*`, `scripts/cortex-scip-linux-sandbox.sh`, `.github/workflows/cortex-ci.yml`, `com.cortex.serve.plist`, `cortex-serve.{socket,service}`, `.git/hooks/*`, `.git/config` (blocks `core.hooksPath`/`core.fsmonitor` hook bypass), and privileged `cortex` CLIs (`approve\|decide\|adr\|grant\|upgrade\|service\|init\|bootstrap`). | **Unconditionally non-grantable** (`NON_GRANTABLE_INVARIANT`, `EXIT 78`). Evaluated before consulting any grant store; `cortex grant` refuses to mint grants targeting Tier 1. |
| **Tier 2A** | `TIER2_GRANTABLE` | Standard project & non-secret host targets: repo-specific `.github/workflows/*` (excl. `cortex-ci.yml`), non-managed `scripts/*`, non-secret external host paths (never `/`, bare `~`, workspace root `.`, or glob wildcards; min 2 segments beneath `$HOME` or `/`), and bounded safe local git (`add\|commit\|branch\|stash`; unconditionally blocks `-c`, `--config-env`, `--exec-path`, `--git-dir`, `--work-tree`, `--no-verify`, `-n`, `--force`, `-f`, `reset --hard`, `clean`, `push`, `remote`, `config`, `submodule`, `GIT_CONFIG_*`). | **Denied by default** (`ACCESS_GRANT_REQUIRED`). Grantable via human `/dev/tty` across 3 capabilities (`FsRead`, `FsWrite`, `GitLocalWrite`) and 4 lifecycles (`--once`, `--ttl`, `--session`, `--permanent`). |
| **Tier 2B** | `TIER2_SENSITIVE_BREAK_GLASS` | Non-CORTEX user secrets & host persistence: `.env*` (excl. `.env.example`/`.sample`/`.template`/`.dist`), `~/.ssh/*`, `~/.aws/*`, `~/.gnupg/*`, `~/.kube/*`, `~/.docker/*`, `~/Library/Keychains/*`, `~/.config/{gh,gcloud}`, `~/.netrc`, `~/.npmrc`, `~/.pypirc`, `~/.git-credentials`, `~/.zshrc`, `~/.bashrc`, `~/.profile`, and non-cortex `LaunchAgents`. | **100% DENIED BY DEFAULT (`EXIT 78`)** with explicit warning + guided break-glass flow subject to the 5 non-negotiable guardrails below. |

#### Non-Negotiable Tier 2B Break-Glass Guardrails
1. **Single exact file path ONLY:** Zero directory or recursive wildcards are permitted; target must resolve to a single canonical file.
2. **Ephemeral ONLY:** Strictly `--once` (`<= 10m` idle) or `--ttl` (`<= 30m` hard cap). `--permanent` and `--session` are **FORBIDDEN** (`EXIT 78`).
3. **High-friction physical `/dev/tty` confirmation:** Requires 4-digit CSPRNG PIN **+** explicit `--ack-secret-risk` flag **+** verbatim typing of the canonical target path **+** an explicit **`cloud_llm` exfiltration warning banner** whenever `egress_mode` is `cloud_llm`.
4. **Zero subagent or sandbox inheritance:** Subagents (`CORTEX_ORIGIN_TRACE_ID`, `Unverified` OS ancestry, `cortex orchestrate`, `cortex scip`) and OS sandboxes (`srt`, `container-use`, macOS Seatbelt, Linux `bwrap`) **NEVER** inherit Tier-2A or Tier-2B grants.
5. **Dedicated audit trail:** Every issuance, use, expiry, and revocation is recorded as `BREAK_GLASS_GRANT_*` in the `BLAKE3`-chained `audit_ledger`.

### 2. Minimal `AX-003` Capability & Lifecycle Model

To avoid premature policy-DSL abstraction (`AX-003`), `crates/cortex-core/src/grants.rs` defines exactly **3 capabilities** and **4 lifecycles** (versioned `grant_schema: 1`, `#![forbid(unsafe_code)]`, zero new crate dependencies):

- **Capabilities (`GrantCapability`):**
  1. `FsRead`: Strictly read-only tools (`is_read_only_tool_name` with no shell/patch/content writes) and shell commands where `ScanIntent == ScanIntent::ReadOnly`. Never authorizes execution (`sh`, `python3`, `source`, pipes to interpreters) or writes.
  2. `FsWrite`: Write/modify access to a canonicalized Tier-2 path (implies `FsRead` on that target).
  3. `GitLocalWrite`: Bounded local git (`add`, `commit`, `branch`, `stash`) without raw `.git/**` access; `--permanent` is disallowed.
- **Lifecycles (`GrantDuration`):**

| Variant | CLI Flag | Bounds & Expiry | Concurrency & Consumption | `/dev/tty` Approval Gate |
| :--- | :--- | :--- | :--- | :--- |
| **`Once`** | `--once` | Hard max idle `10m` (`600s`). | Atomic `O_CREAT\|O_EXCL` (`create_new(true)`) + `flock(LOCK_EX)` before returning `allow`; **no post-fail refund**. | 4-digit CSPRNG PIN (+ `--ack-secret-risk` & verbatim path for Tier 2B). |
| **`Ttl`** | `--ttl <dur>` | Min `1m`, default `15m`, hard cap `8h` (Tier 2B cap `30m`). | Reusable until `expires_at`; fails closed on clock rollback (`now + 5s < issued_at`). | 4-digit CSPRNG PIN (+ `--ack-secret-risk` & verbatim path for Tier 2B). |
| **`Session`** | `--session` | Top-level harness `session_id` + `12h` hard cap. **Tier 2A only.** | Fails closed if `session_id` is absent, sentinel default, or rotated; never reads `tool_input.session_id`. | 4-digit CSPRNG PIN. |
| **`Standing`** | `--permanent` | Mandatory `review_horizon_days` (default `30d`, max `90d`) enforced as hard soft-expiry. **Tier 2A only; no `GitLocalWrite`.** | Strictly local-only in `$CORTEX_HOME` (never Git or Relay); surfaced by `cortex doctor` (`DOC-12`). | 2-step `/dev/tty`: 4-digit PIN **+** verbatim canonical target typing **+** Ed25519 SSHSIG if `_genesis/maintainers.toml` is active. |

### 3. Hybrid Storage, Cryptographic Integrity & `< 2 ms` Hot Path

- **`cortex.sqlite` (`3.3.0-FINAL`) remains untouched.**
- **Durable Source of Truth (`$CORTEX_HOME/events.sqlite`):** Additive `access_grants` table + `BLAKE3`-chained `audit_ledger` rows written in `BEGIN IMMEDIATE` transactions using strictly parameterized `rusqlite::params!`.
- **`StatelessZeroModel` Flat-File Projection (`$CORTEX_HOME/grants/`):**
  - Directory `$CORTEX_HOME/grants/` (`0700`, non-symlink, EUID-owned, **zero `/tmp/.cortex` fallback**), dedicated `0600` 256-bit CSPRNG key (`grants.key`, separate from `snapshot.key`), per-workspace snapshot `<ws_blake3>.grants.json` (`0600`, `<= 64 KiB`, atomic temp+`fsync`+`rename`), monotonic `epoch.lock` (whole-store rollback defense), and `consumed/<grant_id>.used` atomic `--once` receipts.
  - Authenticated with `BLAKE3_keyed(grants.key, "cortex-grants-v1\0" || canonical_payload)` binding `ws:<blake3>`, `store_generation`, capabilities, targets, and expiry. Any permission, symlink, `epoch.lock` mismatch, or MAC error fails closed (`deny`).
  - Hooks perform **zero SQLite opens** and **zero disk I/O** on normal workspace paths (lazy load only on Tier-2 hits; `< 2 ms` hot path). Consumed/used events drain asynchronously via lock-free `O_APPEND` `$CORTEX_HOME/queue/events.jsonl`.

### 4. Enforcement Pipeline, Hook Parity & `<active_grants>` Context Injection

- **Two-Phase Multi-Target `PreToolUse` (`guard_core.rs`, `protected_targets.rs`):** Upgrade `ShellScanOutcome` from single-hit `Option<ShellTargetHit>` to bounded `Vec<ShellTargetHit>` (fail closed on overflow) so a granted first target can never mask a Tier-1/ungranted second target:
  - **Phase 1 (Deny-Overrides-Allow):** Collect all file, directory, nested `cwd`, patch hunk, and shell hits; check inline suppression comments, governance CLI/label bypasses, unquoted globs, `eval`/inline-script taint, hardlinks (`ln`/`os.link`) and symlinks (`ln -s`/`os.symlink`) on granted paths, and all Tier-1/Tier-0 predicates against both raw and `namei`-canonicalized paths (APFS ASCII case-insensitivity + Unicode NFC). Any hit denies immediately with zero grants consumed.
  - **Phase 2 (Tier-2 Verification):** If Tier-2 candidates remain, verify non-subagent (`CORTEX_ORIGIN_TRACE_ID` + OS peer ancestry), verify signed store + `epoch.lock`, enforce **all-targets-must-pass conjunction**, atomically claim `--once` grants under `flock(LOCK_EX)`, write `HEAD`-bound MAC'd write receipt for `Stop`, and emit `allow`.
- **`Stop` Hook vs. `cortex ci-check`:** `stop_gate.rs` honors active Tier-2 grants and `HEAD`-bound MAC'd consumed `--once` receipts for Tier-2 workspace edits only (always blocking Tier-1, Tier-0, unreceipted Tier-2, inline suppression comments, and AST violations). Remote `cortex ci-check` and managed git hooks remain **100% grant-blind** (PRs touching Tier-2 CI/scripts still require `CODEOWNERS` + `cortex:policy-approved`).
- **`<active_grants>` Context Injection (`xml_envelope.rs`, `session_dedup.rs`):**
  - Rendered inside the 128-bit CSPRNG `<cortex_context_<nonce>>` envelope, XML-escaped, omitting free-form `reason`, stripped completely for subagents, and **omitted (`0` B) when empty**.
  - Strictly capped at **`<= 10%` of body byte budget clamped to `[160, 480]` bytes** (`<= 6` items), preserving `<active_decisions>` (`>= 65%`) and `<revoked_decisions>` (`<= 20%`).
  - Extend `RecallContextResponse` (`active_grants_count`), `hooks_common.rs`, `stateless_fallback/mod.rs`, and `SessionDedupCache` so newly issued, consumed, expired, or revoked grants emit a one-shot delta on Turn N+1 and re-emit on `compaction_epoch` reset.
  ```xml
  <active_grants>
    <grant id="GRT-9B12E04A" tier="2a" cap="fs_write" scope=".github/workflows/rust-ci.yml" mode="once" status="active" />
  </active_grants>
  ```
- **Required Codebase Preconditions (Fixed Before Enabling Grants):**
  1. Map `HookCursorEvent::PreToolUse` to `StatelessZeroModel` in `crates/cortex-cli/src/cli.rs:212-223`.
  2. Forward top-level harness `session_id` into `PreToolUse` and `Stop` in `cursor.rs`, `opencode.rs`, and `pi.rs` (TS template updates roll out cleanly via `ADR-0001`'s `cortex upgrade` / `DOC-10`), and sync `opencode.rs`/`pi.rs` `UNSAFE_READ_TOKENS` with `.git` and `grants.key`.

### 5. CLI, MCP & Doctor Surface

- **Human CLI (`cortex grant`, never in `READ_ONLY_CORTEX_SUBCOMMANDS`):**
  ```sh
  cortex grant approve <REQUEST_ID> [--once | --ttl <15m|...> | --session | --permanent [--review-days <30..90>]]
  cortex grant add --path <PATH> --mode <read|write> [--recursive] [--once | --ttl <dur> | --session | --permanent]
  cortex grant add --path <TIER2B_FILE> --mode <read|write> --ack-secret-risk [--once | --ttl <=30m]
  cortex grant add --git-local <add,commit,branch,stash> [--once | --ttl <dur> | --session]
  cortex grant list [--pending] [--expired] [--json]
  cortex grant revoke <GRANT_ID | --all>
  cortex grant prune
  ```
- **MCP Tool (`cortex_request_access`):** Stages `PROVISIONAL` Tier-2 requests only (`<= 16` pending/workspace, `10m` TTL, ANSI/CR/Bidi stripped/rejected at ingestion and `/dev/tty`, subagents rejected, never suggests `--permanent`, immediately rejects Tier-1/Tier-0 with `JSONRPC_PERMISSION_DENIED`).
- **Diagnostics & `DOC-12`:** `PreToolUse` returns tier-accurate denials (`TIER1_CORTEX_INVARIANT`, `TIER0_MANAGED_TEMPLATE`, `TIER2_SENSITIVE_BREAK_GLASS`, `TIER2_GRANTABLE`). `cortex doctor` adds **`DOC-12`** (verifies `grants/` permissions, `O_NOFOLLOW`, MAC, `epoch.lock` with `EXIT 78` on tamper; warns `EXIT 0` on active/overdue `--permanent` grants) and `cortex status` surfaces active grants.

### 6. Red-Team Threat Coverage (`TM-01..TM-34`)

All 34 threats catalogued in `target/v36/research-r2-threats.md` map to mandatory regression tests prior to release:

| Threat Cluster | IDs | Mandatory Enforcement Invariants |
| :--- | :--- | :--- |
| **Tier-1/Tier-0 Floor & Escalation** | `TM-01..TM-06` | Unconditional Tier-1/Tier-0 floor before store lookup; `.git/config`/`.git/hooks/*` non-grantable; Tier-2B secrets/persistence default-denied with break-glass guardrails; `grant` excluded from agent shell allowlist; root/home/dot/wildcard targets rejected; Tier-0 carving inside `scripts/` and `.github/workflows/`. |
| **Path, Symlink, Hardlink & APFS/Unicode** | `TM-07..TM-12` | `namei` ancestor-anchored pre-creation checks + `lstat` re-walk; `ln`/hardlink/symlink block on granted paths; nested secret/symlink denial; component-wise prefix boundaries; APFS ASCII-CI + Unicode NFC + control/homoglyph rejection; nested `args.cwd`/`file://`/backslash/percent-encoding normalization. |
| **Multi-Target Shell, Exec & Git** | `TM-13..TM-17` | Bounded `Vec<ShellTargetHit>` all-targets-must-pass conjunction; `FsRead` restricted strictly to `ScanIntent::ReadOnly`; `GitLocalWrite` flag/env/subcommand/pathspec policing; full AST/heredoc/`eval` scanning without first-hit masking; `opencode.rs`/`pi.rs` read-shim sync. |
| **Lifecycle, Concurrency & Hook Parity** | `TM-18..TM-25` | `flock(LOCK_EX)` + `O_CREAT\|O_EXCL` atomic `--once` (1 of 16 parallel calls wins, no post-fail refund, `10m` idle cap); `8h` TTL ceiling + clock-rollback fail-closed; top-level-only `session_id` + `12h` cap + fail-closed on rotation; zero repo-committed grant files; `--permanent` typed-target + SSHSIG + `<= 90d` hard soft-expiry + `DOC-12`; `Stop` MAC'd receipts + grant-blind `ci-check`. |
| **Social Engineering, Quarantine & Crypto** | `TM-26..TM-34` | ANSI/CR/Bidi sanitization at MCP ingestion and `/dev/tty`; `16`-request / `10m` queue cap; subagent (`CORTEX_ORIGIN_TRACE_ID` + `Unverified` ancestry) blocked from requesting or using grants; dedicated `0600` `grants.key` + `O_NOFOLLOW` + no `/tmp/.cortex` fallback; `epoch.lock` + `store_mac` anti-rollback; canonical `ws:<blake3>` workspace binding; `local_only` non-sync wall (never Relay/export); escaped, reason-free `<active_grants>` budget cap; zero production env-var bypasses. |

## Alternatives Considered

Simpler reversible alternatives anchored to `ADR-0001` were evaluated and rejected:
- **Ad-hoc Python/shell scripts or manual human copy-paste:** Bypasses `PreToolUse`/`Stop` auditability, encourages disabling hooks, and reintroduces the manual-sync drift class `ADR-0001` eliminated.
- **Relaxing static path allowlists or committing `.cortex/grants.json`:** Weakens the default-deny floor globally, enables PR-smuggled supply-chain backdoors (`TM-23`), and leaks workstation paths across contributors.
- **Generic policy DSL (OPA/Rego, Cedar) or regex `Bash(*)` allowlists:** Violates `AX-003`, risks exceeding the `< 15 ms` zero-model budget, and is trivially bypassed via shell argument smuggling.

## Steelman Coverage

All 9 blind spots raised by `cortex_steelman_challenge` (2026-11-24 19:13 +03:00, anchored to `DEC-40EE15A55178` / `ADR-0001`) are addressed directly:

| Blind Spot | Architectural Answer |
| :--- | :--- |
| **`[1: Irreversibility & Failure Blast Radius]`** (`AX-001` rollback without data corruption or schema lock-in) | `cortex.sqlite` (`3.3.0-FINAL`) is untouched. Grants live in additive `events.sqlite::access_grants` + local `$CORTEX_HOME/grants/<ws_blake3>.grants.json` (`grant_schema: 1`) with `epoch.lock` rollback defense. Emergency kill-switch `cortex grant revoke --all` (or deleting `$CORTEX_HOME/grants/`) instantly reverts to strict default-deny with zero schema or workspace damage. |
| **`[2: Security, Multi-Tenant Isolation & Compliance]`** | Strict `local_only` non-sync wall: grants never enter `cortex_nodes`, `Cortex Relay`, `md_sync`, or `audit export`. Every grant is bound to `ws:<blake3>` inside its `BLAKE3_keyed` MAC, subagents are quarantined (`CORTEX_ORIGIN_TRACE_ID` + OS ancestry), and Tier-2B break-glass displays an explicit `cloud_llm` exfiltration warning. |
| **`[3: Premature Abstraction & Operational Economics]`** (`AX-003` 3 concrete production use cases) | Proven by 3 concrete production use cases: (a) repo-specific CI workflows (`rust-ci.yml`, `release.yml`), (b) external non-secret host directories and project scripts without ad-hoc workarounds, and (c) human-supervised ephemeral debugging of `.env.local`/`~/.kube/config` without weakening default `EXIT 78`. Hot path stays `< 2 ms` (`0` I/O on normal files); `<active_grants>` is capped at `<= 10%` (`[160, 480]` B). |
| **`[security-stride]` `tenant_id` / workspace binding (BOLA)** | Workspace identity (`ws:<blake3>`) is derived strictly from canonical `<common_git_dir>/cortex/ws_cap.token` (or canonical non-git root digest), and session identity strictly from top-level harness-injected `session_id` — never from LLM-controlled `tool_input`, headers, or unsigned `constitution.yaml` `project_id`. |
| **`[security-stride]` Symlink ancestor resolution & `O_NOFOLLOW`** | Uses `namei` ancestor-anchored canonicalization (`path_namei.rs`) for both existing and pre-creation targets, `O_NOFOLLOW` on all store/key opens, component-wise `lstat` re-walk, hardlink (`ln`/`os.link`) and symlink blocking on granted paths, plus APFS ASCII case-insensitivity and Unicode NFC normalization. |
| **`[security-stride]` Zero dynamic SQL string concatenation** | All `events.sqlite` queries (`access_grants` and `audit_ledger`) use strictly parameterized `rusqlite::params!`. `PreToolUse` performs zero SQLite opens (`StatelessZeroModel`). |
| **`[finops-llm]` Worst-case token multiplier** | Zero LLM calls in grant evaluation or CLI approval. Active pack cap (`<= 2`) and `max_retries = 2` are unchanged. `<active_grants>` is strictly capped at `<= 10%` (`[160, 480]` B, `<= 6` items) and omitted completely (`0` tokens) when no grants are active. |
| **`[finops-llm]` Fail-closed `cloud_llm` egress** | `egress_mode` remains fail-closed `cloud_llm`; Tier-2B break-glass prints an explicit `cloud_llm` exfiltration warning before `/dev/tty` confirmation. Grants are strictly `local_only` and never enter Relay or remote CI (`cortex ci-check`). |
| **`[finops-llm]` Idempotency under failures** | Every request/grant carries a unique `request_id`/`grant_id` idempotency key; `--once` consumption uses kernel-atomic `O_CREAT\|O_EXCL` + `flock(LOCK_EX)` (zero double-use under parallel calls, zero post-fail refund); snapshot and `epoch.lock` updates use atomic temp+`fsync`+`rename`. |

## Phased Rollout & Consequences

- **v3.6.0:** Zero runtime code changes; `ADR-0001` and security audit closure ship cleanly.
- **v3.7.0 Phase 1:** Seal `ADR-0002`; fix `cli.rs:212-223` and `cursor.rs`/`opencode.rs`/`pi.rs` `session_id` forwarding; implement 4-tier classifier, hybrid store (`events.sqlite` + `grants.json` + `epoch.lock`), 2-phase `Vec<ShellTargetHit>` evaluator, `Stop` receipts, ephemeral `--once`/`--ttl`/`--session` (Tier 2A + Tier 2B break-glass), `cortex grant`, and `cortex_request_access`.
- **v3.7.0 Phase 2:** Add `--permanent` standing grants (2-step TTY + SSHSIG + `<= 90d` review horizon), `GitLocalWrite`, `DOC-12` doctor check, and `<active_grants>` XML injection with session deduplication.
- **One-way-door boundary:** The 4-tier ownership boundary, non-grantable Tier-1/Tier-0 floor, and `grant_schema: 1` contract are the durable commitments; storage projection details and CLI ergonomics remain reversible within schema versioning.

## Human Sealing

```sh
cortex decide --title "ADR-0002 Scoped human-approved access grants" --body "4-Tier Deny-Overrides-Allow model (Tier-0 managed templates, Tier-1 CORTEX invariants, Tier-2A scoped grants with FsRead/FsWrite/GitLocalWrite and once/ttl/session/permanent, Tier-2B sensitive break-glass default-denied with single-file ephemeral high-friction TTY guardrails), hybrid events.sqlite + BLAKE3_keyed projection, subagent quarantine, and DOC-12." --reversibility one_way_door --sensitivity shareable
git add docs/adr/ADR-0002-scoped-access-grants.md && cortex adr stamp --staged && git add docs/adr/ADR-0002-scoped-access-grants.md && git commit -m "docs(adr): seal ADR-0002 scoped human-approved access grants"
```
