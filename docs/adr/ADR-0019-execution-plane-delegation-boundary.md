---
uid: ADR-0019
title: Execution-plane delegation boundary retiring natural-language prose scanning on delegation tools
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-06
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/harnesses/guard_core.rs
  - crates/cortex-cli/src/harnesses/guard_core_tools.rs
  - crates/cortex-cli/src/harnesses/guard_delegation.rs
  - crates/cortex-cli/src/harnesses/patch_shell_scan/governance_bypass_rules.rs
  - crates/cortex-cli/src/eval_quality/guard_redteam.rs
  - "crates/cortex-cli/src/harnesses/tests/**"
risk_tags:
  - security
  - governance
  - one_way_door
cortex_stamp: e05a2c8c166edd4ef7f33344737fd7389e27ba6ea4b11527fd9607c469d4d247
stamped_blake3: e05a2c8c166edd4ef7f33344737fd7389e27ba6ea4b11527fd9607c469d4d247
stamped_at: 2026-12-06T10:39:59.837082000Z
cortex_bound_blake3: 0e0b2172b2d403d9201976e58458106bb2f7876a751e9df89d6995ea87713b3c
---

# ADR-0019: Execution-Plane Delegation Boundary Retiring Natural-Language Prose Scanning on Delegation Tools

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` stateless `PreToolUse` delegation-boundary narrow amendment (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes; `0` managed harness template changes): retires natural-language prose scanning for governance CLI tokens and inline suppression strings across delegation, messaging, and scheduling tool payloads (`swarm`, `invoke_subagent`, `send_message`, `schedule`, `define_subagent`) while preserving every structural anti-tamper invariant (`HarnessId::Antigravity` scoping, `policy.lock.json` tamper-lock parity, strict ASCII `define_subagent` reserved-name anti-shadowing, `invoke_subagent` alias-conflict rejection, and bounded argument validation) and anchoring enforcement strictly at real execution and mutation boundaries. Path tier architecture is governed separately in **`ADR-0020`**; workspace-default local Git writes are governed in **`ADR-0021`**; shell governance CLI subcommand classification is governed in **`ADR-0022`**. Sealed `ADR-0001`..`ADR-0018` stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `distributed-sre` active, anchored to `AX-001`, `AX-002`, `ADR-0014`, `ADR-0017`, `DEC-49AF277CBD37`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0014` §1 and `ADR-0017` §4 scanned all string leaves inside delegation, messaging, and scheduling tool arguments (`brief`, `Prompt`, `SystemPrompt`, `Description`, `Role`, `Message`, `title`, `Tasks`) for governance CLI subcommands and inline suppression comment syntax. `ADR-0017` §3 subsequently introduced a narrow read-only exemption exclusively for `invoke_subagent(TypeName="research", Workspace="inherit")` because benign auditing prompts were falsely denied.

Operational dogfooding demonstrated that prose scanning on delegation tools suffers from an unsolvable structural flaw — the **use-mention problem** — that cannot be repaired with tokenizers without violating `ADR-0008`:

1. **False Positives on Ordinary Technical Discourse:** Because delegation prompts are natural-language prose rather than shell ASTs, case-folded or literal token matching blocks legitimate engineering briefs that discuss governance behavior (for example, auditing default rule sets, diagnosing approval sensitivity UX, or investigating suppression scanner edge cases). Even exact lowercase matching still denies completely legitimate task briefs referencing CLI commands or suppression syntax under investigation.
2. **Trivial Paraphrase Evasion:** Any adversarial prompt seeking to instruct a worker to run a forbidden command can trivially paraphrase around literal token checks without naming the binary or subcommand verbatim, meaning prose scanning provides low real security while imposing high false-positive friction.
3. **Redundancy With Deterministic Execution Planes:** Every worker or subagent spawned in a governed workspace already executes under independent, deterministic, non-prose enforcement boundaries: its own `PreToolUse` hooks on actual shell and file-mutation tools, the `cortex` binary's physical `/dev/tty` PIN and OS peer-ancestry enforcement, and `Stop`-gate plus `cortex ci-check` diff verification.

Retiring natural-language prose scanning on delegation tools while keeping all deterministic structural guards intact eliminates prose false positives permanently without weakening execution-plane security.

## Decision

### 1. Retire Natural-Language Prose Scanning on Antigravity Delegation Tools (`guard_delegation.rs`)

- For verified `HarnessId::Antigravity` delegation, messaging, and scheduling tools (`invoke_subagent`, `define_subagent`, `send_message`, `schedule`, `swarm`):
  - **Remove** natural-language string-leaf scanning for governance CLI tokens (`detect_delegation_prompt_governance_bypass`) and inline suppression directives (`contains_inline_suppression_comment`) across prompt, brief, role, description, message, title, and task prose fields.
  - Because prose scanning is retired across all Antigravity delegation tools, the narrow `ADR-0017` §3 read-only `research` prose-scan bypass is no longer required as a special case for prose text; read-only `research` identification remains strictly used for §2's `policy.lock.json` tamper-lock diagnostic exception.
- **Zero-Weakening Non-Antigravity Handling (`ADR-0017` §1 Preserved):**
  - On non-Antigravity harnesses (`Claude`, `Cursor`, `OpenCode`, `Pi`, `GeminiLegacy`) and harness-less evaluation (`harness_opt == None`), **never** short-circuit `allow` on bare tool names (`invoke_subagent`, `define_subagent`, `send_message`, `schedule`, `swarm`). Preserve structural `define_subagent` anti-shadowing and `invoke_subagent` alias-conflict denials, then fall through (`None`) to the standard `PreToolUse` file, secret, suppression, shell, and `policy.lock.json` pipeline so third-party tools sharing those names can never bypass execution-plane checks.

### 2. Preserve All Deterministic Structural Anti-Tamper Invariants

Retiring prose scanning does **not** weaken any structural or execution-plane invariant:

1. **`policy.lock.json` Tamper-Lock Parity (`ADR-0011` §3, `ADR-0017` §1):** Whenever `loaded_policy.tamper_error` is present, unconditionally fail closed with `guard.policy.lock-tampered` on every mutating or exec-capable Antigravity delegation call (`define_subagent`, `send_message`, `schedule`, `swarm`, and any `invoke_subagent` call not satisfying the closed-world `TypeName="research", Workspace="inherit"` read-only predicate).
2. **Strict ASCII Reserved-Name Anti-Shadowing (`ADR-0017` §2):** `define_subagent` continues to require an explicit nested JSON object (`has_explicit_args && args.is_object()`), reject duplicate case-insensitive `name` keys (`guard.delegation.conflicting-args`), enforce printable ASCII `<= 64` bytes with zero control characters (`guard.delegation.invalid-args`), and deny reserved built-in identifiers (`research`, `self`, `browser`, `image-generator`, including `_`/`-` and case variants) via `guard.delegation.reserved-subagent-name`.
3. **Universal Alias-Conflict Rejection, Execution-Key Guard & Pure Structural JSON Bounds (`ADR-0017` §3.3 & §4):** Extend normalized top-level alias-conflict denial (`guard.delegation.conflicting-args`, ASCII-lowercase with `_` stripped, e.g., `"TypeName"` alongside `"type_name"`) across **all five** Antigravity delegation tools (`invoke_subagent`, `define_subagent`, `send_message`, `schedule`, `swarm`). Reject unexpected execution-bearing or sandbox-escalation keys (`command`, `commandline`, `script`, `scriptpath`, `bypasssandbox`) fail-closed rather than blindly returning `allow`. Replace string-leaf prose scanning with a pure structural JSON bounds walker enforcing explicit nested object arguments (`MAX_PROMPT_WALK_DEPTH = 6`, `MAX_DELEGATION_JSON_NODES = 256` -> `guard.delegation.invalid-args`) so deleting `scan_delegation_string_leaves` never drops depth or node-count bounds.
4. **Clean Removal of Non-Antigravity Prose Scanning & Preservation of Shared CLI Helpers:** On non-Antigravity harnesses (`Claude`, `Cursor`, `OpenCode`, `Pi`, `GeminiLegacy`) and harness-less evaluation (`harness_opt == None`), retire delegation prose scanning while keeping structural `define_subagent` anti-shadowing, alias-conflict denials, and unconditional fallthrough (`None`) into the full `PreToolUse` file, secret, suppression, shell, and `policy.lock.json` pipeline. Retiring `detect_delegation_prompt_governance_bypass` MUST preserve the shared shell/host-readonly governance classifier (`is_forbidden_or_conditional_cortex_subcmd`, `ADR-0022`).

### 3. Host Runtime Trust Invariant & Authoritative Execution-Plane Enforcement Contract

- **Explicit Host Runtime Trust Invariant:** Retiring delegation prose scanning relies on Google Antigravity attaching the workspace's `PreToolUse` and `Stop` hooks to **every** child execution context spawned by `invoke_subagent`, `define_subagent`, `swarm` (across `inherit`, `share`, and `branch` workspace modes), and `schedule` (including `IsDaemon = true` standing jobs). Any future unhooked delegation, detached-clone, or background-daemon parameter introduced by a host harness MUST be denied structurally inside `guard_delegation.rs` unless verified hook-enforced.

Security guarantees against unauthorized governance mutations, secret access, and inline suppressions are enforced strictly at deterministic execution and mutation boundaries:

| Boundary | Enforcement Mechanism | Guarantee |
| :--- | :--- | :--- |
| **Shell & Script Execution** | `PreToolUse` on `run_command`, `Bash`, `beforeShellExecution`, `run_workflow` (`Script`/`ScriptPath` `O_NOFOLLOW`), and `manage_task` (`send_input`) | Actual shell commands and workflow scripts are parsed and checked fail-closed for mutating governance CLIs (`ADR-0022`), GitHub approval labels, protected write targets, and secrets. |
| **File Writes & Edits** | `PreToolUse` on `write_file`, `edit_file`, patch tools, and `Stop` (`GIT_INDEX_FILE` + AST + suppression scan) | Protected Tier-1/Tier-2B writes and inline suppression directives are blocked unconditionally at write time and commit/stop time. |
| **Human Authority & Process Isolation** | `ensure_human_non_subagent_process`, physical `/dev/tty` 4-digit PIN, and `cortex orchestrate` `CORTEX_ORIGIN_TRACE_ID` quarantine | Mutating governance CLIs fail closed with `EXIT 78` regardless of whether a child worker, scheduled task, or detached process ran under IDE hooks. |
| **CI Gate** | `cortex ci-check --tier 1` | Independent server-side verification of Tier-1 immutability, AST rules, and zero inline suppressions on every PR. |

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0018` stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0014`** (§1) | Retires natural-language prose scanning for governance CLI commands and inline suppressions on Antigravity `invoke_subagent`, `define_subagent`, `send_message`, `schedule`, and `swarm` payloads; shifts enforcement strictly to execution and file-mutation tools. | Expanded Antigravity `PreToolUse` matcher, `run_workflow` `Script`/`ScriptPath` `O_NOFOLLOW` inspection, `manage_task` `send_input` scanning, `read_resource`, Tier-2B SSOT secret-sweep defense (§2), OpenCode/Pi single-file TS fast-path parity (§3), and shell/inline-script execution scanning (§4). |
| **`ADR-0017`** (§3–§4) | Retires §4 delegation string-leaf governance-CLI and inline-suppression prose scanning (rendering §3's prose-scan exemption unnecessary while preserving §3's closed-world read-only `research` predicate solely for `policy.lock.json` tamper-lock diagnostics). | §1 strict `HarnessId::Antigravity` scoping and `policy.lock.json` tamper-lock parity, §2 strict ASCII `define_subagent` reserved-name anti-shadowing, §3.3 `invoke_subagent` conflicting-alias denial, and §5 independent execution-plane and `/dev/tty` defense-in-depth invariants. |
| **`ADR-0008`** (§1) | Reinforced by eliminating fragile natural-language token heuristics over English/multilingual prose in `PreToolUse`. | Ban on static natural-language intent/negation/stop-word lexicons across the codebase. |
| **`ADR-0011`** (§3) | Preserved with zero weakening: tampered `policy.lock.json` continues blocking all mutating/exec delegation calls while permitting strictly verified read-only `research` diagnostics. | `PolicyControls` v1.2/v1.3 canonical hashing, glob-subsumption ratchet, and `< 0.2 ms` fast tamper verification. |

## Alternatives Considered

1. **Tighten Prose Scanning to Exact Lowercase Tokens + Conditional Subcommands:** Rejected — fixes uppercase `"CORTEX rules"` collisions but still fails the use-mention distinction whenever legitimate engineering briefs discuss lowercase governance CLI commands or inline suppression syntax under investigation, while still failing to catch paraphrased adversarial instructions.
2. **Add an Explicit Read-Only Mode Flag to `swarm` Comparable to `invoke_subagent(TypeName="research")`:** Rejected — `swarm` and `send_message` schemas are controlled by host harnesses rather than CORTEX, and even write-capable swarm workers legitimately discuss governance rules and CLI UX in their briefs while being governed at real execution time.
3. **Remove Delegation Tools From `AGY_PRE_TOOL_MATCHER` Altogether:** Rejected — removing `define_subagent`, `invoke_subagent`, `swarm`, `send_message`, and `schedule` from the matcher would silently lose `define_subagent` reserved-name anti-shadowing (`ADR-0017` §2), `invoke_subagent` alias-conflict detection (`ADR-0017` §3.3), and `policy.lock.json` tamper-lock enforcement (`ADR-0011` §3).

## Steelman Coverage

Counter-thesis (`AX-001`, `AX-002`, `ADR-0014`, `ADR-0017`, `DEC-49AF277CBD37`) and all six live blind spots (`cortex_steelman_challenge`, `one_way_door`, `distributed-sre` active):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` `AX-001`, `ADR-0014`, `ADR-0017`, `DEC-49AF277CBD37`** | Retiring prose scanning does not weaken enforcement boundaries: every delegated worker remains bound by its own `PreToolUse` hooks on shell/file-write tools, physical `/dev/tty` 4-digit PIN enforcement inside the `cortex` binary, `Stop`-gate diff/AST/suppression scans, and `cortex ci-check`. Removing unsolvable prose regexes eliminates false denials on legitimate engineering work while keeping structural anti-tamper guards (`ADR-0017` §1–§2, §3.3) intact. |
| **`[1: Axiom Tension (AX-001)]` Explicit boundaries & fault isolation** | Enforcing at execution boundaries (`run_command`, `write_file`, `edit_file`, `run_workflow`, `manage_task`, `/dev/tty`, `Stop`) isolates failures deterministically at the exact point a side effect is attempted. If a compromised parent emits a malicious brief, the child fails closed on its first unauthorized tool call with zero filesystem, git, or governance mutation. |
| **`[2: Secondary Axiom (AX-002)]` Strict verified session context** | Structural harness scoping (`HarnessId::Antigravity` only) and `define_subagent` anti-shadowing ensure delegation authority is never inferred from untrusted prose or unverified tool names; non-Antigravity harnesses continue routing bare tool names through full file/shell/secret inspection. |
| **`[3: Revoked Precedent (DEC-49AF277CBD37)]` Avoid conflating cognitive/prose layer with enforcement plane** | Revoked `DEC-49AF277CBD37` conflated cognitive context with hard enforcement boundaries. This ADR enforces the clean opposite: natural-language prose stays in the cognitive/coordination layer, while strict enforcement operates deterministically on structured execution and mutation planes. |
| **`[distributed-sre #1]` Downstream stalls at p99 / timeouts** | `evaluate_delegation_or_schedule_tool` stays strictly `StatelessZeroDb` in-memory JSON inspection with `O(keys)` bounded traversal (`< 0.1 ms`), zero network calls, and zero IPC waits. |
| **`[distributed-sre #2]` N-1 rolling deploy safety** | `0` SQLite schema migrations (`3.5.0-FINAL`), `0` `policy.lock.json` schema changes, `0` wire-protocol changes, and `0` managed harness matcher template changes (`AGY_PRE_TOOL_MATCHER` unchanged). |
| **`[distributed-sre #3]` Retry idempotency** | Stateless `PreToolUse` evaluation is a pure deterministic function of `(harness, tool_name, args, policy_lock_state)` with zero side effects; retries always yield identical decisions. |

## Consequences

- **One-way-door commitments:** Antigravity delegation, messaging, and scheduling tools (`swarm`, `invoke_subagent`, `send_message`, `schedule`, `define_subagent`) no longer fail on governance CLI or inline suppression strings appearing in natural-language prose; enforcement rests authoritatively on structural delegation checks (`ADR-0017` §1–§2, §3.3), child execution-plane `PreToolUse` hooks, binary `/dev/tty` PIN attestation, `Stop` gates, and `cortex ci-check`.
- **Trade-off accepted:** A compromised parent instructing a worker to run a forbidden governance command or insert an inline suppression will no longer be halted at parent-spawn time; instead, the spawned worker is halted deterministically when attempting the actual shell execution or file edit (costing at most one rejected worker tool call with zero unauthorized state mutation).
- **Verification contract:** Update `adr0017_delegation` and Layer 4 `guard_redteam` tests to assert (a) zero false positives on legitimate prose briefs mentioning governance CLIs or suppression syntax across `swarm`, `invoke_subagent`, `send_message`, `schedule`, and `define_subagent`, (b) preserved fail-closed enforcement of `define_subagent` anti-shadowing, universal alias-conflict denial across all five delegation tools, unexpected execution-key rejection (`CommandLine`/`Script`/`BypassSandbox`), pure structural JSON depth/node bounds (`MAX_PROMPT_WALK_DEPTH = 6`, `MAX_DELEGATION_JSON_NODES = 256`), non-Antigravity fallthrough, and `policy.lock.json` tamper blocking, and (c) unchanged 100% blocking of forbidden governance commands and inline suppressions on real shell and file-mutation tools.
