---
uid: ADR-0026
title: Curated per-runner SRT network egress allowlist with strictly-local fail-closed override
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-07
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/doctor/mod.rs
  - crates/cortex-cli/src/doctor/sandbox_profiles.rs
  - crates/cortex-cli/src/doctor/srt_domains.rs
  - crates/cortex-cli/src/commands/scip_eval.rs
  - crates/cortex-cli/src/orchestrate.rs
  - crates/cortex-cli/src/orchestrate/agent_presets.rs
  - crates/cortex-cli/src/orchestrate/barrier.rs
  - crates/cortex-cli/src/orchestrate/checkpoint.rs
  - crates/cortex-cli/src/orchestrate/git_snapshot.rs
  - crates/cortex-cli/src/orchestrate/repair_loop.rs
  - crates/cortex-cli/src/orchestrate/runners.rs
  - crates/cortex-cli/src/orchestrate/srt_profile.rs
  - crates/cortex-cli/src/orchestrate/sandbox_srt.rs
  - crates/cortex-cli/src/orchestrate/session_prepare.rs
  - crates/cortex-cli/src/cli/args_analysis.rs
  - crates/cortex-cli/assets/historical_template_hashes.json
  - crates/cortex-core/src/path_policy_glob/policy.rs
  - crates/cortex-core/src/policy_ratchet/controls.rs
  - crates/cortex-core/src/policy_ratchet/lockfile.rs
  - profiles/.srt-settings.json
  - .container-use/environment.json
risk_tags:
  - security
  - governance
  - sandbox
  - egress
  - one_way_door
cortex_stamp: 61fde1c4b7e4e6ef0e08088869ab89fad527ce402ce66432502e2fe7f37be4cf
stamped_blake3: 61fde1c4b7e4e6ef0e08088869ab89fad527ce402ce66432502e2fe7f37be4cf
stamped_at: 2026-12-07T08:53:11.810423000Z
cortex_bound_blake3: c9494a746f9e4b130201afe636c3ca32af7c2240013e790b6ca616c650171ba4
---

# ADR-0026: Curated Per-Runner SRT Network Egress Allowlist With `strictly_local` Fail-Closed Override

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` sandbox network-egress and isolation-profile contract (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `policy.lock.json` remains `schema_version = "1.3"`; `manifest_schema: 1` unchanged): replaces the hardcoded `api.anthropic.com`-only `network.allowedDomains` check and broken `"deniedDomains": ["*"]` runtime assumption in `validate_srt_settings_json_str` (`DOC-07` and `cortex orchestrate --runner srt`) with split static-vs-runtime curated exact-FQDN per-runner API allowlists dynamically staged into ephemeral `0400` SRT settings (with real-`srt`-compatible `"deniedDomains": []`), narrows the canonical static `profiles/.srt-settings.json` baseline to zero-egress `allowedDomains: []` / `deniedDomains: []`, extends SRT `denyWrite` and `.container-use/environment.json` read-only protections from `_cortex/decisions/**` to `_cortex` / `_cortex/**` (closing the receipt-poisoning gap coordinated with **`ADR-0025`** as an intentional `DOC-07` drift-lock bump resolved cleanly via `cortex upgrade` while keeping `orchestrate --runner srt` N-1 compatible via augmentation), and enforces `allowedDomains: []` fail-closed across the `task_base ∪ caller_workspace` policy union whenever `egress_mode = "strictly_local"`. Multi-preset constitutions are governed in **`ADR-0024`**; rule-pack lifecycle is governed in **`ADR-0025`**. Sealed `ADR-0001`..`ADR-0023` remain strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, anchored to `AX-003`, `ADR-0011`, `ADR-0018`, `DEC-49AF277CBD37`, and `rust-governance-kernel` cartridge invariants); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`cortex orchestrate --runner srt` supports five first-class agent harnesses (`agy`, `claude`, `codex`, `opencode`, `pi`), yet two structural defects broke non-Anthropic and real-`srt` execution:

1. **Single-provider hardcoding:** `validate_srt_settings_json_str` allowed strictly `[]` or `["api.anthropic.com"]` in `network.allowedDomains`, rejecting every non-Anthropic LLM endpoint (`agy`, `codex`, `opencode`, `pi`) with `POLICY_TAMPER_DETECTED` (`EXIT 78`).
2. **Real `@anthropic-ai/sandbox-runtime` (`srt`) `deniedDomains` startup crash:** Upstream `srt`'s Zod `NetworkConfigSchema` validates both `allowedDomains` and `deniedDomains` with `domainPatternSchema` (rejecting bare `"*"` at startup) and evaluates `deniedDomains` before `allowedDomains` (default-deny is `"deniedDomains": []` — any domain absent from `allowedDomains` is already blocked). Requiring `"deniedDomains": ["*"]` in staged settings breaks live `srt` execution whenever a real binary is invoked instead of a mock wrapper.

Conversely, accepting wildcards (`*`, `*.googleapis.com`), arbitrary user-supplied hostnames, or a static 7-domain union inside tracked `profiles/.srt-settings.json` would open data-exfiltration and SSRF channels from untrusted repositories or sandboxed subagents. Split static-vs-runtime validation over a closed exact-FQDN per-runner registry, ephemeral `0400` staging, zero-egress `--test-cmd` isolation, and `task_base ∪ caller_workspace` `strictly_local` enforcement deliver multi-harness `srt` support under strict least privilege.

## Decision

### 1. Closed Curated Per-Runner API Host Allowlist & Real-`srt` `deniedDomains` Semantics

Define a closed, compiled-in mapping from each supported `OrchestrateAgentHarness` to its exact minimal required LLM API hostname(s) (applies strictly to `--runner srt`; `container-use` network policy is unaffected):

| Harness (`--agent` / `preset:<harness>:`) | Curated `network.allowedDomains` (Exact Lowercase ASCII FQDNs) | Credential / Egress Scope Note |
| :--- | :--- | :--- |
| **`claude`** (`claude`, `claude-code`) | `["api.anthropic.com"]` | API-key auth via explicit `--allow-secret-env ANTHROPIC_API_KEY`. |
| **`agy`** (`agy`, `antigravity`) | `["generativelanguage.googleapis.com", "cloudcode-pa.googleapis.com", "daily-cloudcode-pa.googleapis.com", "oauth2.googleapis.com"]` | API-key auth via `--allow-secret-env GEMINI_API_KEY`; note `~/.gemini`, `~/.config/gcloud`, and macOS Keychains remain strictly in `denyRead` and `secret_proxy` strips `GEMINI_*`/`GOOGLE_*`/`GCP_*` unless explicitly opted in. |
| **`codex`** (`codex`) | `["api.openai.com"]` | API-key auth only (`--allow-secret-env OPENAI_API_KEY`); ChatGPT-subscription OAuth (`chatgpt.com`, `auth.openai.com`) is intentionally excluded. |
| **`opencode`** (`opencode`) | `["api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "openrouter.ai"]` | Multi-provider bound (explicitly scoped to these four curated providers; local model metadata cache should be pre-warmed). |
| **`pi`** (`pi`) | `["api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com"]` | Multi-provider bound across Anthropic, OpenAI, and Google endpoints. |

The closed union of these `7` hosts (`CURATED_SRT_ALLOWED_DOMAINS`, with a hard forward count ceiling of `<= 16` entries) enforces strict hostname validation and split static-vs-runtime boundaries:

1. **Strict Hostname & Parser-Differential Validation:** Every `network.allowedDomains` element MUST be a JSON string (rejecting `null`, numbers, objects), deduplicated, exact lowercase ASCII RFC-1123 FQDN present in the permitted set. Reject uppercase hostnames (`API.OPENAI.COM`), trailing dots (`api.openai.com.`), wildcards (`*`, `*.domain`), IPv4/IPv6 literals, `localhost`, `*.local`, link-local/metadata IPs (`169.254.169.254`), URL schemes/ports/paths, whitespace/control/percent-encoded characters, duplicates, and any unapproved domain fail-closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`).
2. **Split Static vs. Runtime Allowlist Validation (Closing Untrusted-Repo Widening):**
   - **Static tracked `profiles/.srt-settings.json` (`DOC-07` & `task_base` Git blob load):** MUST permit strictly `[]` OR N-1 `["api.anthropic.com"]` — **never** the 7-host union — so an untrusted repository cannot commit a 7-domain `profiles/.srt-settings.json` that grants cloud egress when `--agent` is omitted.
   - **Ephemeral `0400` staged runtime settings (`orchestrate --runner srt`):** MUST validate `allowedDomains` strictly against the resolved single runner's exact curated host set (or `[]` when no runner is resolved or `strictly_local` applies).
   - **Explicit `--srt-settings <PATH>` override:** MUST validate `allowedDomains` as a deduplicated subset of `CURATED_SRT_ALLOWED_DOMAINS` (further bounded by §2.3 and §3 below).
3. **Real-`srt` `deniedDomains` Normalization & N-1 Compatibility:**
   - In ephemeral `0400` staged settings passed to `srt --settings`, ALWAYS emit `"deniedDomains": []` (real `@anthropic-ai/sandbox-runtime` is default-deny for every host absent from `allowedDomains` and rejects bare `"*"` under its Zod schema).
   - `validate_srt_settings_json_str` accepts strictly `"deniedDomains": []` OR legacy N-1 `"deniedDomains": ["*"]`, rejecting any other or extra strings fail-closed (`EXIT 78`).
   - Retain `"allowWrite": ["."]`, `allowUnixSockets: []`, `allowAllUnixSockets: false`, `allowLocalBinding: false`, `enableWeakerNestedSandbox: false`, strict root/network/filesystem key allowlists, and `CANONICAL_SRT_SETTINGS_JSON` `denyRead`/`denyWrite` drift lock.
4. **Coordinated `_cortex/**` Sandbox Protection Parity (`ADR-0025` Defense):**
   - Extend canonical `profiles/.srt-settings.json`, `REQUIRED_SRT_DENY_WRITE`, and `HARNESS_V34_ADDITIVE_DENY_WRITE` from `_cortex/decisions/**` to `_cortex`, `_cortex/**`, `**/_cortex`, and `**/_cortex/**`.
   - Extend canonical `.container-use/environment.json` to protect `_cortex` across its actual container lockdown fields: `install_commands[2]` (add `_cortex`), nested `install_commands[3]` (`find` lockdown — add `-o -name '_cortex'`), and `env` `CORTEX_PROTECTED_RO_PATHS` (add `_cortex`).
   - Together these close subagent write access to `_cortex/packs/**`, `_cortex/pack-receipt.json`, and `_cortex/adr.lock` across both SRT and `container-use`.

### 2. Fail-Closed Static Baseline, Ephemeral Staging & Lifecycle Guards

1. **Zero-Egress Static Template & Explicit `DOC-07` Drift-Lock Upgrade Boundary (`profiles/.srt-settings.json` & `.container-use/environment.json`):**
   - Narrow canonical tracked `profiles/.srt-settings.json` to `"allowedDomains": []` and `"deniedDomains": []` alongside the §1.4 `_cortex/**` `denyWrite` entries, and update canonical `.container-use/environment.json` per §1.4. Both files are Tier-1 write-denied and Category A managed, applied by human `/dev/tty`, and archived in `crates/cortex-cli/assets/historical_template_hashes.json` (where `v3.17.0` hashes are already archived for zero-conflict `SAFE_TEMPLATE_UPDATE` via `cortex upgrade`).
   - **Intentional `DOC-07` Drift-Lock Bump vs. N-1 Runtime Compatibility (Matching `ADR-0010` Precedent):** Because §1.4 strengthens the mandatory `REQUIRED_SRT_DENY_WRITE` and canonical `container-use` `install_commands` security floors, un-upgraded pre-`v3.18.0` static `profiles/.srt-settings.json` and `.container-use/environment.json` files intentionally surface `DOC-07` drift advising `cortex upgrade` (and `validate_container_use_env_json_str` enforces the hardened canonical `install_commands` fail-closed). Simultaneously:
     - `cortex orchestrate --runner srt` remains 100% N-1 compatible on un-upgraded `v3.9.0..v3.17.0` repositories via `augment_git_base_srt_settings_with_5_harness_paths` (`HARNESS_V34_ADDITIVE_DENY_WRITE` injects the 4 `_cortex/**` entries and normalizes staged `deniedDomains` to `[]`).
     - `validate_srt_settings_json_str` remains N-1 tolerant of legacy `allowedDomains: ["api.anthropic.com"]` and `deniedDomains: ["*"]` once `_cortex/**` `denyWrite` entries are present.
     - Pre-upgrade `v3.17.0` binaries reject `"deniedDomains": []` in `DOC-07`, so repositories upgrading `profiles/.srt-settings.json` do so with `v3.18.0+`.
2. **Intentional Zero-Egress Boundary for Raw `--cmd`:** After upgrading `profiles/.srt-settings.json` to `allowedDomains: []`, raw `--cmd "claude -p ..."` invocations without `--agent` or `preset:<harness>:` (and standalone `scripts/cortex-orchestrate-guard.sh` invocations copying static `profiles/.srt-settings.json`) run zero-egress by design — CORTEX MUST NOT heuristically sniff arbitrary `--cmd` strings to guess an LLM provider. When `orchestrate --runner srt` stages `allowedDomains: []` without `--agent` / `preset:` / `--srt-settings`, emit a clear stderr advisory pointing operators to `--agent <agy|claude|codex|opencode|pi>` or `--cmd "preset:<harness>:<task>"`.
3. **Dynamic Ephemeral Staging & Precedence in `cortex orchestrate --runner srt`:**
   - Add an optional `--agent <agy|claude|codex|opencode|pi>` flag on `OrchestrateArgs` (accepting canonical aliases `antigravity == agy` and `claude-code == claude`), and auto-infer the harness from `--cmd "preset:<harness>:<task>"`. If both `--agent` and `preset:<harness>:` are supplied and resolve to different harnesses, fail closed with `CLI_USAGE_ERROR` (`EXIT 64`).
   - **Exact Precedence Order:**
     1. `strictly_local` lockfile enforcement (§3) takes absolute precedence over every flag and file.
     2. If `--srt-settings <PATH>` is provided together with `--agent` or `preset:<harness>:`, verify that `--srt-settings`'s `allowedDomains` is a subset of that runner's curated host set, failing closed with `CLI_USAGE_ERROR` (`EXIT 64`) otherwise; explicit `--srt-settings` overrides (with or without `--agent`) also normalize staged `deniedDomains` to `[]` so legacy `["*"]` overrides never crash real `srt`.
     3. Without `--srt-settings`, a resolved harness unconditionally **replaces** (never appends to) the base profile's `allowedDomains` with strictly that runner's curated hosts (so `--agent codex` on an un-upgraded `["api.anthropic.com"]` repo stages strictly `["api.openai.com"]`), and unconditionally normalizes `deniedDomains` to `[]`.
     4. Without `--srt-settings` and without a resolved harness, retain the validated base profile's `allowedDomains` (`[]` on canonical templates) and normalize `deniedDomains` to `[]`.
   - Re-validate the final staged JSON through runtime validation before persisting the ephemeral `0400` file in `0700` `$CORTEX_HOME/run/` (`O_NOFOLLOW`, SHA-256 verified before and after every step).
4. **Zero-Egress `--test-cmd` & Exact `--resume` Trace Binding:**
   - When `--test-cmd` is configured under `--runner srt`, stage a separate ephemeral `0400` zero-egress settings file (`allowedDomains: []`, `deniedDomains: []`) for `--test-cmd` execution so test suites never inherit the agent's LLM API egress, and verify this secondary `0400` file in `barrier::verify_staged_profiles` before and after execution alongside the primary SRT file.
   - Persist optional `#[serde(default, skip_serializing_if = "Option::is_none")] pub agent: Option<OrchestrateAgentHarness>` in `OrchestrateResumeCheckpoint` (N-1 compatible with existing checkpoints) and refuse `--resume` fail-closed (`EXIT 78`) on any mismatch (`ckpt.agent != resolved_agent`, covering `None -> Some`, `Some(A) -> Some(B)`, and `Some(A) -> None`).

### 3. `task_base ∪ caller_workspace` `strictly_local` Fail-Closed Override (`AX-003`)

Resolve workspace `egress_mode` fail-closed across the **`task_base ∪ caller_workspace` strictest union** (loaded **before** `--worktree` switches `canon_workspace` to a detached `task_base_oid` checkout so uncommitted local `strictly_local` tightening is never bypassed, and deleting/relaxing worktree `policy.lock.json` cannot weaken `task_base`):

1. Load BOTH `effective_controls` and `parent_controls_floor` directly from the verified `task_base` and `caller_workspace` lockfiles (without discarding `parent_controls_floor` via a fast-path helper) and evaluate `egress_mode` via an untrimmed exact matcher (`mode == mode.trim()` / `egress_strictness_rank_exact`): `"strictly_local"` wins if present on either side, and any unrecognized, uppercase, or whitespace-padded `egress_mode` value (e.g., `"STRICTLY_LOCAL"`, `" strictly_local "`, `" cloud_llm\n"`, unknown string) fails closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`).
2. Whenever the resolved union is `strictly_local`:
   - Force staged `network.allowedDomains` to `[]` (never injecting cloud LLM API hosts even when `--agent` or `preset:<harness>:` is supplied).
   - If an explicit `--srt-settings <PATH>` override supplies any non-empty `network.allowedDomains`, fail closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`).
   - Pin `CORTEX_EGRESS_MODE=strictly_local` in the sandboxed child process environment so host `CORTEX_EGRESS_MODE=cloud_llm` cannot leak into child invocations.

### 4. `ADR-0022` Clap Parity & Zero Privilege Expansion

`orchestrate` remains strictly `MutatingForbidden` under `ADR-0022`; adding optional `--agent` on `OrchestrateArgs` adds zero new subcommands, zero Clap aliases, and zero relaxation of `secret_proxy` API-key stripping (`--allow-secret-env` remains opt-in).

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and sealed `ADR-0001`..`ADR-0023` remain strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0010`** (Exact CORTEX Path SSOT & SRT Parity) | Narrows static `profiles/.srt-settings.json` to `allowedDomains: []` / `deniedDomains: []`, splits static-vs-runtime `allowedDomains` validation over the closed per-runner allowlist, normalizes staged `deniedDomains` to `[]` for real `srt`, and widens sandbox `denyWrite` to `_cortex/**`. | Full 5-harness `denyRead`/`denyWrite` matrix, exact CORTEX file protections, `HARNESS_V34_ADDITIVE_DENY_WRITE` N-1 compatibility, and `DOC-07` drift lock. |
| **`ADR-0011`** (`orchestrate` Custom Policy Enforcement) | Extends `orchestrate`'s `base ∪ worktree` policy union (read before `--worktree` checkout) to enforce `egress_mode == "strictly_local"` -> `allowedDomains: []` + child `CORTEX_EGRESS_MODE=strictly_local` alongside custom `denyWrite` injection. | `base ∪ worktree` `policy.lock.json` verification, custom Tier-1/Tier-2A `denyWrite` injection, `.github/**` subagent block, and `barrier` audit-path enforcement. |
| **`ADR-0018`** (Category A Sandbox Asset Protection) | Preserves `profiles/.srt-settings.json` as Category A non-customizable; per-runner egress selection happens exclusively via ephemeral `0400` runtime staging rather than local template edits. | Category A `--accept-local`/`--accept-merged` denial (`EXIT 78`), strict JSON key allowlist, and historical hash catalog archiving. |

## Alternatives Considered

1. **Allow Arbitrary Operator-Supplied `--allow-domain` or Wildcards (`*.googleapis.com`) in `profiles/.srt-settings.json`:** Rejected — permits data exfiltration to arbitrary attacker-controlled endpoints or overly broad multi-tenant cloud domains inside sandboxed subagents and violates least-privilege egress containment.
2. **Allow All 7 Curated Domains in Static `profiles/.srt-settings.json`:** Rejected — lets an untrusted repository commit a 7-domain profile granting multi-provider egress even when `--agent` is omitted, and grants non-selected providers unnecessary egress.
3. **Require Operators to Hand-Craft Custom `--srt-settings` Files Per Runner:** Rejected — forces manual duplication of the canonical `denyRead`/`denyWrite` security kernel, causing constant `DOC-07` drift failures and poor ergonomics for `agy`/`codex`/`opencode`/`pi` users.

## Steelman Coverage

Counter-thesis (`AX-003`, `ADR-0011`, `ADR-0018`, `DEC-49AF277CBD37`) and all live blind spots (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-003)]` `strictly_local` isolation & secret protection** | `task_base ∪ caller_workspace` `strictest_union` (read pre-`--worktree`, checking both `effective_controls` and `parent_controls_floor` via `egress_strictness_rank`) forces `allowedDomains: []`, rejects non-empty `--srt-settings` overrides (`EXIT 78`), and pins child `CORTEX_EGRESS_MODE=strictly_local`; `--test-cmd` runs under a separate zero-egress profile; `secret_proxy` and `denyRead` stay intact. |
| **`[2: Guardian Scope (STRICT)]` Fail-closed path isolation & Category A integrity** | Static `profiles/.srt-settings.json` stays Category A and Tier-1 write-denied permitting strictly `[]` or N-1 `["api.anthropic.com"]` (never the 7-host union), extends `denyWrite` to `_cortex/**` (closing `ADR-0025` receipt poisoning), and stages runner-scoped hosts strictly into ephemeral `0400` `$CORTEX_HOME/run/` files verified before and after every step. |
| **`[3: Revoked Precedent (DEC-49AF277CBD37)]` Unified enforcement across `DOC-07` and `orchestrate`** | Both `DOC-07` and `orchestrate` share one closed curated domain registry and strict FQDN/parser-differential validator, with explicit precedence for `--srt-settings`, `--agent`/`preset:`, `--resume`, and `strictly_local`. |
| **`[rust-governance-kernel]` Symlink safety, human authority, zero-`unsafe`, modularity, N-1** | Explicit `--srt-settings` overrides use `O_NOFOLLOW | O_NONBLOCK` regular-file verification; `orchestrate` stays `MutatingForbidden` for agents; zero `unsafe` code; domain validation lives in dedicated `doctor/srt_domains.rs` keeping `sandbox_profiles.rs` within modularity caps; `v3.9.0..v3.17.0` SRT repos remain N-1 compatible in `orchestrate` via `HARNESS_V34_ADDITIVE_DENY_WRITE` while `v3.17.0` archived hashes enable zero-conflict `cortex upgrade` to clear the intentional `_cortex/**` `DOC-07` drift-lock bump. |

## Consequences

- **One-way-door commitments:** Static `profiles/.srt-settings.json` narrows to zero-egress `allowedDomains: []` / `deniedDomains: []` with `_cortex/**` `denyWrite` parity and `.container-use/environment.json` adds `_cortex` across `install_commands[2]`, nested `install_commands[3]` (`-o -name '_cortex'`), and `CORTEX_PROTECTED_RO_PATHS` (intentional `DOC-07` drift-lock bump resolved cleanly via `cortex upgrade`); `validate_srt_settings_json_str` permits strictly `[]` or N-1 `["api.anthropic.com"]` on static profiles and `[]` or N-1 `["*"]` on `deniedDomains`; `cortex orchestrate --runner srt` augments un-upgraded `v3.9.0..v3.17.0` profiles via `HARNESS_V34_ADDITIVE_DENY_WRITE`, stages real-`srt`-compatible `deniedDomains: []` (including on explicit `--srt-settings` overrides), and replaces `allowedDomains` with strictly the resolved `--agent`/`preset:` runner's curated hosts in an ephemeral `0400` file (plus a separate barrier-verified zero-egress profile for `--test-cmd` and exact-equality `agent`-locked `--resume` checkpoints); and `task_base ∪ caller_workspace` `strictly_local` (untrimmed exact match across `effective_controls` and `parent_controls_floor`, loaded pre-`--worktree`) unconditionally forces `allowedDomains: []`, pins `CORTEX_EGRESS_MODE=strictly_local`, and rejects non-empty `--srt-settings` overrides (`EXIT 78`).
- **Verification contract:** Verify via unit and integration tests: (1) `cortex orchestrate --runner srt` with `--agent` / `preset:` for each of `agy`, `claude`, `codex`, `opencode`, and `pi` passes validation, replaces legacy `["api.anthropic.com"]`, and stages strictly that runner's curated hosts with `deniedDomains: []` (while `--test-cmd` receives a separate barrier-verified zero-egress `allowedDomains: []` profile); (2) static `DOC-07` accepts canonical `_cortex/**`-hardened profiles with `allowedDomains` `[]` or N-1 `["api.anthropic.com"]` (and `deniedDomains` `[]` or `["*"]`) while flagging pre-`v3.18.0` profiles lacking `_cortex/**` as drift and rejecting a 7-domain static profile, extra `deniedDomains` strings, uppercase (`API.OPENAI.COM`), trailing dots (`api.openai.com.`), non-string JSON elements (`null`, `123`), wildcards (`*`, `*.openai.com`), IPv4/IPv6/localhost/metadata hosts, schemes/ports/paths, duplicates, and unapproved domains (`evil.example.com`) with `EXIT 78`; (3) `--agent` vs `preset:` conflicts and `--srt-settings` exceeding `--agent` hosts fail closed (`EXIT 64`), explicit `--srt-settings` overrides normalize `deniedDomains: ["*"]` -> `[]`, and `--resume` with `ckpt.agent != resolved_agent` (`None -> Some`, `Some(A) -> Some(B)`, `Some(A) -> None`) fails closed (`EXIT 78`); (4) `task_base ∪ caller_workspace` `strictly_local` (including pre-`--worktree` uncommitted tightening and `parent_controls_floor`) forces `allowedDomains: []`, pins child `CORTEX_EGRESS_MODE=strictly_local`, rejects non-empty `--srt-settings` (`EXIT 78`), and rejects uppercase/whitespace-padded/unknown `egress_mode` (`EXIT 78`); and (5) un-upgraded `v3.9.0..v3.17.0` SRT profiles carrying `["api.anthropic.com"]` + `["*"]` without `_cortex/**` pass `orchestrate --runner srt` after `HARNESS_V34_ADDITIVE_DENY_WRITE` augmentation.
