---
uid: ADR-0031
title: OpenCode Zen SRT egress allowlist amendment and session-share suppression
node_type: DECISION
reversibility: one_way_door
epistemic_status: HUMAN_VERIFIED
sensitivity: public
valid_from: 2026-12-15
review_horizon_days: 180
path_globs:
  - crates/cortex-cli/src/doctor/srt_domains.rs
  - crates/cortex-cli/src/doctor/sandbox_profiles.rs
  - crates/cortex-cli/src/doctor/mod.rs
  - crates/cortex-cli/src/orchestrate/runners.rs
  - crates/cortex-cli/src/orchestrate/repair_loop.rs
  - crates/cortex-cli/src/orchestrate/session_prepare.rs
  - crates/cortex-cli/src/orchestrate/srt_profile.rs
  - crates/cortex-cli/src/orchestrate/sandbox_srt.rs
risk_tags:
  - security
  - governance
  - sandbox
  - egress
  - one_way_door
cortex_stamp: 53684f62d4865851d8726107c0592a16d2a26c63ed52dda67d5389938e734252
stamped_blake3: 53684f62d4865851d8726107c0592a16d2a26c63ed52dda67d5389938e734252
stamped_at: 2026-12-15T15:02:42.234238000Z
cortex_bound_blake3: be975f80a18bc430bd83f6c49053a3311aa07df95bad8f51d965dfe9d50c8c11
---

# ADR-0031: OpenCode Zen SRT Egress Allowlist Amendment and Session-Share Suppression

- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (`epistemic_status`, `stamped_blake3`, `cortex_sig` / `cortex_sigs`).
- **Scope boundary:** Single-axis `one_way_door` sandbox network-egress amendment (`0` SQLite schema migrations — `CORTEX_SCHEMA_VERSION = "3.5.0-FINAL"`, `user_version = 5` unchanged; `0` `policy.lock.json` schema changes — `schema_version = "1.3"` unchanged; `0` tracked template edits — `profiles/.srt-settings.json` and `.container-use/environment.json` stay byte-identical with zero `DOC-07` drift-lock bump; `0` `unsafe` code): narrowly amends `ADR-0026` §1 to include the exact lowercase FQDN `opencode.ai` in `OPENCODE_CURATED_SRT_ALLOWED_DOMAINS` (and the closed `CURATED_SRT_ALLOWED_DOMAINS` union, widening from `7` to `8` hosts within `MAX_CURATED_SRT_ALLOWED_DOMAINS = 16`) so `cortex orchestrate --runner srt --agent opencode` and `preset:opencode:` can reach OpenCode Zen (`https://opencode.ai/zen/v1`), paired with unconditional child-process `OPENCODE_DISABLE_SHARE=1` injection on `OpenCode` harness invocations to prevent session auto-sharing exfiltration. All previously sealed ADRs (`ADR-0001`..`ADR-0030`) stay strictly byte-immutable.
- **Steelman:** Live `cortex_steelman_challenge` (`one_way_door`, `requires_checklist_coverage: true`, anchored to `AX-002`, `AX-003`, `AX-005`, `ADR-0011`, `ADR-0026`, `rust-governance-kernel` cartridge invariants, and SCIP 1-hop callers `doctor/mod.rs` and `doctor/sandbox_profiles.rs`); every counter-thesis and blind spot is answered in [Steelman Coverage](#steelman-coverage).

## Context

`ADR-0026` established a closed curated per-runner `network.allowedDomains` registry for `cortex orchestrate --runner srt`, scoping `OPENCODE_CURATED_SRT_ALLOWED_DOMAINS` to four third-party provider hosts (`api.anthropic.com`, `api.openai.com`, `generativelanguage.googleapis.com`, `openrouter.ai`). However, OpenCode's native `opencode/*` model catalog — including its zero-cost OpenCode Zen tier (`opencode/*-free`) — routes OpenAI-compatible inference calls through `https://opencode.ai/zen/v1`.

Because `ADR-0026` intentionally forbids arbitrary operator-supplied domains and enforces `ExplicitOverrideCuratedSubset` strictly against `CURATED_SRT_ALLOWED_DOMAINS`, operators using `cortex orchestrate --runner srt --agent opencode` with `opencode/*` models currently receive `HTTP 403` from the real `srt` egress proxy with no compliant override path. Narrowly adding `opencode.ai` to the `opencode` runner allowlist while excluding session-sharing and model-catalog side-channel hosts (`opncd.ai`, `api.opencode.ai`, `models.dev`) and pinning `OPENCODE_DISABLE_SHARE=1` restores native OpenCode Zen usability without weakening CORTEX-OS's least-privilege egress boundary.

## Decision

### 1. Narrow Curated Allowlist Addition (`opencode.ai`) & Explicit Exclusions

Extend the closed compiled-in per-runner SRT network egress registry in `crates/cortex-cli/src/doctor/srt_domains.rs`:

1. **Add `opencode.ai` Exclusively to `OpenCode`:**
   - Update `OPENCODE_CURATED_SRT_ALLOWED_DOMAINS` to `["api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "opencode.ai", "openrouter.ai"]`.
   - Update the closed union `CURATED_SRT_ALLOWED_DOMAINS` from `7` to `8` exact lowercase ASCII RFC-1123 FQDNs (sorted lexicographically, well below `MAX_CURATED_SRT_ALLOWED_DOMAINS = 16`): `api.anthropic.com`, `api.openai.com`, `cloudcode-pa.googleapis.com`, `daily-cloudcode-pa.googleapis.com`, `generativelanguage.googleapis.com`, `oauth2.googleapis.com`, `opencode.ai`, `openrouter.ai`.
   - Keep `CLAUDE_CURATED_SRT_ALLOWED_DOMAINS`, `AGY_CURATED_SRT_ALLOWED_DOMAINS`, `CODEX_CURATED_SRT_ALLOWED_DOMAINS`, and `PI_CURATED_SRT_ALLOWED_DOMAINS` strictly unchanged; passing `--srt-settings` containing `opencode.ai` alongside any non-`opencode` `--agent` or `preset:` MUST continue failing closed with `CLI_USAGE_ERROR` (`EXIT 64`).
2. **Explicitly Excluded Side-Channel Hosts:**
   - `opncd.ai` and `api.opencode.ai` (used by OpenCode's public session-sharing endpoints) MUST remain excluded from `CURATED_SRT_ALLOWED_DOMAINS`.
   - `models.dev` (external model-metadata catalog) MUST remain excluded; operators run with pre-warmed local model metadata or explicitly opt in via `--allow-secret-env OPENCODE_DISABLE_MODELS_FETCH` with `OPENCODE_DISABLE_MODELS_FETCH=1` (`SecretEnvSanitizer` strips unallowed `OPENCODE_*` variables by default).
   - Wildcards (`*.opencode.ai`), IP literals, ports, URL paths, and uppercase/trailing-dot variants remain rejected fail-closed (`EXIT 78`) by `validate_srt_fqdn_syntax`.

### 2. Defense-in-Depth Session-Share Suppression (`OPENCODE_DISABLE_SHARE=1`)

Because `srt` enforces egress at the hostname level (`CONNECT opencode.ai:443`) rather than URL-path level:

1. **Unconditional Child Env Pinning (Defense-in-Depth):** Whenever `cortex orchestrate` runs with `resolved_agent == Some(OrchestrateAgentHarness::OpenCode)` **or** its staged primary SRT profile allows `opencode.ai` (including explicit `--srt-settings` overrides under `ExplicitOverrideCuratedSubset` when `--agent` is omitted), `runners.rs` MUST unconditionally inject `OPENCODE_DISABLE_SHARE=1` into BOTH the primary subagent and `--test-cmd` child environments *after* `SecretEnvSanitizer::apply_to_command` (so host env vars or `--allow-secret-env OPENCODE_DISABLE_SHARE` can never unset or weaken it). This prevents accidental or config-driven automatic session uploads; because a compromised shell process can still mutate its own env, the authoritative exfiltration boundary remains SRT blocking `opncd.ai`/`api.opencode.ai`, `denyRead` on credentials, and `strictly_local`.
2. **Credential Hygiene & Scope Boundary Preserved:** `OPENCODE_API_KEY` remains stripped by `SecretEnvSanitizer` (via `_KEY` suffix matching) unless explicitly passed through `--allow-secret-env OPENCODE_API_KEY`, and any leaked key values remain redacted as `[REDACTED_SECRET]` across child output, repair feedback, and `--resume` checkpoints. `~/.config/opencode` stays in SRT `denyRead` and `denyWrite`; static tracked `profiles/.srt-settings.json` stays untouched (zero `DOC-07` drift-lock bump, leaving any future `~/.local/share/opencode/auth.json` template tightening explicitly out of scope for this narrow egress amendment).

### 3. Preserved Split Static/Runtime, Zero-Egress & `strictly_local` Invariants

Every containment boundary established by `ADR-0026` and `ADR-0011` remains strictly unchanged:

1. **Static Tracked Profiles (`SrtAllowedDomainsMode::StaticTrackable`):** Tracked `profiles/.srt-settings.json`, `DOC-07`, and `task_base` Git blob loading MUST continue permitting strictly `[]` or N-1 `["api.anthropic.com"]` — never `opencode.ai` and never the 8-host union — preventing untrusted repositories from smuggling cloud egress into static profiles and avoiding any `DOC-07` drift-lock bump on `v3.18.0+` repos.
2. **Intentional Zero-Egress Boundary for Raw `--cmd`:** Raw `--cmd` invocations without `--agent`, `preset:`, or `--srt-settings` continue staging `allowedDomains: []` with the stderr advisory.
3. **Zero-Egress `--test-cmd` Isolation:** `--test-cmd` continues executing under its separate barrier-verified ephemeral `0400` zero-egress profile (`allowedDomains: []`, `deniedDomains: []`), never inheriting `opencode.ai` egress (while still inheriting `OPENCODE_DISABLE_SHARE=1` whenever `OpenCode` or `opencode.ai` is active).
4. **`task_base ∪ caller_workspace` `strictly_local` Supremacy:** Whenever `strictly_local` is active across `effective_controls` or `parent_controls_floor` (loaded pre-`--worktree`), staged `allowedDomains` MUST force `[]`, child `CORTEX_EGRESS_MODE=strictly_local` MUST stay pinned, and explicit `--srt-settings` containing `opencode.ai` MUST fail closed with `POLICY_TAMPER_DETECTED` (`EXIT 78`).

## Relationship to Prior ADRs / Amended Clauses

Narrow amendment only: YAML `supersedes` is omitted and all previously sealed ADRs (`ADR-0001`..`ADR-0030`) stay strictly byte-immutable.

| Prior ADR | Clause Amended / Extended | Clauses Remaining In Force |
| :--- | :--- | :--- |
| **`ADR-0026`** (§1) | Adds exact FQDN `opencode.ai` to `OPENCODE_CURATED_SRT_ALLOWED_DOMAINS` (expanding `CURATED_SRT_ALLOWED_DOMAINS` from `7` to `8` hosts within the `<= 16` ceiling) and pins `OPENCODE_DISABLE_SHARE=1` on `OpenCode` child invocations. | Exact lowercase ASCII RFC-1123 parser-differential FQDN validation, split `StaticTrackable` (`[]` / N-1 `["api.anthropic.com"]`) vs. runtime vs. override validation, real-`srt` `deniedDomains: []` normalization, `_cortex/**` `denyWrite` parity, raw `--cmd` zero-egress boundary, separate barrier-verified zero-egress `--test-cmd` profile, exact-equality `--resume` agent binding, and pre-`--worktree` `strictly_local` override. |
| **`ADR-0011`** (§3) | Unchanged — confirms `task_base ∪ caller_workspace` `policy.lock.json` verification and `strictly_local` override take unconditional precedence over `opencode.ai`. | `base ∪ worktree` `policy.lock.json` verification, `parent_controls_floor`, custom Tier-1/Tier-2A `denyWrite` injection, `.github/**` subagent quarantine, and `barrier` audit-path enforcement. |

## Alternatives Considered

1. **Keep `opencode.ai` Excluded and Require Third-Party API Keys (`openrouter.ai` / `api.anthropic.com` / `api.openai.com`):** Rejected — blocks operators who rely on OpenCode's built-in `opencode/*` Zen free/hosted models from using `cortex orchestrate --runner srt --agent opencode`, pushing them toward weaker or unisolated runners.
2. **Add Wildcard `*.opencode.ai` or Side-Channel Hosts (`opncd.ai`, `api.opencode.ai`, `models.dev`):** Rejected (`STRICT` security) — wildcards violate `ADR-0026` §1.1 parser-differential invariants, and allowing `opncd.ai` / `api.opencode.ai` opens a direct public session-sharing data-exfiltration channel from sandboxed subagents.
3. **Allow Arbitrary Operator-Supplied `--allow-domain <HOST>` CLI Flag:** Rejected — turns a compiled-in audited allowlist into an arbitrary exfiltration primitive that can be misused in scripts or CI wrappers.

## Steelman Coverage

Counter-thesis (`AX-002`, `ADR-0026`, `ADR-0011`) and every live blind spot (`cortex_steelman_challenge`, `one_way_door`):

| Blind Spot / Counter-Thesis | Architectural Mitigation |
| :--- | :--- |
| **`[Counter-Thesis]` & `[1: Axiom Tension (AX-002)]` Human authority over sealed ADRs and egress policy** | Sealed `ADR-0026` remains strictly byte-immutable; this narrow amendment is drafted strictly as `epistemic_status: PROVISIONAL` and awaits explicit human `/dev/tty` approval and sealing before implementation or promotion. `cortex orchestrate` remains `MutatingForbidden` for agents under `ADR-0022`. |
| **`[2: Guardian Scope (HIGH)]` Raw `--cmd` zero-egress, deterministic runtime tiers, zero `unsafe`, N-1 compatibility** | Raw `--cmd` without `--agent` / `preset:` / `--srt-settings` stays strictly zero-egress (`allowedDomains: []` + stderr advisory). `StaticTrackable` (`DOC-07`) stays strictly `[]` or N-1 `["api.anthropic.com"]` (`StatelessZeroDb`, `0` tracked template changes, `0` `DOC-07` drift-lock bumps, `0` `unsafe` outside `crates/cortex-sys`). |
| **`[3: Secondary Precedent (ADR-0011)]` `policy.lock.json` fail-closed union & `strictly_local` enforcement** | `task_base ∪ caller_workspace` `policy.lock.json` verification (including `parent_controls_floor` and pre-`--worktree` loading) unconditionally overrides `opencode.ai` to `allowedDomains: []`, pins `CORTEX_EGRESS_MODE=strictly_local`, and rejects explicit `--srt-settings` carrying `opencode.ai` with `EXIT 78`. |
| **`[rust-governance-kernel]` Symlink safety, human gates, `cloud_llm` isolation, modularity, N-1** | Explicit `--srt-settings` overrides remain `O_NOFOLLOW | O_NONBLOCK` regular-file verified; `OPENCODE_API_KEY` stays stripped by `SecretEnvSanitizer` unless explicitly passed via `--allow-secret-env` and redacted in all outputs; `OPENCODE_DISABLE_SHARE=1` is pinned unconditionally on `OpenCode` runs while `opncd.ai`/`api.opencode.ai` stay excluded; `srt_domains.rs` remains well below the `500`-LOC modularity ceiling; `0` SQLite/lockfile/template schema breaks. |
| **`[SCIP 1-hop callers]` `doctor/mod.rs` & `doctor/sandbox_profiles.rs` caller contract parity** | `doctor/mod.rs` re-exports `srt_domains` and `sandbox_profiles` symbols while `doctor/sandbox_profiles.rs` invokes `validate_srt_schema_and_network_policy` with explicit `SrtAllowedDomainsMode`: `validate_srt_settings_json_str` passes `SrtAllowedDomainsMode::StaticTrackable` (continuing to reject `opencode.ai` in static tracked profiles with `EXIT 78`), while `orchestrate/sandbox_srt.rs` passes `RuntimeForHarness(Some(OpenCode))` or `ExplicitOverrideCuratedSubset`. |

## Consequences

- **One-way-door commitments:** `OPENCODE_CURATED_SRT_ALLOWED_DOMAINS` includes exact lowercase FQDN `opencode.ai` (widening `CURATED_SRT_ALLOWED_DOMAINS` from `7` to `8` hosts within `MAX_CURATED_SRT_ALLOWED_DOMAINS = 16`), `orchestrate` unconditionally pins `OPENCODE_DISABLE_SHARE=1` on both primary and `--test-cmd` child invocations whenever `resolved_agent == Some(OpenCode)` or the staged primary profile permits `opencode.ai` (even against `--allow-secret-env OPENCODE_DISABLE_SHARE`), `opncd.ai` / `api.opencode.ai` / `models.dev` remain excluded, `StaticTrackable` (`DOC-07` and tracked `profiles/.srt-settings.json`) continues accepting strictly `[]` or N-1 `["api.anthropic.com"]`, non-`opencode` runners continue rejecting `opencode.ai` (`EXIT 64`), `--test-cmd` remains strictly zero-egress, and `strictly_local` continues forcing `allowedDomains: []` and rejecting non-empty `--srt-settings` (`EXIT 78`).
- **Verification contract:** Verify via unit and integration tests: (1) `CURATED_SRT_ALLOWED_DOMAINS` has length `8` containing `opencode.ai` and matching the exact 5-runner union; (2) `--agent opencode`, `preset:opencode:`, and explicit `--srt-settings` containing `opencode.ai` (with `--agent` omitted) stage `opencode.ai` in primary `0400` settings with `deniedDomains: []`, pin `OPENCODE_DISABLE_SHARE=1` on both primary and `--test-cmd` invocations (even when host `OPENCODE_DISABLE_SHARE=0` is forwarded via `--allow-secret-env OPENCODE_DISABLE_SHARE`), and keep `--test-cmd` strictly `allowedDomains: []`; (3) static `DOC-07` rejects `opencode.ai` and the 8-host union (`EXIT 78`), while explicit `--srt-settings` containing `opencode.ai` succeeds alone or with `--agent opencode` and fails closed with `EXIT 64` under `--agent codex`/`claude`/`agy`/`pi`; (4) `opncd.ai`, `api.opencode.ai`, `models.dev`, and `*.opencode.ai` fail closed (`EXIT 78`); and (5) `strictly_local` forces `allowedDomains: []` for `--agent opencode` and rejects `--srt-settings` containing `opencode.ai` (`EXIT 78`).
