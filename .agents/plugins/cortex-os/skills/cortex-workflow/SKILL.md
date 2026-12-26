---
name: cortex-workflow
description: Handle PreToolUse/Stop denials (EXIT 78/79), 4-Tier access grants, standing-rule & .cortex/rules/*.yml enforces lifecycle, and Tier-1 AST fixes.
---

# CORTEX-OS Governance & Rule Lifecycle Workflow

## 1. Zero-Workaround Rule on Hook Denials (`EXIT 78` / `79`)
- When a tool call returns `POLICY_TAMPER_DETECTED` or `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, **STOP IMMEDIATELY**.
- Report which boundary fired, follow the 4-Tier grant model below, or hand off the exact `/dev/tty` command to the human user. Never route around guards via inline scripts, redirections, symlinks, patches, or alternate MCP tools.

## 2. 4-Tier Scoped Access Grants
- **`TIER1_CORTEX_INVARIANT` (Never Grantable):** Workspace governance artifacts (`_genesis/**`, `.cortex/**`, `_cortex/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json`, exact CORTEX files `profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`, and repo-custom `protected_paths_tier1` patterns in `policy.lock.json`) are Tier-1A write-denied / read-allowed (including destructive parent-dir `rm`/`mv` of any strict proper ancestor containing protected children). Tier-1B/1C host governance & secret roots (`$CORTEX_HOME/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`, `.env*`) are read+write denied, except explicit read-only carve-outs for `~/.gemini/config/skills/**` and macOS system SDK/toolchain headers, plus Antigravity runtime dirs `~/.gemini/antigravity{,-cli,-ide,-acp}/{brain/<convId>/**,mcp/*.json}`.
- **`TIER0_MANAGED_TEMPLATE` (Managed Lifecycle):** Cortex-managed templates (`AGENTS.md`, `profiles/.srt-settings.json`, `.container-use/environment.json`, etc.) are never grantable to agents; ask the human to run `cortex upgrade` (or `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` for customized Category B/C files) in `/dev/tty`.
- **`TIER2_GRANTABLE` (Scoped Human Grants & Workspace-Default Local Git):** For repo-specific `.github/workflows/**` (excluding Tier-1 `cortex-ci.yml`, unless relaxed via `relaxed_default_tier2a_paths`), repo-custom `protected_paths_tier2a` patterns in `policy.lock.json`, or bounded local Git writes (`add`, `commit`, `branch`, flag-free `switch -c <branch>` / `switch --create <branch>`, `stash`; `git switch <existing>` and `git checkout -b` remain Tier-1) when `policy.lock.json` locks `git_local_write_policy = "grant_required"` (default `workspace_allowed` permits them without a grant), call MCP `cortex_request_access` to stage a `PROVISIONAL` request, share `request_id` and `/dev/tty` `cortex grant approve <REQ_ID>` (recommend `--ttl 15m` or `--session` when combining edits with `git add`), and wait. Non-secret external host paths default to Tier-3 `hands_off`; generic `profiles/`, `scripts/`, and `toolchains/` application files outside exact CORTEX filenames and repo-custom globs are `NormalWorkspace`.
- **`TIER2_SENSITIVE_BREAK_GLASS` (Default-Denied Secrets/Persistence):** Non-CORTEX user secrets (`.env*`, `~/.ssh/*`, `~/.aws/*`, shell rc files) require an explicit single-file ephemeral human break-glass grant (`cortex grant add ... --ack-secret-risk`, short TTL, non-recursive, never `--permanent`).

## 3. End-to-End Rule Lifecycle (Memory Rule -> Executable CI Rule)
### Step 1 — Stage Standing Rules via MCP (Primary Capture, All 6/6 Harnesses)
- Whenever the user states, updates, or revokes a standing engineering rule in **any language** (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`), proactively call MCP `cortex_teach_rule` (`title`, `body`, `reversibility`, plus optional `supersedes_uid` and `polarity_hint`: `"affirmative"`, `"negative"`, or `"revocation"`).
- Passive `Stop`-hook transcript harvesting is a secondary safety net only (fails closed without `multilingual-e5-small`); always call `cortex_teach_rule` directly.
- Inspect any returned `related_candidates` and `adr_unit_conflicts` before handing off to the human.

### Step 2 — Promote in Human `/dev/tty` (`PROVISIONAL` -> `HUMAN_VERIFIED`)
- Share the returned `mutation_id` (and conflicts) for human approval (or bulk review via `cortex inbox`):
  ```sh
  cortex approve <MUTATION_ID> --sensitivity shareable
  ```
- Bare `cortex approve <MUTATION_ID>` defaults fail-closed to `sensitivity=local_only`, hiding the rule from `cloud_llm` harnesses and blocking `cortex export-rule` under `cloud_llm`. Add `--supersede <EXISTING_UID>` to atomically deprecate a superseded rule.

### Step 3 — Promote to Executable CI Rule (`.cortex/rules/*.yml`, Human `/dev/tty` Only)
- **Tier-1 Boundary:** `.cortex/rules/**` and `policy.lock.json` are Tier-1 write-denied (`EXIT 78`). Prepare exact YAML diffs and handoffs for the human; never edit rule files or lockfiles directly.
- **Scaffold Export:** Human runs `cortex export-rule <RULE_UID>` on a verified (`HUMAN_VERIFIED` or `CONSTITUTIONAL`, non-`local_only` under `cloud_llm`) rule node. Export emits a `PROVISIONAL`, `severity: off` placeholder inheriting `sensitivity:` only so unedited scaffolds never auto-enforce.
- **Canonical `enforces:` & Fail-Closed Visibility:**
  - Declare `enforces: [ADR-UID]` on each rule (or wrapper-level `enforces:` inherited by child rules; child `enforces: []` clears inherited targets; `<= 32` uppercase UIDs matching `^[A-Z][A-Z0-9_-]{1,63}$`) targeting active `HUMAN_VERIFIED` ADRs or `CONSTITUTIONAL` axioms (never retired or `PROVISIONAL` ADRs).
  - Declare explicit or wrapper-inherited `sensitivity: public | shareable` AND `epistemic_status: HUMAN_VERIFIED` (or `CONSTITUTIONAL`) for rules surfaced in `cloud_llm` `adr health`, admin queries, and public `adr site` portals. Omitted, `null`, blank, or contradictory `epistemic_status`/`status` fields fail closed as hidden.
  - Effective severity (`effective_yaml_rule_severity` plus monotonic tightening-only `policy.lock.json` `rule_severities`): `error|block|critical|high|deny` -> **`Enforced in CI`** badge; `warning|warn|info|hint|note` -> **`Advisory`** badge; `off|none|disabled` -> excluded.
  - Keep existing rule `id:` strings pinned in `policy.lock.json` `rule_severities` unchanged (avoids `POLICY_RULE_MISSING`); update `enforces:` to target the active superseding ADR if a prior ADR is retired.
- **Verify & Reseal (Completion Criterion):** Run read-only `cortex rules lint` (and `cortex rules pack list` / `cortex rules pack verify` for packs). Hand off `/dev/tty` `cortex policy reseal` (when `policy.lock.json` exists), then verify `cortex adr health --json` or `cortex lint --health --json` reports `0` errors and zero `RULE_DANGLING_ADR_LINK`, `RULE_ENFORCES_RETIRED_ADR`, `RULE_ENFORCES_PROVISIONAL_ADR`, or `ADR_VERIFIED_BY_MISMATCH` warnings.

### Agent-Callable vs. Human `/dev/tty`-Only CLI Commands
- **Read-Only Agent-Callable:** `cortex lint` (`--health`, `--diff`, `--only adr,rules,policy,health,diff`), `cortex adr new-id` (`--template standard|lightweight`), `cortex adr lint`, `cortex adr audit`, `cortex adr health`, `cortex rules lint`, `cortex rules pack list`, `cortex rules pack verify`, `cortex status`, `cortex doctor` (`--only env|harness|governance|adr`), `cortex ci-check`, and MCP `cortex_adr_health` (preferred in sandboxed shells).
- **Human `/dev/tty`-Only (Never Invoke From Agent Shell):** `cortex approve`, `cortex decide`, `cortex inbox`, `cortex export-rule`, `cortex synthesize-rule`, `cortex consolidate`, `cortex adr new|adopt|site|stamp|veto|supersede|amend|review|conflict|revoke|add|update`, `cortex rules pack install|uninstall|sign`, `cortex grant`, `cortex policy`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, `cortex calibrate`, and `gh pr edit --add-label`.

## 4. Loop-Free `Stop` Gate Remediation
- On `[rule_id] file:line` Tier-1 violations, you receive **at most 1 continuation turn** to fix the underlying code cleanly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.
- On `[POLICY_TAMPER_DETECTED]` for uncommitted Tier-1/managed files or `*.cortex-merge` sidecars, stop and ask the human to commit `/dev/tty` patches or reconcile sidecars via `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` (Category A allows `--accept-template` only).

## 5. SCIP Egress Sensitivity & Subagent Boundaries
- Indexed SCIP symbols default fail-closed to `local_only` under `cloud_llm` unless a human sets `scip_sensitivity: shareable | public` in Tier-1 `_genesis/constitution.yaml` (sealed by `policy.lock.json`, unconditionally clamped to `local_only` when `policy.lock.json` locks `egress_mode: strictly_local`).
- Sensitive paths (`.env*`, `.git/**`, credentials, private keys, governance/harness dirs) are always clamped to `local_only` at ingest; reverting `_genesis/constitution.yaml` suppresses `cloud_llm` SCIP reads immediately.
- CLI `--sensitivity` is strictly tightening-only; agents and subagents can never escalate above the repository ceiling or exceed the `180s` SCIP sandbox timeout cap.
