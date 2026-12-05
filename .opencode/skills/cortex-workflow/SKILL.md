---
name: cortex-workflow
description: CORTEX-OS governance workflow for handling PreToolUse/Stop hook denials (EXIT 78/79), 4-Tier scoped access grants (including repo-custom policy.lock.json path tiers and bounded git switch -c) via cortex_request_access, staging rules via cortex_teach_rule for human /dev/tty cortex approve, and fixing Tier 1 AST violations without inline suppressions.
---

# CORTEX-OS Governance Workflow

## 1. Zero-Workaround Rule on Hook Denials (`EXIT 78` / `79`)
- When a tool call returns `POLICY_TAMPER_DETECTED` or `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, **STOP IMMEDIATELY**.
- Never attempt Python/Node one-liners, shell redirections, symlinks, patches, or alternative MCP tools to bypass the guard.
- Explain which governance boundary was hit and follow the 4-Tier scoped access model below or ask the human user to act in their own terminal.

## 2. 4-Tier Scoped Access Grants
- **`TIER1_CORTEX_INVARIANT` (Never Grantable):** `_genesis/**`, `.cortex/**`, `_cortex/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `$CORTEX_HOME/**`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json`, exact CORTEX files (`profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`), repo-custom `protected_paths_tier1` patterns in `policy.lock.json`, and destructive parent-dir ops (`rm`/`mv` of `.github`, `profiles`, `scripts`, or any strict proper ancestor containing protected children) are strictly immutable to agents (custom repo Tier-1 paths stay readable unless listed as secrets).
- **`TIER0_MANAGED_TEMPLATE` (Managed Lifecycle):** Cortex-managed templates (`AGENTS.md`, `profiles/.srt-settings.json`, `.container-use/environment.json`, etc.) are never grantable to agents; ask the human to run `cortex upgrade` (or `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` for customized Category B/C files) in `/dev/tty`.
- **`TIER2_GRANTABLE` (Scoped Human Grants):** For repo-specific `.github/workflows/**` (excluding Tier-1 `cortex-ci.yml`, unless explicitly relaxed via `relaxed_default_tier2a_paths`), repo-custom `protected_paths_tier2a` patterns in `policy.lock.json`, non-secret external host paths, or bounded local Git writes (`GitLocalWrite`: `add`, `commit`, `branch`, flag-free `switch -c <branch>` / `switch --create <branch>`, `stash`; note `git switch <existing>` and `git checkout -b` remain Tier-1), proactively call MCP `cortex_request_access` to stage a `PROVISIONAL` request, share the returned `request_id` and `/dev/tty` `cortex grant approve <REQ_ID>` command (recommend `--ttl 15m` or `--session` when combining edits with `git add` instead of single-use `--once`), and wait. Generic `profiles/`, `scripts/`, and `toolchains/` application files outside exact CORTEX filenames and repo-custom `policy.lock.json` globs are `NormalWorkspace`.
- **`TIER2_SENSITIVE_BREAK_GLASS` (Default-Denied Secrets/Persistence):** Non-CORTEX user secrets (`.env*`, `~/.ssh/*`, `~/.aws/*`, shell rc files) are default-denied; only an explicit single-file ephemeral human break-glass grant (`cortex grant add ... --ack-secret-risk`, short TTL, non-recursive, never `--permanent`) can authorize read/write.

## 3. Human-in-the-Loop (`HITL`) Rule Capture & Promotion
- **Primary Capture Channel (All 6/6 Harnesses):** Whenever the user states a standing engineering rule or updates/revokes an existing one in **any language**, proactively call MCP `cortex_teach_rule` (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`).
- **Passive `Stop`-Hook Safety Net Only:** Passive transcript harvesting acts only as a secondary safety net on supported harnesses and fails closed when real `multilingual-e5-small` weights are unavailable; never rely on passive hooks instead of calling `cortex_teach_rule`.
1. Call MCP `cortex_teach_rule` (`title`, `body`, `reversibility`, plus optional `supersedes_uid` and `polarity_hint` — `"affirmative"`, `"negative"`, or `"revocation"` — when replacing or revoking an existing rule) to stage the candidate as `PROVISIONAL` and inspect any returned `related_candidates`.
2. Present the returned `mutation_id` (and any conflicting `related_candidates`) to the user and ask them to run in their interactive terminal:
   ```sh
   cortex approve <MUTATION_ID>
   ```
   (Pass `--supersede <EXISTING_UID>` if the user chooses to atomically deprecate a conflicting verified rule during approval.)
3. Never invoke `cortex approve`, `cortex decide`, `cortex adr`, `cortex grant`, `cortex policy`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, or `gh pr edit --add-label` from an agent shell tool.

## 4. Loop-Free `Stop` Gate Remediation
- If the `Stop` hook reports `[rule_id] file:line` Tier 1 violations, you receive **at most 1 continuation turn** to remediate the underlying AST or route-guard defect cleanly.
- If the `Stop` hook reports ONLY `[POLICY_TAMPER_DETECTED]` on uncommitted Tier-1/managed files or `*.cortex-merge` sidecars, do **NOT** touch those files — ask the human operator to commit `/dev/tty` patches or reconcile any `*.cortex-merge` sidecars via `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` (Category A security files allow `--accept-template` only).
- Fix code structure directly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.

## 5. SCIP Egress Sensitivity & Subagent Boundaries
- **Fail-Closed `local_only` Default:** Indexed SCIP symbols default to `local_only` and remain hidden under `cloud_llm` harnesses unless a human operator explicitly opts the repository in via Tier-1 `_genesis/constitution.yaml` (`scip_sensitivity: shareable | public`, sealed by `policy.lock.json` when present and unconditionally overridden to `local_only` whenever `policy.lock.json` locks `egress_mode: strictly_local`).
- **Secret Clamping & Instant Revocation:** Sensitive paths (`.env*`, `.git/**`, credentials, private keys, and governance/harness directories) are always clamped to `local_only` at ingest; reverting `_genesis/constitution.yaml` to `local_only` immediately suppresses `cloud_llm` SCIP reads without waiting for re-indexing.
- **Non-Escalatable Limits:** CLI `--sensitivity` is strictly tightening-only (never relaxes above the human repository ceiling); agents and subagents can never escalate SCIP visibility above the repository ceiling or exceed the `180s` SCIP sandbox timeout cap.
