---
name: cortex-workflow
description: CORTEX-OS governance workflow for handling PreToolUse/Stop hook denials (EXIT 78/79), ADR-0002 4-Tier scoped access grants via cortex_request_access, staging rules via cortex_teach_rule for human /dev/tty cortex approve, and fixing Tier 1 AST violations without inline suppressions.
---

# CORTEX-OS Governance Workflow

## 1. Zero-Workaround Rule on Hook Denials (`EXIT 78` / `79`)
- When a tool call returns `POLICY_TAMPER_DETECTED` or `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, **STOP IMMEDIATELY**.
- Never attempt Python/Node one-liners, shell redirections, symlinks, patches, or alternative MCP tools to bypass the guard.
- Explain which governance boundary was hit and follow the `ADR-0002` 4-Tier access model below or ask the human user to act in their own terminal.

## 2. `ADR-0002` 4-Tier Scoped Access Grants
- **`TIER1_CORTEX_INVARIANT` (Never Grantable):** `_genesis/**`, `.cortex/**`, `_cortex/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `$CORTEX_HOME/**`, `toolchains.lock.json`, `profiles/**`, and governance/hook configs are strictly immutable to agents.
- **`TIER0_MANAGED_TEMPLATE` (Managed Lifecycle):** Cortex-managed templates (`AGENTS.md`, `profiles/.srt-settings.json`, `.container-use/environment.json`, etc.) are never grantable to agents; ask the human to run `cortex upgrade` in `/dev/tty`.
- **`TIER2_GRANTABLE` (Scoped Human Grants):** For operational repo paths (`.github/workflows/**`, `scripts/**` — excluding Tier-1 `cortex-ci.yml` and `cortex-scip-linux-sandbox.sh`) or bounded local Git writes (`GitLocalWrite`), call MCP `cortex_request_access` to stage a `PROVISIONAL` request, share the returned `request_id` / `cortex grant approve <REQ_ID>` command for human `/dev/tty` approval, and wait.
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
3. Never invoke `cortex approve`, `cortex decide`, `cortex adr`, `cortex grant`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, or `gh pr edit --add-label` from an agent shell tool.

## 4. Loop-Free `Stop` Gate Remediation
- If the `Stop` hook reports `[rule_id] file:line` Tier 1 violations, you receive **at most 1 continuation turn** to remediate the underlying AST or route-guard defect cleanly.
- Fix the code structure directly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.
