---
name: cortex-workflow
description: CORTEX-OS governance workflow for handling PreToolUse/Stop hook denials (EXIT 78/79), staging rules via cortex_teach_rule for human /dev/tty cortex approve, and fixing Tier 1 AST violations without inline suppressions.
---

# CORTEX-OS Governance Workflow

## 1. Zero-Workaround Rule on Hook Denials (`EXIT 78` / `79`)
- When a tool call returns `POLICY_TAMPER_DETECTED` or `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, **STOP IMMEDIATELY**.
- Never attempt Python/Node one-liners, shell redirections, symlinks, patches, or alternative MCP tools to bypass the guard.
- Explain which governance boundary was hit and ask the human user to perform the change or grant approval (`cortex:policy-approved` / `cortex:suppression-approved` on the PR) in their own terminal.

## 2. Human-in-the-Loop (`HITL`) Rule Promotion
1. Call `cortex_teach_rule` (`title`, `body`, `reversibility`) via MCP to stage the candidate as `PROVISIONAL`.
2. Present the returned `mutation_id` to the user and ask them to run in their interactive terminal:
   ```sh
   cortex approve <MUTATION_ID>
   ```
3. Never invoke `cortex approve`, `cortex decide`, `cortex adr`, `cortex init`, `cortex bootstrap`, or `gh pr edit --add-label` from an agent shell tool.

## 3. Loop-Free `Stop` Gate Remediation
- If the `Stop` hook reports `[rule_id] file:line` Tier 1 violations, you receive **at most 1 continuation turn** to remediate the underlying AST or route-guard defect cleanly.
- Fix the code structure directly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.
