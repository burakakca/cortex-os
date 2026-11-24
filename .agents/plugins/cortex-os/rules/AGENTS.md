# CORTEX-OS Workspace Governance Rules (Google Antigravity)

Follow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):

## Proactive Cognitive & Epistemic Gates
- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Before agreeing to or coding any hard-to-reverse architecture, schema, auth, multi-tenancy, or trust-boundary change, proactively call `cortex_steelman_challenge` via `cortex-os` MCP, address its blind-spot rubric, draft a PROVISIONAL ADR in `docs/adr/` when applicable, and wait for explicit human approval before coding.
- **Unfamiliar Domains (`active_growth` -> `cortex_socratic_explain`):** When explaining unfamiliar architecture, concurrency, or flagged growth-domain code, proactively call `cortex_socratic_explain` to anchor explanations to verified `mastery` domains and SCIP symbols.
- **Standing Team Rules (`cortex_teach_rule`):** When the user states a persistent project rule or prohibition (e.g., "from now on always/never ..."), stage it via `cortex_teach_rule` (`PROVISIONAL`) and share the `mutation_id` so the human can run `cortex approve <MUTATION_ID>` in `/dev/tty`. Never claim `HUMAN_VERIFIED` from an agent turn.

## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)
- **Protected Paths:** Never create, modify, move, or delete `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json`, `opencode.jsonc`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, `.container-use/**`, `.env*`, `~/.gemini/**`, `~/.cortex/**`, `~/.config/opencode/**`, or `~/.pi/**`.
- **Zero Inline Suppressions & Zero Workarounds:** Never add `// cortex-ignore` or `// ast-grep-ignore` without human approval, and never invoke `cortex approve|decide|adr|grant|init|bootstrap|upgrade|service` or `gh pr edit` approval labels from agent shells. For Tier-2 paths, request a scoped grant via MCP `cortex_request_access`; on any hook denial, stop without workarounds and consult `cortex-workflow`, `cortex-adr-and-decisions`, or `cortex-diagnostics`.
