# CORTEX-OS Workspace Governance Rules (Google Antigravity)

Follow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):

## Proactive Cognitive & Epistemic Gates
- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Before coding hard-to-reverse architecture, schema, auth, or trust-boundary changes, call `cortex_steelman_challenge` via `cortex-os` MCP, answer every blind spot, draft a PROVISIONAL ADR in `docs/adr/`, and wait for human approval.
- **Unfamiliar Domains (`active_growth` -> `cortex_socratic_explain`):** Call `cortex_socratic_explain` to anchor unfamiliar or growth-domain explanations to verified `mastery` domains and SCIP symbols.
- **Standing Rules (`cortex_teach_rule`, primary):** Capture persistent rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`) and share `mutation_id` for `/dev/tty` `cortex approve <MUTATION_ID>`. Never claim `HUMAN_VERIFIED`.

## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)
- **Write-Denied Governance:** Never create, modify, move, or delete `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json*`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, or `.container-use/**`.
- **Read+Write-Denied Secrets & Configs:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/config/**`, `~/.gemini/settings.json`, `~/.gemini/oauth*`, `~/.config/opencode/**`, or `~/.pi/**`.
- **Zero Suppressions / Workarounds:** Never add `// cortex-ignore` or `// ast-grep-ignore`, or run `cortex approve|decide|reject|adr|grant|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` approval labels. Use MCP `cortex_request_access` for Tier-2 paths; stop on hook denials and consult `cortex-workflow`, `cortex-adr-and-decisions`, or `cortex-diagnostics`.
- **Antigravity Runtime (`DF-01`/`H5`):** Read/write `~/.gemini/antigravity/brain/<conversationId>/**` (artifacts/scratch/`plan.json`) plus read-only `steps/*/output.txt` and `~/.gemini/antigravity/mcp/*.json` are allowed; `~/.gemini/config/**`, `settings.json`, and `oauth*` remain Tier-1 read/write denied.
