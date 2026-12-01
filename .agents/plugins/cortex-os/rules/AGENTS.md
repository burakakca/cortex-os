# CORTEX-OS Workspace Governance Rules (Google Antigravity)

Follow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):

## Cognitive & Epistemic Gates
- **Irreversible (`one_way_door`):** Before architecture/schema/auth/trust changes, call MCP `cortex_steelman_challenge`, answer blind spots, draft a `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), and await approval.
- **Unfamiliar Domains (`active_growth`):** Call `cortex_socratic_explain` to bridge `mastery` domains & SCIP symbols.
- **Standing Rules (`cortex_teach_rule`, primary):** Capture rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>`. Never claim `HUMAN_VERIFIED`.

## Tamper, Grants & Suppression Boundaries (`EXIT 78`/`79`/`80`)
- **Tier-1 Write-Denied (Non-Grantable):** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json`, exact CORTEX files (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).
- **Tier-2A Grantable:** Non-`cortex-ci.yml` `.github/workflows/**` & local Git (`add|commit|branch|stash`). Call MCP `cortex_request_access`; share `/dev/tty` `cortex grant approve <REQ_ID>` (`--ttl 15m`/`--session` with `git add`).
- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.
- **Zero Suppressions / CLI:** Never add `// cortex-ignore` / `// ast-grep-ignore`, or run `cortex approve|decide|reject|adr|grant|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` labels. Stop on denials; see `cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`.
- **Antigravity Runtime:** Read/write `~/.gemini/antigravity/brain/<conversationId>/**` (artifacts/scratch/`plan.json`) plus read-only `steps/*/output.txt` and `~/.gemini/antigravity/mcp/*.json` are allowed; `~/.gemini/config/**`, `settings.json`, and `oauth*` remain Tier-1 read/write denied.
