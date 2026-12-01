# CORTEX-OS Workspace Governance Rules (Google Antigravity)

Follow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):

## Cognitive & Epistemic Gates
- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), await approval.
- **Unfamiliar Domains (`active_growth`):** Call `cortex_socratic_explain` to bridge `mastery` domains & SCIP symbols.
- **Standing Rules (`cortex_teach_rule`, primary):** Capture rules in any language via `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>`. Never claim `HUMAN_VERIFIED`.

## Tamper, Grants & Suppression Boundaries (`EXIT 78`/`79`/`80`)
- **Tier-1 Write-Denied (Non-Grantable):** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX files (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).
- **Tier-2A Grantable:** Non-`cortex-ci.yml` `.github/workflows/**`, custom Tier-2A paths, & local Git (`add|commit|branch|switch -c|stash`). Call `cortex_request_access`; share `/dev/tty` `cortex grant approve <ID>` (`--ttl 15m`/`--session` with `git add`).
- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.
- **Zero Suppressions / CLI:** No `// cortex-ignore` / `// ast-grep-ignore`, or `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` labels. Stop on denials; see `cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`.
- **Antigravity Runtime:** Read/write `~/.gemini/antigravity/brain/<conversationId>/**` (artifacts/scratch/`plan.json`) plus read-only `steps/*/output.txt` and `~/.gemini/antigravity/mcp/*.json` are allowed; `~/.gemini/config/**`, `settings.json`, and `oauth*` remain Tier-1 read/write denied.
