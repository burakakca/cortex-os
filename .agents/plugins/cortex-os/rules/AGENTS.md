# CORTEX-OS Workspace Governance Rules (Google Antigravity)

Follow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):

## Cognitive & Epistemic Gates
- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), await approval.
- **Unfamiliar Domains (`active_growth`):** Call `cortex_socratic_explain` to bridge `mastery` domains & SCIP symbols.
- **Standing Rules (`cortex_teach_rule`, primary):** Capture rules in any language via `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>`. Never claim `HUMAN_VERIFIED`.

## Tamper, Grants & Suppression Boundaries (`EXIT 78`/`79`/`80`)
- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX files (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).
- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is workspace-allowed unless `policy.lock.json` locks `git_local_write_policy = "grant_required"`.
- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.
- **Zero Suppressions / CLI:** No `// cortex-ignore` / `// ast-grep-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit` & `rules lint` OK), or `gh pr edit` labels. Stop on denials; see `cortex-workflow` & `cortex-diagnostics`.
- **Antigravity Runtime:** `~/.gemini/antigravity{,-cli,-ide,-acp}/{brain/<convId>/**,mcp/*.json}` (R/W brain; RO `output.txt`, `tasks/*.log`, `mcp/*.json`, `~/.gemini/config/skills/**`); other `~/.gemini/config/**`, `settings.json`, `oauth*` stay denied.
