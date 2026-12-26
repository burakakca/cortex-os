//! Canonical English governance rule & progressive-disclosure `SKILL.md` templates.
//!
//! Keeps always-loaded rule files compact (`<= 2.4 KB`) while packaging multi-step operational
//! workflows into on-demand `SKILL.md` bundles (`cortex-workflow`, `cortex-adr-and-decisions`,
//! `cortex-diagnostics`).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{
    ensure_real_dir, read_regular_utf8_nofollow, verify_cortex_bin_spec_for_workspace,
    write_regular_nofollow,
};
use crate::harnesses::{BootstrapOptions, HarnessId};
use serde_json::{json, Value};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The 3 canonical progressive-disclosure CORTEX-OS skill bundle directory names.
pub const CORE_SKILL_NAMES: [&str; 3] = [
    "cortex-workflow",
    "cortex-adr-and-decisions",
    "cortex-diagnostics",
];

const CORE_GOVERNANCE_BODY_SOCRATIC: &str = concat!(
    "## Cognitive & Epistemic Gates\n",
    "- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), await approval.\n",
    "- **Unfamiliar Domains (`active_growth`):** Use `cortex_socratic_explain` to bridge `mastery` & SCIP symbols.\n",
    "- **Standing Rules (primary):** Stage rules in any language via `cortex_teach_rule` (`PROVISIONAL`; opt. `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>` (add `--sensitivity shareable` for cloud recall). Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Gates (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is allowed unless `policy.lock.json` sets `git_local_write_policy = \"grant_required\"`.\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** No `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit|health` & `rules lint` OK), or `gh pr edit` labels. Stop on denials (see `cortex-workflow`, `cortex-diagnostics`).\n"
);

const CORE_GOVERNANCE_BODY_LEAN: &str = concat!(
    "## Cognitive & Epistemic Gates (`--profile lean`)\n",
    "- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), await approval.\n",
    "- **Standing Rules (primary):** Stage rules in any language via `cortex_teach_rule` (`PROVISIONAL`; opt. `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>` (add `--sensitivity shareable` for cloud recall). Use `cortex_socratic_explain` only on request. Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Gates (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is allowed unless `policy.lock.json` sets `git_local_write_policy = \"grant_required\"`.\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** No `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit|health` & `rules lint` OK), or `gh pr edit` labels. Stop on denials (see `cortex-workflow`, `cortex-diagnostics`).\n"
);

/// Antigravity runtime boundary clarification covering all 4 runtime directories and RO skills carve-out.
pub const ANTIGRAVITY_RUNTIME_BOUNDARY_NOTE: &str = "- **Antigravity Runtime:** `~/.gemini/antigravity{,-cli,-ide,-acp}/{brain/<convId>/**,mcp/*.json}` (R/W brain; RO `output.txt`, `tasks/*.log`, `mcp/*.json`, `~/.gemini/config/skills/**`); other `~/.gemini/config/**`, `settings.json`, `oauth*` stay denied.\n";

pub const ANTIGRAVITY_AGENTS_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Google Antigravity)\n\n",
    "Follow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):\n\n",
    "## Cognitive & Epistemic Gates\n",
    "- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), await approval.\n",
    "- **Unfamiliar Domains (`active_growth`):** Use `cortex_socratic_explain` to bridge `mastery` & SCIP symbols.\n",
    "- **Standing Rules (primary):** Stage rules in any language via `cortex_teach_rule` (`PROVISIONAL`; opt. `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>` (add `--sensitivity shareable` for cloud recall). Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Gates (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is allowed unless `policy.lock.json` sets `git_local_write_policy = \"grant_required\"`.\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** No `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit|health` & `rules lint` OK), or `gh pr edit` labels. Stop on denials (see `cortex-workflow`, `cortex-diagnostics`).\n",
    "- **Antigravity Runtime:** `~/.gemini/antigravity{,-cli,-ide,-acp}/{brain/<convId>/**,mcp/*.json}` (R/W brain; RO `output.txt`, `tasks/*.log`, `mcp/*.json`, `~/.gemini/config/skills/**`); other `~/.gemini/config/**`, `settings.json`, `oauth*` stay denied.\n"
);

pub const CLAUDE_RULES_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Claude Code)\n\n",
    "Follow these non-negotiable safeguards across Claude Code (`claude`) sessions:\n\n",
    "## Cognitive & Epistemic Gates\n",
    "- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), await approval.\n",
    "- **Unfamiliar Domains (`active_growth`):** Use `cortex_socratic_explain` to bridge `mastery` & SCIP symbols.\n",
    "- **Standing Rules (primary):** Stage rules in any language via `cortex_teach_rule` (`PROVISIONAL`; opt. `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>` (add `--sensitivity shareable` for cloud recall). Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Gates (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is allowed unless `policy.lock.json` sets `git_local_write_policy = \"grant_required\"`.\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** No `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit|health` & `rules lint` OK), or `gh pr edit` labels. Stop on denials (see `cortex-workflow`, `cortex-diagnostics`).\n"
);

pub const CURSOR_RULES_MDC: &str = concat!(
    "---\n",
    "description: CORTEX-OS Workspace Governance, Cognitive Gates & Tamper Prohibitions\n",
    "alwaysApply: true\n",
    "---\n\n",
    "# CORTEX-OS Workspace Governance Rules (Cursor)\n\n",
    "Follow these non-negotiable safeguards across Cursor Agent sessions:\n\n",
    "## Cognitive & Epistemic Gates\n",
    "- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), await approval.\n",
    "- **Unfamiliar Domains (`active_growth`):** Use `cortex_socratic_explain` to bridge `mastery` & SCIP symbols.\n",
    "- **Standing Rules (primary):** Stage rules in any language via `cortex_teach_rule` (`PROVISIONAL`; opt. `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>` (add `--sensitivity shareable` for cloud recall). Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Gates (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is allowed unless `policy.lock.json` sets `git_local_write_policy = \"grant_required\"`.\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** No `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit|health` & `rules lint` OK), or `gh pr edit` labels. Stop on denials (see `cortex-workflow`, `cortex-diagnostics`).\n"
);

const CORE_GOVERNANCE_BODY_GEMINI_SOCRATIC: &str = concat!(
    "## Cognitive & Epistemic Gates\n",
    "- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs), await approval.\n",
    "- **Unfamiliar Domains (`active_growth`):** Use `cortex_socratic_explain` to bridge `mastery` & SCIP symbols.\n",
    "- **Standing Rules (primary):** Stage rules in any language via `cortex_teach_rule` (`PROVISIONAL`; opt. `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>` (add `--sensitivity shareable` for cloud recall). Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Gates (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is allowed unless `policy.lock.json` sets `git_local_write_policy = \"grant_required\"`.\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** No `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit|health` & `rules lint` OK), or `gh pr edit` labels. Stop on denials and ask the human user to run `/dev/tty` governance commands.\n"
);

const CORE_GOVERNANCE_BODY_GEMINI_LEAN: &str = concat!(
    "## Cognitive & Epistemic Gates (`--profile lean`)\n",
    "- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs), await approval.\n",
    "- **Standing Rules (primary):** Stage rules in any language via `cortex_teach_rule` (`PROVISIONAL`; opt. `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>` (add `--sensitivity shareable` for cloud recall). Use `cortex_socratic_explain` only on request. Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Gates (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is allowed unless `policy.lock.json` sets `git_local_write_policy = \"grant_required\"`.\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** No `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit|health` & `rules lint` OK), or `gh pr edit` labels. Stop on denials and ask the human user to run `/dev/tty` governance commands.\n"
);

pub const GEMINI_RULES_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Gemini Legacy Enterprise/Vertex)\n\n",
    "Note: Consumer Gemini CLI retired June 18, 2026 in favor of Google Antigravity (`agy`). Follow these safeguards in legacy enterprise/Vertex `gemini` sessions:\n\n",
    "## Cognitive & Epistemic Gates\n",
    "- **Irreversible (`one_way_door`):** Before arch/schema/auth/trust changes, call `cortex_steelman_challenge`, answer blind spots, draft `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs), await approval.\n",
    "- **Unfamiliar Domains (`active_growth`):** Use `cortex_socratic_explain` to bridge `mastery` & SCIP symbols.\n",
    "- **Standing Rules (primary):** Stage rules in any language via `cortex_teach_rule` (`PROVISIONAL`; opt. `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>` (add `--sensitivity shareable` for cloud recall). Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Gates (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied:** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json` (+ repo-custom tiers), CORTEX (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A & Local Git:** Non-`cortex-ci.yml` `.github/workflows/**` & custom Tier-2A need `cortex_request_access` + `cortex grant approve <ID>`. Local Git (`add|commit|branch|switch -c|stash`) is allowed unless `policy.lock.json` sets `git_local_write_policy = \"grant_required\"`.\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** No `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, mutating `cortex approve|decide|reject|adr|grant|policy|init|bootstrap|upgrade|service|calibrate` (RO `adr lint|audit|health` & `rules lint` OK), or `gh pr edit` labels. Stop on denials and ask the human user to run `/dev/tty` governance commands.\n"
);

pub const SKILL_CORTEX_WORKFLOW_MD: &str = concat!(
    "---\n",
    "name: cortex-workflow\n",
    "description: Handle PreToolUse/Stop denials (EXIT 78/79), 4-Tier access grants, standing-rule & .cortex/rules/*.yml enforces lifecycle, and Tier-1 AST fixes.\n",
    "---\n\n",
    "# CORTEX-OS Governance & Rule Lifecycle Workflow\n\n",
    "## 1. Zero-Workaround Rule on Hook Denials (`EXIT 78` / `79`)\n",
    "- When a tool call returns `POLICY_TAMPER_DETECTED` or `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, **STOP IMMEDIATELY**.\n",
    "- Report which boundary fired, follow the 4-Tier grant model below, or hand off the exact `/dev/tty` command to the human user. Never route around guards via inline scripts, redirections, symlinks, patches, or alternate MCP tools.\n\n",
    "## 2. 4-Tier Scoped Access Grants\n",
    "- **`TIER1_CORTEX_INVARIANT` (Never Grantable):** Workspace governance artifacts (`_genesis/**`, `.cortex/**`, `_cortex/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json`, exact CORTEX files `profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`, and repo-custom `protected_paths_tier1` patterns in `policy.lock.json`) are Tier-1A write-denied / read-allowed (including destructive parent-dir `rm`/`mv` of any strict proper ancestor containing protected children). Tier-1B/1C host governance & secret roots (`$CORTEX_HOME/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`, `.env*`) are read+write denied, except explicit read-only carve-outs for `~/.gemini/config/skills/**` and macOS system SDK/toolchain headers, plus Antigravity runtime dirs `~/.gemini/antigravity{,-cli,-ide,-acp}/{brain/<convId>/**,mcp/*.json}`.\n",
    "- **`TIER0_MANAGED_TEMPLATE` (Managed Lifecycle):** Cortex-managed templates (`AGENTS.md`, `profiles/.srt-settings.json`, `.container-use/environment.json`, etc.) are never grantable to agents; ask the human to run `cortex upgrade` (or `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` for customized Category B/C files) in `/dev/tty`.\n",
    "- **`TIER2_GRANTABLE` (Scoped Human Grants & Workspace-Default Local Git):** For repo-specific `.github/workflows/**` (excluding Tier-1 `cortex-ci.yml`, unless relaxed via `relaxed_default_tier2a_paths`), repo-custom `protected_paths_tier2a` patterns in `policy.lock.json`, or bounded local Git writes (`add`, `commit`, `branch`, flag-free `switch -c <branch>` / `switch --create <branch>`, `stash`; `git switch <existing>` and `git checkout -b` remain Tier-1) when `policy.lock.json` locks `git_local_write_policy = \"grant_required\"` (default `workspace_allowed` permits them without a grant), call MCP `cortex_request_access` to stage a `PROVISIONAL` request, share `request_id` and `/dev/tty` `cortex grant approve <REQ_ID>` (recommend `--ttl 15m` or `--session` when combining edits with `git add`), and wait. Non-secret external host paths default to Tier-3 `hands_off`; generic `profiles/`, `scripts/`, and `toolchains/` application files outside exact CORTEX filenames and repo-custom globs are `NormalWorkspace`.\n",
    "- **`TIER2_SENSITIVE_BREAK_GLASS` (Default-Denied Secrets/Persistence):** Non-CORTEX user secrets (`.env*`, `~/.ssh/*`, `~/.aws/*`, shell rc files) require an explicit single-file ephemeral human break-glass grant (`cortex grant add ... --ack-secret-risk`, short TTL, non-recursive, never `--permanent`).\n\n",
    "## 3. End-to-End Rule Lifecycle (Memory Rule -> Executable CI Rule)\n",
    "### Step 1 — Stage Standing Rules via MCP (Primary Capture, All 6/6 Harnesses)\n",
    "- Whenever the user states, updates, or revokes a standing engineering rule in **any language** (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`), proactively call MCP `cortex_teach_rule` (`title`, `body`, `reversibility`, plus optional `supersedes_uid` and `polarity_hint`: `\"affirmative\"`, `\"negative\"`, or `\"revocation\"`).\n",
    "- Passive `Stop`-hook transcript harvesting is a secondary safety net only (fails closed without `multilingual-e5-small`); always call `cortex_teach_rule` directly.\n",
    "- Inspect any returned `related_candidates` and `adr_unit_conflicts` before handing off to the human.\n\n",
    "### Step 2 — Promote in Human `/dev/tty` (`PROVISIONAL` -> `HUMAN_VERIFIED`)\n",
    "- Share the returned `mutation_id` (and conflicts) for human approval (or bulk review via `cortex inbox`):\n",
    "  ```sh\n",
    "  cortex approve <MUTATION_ID> --sensitivity shareable\n",
    "  ```\n",
    "- Bare `cortex approve <MUTATION_ID>` defaults fail-closed to `sensitivity=local_only`, hiding the rule from `cloud_llm` harnesses and blocking `cortex export-rule` under `cloud_llm`. Add `--supersede <EXISTING_UID>` to atomically deprecate a superseded rule.\n\n",
    "### Step 3 — Promote to Executable CI Rule (`.cortex/rules/*.yml`, Human `/dev/tty` Only)\n",
    "- **Tier-1 Boundary:** `.cortex/rules/**` and `policy.lock.json` are Tier-1 write-denied (`EXIT 78`). Prepare exact YAML diffs and handoffs for the human; never edit rule files or lockfiles directly.\n",
    "- **Scaffold Export:** Human runs `cortex export-rule <RULE_UID>` on a verified (`HUMAN_VERIFIED` or `CONSTITUTIONAL`, non-`local_only` under `cloud_llm`) rule node. Export emits a `PROVISIONAL`, `severity: off` placeholder inheriting `sensitivity:` only so unedited scaffolds never auto-enforce.\n",
    "- **Canonical `enforces:` & Fail-Closed Visibility:**\n",
    "  - Declare `enforces: [ADR-UID]` on each rule (or wrapper-level `enforces:` inherited by child rules; child `enforces: []` clears inherited targets; `<= 32` uppercase UIDs matching `^[A-Z][A-Z0-9_-]{1,63}$`) targeting active `HUMAN_VERIFIED` ADRs or `CONSTITUTIONAL` axioms (never retired or `PROVISIONAL` ADRs).\n",
    "  - Declare explicit or wrapper-inherited `sensitivity: public | shareable` AND `epistemic_status: HUMAN_VERIFIED` (or `CONSTITUTIONAL`) for rules surfaced in `cloud_llm` `adr health`, admin queries, and public `adr site` portals. Omitted, `null`, blank, or contradictory `epistemic_status`/`status` fields fail closed as hidden.\n",
    "  - Effective severity (`effective_yaml_rule_severity` plus monotonic tightening-only `policy.lock.json` `rule_severities`): `error|block|critical|high|deny` -> **`Enforced in CI`** badge; `warning|warn|info|hint|note` -> **`Advisory`** badge; `off|none|disabled` -> excluded.\n",
    "  - Keep existing rule `id:` strings pinned in `policy.lock.json` `rule_severities` unchanged (avoids `POLICY_RULE_MISSING`); update `enforces:` to target the active superseding ADR if a prior ADR is retired.\n",
    "- **Verify & Reseal (Completion Criterion):** Run read-only `cortex rules lint` (and `cortex rules pack list` / `cortex rules pack verify` for packs). Hand off `/dev/tty` `cortex policy reseal` (when `policy.lock.json` exists), then verify `cortex adr health --json` or `cortex lint --health --json` reports `0` errors and zero `RULE_DANGLING_ADR_LINK`, `RULE_ENFORCES_RETIRED_ADR`, `RULE_ENFORCES_PROVISIONAL_ADR`, or `ADR_VERIFIED_BY_MISMATCH` warnings.\n\n",
    "### Agent-Callable vs. Human `/dev/tty`-Only CLI Commands\n",
    "- **Read-Only Agent-Callable:** `cortex lint` (`--health`, `--diff`, `--only adr,rules,policy,health,diff`), `cortex adr new-id` (`--template standard|lightweight`), `cortex adr lint`, `cortex adr audit`, `cortex adr health`, `cortex rules lint`, `cortex rules pack list`, `cortex rules pack verify`, `cortex status`, `cortex doctor` (`--only env|harness|governance|adr`), `cortex ci-check`, and MCP `cortex_adr_health` (preferred in sandboxed shells).\n",
    "- **Human `/dev/tty`-Only (Never Invoke From Agent Shell):** `cortex approve`, `cortex decide`, `cortex inbox`, `cortex export-rule`, `cortex synthesize-rule`, `cortex consolidate`, `cortex adr new|adopt|site|stamp|veto|supersede|amend|review|conflict|revoke|add|update`, `cortex rules pack install|uninstall|sign`, `cortex grant`, `cortex policy`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, `cortex calibrate`, and `gh pr edit --add-label`.\n\n",
    "## 4. Loop-Free `Stop` Gate Remediation\n",
    "- On `[rule_id] file:line` Tier-1 violations, you receive **at most 1 continuation turn** to fix the underlying code cleanly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.\n",
    "- On `[POLICY_TAMPER_DETECTED]` for uncommitted Tier-1/managed files or `*.cortex-merge` sidecars, stop and ask the human to commit `/dev/tty` patches or reconcile sidecars via `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` (Category A allows `--accept-template` only).\n\n",
    "## 5. SCIP Egress Sensitivity & Subagent Boundaries\n",
    "- Indexed SCIP symbols default fail-closed to `local_only` under `cloud_llm` unless a human sets `scip_sensitivity: shareable | public` in Tier-1 `_genesis/constitution.yaml` (sealed by `policy.lock.json`, unconditionally clamped to `local_only` when `policy.lock.json` locks `egress_mode: strictly_local`).\n",
    "- Sensitive paths (`.env*`, `.git/**`, credentials, private keys, governance/harness dirs) are always clamped to `local_only` at ingest; reverting `_genesis/constitution.yaml` suppresses `cloud_llm` SCIP reads immediately.\n",
    "- CLI `--sensitivity` is strictly tightening-only; agents and subagents can never escalate above the repository ceiling or exceed the `180s` SCIP sandbox timeout cap.\n"
);

pub const SKILL_CORTEX_ADR_MD: &str = concat!(
    "---\n",
    "name: cortex-adr-and-decisions\n",
    "description: Draft atomic PROVISIONAL ADRs for one_way_door decisions (steelman, depends_on, amends vs supersedes) and prepare human /dev/tty sealing & review.\n",
    "---\n\n",
    "# CORTEX-OS ADR & Architectural Decision Workflow\n\n",
    "## 1. Draft a `PROVISIONAL` ADR (Ordered Steps)\n",
    "1. **Recall & Steelman:** Call `recall_context` (active decisions, `<revoked_decisions>`, axioms), then call `cortex_steelman_challenge` (`reversibility: \"one_way_door\"`) before coding. Reuse its collision-checked `suggested_adr_uid` (`ADR-YYYYMMDD-<6HEX>`) or run read-only `cortex adr new-id --template standard|lightweight` for a fresh UID + starter skeleton.\n",
    "2. **Write `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md` (`epistemic_status: PROVISIONAL`):**\n",
    "   ```markdown\n",
    "   ---\n",
    "   uid: ADR-YYYYMMDD-<6HEX>\n",
    "   title: \"<Concise Decision Title>\"\n",
    "   node_type: DECISION\n",
    "   reversibility: one_way_door\n",
    "   epistemic_status: PROVISIONAL\n",
    "   sensitivity: shareable\n",
    "   valid_from: YYYY-MM-DD\n",
    "   review_horizon_days: 180\n",
    "   path_globs:\n",
    "     - \"crates/<module>/**\"\n",
    "   risk_tags:\n",
    "     - security\n",
    "     - one_way_door\n",
    "   # Optional: amends: [ADR-YYYY], supersedes: [ADR-YYYY], depends_on: [ADR-YYYY] (amends/depends_on mutually exclusive with supersedes per target UID), exclude_path_globs: [...], assumptions: [...], revisit_if: [...]\n",
    "   ---\n",
    "   ## Context\n",
    "   ## Decision\n",
    "   ## Alternatives Considered\n",
    "   ## Consequences\n",
    "   ## Steelman Coverage\n",
    "   ```\n",
    "   - **Never Modify Sealed `HUMAN_VERIFIED` ADRs** or write `_cortex/decisions/**` (`EXIT 78`). Draft a new `PROVISIONAL` ADR instead.\n",
    "   - **Single-Axis Atomic Scope & Concise Size:** One `one_way_door` decision axis per ADR; target **`400–900` words (`<= 8 KiB` core body excluding YAML frontmatter and `## Steelman Coverage`)**. Follow the **Durable-Contract Principle**: lead `## Decision` with binding invariants, answer applicable Steelman blind spots concisely, and omit raw code dumps, volatile line numbers/file inventories, and obsolete boilerplate bullets (`Scope boundary:`, `Verification contract:`, status lines — sealing status lives solely in YAML frontmatter).\n",
    "   - **Relationships & Recall Scoping:**\n",
    "     - **Narrow Amendment (`amends: [ADR-YYYY]`):** Refine specific clauses while keeping the rest in force; include a `## Relationship to Prior ADRs / Amended Clauses` table (mutually exclusive with `supersedes:` for the same target).\n",
    "     - **Full Supersession (`supersedes: [ADR-YYYY]`):** Use only when retiring an entire prior ADR.\n",
    "     - **Directional Dependency (`depends_on: [ADR-YYYY]`):** Non-cyclic outbound 1-hop `DEPENDS_ON` edge to an active same-namespace `Decision` or `Axiom` (mutually exclusive with `supersedes:` for the same target).\n",
    "     - **Globs:** `path_globs` drives `recall_context`'s `1.25x` boost and domain-RBAC scoping; `exclude_path_globs` is recall-only.\n",
    "   - **Executable Enforcement (`enforces:` vs. `verified_by:`):** Rule-side `enforces: [ADR-UID]` in `.cortex/rules/*.yml` is canonical for CI enforcement and `Enforced in CI` / `Advisory` badges in `adr health` and `adr site` (keeping sealed ADRs immutable as rules evolve). Omit ADR-side `verified_by:` unless a visible non-`off` rule declares matching `enforces:` (otherwise `adr health` warns `ADR_VERIFIED_BY_MISMATCH` or `ADR_DANGLING_LINK`). See `cortex-workflow` for the full rule lifecycle.\n",
    "3. **Audit & Verify (Completion Criterion Before Handoff):**\n",
    "   - Call `cortex_steelman_challenge(draft_adr_path=...)` (or run the `cortex-adr-adversarial-review` MCP prompt).\n",
    "   - Call read-only MCP `cortex_adr_health` (preferred in sandboxed sessions for daemon-backed DB/SCIP/conflict/lifecycle-pin checks) and run read-only `cortex adr lint docs/adr` and `cortex lint --health --json` (plus `cortex adr audit` when `_cortex/adr.lock` exists). Confirm `0` lint errors and zero broken citations or `RULE_*` / `ADR_VERIFIED_BY_MISMATCH` regressions.\n",
    "4. **Hard Stop Before Coding (`one_way_door` Gate):** Present the verified draft and exact human `/dev/tty` sealing command below, then wait for explicit human approval before writing implementation code.\n\n",
    "## 2. Human `/dev/tty` Sealing & Lifecycle Reference\n",
    "Default single-step seal (stamps Markdown and syncs `$CORTEX_HOME/cortex.sqlite`; add `--signer <HANDLE> --sign-key <SSH_KEY>` whenever `_genesis/maintainers.toml` exists; pass `--no-db` strictly for stateless Git-only co-signing; pass `--allow-restamp` only when intentionally re-sealing an active ADR; never pass legacy `--db ~/.cortex/cortex.sqlite`):\n",
    "```sh\n",
    "git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged\n",
    "git add docs/adr/ADR-XXXX-<slug>.md && git commit -m 'docs(adr): seal ADR-XXXX'\n",
    "```\n\n",
    "| Task (Human `/dev/tty` Only) | Exact Command |\n",
    "| :--- | :--- |\n",
    "| Scaffold a draft ADR | `cortex adr new <slug> [--preset standard\\|lightweight] [--title '<TITLE>'] [--sensitivity shareable\\|public\\|local_only]` |\n",
    "| Record non-Markdown decision | `cortex decide --title '<TITLE>' --body '<SUMMARY>' --reversibility one_way_door --sensitivity shareable` |\n",
    "| Narrow amendment provenance | `cortex adr amend ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md --reason '<REASON>'` |\n",
    "| Full supersession edge | `cortex adr supersede ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md` |\n",
    "| Multi-sig co-sign (`cortex_sigs`) | `cortex adr stamp --staged --signer <HANDLE> --sign-key <SSH_KEY>` *(add `--no-db` for stateless PR co-signing)* |\n",
    "| Domain veto (`veto_roles`) | `cortex adr veto docs/adr/ADR-XXXX-<slug>.md --signer <HANDLE> --sign-key <SSH_KEY> --reason '<REASON>'` |\n",
    "| Reaffirm reviewed ADR | `cortex adr review ADR-YYYY --reaffirm` |\n",
    "| Contest / resolve ADR | `cortex adr review ADR-YYYY --contest --reason '<REASON>'` / `cortex adr review ADR-YYYY --resolve-contest --reason '<REASON>'` |\n",
    "| Deprecate via lifecycle ledger | `cortex adr review ADR-YYYY --deprecate --kind superseded_by_evolution --superseded-by ADR-XXXX --reason '<REASON>'` |\n",
    "| Co-sign team lifecycle entry | `cortex adr review ADR-YYYY --co-sign --signer <HANDLE> --sign-key <SSH_KEY>` |\n",
    "| Pin cloned solo ledger | `cortex adr review --import-ledger` *(standalone; takes no `<UID>` or extra flags)* |\n",
    "| Declare / resolve SQLite conflict | `cortex adr conflict ADR-XXXX ADR-YYYY --declare --reason '<REASON>'` / `--resolve --reason '<REASON>'` |\n",
    "| Build static ADR portal | `cortex adr site [--out <DIR>] [--json]` *(stateless solo Markdown renders `UNVERIFIED_STAMP_ONLY`; active rules emit `Enforced in CI` / `Advisory` badges)* |\n\n",
    "- **Agent-Forbidden `cortex adr` Subcommands:** `new`, `adopt`, `site`, `stamp`, `veto`, `supersede`, `amend`, `review`, `conflict`, `revoke`, `add`, `update`.\n",
    "- **Deferred Seal:** Commit an unstamped `PROVISIONAL` ADR only with explicit human approval; `cortex inbox`, `cortex doctor` (`DOC-10`), and `cortex status` surface pending drafts passively.\n"
);

pub const SKILL_CORTEX_DIAGNOSTICS_MD: &str = concat!(
    "---\n",
    "name: cortex-diagnostics\n",
    "description: Troubleshoot CORTEX-OS setups (exit 127, BUILD_HASH_MISMATCH 76, offline daemon, SCIP timeouts/egress, template drift, policy lockfiles, doctor).\n",
    "---\n\n",
    "# CORTEX-OS Diagnostics & Environment Troubleshooting\n\n",
    "## 1. `exit status 127` & `PATH` Shadowing (`DOC-11`)\n",
    "- Never edit `.agents/plugins/cortex-os/hooks.json` or copy binaries into system paths from an agent tool.\n",
    "- Ask the human to install `cortex` onto `PATH` (resolving duplicate `DOC-11` binaries) or pin a workstation binary path, then reload the IDE/CLI:\n",
    "  ```sh\n",
    "  install -m 0755 ./target/release/cortex ~/.local/bin/cortex\n",
    "  cortex init --target all --pin-bin ~/.local/bin/cortex\n",
    "  ```\n",
    "- `--pin-bin` is host-local (`$CORTEX_HOME/upgrades/<ws>/local_prefs.json`); shared team repos should keep `--no-pin-bin` so configs stay `PATH`-resolved.\n\n",
    "## 2. Offline Daemon, `BUILD_HASH_MISMATCH` (`EXIT 76`) & `CORTEX_EMBEDDER`\n",
    "- When `[CORTEX-OS: daemon offline — stateless Git snapshot active]` appears, hooks serve keyword-matched `_genesis/constitution.yaml` axioms and **SSHSIG-signed** `docs/adr/*.md` (requiring `_genesis/maintainers.toml` with valid signatures; solo repos with unsigned ADRs require `cortex serve` for ADR recall), routing verified `_cortex/adr_lifecycle.json` revocations into `<revoked_decisions>`.\n",
    "- Ask the human to start `cortex serve` or install the OS service (`cortex service install` / `cortex service status`), inspect `cortex status`, `cortex lint --json`, or `cortex doctor --only env|harness|governance|adr`, or review pending queues via human-only `cortex inbox`.\n",
    "- **`EXIT 76` (`BUILD_HASH_MISMATCH`):** Structured MCP errors report `stale_side` (`daemon` vs `mcp_client`). Ask the human to run `cortex service restart` AND reload the IDE `cortex mcp-stdio` server; isolate dev builds with `--cortex-home <DIR>` and `--socket <PATH>`.\n",
    "- Set `CORTEX_EMBEDDER=auto|neural|deterministic` to select the embedding backend; `DOC-05` and `cortex status` report `embedder_mode` and `effective_model_id`.\n\n",
    "## 3. Managed Template Drift & Upgrades (`DOC-10`)\n",
    "- Preview and apply non-destructive updates in `/dev/tty` (add `--refresh-service-unit` when switching binary path; `--profile`, `--oss-contributor`/`--no-oss-contributor`, and `--pin-bin`/`--no-pin-bin` persist automatically; `--backup-db` forces an SQLite snapshot):\n",
    "  ```sh\n",
    "  cortex upgrade --dry-run --restart-service\n",
    "  cortex upgrade --restart-service\n",
    "  ```\n",
    "- Reconcile `*.cortex-merge` sidecars via `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` (Category A allows `--accept-template` only). `DOC-10` also lists pending `PROVISIONAL` ADRs.\n\n",
    "## 4. Grants (`DOC-12`), Policy Lockfile (`DOC-13`) & ADR Health (`DOC-14`)\n",
    "- **`DOC-12` (Grants):** Audits `$CORTEX_HOME/grants/` permissions, `grants.key` MAC integrity, expired/overdue standing grants (`> 90d`), and `HEAD`-bound receipts. Maintain in `/dev/tty` via `cortex grant list|review|revoke|prune`.\n",
    "- **`DOC-13` (Policy Lockfile):** Verifies `policy.lock.json` (`1.1`–`1.3`) `BLAKE3` digests across `_genesis/constitution.yaml`, `.cortex/rules/**`, `_genesis/maintainers.toml`, and `.cortex-pack/*.pack`, plus locked axioms, `rule_severities`, egress floors, custom path tiers, and Git/host posture. Manage in `/dev/tty` via `cortex policy show|verify|reseal|protect|relax-default|ci-block-tier2a|external-host|git-local-write|sign`.\n",
    "- **`DOC-14` (ADR & Rule-Enforcement Health):** Advisory (`EXIT 0`) check over `docs/adr/` and `.cortex/rules/**` covering broken stamps, duplicate UIDs, DB sync drift, dead `path_globs`, broken file/SCIP citations, lifecycle ledger state, active `CONFLICTS_WITH`, `enforced_in_ci_adrs`/`advisory_enforced_adrs` badges, and `RULE_DANGLING_ADR_LINK`, `RULE_ENFORCES_RETIRED_ADR`, `RULE_ENFORCES_PROVISIONAL_ADR`, and `ADR_VERIFIED_BY_MISMATCH`. Prefer MCP `cortex_adr_health` in sandboxed agent shells and `cortex adr health --json` / `--strict` in terminals or CI.\n\n",
    "## 5. SCIP Indexing, `DOC-05` & `cloud_llm` Egress Visibility\n",
    "- **`DOC-05` Indexer Probe:** Resolves project indexers on workspace-sanitized `PATH` (stripping `mise/shims`) and probes `rustup` proxies read-only; if absent, run `rustup component add rust-analyzer` (or the ecosystem indexer reported by `DOC-05`).\n",
    "- **macOS Seatbelt & Cold Timeouts (`--timeout`):** Runs offline (`CARGO_NET_OFFLINE=true`), strips `mise/shims`, and preserves warm `SCIP_TARGET_DIR` caches on `EXIT 77` (`timed_out: true`). Retry in `/dev/tty` with `cortex scip index --timeout 600` (humans `1..=1800s`; subagents capped `<= 180s`).\n",
    "- **Hidden SCIP Symbols in `cloud_llm`:** SCIP symbols default fail-closed to `local_only`. Ask the human to set `scip_sensitivity: shareable` (or `public`) in Tier-1 `_genesis/constitution.yaml` (unless `policy.lock.json` locks `egress_mode: strictly_local`) and re-index with `cortex scip index`.\n\n",
    "## 6. Canonical Exit Codes (`DOC-01..DOC-14` & SCIP)\n",
    "- `64`: Shallow clone (`git fetch --unshallow`) or invalid config / `CORTEX_EMBEDDER`.\n",
    "- `71`: Nested macOS Seatbelt detected; run SCIP via `cortex serve`.\n",
    "- `74`: `toolchains.lock.json` `SHA-256` mismatch (`DOC-05`).\n",
    "- `76`: `BUILD_HASH_MISMATCH` / IPC protocol skew — run `cortex service restart` and reload IDE `cortex mcp-stdio`.\n",
    "- `77`: Missing Linux `bwrap`/`OverlayFS` prerequisite (`DOC-03`), or SCIP timeout (retry with `--timeout <SECS>`).\n",
    "- `78`: `POLICY_TAMPER_DETECTED` — symlink/permission tampering, weakened sandbox, `DOC-09` MCP pin mismatch, `DOC-12` grant tamper, `DOC-13` `policy.lock.json` drift, or unauthorized `--sensitivity` relaxation.\n"
);

fn core_body(opts: &BootstrapOptions) -> &'static str {
    if opts.lean_profile {
        CORE_GOVERNANCE_BODY_LEAN
    } else {
        CORE_GOVERNANCE_BODY_SOCRATIC
    }
}

fn core_body_gemini(opts: &BootstrapOptions) -> &'static str {
    if opts.lean_profile {
        CORE_GOVERNANCE_BODY_GEMINI_LEAN
    } else {
        CORE_GOVERNANCE_BODY_GEMINI_SOCRATIC
    }
}

/// Render universal AAIF root `AGENTS.md` (`<= 2.4 KB`, zero YAML frontmatter).
pub fn render_root_agents_md(opts: &BootstrapOptions) -> String {
    format!(
        "# CORTEX-OS Workspace Governance Rules\n\nFollow these non-negotiable safeguards across Google Antigravity (`agy`), Claude Code, Cursor, OpenCode, Pi, Codex, and all AI coding agents in this repository:\n\n{}",
        core_body(opts)
    )
}

/// Render per-harness governance rules Markdown (`<= 2.4 KB`).
pub fn render_harness_rules_md(harness: HarnessId, opts: &BootstrapOptions) -> String {
    let body = core_body(opts);
    match harness {
        HarnessId::Antigravity => format!(
            "# CORTEX-OS Workspace Governance Rules (Google Antigravity)\n\nFollow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):\n\n{body}{ANTIGRAVITY_RUNTIME_BOUNDARY_NOTE}"
        ),
        HarnessId::Claude => format!(
            "# CORTEX-OS Workspace Governance Rules (Claude Code)\n\nFollow these non-negotiable safeguards across Claude Code (`claude`) sessions:\n\n{body}"
        ),
        HarnessId::Cursor => format!(
            "---\ndescription: CORTEX-OS Workspace Governance, Cognitive Gates & Tamper Prohibitions\nalwaysApply: true\n---\n\n# CORTEX-OS Workspace Governance Rules (Cursor)\n\nFollow these non-negotiable safeguards across Cursor Agent sessions:\n\n{body}"
        ),
        HarnessId::GeminiLegacy => format!(
            "# CORTEX-OS Workspace Governance Rules (Gemini Legacy Enterprise/Vertex)\n\nNote: Consumer Gemini CLI retired June 18, 2026 in favor of Google Antigravity (`agy`). Follow these safeguards in legacy enterprise/Vertex `gemini` sessions:\n\n{}",
            core_body_gemini(opts)
        ),
        HarnessId::OpenCode | HarnessId::Pi => render_root_agents_md(opts),
    }
}

/// Look up canonical `SKILL.md` content for one of [`CORE_SKILL_NAMES`].
pub fn render_skill_markdown(skill_name: &str) -> Option<&'static str> {
    match skill_name {
        "cortex-workflow" => Some(SKILL_CORTEX_WORKFLOW_MD),
        "cortex-adr-and-decisions" => Some(SKILL_CORTEX_ADR_MD),
        "cortex-diagnostics" => Some(SKILL_CORTEX_DIAGNOSTICS_MD),
        _ => None,
    }
}

/// Materialize all 3 progressive-disclosure `SKILL.md` files inside `skills_root` via `O_NOFOLLOW`.
pub fn write_progressive_skills_bundle(skills_root: &Path) -> io::Result<Vec<PathBuf>> {
    ensure_real_dir(skills_root)?;
    let mut written = Vec::with_capacity(CORE_SKILL_NAMES.len());
    for name in CORE_SKILL_NAMES {
        if let Some(md) = render_skill_markdown(name) {
            let skill_path = skills_root.join(name).join("SKILL.md");
            write_regular_nofollow(&skill_path, md.as_bytes())?;
            written.push(skill_path);
        }
    }
    Ok(written)
}

/// Materialize all 3 progressive-disclosure `SKILL.md` files inside `skills_root` via `O_NOFOLLOW`,
/// skipping any verified Category C customized skill path listed in `preserve`.
pub(crate) fn write_progressive_skills_bundle_with_preserved(
    workspace_root: &Path,
    skills_root: &Path,
    preserve: &std::collections::HashSet<String>,
) -> io::Result<Vec<PathBuf>> {
    ensure_real_dir(skills_root)?;
    let mut written = Vec::with_capacity(CORE_SKILL_NAMES.len());
    for name in CORE_SKILL_NAMES {
        if let Some(md) = render_skill_markdown(name) {
            let skill_path = skills_root.join(name).join("SKILL.md");
            let rel_opt = skill_path
                .strip_prefix(workspace_root)
                .ok()
                .map(|r| r.to_string_lossy().replace('\\', "/"));
            if rel_opt.as_deref().is_some_and(|r| preserve.contains(r)) {
                continue;
            }
            write_regular_nofollow(&skill_path, md.as_bytes())?;
            written.push(skill_path);
        }
    }
    Ok(written)
}

/// Verify `<skills_root>/cortex-*/SKILL.md` (`O_NOFOLLOW`, `< 24 KB`) if `skills_root` exists.
pub fn verify_progressive_skills_bundle_if_present(
    skills_root: &Path,
    label_prefix: &str,
) -> Result<bool, String> {
    match fs::symlink_metadata(skills_root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("DOC-08 lstat `{label_prefix}` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: DOC-08 `{label_prefix}` must be a non-symlink directory"
            ));
        }
        Ok(_) => {}
    }
    for name in CORE_SKILL_NAMES {
        let sdir = skills_root.join(name);
        if let Ok(dmeta) = fs::symlink_metadata(&sdir) {
            if dmeta.file_type().is_symlink() || !dmeta.file_type().is_dir() {
                return Err(format!(
                    "POLICY_TAMPER_DETECTED: DOC-08 `{label_prefix}/{name}` must be a non-symlink directory"
                ));
            }
            let spath = sdir.join("SKILL.md");
            let label = format!("{label_prefix}/{name}/SKILL.md");
            let raw = read_regular_utf8_nofollow(&spath, 24 * 1024, &label)?;
            if !raw.starts_with("---\n") || !raw.contains(&format!("name: {name}")) {
                return Err(format!("DOC-08 `{label}` missing valid YAML frontmatter"));
            }
        }
    }
    Ok(true)
}

/// Build canonical `mcpServers.cortex-os` JSON (`cloud_llm` fail-closed) respecting `--pin-bin`.
pub fn canonical_mcp_config_json_with_options(opts: &BootstrapOptions) -> io::Result<Value> {
    let bin = opts.resolve_cortex_bin_string()?;
    Ok(json!({
        "mcpServers": {
            "cortex-os": {
                "command": bin,
                "args": ["mcp-stdio"],
                "env": {
                    "CORTEX_EGRESS_MODE": "cloud_llm"
                }
            }
        }
    }))
}

/// Default `mcpServers.cortex-os` JSON (`"command": "cortex"`).
pub fn canonical_mcp_config_json() -> Value {
    canonical_mcp_config_json_with_options(&BootstrapOptions::default())
        .expect("default MCP config JSON")
}

/// Return `true` iff `args` matches the exact allowlisted `cortex mcp-stdio` invocation for
/// `label`. Permits `["mcp-stdio", "--workspace", "${workspaceFolder}"]` exclusively for
/// `.cursor/mcp.json` alongside legacy `["mcp-stdio"]`.
pub(crate) fn is_allowed_cortex_mcp_args(label: &str, args: &[Value]) -> bool {
    if args.len() == 1 && args[0].as_str() == Some("mcp-stdio") {
        return true;
    }
    label == ".cursor/mcp.json"
        && args.len() == 3
        && args[0].as_str() == Some("mcp-stdio")
        && args[1].as_str() == Some("--workspace")
        && args[2].as_str() == Some("${workspaceFolder}")
}

/// Validate `mcpServers.cortex-os` inside a parsed MCP config JSON value (`DOC-08`), optionally
/// enforcing non-workspace containment on pinned binaries against `workspace_root` (`ADR-0018` §2).
pub fn verify_standard_mcp_servers_json_for_workspace(
    val: &Value,
    label: &str,
    workspace_root: Option<&Path>,
) -> Result<(), String> {
    let servers_obj = val
        .get("mcpServers")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("DOC-08 {label} missing `mcpServers` object"))?;
    crate::doctor::mcp_poison::verify_no_duplicate_or_alias_cortex_servers(servers_obj, label)?;
    let cortex_obj = servers_obj
        .get("cortex-os")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("DOC-08 {label} missing `mcpServers.cortex-os` object"))?;
    if label != ".pi/mcp.json"
        && (cortex_obj.contains_key("exposure") || cortex_obj.contains_key("description"))
    {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 {label} `mcpServers.cortex-os` contains Pi-only metadata key"
        ));
    }
    let cmd = cortex_obj
        .get("command")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("DOC-08 {label} missing `mcpServers.cortex-os.command`"))?;
    verify_cortex_bin_spec_for_workspace(cmd, workspace_root)?;
    let args = cortex_obj
        .get("args")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("DOC-08 {label} missing `mcpServers.cortex-os.args` array"))?;
    if !is_allowed_cortex_mcp_args(label, args) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 {label} `mcpServers.cortex-os.args` is not an allowlisted `mcp-stdio` invocation"
        ));
    }
    crate::doctor::mcp_poison::verify_cortex_mcp_env_object(cortex_obj, "env", label)?;
    Ok(())
}

/// Validate `mcpServers.cortex-os` inside a parsed MCP config JSON value (`DOC-08`).
pub fn verify_standard_mcp_servers_json(val: &Value, label: &str) -> Result<(), String> {
    verify_standard_mcp_servers_json_for_workspace(val, label, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v390_six_harness_rules_stay_under_budget_and_elevate_teach_rule_primary() {
        for lean in [false, true] {
            let opts = BootstrapOptions {
                lean_profile: lean,
                ..BootstrapOptions::default()
            };
            let root_md = render_root_agents_md(&opts);
            assert!(
                root_md.len() <= 2400,
                "root AGENTS.md (lean={lean}) exceeded 2400 bytes: {}",
                root_md.len()
            );
            assert!(root_md.contains("cortex_teach_rule"));
            assert!(root_md.contains("supersedes_uid"));
            assert!(root_md.contains("polarity_hint"));
            assert!(root_md.contains("any language"));
            assert!(root_md.contains("--sensitivity shareable"));

            for harness in [
                HarnessId::Antigravity,
                HarnessId::Claude,
                HarnessId::Cursor,
                HarnessId::GeminiLegacy,
                HarnessId::OpenCode,
                HarnessId::Pi,
            ] {
                let md = render_harness_rules_md(harness, &opts);
                assert!(
                    md.len() <= 2300,
                    "{harness:?} rules (lean={lean}) exceeded 2300-byte headroom target (cap 2400): {}",
                    md.len()
                );
                assert!(md.contains("cortex_teach_rule"));
                assert!(md.contains("supersedes_uid"));
                assert!(md.contains("polarity_hint"));
                assert!(md.contains("any language"));
                assert!(md.contains("--sensitivity shareable"));
                assert!(md.contains("toolchains.lock.json"));
                assert!(md.contains("policy.lock.json"));
                assert!(md.contains("|policy|"));
                assert!(md.contains("switch -c"));
                assert!(md.contains("repo-custom tiers"));
                assert!(md.contains("cortex-ci.yml"));
                assert!(md.contains("scip-macos-seatbelt.sb"));
                assert!(md.contains("never edit sealed ADRs"));
                assert!(!md.contains("profiles/**"));
                assert!(!md.contains("scripts/**"));
            }
        }

        for (label, text) in [
            ("ANTIGRAVITY_AGENTS_MD", ANTIGRAVITY_AGENTS_MD),
            ("CLAUDE_RULES_MD", CLAUDE_RULES_MD),
            ("CURSOR_RULES_MDC", CURSOR_RULES_MDC),
            ("GEMINI_RULES_MD", GEMINI_RULES_MD),
        ] {
            assert!(text.len() <= 2300, "{label} exceeded 2300 bytes: {}", text.len());
            assert!(text.contains("cortex_teach_rule"));
            assert!(text.contains("supersedes_uid"));
            assert!(text.contains("polarity_hint"));
            assert!(text.contains("--sensitivity shareable"));
            assert!(text.contains("never edit sealed ADRs"));
            assert!(!text.contains("profiles/**"));
            assert!(!text.contains("scripts/**"));
        }
    }

    #[test]
    fn rule_constants_match_renderers_and_gemini_legacy_has_no_dangling_skill_pointers() {
        let def = BootstrapOptions::default();
        assert_eq!(ANTIGRAVITY_AGENTS_MD, render_harness_rules_md(HarnessId::Antigravity, &def));
        assert_eq!(CLAUDE_RULES_MD, render_harness_rules_md(HarnessId::Claude, &def));
        assert_eq!(CURSOR_RULES_MDC, render_harness_rules_md(HarnessId::Cursor, &def));
        assert_eq!(GEMINI_RULES_MD, render_harness_rules_md(HarnessId::GeminiLegacy, &def));

        // Gemini Legacy installs no `skills/` directory: neither socratic nor lean rules may
        // carry dangling skill pointers, and lean vs socratic must remain distinct for profile inference.
        let gemini_socratic = render_harness_rules_md(HarnessId::GeminiLegacy, &def);
        let gemini_lean = render_harness_rules_md(
            HarnessId::GeminiLegacy,
            &BootstrapOptions {
                lean_profile: true,
                ..def
            },
        );
        assert_ne!(gemini_socratic, gemini_lean);
        for variant in [GEMINI_RULES_MD, gemini_socratic.as_str(), gemini_lean.as_str()] {
            for skill in CORE_SKILL_NAMES {
                assert!(
                    !variant.contains(skill),
                    "Gemini Legacy rules must not contain dangling skill pointer `{skill}`"
                );
            }
        }
    }

    #[test]
    fn skill_frontmatter_descriptions_are_tight_yaml_valid_and_category_c_verified() {
        use crate::harnesses::git_hooks::render_cursor_adr_mdc;
        use crate::upgrade::validators::validate_customized_managed_bytes;

        for name in CORE_SKILL_NAMES {
            let md = render_skill_markdown(name).expect("core skill markdown");
            assert!(
                md.len() <= 24 * 1024,
                "{name} exceeded 24 KiB budget: {} bytes",
                md.len()
            );
            let rel = format!(".agents/plugins/cortex-os/skills/{name}/SKILL.md");
            validate_customized_managed_bytes(&rel, md.as_bytes(), None, None)
                .unwrap_or_else(|e| panic!("Category C validator rejected {rel}: {e:?}"));

            let rest = md.strip_prefix("---\n").expect("YAML frontmatter start");
            let fm = rest.split("\n---\n").next().expect("YAML frontmatter end");
            let desc = fm
                .lines()
                .find_map(|l| l.strip_prefix("description: "))
                .unwrap_or_else(|| panic!("{name} missing `description:` line"));
            assert!(
                desc.len() <= 160,
                "{name} description exceeded 160 chars ({} chars): {desc}",
                desc.len()
            );
            assert!(
                !desc.contains(": "),
                "{name} unquoted YAML description must not contain `: `: {desc}"
            );
        }

        validate_customized_managed_bytes(
            ".cursor/rules/cortex-adr.mdc",
            render_cursor_adr_mdc().as_bytes(),
            None,
            None,
        )
        .expect("CURSOR_ADR_MDC must pass Category C validation");
        validate_customized_managed_bytes(
            ".gemini/GEMINI.md",
            GEMINI_RULES_MD.as_bytes(),
            None,
            None,
        )
        .expect("GEMINI_RULES_MD must pass Category C validation");
    }

    #[test]
    fn v390_cortex_workflow_elevates_teach_rule_across_all_six_harnesses_and_preserves_adr0002() {
        // Complete rule lifecycle + 4-Tier governance invariants on SKILL_CORTEX_WORKFLOW_MD.
        for required in [
            "Antigravity",
            "Claude",
            "Cursor",
            "Gemini CLI",
            "OpenCode",
            "Pi",
            "any language",
            "cortex_teach_rule",
            "supersedes_uid",
            "polarity_hint",
            "\"affirmative\"",
            "\"negative\"",
            "\"revocation\"",
            "related_candidates",
            "adr_unit_conflicts",
            "cortex approve <MUTATION_ID> --sensitivity shareable",
            "sensitivity=local_only",
            "cortex export-rule <RULE_UID>",
            ".cortex/rules/*.yml",
            "enforces: [ADR-UID]",
            "epistemic_status: HUMAN_VERIFIED",
            "Enforced in CI",
            "Advisory",
            "POLICY_RULE_MISSING",
            "cortex rules lint",
            "cortex rules pack list",
            "cortex rules pack verify",
            "cortex policy reseal",
            "RULE_DANGLING_ADR_LINK",
            "RULE_ENFORCES_RETIRED_ADR",
            "RULE_ENFORCES_PROVISIONAL_ADR",
            "ADR_VERIFIED_BY_MISMATCH",
            "cortex adr new-id",
            "--template standard|lightweight",
            "cortex lint",
            "cortex inbox",
            "cortex doctor",
            "cloud_llm",
            "--supersede <EXISTING_UID>",
            "secondary safety net",
            "multilingual-e5-small",
            "POLICY_TAMPER_DETECTED",
            "SUPPRESSION_BYPASS_REQUIRES_APPROVAL",
            "TIER1_CORTEX_INVARIANT",
            "TIER0_MANAGED_TEMPLATE",
            "TIER2_GRANTABLE",
            "TIER2_SENSITIVE_BREAK_GLASS",
            "*.cortex-merge",
            "--ttl 15m",
            "--session",
            "protected_paths_tier1",
            "protected_paths_tier2a",
            "switch -c",
            "`cortex policy`",
            "cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template",
            "scip_sensitivity",
            "strictly_local",
            "180s",
        ] {
            assert!(
                SKILL_CORTEX_WORKFLOW_MD.contains(required),
                "SKILL_CORTEX_WORKFLOW_MD missing required token: {required}"
            );
        }
        for required in [
            "cortex init --target all --pin-bin",
            "cortex lint --json",
            "cortex inbox",
            "--refresh-service-unit",
            "--no-pin-bin",
            "--oss-contributor",
            "--no-oss-contributor",
            "--backup-db",
            "cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template",
            "SSHSIG-signed",
            "_genesis/maintainers.toml",
            "solo repos with unsigned ADRs require `cortex serve`",
            "stale_side",
            "DOC-12",
            "DOC-13",
            "DOC-14",
            "RULE_DANGLING_ADR_LINK",
            "enforced_in_ci_adrs",
        ] {
            assert!(
                SKILL_CORTEX_DIAGNOSTICS_MD.contains(required),
                "SKILL_CORTEX_DIAGNOSTICS_MD missing required token: {required}"
            );
        }

        // Tier-1/Tier-2 alignment (exact CORTEX files, zero blanket profiles/scripts)
        let tier1_line = SKILL_CORTEX_WORKFLOW_MD
            .lines()
            .find(|l| l.contains("TIER1_CORTEX_INVARIANT"))
            .expect("TIER1_CORTEX_INVARIANT line");
        let tier2_line = SKILL_CORTEX_WORKFLOW_MD
            .lines()
            .find(|l| l.contains("TIER2_GRANTABLE"))
            .expect("TIER2_GRANTABLE line");
        assert!(tier1_line.contains("toolchains.lock.json"));
        assert!(tier1_line.contains("profiles/.srt-settings.json"));
        assert!(tier1_line.contains("profiles/scip-macos-seatbelt.sb"));
        assert!(tier1_line.contains("scripts/cortex-scip-linux-sandbox.sh"));
        assert!(tier1_line.contains("scripts/cortex-orchestrate-guard.sh"));
        assert!(tier1_line.contains("scripts/cortex-toolchain-install.sh"));
        assert!(tier1_line.contains(".github/workflows/cortex-ci.yml"));
        assert!(!tier1_line.contains("profiles/**"));
        assert!(!tier2_line.contains("toolchains.lock.json"));
        assert!(!tier2_line.contains("profiles/**"));
        assert!(!tier2_line.contains("scripts/**"));

        // ADR skill structural, MADR skeleton, and safety invariants.
        for required in [
            "Never Modify Sealed `HUMAN_VERIFIED` ADRs",
            "Single-Axis Atomic Scope",
            "Narrow Amendment",
            "Relationship to Prior ADRs / Amended Clauses",
            "1.25x",
            "Durable-Contract Principle",
            "epistemic_status: PROVISIONAL",
            "valid_from: YYYY-MM-DD",
            "review_horizon_days: 180",
            "path_globs",
            "risk_tags",
            "depends_on: [ADR-YYYY]",
            "cortex adr new-id --template standard|lightweight",
            "<= 8 KiB",
            "enforces: [ADR-UID]",
            "ADR_VERIFIED_BY_MISMATCH",
            "UNVERIFIED_STAMP_ONLY",
            "cortex adr new <slug>",
            "cortex adr stamp --staged",
            "--no-db",
            "cortex adr review ADR-YYYY --deprecate",
            "cortex adr review --import-ledger",
            "cortex decide --title '<TITLE>' --body '<SUMMARY>'",
            "cortex_sigs",
            "cortex adr veto",
            "cortex adr supersede",
        ] {
            assert!(
                SKILL_CORTEX_ADR_MD.contains(required),
                "SKILL_CORTEX_ADR_MD missing required token: {required}"
            );
        }
        assert!(
            !SKILL_CORTEX_ADR_MD.contains("- **Lifecycle:**"),
            "SKILL_CORTEX_ADR_MD must not retain retired Lifecycle body boilerplate"
        );
        assert!(
            !SKILL_CORTEX_ADR_MD.contains("cortex adr stamp --staged --db ~/.cortex/cortex.sqlite"),
            "SKILL_CORTEX_ADR_MD must not recommend legacy hardcoded --db default"
        );
        // Verify positive MADR skeleton section order matches `adr_template.rs` and lints clean.
        let p_ctx = SKILL_CORTEX_ADR_MD.find("## Context").unwrap();
        let p_dec = SKILL_CORTEX_ADR_MD.find("## Decision").unwrap();
        let p_alt = SKILL_CORTEX_ADR_MD.find("## Alternatives Considered").unwrap();
        let p_con = SKILL_CORTEX_ADR_MD.find("## Consequences").unwrap();
        let p_stl = SKILL_CORTEX_ADR_MD.find("## Steelman Coverage").unwrap();
        assert!(p_ctx < p_dec && p_dec < p_alt && p_alt < p_con && p_con < p_stl);

        let fence_start = SKILL_CORTEX_ADR_MD
            .find("   ```markdown\n")
            .expect("embedded MADR skeleton start")
            + "   ```markdown\n".len();
        let fence_end = SKILL_CORTEX_ADR_MD[fence_start..]
            .find("   ```\n")
            .expect("embedded MADR skeleton end")
            + fence_start;
        let sample_adr: String = SKILL_CORTEX_ADR_MD[fence_start..fence_end]
            .lines()
            .map(|l| l.strip_prefix("   ").unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n")
            .replace("ADR-YYYYMMDD-<6HEX>", "ADR-20261226-A1B2C3")
            .replace("<Concise Decision Title>", "Sample Architectural Contract")
            .replace("YYYY-MM-DD", "2026-12-26")
            .replace("## Context", "## Context\nBackground constraints.")
            .replace("## Decision", "## Decision\nBinding invariant.")
            .replace("## Alternatives Considered", "## Alternatives Considered\nOption B rejected.")
            .replace("## Consequences", "## Consequences\nTrade-offs accepted.")
            .replace("## Steelman Coverage", "## Steelman Coverage\nBlind spots answered.");
        let lint = cortex_core::lint_adr_markdown(&sample_adr, "docs/adr/ADR-20261226-A1B2C3-sample.md");
        assert!(
            lint.ok && lint.findings.is_empty(),
            "embedded MADR skeleton in SKILL_CORTEX_ADR_MD failed adr lint: {:?}",
            lint.findings
        );
    }

    #[test]
    fn shipped_user_repo_templates_contain_zero_internal_cortex_os_tracking_ids() {
        let forbidden = [
            "ADR-000", "ADR-001", "ADR-002", "DF-01", "DF-314", "/H5", "H8", "H11", "H12",
        ];
        for lean in [false, true] {
            let opts = BootstrapOptions {
                lean_profile: lean,
                ..BootstrapOptions::default()
            };
            let root_md = render_root_agents_md(&opts);
            for tok in forbidden {
                assert!(
                    !root_md.contains(tok),
                    "root AGENTS.md (lean={lean}) leaked internal ID `{tok}`"
                );
            }
            for harness in [
                HarnessId::Antigravity,
                HarnessId::Claude,
                HarnessId::Cursor,
                HarnessId::GeminiLegacy,
                HarnessId::OpenCode,
                HarnessId::Pi,
            ] {
                let md = render_harness_rules_md(harness, &opts);
                for tok in forbidden {
                    assert!(
                        !md.contains(tok),
                        "{harness:?} rules (lean={lean}) leaked internal ID `{tok}`"
                    );
                }
            }
        }
        for (label, text) in [
            ("ANTIGRAVITY_AGENTS_MD", ANTIGRAVITY_AGENTS_MD),
            ("CLAUDE_RULES_MD", CLAUDE_RULES_MD),
            ("CURSOR_RULES_MDC", CURSOR_RULES_MDC),
            ("CURSOR_ADR_MDC", crate::harnesses::git_hooks::CURSOR_ADR_MDC),
            ("GEMINI_RULES_MD", GEMINI_RULES_MD),
            ("SKILL_CORTEX_WORKFLOW_MD", SKILL_CORTEX_WORKFLOW_MD),
            ("SKILL_CORTEX_ADR_MD", SKILL_CORTEX_ADR_MD),
            ("SKILL_CORTEX_DIAGNOSTICS_MD", SKILL_CORTEX_DIAGNOSTICS_MD),
        ] {
            for tok in forbidden {
                assert!(
                    !text.contains(tok),
                    "{label} leaked internal ID `{tok}`"
                );
            }
        }
    }
}
