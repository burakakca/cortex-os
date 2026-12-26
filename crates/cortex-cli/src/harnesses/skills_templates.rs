//! Canonical English governance rule & progressive-disclosure `SKILL.md` templates (`D4`, `D8`, `D12`, `D13`).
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

pub const GEMINI_RULES_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Gemini Legacy Enterprise/Vertex)\n\n",
    "Note: Consumer Gemini CLI retired June 18, 2026 in favor of Google Antigravity (`agy`). Follow these safeguards in legacy enterprise/Vertex `gemini` sessions:\n\n",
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

pub const SKILL_CORTEX_WORKFLOW_MD: &str = concat!(
    "---\n",
    "name: cortex-workflow\n",
    "description: CORTEX-OS governance workflow for handling PreToolUse/Stop hook denials (EXIT 78/79), 4-Tier scoped access grants (including repo-custom policy.lock.json path tiers and bounded git switch -c) via cortex_request_access, staging rules via cortex_teach_rule for human /dev/tty cortex approve, and fixing Tier 1 AST violations without inline suppressions.\n",
    "---\n\n",
    "# CORTEX-OS Governance Workflow\n\n",
    "## 1. Zero-Workaround Rule on Hook Denials (`EXIT 78` / `79`)\n",
    "- When a tool call returns `POLICY_TAMPER_DETECTED` or `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, **STOP IMMEDIATELY**.\n",
    "- Never attempt Python/Node one-liners, shell redirections, symlinks, patches, or alternative MCP tools to bypass the guard.\n",
    "- Explain which governance boundary was hit and follow the 4-Tier scoped access model below or ask the human user to act in their own terminal.\n\n",
    "## 2. 4-Tier Scoped Access Grants\n",
    "- **`TIER1_CORTEX_INVARIANT` (Never Grantable):** Workspace governance artifacts (`_genesis/**`, `.cortex/**`, `_cortex/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json`, exact CORTEX files `profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`, and repo-custom `protected_paths_tier1` patterns in `policy.lock.json`) are Tier-1A write-denied / read-allowed (including destructive parent-dir `rm`/`mv` of any strict proper ancestor containing protected children). Tier-1B/1C host governance & secret roots (`$CORTEX_HOME/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`, `.env*`) are read+write denied, except explicit read-only carve-outs for `~/.gemini/config/skills/**` and macOS system SDK/toolchain headers, plus Antigravity runtime dirs `~/.gemini/antigravity{,-cli,-ide,-acp}/{brain/<convId>/**,mcp/*.json}`.\n",
    "- **`TIER0_MANAGED_TEMPLATE` (Managed Lifecycle):** Cortex-managed templates (`AGENTS.md`, `profiles/.srt-settings.json`, `.container-use/environment.json`, etc.) are never grantable to agents; ask the human to run `cortex upgrade` (or `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` for customized Category B/C files) in `/dev/tty`.\n",
    "- **`TIER2_GRANTABLE` (Scoped Human Grants & Workspace-Default Local Git):** For repo-specific `.github/workflows/**` (excluding Tier-1 `cortex-ci.yml`, unless explicitly relaxed via `relaxed_default_tier2a_paths`), repo-custom `protected_paths_tier2a` patterns in `policy.lock.json`, or bounded local Git writes (`GitLocalWrite`: `add`, `commit`, `branch`, flag-free `switch -c <branch>` / `switch --create <branch>`, `stash`; note `git switch <existing>` and `git checkout -b` remain Tier-1) when `policy.lock.json` locks `git_local_write_policy = \"grant_required\"` (by default `git_local_write_policy = \"workspace_allowed\"` permits these reversible local Git commands without a grant), proactively call MCP `cortex_request_access` to stage a `PROVISIONAL` request, share the returned `request_id` and `/dev/tty` `cortex grant approve <REQ_ID>` command (recommend `--ttl 15m` or `--session` when combining edits with `git add` instead of single-use `--once`), and wait. Non-secret external host paths outside the workspace default to Tier-3 hands-off (`external_host_policy = \"hands_off\"`, delegated to the harness/OS sandbox unless `policy.lock.json` locks `\"strict_grant_required\"`). Generic `profiles/`, `scripts/`, and `toolchains/` application files outside exact CORTEX filenames and repo-custom `policy.lock.json` globs are `NormalWorkspace`.\n",
    "- **`TIER2_SENSITIVE_BREAK_GLASS` (Default-Denied Secrets/Persistence):** Non-CORTEX user secrets (`.env*`, `~/.ssh/*`, `~/.aws/*`, shell rc files) are default-denied; only an explicit single-file ephemeral human break-glass grant (`cortex grant add ... --ack-secret-risk`, short TTL, non-recursive, never `--permanent`) can authorize read/write.\n\n",
    "## 3. Human-in-the-Loop (`HITL`) Rule Capture & Promotion\n",
    "- **Primary Capture Channel (All 6/6 Harnesses):** Whenever the user states a standing engineering rule or updates/revokes an existing one in **any language**, proactively call MCP `cortex_teach_rule` (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`).\n",
    "- **Passive `Stop`-Hook Safety Net Only:** Passive transcript harvesting acts only as a secondary safety net on supported harnesses and fails closed when real `multilingual-e5-small` weights are unavailable; never rely on passive hooks instead of calling `cortex_teach_rule`.\n",
    "1. Call MCP `cortex_teach_rule` (`title`, `body`, `reversibility`, plus optional `supersedes_uid` and `polarity_hint` — `\"affirmative\"`, `\"negative\"`, or `\"revocation\"` — when replacing or revoking an existing rule) to stage the candidate as `PROVISIONAL` and inspect any returned `related_candidates` and `adr_unit_conflicts`.\n",
    "2. Present the returned `mutation_id` (and any conflicting `related_candidates` or active-ADR `adr_unit_conflicts`) to the user and ask them to run in their interactive terminal (or review all pending items at once via `cortex inbox`):\n",
    "   ```sh\n   cortex approve <MUTATION_ID> --sensitivity shareable\n   ```\n",
    "   (`cortex approve <MUTATION_ID>` defaults fail-closed to `sensitivity=local_only`, which hides the rule from default `cloud_llm` harnesses; pass `--sensitivity shareable` or `public` when cloud-harness agents should recall it, and `--supersede <EXISTING_UID>` to atomically deprecate a conflicting verified rule during approval.)\n",
    "3. Never invoke mutating or human-only governance CLI commands (`cortex approve`, `cortex decide`, `cortex inbox`, `cortex adr stamp|veto|supersede|amend|review|conflict|revoke|add|update`, `cortex grant`, `cortex policy`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, `cortex calibrate`, or `gh pr edit --add-label`) from an agent shell tool. Read-only inspection commands (`cortex lint`, `cortex lint --health`, `cortex lint --diff`, `cortex lint --only adr,rules,policy,health,diff`, `cortex adr new-id`, `cortex adr lint`, `cortex adr audit`, `cortex adr health`, `cortex rules lint`, `cortex rules pack verify`, `cortex status`, `cortex doctor`, `cortex doctor --only env|harness|governance|adr`, `cortex ci-check`) and read-only MCP `cortex_adr_health` (preferred in sandboxed shells for full daemon-backed DB/SCIP/lifecycle-pin checks) are agent-callable.\n\n",
    "## 4. Loop-Free `Stop` Gate Remediation\n",
    "- If the `Stop` hook reports `[rule_id] file:line` Tier 1 violations, you receive **at most 1 continuation turn** to remediate the underlying AST or route-guard defect cleanly.\n",
    "- If the `Stop` hook reports ONLY `[POLICY_TAMPER_DETECTED]` on uncommitted Tier-1/managed files or `*.cortex-merge` sidecars, do **NOT** touch those files — ask the human operator to commit `/dev/tty` patches or reconcile any `*.cortex-merge` sidecars via `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` (Category A security files allow `--accept-template` only).\n",
    "- Fix code structure directly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.\n\n",
    "## 5. SCIP Egress Sensitivity & Subagent Boundaries\n",
    "- **Fail-Closed `local_only` Default:** Indexed SCIP symbols default to `local_only` and remain hidden under `cloud_llm` harnesses unless a human operator explicitly opts the repository in via Tier-1 `_genesis/constitution.yaml` (`scip_sensitivity: shareable | public`, sealed by `policy.lock.json` when present and unconditionally overridden to `local_only` whenever `policy.lock.json` locks `egress_mode: strictly_local`).\n",
    "- **Secret Clamping & Instant Revocation:** Sensitive paths (`.env*`, `.git/**`, credentials, private keys, and governance/harness directories) are always clamped to `local_only` at ingest; reverting `_genesis/constitution.yaml` to `local_only` immediately suppresses `cloud_llm` SCIP reads without waiting for re-indexing.\n",
    "- **Non-Escalatable Limits:** CLI `--sensitivity` is strictly tightening-only (never relaxes above the human repository ceiling); agents and subagents can never escalate SCIP visibility above the repository ceiling or exceed the `180s` SCIP sandbox timeout cap.\n"
);

pub const SKILL_CORTEX_ADR_MD: &str = concat!(
    "---\n",
    "name: cortex-adr-and-decisions\n",
    "description: Workflow for irreversible (one_way_door) architectural decisions, running cortex_steelman_challenge, drafting atomic PROVISIONAL ADRs in docs/adr/ without modifying sealed HUMAN_VERIFIED ADRs, distinguishing narrow amendment from full supersession, and preparing human /dev/tty cortex decide and cortex adr stamp/veto/supersede/amend/review/conflict commands.\n",
    "---\n\n",
    "# CORTEX-OS ADR & Architectural Decision Workflow\n\n",
    "## 1. Pre-Decision Recall & Steelman Gate\n",
    "1. Call `recall_context` with the subsystem/topic to inspect active `HUMAN_VERIFIED` / `CONSTITUTIONAL` rules and `<revoked_decisions>`.\n",
    "2. For any `one_way_door` decision (schema, auth, cryptography, public API, multi-tenancy), call `cortex_steelman_challenge` FIRST, address every applicable returned blind spot concisely (marking non-applicable generic rubric slots N/A in one clause rather than inflating ADR prose; evaluating both active invariants and any overdue, contested, or drifted precedents), and reuse its collision-checked `suggested_adr_uid` (`ADR-YYYYMMDD-<6HEX>`) when drafting a new ADR.\n",
    "3. After drafting a `PROVISIONAL` ADR under `docs/adr/<leaf>.md`, pass `draft_adr_path` to `cortex_steelman_challenge` (or invoke the `cortex-adr-adversarial-review` MCP prompt in an unprimed review pass) to audit declared `amends:`/`supersedes:` targets, protected-path globs, unit conflicts, and lint hygiene before human `/dev/tty` sealing.\n\n",
    "## 2. Sealed-ADR Immutability, Atomic Scope & Durable-Contract Hygiene\n",
    "- **Never Modify Sealed `HUMAN_VERIFIED` ADRs:** Already-sealed ADRs (`epistemic_status: HUMAN_VERIFIED` with `stamped_blake3` / `cortex_sig`) are append-only historical records. Never edit a sealed ADR's body or bound frontmatter (`path_globs`, `risk_tags`) to \"update\" it; draft a new `PROVISIONAL` ADR (`docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md`) instead.\n",
    "- **Collision-Safe ADR Identity (`ADR-YYYYMMDD-<6HEX>`):** For new ADRs, use `suggested_adr_uid` returned by `cortex_steelman_challenge` or run read-only `cortex adr new-id` so parallel branches and `git worktree`s never collide on sequential numbers. Existing `ADR-XXXX` UIDs remain valid indefinitely.\n",
    "- **Single-Axis Atomic Scope (`one_way_door` Only):** Scope each ADR to one irreversible (`one_way_door`) decision axis. Never bundle unrelated features, multiple release themes, or reversible (`two_way_door`) tweaks into an umbrella ADR.\n",
    "- **Explicit `path_globs`, `risk_tags` & Optional Epistemic Metadata:** Declare targeted `path_globs` in YAML frontmatter (enabling `recall_context`'s `1.25x` path-scope boost and domain-RBAC scoping) alongside accurate `risk_tags` (e.g., `security`, `governance`, `one_way_door`). Optional signed frontmatter fields include `amends: [ADR-YYYY]`, `assumptions: [...]`, `revisit_if: [...]`, `exclude_path_globs: [...]` (strictly recall-only; never narrows RBAC), and `verified_by: [<rule_id>]`.\n",
    "- **Durable-Contract Principle:** Write ADRs as timeless, repo-agnostic architectural contracts. Omit volatile source line numbers, scratch/plan/board/dogfood IDs, implementation task checklists, and one-off sealing shell commands from ADR body prose.\n",
    "- **Concise Decision-Contract Target (`400–900` Words, `<= 8 KiB` Body):** Keep ADR bodies (excluding YAML frontmatter and `## Steelman Coverage`) to ~`400–900` words (`<= 8 KiB`) in crisp MADR structure (`## Context`, `## Decision`, `## Consequences`, `## Alternatives Considered` with brief Pros/Cons, and `## Steelman Coverage` answering only applicable blind spots). Lead `## Decision` with the binding architectural contract so recall surfaces it immediately; omit `Scope boundary:` / `Verification contract:` boilerplate bullets, internal helper/module inventories, and raw source code snippets (keep deep design-doc prose in `docs/`).\n",
    "- **Never Write `_cortex/decisions/**`:** Protected by `EXIT 78`. Create `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md` with `epistemic_status: \"PROVISIONAL\"` in YAML frontmatter. Track sealing status strictly via YAML frontmatter using `- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).` — never hardcode `- **Status:** Provisional` in body prose (`cortex adr lint` flags stale status prose and missing sections as non-blocking `[WARN]` hints).\n",
    "- **Agent-Callable Read-Only Verification:** Agents can call read-only MCP `cortex_adr_health` (preferred in sandboxed sessions for full daemon-backed SQLite sync, fresh SCIP symbol drift, active `CONFLICTS_WITH`, and verified solo lifecycle pin checks when `$CORTEX_HOME` is sandbox-restricted; degrades cleanly to zero-DB offline checks when `cortex serve` is offline) and run unified read-only `cortex lint --health --json` (or `cortex lint --only adr,health`), `cortex adr new-id` (or `cortex adr new-id --json` to mint a collision-safe UID), `cortex adr lint docs/adr` (to verify frontmatter schema, durable-contract hygiene, and Trojan-Source safety), `cortex adr health` (or `cortex adr health --json` / `--strict` to detect dead `path_globs`, broken file/symbol citations, review-horizon/churn staleness, sync drift, contested/invalid lifecycle ledger state, active `CONFLICTS_WITH` edges, and decision unit conflicts), and `cortex adr audit` (when `_cortex/adr.lock` exists) before stopping for human `/dev/tty` sealing. Mutating `cortex adr stamp|veto|supersede|amend|review|conflict|revoke|add|update` remain human `/dev/tty`-only.\n",
    "- **Hard Stop Before Coding (`one_way_door` Gate):** After drafting `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md` (`PROVISIONAL`), **STOP** and obtain explicit human approval before writing implementation code. Unstamped `PROVISIONAL` ADRs are intentionally ignored by stateless recall and `md_sync` until sealed by a human.\n\n",
    "## 3. Full Supersession vs. Narrow Amendment\n",
    "- **Narrow Amendment (Refining Specific Clauses):** When modifying or narrowing specific clauses of prior ADR(s) while keeping the rest of those ADR(s) in force, **omit** `supersedes:` in YAML frontmatter, declare `amends: [ADR-YYYY]` (non-deprecating provenance surfaced via `amended_by` in recall; mutually exclusive with `supersedes:`), include a `## Relationship to Prior ADRs / Amended Clauses` table mapping each amended clause vs. clauses remaining in force, and list targeted `path_globs` so `recall_context` boosts the amending ADR. Humans can also record or update amendment provenance via `/dev/tty`:\n",
    "  ```sh\n",
    "  cortex adr amend ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md --reason '<REASON>'\n",
    "  ```\n",
    "- **Full Supersession (`cortex adr supersede`):** Set `supersedes: [ADR-YYYY]` in frontmatter and record SQLite `SUPERSEDES` edges **ONLY** when retiring/replacing the entire prior ADR (prefer `cortex adr review ADR-YYYY --deprecate` to deprecate an obsolete ADR durably via the signed lifecycle ledger):\n",
    "  ```sh\n",
    "  cortex adr supersede ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md\n",
    "  ```\n\n",
    "## 4. Git Lifecycle, Multi-Sig Co-Signing (`cortex_sigs`) & Veto\n",
    "- **Immediate Seal (default):** Recommend single-step stamping via `cortex adr stamp --staged` (stamps Markdown frontmatter AND syncs `$CORTEX_HOME/cortex.sqlite` / `~/.cortex/cortex.sqlite` in one command after `/dev/tty` Pre-Seal Review Card + PIN; pass `--db <PATH>` only for a custom SQLite path, and `--signer <HANDLE> --sign-key <SSH_KEY>` whenever `_genesis/maintainers.toml` is present — unsigned `/dev/tty` never satisfies quorum when `maintainers.toml` exists, even at quorum 1):\n",
    "  ```sh\n",
    "  git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged\n",
    "  git add docs/adr/ADR-XXXX-<slug>.md && git commit -m 'docs(adr): seal ADR-XXXX'\n",
    "  ```\n",
    "  Note: `cortex adr stamp --staged` only inspects staged ADR files, skips untracked/unstaged files, and fails closed (`ADR_UID_COLLISION:`) if a modified draft collides with an existing sealed or revoked UID (human operators pass `--allow-restamp` only when intentionally re-sealing an active `HUMAN_VERIFIED` ADR). Pass `--no-db` strictly for stateless Git-only co-signing without a local SQLite database (`StatelessZeroDb`, `0` SQLite opens; requires `--signer` + `--sign-key` in team repos and skips online daemon sync until synced without `--no-db`). Reserve `cortex decide --title '<TITLE>' --body '<SUMMARY>' --reversibility one_way_door --sensitivity shareable` (single-quoted so shell backticks/variables never expand) for non-Markdown decisions.\n",
    "- **Multi-Sig Co-Signing (`cortex_sigs`):** Additional maintainers co-sign an unchanged ADR by running `cortex adr stamp --staged --signer <HANDLE> --sign-key <SSH_KEY>` (or add `--no-db` for stateless Git-only PR co-signing without a local DB), which preserves existing valid signatures and idempotently upserts their entry in `cortex_sigs`. Modifying the body or bound frontmatter (`path_globs`, `risk_tags`) atomically clears stale signatures.\n",
    "- **Domain Veto (`cortex adr veto`):** Active, scope-eligible maintainers in an applicable policy's `veto_roles` can record a domain-separated `cortex-adr-veto-v1` veto (deny-overrides-allow):\n",
    "  ```sh\n",
    "  cortex adr veto docs/adr/ADR-XXXX-<slug>.md --signer <HANDLE> --sign-key <SSH_KEY> --reason '<REASON>'\n",
    "  ```\n",
    "- **Signed Lifecycle Review Ledger (`_cortex/adr_lifecycle.json`, Human `/dev/tty` Only):** To reaffirm a reviewed ADR, contest/resolve a disputed ADR, deprecate an obsolete ADR durably across fresh clones without editing its sealed Markdown file, co-sign a pending team transition, or pin a cloned solo repo ledger, provide the exact human `/dev/tty` handoff command:\n",
    "  ```sh\n",
    "  cortex adr review ADR-XXXX --reaffirm\n",
    "  cortex adr review ADR-XXXX --contest --reason '<REASON>'\n",
    "  cortex adr review ADR-XXXX --resolve-contest --reason '<REASON>'\n",
    "  cortex adr review ADR-XXXX --deprecate --kind superseded_by_evolution --superseded-by ADR-YYYY --reason '<REASON>'\n",
    "  cortex adr review ADR-XXXX --co-sign --signer <HANDLE> --sign-key <SSH_KEY>\n",
    "  cortex adr review --import-ledger\n",
    "  ```\n",
    "- **Operational Conflict Graph (`cortex adr conflict`, Human `/dev/tty` Only):** To declare or resolve a symmetric SQLite-local `CONFLICTS_WITH` link between two active `HUMAN_VERIFIED` Decision ADRs (surfaced via bounded 1-hop recall, `conflicts_with` tags, Steelman/Socratic prompts, `adr health`, and `adr site`; for team-wide Git-tracked multi-sig disputes use `cortex adr review --contest`), provide the exact human `/dev/tty` handoff command:\n",
    "  ```sh\n",
    "  cortex adr conflict ADR-XXXX ADR-YYYY --declare --reason '<REASON>'\n",
    "  cortex adr conflict ADR-XXXX ADR-YYYY --resolve --reason '<REASON>'\n",
    "  ```\n",
    "- **Deferred Seal:** Only commit an unstamped `PROVISIONAL` ADR when the human explicitly approves deferring `/dev/tty` sealing (e.g., until post-release); `cortex inbox`, `cortex doctor` (`DOC-10`), and `cortex status` will passively remind the human about pending `PROVISIONAL` ADRs.\n"
);

pub const SKILL_CORTEX_DIAGNOSTICS_MD: &str = concat!(
    "---\n",
    "name: cortex-diagnostics\n",
    "description: Troubleshooting CORTEX-OS agent setups including exit status 127, EXIT 76 BUILD_HASH_MISMATCH, offline cortex serve UDS socket fallback, CORTEX_EMBEDDER modes, SCIP indexing/timeouts/egress visibility, cortex service activation, cortex upgrade --restart-service drift, policy lockfiles, and cortex doctor DOC-01..DOC-14 checks.\n",
    "---\n\n",
    "# CORTEX-OS Diagnostics & Environment Troubleshooting\n\n",
    "## 1. Fixing `exit status 127` (`cortex: command not found`) & `PATH` Shadowing (`DOC-11`)\n",
    "- Do NOT edit `.agents/plugins/cortex-os/hooks.json` or copy binaries into system paths from an agent tool.\n",
    "- Ask the user to install `cortex` onto their `PATH` (or pin the binary path), resolve any `DOC-11` duplicate `cortex` binaries on `PATH`, and reload their IDE/CLI:\n",
    "  ```sh\n",
    "  install -m 0755 ./target/release/cortex ~/.local/bin/cortex\n",
    "  cortex init --target all --pin-bin ~/.local/bin/cortex\n",
    "  ```\n",
    "- Note: `--pin-bin` is workstation-scoped (persisted in `$CORTEX_HOME/upgrades/<ws>/local_prefs.json`); shared team repos should prefer `--no-pin-bin` so harness configs stay `PATH`-resolved (`\"cortex\"`).\n\n",
    "## 2. Offline `cortex serve` UDS Socket, `BUILD_HASH_MISMATCH` (`EXIT 76`), Service & `CORTEX_EMBEDDER`\n",
    "- When `[CORTEX-OS: daemon offline — stateless Git snapshot active]` appears, hooks serve read-only keyword-matched `_genesis/constitution.yaml` axioms and **SSHSIG-signed** `docs/adr/*.md` (requiring `_genesis/maintainers.toml` with valid maintainer signatures; solo repos with unsigned ADRs require `cortex serve` for ADR recall) without SQLite, routing verified `_cortex/adr_lifecycle.json` revocations into `<revoked_decisions>`.\n",
    "- Ask the user to start the local daemon (`cortex serve`), install the persistent OS background service (`cortex service install` for macOS `launchd` or Linux `systemd --user`; check with `cortex service status`), inspect health via `cortex status`, `cortex lint --json`, or scoped `cortex doctor --only env|harness|governance|adr`, or review all pending governance queues in one view via human-only `cortex inbox`.\n",
    "- **`EXIT 76` (`BUILD_HASH_MISMATCH`):** After upgrading or rebuilding `cortex`, the running daemon and any long-lived IDE MCP bridge (`cortex mcp-stdio`) may hold stale binary digests (structured MCP errors indicate whether `stale_side` is `daemon` or `mcp_client`). Ask the user to run `cortex service restart` AND reload the IDE/editor MCP server so client and daemon digests match; isolate development builds with `--cortex-home <DIR>` and `--socket <PATH>`.\n",
    "- Set `CORTEX_EMBEDDER=auto|neural|deterministic` (`--embedder` overrides env on `cortex eval`) to control the local embedding backend; `cortex status` and `cortex doctor` (`DOC-05`) report `embedder_mode`, `effective_model_id`, and `passive U-Gate disabled (non-neural)` whenever a non-neural embedder is active.\n\n",
    "## 3. Template Drift & Non-Destructive Upgrades (`DOC-10`)\n",
    "- When `cortex doctor` (`DOC-10`) reports managed template drift or version skew, ask the user to preview and apply non-destructive updates in their own terminal (use `--restart-service` to stop and restart an installed OS daemon service cleanly, and add `--refresh-service-unit` when switching the installed `cortex` binary path):\n",
    "  ```sh\n",
    "  cortex upgrade --dry-run --restart-service\n",
    "  cortex upgrade --restart-service\n",
    "  ```\n",
    "- **Profile Preservation & Overrides:** `cortex upgrade` preserves your recorded bootstrap profile (`--profile <default|lean>`, `--oss-contributor` / `--no-oss-contributor`) and host-local `--pin-bin` / `--no-pin-bin` preference automatically; pass those flags explicitly only when intentionally changing profiles, or `--backup-db` to force an SQLite snapshot even on `0`-migration upgrades.\n",
    "- **Reconciling `*.cortex-merge` Sidecars:** Reconcile customized managed files via `cortex upgrade --resolve <PATH> --accept-local|--accept-merged|--accept-template` (Category A security kernels allow `--accept-template` only; verified Category B/C customizations stay tracked across future upgrades without re-triggering drift loops).\n",
    "- `DOC-10` also passively surfaces pending unstamped `PROVISIONAL` ADRs in `docs/adr/`.\n\n",
    "## 4. Scoped Access Grants Audit (`DOC-12`)\n",
    "- `DOC-12` audits `$CORTEX_HOME/grants/` (`0700` dir / `0600` files), `grants.key` `BLAKE3_keyed` MAC integrity, expired or overdue standing (`--permanent`) grants (`> 90d` review horizon), and `HEAD`-bound `Stop` receipts.\n",
    "- Ask the human user to inspect or maintain grants in `/dev/tty` via `cortex grant list`, `cortex grant review <ID>`, `cortex grant revoke <ID>`, or `cortex grant prune`.\n\n",
    "## 5. Policy Lockfile, Custom Path Tiers & Required Axioms Integrity (`DOC-13`)\n",
    "- `DOC-13` verifies `policy.lock.json` (`schema_version = \"1.1\" | \"1.2\" | \"1.3\"`) `BLAKE3` digests across `_genesis/constitution.yaml`, `.cortex/rules/**`, `_genesis/maintainers.toml`, and `.cortex-pack/*.pack`, along with locked `required_axiom_ids`, `rule_severities`, `egress_mode` floors, `parent_controls_floor`, v1.2 custom repo path tiers (`protected_paths_tier1`, `protected_paths_tier2a`, `relaxed_default_tier2a_paths`, `ci_block_custom_tier2a`), and v1.3 posture fields (`external_host_policy`, `git_local_write_policy`).\n",
    "- Legacy `1.0` lockfiles migrate non-destructively via `cortex upgrade`; intentional governance edits, custom path policies, or posture locks must be managed strictly in human `/dev/tty` via `cortex policy show|verify|reseal|protect|relax-default|ci-block-tier2a|external-host|git-local-write|sign` (or `cortex init --write-policy-lock`).\n\n",
    "## 6. ADR Health & Codebase-Reality Drift (`DOC-14`)\n",
    "- `DOC-14` runs a strictly advisory (`ok` or `warn`, `EXIT 0`, zero SQLite sidecars created) preflight over `docs/adr/` checking broken stamps, duplicate UIDs, SQLite sync drift, dangling links, dead `path_globs`, broken file citations, `HEAD`-fresh SCIP symbol drift, review horizons, scoped churn, decision unit conflicts, and `_cortex/adr_lifecycle.json` state (`ADR_CONTESTED`, `ADR_LIFECYCLE_INVALID`, `ADR_LIFECYCLE_UNPINNED`).\n",
    "- In sandboxed agent sessions where `$CORTEX_HOME` is restricted, prefer read-only MCP `cortex_adr_health` (`strict: false|true`) for full daemon-backed DB sync, SCIP symbol drift, active `CONFLICTS_WITH`, and verified solo lifecycle pin checks (automatically degrading to zero-DB offline checks with `offline_stateless: true` and an explicit solo-pin caveat when `cortex serve` is offline). Run read-only CLI `cortex adr health --json` (or `cortex adr health --strict` for non-zero exit on findings) directly in unsandboxed terminals or CI.\n\n",
    "## 7. SCIP Indexing, `DOC-05` & `cloud_llm` Egress Visibility\n",
    "- **`DOC-05` Sanitized Host Indexer & `rustup` Proxy Probe:** `DOC-05` resolves project indexers across workspace-sanitized `PATH` (stripping relative/`..`, workspace-contained directories, and `mise/shims`) and probes `rust-analyzer` `rustup` proxies read-only via `rustup which --toolchain <resolved> rust-analyzer` (zero surprise downloads, advisory `EXIT 0`). If reported `absent`, run `rustup component add rust-analyzer` (or install the ecosystem indexer shown by `DOC-05`).\n",
    "- **macOS Seatbelt Isolation & Cold-Build Timeouts (`--timeout`):** macOS SCIP indexing sets `CARGO_NET_OFFLINE=true` unconditionally under `(deny network*)`, strips `mise/shims`, appends verified ecosystem `PATH` fallbacks, and isolates ephemeral `XDG_{CONFIG,CACHE,STATE}_HOME` inside `$SCIP_TMP_DIR`. Cold builds exceeding the `180s` default exit `77` (`timed_out: true`) while preserving the warm `SCIP_TARGET_DIR` cache — retry in `/dev/tty` with `cortex scip index --timeout 600` (humans: `1..=1800s`; subagents capped `<= 180s`). Use `--cortex-home <DIR>` to isolate dev DBs, caches, models, and default socket.\n",
    "- **Zero SCIP Symbols in `cloud_llm` Harnesses:** SCIP symbols default fail-closed to `local_only` and stay hidden in `cloud_llm` MCP sessions (`recall_context`, `cortex_socratic_explain`, `cortex_steelman_challenge`) until a human operator sets `scip_sensitivity: shareable` (or `public`) in Tier-1 `_genesis/constitution.yaml` in `/dev/tty` (unless `policy.lock.json` locks `egress_mode: strictly_local`) and re-indexes with `cortex scip index`. CLI `--sensitivity` is strictly tightening-only (e.g., `--sensitivity local-only` for a single run).\n\n",
    "## 8. Canonical `cortex doctor` (`DOC-01..DOC-14`) & SCIP Exit Codes\n",
    "- `64`: Shallow clone (`.git/shallow` -> `git fetch --unshallow`) or invalid configuration (including invalid `CORTEX_EMBEDDER`).\n",
    "- `71`: Nested macOS XNU Seatbelt detected; run SCIP via `cortex serve`.\n",
    "- `74`: `toolchains.lock.json` `SHA-256` mismatch (`DOC-05`).\n",
    "- `76`: `CORTEX_ERR_IPC_PROTOCOL` / `BUILD_HASH_MISMATCH` — restart daemon (`cortex service restart`) and reload IDE `cortex mcp-stdio` (`--json` on `status`/`recall`/`scip` emits structured error JSON).\n",
    "- `77`: Linux `bwrap` / `OverlayFS` sandbox prerequisite missing (`DOC-03`), or SCIP indexer timed out (`timed_out: true` -> retry with `--timeout <SECS>`).\n",
    "- `78`: `POLICY_TAMPER_DETECTED` — symlink, unsafe `0600`/`0700` permission, weakened sandbox profile, `DOC-09` third-party MCP tool-poisoning / pin mismatch, `DOC-12` tampered grant MAC / permissions, `DOC-13` `policy.lock.json` v1.1/v1.2/v1.3 drift / missing required axiom, or unauthorized `--sensitivity` relaxation above repo ceiling.\n"
);

fn core_body(opts: &BootstrapOptions) -> &'static str {
    if opts.lean_profile {
        CORE_GOVERNANCE_BODY_LEAN
    } else {
        CORE_GOVERNANCE_BODY_SOCRATIC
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
            "# CORTEX-OS Workspace Governance Rules (Gemini Legacy Enterprise/Vertex)\n\nNote: Consumer Gemini CLI retired June 18, 2026 in favor of Google Antigravity (`agy`). Follow these safeguards in legacy enterprise/Vertex `gemini` sessions:\n\n{body}"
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
    fn v390_cortex_workflow_elevates_teach_rule_across_all_six_harnesses_and_preserves_adr0002() {
        // Primary rule-capture across all 6/6 harnesses + supersession/polarity parameters
        for required in [
            "Primary Capture Channel (All 6/6 Harnesses)",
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
            "cortex approve <MUTATION_ID> --sensitivity shareable",
            "sensitivity=local_only",
            "cortex lint",
            "cortex inbox",
            "cortex doctor --only",
            "cloud_llm",
            "--supersede <EXISTING_UID>",
            "secondary safety net",
            "multilingual-e5-small",
            "Zero-Workaround Rule on Hook Denials",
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
        ] {
            assert!(
                SKILL_CORTEX_DIAGNOSTICS_MD.contains(required),
                "SKILL_CORTEX_DIAGNOSTICS_MD missing required token: {required}"
            );
        }

        // ADR-0002 / ADR-0010 Tier-1/Tier-2 alignment (exact CORTEX files, no blanket profiles/scripts)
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

        // ADR-0010 ADR-authoring skill hygiene assertions
        for required in [
            "Never Modify Sealed `HUMAN_VERIFIED` ADRs",
            "Single-Axis Atomic Scope",
            "Narrow Amendment",
            "Relationship to Prior ADRs / Amended Clauses",
            "1.25x",
            "Durable-Contract Principle",
            "path_globs",
            "risk_tags",
            "cortex adr stamp --staged",
            "--no-db",
        ] {
            assert!(
                SKILL_CORTEX_ADR_MD.contains(required),
                "SKILL_CORTEX_ADR_MD missing required token: {required}"
            );
        }
        assert!(
            !SKILL_CORTEX_ADR_MD.contains("cortex adr stamp --staged --db ~/.cortex/cortex.sqlite"),
            "SKILL_CORTEX_ADR_MD must not recommend legacy hardcoded --db default"
        );
        assert!(
            SKILL_CORTEX_ADR_MD.contains("cortex adr review ADR-YYYY --deprecate"),
            "SKILL_CORTEX_ADR_MD must recommend canonical `cortex adr review --deprecate`"
        );
        for (name, md) in [
            ("SKILL_CORTEX_WORKFLOW_MD", SKILL_CORTEX_WORKFLOW_MD),
            ("SKILL_CORTEX_ADR_MD", SKILL_CORTEX_ADR_MD),
            ("SKILL_CORTEX_DIAGNOSTICS_MD", SKILL_CORTEX_DIAGNOSTICS_MD),
        ] {
            assert!(
                md.len() <= 24 * 1024,
                "{name} exceeded 24 KiB budget: {} bytes",
                md.len()
            );
        }
    }

    #[test]
    fn shipped_user_repo_templates_contain_zero_internal_cortex_os_tracking_ids() {
        let forbidden = ["ADR-000", "ADR-001", "ADR-002", "DF-01", "DF-314", "/H5"];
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
