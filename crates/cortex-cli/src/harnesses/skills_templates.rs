//! Canonical English governance rule & progressive-disclosure `SKILL.md` templates (`D4`, `D8`, `D12`, `D13`).
//!
//! Keeps always-loaded rule files compact (`<= 2.4 KB`) while packaging multi-step operational
//! workflows into on-demand `SKILL.md` bundles (`cortex-workflow`, `cortex-adr-and-decisions`,
//! `cortex-diagnostics`).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{
    ensure_real_dir, read_regular_utf8_nofollow, verify_cortex_bin_spec, write_regular_nofollow,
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
    "## Proactive Cognitive & Epistemic Gates\n",
    "- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Before coding hard-to-reverse architecture, schema, auth, or trust-boundary changes, call `cortex_steelman_challenge` via `cortex-os` MCP, answer every blind spot, draft a PROVISIONAL ADR in `docs/adr/`, and wait for human approval.\n",
    "- **Unfamiliar Domains (`active_growth` -> `cortex_socratic_explain`):** Call `cortex_socratic_explain` to anchor unfamiliar or growth-domain explanations to verified `mastery` domains and SCIP symbols.\n",
    "- **Standing Rules (`cortex_teach_rule`, primary):** Capture persistent rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`) and share `mutation_id` for `/dev/tty` `cortex approve <MUTATION_ID>`. Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Write-Denied Governance:** Never create, modify, move, or delete `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json*`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, or `.container-use/**`.\n",
    "- **Read+Write-Denied Secrets & Configs:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/config/**`, `~/.gemini/settings.json`, `~/.gemini/oauth*`, `~/.config/opencode/**`, or `~/.pi/**`.\n",
    "- **Zero Suppressions / Workarounds:** Never add `// cortex",
    "-ignore` or `// ast-grep",
    "-ignore`, or run `cortex approve|decide|reject|adr|grant|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` approval labels. Use MCP `cortex_request_access` for Tier-2 paths; stop on hook denials and consult `cortex-workflow`, `cortex-adr-and-decisions`, or `cortex-diagnostics`.\n"
);

const CORE_GOVERNANCE_BODY_LEAN: &str = concat!(
    "## Proactive Cognitive & Epistemic Gates (`--profile lean`)\n",
    "- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Before coding hard-to-reverse architecture, schema, auth, or trust-boundary changes, call `cortex_steelman_challenge` via `cortex-os` MCP, answer every blind spot, draft a PROVISIONAL ADR in `docs/adr/`, and wait for human approval.\n",
    "- **Standing Rules (`cortex_teach_rule`, primary):** Capture persistent rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`) and share `mutation_id` for `/dev/tty` `cortex approve <MUTATION_ID>`. Call `cortex_socratic_explain` only when requested. Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Write-Denied Governance:** Never create, modify, move, or delete `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json*`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, or `.container-use/**`.\n",
    "- **Read+Write-Denied Secrets & Configs:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/config/**`, `~/.gemini/settings.json`, `~/.gemini/oauth*`, `~/.config/opencode/**`, or `~/.pi/**`.\n",
    "- **Zero Suppressions / Workarounds:** Never add `// cortex",
    "-ignore` or `// ast-grep",
    "-ignore`, or run `cortex approve|decide|reject|adr|grant|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` approval labels. Use MCP `cortex_request_access` for Tier-2 paths; stop on hook denials and consult `cortex-workflow`, `cortex-adr-and-decisions`, or `cortex-diagnostics`.\n"
);

/// Post-`H5`/`DF-01` Antigravity runtime boundary clarification (`DF-04`).
pub const ANTIGRAVITY_RUNTIME_BOUNDARY_NOTE: &str = "- **Antigravity Runtime (`DF-01`/`H5`):** Read/write `~/.gemini/antigravity/brain/<conversationId>/**` (artifacts/scratch/`plan.json`) plus read-only `steps/*/output.txt` and `~/.gemini/antigravity/mcp/*.json` are allowed; `~/.gemini/config/**`, `settings.json`, and `oauth*` remain Tier-1 read/write denied.\n";

pub const ANTIGRAVITY_AGENTS_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Google Antigravity)\n\n",
    "Follow these non-negotiable engineering safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):\n\n",
    "## Proactive Cognitive & Epistemic Gates\n",
    "- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Before coding hard-to-reverse architecture, schema, auth, or trust-boundary changes, call `cortex_steelman_challenge` via `cortex-os` MCP, answer every blind spot, draft a PROVISIONAL ADR in `docs/adr/`, and wait for human approval.\n",
    "- **Unfamiliar Domains (`active_growth` -> `cortex_socratic_explain`):** Call `cortex_socratic_explain` to anchor unfamiliar or growth-domain explanations to verified `mastery` domains and SCIP symbols.\n",
    "- **Standing Rules (`cortex_teach_rule`, primary):** Capture persistent rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`) and share `mutation_id` for `/dev/tty` `cortex approve <MUTATION_ID>`. Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Write-Denied Governance:** Never create, modify, move, or delete `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json*`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, or `.container-use/**`.\n",
    "- **Read+Write-Denied Secrets & Configs:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/config/**`, `~/.gemini/settings.json`, `~/.gemini/oauth*`, `~/.config/opencode/**`, or `~/.pi/**`.\n",
    "- **Antigravity Runtime (`DF-01`/`H5`):** Read/write `~/.gemini/antigravity/brain/<conversationId>/**` (artifacts/scratch/`plan.json`) plus read-only `steps/*/output.txt` and `~/.gemini/antigravity/mcp/*.json` are allowed; `~/.gemini/config/**`, `settings.json`, and `oauth*` remain Tier-1 read/write denied.\n",
    "- **Zero Suppressions / Workarounds:** Never add `// cortex",
    "-ignore` or `// ast-grep",
    "-ignore`, or run `cortex approve|decide|reject|adr|grant|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` approval labels. Use MCP `cortex_request_access` for Tier-2 paths; stop on hook denials.\n"
);

pub const CLAUDE_RULES_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Claude Code)\n\n",
    "Follow these non-negotiable engineering safeguards across Claude Code (`claude`) sessions:\n\n",
    "## Proactive Cognitive & Epistemic Gates\n",
    "- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Proactively call `cortex_steelman_challenge` via `cortex-os` MCP before irreversible architecture, schema, or auth changes, address its blind-spot rubric, draft a PROVISIONAL ADR in `docs/adr/` when applicable, and wait for explicit human approval before coding.\n",
    "- **Unfamiliar Domains (`active_growth` -> `cortex_socratic_explain`):** Proactively call `cortex_socratic_explain` to bridge verified `mastery` domains and SCIP symbols.\n",
    "- **Standing Team Rules (`cortex_teach_rule`, primary):** Capture persistent rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`) and report `mutation_id` for human `/dev/tty` `cortex approve <MUTATION_ID>`.\n\n",
    "## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Protected Paths:** Never modify `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json`, `opencode.jsonc`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, `.container-use/**`, `.env*`, `~/.gemini/**`, or `~/.cortex/**`.\n",
    "- **Zero Inline Suppressions & Zero Workarounds:** Never insert `// cortex",
    "-ignore` or `// ast-grep",
    "-ignore` without human approval, and never run `cortex approve|decide|adr|grant|init|bootstrap|upgrade|service` or `gh pr edit` bypass labels. For Tier-2 paths, use MCP `cortex_request_access`.\n"
);

pub const CURSOR_RULES_MDC: &str = concat!(
    "---\n",
    "description: CORTEX-OS Workspace Governance, Cognitive Gates & Tamper Prohibitions\n",
    "alwaysApply: true\n",
    "---\n\n",
    "# CORTEX-OS Workspace Governance Rules (Cursor)\n\n",
    "Follow these non-negotiable engineering safeguards across Cursor Agent sessions:\n\n",
    "## Proactive Cognitive & Epistemic Gates\n",
    "- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Proactively call `cortex_steelman_challenge` via `cortex-os` MCP before irreversible architecture, schema, or auth changes, address its blind-spot rubric, draft a PROVISIONAL ADR in `docs/adr/` when applicable, and wait for explicit human approval before coding.\n",
    "- **Unfamiliar Domains (`active_growth` -> `cortex_socratic_explain`):** Proactively call `cortex_socratic_explain` to bridge verified `mastery` domains and SCIP symbols.\n",
    "- **Standing Team Rules (`cortex_teach_rule`, primary):** Capture persistent rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`) and report `mutation_id` for human `/dev/tty` `cortex approve <MUTATION_ID>`.\n\n",
    "## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Protected Paths:** Never modify `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json`, `opencode.jsonc`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, `.container-use/**`, `.env*`, `~/.gemini/**`, or `~/.cortex/**`.\n",
    "- **Zero Inline Suppressions & Zero Workarounds:** Never insert `// cortex",
    "-ignore` or `// ast-grep",
    "-ignore` without human approval, and never run `cortex approve|decide|adr|grant|init|bootstrap|upgrade|service` or `gh pr edit` bypass labels. For Tier-2 paths, use MCP `cortex_request_access`.\n"
);

pub const GEMINI_RULES_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Gemini Legacy Enterprise/Vertex)\n\n",
    "Note: Classic consumer Gemini CLI retired June 18, 2026 in favor of Google Antigravity (`agy`). Follow these safeguards in legacy enterprise/Vertex `gemini` sessions:\n\n",
    "## Proactive Cognitive & Epistemic Gates\n",
    "- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Proactively call `cortex_steelman_challenge` before irreversible architecture, schema, or auth changes, address its blind-spot rubric, draft a PROVISIONAL ADR in `docs/adr/` when applicable, and wait for explicit human approval before coding.\n",
    "- **Unfamiliar Domains (`active_growth` -> `cortex_socratic_explain`):** Proactively call `cortex_socratic_explain` to bridge verified `mastery` domains and SCIP symbols.\n",
    "- **Standing Team Rules (`cortex_teach_rule`, primary):** Capture persistent rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`) and report `mutation_id` for human `/dev/tty` `cortex approve <MUTATION_ID>`.\n\n",
    "## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Protected Paths:** Never modify `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, `.env*`, `~/.gemini/**`, or `~/.cortex/**`.\n",
    "- **Zero Inline Suppressions & Zero Workarounds:** Never insert `// cortex",
    "-ignore` or `// ast-grep",
    "-ignore` without human approval, and never run `cortex approve|decide|adr|grant|init|bootstrap|upgrade|service` or `gh pr edit` bypass labels. For Tier-2 paths, use MCP `cortex_request_access`.\n"
);

pub const SKILL_CORTEX_WORKFLOW_MD: &str = concat!(
    "---\n",
    "name: cortex-workflow\n",
    "description: CORTEX-OS governance workflow for handling PreToolUse/Stop hook denials (EXIT 78/79), ADR-0002 4-Tier scoped access grants via cortex_request_access, staging rules via cortex_teach_rule for human /dev/tty cortex approve, and fixing Tier 1 AST violations without inline suppressions.\n",
    "---\n\n",
    "# CORTEX-OS Governance Workflow\n\n",
    "## 1. Zero-Workaround Rule on Hook Denials (`EXIT 78` / `79`)\n",
    "- When a tool call returns `POLICY_TAMPER_DETECTED` or `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, **STOP IMMEDIATELY**.\n",
    "- Never attempt Python/Node one-liners, shell redirections, symlinks, patches, or alternative MCP tools to bypass the guard.\n",
    "- Explain which governance boundary was hit and follow the `ADR-0002` 4-Tier access model below or ask the human user to act in their own terminal.\n\n",
    "## 2. `ADR-0002` 4-Tier Scoped Access Grants\n",
    "- **`TIER1_CORTEX_INVARIANT` (Never Grantable):** `_genesis/**`, `.cortex/**`, `_cortex/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `$CORTEX_HOME/**`, `toolchains.lock.json`, `profiles/**`, and governance/hook configs are strictly immutable to agents.\n",
    "- **`TIER0_MANAGED_TEMPLATE` (Managed Lifecycle):** Cortex-managed templates (`AGENTS.md`, `profiles/.srt-settings.json`, `.container-use/environment.json`, etc.) are never grantable to agents; ask the human to run `cortex upgrade` in `/dev/tty`.\n",
    "- **`TIER2_GRANTABLE` (Scoped Human Grants):** For operational repo paths (`.github/workflows/**`, `scripts/**` — excluding Tier-1 `cortex-ci.yml` and `cortex-scip-linux-sandbox.sh`) or bounded local Git writes (`GitLocalWrite`), call MCP `cortex_request_access` to stage a `PROVISIONAL` request, share the returned `request_id` / `cortex grant approve <REQ_ID>` command for human `/dev/tty` approval, and wait.\n",
    "- **`TIER2_SENSITIVE_BREAK_GLASS` (Default-Denied Secrets/Persistence):** Non-CORTEX user secrets (`.env*`, `~/.ssh/*`, `~/.aws/*`, shell rc files) are default-denied; only an explicit single-file ephemeral human break-glass grant (`cortex grant add ... --ack-secret-risk`, short TTL, non-recursive, never `--permanent`) can authorize read/write.\n\n",
    "## 3. Human-in-the-Loop (`HITL`) Rule Capture & Promotion\n",
    "- **Primary Capture Channel (All 6/6 Harnesses):** Whenever the user states a standing engineering rule or updates/revokes an existing one in **any language**, proactively call MCP `cortex_teach_rule` (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`).\n",
    "- **Passive `Stop`-Hook Safety Net Only:** Passive transcript harvesting acts only as a secondary safety net on supported harnesses and fails closed when real `multilingual-e5-small` weights are unavailable; never rely on passive hooks instead of calling `cortex_teach_rule`.\n",
    "1. Call MCP `cortex_teach_rule` (`title`, `body`, `reversibility`, plus optional `supersedes_uid` and `polarity_hint` — `\"affirmative\"`, `\"negative\"`, or `\"revocation\"` — when replacing or revoking an existing rule) to stage the candidate as `PROVISIONAL` and inspect any returned `related_candidates`.\n",
    "2. Present the returned `mutation_id` (and any conflicting `related_candidates`) to the user and ask them to run in their interactive terminal:\n",
    "   ```sh\n   cortex approve <MUTATION_ID>\n   ```\n",
    "   (Pass `--supersede <EXISTING_UID>` if the user chooses to atomically deprecate a conflicting verified rule during approval.)\n",
    "3. Never invoke `cortex approve`, `cortex decide`, `cortex adr`, `cortex grant`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, or `gh pr edit --add-label` from an agent shell tool.\n\n",
    "## 4. Loop-Free `Stop` Gate Remediation\n",
    "- If the `Stop` hook reports `[rule_id] file:line` Tier 1 violations, you receive **at most 1 continuation turn** to remediate the underlying AST or route-guard defect cleanly.\n",
    "- Fix the code structure directly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.\n"
);

pub const SKILL_CORTEX_ADR_MD: &str = concat!(
    "---\n",
    "name: cortex-adr-and-decisions\n",
    "description: Workflow for irreversible (one_way_door) architectural decisions, running cortex_steelman_challenge, drafting PROVISIONAL ADRs in docs/adr/, enforcing the hard stop before coding, and preparing human /dev/tty cortex decide and cortex adr stamp/veto/supersede commands.\n",
    "---\n\n",
    "# CORTEX-OS ADR & Architectural Decision Workflow\n\n",
    "## 1. Pre-Decision Recall & Steelman Gate\n",
    "1. Call `recall_context` with the subsystem/topic to inspect active `HUMAN_VERIFIED` / `CONSTITUTIONAL` rules and `<revoked_decisions>`.\n",
    "2. For any `one_way_door` decision (schema, auth, cryptography, public API, multi-tenancy), call `cortex_steelman_challenge` FIRST and address every returned blind spot explicitly.\n\n",
    "## 2. Drafting `PROVISIONAL` ADRs Safely & Hard Stop Before Coding (`one_way_door` Gate)\n",
    "- Never write to `_cortex/decisions/**` (protected by `EXIT 78`).\n",
    "- Create `docs/adr/ADR-XXXX-<slug>.md` with `epistemic_status: \"PROVISIONAL\"` in YAML frontmatter. Track sealing status strictly via YAML frontmatter using `- **Lifecycle:** Authoritative sealing status is tracked in YAML frontmatter (epistemic_status, stamped_blake3, cortex_sig / cortex_sigs).` — never hardcode `- **Status:** Provisional` in body prose (`cortex adr lint` flags stale status prose and missing sections as non-blocking `[WARN]` hints).\n",
    "- **Hard Stop Before Coding (`one_way_door` Gate):** After drafting `docs/adr/ADR-XXXX-<slug>.md` (`PROVISIONAL`), **STOP** and obtain explicit human approval before writing implementation code. Unstamped `PROVISIONAL` ADRs are intentionally ignored by stateless recall and `md_sync` until sealed by a human.\n\n",
    "## 3. Git Lifecycle, Multi-Sig Co-Signing (`cortex_sigs`), Veto & Supersession\n",
    "- **Immediate Seal (default):** Provide exact single-quoted shell commands with explicit `--uid ADR-XXXX` so SQLite UIDs match Markdown frontmatter and shell backticks/variables never expand (pass `--db <PATH>` for a custom SQLite path, and `--signer <HANDLE> --sign-key <SSH_KEY>` whenever `_genesis/maintainers.toml` is present — unsigned `/dev/tty` never satisfies quorum when `maintainers.toml` exists, even at quorum 1):\n",
    "  ```sh\n",
    "  cortex decide --uid ADR-XXXX --title '<TITLE>' --body '<SUMMARY>' --reversibility one_way_door --sensitivity shareable\n",
    "  git add docs/adr/ADR-XXXX-<slug>.md && cortex adr stamp --staged\n",
    "  git add docs/adr/ADR-XXXX-<slug>.md && git commit -m 'docs(adr): seal ADR-XXXX'\n",
    "  ```\n",
    "  Note: `cortex adr stamp --staged` only inspects staged ADR files and skips untracked or unstaged files.\n",
    "- **Multi-Sig Co-Signing (`cortex_sigs`):** Additional maintainers co-sign an unchanged ADR by running `cortex adr stamp --staged --signer <HANDLE> --sign-key <SSH_KEY>`, which preserves existing valid signatures and idempotently upserts their entry in `cortex_sigs`. Modifying the body or bound frontmatter (`path_globs`, `risk_tags`) atomically clears stale signatures.\n",
    "- **Domain Veto (`cortex adr veto`):** Active, scope-eligible maintainers in an applicable policy's `veto_roles` can record a domain-separated `cortex-adr-veto-v1` veto (deny-overrides-allow):\n",
    "  ```sh\n",
    "  cortex adr veto docs/adr/ADR-XXXX-<slug>.md --signer <HANDLE> --sign-key <SSH_KEY> --reason '<REASON>'\n",
    "  ```\n",
    "- **Supersession (`cortex adr supersede`):** Record a superseding relationship in frontmatter (`supersedes: [ADR-YYYY]`) and/or SQLite `SUPERSEDES` edges idempotently:\n",
    "  ```sh\n",
    "  cortex adr supersede ADR-YYYY --by ADR-XXXX --file docs/adr/ADR-XXXX-<slug>.md\n",
    "  ```\n",
    "- **Deferred Seal:** Only commit an unstamped `PROVISIONAL` ADR when the human explicitly approves deferring `/dev/tty` sealing (e.g., until post-release); `cortex doctor` (`DOC-10`) and `cortex status` will passively remind the human about pending `PROVISIONAL` ADRs.\n"
);

pub const SKILL_CORTEX_DIAGNOSTICS_MD: &str = concat!(
    "---\n",
    "name: cortex-diagnostics\n",
    "description: Troubleshooting CORTEX-OS agent setups including exit status 127, offline cortex serve UDS socket fallback, cortex service background activation, cortex upgrade template drift, and cortex doctor DOC-01..DOC-13 checks.\n",
    "---\n\n",
    "# CORTEX-OS Diagnostics & Environment Troubleshooting\n\n",
    "## 1. Fixing `exit status 127` (`cortex: command not found`) & `PATH` Shadowing (`DOC-11`)\n",
    "- Do NOT edit `.agents/plugins/cortex-os/hooks.json` or copy binaries into system paths from an agent tool.\n",
    "- Ask the user to install `cortex` onto their `PATH` (or pin the binary path), resolve any `DOC-11` duplicate `cortex` binaries on `PATH`, and reload their IDE/CLI:\n",
    "  ```sh\n",
    "  install -m 0755 ./target/release/cortex ~/.local/bin/cortex\n",
    "  cortex bootstrap --target all --pin-bin ~/.local/bin/cortex\n",
    "  ```\n\n",
    "## 2. Offline `cortex serve` UDS Socket & Background Service\n",
    "- When `[CORTEX-OS: daemon offline — stateless Git snapshot active]` appears, hooks are serving read-only `_genesis/constitution.yaml` and stamped `docs/adr/*.md` without SQLite.\n",
    "- Ask the user to start the local daemon (`cortex serve`), install the persistent OS background service (`cortex service install` for macOS `launchd` or Linux `systemd --user`; check with `cortex service status`), or inspect health via `cortex status` and `cortex doctor`.\n\n",
    "## 3. Template Drift & Non-Destructive Upgrades (`DOC-10`)\n",
    "- When `cortex doctor` (`DOC-10`) reports managed template drift or version skew, ask the user to preview and apply non-destructive updates in their own terminal:\n",
    "  ```sh\n",
    "  cortex upgrade --dry-run\n",
    "  cortex upgrade\n",
    "  ```\n",
    "- `DOC-10` also passively surfaces pending unstamped `PROVISIONAL` ADRs in `docs/adr/`.\n\n",
    "## 4. Scoped Access Grants Audit (`DOC-12`)\n",
    "- `DOC-12` audits `$CORTEX_HOME/grants/` (`0700` dir / `0600` files), `grants.key` `BLAKE3_keyed` MAC integrity, expired or overdue standing (`--permanent`) grants (`> 90d` review horizon), and `HEAD`-bound `Stop` receipts.\n",
    "- Ask the human user to inspect or maintain grants in `/dev/tty` via `cortex grant list`, `cortex grant review`, `cortex grant revoke <ID>`, or `cortex grant prune`.\n\n",
    "## 5. Policy Lockfile & Required Axioms Integrity (`DOC-13`)\n",
    "- `DOC-13` verifies `policy.lock.json` (`schema_version = \"1.1\"`) `BLAKE3` digests across `_genesis/constitution.yaml`, `.cortex/rules/**`, `_genesis/maintainers.toml`, and `.cortex-pack/*.pack`, along with locked `required_axiom_ids`, `rule_severities`, and `egress_mode` floors.\n",
    "- Legacy `1.0` lockfiles migrate non-destructively via `cortex upgrade`; intentional governance edits must be re-sealed in `/dev/tty` via `cortex init --write-policy-lock`.\n\n",
    "## 6. Canonical `cortex doctor` (`DOC-01..DOC-13`) Exit Codes\n",
    "- `64`: Shallow clone (`.git/shallow` -> `git fetch --unshallow`) or invalid configuration.\n",
    "- `71`: Nested macOS XNU Seatbelt detected; run SCIP via `cortex serve`.\n",
    "- `74`: `toolchains.lock.json` `SHA-256` mismatch (`DOC-05`).\n",
    "- `77`: Linux `bwrap` / `OverlayFS` sandbox prerequisite missing (`DOC-03`).\n",
    "- `78`: `POLICY_TAMPER_DETECTED` — symlink, unsafe `0600`/`0700` permission, weakened sandbox profile, `DOC-09` third-party MCP tool-poisoning / pin mismatch, `DOC-12` tampered grant MAC / permissions, or `DOC-13` `policy.lock.json` v1.1 drift / missing required axiom.\n"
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

/// Validate `mcpServers.cortex-os` inside a parsed MCP config JSON value (`DOC-08`).
pub fn verify_standard_mcp_servers_json(val: &Value, label: &str) -> Result<(), String> {
    let cmd = val
        .pointer("/mcpServers/cortex-os/command")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("DOC-08 {label} missing `mcpServers.cortex-os.command`"))?;
    verify_cortex_bin_spec(cmd)?;
    let args = val
        .pointer("/mcpServers/cortex-os/args")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("DOC-08 {label} missing `mcpServers.cortex-os.args` array"))?;
    if args.len() != 1 || args[0].as_str() != Some("mcp-stdio") {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 {label} `mcpServers.cortex-os.args` must be exactly [\"mcp-stdio\"]"
        ));
    }
    let egress = val
        .pointer("/mcpServers/cortex-os/env/CORTEX_EGRESS_MODE")
        .and_then(Value::as_str);
    if egress != Some("cloud_llm") {
        return Err(format!(
            "DOC-08 {label} must set `mcpServers.cortex-os.env.CORTEX_EGRESS_MODE` to \"cloud_llm\""
        ));
    }
    Ok(())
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
                    md.len() <= 2400,
                    "{harness:?} rules (lean={lean}) exceeded 2400 bytes: {}",
                    md.len()
                );
                assert!(md.contains("cortex_teach_rule"));
                assert!(md.contains("supersedes_uid"));
                assert!(md.contains("polarity_hint"));
                assert!(md.contains("any language"));
                assert!(md.contains("toolchains.lock.json"));
                assert!(md.contains("profiles/**"));
            }
        }

        for (label, text) in [
            ("ANTIGRAVITY_AGENTS_MD", ANTIGRAVITY_AGENTS_MD),
            ("CLAUDE_RULES_MD", CLAUDE_RULES_MD),
            ("CURSOR_RULES_MDC", CURSOR_RULES_MDC),
            ("GEMINI_RULES_MD", GEMINI_RULES_MD),
        ] {
            assert!(text.len() <= 2400, "{label} exceeded 2400 bytes: {}", text.len());
            assert!(text.contains("cortex_teach_rule"));
            assert!(text.contains("supersedes_uid"));
            assert!(text.contains("polarity_hint"));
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
        ] {
            assert!(
                SKILL_CORTEX_WORKFLOW_MD.contains(required),
                "SKILL_CORTEX_WORKFLOW_MD missing required token: {required}"
            );
        }

        // ADR-0002 Tier-1/Tier-2 alignment preserved untouched
        let tier1_line = SKILL_CORTEX_WORKFLOW_MD
            .lines()
            .find(|l| l.contains("TIER1_CORTEX_INVARIANT"))
            .expect("TIER1_CORTEX_INVARIANT line");
        let tier2_line = SKILL_CORTEX_WORKFLOW_MD
            .lines()
            .find(|l| l.contains("TIER2_GRANTABLE"))
            .expect("TIER2_GRANTABLE line");
        assert!(tier1_line.contains("toolchains.lock.json"));
        assert!(tier1_line.contains("profiles/**"));
        assert!(!tier2_line.contains("toolchains.lock.json"));
        assert!(!tier2_line.contains("profiles/**"));
    }
}
