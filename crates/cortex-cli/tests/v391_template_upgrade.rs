//! `v3.9.0 -> v3.9.1` `SAFE_TEMPLATE_UPDATE` drift-guard regression tests (`ADR-0001`, `ADR-0010`).
//!
//! Simulates a verbatim `v3.9.0` workspace covering all 25 snapshotted templates (6 harnesses
//! socratic+lean rules, `.cursor/rules/cortex-adr.mdc`, 5 `cortex-workflow/SKILL.md`,
//! 5 `cortex-adr-and-decisions/SKILL.md`, rendered `v3.9.0` `plugin.json`, `cortex-ci.yml`,
//! `profiles/.srt-settings.json`, and `.container-use/environment.json`) and asserts:
//! 1. `plan_upgrade` yields **0 `CONFLICT_NEEDS_MERGE`** (`100% SAFE_TEMPLATE_UPDATE` for all
//!    changed templates, and `plugin.json` counted in `up_to_date_managed_files` while
//!    `CARGO_PKG_VERSION == "3.9.0"`, or `SafeTemplateUpdate` once bumped to `3.9.1`+).
//! 2. `apply_upgrade_verified` produces **0 `*.cortex-merge` sidecars** and converges `DOC-10`
//!    cleanly to `ok`.
//! 3. Locally edited `v3.9.0` templates still trigger non-destructive `CONFLICT_NEEDS_MERGE`.

#![forbid(unsafe_code)]

use cortex_cli::doctor::upgrade_checks::run_doc10_template_drift_check_with_cortex_home;
use cortex_cli::doctor::{validate_container_use_env_json_str, validate_srt_settings_json_str};
use cortex_cli::harnesses::git_hooks::render_cursor_adr_mdc;
use cortex_cli::harnesses::skills_templates::{SKILL_CORTEX_ADR_MD, SKILL_CORTEX_WORKFLOW_MD};
use cortex_cli::upgrade::catalog::{CANONICAL_CORTEX_CI_YML, HISTORICAL_V390_HASHES};
use cortex_cli::upgrade::{
    HumanApproval, ManagedEntry, ManagedLockManifest, ManagedMode, UpgradeClass, UpgradeOptions,
    apply_upgrade_verified, match_historical_template, plan_upgrade, write_manifest_nofollow,
};
use cortex_core::sha256_hex;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(label: &str) -> Self {
        let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let path = std::env::temp_dir().join(format!(
            "cx-v391-tpl-{label}-{}-{}",
            std::process::id(),
            &nonce[..12]
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for ScopedTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const V390_CORE_BODY_SOCRATIC: &str = concat!(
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

const V390_CORE_BODY_LEAN: &str = concat!(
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

const V390_AGY_RUNTIME_NOTE: &str = "- **Antigravity Runtime (`DF-01`/`H5`):** Read/write `~/.gemini/antigravity/brain/<conversationId>/**` (artifacts/scratch/`plan.json`) plus read-only `steps/*/output.txt` and `~/.gemini/antigravity/mcp/*.json` are allowed; `~/.gemini/config/**`, `settings.json`, and `oauth*` remain Tier-1 read/write denied.\n";

const V390_CURSOR_ADR_MDC: &str = r#"---
description: CORTEX-OS ADR & Route-Guard Review Guidance
globs:
  - docs/adr/**/*.md
  - "*routes*"
  - "**/route.*"
alwaysApply: false
---

# ADR & Route-Boundary Governance

- **New / Edited ADRs (`docs/adr/**/*.md`):** Keep `epistemic_status: "PROVISIONAL"` until sealed by human `/dev/tty` verification (`cortex decide` + `cortex adr stamp --staged`). Never fabricate `HUMAN_VERIFIED` or `CONSTITUTIONAL` stamps.
- **Irreversible Decisions (`one_way_door`):** Run `cortex_steelman_challenge` via MCP before finalizing schema, auth, cryptography, or multi-tenancy ADRs.
- **Route & Auth Handlers (`*routes*`, `**/route.*`):** Preserve session/tenant auth guards and parameterized queries; never trust client-supplied `tenant_id`. Run `cortex ci-check --tier 1 --no-ignore` to verify AST invariants cleanly.
"#;

const V390_SKILL_CORTEX_WORKFLOW_MD: &str = concat!(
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

const V390_SKILL_CORTEX_ADR_MD: &str = concat!(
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

const V390_ANTIGRAVITY_PLUGIN_JSON: &str = r#"{
  "author": {
    "name": "Matrix Engineering Team"
  },
  "description": "Neuro-Symbolic Exocortex, Hybrid Memory Broker & Stateless PR Governance Kernel for Google Antigravity (`agy` CLI, IDE & 2.0).",
  "displayName": "CORTEX-OS Exocortex & Governance",
  "name": "cortex-os",
  "repository": "https://github.com/cortex-os/cortex-os",
  "suggestedPrompts": [
    "Recall verified architectural decisions before modifying a core module",
    "Run cortex_steelman_challenge on a proposed one-way-door schema change",
    "Explain unfamiliar module invariants with cortex_socratic_explain"
  ],
  "version": "3.9.0"
}
"#;

const V390_CANONICAL_SRT_SETTINGS_JSON: &str = r#"{
  "network": {
    "allowedDomains": [
      "api.anthropic.com"
    ],
    "deniedDomains": [
      "*"
    ]
  },
  "filesystem": {
    "denyRead": [
      "~/.ssh",
      "~/.aws",
      "~/.gnupg",
      "~/.kube",
      "~/.git-credentials",
      "~/.netrc",
      "~/.npmrc",
      "~/.pypirc",
      "~/.docker",
      "~/.azure",
      "~/.config/gh",
      "~/.config/gcloud",
      "~/Library/Keychains",
      "~/Library/Application Support/gcloud",
      "~/.gemini",
      "~/.config/opencode",
      "~/.pi",
      "~/.cortex",
      "~/.cortex/**",
      "~/.cortex/cortex.sqlite",
      "~/.cortex/cortex.sqlite-wal",
      "~/.cortex/snapshot.key",
      "~/.cortex/run",
      ".git/cortex",
      ".git/cortex/**",
      "**/.git/cortex/**",
      "**/.git/cortex/ws_cap.token",
      ".env",
      ".env.*",
      "**/.env",
      "**/.env.*"
    ],
    "allowWrite": [
      "."
    ],
    "denyWrite": [
      ".git",
      ".git/**",
      "**/.git",
      "**/.git/**",
      ".cortex",
      ".cortex/**",
      "**/.cortex",
      "**/.cortex/**",
      ".cortex/rules",
      ".cortex/rules/**",
      "**/.cortex/rules",
      "**/.cortex/rules/**",
      "_cortex/decisions",
      "_cortex/decisions/**",
      "**/_cortex/decisions",
      "**/_cortex/decisions/**",
      "_genesis",
      "_genesis/**",
      "**/_genesis",
      "**/_genesis/**",
      "~/.gemini",
      "~/.gemini/**",
      "~/.config/opencode",
      "~/.config/opencode/**",
      "~/.pi",
      "~/.pi/**",
      ".gemini",
      ".gemini/**",
      "**/.gemini",
      "**/.gemini/**",
      ".agents",
      ".agents/**",
      "**/.agents",
      "**/.agents/**",
      ".agent",
      ".agent/**",
      "**/.agent",
      "**/.agent/**",
      "_agents",
      "_agents/**",
      "**/_agents",
      "**/_agents/**",
      "_agent",
      "_agent/**",
      "**/_agent",
      "**/_agent/**",
      ".antigravity-plugin",
      ".antigravity-plugin/**",
      "**/.antigravity-plugin",
      "**/.antigravity-plugin/**",
      ".gemini-plugin",
      ".gemini-plugin/**",
      "**/.gemini-plugin",
      "**/.gemini-plugin/**",
      ".claude-plugin",
      ".claude-plugin/**",
      "**/.claude-plugin",
      "**/.claude-plugin/**",
      "gemini-extension.json",
      "**/gemini-extension.json",
      "GEMINI.md",
      "**/GEMINI.md",
      "AGENTS.md",
      "**/AGENTS.md",
      "CLAUDE.md",
      "**/CLAUDE.md",
      ".mcp.json",
      "**/.mcp.json",
      ".claude",
      ".claude/**",
      "**/.claude",
      "**/.claude/**",
      ".cursor",
      ".cursor/**",
      "**/.cursor",
      "**/.cursor/**",
      ".opencode",
      ".opencode/**",
      "**/.opencode",
      "**/.opencode/**",
      "opencode.json",
      "**/opencode.json",
      "opencode.jsonc",
      "**/opencode.jsonc",
      ".pi",
      ".pi/**",
      "**/.pi",
      "**/.pi/**",
      ".github",
      ".github/workflows",
      ".github/workflows/**",
      "**/.github/workflows",
      "**/.github/workflows/**",
      ".srt-settings.json",
      "**/.srt-settings.json",
      "profiles",
      "profiles/**",
      "scripts",
      "scripts/**",
      ".cortex-pack",
      ".cortex-pack/**",
      "**/.cortex-pack",
      "**/.cortex-pack/**",
      "toolchains",
      "toolchains/**",
      "toolchains.lock.json",
      "**/toolchains.lock.json",
      "policy.lock.json",
      "**/policy.lock.json",
      ".container-use",
      ".container-use/**",
      "**/.container-use",
      "**/.container-use/**",
      ".env",
      ".env.*",
      "**/.env",
      "**/.env.*"
    ]
  }
}
"#;

const V390_CANONICAL_CONTAINER_USE_ENV_JSON: &str = r#"{
  "workdir": "/workdir",
  "base_image": "cgr.dev/chainguard/wolfi-base:latest",
  "setup_commands": [
    "apk add --no-cache git ca-certificates nodejs npm",
    "id -u agent >/dev/null 2>&1 || adduser -D -u 1000 agent"
  ],
  "install_commands": [
    "find /workdir -mindepth 1 -maxdepth 1 ! -name '.git' ! -name '.cortex' ! -name '_cortex' ! -name '_genesis' ! -name '.agents' ! -name '.agent' ! -name '_agents' ! -name '_agent' ! -name '.antigravity-plugin' ! -name '.gemini-plugin' ! -name '.claude-plugin' ! -name '.gemini' ! -name 'gemini-extension.json' ! -name 'GEMINI.md' ! -name 'AGENTS.md' ! -name 'CLAUDE.md' ! -name '.mcp.json' ! -name '.claude' ! -name '.cursor' ! -name '.opencode' ! -name 'opencode.json' ! -name 'opencode.jsonc' ! -name '.pi' ! -name '.github' ! -name '.container-use' ! -name '.srt-settings.json' ! -name 'profiles' ! -name 'scripts' ! -name '.cortex-pack' ! -name '*.cortex-pack' ! -name 'toolchains' ! -name 'toolchains.lock.json' ! -name 'policy.lock.json' ! -name '.env*' -exec chown -Rh agent:agent {} +",
    "chown root:root /workdir && chmod 0755 /workdir",
    "for p in .git .cortex .cortex/rules _cortex/decisions _genesis .agents .agent _agents _agent .antigravity-plugin .gemini-plugin .claude-plugin .gemini gemini-extension.json GEMINI.md AGENTS.md CLAUDE.md .mcp.json .claude .cursor .opencode opencode.json opencode.jsonc .pi .github .github/workflows .container-use .srt-settings.json profiles scripts .cortex-pack toolchains toolchains.lock.json policy.lock.json; do [ -e \"/workdir/$p\" ] && chown -Rh root:root \"/workdir/$p\" && chmod -R a-w \"/workdir/$p\" || true; done; for p in /workdir/*.cortex-pack; do [ -e \"$p\" ] && chown -Rh root:root \"$p\" && chmod -R a-w \"$p\" || true; done",
    "find /workdir -mindepth 1 \\( -name '.cortex' -o -name '.agents' -o -name '.agent' -o -name '_agents' -o -name '_agent' -o -name '.antigravity-plugin' -o -name '.gemini-plugin' -o -name '.claude-plugin' -o -name '.gemini' -o -name '.claude' -o -name '.cursor' -o -name '.opencode' -o -name 'opencode.json' -o -name 'opencode.jsonc' -o -name '.pi' -o -name 'gemini-extension.json' -o -name 'GEMINI.md' -o -name 'AGENTS.md' -o -name 'CLAUDE.md' -o -name '.mcp.json' -o -name '.srt-settings.json' -o -name 'toolchains.lock.json' -o -name 'policy.lock.json' -o -name '.cortex-pack' -o -name '*.cortex-pack' -o -name '.env' -o -name '.env.*' \\) -exec chown -Rh root:root {} + -exec chmod -R a-w {} +",
    "find /workdir -mindepth 1 \\( -name '.env' -o \\( -name '.env.*' ! -name '.env.example' ! -name '.env.sample' ! -name '.env.template' ! -name '.env.dist' \\) \\) -exec chown -Rh root:root {} + -exec chmod -R 000 {} + && ( [ ! -e /workdir/.git/cortex ] || ( chown -Rh root:root /workdir/.git/cortex && chmod -R 000 /workdir/.git/cortex ) )",
    "mkdir -p /home/agent/.gemini /home/agent/.config/opencode /home/agent/.pi && chown -Rh root:root /home/agent/.gemini /home/agent/.config/opencode /home/agent/.pi && chmod 0500 /home/agent/.gemini /home/agent/.config/opencode /home/agent/.pi"
  ],
  "env": [
    "CORTEX_SUBAGENT_HARNESS=container-use",
    "CORTEX_PROTECTED_RO_PATHS=.git:.cortex:_cortex/decisions:_genesis:.agents:.claude:.cursor:.opencode:opencode.json:opencode.jsonc:.pi:.gemini:GEMINI.md:AGENTS.md:CLAUDE.md:.mcp.json:.github:profiles:scripts:.cortex-pack:*.cortex-pack:toolchains:toolchains.lock.json:policy.lock.json:.container-use:.srt-settings.json:.env:/home/agent/.gemini:/home/agent/.config/opencode:/home/agent/.pi",
    "HOME=/home/agent"
  ]
}
"#;

const V390_CANONICAL_CORTEX_CI_YML: &str = r#"# File: .github/workflows/cortex-ci.yml
name: CORTEX-OS Architectural & Security CI Gate

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]
  push:
    branches: [main]
  workflow_dispatch:
    inputs:
      run_tier2_scip:
        description: "Force Tier 2 SCIP cross-file assertion gate"
        required: false
        type: boolean
        default: true

permissions: {}

concurrency:
  group: cortex-ci-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: true

env:
  # Configure immutable @sha256:<64-hex> digest-pinned images via repository variables.
  CORTEX_CI_IMAGE: ${{ vars.CORTEX_CI_IMAGE }}
  CORTEX_SCIP_IMAGE: ${{ vars.CORTEX_SCIP_IMAGE }}
  MI_PURGE_DELAY: "0"

jobs:
  tier1-ast-gate:
    name: "Tier 1: Stateless AST & Policy Tamper Gate (P95 < 15s CI / <= 8s local, <120 MB RSS)"
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      contents: read
      pull-requests: read
      security-events: write
    outputs:
      base_sha: ${{ steps.git_endpoints.outputs.base_sha }}
      head_sha: ${{ steps.git_endpoints.outputs.head_sha }}

    steps:
      - name: Checkout full commit graph with blobless filter (PATCH-V33-07)
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0
          filter: blob:none

      - name: Verify non-shallow graph, hydrate endpoints, and scrub Git credentials
        id: git_endpoints
        shell: bash
        run: |
          set -euo pipefail
          GIT_DIR="$(git rev-parse --git-dir)"
          if [ -f "${GIT_DIR}/shallow" ]; then
            echo "::error::CORTEX_ERR_SHALLOW_REPO: shallow clone cannot compute merge-base or renames" >&2
            exit 64
          fi

          if [ "${{ github.event_name }}" = "pull_request" ] && [ -n "${{ github.event.pull_request.base.sha }}" ]; then
            BASE_REF="${{ github.event.pull_request.base.sha }}"
            HEAD_SHA="$(git rev-parse HEAD^2 2>/dev/null || echo "${{ github.event.pull_request.head.sha }}")"
            MERGE_BASE="$(git merge-base "$BASE_REF" "$HEAD_SHA")"
          else
            # Fallback for push events on main / workflow_dispatch
            HEAD_SHA="${{ github.sha }}"
            MERGE_BASE="${{ github.event.before }}"
            if [ -z "$MERGE_BASE" ] || [ "$MERGE_BASE" = "0000000000000000000000000000000000000000" ]; then
              MERGE_BASE="$(git rev-parse "${HEAD_SHA}^1" 2>/dev/null || echo "$HEAD_SHA")"
            fi
          fi

          echo "base_sha=${MERGE_BASE}" >> "$GITHUB_OUTPUT"
          echo "head_sha=${HEAD_SHA}" >> "$GITHUB_OUTPUT"

          mkdir -p .cortex-ci-tmp

          # Hydrate promisor blobs on private repos while Git credentials are active,
          # compute two-endpoint rename map with unquoted UTF-8 paths ([SERAPH-S4-04])
          git -c core.quotePath=false diff -M70% --name-status --diff-filter=R "$MERGE_BASE" "$HEAD_SHA" \
            > .cortex-ci-tmp/rename-map.tsv
          git -c core.quotePath=false diff --name-only "$MERGE_BASE" "$HEAD_SHA" \
            > .cortex-ci-tmp/changed-files.txt

          git archive "$MERGE_BASE" >/dev/null
          git archive "$HEAD_SHA" >/dev/null

          # Materialize clean read-only --base policy tree outside writable workspace (`#11`, `#56`)
          if [ -L .cortex-ci-tmp ] || [ -L .cortex-ci-tmp/base-policy ]; then
            echo "::error::POLICY_TAMPER_DETECTED: symlinked .cortex-ci-tmp directory" >&2
            exit 78
          fi
          chmod -R u+w .cortex-ci-tmp/base-policy 2>/dev/null || true
          rm -rf .cortex-ci-tmp/base-policy
          mkdir -p .cortex-ci-tmp/base-policy
          if git ls-tree -r "$MERGE_BASE" -- .cortex _cortex _genesis .cortex-pack policy.lock.json | grep -Eq '^120000 '; then
            echo "::error::POLICY_TAMPER_DETECTED: symlinked policy entry in MERGE_BASE" >&2
            exit 78
          fi
          for policy_path in .cortex/rules _cortex/decisions _genesis/constitution.yaml _genesis/maintainers.toml .cortex-pack policy.lock.json; do
            if git cat-file -e "${MERGE_BASE}:${policy_path}" 2>/dev/null; then
              git archive "$MERGE_BASE" "$policy_path" | tar --no-same-owner --no-same-permissions -x -C .cortex-ci-tmp/base-policy
            fi
          done
          chmod -R a-w .cortex-ci-tmp/base-policy
          # Immediately scrub persisted GitHub auth headers before any container or PR code runs
          git config --local --unset-all http.https://github.com/.extraheader || true

      - name: Enforce --base Policy Tamper Lock (POLICY_TAMPER_DETECTED)
        shell: bash
        env:
          HAS_POLICY_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:policy-approved') }}
        run: |
          set -euo pipefail
          BASE_SHA="${{ steps.git_endpoints.outputs.base_sha }}"
          HEAD_SHA="${{ steps.git_endpoints.outputs.head_sha }}"

          TAMPER_FILES="$(git -c core.quotePath=false diff --name-only "$BASE_SHA" "$HEAD_SHA" -- \
            ':(icase).cortex' ':(icase).cortex/**' ':(icase)**/.cortex' ':(icase)**/.cortex/**' \
            ':(icase)_cortex' ':(icase)_cortex/**' ':(icase)**/_cortex' ':(icase)**/_cortex/**' \
            ':(icase)_genesis' ':(icase)_genesis/**' ':(icase)**/_genesis' ':(icase)**/_genesis/**' \
            ':(icase).agents' ':(icase).agents/**' ':(icase)**/.agents' ':(icase)**/.agents/**' \
            ':(icase).agent' ':(icase).agent/**' ':(icase)**/.agent' ':(icase)**/.agent/**' \
            ':(icase)_agents' ':(icase)_agents/**' ':(icase)**/_agents' ':(icase)**/_agents/**' \
            ':(icase)_agent' ':(icase)_agent/**' ':(icase)**/_agent' ':(icase)**/_agent/**' \
            ':(icase).antigravity-plugin' ':(icase).antigravity-plugin/**' ':(icase)**/.antigravity-plugin' ':(icase)**/.antigravity-plugin/**' \
            ':(icase).gemini-plugin' ':(icase).gemini-plugin/**' ':(icase)**/.gemini-plugin' ':(icase)**/.gemini-plugin/**' \
            ':(icase).claude-plugin' ':(icase).claude-plugin/**' ':(icase)**/.claude-plugin' ':(icase)**/.claude-plugin/**' \
            ':(icase).gemini' ':(icase).gemini/**' ':(icase)**/.gemini' ':(icase)**/.gemini/**' \
            ':(icase)gemini-extension.json' ':(icase)**/gemini-extension.json' \
            ':(icase)GEMINI.md' ':(icase)**/GEMINI.md' \
            ':(icase)AGENTS.md' ':(icase)**/AGENTS.md' \
            ':(icase)CLAUDE.md' ':(icase)**/CLAUDE.md' \
            ':(icase).mcp.json' ':(icase)**/.mcp.json' \
            ':(icase).claude' ':(icase).claude/**' ':(icase)**/.claude' ':(icase)**/.claude/**' \
            ':(icase).cursor' ':(icase).cursor/**' ':(icase)**/.cursor' ':(icase)**/.cursor/**' \
            ':(icase).opencode' ':(icase).opencode/**' ':(icase)**/.opencode' ':(icase)**/.opencode/**' \
            ':(icase)opencode.json' ':(icase)**/opencode.json' \
            ':(icase)opencode.jsonc' ':(icase)**/opencode.jsonc' \
            ':(icase).pi' ':(icase).pi/**' ':(icase)**/.pi' ':(icase)**/.pi/**' \
            ':(icase).github/workflows' ':(icase).github/workflows/**' \
            ':(icase).srt-settings.json' ':(icase)**/.srt-settings.json' \
            ':(icase)profiles' ':(icase)profiles/**' \
            ':(icase)scripts' ':(icase)scripts/**' \
            ':(icase).cortex-pack' ':(icase).cortex-pack/**' ':(icase)**/.cortex-pack' ':(icase)**/.cortex-pack/**' ':(icase)*.cortex-pack' ':(icase)**/*.cortex-pack' \
            ':(icase)toolchains' ':(icase)toolchains/**' \
            ':(icase)toolchains.lock.json' ':(icase)**/toolchains.lock.json' \
            ':(icase)policy.lock.json' ':(icase)**/policy.lock.json' \
            ':(icase).container-use' ':(icase).container-use/**' \
            ':(icase).cortex-ci-tmp' ':(icase).cortex-ci-tmp/**' \
            ':(icase).cortex-ci-out' ':(icase).cortex-ci-out/**' \
            ':(icase).cortex-tier2-out' ':(icase).cortex-tier2-out/**' \
            ':(icase).env' ':(icase).env.*' ':(icase)**/.env' ':(icase)**/.env.*' \
            ':(exclude,icase).env.example' ':(exclude,icase)**/.env.example' \
            ':(exclude,icase).env.sample' ':(exclude,icase)**/.env.sample' \
            ':(exclude,icase).env.template' ':(exclude,icase)**/.env.template' \
            ':(exclude,icase).env.dist' ':(exclude,icase)**/.env.dist' || true)"

          if [ -n "$TAMPER_FILES" ] && [ "${HAS_POLICY_APPROVAL}" != "true" ]; then
            echo "::error::POLICY_TAMPER_DETECTED: Protected policy/workflow/sandbox paths modified without CODEOWNERS + 'cortex:policy-approved' label:"
            echo "$TAMPER_FILES"
            exit 78
          fi

          # Quarantine unapproved external PR markdown asserting HUMAN_VERIFIED frontmatter (PATCH-V33-08)
          while IFS= read -r -d '' md_file; do
            [ -n "$md_file" ] || continue
            if git show "${HEAD_SHA}:${md_file}" 2>/dev/null | grep -Eq '^epistemic_status:\s*HUMAN_VERIFIED'; then
              if [ "${HAS_POLICY_APPROVAL}" != "true" ]; then
                echo "::warning file=${md_file}::External PR frontmatter HUMAN_VERIFIED downgraded to PROVISIONAL quarantine"
              fi
            fi
          done < <(git -c core.quotePath=false diff -z --name-only "$BASE_SHA" "$HEAD_SHA" -- ':(icase)_cortex/decisions/**/*.md' ':(icase)docs/adr/**/*.md' || true)

      - name: Run Stateless Tier 1 AST Gate (--network=none --read-only, --no-ignore)
        shell: bash
        env:
          HAS_POLICY_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:policy-approved') }}
          HAS_SUPPRESSION_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:suppression-approved') }}
        run: |
          set -euo pipefail
          BASE_SHA="${{ steps.git_endpoints.outputs.base_sha }}"
          HEAD_SHA="${{ steps.git_endpoints.outputs.head_sha }}"
          mkdir -p .cortex-ci-out
          APPROVAL_FLAGS=()
          if [ "${HAS_POLICY_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--policy-approved)
          fi
          if [ "${HAS_SUPPRESSION_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--suppression-approved)
          fi

          if ! printf '%s' "${CORTEX_CI_IMAGE}" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$'; then
            echo "::error::CHECKSUM_MISMATCH: CORTEX_CI_IMAGE must be pinned to an immutable @sha256:<64-hex> digest" >&2
            exit 74
          fi

          # Enforce stateless offline analysis: base policies mounted :ro, output owned by runner UID/GID, no network
          docker run --rm \
            --network=none \
            --read-only \
            --cap-drop=ALL \
            --security-opt=no-new-privileges:true \
            --user "$(id -u):$(id -g)" \
            --memory=192m \
            --tmpfs /tmp:rw,noexec,nosuid,size=64m \
            -v "${PWD}:/workspace:ro" \
            -v "${PWD}/.cortex-ci-tmp/base-policy:/policy-base:ro" \
            -v "${PWD}/.cortex-ci-tmp/rename-map.tsv:/run-meta/rename-map.tsv:ro" \
            -v "${PWD}/.cortex-ci-out:/out:rw" \
            -e MI_PURGE_DELAY=0 \
            "${CORTEX_CI_IMAGE}" \
            ci-check \
              --tier 1 \
              --base "$BASE_SHA" \
              --head "$HEAD_SHA" \
              --policy-dir /policy-base \
              --rename-map /run-meta/rename-map.tsv \
              --max-fanout-files 200 \
              --min-ast-nodes 15 \
              --min-normalized-tokens 25 \
              --no-ignore \
              ${APPROVAL_FLAGS[@]+"${APPROVAL_FLAGS[@]}"} \
              --sarif-out /out/cortex-tier1.sarif
      - name: Upload Tier 1 SARIF Results
        if: always() && hashFiles('.cortex-ci-out/cortex-tier1.sarif') != ''
        uses: github/codeql-action/upload-sarif@ce28f5bb42b7a9f2c824e633a3f6ee835bab6858 # v3.29.0
        with:
          sarif_file: .cortex-ci-out/cortex-tier1.sarif
          category: cortex-tier1-ast

  tier2-scip-deep-gate:
    name: "Tier 2: Isolated SCIP Path Assertion Gate (>=16 GB RAM, P95 < 90s)"
    needs: [tier1-ast-gate]
    if: >-
      (github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:tier2-scip')) ||
      (github.event_name == 'workflow_dispatch' && inputs.run_tier2_scip)
    # Must satisfy >= 16 GB RAM requirement for SCIP indexing (PATCH-V33-06)
    runs-on: ubuntu-latest-16core
    timeout-minutes: 20
    permissions:
      contents: read
      pull-requests: read
      security-events: write

    steps:
      - name: Checkout full commit graph with blobless filter
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          fetch-depth: 0
          filter: blob:none

      - name: Materialize detached BASE/HEAD shadow worktrees, trusted BASE sandbox script, scrub credentials & warm caches
        env:
          BASE_SHA: ${{ needs.tier1-ast-gate.outputs.base_sha }}
          HEAD_SHA: ${{ needs.tier1-ast-gate.outputs.head_sha }}
        shell: bash
        run: |
          set -euo pipefail
          TIER2_TMP="${RUNNER_TEMP}/cortex-tier2"
          chmod -R u+w "${TIER2_TMP}/base-policy" 2>/dev/null || true
          rm -rf "${TIER2_TMP}"
          mkdir -p "${TIER2_TMP}"/{base,head,out-base,out-head,cache,base-policy}
          mkdir -p .cortex-tier2-out

          git worktree add --detach "${TIER2_TMP}/base" "$BASE_SHA"
          git worktree add --detach "${TIER2_TMP}/head" "$HEAD_SHA"

          # Materialize base policy and trusted sandbox runner STRICTLY from BASE_SHA (never untrusted PR HEAD)
          if git ls-tree -r "$BASE_SHA" -- .cortex _cortex _genesis .cortex-pack policy.lock.json scripts/cortex-scip-linux-sandbox.sh | grep -Eq '^120000 '; then
            echo "::error::POLICY_TAMPER_DETECTED: symlinked policy or SCIP sandbox script in BASE_SHA" >&2
            exit 78
          fi
          for policy_path in .cortex/rules _cortex/decisions _genesis/constitution.yaml _genesis/maintainers.toml .cortex-pack policy.lock.json; do
            if git cat-file -e "${BASE_SHA}:${policy_path}" 2>/dev/null; then
              git archive "$BASE_SHA" "$policy_path" | tar --no-same-owner --no-same-permissions -x -C "${TIER2_TMP}/base-policy"
            fi
          done
          chmod -R a-w "${TIER2_TMP}/base-policy"
          git show "${BASE_SHA}:scripts/cortex-scip-linux-sandbox.sh" > "${TIER2_TMP}/trusted-scip-sandbox.sh"
          chmod 0700 "${TIER2_TMP}/trusted-scip-sandbox.sh"
          # Immediately scrub persisted GitHub auth headers BEFORE any dependency fetch / build hooks
          git config --local --unset-all http.https://github.com/.extraheader || true

          # Hydrate Rust/Node dependencies into isolated CI cache dirs BEFORE offline SCIP cut
          if [ -f "${TIER2_TMP}/base/Cargo.toml" ]; then
            CARGO_HOME="${TIER2_TMP}/cache/cargo" cargo fetch --locked --manifest-path "${TIER2_TMP}/base/Cargo.toml"
          fi
          if [ -f "${TIER2_TMP}/head/Cargo.toml" ]; then
            CARGO_HOME="${TIER2_TMP}/cache/cargo" cargo fetch --locked --manifest-path "${TIER2_TMP}/head/Cargo.toml"
          fi
          if [ -f "${TIER2_TMP}/head/pnpm-lock.yaml" ]; then
            PNPM_HOME="${TIER2_TMP}/cache/pnpm" pnpm fetch --frozen-lockfile --dir "${TIER2_TMP}/head"
          fi

      - name: Generate BASE & HEAD SCIP artifacts via BASE-pinned isolated sandbox (--ci-ephemeral --offline)
        env:
          CI: "true"
          NODE_OPTIONS: "--max-old-space-size=8192"
        shell: bash
        run: |
          set -euo pipefail
          TIER2_TMP="${RUNNER_TEMP}/cortex-tier2"
          if ! printf '%s' "${CORTEX_SCIP_IMAGE}" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$'; then
            echo "::error::CHECKSUM_MISMATCH: CORTEX_SCIP_IMAGE must be pinned to an immutable @sha256:<64-hex> digest" >&2
            exit 74
          fi

          "${TIER2_TMP}/trusted-scip-sandbox.sh" \
            --ci-ephemeral \
            --offline \
            --worktree "${TIER2_TMP}/base" \
            --cargo-home "${TIER2_TMP}/cache/cargo" \
            --scip-out "${TIER2_TMP}/out-base/base.scip"

          "${TIER2_TMP}/trusted-scip-sandbox.sh" \
            --ci-ephemeral \
            --offline \
            --worktree "${TIER2_TMP}/head" \
            --cargo-home "${TIER2_TMP}/cache/cargo" \
            --scip-out "${TIER2_TMP}/out-head/head.scip"

      - name: Run Stateless Tier 2 SCIP Gate (--base-scip & --head-scip)
        shell: bash
        env:
          HAS_POLICY_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:policy-approved') }}
          HAS_SUPPRESSION_APPROVAL: ${{ github.event_name == 'pull_request' && contains(github.event.pull_request.labels.*.name, 'cortex:suppression-approved') }}
        run: |
          set -euo pipefail
          BASE_SHA="${{ needs.tier1-ast-gate.outputs.base_sha }}"
          HEAD_SHA="${{ needs.tier1-ast-gate.outputs.head_sha }}"
          TIER2_TMP="${RUNNER_TEMP}/cortex-tier2"
          mkdir -p .cortex-tier2-out
          APPROVAL_FLAGS=()
          if [ "${HAS_POLICY_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--policy-approved)
          fi
          if [ "${HAS_SUPPRESSION_APPROVAL}" = "true" ]; then
            APPROVAL_FLAGS+=(--suppression-approved)
          fi

          if ! printf '%s' "${CORTEX_CI_IMAGE}" | grep -Eq '^[^[:space:]@]+@sha256:[0-9a-f]{64}$'; then
            echo "::error::CHECKSUM_MISMATCH: CORTEX_CI_IMAGE must be pinned to an immutable @sha256:<64-hex> digest" >&2
            exit 74
          fi

          docker run --rm \
            --network=none \
            --read-only \
            --cap-drop=ALL \
            --security-opt=no-new-privileges:true \
            --user "$(id -u):$(id -g)" \
            --tmpfs /tmp:rw,noexec,nosuid,size=128m \
            -v "${PWD}:/workspace:ro" \
            -v "${TIER2_TMP}/base-policy:/policy-base:ro" \
            -v "${TIER2_TMP}/out-base/base.scip:/scip/base.scip:ro" \
            -v "${TIER2_TMP}/out-head/head.scip:/scip/head.scip:ro" \
            -v "${PWD}/.cortex-tier2-out:/out:rw" \
            -e MI_PURGE_DELAY=0 \
            "${CORTEX_CI_IMAGE}" \
            ci-check \
              --tier 2 \
              --base "$BASE_SHA" \
              --head "$HEAD_SHA" \
              --policy-dir /policy-base \
              --base-scip /scip/base.scip \
              --head-scip /scip/head.scip \
              --no-ignore \
              ${APPROVAL_FLAGS[@]+"${APPROVAL_FLAGS[@]}"} \
              --sarif-out /out/cortex-tier2.sarif
      - name: Upload Tier 2 SARIF Results
        if: always() && hashFiles('.cortex-tier2-out/cortex-tier2.sarif') != ''
        uses: github/codeql-action/upload-sarif@ce28f5bb42b7a9f2c824e633a3f6ee835bab6858 # v3.29.0
        with:
          sarif_file: .cortex-tier2-out/cortex-tier2.sarif
          category: cortex-tier2-scip
"#;

fn v390_rule_files(lean: bool) -> Vec<(&'static str, String)> {
    let body = if lean {
        V390_CORE_BODY_LEAN
    } else {
        V390_CORE_BODY_SOCRATIC
    };
    vec![
        (
            "AGENTS.md",
            format!(
                "# CORTEX-OS Workspace Governance Rules\n\nFollow these non-negotiable safeguards across Google Antigravity (`agy`), Claude Code, Cursor, OpenCode, Pi, Codex, and all AI coding agents in this repository:\n\n{body}"
            ),
        ),
        (
            ".agents/plugins/cortex-os/rules/AGENTS.md",
            format!(
                "# CORTEX-OS Workspace Governance Rules (Google Antigravity)\n\nFollow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):\n\n{body}{V390_AGY_RUNTIME_NOTE}"
            ),
        ),
        (
            ".claude/CLAUDE.md",
            format!(
                "# CORTEX-OS Workspace Governance Rules (Claude Code)\n\nFollow these non-negotiable safeguards across Claude Code (`claude`) sessions:\n\n{body}"
            ),
        ),
        (
            ".cursor/rules/cortex-os.mdc",
            format!(
                "---\ndescription: CORTEX-OS Workspace Governance, Cognitive Gates & Tamper Prohibitions\nalwaysApply: true\n---\n\n# CORTEX-OS Workspace Governance Rules (Cursor)\n\nFollow these non-negotiable safeguards across Cursor Agent sessions:\n\n{body}"
            ),
        ),
        (
            ".gemini/GEMINI.md",
            format!(
                "# CORTEX-OS Workspace Governance Rules (Gemini Legacy Enterprise/Vertex)\n\nNote: Consumer Gemini CLI retired June 18, 2026 in favor of Google Antigravity (`agy`). Follow these safeguards in legacy enterprise/Vertex `gemini` sessions:\n\n{body}"
            ),
        ),
    ]
}

#[test]
fn v390_all_25_unmodified_templates_classify_as_safe_template_update_without_conflicts() {
    assert_eq!(HISTORICAL_V390_HASHES.len(), 25);

    let wf_paths = [
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        ".claude/skills/cortex-workflow/SKILL.md",
        ".cursor/skills/cortex-workflow/SKILL.md",
        ".opencode/skills/cortex-workflow/SKILL.md",
        ".pi/skills/cortex-workflow/SKILL.md",
    ];
    let adr_paths = [
        ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
        ".claude/skills/cortex-adr-and-decisions/SKILL.md",
        ".cursor/skills/cortex-adr-and-decisions/SKILL.md",
        ".opencode/skills/cortex-adr-and-decisions/SKILL.md",
        ".pi/skills/cortex-adr-and-decisions/SKILL.md",
    ];

    let wf_sha = sha256_hex(V390_SKILL_CORTEX_WORKFLOW_MD.as_bytes());
    let adr_sha = sha256_hex(V390_SKILL_CORTEX_ADR_MD.as_bytes());
    let cursor_adr_sha = sha256_hex(V390_CURSOR_ADR_MDC.as_bytes());
    let plugin_sha = sha256_hex(V390_ANTIGRAVITY_PLUGIN_JSON.as_bytes());
    let ci_sha = sha256_hex(V390_CANONICAL_CORTEX_CI_YML.as_bytes());
    let srt_sha = sha256_hex(V390_CANONICAL_SRT_SETTINGS_JSON.as_bytes());
    let cu_sha = sha256_hex(V390_CANONICAL_CONTAINER_USE_ENV_JSON.as_bytes());

    for rel in wf_paths {
        assert!(
            HISTORICAL_V390_HASHES.iter().any(|(p, h)| *p == rel && *h == wf_sha),
            "HISTORICAL_V390_HASHES missing v3.9.0 workflow skill digest ({wf_sha}) for {rel}"
        );
    }
    for rel in adr_paths {
        assert!(
            HISTORICAL_V390_HASHES.iter().any(|(p, h)| *p == rel && *h == adr_sha),
            "HISTORICAL_V390_HASHES missing v3.9.0 ADR skill digest ({adr_sha}) for {rel}"
        );
    }
    for (rel, sha) in [
        (".cursor/rules/cortex-adr.mdc", cursor_adr_sha.as_str()),
        (".agents/plugins/cortex-os/plugin.json", plugin_sha.as_str()),
        (".github/workflows/cortex-ci.yml", ci_sha.as_str()),
        ("profiles/.srt-settings.json", srt_sha.as_str()),
        (".container-use/environment.json", cu_sha.as_str()),
    ] {
        assert!(
            HISTORICAL_V390_HASHES.iter().any(|(p, h)| *p == rel && *h == sha),
            "HISTORICAL_V390_HASHES missing v3.9.0 digest ({sha}) for {rel}"
        );
        let matched = match_historical_template(rel, sha, &BTreeMap::new())
            .unwrap_or_else(|| panic!("match_historical_template missed v3.9.0 {rel}"));
        assert_eq!(matched.0, "3.9.0");
    }

    // Verify both socratic and lean verbatim v3.9.0 workspaces plan with 0 conflicts.
    for lean in [false, true] {
        let tmp = ScopedTempDir::new(if lean { "unmanaged-lean" } else { "unmanaged-soc" });
        let ws = tmp.path.join("ws");
        let ch = tmp.path.join("ch");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let mut expected_safe = Vec::new();
        for (rel, content) in v390_rule_files(lean) {
            let sha = sha256_hex(content.as_bytes());
            assert!(
                HISTORICAL_V390_HASHES.iter().any(|(p, h)| *p == rel && *h == sha),
                "HISTORICAL_V390_HASHES missing v3.9.0 digest ({sha}) for {rel} (lean={lean})"
            );
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, content).unwrap();
            expected_safe.push(rel);
        }
        for rel in wf_paths {
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, V390_SKILL_CORTEX_WORKFLOW_MD).unwrap();
            expected_safe.push(rel);
        }
        for rel in adr_paths {
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, V390_SKILL_CORTEX_ADR_MD).unwrap();
            expected_safe.push(rel);
        }
        for (rel, body) in [
            (".cursor/rules/cortex-adr.mdc", V390_CURSOR_ADR_MDC),
            (".github/workflows/cortex-ci.yml", V390_CANONICAL_CORTEX_CI_YML),
            ("profiles/.srt-settings.json", V390_CANONICAL_SRT_SETTINGS_JSON),
            (".container-use/environment.json", V390_CANONICAL_CONTAINER_USE_ENV_JSON),
        ] {
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, body).unwrap();
            expected_safe.push(rel);
        }

        let plugin_rel = ".agents/plugins/cortex-os/plugin.json";
        let plugin_full = ws.join(plugin_rel);
        fs::create_dir_all(plugin_full.parent().unwrap()).unwrap();
        fs::write(&plugin_full, V390_ANTIGRAVITY_PLUGIN_JSON).unwrap();

        let mut opts = UpgradeOptions::new(ws, ch);
        opts.skip_db = true;
        opts.target_version_override = Some("3.9.1".to_string());
        let plan = plan_upgrade(&opts).expect("plan_upgrade must succeed");

        let conflicts: Vec<_> = plan
            .entries
            .iter()
            .filter(|e| e.classification == UpgradeClass::ConflictNeedsMerge)
            .collect();
        assert!(
            conflicts.is_empty(),
            "unmodified v3.9.0 workspace (lean={lean}) produced false CONFLICT_NEEDS_MERGE: {conflicts:?}"
        );

        for rel in expected_safe {
            let entry = plan
                .entries
                .iter()
                .find(|e| e.path == rel)
                .unwrap_or_else(|| panic!("plan missing {rel}"));
            assert_eq!(
                entry.classification,
                UpgradeClass::SafeTemplateUpdate,
                "v3.9.0 {rel} (lean={lean}) must classify as SAFE_TEMPLATE_UPDATE, got {:?}",
                entry.classification
            );
        }

        if env!("CARGO_PKG_VERSION") == "3.9.0" {
            assert!(
                !plan.entries.iter().any(|e| e.path == plugin_rel),
                "while CARGO_PKG_VERSION == 3.9.0, plugin.json should be omitted from plan.entries"
            );
            assert!(
                plan.up_to_date_managed_files >= 1,
                "while CARGO_PKG_VERSION == 3.9.0, plugin.json should be counted in up_to_date_managed_files (got {})",
                plan.up_to_date_managed_files
            );
        } else {
            let plugin_entry = plan
                .entries
                .iter()
                .find(|e| e.path == plugin_rel)
                .expect("plan missing plugin.json");
            assert_eq!(
                plugin_entry.classification,
                UpgradeClass::SafeTemplateUpdate,
                "v3.9.0 plugin.json (lean={lean}, pkg={}) got {:?}",
                env!("CARGO_PKG_VERSION"),
                plugin_entry.classification
            );
        }
    }
}

#[test]
fn v390_managed_workspace_upgrades_to_v391_and_converges_doc10_while_edited_file_conflicts() {
    let tmp = ScopedTempDir::new("managed-apply");
    let ws = tmp.path.join("ws");
    let ch = tmp.path.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    let agy_rules = ".agents/plugins/cortex-os/rules/AGENTS.md";
    let agy_wf = ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md";
    let agy_adr = ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md";
    let cursor_adr = ".cursor/rules/cortex-adr.mdc";
    let ci_yml = ".github/workflows/cortex-ci.yml";
    let srt_json = "profiles/.srt-settings.json";
    let cu_json = ".container-use/environment.json";

    let (_, agy_rules_v390) = v390_rule_files(false)
        .into_iter()
        .find(|(p, _)| *p == agy_rules)
        .expect("agy rules");

    let seeded: [(&str, &str); 7] = [
        (agy_rules, agy_rules_v390.as_str()),
        (agy_wf, V390_SKILL_CORTEX_WORKFLOW_MD),
        (agy_adr, V390_SKILL_CORTEX_ADR_MD),
        (cursor_adr, V390_CURSOR_ADR_MDC),
        (ci_yml, V390_CANONICAL_CORTEX_CI_YML),
        (srt_json, V390_CANONICAL_SRT_SETTINGS_JSON),
        (cu_json, V390_CANONICAL_CONTAINER_USE_ENV_JSON),
    ];

    let mut manifest = ManagedLockManifest::new("3.9.0");
    for (rel, body) in seeded {
        let full = ws.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, body).unwrap();
        manifest.entries.insert(
            rel.to_string(),
            ManagedEntry {
                managed_version: "3.9.0".to_string(),
                template_hash: sha256_hex(body.as_bytes()),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
    }
    write_manifest_nofollow(&ws, &manifest).unwrap();

    // 1. Pre-upgrade DOC-10 warns about v3.9.0 -> v3.9.1 safe template updates (0 tamper failures).
    let mut fail_before = None;
    let doc10_before = run_doc10_template_drift_check_with_cortex_home(
        &ws,
        Some(&ch),
        Some("3.9.1"),
        &mut fail_before,
    );
    assert!(fail_before.is_none());
    assert_eq!(doc10_before.check.status, "warn");

    // 2. Apply upgrade -> all 7 tracked templates update cleanly with 0 *.cortex-merge sidecars.
    let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
    opts.skip_db = true;
    opts.target_version_override = Some("3.9.1".to_string());
    let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty"))
        .expect("v3.9.0 -> v3.9.1 apply must succeed");
    assert!(
        report.merge_files.is_empty(),
        "unexpected *.cortex-merge sidecars: {:?}",
        report.merge_files
    );
    for (rel, _) in seeded {
        assert!(
            report.updated_files.iter().any(|p| p == rel),
            "expected {rel} in updated_files: {:?}",
            report.updated_files
        );
    }

    let upgraded_rules = fs::read_to_string(ws.join(agy_rules)).unwrap();
    assert!(upgraded_rules.len() <= 2300, "Antigravity socratic len={}", upgraded_rules.len());
    assert!(upgraded_rules.contains("never edit sealed ADRs"));
    assert!(!upgraded_rules.contains("profiles/**"));
    assert!(!upgraded_rules.contains("scripts/**"));

    assert_eq!(fs::read_to_string(ws.join(agy_wf)).unwrap(), SKILL_CORTEX_WORKFLOW_MD);
    assert_eq!(fs::read_to_string(ws.join(agy_adr)).unwrap(), SKILL_CORTEX_ADR_MD);
    assert_eq!(fs::read_to_string(ws.join(cursor_adr)).unwrap(), render_cursor_adr_mdc());

    let upgraded_ci = fs::read_to_string(ws.join(ci_yml)).unwrap();
    assert_eq!(upgraded_ci, CANONICAL_CORTEX_CI_YML);
    assert!(upgraded_ci.contains("diff --no-renames --name-only"));
    assert!(!upgraded_ci.contains("':(icase)profiles/**'"));

    let upgraded_srt = fs::read_to_string(ws.join(srt_json)).unwrap();
    validate_srt_settings_json_str(&upgraded_srt).expect("upgraded SRT must pass DOC-07");

    let upgraded_cu = fs::read_to_string(ws.join(cu_json)).unwrap();
    validate_container_use_env_json_str(&upgraded_cu)
        .expect("upgraded container-use env must pass DOC-07");

    // 3. Post-upgrade DOC-10 converges cleanly to `ok`.
    let mut fail_after = None;
    let doc10_after = run_doc10_template_drift_check_with_cortex_home(
        &ws,
        Some(&ch),
        Some("3.9.1"),
        &mut fail_after,
    );
    assert!(fail_after.is_none());
    assert_eq!(doc10_after.check.status, "ok", "detail={}", doc10_after.check.detail);

    // 4. Non-destructive safety: a locally edited v3.9.0 skill still yields CONFLICT_NEEDS_MERGE.
    let edited_tmp = ScopedTempDir::new("edited-conflict");
    let edited_ws = edited_tmp.path.join("ws");
    let edited_ch = edited_tmp.path.join("ch");
    fs::create_dir_all(&edited_ws).unwrap();
    fs::create_dir_all(&edited_ch).unwrap();
    let edited_path = edited_ws.join(agy_wf);
    fs::create_dir_all(edited_path.parent().unwrap()).unwrap();
    fs::write(
        &edited_path,
        format!("{V390_SKILL_CORTEX_WORKFLOW_MD}\n## Local Team Note\nCustom edit.\n"),
    )
    .unwrap();
    let mut edited_opts = UpgradeOptions::new(edited_ws, edited_ch);
    edited_opts.skip_db = true;
    edited_opts.target_version_override = Some("3.9.1".to_string());
    let edited_plan = plan_upgrade(&edited_opts).expect("plan edited workspace");
    let edited_entry = edited_plan
        .entries
        .iter()
        .find(|e| e.path == agy_wf)
        .expect("edited skill entry");
    assert_eq!(edited_entry.classification, UpgradeClass::ConflictNeedsMerge);
}
