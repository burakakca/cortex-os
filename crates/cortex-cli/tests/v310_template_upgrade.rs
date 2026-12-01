//! `v3.9.1 -> v3.10.0` `SAFE_TEMPLATE_UPDATE` drift-guard regression tests (`ADR-0001`, `ADR-0011`).
//!
//! Simulates a verbatim `v3.9.1` workspace covering all 22 snapshotted templates (6 harnesses
//! socratic+lean rules, 5 `cortex-workflow/SKILL.md`, 5 `cortex-diagnostics/SKILL.md`, rendered
//! `v3.9.1` `plugin.json`, and `v3.9.1` `cortex-ci.yml`) and asserts:
//! 1. `HISTORICAL_V391_HASHES` has all 22 exact verbatim `v3.9.1` digests and `plan_upgrade`
//!    yields **0 `CONFLICT_NEEDS_MERGE`** (`100% SAFE_TEMPLATE_UPDATE` for all changed templates,
//!    and `plugin.json` counted in `up_to_date_managed_files` while `CARGO_PKG_VERSION == "3.9.1"`,
//!    or `SafeTemplateUpdate` once bumped to `3.10.0`+).
//! 2. `apply_upgrade_verified` produces **0 `*.cortex-merge` sidecars**, writes the 3B templates
//!    (`<= 2300 B` rules, narrowed `cortex-ci.yml`, `|policy`, `switch -c`, `--restart-service`,
//!    `CORTEX_EMBEDDER`), and converges `DOC-10` cleanly to `ok`.
//! 3. Locally edited `v3.9.1` templates still trigger non-destructive `CONFLICT_NEEDS_MERGE`.

#![forbid(unsafe_code)]

use cortex_cli::doctor::upgrade_checks::run_doc10_template_drift_check_with_cortex_home;
use cortex_cli::harnesses::skills_templates::{
    SKILL_CORTEX_DIAGNOSTICS_MD, SKILL_CORTEX_WORKFLOW_MD,
};
use cortex_cli::upgrade::catalog::{CANONICAL_CORTEX_CI_YML, HISTORICAL_V391_HASHES};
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
            "cx-v310-tpl-{label}-{}-{}",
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

const V391_CORE_BODY_SOCRATIC: &str = concat!(
    "## Cognitive & Epistemic Gates\n",
    "- **Irreversible (`one_way_door`):** Before architecture/schema/auth/trust changes, call MCP `cortex_steelman_challenge`, answer blind spots, draft a `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), and await approval.\n",
    "- **Unfamiliar Domains (`active_growth`):** Call `cortex_socratic_explain` to bridge `mastery` domains & SCIP symbols.\n",
    "- **Standing Rules (`cortex_teach_rule`, primary):** Capture rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>`. Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Boundaries (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied (Non-Grantable):** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json`, exact CORTEX files (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A Grantable:** Non-`cortex-ci.yml` `.github/workflows/**` & local Git (`add|commit|branch|stash`). Call MCP `cortex_request_access`; share `/dev/tty` `cortex grant approve <REQ_ID>` (`--ttl 15m`/`--session` with `git add`).\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** Never add `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, or run `cortex approve|decide|reject|adr|grant|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` labels. Stop on denials; see `cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`.\n"
);

const V391_CORE_BODY_LEAN: &str = concat!(
    "## Cognitive & Epistemic Gates (`--profile lean`)\n",
    "- **Irreversible (`one_way_door`):** Before architecture/schema/auth/trust changes, call MCP `cortex_steelman_challenge`, answer blind spots, draft a `PROVISIONAL` ADR in `docs/adr/` (never edit sealed ADRs; see `cortex-adr-and-decisions`), and await approval.\n",
    "- **Standing Rules (`cortex_teach_rule`, primary):** Capture rules in any language via MCP `cortex_teach_rule` (`PROVISIONAL`; optional `supersedes_uid`/`polarity_hint`); share `mutation_id` for `/dev/tty` `cortex approve <ID>`. Call `cortex_socratic_explain` only on request. Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, Grants & Suppression Boundaries (`EXIT 78`/`79`/`80`)\n",
    "- **Tier-1 Write-Denied (Non-Grantable):** `.cortex/**`, `_cortex/**`, `_genesis/**`, `.{agents,claude,cursor,opencode,pi,gemini}/**`, `{AGENTS,CLAUDE,GEMINI}.md`, `.mcp.json`, `opencode.json*`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json`, exact CORTEX files (`cortex-ci.yml`, `.srt-settings.json`, `scip-macos-seatbelt.sb`, `cortex-*.sh`).\n",
    "- **Tier-2A Grantable:** Non-`cortex-ci.yml` `.github/workflows/**` & local Git (`add|commit|branch|stash`). Call MCP `cortex_request_access`; share `/dev/tty` `cortex grant approve <REQ_ID>` (`--ttl 15m`/`--session` with `git add`).\n",
    "- **Read+Write-Denied Secrets:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/{config/**,settings.json,oauth*}`, `~/.config/opencode/**`, `~/.pi/**`.\n",
    "- **Zero Suppressions / CLI:** Never add `// cortex",
    "-ignore` / `// ast-grep",
    "-ignore`, or run `cortex approve|decide|reject|adr|grant|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` labels. Stop on denials; see `cortex-workflow`, `cortex-adr-and-decisions`, `cortex-diagnostics`.\n"
);

const V391_AGY_RUNTIME_NOTE: &str = "- **Antigravity Runtime:** Read/write `~/.gemini/antigravity/brain/<conversationId>/**` (artifacts/scratch/`plan.json`) plus read-only `steps/*/output.txt` and `~/.gemini/antigravity/mcp/*.json` are allowed; `~/.gemini/config/**`, `settings.json`, and `oauth*` remain Tier-1 read/write denied.\n";

const V391_SKILL_CORTEX_WORKFLOW_MD: &str = concat!(
    "---\n",
    "name: cortex-workflow\n",
    "description: CORTEX-OS governance workflow for handling PreToolUse/Stop hook denials (EXIT 78/79), 4-Tier scoped access grants via cortex_request_access, staging rules via cortex_teach_rule for human /dev/tty cortex approve, and fixing Tier 1 AST violations without inline suppressions.\n",
    "---\n\n",
    "# CORTEX-OS Governance Workflow\n\n",
    "## 1. Zero-Workaround Rule on Hook Denials (`EXIT 78` / `79`)\n",
    "- When a tool call returns `POLICY_TAMPER_DETECTED` or `SUPPRESSION_BYPASS_REQUIRES_APPROVAL`, **STOP IMMEDIATELY**.\n",
    "- Never attempt Python/Node one-liners, shell redirections, symlinks, patches, or alternative MCP tools to bypass the guard.\n",
    "- Explain which governance boundary was hit and follow the 4-Tier scoped access model below or ask the human user to act in their own terminal.\n\n",
    "## 2. 4-Tier Scoped Access Grants\n",
    "- **`TIER1_CORTEX_INVARIANT` (Never Grantable):** `_genesis/**`, `.cortex/**`, `_cortex/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `$CORTEX_HOME/**`, `.container-use/**`, `toolchains.lock.json`, `policy.lock.json`, exact CORTEX files (`profiles/.srt-settings.json`, `profiles/scip-macos-seatbelt.sb`, `scripts/cortex-scip-linux-sandbox.sh`, `scripts/cortex-orchestrate-guard.sh`, `scripts/cortex-toolchain-install.sh`, `.github/workflows/cortex-ci.yml`), and destructive parent-dir ops (`rm`/`mv` of `.github`, `profiles`, or `scripts` containing protected children) are strictly immutable to agents.\n",
    "- **`TIER0_MANAGED_TEMPLATE` (Managed Lifecycle):** Cortex-managed templates (`AGENTS.md`, `profiles/.srt-settings.json`, `.container-use/environment.json`, etc.) are never grantable to agents; ask the human to run `cortex upgrade` in `/dev/tty`.\n",
    "- **`TIER2_GRANTABLE` (Scoped Human Grants):** For repo-specific `.github/workflows/**` (excluding Tier-1 `cortex-ci.yml`), non-secret external host paths, or bounded local Git writes (`GitLocalWrite`: `add`, `commit`, `branch`, `stash`), proactively call MCP `cortex_request_access` to stage a `PROVISIONAL` request, share the returned `request_id` and `/dev/tty` `cortex grant approve <REQ_ID>` command (recommend `--ttl 15m` or `--session` when combining edits with `git add` instead of single-use `--once`), and wait. Generic `profiles/`, `scripts/`, and `toolchains/` application files outside the exact CORTEX filenames above are `NormalWorkspace`.\n",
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
    "- If the `Stop` hook reports ONLY `[POLICY_TAMPER_DETECTED]` on uncommitted Tier-1/managed files or `*.cortex-merge` sidecars, do **NOT** touch those files — ask the human operator to commit `/dev/tty` patches or review and `rm` any `*.cortex-merge` sidecars.\n",
    "- Fix code structure directly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.\n"
);

const V391_SKILL_CORTEX_DIAGNOSTICS_MD: &str = concat!(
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

const V391_ANTIGRAVITY_PLUGIN_JSON: &str = r#"{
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
  "version": "3.9.1"
}
"#;

fn reconstruct_v391_cortex_ci_yml() -> String {
    let needle = "            ':(icase).github/workflows/cortex-ci.yml'";
    assert!(
        CANONICAL_CORTEX_CI_YML.contains(needle),
        "CANONICAL_CORTEX_CI_YML missing exact cortex-ci.yml pre-gate"
    );
    assert!(
        !CANONICAL_CORTEX_CI_YML.contains("':(icase).github/workflows/**'"),
        "v3.10.0 CANONICAL_CORTEX_CI_YML must narrow blanket .github/workflows/** out of bash pre-gate"
    );
    let restored = CANONICAL_CORTEX_CI_YML.replacen(
        needle,
        "            ':(icase).github/workflows' ':(icase).github/workflows/**' \\\n            ':(icase).github/workflows/cortex-ci.yml'",
        1,
    );
    assert_eq!(
        sha256_hex(restored.as_bytes()),
        "ef1f6d064ca5c3ceb811257d0d99ac308f50aa9110a16e3137c53c5ae95be148",
        "reconstructed v3.9.1 cortex-ci.yml digest must match exact v3.9.1 snapshot"
    );
    restored
}

fn v391_rule_files(lean: bool) -> Vec<(&'static str, String)> {
    let body = if lean {
        V391_CORE_BODY_LEAN
    } else {
        V391_CORE_BODY_SOCRATIC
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
                "# CORTEX-OS Workspace Governance Rules (Google Antigravity)\n\nFollow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):\n\n{body}{V391_AGY_RUNTIME_NOTE}"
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
fn v391_all_22_unmodified_templates_classify_as_safe_template_update_without_conflicts() {
    assert_eq!(HISTORICAL_V391_HASHES.len(), 22);

    let wf_paths = [
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        ".claude/skills/cortex-workflow/SKILL.md",
        ".cursor/skills/cortex-workflow/SKILL.md",
        ".opencode/skills/cortex-workflow/SKILL.md",
        ".pi/skills/cortex-workflow/SKILL.md",
    ];
    let diag_paths = [
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        ".claude/skills/cortex-diagnostics/SKILL.md",
        ".cursor/skills/cortex-diagnostics/SKILL.md",
        ".opencode/skills/cortex-diagnostics/SKILL.md",
        ".pi/skills/cortex-diagnostics/SKILL.md",
    ];

    let wf_sha = sha256_hex(V391_SKILL_CORTEX_WORKFLOW_MD.as_bytes());
    let diag_sha = sha256_hex(V391_SKILL_CORTEX_DIAGNOSTICS_MD.as_bytes());
    let plugin_sha = sha256_hex(V391_ANTIGRAVITY_PLUGIN_JSON.as_bytes());
    let v391_ci_yml = reconstruct_v391_cortex_ci_yml();
    let ci_sha = sha256_hex(v391_ci_yml.as_bytes());

    for rel in wf_paths {
        assert!(
            HISTORICAL_V391_HASHES.iter().any(|(p, h)| *p == rel && *h == wf_sha),
            "HISTORICAL_V391_HASHES missing v3.9.1 workflow skill digest ({wf_sha}) for {rel}"
        );
    }
    for rel in diag_paths {
        assert!(
            HISTORICAL_V391_HASHES.iter().any(|(p, h)| *p == rel && *h == diag_sha),
            "HISTORICAL_V391_HASHES missing v3.9.1 diagnostics skill digest ({diag_sha}) for {rel}"
        );
    }
    for (rel, sha) in [
        (".agents/plugins/cortex-os/plugin.json", plugin_sha.as_str()),
        (".github/workflows/cortex-ci.yml", ci_sha.as_str()),
    ] {
        assert!(
            HISTORICAL_V391_HASHES.iter().any(|(p, h)| *p == rel && *h == sha),
            "HISTORICAL_V391_HASHES missing v3.9.1 digest ({sha}) for {rel}"
        );
        let matched = match_historical_template(rel, sha, &BTreeMap::new())
            .unwrap_or_else(|| panic!("match_historical_template missed v3.9.1 {rel}"));
        assert_eq!(matched.0, "3.9.1");
    }

    // Verify both socratic and lean verbatim v3.9.1 workspaces plan with 0 conflicts.
    for lean in [false, true] {
        let tmp = ScopedTempDir::new(if lean { "unmanaged-lean" } else { "unmanaged-soc" });
        let ws = tmp.path.join("ws");
        let ch = tmp.path.join("ch");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let mut expected_safe = Vec::new();
        for (rel, content) in v391_rule_files(lean) {
            let sha = sha256_hex(content.as_bytes());
            assert!(
                HISTORICAL_V391_HASHES.iter().any(|(p, h)| *p == rel && *h == sha),
                "HISTORICAL_V391_HASHES missing v3.9.1 digest ({sha}) for {rel} (lean={lean})"
            );
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, content).unwrap();
            expected_safe.push(rel);
        }
        for rel in wf_paths {
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, V391_SKILL_CORTEX_WORKFLOW_MD).unwrap();
            expected_safe.push(rel);
        }
        for rel in diag_paths {
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, V391_SKILL_CORTEX_DIAGNOSTICS_MD).unwrap();
            expected_safe.push(rel);
        }
        let ci_full = ws.join(".github/workflows/cortex-ci.yml");
        fs::create_dir_all(ci_full.parent().unwrap()).unwrap();
        fs::write(&ci_full, &v391_ci_yml).unwrap();
        expected_safe.push(".github/workflows/cortex-ci.yml");

        let plugin_rel = ".agents/plugins/cortex-os/plugin.json";
        let plugin_full = ws.join(plugin_rel);
        fs::create_dir_all(plugin_full.parent().unwrap()).unwrap();
        fs::write(&plugin_full, V391_ANTIGRAVITY_PLUGIN_JSON).unwrap();

        let mut opts = UpgradeOptions::new(ws, ch);
        opts.skip_db = true;
        opts.target_version_override = Some("3.10.0".to_string());
        let plan = plan_upgrade(&opts).expect("plan_upgrade must succeed");

        let conflicts: Vec<_> = plan
            .entries
            .iter()
            .filter(|e| e.classification == UpgradeClass::ConflictNeedsMerge)
            .collect();
        assert!(
            conflicts.is_empty(),
            "unmodified v3.9.1 workspace (lean={lean}) produced false CONFLICT_NEEDS_MERGE: {conflicts:?}"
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
                "v3.9.1 {rel} (lean={lean}) must classify as SAFE_TEMPLATE_UPDATE, got {:?}",
                entry.classification
            );
        }

        if env!("CARGO_PKG_VERSION") == "3.9.1" {
            assert!(
                !plan.entries.iter().any(|e| e.path == plugin_rel),
                "while CARGO_PKG_VERSION == 3.9.1, plugin.json should be omitted from plan.entries"
            );
            assert!(
                plan.up_to_date_managed_files >= 1,
                "while CARGO_PKG_VERSION == 3.9.1, plugin.json should be counted in up_to_date_managed_files (got {})",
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
                "v3.9.1 plugin.json (lean={lean}, pkg={}) got {:?}",
                env!("CARGO_PKG_VERSION"),
                plugin_entry.classification
            );
        }
    }
}

#[test]
fn v391_managed_workspace_upgrades_to_v310_and_converges_doc10_while_edited_file_conflicts() {
    let tmp = ScopedTempDir::new("managed-apply");
    let ws = tmp.path.join("ws");
    let ch = tmp.path.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    let agy_rules = ".agents/plugins/cortex-os/rules/AGENTS.md";
    let agy_wf = ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md";
    let agy_diag = ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md";
    let ci_yml = ".github/workflows/cortex-ci.yml";

    let (_, agy_rules_v391) = v391_rule_files(false)
        .into_iter()
        .find(|(p, _)| *p == agy_rules)
        .expect("agy rules");
    let v391_ci_yml = reconstruct_v391_cortex_ci_yml();

    let seeded: [(&str, &str); 4] = [
        (agy_rules, agy_rules_v391.as_str()),
        (agy_wf, V391_SKILL_CORTEX_WORKFLOW_MD),
        (agy_diag, V391_SKILL_CORTEX_DIAGNOSTICS_MD),
        (ci_yml, v391_ci_yml.as_str()),
    ];

    let mut manifest = ManagedLockManifest::new("3.9.1");
    for (rel, body) in seeded {
        let full = ws.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, body).unwrap();
        manifest.entries.insert(
            rel.to_string(),
            ManagedEntry {
                managed_version: "3.9.1".to_string(),
                template_hash: sha256_hex(body.as_bytes()),
                mode: ManagedMode::FullTemplate,
            },
        );
    }
    write_manifest_nofollow(&ws, &manifest).unwrap();

    // 1. Pre-upgrade DOC-10 warns about v3.9.1 -> v3.10.0 safe template updates (0 tamper failures).
    let mut fail_before = None;
    let doc10_before = run_doc10_template_drift_check_with_cortex_home(
        &ws,
        Some(&ch),
        Some("3.10.0"),
        &mut fail_before,
    );
    assert!(fail_before.is_none());
    assert_eq!(doc10_before.check.status, "warn");

    // 2. Apply upgrade -> all 4 tracked templates update cleanly with 0 *.cortex-merge sidecars.
    let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
    opts.skip_db = true;
    opts.target_version_override = Some("3.10.0".to_string());
    let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty"))
        .expect("v3.9.1 -> v3.10.0 apply must succeed");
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
    assert!(upgraded_rules.contains("|policy|"));
    assert!(upgraded_rules.contains("switch -c"));
    assert!(upgraded_rules.contains("repo-custom tiers"));

    assert_eq!(fs::read_to_string(ws.join(agy_wf)).unwrap(), SKILL_CORTEX_WORKFLOW_MD);
    assert_eq!(fs::read_to_string(ws.join(agy_diag)).unwrap(), SKILL_CORTEX_DIAGNOSTICS_MD);

    let upgraded_ci = fs::read_to_string(ws.join(ci_yml)).unwrap();
    assert_eq!(upgraded_ci, CANONICAL_CORTEX_CI_YML);
    assert!(!upgraded_ci.contains("':(icase).github/workflows/**'"));
    assert!(upgraded_ci.contains("':(icase).github/workflows/cortex-ci.yml'"));

    // 3. Post-upgrade DOC-10 converges cleanly to `ok`.
    let mut fail_after = None;
    let doc10_after = run_doc10_template_drift_check_with_cortex_home(
        &ws,
        Some(&ch),
        Some("3.10.0"),
        &mut fail_after,
    );
    assert!(fail_after.is_none());
    assert_eq!(doc10_after.check.status, "ok", "detail={}", doc10_after.check.detail);

    // 4. Non-destructive safety: a locally edited v3.9.1 diagnostics skill still yields CONFLICT_NEEDS_MERGE.
    let edited_tmp = ScopedTempDir::new("edited-conflict");
    let edited_ws = edited_tmp.path.join("ws");
    let edited_ch = edited_tmp.path.join("ch");
    fs::create_dir_all(&edited_ws).unwrap();
    fs::create_dir_all(&edited_ch).unwrap();
    let edited_path = edited_ws.join(agy_diag);
    fs::create_dir_all(edited_path.parent().unwrap()).unwrap();
    fs::write(
        &edited_path,
        format!("{V391_SKILL_CORTEX_DIAGNOSTICS_MD}\n## Local Team Note\nCustom edit.\n"),
    )
    .unwrap();
    let mut edited_opts = UpgradeOptions::new(edited_ws, edited_ch);
    edited_opts.skip_db = true;
    edited_opts.target_version_override = Some("3.10.0".to_string());
    let edited_plan = plan_upgrade(&edited_opts).expect("plan edited workspace");
    let edited_entry = edited_plan
        .entries
        .iter()
        .find(|e| e.path == agy_diag)
        .expect("edited diagnostics entry");
    assert_eq!(edited_entry.classification, UpgradeClass::ConflictNeedsMerge);
}
