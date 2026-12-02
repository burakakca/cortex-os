//! `v3.8.1 -> v3.9.0` `SAFE_TEMPLATE_UPDATE` upgrade regression tests (`ADR-0001`, `ADR-0009`).
//!
//! Verifies that unmodified `v3.8.1` managed skill & harness rule templates across all 6 harnesses
//! (`Antigravity`, `Claude`, `Cursor`, `Gemini CLI`, `OpenCode`, `Pi`) upgrade cleanly without
//! false `CONFLICT_NEEDS_MERGE`, while locally modified templates still preserve user edits via
//! `CONFLICT_NEEDS_MERGE`.

#![forbid(unsafe_code)]

use cortex_cli::doctor::upgrade_checks::run_doc10_template_drift_check_with_cortex_home;
use cortex_cli::harnesses::skills_templates::SKILL_CORTEX_WORKFLOW_MD;
use cortex_cli::upgrade::catalog::HISTORICAL_V381_HASHES;
use cortex_cli::upgrade::{
    HumanApproval, ManagedEntry, ManagedLockManifest, ManagedMode, UpgradeClass, UpgradeOptions,
    apply_upgrade_verified, plan_upgrade, write_manifest_nofollow,
};
use cortex_core::sha256_hex;
use std::fs;
use std::path::PathBuf;

struct ScopedTempDir {
    path: PathBuf,
}

impl ScopedTempDir {
    fn new(label: &str) -> Self {
        let nonce = cortex_cli::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let path = std::env::temp_dir().join(format!(
            "cx-v390-tpl-{label}-{}-{}",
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

const V381_SKILL_CORTEX_WORKFLOW_MD: &str = concat!(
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
    "## 3. Human-in-the-Loop (`HITL`) Rule Promotion\n",
    "1. Call `cortex_teach_rule` (`title`, `body`, `reversibility`) via MCP to stage the candidate as `PROVISIONAL`.\n",
    "2. Present the returned `mutation_id` to the user and ask them to run in their interactive terminal:\n",
    "   ```sh\n   cortex approve <MUTATION_ID>\n   ```\n",
    "3. Never invoke `cortex approve`, `cortex decide`, `cortex adr`, `cortex grant`, `cortex init`, `cortex bootstrap`, `cortex upgrade`, `cortex service`, or `gh pr edit --add-label` from an agent shell tool.\n\n",
    "## 4. Loop-Free `Stop` Gate Remediation\n",
    "- If the `Stop` hook reports `[rule_id] file:line` Tier 1 violations, you receive **at most 1 continuation turn** to remediate the underlying AST or route-guard defect cleanly.\n",
    "- Fix the code structure directly (e.g., parameterized SQL, restored auth guard); never insert inline suppression comments.\n"
);

const V381_CORE_BODY_SOCRATIC: &str = concat!(
    "## Proactive Cognitive & Epistemic Gates\n",
    "- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Before coding hard-to-reverse architecture, schema, auth, or trust-boundary changes, call `cortex_steelman_challenge` via `cortex-os` MCP, answer every blind spot, draft a PROVISIONAL ADR in `docs/adr/`, and wait for human approval.\n",
    "- **Unfamiliar Domains (`active_growth` -> `cortex_socratic_explain`):** Call `cortex_socratic_explain` to anchor unfamiliar or growth-domain explanations to verified `mastery` domains and SCIP symbols.\n",
    "- **Standing Rules (`cortex_teach_rule`):** Stage persistent user rules via `cortex_teach_rule` (`PROVISIONAL`) and share `mutation_id` for `/dev/tty` `cortex approve <MUTATION_ID>`. Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Write-Denied Governance:** Never create, modify, move, or delete `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json*`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, or `.container-use/**`.\n",
    "- **Read+Write-Denied Secrets & Configs:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/config/**`, `~/.gemini/settings.json`, `~/.gemini/oauth*`, `~/.config/opencode/**`, or `~/.pi/**`.\n",
    "- **Zero Suppressions / Workarounds:** Never add `// cortex",
    "-ignore` or `// ast-grep",
    "-ignore`, or run `cortex approve|decide|reject|adr|grant|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` approval labels. Use MCP `cortex_request_access` for Tier-2 paths; stop on hook denials and consult `cortex-workflow`, `cortex-adr-and-decisions`, or `cortex-diagnostics`.\n"
);

const V381_CORE_BODY_LEAN: &str = concat!(
    "## Proactive Cognitive & Epistemic Gates (`--profile lean`)\n",
    "- **Irreversible Choices (`one_way_door` -> `cortex_steelman_challenge`):** Before coding hard-to-reverse architecture, schema, auth, or trust-boundary changes, call `cortex_steelman_challenge` via `cortex-os` MCP, answer every blind spot, draft a PROVISIONAL ADR in `docs/adr/`, and wait for human approval.\n",
    "- **Standing Rules (`cortex_teach_rule`):** Stage persistent user rules via `cortex_teach_rule` (`PROVISIONAL`) and share `mutation_id` for `/dev/tty` `cortex approve <MUTATION_ID>`. Call `cortex_socratic_explain` only when requested. Never claim `HUMAN_VERIFIED`.\n\n",
    "## Tamper, CLI & Suppression Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Write-Denied Governance:** Never create, modify, move, or delete `.cortex/**`, `_cortex/**`, `_genesis/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.opencode/**`, `.pi/**`, `.gemini/**`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.mcp.json`, `opencode.json*`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, or `.container-use/**`.\n",
    "- **Read+Write-Denied Secrets & Configs:** Never read or write `.env*`, `~/.cortex/**`, `~/.gemini/config/**`, `~/.gemini/settings.json`, `~/.gemini/oauth*`, `~/.config/opencode/**`, or `~/.pi/**`.\n",
    "- **Zero Suppressions / Workarounds:** Never add `// cortex",
    "-ignore` or `// ast-grep",
    "-ignore`, or run `cortex approve|decide|reject|adr|grant|init|bootstrap|upgrade|service|calibrate` or `gh pr edit` approval labels. Use MCP `cortex_request_access` for Tier-2 paths; stop on hook denials and consult `cortex-workflow`, `cortex-adr-and-decisions`, or `cortex-diagnostics`.\n"
);

const V381_AGY_RUNTIME_NOTE: &str = "- **Antigravity Runtime (`DF-01`/`H5`):** Read/write `~/.gemini/antigravity/brain/<conversationId>/**` (artifacts/scratch/`plan.json`) plus read-only `steps/*/output.txt` and `~/.gemini/antigravity/mcp/*.json` are allowed; `~/.gemini/config/**`, `settings.json`, and `oauth*` remain Tier-1 read/write denied.\n";

fn v381_rule_files(lean: bool) -> Vec<(&'static str, String)> {
    let body = if lean {
        V381_CORE_BODY_LEAN
    } else {
        V381_CORE_BODY_SOCRATIC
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
                "# CORTEX-OS Workspace Governance Rules (Google Antigravity)\n\nFollow these non-negotiable safeguards across Google Antigravity (`agy` CLI, Antigravity IDE, and Antigravity 2.0 — powered by Gemini models):\n\n{body}{V381_AGY_RUNTIME_NOTE}"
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
fn v381_unmodified_skill_and_rule_templates_classify_as_safe_template_update_without_conflicts() {
    let v381_wf_sha = sha256_hex(V381_SKILL_CORTEX_WORKFLOW_MD.as_bytes());
    let skill_paths = [
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        ".claude/skills/cortex-workflow/SKILL.md",
        ".cursor/skills/cortex-workflow/SKILL.md",
        ".opencode/skills/cortex-workflow/SKILL.md",
        ".pi/skills/cortex-workflow/SKILL.md",
    ];
    for rel in skill_paths {
        assert!(
            HISTORICAL_V381_HASHES
                .iter()
                .any(|(p, h)| *p == rel && *h == v381_wf_sha),
            "HISTORICAL_V381_HASHES missing exact v3.8.1 digest ({v381_wf_sha}) for {rel}"
        );
    }

    // Verify both socratic and lean unmanaged v3.8.1 workspaces upgrade cleanly with 0 conflicts.
    for lean in [false, true] {
        let tmp = ScopedTempDir::new(if lean { "unmanaged-lean" } else { "unmanaged-soc" });
        let ws = tmp.path.join("ws");
        let ch = tmp.path.join("ch");
        fs::create_dir_all(&ws).unwrap();
        fs::create_dir_all(&ch).unwrap();

        let mut expected_safe = Vec::new();
        for rel in skill_paths {
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, V381_SKILL_CORTEX_WORKFLOW_MD).unwrap();
            expected_safe.push(rel);
        }
        for (rel, content) in v381_rule_files(lean) {
            let sha = sha256_hex(content.as_bytes());
            assert!(
                HISTORICAL_V381_HASHES
                    .iter()
                    .any(|(p, h)| *p == rel && *h == sha),
                "HISTORICAL_V381_HASHES missing v3.8.1 digest ({sha}) for {rel} (lean={lean})"
            );
            let full = ws.join(rel);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(&full, content).unwrap();
            expected_safe.push(rel);
        }

        let mut opts = UpgradeOptions::new(ws, ch);
        opts.skip_db = true;
        opts.target_version_override = Some("3.9.0".to_string());
        let plan = plan_upgrade(&opts).expect("plan_upgrade must succeed");

        let conflicts: Vec<_> = plan
            .entries
            .iter()
            .filter(|e| e.classification == UpgradeClass::ConflictNeedsMerge)
            .collect();
        assert!(
            conflicts.is_empty(),
            "unmodified v3.8.1 workspace (lean={lean}) produced false CONFLICT_NEEDS_MERGE: {conflicts:?}"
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
                "v3.8.1 {rel} (lean={lean}) must classify as SAFE_TEMPLATE_UPDATE, got {:?}",
                entry.classification
            );
        }
    }
}

#[test]
fn v381_managed_workspace_upgrades_to_v390_and_converges_doc10_while_edited_file_conflicts() {
    let tmp = ScopedTempDir::new("managed-apply");
    let ws = tmp.path.join("ws");
    let ch = tmp.path.join("ch");
    fs::create_dir_all(&ws).unwrap();
    fs::create_dir_all(&ch).unwrap();

    let agy_skill = ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md";
    let agy_rules = ".agents/plugins/cortex-os/rules/AGENTS.md";
    let (_, agy_rules_v381) = v381_rule_files(false)
        .into_iter()
        .find(|(p, _)| *p == agy_rules)
        .expect("agy rules");

    for (rel, body) in [
        (agy_skill, V381_SKILL_CORTEX_WORKFLOW_MD),
        (agy_rules, agy_rules_v381.as_str()),
    ] {
        let full = ws.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, body).unwrap();
    }

    let mut manifest = ManagedLockManifest::new("3.8.1");
    manifest.entries.insert(
        agy_skill.to_string(),
        ManagedEntry {
            managed_version: "3.8.1".to_string(),
            template_hash: sha256_hex(V381_SKILL_CORTEX_WORKFLOW_MD.as_bytes()),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    manifest.entries.insert(
        agy_rules.to_string(),
        ManagedEntry {
            managed_version: "3.8.1".to_string(),
            template_hash: sha256_hex(agy_rules_v381.as_bytes()),
            mode: ManagedMode::FullTemplate,
            customization: None,
        },
    );
    write_manifest_nofollow(&ws, &manifest).unwrap();

    // 1. DOC-10 warns about v3.8.1 -> v3.9.0 update (zero tamper failures).
    let mut fail_before = None;
    let doc10_before =
        run_doc10_template_drift_check_with_cortex_home(&ws, Some(&ch), Some("3.9.0"), &mut fail_before);
    assert!(fail_before.is_none());
    assert_eq!(doc10_before.check.status, "warn");

    // 2. Apply upgrade -> both templates update atomically with 0 merge files.
    let mut opts = UpgradeOptions::new(ws.clone(), ch.clone());
    opts.skip_db = true;
    opts.target_version_override = Some("3.9.0".to_string());
    let report = apply_upgrade_verified(&opts, HumanApproval::verified_tty("tty"))
        .expect("v3.8.1 -> v3.9.0 apply must succeed");
    assert!(report.merge_files.is_empty(), "unexpected merge files: {:?}", report.merge_files);
    assert!(report.updated_files.iter().any(|p| p == agy_skill));
    assert!(report.updated_files.iter().any(|p| p == agy_rules));

    let upgraded_skill = fs::read_to_string(ws.join(agy_skill)).unwrap();
    assert_eq!(upgraded_skill, SKILL_CORTEX_WORKFLOW_MD);
    assert!(upgraded_skill.contains("Primary Capture Channel (All 6/6 Harnesses)"));
    assert!(upgraded_skill.contains("supersedes_uid"));
    assert!(upgraded_skill.contains("polarity_hint"));
    assert!(upgraded_skill.contains("multilingual-e5-small"));

    let upgraded_rules = fs::read_to_string(ws.join(agy_rules)).unwrap();
    assert!(upgraded_rules.len() <= 2400, "len={}", upgraded_rules.len());
    assert!(upgraded_rules.contains("supersedes_uid"));
    assert!(upgraded_rules.contains("polarity_hint"));

    // 3. Post-upgrade DOC-10 converges cleanly to `ok` (`drift=0`).
    let mut fail_after = None;
    let doc10_after =
        run_doc10_template_drift_check_with_cortex_home(&ws, Some(&ch), Some("3.9.0"), &mut fail_after);
    assert!(fail_after.is_none());
    assert_eq!(doc10_after.check.status, "ok", "detail={}", doc10_after.check.detail);

    // 4. Non-destructive safety: a locally edited v3.8.1 skill MUST still classify as CONFLICT_NEEDS_MERGE.
    let edited_tmp = ScopedTempDir::new("edited-conflict");
    let edited_ws = edited_tmp.path.join("ws");
    let edited_ch = edited_tmp.path.join("ch");
    fs::create_dir_all(&edited_ws).unwrap();
    fs::create_dir_all(&edited_ch).unwrap();
    let edited_path = edited_ws.join(agy_skill);
    fs::create_dir_all(edited_path.parent().unwrap()).unwrap();
    fs::write(
        &edited_path,
        format!("{V381_SKILL_CORTEX_WORKFLOW_MD}\n## Local Team Note\nCustom edit.\n"),
    )
    .unwrap();
    let mut edited_opts = UpgradeOptions::new(edited_ws, edited_ch);
    edited_opts.skip_db = true;
    edited_opts.target_version_override = Some("3.9.0".to_string());
    let edited_plan = plan_upgrade(&edited_opts).expect("plan edited workspace");
    let edited_entry = edited_plan
        .entries
        .iter()
        .find(|e| e.path == agy_skill)
        .expect("edited skill entry");
    assert_eq!(edited_entry.classification, UpgradeClass::ConflictNeedsMerge);
}
