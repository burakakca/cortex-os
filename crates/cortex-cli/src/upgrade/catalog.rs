//! Canonical managed template catalog sourced directly from existing Cortex SSOT constants and
//! harness renderers, plus embedded historical (`3.5.0`, `3.6.0`, `3.7.0`) template hashes and
//! explicit user-data boundary classification (`ADR-0001`).

#![forbid(unsafe_code)]

use crate::calibrate::{build_constitution_from_choices, default_dilemma_choices};
use crate::harnesses::antigravity::{antigravity_hooks_json_with_options, antigravity_plugin_json};
use crate::harnesses::claude::claude_settings_json_with_options;
use crate::harnesses::cursor::cursor_hooks_json_with_options;
use crate::harnesses::gemini_legacy::gemini_settings_json_with_options;
use crate::harnesses::git_hooks::{
    MANAGED_HOOK_MARKER, PRE_COMMIT_SCRIPT, PRE_PUSH_SCRIPT, render_cursor_adr_mdc,
};
use crate::harnesses::io_safe::serialize_pretty_json;
use crate::harnesses::opencode::{opencode_config_json_with_options, opencode_plugin_ts};
use crate::harnesses::pi::{pi_extension_ts, pi_mcp_json_with_options};
use crate::harnesses::skills_templates::{
    CORE_SKILL_NAMES, canonical_mcp_config_json_with_options, render_harness_rules_md,
    render_root_agents_md, render_skill_markdown,
};
use crate::harnesses::{BootstrapOptions, HarnessId};
use crate::orchestrate::{CANONICAL_CONTAINER_USE_ENV_JSON, CANONICAL_SRT_SETTINGS_JSON};
use crate::scip_runner::{EMBEDDED_LINUX_SANDBOX_SCRIPT, EMBEDDED_MACOS_SEATBELT_PROFILE};
use crate::upgrade::manifest::{ManagedLockManifest, ManagedMode};
use crate::upgrade::merge::constitution_managed_keys_hash;
use cortex_core::sha256_hex;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// A single Cortex-managed template entry produced from canonical SSOT renderers/constants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalTemplate {
    pub rel_path: String,
    pub mode: ManagedMode,
    pub file_mode: u32,
    pub content: Vec<u8>,
    pub template_hash: String,
}

/// Embedded historical template digest entry for pristine `--adopt` & 3-way merge base matching.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalTemplateRecord {
    pub rel_path: &'static str,
    pub version: &'static str,
    pub sha256: &'static str,
    pub base_content: Option<String>,
}

/// Static SHA-256 table of verbatim `v3.5.0` shipped workspace templates (verified against tag `v3.5.0`).
pub const HISTORICAL_V350_HASHES: &[(&str, &str)] = &[
    (
        "profiles/.srt-settings.json",
        "8551c9571afae7d24a2576374b6d8d00aa5a03456be328c3b6512fc52b16d19e",
    ),
    (
        ".container-use/environment.json",
        "16b0db39e3104ba73b95a7b42f4e976dc6e0a4e31093a12c7e85830288806244",
    ),
    (
        "scripts/cortex-scip-linux-sandbox.sh",
        "6f983412e7cc9698d4926f751835f0583a9f79c7a32f8afe9969fb422ddf3627",
    ),
    (
        "profiles/scip-macos-seatbelt.sb",
        "6eaf3b4f3707513d490f28dfaf854b867381363878028725cd13b60ac11e6d57",
    ),
    (
        ".github/workflows/cortex-ci.yml",
        "3c11ca89632eefbe05885e4d654ef66e927e45f952005f02a71a97a2d35ee77e",
    ),
    (
        ".agents/plugins/cortex-os/plugin.json",
        "8d2d49e2fbce176e1e56af422407389cf232b220c69cf31a7849f40adb997ff6",
    ),
    (
        ".agents/plugins/cortex-os/mcp_config.json",
        "97fb71268e1c5269ba17216b4cb01489c5d2b81f394596ad28bb8d571ea32fe0",
    ),
    (
        ".agents/plugins/cortex-os/hooks.json",
        "8400d6e180c4424b367c7fed3ee6045819fa67924793b8f875c318a1d615cf5dd",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "e0ab92b858a860e7084749cd50f41d0c920d9885ccc8676b13d97fcc025787dd",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
        "e2c92f1dd3f01f16b94df5b626fb96295eac36e683fe7cf769edf16ab67cbfa2",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        "2a63c63674cd78da960bf9c70c58c44ece55451838d83c4ecae80e558a202f62",
    ),
];

/// Static SHA-256 table of verbatim `v3.6.0` shipped workspace templates (verified against tag
/// `v3.6.0` and exact `v3.6.0` harness renderers) so `v3.6.0 -> v3.7.0` `cortex upgrade` cleanly
/// classifies unmodified `v3.6.0` templates as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V360_HASHES: &[(&str, &str)] = &[
    // Antigravity plugin templates changed between v3.6.0 and v3.7.0
    (
        ".agents/plugins/cortex-os/plugin.json",
        "a658a979f6ebfe01f9ce1facc308e560dfb376566b79ce36ca777f3bddf316f0",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "3036c181929d50401d57b3880f6c38cc6e0b0740f4bd16e0d6e9d08bab54880b",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "6fbbb834a31e69b7a70871aee1697203a74feb22ee21ea2ab3267fd161584e2a",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        "ec7f9823650a276418144c9a269ad9d70e676335b2cb44924df6d09faa80a3c0",
    ),
    // Root AGENTS.md & other harness rule templates changed in v3.7.0 (socratic + lean)
    (
        "AGENTS.md",
        "a599f6faaea8ccea6df7144d9b9ee2ca50525b20bd6fdfe3867c12d18a23ec6d",
    ),
    (
        "AGENTS.md",
        "d62de3ae0a736461f629d96a053e40acdd866d74f37af2308877ee962c843b52",
    ),
    (
        ".claude/CLAUDE.md",
        "556cbdb700efc69c5b849f0a506760ccb6d10510bb17012fef9ad0fc1598ce96",
    ),
    (
        ".claude/CLAUDE.md",
        "40426e4bb359f44832d8023f872df60af6609b0c8f862e65a76371ebc0c98d63",
    ),
    (
        ".claude/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".claude/skills/cortex-diagnostics/SKILL.md",
        "ec7f9823650a276418144c9a269ad9d70e676335b2cb44924df6d09faa80a3c0",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "34dcad8bf11937f06e217a1329b678bc68afb13e46685496d4770e4c4c112d9a",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "93eea273aa7d171ae101f975b6a4d8373f5062a1ea4ea854117cd2c853684f11",
    ),
    // OpenCode plugin & skills changed between v3.6.0 and v3.7.0 (default + oss-contributor)
    (
        ".opencode/plugins/cortex-os.ts",
        "7dfa90309a725b07d34b62c3655c22bd991437aefea350e2cb2ac74a2df8edfa",
    ),
    (
        ".opencode/plugins/cortex-os.ts",
        "f208caf9d09df69e65859d9faba03e00e334e0413100689b40990e446c6babb2",
    ),
    (
        ".opencode/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".opencode/skills/cortex-diagnostics/SKILL.md",
        "ec7f9823650a276418144c9a269ad9d70e676335b2cb44924df6d09faa80a3c0",
    ),
    // Pi extension & skills changed between v3.6.0 and v3.7.0 (default + oss-contributor)
    (
        ".pi/extensions/cortex-os.ts",
        "582f684e88adcf72908a65b0a52fbcb62324fd30823d39db38c93c5201b215e1",
    ),
    (
        ".pi/extensions/cortex-os.ts",
        "57061b5764f88753c87c111a7069e6b61077e1eaa85e6cc1fa2a1d3f75c58ab2",
    ),
    (
        ".pi/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".pi/skills/cortex-diagnostics/SKILL.md",
        "ec7f9823650a276418144c9a269ad9d70e676335b2cb44924df6d09faa80a3c0",
    ),
    // Gemini Legacy rules changed in v3.7.0 (socratic + lean)
    (
        ".gemini/GEMINI.md",
        "bdc3f3c8ea3301c6e4ac52d38bec3b8efbc6a479b15d347e37aa47134189a011",
    ),
    (
        ".gemini/GEMINI.md",
        "d5c54e7eb4ebd99e4e85fa35773cc9908e9863b8cba28510032a0e0963966cb8",
    ),
];

/// Static SHA-256 table of verbatim `v3.7.0` shipped workspace templates (verified against tag
/// `v3.7.0`) so `v3.7.0 -> v3.7.1` `cortex upgrade` cleanly classifies unmodified `v3.7.0`
/// templates (such as `plugin.json` version `"3.7.0"` -> `"3.7.1"`) as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V370_HASHES: &[(&str, &str)] = &[(
    ".agents/plugins/cortex-os/plugin.json",
    "e983ec0ae8d2d49dcd2e6a62d057927b7e7da60ab1af511110f88b354ed3f1c2",
)];

/// Static SHA-256 table of verbatim `v3.7.1` shipped skill templates that changed under `ADR-0004`
/// (`DF-05`/`DF-06`/`DF-07` + `DOC-13`) so existing `v3.7.1` workspaces classify unmodified skills
/// cleanly as `SAFE_TEMPLATE_UPDATE` under `cortex upgrade`.
pub const HISTORICAL_V371_HASHES: &[(&str, &str)] = &[
    (
        ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
        "23092b128478eba2163ba56ac18238220a77d50abc996efa692d4d82dd86519d",
    ),
    (
        ".claude/skills/cortex-adr-and-decisions/SKILL.md",
        "23092b128478eba2163ba56ac18238220a77d50abc996efa692d4d82dd86519d",
    ),
    (
        ".opencode/skills/cortex-adr-and-decisions/SKILL.md",
        "23092b128478eba2163ba56ac18238220a77d50abc996efa692d4d82dd86519d",
    ),
    (
        ".pi/skills/cortex-adr-and-decisions/SKILL.md",
        "23092b128478eba2163ba56ac18238220a77d50abc996efa692d4d82dd86519d",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        "87d1f56e30238f770d7e5cd2be7239c59237bd46f07d62afd3c0908ec03733be",
    ),
    (
        ".claude/skills/cortex-diagnostics/SKILL.md",
        "87d1f56e30238f770d7e5cd2be7239c59237bd46f07d62afd3c0908ec03733be",
    ),
    (
        ".opencode/skills/cortex-diagnostics/SKILL.md",
        "87d1f56e30238f770d7e5cd2be7239c59237bd46f07d62afd3c0908ec03733be",
    ),
    (
        ".pi/skills/cortex-diagnostics/SKILL.md",
        "87d1f56e30238f770d7e5cd2be7239c59237bd46f07d62afd3c0908ec03733be",
    ),
];

/// Render the exact `v3.5.0` Antigravity `hooks.json` (pre-read-matcher) for `--adopt` and 3-way base matching.
fn render_v350_antigravity_hooks_json() -> String {
    let val = json!({
        "cortex-os-governance": {
            "PreInvocation": [{ "type": "command", "command": "cortex hook-agy pre-invocation", "timeout": 5 }],
            "PreToolUse": [{
                "matcher": "run_command|edit_file|write_file|replace_file_content|multi_replace_file_content|apply_patch|call_mcp_tool|mcp__.*|mcp_.*",
                "hooks": [{ "type": "command", "command": "cortex hook-agy pre-tool-use", "timeout": 5 }]
            }],
            "Stop": [{ "type": "command", "command": "cortex hook-agy stop", "timeout": 20 }]
        }
    });
    let mut s = serde_json::to_string_pretty(&val).unwrap_or_default();
    s.push('\n');
    s
}

/// Render the exact `v3.5.0` Claude `.claude/settings.json` (pre-read-matcher).
fn render_v350_claude_settings_json() -> String {
    let val = json!({
        "hooks": {
            "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "cortex hook-claude user-prompt-submit", "timeout": 5 }] }],
            "PreToolUse": [{
                "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit|mcp__.*",
                "hooks": [{ "type": "command", "command": "cortex hook-claude pre-tool-use", "timeout": 5 }]
            }],
            "Stop": [{ "hooks": [{ "type": "command", "command": "cortex hook-claude stop", "timeout": 20 }] }]
        }
    });
    let mut s = serde_json::to_string_pretty(&val).unwrap_or_default();
    s.push('\n');
    s
}

/// Render the exact `v3.5.0` Gemini Legacy `.gemini/settings.json` (pre-read-matcher).
fn render_v350_gemini_settings_json() -> String {
    let val = json!({
        "mcpServers": {
            "cortex-os": {
                "command": "cortex",
                "args": ["mcp-stdio"],
                "env": { "CORTEX_EGRESS_MODE": "cloud_llm" }
            }
        },
        "hooks": {
            "BeforeAgent": [{
                "matcher": "*",
                "hooks": [{ "name": "cortex-before-agent", "type": "command", "command": "cortex hook-gemini before-agent", "timeout": 5000 }]
            }],
            "BeforeTool": [{
                "matcher": "run_shell_command|write_file|replace|edit_file|patch|mcp__.*|mcp_.*",
                "hooks": [{ "name": "cortex-before-tool", "type": "command", "command": "cortex hook-gemini before-tool", "timeout": 5000 }]
            }],
            "AfterAgent": [{
                "matcher": "*",
                "hooks": [{ "name": "cortex-after-agent", "type": "command", "command": "cortex hook-gemini after-agent", "timeout": 20000 }]
            }]
        }
    });
    let mut s = serde_json::to_string_pretty(&val).unwrap_or_default();
    s.push('\n');
    s
}

/// Build the full historical template lookup table (`3.5.0`, `3.6.0`, `3.7.0`, `3.7.1`) including computed harness bases.
pub fn historical_template_records() -> Vec<HistoricalTemplateRecord> {
    let mut out: Vec<HistoricalTemplateRecord> = HISTORICAL_V371_HASHES
        .iter()
        .map(|(rel_path, sha)| HistoricalTemplateRecord {
            rel_path,
            version: "3.7.1",
            sha256: sha,
            base_content: None,
        })
        .chain(HISTORICAL_V370_HASHES.iter().map(|(rel_path, sha)| {
            HistoricalTemplateRecord {
                rel_path,
                version: "3.7.0",
                sha256: sha,
                base_content: None,
            }
        }))
        .chain(HISTORICAL_V360_HASHES.iter().map(|(rel_path, sha)| {
            HistoricalTemplateRecord {
                rel_path,
                version: "3.6.0",
                sha256: sha,
                base_content: None,
            }
        }))
        .chain(HISTORICAL_V350_HASHES.iter().map(|(rel_path, sha)| {
            HistoricalTemplateRecord {
                rel_path,
                version: "3.5.0",
                sha256: sha,
                base_content: None,
            }
        }))
        .collect();

    // Attach rendered `3.5.0` base text for Antigravity hooks.json and add Claude/Gemini `3.5.0` bases.
    let agy_v350 = render_v350_antigravity_hooks_json();
    let agy_v350_sha = sha256_hex(agy_v350.as_bytes());
    for rec in &mut out {
        if rec.rel_path == ".agents/plugins/cortex-os/hooks.json" && rec.sha256 == agy_v350_sha {
            rec.base_content = Some(agy_v350.clone());
        }
    }

    let claude_v350 = render_v350_claude_settings_json();
    let claude_v350_sha: &'static str = Box::leak(sha256_hex(claude_v350.as_bytes()).into_boxed_str());
    out.push(HistoricalTemplateRecord {
        rel_path: ".claude/settings.json",
        version: "3.5.0",
        sha256: claude_v350_sha,
        base_content: Some(claude_v350),
    });

    let gemini_v350 = render_v350_gemini_settings_json();
    let gemini_v350_sha: &'static str = Box::leak(sha256_hex(gemini_v350.as_bytes()).into_boxed_str());
    out.push(HistoricalTemplateRecord {
        rel_path: ".gemini/settings.json",
        version: "3.5.0",
        sha256: gemini_v350_sha,
        base_content: Some(gemini_v350),
    });

    out
}

/// Extra historical `(version, sha256, optional_base_content)` entries keyed by relative path.
pub type ExtraHistoricalBases = BTreeMap<String, Vec<(String, String, Option<String>)>>;

/// Look up whether `(rel_path, sha256)` matches a known historical shipped template version.
pub fn match_historical_template(
    rel_path: &str,
    sha256: &str,
    extra_bases: &ExtraHistoricalBases,
) -> Option<(String, Option<String>)> {
    let lower = sha256.to_ascii_lowercase();
    if let Some(entries) = extra_bases.get(rel_path) {
        for (ver, h, base_opt) in entries {
            if h.eq_ignore_ascii_case(&lower) {
                return Some((ver.clone(), base_opt.clone()));
            }
        }
    }
    for (p, h) in HISTORICAL_V371_HASHES {
        if *p == rel_path && *h == lower {
            return Some(("3.7.1".to_string(), None));
        }
    }
    for (p, h) in HISTORICAL_V370_HASHES {
        if *p == rel_path && *h == lower {
            return Some(("3.7.0".to_string(), None));
        }
    }
    for (p, h) in HISTORICAL_V360_HASHES {
        if *p == rel_path && *h == lower {
            return Some(("3.6.0".to_string(), None));
        }
    }
    for (p, h) in HISTORICAL_V350_HASHES {
        if *p == rel_path && *h == lower {
            let base = if *p == ".agents/plugins/cortex-os/hooks.json" {
                Some(render_v350_antigravity_hooks_json())
            } else {
                None
            };
            return Some(("3.5.0".to_string(), base));
        }
    }
    if rel_path == ".claude/settings.json" {
        let base = render_v350_claude_settings_json();
        if sha256_hex(base.as_bytes()) == lower {
            return Some(("3.5.0".to_string(), Some(base)));
        }
    }
    if rel_path == ".gemini/settings.json" {
        let base = render_v350_gemini_settings_json();
        if sha256_hex(base.as_bytes()) == lower {
            return Some(("3.5.0".to_string(), Some(base)));
        }
    }
    None
}

/// Return the default `v3.5.0` expected hash for `rel_path`, if one is known.
pub fn historical_v350_hash_for(rel_path: &str) -> Option<String> {
    for (p, h) in HISTORICAL_V350_HASHES {
        if *p == rel_path {
            return Some((*h).to_string());
        }
    }
    if rel_path == ".claude/settings.json" {
        return Some(sha256_hex(render_v350_claude_settings_json().as_bytes()));
    }
    if rel_path == ".gemini/settings.json" {
        return Some(sha256_hex(render_v350_gemini_settings_json().as_bytes()));
    }
    None
}

fn push_full(
    out: &mut BTreeMap<String, CanonicalTemplate>,
    rel_path: impl Into<String>,
    content: Vec<u8>,
    file_mode: u32,
) {
    let rel_path = rel_path.into();
    let template_hash = sha256_hex(&content);
    out.insert(
        rel_path.clone(),
        CanonicalTemplate {
            rel_path,
            mode: ManagedMode::FullTemplate,
            file_mode,
            content,
            template_hash,
        },
    );
}

fn has_non_symlink_path(ws: &Path, rel: &str) -> bool {
    fs::symlink_metadata(ws.join(rel)).is_ok_and(|m| !m.file_type().is_symlink())
}

fn manifest_tracks_prefix(manifest: Option<&ManagedLockManifest>, prefix: &str) -> bool {
    manifest.is_some_and(|m| m.entries.keys().any(|k| k == prefix || k.starts_with(prefix)))
}

fn default_constitution_yaml_bytes() -> Vec<u8> {
    let doc = build_constitution_from_choices(&default_dilemma_choices());
    let json_val = serde_json::to_value(&doc).unwrap_or_default();
    let core_const: cortex_core::Constitution =
        serde_json::from_value(json_val).unwrap_or_default();
    core_const.to_yaml_string().into_bytes()
}

/// Build the workspace-scoped canonical managed template catalog sourced directly from existing
/// Cortex SSOT constants and harness renderers.
///
/// Only includes optional harness/workflow/hook families that are either already present in
/// `workspace_root` or already tracked in `existing_manifest` (so upgrading a Claude-only repo
/// does not materialize unwanted Cursor/OpenCode/GeminiLegacy files).
pub fn build_workspace_template_catalog(
    workspace_root: &Path,
    existing_manifest: Option<&ManagedLockManifest>,
    opts: &BootstrapOptions,
) -> BTreeMap<String, CanonicalTemplate> {
    let mut catalog = BTreeMap::new();

    // 1. Canonical sandbox & isolation profiles (included when present or tracked).
    if has_non_symlink_path(workspace_root, "profiles/.srt-settings.json")
        || manifest_tracks_prefix(existing_manifest, "profiles/.srt-settings.json")
    {
        push_full(
            &mut catalog,
            "profiles/.srt-settings.json",
            CANONICAL_SRT_SETTINGS_JSON.as_bytes().to_vec(),
            0o644,
        );
    }
    if has_non_symlink_path(workspace_root, ".container-use/environment.json")
        || manifest_tracks_prefix(existing_manifest, ".container-use/environment.json")
    {
        push_full(
            &mut catalog,
            ".container-use/environment.json",
            CANONICAL_CONTAINER_USE_ENV_JSON.as_bytes().to_vec(),
            0o644,
        );
    }
    if has_non_symlink_path(workspace_root, "scripts/cortex-scip-linux-sandbox.sh")
        || manifest_tracks_prefix(existing_manifest, "scripts/cortex-scip-linux-sandbox.sh")
    {
        push_full(
            &mut catalog,
            "scripts/cortex-scip-linux-sandbox.sh",
            EMBEDDED_LINUX_SANDBOX_SCRIPT.as_bytes().to_vec(),
            0o755,
        );
    }
    if has_non_symlink_path(workspace_root, "profiles/scip-macos-seatbelt.sb")
        || manifest_tracks_prefix(existing_manifest, "profiles/scip-macos-seatbelt.sb")
    {
        push_full(
            &mut catalog,
            "profiles/scip-macos-seatbelt.sb",
            EMBEDDED_MACOS_SEATBELT_PROFILE.as_bytes().to_vec(),
            0o644,
        );
    }

    // 2. Root AGENTS.md (if present or tracked).
    if has_non_symlink_path(workspace_root, "AGENTS.md")
        || manifest_tracks_prefix(existing_manifest, "AGENTS.md")
    {
        push_full(
            &mut catalog,
            "AGENTS.md",
            render_root_agents_md(opts).into_bytes(),
            0o644,
        );
    }

    // 3. Antigravity plugin layout (if `.agents/plugins/cortex-os` present or tracked).
    if has_non_symlink_path(workspace_root, ".agents/plugins/cortex-os")
        || manifest_tracks_prefix(existing_manifest, ".agents/plugins/cortex-os/")
    {
        if let Ok(b) = serialize_pretty_json(&antigravity_plugin_json()) {
            push_full(&mut catalog, ".agents/plugins/cortex-os/plugin.json", b, 0o644);
        }
        if let Ok(val) = canonical_mcp_config_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(&mut catalog, ".agents/plugins/cortex-os/mcp_config.json", b, 0o644);
        }
        if let Ok(val) = antigravity_hooks_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(&mut catalog, ".agents/plugins/cortex-os/hooks.json", b, 0o644);
        }
        push_full(
            &mut catalog,
            ".agents/plugins/cortex-os/rules/AGENTS.md",
            render_harness_rules_md(HarnessId::Antigravity, opts).into_bytes(),
            0o644,
        );
        for name in CORE_SKILL_NAMES {
            if let Some(md) = render_skill_markdown(name) {
                push_full(
                    &mut catalog,
                    format!(".agents/plugins/cortex-os/skills/{name}/SKILL.md"),
                    md.as_bytes().to_vec(),
                    0o644,
                );
            }
        }
    }

    // 4. Claude Code layout (if `.claude` or `.mcp.json` present or tracked).
    if has_non_symlink_path(workspace_root, ".claude")
        || has_non_symlink_path(workspace_root, ".mcp.json")
        || manifest_tracks_prefix(existing_manifest, ".claude/")
        || manifest_tracks_prefix(existing_manifest, ".mcp.json")
    {
        if let Ok(val) = canonical_mcp_config_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(&mut catalog, ".mcp.json", b, 0o644);
        }
        if let Ok(val) = claude_settings_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(&mut catalog, ".claude/settings.json", b, 0o644);
        }
        push_full(
            &mut catalog,
            ".claude/CLAUDE.md",
            render_harness_rules_md(HarnessId::Claude, opts).into_bytes(),
            0o644,
        );
        for name in CORE_SKILL_NAMES {
            if let Some(md) = render_skill_markdown(name) {
                push_full(
                    &mut catalog,
                    format!(".claude/skills/{name}/SKILL.md"),
                    md.as_bytes().to_vec(),
                    0o644,
                );
            }
        }
    }

    // 5. Cursor layout (if `.cursor` present or tracked).
    if has_non_symlink_path(workspace_root, ".cursor")
        || manifest_tracks_prefix(existing_manifest, ".cursor/")
    {
        if let Ok(val) = canonical_mcp_config_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(&mut catalog, ".cursor/mcp.json", b, 0o644);
        }
        if let Ok(val) = cursor_hooks_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(&mut catalog, ".cursor/hooks.json", b, 0o644);
        }
        push_full(
            &mut catalog,
            ".cursor/rules/cortex-os.mdc",
            render_harness_rules_md(HarnessId::Cursor, opts).into_bytes(),
            0o644,
        );
        if has_non_symlink_path(workspace_root, ".cursor/rules/cortex-adr.mdc")
            || manifest_tracks_prefix(existing_manifest, ".cursor/rules/cortex-adr.mdc")
        {
            push_full(
                &mut catalog,
                ".cursor/rules/cortex-adr.mdc",
                render_cursor_adr_mdc().as_bytes().to_vec(),
                0o644,
            );
        }
    }

    // 6. OpenCode layout (if `.opencode` or `opencode.json` present or tracked).
    if has_non_symlink_path(workspace_root, ".opencode")
        || has_non_symlink_path(workspace_root, "opencode.json")
        || manifest_tracks_prefix(existing_manifest, ".opencode/")
        || manifest_tracks_prefix(existing_manifest, "opencode.json")
    {
        if let Ok(val) = opencode_config_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(&mut catalog, "opencode.json", b, 0o644);
        }
        if let Ok(ts) = opencode_plugin_ts(opts) {
            push_full(&mut catalog, ".opencode/plugins/cortex-os.ts", ts.into_bytes(), 0o644);
        }
        for name in CORE_SKILL_NAMES {
            if let Some(md) = render_skill_markdown(name) {
                push_full(
                    &mut catalog,
                    format!(".opencode/skills/{name}/SKILL.md"),
                    md.as_bytes().to_vec(),
                    0o644,
                );
            }
        }
    }

    // 7. Pi Coding Agent layout (if `.pi` present or tracked).
    if has_non_symlink_path(workspace_root, ".pi")
        || manifest_tracks_prefix(existing_manifest, ".pi/")
    {
        if let Ok(val) = pi_mcp_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(&mut catalog, ".pi/mcp.json", b, 0o644);
        }
        if let Ok(ts) = pi_extension_ts(opts) {
            push_full(&mut catalog, ".pi/extensions/cortex-os.ts", ts.into_bytes(), 0o644);
        }
        for name in CORE_SKILL_NAMES {
            if let Some(md) = render_skill_markdown(name) {
                push_full(
                    &mut catalog,
                    format!(".pi/skills/{name}/SKILL.md"),
                    md.as_bytes().to_vec(),
                    0o644,
                );
            }
        }
    }

    // 8. Legacy Gemini CLI layout (ONLY if `.gemini` present or tracked).
    if has_non_symlink_path(workspace_root, ".gemini")
        || manifest_tracks_prefix(existing_manifest, ".gemini/")
    {
        if let Ok(val) = gemini_settings_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(&mut catalog, ".gemini/settings.json", b, 0o644);
        }
        push_full(
            &mut catalog,
            ".gemini/GEMINI.md",
            render_harness_rules_md(HarnessId::GeminiLegacy, opts).into_bytes(),
            0o644,
        );
    }

    // 9. Managed Git hooks (ONLY when already managed with `MANAGED_HOOK_MARKER` or tracked).
    for (rel, body) in [
        (".git/hooks/pre-commit", PRE_COMMIT_SCRIPT),
        (".git/hooks/pre-push", PRE_PUSH_SCRIPT),
    ] {
        let tracked = manifest_tracks_prefix(existing_manifest, rel);
        let is_managed_on_disk = has_non_symlink_path(workspace_root, rel)
            && fs::read_to_string(workspace_root.join(rel))
                .is_ok_and(|s| s.contains(MANAGED_HOOK_MARKER));
        if tracked || is_managed_on_disk {
            push_full(&mut catalog, rel, body.as_bytes().to_vec(), 0o755);
        }
    }

    // 10. `.github/workflows/cortex-ci.yml` (if present or tracked; preserves existing when no embedded drift).
    if (has_non_symlink_path(workspace_root, ".github/workflows/cortex-ci.yml")
        || manifest_tracks_prefix(existing_manifest, ".github/workflows/cortex-ci.yml"))
        && let Ok(bytes) = fs::read(workspace_root.join(".github/workflows/cortex-ci.yml"))
    {
        push_full(&mut catalog, ".github/workflows/cortex-ci.yml", bytes, 0o644);
    }

    // 11. `_genesis/constitution.yaml` (`KeyManagedConstitution` — user axioms NEVER overwritten).
    if has_non_symlink_path(workspace_root, "_genesis/constitution.yaml")
        || manifest_tracks_prefix(existing_manifest, "_genesis/constitution.yaml")
    {
        let content = default_constitution_yaml_bytes();
        let template_hash = constitution_managed_keys_hash(&String::from_utf8_lossy(&content))
            .unwrap_or_else(|_| sha256_hex(&content));
        catalog.insert(
            "_genesis/constitution.yaml".to_string(),
            CanonicalTemplate {
                rel_path: "_genesis/constitution.yaml".to_string(),
                mode: ManagedMode::KeyManagedConstitution,
                file_mode: 0o644,
                content,
                template_hash,
            },
        );
    }

    catalog
}

/// Return `true` iff `rel_path` belongs to the explicit User Data boundary (`ADR-0001`).
///
/// User Data paths are NEVER overwritten by `cortex upgrade` and are always classified as
/// `USER_DATA_PRESERVED`.
pub fn is_explicit_user_data_path(rel_path: &str) -> bool {
    let norm = rel_path.trim().replace('\\', "/");
    let low = norm.trim_start_matches("./").to_ascii_lowercase();
    low.starts_with("_cortex/decisions/")
        || low.starts_with("docs/adr/")
        || (low.starts_with(".cortex/rules/") && (low.ends_with(".yml") || low.ends_with(".yaml")))
        || low == "maintainers.toml"
        || low == "maintainers.yaml"
        || low == "_genesis/maintainers.toml"
        || low == "_genesis/maintainers.yaml"
        || low.ends_with("/maintainers.toml")
        || low.ends_with("/maintainers.yaml")
        || low == "cortex.sqlite"
        || low == "cortex_code.sqlite"
        || low.ends_with("/cortex.sqlite")
        || low.ends_with("/cortex_code.sqlite")
}

fn collect_files_recursive_bounded(
    root: &Path,
    rel_prefix: &str,
    out: &mut Vec<String>,
    max_entries: usize,
) {
    if out.len() >= max_entries {
        return;
    }
    let dir = root.join(rel_prefix);
    let Ok(meta) = fs::symlink_metadata(&dir) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(rd) = fs::read_dir(&dir) else {
        return;
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    for name in names {
        if out.len() >= max_entries {
            break;
        }
        let child_rel = format!("{rel_prefix}/{name}");
        let child_path = root.join(&child_rel);
        let Ok(cm) = fs::symlink_metadata(&child_path) else {
            continue;
        };
        if cm.file_type().is_symlink() {
            continue;
        }
        if cm.is_dir() {
            collect_files_recursive_bounded(root, &child_rel, out, max_entries);
        } else if cm.is_file() {
            out.push(child_rel);
        }
    }
}

/// Discover present User Data paths in `workspace_root` for explicit `USER_DATA_PRESERVED` reporting.
pub fn discover_user_data_paths(workspace_root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    collect_files_recursive_bounded(workspace_root, "_cortex/decisions", &mut out, 128);
    collect_files_recursive_bounded(workspace_root, "docs/adr", &mut out, 256);
    collect_files_recursive_bounded(workspace_root, ".cortex/rules", &mut out, 384);
    for candidate in [
        "maintainers.toml",
        "maintainers.yaml",
        "_genesis/maintainers.toml",
        "_genesis/maintainers.yaml",
    ] {
        if fs::symlink_metadata(workspace_root.join(candidate))
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            out.push(candidate.to_string());
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Return `true` when `workspace_root` contains any Cortex workspace template or marker directory.
pub fn workspace_has_any_cortex_templates(workspace_root: &Path) -> bool {
    for rel in [
        "_genesis",
        "_cortex",
        ".cortex",
        ".agents/plugins/cortex-os",
        ".claude/settings.json",
        ".cursor/hooks.json",
        ".opencode/plugins/cortex-os.ts",
        ".pi/extensions/cortex-os.ts",
        ".gemini/settings.json",
        "profiles/.srt-settings.json",
        ".container-use/environment.json",
        "scripts/cortex-scip-linux-sandbox.sh",
        "profiles/scip-macos-seatbelt.sb",
    ] {
        if has_non_symlink_path(workspace_root, rel) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harnesses::skills_templates::{SKILL_CORTEX_ADR_MD, SKILL_CORTEX_DIAGNOSTICS_MD};

    #[test]
    fn historical_v371_skill_hashes_classify_v371_skills_as_safe_template_update() {
        let extra = BTreeMap::new();
        for rel in [
            ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
            ".claude/skills/cortex-adr-and-decisions/SKILL.md",
            ".opencode/skills/cortex-adr-and-decisions/SKILL.md",
            ".pi/skills/cortex-adr-and-decisions/SKILL.md",
            ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
            ".claude/skills/cortex-diagnostics/SKILL.md",
            ".opencode/skills/cortex-diagnostics/SKILL.md",
            ".pi/skills/cortex-diagnostics/SKILL.md",
        ] {
            let (_, v371_sha) = HISTORICAL_V371_HASHES
                .iter()
                .find(|(p, _)| *p == rel)
                .unwrap_or_else(|| panic!("missing HISTORICAL_V371_HASHES entry for {rel}"));
            let matched = match_historical_template(rel, v371_sha, &extra)
                .unwrap_or_else(|| panic!("match_historical_template missed {rel}"));
            assert_eq!(matched.0, "3.7.1");
            assert!(
                historical_template_records()
                    .iter()
                    .any(|r| r.rel_path == rel && r.version == "3.7.1" && r.sha256 == *v371_sha)
            );
        }

        // Current templates MUST differ from prior v3.7.1 hashes and include DF-05/06/07 + DOC-13 updates.
        assert_ne!(
            sha256_hex(SKILL_CORTEX_ADR_MD.as_bytes()),
            "23092b128478eba2163ba56ac18238220a77d50abc996efa692d4d82dd86519d"
        );
        assert_ne!(
            sha256_hex(SKILL_CORTEX_DIAGNOSTICS_MD.as_bytes()),
            "87d1f56e30238f770d7e5cd2be7239c59237bd46f07d62afd3c0908ec03733be"
        );
        assert!(SKILL_CORTEX_ADR_MD.contains("cortex decide --uid ADR-XXXX --title '<TITLE>' --body '<SUMMARY>'"));
        assert!(SKILL_CORTEX_ADR_MD.contains("Lifecycle:"));
        assert!(SKILL_CORTEX_ADR_MD.contains("cortex_sigs"));
        assert!(SKILL_CORTEX_ADR_MD.contains("cortex adr veto"));
        assert!(SKILL_CORTEX_ADR_MD.contains("cortex adr supersede"));
        assert!(SKILL_CORTEX_DIAGNOSTICS_MD.contains("DOC-13"));
    }
}
