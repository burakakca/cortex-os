//! Canonical managed template catalog sourced directly from existing Cortex SSOT constants and
//! harness renderers, plus embedded historical (`3.5.0`..`3.13.0+`) template hashes and
//! explicit user-data boundary classification (`ADR-0001`).

#![forbid(unsafe_code)]

use crate::calibrate::{build_constitution_from_choices, default_dilemma_choices};
use crate::harnesses::antigravity::{antigravity_hooks_json_with_options, antigravity_plugin_json};
use crate::harnesses::claude::claude_settings_json_with_options;
use crate::harnesses::cursor::{cursor_hooks_json_with_options, cursor_mcp_json_with_options};
use crate::harnesses::gemini_legacy::{
    gemini_extension_json_with_options, gemini_settings_json_with_options,
};
use crate::harnesses::git_hooks::{
    CANONICAL_MANAGED_GIT_HOOKS, LocalGitHookState, inspect_local_git_hook_nofollow,
    render_cursor_adr_mdc,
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
pub use crate::upgrade::ci_workflow_template::CANONICAL_CORTEX_CI_YML;
pub use crate::upgrade::historical_hashes::{
    HISTORICAL_V350_HASHES, HISTORICAL_V360_HASHES, HISTORICAL_V370_HASHES, HISTORICAL_V371_HASHES,
    HISTORICAL_V380_HASHES, HISTORICAL_V381_HASHES, HISTORICAL_V390_HASHES, HISTORICAL_V391_HASHES,
    HISTORICAL_V3100_HASHES, HISTORICAL_V3101_HASHES, HISTORICAL_V3110_HASHES,
    HISTORICAL_V3112_HASHES, HISTORICAL_V312_HASHES, HISTORICAL_V313_HASHES,
    HISTORICAL_V314_HASHES, HISTORICAL_V3141_HASHES, HISTORICAL_V3150_HASHES,
    HistoricalProfileTag, HistoricalVersionEntries, HistoricalVersionTable,
    historical_hashes_for_version, historical_profile_entries_for_path, historical_profile_tag,
    historical_version_tables,
};
use crate::upgrade::manifest::{ManagedLockManifest, ManagedMode};
use crate::upgrade::merge::constitution_managed_keys_hash;
use cortex_core::sha256_hex;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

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

/// Build the full historical template lookup table (`3.5.0`..`3.13.0`) including computed harness bases.
pub fn historical_template_records() -> Vec<HistoricalTemplateRecord> {
    let mut out: Vec<HistoricalTemplateRecord> = historical_version_tables()
        .iter()
        .flat_map(|tbl| {
            let version = tbl.version;
            tbl.entries.iter().map(move |(rel_path, sha)| HistoricalTemplateRecord {
                rel_path,
                version,
                sha256: sha,
                base_content: None,
            })
        })
        .collect();

    // Attach rendered `3.5.0` base text for Antigravity hooks.json and add Claude/Gemini `3.5.0` bases.
    let agy_v350 = render_v350_antigravity_hooks_json();
    let agy_v350_sha = sha256_hex(agy_v350.as_bytes());
    for rec in &mut out {
        if rec.rel_path == ".agents/plugins/cortex-os/hooks.json" && rec.sha256 == agy_v350_sha {
            rec.base_content = Some(agy_v350.clone());
        }
    }

    static CLAUDE_V350_SHA: OnceLock<String> = OnceLock::new();
    let claude_v350 = render_v350_claude_settings_json();
    let claude_v350_sha: &'static str = CLAUDE_V350_SHA
        .get_or_init(|| sha256_hex(claude_v350.as_bytes()))
        .as_str();
    out.push(HistoricalTemplateRecord {
        rel_path: ".claude/settings.json",
        version: "3.5.0",
        sha256: claude_v350_sha,
        base_content: Some(claude_v350),
    });

    static GEMINI_V350_SHA: OnceLock<String> = OnceLock::new();
    let gemini_v350 = render_v350_gemini_settings_json();
    let gemini_v350_sha: &'static str = GEMINI_V350_SHA
        .get_or_init(|| sha256_hex(gemini_v350.as_bytes()))
        .as_str();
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
    for tbl in historical_version_tables() {
        for &(p, h) in &tbl.entries {
            if p == rel_path && h == lower {
                let base = if tbl.version == "3.5.0" && p == ".agents/plugins/cortex-os/hooks.json" {
                    Some(render_v350_antigravity_hooks_json())
                } else {
                    None
                };
                return Some((tbl.version.to_string(), base));
            }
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
        if let Ok(val) = cursor_mcp_json_with_options(opts)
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
        for name in CORE_SKILL_NAMES {
            if let Some(md) = render_skill_markdown(name) {
                push_full(
                    &mut catalog,
                    format!(".cursor/skills/{name}/SKILL.md"),
                    md.as_bytes().to_vec(),
                    0o644,
                );
            }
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
        if (has_non_symlink_path(
            workspace_root,
            ".gemini/extensions/cortex-os/gemini-extension.json",
        ) || manifest_tracks_prefix(
            existing_manifest,
            ".gemini/extensions/cortex-os/gemini-extension.json",
        )) && let Ok(val) = gemini_extension_json_with_options(opts)
            && let Ok(b) = serialize_pretty_json(&val)
        {
            push_full(
                &mut catalog,
                ".gemini/extensions/cortex-os/gemini-extension.json",
                b,
                0o644,
            );
        }
        push_full(
            &mut catalog,
            ".gemini/GEMINI.md",
            render_harness_rules_md(HarnessId::GeminiLegacy, opts).into_bytes(),
            0o644,
        );
    }

    // 9. Workstation-local managed Git hooks (`ADR-0023` §2, §4): include ONLY when already
    //    installed on disk with `MANAGED_HOOK_MARKER` (never driven by legacy manifest keys).
    for &(rel, body) in CANONICAL_MANAGED_GIT_HOOKS {
        if matches!(
            inspect_local_git_hook_nofollow(workspace_root, rel),
            Ok(LocalGitHookState::Managed { .. })
        ) {
            push_full(&mut catalog, rel, body.as_bytes().to_vec(), 0o755);
        }
    }

    // 10. `.github/workflows/cortex-ci.yml` (embedded canonical static template; never self-reads disk).
    if has_non_symlink_path(workspace_root, ".github/workflows/cortex-ci.yml")
        || manifest_tracks_prefix(existing_manifest, ".github/workflows/cortex-ci.yml")
    {
        push_full(
            &mut catalog,
            ".github/workflows/cortex-ci.yml",
            CANONICAL_CORTEX_CI_YML.as_bytes().to_vec(),
            0o644,
        );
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
        || low.starts_with("_cortex/packs/")
        || low == "_cortex/pack-receipt.json"
        || low == "_cortex/adr.lock"
        || low == "_cortex/adr_lifecycle.json"
        || low.starts_with(".cortex-pack/")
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
    collect_files_recursive_bounded(workspace_root, "_cortex/packs", &mut out, 256);
    collect_files_recursive_bounded(workspace_root, ".cortex-pack", &mut out, 384);
    collect_files_recursive_bounded(workspace_root, "docs/adr", &mut out, 512);
    collect_files_recursive_bounded(workspace_root, ".cortex/rules", &mut out, 640);
    for candidate in [
        "_cortex/pack-receipt.json",
        "_cortex/adr.lock",
        "_cortex/adr_lifecycle.json",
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
    use crate::harnesses::git_hooks::{PRE_COMMIT_SCRIPT, PRE_PUSH_SCRIPT};
    use crate::harnesses::skills_templates::{SKILL_CORTEX_ADR_MD, SKILL_CORTEX_DIAGNOSTICS_MD};
    use crate::upgrade::manifest::parse_semver;

    /// Assert `match_historical_template` resolves newest-first to the highest archived SemVer
    /// containing `(rel, sha)` and that version is `>= min_version` (immune to future release
    /// shadowing when unchanged templates carry forward across archived snapshots).
    fn assert_newest_historical_match(rel: &str, sha: &str, min_version: &str) -> String {
        let extra = BTreeMap::new();
        let matched = match_historical_template(rel, sha, &extra)
            .unwrap_or_else(|| panic!("match_historical_template missed v{min_version} {rel} ({sha})"));
        let expected_newest = historical_version_tables()
            .iter()
            .find(|tbl| tbl.entries.iter().any(|&(p, h)| p == rel && h == sha))
            .map(|tbl| tbl.version)
            .unwrap_or_else(|| panic!("historical_version_tables missing ({rel}, {sha})"));
        assert_eq!(
            matched.0, expected_newest,
            "match_historical_template({rel}) must resolve newest-first to {expected_newest}"
        );
        let matched_sv = parse_semver(&matched.0)
            .unwrap_or_else(|| panic!("invalid SemVer matched for {rel}: {}", matched.0));
        let min_sv = parse_semver(min_version)
            .unwrap_or_else(|| panic!("invalid min_version: {min_version}"));
        assert!(
            matched_sv >= min_sv,
            "matched version {} for {rel} must be >= {min_version}",
            matched.0
        );
        matched.0
    }

    #[test]
    fn v350_antigravity_hooks_hash_matches_catalog() {
        let h = sha256_hex(render_v350_antigravity_hooks_json().as_bytes());
        assert_eq!(historical_v350_hash_for(".agents/plugins/cortex-os/hooks.json").as_deref(), Some(h.as_str()));
    }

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
        assert!(SKILL_CORTEX_ADR_MD.contains("cortex decide --title '<TITLE>' --body '<SUMMARY>'"));
        assert!(SKILL_CORTEX_ADR_MD.contains("Lifecycle:"));
        assert!(SKILL_CORTEX_ADR_MD.contains("cortex_sigs"));
        assert!(SKILL_CORTEX_ADR_MD.contains("cortex adr veto"));
        assert!(SKILL_CORTEX_ADR_MD.contains("cortex adr supersede"));
        assert!(SKILL_CORTEX_DIAGNOSTICS_MD.contains("DOC-13"));
    }

    #[test]
    fn historical_v380_workflow_skill_hashes_classify_as_safe_template_update_and_tier1_aligned() {
        use crate::harnesses::skills_templates::SKILL_CORTEX_WORKFLOW_MD;

        let extra = BTreeMap::new();
        for rel in [
            ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
            ".claude/skills/cortex-workflow/SKILL.md",
            ".cursor/skills/cortex-workflow/SKILL.md",
            ".opencode/skills/cortex-workflow/SKILL.md",
            ".pi/skills/cortex-workflow/SKILL.md",
        ] {
            let (_, v380_sha) = HISTORICAL_V380_HASHES
                .iter()
                .find(|(p, _)| *p == rel)
                .unwrap_or_else(|| panic!("missing HISTORICAL_V380_HASHES entry for {rel}"));
            let matched = match_historical_template(rel, v380_sha, &extra)
                .unwrap_or_else(|| panic!("match_historical_template missed {rel}"));
            assert_eq!(matched.0, "3.8.0");
            assert!(
                historical_template_records()
                    .iter()
                    .any(|r| r.rel_path == rel && r.version == "3.8.0" && r.sha256 == *v380_sha)
            );
        }

        // Current v3.9.1 SKILL_CORTEX_WORKFLOW_MD must differ from v3.8.0 and place
        // `toolchains.lock.json` + exact CORTEX files under TIER1_CORTEX_INVARIANT (NOT blanket `profiles/**`).
        assert_ne!(
            sha256_hex(SKILL_CORTEX_WORKFLOW_MD.as_bytes()),
            "2f003cbcd26ead3bc1057f8d76fab3acb9af74647f35dfe6765343edad5ca75d"
        );
        let tier1_line = SKILL_CORTEX_WORKFLOW_MD
            .lines()
            .find(|l| l.contains("TIER1_CORTEX_INVARIANT"))
            .expect("TIER1_CORTEX_INVARIANT line");
        let tier2_line = SKILL_CORTEX_WORKFLOW_MD
            .lines()
            .find(|l| l.contains("TIER2_GRANTABLE"))
            .expect("TIER2_GRANTABLE line");
        assert!(tier1_line.contains("toolchains.lock.json"));
        assert!(tier1_line.contains("profiles/scip-macos-seatbelt.sb"));
        assert!(tier1_line.contains("profiles/.srt-settings.json"));
        assert!(!tier1_line.contains("profiles/**"));
        assert!(!tier2_line.contains("toolchains.lock.json"));
        assert!(!tier2_line.contains("profiles/**"));
        assert!(!tier2_line.contains("scripts/**"));
    }

    #[test]
    fn historical_v390_templates_classify_as_safe_template_update() {
        use crate::harnesses::skills_templates::{SKILL_CORTEX_ADR_MD, SKILL_CORTEX_WORKFLOW_MD};

        let extra = BTreeMap::new();
        let records = historical_template_records();
        assert_eq!(HISTORICAL_V390_HASHES.len(), 25);

        for (rel, v390_sha) in HISTORICAL_V390_HASHES {
            let matched = match_historical_template(rel, v390_sha, &extra)
                .unwrap_or_else(|| panic!("match_historical_template missed v3.9.0 {rel} ({v390_sha})"));
            assert_eq!(matched.0, "3.9.0");
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == *rel && r.version == "3.9.0" && r.sha256 == *v390_sha),
                "historical_template_records missing v3.9.0 {rel} ({v390_sha})"
            );
        }

        // All updated v3.9.1 templates must differ from their verbatim v3.9.0 digests.
        assert_ne!(
            sha256_hex(SKILL_CORTEX_WORKFLOW_MD.as_bytes()),
            "237190b3b8cdc8207268e48b4988f69b72093e3a579e28ae02542efcf83fbe19"
        );
        assert_ne!(
            sha256_hex(SKILL_CORTEX_ADR_MD.as_bytes()),
            "142db451fb010a7714118767622f6e6f0690c9aa694ade30bf93a750ac166f26"
        );
        assert_ne!(
            sha256_hex(render_cursor_adr_mdc().as_bytes()),
            "84605679a4f34c58ce13c91a1fdd3a7f9cabd96657af0e302c6f7c829c76222f"
        );
        assert_ne!(
            sha256_hex(CANONICAL_CORTEX_CI_YML.as_bytes()),
            "1579e5690b371342340a598b4f8507eefe45ac10deb7a78c1f0071a363c69e24"
        );
        assert_ne!(
            sha256_hex(CANONICAL_SRT_SETTINGS_JSON.as_bytes()),
            "2398271008ba2ffeeb45871894a6aa5ead774e45e9d8269dc08cbb3b0190e089"
        );
        assert_ne!(
            sha256_hex(CANONICAL_CONTAINER_USE_ENV_JSON.as_bytes()),
            "c0695ee1e461e75a0cb4e9bfbc82a2f06ee6d75ced6cc8bbf38c0093837a64bc"
        );
        for lean in [false, true] {
            let opts = BootstrapOptions {
                lean_profile: lean,
                ..BootstrapOptions::default()
            };
            for (rel, rendered) in [
                ("AGENTS.md", render_root_agents_md(&opts)),
                (
                    ".agents/plugins/cortex-os/rules/AGENTS.md",
                    render_harness_rules_md(HarnessId::Antigravity, &opts),
                ),
                (
                    ".claude/CLAUDE.md",
                    render_harness_rules_md(HarnessId::Claude, &opts),
                ),
                (
                    ".cursor/rules/cortex-os.mdc",
                    render_harness_rules_md(HarnessId::Cursor, &opts),
                ),
                (
                    ".gemini/GEMINI.md",
                    render_harness_rules_md(HarnessId::GeminiLegacy, &opts),
                ),
            ] {
                let current_sha = sha256_hex(rendered.as_bytes());
                assert!(
                    !HISTORICAL_V390_HASHES
                        .iter()
                        .any(|(p, h)| *p == rel && *h == current_sha),
                    "current v3.9.1 {rel} (lean={lean}) unexpectedly matches v3.9.0 hash"
                );
            }
        }
    }

    #[test]
    fn historical_v381_templates_classify_as_safe_template_update_and_elevate_teach_rule() {
        use crate::harnesses::skills_templates::SKILL_CORTEX_WORKFLOW_MD;

        let extra = BTreeMap::new();
        let records = historical_template_records();
        assert_eq!(HISTORICAL_V381_HASHES.len(), 16);

        for (rel, v381_sha) in HISTORICAL_V381_HASHES {
            let matched = match_historical_template(rel, v381_sha, &extra)
                .unwrap_or_else(|| panic!("match_historical_template missed v3.8.1 {rel} ({v381_sha})"));
            assert_eq!(matched.0, "3.8.1");
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == *rel && r.version == "3.8.1" && r.sha256 == *v381_sha),
                "historical_template_records missing v3.8.1 {rel} ({v381_sha})"
            );
        }

        // Current v3.9.0 SKILL_CORTEX_WORKFLOW_MD must differ from verbatim v3.8.1 digest.
        assert_ne!(
            sha256_hex(SKILL_CORTEX_WORKFLOW_MD.as_bytes()),
            "529b9cc26cbc4fa6f2b6b9c91c84682daf5277534daf9387a5231810e38b7cd0"
        );
        // Current rendered rule templates (socratic + lean) must differ from v3.8.1 digests.
        for lean in [false, true] {
            let opts = BootstrapOptions {
                lean_profile: lean,
                ..BootstrapOptions::default()
            };
            for (rel, rendered) in [
                ("AGENTS.md", render_root_agents_md(&opts)),
                (
                    ".agents/plugins/cortex-os/rules/AGENTS.md",
                    render_harness_rules_md(HarnessId::Antigravity, &opts),
                ),
                (
                    ".claude/CLAUDE.md",
                    render_harness_rules_md(HarnessId::Claude, &opts),
                ),
                (
                    ".cursor/rules/cortex-os.mdc",
                    render_harness_rules_md(HarnessId::Cursor, &opts),
                ),
                (
                    ".gemini/GEMINI.md",
                    render_harness_rules_md(HarnessId::GeminiLegacy, &opts),
                ),
            ] {
                let current_sha = sha256_hex(rendered.as_bytes());
                assert!(
                    !HISTORICAL_V381_HASHES
                        .iter()
                        .any(|(p, h)| *p == rel && *h == current_sha),
                    "current v3.9.0 {rel} (lean={lean}) unexpectedly matches v3.8.1 hash"
                );
            }
        }
    }

    #[test]
    fn l6_cortex_ci_template_is_embedded_static_const_without_disk_self_read_or_box_leak() {
        // 1. Embedded canonical template is valid YAML and has zero stale v3.6.0 / placeholder strings.
        let parsed: serde_yaml::Value =
            serde_yaml::from_str(CANONICAL_CORTEX_CI_YML).expect("valid YAML");
        assert!(parsed.is_mapping());
        assert!(!CANONICAL_CORTEX_CI_YML.contains("v3.6.0"));
        assert!(!CANONICAL_CORTEX_CI_YML.contains("REPLACE_WITH_SHA256"));
        assert!(CANONICAL_CORTEX_CI_YML.contains("vars.CORTEX_CI_IMAGE"));
        assert!(CANONICAL_CORTEX_CI_YML.contains("vars.CORTEX_SCIP_IMAGE"));
        assert!(CANONICAL_CORTEX_CI_YML.contains("policy.lock.json"));

        // 2. Catalog NEVER self-reads drifted/tampered on-disk `.github/workflows/cortex-ci.yml`.
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let ws = std::env::temp_dir().join(format!("cx-l6-catalog-{}", &nonce[..12]));
        fs::create_dir_all(ws.join(".github/workflows")).unwrap();
        let drifted_disk = b"name: drifted-local-workflow\n";
        fs::write(ws.join(".github/workflows/cortex-ci.yml"), drifted_disk).unwrap();

        let catalog = build_workspace_template_catalog(&ws, None, &BootstrapOptions::default());
        let ci_entry = catalog
            .get(".github/workflows/cortex-ci.yml")
            .expect("catalog includes cortex-ci.yml when present on disk");
        assert_eq!(ci_entry.content, CANONICAL_CORTEX_CI_YML.as_bytes());
        assert_eq!(ci_entry.template_hash, sha256_hex(CANONICAL_CORTEX_CI_YML.as_bytes()));
        assert_ne!(ci_entry.content, drifted_disk);

        // 3. Still included when tracked in manifest even if missing on disk.
        fs::remove_file(ws.join(".github/workflows/cortex-ci.yml")).unwrap();
        let mut manifest = ManagedLockManifest::new("3.7.1");
        manifest.entries.insert(
            ".github/workflows/cortex-ci.yml".to_string(),
            crate::upgrade::manifest::ManagedEntry {
                managed_version: "3.7.1".to_string(),
                template_hash: "df4a061eb7ac0ad5fe4c9521455710dbf5e3e0de2cc5e5d6d930c5242d69ce7a"
                    .to_string(),
                mode: ManagedMode::FullTemplate,
                customization: None,
            },
        );
        let catalog_missing =
            build_workspace_template_catalog(&ws, Some(&manifest), &BootstrapOptions::default());
        assert_eq!(
            catalog_missing
                .get(".github/workflows/cortex-ci.yml")
                .expect("tracked cortex-ci.yml materialized")
                .content,
            CANONICAL_CORTEX_CI_YML.as_bytes()
        );

        // 4. Historical v3.7.1 cortex-ci.yml hash matches cleanly as SAFE_TEMPLATE_UPDATE base.
        let extra = BTreeMap::new();
        let matched = match_historical_template(
            ".github/workflows/cortex-ci.yml",
            "df4a061eb7ac0ad5fe4c9521455710dbf5e3e0de2cc5e5d6d930c5242d69ce7a",
            &extra,
        )
        .expect("v3.7.1 cortex-ci.yml recognized");
        assert_eq!(matched.0, "3.7.1");

        // 5. `historical_template_records()` returns deterministic OnceLock hashes (no Box::leak).
        let recs_a = historical_template_records();
        let recs_b = historical_template_records();
        let claude_a = recs_a
            .iter()
            .find(|r| r.rel_path == ".claude/settings.json" && r.version == "3.5.0")
            .expect("claude v3.5.0 record");
        let claude_b = recs_b
            .iter()
            .find(|r| r.rel_path == ".claude/settings.json" && r.version == "3.5.0")
            .expect("claude v3.5.0 record");
        assert_eq!(claude_a.sha256, claude_b.sha256);
        assert!(std::ptr::eq(claude_a.sha256, claude_b.sha256));
        assert_eq!(
            claude_a.sha256,
            sha256_hex(render_v350_claude_settings_json().as_bytes())
        );

        let gemini_a = recs_a
            .iter()
            .find(|r| r.rel_path == ".gemini/settings.json" && r.version == "3.5.0")
            .expect("gemini v3.5.0 record");
        let gemini_b = recs_b
            .iter()
            .find(|r| r.rel_path == ".gemini/settings.json" && r.version == "3.5.0")
            .expect("gemini v3.5.0 record");
        assert_eq!(gemini_a.sha256, gemini_b.sha256);
        assert!(std::ptr::eq(gemini_a.sha256, gemini_b.sha256));
        assert_eq!(
            gemini_a.sha256,
            sha256_hex(render_v350_gemini_settings_json().as_bytes())
        );

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn historical_v3100_and_v3101_templates_register_expected_records_and_match() {
        let records = historical_template_records();
        assert_eq!(HISTORICAL_V3100_HASHES.len(), 8);
        assert_eq!(HISTORICAL_V3101_HASHES.len(), 8);

        for (ver, table) in [
            ("3.10.0", HISTORICAL_V3100_HASHES),
            ("3.10.1", HISTORICAL_V3101_HASHES),
        ] {
            for (rel, sha) in table {
                assert!(
                    records
                        .iter()
                        .any(|r| r.rel_path == *rel && r.version == ver && r.sha256 == *sha),
                    "historical_template_records missing v{ver} {rel} ({sha})"
                );
                let matched_ver = assert_newest_historical_match(rel, sha, ver);
                if *rel == ".agents/plugins/cortex-os/plugin.json" {
                    assert_eq!(matched_ver, ver);
                }
            }
        }

        // Current SKILL_CORTEX_ADR_MD must differ from its v3.10.0/v3.10.1 digest and document single-step default DB sealing + explicit `--no-db`.
        assert_ne!(
            sha256_hex(SKILL_CORTEX_ADR_MD.as_bytes()),
            "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda"
        );
        assert!(SKILL_CORTEX_ADR_MD.contains("cortex adr stamp --staged"));
        assert!(SKILL_CORTEX_ADR_MD.contains("--no-db"));
        assert!(!SKILL_CORTEX_ADR_MD.contains("cortex adr stamp --staged --db ~/.cortex/cortex.sqlite"));
    }

    #[test]
    fn historical_v3110_templates_register_expected_records_and_match() {
        let records = historical_template_records();
        assert_eq!(HISTORICAL_V3110_HASHES.len(), 9);

        for (rel, sha) in HISTORICAL_V3110_HASHES {
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == *rel && r.version == "3.11.0" && r.sha256 == *sha),
                "historical_template_records missing v3.11.0 {rel} ({sha})"
            );
            let matched_ver = assert_newest_historical_match(rel, sha, "3.11.0");
            if *rel == ".github/workflows/cortex-ci.yml"
                || *rel == ".agents/plugins/cortex-os/plugin.json"
            {
                assert_eq!(matched_ver, "3.11.0");
            }
        }

        // Current CANONICAL_CORTEX_CI_YML must differ from its pre-edit v3.11.0 digest.
        assert_ne!(
            sha256_hex(CANONICAL_CORTEX_CI_YML.as_bytes()),
            "3ff7fd8c42a9753b12a578b6791e6385bc371ae018d9e8bf3b885dbb860ef9c6"
        );
    }

    #[test]
    fn historical_v3112_skill_templates_classify_as_safe_template_update() {
        use crate::harnesses::skills_templates::SKILL_CORTEX_WORKFLOW_MD;

        let extra = BTreeMap::new();
        let records = historical_template_records();
        assert_eq!(HISTORICAL_V3112_HASHES.len(), 10);

        for (rel, sha) in HISTORICAL_V3112_HASHES {
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == *rel && r.version == "3.11.2" && r.sha256 == *sha),
                "historical_template_records missing v3.11.2 {rel} ({sha})"
            );
            let matched = match_historical_template(rel, sha, &extra)
                .unwrap_or_else(|| panic!("match_historical_template missed v3.11.2 {rel}"));
            assert_eq!(matched.0, "3.11.2");
        }

        // Updated skills must differ from verbatim v3.11.2 digests so `cortex upgrade` triggers SAFE_TEMPLATE_UPDATE.
        assert_ne!(
            sha256_hex(SKILL_CORTEX_DIAGNOSTICS_MD.as_bytes()),
            "1bd4cd8d1b774e6e8c5423081055b28157fcdc673fa3b45e2f6bb238fbb9e700"
        );
        assert_ne!(
            sha256_hex(SKILL_CORTEX_WORKFLOW_MD.as_bytes()),
            "e8bb27959615852b1ffab6fc34e1756795dccb1220812922060c7c1583d8e9ce"
        );
        for tok in [
            "BUILD_HASH_MISMATCH",
            "cortex mcp-stdio",
            "--timeout",
            "CARGO_NET_OFFLINE=true",
            "mise/shims",
            "rustup component add rust-analyzer",
            "scip_sensitivity",
            "DOC-13",
        ] {
            assert!(
                SKILL_CORTEX_DIAGNOSTICS_MD.contains(tok),
                "SKILL_CORTEX_DIAGNOSTICS_MD missing token `{tok}`"
            );
        }
        for tok in ["scip_sensitivity", "local_only", "strictly_local", "180s"] {
            assert!(
                SKILL_CORTEX_WORKFLOW_MD.contains(tok),
                "SKILL_CORTEX_WORKFLOW_MD missing token `{tok}`"
            );
        }
    }

    #[test]
    fn historical_v312_templates_classify_as_safe_template_update() {
        let extra = BTreeMap::new();
        let records = historical_template_records();
        assert_eq!(HISTORICAL_V312_HASHES.len(), 9);

        for (rel, sha) in HISTORICAL_V312_HASHES {
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == *rel && r.version == "3.12.0" && r.sha256 == *sha),
                "historical_template_records missing v3.12.0 {rel} ({sha})"
            );
            let matched = match_historical_template(rel, sha, &extra)
                .unwrap_or_else(|| panic!("match_historical_template missed v3.12.0 {rel}"));
            assert_eq!(matched.0, "3.12.0");
        }

        // Updated ADR-0014/ADR-0016 templates must differ from verbatim v3.12.0 digests so `cortex upgrade`
        // classifies unmodified v3.12.0 workspaces as `100% SAFE_TEMPLATE_UPDATE`.
        let def = BootstrapOptions::default();
        let oss = BootstrapOptions { oss_contributor: true, ..BootstrapOptions::default() };
        let lean = BootstrapOptions { lean_profile: true, ..BootstrapOptions::default() };
        let agy_hooks_def = sha256_hex(&serialize_pretty_json(&antigravity_hooks_json_with_options(&def).unwrap()).unwrap());
        let agy_hooks_oss = sha256_hex(&serialize_pretty_json(&antigravity_hooks_json_with_options(&oss).unwrap()).unwrap());
        let agy_rules_soc = render_harness_rules_md(HarnessId::Antigravity, &def);
        let agy_rules_lean = render_harness_rules_md(HarnessId::Antigravity, &lean);
        assert!(agy_rules_soc.len() <= 2400, "Antigravity socratic rules exceeded 2400B: {}", agy_rules_soc.len());
        assert!(agy_rules_lean.len() <= 2400, "Antigravity lean rules exceeded 2400B: {}", agy_rules_lean.len());
        assert_ne!(agy_hooks_def, "e97aa3f8e8ab00d2309a6d50ebfce829b0564092b000f308c5a690940a16ece0");
        assert_ne!(agy_hooks_oss, "a9341beb7138210e261ea8eb1e3534b5005a0741aebb7fe77966265eb676c271");
        assert_ne!(sha256_hex(agy_rules_soc.as_bytes()), "a382deff1e48d223ba91765534fb5b29577ee30ac314808e96667f89714d6cec");
        assert_ne!(sha256_hex(agy_rules_lean.as_bytes()), "14db2f96df7b7942749b16b992b313484d6de6ee7a169d5043a15cbc65374923");
        assert_ne!(sha256_hex(opencode_plugin_ts(&def).unwrap().as_bytes()), "463b823cea1a7f66e7b83d09f4f84f0e8b4fea75d7468d5bda3f8793ab3e1891");
        assert_ne!(sha256_hex(opencode_plugin_ts(&oss).unwrap().as_bytes()), "9283f86c4d7bfbd3d598d276cd01f5a65e37f337338628b6332667a29370ef6c");
        assert_ne!(sha256_hex(pi_extension_ts(&def).unwrap().as_bytes()), "7644cbd8eb2617933d74609e5111777f04f935cd62edb5fa14f693b15eb6887e");
        assert_ne!(sha256_hex(pi_extension_ts(&oss).unwrap().as_bytes()), "320e549232e2f8f88e689fd62278abc1edc6706389d337e39431b2fa460b856c");
    }

    #[test]
    fn historical_v314_templates_register_expected_records_and_cover_all_profiles() {
        let records = historical_template_records();
        assert_eq!(HISTORICAL_V314_HASHES.len(), 52);

        for (rel, sha) in HISTORICAL_V314_HASHES {
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == *rel && r.version == "3.14.0" && r.sha256 == *sha),
                "historical_template_records missing v3.14.0 {rel} ({sha})"
            );
            let matched_ver = assert_newest_historical_match(rel, sha, "3.14.0");
            if *rel == ".agents/plugins/cortex-os/plugin.json"
                || *rel == ".gemini/extensions/cortex-os/gemini-extension.json"
            {
                assert_eq!(matched_ver, "3.14.0");
            }
        }

        if env!("CARGO_PKG_VERSION") == "3.14.0" {
            let mut full_manifest = ManagedLockManifest::new("3.14.0");
            for rel in [
                "profiles/.srt-settings.json",
                ".container-use/environment.json",
                "scripts/cortex-scip-linux-sandbox.sh",
                "profiles/scip-macos-seatbelt.sb",
                "AGENTS.md",
                ".agents/plugins/cortex-os/plugin.json",
                ".claude/settings.json",
                ".cursor/hooks.json",
                ".cursor/rules/cortex-adr.mdc",
                ".opencode/plugins/cortex-os.ts",
                ".pi/mcp.json",
                ".gemini/settings.json",
                ".gemini/extensions/cortex-os/gemini-extension.json",
                ".git/hooks/pre-commit",
                ".git/hooks/pre-push",
                ".github/workflows/cortex-ci.yml",
            ] {
                full_manifest.entries.insert(
                    rel.to_string(),
                    crate::upgrade::manifest::ManagedEntry {
                        managed_version: "3.14.0".to_string(),
                        template_hash: "0".repeat(64),
                        mode: ManagedMode::FullTemplate,
                        customization: None,
                    },
                );
            }
            let tmp_ws = std::env::temp_dir().join("cx-v314-hist-verify");
            let _ = fs::create_dir_all(&tmp_ws);
            for lean in [false, true] {
                for oss in [false, true] {
                    let opts = BootstrapOptions {
                        lean_profile: lean,
                        oss_contributor: oss,
                        ..BootstrapOptions::default()
                    };
                    let cat = build_workspace_template_catalog(&tmp_ws, Some(&full_manifest), &opts);
                    for (rel, tpl) in cat {
                        if tpl.mode != ManagedMode::FullTemplate {
                            continue;
                        }
                        assert!(
                            HISTORICAL_V314_HASHES
                                .iter()
                                .any(|(p, h)| *p == rel && *h == tpl.template_hash),
                            "HISTORICAL_V314_HASHES missing v3.14.0 (lean={lean}, oss={oss}) {rel} => {}",
                            tpl.template_hash
                        );
                    }
                }
            }
            let _ = fs::remove_dir_all(&tmp_ws);
        }
    }

    #[test]
    fn historical_v3141_templates_register_expected_records_and_cover_all_profiles() {
        let records = historical_template_records();
        assert_eq!(HISTORICAL_V3141_HASHES.len(), 52);

        for (rel, sha) in HISTORICAL_V3141_HASHES {
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == *rel && r.version == "3.14.1" && r.sha256 == *sha),
                "historical_template_records missing v3.14.1 {rel} ({sha})"
            );
            let matched_ver = assert_newest_historical_match(rel, sha, "3.14.1");
            if *rel == ".agents/plugins/cortex-os/plugin.json"
                || *rel == ".gemini/extensions/cortex-os/gemini-extension.json"
            {
                assert_eq!(matched_ver, "3.14.1");
            }
        }

        // Exact version-stamped v3.14.1 manifests must be archived and resolve uniquely to 3.14.1.
        assert_eq!(
            assert_newest_historical_match(
                ".agents/plugins/cortex-os/plugin.json",
                "baed7c008c72d3c665dacd8d38d1c5dd1684740ed4bc7c3fdc4acf2c227bc34a",
                "3.14.1",
            ),
            "3.14.1"
        );
        assert_eq!(
            assert_newest_historical_match(
                ".gemini/extensions/cortex-os/gemini-extension.json",
                "8e385ec8fc09f1339886ed5eb0e3530747b06441fa137e84d6ce30a3feae578b",
                "3.14.1",
            ),
            "3.14.1"
        );

        // Current OpenCode v2 plugin templates (post-v3.14.1 commit 9523961) must differ from
        // archived v3.14.1 v1 digests so unmodified v3.14.1 workspaces classify as SAFE_TEMPLATE_UPDATE.
        let def = BootstrapOptions::default();
        let oss = BootstrapOptions {
            oss_contributor: true,
            ..BootstrapOptions::default()
        };
        assert_ne!(
            sha256_hex(opencode_plugin_ts(&def).unwrap().as_bytes()),
            "4d76a49d8657e2323585e14e23c7d367225db3981bd685499302dd73a57db64e"
        );
        assert_ne!(
            sha256_hex(opencode_plugin_ts(&oss).unwrap().as_bytes()),
            "d18a74f9cb10af8d055a1ec2ec26e37239a0eac05edb302111180140c725dfd5"
        );

        if env!("CARGO_PKG_VERSION") == "3.14.1" {
            let mut full_manifest = ManagedLockManifest::new("3.14.1");
            for rel in [
                "profiles/.srt-settings.json",
                ".container-use/environment.json",
                "scripts/cortex-scip-linux-sandbox.sh",
                "profiles/scip-macos-seatbelt.sb",
                "AGENTS.md",
                ".agents/plugins/cortex-os/plugin.json",
                ".claude/settings.json",
                ".cursor/hooks.json",
                ".cursor/rules/cortex-adr.mdc",
                ".opencode/plugins/cortex-os.ts",
                ".pi/mcp.json",
                ".gemini/settings.json",
                ".gemini/extensions/cortex-os/gemini-extension.json",
                ".git/hooks/pre-commit",
                ".git/hooks/pre-push",
                ".github/workflows/cortex-ci.yml",
            ] {
                full_manifest.entries.insert(
                    rel.to_string(),
                    crate::upgrade::manifest::ManagedEntry {
                        managed_version: "3.14.1".to_string(),
                        template_hash: "0".repeat(64),
                        mode: ManagedMode::FullTemplate,
                        customization: None,
                    },
                );
            }
            let tmp_ws = std::env::temp_dir().join("cx-v3141-hist-verify");
            let _ = fs::create_dir_all(&tmp_ws);
            for lean in [false, true] {
                for oss_flag in [false, true] {
                    let opts = BootstrapOptions {
                        lean_profile: lean,
                        oss_contributor: oss_flag,
                        ..BootstrapOptions::default()
                    };
                    let cat = build_workspace_template_catalog(&tmp_ws, Some(&full_manifest), &opts);
                    for (rel, tpl) in cat {
                        if tpl.mode != ManagedMode::FullTemplate {
                            continue;
                        }
                        assert!(
                            HISTORICAL_V3141_HASHES
                                .iter()
                                .any(|(p, h)| *p == rel && *h == tpl.template_hash),
                            "HISTORICAL_V3141_HASHES missing v3.14.1 (lean={lean}, oss={oss_flag}) {rel} => {}",
                            tpl.template_hash
                        );
                    }
                }
            }
            let _ = fs::remove_dir_all(&tmp_ws);
        }
    }

    #[test]
    fn historical_v3150_templates_register_expected_records_and_match() {
        use crate::harnesses::skills_templates::SKILL_CORTEX_WORKFLOW_MD;

        let records = historical_template_records();
        assert_eq!(HISTORICAL_V3150_HASHES.len(), 52);

        for (rel, sha) in HISTORICAL_V3150_HASHES {
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == *rel && r.version == "3.15.0" && r.sha256 == *sha),
                "historical_template_records missing v3.15.0 {rel} ({sha})"
            );
            let matched_ver = assert_newest_historical_match(rel, sha, "3.15.0");
            if *rel == ".agents/plugins/cortex-os/plugin.json"
                || *rel == ".gemini/extensions/cortex-os/gemini-extension.json"
            {
                assert_eq!(matched_ver, "3.15.0");
            }
        }

        // Templates intentionally evolved after archiving v3.15.0 must differ from archived v3.15.0
        // digests so unmodified v3.15.0 workspaces classify cleanly as SAFE_TEMPLATE_UPDATE.
        assert_ne!(
            sha256_hex(PRE_PUSH_SCRIPT.as_bytes()),
            "15de0f0e04c65b4ad93b2f6b582837aa5d59ad641a1f65d67fcac992599052c5"
        );
        assert_ne!(
            sha256_hex(SKILL_CORTEX_WORKFLOW_MD.as_bytes()),
            "ba1dc78045185c1d087f826b912589004f6cf7b4e1f1995c0185ad14ac614dcb"
        );
        assert_ne!(
            sha256_hex(SKILL_CORTEX_ADR_MD.as_bytes()),
            "775112bdf428b0fdec60671bc96afecc730215e59286408baa0e5941cc630527"
        );
        assert_ne!(
            sha256_hex(SKILL_CORTEX_DIAGNOSTICS_MD.as_bytes()),
            "43c7caae2f14477e2bc6205a5a0dbf4044b3253d8e67eeed6e753c4393ef6f68"
        );
        for lean in [false, true] {
            let opts = BootstrapOptions {
                lean_profile: lean,
                ..BootstrapOptions::default()
            };
            for (rel, rendered) in [
                ("AGENTS.md", render_root_agents_md(&opts)),
                (
                    ".agents/plugins/cortex-os/rules/AGENTS.md",
                    render_harness_rules_md(HarnessId::Antigravity, &opts),
                ),
                (
                    ".claude/CLAUDE.md",
                    render_harness_rules_md(HarnessId::Claude, &opts),
                ),
                (
                    ".cursor/rules/cortex-os.mdc",
                    render_harness_rules_md(HarnessId::Cursor, &opts),
                ),
                (
                    ".gemini/GEMINI.md",
                    render_harness_rules_md(HarnessId::GeminiLegacy, &opts),
                ),
            ] {
                let current_sha = sha256_hex(rendered.as_bytes());
                assert!(
                    !HISTORICAL_V3150_HASHES
                        .iter()
                        .any(|(p, h)| *p == rel && *h == current_sha),
                    "updated {rel} (lean={lean}) unexpectedly still matches archived v3.15.0 hash"
                );
            }
        }
    }

    /// Compute all canonical `(path, sha256, optional_profile)` rows for `env!("CARGO_PKG_VERSION")`
    /// across all 4 `(lean_profile, oss_contributor)` combinations plus managed Git hooks.
    fn collect_current_version_template_rows() -> Vec<(String, String, Option<&'static str>)> {
        let ver = env!("CARGO_PKG_VERSION");
        let mut full_manifest = ManagedLockManifest::new(ver);
        for rel in [
            "profiles/.srt-settings.json",
            ".container-use/environment.json",
            "scripts/cortex-scip-linux-sandbox.sh",
            "profiles/scip-macos-seatbelt.sb",
            "AGENTS.md",
            ".agents/plugins/cortex-os/plugin.json",
            ".claude/settings.json",
            ".cursor/hooks.json",
            ".cursor/rules/cortex-adr.mdc",
            ".opencode/plugins/cortex-os.ts",
            ".pi/mcp.json",
            ".gemini/settings.json",
            ".gemini/extensions/cortex-os/gemini-extension.json",
            ".github/workflows/cortex-ci.yml",
        ] {
            full_manifest.entries.insert(
                rel.to_string(),
                crate::upgrade::manifest::ManagedEntry {
                    managed_version: ver.to_string(),
                    template_hash: "0".repeat(64),
                    mode: ManagedMode::FullTemplate,
                    customization: None,
                },
            );
        }
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let tmp_ws = std::env::temp_dir().join(format!("cx-tpl-archive-{}", &nonce[..12]));
        fs::create_dir_all(tmp_ws.join(".git/hooks")).expect("create .git/hooks");
        fs::write(tmp_ws.join(".git/hooks/pre-commit"), PRE_COMMIT_SCRIPT)
            .expect("write pre-commit");
        fs::write(tmp_ws.join(".git/hooks/pre-push"), PRE_PUSH_SCRIPT).expect("write pre-push");

        let mut by_path: BTreeMap<String, [Option<String>; 4]> = BTreeMap::new();
        for (idx, (lean, oss)) in [
            (false, false),
            (false, true),
            (true, false),
            (true, true),
        ]
        .into_iter()
        .enumerate()
        {
            let opts = BootstrapOptions {
                lean_profile: lean,
                oss_contributor: oss,
                ..BootstrapOptions::default()
            };
            let cat = build_workspace_template_catalog(&tmp_ws, Some(&full_manifest), &opts);
            for (rel, tpl) in cat {
                if tpl.mode != ManagedMode::FullTemplate {
                    continue;
                }
                by_path.entry(rel).or_default()[idx] = Some(tpl.template_hash);
            }
        }
        let _ = fs::remove_dir_all(&tmp_ws);

        let mut rows: Vec<(String, String, Option<&'static str>)> = Vec::new();
        for (rel, slots) in by_path {
            let h_ff = slots[0].clone().expect("missing (lean=false, oss=false)");
            let h_ft = slots[1].clone().expect("missing (lean=false, oss=true)");
            let h_tf = slots[2].clone().expect("missing (lean=true, oss=false)");
            let h_tt = slots[3].clone().expect("missing (lean=true, oss=true)");
            if h_ff == h_ft && h_ff == h_tf && h_ff == h_tt {
                rows.push((rel, h_ff, None));
            } else if h_ff == h_ft && h_tf == h_tt && h_ff != h_tf {
                rows.push((rel.clone(), h_ff, Some("socratic")));
                rows.push((rel, h_tf, Some("lean")));
            } else if h_ff == h_tf && h_ft == h_tt && h_ff != h_ft {
                rows.push((rel.clone(), h_ff, Some("default")));
                rows.push((rel, h_ft, Some("oss")));
            } else {
                let mut seen: BTreeMap<String, &'static str> = BTreeMap::new();
                for (h, tag) in [
                    (h_ff, "socratic+default"),
                    (h_ft, "socratic+oss"),
                    (h_tf, "lean+default"),
                    (h_tt, "lean+oss"),
                ] {
                    seen.entry(h).or_insert(tag);
                }
                for (h, tag) in seen {
                    rows.push((rel.clone(), h, Some(tag)));
                }
            }
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        rows
    }

    #[test]
    fn historical_v3160_and_newer_versions_load_dynamically_without_rust_constants() {
        let v3160 = historical_hashes_for_version("3.16.0");
        assert_eq!(v3160.len(), 52);

        let records = historical_template_records();
        for &(rel, sha) in v3160 {
            assert!(
                records
                    .iter()
                    .any(|r| r.rel_path == rel && r.version == "3.16.0" && r.sha256 == sha),
                "historical_template_records missing v3.16.0 {rel} ({sha})"
            );
            let matched_ver = assert_newest_historical_match(rel, sha, "3.16.0");
            if rel == ".agents/plugins/cortex-os/plugin.json"
                || rel == ".gemini/extensions/cortex-os/gemini-extension.json"
            {
                assert_eq!(matched_ver, "3.16.0");
            }
        }

        // Exact version-stamped v3.16.0 manifests must resolve uniquely to 3.16.0.
        assert_eq!(
            assert_newest_historical_match(
                ".agents/plugins/cortex-os/plugin.json",
                "eb055ad4ef532bac02853e1f842c6b62792bba7063dac7ec3b04eda784ecbb54",
                "3.16.0",
            ),
            "3.16.0"
        );
        assert_eq!(
            assert_newest_historical_match(
                ".gemini/extensions/cortex-os/gemini-extension.json",
                "db85dd7fa3c59b7d8e5cfb48ea21500eb4d654cf401359905dcdbfc2a0ab7921",
                "3.16.0",
            ),
            "3.16.0"
        );

        // Smoke-check the automated archiver row collector produces deterministic valid rows.
        let current_rows = collect_current_version_template_rows();
        assert_eq!(current_rows.len(), 52);
        let tagged_count = current_rows.iter().filter(|(_, _, p)| p.is_some()).count();
        assert_eq!(tagged_count, 22, "expected 22 profile-tagged rows (5 rule + 6 hook/plugin pairs)");
    }

    #[test]
    #[ignore = "invoked by scripts/archive-template-hashes.py to archive canonical template SHA-256s"]
    fn emit_current_version_template_hashes_json() {
        let rows: Vec<serde_json::Value> = collect_current_version_template_rows()
            .into_iter()
            .map(|(path, sha256, profile)| match profile {
                Some(p) => json!({ "path": path, "sha256": sha256, "profile": p }),
                None => json!({ "path": path, "sha256": sha256 }),
            })
            .collect();
        let payload = json!({
            "version": env!("CARGO_PKG_VERSION"),
            "rows": rows,
        });
        println!("CORTEX_TEMPLATE_HASHES_JSON_BEGIN");
        println!("{}", serde_json::to_string(&payload).expect("serialize template hashes payload"));
        println!("CORTEX_TEMPLATE_HASHES_JSON_END");
    }
}
