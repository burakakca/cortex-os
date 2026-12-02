//! Thin backward-compatible `cortex bootstrap` facade delegating to [`crate::harnesses`] (`D12`, `D13`).

#![forbid(unsafe_code)]

use crate::cli::BootstrapTarget;
pub use crate::harnesses::antigravity::{
    antigravity_hooks_json, antigravity_hooks_json_with_options, antigravity_plugin_json,
    verify_antigravity_plugin_layout,
};
pub use crate::harnesses::claude::{
    claude_settings_json, claude_settings_json_with_options, verify_claude_code_layout,
};
pub use crate::harnesses::cursor::{
    cursor_hooks_json, cursor_hooks_json_with_options, verify_cursor_layout,
};
pub use crate::harnesses::gemini_legacy::{
    gemini_extension_hooks_json, gemini_extension_json, gemini_settings_json,
    gemini_settings_json_with_options, verify_gemini_cli_layout,
};
pub use crate::harnesses::opencode::{
    opencode_config_json, opencode_config_json_with_options, verify_opencode_layout,
};
pub use crate::harnesses::pi::{pi_mcp_json, pi_mcp_json_with_options, verify_pi_layout};
pub use crate::harnesses::skills_templates::{
    canonical_mcp_config_json, canonical_mcp_config_json_with_options, ANTIGRAVITY_AGENTS_MD,
    CLAUDE_RULES_MD, CURSOR_RULES_MDC, GEMINI_RULES_MD,
};
pub use crate::harnesses::{bootstrap_harnesses, BootstrapOptions, HarnessId};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct BootstrapReport {
    pub written_files: Vec<PathBuf>,
    pub target: BootstrapTarget,
}

/// Materialize native plugin / MCP / `SKILL.md` configurations inside `workspace_root` for `target`.
///
/// Per `D12`, `D13`, and `M15`:
/// - `BootstrapTarget::All` materializes the 5 active first-class modern harnesses
///   (`{Antigravity, Claude, Cursor, OpenCode, Pi}`) plus universal root `AGENTS.md`, while excluding
///   `GeminiLegacy` (`BootstrapTarget::Gemini` remains available for isolated legacy/Vertex setups).
/// - Single-target `OpenCode` and `Pi` also materialize universal root `AGENTS.md` because those
///   harnesses load workspace governance rules from root `AGENTS.md`; `Antigravity`, `Claude`,
///   `Cursor`, and `GeminiLegacy` materialize their harness-native rule files.
pub fn generate_bootstrap_packages(
    workspace_root: &Path,
    target: BootstrapTarget,
) -> io::Result<BootstrapReport> {
    generate_bootstrap_packages_with_options(workspace_root, target, &BootstrapOptions::default())
}

pub fn generate_bootstrap_packages_with_options(
    workspace_root: &Path,
    target: BootstrapTarget,
    opts: &BootstrapOptions,
) -> io::Result<BootstrapReport> {
    generate_bootstrap_packages_with_options_and_cortex_home(workspace_root, target, opts, None)
}

/// Materialize native harness packages, persist `bootstrap_profile` in `.cortex/managed.lock.json`,
/// and (when `cortex_home` is provided) persist workstation-scoped `pin_bin` out-of-tree in
/// `local_prefs.json` plus cache canonical bases in `$CORTEX_HOME/upgrades/<ws_stem>/bases/`
/// (`ADR-0018` §1, §2, §4).
pub fn generate_bootstrap_packages_with_options_and_cortex_home(
    workspace_root: &Path,
    target: BootstrapTarget,
    opts: &BootstrapOptions,
    cortex_home: Option<&Path>,
) -> io::Result<BootstrapReport> {
    // Fail closed BEFORE writing any templates if `.cortex/managed.lock.json` is tampered or
    // targets a newer Cortex version than the running binary (`ADR-0018` §1).
    crate::upgrade::manifest::ensure_manifest_allows_write_for_current_cli(workspace_root)?;
    let _ = opts.resolve_cortex_bin_string_for_workspace(Some(workspace_root))?;
    let (harnesses, write_root_agents): (Vec<HarnessId>, bool) = match target {
        BootstrapTarget::Antigravity => (vec![HarnessId::Antigravity], false),
        BootstrapTarget::Gemini | BootstrapTarget::GeminiLegacy => {
            (vec![HarnessId::GeminiLegacy], false)
        }
        BootstrapTarget::Claude => (vec![HarnessId::Claude], false),
        BootstrapTarget::Cursor => (vec![HarnessId::Cursor], false),
        BootstrapTarget::OpenCode => (vec![HarnessId::OpenCode], true),
        BootstrapTarget::Pi => (vec![HarnessId::Pi], true),
        BootstrapTarget::All => (HarnessId::all_modern().to_vec(), true),
    };
    let written_files = bootstrap_harnesses(workspace_root, &harnesses, write_root_agents, opts)?;
    let profile_record = crate::upgrade::manifest::BootstrapProfileRecord {
        lean_profile: opts.lean_profile,
        oss_contributor: opts.oss_contributor,
    };
    crate::upgrade::manifest::record_generated_managed_files_with_profile_nofollow(
        workspace_root,
        &written_files,
        Some(profile_record),
    )?;
    if let Some(ch) = cortex_home {
        if let Some(ref pin_bin) = opts.pin_bin {
            crate::upgrade::local_prefs::write_local_prefs_nofollow(
                workspace_root,
                ch,
                Some(pin_bin.as_path()),
            )
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
        }
        for path in &written_files {
            if let Ok(bytes) = crate::upgrade::read_regular_bytes_nofollow(path, 8 * 1024 * 1024) {
                let _ = crate::upgrade::base_cache::store_canonical_base_nofollow(
                    ch,
                    workspace_root,
                    &bytes,
                );
            }
        }
    }
    Ok(BootstrapReport {
        written_files,
        target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn bootstrap_antigravity_and_all_modern_targets_pass_doc08_and_exclude_gemini_legacy() {
        let tmp = std::env::temp_dir().join(format!("cx-boot-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir tmp");

        let report =
            generate_bootstrap_packages(&tmp, BootstrapTarget::Antigravity).expect("bootstrap agy");
        // 4 core plugin files (`plugin.json`, `mcp_config.json`, `hooks.json`, `rules/AGENTS.md`) + 3 `SKILL.md` files = 7
        assert_eq!(report.written_files.len(), 7);
        assert!(verify_antigravity_plugin_layout(&tmp).expect("DOC-08 must pass"));

        // Inject forbidden `hooks/hooks.json` and confirm DOC-08 rejects it.
        let bad_dir = tmp.join(".agents/plugins/cortex-os/hooks");
        fs::create_dir_all(&bad_dir).expect("mkdir bad hooks");
        fs::write(bad_dir.join("hooks.json"), "{}").expect("write nested hooks.json");
        let err = verify_antigravity_plugin_layout(&tmp).expect_err("must reject nested hooks");
        assert!(err.contains("hooks/hooks.json"));
        let _ = fs::remove_dir_all(&bad_dir);

        // `BootstrapTarget::All` materializes `{Antigravity, Claude, Cursor, OpenCode, Pi}` + root `AGENTS.md`.
        let all_ws = tmp.join("all-ws");
        fs::create_dir_all(&all_ws).unwrap();
        let all_rep = generate_bootstrap_packages(&all_ws, BootstrapTarget::All).expect("all");
        assert!(all_rep.written_files.len() >= 20);
        assert!(all_ws.join("AGENTS.md").is_file());
        assert!(all_ws.join("opencode.json").is_file());
        assert!(all_ws.join(".pi/mcp.json").is_file());
        assert!(all_ws.join(".cursor/skills/cortex-workflow/SKILL.md").is_file());
        assert!(all_ws.join(".cursor/skills/cortex-adr-and-decisions/SKILL.md").is_file());
        assert!(all_ws.join(".cursor/skills/cortex-diagnostics/SKILL.md").is_file());
        assert!(!all_ws.join(".gemini").exists());

        // Single-target OpenCode and Pi materialize universal root `AGENTS.md` + 3 skills (`M15`).
        let oc_ws = tmp.join("oc-ws");
        fs::create_dir_all(&oc_ws).unwrap();
        generate_bootstrap_packages(&oc_ws, BootstrapTarget::OpenCode).expect("bootstrap opencode");
        assert!(oc_ws.join("AGENTS.md").is_file());
        assert!(oc_ws.join(".opencode/skills/cortex-workflow/SKILL.md").is_file());

        let cur_ws = tmp.join("cur-ws");
        fs::create_dir_all(&cur_ws).unwrap();
        generate_bootstrap_packages(&cur_ws, BootstrapTarget::Cursor).expect("bootstrap cursor");
        assert!(verify_cursor_layout(&cur_ws).expect("cursor DOC-08 must pass"));
        assert!(cur_ws.join(".cursor/skills/cortex-workflow/SKILL.md").is_file());
        let mut cur_fail = None;
        let cur_doc10 = crate::doctor::run_doc10_template_drift_check(&cur_ws, None, &mut cur_fail);
        assert!(cur_fail.is_none(), "unexpected cursor DOC-10 failure: {cur_fail:?}");
        assert_eq!(cur_doc10.check.status, "ok", "cursor DOC-10: {}", cur_doc10.check.detail);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn m8_bootstrap_writes_managed_lock_manifest_and_passes_doc10() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let tmp = std::env::temp_dir().join(format!("cx-m8-boot-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir tmp");

        // 1. Bootstrap Antigravity -> `.cortex/managed.lock.json` is written immediately & passes DOC-10.
        let rep_agy =
            generate_bootstrap_packages(&tmp, BootstrapTarget::Antigravity).expect("bootstrap agy");
        assert_eq!(rep_agy.written_files.len(), 7);
        let manifest = crate::upgrade::manifest::load_manifest_nofollow(&tmp)
            .expect("load manifest")
            .expect("managed.lock.json written by bootstrap");
        assert_eq!(manifest.cortex_version, crate::CORTEX_CLI_VERSION);
        assert_eq!(manifest.entries.len(), 7);
        assert!(manifest.entries.contains_key(".agents/plugins/cortex-os/hooks.json"));

        let mut fail = None;
        let doc10 = crate::doctor::run_doc10_template_drift_check(&tmp, None, &mut fail);
        assert!(fail.is_none(), "unexpected DOC-10 failure: {fail:?}");
        assert_eq!(doc10.check.status, "ok", "DOC-10 detail: {}", doc10.check.detail);
        assert!(doc10.check.detail.contains("drift=0"));

        // 2. Subsequent bootstrap for Claude merges cleanly without dropping Antigravity entries.
        let _ = generate_bootstrap_packages(&tmp, BootstrapTarget::Claude).expect("bootstrap claude");
        let merged = crate::upgrade::manifest::load_manifest_nofollow(&tmp)
            .expect("load merged")
            .expect("manifest present");
        assert!(merged.entries.contains_key(".agents/plugins/cortex-os/hooks.json"));
        assert!(merged.entries.contains_key(".claude/settings.json"));
        let mut fail2 = None;
        let doc10_merged = crate::doctor::run_doc10_template_drift_check(&tmp, None, &mut fail2);
        assert!(fail2.is_none());
        assert_eq!(
            doc10_merged.check.status, "ok",
            "DOC-10 detail: {}",
            doc10_merged.check.detail
        );

        // 3. Tampered `.cortex/managed.lock.json` fails closed with PermissionDenied.
        fs::write(tmp.join(crate::upgrade::manifest::MANIFEST_REL_PATH), "{broken").unwrap();
        let err = generate_bootstrap_packages(&tmp, BootstrapTarget::Cursor)
            .expect_err("tampered manifest must fail closed");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&tmp);
    }
}
