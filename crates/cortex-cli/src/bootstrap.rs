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
    cursor_hooks_json, cursor_hooks_json_with_options, cursor_mcp_json,
    cursor_mcp_json_with_options, verify_cursor_layout,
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
    let preserved = if opts.force {
        std::collections::HashSet::new()
    } else {
        crate::upgrade::manifest::collect_verified_customized_paths_nofollow(workspace_root)?
    };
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
    let written_files = crate::harnesses::bootstrap_harnesses_with_preserved(
        workspace_root,
        &harnesses,
        write_root_agents,
        opts,
        &preserved,
    )?;
    let profile_record = crate::upgrade::manifest::BootstrapProfileRecord {
        lean_profile: opts.lean_profile,
        oss_contributor: opts.oss_contributor,
    };
    crate::upgrade::manifest::record_generated_managed_files_with_profile_preserving_nofollow(
        workspace_root,
        &written_files,
        Some(profile_record),
        &preserved,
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
            if let Ok(rel) = path.strip_prefix(workspace_root)
                && crate::upgrade::manifest::is_workstation_local_git_hook_path(
                    &rel.to_string_lossy(),
                )
            {
                continue;
            }
            if !path.starts_with(workspace_root) {
                continue;
            }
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

    #[test]
    fn df31428_rebootstrap_preserves_verified_cat_b_and_cat_c_customizations_until_force() {
        use crate::upgrade::base_cache::load_verified_base_nofollow;
        use crate::upgrade::manifest::{
            CustomizationRecord, load_manifest_nofollow, write_manifest_nofollow,
        };
        use cortex_core::sha256_hex;

        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-reboot-preserve-{}", &nonce[..12]));
        let ws = base.join("ws");
        let ch = base.join("cortex-home");
        fs::create_dir_all(&ws).expect("mkdir ws");
        fs::create_dir_all(&ch).expect("mkdir ch");

        // 1. Initial bootstrap for All (creates root AGENTS.md + .mcp.json + all 5 harnesses).
        generate_bootstrap_packages_with_options_and_cortex_home(
            &ws,
            BootstrapTarget::All,
            &BootstrapOptions::default(),
            Some(&ch),
        )
        .expect("initial bootstrap");

        // 2. Customize Category C `AGENTS.md` and Category B `.mcp.json` and record reconciled
        //    customizations in `.cortex/managed.lock.json`.
        let custom_agents = format!(
            "{}\n## Team Local Note\nPreserved across non-force re-bootstrap.\n",
            fs::read_to_string(ws.join("AGENTS.md")).expect("read AGENTS.md")
        );
        let custom_agents_hash = sha256_hex(custom_agents.as_bytes());
        fs::write(ws.join("AGENTS.md"), &custom_agents).expect("write custom AGENTS.md");

        let mut mcp_val: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(ws.join(".mcp.json")).expect("read .mcp.json"))
                .expect("parse .mcp.json");
        mcp_val["mcpServers"]["team-docs"] = serde_json::json!({
            "command": "npx",
            "args": ["-y", "@team/docs-mcp"]
        });
        let mut custom_mcp = serde_json::to_string_pretty(&mcp_val).expect("serialize .mcp.json");
        custom_mcp.push('\n');
        let custom_mcp_hash = sha256_hex(custom_mcp.as_bytes());
        fs::write(ws.join(".mcp.json"), &custom_mcp).expect("write custom .mcp.json");

        let mut manifest = load_manifest_nofollow(&ws).expect("load").expect("manifest");
        let orig_agents_tpl_hash = manifest.entries["AGENTS.md"].template_hash.clone();
        let orig_mcp_tpl_hash = manifest.entries[".mcp.json"].template_hash.clone();
        manifest.entries.get_mut("AGENTS.md").unwrap().customization = Some(CustomizationRecord {
            local_hash: custom_agents_hash.clone(),
            acknowledged_version: crate::CORTEX_CLI_VERSION.to_string(),
        });
        manifest.entries.get_mut(".mcp.json").unwrap().customization = Some(CustomizationRecord {
            local_hash: custom_mcp_hash.clone(),
            acknowledged_version: crate::CORTEX_CLI_VERSION.to_string(),
        });
        write_manifest_nofollow(&ws, &manifest).expect("write manifest with customizations");

        // 3. Re-bootstrap WITHOUT `--force`: customized files stay intact on disk, NOT in written_files,
        //    NOT cached in base_cache, and manifest keeps their `customization` + canonical `template_hash`.
        let rep_keep = generate_bootstrap_packages_with_options_and_cortex_home(
            &ws,
            BootstrapTarget::All,
            &BootstrapOptions::default(),
            Some(&ch),
        )
        .expect("re-bootstrap without force");
        assert!(
            !rep_keep.written_files.contains(&ws.join("AGENTS.md")),
            "preserved AGENTS.md must not be overwritten"
        );
        assert!(
            !rep_keep.written_files.contains(&ws.join(".mcp.json")),
            "preserved .mcp.json must not be overwritten"
        );
        assert_eq!(fs::read_to_string(ws.join("AGENTS.md")).unwrap(), custom_agents);
        assert_eq!(fs::read_to_string(ws.join(".mcp.json")).unwrap(), custom_mcp);
        assert!(
            load_verified_base_nofollow(&ch, &ws, &custom_agents_hash).expect("base cache lookup").is_none(),
            "customized AGENTS.md bytes must NEVER be cached in base_cache"
        );
        assert!(
            load_verified_base_nofollow(&ch, &ws, &custom_mcp_hash).expect("base cache lookup").is_none(),
            "customized .mcp.json bytes must NEVER be cached in base_cache"
        );
        let m_after_keep = load_manifest_nofollow(&ws).expect("load").expect("manifest");
        assert_eq!(m_after_keep.entries["AGENTS.md"].template_hash, orig_agents_tpl_hash);
        assert_eq!(
            m_after_keep.entries["AGENTS.md"].customization.as_ref().map(|c| c.local_hash.as_str()),
            Some(custom_agents_hash.as_str())
        );
        assert_eq!(m_after_keep.entries[".mcp.json"].template_hash, orig_mcp_tpl_hash);
        assert_eq!(
            m_after_keep.entries[".mcp.json"].customization.as_ref().map(|c| c.local_hash.as_str()),
            Some(custom_mcp_hash.as_str())
        );

        // 4. Symlink tamper on a customized path fails closed with PermissionDenied.
        let outside = base.join("outside.md");
        fs::write(&outside, "evil").unwrap();
        fs::remove_file(ws.join("AGENTS.md")).unwrap();
        std::os::unix::fs::symlink(&outside, ws.join("AGENTS.md")).unwrap();
        let sym_err = generate_bootstrap_packages_with_options_and_cortex_home(
            &ws,
            BootstrapTarget::All,
            &BootstrapOptions::default(),
            Some(&ch),
        )
        .expect_err("symlinked customized file must fail closed");
        assert_eq!(sym_err.kind(), io::ErrorKind::PermissionDenied);
        fs::remove_file(ws.join("AGENTS.md")).unwrap();

        // 5. Unreconciled hash mismatch on disk refreshes safely and clears stale customization.
        fs::write(ws.join("AGENTS.md"), "# diverged unacknowledged edit\n").unwrap();
        generate_bootstrap_packages_with_options_and_cortex_home(
            &ws,
            BootstrapTarget::All,
            &BootstrapOptions::default(),
            Some(&ch),
        )
        .expect("re-bootstrap refreshes diverged file safely");
        let m_after_mismatch = load_manifest_nofollow(&ws).expect("load").expect("manifest");
        assert!(
            m_after_mismatch.entries["AGENTS.md"].customization.is_none(),
            "diverged AGENTS.md should reset customization to None"
        );
        // Meanwhile intact customized `.mcp.json` is STILL preserved!
        assert_eq!(fs::read_to_string(ws.join(".mcp.json")).unwrap(), custom_mcp);
        assert!(m_after_mismatch.entries[".mcp.json"].customization.is_some());

        // 6. Re-bootstrap WITH `force: true` overwrites customized `.mcp.json` and resets customization.
        let rep_force = generate_bootstrap_packages_with_options_and_cortex_home(
            &ws,
            BootstrapTarget::Claude,
            &BootstrapOptions {
                force: true,
                ..BootstrapOptions::default()
            },
            Some(&ch),
        )
        .expect("forced re-bootstrap");
        assert!(rep_force.written_files.contains(&ws.join(".mcp.json")));
        assert_ne!(fs::read_to_string(ws.join(".mcp.json")).unwrap(), custom_mcp);
        let m_after_force = load_manifest_nofollow(&ws).expect("load").expect("manifest");
        assert!(m_after_force.entries[".mcp.json"].customization.is_none());

        let _ = fs::remove_dir_all(&base);
    }
}
