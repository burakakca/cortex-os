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
/// Per `D12` & `D13`, `BootstrapTarget::All` materializes the 5 active first-class modern harnesses
/// (`{Antigravity, Claude, Cursor, OpenCode, Pi}`) plus universal root `AGENTS.md`, while excluding
/// `GeminiLegacy` (`BootstrapTarget::Gemini` remains available for isolated legacy/Vertex setups).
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
    let (harnesses, write_root_agents): (Vec<HarnessId>, bool) = match target {
        BootstrapTarget::Antigravity => (vec![HarnessId::Antigravity], false),
        BootstrapTarget::Gemini | BootstrapTarget::GeminiLegacy => {
            (vec![HarnessId::GeminiLegacy], false)
        }
        BootstrapTarget::Claude => (vec![HarnessId::Claude], false),
        BootstrapTarget::Cursor => (vec![HarnessId::Cursor], false),
        BootstrapTarget::OpenCode => (vec![HarnessId::OpenCode], false),
        BootstrapTarget::Pi => (vec![HarnessId::Pi], false),
        BootstrapTarget::All => (HarnessId::all_modern().to_vec(), true),
    };
    let written_files = bootstrap_harnesses(workspace_root, &harnesses, write_root_agents, opts)?;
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
        assert!(!all_ws.join(".gemini").exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}
