//! Unified 5-Harness (`Antigravity`, `Claude`, `Cursor`, `OpenCode`, `Pi`) + `GeminiLegacy`
//! adapter registry, `BootstrapOptions`, and shared governance architecture (`D12`, `D13`).

#![forbid(unsafe_code)]

pub mod agy_transcript;
pub mod antigravity;
pub mod claude;
pub mod cursor;
pub mod cursor_read_stream;
pub mod gemini_legacy;
pub mod git_hooks;
pub mod guard_core;
pub(crate) mod guard_core_denials;
pub(crate) mod guard_core_tools;
pub(crate) mod guard_delegation;
pub(crate) mod guard_phase2;
pub(crate) mod guard_policy;
pub(crate) mod guard_search_sweep;
pub(crate) mod harness_runtime_paths;
pub mod io_safe;
pub mod opencode;
pub mod patch_shell_scan;
pub mod path_namei;
pub(crate) mod path_policy;
pub(crate) mod path_policy_skills;
pub mod pi;
pub mod skills_templates;
pub mod stateless_fallback;
pub mod stop_gate;
pub(crate) mod stop_gate_diag;
pub(crate) mod stop_index;
pub(crate) mod stop_policy;
pub(crate) mod transcript_parsers;
pub mod transcript_sync;

#[cfg(test)]
mod tests;

use crate::harnesses::antigravity::AntigravityAdapter;
use crate::harnesses::claude::ClaudeAdapter;
use crate::harnesses::cursor::CursorAdapter;
use crate::harnesses::gemini_legacy::GeminiLegacyAdapter;
use crate::harnesses::io_safe::{
    ensure_real_dir, verify_cortex_bin_spec_for_workspace, write_regular_nofollow,
};
use crate::harnesses::opencode::OpenCodeAdapter;
use crate::harnesses::pi::PiAdapter;
use crate::harnesses::skills_templates::render_root_agents_md;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};

/// Supported AI coding agent harness identifiers (`D12`, `D13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HarnessId {
    /// Google Antigravity (`agy` CLI · Antigravity IDE · Antigravity 2.0 — powered by Gemini models).
    Antigravity,
    /// Anthropic Claude Code (`claude`).
    Claude,
    /// Cursor IDE & Agent (`cursor`).
    Cursor,
    /// OpenCode (`opencode` / `opencode run`).
    OpenCode,
    /// Pi Coding Agent (`pi` / `pi -p`).
    Pi,
    /// Legacy Enterprise/Vertex Gemini CLI (`gemini-legacy`, retired for consumers June 18, 2026).
    GeminiLegacy,
}

impl HarnessId {
    /// The 5 active first-class modern harnesses materialized by `BootstrapTarget::All` (`D12`, `D13`).
    pub const fn all_modern() -> &'static [Self] {
        &[
            Self::Antigravity,
            Self::Claude,
            Self::Cursor,
            Self::OpenCode,
            Self::Pi,
        ]
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Claude => "claude",
            Self::Cursor => "cursor",
            Self::OpenCode => "opencode",
            Self::Pi => "pi",
            Self::GeminiLegacy => "gemini-legacy",
        }
    }
}

/// Options controlling `cortex bootstrap` binary pinning, OSS contributor mode, and rule profile.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BootstrapOptions {
    /// When `Some`, pins absolute `/.../cortex` binary path in generated MCP and hook configs (`GAP-01`).
    pub pin_bin: Option<PathBuf>,
    /// When `true`, wraps shell hook commands in a POSIX `command -v cortex` advisory fallback (`D10`).
    pub oss_contributor: bool,
    /// When `true`, omits proactive `cortex_socratic_explain` triggers (`--profile lean`; default `false` = ON per `D4`).
    pub lean_profile: bool,
    /// When `true`, installs managed `.git/hooks/pre-commit` and `pre-push` governance bridges (`GAP-05`).
    pub install_git_hooks: bool,
    /// When `true` alongside `install_git_hooks`, overwrites pre-existing non-CORTEX `.git/hooks/*`.
    pub force_git_hooks: bool,
    /// When `true`, overwrites reconciled Category B/C customized managed files instead of preserving them.
    pub force: bool,
}

impl BootstrapOptions {
    /// Resolve `"cortex"` or validate `pin_bin` (`O_NOFOLLOW`, full non-symlink chain,
    /// executable non-world-writable regular `/.../cortex`, non-workspace containment when
    /// `workspace_root` is provided, zero shell/glob/control/bidi chars; `ADR-0018` §2).
    pub fn resolve_cortex_bin_string_for_workspace(
        &self,
        workspace_root: Option<&Path>,
    ) -> io::Result<String> {
        let Some(ref p) = self.pin_bin else {
            return Ok("cortex".to_string());
        };
        let s = p.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "POLICY_TAMPER_DETECTED: --pin-bin path must be valid UTF-8",
            )
        })?;
        verify_cortex_bin_spec_for_workspace(s, workspace_root).map_err(|msg| {
            let kind = if msg.contains("POLICY_TAMPER_DETECTED") {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::InvalidInput
            };
            io::Error::new(kind, msg)
        })?;
        Ok(s.to_string())
    }

    /// Resolve `"cortex"` or validate `pin_bin` (`O_NOFOLLOW`, executable regular `/.../cortex` without shell metacharacters).
    pub fn resolve_cortex_bin_string(&self) -> io::Result<String> {
        self.resolve_cortex_bin_string_for_workspace(None)
    }

    /// Build a hook command string (`"<bin> <subargs>"` in strict mode, or POSIX `sh -c` wrapper in `--oss-contributor` mode).
    pub fn format_hook_command(
        &self,
        subargs: &str,
        advisory_fallback_json: &str,
    ) -> io::Result<String> {
        let bin = self.resolve_cortex_bin_string()?;
        if !self.oss_contributor {
            return Ok(format!("{bin} {subargs}"));
        }
        let escaped_json = advisory_fallback_json.replace('\'', "'\\''");
        Ok(format!(
            "sh -c 'if command -v {bin} >/dev/null 2>&1; then exec {bin} {subargs}; fi; printf \"%s\\n\" '\\''{escaped_json}'\\'''"
        ))
    }
}

/// Write a canonical managed file via `O_NOFOLLOW`, unless `rel_path` is in the verified
/// Category B/C `preserve` set (in which case disk is left untouched with zero overwrite window).
pub(crate) fn write_managed_file_or_preserve(
    workspace_root: &Path,
    rel_path: &str,
    content: &[u8],
    preserve: &HashSet<String>,
    written: &mut Vec<PathBuf>,
) -> io::Result<()> {
    if preserve.contains(rel_path) {
        return Ok(());
    }
    let full = workspace_root.join(rel_path);
    write_regular_nofollow(&full, content)?;
    written.push(full);
    Ok(())
}

/// Trait implemented by every CORTEX-OS agent harness integration (`D13`).
pub trait HarnessAdapter {
    fn id(&self) -> HarnessId;
    fn bootstrap(
        &self,
        workspace_root: &Path,
        opts: &BootstrapOptions,
    ) -> io::Result<Vec<PathBuf>> {
        self.bootstrap_with_preserved(workspace_root, opts, &HashSet::new())
    }
    fn bootstrap_with_preserved(
        &self,
        workspace_root: &Path,
        opts: &BootstrapOptions,
        preserve: &HashSet<String>,
    ) -> io::Result<Vec<PathBuf>>;
    fn verify_layout(&self, workspace_root: &Path) -> Result<bool, String>;
    fn run_self_test(&self) -> Result<(), String>;
}

/// Instantiate the [`HarnessAdapter`] for `id`.
pub fn adapter_for_harness(id: HarnessId) -> Box<dyn HarnessAdapter> {
    match id {
        HarnessId::Antigravity => Box::new(AntigravityAdapter),
        HarnessId::Claude => Box::new(ClaudeAdapter),
        HarnessId::Cursor => Box::new(CursorAdapter),
        HarnessId::OpenCode => Box::new(OpenCodeAdapter),
        HarnessId::Pi => Box::new(PiAdapter),
        HarnessId::GeminiLegacy => Box::new(GeminiLegacyAdapter),
    }
}

/// Materialize requested harness layouts and optional universal root `AGENTS.md` via `O_NOFOLLOW`,
/// skipping any verified Category B/C customized files in `preserve`.
pub fn bootstrap_harnesses_with_preserved(
    workspace_root: &Path,
    harnesses: &[HarnessId],
    write_root_agents_md: bool,
    opts: &BootstrapOptions,
    preserve: &HashSet<String>,
) -> io::Result<Vec<PathBuf>> {
    ensure_real_dir(workspace_root)?;
    let _ = opts.resolve_cortex_bin_string_for_workspace(Some(workspace_root))?;
    let mut written = Vec::new();
    if write_root_agents_md {
        write_managed_file_or_preserve(
            workspace_root,
            "AGENTS.md",
            render_root_agents_md(opts).as_bytes(),
            preserve,
            &mut written,
        )?;
    }
    for &id in harnesses {
        let adapter = adapter_for_harness(id);
        written.extend(adapter.bootstrap_with_preserved(workspace_root, opts, preserve)?);
    }
    if opts.install_git_hooks {
        written.extend(git_hooks::install_managed_git_hooks(
            workspace_root,
            opts.force_git_hooks,
        )?);
    }
    Ok(written)
}

/// Materialize requested harness layouts and optional universal root `AGENTS.md` via `O_NOFOLLOW`.
/// When `!opts.force`, preserves reconciled Category B/C customized files tracked in `.cortex/managed.lock.json`.
pub fn bootstrap_harnesses(
    workspace_root: &Path,
    harnesses: &[HarnessId],
    write_root_agents_md: bool,
    opts: &BootstrapOptions,
) -> io::Result<Vec<PathBuf>> {
    let preserve = if opts.force {
        HashSet::new()
    } else {
        crate::upgrade::manifest::collect_verified_customized_paths_nofollow(workspace_root)?
    };
    bootstrap_harnesses_with_preserved(
        workspace_root,
        harnesses,
        write_root_agents_md,
        opts,
        &preserve,
    )
}
