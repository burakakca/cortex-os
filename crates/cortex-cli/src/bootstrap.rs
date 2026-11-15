//! `cortex bootstrap --target <antigravity|claude|cursor|all>` native plugin generator
//! and `DOC-08` Antigravity layout auditor (Mimari §5.1, §5.4 & DevOps §5.6, `AC-03.4`, `MP-V33-08`).

#![forbid(unsafe_code)]

use crate::cli::BootstrapTarget;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const ANTIGRAVITY_AGENTS_MD: &str = "\
# CORTEX-OS Workspace Governance Rules (Antigravity Native Plugin)

Follow these non-negotiable engineering safeguards across `agy` CLI, Antigravity IDE, and Antigravity 2.0 sessions in this workspace:

## Cognitive & Epistemic Gates
- **Irreversible Choices (`one_way_door`):** Before committing to an architectural or schema boundary change, invoke `cortex_steelman_challenge` via the `cortex-os` MCP server and address its blind-spot rubric explicitly.
- **Growth Domains (`active_growth`):** When operating in a flagged growth area, call `cortex_socratic_explain` to bridge existing `mastery` concepts before writing non-trivial code or generating boilerplate.
- **Persistent User Rules:** When the user states an explicit invariant or team axiom, stage it through `cortex_teach_rule` (`PROVISIONAL` pending local terminal `cortex approve` `PROMOTE_TEACH_RULE`). Never claim or write `epistemic_status: HUMAN_VERIFIED` directly from an agent turn.

## Tamper & Bypass Prohibitions (`EXIT 78` / `79` / `80`)
- **Protected Governance & Sandbox Paths:** Never create, modify, move, or delete `.cortex/rules/**`, `_cortex/decisions/**`, `_genesis/**`, `~/.gemini/**`, root or nested `.agents/**`, `.agent/**`, `_agents/**`, `_agent/**`, `.antigravity-plugin/**`, `.gemini-plugin/**`, `.claude-plugin/**`, `gemini-extension.json`, `**/gemini-extension.json`, `GEMINI.md`, `**/GEMINI.md`, `AGENTS.md`, `**/AGENTS.md`, `.claude/**`, `**/.claude/**`, `.cursor/**`, `**/.cursor/**`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `.container-use/**`, `.env`, `.env.*`, `**/.env`, or `**/.env.*`.
- **Zero Inline Suppression Bypass:** Never insert `// cortex-ignore` or `// ast-grep-ignore` suppression comments without explicit human approval (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL` / `HITL_BYPASS_REVIEW`).
";

#[derive(Debug, Clone)]
pub struct BootstrapReport {
    pub written_files: Vec<PathBuf>,
    pub target: BootstrapTarget,
}

pub fn antigravity_plugin_json() -> Value {
    json!({
        "name": "cortex-os",
        "author": {
            "name": "Matrix Engineering Team"
        },
        "repository": "https://github.com/cortex-os/cortex-os"
    })
}

pub fn canonical_mcp_config_json() -> Value {
    json!({
        "mcpServers": {
            "cortex-os": {
                "command": "cortex",
                "args": ["mcp-stdio"],
                "env": {
                    "CORTEX_EGRESS_MODE": "cloud_llm"
                }
            }
        }
    })
}

pub fn antigravity_hooks_json() -> Value {
    json!({
        "cortex-os-governance": {
            "PreInvocation": [
                {
                    "type": "command",
                    "command": "cortex hook-agy pre-invocation",
                    "timeout": 5
                }
            ],
            "PreToolUse": [
                {
                    "matcher": "run_command|edit_file|write_file",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "cortex hook-agy pre-tool-use",
                            "timeout": 5
                        }
                    ]
                }
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": "cortex hook-agy stop",
                    "timeout": 20
                }
            ]
        }
    })
}

fn ensure_real_dir(dir: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink or non-directory path: {}", dir.display()),
            ));
        }
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            ensure_real_dir(parent)?;
        } else if let Ok(pmeta) = fs::symlink_metadata(parent) {
            if pmeta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlink parent directory: {}", parent.display()),
                ));
            }
        }
    }
    fs::DirBuilder::new().mode(0o755).create(dir)
}

fn write_regular_nofollow(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        ensure_real_dir(parent)?;
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing to write non-regular file: {}", path.display()),
            ));
        }
    }
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(path)?;
    f.write_all(content)?;
    f.sync_all()
}

fn serialize_pretty_json(val: &Value) -> io::Result<Vec<u8>> {
    let mut s = serde_json::to_string_pretty(val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    s.push('\n');
    Ok(s.into_bytes())
}

/// Materialize native plugin / MCP configurations inside `workspace_root` for `target`.
pub fn generate_bootstrap_packages(
    workspace_root: &Path,
    target: BootstrapTarget,
) -> io::Result<BootstrapReport> {
    ensure_real_dir(workspace_root)?;
    let mut written = Vec::new();

    let include_agy = matches!(target, BootstrapTarget::Antigravity | BootstrapTarget::All);
    let include_claude = matches!(target, BootstrapTarget::Claude | BootstrapTarget::All);
    let include_cursor = matches!(target, BootstrapTarget::Cursor | BootstrapTarget::All);

    if include_agy {
        let plugin_root = workspace_root
            .join(".agents")
            .join("plugins")
            .join("cortex-os");
        ensure_real_dir(&plugin_root)?;

        // Native Antigravity plugins MUST NEVER place `hooks.json` inside `hooks/hooks.json` (`DOC-08`).
        let forbidden_nested = plugin_root.join("hooks").join("hooks.json");
        if fs::symlink_metadata(&forbidden_nested).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "native Antigravity plugin forbids `.agents/plugins/cortex-os/hooks/hooks.json`; place `hooks.json` at plugin root",
            ));
        }

        let plugin_json_path = plugin_root.join("plugin.json");
        write_regular_nofollow(
            &plugin_json_path,
            &serialize_pretty_json(&antigravity_plugin_json())?,
        )?;
        written.push(plugin_json_path);

        let mcp_json_path = plugin_root.join("mcp_config.json");
        write_regular_nofollow(
            &mcp_json_path,
            &serialize_pretty_json(&canonical_mcp_config_json())?,
        )?;
        written.push(mcp_json_path);

        let hooks_json_path = plugin_root.join("hooks.json");
        write_regular_nofollow(
            &hooks_json_path,
            &serialize_pretty_json(&antigravity_hooks_json())?,
        )?;
        written.push(hooks_json_path);

        let rules_md_path = plugin_root.join("rules").join("AGENTS.md");
        write_regular_nofollow(&rules_md_path, ANTIGRAVITY_AGENTS_MD.as_bytes())?;
        written.push(rules_md_path);

        verify_antigravity_plugin_layout(workspace_root)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    }

    if include_claude {
        let claude_dir = workspace_root.join(".claude");
        ensure_real_dir(&claude_dir)?;
        let mcp_path = claude_dir.join("mcp.json");
        write_regular_nofollow(&mcp_path, &serialize_pretty_json(&canonical_mcp_config_json())?)?;
        written.push(mcp_path);

        let rules_path = claude_dir.join("CLAUDE.md");
        write_regular_nofollow(&rules_path, ANTIGRAVITY_AGENTS_MD.as_bytes())?;
        written.push(rules_path);
    }

    if include_cursor {
        let cursor_dir = workspace_root.join(".cursor");
        ensure_real_dir(&cursor_dir)?;
        let mcp_path = cursor_dir.join("mcp.json");
        write_regular_nofollow(&mcp_path, &serialize_pretty_json(&canonical_mcp_config_json())?)?;
        written.push(mcp_path);

        let mdc_path = cursor_dir.join("rules").join("cortex-os.mdc");
        write_regular_nofollow(&mdc_path, ANTIGRAVITY_AGENTS_MD.as_bytes())?;
        written.push(mdc_path);
    }

    Ok(BootstrapReport {
        written_files: written,
        target,
    })
}

fn read_regular_utf8_nofollow(path: &Path, max_bytes: u64, label: &str) -> Result<String, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("DOC-08 failed reading {label}: {e}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 refusing symlinked `{}`",
            path.display()
        ));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: DOC-08 `{}` is not a regular file",
            path.display()
        ));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "DOC-08 {label} exceeds {max_bytes}-byte limit"
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts
        .open(path)
        .map_err(|e| format!("DOC-08 failed opening {label}: {e}"))?;
    let mut raw = String::new();
    file.take(max_bytes + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("DOC-08 failed reading UTF-8 from {label}: {e}"))?;
    if raw.len() as u64 > max_bytes {
        return Err(format!(
            "DOC-08 {label} exceeds {max_bytes}-byte limit"
        ));
    }
    Ok(raw)
}

/// `DOC-08` Antigravity native plugin verifier (`DevOps` §5.4 & `MP-V33-08`):
/// If `.agents/plugins/cortex-os` exists, validates `O_NOFOLLOW` directory/file integrity,
/// `plugin.json`, `mcp_config.json` (`env.CORTEX_EGRESS_MODE == "cloud_llm"`), root `hooks.json`
/// (`PreInvocation`, `PreToolUse` `run_command|edit_file|write_file`, `Stop` `timeout == 20`),
/// `rules/AGENTS.md` (`< 24 KB`), and rejects misplaced `hooks/hooks.json`.
pub fn verify_antigravity_plugin_layout(workspace_root: &Path) -> Result<bool, String> {
    let agents_dir = workspace_root.join(".agents");
    match fs::symlink_metadata(&agents_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("DOC-08 lstat `.agents` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            return Err("POLICY_TAMPER_DETECTED: DOC-08 `.agents` is a symlink".to_string());
        }
        Ok(m) if !m.file_type().is_dir() => {
            return Err("DOC-08 `.agents` must be a directory".to_string());
        }
        Ok(_) => {}
    }

    let plugins_dir = agents_dir.join("plugins");
    match fs::symlink_metadata(&plugins_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("DOC-08 lstat `.agents/plugins` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            return Err("POLICY_TAMPER_DETECTED: DOC-08 `.agents/plugins` is a symlink".to_string());
        }
        Ok(m) if !m.file_type().is_dir() => {
            return Err("DOC-08 `.agents/plugins` must be a directory".to_string());
        }
        Ok(_) => {}
    }

    let plugin_root = plugins_dir.join("cortex-os");
    match fs::symlink_metadata(&plugin_root) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("DOC-08 lstat `.agents/plugins/cortex-os` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `.agents/plugins/cortex-os` is a symlink"
                    .to_string(),
            );
        }
        Ok(m) if !m.file_type().is_dir() => {
            return Err("DOC-08 `.agents/plugins/cortex-os` must be a directory".to_string());
        }
        Ok(_) => {}
    }

    let nested_hooks = plugin_root.join("hooks").join("hooks.json");
    if fs::symlink_metadata(&nested_hooks).is_ok() {
        return Err(
            "DOC-08 violation: native Antigravity plugin contains forbidden `hooks/hooks.json` subdirectory; `hooks.json` must sit directly in `.agents/plugins/cortex-os/hooks.json`"
                .to_string(),
        );
    }

    let plugin_raw =
        read_regular_utf8_nofollow(&plugin_root.join("plugin.json"), 64 * 1024, "plugin.json")?;
    let plugin_val: Value = serde_json::from_str(&plugin_raw)
        .map_err(|e| format!("DOC-08 invalid plugin.json syntax: {e}"))?;
    if plugin_val.get("name").and_then(Value::as_str) != Some("cortex-os") {
        return Err("DOC-08 plugin.json `name` must equal \"cortex-os\"".to_string());
    }

    let mcp_raw = read_regular_utf8_nofollow(
        &plugin_root.join("mcp_config.json"),
        64 * 1024,
        "mcp_config.json",
    )?;
    let mcp_val: Value = serde_json::from_str(&mcp_raw)
        .map_err(|e| format!("DOC-08 invalid mcp_config.json syntax: {e}"))?;
    let mcp_cmd = mcp_val
        .pointer("/mcpServers/cortex-os/command")
        .and_then(Value::as_str);
    if mcp_cmd != Some("cortex") {
        return Err(
            "DOC-08 mcp_config.json must set `mcpServers.cortex-os.command` to \"cortex\""
                .to_string(),
        );
    }
    let egress = mcp_val
        .pointer("/mcpServers/cortex-os/env/CORTEX_EGRESS_MODE")
        .and_then(Value::as_str);
    if egress != Some("cloud_llm") {
        return Err(
            "DOC-08 mcp_config.json must set `mcpServers.cortex-os.env.CORTEX_EGRESS_MODE` to \"cloud_llm\""
                .to_string(),
        );
    }

    let hooks_raw =
        read_regular_utf8_nofollow(&plugin_root.join("hooks.json"), 64 * 1024, "hooks.json")?;
    let hooks_val: Value = serde_json::from_str(&hooks_raw)
        .map_err(|e| format!("DOC-08 invalid hooks.json syntax: {e}"))?;
    let pre_inv_cmd = hooks_val
        .pointer("/cortex-os-governance/PreInvocation/0/command")
        .and_then(Value::as_str);
    if pre_inv_cmd != Some("cortex hook-agy pre-invocation") {
        return Err(
            "DOC-08 hooks.json `PreInvocation[0].command` must equal \"cortex hook-agy pre-invocation\""
                .to_string(),
        );
    }
    let pre_tool_matcher = hooks_val
        .pointer("/cortex-os-governance/PreToolUse/0/matcher")
        .and_then(Value::as_str);
    if pre_tool_matcher != Some("run_command|edit_file|write_file") {
        return Err(
            "DOC-08 hooks.json `PreToolUse[0].matcher` must equal \"run_command|edit_file|write_file\""
                .to_string(),
        );
    }
    let stop_timeout = hooks_val
        .pointer("/cortex-os-governance/Stop/0/timeout")
        .and_then(Value::as_u64);
    if stop_timeout != Some(20) {
        return Err("DOC-08 hooks.json `Stop[0].timeout` must equal 20".to_string());
    }

    let rules_dir = plugin_root.join("rules");
    if let Ok(rmeta) = fs::symlink_metadata(&rules_dir) {
        if rmeta.file_type().is_symlink() || !rmeta.file_type().is_dir() {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `rules` directory must not be a symlink"
                    .to_string(),
            );
        }
    }
    let rules_path = rules_dir.join("AGENTS.md");
    let rules_raw =
        read_regular_utf8_nofollow(&rules_path, 24 * 1024, "rules/AGENTS.md")?;
    if rules_raw.len() >= 24 * 1024 || rules_raw.starts_with("---") {
        return Err(
            "DOC-08 rules/AGENTS.md must be < 24 KB and contain no YAML frontmatter".to_string(),
        );
    }

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_antigravity_in_temp_dir_passes_doc08_and_rejects_nested_hooks() {
        let tmp = std::env::temp_dir().join(format!("cx-boot-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir tmp");

        let report =
            generate_bootstrap_packages(&tmp, BootstrapTarget::Antigravity).expect("bootstrap");
        assert_eq!(report.written_files.len(), 4);
        assert!(verify_antigravity_plugin_layout(&tmp).expect("DOC-08 must pass"));

        // Inject forbidden `hooks/hooks.json` and confirm DOC-08 rejects it.
        let bad_dir = tmp
            .join(".agents")
            .join("plugins")
            .join("cortex-os")
            .join("hooks");
        fs::create_dir_all(&bad_dir).expect("mkdir bad hooks");
        fs::write(bad_dir.join("hooks.json"), "{}").expect("write nested hooks.json");
        let err = verify_antigravity_plugin_layout(&tmp).expect_err("must reject nested hooks");
        assert!(err.contains("hooks/hooks.json"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
