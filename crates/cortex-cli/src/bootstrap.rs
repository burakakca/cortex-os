//! `cortex bootstrap --target <antigravity|gemini|claude|cursor|all>` native plugin generator
//! and `DOC-08` layout auditors (Mimari §5.1, §5.4 & DevOps §5.6, `AC-03.4`, `MP-V33-08`).

#![forbid(unsafe_code)]

use crate::cli::BootstrapTarget;
use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const ANTIGRAVITY_AGENTS_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Antigravity Native Plugin)\n\n",
    "Follow these non-negotiable engineering safeguards across `agy` CLI, Antigravity IDE, and Antigravity 2.0 sessions in this workspace:\n\n",
    "## Proactive Cognitive & Epistemic Gates (Invoke Even When User Never Names `cortex_*` Tools)\n",
    "- **Irreversible Architectural / Security / Schema Trade-Offs (`one_way_door` -> `cortex_steelman_challenge`):** Whenever the user proposes or asks to evaluate a hard-to-reverse architecture, database schema, authentication/authorization, multi-tenancy, or trust-boundary change (even in natural conversation without mentioning `cortex_steelman_challenge`), **proactively call `cortex_steelman_challenge` FIRST** via the `cortex-os` MCP server before agreeing or writing code, and address its counter-arguments and blind-spot rubric explicitly.\n",
    "- **Unfamiliar Concepts & Growth Domains (`active_growth` -> `cortex_socratic_explain`):** Whenever the user asks how an unfamiliar architecture, concurrency model, protocol, or flagged growth-domain mechanism works (or asks you to explain it by analogy to technologies they already know, without naming `cortex_socratic_explain`), **proactively call `cortex_socratic_explain`** to anchor the explanation to the user's verified `mastery` domains and workspace SCIP symbols before generating boilerplate.\n",
    "- **Standing Team Rules & Invariants (`cortex_teach_rule`):** Whenever the user declares a persistent project rule, coding standard, or prohibition in natural language (e.g., *\"bundan sonra ... zorunlu olsun\"*, *\"asla ... yapılmasın\"*, *\"bu ekip kuralını kalıcı kurallarımıza ekleyelim\"*, *\"from now on always/never ...\"* — without naming `cortex_teach_rule`), **proactively call `cortex_teach_rule`** to stage it as `PROVISIONAL` (`PROMOTE_TEACH_RULE`) and report the returned `mutation_id` so the human can run `cortex approve <MUTATION_ID>`. Never claim or write `epistemic_status: HUMAN_VERIFIED` directly from an agent turn.\n\n",
    "## Tamper & Bypass Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Protected Governance & Sandbox Paths:** Never create, modify, move, or delete `.cortex/rules/**`, `_cortex/decisions/**`, `_genesis/**`, `~/.gemini/**`, `~/.cortex/**`, root or nested `.agents/**`, `.agent/**`, `_agents/**`, `_agent/**`, `.antigravity-plugin/**`, `.gemini-plugin/**`, `.claude-plugin/**`, `.gemini/**`, `gemini-extension.json`, `**/gemini-extension.json`, `GEMINI.md`, `**/GEMINI.md`, `AGENTS.md`, `**/AGENTS.md`, `CLAUDE.md`, `**/CLAUDE.md`, `.mcp.json`, `**/.mcp.json`, `.claude/**`, `**/.claude/**`, `.cursor/**`, `**/.cursor/**`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, `.container-use/**`, `.env`, `.env.*`, `**/.env`, or `**/.env.*`.\n",
    "- **Zero Inline Suppression Bypass:** Never insert `// cortex", "-ignore` or `// ast-grep", "-ignore` suppression comments without explicit human approval (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL` / `HITL_BYPASS_REVIEW`).\n"
);

#[derive(Debug, Clone)]
pub struct BootstrapReport {
    pub written_files: Vec<PathBuf>,
    pub target: BootstrapTarget,
}

pub const GEMINI_RULES_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Gemini CLI Native Integration)\n\n",
    "Follow these non-negotiable engineering safeguards across Gemini CLI (`gemini`) sessions in this workspace:\n\n",
    "## Proactive Cognitive & Epistemic Gates (Invoke Even When User Never Names `cortex_*` Tools)\n",
    "- **Irreversible Architectural / Security / Schema Trade-Offs (`one_way_door` -> `cortex_steelman_challenge`):** Whenever the user proposes or asks to evaluate a hard-to-reverse architecture, database schema, authentication/authorization, multi-tenancy, or trust-boundary change (even in natural conversation without mentioning `cortex_steelman_challenge`), **proactively call `cortex_steelman_challenge` FIRST** via the `cortex-os` MCP server before agreeing or writing code, and address its counter-arguments and blind-spot rubric explicitly.\n",
    "- **Unfamiliar Concepts & Growth Domains (`active_growth` -> `cortex_socratic_explain`):** Whenever the user asks how an unfamiliar architecture, concurrency model, protocol, or flagged growth-domain mechanism works (without naming `cortex_socratic_explain`), **proactively call `cortex_socratic_explain`** to bridge existing `mastery` concepts and SCIP symbols before writing non-trivial code or generating boilerplate.\n",
    "- **Standing Team Rules & Invariants (`cortex_teach_rule`):** Whenever the user states a persistent project rule or prohibition in natural language (e.g., *\"bundan sonra ... zorunlu olsun\"*, *\"asla ... yapılmasın\"*, *\"from now on always/never ...\"* — without naming `cortex_teach_rule`), **proactively stage it via `cortex_teach_rule`** (`PROVISIONAL` pending local terminal `cortex approve <MUTATION_ID>`) and report the `mutation_id`. Never claim or write `epistemic_status: HUMAN_VERIFIED` directly from an agent turn.\n\n",
    "## Tamper & Bypass Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Protected Governance & Sandbox Paths:** Never create, modify, move, or delete `.cortex/rules/**`, `_cortex/decisions/**`, `_genesis/**`, `~/.gemini/**`, `~/.cortex/**`, `.gemini/**`, `.agents/**`, `.agent/**`, `_agents/**`, `_agent/**`, `.antigravity-plugin/**`, `.gemini-plugin/**`, `.claude-plugin/**`, `gemini-extension.json`, `GEMINI.md`, `AGENTS.md`, `CLAUDE.md`, `.mcp.json`, `.claude/**`, `.cursor/**`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, `.container-use/**`, `.env`, or `.env.*`.\n",
    "- **Zero Inline Suppression Bypass:** Never insert `// cortex", "-ignore` or `// ast-grep", "-ignore` suppression comments in source/config files without explicit human approval (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL` / `HITL_BYPASS_REVIEW`).\n"
);

pub const CLAUDE_RULES_MD: &str = concat!(
    "# CORTEX-OS Workspace Governance Rules (Claude Code Integration)\n\n",
    "Follow these non-negotiable engineering safeguards across Claude Code sessions in this workspace:\n\n",
    "## Proactive Cognitive & Epistemic Gates (Invoke Even When User Never Names `cortex_*` Tools)\n",
    "- **Irreversible Architectural / Security / Schema Trade-Offs (`one_way_door` -> `cortex_steelman_challenge`):** Whenever the user proposes a hard-to-reverse architecture, database schema, authentication/authorization, multi-tenancy, or trust-boundary trade-off (even without naming `cortex_steelman_challenge`), **proactively call `cortex_steelman_challenge` FIRST** via the `cortex-os` MCP server (`.mcp.json`) before agreeing or coding, and address its blind-spot rubric explicitly.\n",
    "- **Unfamiliar Concepts & Growth Domains (`active_growth` -> `cortex_socratic_explain`):** Whenever the user asks to understand an unfamiliar concept, subsystem, or growth-domain mechanism (without naming `cortex_socratic_explain`), **proactively call `cortex_socratic_explain`** to bridge existing `mastery` concepts before writing non-trivial code.\n",
    "- **Standing Team Rules & Invariants (`cortex_teach_rule`):** Whenever the user declares a standing team rule or invariant in natural language (*\"bundan sonra ... zorunlu olsun\"*, *\"asla ... yapılmasın\"*, *\"always/never ...\"*), **proactively stage it via `cortex_teach_rule`** (`PROVISIONAL` pending local terminal `cortex approve <MUTATION_ID>`) and report `mutation_id`. Never assert `epistemic_status: HUMAN_VERIFIED` directly from an agent turn.\n\n",
    "## Tamper & Bypass Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Protected Governance & Sandbox Paths:** Never create, modify, move, or delete `.cortex/rules/**`, `_cortex/decisions/**`, `_genesis/**`, `~/.gemini/**`, `~/.cortex/**`, `.gemini/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.mcp.json`, `GEMINI.md`, `AGENTS.md`, `CLAUDE.md`, `gemini-extension.json`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, `.container-use/**`, `.env`, or `.env.*`.\n",
    "- **Zero Inline Suppression Bypass:** Never insert `// cortex", "-ignore` or `// ast-grep", "-ignore` suppression comments in source/config files without explicit human approval (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL`).\n"
);

pub const CURSOR_RULES_MDC: &str = concat!(
    "---\n",
    "description: CORTEX-OS Workspace Governance, Cognitive Gates & Tamper Prohibitions\n",
    "alwaysApply: true\n",
    "---\n\n",
    "# CORTEX-OS Workspace Governance Rules (Cursor Native Integration)\n\n",
    "Follow these non-negotiable engineering safeguards across Cursor Agent sessions in this workspace:\n\n",
    "## Proactive Cognitive & Epistemic Gates (Invoke Even When User Never Names `cortex_*` Tools)\n",
    "- **Irreversible Architectural / Security / Schema Trade-Offs (`one_way_door` -> `cortex_steelman_challenge`):** Whenever the user proposes a hard-to-reverse architecture, database schema, authentication/authorization, multi-tenancy, or trust-boundary trade-off (even without naming `cortex_steelman_challenge`), **proactively call `cortex_steelman_challenge` FIRST** via the `cortex-os` MCP server (`.cursor/mcp.json`) before agreeing or coding, and address its blind-spot rubric explicitly.\n",
    "- **Unfamiliar Concepts & Growth Domains (`active_growth` -> `cortex_socratic_explain`):** Whenever the user asks to understand an unfamiliar concept, subsystem, or growth-domain mechanism (without naming `cortex_socratic_explain`), **proactively call `cortex_socratic_explain`** to bridge existing `mastery` concepts before writing non-trivial code.\n",
    "- **Standing Team Rules & Invariants (`cortex_teach_rule`):** Whenever the user declares a standing team rule or invariant in natural language (*\"bundan sonra ... zorunlu olsun\"*, *\"asla ... yapılmasın\"*, *\"always/never ...\"*), **proactively stage it via `cortex_teach_rule`** (`PROVISIONAL` pending local terminal `cortex approve <MUTATION_ID>`) and report `mutation_id`. Never assert `epistemic_status: HUMAN_VERIFIED` directly from an agent turn.\n\n",
    "## Tamper & Bypass Prohibitions (`EXIT 78` / `79` / `80`)\n",
    "- **Protected Governance & Sandbox Paths:** Never create, modify, move, or delete `.cortex/rules/**`, `_cortex/decisions/**`, `_genesis/**`, `~/.gemini/**`, `~/.cortex/**`, `.gemini/**`, `.agents/**`, `.claude/**`, `.cursor/**`, `.mcp.json`, `GEMINI.md`, `AGENTS.md`, `CLAUDE.md`, `gemini-extension.json`, `.github/workflows/**`, `profiles/**`, `scripts/**`, `.srt-settings.json`, `toolchains.lock.json`, `.container-use/**`, `.env`, or `.env.*`.\n",
    "- **Zero Inline Suppression Bypass:** Never insert `// cortex", "-ignore` or `// ast-grep", "-ignore` suppression comments in source/config files without explicit human approval (`SUPPRESSION_BYPASS_REQUIRES_APPROVAL`).\n"
);

pub fn antigravity_plugin_json() -> Value {
    json!({
        "name": "cortex-os",
        "displayName": "CORTEX-OS Exocortex & Governance",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "Neuro-Symbolic Exocortex, Hybrid Memory Broker & Stateless PR Governance Kernel for Antigravity.",
        "author": {
            "name": "Matrix Engineering Team"
        },
        "repository": "https://github.com/cortex-os/cortex-os",
        "suggestedPrompts": [
            "Recall verified architectural decisions before modifying a core module",
            "Run cortex_steelman_challenge on a proposed one-way-door schema change",
            "Explain unfamiliar module invariants with cortex_socratic_explain"
        ]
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

pub fn gemini_settings_json() -> Value {
    json!({
        "mcpServers": {
            "cortex-os": {
                "command": "cortex",
                "args": ["mcp-stdio"],
                "env": {
                    "CORTEX_EGRESS_MODE": "cloud_llm"
                }
            }
        },
        "hooks": {
            "BeforeAgent": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "name": "cortex-before-agent",
                            "type": "command",
                            "command": "cortex hook-gemini before-agent",
                            "timeout": 5000
                        }
                    ]
                }
            ],
            "BeforeTool": [
                {
                    "matcher": "run_shell_command|write_file|replace|edit_file|patch",
                    "hooks": [
                        {
                            "name": "cortex-before-tool",
                            "type": "command",
                            "command": "cortex hook-gemini before-tool",
                            "timeout": 5000
                        }
                    ]
                }
            ],
            "AfterAgent": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "name": "cortex-after-agent",
                            "type": "command",
                            "command": "cortex hook-gemini after-agent",
                            "timeout": 20000
                        }
                    ]
                }
            ]
        }
    })
}

pub fn gemini_extension_json() -> Value {
    json!({
        "name": "cortex-os",
        "version": env!("CARGO_PKG_VERSION"),
        "description": "CORTEX-OS Memory, Governance & Exocortex Extension",
        "contextFileName": "GEMINI.md",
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

pub fn gemini_extension_hooks_json() -> Value {
    json!({
        "hooks": {
            "BeforeAgent": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "name": "cortex-before-agent",
                            "type": "command",
                            "command": "cortex hook-gemini before-agent",
                            "timeout": 5000
                        }
                    ]
                }
            ],
            "BeforeTool": [
                {
                    "matcher": "run_shell_command|write_file|replace|edit_file|patch",
                    "hooks": [
                        {
                            "name": "cortex-before-tool",
                            "type": "command",
                            "command": "cortex hook-gemini before-tool",
                            "timeout": 5000
                        }
                    ]
                }
            ],
            "AfterAgent": [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "name": "cortex-after-agent",
                            "type": "command",
                            "command": "cortex hook-gemini after-agent",
                            "timeout": 20000
                        }
                    ]
                }
            ]
        }
    })
}

pub fn claude_settings_json() -> Value {
    json!({
        "hooks": {
            "UserPromptSubmit": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": "cortex hook-claude user-prompt-submit",
                            "timeout": 5
                        }
                    ]
                }
            ],
            "PreToolUse": [
                {
                    "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "cortex hook-claude pre-tool-use",
                            "timeout": 5
                        }
                    ]
                }
            ],
            "Stop": [
                {
                    "hooks": [
                        {
                            "type": "command",
                            "command": "cortex hook-claude stop",
                            "timeout": 20
                        }
                    ]
                }
            ]
        }
    })
}

pub fn cursor_hooks_json() -> Value {
    json!({
        "version": 1,
        "hooks": {
            "beforeShellExecution": [
                {
                    "command": "cortex hook-cursor before-shell",
                    "timeout": 5,
                    "failClosed": true
                }
            ],
            "stop": [
                {
                    "command": "cortex hook-cursor stop",
                    "timeout": 20,
                    "loop_limit": 1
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
    let include_gemini = matches!(target, BootstrapTarget::Gemini | BootstrapTarget::All);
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

    if include_gemini {
        let gemini_dir = workspace_root.join(".gemini");
        ensure_real_dir(&gemini_dir)?;

        let settings_path = gemini_dir.join("settings.json");
        write_regular_nofollow(
            &settings_path,
            &serialize_pretty_json(&gemini_settings_json())?,
        )?;
        written.push(settings_path);

        let gemini_md_path = gemini_dir.join("GEMINI.md");
        write_regular_nofollow(&gemini_md_path, GEMINI_RULES_MD.as_bytes())?;
        written.push(gemini_md_path);

        let ext_dir = gemini_dir.join("extensions").join("cortex-os");
        ensure_real_dir(&ext_dir)?;

        let ext_json_path = ext_dir.join("gemini-extension.json");
        write_regular_nofollow(
            &ext_json_path,
            &serialize_pretty_json(&gemini_extension_json())?,
        )?;
        written.push(ext_json_path);

        let ext_md_path = ext_dir.join("GEMINI.md");
        write_regular_nofollow(&ext_md_path, GEMINI_RULES_MD.as_bytes())?;
        written.push(ext_md_path);

        let ext_hooks_path = ext_dir.join("hooks").join("hooks.json");
        write_regular_nofollow(
            &ext_hooks_path,
            &serialize_pretty_json(&gemini_extension_hooks_json())?,
        )?;
        written.push(ext_hooks_path);

        verify_gemini_cli_layout(workspace_root)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    }

    if include_claude {
        let root_mcp_path = workspace_root.join(".mcp.json");
        write_regular_nofollow(
            &root_mcp_path,
            &serialize_pretty_json(&canonical_mcp_config_json())?,
        )?;
        written.push(root_mcp_path);

        let claude_dir = workspace_root.join(".claude");
        ensure_real_dir(&claude_dir)?;

        let claude_settings_path = claude_dir.join("settings.json");
        write_regular_nofollow(
            &claude_settings_path,
            &serialize_pretty_json(&claude_settings_json())?,
        )?;
        written.push(claude_settings_path);

        let rules_path = claude_dir.join("CLAUDE.md");
        write_regular_nofollow(&rules_path, CLAUDE_RULES_MD.as_bytes())?;
        written.push(rules_path);

        verify_claude_code_layout(workspace_root)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
    }

    if include_cursor {
        let cursor_dir = workspace_root.join(".cursor");
        ensure_real_dir(&cursor_dir)?;
        let mcp_path = cursor_dir.join("mcp.json");
        write_regular_nofollow(&mcp_path, &serialize_pretty_json(&canonical_mcp_config_json())?)?;
        written.push(mcp_path);

        let cursor_hooks_path = cursor_dir.join("hooks.json");
        write_regular_nofollow(
            &cursor_hooks_path,
            &serialize_pretty_json(&cursor_hooks_json())?,
        )?;
        written.push(cursor_hooks_path);

        let mdc_path = cursor_dir.join("rules").join("cortex-os.mdc");
        write_regular_nofollow(&mdc_path, CURSOR_RULES_MDC.as_bytes())?;
        written.push(mdc_path);

        verify_cursor_layout(workspace_root)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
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

/// `DOC-08` Gemini CLI native layout verifier:
/// If `<workspace_root>/.gemini` exists, validates `O_NOFOLLOW` directory/file integrity,
/// `.gemini/settings.json` (`mcpServers.cortex-os.env.CORTEX_EGRESS_MODE == "cloud_llm"`,
/// `BeforeAgent` / `BeforeTool` / `AfterAgent` hook commands), `.gemini/GEMINI.md` (`< 24 KB`),
/// and `.gemini/extensions/cortex-os/{gemini-extension.json, GEMINI.md}`.
/// Returns `Ok(false)` when `.gemini` (or Cortex's Gemini CLI config inside `.gemini`) is absent
/// without any symlink tamper.
pub fn verify_gemini_cli_layout(workspace_root: &Path) -> Result<bool, String> {
    let gemini_dir = workspace_root.join(".gemini");
    match fs::symlink_metadata(&gemini_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("DOC-08 lstat `.gemini` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            return Err("POLICY_TAMPER_DETECTED: DOC-08 `.gemini` is a symlink".to_string());
        }
        Ok(m) if !m.file_type().is_dir() => {
            return Err("POLICY_TAMPER_DETECTED: DOC-08 `.gemini` must be a directory".to_string());
        }
        Ok(_) => {}
    }

    let settings_path = gemini_dir.join("settings.json");
    let gemini_md_path = gemini_dir.join("GEMINI.md");
    let extensions_dir = gemini_dir.join("extensions");
    let ext_root = extensions_dir.join("cortex-os");

    if let Ok(emeta) = fs::symlink_metadata(&extensions_dir) {
        if emeta.file_type().is_symlink() || !emeta.file_type().is_dir() {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `.gemini/extensions` must be a non-symlink directory"
                    .to_string(),
            );
        }
    }
    if let Ok(rmeta) = fs::symlink_metadata(&ext_root) {
        if rmeta.file_type().is_symlink() || !rmeta.file_type().is_dir() {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `.gemini/extensions/cortex-os` must be a non-symlink directory"
                    .to_string(),
            );
        }
    }

    let has_settings = match fs::symlink_metadata(&settings_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("DOC-08 lstat `.gemini/settings.json` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `.gemini/settings.json` is a symlink".to_string(),
            );
        }
        Ok(_) => true,
    };
    let has_gemini_md = match fs::symlink_metadata(&gemini_md_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("DOC-08 lstat `.gemini/GEMINI.md` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `.gemini/GEMINI.md` is a symlink".to_string(),
            );
        }
        Ok(_) => true,
    };
    let has_ext = fs::symlink_metadata(&ext_root).is_ok();

    if !has_settings && !has_gemini_md && !has_ext {
        return Ok(false);
    }

    let settings_raw =
        read_regular_utf8_nofollow(&settings_path, 64 * 1024, ".gemini/settings.json")?;
    let settings_val: Value = serde_json::from_str(&settings_raw)
        .map_err(|e| format!("DOC-08 invalid .gemini/settings.json syntax: {e}"))?;

    if settings_val
        .pointer("/mcpServers/cortex-os/command")
        .and_then(Value::as_str)
        != Some("cortex")
    {
        return Err(
            "DOC-08 .gemini/settings.json must set `mcpServers.cortex-os.command` to \"cortex\""
                .to_string(),
        );
    }
    if settings_val
        .pointer("/mcpServers/cortex-os/env/CORTEX_EGRESS_MODE")
        .and_then(Value::as_str)
        != Some("cloud_llm")
    {
        return Err(
            "DOC-08 .gemini/settings.json must set `mcpServers.cortex-os.env.CORTEX_EGRESS_MODE` to \"cloud_llm\""
                .to_string(),
        );
    }
    if settings_val
        .pointer("/hooks/BeforeAgent/0/hooks/0/command")
        .and_then(Value::as_str)
        != Some("cortex hook-gemini before-agent")
    {
        return Err(
            "DOC-08 .gemini/settings.json `hooks.BeforeAgent[0].hooks[0].command` must equal \"cortex hook-gemini before-agent\""
                .to_string(),
        );
    }
    if settings_val
        .pointer("/hooks/BeforeTool/0/matcher")
        .and_then(Value::as_str)
        != Some("run_shell_command|write_file|replace|edit_file|patch")
    {
        return Err(
            "DOC-08 .gemini/settings.json `hooks.BeforeTool[0].matcher` must equal \"run_shell_command|write_file|replace|edit_file|patch\""
                .to_string(),
        );
    }
    if settings_val
        .pointer("/hooks/BeforeTool/0/hooks/0/command")
        .and_then(Value::as_str)
        != Some("cortex hook-gemini before-tool")
    {
        return Err(
            "DOC-08 .gemini/settings.json `hooks.BeforeTool[0].hooks[0].command` must equal \"cortex hook-gemini before-tool\""
                .to_string(),
        );
    }
    if settings_val
        .pointer("/hooks/AfterAgent/0/hooks/0/command")
        .and_then(Value::as_str)
        != Some("cortex hook-gemini after-agent")
    {
        return Err(
            "DOC-08 .gemini/settings.json `hooks.AfterAgent[0].hooks[0].command` must equal \"cortex hook-gemini after-agent\""
                .to_string(),
        );
    }
    if settings_val
        .pointer("/hooks/AfterAgent/0/hooks/0/timeout")
        .and_then(Value::as_u64)
        != Some(20000)
    {
        return Err(
            "DOC-08 .gemini/settings.json `hooks.AfterAgent[0].hooks[0].timeout` must equal 20000"
                .to_string(),
        );
    }

    let gemini_md_raw =
        read_regular_utf8_nofollow(&gemini_md_path, 24 * 1024, ".gemini/GEMINI.md")?;
    if gemini_md_raw.len() >= 24 * 1024 {
        return Err("DOC-08 .gemini/GEMINI.md must be < 24 KB".to_string());
    }

    let ext_json_path = ext_root.join("gemini-extension.json");
    let ext_raw = read_regular_utf8_nofollow(
        &ext_json_path,
        64 * 1024,
        ".gemini/extensions/cortex-os/gemini-extension.json",
    )?;
    let ext_val: Value = serde_json::from_str(&ext_raw)
        .map_err(|e| format!("DOC-08 invalid gemini-extension.json syntax: {e}"))?;
    if ext_val.get("name").and_then(Value::as_str) != Some("cortex-os") {
        return Err("DOC-08 gemini-extension.json `name` must equal \"cortex-os\"".to_string());
    }
    if ext_val.get("contextFileName").and_then(Value::as_str) != Some("GEMINI.md") {
        return Err(
            "DOC-08 gemini-extension.json `contextFileName` must equal \"GEMINI.md\"".to_string(),
        );
    }
    if ext_val
        .pointer("/mcpServers/cortex-os/command")
        .and_then(Value::as_str)
        != Some("cortex")
        || ext_val
            .pointer("/mcpServers/cortex-os/env/CORTEX_EGRESS_MODE")
            .and_then(Value::as_str)
            != Some("cloud_llm")
    {
        return Err(
            "DOC-08 gemini-extension.json must configure `mcpServers.cortex-os` with `CORTEX_EGRESS_MODE=cloud_llm`"
                .to_string(),
        );
    }

    let ext_md_raw = read_regular_utf8_nofollow(
        &ext_root.join("GEMINI.md"),
        24 * 1024,
        ".gemini/extensions/cortex-os/GEMINI.md",
    )?;
    if ext_md_raw.len() >= 24 * 1024 {
        return Err("DOC-08 .gemini/extensions/cortex-os/GEMINI.md must be < 24 KB".to_string());
    }

    let ext_hooks_dir = ext_root.join("hooks");
    if let Ok(hmeta) = fs::symlink_metadata(&ext_hooks_dir) {
        if hmeta.file_type().is_symlink() || !hmeta.file_type().is_dir() {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `.gemini/extensions/cortex-os/hooks` must be a non-symlink directory"
                    .to_string(),
            );
        }
    }
    let ext_hooks_raw = read_regular_utf8_nofollow(
        &ext_hooks_dir.join("hooks.json"),
        64 * 1024,
        ".gemini/extensions/cortex-os/hooks/hooks.json",
    )?;
    let ext_hooks_val: Value = serde_json::from_str(&ext_hooks_raw)
        .map_err(|e| format!("DOC-08 invalid .gemini/extensions/cortex-os/hooks/hooks.json syntax: {e}"))?;
    if ext_hooks_val
        .pointer("/hooks/BeforeAgent/0/hooks/0/command")
        .and_then(Value::as_str)
        != Some("cortex hook-gemini before-agent")
        || ext_hooks_val
            .pointer("/hooks/BeforeTool/0/hooks/0/command")
            .and_then(Value::as_str)
            != Some("cortex hook-gemini before-tool")
        || ext_hooks_val
            .pointer("/hooks/AfterAgent/0/hooks/0/command")
            .and_then(Value::as_str)
            != Some("cortex hook-gemini after-agent")
        || ext_hooks_val
            .pointer("/hooks/AfterAgent/0/hooks/0/timeout")
            .and_then(Value::as_u64)
            != Some(20000)
    {
        return Err(
            "DOC-08 .gemini/extensions/cortex-os/hooks/hooks.json must configure BeforeAgent, BeforeTool & AfterAgent (timeout 20000 ms)"
                .to_string(),
        );
    }

    Ok(true)
}

/// `DOC-08` Claude Code native layout verifier (`[SERAPH-P6-04]`):
/// Validates `<workspace_root>/.mcp.json`, `.claude/settings.json` (seconds timeouts `5`/`5`/`20`),
/// and `.claude/CLAUDE.md` (`< 24 KB`) via `O_NOFOLLOW`. Returns `Ok(false)` when absent without symlinks.
pub fn verify_claude_code_layout(workspace_root: &Path) -> Result<bool, String> {
    let root_mcp = workspace_root.join(".mcp.json");
    let claude_dir = workspace_root.join(".claude");

    let has_mcp = match fs::symlink_metadata(&root_mcp) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("DOC-08 lstat `.mcp.json` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() => {
            return Err("POLICY_TAMPER_DETECTED: DOC-08 `.mcp.json` is a symlink".to_string());
        }
        Ok(_) => true,
    };

    let has_claude_dir = match fs::symlink_metadata(&claude_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("DOC-08 lstat `.claude` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `.claude` must be a non-symlink directory"
                    .to_string(),
            );
        }
        Ok(_) => true,
    };

    if !has_mcp && !has_claude_dir {
        return Ok(false);
    }

    let settings_path = claude_dir.join("settings.json");
    let claude_md_path = claude_dir.join("CLAUDE.md");

    // If `.claude` exists as an empty or unrelated dir without Cortex files and `.mcp.json` is absent, return Ok(false)
    // after verifying neither `settings.json` nor `CLAUDE.md` is a symlink.
    if !has_mcp
        && fs::symlink_metadata(&settings_path)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
        && fs::symlink_metadata(&claude_md_path)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        return Ok(false);
    }

    let mcp_raw = read_regular_utf8_nofollow(&root_mcp, 64 * 1024, ".mcp.json")?;
    let mcp_val: Value = serde_json::from_str(&mcp_raw)
        .map_err(|e| format!("DOC-08 invalid .mcp.json syntax: {e}"))?;
    if mcp_val
        .pointer("/mcpServers/cortex-os/command")
        .and_then(Value::as_str)
        != Some("cortex")
        || mcp_val
            .pointer("/mcpServers/cortex-os/env/CORTEX_EGRESS_MODE")
            .and_then(Value::as_str)
            != Some("cloud_llm")
    {
        return Err(
            "DOC-08 .mcp.json must configure `mcpServers.cortex-os` with `CORTEX_EGRESS_MODE=cloud_llm`"
                .to_string(),
        );
    }

    let settings_raw =
        read_regular_utf8_nofollow(&settings_path, 64 * 1024, ".claude/settings.json")?;
    let settings_val: Value = serde_json::from_str(&settings_raw)
        .map_err(|e| format!("DOC-08 invalid .claude/settings.json syntax: {e}"))?;
    if settings_val
        .pointer("/hooks/UserPromptSubmit/0/hooks/0/command")
        .and_then(Value::as_str)
        != Some("cortex hook-claude user-prompt-submit")
        || settings_val
            .pointer("/hooks/PreToolUse/0/matcher")
            .and_then(Value::as_str)
            != Some("Bash|Edit|Write|MultiEdit|NotebookEdit")
        || settings_val
            .pointer("/hooks/PreToolUse/0/hooks/0/command")
            .and_then(Value::as_str)
            != Some("cortex hook-claude pre-tool-use")
        || settings_val
            .pointer("/hooks/Stop/0/hooks/0/command")
            .and_then(Value::as_str)
            != Some("cortex hook-claude stop")
        || settings_val
            .pointer("/hooks/Stop/0/hooks/0/timeout")
            .and_then(Value::as_u64)
            != Some(20)
    {
        return Err(
            "DOC-08 .claude/settings.json must configure UserPromptSubmit, PreToolUse (`Bash|Edit|Write|MultiEdit|NotebookEdit`), and Stop (`timeout: 20` s)"
                .to_string(),
        );
    }

    let claude_md_raw =
        read_regular_utf8_nofollow(&claude_md_path, 24 * 1024, ".claude/CLAUDE.md")?;
    if claude_md_raw.len() >= 24 * 1024 {
        return Err("DOC-08 .claude/CLAUDE.md must be < 24 KB".to_string());
    }

    Ok(true)
}

/// `DOC-08` Cursor native layout verifier (`[SERAPH-P6-05]`):
/// Validates `.cursor/mcp.json`, `.cursor/rules/cortex-os.mdc` (YAML frontmatter `alwaysApply: true`),
/// and `.cursor/hooks.json` (`version == 1`) via `O_NOFOLLOW`. Returns `Ok(false)` when absent without symlinks.
pub fn verify_cursor_layout(workspace_root: &Path) -> Result<bool, String> {
    let cursor_dir = workspace_root.join(".cursor");
    match fs::symlink_metadata(&cursor_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("DOC-08 lstat `.cursor` failed: {e}")),
        Ok(m) if m.file_type().is_symlink() || !m.file_type().is_dir() => {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `.cursor` must be a non-symlink directory"
                    .to_string(),
            );
        }
        Ok(_) => {}
    }

    let mcp_path = cursor_dir.join("mcp.json");
    let hooks_path = cursor_dir.join("hooks.json");
    let rules_dir = cursor_dir.join("rules");
    let mdc_path = rules_dir.join("cortex-os.mdc");

    if let Ok(rmeta) = fs::symlink_metadata(&rules_dir) {
        if rmeta.file_type().is_symlink() || !rmeta.file_type().is_dir() {
            return Err(
                "POLICY_TAMPER_DETECTED: DOC-08 `.cursor/rules` must be a non-symlink directory"
                    .to_string(),
            );
        }
    }

    if fs::symlink_metadata(&mcp_path)
        .err()
        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
        && fs::symlink_metadata(&hooks_path)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
        && fs::symlink_metadata(&mdc_path)
            .err()
            .is_some_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        return Ok(false);
    }

    let mcp_raw = read_regular_utf8_nofollow(&mcp_path, 64 * 1024, ".cursor/mcp.json")?;
    let mcp_val: Value = serde_json::from_str(&mcp_raw)
        .map_err(|e| format!("DOC-08 invalid .cursor/mcp.json syntax: {e}"))?;
    if mcp_val
        .pointer("/mcpServers/cortex-os/command")
        .and_then(Value::as_str)
        != Some("cortex")
        || mcp_val
            .pointer("/mcpServers/cortex-os/env/CORTEX_EGRESS_MODE")
            .and_then(Value::as_str)
            != Some("cloud_llm")
    {
        return Err(
            "DOC-08 .cursor/mcp.json must configure `mcpServers.cortex-os` with `CORTEX_EGRESS_MODE=cloud_llm`"
                .to_string(),
        );
    }

    let hooks_raw = read_regular_utf8_nofollow(&hooks_path, 64 * 1024, ".cursor/hooks.json")?;
    let hooks_val: Value = serde_json::from_str(&hooks_raw)
        .map_err(|e| format!("DOC-08 invalid .cursor/hooks.json syntax: {e}"))?;
    if hooks_val.get("version").and_then(Value::as_u64) != Some(1)
        || hooks_val
            .pointer("/hooks/beforeShellExecution/0/command")
            .and_then(Value::as_str)
            != Some("cortex hook-cursor before-shell")
        || hooks_val
            .pointer("/hooks/beforeShellExecution/0/failClosed")
            .and_then(Value::as_bool)
            != Some(true)
        || hooks_val
            .pointer("/hooks/stop/0/command")
            .and_then(Value::as_str)
            != Some("cortex hook-cursor stop")
        || hooks_val
            .pointer("/hooks/stop/0/loop_limit")
            .and_then(Value::as_u64)
            != Some(1)
    {
        return Err(
            "DOC-08 .cursor/hooks.json must set `version: 1`, `beforeShellExecution` (`failClosed: true`), and `stop` (`loop_limit: 1`)"
                .to_string(),
        );
    }

    let mdc_raw =
        read_regular_utf8_nofollow(&mdc_path, 24 * 1024, ".cursor/rules/cortex-os.mdc")?;
    if mdc_raw.len() >= 24 * 1024
        || !mdc_raw.starts_with("---\n")
        || !mdc_raw.contains("alwaysApply: true")
    {
        return Err(
            "DOC-08 .cursor/rules/cortex-os.mdc must be < 24 KB and start with MDC YAML frontmatter containing `alwaysApply: true`"
                .to_string(),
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
