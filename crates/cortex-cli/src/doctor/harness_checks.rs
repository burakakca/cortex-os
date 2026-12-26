//! `DOC-08` Multi-Harness Layout, `PATH` Binary Discovery (`GAP-01`), Fail-Closed Egress,
//! and Runtime Hook Self-Test Auditor (`D12`, `D13`).

#![forbid(unsafe_code)]

use crate::bootstrap::{
    verify_antigravity_plugin_layout, verify_claude_code_layout, verify_cursor_layout,
    verify_gemini_cli_layout, verify_opencode_layout, verify_pi_layout,
};
use crate::doctor::env_checks::find_binary_in_path;
use crate::doctor::{DoctorCheckResult, DoctorOptions};
use crate::exit_codes::CanonicalExitCode;
use crate::harnesses::opencode::run_hook_opencode_self_test;
use crate::harnesses::pi::run_hook_pi_self_test;
use crate::hook_agy::run_hook_agy_self_test;
use crate::hook_claude::run_hook_claude_self_test;
use crate::hook_cursor::run_hook_cursor_self_test;
use crate::hook_gemini::run_hook_gemini_self_test;
use crate::ipc::resolve_client_egress_mode;

#[derive(Debug, Clone)]
pub struct Doc08HarnessSummary {
    pub default_egress: String,
    pub antigravity_plugin: String,
    pub gemini_cli: String,
    pub claude_code: String,
    pub cursor: String,
    pub opencode: String,
    pub pi: String,
    pub check: DoctorCheckResult,
}

fn eval_layout_result(
    res: Result<bool, String>,
    key: &str,
    remediation_msg: &str,
    ok: &mut bool,
    parts: &mut Vec<String>,
    remediation: &mut Option<String>,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> String {
    match res {
        Ok(true) => {
            parts.push(format!("{key}=verified"));
            "verified".to_string()
        }
        Ok(false) => {
            parts.push(format!("{key}=absent"));
            "absent".to_string()
        }
        Err(err) => {
            *ok = false;
            let code = if err.contains("POLICY_TAMPER_DETECTED") {
                CanonicalExitCode::PolicyTamperDetected
            } else {
                CanonicalExitCode::ShallowRepoOrUsage
            };
            parts.push(err.clone());
            if remediation.is_none() {
                *remediation = Some(remediation_msg.to_string());
            }
            if first_failure.is_none() {
                *first_failure = Some((code, err));
            }
            "invalid".to_string()
        }
    }
}

fn is_standard_system_bin_dir(bin_path: &std::path::Path) -> bool {
    let Some(parent) = bin_path.parent().and_then(|p| p.to_str()) else {
        return false;
    };
    matches!(
        parent,
        "/usr/bin" | "/bin" | "/usr/local/bin" | "/opt/homebrew/bin"
    )
}

fn workspace_mcp_uses_unpinned_bare_cortex(workspace: &std::path::Path) -> bool {
    for rel in [
        ".agents/plugins/cortex-os/mcp_config.json",
        ".mcp.json",
        ".cursor/mcp.json",
        ".pi/mcp.json",
    ] {
        let path = workspace.join(rel);
        if let Ok(raw) = crate::harnesses::io_safe::read_regular_utf8_nofollow(&path, 128 * 1024, rel)
            && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
            && val
                .pointer("/mcpServers/cortex-os/command")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|cmd| cmd.trim() == "cortex")
        {
            return true;
        }
    }
    false
}

pub(crate) fn run_doc08_harness_checks(
    opts: &DoctorOptions,
    first_failure: &mut Option<(CanonicalExitCode, String)>,
) -> Doc08HarnessSummary {
    let mut ok = true;
    let mut parts = Vec::new();
    let mut remediation = None;
    let mut record = |code: CanonicalExitCode, msg: String| {
        if first_failure.is_none() {
            *first_failure = Some((code, msg));
        }
    };

    // 1. Check `cortex` binary presence in `PATH` (`GAP-01` advisory check preserving read-only & CI compatibility).
    match find_binary_in_path("cortex") {
        Some(bin_path) => {
            parts.push(format!("cortex_bin={}", bin_path.display()));
            if !is_standard_system_bin_dir(&bin_path)
                && workspace_mcp_uses_unpinned_bare_cortex(&opts.workspace)
            {
                parts.push("mcp_bin_pin=advisory_unpinned(use_pin_bin)".to_string());
                remediation = Some(format!(
                    "Workspace MCP config invokes bare `cortex` while binary sits outside standard system PATH (`{}`); run `/dev/tty` `cortex init --target <harness> --pin-bin \"{}\"` (harness: antigravity|claude|cursor|opencode|pi|all) if IDE/GUI hosts fail to launch the MCP server",
                    bin_path.display(),
                    bin_path.display()
                ));
            }
        }
        None => {
            parts.push("cortex_bin=not_in_path(advisory_use_pin_bin_or_install)".to_string());
            remediation = Some(
                "Install `cortex` into `~/.local/bin/cortex` (or run `/dev/tty` `cortex init --target <harness> --pin-bin \"<abs_path>\"`) so IDE/CLI hooks never fail with exit 127"
                    .to_string(),
            );
        }
    }

    // 2. Fail-closed `"cloud_llm"` egress check.
    let default_egress = resolve_client_egress_mode(None, false).to_string();
    let unverified_local = resolve_client_egress_mode(Some("strictly_local"), false);
    let unknown_egress = resolve_client_egress_mode(Some("invalid_mode"), true);
    if default_egress != "cloud_llm"
        || unverified_local != "cloud_llm"
        || unknown_egress != "cloud_llm"
    {
        ok = false;
        let msg = "DOC-08 failed: fail-closed egress fallback did not resolve to `cloud_llm`".to_string();
        parts.push(msg.clone());
        record(CanonicalExitCode::PolicyTamperDetected, msg);
    } else {
        parts.push("fail_closed_egress=cloud_llm".to_string());
    }

    // 3. All 6 harness hook runtime self-tests (`0` SQLite/model opens).
    type HarnessSelfTestFn = fn() -> Result<(), String>;
    let self_tests: [(&str, HarnessSelfTestFn); 6] = [
        ("hook_agy", run_hook_agy_self_test),
        ("hook_gemini", run_hook_gemini_self_test),
        ("hook_claude", run_hook_claude_self_test),
        ("hook_cursor", run_hook_cursor_self_test),
        ("hook_opencode", run_hook_opencode_self_test),
        ("hook_pi", run_hook_pi_self_test),
    ];
    for (name, runner) in self_tests {
        match runner() {
            Ok(()) => parts.push(format!("{name}_self_test=ok")),
            Err(err) => {
                ok = false;
                let msg = format!("DOC-08 {name} self-test failed: {err}");
                parts.push(msg.clone());
                remediation = Some(format!("Inspect `{name}` runtime self-test integrity"));
                record(CanonicalExitCode::PolicyTamperDetected, msg);
            }
        }
    }

    // 4. All 6 `DOC-08` `O_NOFOLLOW` harness layout verifiers.
    let antigravity_plugin = eval_layout_result(
        verify_antigravity_plugin_layout(&opts.workspace),
        "antigravity_plugin",
        "Run `cortex init --target antigravity` (`hooks.json` must sit at `.agents/plugins/cortex-os/hooks.json`)",
        &mut ok,
        &mut parts,
        &mut remediation,
        first_failure,
    );
    let gemini_cli = eval_layout_result(
        verify_gemini_cli_layout(&opts.workspace),
        "gemini_cli",
        "Run `cortex init --target gemini-legacy` and ensure `.gemini/settings.json` has no duplicate extension hooks",
        &mut ok,
        &mut parts,
        &mut remediation,
        first_failure,
    );
    let claude_code = eval_layout_result(
        verify_claude_code_layout(&opts.workspace),
        "claude_code",
        "Run `cortex init --target claude` and verify `.mcp.json` & `.claude/settings.json`",
        &mut ok,
        &mut parts,
        &mut remediation,
        first_failure,
    );
    let cursor = eval_layout_result(
        verify_cursor_layout(&opts.workspace),
        "cursor",
        "Run `cortex init --target cursor` and verify `.cursor/{mcp.json,hooks.json,rules/cortex-os.mdc}`",
        &mut ok,
        &mut parts,
        &mut remediation,
        first_failure,
    );
    let opencode = eval_layout_result(
        verify_opencode_layout(&opts.workspace),
        "opencode",
        "Re-generate OpenCode files (`opencode.json` & `.opencode/plugins/cortex-os.ts`) via `cortex init --target opencode`",
        &mut ok,
        &mut parts,
        &mut remediation,
        first_failure,
    );
    let pi = eval_layout_result(
        verify_pi_layout(&opts.workspace),
        "pi",
        "Re-generate Pi files (`.pi/mcp.json` & `.pi/extensions/cortex-os.ts`) via `cortex init --target pi`",
        &mut ok,
        &mut parts,
        &mut remediation,
        first_failure,
    );

    Doc08HarnessSummary {
        default_egress,
        antigravity_plugin,
        gemini_cli,
        claude_code,
        cursor,
        opencode,
        pi,
        check: DoctorCheckResult {
            id: "DOC-08".to_string(),
            title: "Multi-Harness Native Layouts, PATH Binary, Egress Fail-Closed & Hook Self-Tests".to_string(),
            status: if ok { "ok" } else { "failed" }.to_string(),
            detail: parts.join("; "),
            remediation,
        },
    }
}
