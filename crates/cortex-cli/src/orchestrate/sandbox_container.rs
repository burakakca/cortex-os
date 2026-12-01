//! Dagger `container-use` (`.container-use/environment.json`) Trusted Base Loader & `0400`
//! Staging (`EP-06`, `AC-06.1`, `#66`).
//!
//! Strictly reads `.container-use/environment.json` from committed Git `<task_base>` (`git show`),
//! NEVER falling back to untracked or modified working-tree files.

#![forbid(unsafe_code)]

use super::runners::OrchestrateRunnerKind;
use super::sandbox_srt::StagedReadOnlyFile;
use crate::doctor::validate_container_use_env_json_str;
use crate::exit_codes::{CORTEX_ERR_SANDBOX_UNAVAILABLE, POLICY_TAMPER_DETECTED};
use std::path::Path;
use std::process::Command;

/// Embedded canonical `.container-use/environment.json` with full 5-harness, `policy.lock.json`,
/// nested `.cortex`, and `/home/agent/{.gemini,.config/opencode,.pi}` read-only lockdown (`#66`).
pub const CANONICAL_CONTAINER_USE_ENV_JSON: &str = r#"{
  "workdir": "/workdir",
  "base_image": "cgr.dev/chainguard/wolfi-base:latest",
  "setup_commands": [
    "apk add --no-cache git ca-certificates nodejs npm",
    "id -u agent >/dev/null 2>&1 || adduser -D -u 1000 agent"
  ],
  "install_commands": [
    "find /workdir -mindepth 1 -maxdepth 1 ! -name '.git' ! -name '.cortex' ! -name '_cortex' ! -name '_genesis' ! -name '.agents' ! -name '.agent' ! -name '_agents' ! -name '_agent' ! -name '.antigravity-plugin' ! -name '.gemini-plugin' ! -name '.claude-plugin' ! -name '.gemini' ! -name 'gemini-extension.json' ! -name 'GEMINI.md' ! -name 'AGENTS.md' ! -name 'CLAUDE.md' ! -name '.mcp.json' ! -name '.claude' ! -name '.cursor' ! -name '.opencode' ! -name 'opencode.json' ! -name 'opencode.jsonc' ! -name '.pi' ! -name '.github' ! -name '.container-use' ! -name '.srt-settings.json' ! -name '.cortex-pack' ! -name '*.cortex-pack' ! -name 'toolchains.lock.json' ! -name 'policy.lock.json' ! -name '.env*' -exec chown -Rh agent:agent {} +",
    "chown root:root /workdir && chmod 0755 /workdir",
    "for p in .git .cortex .cortex/rules _cortex/decisions _genesis .agents .agent _agents _agent .antigravity-plugin .gemini-plugin .claude-plugin .gemini gemini-extension.json GEMINI.md AGENTS.md CLAUDE.md .mcp.json .claude .cursor .opencode opencode.json opencode.jsonc .pi .github .github/workflows .github/workflows/cortex-ci.yml .container-use .srt-settings.json profiles/.srt-settings.json profiles/scip-macos-seatbelt.sb scripts/cortex-scip-linux-sandbox.sh scripts/cortex-orchestrate-guard.sh scripts/cortex-toolchain-install.sh .cortex-pack toolchains.lock.json policy.lock.json; do [ -e \"/workdir/$p\" ] && chown -Rh root:root \"/workdir/$p\" && chmod -R a-w \"/workdir/$p\" || true; done; for p in /workdir/*.cortex-pack; do [ -e \"$p\" ] && chown -Rh root:root \"$p\" && chmod -R a-w \"$p\" || true; done",
    "find /workdir -mindepth 1 \\( -name '.cortex' -o -name '.agents' -o -name '.agent' -o -name '_agents' -o -name '_agent' -o -name '.antigravity-plugin' -o -name '.gemini-plugin' -o -name '.claude-plugin' -o -name '.gemini' -o -name '.claude' -o -name '.cursor' -o -name '.opencode' -o -name 'opencode.json' -o -name 'opencode.jsonc' -o -name '.pi' -o -name 'gemini-extension.json' -o -name 'GEMINI.md' -o -name 'AGENTS.md' -o -name 'CLAUDE.md' -o -name '.mcp.json' -o -name '.container-use' -o -name '.srt-settings.json' -o -name 'scip-macos-seatbelt.sb' -o -name 'cortex-scip-linux-sandbox.sh' -o -name 'cortex-orchestrate-guard.sh' -o -name 'cortex-toolchain-install.sh' -o -name 'cortex-ci.yml' -o -name 'toolchains.lock.json' -o -name 'policy.lock.json' -o -name '.cortex-pack' -o -name '*.cortex-pack' -o -name '.env' -o -name '.env.*' \\) -exec chown -Rh root:root {} + -exec chmod -R a-w {} +",
    "find /workdir -mindepth 1 \\( -name '.env' -o \\( -name '.env.*' ! -name '.env.example' ! -name '.env.sample' ! -name '.env.template' ! -name '.env.dist' \\) \\) -exec chown -Rh root:root {} + -exec chmod -R 000 {} + && ( [ ! -e /workdir/.git/cortex ] || ( chown -Rh root:root /workdir/.git/cortex && chmod -R 000 /workdir/.git/cortex ) )",
    "mkdir -p /home/agent/.gemini /home/agent/.config/opencode /home/agent/.pi && chown -Rh root:root /home/agent/.gemini /home/agent/.config/opencode /home/agent/.pi && chmod 0500 /home/agent/.gemini /home/agent/.config/opencode /home/agent/.pi"
  ],
  "env": [
    "CORTEX_SUBAGENT_HARNESS=container-use",
    "CORTEX_PROTECTED_RO_PATHS=.git:.cortex:_cortex/decisions:_genesis:.agents:.claude:.cursor:.opencode:opencode.json:opencode.jsonc:.pi:.gemini:GEMINI.md:AGENTS.md:CLAUDE.md:.mcp.json:.github:.github/workflows/cortex-ci.yml:profiles/.srt-settings.json:profiles/scip-macos-seatbelt.sb:scripts/cortex-scip-linux-sandbox.sh:scripts/cortex-orchestrate-guard.sh:scripts/cortex-toolchain-install.sh:.cortex-pack:*.cortex-pack:toolchains.lock.json:policy.lock.json:.container-use:.srt-settings.json:.env:/home/agent/.gemini:/home/agent/.config/opencode:/home/agent/.pi",
    "HOME=/home/agent"
  ]
}
"#;

pub(crate) fn load_trusted_container_use_env_bytes(
    workspace: &Path,
    task_base_oid: &str,
) -> Result<Vec<u8>, (u8, String)> {
    let spec = format!("{task_base_oid}:.container-use/environment.json");
    let show = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["show", &spec])
        .output()
        .map_err(|e| {
            (
                CORTEX_ERR_SANDBOX_UNAVAILABLE,
                format!("CORTEX_ERR_SANDBOX_UNAVAILABLE: failed invoking `git show {spec}`: {e}"),
            )
        })?;
    if !show.status.success() {
        return Err((
            CORTEX_ERR_SANDBOX_UNAVAILABLE,
            format!(
                "CORTEX_ERR_SANDBOX_UNAVAILABLE: committed `.container-use/environment.json` missing at `{spec}` (working-tree fallback forbidden)"
            ),
        ));
    }
    let raw_json = String::from_utf8(show.stdout).map_err(|_| {
        (
            POLICY_TAMPER_DETECTED,
            "POLICY_TAMPER_DETECTED: non-UTF-8 `.container-use/environment.json`".to_string(),
        )
    })?;

    validate_container_use_env_json_str(&raw_json).map_err(|e| {
        (
            POLICY_TAMPER_DETECTED,
            format!("POLICY_TAMPER_DETECTED: {e}"),
        )
    })?;
    Ok(raw_json.into_bytes())
}

pub(crate) fn stage_container_use_env_if_needed(
    runner_kind: OrchestrateRunnerKind,
    workspace: &Path,
    task_base_oid: &str,
    canon_run_dir: &Path,
) -> Result<Option<StagedReadOnlyFile>, (u8, String)> {
    if runner_kind != OrchestrateRunnerKind::ContainerUse {
        return Ok(None);
    }
    let cu_bytes = load_trusted_container_use_env_bytes(workspace, task_base_oid)?;
    let staged =
        StagedReadOnlyFile::stage_0400_in_run_dir(canon_run_dir, "cortex-cu-env", &cu_bytes)?;
    Ok(Some(staged))
}
