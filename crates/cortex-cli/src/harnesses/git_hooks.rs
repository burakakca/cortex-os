//! Managed Git Hooks (`--git-hooks`), Cursor Path-Scoped ADR `.mdc`, and Rule-Authoring
//! `SKILL.md` templates (`GAP-05`, `07-P2`).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{
    HARNESS_O_NOFOLLOW, ensure_real_dir, read_regular_utf8_nofollow, verify_dir_chain_nofollow,
};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MANAGED_HOOK_MARKER: &str = "# CORTEX-OS MANAGED HOOK";

const PRE_COMMIT_SCRIPT: &str = "\
#!/bin/sh
# CORTEX-OS MANAGED HOOK
set -eu
exec cortex ci-check --tier 1 --no-ignore
";

const PRE_PUSH_SCRIPT: &str = "\
#!/bin/sh
# CORTEX-OS MANAGED HOOK
set -eu
cortex adr audit || true
exec cortex ci-check --tier 1 --no-ignore
";

pub const CURSOR_ADR_MDC: &str = r#"---
description: CORTEX-OS ADR & Route-Guard Review Guidance
globs:
  - docs/adr/**/*.md
  - "*routes*"
  - "**/route.*"
alwaysApply: false
---

# ADR & Route-Boundary Governance

- **New / Edited ADRs (`docs/adr/**/*.md`):** Keep `epistemic_status: "PROVISIONAL"` until sealed by human `/dev/tty` verification (`cortex decide` + `cortex adr stamp --staged`). Never fabricate `HUMAN_VERIFIED` or `CONSTITUTIONAL` stamps.
- **Irreversible Decisions (`one_way_door`):** Run `cortex_steelman_challenge` via MCP before finalizing schema, auth, cryptography, or multi-tenancy ADRs.
- **Route & Auth Handlers (`*routes*`, `**/route.*`):** Preserve session/tenant auth guards and parameterized queries; never trust client-supplied `tenant_id`. Run `cortex ci-check --tier 1 --no-ignore` to verify AST invariants cleanly.
"#;

pub const RULE_AUTHORING_SKILL_MD: &str = r#"---
name: cortex-rule-authoring
description: Safe workflow for authoring, acceptance-testing, and linting CORTEX-OS ast-grep policy rules using cortex synthesize-rule --no-stage and cortex rules lint without inline suppressions.
---

# CORTEX-OS AST Policy Rule Authoring

## 1. Synthesize & Acceptance-Test Without Mutating State
- Generate and validate candidate rules with blind dual-agent fixtures (`must_catch` + `must_pass`) before touching `.cortex/rules/`:
  ```sh
  cortex synthesize-rule --no-stage --lang typescript --title "<TITLE>" --body "<NORM>"
  ```
- Every rule must include at least one concrete `must_catch` violation fixture and non-trivial `must_pass` safe patterns so false positives stay `< 5%`.

## 2. Lint Rules Statically
- Validate YAML syntax, schema fields (`id`, `language`, `severity`, `message`, `rule`), and non-empty patterns before committing:
  ```sh
  cortex rules lint
  ```

## 3. Human `/dev/tty` Approval Gate
- Staging a rule into `.cortex/rules/` requires an explicit human terminal without `CORTEX_ORIGIN_TRACE_ID` (`SelfCorroborationForbidden`).
- Never insert inline suppression workarounds (`EXIT 79` / `80`); fix the underlying AST pattern or source code cleanly.
"#;

fn write_executable_hook_nofollow(path: &Path, content: &[u8]) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing symlink or non-regular git hook `{}`", path.display()),
        ));
    }
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .truncate(true)
        .mode(0o755)
        .custom_flags(HARNESS_O_NOFOLLOW);
    let mut file = opts.open(path)?;
    file.write_all(content)?;
    file.sync_all()?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

/// Install managed `pre-commit` and `pre-push` hooks under `<workspace_root>/.git/hooks` (`0o755`,
/// `O_NOFOLLOW`). Refuses overwriting existing custom hooks lacking [`MANAGED_HOOK_MARKER`] unless
/// `force == true` (`ErrorKind::AlreadyExists`).
pub fn install_managed_git_hooks(workspace_root: &Path, force: bool) -> io::Result<Vec<PathBuf>> {
    match verify_dir_chain_nofollow(workspace_root, &[".git"]) {
        Ok(true) => {}
        Ok(false) => {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!(".git directory not found under `{}`", workspace_root.display()),
            ));
        }
        Err(msg) => {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        }
    }

    match verify_dir_chain_nofollow(workspace_root, &[".git", "hooks"]) {
        Ok(true) => {}
        Ok(false) => {
            ensure_real_dir(&workspace_root.join(".git").join("hooks"))?;
        }
        Err(msg) => {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        }
    }

    let hooks_dir = workspace_root.join(".git").join("hooks");
    let specs = [
        ("pre-commit", PRE_COMMIT_SCRIPT),
        ("pre-push", PRE_PUSH_SCRIPT),
    ];

    // Pre-flight check all targets before writing so partial installs don't leave inconsistent state.
    for (name, _) in &specs {
        let hook_path = hooks_dir.join(name);
        match fs::symlink_metadata(&hook_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing symlink or non-regular hook `{}`", hook_path.display()),
                ));
            }
            Ok(_) if !force => {
                let existing = read_regular_utf8_nofollow(&hook_path, 256 * 1024, name)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                if !existing.contains(MANAGED_HOOK_MARKER) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "custom git hook `{}` lacks `{MANAGED_HOOK_MARKER}`; pass force=true to overwrite",
                            hook_path.display()
                        ),
                    ));
                }
            }
            Ok(_) => {}
        }
    }

    let mut installed = Vec::with_capacity(specs.len());
    for (name, script) in &specs {
        let hook_path = hooks_dir.join(name);
        write_executable_hook_nofollow(&hook_path, script.as_bytes())?;
        installed.push(hook_path);
    }
    Ok(installed)
}

/// Render Cursor path-scoped ADR & route-guard `.mdc` guidance (`<= 2 KB`).
pub const fn render_cursor_adr_mdc() -> &'static str {
    CURSOR_ADR_MDC
}

/// Render progressive-disclosure `SKILL.md` for safe AST rule authoring (`cortex synthesize-rule --no-stage`
/// & `cortex rules lint`).
pub const fn render_rule_authoring_skill_md() -> &'static str {
    RULE_AUTHORING_SKILL_MD
}
