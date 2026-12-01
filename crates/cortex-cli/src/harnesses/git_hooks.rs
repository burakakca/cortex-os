//! Managed Git Hooks (`--git-hooks`), Cursor Path-Scoped ADR `.mdc`, and Rule-Authoring
//! `SKILL.md` templates (`GAP-05`, `07-P2`).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{
    HARNESS_O_NONBLOCK, HARNESS_O_NOFOLLOW, ensure_real_dir, read_regular_utf8_nofollow,
    verify_dir_chain_nofollow,
};
use crate::xml_envelope::generate_csprng_nonce_128;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MANAGED_HOOK_MARKER: &str = "# CORTEX-OS MANAGED HOOK";

pub const PRE_COMMIT_SCRIPT: &str = "\
#!/bin/sh
# CORTEX-OS MANAGED HOOK
set -eu
exec cortex ci-check --tier 1 --no-ignore
";

pub const PRE_PUSH_SCRIPT: &str = "\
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

- **New / Draft `PROVISIONAL` ADRs (`docs/adr/**/*.md`) — Never Edit Sealed `HUMAN_VERIFIED` ADRs:** Never modify an already-sealed `HUMAN_VERIFIED` ADR's body or bound frontmatter (`path_globs`, `risk_tags`). Draft a new `docs/adr/ADR-XXXX-<slug>.md` with `epistemic_status: "PROVISIONAL"` until sealed via human `/dev/tty` (`cortex decide` + `cortex adr stamp --staged`). Never fabricate `HUMAN_VERIFIED` or `CONSTITUTIONAL` stamps.
- **Full Supersession vs. Narrow Amendment:** Set `supersedes: [ADR-YYYY]` (and run `cortex adr supersede`) ONLY when replacing an entire prior ADR. For narrow clause amendments, omit `supersedes:`, include a `Relationship to Prior ADRs / Amended Clauses` table, and declare targeted `path_globs` (enabling `1.25x` recall boost) plus `risk_tags`.
- **Single-Axis Atomic Scope & Durable-Contract Hygiene (`one_way_door`):** Call MCP `cortex_steelman_challenge` first, scope each ADR to one `one_way_door` decision axis (never bundle unrelated axes), and keep prose timeless and repo-agnostic (no volatile line numbers, scratch/plan refs, task checklists, or one-off sealing commands).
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

fn refuse_non_regular_hook(path: &Path) -> io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing symlink or non-regular git hook `{}`", path.display()),
        ));
    }
    Ok(())
}

/// Atomically install an executable hook: stage into a CSPRNG `create_new`
/// `O_NOFOLLOW | O_NONBLOCK` temp file in the hook's (ancestor-verified) parent, apply `0o755` on
/// the open descriptor, `sync_all`, then `rename` over `path`. Never truncates or chmods the existing
/// target inode, so a pre-planted hardlink is replaced instead of clobbered.
fn write_executable_hook_nofollow(path: &Path, content: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("git hook path `{}` has no parent directory", path.display()),
            )
        })?;
    ensure_real_dir(parent)?;
    refuse_non_regular_hook(path)?;

    let nonce = generate_csprng_nonce_128()?;
    let tmp_path = parent.join(format!(".cortex-hook-{}.tmp", &nonce[..32.min(nonce.len())]));
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(0o755)
        .custom_flags(HARNESS_O_NOFOLLOW | HARNESS_O_NONBLOCK);
    let staged = opts.open(&tmp_path).and_then(|mut file| {
        file.write_all(content)?;
        file.set_permissions(fs::Permissions::from_mode(0o755))?;
        file.sync_all()
    });
    if let Err(e) = staged {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = refuse_non_regular_hook(path).and_then(|()| fs::rename(&tmp_path, path)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn scratch_dir(label: &str) -> PathBuf {
        let nonce = generate_csprng_nonce_128().expect("nonce");
        let dir = std::env::temp_dir().join(format!("cortex-git-hooks-{label}-{}", &nonce[..16]));
        fs::create_dir_all(&dir).expect("create scratch dir");
        dir
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).expect("metadata").permissions().mode() & 0o777
    }

    #[test]
    fn install_managed_git_hooks_writes_executable_managed_hooks_atomically() {
        let ws = scratch_dir("ok");
        fs::create_dir_all(ws.join(".git").join("hooks")).expect("hooks dir");

        let installed = install_managed_git_hooks(&ws, false).expect("install hooks");
        assert_eq!(installed.len(), 2);
        for hook in &installed {
            let body = fs::read_to_string(hook).expect("read hook");
            assert!(body.contains(MANAGED_HOOK_MARKER));
            assert_eq!(mode_of(hook), 0o755);
        }
        // No staging temp files are left behind.
        let leftovers: Vec<_> = fs::read_dir(ws.join(".git").join("hooks"))
            .expect("read hooks dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        // Re-install over managed hooks without force succeeds.
        install_managed_git_hooks(&ws, false).expect("reinstall managed hooks");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn forced_install_replaces_hardlinked_hook_without_clobbering_victim() {
        let ws = scratch_dir("hardlink");
        let hooks = ws.join(".git").join("hooks");
        fs::create_dir_all(&hooks).expect("hooks dir");
        let victim = ws.join("victim.txt");
        fs::write(&victim, "SENSITIVE_NON_EXEC_DATA").expect("victim");
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).expect("chmod victim");
        fs::hard_link(&victim, hooks.join("pre-commit")).expect("hardlink hook");
        assert_eq!(fs::metadata(&victim).expect("victim meta").nlink(), 2);

        install_managed_git_hooks(&ws, true).expect("forced install");

        assert_eq!(fs::read_to_string(&victim).expect("victim body"), "SENSITIVE_NON_EXEC_DATA");
        assert_eq!(mode_of(&victim), 0o600);
        assert_eq!(fs::metadata(&victim).expect("victim meta").nlink(), 1);
        let hook = hooks.join("pre-commit");
        assert!(fs::read_to_string(&hook).expect("hook body").contains(MANAGED_HOOK_MARKER));
        assert_eq!(mode_of(&hook), 0o755);
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn write_executable_hook_rejects_symlinked_ancestor_and_symlinked_target() {
        let ws = scratch_dir("symlink");
        let real = ws.join("real");
        fs::create_dir_all(real.join("hooks")).expect("real hooks dir");
        std::os::unix::fs::symlink(&real, ws.join("link")).expect("symlink ancestor");

        let err = write_executable_hook_nofollow(&ws.join("link").join("hooks").join("pre-commit"), b"x")
            .expect_err("symlinked ancestor must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(fs::read_dir(real.join("hooks")).expect("read real hooks").next().is_none());

        let target = ws.join("outside.txt");
        fs::write(&target, "keep").expect("outside file");
        let hook = real.join("hooks").join("pre-push");
        std::os::unix::fs::symlink(&target, &hook).expect("symlink hook");
        let err = write_executable_hook_nofollow(&hook, b"x").expect_err("symlinked hook must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read_to_string(&target).expect("outside body"), "keep");
        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn cursor_adr_mdc_stays_under_2kb_and_codifies_sealed_adr_immutability() {
        let mdc = render_cursor_adr_mdc();
        assert!(mdc.len() <= 2048, "CURSOR_ADR_MDC exceeded 2048 bytes: {}", mdc.len());
        assert!(mdc.contains("Never Edit Sealed `HUMAN_VERIFIED` ADRs"));
        assert!(mdc.contains("Narrow Amendment"));
        assert!(mdc.contains("supersedes: [ADR-YYYY]"));
        assert!(mdc.contains("Relationship to Prior ADRs / Amended Clauses"));
        assert!(mdc.contains("path_globs"));
        assert!(mdc.contains("risk_tags"));
        assert!(mdc.contains("Durable-Contract Hygiene"));
        assert!(!mdc.contains("New / Edited ADRs"));
    }
}
