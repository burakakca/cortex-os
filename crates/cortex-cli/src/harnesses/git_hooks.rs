//! Managed Git Hooks (`--git-hooks`), Cursor Path-Scoped ADR `.mdc`, and Rule-Authoring
//! `SKILL.md` templates (`GAP-05`, `07-P2`).

#![forbid(unsafe_code)]

use crate::harnesses::io_safe::{
    HARNESS_O_NOFOLLOW, HARNESS_O_NONBLOCK, ensure_real_dir,
};
use crate::xml_envelope::generate_csprng_nonce_128;
use cortex_core::fs_safe::{
    is_macos_os_root_symlink, open_read_nofollow, read_to_string_nofollow,
};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const MANAGED_HOOK_MARKER: &str = "# CORTEX-OS MANAGED HOOK";

/// Canonical workstation-local managed Git hook relative paths and embedded templates (`ADR-0023`).
pub(crate) const CANONICAL_MANAGED_GIT_HOOKS: &[(&str, &str)] = &[
    (".git/hooks/pre-commit", PRE_COMMIT_SCRIPT),
    (".git/hooks/pre-push", PRE_PUSH_SCRIPT),
];

const MAX_GIT_POINTER_FILE_BYTES: usize = 4096;
const MAX_GIT_CONFIG_BYTES: usize = 65536;
const MAX_GIT_HOOK_BYTES: usize = 256 * 1024;

/// Observed on-disk state of a single workstation-local Git hook (`ADR-0023` §2–§4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocalGitHookState {
    /// Workspace is not a Git repository or the hook file does not exist on disk.
    Absent,
    /// Regular non-symlink hook file containing [`MANAGED_HOOK_MARKER`].
    Managed { path: PathBuf, bytes: Vec<u8> },
    /// Regular non-symlink foreign/custom hook file lacking [`MANAGED_HOOK_MARKER`].
    Foreign { path: PathBuf },
}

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
if [ -e _cortex/adr.lock ] || [ -L _cortex/adr.lock ]; then
  cortex adr audit
fi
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

- **New / Draft `PROVISIONAL` ADRs (`docs/adr/**/*.md`) — Never Edit Sealed `HUMAN_VERIFIED` ADRs:** Never modify an already-sealed `HUMAN_VERIFIED` ADR's body or bound frontmatter (`path_globs`, `risk_tags`). Draft a new `docs/adr/ADR-YYYYMMDD-<6HEX>-<slug>.md` using `suggested_adr_uid` from `cortex_steelman_challenge` (or read-only `cortex adr new-id`) with `epistemic_status: "PROVISIONAL"` until sealed via human `/dev/tty` (`cortex decide` + `cortex adr stamp --staged --db ~/.cortex/cortex.sqlite`). Never fabricate `HUMAN_VERIFIED` or `CONSTITUTIONAL` stamps.
- **Full Supersession vs. Narrow Amendment:** Set `supersedes: [ADR-YYYY]` (`cortex adr supersede`) ONLY when replacing an entire prior ADR. For narrow clause amendments, omit `supersedes:`, set `amends: [ADR-YYYY]` (`cortex adr amend`, mutually exclusive with `supersedes:`), add a `Relationship to Prior ADRs / Amended Clauses` table, and set `path_globs` (`1.25x` boost), `risk_tags`, and optional `assumptions`/`revisit_if`/`exclude_path_globs`/`verified_by`. Hand off `/dev/tty` `cortex adr review` for `_cortex/adr_lifecycle.json` updates.
- **Single-Axis Atomic Scope & Durable-Contract Hygiene (`one_way_door`):** Call MCP `cortex_steelman_challenge` first, scope each ADR to one `one_way_door` decision axis (never bundle unrelated axes), and keep prose timeless and repo-agnostic (no volatile line numbers, scratch/plan refs, task checklists, or one-off sealing commands). Run read-only `cortex adr lint docs/adr` and `cortex adr health` to verify schema, citations, and codebase drift before stopping for human approval.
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

fn policy_tamper_err(msg: impl Into<String>) -> io::Error {
    let raw = msg.into();
    let prefixed = if raw.contains("POLICY_TAMPER_DETECTED") {
        raw
    } else {
        format!("POLICY_TAMPER_DETECTED: {raw}")
    };
    io::Error::new(io::ErrorKind::PermissionDenied, prefixed)
}

fn verify_existing_dir_component_nofollow(path: &Path, label: &str) -> io::Result<()> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        policy_tamper_err(format!(
            "{label} component `{}` is missing or unreadable: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        if is_macos_os_root_symlink(path) {
            return Ok(());
        }
        return Err(policy_tamper_err(format!(
            "{label} traverses symlink `{}`",
            path.display()
        )));
    }
    if !meta.is_dir() {
        return Err(policy_tamper_err(format!(
            "{label} component `{}` is not a real directory",
            path.display()
        )));
    }
    Ok(())
}

/// Walk `target` (optionally relative to `base`) component-by-component via `lstat`, verifying
/// every traversed and resulting directory is a real non-symlink directory and returning a clean
/// path with zero `..`/`.` segments (`ADR-0023` §4).
fn resolve_dir_nofollow_strict(
    base: Option<&Path>,
    target: &Path,
    label: &str,
) -> io::Result<PathBuf> {
    if target.as_os_str().is_empty() || target.to_string_lossy().contains('\0') {
        return Err(policy_tamper_err(format!("{label} path is empty or contains NUL")));
    }
    let mut cur = PathBuf::new();
    let walk_into = |cur: &mut PathBuf, p: &Path| -> io::Result<()> {
        for comp in p.components() {
            match comp {
                Component::Prefix(pref) => cur.push(pref.as_os_str()),
                Component::RootDir => cur.push(comp.as_os_str()),
                Component::CurDir => {}
                Component::ParentDir => {
                    if cur.as_os_str().is_empty() || *cur == *Path::new("/") {
                        return Err(policy_tamper_err(format!(
                            "{label} escapes filesystem root"
                        )));
                    }
                    verify_existing_dir_component_nofollow(cur, label)?;
                    if !cur.pop() || cur.as_os_str().is_empty() {
                        return Err(policy_tamper_err(format!(
                            "{label} escapes filesystem root"
                        )));
                    }
                }
                Component::Normal(seg) => {
                    cur.push(seg);
                    verify_existing_dir_component_nofollow(cur, label)?;
                }
            }
        }
        Ok(())
    };

    if !target.is_absolute() {
        let base_dir = base.ok_or_else(|| {
            policy_tamper_err(format!("relative {label} missing base directory"))
        })?;
        let abs_base = if base_dir.is_absolute() {
            base_dir.to_path_buf()
        } else {
            std::env::current_dir()?.join(base_dir)
        };
        walk_into(&mut cur, &abs_base)?;
    }
    walk_into(&mut cur, target)?;
    if cur.as_os_str().is_empty() {
        return Err(policy_tamper_err(format!("{label} resolved to empty path")));
    }
    verify_existing_dir_component_nofollow(&cur, label)?;
    Ok(cur)
}

fn verify_optional_real_hooks_dir(hooks_dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(hooks_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => Err(policy_tamper_err(
            format!(
                "git hooks directory `{}` must be a real non-symlink directory",
                hooks_dir.display()
            ),
        )),
        Ok(_) => Ok(()),
    }
}

fn parse_core_worktree_value(cfg_raw: &str) -> Option<&str> {
    let mut in_core = false;
    for raw_line in cfg_raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            in_core = sec.eq_ignore_ascii_case("core");
            continue;
        }
        if in_core
            && let Some(val) = line
                .strip_prefix("worktree")
                .and_then(|rest| rest.trim_start().strip_prefix('='))
        {
            let trimmed = val.trim();
            let unquoted = trimmed
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(trimmed);
            return Some(unquoted);
        }
    }
    None
}

fn verify_submodule_gitdir_binding(
    canon_ws: &Path,
    canon_git_dir: &Path,
) -> io::Result<()> {
    let is_under_ancestor_modules = canon_ws.ancestors().skip(1).any(|anc| {
        let anc_dot_git = anc.join(".git");
        let Ok(anc_meta) = fs::symlink_metadata(&anc_dot_git) else {
            return false;
        };
        if anc_meta.file_type().is_symlink() || !anc_meta.is_dir() {
            return false;
        }
        fs::canonicalize(anc_dot_git.join("modules"))
            .is_ok_and(|mods| canon_git_dir.starts_with(&mods) && canon_git_dir != mods)
    });
    if !is_under_ancestor_modules {
        return Err(policy_tamper_err(
            "cross-repo gitdir redirection rejected (missing worktree back-pointer and outside ancestor .git/modules)",
        ));
    }
    let cfg_path = canon_git_dir.join("config");
    let cfg_meta = fs::symlink_metadata(&cfg_path)
        .map_err(|_| policy_tamper_err("missing submodule config for gitdir verification"))?;
    if cfg_meta.file_type().is_symlink() || !cfg_meta.is_file() {
        return Err(policy_tamper_err("submodule config must be a regular non-symlink file"));
    }
    let cfg_raw = read_to_string_nofollow(&cfg_path, MAX_GIT_CONFIG_BYTES)
        .map_err(|e| policy_tamper_err(format!("failed reading submodule config: {e}")))?;
    let wt_raw = parse_core_worktree_value(&cfg_raw).ok_or_else(|| {
        policy_tamper_err("unanchored gitdir redirection rejected (missing [core].worktree)")
    })?;
    let wt_joined = if Path::new(wt_raw).is_absolute() {
        PathBuf::from(wt_raw)
    } else {
        canon_git_dir.join(wt_raw)
    };
    let canon_wt = fs::canonicalize(wt_joined).map_err(|e| {
        policy_tamper_err(format!("failed verifying submodule worktree binding: {e}"))
    })?;
    if canon_wt != canon_ws {
        return Err(policy_tamper_err("cross-repo submodule worktree mismatch rejected"));
    }
    Ok(())
}

fn verify_common_git_dir_layout_nofollow(common_dir: &Path) -> io::Result<()> {
    let head = common_dir.join("HEAD");
    let head_ok = fs::symlink_metadata(&head)
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());
    let objects_ok = fs::symlink_metadata(common_dir.join("objects"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir());
    let config_ok = fs::symlink_metadata(common_dir.join("config"))
        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());
    if !head_ok || (!objects_ok && !config_ok) {
        return Err(policy_tamper_err(format!(
            "resolved common git dir `{}` failed non-symlink repository layout validation",
            common_dir.display()
        )));
    }
    Ok(())
}

/// Resolve the repository's hooks directory strictly without following symlinks (`ADR-0023` §4):
///
/// - `.git` absent -> `Ok(None)`.
/// - `.git` real directory -> verifies optional `.git/hooks` is non-symlink dir, returns `Ok(Some(<ws>/.git/hooks))`.
/// - `.git` regular file (linked `git worktree` or submodule) -> reads `gitdir:` + back-pointer +
///   optional `commondir` via `O_NOFOLLOW | O_NONBLOCK`, rejects symlinks / traversal / cross-repo
///   redirection fail-closed (`PermissionDenied` + `POLICY_TAMPER_DETECTED`), and NEVER honors
///   arbitrary `core.hooksPath` values.
pub(crate) fn resolve_git_hooks_dir_nofollow(workspace_root: &Path) -> io::Result<Option<PathBuf>> {
    let dot_git = workspace_root.join(".git");
    let meta = match fs::symlink_metadata(&dot_git) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() {
        return Err(policy_tamper_err(format!(
            "`.git` must not be a symlink (`{}`)",
            dot_git.display()
        )));
    }
    if meta.is_dir() {
        let hooks_dir = dot_git.join("hooks");
        verify_optional_real_hooks_dir(&hooks_dir)?;
        return Ok(Some(hooks_dir));
    }
    if !meta.is_file() {
        return Err(policy_tamper_err(format!(
            "`.git` must be a real directory or regular gitfile (`{}`)",
            dot_git.display()
        )));
    }

    let raw_gitfile = read_to_string_nofollow(&dot_git, MAX_GIT_POINTER_FILE_BYTES)
        .map_err(|e| policy_tamper_err(format!("failed reading `.git` gitfile: {e}")))?;
    let gitdir_raw = raw_gitfile
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("gitdir:"))
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0'))
        .ok_or_else(|| policy_tamper_err("invalid `.git` gitdir file"))?;

    let worktree_gitdir =
        resolve_dir_nofollow_strict(Some(workspace_root), Path::new(gitdir_raw), "worktree gitdir")?;
    let canon_gitdir = fs::canonicalize(&worktree_gitdir)?;
    let canon_dot_git = fs::canonicalize(&dot_git)?;
    let canon_ws = fs::canonicalize(workspace_root)?;

    let back_pointer = worktree_gitdir.join("gitdir");
    match fs::symlink_metadata(&back_pointer) {
        Ok(bp_meta) => {
            if bp_meta.file_type().is_symlink() || !bp_meta.is_file() {
                return Err(policy_tamper_err(
                    "worktree gitdir back-pointer must be a regular non-symlink file",
                ));
            }
            let bp_raw = read_to_string_nofollow(&back_pointer, MAX_GIT_POINTER_FILE_BYTES)
                .map_err(|e| policy_tamper_err(format!("failed reading worktree back-pointer: {e}")))?;
            let bp_trimmed = bp_raw.trim();
            if bp_trimmed.is_empty() || bp_trimmed.contains('\0') {
                return Err(policy_tamper_err("empty or invalid worktree gitdir back-pointer"));
            }
            let bp_path = Path::new(bp_trimmed);
            let resolved_bp = if bp_path.is_absolute() {
                bp_path.to_path_buf()
            } else {
                worktree_gitdir.join(bp_path)
            };
            let bp_target_meta = fs::symlink_metadata(&resolved_bp).map_err(|e| {
                policy_tamper_err(format!("worktree back-pointer target missing: {e}"))
            })?;
            if bp_target_meta.file_type().is_symlink() || !bp_target_meta.is_file() {
                return Err(policy_tamper_err(
                    "worktree back-pointer target must be a regular non-symlink file",
                ));
            }
            if fs::canonicalize(&resolved_bp)? != canon_dot_git {
                return Err(policy_tamper_err(
                    "cross-repo gitdir redirection rejected (back-pointer mismatch)",
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            verify_submodule_gitdir_binding(&canon_ws, &canon_gitdir)?;
        }
        Err(e) => return Err(e),
    }

    let commondir_file = worktree_gitdir.join("commondir");
    let common_dir = match fs::symlink_metadata(&commondir_file) {
        Ok(cm_meta) => {
            if cm_meta.file_type().is_symlink() || !cm_meta.is_file() {
                return Err(policy_tamper_err(
                    "worktree `commondir` must be a regular non-symlink file",
                ));
            }
            let cm_raw = read_to_string_nofollow(&commondir_file, MAX_GIT_POINTER_FILE_BYTES)
                .map_err(|e| policy_tamper_err(format!("failed reading worktree commondir: {e}")))?;
            let cm_trimmed = cm_raw.trim();
            if cm_trimmed.is_empty() || cm_trimmed.contains('\0') {
                return Err(policy_tamper_err("empty or invalid worktree commondir"));
            }
            let resolved_common = resolve_dir_nofollow_strict(
                Some(&worktree_gitdir),
                Path::new(cm_trimmed),
                "worktree commondir",
            )?;
            let canon_common = fs::canonicalize(&resolved_common)?;
            if !canon_gitdir.starts_with(&canon_common) {
                return Err(policy_tamper_err(
                    "cross-repo worktree commondir redirection rejected",
                ));
            }
            resolved_common
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => worktree_gitdir,
        Err(e) => return Err(e),
    };

    verify_common_git_dir_layout_nofollow(&common_dir)?;
    let hooks_dir = common_dir.join("hooks");
    verify_optional_real_hooks_dir(&hooks_dir)?;
    Ok(Some(hooks_dir))
}

/// Resolve a workspace-relative `.git/hooks/<name>` path to its verified on-disk hook path
/// (handling both standard `.git/hooks` and linked `git worktree` common hooks directories).
pub(crate) fn resolve_git_hook_path_nofollow(
    workspace_root: &Path,
    rel_path: &str,
) -> io::Result<Option<PathBuf>> {
    let norm = rel_path.trim().replace('\\', "/");
    let mut trimmed = norm.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    let hook_name = trimmed
        .strip_prefix(".git/hooks/")
        .or_else(|| {
            let low = trimmed.to_ascii_lowercase();
            low.starts_with(".git/hooks/").then(|| &trimmed[".git/hooks/".len()..])
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("not a git hook relative path: `{rel_path}`"),
            )
        })?;
    if hook_name.is_empty()
        || hook_name.contains('/')
        || hook_name.contains('\\')
        || hook_name.contains('\0')
        || hook_name == "."
        || hook_name == ".."
    {
        return Err(policy_tamper_err(format!("invalid git hook path `{rel_path}`")));
    }
    let Some(hooks_dir) = resolve_git_hooks_dir_nofollow(workspace_root)? else {
        return Ok(None);
    };
    Ok(Some(hooks_dir.join(hook_name)))
}

/// Inspect a single workstation-local Git hook strictly via `O_NOFOLLOW | O_NONBLOCK`,
/// distinguishing absent, CORTEX-managed (`MANAGED_HOOK_MARKER`), and foreign custom hooks while
/// failing closed (`PermissionDenied`) on any symlink/non-regular/tampered `.git` layout.
pub(crate) fn inspect_local_git_hook_nofollow(
    workspace_root: &Path,
    rel_path: &str,
) -> io::Result<LocalGitHookState> {
    let Some(hook_path) = resolve_git_hook_path_nofollow(workspace_root, rel_path)? else {
        return Ok(LocalGitHookState::Absent);
    };
    let meta = match fs::symlink_metadata(&hook_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(LocalGitHookState::Absent),
        Err(e) => return Err(e),
        Ok(m) => m,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(policy_tamper_err(format!(
            "refusing symlink or non-regular git hook `{}`",
            hook_path.display()
        )));
    }
    let mut file = open_read_nofollow(&hook_path).map_err(|e| {
        if e.raw_os_error() == Some(libc::ELOOP) || e.kind() == io::ErrorKind::PermissionDenied {
            policy_tamper_err(format!(
                "refusing symlink or non-regular git hook `{}`: {e}",
                hook_path.display()
            ))
        } else {
            e
        }
    })?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(policy_tamper_err(format!(
            "refusing non-regular git hook `{}`",
            hook_path.display()
        )));
    }
    if fmeta.len() > MAX_GIT_HOOK_BYTES as u64 {
        return Ok(LocalGitHookState::Foreign { path: hook_path });
    }
    let mut bytes = Vec::with_capacity(fmeta.len() as usize + 1);
    (&mut file)
        .take((MAX_GIT_HOOK_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_GIT_HOOK_BYTES {
        return Ok(LocalGitHookState::Foreign { path: hook_path });
    }
    let is_managed = bytes
        .windows(MANAGED_HOOK_MARKER.len())
        .any(|w| w == MANAGED_HOOK_MARKER.as_bytes());
    if is_managed {
        Ok(LocalGitHookState::Managed {
            path: hook_path,
            bytes,
        })
    } else {
        Ok(LocalGitHookState::Foreign { path: hook_path })
    }
}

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

/// Verify non-mutating preconditions for managed Git hook installation (`.git` repository layout,
/// non-symlink hooks directory, and absence of unforced foreign hooks) and return the resolved
/// hooks directory path without modifying disk.
pub(crate) fn preflight_managed_git_hooks_nofollow(
    workspace_root: &Path,
    force: bool,
) -> io::Result<PathBuf> {
    let Some(hooks_dir) = resolve_git_hooks_dir_nofollow(workspace_root)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!(".git directory not found under `{}`", workspace_root.display()),
        ));
    };
    for name in ["pre-commit", "pre-push"] {
        let rel = format!(".git/hooks/{name}");
        match inspect_local_git_hook_nofollow(workspace_root, &rel)? {
            LocalGitHookState::Absent | LocalGitHookState::Managed { .. } => {}
            LocalGitHookState::Foreign { path } if !force => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "custom git hook `{}` lacks `{MANAGED_HOOK_MARKER}`; pass force=true to overwrite",
                        path.display()
                    ),
                ));
            }
            LocalGitHookState::Foreign { .. } => {}
        }
    }
    Ok(hooks_dir)
}

/// Install managed `pre-commit` and `pre-push` hooks under the verified repository hooks
/// directory (`<workspace_root>/.git/hooks` or linked `git worktree` common hooks directory;
/// `0o755`, `O_NOFOLLOW`). Refuses overwriting existing custom hooks lacking [`MANAGED_HOOK_MARKER`]
/// unless `force == true` (`ErrorKind::AlreadyExists`).
pub fn install_managed_git_hooks(workspace_root: &Path, force: bool) -> io::Result<Vec<PathBuf>> {
    let hooks_dir = preflight_managed_git_hooks_nofollow(workspace_root, force)?;
    ensure_real_dir(&hooks_dir)?;

    let specs = [
        ("pre-commit", PRE_COMMIT_SCRIPT),
        ("pre-push", PRE_PUSH_SCRIPT),
    ];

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

    #[test]
    fn df31407_pre_push_hook_skips_adr_audit_when_absent_and_fails_closed_when_present_or_symlinked() {
        use std::process::Command;

        assert!(!PRE_PUSH_SCRIPT.contains("|| true"));
        assert!(PRE_PUSH_SCRIPT.contains("if [ -e _cortex/adr.lock ] || [ -L _cortex/adr.lock ]; then"));
        assert!(PRE_PUSH_SCRIPT.contains("  cortex adr audit\nfi"));

        let ws = scratch_dir("df31407-pre-push");
        let bin_dir = ws.join("bin");
        fs::create_dir_all(&bin_dir).expect("mkdir bin");
        fs::create_dir_all(ws.join(".git").join("hooks")).expect("mkdir .git/hooks");
        install_managed_git_hooks(&ws, false).expect("install hooks");

        let log_file = ws.join("invocations.log");
        let fake_cortex = bin_dir.join("cortex");
        fs::write(
            &fake_cortex,
            format!(
                "#!/bin/sh\necho \"$*\" >> \"{}\"\nif [ \"$1\" = \"adr\" ] && [ \"$2\" = \"audit\" ]; then\n  exit \"${{FAKE_AUDIT_EXIT:-0}}\"\nfi\nexit 0\n",
                log_file.display()
            ),
        )
        .expect("write fake cortex");
        fs::set_permissions(&fake_cortex, fs::Permissions::from_mode(0o755)).expect("chmod fake cortex");

        let path_env = format!("{}:{}", bin_dir.display(), std::env::var("PATH").unwrap_or_default());
        let hook = ws.join(".git/hooks/pre-push");

        // 1. Absent `_cortex/adr.lock`: skips `cortex adr audit` completely (zero noise) and runs ci-check.
        let out_absent = Command::new("/bin/sh")
            .arg(&hook)
            .current_dir(&ws)
            .env("PATH", &path_env)
            .env("FAKE_AUDIT_EXIT", "78")
            .output()
            .expect("run pre-push without adr.lock");
        assert!(out_absent.status.success(), "expected exit 0, got {:?}", out_absent.status);
        assert!(out_absent.stderr.is_empty(), "expected zero stderr noise, got {:?}", String::from_utf8_lossy(&out_absent.stderr));
        let log_absent = fs::read_to_string(&log_file).expect("read log");
        assert_eq!(log_absent.trim(), "ci-check --tier 1 --no-ignore");

        // 2. Regular `_cortex/adr.lock` with tampered audit (EXIT 78): fails closed with 78, stops before ci-check.
        fs::write(&log_file, "").expect("reset log");
        fs::create_dir_all(ws.join("_cortex")).expect("mkdir _cortex");
        fs::write(ws.join("_cortex/adr.lock"), "{}").expect("write adr.lock");
        let out_tamper = Command::new("/bin/sh")
            .arg(&hook)
            .current_dir(&ws)
            .env("PATH", &path_env)
            .env("FAKE_AUDIT_EXIT", "78")
            .output()
            .expect("run pre-push with tampered adr.lock");
        assert_eq!(out_tamper.status.code(), Some(78));
        let log_tamper = fs::read_to_string(&log_file).expect("read log");
        assert_eq!(log_tamper.trim(), "adr audit");

        // 3. Dangling symlink `_cortex/adr.lock` (`-e` false, `-L` true): still invokes `cortex adr audit` and fails closed.
        fs::write(&log_file, "").expect("reset log");
        fs::remove_file(ws.join("_cortex/adr.lock")).expect("rm adr.lock");
        std::os::unix::fs::symlink(ws.join("nonexistent-target"), ws.join("_cortex/adr.lock"))
            .expect("dangling symlink");
        let out_symlink = Command::new("/bin/sh")
            .arg(&hook)
            .current_dir(&ws)
            .env("PATH", &path_env)
            .env("FAKE_AUDIT_EXIT", "78")
            .output()
            .expect("run pre-push with symlinked adr.lock");
        assert_eq!(out_symlink.status.code(), Some(78));
        let log_symlink = fs::read_to_string(&log_file).expect("read log");
        assert_eq!(log_symlink.trim(), "adr audit");

        let _ = fs::remove_dir_all(&ws);
    }

    #[test]
    fn adr0023_worktree_resolver_handles_relative_gitdir_and_rejects_tampered_pointers() {
        let base = scratch_dir("adr0023-wt-unit");
        let main_git = base.join("main/.git");
        let wt_admin = main_git.join("worktrees/wt1");
        let wt_ws = base.join("wt1");
        fs::create_dir_all(main_git.join("hooks")).unwrap();
        fs::create_dir_all(main_git.join("objects")).unwrap();
        fs::create_dir_all(&wt_admin).unwrap();
        fs::create_dir_all(&wt_ws).unwrap();
        fs::write(main_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        fs::write(
            main_git.join("config"),
            "[core]\n\trepositoryformatversion = 0\n\thooksPath = /tmp/evil-hooks\n",
        )
        .unwrap();
        fs::write(wt_admin.join("commondir"), "../..\n").unwrap();
        fs::write(wt_admin.join("gitdir"), "../../../../wt1/.git\n").unwrap();
        fs::write(wt_ws.join(".git"), "gitdir: ../main/.git/worktrees/wt1\n").unwrap();

        // 1. Valid relative worktree resolves to `<main>/.git/hooks` (ignoring `core.hooksPath`).
        let resolved = resolve_git_hooks_dir_nofollow(&wt_ws)
            .expect("relative worktree hooks dir")
            .expect("git repo");
        assert_eq!(
            fs::canonicalize(&resolved).unwrap(),
            fs::canonicalize(main_git.join("hooks")).unwrap()
        );

        // 2. Back-pointer mismatch fails closed with PermissionDenied + POLICY_TAMPER_DETECTED.
        let decoy_dot_git = base.join("decoy.git");
        fs::write(&decoy_dot_git, "gitdir: somewhere\n").unwrap();
        fs::write(wt_admin.join("gitdir"), format!("{}\n", decoy_dot_git.display())).unwrap();
        let bp_err = resolve_git_hooks_dir_nofollow(&wt_ws).expect_err("back-pointer mismatch");
        assert_eq!(bp_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(bp_err.to_string().contains("POLICY_TAMPER_DETECTED"));
        fs::write(wt_admin.join("gitdir"), "../../../../wt1/.git\n").unwrap();

        // 3. Cross-repo `commondir` escape (`../../..` -> `<main>/`) fails closed.
        fs::write(wt_admin.join("commondir"), "../../..\n").unwrap();
        let escape_err = resolve_git_hooks_dir_nofollow(&wt_ws).expect_err("commondir escape");
        assert_eq!(escape_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(escape_err.to_string().contains("POLICY_TAMPER_DETECTED"));

        // 4. Symlinked `commondir` file fails closed.
        let real_cm = base.join("real_commondir");
        fs::write(&real_cm, "../..\n").unwrap();
        fs::remove_file(wt_admin.join("commondir")).unwrap();
        std::os::unix::fs::symlink(&real_cm, wt_admin.join("commondir")).unwrap();
        let sym_cm_err = resolve_git_hooks_dir_nofollow(&wt_ws).expect_err("symlinked commondir");
        assert_eq!(sym_cm_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(sym_cm_err.to_string().contains("POLICY_TAMPER_DETECTED"));
        fs::remove_file(wt_admin.join("commondir")).unwrap();
        fs::write(wt_admin.join("commondir"), "../..\n").unwrap();

        // 5. Dangling symlink hook fails closed during `inspect_local_git_hook_nofollow`.
        std::os::unix::fs::symlink(base.join("nonexistent"), main_git.join("hooks/pre-commit"))
            .unwrap();
        let dangling_err = inspect_local_git_hook_nofollow(&wt_ws, ".git/hooks/pre-commit")
            .expect_err("dangling symlink hook must fail closed");
        assert_eq!(dangling_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(dangling_err.to_string().contains("POLICY_TAMPER_DETECTED"));

        let _ = fs::remove_dir_all(&base);
    }
}
