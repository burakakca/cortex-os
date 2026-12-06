//! `Stop` / `AfterAgent` `HEAD ∪ worktree` [`RepoPathPolicy::strictest_union`] loader and
//! policy-aware protected/merge-sidecar/ignored-baseline predicates (`ADR-0011` §3).

#![forbid(unsafe_code)]

use crate::ci_check::{GitBatchBlobReader, GitTreeBlobOutcome};
use crate::harnesses::guard_core::resolve_git_head_oid;
use crate::harnesses::path_policy::{PathContext, is_protected_governance_path_ctx};
use crate::harnesses::stop_gate_diag::strip_cortex_merge_sidecar_suffix;
use crate::ipc::current_euid;
use cortex_core::policy_ratchet::{
    MAX_POLICY_LOCK_BYTES, POLICY_LOCK_FILENAME, load_verified_repo_path_policy_fast,
    verify_policy_lock_str_canonical,
};
use cortex_core::RepoPathPolicy;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::Command;

/// Load `HEAD:policy.lock.json` (via [`GitBatchBlobReader`] when `has_committed_head`) AND
/// working-tree `policy.lock.json` (via [`load_verified_repo_path_policy_fast`]), failing closed
/// on EITHER error (including corrupt/symlinked worktree lockfiles on unborn `HEAD`).
///
/// When `has_committed_head` is `true`, returns `head_pol.strictest_union(&wt_pol)` so an
/// uncommitted worktree relaxation can NEVER weaken `HEAD`'s locks or defaults, while newly added
/// worktree locks still take effect. On unborn `HEAD`, returns the verified worktree policy.
pub fn load_stop_strictest_repo_path_policy(
    workspace_root: &Path,
    has_committed_head: bool,
) -> Result<RepoPathPolicy, String> {
    let wt_pol = load_verified_repo_path_policy_fast(workspace_root)?;
    if !has_committed_head {
        return Ok(wt_pol);
    }
    let mut reader = GitBatchBlobReader::new(workspace_root);
    if let Err((_, reason)) = reader.ensure_scoped_tree_index("HEAD", &[POLICY_LOCK_FILENAME]) {
        return Err(format!(
            "POLICY_TAMPER_DETECTED: failed reading HEAD:{POLICY_LOCK_FILENAME}: {reason}"
        ));
    }
    let head_pol = match reader.inspect_blob("HEAD", POLICY_LOCK_FILENAME, MAX_POLICY_LOCK_BYTES) {
        GitTreeBlobOutcome::Missing => RepoPathPolicy::empty(),
        GitTreeBlobOutcome::RegularUtf8(raw) => {
            let lock = verify_policy_lock_str_canonical(&raw)?;
            RepoPathPolicy::from_controls(&lock.effective_controls)?
        }
        GitTreeBlobOutcome::Symlink { target } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: committed HEAD:{POLICY_LOCK_FILENAME} is a symlink (-> {target})"
            ));
        }
        GitTreeBlobOutcome::NonRegularObject { mode, kind } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: committed HEAD:{POLICY_LOCK_FILENAME} is non-regular ({mode} {kind})"
            ));
        }
        GitTreeBlobOutcome::Oversize { size_bytes } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: committed HEAD:{POLICY_LOCK_FILENAME} exceeds size cap ({size_bytes} bytes)"
            ));
        }
        GitTreeBlobOutcome::InvalidUtf8 { size_bytes } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: committed HEAD:{POLICY_LOCK_FILENAME} is not valid UTF-8 ({size_bytes} bytes)"
            ));
        }
        GitTreeBlobOutcome::GitError { reason } => {
            return Err(format!(
                "POLICY_TAMPER_DETECTED: failed reading HEAD:{POLICY_LOCK_FILENAME}: {reason}"
            ));
        }
    };
    Ok(head_pol.strictest_union(&wt_pol))
}

/// Load the verified `Stop` [`RepoPathPolicy`] when capturing the per-session ignored-file
/// baseline before the first tool call (`hooks.rs` / `hooks_ext.rs`). Returns `None` on tampered
/// lockfiles so a degraded empty baseline is never recorded.
pub(crate) fn load_stop_policy_for_baseline(workspace_root: &Path) -> Option<RepoPathPolicy> {
    let has_committed_head = resolve_git_head_oid(workspace_root).is_some();
    load_stop_strictest_repo_path_policy(workspace_root, has_committed_head).ok()
}

fn is_protected_governance_rel_path_with_policy(rel: &str, policy: &RepoPathPolicy) -> bool {
    let norm = rel.replace('\\', "/");
    let segs: Vec<&str> = norm
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    if segs.is_empty() {
        return false;
    }
    cortex_core::governance_paths::is_protected_rel_segments_with_policy(&segs, policy)
}

/// Policy-aware counterpart of [`crate::harnesses::stop_gate_diag::is_stop_protected_or_merge_sidecar`]:
/// returns `true` iff `rel` is protected under `policy` OR is an ASCII case-insensitive
/// `*.cortex-merge` sidecar whose stripped base path is protected under `policy` (`ADR-0010`, `ADR-0011`).
pub fn is_stop_protected_or_merge_sidecar_with_policy(rel: &str, policy: &RepoPathPolicy) -> bool {
    if is_protected_governance_rel_path_with_policy(rel, policy) {
        return true;
    }
    let mut cur = rel;
    while let Some(stripped) = strip_cortex_merge_sidecar_suffix(cur) {
        if is_protected_governance_rel_path_with_policy(stripped, policy) {
            return true;
        }
        cur = stripped;
    }
    false
}

/// Workspace- and policy-aware `Stop` Step 1 protected/merge-sidecar check reusing a single
/// pre-verified [`PathContext`] (preserving symlink/canonical inspection and Tier-0 manifest checks).
pub(crate) fn is_stop_protected_or_merge_sidecar_ctx(rel: &str, ctx: &PathContext<'_>) -> bool {
    if is_protected_governance_path_ctx(rel, ctx)
        || is_stop_protected_or_merge_sidecar_with_policy(rel, &ctx.policy)
    {
        return true;
    }
    let mut cur = rel;
    while let Some(stripped) = strip_cortex_merge_sidecar_suffix(cur) {
        if is_protected_governance_path_ctx(stripped, ctx) {
            return true;
        }
        cur = stripped;
    }
    false
}

/// Exact single-segment wildcard matcher (`*` matches 0+ chars, `?` matches 1 char, ASCII
/// case-insensitive) so root globs like `*.pem` or `deploy-*.yml` never over-match `target`.
fn segment_wildcard_match_ci(pattern: &str, candidate: &str) -> bool {
    if pattern == "**" {
        return true;
    }
    let p: Vec<u8> = pattern.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let s: Vec<u8> = candidate.bytes().map(|b| b.to_ascii_lowercase()).collect();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_p, mut star_s) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            pi += 1;
            star_s = si;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_s += 1;
            si = star_s;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Return `true` iff any custom Tier-1 or Tier-2A glob in `policy` can match a path under root
/// `<dir_lower>/` (including `**`, `tar*`, or bracket classes like `[t]arget`).
pub(crate) fn policy_protects_root_dir(policy: &RepoPathPolicy, dir_lower: &str) -> bool {
    policy
        .protected_paths_tier1()
        .iter()
        .chain(policy.protected_paths_tier2a())
        .any(|pat| {
            let norm = pat.trim().replace('\\', "/");
            let mut rest = norm.as_str();
            loop {
                if let Some(s) = rest.strip_prefix('/') {
                    rest = s;
                } else if let Some(s) = rest.strip_prefix("./") {
                    rest = s;
                } else {
                    break;
                }
            }
            let first = rest.split('/').next().unwrap_or("");
            if first.is_empty() {
                return false;
            }
            if first.contains('[') {
                return true;
            }
            segment_wildcard_match_ci(first, dir_lower)
        })
}

/// Two-phase `git ls-files -z --others --ignored --exclude-standard` that genuinely prunes
/// specified exact-case root directories (e.g., `target` / `node_modules`) BEFORE descending:
///
/// 1. Phase 1 runs `--directory` (~15-20ms even with 500k+ Cargo artifacts under `target/`).
/// 2. Any file entry, non-UTF-8 entry, quoted entry, or **symlink** matching a pruned root name
///    is preserved directly (never pruned).
/// 3. Exact-case real directories matching `pruned_root_dirs` are skipped without traversal.
/// 4. Phase 2 expands ONLY the remaining non-pruned ignored directories using `:(literal)<dir>`
///    pathspecs (immune to pathspec-magic injection and subdirectory `:(top)` mis-anchoring).
///
/// Returns NUL-delimited relative paths matching `git ls-files -z` stdout format.
pub(crate) fn run_git_ls_files_ignored_pruned_raw(
    workspace_root: &Path,
    pruned_root_dirs: &[&str],
) -> io::Result<std::process::Output> {
    let phase1 = Command::new("git")
        .current_dir(workspace_root)
        .args([
            "-c",
            "core.quotePath=false",
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--directory",
        ])
        .output()?;
    if !phase1.status.success() {
        return Ok(phase1);
    }

    let mut combined: Vec<u8> = Vec::with_capacity(phase1.stdout.len());
    let mut dirs_to_expand: Vec<String> = Vec::new();

    for raw in phase1.stdout.split(|&b| b == 0) {
        if raw.is_empty() {
            continue;
        }
        let Ok(s) = std::str::from_utf8(raw) else {
            combined.extend_from_slice(raw);
            combined.push(0);
            continue;
        };
        if s.starts_with('"') || s.ends_with('"') {
            combined.extend_from_slice(raw);
            combined.push(0);
            continue;
        }
        if let Some(dir_rel) = s.strip_suffix('/') {
            let is_symlink = fs::symlink_metadata(workspace_root.join(dir_rel))
                .map_or(true, |m| m.file_type().is_symlink() || !m.file_type().is_dir());
            if is_symlink {
                combined.extend_from_slice(dir_rel.as_bytes());
                combined.push(0);
                continue;
            }
            let first_seg = dir_rel.split('/').next().unwrap_or("");
            if pruned_root_dirs.contains(&first_seg)
                && fs::symlink_metadata(workspace_root.join(first_seg))
                    .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
            {
                continue;
            }
            dirs_to_expand.push(dir_rel.to_string());
        } else {
            combined.extend_from_slice(raw);
            combined.push(0);
        }
    }

    const CHUNK_SIZE: usize = 64;
    for chunk in dirs_to_expand.chunks(CHUNK_SIZE) {
        let mut cmd = Command::new("git");
        cmd.current_dir(workspace_root).args([
            "-c",
            "core.quotePath=false",
            "ls-files",
            "-z",
            "--others",
            "--ignored",
            "--exclude-standard",
            "--",
        ]);
        for dir in chunk {
            cmd.arg(format!(":(literal){dir}"));
        }
        let sub = cmd.output()?;
        if !sub.status.success() {
            return Ok(sub);
        }
        combined.extend_from_slice(&sub.stdout);
        if !sub.stdout.is_empty() && !sub.stdout.ends_with(&[0]) {
            combined.push(0);
        }
    }

    Ok(std::process::Output {
        status: phase1.status,
        stdout: combined,
        stderr: phase1.stderr,
    })
}

/// Run two-phase ignored-file enumeration for `Stop` Step 2 and session baseline capture,
/// pruning exact lowercase root `target/` and `node_modules/` whenever `policy` does not protect them.
pub(crate) fn run_git_ls_files_ignored_for_stop(
    workspace_root: &Path,
    policy: &RepoPathPolicy,
) -> io::Result<std::process::Output> {
    let mut pruned_dirs: Vec<&str> = Vec::with_capacity(2);
    if !policy_protects_root_dir(policy, "target") {
        pruned_dirs.push("target");
    }
    if !policy_protects_root_dir(policy, "node_modules") {
        pruned_dirs.push("node_modules");
    }
    run_git_ls_files_ignored_pruned_raw(workspace_root, &pruned_dirs)
}

/// Workspace- and policy-aware `Stop` Step 2 `.gitignore`-hidden candidate check (also used by
/// `record_stop_ignored_baseline_if_absent_inner` so pre-existing gitignored files under custom
/// protected globs enter the immutable per-session baseline).
pub(crate) fn is_step2_ignored_protected_candidate_ctx(rel: &str, ctx: &PathContext<'_>) -> bool {
    let exact_first_seg = rel.split('/').next().unwrap_or("");
    let low = rel.to_ascii_lowercase();
    let fname = low.rsplit('/').next().unwrap_or(&low);
    if fname == ".ds_store" {
        return false;
    }
    if (exact_first_seg == "target" || exact_first_seg == "node_modules")
        && rel.contains('/')
        && !policy_protects_root_dir(&ctx.policy, exact_first_seg)
        && fs::symlink_metadata(ctx.ws_root.join(exact_first_seg))
            .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
    {
        return false;
    }
    fname == ".env"
        || (fname.starts_with(".env.") && !cortex_core::is_env_template_filename(fname))
        || is_stop_protected_or_merge_sidecar_ctx(rel, ctx)
}

/// Upper bound (`64 MiB`) on `.git/index` copied into the private `0700` `Stop` temp index (`DF-314-42`).
pub(crate) const MAX_SEED_GIT_INDEX_BYTES: usize = 64 * 1024 * 1024;

/// Verify that `buf` is a standard Git index v2 (`DIRC`) safe to seed `GIT_INDEX_FILE`:
/// - Rejects v3/v4 (`CE_SKIP_WORKTREE`, sparse-checkout, path compression).
/// - Rejects any entry with `CE_VALID` (`assume-unchanged`), `CE_EXTENDED`, or merge-conflict
///   stages 1/2/3 (`flags & 0xF000 != 0`).
/// - Rejects split-index (`link`), sparse-directory (`sdir`), fsmonitor (`FSMN`), untracked cache
///   (`UNTR`), or unknown extensions, allowing only `TREE`, `REUC`, `EOIE`, `IEOT`.
pub(crate) fn is_safe_v2_git_index_for_stop_seed(buf: &[u8], oid_len: usize) -> bool {
    if oid_len != 20 && oid_len != 32 {
        return false;
    }
    if buf.len() < 12 + oid_len || &buf[0..4] != b"DIRC" {
        return false;
    }
    let version = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if version != 2 {
        return false;
    }
    let entry_count = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]) as usize;
    let payload_end = buf.len() - oid_len;
    let fixed_len = 42 + oid_len;
    let mut pos = 12usize;

    for _ in 0..entry_count {
        let Some(name_start) = pos.checked_add(fixed_len) else {
            return false;
        };
        if name_start >= payload_end {
            return false;
        }
        let flags = u16::from_be_bytes([buf[name_start - 2], buf[name_start - 1]]);
        if (flags & 0xF000) != 0 {
            return false;
        }
        let masked_len = (flags & 0x0FFF) as usize;
        let actual_name_len = if masked_len < 0x0FFF {
            let Some(nul_pos) = name_start.checked_add(masked_len) else {
                return false;
            };
            if nul_pos >= payload_end || buf[nul_pos] != 0 {
                return false;
            }
            masked_len
        } else {
            let Some(rel_nul) = buf[name_start..payload_end].iter().position(|&b| b == 0) else {
                return false;
            };
            rel_nul
        };
        let Some(raw_len) = fixed_len.checked_add(actual_name_len) else {
            return false;
        };
        let Some(padded_len) = raw_len.checked_add(8).map(|v| v & !7) else {
            return false;
        };
        let Some(next_pos) = pos.checked_add(padded_len) else {
            return false;
        };
        if next_pos > payload_end {
            return false;
        }
        pos = next_pos;
    }

    while pos < payload_end {
        let Some(hdr_end) = pos.checked_add(8) else {
            return false;
        };
        if hdr_end > payload_end {
            return false;
        }
        let sig = &buf[pos..pos + 4];
        if !matches!(sig, b"TREE" | b"REUC" | b"EOIE" | b"IEOT") {
            return false;
        }
        let ext_size =
            u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]) as usize;
        let Some(ext_end) = hdr_end.checked_add(ext_size) else {
            return false;
        };
        if ext_end > payload_end {
            return false;
        }
        pos = ext_end;
    }
    pos == payload_end
}

/// Safely seed `dst_tmp_index` (`0600`, `O_NOFOLLOW`) from the repo's Git index (`git rev-parse
/// --git-path index`) via `O_NOFOLLOW | O_NONBLOCK`, checking regular file + EUID + `<= 64 MiB` +
/// safe v2 DIRC layout and preserving `mtime` so racy-git re-hashing remains intact (`DF-314-42`).
pub(crate) fn seed_stop_temp_index_from_git_index(
    src_index_path: &Path,
    dst_tmp_index: &Path,
    expected_oid_hex_len: usize,
) -> bool {
    let oid_len = match expected_oid_hex_len {
        40 => 20,
        64 => 32,
        _ => return false,
    };
    let euid = current_euid();
    let Ok(lmeta) = fs::symlink_metadata(src_index_path) else {
        return false;
    };
    if lmeta.file_type().is_symlink()
        || !lmeta.file_type().is_file()
        || lmeta.uid() != euid
        || lmeta.len() > MAX_SEED_GIT_INDEX_BYTES as u64
    {
        return false;
    }
    let Ok(mut src_file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src_index_path)
    else {
        return false;
    };
    let Ok(fmeta) = src_file.metadata() else {
        return false;
    };
    if !fmeta.file_type().is_file()
        || fmeta.uid() != euid
        || fmeta.len() > MAX_SEED_GIT_INDEX_BYTES as u64
    {
        return false;
    }
    let Ok(src_mtime) = fmeta.modified() else {
        return false;
    };
    let mut buf = Vec::with_capacity(fmeta.len() as usize);
    if (&mut src_file)
        .take((MAX_SEED_GIT_INDEX_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .is_err()
        || buf.len() > MAX_SEED_GIT_INDEX_BYTES
    {
        return false;
    }
    if !is_safe_v2_git_index_for_stop_seed(&buf, oid_len) {
        return false;
    }

    let Ok(mut dst_file) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dst_tmp_index)
    else {
        return false;
    };
    if dst_file.write_all(&buf).is_err() || dst_file.set_modified(src_mtime).is_err() {
        drop(dst_file);
        let _ = fs::remove_file(dst_tmp_index);
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortex_core::{PolicyControls, PolicyTemplateKind};
    use std::fs;

    #[test]
    fn step1_target_pruning_skips_root_target_but_catches_nested_ignored_env_and_custom_policy_target()
    {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-step1-target-prune-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        assert!(
            Command::new("git")
                .current_dir(&base)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );

        // Unborn empty repo must succeed cleanly with the pathspec exclusion.
        let empty_pol = RepoPathPolicy::empty();
        let empty_out = run_git_ls_files_ignored_for_stop(&base, &empty_pol).expect("unborn scan");
        assert!(empty_out.status.success());

        fs::write(
            base.join(".gitignore"),
            "target/\nignored_dir/\nnested/target/\n*.cortex-merge\n",
        )
        .unwrap();
        fs::create_dir_all(base.join("target/debug")).unwrap();
        fs::write(base.join("target/debug/artifact.o"), "bin").unwrap();
        fs::create_dir_all(base.join("target/secrets")).unwrap();
        fs::write(base.join("target/secrets/vault.txt"), "secret").unwrap();
        fs::create_dir_all(base.join("ignored_dir")).unwrap();
        fs::write(base.join("ignored_dir/.env"), "API_KEY=1").unwrap();
        fs::create_dir_all(base.join("nested/target")).unwrap();
        fs::write(base.join("nested/target/.env"), "NESTED=1").unwrap();
        fs::create_dir_all(base.join(".github/workflows")).unwrap();
        fs::write(
            base.join(".github/workflows/cortex-ci.yml.cortex-merge"),
            "merge",
        )
        .unwrap();

        let out_default =
            run_git_ls_files_ignored_for_stop(&base, &empty_pol).expect("default scan");
        assert!(out_default.status.success());
        let listed_default: Vec<String> = out_default
            .stdout
            .split(|&b| b == 0)
            .filter(|r| !r.is_empty())
            .map(|r| String::from_utf8_lossy(r).into_owned())
            .collect();
        assert!(
            listed_default.iter().all(|p| !p.starts_with("target/")),
            "root target/ must be pruned inside git: {listed_default:?}"
        );
        assert!(
            listed_default.iter().any(|p| p == "ignored_dir/.env"),
            "ignored_dir/.env must still be scanned: {listed_default:?}"
        );
        assert!(
            listed_default.iter().any(|p| p == "nested/target/.env"),
            "nested/target/.env must still be scanned: {listed_default:?}"
        );
        assert!(
            listed_default
                .iter()
                .any(|p| p == ".github/workflows/cortex-ci.yml.cortex-merge"),
            "ignored .cortex-merge sidecar must still be scanned: {listed_default:?}"
        );

        // Custom Tier-1 policy targeting `target/secrets/**` disables pruning and catches it.
        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        controls
            .protected_paths_tier1
            .insert("target/secrets/**".to_string());
        let custom_pol = RepoPathPolicy::from_controls(&controls).expect("custom policy");
        assert!(policy_protects_root_dir(&custom_pol, "target"));
        let out_custom =
            run_git_ls_files_ignored_for_stop(&base, &custom_pol).expect("custom scan");
        assert!(out_custom.status.success());
        let listed_custom: Vec<String> = out_custom
            .stdout
            .split(|&b| b == 0)
            .filter(|r| !r.is_empty())
            .map(|r| String::from_utf8_lossy(r).into_owned())
            .collect();
        assert!(
            listed_custom.iter().any(|p| p == "target/secrets/vault.txt"),
            "custom policy targeting target/secrets/** must scan target/: {listed_custom:?}"
        );
        let ctx_custom = PathContext::new_with_policy(&base, None, custom_pol);
        assert!(is_step2_ignored_protected_candidate_ctx(
            "target/secrets/vault.txt",
            &ctx_custom
        ));

        // Wildcard first segment (`**/vault.key`) fails closed (disables pruning).
        let mut wild_controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        wild_controls
            .protected_paths_tier1
            .insert("**/vault.key".to_string());
        let wild_pol = RepoPathPolicy::from_controls(&wild_controls).expect("wild policy");
        assert!(policy_protects_root_dir(&wild_pol, "target"));

        // Unrelated root wildcards (`*.pem`, `deploy-*.yml`) must NOT disable `target/` pruning.
        let mut unrelated_controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        unrelated_controls
            .protected_paths_tier1
            .insert("*.pem".to_string());
        unrelated_controls
            .protected_paths_tier2a
            .insert("deploy-*.yml".to_string());
        let unrelated_pol =
            RepoPathPolicy::from_controls(&unrelated_controls).expect("unrelated policy");
        assert!(!policy_protects_root_dir(&unrelated_pol, "target"));
        assert!(!policy_protects_root_dir(&unrelated_pol, "node_modules"));

        // Symlink `target -> .agents` must NEVER be pruned even under empty policy.
        let sym_repo = base.join("sym-repo");
        fs::create_dir_all(sym_repo.join(".agents")).unwrap();
        assert!(
            Command::new("git")
                .current_dir(&sym_repo)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );
        fs::write(sym_repo.join(".gitignore"), "target\n").unwrap();
        std::os::unix::fs::symlink(".agents", sym_repo.join("target")).unwrap();
        let sym_out = run_git_ls_files_ignored_for_stop(&sym_repo, &empty_pol).expect("sym scan");
        let sym_listed: Vec<String> = sym_out
            .stdout
            .split(|&b| b == 0)
            .filter(|r| !r.is_empty())
            .map(|r| String::from_utf8_lossy(r).into_owned())
            .collect();
        assert!(
            sym_listed.iter().any(|p| p == "target"),
            "symlink named `target` must never be pruned: {sym_listed:?}"
        );
        let sym_ctx = PathContext::new_with_policy(&sym_repo, None, empty_pol.clone());
        assert!(
            is_step2_ignored_protected_candidate_ctx("target", &sym_ctx),
            "symlink `target -> .agents` must be caught end-to-end by Step 2 candidate check"
        );

        // Two-phase pruning must avoid crawling the live repository's `target/` directory.
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let t0 = std::time::Instant::now();
        let live_out =
            run_git_ls_files_ignored_for_stop(repo_root, &empty_pol).expect("live repo scan");
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(live_out.status.success());
        assert!(
            elapsed_ms < 1000,
            "two-phase pruned scan on live workspace took {elapsed_ms}ms (expected << 1000ms)"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df314_39_node_modules_pruned_when_real_dir_but_never_when_symlink_or_protected() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-df314-39-nm-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        assert!(
            Command::new("git")
                .current_dir(&base)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );

        fs::write(
            base.join(".gitignore"),
            "node_modules/\npackages/web/node_modules/\nignored_dir/\n",
        )
        .unwrap();
        fs::create_dir_all(base.join("node_modules/pkg")).unwrap();
        fs::write(base.join("node_modules/pkg/.env"), "PKG_SECRET=1").unwrap();
        fs::create_dir_all(base.join("node_modules/secrets")).unwrap();
        fs::write(base.join("node_modules/secrets/vault.txt"), "secret").unwrap();
        fs::create_dir_all(base.join("packages/web/node_modules")).unwrap();
        fs::write(base.join("packages/web/node_modules/.env"), "NESTED_NM=1").unwrap();
        fs::create_dir_all(base.join("ignored_dir")).unwrap();
        fs::write(base.join("ignored_dir/.env"), "ROOT_ENV=1").unwrap();

        let empty_pol = RepoPathPolicy::empty();
        let out_default =
            run_git_ls_files_ignored_for_stop(&base, &empty_pol).expect("default nm scan");
        assert!(out_default.status.success());
        let listed_default: Vec<String> = out_default
            .stdout
            .split(|&b| b == 0)
            .filter(|r| !r.is_empty())
            .map(|r| String::from_utf8_lossy(r).into_owned())
            .collect();
        assert!(
            listed_default.iter().all(|p| !p.starts_with("node_modules/")),
            "real root node_modules/ must be pruned: {listed_default:?}"
        );
        assert!(
            listed_default
                .iter()
                .any(|p| p == "packages/web/node_modules/.env"),
            "nested packages/web/node_modules/.env must NOT be pruned: {listed_default:?}"
        );
        assert!(
            listed_default.iter().any(|p| p == "ignored_dir/.env"),
            "ignored_dir/.env must still be scanned: {listed_default:?}"
        );
        let ctx_empty = PathContext::new_with_policy(&base, None, empty_pol.clone());
        assert!(!is_step2_ignored_protected_candidate_ctx(
            "node_modules/pkg/.env",
            &ctx_empty
        ));
        assert!(is_step2_ignored_protected_candidate_ctx(
            "packages/web/node_modules/.env",
            &ctx_empty
        ));

        // Custom Tier-1 rule covering `node_modules/secrets/**` disables pruning and catches it.
        let mut controls = PolicyControls::from_template(PolicyTemplateKind::Strict);
        controls
            .protected_paths_tier1
            .insert("node_modules/secrets/**".to_string());
        let custom_pol = RepoPathPolicy::from_controls(&controls).expect("custom nm policy");
        assert!(policy_protects_root_dir(&custom_pol, "node_modules"));
        let out_custom =
            run_git_ls_files_ignored_for_stop(&base, &custom_pol).expect("custom nm scan");
        assert!(out_custom.status.success());
        let listed_custom: Vec<String> = out_custom
            .stdout
            .split(|&b| b == 0)
            .filter(|r| !r.is_empty())
            .map(|r| String::from_utf8_lossy(r).into_owned())
            .collect();
        assert!(
            listed_custom
                .iter()
                .any(|p| p == "node_modules/secrets/vault.txt"),
            "custom policy protecting node_modules must scan it: {listed_custom:?}"
        );
        let ctx_custom = PathContext::new_with_policy(&base, None, custom_pol);
        assert!(is_step2_ignored_protected_candidate_ctx(
            "node_modules/secrets/vault.txt",
            &ctx_custom
        ));

        // Symlink `node_modules -> .agents` must NEVER be pruned.
        let sym_repo = base.join("sym-nm-repo");
        fs::create_dir_all(sym_repo.join(".agents")).unwrap();
        assert!(
            Command::new("git")
                .current_dir(&sym_repo)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );
        fs::write(sym_repo.join(".gitignore"), "node_modules\n").unwrap();
        std::os::unix::fs::symlink(".agents", sym_repo.join("node_modules")).unwrap();
        let sym_out = run_git_ls_files_ignored_for_stop(&sym_repo, &empty_pol).expect("sym nm");
        let sym_listed: Vec<String> = sym_out
            .stdout
            .split(|&b| b == 0)
            .filter(|r| !r.is_empty())
            .map(|r| String::from_utf8_lossy(r).into_owned())
            .collect();
        assert!(
            sym_listed.iter().any(|p| p == "node_modules"),
            "symlink node_modules -> .agents must never be pruned: {sym_listed:?}"
        );
        let sym_ctx = PathContext::new_with_policy(&sym_repo, None, empty_pol);
        assert!(
            is_step2_ignored_protected_candidate_ctx("node_modules", &sym_ctx),
            "symlink node_modules -> .agents must trigger Step 2 candidate check"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn df314_42_seed_temp_index_validates_dirc_flags_extensions_and_symlinks() {
        let nonce = crate::xml_envelope::generate_csprng_nonce_128().expect("nonce");
        let base = std::env::temp_dir().join(format!("cx-df314-42-seed-{}", &nonce[..12]));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let git = |args: &[&str]| {
            let out = Command::new("git")
                .current_dir(&base)
                .args(args)
                .output()
                .expect("git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "seed@cortex.local"]);
        git(&["config", "user.name", "Seed Test"]);
        fs::write(base.join("README.md"), "hello\n").unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", "init"]);

        let head_oid = git(&["rev-parse", "HEAD"]);
        let git_index = base.join(".git/index");
        let dst_ok = base.join("tmp-ok.index");
        assert!(
            seed_stop_temp_index_from_git_index(&git_index, &dst_ok, head_oid.len()),
            "standard v2 git index must seed cleanly"
        );
        assert_eq!(
            fs::read(&git_index).unwrap(),
            fs::read(&dst_ok).unwrap(),
            "seeded temp index must match .git/index bytes"
        );
        let _ = fs::remove_file(&dst_ok);

        // Symlinked index path rejected via O_NOFOLLOW.
        let sym_index = base.join("sym.index");
        std::os::unix::fs::symlink(&git_index, &sym_index).unwrap();
        let dst_sym = base.join("tmp-sym.index");
        assert!(
            !seed_stop_temp_index_from_git_index(&sym_index, &dst_sym, head_oid.len()),
            "symlinked index must be rejected"
        );
        assert!(!dst_sym.exists());

        // `assume-unchanged` (CE_VALID) rejected -> clean fallback.
        git(&["update-index", "--assume-unchanged", "README.md"]);
        let dst_au = base.join("tmp-au.index");
        assert!(
            !seed_stop_temp_index_from_git_index(&git_index, &dst_au, head_oid.len()),
            "assume-unchanged (CE_VALID) index must fall back"
        );
        assert!(!dst_au.exists());
        git(&["update-index", "--no-assume-unchanged", "README.md"]);

        // `skip-worktree` (upgrades DIRC to v3) rejected -> clean fallback.
        git(&["update-index", "--skip-worktree", "README.md"]);
        let dst_sw = base.join("tmp-sw.index");
        assert!(
            !seed_stop_temp_index_from_git_index(&git_index, &dst_sw, head_oid.len()),
            "skip-worktree (v3 DIRC) index must fall back"
        );
        assert!(!dst_sw.exists());

        // Unknown/split-index extension (`link`) rejected by DIRC validator.
        let mut crafted = fs::read(&git_index).unwrap();
        let tail_start = crafted.len() - 20;
        let checksum = crafted.split_off(tail_start);
        crafted.extend_from_slice(b"link");
        crafted.extend_from_slice(&0u32.to_be_bytes());
        crafted.extend_from_slice(&checksum);
        assert!(
            !is_safe_v2_git_index_for_stop_seed(&crafted, 20),
            "split-index `link` extension must fall back"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
