//! Git-object, staged-index, and worktree target ADR readers for `ci_check::adr_lifecycle`.

#![forbid(unsafe_code)]

use super::git_batch::{GitBatchBlobReader, GitTreeBlobOutcome, split_nul_terminated_records};
use super::{MAX_CI_SOURCE_BLOB_BYTES, POLICY_TAMPER_DETECTED, read_nofollow_utf8_file};
use cortex_core::adr_id::derive_canonical_adr_fallback_uid;
use cortex_core::adr_lifecycle::{
    ADR_LIFECYCLE_LEDGER_REL_PATH, AdrLifecycleLedger, MAX_ADR_LIFECYCLE_LEDGER_BYTES,
    parse_and_validate_adr_lifecycle_ledger,
};
use cortex_core::ipc_auth::constant_time_eq;
use cortex_core::maintainers::{MaintainersRegistry, SignatureDecision, verify_adr_veto_sshsig};
use cortex_core::md_sync::{
    MarkdownFrontmatter, adr_frontmatter_signing_digest, parse_markdown_adr,
    raw_body_after_frontmatter,
};
use cortex_core::path_globs::extract_path_globs_from_text;
use cortex_core::schema::{EpistemicStatus, NodeType, Reversibility};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

pub(super) struct ParsedCiTargetAdr {
    pub uid: String,
    pub raw: String,
    pub fm: MarkdownFrontmatter,
    pub path_globs: Vec<String>,
    pub bound_digest: Option<String>,
    pub is_constitutional: bool,
    pub is_high_risk: bool,
}

pub(super) fn tamper_err(msg: impl Into<String>) -> (u8, String) {
    (
        POLICY_TAMPER_DETECTED,
        format!("POLICY_TAMPER_DETECTED: {}", msg.into()),
    )
}

fn parse_ci_target_adr(
    rel_path: &str,
    raw: &str,
    constitution_axioms: &HashSet<String>,
) -> Option<(String, ParsedCiTargetAdr)> {
    let parsed = parse_markdown_adr(raw).ok()?;
    let fm = parsed.frontmatter;
    let uid = fm
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_canonical_adr_fallback_uid(Path::new(rel_path)));
    let path_globs = if !fm.path_globs.is_empty() {
        fm.path_globs.clone()
    } else {
        parsed
            .raw_frontmatter_yaml
            .as_deref()
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };

    let sb = fm
        .stamped_blake3
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let cs = fm
        .cortex_stamp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let conflict = matches!(
        (sb, cs),
        (Some(a), Some(b))
            if !constant_time_eq(
                a.to_ascii_lowercase().as_bytes(),
                b.to_ascii_lowercase().as_bytes()
            )
    );
    let bound_digest = if conflict {
        None
    } else if let Some(stamp_hex) = sb.or(cs) {
        if stamp_hex.len() == 64 && stamp_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            let stamp_lower = stamp_hex.to_ascii_lowercase();
            let raw_after = raw_body_after_frontmatter(raw).trim_start_matches(['\r', '\n']);
            let raw_stripped = raw_after.trim_end_matches(['\r', '\n']);
            let ok = [
                blake3::hash(raw_after.as_bytes()).to_hex().to_string(),
                blake3::hash(raw_stripped.as_bytes()).to_hex().to_string(),
                blake3::hash(parsed.body.trim().as_bytes())
                    .to_hex()
                    .to_string(),
            ]
            .iter()
            .any(|h| constant_time_eq(h.as_bytes(), stamp_lower.as_bytes()));
            if ok {
                let expected = adr_frontmatter_signing_digest(&fm, &stamp_lower);
                if let Some(claimed) = fm
                    .cortex_bound_blake3
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    (claimed.len() == 64
                        && claimed.bytes().all(|b| b.is_ascii_hexdigit())
                        && constant_time_eq(
                            claimed.to_ascii_lowercase().as_bytes(),
                            expected.as_bytes(),
                        ))
                    .then_some(expected)
                } else {
                    Some(expected)
                }
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let up = uid.to_ascii_uppercase();
    let is_constitutional = fm.epistemic_status == Some(EpistemicStatus::Constitutional)
        || fm.node_type == Some(NodeType::Axiom)
        || constitution_axioms.contains(&up);
    let is_high_risk = fm.reversibility == Some(Reversibility::OneWayDoor) || is_constitutional;
    Some((
        up,
        ParsedCiTargetAdr {
            uid,
            raw: raw.to_string(),
            fm,
            path_globs,
            bound_digest,
            is_constitutional,
            is_high_risk,
        },
    ))
}

pub(super) fn load_base_constitution_axiom_ids(
    batch: &mut GitBatchBlobReader,
    policy_dir: Option<&Path>,
    effective_base: &str,
) -> HashSet<String> {
    let raw_opt = if let Some(pdir) = policy_dir {
        read_nofollow_utf8_file(&pdir.join("_genesis").join("constitution.yaml"), 64 * 1024).ok()
    } else {
        None
    }
    .or_else(
        || match batch.inspect_blob(effective_base, "_genesis/constitution.yaml", 64 * 1024) {
            GitTreeBlobOutcome::RegularUtf8(s) => Some(s),
            _ => None,
        },
    );
    let Some(raw) = raw_opt else {
        return HashSet::new();
    };
    let Ok(c) = cortex_core::Constitution::from_yaml_str(&raw) else {
        return HashSet::new();
    };
    c.axioms
        .into_iter()
        .map(|a| a.id.trim().to_ascii_uppercase())
        .filter(|id| !id.is_empty())
        .collect()
}

pub(super) fn check_cortex_dir_entry_in_git(
    batch: &mut GitBatchBlobReader,
    rev: &str,
) -> Result<(), (u8, String)> {
    if let Some(meta) = batch.lookup_entry(rev, "_cortex")?
        && (meta.mode == "120000" || meta.mode == "160000")
    {
        return Err(tamper_err(format!(
            "`_cortex` at `{rev}` is a symlink or gitlink (mode `{}`)",
            meta.mode
        )));
    }
    let variants = batch.find_case_variants_in_tree(rev, "_cortex", ADR_LIFECYCLE_LEDGER_REL_PATH)?;
    if !variants.is_empty() {
        return Err(tamper_err(format!(
            "case-colliding ADR lifecycle ledger path(s) at `{rev}`: [{}]",
            variants.join(", ")
        )));
    }
    Ok(())
}

pub(super) fn load_ledger_from_git(
    batch: &mut GitBatchBlobReader,
    rev: &str,
) -> Result<Option<AdrLifecycleLedger>, (u8, String)> {
    match batch.inspect_blob(
        rev,
        ADR_LIFECYCLE_LEDGER_REL_PATH,
        MAX_ADR_LIFECYCLE_LEDGER_BYTES,
    ) {
        GitTreeBlobOutcome::Missing => Ok(None),
        GitTreeBlobOutcome::RegularUtf8(raw) => {
            let parsed = parse_and_validate_adr_lifecycle_ledger(raw.as_bytes()).map_err(|e| {
                tamper_err(format!(
                    "invalid `{ADR_LIFECYCLE_LEDGER_REL_PATH}` at `{rev}`: {e}"
                ))
            })?;
            Ok(Some(parsed))
        }
        GitTreeBlobOutcome::Symlink { target } => Err(tamper_err(format!(
            "`{ADR_LIFECYCLE_LEDGER_REL_PATH}` at `{rev}` is a symlink (`{target}`)"
        ))),
        GitTreeBlobOutcome::NonRegularObject { mode, kind } => Err(tamper_err(format!(
            "`{ADR_LIFECYCLE_LEDGER_REL_PATH}` at `{rev}` has non-regular mode `{mode}` ({kind})"
        ))),
        GitTreeBlobOutcome::Oversize { size_bytes } => Err(tamper_err(format!(
            "`{ADR_LIFECYCLE_LEDGER_REL_PATH}` at `{rev}` exceeds 512 KiB cap ({size_bytes} bytes)"
        ))),
        GitTreeBlobOutcome::InvalidUtf8 { .. } => Err(tamper_err(format!(
            "`{ADR_LIFECYCLE_LEDGER_REL_PATH}` at `{rev}` is not valid UTF-8"
        ))),
        GitTreeBlobOutcome::GitError { reason } => Err(tamper_err(format!(
            "failed reading `{ADR_LIFECYCLE_LEDGER_REL_PATH}` at `{rev}`: {reason}"
        ))),
    }
}

pub(super) fn collect_git_adrs_by_uid(
    batch: &mut GitBatchBlobReader,
    rev: &str,
    constitution_axioms: &HashSet<String>,
) -> Result<HashMap<String, Vec<ParsedCiTargetAdr>>, (u8, String)> {
    let mut map: HashMap<String, Vec<ParsedCiTargetAdr>> = HashMap::new();
    for dir in ["docs/adr", "_cortex/decisions"] {
        let paths = batch.list_markdown_files_in_dir(rev, dir)?;
        for rel in paths {
            if let GitTreeBlobOutcome::RegularUtf8(raw) =
                batch.inspect_blob(rev, &rel, MAX_CI_SOURCE_BLOB_BYTES)
                && let Some((up, info)) = parse_ci_target_adr(&rel, &raw, constitution_axioms)
            {
                map.entry(up).or_default().push(info);
            }
        }
    }
    Ok(map)
}

pub(super) fn collect_staged_adrs_by_uid(
    batch: &mut GitBatchBlobReader,
    workspace: &Path,
    constitution_axioms: &HashSet<String>,
) -> Result<HashMap<String, Vec<ParsedCiTargetAdr>>, (u8, String)> {
    let unmerged = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "ls-files",
            "--unmerged",
            "-z",
            "--",
            "docs/adr",
            "_cortex/decisions",
        ])
        .output()
        .map_err(|e| tamper_err(format!("git ls-files --unmerged (ADRs) failed: {e}")))?;
    if !unmerged.stdout.is_empty() {
        return Err(tamper_err(
            "staged ADR directory (`docs/adr` or `_cortex/decisions`) has unmerged index conflicts",
        ));
    }

    let stage_out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args([
            "ls-files",
            "--stage",
            "-z",
            "--",
            "docs/adr",
            "_cortex/decisions",
        ])
        .output()
        .map_err(|e| tamper_err(format!("git ls-files --stage (ADRs) failed: {e}")))?;
    let mut map: HashMap<String, Vec<ParsedCiTargetAdr>> = HashMap::new();
    for rec in split_nul_terminated_records(&stage_out.stdout) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = std::str::from_utf8(&rec[..tab]).unwrap_or("");
        let path = std::str::from_utf8(&rec[tab + 1..]).unwrap_or("");
        if !path
            .rsplit('.')
            .next()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        {
            continue;
        }
        let mut parts = meta.split_whitespace();
        let mode = parts.next().unwrap_or("");
        let blob_oid = parts.next().unwrap_or("");
        if mode != "100644" && mode != "100755" {
            return Err(tamper_err(format!(
                "staged ADR `{path}` has non-regular mode `{mode}`"
            )));
        }
        // Stream staged blob OID via the persistent `git cat-file --batch` pipe (`O(1)` spawns,
        // bounded by header size before reading into memory).
        let bytes = match batch.read_blob_via_batch(blob_oid, MAX_CI_SOURCE_BLOB_BYTES) {
            Ok(b) => b,
            Err(GitTreeBlobOutcome::Oversize { .. }) => continue,
            Err(_) => return Err(tamper_err(format!("failed reading staged ADR `{path}`"))),
        };
        if let Ok(raw) = std::str::from_utf8(&bytes)
            && let Some((up, info)) = parse_ci_target_adr(path, raw, constitution_axioms)
        {
            map.entry(up).or_default().push(info);
        }
    }
    Ok(map)
}

pub(super) fn collect_worktree_adrs_by_uid(
    workspace: &Path,
    constitution_axioms: &HashSet<String>,
) -> Result<HashMap<String, Vec<ParsedCiTargetAdr>>, (u8, String)> {
    let mut map: HashMap<String, Vec<ParsedCiTargetAdr>> = HashMap::new();
    for dir_rel in ["docs/adr", "_cortex/decisions"] {
        let dir = workspace.join(dir_rel);
        let Ok(meta) = fs::symlink_metadata(&dir) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let path = ent.path();
            let Ok(em) = fs::symlink_metadata(&path) else {
                continue;
            };
            if em.file_type().is_symlink() || !em.is_file() {
                continue;
            }
            if !path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"))
            {
                continue;
            }
            let rel = format!(
                "{dir_rel}/{}",
                path.file_name().unwrap_or_default().to_string_lossy()
            );
            if let Ok(raw) = read_nofollow_utf8_file(&path, MAX_CI_SOURCE_BLOB_BYTES)
                && let Some((up, info)) = parse_ci_target_adr(&rel, &raw, constitution_axioms)
            {
                map.entry(up).or_default().push(info);
            }
        }
    }
    Ok(map)
}

pub(super) fn collect_git_vetoers(
    reg: &MaintainersRegistry,
    uid: &str,
    target: &ParsedCiTargetAdr,
    now_iso: &str,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(ref bound) = target.bound_digest else {
        return out;
    };
    for sig in &target.fm.cortex_sigs {
        if sig.decision == SignatureDecision::Veto
            && !sig.sig.trim().is_empty()
            && let Some(vid) = verify_adr_veto_sshsig(
                reg,
                uid,
                bound,
                &sig.sig,
                Some(sig.signer.as_str()).filter(|s| !s.trim().is_empty()),
                now_iso,
            )
        {
            out.insert(vid);
        }
    }
    out
}

pub(super) fn read_staged_lifecycle_ledger(
    batch: &mut GitBatchBlobReader,
    workspace: &Path,
) -> Result<(Option<AdrLifecycleLedger>, bool), (u8, String)> {
    // Use Git's native case-insensitive pathspec so `pre-commit` never dumps tens of MB of
    // unrelated tracked files while still catching `_CORTEX/adr_lifecycle.json` case variants.
    const ICASE_LEDGER_SPEC: &str = ":(icase)_cortex/adr_lifecycle.json";
    let unmerged = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["ls-files", "--unmerged", "-z", "--", ICASE_LEDGER_SPEC])
        .output()
        .map_err(|e| tamper_err(format!("git ls-files --unmerged failed: {e}")))?;
    if !unmerged.stdout.is_empty() {
        return Err(tamper_err(format!(
            "`{ADR_LIFECYCLE_LEDGER_REL_PATH}` has unmerged index conflicts"
        )));
    }

    let stage_out = Command::new("git")
        .arg("-C")
        .arg(workspace)
        .args(["ls-files", "--stage", "-z", "--", ICASE_LEDGER_SPEC])
        .output()
        .map_err(|e| tamper_err(format!("git ls-files --stage failed: {e}")))?;
    let mut found_canonical: Option<(String, String)> = None;
    for rec in split_nul_terminated_records(&stage_out.stdout) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = std::str::from_utf8(&rec[..tab]).unwrap_or("");
        let path = std::str::from_utf8(&rec[tab + 1..]).unwrap_or("");
        if path.eq_ignore_ascii_case(ADR_LIFECYCLE_LEDGER_REL_PATH) {
            if path != ADR_LIFECYCLE_LEDGER_REL_PATH {
                return Err(tamper_err(format!(
                    "case-colliding staged ADR lifecycle ledger path `{path}`"
                )));
            }
            let mut parts = meta.split_whitespace();
            let mode = parts.next().unwrap_or("");
            let oid = parts.next().unwrap_or("");
            found_canonical = Some((mode.to_string(), oid.to_string()));
        }
    }
    let Some((mode, blob_oid)) = found_canonical else {
        return Ok((None, false));
    };
    if mode != "100644" && mode != "100755" {
        return Err(tamper_err(format!(
            "staged `{ADR_LIFECYCLE_LEDGER_REL_PATH}` has non-regular mode `{mode}`"
        )));
    }

    let bytes = match batch.read_blob_via_batch(&blob_oid, MAX_ADR_LIFECYCLE_LEDGER_BYTES) {
        Ok(b) => b,
        Err(GitTreeBlobOutcome::Oversize { size_bytes }) => {
            return Err(tamper_err(format!(
                "staged `{ADR_LIFECYCLE_LEDGER_REL_PATH}` exceeds 512 KiB cap ({size_bytes} bytes)"
            )));
        }
        Err(_) => {
            return Err(tamper_err(
                "failed reading staged `_cortex/adr_lifecycle.json` blob",
            ));
        }
    };
    let parsed = parse_and_validate_adr_lifecycle_ledger(&bytes).map_err(|e| {
        tamper_err(format!(
            "invalid staged `{ADR_LIFECYCLE_LEDGER_REL_PATH}`: {e}"
        ))
    })?;
    Ok((Some(parsed), true))
}
