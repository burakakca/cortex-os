//! Dirty-buffer safe `.md` one-way ingestion (`0` writes to watched `.md` files),
//! external PR frontmatter quarantine (`HUMAN_VERIFIED` / `CONSTITUTIONAL` -> `PROVISIONAL`
//! unless anchored in local `APPROVED` `pending_hitl_mutations` or locked `_genesis/constitution.yaml`),
//! and `O_NOFOLLOW` + partial-staging (`git add -p`) guarded `cortex adr stamp --staged` (`AC-02.3`, §4.5).

use crate::db::{self, SqlitePool};
use crate::exocortex::Constitution;
use crate::ipc_auth::validate_scip_relative_path;
use crate::rcu::{IndexedNode, RcuIndex};
use crate::schema::{
    EpistemicStatus, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity, StageStatus,
};
use crate::tensor::{Embedder, active_quant_profile_id};
use crate::yaml_lite::{from_yaml_str, yaml_quote_string};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_MARKDOWN_ADR_BYTES: usize = 1024 * 1024; // 1 MiB safety cap

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkdownFrontmatter {
    #[serde(default)]
    pub uid: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub node_type: Option<NodeType>,
    #[serde(default)]
    pub reversibility: Option<Reversibility>,
    #[serde(default)]
    pub epistemic_status: Option<EpistemicStatus>,
    #[serde(default)]
    pub sensitivity: Option<Sensitivity>,
    #[serde(default)]
    pub valid_from: Option<String>,
    #[serde(default)]
    pub review_horizon_days: Option<i64>,
    #[serde(default)]
    pub cortex_stamp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAdrDocument {
    pub frontmatter: MarkdownFrontmatter,
    pub body: String,
    pub raw_frontmatter_yaml: Option<String>,
}

/// Split an ADR Markdown document into optional `--- ... ---` YAML frontmatter and Markdown body.
pub fn parse_markdown_adr(raw_md: &str) -> Result<ParsedAdrDocument, String> {
    let normalized = raw_md.strip_prefix('\u{feff}').unwrap_or(raw_md);
    let mut lines_iter = normalized.split_inclusive('\n');
    let Some(first_line) = lines_iter.next() else {
        return Ok(ParsedAdrDocument {
            frontmatter: MarkdownFrontmatter::default(),
            body: String::new(),
            raw_frontmatter_yaml: None,
        });
    };

    if first_line.trim() != "---" {
        return Ok(ParsedAdrDocument {
            frontmatter: MarkdownFrontmatter::default(),
            body: normalized.trim().to_string(),
            raw_frontmatter_yaml: None,
        });
    }

    let mut yaml_buf = String::new();
    let mut found_closing = false;
    let mut consumed_bytes = first_line.len();

    for line in lines_iter {
        consumed_bytes += line.len();
        if line.trim() == "---" || line.trim() == "..." {
            found_closing = true;
            break;
        }
        yaml_buf.push_str(line);
    }

    if !found_closing {
        return Err("unclosed YAML frontmatter (`---` missing closing `---`)".to_string());
    }

    let frontmatter: MarkdownFrontmatter = from_yaml_str(&yaml_buf)?;
    let body = normalized[consumed_bytes..].trim().to_string();

    Ok(ParsedAdrDocument {
        frontmatter,
        body,
        raw_frontmatter_yaml: Some(yaml_buf),
    })
}

fn read_markdown_readonly_nofollow(path: &Path) -> io::Result<String> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR markdown target must be a regular file",
        ));
    }
    if meta.len() > MAX_MARKDOWN_ADR_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR markdown file exceeds 1 MiB limit",
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize + 1);
    (&mut file)
        .take((MAX_MARKDOWN_ADR_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_MARKDOWN_ADR_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR markdown read exceeded 1 MiB limit",
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn derive_fallback_uid_from_path(md_path: &Path) -> String {
    let stem = md_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("adr");
    let cleaned: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "ADR-UNNAMED".to_string()
    } else if trimmed.starts_with("ADR-") || trimmed.starts_with("DEC-") || trimmed.starts_with("AX-") {
        trimmed.to_string()
    } else {
        format!("ADR-{trimmed}")
    }
}

fn derive_fallback_title(body: &str, uid: &str) -> String {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(heading) = trimmed.strip_prefix('#') {
            let clean = heading.trim_start_matches('#').trim();
            if !clean.is_empty() {
                return clean.to_string();
            }
        }
    }
    format!("Architecture Decision {uid}")
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MdSyncResult {
    pub node: NodeRecord,
    pub claimed_epistemic_status: EpistemicStatus,
    pub effective_epistemic_status: EpistemicStatus,
    pub downgraded_to_provisional: bool,
}

/// Dirty-buffer safe one-way `.md` ingestion (`AC-02.3`, §4.5):
/// - Strictly `0` writes / truncations / mtime mutations on `md_path`.
/// - Downgrades unapproved `HUMAN_VERIFIED` or `CONSTITUTIONAL` frontmatter claims to `PROVISIONAL`
///   unless backed by an `APPROVED` row in local `pending_hitl_mutations` or locked `Constitution` axiom.
pub fn sync_markdown_file_readonly(
    md_path: &Path,
    namespace: &str,
    constitution: &Constitution,
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    now_iso: &str,
) -> anyhow::Result<MdSyncResult> {
    let raw_md = read_markdown_readonly_nofollow(md_path)?;
    let parsed = parse_markdown_adr(&raw_md).map_err(anyhow::Error::msg)?;
    let fm = parsed.frontmatter;

    let uid = fm
        .uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_fallback_uid_from_path(md_path));

    let body = if parsed.body.is_empty() {
        fm.title.clone().unwrap_or_else(|| uid.clone())
    } else {
        parsed.body
    };
    let title = fm
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| derive_fallback_title(&body, &uid));

    let claimed = fm.epistemic_status.unwrap_or(EpistemicStatus::Provisional);

    let conn = cortex_pool.acquire()?;
    let has_approved_hitl = db::has_approved_hitl_for_uid(&conn, &uid)?;
    let has_locked_constitution_anchor = constitution
        .axioms
        .iter()
        .any(|ax| ax.id == uid && ax.statement.trim() == body.trim());

    let (effective, downgraded) = match claimed {
        EpistemicStatus::Provisional => (EpistemicStatus::Provisional, false),
        EpistemicStatus::HumanVerified => {
            if has_approved_hitl {
                (EpistemicStatus::HumanVerified, false)
            } else {
                (EpistemicStatus::Provisional, true)
            }
        }
        EpistemicStatus::Constitutional => {
            if has_locked_constitution_anchor || has_approved_hitl {
                (EpistemicStatus::Constitutional, false)
            } else {
                (EpistemicStatus::Provisional, true)
            }
        }
    };

    let node_type = fm.node_type.unwrap_or(if effective == EpistemicStatus::Constitutional {
        NodeType::Axiom
    } else {
        NodeType::Decision
    });
    let reversibility = fm.reversibility.unwrap_or(Reversibility::TwoWayDoor);
    let valid_from = fm
        .valid_from
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| now_iso.to_string());
    let review_horizon_days = fm.review_horizon_days.unwrap_or(180).max(1);

    let node_rec = if let Some(existing) = db::get_node_by_uid(&conn, &uid)? {
        if existing.epistemic_status == EpistemicStatus::Provisional
            && effective == EpistemicStatus::Provisional
            && (existing.title != title || existing.body != body)
            && valid_from > existing.valid_from
        {
            conn.execute(
                "UPDATE nodes
                 SET title = ?2, body = ?3, valid_from = ?4, updated_at = ?4,
                     change_reason = 'md_sync_provisional_refresh'
                 WHERE uid = ?1",
                rusqlite::params![uid, title, body, valid_from],
            )?;
            db::get_node_by_uid(&conn, &uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?
        } else {
            existing
        }
    } else {
        let new_node = NewNode {
            uid,
            namespace: namespace.to_string(),
            node_type,
            title,
            body,
            reversibility,
            epistemic_status: effective,
            stage_status: StageStatus::Active,
            sensitivity: fm.sensitivity,
            model_id: Some(active_quant_profile_id().to_string()),
            valid_from: valid_from.clone(),
            origin_trace_id: None,
            review_horizon_days: Some(review_horizon_days),
            created_at: valid_from,
        };
        let inserted = db::insert_node(&conn, &new_node)?;
        let indexed = IndexedNode::from_record(&inserted);
        let vec = if indexed.is_live_recallable() {
            embedder.embed_passage(&inserted.title, &inserted.body)
        } else {
            Vec::new()
        };
        rcu.upsert_node(Some(&conn), indexed, vec, &inserted.updated_at)?;
        inserted
    };

    Ok(MdSyncResult {
        node: node_rec,
        claimed_epistemic_status: claimed,
        effective_epistemic_status: effective,
        downgraded_to_provisional: downgraded,
    })
}

/// Read-only scan of all regular `.md` files in `dir_path` (skipping symlinks; `0` writes).
pub fn sync_markdown_dir_readonly(
    dir_path: &Path,
    namespace: &str,
    constitution: &Constitution,
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    now_iso: &str,
) -> anyhow::Result<Vec<MdSyncResult>> {
    match fs::symlink_metadata(dir_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                anyhow::bail!("markdown sync directory must be a non-symlink directory");
            }
        }
    }

    let mut md_paths: Vec<PathBuf> = Vec::new();
    for entry_res in fs::read_dir(dir_path)? {
        let entry = entry_res?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("md") {
            md_paths.push(path);
        }
    }
    md_paths.sort();

    let mut results = Vec::with_capacity(md_paths.len());
    for p in md_paths {
        results.push(sync_markdown_file_readonly(
            &p,
            namespace,
            constitution,
            cortex_pool,
            rcu,
            embedder,
            now_iso,
        )?);
    }
    Ok(results)
}

// ============================================================================
// `cortex adr stamp --staged`: `O_NOFOLLOW` + Partial-Staging (`git add -p`) Guard (§4.5)
// ============================================================================

#[derive(Debug)]
pub enum AdrStampError {
    PartialStagingDetected { paths: Vec<String> },
    NotStaged { path: String },
    NoStagedAdrFiles,
    UnsafePath { path: String, reason: String },
    GitError(String),
    Io(io::Error),
}

impl std::fmt::Display for AdrStampError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PartialStagingDetected { paths } => write!(
                f,
                "PARTIAL_STAGING_DETECTED: unstaged working-tree edits present alongside staged hunks in [{}]; stage or stash all changes before `cortex adr stamp --staged`",
                paths.join(", ")
            ),
            Self::NotStaged { path } => {
                write!(f, "ADR_NOT_STAGED: `{path}` has no staged changes in git index")
            }
            Self::NoStagedAdrFiles => {
                write!(f, "NO_STAGED_ADR_FILES: no staged `.md` ADR files found")
            }
            Self::UnsafePath { path, reason } => {
                write!(f, "UNSAFE_ADR_PATH (`{path}`): {reason}")
            }
            Self::GitError(msg) => write!(f, "GIT_DIFF_FAILED: {msg}"),
            Self::Io(e) => write!(f, "IO_ERROR: {e}"),
        }
    }
}

impl std::error::Error for AdrStampError {}

impl From<io::Error> for AdrStampError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdrStampOutcome {
    pub rel_path: String,
    pub cortex_stamp: String,
}

fn run_git_name_only(repo_root: &Path, cached: bool) -> Result<BTreeSet<String>, AdrStampError> {
    let mut cmd = Command::new("git");
    cmd.env("GIT_OPTIONAL_LOCKS", "0")
        .arg("-C")
        .arg(repo_root)
        .arg("diff");
    if cached {
        cmd.arg("--cached");
    }
    cmd.arg("--name-only");

    let out = cmd
        .output()
        .map_err(|e| AdrStampError::GitError(format!("failed to spawn git diff: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(AdrStampError::GitError(stderr.trim().to_string()));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(stdout
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect())
}

fn verify_no_symlink_ancestors_under_repo(repo_root: &Path, rel_path: &Path) -> Result<PathBuf, AdrStampError> {
    let mut cursor = repo_root.to_path_buf();
    let components: Vec<_> = rel_path.components().collect();
    for (idx, comp) in components.iter().enumerate() {
        cursor.push(comp);
        let is_leaf = idx + 1 == components.len();
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(AdrStampError::UnsafePath {
                        path: rel_path.display().to_string(),
                        reason: "symlink target or ancestor rejected (`O_NOFOLLOW`)".to_string(),
                    });
                }
                if is_leaf && !meta.file_type().is_file() {
                    return Err(AdrStampError::UnsafePath {
                        path: rel_path.display().to_string(),
                        reason: "ADR target must be a regular file".to_string(),
                    });
                }
            }
            Err(e) => return Err(AdrStampError::Io(e)),
        }
    }
    Ok(cursor)
}

fn inject_stamp_into_markdown(raw_md: &str, stamp_hex: &str, now_iso: &str) -> String {
    let normalized = raw_md.strip_prefix('\u{feff}').unwrap_or(raw_md);
    if normalized.starts_with("---\n") || normalized.starts_with("---\r\n") {
        let mut out = String::with_capacity(normalized.len() + 128);
        let mut lines = normalized.split_inclusive('\n');
        if let Some(first) = lines.next() {
            out.push_str(first);
        }
        let mut closed = false;
        for line in lines {
            let trimmed = line.trim();
            if !closed && (trimmed == "---" || trimmed == "...") {
                out.push_str(&format!(
                    "cortex_stamp: {}\nstamped_at: {}\n",
                    yaml_quote_string(stamp_hex),
                    yaml_quote_string(now_iso)
                ));
                out.push_str(line);
                closed = true;
            } else if !closed
                && (trimmed.starts_with("cortex_stamp:") || trimmed.starts_with("stamped_at:"))
            {
                continue;
            } else {
                out.push_str(line);
            }
        }
        out
    } else {
        format!(
            "---\ncortex_stamp: {}\nstamped_at: {}\n---\n{}",
            yaml_quote_string(stamp_hex),
            yaml_quote_string(now_iso),
            normalized
        )
    }
}

/// Stamp staged ADR `.md` files with `O_NOFOLLOW` and strict partial-staging (`git add -p`) protection (§4.5).
pub fn stamp_staged_adr_files(
    repo_root: &Path,
    explicit_rel_paths: Option<&[String]>,
    now_iso: &str,
) -> Result<Vec<AdrStampOutcome>, AdrStampError> {
    let unstaged = run_git_name_only(repo_root, false)?;
    let staged = run_git_name_only(repo_root, true)?;

    let targets: Vec<String> = match explicit_rel_paths {
        Some(list) if !list.is_empty() => list.to_vec(),
        _ => staged
            .iter()
            .filter(|p| {
                p.ends_with(".md")
                    && (p.starts_with("_cortex/")
                        || p.starts_with("docs/adr/")
                        || p.starts_with("adr/"))
            })
            .cloned()
            .collect(),
    };

    if targets.is_empty() {
        return Err(AdrStampError::NoStagedAdrFiles);
    }

    let mut partial_conflicts = Vec::new();
    let mut validated_targets: Vec<(String, PathBuf)> = Vec::with_capacity(targets.len());

    for raw_rel in &targets {
        let rel_path = validate_scip_relative_path(raw_rel).map_err(|reason| {
            AdrStampError::UnsafePath {
                path: raw_rel.clone(),
                reason: reason.to_string(),
            }
        })?;
        if !staged.contains(raw_rel.as_str()) {
            return Err(AdrStampError::NotStaged {
                path: raw_rel.clone(),
            });
        }
        if unstaged.contains(raw_rel.as_str()) {
            partial_conflicts.push(raw_rel.clone());
        }
        let abs_checked = verify_no_symlink_ancestors_under_repo(repo_root, &rel_path)?;
        validated_targets.push((raw_rel.clone(), abs_checked));
    }

    if !partial_conflicts.is_empty() {
        return Err(AdrStampError::PartialStagingDetected {
            paths: partial_conflicts,
        });
    }

    let mut outcomes = Vec::with_capacity(validated_targets.len());
    for (rel_str, abs_path) in validated_targets {
        let raw_md = read_markdown_readonly_nofollow(&abs_path)?;
        let parsed = parse_markdown_adr(&raw_md).map_err(|msg| AdrStampError::UnsafePath {
            path: rel_str.clone(),
            reason: msg,
        })?;
        let stamp_hex = blake3::hash(parsed.body.trim().as_bytes())
            .to_hex()
            .to_string();
        let stamped_content = inject_stamp_into_markdown(&raw_md, &stamp_hex, now_iso);

        let tmp_path = abs_path.with_extension(format!("md.stamp.tmp.{}", std::process::id()));
        {
            let mut opts = OpenOptions::new();
            opts.write(true)
                .create_new(true)
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW);
            let mut f = opts.open(&tmp_path)?;
            f.write_all(stamped_content.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, &abs_path)?;

        let add_out = Command::new("git")
            .env("GIT_OPTIONAL_LOCKS", "0")
            .arg("-C")
            .arg(repo_root)
            .arg("add")
            .arg("--")
            .arg(&rel_str)
            .output()
            .map_err(|e| AdrStampError::GitError(format!("git add failed: {e}")))?;
        if !add_out.status.success() {
            return Err(AdrStampError::GitError(
                String::from_utf8_lossy(&add_out.stderr).trim().to_string(),
            ));
        }

        outcomes.push(AdrStampOutcome {
            rel_path: rel_str,
            cortex_stamp: stamp_hex,
        });
    }

    Ok(outcomes)
}
