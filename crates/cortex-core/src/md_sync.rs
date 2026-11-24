//! Dirty-buffer safe `.md` one-way ingestion (`0` writes to watched `.md` files),
//! external PR frontmatter quarantine (`HUMAN_VERIFIED` / `CONSTITUTIONAL` -> `PROVISIONAL`
//! unless anchored in local `APPROVED` `pending_hitl_mutations` or locked `_genesis/constitution.yaml`),
//! and `O_NOFOLLOW` + partial-staging (`git add -p`) guarded `cortex adr stamp --staged` (`AC-02.3`, §4.5).

use crate::db::{self, SqlitePool};
use crate::exocortex::Constitution;
use crate::ipc_auth::{constant_time_eq, validate_scip_relative_path};
use crate::maintainers::{
    AdrSignedMetadata, adr_frontmatter_bound_digest, find_ancestor_maintainers_nofollow,
    verify_adr_signature,
};
use crate::rcu::{IndexedNode, RcuIndex};
use crate::retrieval::generate_csprng_nonce_hex;
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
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
    #[serde(default)]
    pub stamped_blake3: Option<String>,
    #[serde(default)]
    pub stamped_at: Option<String>,
    #[serde(default)]
    pub cortex_sig: Option<String>,
    #[serde(default)]
    pub cortex_signer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAdrDocument {
    pub frontmatter: MarkdownFrontmatter,
    pub body: String,
    pub raw_frontmatter_yaml: Option<String>,
}

/// Extract the raw Markdown body slice after optional `--- ... ---` YAML frontmatter
/// without stripping trailing newlines, matching `cortex-cli/src/adr.rs::split_markdown_frontmatter`.
fn raw_body_after_frontmatter(raw_md: &str) -> &str {
    let normalized = raw_md.strip_prefix('\u{feff}').unwrap_or(raw_md);
    let mut lines_iter = normalized.split_inclusive('\n');
    let Some(first_line) = lines_iter.next() else {
        return "";
    };
    if first_line.trim() != "---" {
        return normalized;
    }
    let mut consumed_bytes = first_line.len();
    for line in lines_iter {
        consumed_bytes += line.len();
        if line.trim() == "---" || line.trim() == "..." {
            return &normalized[consumed_bytes..];
        }
    }
    normalized
}

/// Compute the canonical ADR body BLAKE3 hex digest matching `cortex adr stamp` (`#04`).
pub fn compute_adr_body_blake3(raw_md: &str) -> String {
    let raw_body = raw_body_after_frontmatter(raw_md).trim_start_matches(['\r', '\n']);
    blake3::hash(raw_body.as_bytes()).to_hex().to_string()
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

/// Digest a maintainer `cortex_sig` must cover: the body `stamped_blake3` bound to the ADR's
/// `title`, `node_type`, `reversibility`, and `sensitivity` frontmatter.
pub fn adr_frontmatter_signing_digest(fm: &MarkdownFrontmatter, stamped_blake3: &str) -> String {
    let meta = AdrSignedMetadata {
        title: fm.title.as_deref().map(str::trim).unwrap_or(""),
        node_type: fm.node_type.map(|t| t.as_str()).unwrap_or(""),
        reversibility: fm.reversibility.map(|r| r.as_str()).unwrap_or(""),
        sensitivity: fm.sensitivity.map(|s| s.as_str()).unwrap_or(""),
    };
    adr_frontmatter_bound_digest(stamped_blake3, &meta)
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

    let parsed_body_trimmed = parsed.body.trim().to_string();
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
    let valid_from = fm
        .valid_from
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| now_iso.to_string());

    let mut conn = cortex_pool.acquire()?;
    let existing_opt = db::get_node_by_uid(&conn, &uid)?;
    // `uid` lookups are global across the shared `cortex.sqlite`; a Markdown file synced into
    // `namespace` must never overwrite or promote a node owned by another namespace.
    if let Some(ex) = existing_opt.as_ref()
        && ex.namespace != namespace
    {
        anyhow::bail!(
            "NAMESPACE_BOLA_DENIED: uid '{}' belongs to namespace '{}', not '{}'",
            uid,
            ex.namespace,
            namespace
        );
    }
    let is_high_risk = fm.reversibility == Some(Reversibility::OneWayDoor)
        || existing_opt.as_ref().is_some_and(|ex| {
            ex.reversibility == Reversibility::OneWayDoor
                || ex.epistemic_status == EpistemicStatus::Constitutional
        });
    let has_approved_hitl_for_content = existing_opt.as_ref().is_some_and(|ex| {
        ex.stage_status == StageStatus::Active && ex.title == title && ex.body == body
    }) && match existing_opt.as_ref().map(|ex| ex.epistemic_status) {
        Some(EpistemicStatus::Provisional) => db::has_approved_hitl_for_uid(&conn, &uid)?,
        Some(EpistemicStatus::HumanVerified) => db::has_verified_hitl_lineage_for_uid(&conn, &uid)?,
        _ => false,
    };
    let has_locked_constitution_anchor = constitution
        .axioms
        .iter()
        .any(|ax| ax.id == uid && ax.statement.trim() == body.trim());

    let verified_signer: Option<String> = if claimed == EpistemicStatus::HumanVerified {
        let stamp_opt = fm
            .stamped_blake3
            .as_deref()
            .or(fm.cortex_stamp.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let sig_opt = fm
            .cortex_sig
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if let (Some(stamp_hex), Some(sig_str)) = (stamp_opt, sig_opt) {
            let raw_body_trimmed_start =
                raw_body_after_frontmatter(&raw_md).trim_start_matches(['\r', '\n']);
            let raw_body_trimmed_nl = raw_body_trimmed_start.trim_end_matches(['\r', '\n']);
            let raw_blake3 = blake3::hash(raw_body_trimmed_start.as_bytes())
                .to_hex()
                .to_string();
            let stripped_nl_blake3 = blake3::hash(raw_body_trimmed_nl.as_bytes())
                .to_hex()
                .to_string();
            let trimmed_blake3 = blake3::hash(parsed_body_trimmed.as_bytes())
                .to_hex()
                .to_string();
            let stamp_lower = stamp_hex.to_ascii_lowercase();
            let hash_matches = constant_time_eq(raw_blake3.as_bytes(), stamp_lower.as_bytes())
                || constant_time_eq(stripped_nl_blake3.as_bytes(), stamp_lower.as_bytes())
                || constant_time_eq(trimmed_blake3.as_bytes(), stamp_lower.as_bytes());
            if hash_matches {
                if let Some(reg) = find_ancestor_maintainers_nofollow(md_path)? {
                    // `#13`: Always verify revocation cutoff against trusted `now_iso`,
                    // NEVER untrusted YAML frontmatter `stamped_at` or `valid_from`.
                    // The signature covers the body digest AND security-relevant frontmatter.
                    let bound = adr_frontmatter_signing_digest(&fm, &stamp_lower);
                    // A single `cortex_sig` is one approval: it only satisfies 1-of-N.
                    let required = reg.effective_quorum(is_high_risk, now_iso);
                    verify_adr_signature(
                        &reg,
                        &uid,
                        &bound,
                        sig_str,
                        fm.cortex_signer.as_deref(),
                        now_iso,
                    )
                    .filter(|_| required <= 1)
                } else {
                    None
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

    let (effective, downgraded) = match claimed {
        EpistemicStatus::Provisional => (EpistemicStatus::Provisional, false),
        EpistemicStatus::HumanVerified => {
            if verified_signer.is_some() || has_approved_hitl_for_content {
                (EpistemicStatus::HumanVerified, false)
            } else {
                (EpistemicStatus::Provisional, true)
            }
        }
        EpistemicStatus::Constitutional => {
            if has_locked_constitution_anchor {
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
    let review_horizon_days = fm.review_horizon_days.unwrap_or(180).max(1);

    let node_rec = if let Some(existing) = existing_opt {
        let promo_ts = if valid_from.as_str() > existing.valid_from.as_str() {
            Some(valid_from.as_str())
        } else if now_iso > existing.valid_from.as_str() {
            Some(now_iso)
        } else {
            None
        };
        if existing.epistemic_status == EpistemicStatus::Provisional
            && existing.stage_status == StageStatus::Active
            && effective == EpistemicStatus::HumanVerified
            && let Some(ts) = promo_ts
        {
            if let Some(ref signer_id) = verified_signer {
                // `#16`: Record + approve `PROMOTE_TEACH_RULE` at `existing.rev_seq` atomically
                // inside a transaction before promoting `PROVISIONAL -> HUMAN_VERIFIED`.
                let nonce = generate_csprng_nonce_hex()?;
                let mutation_id = format!("HITL-MDSYNC-{}", &nonce[..12]);
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                db::request_hitl_mutation(
                    &tx,
                    &mutation_id,
                    &uid,
                    existing.rev_seq,
                    HitlAction::PromoteTeachRule,
                    signer_id,
                    "md_sync verified maintainer signature",
                    ts,
                )?;
                db::approve_hitl_mutation(&tx, &mutation_id, ts)?;
                db::record_hitl_approval(
                    &tx,
                    &mutation_id,
                    signer_id,
                    "maintainer_sshsig",
                    fm.cortex_sig.as_deref(),
                    ts,
                )?;
                tx.execute(
                    "UPDATE nodes
                     SET title = ?2, body = ?3, epistemic_status = 'HUMAN_VERIFIED',
                         valid_from = ?4, updated_at = ?4,
                         change_reason = 'md_sync_maintainer_verified'
                     WHERE uid = ?1",
                    rusqlite::params![uid, title, body, ts],
                )?;
                tx.commit()?;
            } else {
                // Unsigned `.md` backed by an exact-content `APPROVED PROMOTE_TEACH_RULE` row:
                // promote without overwriting `title` or `body` (`#12`).
                conn.execute(
                    "UPDATE nodes
                     SET epistemic_status = 'HUMAN_VERIFIED',
                         valid_from = ?2, updated_at = ?2,
                         change_reason = 'md_sync_hitl_approved'
                     WHERE uid = ?1",
                    rusqlite::params![uid, ts],
                )?;
            }
            let promoted =
                db::get_node_by_uid(&conn, &uid)?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            let vec = embedder.embed_passage(&promoted.title, &promoted.body);
            rcu.upsert_node(
                Some(&conn),
                IndexedNode::from_record(&promoted),
                vec,
                &promoted.updated_at,
            )?;
            promoted
        } else if existing.epistemic_status == EpistemicStatus::Provisional
            && existing.stage_status == StageStatus::Active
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
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
        {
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
                Path::new(p)
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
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
        let _parsed = parse_markdown_adr(&raw_md).map_err(|msg| AdrStampError::UnsafePath {
            path: rel_str.clone(),
            reason: msg,
        })?;
        let stamp_hex = compute_adr_body_blake3(&raw_md);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintainers::{format_test_ring_pubkey, sign_adr_test_ring};
    use crate::tensor::DeterministicEmbedder;

    /// Test-ring signature over `(uid, frontmatter-bound digest)` exactly as `md_sync` verifies.
    fn sign_bound(id: &str, key: &[u8; 32], uid: &str, stamp: &str, fm_yaml: &str) -> String {
        let fm: MarkdownFrontmatter = from_yaml_str(fm_yaml).expect("parse test frontmatter");
        sign_adr_test_ring(id, key, uid, &adr_frontmatter_signing_digest(&fm, stamp))
    }

    #[test]
    fn md_sync_rejects_cross_namespace_hijack_single_sig_quorum_and_frontmatter_tamper() {
        let dir = std::env::temp_dir().join(format!("cx_md_c5_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        fs::create_dir_all(dir.join("_genesis")).expect("mkdir _genesis");
        fs::create_dir_all(dir.join("docs/adr")).expect("mkdir docs/adr");
        let (k_a, k_b) = ([0x71u8; 32], [0x72u8; 32]);
        fs::write(
            dir.join("_genesis/maintainers.toml"),
            format!(
                "quorum_one_way_door = 2\n[[maintainers]]\nid = \"alice\"\nname = \"A\"\nrole = \"lead\"\npubkey = \"{}\"\n\n[[maintainers]]\nid = \"bob\"\nname = \"B\"\nrole = \"lead\"\npubkey = \"{}\"\n",
                format_test_ring_pubkey(&k_a),
                format_test_ring_pubkey(&k_b),
            ),
        )
        .expect("write maintainers");
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let emb = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(emb.model_id());
        let constitution = Constitution::default_profile();
        let sync = |p: &Path, ns: &str, ts: &str| {
            sync_markdown_file_readonly(p, ns, &constitution, &pool, &rcu, &emb, ts)
        };
        let write_signed = |name: &str, uid: &str, signed_fm: &str, file_fm: &str, body: &str| {
            let stamp = blake3::hash(body.as_bytes()).to_hex().to_string();
            let sig = sign_bound("alice", &k_a, uid, &stamp, signed_fm);
            let p = dir.join("docs/adr").join(name);
            fs::write(
                &p,
                format!(
                    "---\nuid: \"{uid}\"\n{file_fm}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{stamp}\"\ncortex_sig: \"{sig}\"\n---\n\n{body}"
                ),
            )
            .expect("write md");
            p
        };

        // Vector A: victim-owned PROVISIONAL node cannot be overwritten/promoted from another namespace.
        let victim_md = dir.join("docs/adr/victim.md");
        fs::write(&victim_md, "---\nuid: \"ADR-C5-V\"\ntitle: \"Victim\"\n---\n\nVictim body.\n")
            .expect("write victim");
        sync(&victim_md, "ws:victim", "2026-11-18T10:00:00Z").expect("seed victim");
        let fm_two = "title: \"Hijack\"\nreversibility: \"two_way_door\"\n";
        let hijack = write_signed("hijack.md", "ADR-C5-V", fm_two, fm_two, "Attacker body.\n");
        let err = sync(&hijack, "ws:attacker", "2026-11-18T11:00:00Z").expect_err("cross-ns denied");
        assert!(err.to_string().contains("NAMESPACE_BOLA_DENIED"), "{err}");
        let conn = pool.acquire().expect("conn");
        let victim = db::get_node_by_uid(&conn, "ADR-C5-V").expect("q").expect("victim");
        drop(conn);
        assert_eq!(victim.namespace, "ws:victim");
        assert_eq!(victim.title, "Victim");
        assert_eq!(victim.epistemic_status, EpistemicStatus::Provisional);
        // Positive: the owning namespace may still promote with a valid 1-of-N two_way_door signature.
        let own = sync(&hijack, "ws:victim", "2026-11-18T11:00:00Z").expect("own ns sync");
        assert_eq!(own.node.epistemic_status, EpistemicStatus::HumanVerified);

        // Vector B1: a single signature cannot satisfy `quorum_one_way_door = 2`.
        let fm_owd = "title: \"OWD\"\nreversibility: \"one_way_door\"\n";
        let owd = write_signed("owd.md", "ADR-C5-OWD", fm_owd, fm_owd, "One way.\n");
        let r_owd = sync(&owd, "ws:victim", "2026-11-18T12:00:00Z").expect("sync owd");
        assert_eq!(r_owd.effective_epistemic_status, EpistemicStatus::Provisional);
        assert!(r_owd.downgraded_to_provisional);

        // Vector B2: post-signing frontmatter edits (sensitivity/node_type/title) invalidate cortex_sig.
        let fm_signed = "title: \"Orig\"\nreversibility: \"two_way_door\"\nsensitivity: \"local_only\"\n";
        let fm_tampered =
            "title: \"TAMPERED\"\nnode_type: \"AXIOM\"\nreversibility: \"two_way_door\"\nsensitivity: \"public\"\n";
        let tampered = write_signed("tamper.md", "ADR-C5-T", fm_signed, fm_tampered, "Body T.\n");
        let r_t = sync(&tampered, "ws:victim", "2026-11-18T12:00:00Z").expect("sync tampered");
        assert_eq!(r_t.effective_epistemic_status, EpistemicStatus::Provisional);
        assert!(r_t.downgraded_to_provisional);
        let intact = write_signed("intact.md", "ADR-C5-I", fm_signed, fm_signed, "Body I.\n");
        let r_i = sync(&intact, "ws:victim", "2026-11-18T12:00:00Z").expect("sync intact");
        assert_eq!(r_i.effective_epistemic_status, EpistemicStatus::HumanVerified);
        assert_eq!(r_i.node.sensitivity, Sensitivity::LocalOnly);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn accepts_maintainer_signed_adr_as_human_verified_and_quarantines_unsigned_pr_adr() {
        let dir = std::env::temp_dir().join(format!("cx_md_maint_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        fs::create_dir_all(dir.join("_genesis")).expect("mkdir _genesis");
        fs::create_dir_all(dir.join("docs/adr")).expect("mkdir docs/adr");

        let key_lead = [0x42u8; 32];
        let maint_toml = format!(
            "[[maintainers]]\nid = \"lead-eng\"\nname = \"Lead Eng\"\nrole = \"lead\"\npubkey = \"{}\"\n",
            format_test_ring_pubkey(&key_lead),
        );
        fs::write(dir.join("_genesis/maintainers.toml"), maint_toml).expect("write maintainers");

        let body_text = "All outbound RPC calls must propagate W3C traceparent headers.";
        let stamp_hex = blake3::hash(body_text.as_bytes()).to_hex().to_string();
        let sig = sign_bound("lead-eng", &key_lead, "ADR-050", &stamp_hex, "title: \"W3C Traceparent\"\n");

        let signed_md = dir.join("docs/adr/050-trace.md");
        fs::write(
            &signed_md,
            format!(
                "---\nuid: \"ADR-050\"\ntitle: \"W3C Traceparent\"\nepistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{stamp_hex}\"\ncortex_sig: \"{sig}\"\n---\n\n{body_text}\n"
            ),
        )
        .expect("write signed adr");

        let unsigned_md = dir.join("docs/adr/051-unsigned.md");
        fs::write(
            &unsigned_md,
            "---\nuid: \"ADR-051\"\ntitle: \"Unsigned PR\"\nepistemic_status: \"HUMAN_VERIFIED\"\n---\n\nUnverified claim.\n",
        )
        .expect("write unsigned adr");

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let emb = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(emb.model_id());
        let constitution = Constitution::default_profile();

        let res_signed = sync_markdown_file_readonly(
            &signed_md,
            "ns",
            &constitution,
            &pool,
            &rcu,
            &emb,
            "2026-11-18T12:00:00Z",
        )
        .expect("sync signed");
        assert_eq!(res_signed.effective_epistemic_status, EpistemicStatus::HumanVerified);
        assert!(!res_signed.downgraded_to_provisional);

        let res_unsigned = sync_markdown_file_readonly(
            &unsigned_md,
            "ns",
            &constitution,
            &pool,
            &rcu,
            &emb,
            "2026-11-18T12:00:00Z",
        )
        .expect("sync unsigned");
        assert_eq!(res_unsigned.effective_epistemic_status, EpistemicStatus::Provisional);
        assert!(res_unsigned.downgraded_to_provisional);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handles_trailing_newline_digest_revocation_clock_and_stale_hitl_guards() {
        let dir = std::env::temp_dir().join(format!("cx_md_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        fs::create_dir_all(dir.join("_genesis")).expect("mkdir _genesis");
        fs::create_dir_all(dir.join("docs/adr")).expect("mkdir docs/adr");

        let key_active = [0x51u8; 32];
        let key_revoked = [0x62u8; 32];
        let maint_toml = format!(
            "[[maintainers]]\nid = \"active-lead\"\nname = \"Active\"\nrole = \"lead\"\npubkey = \"{}\"\n\n\
             [[maintainers]]\nid = \"revoked-lead\"\nname = \"Revoked\"\nrole = \"lead\"\npubkey = \"{}\"\nrevoked_after = \"2026-05-01\"\n",
            format_test_ring_pubkey(&key_active),
            format_test_ring_pubkey(&key_revoked),
        );
        fs::write(dir.join("_genesis/maintainers.toml"), maint_toml).expect("write maintainers");

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let emb = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(emb.model_id());
        let constitution = Constitution::default_profile();

        // `#04`: Trailing newline digest matches `cortex-cli/src/adr.rs` (`trim_start_matches(['\r', '\n'])`).
        let body_with_nl = "# ADR-060\n\nAll DB writes must use WAL transactions.\n";
        let cli_style_stamp = blake3::hash(body_with_nl.as_bytes()).to_hex().to_string();
        let sig_active = sign_bound("active-lead", &key_active, "ADR-060", &cli_style_stamp, "title: \"WAL Transactions\"\n");
        let nl_md = dir.join("docs/adr/060-wal.md");
        let nl_raw = format!(
            "---\nuid: \"ADR-060\"\ntitle: \"WAL Transactions\"\nepistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{cli_style_stamp}\"\ncortex_sig: \"{sig_active}\"\n---\n\n{body_with_nl}"
        );
        assert_eq!(compute_adr_body_blake3(&nl_raw), cli_style_stamp);
        fs::write(&nl_md, &nl_raw).expect("write nl md");

        let res_nl = sync_markdown_file_readonly(
            &nl_md,
            "ns",
            &constitution,
            &pool,
            &rcu,
            &emb,
            "2026-11-18T12:00:00Z",
        )
        .expect("sync trailing nl adr");
        assert_eq!(res_nl.effective_epistemic_status, EpistemicStatus::HumanVerified);
        assert!(!res_nl.downgraded_to_provisional);

        // `#13`: Revoked key with attacker-backdated `stamped_at` & `valid_from` MUST be rejected at trusted `now_iso`.
        let rev_body = "Revoked signer claim.\n";
        let rev_stamp = blake3::hash(rev_body.as_bytes()).to_hex().to_string();
        let rev_sig = sign_bound("revoked-lead", &key_revoked, "ADR-061", &rev_stamp, "title: \"Backdated Revoked\"\n");
        let rev_md = dir.join("docs/adr/061-revoked.md");
        fs::write(
            &rev_md,
            format!(
                "---\nuid: \"ADR-061\"\ntitle: \"Backdated Revoked\"\nepistemic_status: \"HUMAN_VERIFIED\"\nstamped_at: \"2026-01-01T00:00:00Z\"\nvalid_from: \"2026-01-01T00:00:00Z\"\nstamped_blake3: \"{rev_stamp}\"\ncortex_sig: \"{rev_sig}\"\n---\n\n{rev_body}"
            ),
        )
        .expect("write revoked md");
        let res_rev = sync_markdown_file_readonly(
            &rev_md,
            "ns",
            &constitution,
            &pool,
            &rcu,
            &emb,
            "2026-11-18T12:00:00Z",
        )
        .expect("sync revoked");
        assert_eq!(res_rev.effective_epistemic_status, EpistemicStatus::Provisional);
        assert!(res_rev.downgraded_to_provisional);

        // `#16` + `#12`: Existing `PROVISIONAL` node promoted by verified `cortex_sig` records
        // `PROMOTE_TEACH_RULE` inside TX and passes hardened `trg_nodes_guard_verified_hitl`.
        let prov_md = dir.join("docs/adr/062-promote.md");
        fs::write(
            &prov_md,
            "---\nuid: \"ADR-062\"\ntitle: \"Draft Rule\"\nepistemic_status: \"HUMAN_VERIFIED\"\nvalid_from: \"2026-11-18T10:00:00Z\"\n---\n\nOriginal unsigned draft.\n",
        )
        .expect("write unsigned draft");
        let r_draft = sync_markdown_file_readonly(
            &prov_md,
            "ns",
            &constitution,
            &pool,
            &rcu,
            &emb,
            "2026-11-18T10:00:00Z",
        )
        .expect("sync draft");
        assert_eq!(r_draft.node.epistemic_status, EpistemicStatus::Provisional);

        // `#12`: An `APPROVED DEPRECATE` row must NOT authorize `has_approved_hitl_for_uid` or self-promotion!
        {
            let conn = pool.acquire().expect("conn");
            db::request_hitl_mutation(
                &conn,
                "MUT-WRONG-DEP-062",
                "ADR-062",
                r_draft.node.rev_seq,
                HitlAction::Deprecate,
                "lead",
                "wrong action",
                "2026-11-18T10:05:00Z",
            )
            .expect("req dep");
            db::approve_hitl_mutation(&conn, "MUT-WRONG-DEP-062", "2026-11-18T10:05:01Z")
                .expect("app dep");
            assert!(!db::has_approved_hitl_for_uid(&conn, "ADR-062").expect("check hitl"));
        }
        let r_wrong_action = sync_markdown_file_readonly(
            &prov_md,
            "ns",
            &constitution,
            &pool,
            &rcu,
            &emb,
            "2026-11-18T10:10:00Z",
        )
        .expect("sync wrong action");
        assert_eq!(r_wrong_action.node.epistemic_status, EpistemicStatus::Provisional);
        assert!(r_wrong_action.downgraded_to_provisional);

        // `#12`: Even WITH an `APPROVED PROMOTE_TEACH_RULE`, unsigned `.md` CANNOT overwrite `body` while self-promoting!
        {
            let conn = pool.acquire().expect("conn");
            db::request_hitl_mutation(
                &conn,
                "MUT-PROM-062",
                "ADR-062",
                r_draft.node.rev_seq,
                HitlAction::PromoteTeachRule,
                "lead",
                "approved original draft",
                "2026-11-18T10:11:00Z",
            )
            .expect("req prom");
            db::approve_hitl_mutation(&conn, "MUT-PROM-062", "2026-11-18T10:11:01Z")
                .expect("app prom");
            assert!(db::has_approved_hitl_for_uid(&conn, "ADR-062").expect("check hitl true"));
        }
        fs::write(
            &prov_md,
            "---\nuid: \"ADR-062\"\ntitle: \"Draft Rule\"\nepistemic_status: \"HUMAN_VERIFIED\"\nvalid_from: \"2026-11-18T10:12:00Z\"\n---\n\nTAMPERED UNSIGNED BODY.\n",
        )
        .expect("write tampered unsigned");
        let r_tampered = sync_markdown_file_readonly(
            &prov_md,
            "ns",
            &constitution,
            &pool,
            &rcu,
            &emb,
            "2026-11-18T10:12:00Z",
        )
        .expect("sync tampered");
        assert_eq!(r_tampered.node.epistemic_status, EpistemicStatus::Provisional);
        assert!(r_tampered.downgraded_to_provisional);
        // Updating the provisional body incremented `rev_seq`, invalidating the stale `MUT-PROM-062` row!
        {
            let conn = pool.acquire().expect("conn");
            assert!(!db::has_approved_hitl_for_uid(&conn, "ADR-062").expect("stale rev rejected"));
        }

        // Now maintainer signs the updated body -> `#16` TX records+approves `PROMOTE_TEACH_RULE` and promotes cleanly!
        let signed_body = "Maintainer approved body.\n";
        let signed_stamp = blake3::hash(signed_body.as_bytes()).to_hex().to_string();
        let signed_sig = sign_bound("active-lead", &key_active, "ADR-062", &signed_stamp, "title: \"Verified Rule\"\n");
        fs::write(
            &prov_md,
            format!(
                "---\nuid: \"ADR-062\"\ntitle: \"Verified Rule\"\nepistemic_status: \"HUMAN_VERIFIED\"\nvalid_from: \"2026-11-18T10:20:00Z\"\nstamped_blake3: \"{signed_stamp}\"\ncortex_sig: \"{signed_sig}\"\n---\n\n{signed_body}"
            ),
        )
        .expect("write signed update");
        let r_promoted = sync_markdown_file_readonly(
            &prov_md,
            "ns",
            &constitution,
            &pool,
            &rcu,
            &emb,
            "2026-11-18T10:20:00Z",
        )
        .expect("sync signed promotion");
        assert_eq!(r_promoted.node.epistemic_status, EpistemicStatus::HumanVerified);
        assert!(!r_promoted.downgraded_to_provisional);
        assert!(rcu.load_snapshot().find_live_node("ADR-062").is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
