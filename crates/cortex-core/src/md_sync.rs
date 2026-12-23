//! Dirty-buffer safe `.md` one-way ingestion (`0` writes to watched `.md` files),
//! external PR frontmatter quarantine (`HUMAN_VERIFIED` / `CONSTITUTIONAL` -> `PROVISIONAL`
//! unless anchored in local `APPROVED` `pending_hitl_mutations` or locked `_genesis/constitution.yaml`),
//! and `O_NOFOLLOW` + partial-staging (`git add -p`) guarded `cortex adr stamp --staged` (`AC-02.3`, §4.5).

use crate::adr_frontmatter_lint::has_any_epistemic_frontmatter_field;
use crate::audit_ledger::{AuditLedgerInput, AuditLedgerStore};
use crate::db::{self, ApprovalAttestation, SqlitePool};
use crate::exocortex::Constitution;
use crate::ipc_auth::{constant_time_eq, validate_scip_relative_path};
use crate::maintainers::{
    AdrSignatureEntry, AdrSignedMetadata, CORTEX_SSHSIG_NAMESPACE, DecisionScopeTarget,
    MaintainersRegistry, SignatureDecision, adr_frontmatter_bound_digest,
    find_ancestor_maintainers_nofollow, verify_adr_signatures_against_policy,
};
pub(crate) use crate::md_sync_edges::extract_risk_tags_from_node_body;
pub use crate::md_sync_edges::{
    SupersedesAuthorizationContext, epistemic_meta_matches_frontmatter,
    is_adr_edge_authorized_for_pair, sync_adr_amendments_authorized,
    sync_adr_epistemic_meta_for_node, sync_supersedes_edges_authorized,
    sync_supersedes_edges_idempotent,
};
use crate::path_globs::extract_path_globs_from_text;
use crate::policy_ratchet::{
    PolicyLockfile, effective_quorum_floor, find_ancestor_policy_lock_nofollow,
};
use crate::rcu::{IndexedNode, RcuIndex};
use crate::retrieval::generate_csprng_nonce_hex;
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use crate::tensor::Embedder;
use crate::yaml_lite::{
    from_yaml_str, reject_disallowed_yaml_controls, reject_single_line_control_chars,
    validate_single_line_fields, yaml_quote_string,
};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const MAX_MARKDOWN_ADR_BYTES: usize = 1024 * 1024; // 1 MiB safety cap

fn deserialize_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
        Null,
    }
    match Option::<OneOrMany>::deserialize(deserializer)? {
        None | Some(OneOrMany::Null) => Ok(Vec::new()),
        Some(OneOrMany::One(s)) => {
            let t = s.trim();
            if t.is_empty() {
                Ok(Vec::new())
            } else {
                Ok(vec![t.to_string()])
            }
        }
        Some(OneOrMany::Many(v)) => Ok(v),
    }
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cortex_bound_blake3: Option<String>,
    #[serde(default)]
    pub stamped_at: Option<String>,
    #[serde(default)]
    pub cortex_sig: Option<String>,
    #[serde(default)]
    pub cortex_signer: Option<String>,
    #[serde(default)]
    pub cortex_sigs: Vec<AdrSignatureEntry>,
    #[serde(default)]
    pub path_globs: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub risk_tags: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub supersedes: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec", skip_serializing_if = "Vec::is_empty")]
    pub amends: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec", skip_serializing_if = "Vec::is_empty")]
    pub assumptions: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec", skip_serializing_if = "Vec::is_empty")]
    pub revisit_if: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec", skip_serializing_if = "Vec::is_empty")]
    pub exclude_path_globs: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec", skip_serializing_if = "Vec::is_empty")]
    pub verified_by: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAdrDocument {
    pub frontmatter: MarkdownFrontmatter,
    pub body: String,
    pub raw_frontmatter_yaml: Option<String>,
}

/// Extract the raw Markdown body slice after optional `--- ... ---` YAML frontmatter
/// without stripping trailing newlines, matching `cortex-cli/src/adr.rs::split_markdown_frontmatter`.
pub fn raw_body_after_frontmatter(raw_md: &str) -> &str {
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
    if raw_md.as_bytes().contains(&0) {
        return Err("ADR markdown contains disallowed NUL byte".to_string());
    }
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
    if let Some(uid) = frontmatter.uid.as_deref() {
        reject_single_line_control_chars(uid, "uid")?;
    }
    validate_single_line_fields(&[
        ("path_globs", &frontmatter.path_globs),
        ("risk_tags", &frontmatter.risk_tags),
        ("supersedes", &frontmatter.supersedes),
        ("amends", &frontmatter.amends),
        ("exclude_path_globs", &frontmatter.exclude_path_globs),
        ("verified_by", &frontmatter.verified_by),
    ])?;
    for val in &frontmatter.assumptions {
        reject_disallowed_yaml_controls(val, "frontmatter `assumptions`")?;
    }
    for val in &frontmatter.revisit_if {
        reject_disallowed_yaml_controls(val, "frontmatter `revisit_if`")?;
    }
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
    if buf.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ADR markdown contains disallowed NUL byte",
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn derive_fallback_uid_from_path(md_path: &Path) -> String {
    crate::adr_id::derive_canonical_adr_fallback_uid(md_path)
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
/// `title`, `node_type`, `reversibility`, `sensitivity`, and (when non-empty) `path_globs` frontmatter.
pub fn adr_frontmatter_signing_digest(fm: &MarkdownFrontmatter, stamped_blake3: &str) -> String {
    let meta = AdrSignedMetadata {
        title: fm.title.as_deref().map(str::trim).unwrap_or(""),
        node_type: fm.node_type.map(|t| t.as_str()).unwrap_or(""),
        reversibility: fm.reversibility.map(|r| r.as_str()).unwrap_or(""),
        sensitivity: fm.sensitivity.map(|s| s.as_str()).unwrap_or(""),
        path_globs: &fm.path_globs,
        risk_tags: &fm.risk_tags,
        supersedes: &fm.supersedes,
        amends: &fm.amends,
        assumptions: &fm.assumptions,
        revisit_if: &fm.revisit_if,
        exclude_path_globs: &fm.exclude_path_globs,
        verified_by: &fm.verified_by,
    };
    adr_frontmatter_bound_digest(stamped_blake3, &meta)
}

fn query_crypto_hitl_approvals_for_node(
    conn: &rusqlite::Connection,
    existing: &NodeRecord,
) -> rusqlite::Result<(Vec<String>, Vec<String>)> {
    let mut approvers = BTreeSet::new();
    let mut vetoers = BTreeSet::new();

    match existing.epistemic_status {
        EpistemicStatus::Provisional => {
            let mut stmt = conn.prepare(
                "SELECT a.reviewer_id, a.channel
                 FROM pending_hitl_mutations m
                 JOIN hitl_approvals a ON a.mutation_id = m.mutation_id
                 WHERE m.target_namespace = ?1
                   AND m.target_uid = ?2
                   AND m.target_rev_seq = ?3
                   AND m.status = 'APPROVED'
                   AND m.requested_action = 'PROMOTE_TEACH_RULE'",
            )?;
            let rows = stmt.query_map(
                rusqlite::params![existing.namespace, existing.uid, existing.rev_seq],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )?;
            for row in rows {
                let (rev, ch) = row?;
                if matches!(ch.as_str(), "maintainer_sshsig" | "webauthn_verified") {
                    approvers.insert(rev);
                } else if matches!(ch.as_str(), "maintainer_veto_sshsig" | "webauthn_veto") {
                    vetoers.insert(rev);
                }
            }
        }
        EpistemicStatus::HumanVerified => {
            let mut stmt = conn.prepare(
                "SELECT a.reviewer_id, a.channel
                 FROM hitl_approvals a
                 WHERE (
                     a.mutation_id = 'INSERT:' || ?1 || ':' || ?2
                     OR (
                         a.mutation_id = 'INSERT:' || ?2
                         AND (SELECT COUNT(*) FROM nodes x WHERE x.uid = ?2) = 1
                     )
                     OR a.mutation_id IN (
                         SELECT m.mutation_id
                         FROM pending_hitl_mutations m
                         WHERE m.target_namespace = ?1
                           AND m.target_uid = ?2
                           AND m.status = 'APPROVED'
                           AND m.requested_action = 'PROMOTE_TEACH_RULE'
                     )
                 )",
            )?;
            let rows = stmt.query_map(rusqlite::params![existing.namespace, existing.uid], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (rev, ch) = row?;
                if matches!(ch.as_str(), "maintainer_sshsig" | "webauthn_verified") {
                    approvers.insert(rev);
                } else if matches!(ch.as_str(), "maintainer_veto_sshsig" | "webauthn_veto") {
                    vetoers.insert(rev);
                }
            }
        }
        EpistemicStatus::Constitutional => {}
    }

    Ok((approvers.into_iter().collect(), vetoers.into_iter().collect()))
}

fn find_signature_for_signer<'a>(
    fm: &'a MarkdownFrontmatter,
    signer_id: &str,
) -> Option<&'a str> {
    if let Some(entry) = fm.cortex_sigs.iter().find(|e| {
        e.decision == SignatureDecision::Approve
            && e.signer.trim() == signer_id
            && !e.sig.trim().is_empty()
    }) {
        return Some(entry.sig.trim());
    }
    fm.cortex_sig
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn find_veto_signature_for_signer<'a>(
    fm: &'a MarkdownFrontmatter,
    signer_id: &str,
) -> Option<&'a str> {
    fm.cortex_sigs
        .iter()
        .find(|e| {
            e.decision == SignatureDecision::Veto
                && e.signer.trim() == signer_id
                && !e.sig.trim().is_empty()
        })
        .map(|e| e.sig.trim())
}

use crate::util::next_monotonic_iso;

/// Dirty-buffer safe one-way `.md` ingestion (`AC-02.3`, §4.5):
/// - Strictly `0` writes / truncations / mtime mutations on `md_path`.
/// - Downgrades unapproved `HUMAN_VERIFIED` or `CONSTITUTIONAL` frontmatter claims to `PROVISIONAL`
///   unless backed by an `APPROVED` row in local `pending_hitl_mutations` or locked `Constitution` axiom.
/// - Atomically downgrades already-synced `HUMAN_VERIFIED` nodes on veto, edit/tamper, quorum loss,
///   or signer revocation (`ADR-0005` §2.1, `H8`).
pub fn sync_markdown_file_readonly(
    md_path: &Path,
    namespace: &str,
    constitution: &Constitution,
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    now_iso: &str,
) -> anyhow::Result<MdSyncResult> {
    sync_markdown_file_readonly_with_audit(
        md_path,
        namespace,
        constitution,
        cortex_pool,
        rcu,
        embedder,
        now_iso,
        None,
    )
}

/// Audit-enabled variant of [`sync_markdown_file_readonly`] appending hash-chained entries to
/// `audit_ledger_path` (`events.sqlite`) whenever a verified ADR is atomically downgraded or vetoed.
#[allow(clippy::too_many_arguments)]
pub fn sync_markdown_file_readonly_with_audit(
    md_path: &Path,
    namespace: &str,
    constitution: &Constitution,
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    now_iso: &str,
    audit_ledger_path: Option<&Path>,
) -> anyhow::Result<MdSyncResult> {
    sync_markdown_file_readonly_with_audit_and_home(
        md_path,
        namespace,
        constitution,
        cortex_pool,
        rcu,
        embedder,
        now_iso,
        audit_ledger_path,
        None,
    )
}

/// Audit- and solo-lifecycle-pin-enabled variant of [`sync_markdown_file_readonly`].
#[allow(clippy::too_many_arguments)]
pub fn sync_markdown_file_readonly_with_audit_and_home(
    md_path: &Path,
    namespace: &str,
    constitution: &Constitution,
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    now_iso: &str,
    audit_ledger_path: Option<&Path>,
    cortex_home: Option<&Path>,
) -> anyhow::Result<MdSyncResult> {
    let (res, _, _) = sync_markdown_file_readonly_inner(
        md_path,
        namespace,
        constitution,
        cortex_pool,
        rcu,
        embedder,
        now_iso,
        audit_ledger_path,
        cortex_home,
        None,
    )?;
    Ok(res)
}

struct DeferredEdgeSync {
    node: NodeRecord,
    supersedes: Vec<String>,
    amends: Vec<String>,
    maintainers: Option<MaintainersRegistry>,
    policy_lock: Option<PolicyLockfile>,
    verified_approvers: Vec<String>,
    verified_vetoers: Vec<String>,
    src_path_globs: Vec<String>,
    src_risk_tags: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
fn sync_markdown_file_readonly_inner(
    md_path: &Path,
    namespace: &str,
    constitution: &Constitution,
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    now_iso: &str,
    audit_ledger_path: Option<&Path>,
    cortex_home: Option<&Path>,
    dir_ctx: Option<&crate::md_sync_lifecycle::MdSyncDirContext>,
) -> anyhow::Result<(
    MdSyncResult,
    Option<DeferredEdgeSync>,
    Option<crate::md_sync_lifecycle::DeferredLifecycleSupersedes>,
)> {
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
    let raw_body = if parsed.body.is_empty() {
        fm.title.clone().unwrap_or_else(|| uid.clone())
    } else {
        parsed.body
    };
    // Preserve YAML frontmatter `path_globs` inside stored `nodes.body` when not already present
    // in the Markdown body so `path_globs::apply_path_globs_filter_and_boost` can scope/boost
    // frontmatter-scoped ADRs during `recall_context` (`ADR-0003`).
    let frontmatter_globs = if !fm.path_globs.is_empty() {
        fm.path_globs.clone()
    } else {
        parsed
            .raw_frontmatter_yaml
            .as_deref()
            .map(extract_path_globs_from_text)
            .unwrap_or_default()
    };
    let body = crate::adr_id::build_canonical_adr_stored_body(&raw_body, &frontmatter_globs, &fm.risk_tags);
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
    let existing_opt = db::get_node_by_namespace_and_uid(&conn, namespace, &uid)?;
    let is_constitutional = claimed == EpistemicStatus::Constitutional
        || existing_opt
            .as_ref()
            .is_some_and(|ex| ex.epistemic_status == EpistemicStatus::Constitutional);
    let is_high_risk = fm.reversibility == Some(Reversibility::OneWayDoor)
        || fm.node_type == Some(NodeType::Axiom)
        || is_constitutional
        || existing_opt.as_ref().is_some_and(|ex| {
            ex.reversibility == Reversibility::OneWayDoor
                || ex.node_type == NodeType::Axiom
                || ex.epistemic_status == EpistemicStatus::Constitutional
        });
    let has_approved_hitl_for_content = existing_opt.as_ref().is_some_and(|ex| {
        ex.stage_status == StageStatus::Active && ex.title == title && ex.body == body
    }) && match existing_opt.as_ref().map(|ex| ex.epistemic_status) {
        Some(EpistemicStatus::Provisional) => {
            db::nodes::has_approved_hitl_for_namespace_and_uid(&conn, namespace, &uid)?
        }
        Some(EpistemicStatus::HumanVerified) => {
            db::nodes::has_verified_hitl_lineage_for_namespace_and_uid(&conn, namespace, &uid)?
        }
        _ => false,
    };
    let has_locked_constitution_anchor = constitution
        .axioms
        .iter()
        .any(|ax| ax.id == uid && ax.statement.trim() == body.trim());

    let mut verified_approvers: BTreeSet<String> = BTreeSet::new();
    let mut verified_vetoers: BTreeSet<String> = BTreeSet::new();
    let mut adr_vetoed = false;
    let mut signature_invalid = false;
    let mut quorum_insufficient = false;
    let mut file_sig_failed = false;
    let mut hitl_allows_promotion = false;
    let mut policy_lock_for_file: Option<PolicyLockfile> = None;
    let mut maintainers_for_file: Option<MaintainersRegistry> = None;
    let mut verified_body_stamp_lower: Option<String> = None;

    let existing_is_hv = existing_opt
        .as_ref()
        .is_some_and(|ex| ex.epistemic_status == EpistemicStatus::HumanVerified);
    let has_veto_sig_entry = fm
        .cortex_sigs
        .iter()
        .any(|e| e.decision == SignatureDecision::Veto && !e.sig.trim().is_empty());

    if claimed == EpistemicStatus::HumanVerified
        || !fm.supersedes.is_empty()
        || !fm.amends.is_empty()
        || existing_is_hv
        || has_veto_sig_entry
    {
        if let Some(ctx) = dir_ctx {
            policy_lock_for_file = ctx.policy_lock.clone();
            maintainers_for_file = ctx.maintainers.clone();
        } else {
            policy_lock_for_file = match find_ancestor_policy_lock_nofollow(md_path) {
                Ok(lock) => lock,
                Err(msg) => anyhow::bail!("{msg}"),
            };
            maintainers_for_file = find_ancestor_maintainers_nofollow(md_path)?;
        }
    }

    let lock_quorum_floor = policy_lock_for_file
        .as_ref()
        .map(|lock| effective_quorum_floor(&lock.effective_controls, is_high_risk))
        .unwrap_or(1);
    let scope_target = DecisionScopeTarget {
        path_globs: &frontmatter_globs,
        risk_tags: &fm.risk_tags,
        is_high_risk,
        is_constitutional,
    };

    if claimed == EpistemicStatus::HumanVerified || has_veto_sig_entry {
        let maintainers_opt = maintainers_for_file.as_ref();

        let sb = fm.stamped_blake3.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let cs = fm.cortex_stamp.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let stamps_conflict = matches!(
            (sb, cs),
            (Some(a), Some(b))
                if !constant_time_eq(
                    a.to_ascii_lowercase().as_bytes(),
                    b.to_ascii_lowercase().as_bytes()
                )
        );
        if stamps_conflict && claimed == EpistemicStatus::HumanVerified {
            signature_invalid = true;
            file_sig_failed = true;
        }
        let stamp_opt = if stamps_conflict { None } else { sb.or(cs) };
        let claimed_bound_opt = fm
            .cortex_bound_blake3
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let has_any_sig = fm
            .cortex_sig
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
            || !fm.cortex_sigs.is_empty();

        // Verify `stamped_blake3` and `cortex_bound_blake3` unconditionally in BOTH solo and team modes.
        let body_stamp_verified_lower: Option<String> = if let Some(stamp_hex) = stamp_opt {
            let is_hex64 = stamp_hex.len() == 64 && stamp_hex.bytes().all(|b| b.is_ascii_hexdigit());
            let stamp_lower = stamp_hex.to_ascii_lowercase();
            let raw_body_trimmed_start =
                raw_body_after_frontmatter(&raw_md).trim_start_matches(['\r', '\n']);
            let raw_body_trimmed_nl = raw_body_trimmed_start.trim_end_matches(['\r', '\n']);
            let raw_blake3 = blake3::hash(raw_body_trimmed_start.as_bytes()).to_hex().to_string();
            let stripped_nl_blake3 = blake3::hash(raw_body_trimmed_nl.as_bytes()).to_hex().to_string();
            let trimmed_blake3 = blake3::hash(parsed_body_trimmed.as_bytes()).to_hex().to_string();
            let hash_matches = is_hex64
                && (constant_time_eq(raw_blake3.as_bytes(), stamp_lower.as_bytes())
                    || constant_time_eq(stripped_nl_blake3.as_bytes(), stamp_lower.as_bytes())
                    || constant_time_eq(trimmed_blake3.as_bytes(), stamp_lower.as_bytes()));
            if hash_matches {
                verified_body_stamp_lower = Some(stamp_lower.clone());
                Some(stamp_lower)
            } else {
                if claimed == EpistemicStatus::HumanVerified {
                    signature_invalid = true;
                    file_sig_failed = true;
                }
                None
            }
        } else {
            None
        };

        let mut bound_verified = false;
        if let Some(claimed_bound) = claimed_bound_opt {
            if let Some(ref stamp_lower) = body_stamp_verified_lower {
                let is_hex64 =
                    claimed_bound.len() == 64 && claimed_bound.bytes().all(|b| b.is_ascii_hexdigit());
                let expected_bound = adr_frontmatter_signing_digest(&fm, stamp_lower);
                if is_hex64
                    && constant_time_eq(
                        claimed_bound.to_ascii_lowercase().as_bytes(),
                        expected_bound.as_bytes(),
                    )
                {
                    bound_verified = true;
                } else if claimed == EpistemicStatus::HumanVerified {
                    signature_invalid = true;
                    file_sig_failed = true;
                }
            } else if claimed == EpistemicStatus::HumanVerified {
                signature_invalid = true;
                file_sig_failed = true;
            }
        }

        // Uniform Solo Unbounded-Frontmatter Guard (`ADR-20261222-BD73E9` §2.3):
        // Require BOTH verified `stamped_blake3` AND verified `cortex_bound_blake3` in solo mode
        // whenever any epistemic field is non-empty or differs from existing `adr_epistemic_meta`
        // or active `origin = 'frontmatter'` `adr_amendments` rows.
        if maintainers_opt.is_none() && claimed == EpistemicStatus::HumanVerified && !file_sig_failed
        {
            let existing_meta_differs =
                crate::db::adr_epistemic_ops::get_adr_epistemic_meta(&conn, namespace, &uid)?
                    .is_some_and(|m| !epistemic_meta_matches_frontmatter(&m, &fm));
            let existing_frontmatter_amends =
                crate::db::adr_epistemic_ops::list_active_frontmatter_amendments_by_src(
                    &conn, namespace, &uid,
                )?;
            let existing_amends_differ = !existing_frontmatter_amends.is_empty()
                && !crate::md_sync_edges::frontmatter_amends_match_records(
                    &fm.amends,
                    &existing_frontmatter_amends,
                );
            if (has_any_epistemic_frontmatter_field(&fm)
                || existing_meta_differs
                || existing_amends_differ)
                && (body_stamp_verified_lower.is_none() || !bound_verified)
            {
                signature_invalid = true;
                file_sig_failed = true;
            }
        }

        if let (Some(reg), Some(stamp_lower)) = (maintainers_opt, body_stamp_verified_lower.as_deref())
            && has_any_sig
        {
            let bound = adr_frontmatter_signing_digest(&fm, stamp_lower);
            let audit = verify_adr_signatures_against_policy(
                reg,
                &uid,
                &bound,
                fm.cortex_sig.as_deref(),
                fm.cortex_signer.as_deref(),
                &fm.cortex_sigs,
                &scope_target,
                lock_quorum_floor,
                now_iso,
            );
            verified_vetoers = audit.verified_vetoers;
            if audit.verdict.is_vetoed() {
                adr_vetoed = true;
                file_sig_failed = true;
            } else if claimed == EpistemicStatus::HumanVerified && !file_sig_failed && audit.verdict.is_approved() {
                verified_approvers = audit.verified_approvers;
            } else if claimed == EpistemicStatus::HumanVerified {
                quorum_insufficient = true;
                file_sig_failed = true;
            }
        } else if claimed == EpistemicStatus::HumanVerified
            && maintainers_opt.is_some()
            && (has_any_sig || stamp_opt.is_some())
        {
            signature_invalid = true;
            file_sig_failed = true;
        }

        // Uniform quorum-1 / unsigned-TTY closure (`ADR-0004` Section 3):
        // - When `_genesis/maintainers.toml` is PRESENT: unsigned `/dev/tty` (`tty_pin_verified` /
        //   `local_human_tty`) NEVER authorizes promotion (even at quorum 1). Existing SQLite HITL
        //   lineage only satisfies promotion if backed by cryptographic maintainer approvals
        //   passing the unified policy evaluator (and never if the ADR carries a verified veto or
        //   failed/tampered file-level signatures).
        // - When `_genesis/maintainers.toml` is ABSENT (solo dev): local HITL approval is
        //   permitted iff `policy.lock.json` quorum floor <= 1.
        if claimed == EpistemicStatus::HumanVerified
            && !adr_vetoed
            && !file_sig_failed
            && has_approved_hitl_for_content
        {
            match maintainers_opt {
                None => {
                    hitl_allows_promotion = lock_quorum_floor <= 1;
                    if !hitl_allows_promotion {
                        quorum_insufficient = true;
                    }
                }
                Some(reg) => {
                    if let Some(ex) = existing_opt.as_ref() {
                        let (hitl_approvers, hitl_vetoers) =
                            query_crypto_hitl_approvals_for_node(&conn, ex)?;
                        let hitl_verdict = reg.evaluate_decision_signatures(
                            &scope_target,
                            lock_quorum_floor,
                            now_iso,
                            &hitl_approvers,
                            &hitl_vetoers,
                        );
                        hitl_allows_promotion = hitl_verdict.is_approved();
                        if !hitl_allows_promotion && verified_approvers.is_empty() {
                            quorum_insufficient = true;
                        }
                    }
                }
            }
        }
    }

    let (effective, mut downgraded) = match claimed {
        EpistemicStatus::Provisional => (EpistemicStatus::Provisional, false),
        EpistemicStatus::HumanVerified => {
            if !adr_vetoed && (!verified_approvers.is_empty() || hitl_allows_promotion) {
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

    // Check verified `_cortex/adr_lifecycle.json` BEFORE active neural embedding / RCU upsert.
    let verified_lifecycle_opt =
        crate::md_sync_lifecycle::resolve_verified_lifecycle_entry_for_file(
            md_path,
            &uid,
            &fm,
            verified_body_stamp_lower.as_deref(),
            &scope_target,
            lock_quorum_floor,
            maintainers_for_file.as_ref(),
            &verified_vetoers,
            now_iso,
            cortex_home,
            dir_ctx,
        )?;
    if let Some(ref matched) = verified_lifecycle_opt
        && matched.entry.status == crate::adr_lifecycle::AdrLifecycleStatus::Deprecated
        && !is_constitutional
    {
        let (dep_node, deferred_lc) = if adr_vetoed {
            let veto_pairs: Vec<(String, Option<String>)> = verified_vetoers
                .iter()
                .map(|v| (v.clone(), find_veto_signature_for_signer(&fm, v).map(ToOwned::to_owned)))
                .collect();
            crate::md_sync_lifecycle::apply_verified_lifecycle_veto_h8(
                &mut conn, rcu, namespace, &uid, &title, &body, node_type, reversibility,
                fm.sensitivity, &valid_from, review_horizon_days, embedder.model_id(),
                matched, &veto_pairs, now_iso, audit_ledger_path,
            )?
        } else {
            crate::md_sync_lifecycle::apply_verified_lifecycle_deprecation(
                &mut conn, rcu, namespace, &uid, &title, &body, node_type, reversibility,
                fm.sensitivity, &valid_from, review_horizon_days, embedder.model_id(),
                matched, now_iso, audit_ledger_path,
            )?
        };
        let eff_epistemic = dep_node.epistemic_status;
        return Ok((
            MdSyncResult {
                node: dep_node,
                claimed_epistemic_status: claimed,
                effective_epistemic_status: eff_epistemic,
                downgraded_to_provisional: eff_epistemic == EpistemicStatus::Provisional,
            },
            None,
            deferred_lc,
        ));
    }

    let node_rec = if let Some(existing) = existing_opt {
        let preserve_verified_deprecated = existing.epistemic_status
            == EpistemicStatus::HumanVerified
            && existing.stage_status == StageStatus::Deprecated
            && existing.title == title
            && existing.body == body
            && !adr_vetoed
            && !signature_invalid;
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
            if !verified_approvers.is_empty() {
                // `#16`: Record + approve `PROMOTE_TEACH_RULE` at `existing.rev_seq` atomically
                // inside a transaction before promoting `PROVISIONAL -> HUMAN_VERIFIED`, recording
                // EVERY verified maintainer signature in `hitl_approvals` (`ADR-0004`).
                let primary_signer = verified_approvers
                    .iter()
                    .next()
                    .expect("non-empty verified_approvers")
                    .as_str();
                let nonce = generate_csprng_nonce_hex()?;
                let mutation_id = format!("HITL-MDSYNC-{}", &nonce[..12]);
                let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                db::request_hitl_mutation_for_namespace(
                    &tx,
                    &mutation_id,
                    namespace,
                    &uid,
                    existing.rev_seq,
                    HitlAction::PromoteTeachRule,
                    primary_signer,
                    "md_sync verified maintainer signature(s)",
                    ts,
                )?;
                db::approve_hitl_mutation(&tx, &mutation_id, ts)?;
                for signer_id in &verified_approvers {
                    let sig_ref = find_signature_for_signer(&fm, signer_id);
                    db::record_hitl_approval(
                        &tx,
                        &mutation_id,
                        signer_id,
                        "maintainer_sshsig",
                        sig_ref,
                        ts,
                    )?;
                }
                tx.execute(
                    "UPDATE nodes
                     SET title = ?3, body = ?4, epistemic_status = 'HUMAN_VERIFIED',
                         valid_from = ?5, updated_at = ?5,
                         change_reason = 'md_sync_maintainer_verified'
                     WHERE namespace = ?1 AND uid = ?2",
                    rusqlite::params![namespace, uid, title, body, ts],
                )?;
                tx.commit()?;
            } else {
                // Unsigned `.md` backed by an exact-content `APPROVED PROMOTE_TEACH_RULE` row:
                // promote without overwriting `title` or `body` (`#12`).
                conn.execute(
                    "UPDATE nodes
                     SET epistemic_status = 'HUMAN_VERIFIED',
                         valid_from = ?3, updated_at = ?3,
                         change_reason = 'md_sync_hitl_approved'
                     WHERE namespace = ?1 AND uid = ?2",
                    rusqlite::params![namespace, uid, ts],
                )?;
            }
            let promoted = db::get_node_by_namespace_and_uid(&conn, namespace, &uid)?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            let vec = embedder.embed_passage(&promoted.title, &promoted.body);
            rcu.upsert_node(
                Some(&conn),
                IndexedNode::from_record(&promoted),
                vec,
                &promoted.updated_at,
            )?;
            promoted
        } else if existing.epistemic_status == EpistemicStatus::HumanVerified
            && !preserve_verified_deprecated
            && (adr_vetoed || effective == EpistemicStatus::Provisional)
        {
            // `H8` (`ADR-0005` §2.1): Atomically downgrade an already-synced `HUMAN_VERIFIED` ADR
            // in SQLite AND evict it from live `RcuIndex` immediately upon verified veto, unsigned
            // body/frontmatter tamper, signer key revocation, quorum loss, or provisional demotion.
            let downgrade_ts = next_monotonic_iso(&existing.valid_from, now_iso);
            let nonce = generate_csprng_nonce_hex()?;
            let short_nonce = &nonce[..12];
            let demote_mut_id = format!("HITL-MDSYNC-DEMOTE-{short_nonce}");
            let (change_reason, actor, reason_desc) = if adr_vetoed {
                let primary_vetoer = verified_vetoers
                    .iter()
                    .next()
                    .map(String::as_str)
                    .unwrap_or("maintainer_veto");
                (
                    "md_sync_veto_revoked",
                    primary_vetoer.to_string(),
                    format!(
                        "md_sync atomic veto revocation by [{}]",
                        verified_vetoers
                            .iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
            } else if signature_invalid {
                (
                    "md_sync_downgrade_signature_invalid",
                    "md_sync_integrity_guard".to_string(),
                    "md_sync atomic downgrade: body/frontmatter digest or signature invalid"
                        .to_string(),
                )
            } else if quorum_insufficient {
                (
                    "md_sync_downgrade_quorum_or_revoked",
                    "md_sync_integrity_guard".to_string(),
                    "md_sync atomic downgrade: quorum insufficient or signer revoked".to_string(),
                )
            } else {
                (
                    "md_sync_downgrade_provisional",
                    "md_sync_integrity_guard".to_string(),
                    "md_sync atomic downgrade: ADR no longer satisfies HUMAN_VERIFIED verification"
                        .to_string(),
                )
            };

            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            db::request_hitl_mutation_for_namespace(
                &tx,
                &demote_mut_id,
                namespace,
                &uid,
                existing.rev_seq,
                HitlAction::Demote,
                &actor,
                &reason_desc,
                &downgrade_ts,
            )?;
            db::approve_hitl_mutation(&tx, &demote_mut_id, &downgrade_ts)?;
            if adr_vetoed {
                for vetoer_id in &verified_vetoers {
                    let veto_sig = find_veto_signature_for_signer(&fm, vetoer_id);
                    db::record_hitl_approval(
                        &tx,
                        &demote_mut_id,
                        vetoer_id,
                        "maintainer_veto_sshsig",
                        veto_sig,
                        &downgrade_ts,
                    )?;
                }
                if existing.stage_status != StageStatus::Deprecated {
                    let dep_mut_id = format!("HITL-MDSYNC-VETO-DEP-{short_nonce}");
                    db::request_hitl_mutation_for_namespace(
                        &tx,
                        &dep_mut_id,
                        namespace,
                        &uid,
                        existing.rev_seq,
                        HitlAction::Deprecate,
                        &actor,
                        &reason_desc,
                        &downgrade_ts,
                    )?;
                    db::approve_hitl_mutation(&tx, &dep_mut_id, &downgrade_ts)?;
                    for vetoer_id in &verified_vetoers {
                        let veto_sig = find_veto_signature_for_signer(&fm, vetoer_id);
                        db::record_hitl_approval(
                            &tx,
                            &dep_mut_id,
                            vetoer_id,
                            "maintainer_veto_sshsig",
                            veto_sig,
                            &downgrade_ts,
                        )?;
                    }
                }
                tx.execute(
                    "UPDATE nodes
                     SET epistemic_status = 'PROVISIONAL',
                         stage_status = 'DEPRECATED',
                         valid_from = ?3,
                         updated_at = ?3,
                         change_reason = ?4
                     WHERE namespace = ?1 AND uid = ?2",
                    rusqlite::params![namespace, uid, downgrade_ts, change_reason],
                )?;
                let _ = crate::db::adr_epistemic_ops::set_adr_revocation_kind_if_unset_in_tx(
                    &tx,
                    namespace,
                    &uid,
                    "vetoed_security",
                    &downgrade_ts,
                )?;
            } else {
                db::record_hitl_approval(
                    &tx,
                    &demote_mut_id,
                    &actor,
                    "md_sync_downgrade",
                    Some(change_reason),
                    &downgrade_ts,
                )?;
                tx.execute(
                    "UPDATE nodes
                     SET epistemic_status = 'PROVISIONAL',
                         valid_from = ?3,
                         updated_at = ?3,
                         change_reason = ?4
                     WHERE namespace = ?1 AND uid = ?2",
                    rusqlite::params![namespace, uid, downgrade_ts, change_reason],
                )?;
            }
            let _ = crate::db::conflicts_ops::soft_deprecate_incident_epistemic_links_for_node_in_tx(
                &tx,
                namespace,
                &uid,
                &downgrade_ts,
                change_reason,
            )?;
            tx.commit()?;

            let downgraded_rec = db::get_node_by_namespace_and_uid(&conn, namespace, &uid)?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            rcu.mark_deprecated_in_namespace(
                Some(&conn),
                &downgraded_rec.namespace,
                &downgraded_rec.uid,
                downgraded_rec.rowid_id,
                downgraded_rec.wal_seq.max(0) as u64,
                &downgraded_rec.updated_at,
            )?;
            if let Some(audit_path) = audit_ledger_path {
                let ledger = AuditLedgerStore::open(audit_path)?;
                let action = if adr_vetoed {
                    "ADR_VETO_REVOKED"
                } else {
                    "ADR_DOWNGRADED_PROVISIONAL"
                };
                let detail_json = serde_json::json!({
                    "mutation_id": demote_mut_id,
                    "previous_epistemic_status": existing.epistemic_status.as_str(),
                    "new_epistemic_status": downgraded_rec.epistemic_status.as_str(),
                    "previous_stage_status": existing.stage_status.as_str(),
                    "new_stage_status": downgraded_rec.stage_status.as_str(),
                    "vetoed": adr_vetoed,
                    "verified_vetoers": verified_vetoers.iter().collect::<Vec<_>>(),
                    "reason": change_reason,
                })
                .to_string();
                ledger.append_entry(&AuditLedgerInput {
                    entry_id: format!("AUD-MDSYNC-{short_nonce}"),
                    actor,
                    action: action.to_string(),
                    target_uid: Some(uid.clone()),
                    namespace: namespace.to_string(),
                    detail_json,
                    created_at: downgrade_ts,
                })?;
            }
            downgraded = true;
            downgraded_rec
        } else if existing.epistemic_status == EpistemicStatus::Provisional
            && existing.stage_status == StageStatus::Active
            && effective == EpistemicStatus::Provisional
            && (existing.title != title || existing.body != body)
            && valid_from > existing.valid_from
        {
            conn.execute(
                "UPDATE nodes
                 SET title = ?3, body = ?4, valid_from = ?5, updated_at = ?5,
                     change_reason = 'md_sync_provisional_refresh'
                 WHERE namespace = ?1 AND uid = ?2",
                rusqlite::params![namespace, uid, title, body, valid_from],
            )?;
            db::get_node_by_namespace_and_uid(&conn, namespace, &uid)?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?
        } else {
            existing
        }
    } else {
        let attestation = match effective {
            EpistemicStatus::Provisional => ApprovalAttestation::Provisional,
            EpistemicStatus::Constitutional => ApprovalAttestation::ConstitutionGenesis {
                constitution_blake3: constitution.canonical_blake3(),
            },
            EpistemicStatus::HumanVerified => {
                let Some(primary_signer) = verified_approvers.iter().next() else {
                    anyhow::bail!(
                        "APPROVAL_ATTESTATION_REQUIRED: cannot insert HUMAN_VERIFIED ADR `{uid}` without verified maintainer signature"
                    );
                };
                let Some(sig_ref) = find_signature_for_signer(&fm, primary_signer) else {
                    anyhow::bail!(
                        "APPROVAL_ATTESTATION_REQUIRED: missing signature material for verified maintainer `{primary_signer}` on `{uid}`"
                    );
                };
                ApprovalAttestation::SshSig {
                    reviewer_id: primary_signer.clone(),
                    signature: sig_ref.to_string(),
                    namespace: CORTEX_SSHSIG_NAMESPACE.to_string(),
                }
            }
        };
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
            model_id: Some(embedder.model_id().to_string()),
            valid_from: valid_from.clone(),
            origin_trace_id: None,
            review_horizon_days: Some(review_horizon_days),
            created_at: valid_from,
        };
        let inserted = db::insert_node_attested(&conn, &new_node, &attestation)?;
        if effective == EpistemicStatus::HumanVerified && verified_approvers.len() > 1 {
            let insert_mut_id = format!("INSERT:{}", inserted.uid);
            for signer_id in &verified_approvers {
                let sig_ref = find_signature_for_signer(&fm, signer_id);
                let _ = db::record_hitl_approval(
                    &conn,
                    &insert_mut_id,
                    signer_id,
                    "maintainer_sshsig",
                    sig_ref,
                    &inserted.created_at,
                )?;
            }
        }
        let indexed = IndexedNode::from_record(&inserted);
        let vec = if indexed.is_live_recallable() {
            embedder.embed_passage(&inserted.title, &inserted.body)
        } else {
            Vec::new()
        };
        rcu.upsert_node(Some(&conn), indexed, vec, &inserted.updated_at)?;
        inserted
    };

    // Propagate frontmatter `supersedes:`, `amends:`, and `adr_epistemic_meta` whenever THIS `.md`
    // file itself is authorized (`!downgraded`, `effective` verified, and when `maintainers.toml` is
    // active, backed by verified cryptographic `.md` signatures). Never short-circuit on empty
    // `amends` or epistemic lists so cleared fields reconcile cleanly.
    let edges_and_meta_authorized = !downgraded
        && !adr_vetoed
        && matches!(
            effective,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        )
        && matches!(
            node_rec.epistemic_status,
            EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
        )
        && node_rec.stage_status == StageStatus::Active
        && (maintainers_for_file.is_none()
            || !verified_approvers.is_empty()
            || (effective == EpistemicStatus::Constitutional && has_locked_constitution_anchor));

    let verified_approvers_vec: Vec<String> = verified_approvers.into_iter().collect();
    let verified_vetoers_vec: Vec<String> = verified_vetoers.into_iter().collect();

    if edges_and_meta_authorized {
        let auth_ctx = SupersedesAuthorizationContext {
            maintainers: maintainers_for_file.as_ref(),
            policy_lock: policy_lock_for_file.as_ref(),
            verified_approvers: &verified_approvers_vec,
            verified_vetoers: &verified_vetoers_vec,
            src_path_globs: &frontmatter_globs,
            src_risk_tags: &fm.risk_tags,
            now_iso,
        };
        if !fm.supersedes.is_empty() {
            let _ = sync_supersedes_edges_authorized(
                &conn,
                rcu,
                &node_rec,
                &fm.supersedes,
                &auth_ctx,
            )?;
        }
        let _ = sync_adr_amendments_authorized(
            &conn,
            rcu,
            &node_rec,
            &fm.amends,
            &fm.supersedes,
            &auth_ctx,
        )?;
        let _ = sync_adr_epistemic_meta_for_node(&conn, rcu, &node_rec, &fm, now_iso)?;
    }

    let deferred_lifecycle_sup = if let Some(ref matched) = verified_lifecycle_opt {
        crate::md_sync_lifecycle::apply_verified_lifecycle_post_sync(
            &conn, rcu, &node_rec, matched, now_iso,
        )?
    } else {
        None
    };

    let deferred = if edges_and_meta_authorized && (!fm.supersedes.is_empty() || !fm.amends.is_empty()) {
        Some(DeferredEdgeSync {
            node: node_rec.clone(),
            supersedes: fm.supersedes,
            amends: fm.amends,
            maintainers: maintainers_for_file,
            policy_lock: policy_lock_for_file,
            verified_approvers: verified_approvers_vec,
            verified_vetoers: verified_vetoers_vec,
            src_path_globs: frontmatter_globs,
            src_risk_tags: fm.risk_tags,
        })
    } else {
        None
    };

    Ok((
        MdSyncResult {
            node: node_rec,
            claimed_epistemic_status: claimed,
            effective_epistemic_status: effective,
            downgraded_to_provisional: downgraded,
        },
        deferred,
        deferred_lifecycle_sup,
    ))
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
    sync_markdown_dir_readonly_with_audit_and_home(
        dir_path,
        namespace,
        constitution,
        cortex_pool,
        rcu,
        embedder,
        now_iso,
        None,
        None,
    )
}

/// Audit-enabled variant of [`sync_markdown_dir_readonly`].
#[allow(clippy::too_many_arguments)]
pub fn sync_markdown_dir_readonly_with_audit(
    dir_path: &Path,
    namespace: &str,
    constitution: &Constitution,
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    now_iso: &str,
    audit_ledger_path: Option<&Path>,
) -> anyhow::Result<Vec<MdSyncResult>> {
    sync_markdown_dir_readonly_with_audit_and_home(
        dir_path,
        namespace,
        constitution,
        cortex_pool,
        rcu,
        embedder,
        now_iso,
        audit_ledger_path,
        None,
    )
}

/// Audit- and solo-lifecycle-pin-enabled variant of [`sync_markdown_dir_readonly`].
#[allow(clippy::too_many_arguments)]
pub fn sync_markdown_dir_readonly_with_audit_and_home(
    dir_path: &Path,
    namespace: &str,
    constitution: &Constitution,
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    now_iso: &str,
    audit_ledger_path: Option<&Path>,
    cortex_home: Option<&Path>,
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

    let dir_ctx = if let Some(probe) = md_paths.first() {
        let dir_lock = find_ancestor_policy_lock_nofollow(probe).map_err(anyhow::Error::msg)?;
        let dir_maint = find_ancestor_maintainers_nofollow(probe)?;
        Some(crate::md_sync_lifecycle::MdSyncDirContext::load_for_dir(dir_path, dir_lock, dir_maint, cortex_home)?)
    } else {
        None
    };

    let mut results = Vec::with_capacity(md_paths.len());
    let mut deferred_edges: Vec<DeferredEdgeSync> = Vec::new();
    let mut deferred_lc_supersedes = Vec::new();
    for p in md_paths {
        let (res, deferred_opt, deferred_lc_opt) = sync_markdown_file_readonly_inner(
            &p,
            namespace,
            constitution,
            cortex_pool,
            rcu,
            embedder,
            now_iso,
            audit_ledger_path,
            cortex_home,
            dir_ctx.as_ref(),
        )?;
        if let Some(deferred) = deferred_opt
            && !res.downgraded_to_provisional
            && matches!(
                res.effective_epistemic_status,
                EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
            )
            && matches!(
                res.node.epistemic_status,
                EpistemicStatus::HumanVerified | EpistemicStatus::Constitutional
            )
            && res.node.stage_status == StageStatus::Active
        {
            deferred_edges.push(deferred);
        }
        if let Some(lc_sup) = deferred_lc_opt {
            deferred_lc_supersedes.push(lc_sup);
        }
        results.push(res);
    }

    // Second idempotent pass so ADRs referencing target UIDs ingested later in directory order
    // connect `SUPERSEDES`, `adr_amendments`, and lifecycle `superseded_by` edges cleanly.
    if !deferred_edges.is_empty() || !deferred_lc_supersedes.is_empty() {
        let conn = cortex_pool.acquire()?;
        for item in deferred_edges {
            let auth_ctx = SupersedesAuthorizationContext {
                maintainers: item.maintainers.as_ref(),
                policy_lock: item.policy_lock.as_ref(),
                verified_approvers: &item.verified_approvers,
                verified_vetoers: &item.verified_vetoers,
                src_path_globs: &item.src_path_globs,
                src_risk_tags: &item.src_risk_tags,
                now_iso,
            };
            if !item.supersedes.is_empty() {
                let _ = sync_supersedes_edges_authorized(
                    &conn,
                    rcu,
                    &item.node,
                    &item.supersedes,
                    &auth_ctx,
                )?;
            }
            if !item.amends.is_empty() {
                let _ = sync_adr_amendments_authorized(
                    &conn,
                    rcu,
                    &item.node,
                    &item.amends,
                    &item.supersedes,
                    &auth_ctx,
                )?;
            }
        }
        if !deferred_lc_supersedes.is_empty() {
            crate::md_sync_lifecycle::reconcile_deferred_lifecycle_supersedes(
                &conn,
                rcu,
                &deferred_lc_supersedes,
            )?;
        }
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
    use crate::EdgeRelation;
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

        // Vector A (v4 `C4`): syncing same UID in another namespace creates an isolated row in
        // `ws:attacker` and NEVER overwrites or promotes `ws:victim`'s PROVISIONAL node.
        let victim_md = dir.join("docs/adr/victim.md");
        fs::write(&victim_md, "---\nuid: \"ADR-C5-V\"\ntitle: \"Victim\"\n---\n\nVictim body.\n")
            .expect("write victim");
        sync(&victim_md, "ws:victim", "2026-11-18T10:00:00Z").expect("seed victim");
        let fm_two = "title: \"Hijack\"\nreversibility: \"two_way_door\"\n";
        let hijack = write_signed("hijack.md", "ADR-C5-V", fm_two, fm_two, "Attacker body.\n");
        let attacker_res = sync(&hijack, "ws:attacker", "2026-11-18T11:00:00Z").expect("isolated attacker sync");
        assert_eq!(attacker_res.node.namespace, "ws:attacker");
        let conn = pool.acquire().expect("conn");
        let victim = db::get_node_by_namespace_and_uid(&conn, "ws:victim", "ADR-C5-V").expect("q").expect("victim");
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

    #[test]
    fn md_sync_enforces_multisig_rbac_veto_risk_tags_tty_closure_and_supersedes_edges() {
        use crate::maintainers::sign_adr_veto_test_ring;

        let dir = std::env::temp_dir().join(format!("cx_md_adr0004_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        fs::create_dir_all(dir.join("_genesis")).expect("mkdir _genesis");
        fs::create_dir_all(dir.join("docs/adr")).expect("mkdir docs/adr");

        let (k_sec, k_arch, k_ui) = ([0x81u8; 32], [0x82u8; 32], [0x83u8; 32]);
        let maint_toml = format!(
            "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = 2\n\
             [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{}\"\nscopes = [\"crates/auth/**\"]\n\
             [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{}\"\n\
             [[maintainers]]\nid = \"carol-ui\"\nrole = \"frontend\"\npubkey = \"{}\"\nscopes = [\"crates/ui/**\"]\n\
             [[approval_policies]]\nname = \"auth-gate\"\npath_globs = [\"crates/auth/**\"]\nrisk_tags = [\"security\", \"one_way_door\"]\nmin_quorum = 2\nrequired_roles = [\"security\"]\nveto_roles = [\"security\", \"architect\"]\n",
            format_test_ring_pubkey(&k_sec),
            format_test_ring_pubkey(&k_arch),
            format_test_ring_pubkey(&k_ui),
        );
        fs::write(dir.join("_genesis/maintainers.toml"), maint_toml).expect("write maintainers");

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let emb = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(emb.model_id());
        let constitution = Constitution::default_profile();
        let now = "2026-11-26T12:00:00Z";

        // 1. Seed a verified base ADR (`ADR-BASE-1`) signed by bob-arch (global, two_way_door, UI path).
        let base_body = "Legacy auth token header.\n";
        let base_stamp = blake3::hash(base_body.as_bytes()).to_hex().to_string();
        let base_fm = "title: \"Legacy Header\"\nreversibility: \"two_way_door\"\npath_globs:\n  - \"crates/ui/**\"\n";
        let base_sig = sign_bound("bob-arch", &k_arch, "ADR-BASE-1", &base_stamp, base_fm);
        let base_md = dir.join("docs/adr/001-base.md");
        fs::write(
            &base_md,
            format!(
                "---\nuid: \"ADR-BASE-1\"\n{base_fm}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{base_stamp}\"\ncortex_sig: \"{base_sig}\"\ncortex_signer: \"bob-arch\"\n---\n\n{base_body}"
            ),
        )
        .expect("write base");
        let r_base =
            sync_markdown_file_readonly(&base_md, "ns-rbac", &constitution, &pool, &rcu, &emb, now)
                .expect("sync base");
        assert_eq!(r_base.effective_epistemic_status, EpistemicStatus::HumanVerified);

        // 2. Multi-sig `cortex_sigs` OWD auth ADR with `risk_tags` and `supersedes: [ADR-BASE-1]`.
        let body = "Require hardware-backed mTLS on all auth endpoints.\n";
        let stamp = blake3::hash(body.as_bytes()).to_hex().to_string();
        let signed_fm = "title: \"Auth mTLS\"\nreversibility: \"one_way_door\"\npath_globs:\n  - \"crates/auth/**\"\nrisk_tags:\n  - \"security\"\nsupersedes:\n  - \"ADR-BASE-1\"\n";
        let fm_parsed: MarkdownFrontmatter = from_yaml_str(signed_fm).expect("fm");
        let bound = adr_frontmatter_signing_digest(&fm_parsed, &stamp);
        let sig_alice = sign_adr_test_ring("alice-sec", &k_sec, "ADR-AUTH-2", &bound);
        let sig_bob = sign_adr_test_ring("bob-arch", &k_arch, "ADR-AUTH-2", &bound);
        let veto_bob = sign_adr_veto_test_ring("bob-arch", &k_arch, "ADR-AUTH-2", &bound);

        let multi_md = dir.join("docs/adr/002-auth-mtls.md");
        fs::write(
            &multi_md,
            format!(
                "---\nuid: \"ADR-AUTH-2\"\n{signed_fm}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{stamp}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    sig: \"{sig_alice}\"\n    decision: \"approve\"\n  - signer: \"bob-arch\"\n    sig: \"{sig_bob}\"\n    decision: \"approve\"\n---\n\n{body}"
            ),
        )
        .expect("write multi");
        let r_multi = sync_markdown_file_readonly(
            &multi_md, "ns-rbac", &constitution, &pool, &rcu, &emb, now,
        )
        .expect("sync multi");
        assert_eq!(r_multi.effective_epistemic_status, EpistemicStatus::HumanVerified);
        assert!(!r_multi.downgraded_to_provisional);

        // Verify DF-08 `EdgeRelation::Supersedes` edge created and idempotent on re-sync!
        {
            let conn = pool.acquire().expect("conn");
            let edges = db::list_active_edges(&conn).expect("edges");
            assert_eq!(edges.len(), 1);
            assert_eq!(edges[0].src_uid, "ADR-AUTH-2");
            assert_eq!(edges[0].dst_uid, "ADR-BASE-1");
            assert_eq!(edges[0].relation, EdgeRelation::Supersedes);
        }
        let _ = sync_markdown_file_readonly(
            &multi_md, "ns-rbac", &constitution, &pool, &rcu, &emb, now,
        )
        .expect("idempotent resync");
        {
            let conn = pool.acquire().expect("conn");
            assert_eq!(db::list_active_edges(&conn).expect("edges").len(), 1);
        }

        // 3. Vetoed ADR with 2 valid approvals MUST be downgraded to PROVISIONAL!
        let vetoed_md = dir.join("docs/adr/003-vetoed.md");
        let v_sig_a = sign_adr_test_ring("alice-sec", &k_sec, "ADR-VETO-3", &bound);
        let v_sig_b = sign_adr_test_ring("bob-arch", &k_arch, "ADR-VETO-3", &bound);
        let v_veto_b = sign_adr_veto_test_ring("bob-arch", &k_arch, "ADR-VETO-3", &bound);
        fs::write(
            &vetoed_md,
            format!(
                "---\nuid: \"ADR-VETO-3\"\n{signed_fm}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{stamp}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    sig: \"{v_sig_a}\"\n  - signer: \"bob-arch\"\n    sig: \"{v_sig_b}\"\n  - signer: \"bob-arch\"\n    sig: \"{v_veto_b}\"\n    decision: \"veto\"\n    reason: \"Unbounded key rotation\"\n---\n\n{body}"
            ),
        )
        .expect("write vetoed");
        let r_veto = sync_markdown_file_readonly(
            &vetoed_md, "ns-rbac", &constitution, &pool, &rcu, &emb, now,
        )
        .expect("sync vetoed");
        assert_eq!(r_veto.effective_epistemic_status, EpistemicStatus::Provisional);
        assert!(r_veto.downgraded_to_provisional);
        // Unverified/vetoed ADR MUST NOT inject SUPERSEDES edges!
        {
            let conn = pool.acquire().expect("conn");
            assert_eq!(db::list_active_edges(&conn).expect("edges").len(), 1);
        }
        let _ = veto_bob;

        // 4. Mutating `risk_tags` after signing invalidates `cortex_sigs`!
        let tampered_tags_md = dir.join("docs/adr/004-tampered-tags.md");
        let t_sig_a = sign_adr_test_ring("alice-sec", &k_sec, "ADR-TAGS-4", &bound);
        let t_sig_b = sign_adr_test_ring("bob-arch", &k_arch, "ADR-TAGS-4", &bound);
        fs::write(
            &tampered_tags_md,
            format!(
                "---\nuid: \"ADR-TAGS-4\"\ntitle: \"Auth mTLS\"\nreversibility: \"one_way_door\"\npath_globs:\n  - \"crates/auth/**\"\nrisk_tags:\n  - \"cosmetic\"\nepistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{stamp}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    sig: \"{t_sig_a}\"\n  - signer: \"bob-arch\"\n    sig: \"{t_sig_b}\"\n---\n\n{body}"
            ),
        )
        .expect("write tampered tags");
        let r_tampered = sync_markdown_file_readonly(
            &tampered_tags_md, "ns-rbac", &constitution, &pool, &rcu, &emb, now,
        )
        .expect("sync tampered tags");
        assert_eq!(r_tampered.effective_epistemic_status, EpistemicStatus::Provisional);
        assert!(r_tampered.downgraded_to_provisional);

        // 5. Uniform quorum-1 / unsigned-TTY closure: with `_genesis/maintainers.toml` present,
        // an unsigned `tty_pin_verified` HITL approval MUST NOT promote an unsigned ADR!
        let tty_md = dir.join("docs/adr/005-tty-bypass.md");
        fs::write(
            &tty_md,
            "---\nuid: \"ADR-TTY-5\"\ntitle: \"TTY Attempt\"\nreversibility: \"two_way_door\"\npath_globs:\n  - \"crates/ui/**\"\nepistemic_status: \"HUMAN_VERIFIED\"\nvalid_from: \"2026-11-26T10:00:00Z\"\n---\n\nUnsigned UI decision.\n",
        )
        .expect("write tty md");
        let r_draft = sync_markdown_file_readonly(
            &tty_md, "ns-rbac", &constitution, &pool, &rcu, &emb, "2026-11-26T10:00:00Z",
        )
        .expect("seed draft");
        assert_eq!(r_draft.node.epistemic_status, EpistemicStatus::Provisional);
        {
            let conn = pool.acquire().expect("conn");
            db::request_hitl_mutation(
                &conn,
                "MUT-TTY-5",
                "ADR-TTY-5",
                r_draft.node.rev_seq,
                HitlAction::PromoteTeachRule,
                "local_human_tty",
                "unsigned tty",
                "2026-11-26T10:05:00Z",
            )
            .expect("req");
            db::record_hitl_approval(
                &conn,
                "MUT-TTY-5",
                "local_human_tty",
                "tty_pin_verified",
                None,
                "2026-11-26T10:05:01Z",
            )
            .expect("rec");
            db::approve_hitl_mutation(&conn, "MUT-TTY-5", "2026-11-26T10:05:02Z").expect("app");
        }
        let r_tty = sync_markdown_file_readonly(
            &tty_md, "ns-rbac", &constitution, &pool, &rcu, &emb, "2026-11-26T11:00:00Z",
        )
        .expect("sync tty");
        assert_eq!(r_tty.effective_epistemic_status, EpistemicStatus::Provisional);
        assert!(r_tty.downgraded_to_provisional);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h8_md_sync_atomically_downgrades_human_verified_on_veto_tamper_revocation_and_quorum_loss() {
        use crate::maintainers::sign_adr_veto_test_ring;

        let dir = std::env::temp_dir().join(format!("cx_md_h8_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        fs::create_dir_all(dir.join("_genesis")).expect("mkdir _genesis");
        fs::create_dir_all(dir.join("docs/adr")).expect("mkdir docs/adr");

        let (k_sec, k_arch) = ([0x71u8; 32], [0x72u8; 32]);
        let write_maint = |quorum_owd: usize, alice_revoked: Option<&str>| {
            let rev = alice_revoked
                .map(|ts| format!("revoked_after = \"{ts}\"\n"))
                .unwrap_or_default();
            fs::write(
                dir.join("_genesis/maintainers.toml"),
                format!(
                    "version = \"1\"\nquorum_two_way_door = 1\nquorum_one_way_door = {quorum_owd}\n\
                     [[maintainers]]\nid = \"alice-sec\"\nrole = \"security\"\npubkey = \"{}\"\n{rev}\
                     [[maintainers]]\nid = \"bob-arch\"\nrole = \"architect\"\npubkey = \"{}\"\n\
                     [[approval_policies]]\nname = \"core-gate\"\nmin_quorum = {quorum_owd}\nveto_roles = [\"security\", \"architect\"]\n",
                    format_test_ring_pubkey(&k_sec),
                    format_test_ring_pubkey(&k_arch),
                ),
            )
            .expect("write maintainers");
        };
        write_maint(1, None);

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let audit_path = dir.join("events.sqlite");
        let emb = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(emb.model_id());
        let constitution = Constitution::default_profile();
        let now = "2026-11-26T12:00:00Z";

        let seed_signed_adr = |uid: &str, file: &str, body: &str, fm_extra: &str| {
            let stamp = blake3::hash(body.as_bytes()).to_hex().to_string();
            let fm_yaml = format!("title: \"Rule {uid}\"\nreversibility: \"one_way_door\"\n{fm_extra}");
            let fm_parsed: MarkdownFrontmatter = from_yaml_str(&fm_yaml).expect("fm");
            let bound = adr_frontmatter_signing_digest(&fm_parsed, &stamp);
            let sig = sign_adr_test_ring("alice-sec", &k_sec, uid, &bound);
            let md_path = dir.join("docs/adr").join(file);
            fs::write(
                &md_path,
                format!(
                    "---\nuid: \"{uid}\"\n{fm_yaml}epistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{stamp}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    sig: \"{sig}\"\n    decision: \"approve\"\n---\n\n{body}"
                ),
            )
            .expect("write adr");
            let res = sync_markdown_file_readonly_with_audit(
                &md_path, "ns-h8", &constitution, &pool, &rcu, &emb, now, Some(&audit_path),
            )
            .expect("sync signed");
            assert_eq!(res.node.epistemic_status, EpistemicStatus::HumanVerified);
            assert!(rcu.load_snapshot().find_live_node(uid).is_some());
            (md_path, stamp, bound, sig)
        };

        // 1. Unsigned body tamper at SAME `now_iso` atomically downgrades SQLite + evicts RCU!
        let (p_body, stamp_b, _, sig_b) =
            seed_signed_adr("ADR-H8-U1", "01-body.md", "Original body.\n", "");
        fs::write(
            &p_body,
            format!(
                "---\nuid: \"ADR-H8-U1\"\ntitle: \"Rule ADR-H8-U1\"\nreversibility: \"one_way_door\"\nepistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{stamp_b}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    sig: \"{sig_b}\"\n    decision: \"approve\"\n---\n\nTAMPERED BODY.\n"
            ),
        )
        .expect("tamper body");
        let r1 = sync_markdown_file_readonly_with_audit(
            &p_body, "ns-h8", &constitution, &pool, &rcu, &emb, now, Some(&audit_path),
        )
        .expect("sync tampered body");
        assert!(r1.downgraded_to_provisional);
        assert_eq!(r1.node.epistemic_status, EpistemicStatus::Provisional);
        assert!(rcu.load_snapshot().find_live_node("ADR-H8-U1").is_none());

        // 2. Frontmatter-only tamper (`risk_tags` changed while title & body are identical!) MUST NOT be
        //    rescued by stale SQLite HITL lineage — atomically downgrades SQLite + evicts RCU!
        let (p_fm, stamp_f, _, sig_f) =
            seed_signed_adr("ADR-H8-U2", "02-fm.md", "Untouched body.\n", "risk_tags:\n  - \"security\"\n");
        fs::write(
            &p_fm,
            format!(
                "---\nuid: \"ADR-H8-U2\"\ntitle: \"Rule ADR-H8-U2\"\nreversibility: \"one_way_door\"\nrisk_tags:\n  - \"cosmetic\"\nepistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{stamp_f}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    sig: \"{sig_f}\"\n    decision: \"approve\"\n---\n\nUntouched body.\n"
            ),
        )
        .expect("tamper frontmatter");
        let r2 = sync_markdown_file_readonly_with_audit(
            &p_fm, "ns-h8", &constitution, &pool, &rcu, &emb, now, Some(&audit_path),
        )
        .expect("sync tampered fm");
        assert!(r2.downgraded_to_provisional);
        assert_eq!(r2.node.epistemic_status, EpistemicStatus::Provisional);
        assert!(rcu.load_snapshot().find_live_node("ADR-H8-U2").is_none());

        // 3. Verified `cortex-adr-veto-v1` veto atomically downgrades AND deprecates in SQLite + RCU!
        let (p_veto, stamp_v, bound_v, sig_v) =
            seed_signed_adr("ADR-H8-U3", "03-veto.md", "Veto target body.\n", "");
        let veto_bob = sign_adr_veto_test_ring("bob-arch", &k_arch, "ADR-H8-U3", &bound_v);
        fs::write(
            &p_veto,
            format!(
                "---\nuid: \"ADR-H8-U3\"\ntitle: \"Rule ADR-H8-U3\"\nreversibility: \"one_way_door\"\nepistemic_status: \"HUMAN_VERIFIED\"\nstamped_blake3: \"{stamp_v}\"\ncortex_sigs:\n  - signer: \"alice-sec\"\n    sig: \"{sig_v}\"\n    decision: \"approve\"\n  - signer: \"bob-arch\"\n    sig: \"{veto_bob}\"\n    decision: \"veto\"\n---\n\nVeto target body.\n"
            ),
        )
        .expect("write veto");
        let r3 = sync_markdown_file_readonly_with_audit(
            &p_veto, "ns-h8", &constitution, &pool, &rcu, &emb, now, Some(&audit_path),
        )
        .expect("sync veto");
        assert!(r3.downgraded_to_provisional);
        assert_eq!(r3.node.epistemic_status, EpistemicStatus::Provisional);
        assert_eq!(r3.node.stage_status, StageStatus::Deprecated);
        assert!(rcu.load_snapshot().find_live_node("ADR-H8-U3").is_none());

        // 4. Quorum raise (1 -> 2) downgrades existing 1-sig ADR!
        let (p_q, _, _, _) =
            seed_signed_adr("ADR-H8-U4", "04-quorum.md", "Single signer body.\n", "");
        write_maint(2, None);
        let r4 = sync_markdown_file_readonly_with_audit(
            &p_q, "ns-h8", &constitution, &pool, &rcu, &emb, now, Some(&audit_path),
        )
        .expect("sync quorum loss");
        assert!(r4.downgraded_to_provisional);
        assert_eq!(r4.node.epistemic_status, EpistemicStatus::Provisional);
        assert!(rcu.load_snapshot().find_live_node("ADR-H8-U4").is_none());

        // 5. Signer revocation (`revoked_after`) downgrades untouched ADR!
        write_maint(1, None);
        let (p_rev, _, _, _) =
            seed_signed_adr("ADR-H8-U5", "05-revoke.md", "Revoked signer body.\n", "");
        write_maint(1, Some("2026-11-26T11:00:00Z"));
        let r5 = sync_markdown_file_readonly_with_audit(
            &p_rev, "ns-h8", &constitution, &pool, &rcu, &emb, now, Some(&audit_path),
        )
        .expect("sync revoked signer");
        assert!(r5.downgraded_to_provisional);
        assert_eq!(r5.node.epistemic_status, EpistemicStatus::Provisional);
        assert!(rcu.load_snapshot().find_live_node("ADR-H8-U5").is_none());

        // Verify `hitl_approvals` recorded `maintainer_veto_sshsig`, `audit_ledger` chain verifies,
        // and `PHYSICAL_DELETE_FORBIDDEN` remains enforced!
        {
            let conn = pool.acquire().expect("conn");
            let veto_rows: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM hitl_approvals WHERE reviewer_id = 'bob-arch' AND channel = 'maintainer_veto_sshsig'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(veto_rows >= 1, "expected maintainer_veto_sshsig approval row");
            let del_err = conn
                .execute("DELETE FROM nodes WHERE uid = 'ADR-H8-U3'", [])
                .expect_err("physical delete must remain forbidden")
                .to_string();
            assert!(del_err.contains("PHYSICAL_DELETE_FORBIDDEN"), "{del_err}");
        }
        let ledger = AuditLedgerStore::open(&audit_path).expect("open ledger");
        let verify = ledger.verify_chain().expect("verify");
        assert!(verify.ok, "audit ledger chain must verify: {verify:?}");
        assert_eq!(verify.total_entries, 5);

        let _ = fs::remove_dir_all(&dir);
    }
}
