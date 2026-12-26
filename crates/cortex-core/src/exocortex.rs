//! Cognitive Genesis (`_genesis/constitution.yaml`, `< 50 KB` loader, `12`-dilemma calibration)
//! and Exocortex Core (`steelman_challenge`, `teach_rule` with `origin_trace_id` subagent lock +
//! `PROMOTE_TEACH_RULE` HITL quarantine, `human_decide`, and `socratic_explain` ZPD bridge)
//! implementing `AC-03.1`, `AC-03.2`, and `AC-03.3` (§5.1–§5.2).

use crate::db::{self, ApprovalAttestation, SqlitePool, insert_node_attested};
use crate::policy_ratchet::ConstitutionPreset;
use crate::rcu::{IndexedNode, RcuIndex};
use crate::retrieval::generate_csprng_nonce_hex;
use crate::schema::{
    EpistemicStatus, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity, StageStatus,
};
use crate::tensor::Embedder;
use crate::util::next_monotonic_iso;
use crate::yaml_lite::{from_yaml_str, yaml_quote_string};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Strict upper bound (`50 KiB`) on `_genesis/constitution.yaml` so daemon RAM overhead stays `< 1 MB`.
pub const MAX_CONSTITUTION_BYTES: usize = 50 * 1024;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IdentityProfile {
    pub profile: String,
    pub primary_language: String,
    #[serde(default = "default_true")]
    pub preserve_english_terms: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MasteryEntry {
    pub domain: String,
    pub level: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGrowthEntry {
    pub domain: String,
    pub target_level: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianWatchEntry {
    pub domain: String,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpertiseMap {
    #[serde(default)]
    pub mastery: Vec<MasteryEntry>,
    #[serde(default)]
    pub active_growth: Vec<ActiveGrowthEntry>,
    #[serde(default)]
    pub guardian_watch: Vec<GuardianWatchEntry>,
}

fn default_review_horizon_days() -> i64 {
    180
}

fn default_axiom_weight() -> f64 {
    0.90
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConstitutionAxiom {
    pub id: String,
    pub statement: String,
    pub reversibility: Reversibility,
    #[serde(default = "default_axiom_weight")]
    pub weight: f64,
    #[serde(default = "default_review_horizon_days")]
    pub review_horizon_days: i64,
}

fn deserialize_present_preset<'de, D>(
    deserializer: D,
) -> Result<Option<ConstitutionPreset>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = String::deserialize(deserializer)?;
    ConstitutionPreset::parse_str(&raw)
        .map(Some)
        .map_err(serde::de::Error::custom)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Constitution {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present_preset"
    )]
    pub preset: Option<ConstitutionPreset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scip_sensitivity: Option<Sensitivity>,
    pub identity: IdentityProfile,
    #[serde(default)]
    pub expertise_map: ExpertiseMap,
    #[serde(default)]
    pub axioms: Vec<ConstitutionAxiom>,
}

impl Default for Constitution {
    fn default() -> Self {
        Self::default_profile()
    }
}

impl Constitution {
    /// Deterministic `BLAKE3` hex digest over the serialized constitution payload for
    /// [`ApprovalAttestation::ConstitutionGenesis`] provenance (`ADR-0005` §2.3).
    pub fn canonical_blake3(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"cortex-constitution-genesis-v1\0");
        hasher.update(&serde_json::to_vec(self).unwrap_or_default());
        hasher.finalize().to_hex().to_string()
    }

    /// Effective workspace `review_horizon_days` inherited from configured constitution axioms
    /// (shortest positive axiom horizon, defaulting to `180` days when none are configured).
    pub fn effective_review_horizon_days(&self) -> i64 {
        self.axioms
            .iter()
            .map(|a| a.review_horizon_days)
            .filter(|&d| d > 0)
            .min()
            .unwrap_or(180)
    }

    /// Canonical `AX-001..AX-003` statements for `lang` (`"tr"` keeps the bilingual Turkish
    /// rendering; every other value yields the English default, `D8`).
    pub fn default_axiom_statements(lang: &str) -> [&'static str; 3] {
        if lang.eq_ignore_ascii_case("tr") {
            [
                "Dağıtık yan etkilerde idempotency key, açık timeout ve hata izolasyonu uygulanır; ödeme ve kimlik doğrulama sınırlarında ham SQL dizesi birleştirme yasaktır.",
                "Kapalı kutu bağımlılıklar yerine açık protokoller (MCP, OIDC, OpenTelemetry) seçilir; kiracı kimliği (tenant_id) yalnızca doğrulanmış oturum bağlamından okunur.",
                "Üç gerçek kullanım senaryosu kanıtlanmadan erken soyutlama ve genel framework yazılmaz.",
            ]
        } else {
            [
                "Distributed side effects must enforce idempotency keys, explicit timeouts, and fault isolation; raw SQL string concatenation at payment and auth boundaries is forbidden.",
                "Prefer open protocols (MCP, OIDC, OpenTelemetry) over black-box dependencies; read tenant_id strictly from verified session context.",
                "Do not introduce premature abstractions or generic frameworks before proving three concrete production use cases.",
            ]
        }
    }

    /// Clean built-in English default profile returned when `_genesis/constitution.yaml` is absent (§5.1, `AC-03.1`, `D8`).
    pub fn default_profile() -> Self {
        let [ax1, ax2, ax3] = Self::default_axiom_statements("en");
        Self {
            version: "3.3".to_string(),
            project_id: None,
            preset: None,
            scip_sensitivity: None,
            identity: IdentityProfile {
                profile: "Principal-Track Full-Stack, Distributed Systems & DevOps Engineer"
                    .to_string(),
                primary_language: "en".to_string(),
                preserve_english_terms: true,
            },
            expertise_map: ExpertiseMap {
                mastery: vec![
                    MasteryEntry {
                        domain: "Frontend Architecture, State Machines, TypeScript & Modern UI Systems".to_string(),
                        level: "SENIOR_PLUS".to_string(),
                    },
                    MasteryEntry {
                        domain: "Container Orchestration, Observability, CI/CD & Zero-Trust IAM".to_string(),
                        level: "SENIOR_PLUS".to_string(),
                    },
                ],
                active_growth: vec![ActiveGrowthEntry {
                    domain: "Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design".to_string(),
                    target_level: "ARCHITECT".to_string(),
                }],
                guardian_watch: vec![
                    GuardianWatchEntry {
                        domain: "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance".to_string(),
                        sensitivity: "STRICT".to_string(),
                    },
                    GuardianWatchEntry {
                        domain: "Inference Token Economics, Cloud Egress & Runaway SaaS Costs".to_string(),
                        sensitivity: "HIGH".to_string(),
                    },
                ],
            },
            axioms: vec![
                ConstitutionAxiom {
                    id: "AX-001".to_string(),
                    statement: ax1.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    weight: 0.98,
                    review_horizon_days: 180,
                },
                ConstitutionAxiom {
                    id: "AX-002".to_string(),
                    statement: ax2.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    weight: 0.92,
                    review_horizon_days: 180,
                },
                ConstitutionAxiom {
                    id: "AX-003".to_string(),
                    statement: ax3.to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    weight: 0.95,
                    review_horizon_days: 180,
                },
            ],
        }
    }

    /// Uncalibrated workspace fallback carrying the default governance axioms and guardians with
    /// empty `mastery` / `active_growth` so uncalibrated users receive Socratic scaffolding
    /// rather than inheriting a senior persona. Leaves [`Self::default_profile`] byte-identical.
    pub fn neutral_uncalibrated_fallback() -> Self {
        let mut c = Self::default_profile();
        c.identity.profile = "Uncalibrated Workspace (Default Governance)".to_string();
        c.expertise_map.mastery.clear();
        c.expertise_map.active_growth.clear();
        c
    }

    /// Parse `_genesis/constitution.yaml` YAML text (enforcing `<= MAX_CONSTITUTION_BYTES`).
    pub fn from_yaml_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_CONSTITUTION_BYTES {
            return Err(format!(
                "constitution.yaml exceeds {} bytes limit ({} bytes)",
                MAX_CONSTITUTION_BYTES,
                raw.len()
            ));
        }
        let parsed: Self = from_yaml_str(raw)?;
        if parsed.version.trim().is_empty() {
            return Err("constitution.yaml `version` must not be empty".to_string());
        }
        Ok(parsed)
    }

    /// Render deterministic `_genesis/constitution.yaml` YAML matching Mimari Plan §5.1.
    pub fn to_yaml_string(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str("# _genesis/constitution.yaml\n");
        out.push_str(&format!("version: {}\n", yaml_quote_string(&self.version)));
        if let Some(pid) = self.project_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            out.push_str(&format!("project_id: {}\n", yaml_quote_string(pid)));
        }
        if let Some(preset) = self.preset {
            out.push_str(&format!("preset: {}\n", yaml_quote_string(preset.as_str())));
        }
        if let Some(scip_sens) = self.scip_sensitivity {
            out.push_str(&format!(
                "scip_sensitivity: {}\n",
                yaml_quote_string(scip_sens.as_str())
            ));
        }
        out.push_str("identity:\n");
        out.push_str(&format!(
            "  profile: {}\n",
            yaml_quote_string(&self.identity.profile)
        ));
        out.push_str(&format!(
            "  primary_language: {}\n",
            yaml_quote_string(&self.identity.primary_language)
        ));
        out.push_str(&format!(
            "  preserve_english_terms: {}\n\n",
            self.identity.preserve_english_terms
        ));

        out.push_str("expertise_map:\n");
        if self.expertise_map.mastery.is_empty() {
            out.push_str("  mastery: []\n");
        } else {
            out.push_str("  mastery:\n");
            for m in &self.expertise_map.mastery {
                out.push_str(&format!("    - domain: {}\n", yaml_quote_string(&m.domain)));
                out.push_str(&format!("      level: {}\n", yaml_quote_string(&m.level)));
            }
        }
        if self.expertise_map.active_growth.is_empty() {
            out.push_str("  active_growth: []\n");
        } else {
            out.push_str("  active_growth:\n");
            for ag in &self.expertise_map.active_growth {
                out.push_str(&format!(
                    "    - domain: {}\n",
                    yaml_quote_string(&ag.domain)
                ));
                out.push_str(&format!(
                    "      target_level: {}\n",
                    yaml_quote_string(&ag.target_level)
                ));
            }
        }
        if self.expertise_map.guardian_watch.is_empty() {
            out.push_str("  guardian_watch: []\n");
        } else {
            out.push_str("  guardian_watch:\n");
            for gw in &self.expertise_map.guardian_watch {
                out.push_str(&format!(
                    "    - domain: {}\n",
                    yaml_quote_string(&gw.domain)
                ));
                out.push_str(&format!(
                    "      sensitivity: {}\n",
                    yaml_quote_string(&gw.sensitivity)
                ));
            }
        }
        out.push('\n');

        if self.axioms.is_empty() {
            out.push_str("axioms: []\n");
        } else {
            out.push_str("axioms:\n");
            for ax in &self.axioms {
                out.push_str(&format!("  - id: {}\n", yaml_quote_string(&ax.id)));
                out.push_str(&format!(
                    "    statement: {}\n",
                    yaml_quote_string(&ax.statement)
                ));
                out.push_str(&format!(
                    "    reversibility: {}\n",
                    yaml_quote_string(ax.reversibility.as_str())
                ));
                out.push_str(&format!("    weight: {:.2}\n", ax.weight));
                out.push_str(&format!(
                    "    review_horizon_days: {}\n",
                    ax.review_horizon_days
                ));
            }
        }
        out
    }

    /// Load `<workspace_root>/_genesis/constitution.yaml` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`,
    /// `< 50 KB` cap, and clean default fallback if missing (`AC-03.1`).
    pub fn load_from_workspace(workspace_root: &Path) -> io::Result<(Self, bool)> {
        match Self::read_yaml_text_from_workspace(workspace_root)? {
            None => Ok((Self::neutral_uncalibrated_fallback(), false)),
            Some(raw) => {
                let parsed = Self::from_yaml_str(&raw)
                    .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
                Ok((parsed, true))
            }
        }
    }

    /// Read the raw UTF-8 text of `<workspace_root>/_genesis/constitution.yaml` under the same
    /// `O_NOFOLLOW | O_NONBLOCK`, regular-file, EUID, and `< 50 KB` checks as
    /// [`Self::load_from_workspace`], returning `None` when the file or `_genesis/` is absent.
    pub fn read_yaml_text_from_workspace(workspace_root: &Path) -> io::Result<Option<String>> {
        let genesis_dir = workspace_root.join("_genesis");
        match fs::symlink_metadata(&genesis_dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(e),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "_genesis directory must not be a symlink",
                    ));
                }
            }
        }

        let yaml_path = genesis_dir.join("constitution.yaml");
        match fs::symlink_metadata(&yaml_path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(e),
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "_genesis/constitution.yaml must not be a symlink",
                ));
            }
            Ok(_) => {}
        }

        let euid = cortex_sys::uid::current_euid();
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        let mut file = opts.open(&yaml_path)?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "_genesis/constitution.yaml must be a regular file",
            ));
        }
        if meta.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "_genesis/constitution.yaml UID mismatch",
            ));
        }
        if meta.len() > MAX_CONSTITUTION_BYTES as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "_genesis/constitution.yaml exceeds {} B cap ({} B)",
                    MAX_CONSTITUTION_BYTES,
                    meta.len()
                ),
            ));
        }

        let mut buf = Vec::with_capacity(meta.len() as usize + 1);
        (&mut file)
            .take((MAX_CONSTITUTION_BYTES + 1) as u64)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_CONSTITUTION_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "_genesis/constitution.yaml read exceeded 50 KiB limit",
            ));
        }
        let raw =
            String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        Ok(Some(raw))
    }

    /// Atomically write operator-formatted constitution YAML through the same hardened path as
    /// [`Self::write_to_workspace_nofollow`], preserving comments and key order. `raw` must parse
    /// via [`Self::from_yaml_str`]; callers verify the parsed content matches their intent.
    pub fn write_yaml_text_to_workspace_nofollow(
        workspace_root: &Path,
        raw: &str,
    ) -> io::Result<PathBuf> {
        Self::from_yaml_str(raw).map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        crate::exocortex_calibrate::write_constitution_yaml_to_workspace_nofollow_for_uid(
            raw,
            workspace_root,
            cortex_sys::uid::current_euid(),
        )
    }

    /// Atomically write `<workspace_root>/_genesis/constitution.yaml` with full ancestor
    /// symlink-chain verification, EUID ownership verification, and `O_NOFOLLOW | O_NONBLOCK`
    /// `create_new` CSPRNG atomic temp-file rename (`ADR-0024` §4.2).
    pub fn write_to_workspace_nofollow(&self, workspace_root: &Path) -> io::Result<PathBuf> {
        self.write_to_workspace_nofollow_for_uid(workspace_root, cortex_sys::uid::current_euid())
    }

    /// EUID-parameterized atomic writer backing [`Self::write_to_workspace_nofollow`] so tests
    /// can deterministically exercise UID-mismatch rejection without root privileges.
    pub fn write_to_workspace_nofollow_for_uid(
        &self,
        workspace_root: &Path,
        expected_uid: u32,
    ) -> io::Result<PathBuf> {
        crate::exocortex_calibrate::write_constitution_to_workspace_nofollow_for_uid(
            self,
            workspace_root,
            expected_uid,
        )
    }
}

// ============================================================================
// `cortex calibrate`: 12 Scenario-Based Engineering Dilemmas (§5.1) — Re-exported SSOT
// ============================================================================

pub use crate::exocortex_calibrate::{
    CALIBRATION_DILEMMAS, CalibrationDilemma, calibrate_constitution_from_answers,
};

// ============================================================================
// §5.2 Tool 2 & Tool 4: `cortex_steelman_challenge` & `cortex_socratic_explain` (`P1.3`)
// ============================================================================

pub use crate::exocortex_cognitive::{
    BlindSpotDimension, SocraticExplainRequest, SocraticExplainResponse, SteelmanChallengeOptions,
    SteelmanChallengeResponse, SteelmanDriftContext, SteelmanRequest, execute_socratic_explain,
    execute_socratic_explain_grounded, execute_socratic_explain_grounded_with_head,
    execute_socratic_explain_grounded_with_head_at, execute_steelman_challenge, execute_steelman_challenge_for_paths,
    execute_steelman_challenge_for_paths_with_head,
    execute_steelman_challenge_for_paths_with_head_at, execute_steelman_challenge_with_options,
};
#[cfg(test)]
use crate::exocortex_cognitive::{
    MAX_STEELMAN_SUMMARY_SNIPPET_CHARS, format_steelman_summary_snippet, rank_axioms_for_text,
    score_domain_match,
};

// ============================================================================
// §5.2 Tool 3: `cortex_teach_rule`, `approve_teach_rule`, and `human_decide` (`AC-03.2`)
// ============================================================================

pub use crate::exocortex_teach::{
    DEFAULT_TEACH_REVIEW_HORIZON_DAYS, DETERMINISTIC_TEACH_RELATED_COSINE_FLOOR,
    NEURAL_TEACH_RELATED_COSINE_FLOOR, RelatedRuleCandidate, TeachAdrUnitConflict,
    TeachRuleContext, TeachRuleError, TeachRuleOptions, TeachRuleOutcome, TeachRuleRequest,
    TeachRuleResult, execute_approve_teach_rule, execute_approve_teach_rule_with_options,
    execute_teach_rule, execute_teach_rule_with_context, execute_teach_rule_with_options,
    validate_polarity_hint,
};

#[derive(Debug, Clone)]
pub struct HumanDecideRequest<'a> {
    pub uid_opt: Option<&'a str>,
    pub node_type: NodeType,
    pub title: &'a str,
    pub body: &'a str,
    pub reversibility: Reversibility,
    pub sensitivity: Option<Sensitivity>,
    pub namespace: &'a str,
    pub now_iso: &'a str,
    pub review_horizon_days: i64,
}

/// Direct human CLI decision (`cortex decide`): skips Step 0 and writes `HUMAN_VERIFIED` directly
/// into `cortex.sqlite` and `RcuIndex` without `PROVISIONAL` quarantine (`AC-03.2`), requiring an
/// explicit verified [`ApprovalAttestation`] (`ADR-0005` §2.3, `H13`).
pub fn execute_human_decide_attested(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    req: &HumanDecideRequest<'_>,
    attestation: &ApprovalAttestation,
) -> rusqlite::Result<NodeRecord> {
    let uid = match req.uid_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => u.to_string(),
        None => {
            let nonce = generate_csprng_nonce_hex().map_err(|e| {
                rusqlite::Error::ToSqlConversionFailure(Box::new(e))
            })?;
            format!("DEC-{}", nonce[..12].to_ascii_uppercase())
        }
    };

    let conn = cortex_pool.acquire()?;
    let new_node = NewNode {
        uid,
        namespace: req.namespace.to_string(),
        node_type: req.node_type,
        title: req.title.to_string(),
        body: req.body.to_string(),
        reversibility: req.reversibility,
        epistemic_status: EpistemicStatus::HumanVerified,
        stage_status: StageStatus::Active,
        sensitivity: req.sensitivity,
        model_id: Some(embedder.model_id().to_string()),
        valid_from: req.now_iso.to_string(),
        origin_trace_id: None,
        review_horizon_days: Some(req.review_horizon_days.max(1)),
        created_at: req.now_iso.to_string(),
    };
    let rec = insert_node_attested(&conn, &new_node, attestation)?;
    let vec = crate::bpe_budget::embed_node_passage(embedder, rec.node_type, &rec.title, &rec.body);
    rcu.upsert_node(Some(&conn), IndexedNode::from_record(&rec), vec, req.now_iso)?;
    Ok(rec)
}

/// Unattested `execute_human_decide` wrapper: fails closed (`APPROVAL_ATTESTATION_REQUIRED`)
/// because `HUMAN_VERIFIED` inserts require explicit provenance via [`execute_human_decide_attested`].
pub fn execute_human_decide(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    req: &HumanDecideRequest<'_>,
) -> rusqlite::Result<NodeRecord> {
    execute_human_decide_attested(
        cortex_pool,
        rcu,
        embedder,
        req,
        &ApprovalAttestation::Provisional,
    )
}

/// Seed or synchronize `Constitution.axioms` (`AX-*`) into `cortex.sqlite` + `RcuIndex`
/// as `NodeType::Axiom` / `EpistemicStatus::Constitutional`, updating existing constitutional
/// nodes idempotently whenever `title`, `body`, `weight`, `reversibility`, `review_horizon_days`,
/// `epistemic_status`, or `stage_status` changed in `_genesis/constitution.yaml` (no-op when
/// unchanged), and tombstoning (`DEPRECATED`) active `CONSTITUTIONAL` `AXIOM` nodes in
/// `namespace` that were removed from `_genesis/constitution.yaml` (`DF-314-16`).
pub fn sync_constitution_axioms_into_store(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    namespace: &str,
    constitution: &Constitution,
    valid_from_iso: &str,
) -> rusqlite::Result<usize> {
    let conn = cortex_pool.acquire()?;
    let active_ids: HashSet<&str> = constitution
        .axioms
        .iter()
        .map(|ax| ax.id.as_str())
        .collect();
    let mut synced_count = 0usize;

    for ax in &constitution.axioms {
        let expected_title = format!("Constitutional Axiom {} (weight={:.2})", ax.id, ax.weight);
        let expected_horizon = ax.review_horizon_days.max(1);

        if let Some(existing) = db::get_node_by_namespace_and_uid(&conn, namespace, &ax.id)? {
            let core_changed = existing.title != expected_title
                || existing.body != ax.statement
                || existing.reversibility != ax.reversibility
                || existing.epistemic_status != EpistemicStatus::Constitutional
                || existing.stage_status != StageStatus::Active;
            let horizon_changed = existing.review_horizon_days != expected_horizon;

            if !core_changed && !horizon_changed {
                continue;
            }

            let next_valid_from = if core_changed {
                next_monotonic_iso(&existing.valid_from, valid_from_iso)
            } else {
                existing.valid_from.clone()
            };
            let next_updated_at = next_monotonic_iso(&existing.updated_at, valid_from_iso);
            let auth_mut_id =
                format!("CONST-SYNC:{namespace}:{}:rev{}", existing.uid, existing.rev_seq);

            let (begin_sql, commit_sql, rollback_sql) = if conn.is_autocommit() {
                ("BEGIN IMMEDIATE;", "COMMIT;", "ROLLBACK;")
            } else {
                ("SAVEPOINT cortex_sync_axiom;", "RELEASE SAVEPOINT cortex_sync_axiom;", "ROLLBACK TO SAVEPOINT cortex_sync_axiom; RELEASE SAVEPOINT cortex_sync_axiom;")
            };
            conn.execute_batch(begin_sql)?;
            let step_res = (|| -> rusqlite::Result<()> {
                conn.execute(
                    "INSERT OR REPLACE INTO pending_hitl_mutations (
                        mutation_id, target_namespace, target_uid, target_rev_seq, requested_action,
                        status, actor, reason, created_at, resolved_at
                    ) VALUES (?1, ?2, ?3, ?4, 'MODIFY_CONSTITUTIONAL', 'APPROVED', 'constitution_sync', ?5, ?6, ?6)",
                    rusqlite::params![
                        auth_mut_id,
                        namespace,
                        existing.uid,
                        existing.rev_seq,
                        "Synchronized constitutional axiom update from _genesis/constitution.yaml",
                        next_updated_at,
                    ],
                )?;
                conn.execute(
                    "UPDATE nodes
                     SET title = ?3,
                         body = ?4,
                         reversibility = ?5,
                         epistemic_status = 'CONSTITUTIONAL',
                         stage_status = 'ACTIVE',
                         review_horizon_days = ?6,
                         valid_from = ?7,
                         change_reason = 'constitution_yaml_sync',
                         updated_at = ?8
                     WHERE namespace = ?1 AND uid = ?2",
                    rusqlite::params![
                        namespace,
                        existing.uid,
                        expected_title,
                        ax.statement,
                        ax.reversibility.as_str(),
                        expected_horizon,
                        next_valid_from,
                        next_updated_at,
                    ],
                )?;
                Ok(())
            })();

            match step_res {
                Ok(()) => conn.execute_batch(commit_sql)?,
                Err(err) => { let _ = conn.execute_batch(rollback_sql); return Err(err); }
            }

            let rec = db::get_node_by_namespace_and_uid(&conn, namespace, &ax.id)?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            let vec = crate::bpe_budget::embed_node_passage(embedder, rec.node_type, &rec.title, &rec.body);
            rcu.upsert_node(
                Some(&conn),
                IndexedNode::from_record(&rec),
                vec,
                &next_updated_at,
            )?;
            synced_count += 1;
            continue;
        }

        let new_node = NewNode {
            uid: ax.id.clone(),
            namespace: namespace.to_string(),
            node_type: NodeType::Axiom,
            title: expected_title,
            body: ax.statement.clone(),
            reversibility: ax.reversibility,
            epistemic_status: EpistemicStatus::Constitutional,
            stage_status: StageStatus::Active,
            sensitivity: Some(Sensitivity::Public),
            model_id: Some(embedder.model_id().to_string()),
            valid_from: valid_from_iso.to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(expected_horizon),
            created_at: valid_from_iso.to_string(),
        };
        let attestation = ApprovalAttestation::ConstitutionGenesis {
            constitution_blake3: constitution.canonical_blake3(),
        };
        let rec = db::insert_node_attested(&conn, &new_node, &attestation)?;
        let vec = crate::bpe_budget::embed_node_passage(embedder, rec.node_type, &rec.title, &rec.body);
        rcu.upsert_node(
            Some(&conn),
            IndexedNode::from_record(&rec),
            vec,
            valid_from_iso,
        )?;
        synced_count += 1;
    }

    // Tombstone pass: deprecate any active CONSTITUTIONAL AXIOM in `namespace` that was
    // removed or renamed out of `_genesis/constitution.yaml` without weakening SQLite triggers.
    let active_constitutional_uids: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT uid FROM nodes
             WHERE namespace = ?1
               AND node_type = 'AXIOM'
               AND epistemic_status = 'CONSTITUTIONAL'
               AND stage_status = 'ACTIVE'
             ORDER BY uid ASC",
        )?;
        let rows = stmt.query_map(rusqlite::params![namespace], |r| r.get::<_, String>(0))?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };

    for uid in active_constitutional_uids {
        if active_ids.contains(uid.as_str()) {
            continue;
        }
        let Some(existing) = db::get_node_by_namespace_and_uid(&conn, namespace, &uid)? else {
            continue;
        };
        let next_ts = next_monotonic_iso(&existing.valid_from, valid_from_iso)
            .max(next_monotonic_iso(&existing.updated_at, valid_from_iso));
        let auth_mut_id = format!(
            "CONST-DEPRECATE:{namespace}:{}:rev{}",
            existing.uid, existing.rev_seq
        );

        let (begin_sql, commit_sql, rollback_sql) = if conn.is_autocommit() {
            ("BEGIN IMMEDIATE;", "COMMIT;", "ROLLBACK;")
        } else {
            (
                "SAVEPOINT cortex_deprecate_axiom;",
                "RELEASE SAVEPOINT cortex_deprecate_axiom;",
                "ROLLBACK TO SAVEPOINT cortex_deprecate_axiom; RELEASE SAVEPOINT cortex_deprecate_axiom;",
            )
        };
        conn.execute_batch(begin_sql)?;
        let step_res = (|| -> rusqlite::Result<NodeRecord> {
            conn.execute(
                "INSERT OR REPLACE INTO pending_hitl_mutations (
                    mutation_id, target_namespace, target_uid, target_rev_seq, requested_action,
                    status, actor, reason, created_at, resolved_at
                ) VALUES (?1, ?2, ?3, ?4, 'DEPRECATE', 'APPROVED', 'constitution_sync', ?5, ?6, ?6)",
                rusqlite::params![
                    auth_mut_id,
                    namespace,
                    existing.uid,
                    existing.rev_seq,
                    "Deprecated removed constitutional axiom from _genesis/constitution.yaml",
                    next_ts,
                ],
            )?;
            db::nodes::deprecate_node_in_namespace(
                &conn,
                namespace,
                &existing.uid,
                &next_ts,
                "constitution_yaml_removed",
            )
        })();

        let updated = match step_res {
            Ok(rec) => {
                conn.execute_batch(commit_sql)?;
                rec
            }
            Err(err) => {
                let _ = conn.execute_batch(rollback_sql);
                return Err(err);
            }
        };

        rcu.mark_deprecated_in_namespace(
            Some(&conn),
            &updated.namespace,
            &updated.uid,
            updated.rowid_id,
            updated.wal_seq.max(0) as u64,
            &next_ts,
        )?;
        synced_count += 1;
    }

    Ok(synced_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::retrieval::QueryLruCache;
    use crate::tensor::{DeterministicEmbedder, active_quant_profile_id};

    #[test]
    fn calibration_dilemmas_ssot_all_twelve_have_independent_effects() {
        assert_eq!(CALIBRATION_DILEMMAS.len(), 12);
        assert_eq!(CALIBRATION_DILEMMAS[8].code, "DIL-09");
        let base = calibrate_constitution_from_answers(&[0u8; 12], None, None);
        assert_eq!(base, Constitution::default_profile());

        for idx in 0..12 {
            let mut flipped = [0u8; 12];
            flipped[idx] = 1;
            let mutated = calibrate_constitution_from_answers(&flipped, None, None);
            assert_ne!(
                mutated, base,
                "dilemma index {idx} ({}) must not be a no-op",
                CALIBRATION_DILEMMAS[idx].code
            );
        }

        // DIL-09 A="en" / B="tr"
        let mut tr_ans = [0u8; 12];
        tr_ans[8] = 1;
        let tr_const = calibrate_constitution_from_answers(&tr_ans, None, None);
        assert_eq!(tr_const.identity.primary_language, "tr");

        // DIL-10 and DIL-11 remain non-no-ops even when DIL-01 and DIL-02 are Option B
        let mut d10_base = [0u8; 12];
        d10_base[0] = 1;
        let mut d10_flip = d10_base;
        d10_flip[9] = 1;
        assert_ne!(
            calibrate_constitution_from_answers(&d10_base, None, None),
            calibrate_constitution_from_answers(&d10_flip, None, None)
        );

        let mut d11_base = [0u8; 12];
        d11_base[1] = 1;
        let mut d11_flip = d11_base;
        d11_flip[10] = 1;
        assert_ne!(
            calibrate_constitution_from_answers(&d11_base, None, None),
            calibrate_constitution_from_answers(&d11_flip, None, None)
        );
    }

    #[test]
    fn socratic_explain_distinguishes_mastery_active_growth_best_match_and_turkish() {
        let mut c = Constitution::default_profile();
        c.expertise_map.active_growth = vec![
            ActiveGrowthEntry {
                domain: "Distributed Consensus & Raft Protocols".to_string(),
                target_level: "ARCHITECT".to_string(),
            },
            ActiveGrowthEntry {
                domain: "Rust Lock-Free Concurrency & Atomics".to_string(),
                target_level: "ARCHITECT".to_string(),
            },
        ];

        // 1. Pure mastery topic -> direct bridge, NOT forced into Socratic drills; picks 2nd mastery entry!
        let mastery_resp = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "Container Orchestration & Zero-Trust IAM hardening",
                scip_symbol_opt: None,
                namespace: "ws:test",
                egress_mode: "strictly_local",
            },
        )
        .expect("socratic mastery");
        assert!(
            !mastery_resp.is_active_growth_topic,
            "pure mastery concept must NOT trigger active-growth Socratic drills"
        );
        assert!(mastery_resp.guiding_questions.is_empty());
        assert!(
            mastery_resp.analogy_bridge.contains("Container Orchestration"),
            "must pick best-matching 2nd mastery anchor, got: {}",
            mastery_resp.analogy_bridge
        );
        assert!(mastery_resp.mastery[0].domain.contains("Container Orchestration"));

        // 2. Active-growth topic -> triggers Socratic scaffolding & picks best-matching 2nd growth entry!
        let growth_resp = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "Rust lock-free atomic acquire-release memory ordering",
                scip_symbol_opt: None,
                namespace: "ws:test",
                egress_mode: "strictly_local",
            },
        )
        .expect("socratic growth");
        assert!(growth_resp.is_active_growth_topic);
        assert_eq!(growth_resp.guiding_questions.len(), 3);
        assert!(
            growth_resp.analogy_bridge.contains("Rust Lock-Free Concurrency"),
            "must pick best-matching 2nd growth domain, got: {}",
            growth_resp.analogy_bridge
        );
        assert!(growth_resp.active_growth[0].domain.contains("Rust Lock-Free Concurrency"));

        // 3. Unfamiliar topic (matches neither mastery nor active_growth) -> triggers Socratic scaffolding
        let unfamiliar_resp = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "FPGA Verilog clock-domain crossing metastability",
                scip_symbol_opt: None,
                namespace: "ws:test",
                egress_mode: "strictly_local",
            },
        )
        .expect("socratic unfamiliar");
        assert!(unfamiliar_resp.is_active_growth_topic);
        assert_eq!(unfamiliar_resp.guiding_questions.len(), 3);

        // 4. Turkish primary_language ("tr-TR" prefix) emits natural Turkish output for both modes
        c.identity.primary_language = "tr-TR".to_string();
        let tr_growth = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "Rust lock-free atomic memory ordering",
                scip_symbol_opt: None,
                namespace: "ws:test",
                egress_mode: "strictly_local",
            },
        )
        .expect("tr growth");
        assert!(tr_growth.analogy_bridge.contains("ZPD Analoji Köprüsü"));
        assert!(
            tr_growth.guiding_questions[0].contains("Frontend Architecture Köprüsü"),
            "Turkish Q1 must derive dynamically from matched mastery heading, got: {}",
            tr_growth.guiding_questions[0]
        );
        assert!(
            !tr_growth.guiding_questions[0].contains("Durum Makinesi Köprüsü"),
            "Turkish Q1 must not emit hardcoded Durum Makinesi fossil: {}",
            tr_growth.guiding_questions[0]
        );

        let tr_mastery = execute_socratic_explain(
            None,
            &c,
            &SocraticExplainRequest {
                concept: "TypeScript state machine architecture",
                scip_symbol_opt: None,
                namespace: "ws:test",
                egress_mode: "strictly_local",
            },
        )
        .expect("tr mastery");
        assert!(!tr_mastery.is_active_growth_topic);
        assert!(tr_mastery.analogy_bridge.contains("Doğrudan Uzmanlık Köprüsü"));
        assert!(tr_mastery.guiding_questions.is_empty());
    }

    #[test]
    fn sync_constitution_axioms_updates_idempotently_on_change_and_noops_when_unchanged() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("open pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();
        let mut c = Constitution::default_profile();

        // 0. Pre-seed AX-001 as PROVISIONAL to verify epistemic_status drift recovery -> CONSTITUTIONAL
        {
            let conn = pool.acquire().unwrap();
            db::insert_node(
                &conn,
                &NewNode {
                    uid: "AX-001".to_string(),
                    namespace: "ws:sync".to_string(),
                    node_type: NodeType::Axiom,
                    title: "Constitutional Axiom AX-001 (weight=0.98)".to_string(),
                    body: c.axioms[0].statement.clone(),
                    reversibility: c.axioms[0].reversibility,
                    epistemic_status: EpistemicStatus::Provisional,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some(active_quant_profile_id().to_string()),
                    valid_from: "2025-12-31T00:00:00Z".to_string(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2025-12-31T00:00:00Z".to_string(),
                },
            )
            .expect("seed provisional AX-001");
        }

        // 1. Initial sync upgrades AX-001 to CONSTITUTIONAL and inserts AX-002 + AX-003 (3 total)
        let n1 = sync_constitution_axioms_into_store(
            &pool,
            &rcu,
            &embedder,
            "ws:sync",
            &c,
            "2026-01-01T00:00:00Z",
        )
        .expect("initial sync");
        assert_eq!(n1, 3);
        let conn = pool.acquire().unwrap();
        let ax1_seeded = db::get_node_by_uid(&conn, "AX-001").unwrap().unwrap();
        assert_eq!(ax1_seeded.epistemic_status, EpistemicStatus::Constitutional);
        assert_eq!(ax1_seeded.rev_seq, 2);
        drop(conn);

        // 2. Identical re-sync is a strict no-op (0 updates, rev_seq stays 2)
        let n2 = sync_constitution_axioms_into_store(
            &pool,
            &rcu,
            &embedder,
            "ws:sync",
            &c,
            "2026-01-01T00:00:00Z",
        )
        .expect("noop resync");
        assert_eq!(n2, 0);
        let conn = pool.acquire().unwrap();
        let ax1_before = db::get_node_by_uid(&conn, "AX-001").unwrap().unwrap();
        assert_eq!(ax1_before.rev_seq, 2);
        drop(conn);

        // 3. Mutate AX-001 body & AX-002 weight -> updates exactly those 2 even with same timestamp
        c.axioms[0].statement = "Updated idempotency and zero raw SQL requirement.".to_string();
        c.axioms[1].weight = 0.77;
        let n3 = sync_constitution_axioms_into_store(
            &pool,
            &rcu,
            &embedder,
            "ws:sync",
            &c,
            "2026-01-01T00:00:00Z",
        )
        .expect("updated sync");
        assert_eq!(n3, 2);

        let conn = pool.acquire().unwrap();
        let ax1_after = db::get_node_by_uid(&conn, "AX-001").unwrap().unwrap();
        let ax2_after = db::get_node_by_uid(&conn, "AX-002").unwrap().unwrap();
        let ax3_after = db::get_node_by_uid(&conn, "AX-003").unwrap().unwrap();
        assert_eq!(ax1_after.body, "Updated idempotency and zero raw SQL requirement.");
        assert_eq!(ax1_after.rev_seq, 3);
        assert!(ax2_after.title.contains("weight=0.77"));
        assert_eq!(ax2_after.rev_seq, 2);
        assert_eq!(ax3_after.rev_seq, 1);
        drop(conn);

        // 4. Subsequent re-sync with same updated constitution is again a no-op
        let n4 = sync_constitution_axioms_into_store(
            &pool,
            &rcu,
            &embedder,
            "ws:sync",
            &c,
            "2026-02-01T00:00:00Z",
        )
        .expect("post-update noop");
        assert_eq!(n4, 0);
    }

    #[test]
    fn df04_steelman_counter_thesis_normalizes_whitespace_and_truncates_utf8_cleanly() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("open pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();
        let cache = QueryLruCache::new(64);
        let c = Constitution::default_profile();

        let long_summary = format!(
            "Migrate multi-tenant payment ledger\n\n\twith Turkish chars (ğüşöçıİ) and repeated    spaces {}",
            "ş".repeat(200)
        );
        let resp = execute_steelman_challenge(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &c,
            &SteelmanRequest {
                decision_summary: &long_summary,
                reversibility: Reversibility::OneWayDoor,
                namespace: "ws:df04",
                egress_mode: "strictly_local",
            },
        )
        .expect("steelman challenge");

        assert!(
            !resp.counter_thesis.contains('\n') && !resp.counter_thesis.contains('\t'),
            "counter_thesis must normalize whitespace/newlines: {}",
            resp.counter_thesis
        );
        let after_prefix = resp
            .counter_thesis
            .split("Proceeding with `")
            .nth(1)
            .expect("Proceeding with backtick snippet");
        let snippet = after_prefix.split('`').next().expect("closing backtick");
        assert!(snippet.ends_with("..."), "long summary must end with '...': {snippet}");
        let body_without_ellipsis = snippet.trim_end_matches("...");
        assert!(
            body_without_ellipsis.chars().count() <= MAX_STEELMAN_SUMMARY_SNIPPET_CHARS,
            "snippet exceeded 160 chars before ellipsis: {}",
            body_without_ellipsis.chars().count()
        );
    }

    #[test]
    fn m14_turkish_dotted_i_matching_and_df02c_clean_word_boundary_counter_thesis() {
        let mut c = Constitution::default_profile();
        c.axioms.push(ConstitutionAxiom {
            id: "AX-TR-01".to_string(),
            statement: "İstemci izolasyonu ve işlem bütünlüğü her sınırda zorunludur.".to_string(),
            reversibility: Reversibility::OneWayDoor,
            weight: 0.91,
            review_horizon_days: 180,
        });
        c.expertise_map.mastery.push(MasteryEntry {
            domain: "İstemci İzolasyonu".to_string(),
            level: "SENIOR".to_string(),
        });

        let ranked = rank_axioms_for_text(&c, "istemci izolasyonu için İŞLEM sınırları");
        assert_eq!(ranked[0].id, "AX-TR-01", "Turkish dotted İ must fold cleanly to i");

        let domain_score = score_domain_match("istemci izolasyonu", "İstemci İzolasyonu");
        assert!(domain_score >= 6, "expected strong Turkish İ domain match, got {domain_score}");

        // DF-02c: `ci-check` right across the 160-char boundary must NOT truncate mid-word to `ci-ch...`.
        let summary_near_boundary = format!(
            "{} ci-check pipeline refactor across multi-tenant workspaces",
            "word ".repeat(31).trim_end()
        );
        let snippet =
            format_steelman_summary_snippet(&summary_near_boundary, MAX_STEELMAN_SUMMARY_SNIPPET_CHARS);
        assert!(snippet.ends_with("..."));
        assert!(!snippet.contains("ci-ch..."), "must never cut mid-word: {snippet}");
    }

    #[test]
    fn c4_multi_workspace_constitutional_axioms_stay_strictly_isolated() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let rcu = RcuIndex::new(active_quant_profile_id());
        let embedder = DeterministicEmbedder::default();

        let mut c_a = Constitution::default_profile();
        c_a.axioms[0].statement = "Workspace A custom AX-001 invariant.".to_string();

        let mut c_b = Constitution::default_profile();
        c_b.axioms[0].statement = "Workspace B distinct AX-001 invariant.".to_string();

        let n_a = sync_constitution_axioms_into_store(
            &pool,
            &rcu,
            &embedder,
            "ws:alpha",
            &c_a,
            "2026-01-01T00:00:00Z",
        )
        .expect("sync A");
        let n_b = sync_constitution_axioms_into_store(
            &pool,
            &rcu,
            &embedder,
            "ws:beta",
            &c_b,
            "2026-01-02T00:00:00Z",
        )
        .expect("sync B");
        assert_eq!(n_a, c_a.axioms.len());
        assert_eq!(n_b, c_b.axioms.len());

        // Mutating Workspace B's AX-001 must NOT touch Workspace A's AX-001!
        c_b.axioms[0].statement = "Workspace B updated AX-001 invariant v2.".to_string();
        let n_b2 = sync_constitution_axioms_into_store(
            &pool,
            &rcu,
            &embedder,
            "ws:beta",
            &c_b,
            "2026-01-03T00:00:00Z",
        )
        .expect("sync B v2");
        assert_eq!(n_b2, 1);

        let conn = pool.acquire().expect("conn");
        let ax_a = db::get_node_by_namespace_and_uid(&conn, "ws:alpha", "AX-001")
            .unwrap()
            .expect("ws:alpha AX-001");
        let ax_b = db::get_node_by_namespace_and_uid(&conn, "ws:beta", "AX-001")
            .unwrap()
            .expect("ws:beta AX-001");
        assert_eq!(ax_a.body, "Workspace A custom AX-001 invariant.");
        assert_eq!(ax_a.rev_seq, 1);
        assert_eq!(ax_b.body, "Workspace B updated AX-001 invariant v2.");
        assert_eq!(ax_b.rev_seq, 2);

        // Both workspaces remain independently live in RcuIndex as well.
        let snap = rcu.load_snapshot();
        assert_eq!(
            snap.find_live_node_in_namespace("ws:alpha", "AX-001").unwrap().body,
            "Workspace A custom AX-001 invariant."
        );
        assert_eq!(
            snap.find_live_node_in_namespace("ws:beta", "AX-001").unwrap().body,
            "Workspace B updated AX-001 invariant v2."
        );
    }

    #[test]
    fn c4_execute_approve_teach_rule_promotes_shared_uid_only_in_target_namespace() {
        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());

        let staged_a = execute_teach_rule(
            &pool,
            &rcu,
            &TeachRuleRequest {
                uid_opt: Some("RULE-SHARED-C4"),
                title: "Alpha rule",
                body: "Alpha workspace forbids unindexed full table scans.",
                reversibility: Reversibility::OneWayDoor,
                namespace: "ws:alpha",
                actor: "agent-a",
                origin_trace_id: None,
                now_iso: "2026-11-27T00:00:01Z",
            },
        )
        .expect("stage alpha");
        let staged_b = execute_teach_rule(
            &pool,
            &rcu,
            &TeachRuleRequest {
                uid_opt: Some("RULE-SHARED-C4"),
                title: "Beta rule",
                body: "Beta workspace requires mTLS on internal RPC.",
                reversibility: Reversibility::OneWayDoor,
                namespace: "ws:beta",
                actor: "agent-b",
                origin_trace_id: None,
                now_iso: "2026-11-27T00:00:02Z",
            },
        )
        .expect("stage beta");

        // Approving ws:alpha's mutation must succeed despite identical UID in ws:beta.
        let promoted_a = execute_approve_teach_rule(
            &pool,
            &rcu,
            &embedder,
            &staged_a.mutation_id,
            "2026-11-27T01:00:00Z",
            "approved alpha",
        )
        .expect("approve alpha");
        assert_eq!(promoted_a.namespace, "ws:alpha");
        assert_eq!(promoted_a.uid, "RULE-SHARED-C4");
        assert_eq!(promoted_a.epistemic_status, EpistemicStatus::HumanVerified);

        // Idempotent second approval must also resolve strictly in ws:alpha.
        let promoted_a_again = execute_approve_teach_rule(
            &pool,
            &rcu,
            &embedder,
            &staged_a.mutation_id,
            "2026-11-27T01:00:05Z",
            "approved alpha idempotent",
        )
        .expect("idempotent approve alpha");
        assert_eq!(promoted_a_again.namespace, "ws:alpha");
        assert_eq!(promoted_a_again.epistemic_status, EpistemicStatus::HumanVerified);

        // ws:beta's copy must remain Provisional in SQLite and absent from live RcuIndex.
        let conn = pool.acquire().expect("conn");
        let beta_node = db::get_node_by_namespace_and_uid(&conn, "ws:beta", "RULE-SHARED-C4")
            .expect("query beta")
            .expect("beta node exists");
        assert_eq!(beta_node.epistemic_status, EpistemicStatus::Provisional);

        let snap = rcu.load_snapshot();
        assert!(snap.find_live_node_in_namespace("ws:alpha", "RULE-SHARED-C4").is_some());
        assert!(snap.find_live_node_in_namespace("ws:beta", "RULE-SHARED-C4").is_none());
        let _ = staged_b;
    }

    #[test]
    fn df314_16_sync_constitution_tombstones_removed_axioms_reactivates_and_isolates_namespaces() {
        use crate::retrieval::{RecallRequest, execute_hybrid_recall};

        let pool = SqlitePool::open_cortex_in_memory(2).expect("pool");
        let embedder = DeterministicEmbedder::default();
        let rcu = RcuIndex::new(embedder.model_id());
        let cache = QueryLruCache::new(64);

        let mut c_alpha = Constitution::default_profile();
        c_alpha.axioms[1].statement =
            "Alpha tenant OIDC protocol boundary invariant zebra-alpha.".to_string();

        let mut c_beta = Constitution::default_profile();
        c_beta.axioms[1].statement =
            "Beta tenant OIDC protocol boundary invariant quasar-removed.".to_string();
        c_beta.axioms[2].statement =
            "Beta premature framework abstraction invariant nebula-renamed.".to_string();

        assert_eq!(
            sync_constitution_axioms_into_store(
                &pool, &rcu, &embedder, "ws:alpha", &c_alpha, "2026-01-01T00:00:00Z"
            )
            .expect("seed alpha"),
            3
        );
        assert_eq!(
            sync_constitution_axioms_into_store(
                &pool, &rcu, &embedder, "ws:beta", &c_beta, "2026-01-01T00:00:01Z"
            )
            .expect("seed beta"),
            3
        );

        // Seed a non-constitutional HUMAN_VERIFIED axiom in ws:beta; tombstoning must NEVER touch it!
        {
            let conn = pool.acquire().unwrap();
            let hv = db::insert_node_attested(
                &conn,
                &NewNode {
                    uid: "AX-HV-KEEP".into(),
                    namespace: "ws:beta".into(),
                    node_type: NodeType::Axiom,
                    title: "Human Verified Local Axiom".into(),
                    body: "Keep this non-constitutional human verified axiom active.".into(),
                    reversibility: Reversibility::OneWayDoor,
                    epistemic_status: EpistemicStatus::HumanVerified,
                    stage_status: StageStatus::Active,
                    sensitivity: Some(Sensitivity::Public),
                    model_id: Some(embedder.model_id().to_string()),
                    valid_from: "2026-01-01T00:00:02Z".into(),
                    origin_trace_id: None,
                    review_horizon_days: Some(180),
                    created_at: "2026-01-01T00:00:02Z".into(),
                },
                &ApprovalAttestation::TestSynthetic {
                    reviewer_id: "df314-16".into(),
                },
            )
            .expect("insert hv axiom");
            let v = embedder.embed_passage(&hv.title, &hv.body);
            rcu.upsert_node(Some(&conn), IndexedNode::from_record(&hv), v, &hv.updated_at)
                .unwrap();
        }

        // Prime QueryLruCache before removal to verify WAL advancement invalidates cached hits!
        let before_recall = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Beta tenant OIDC protocol boundary invariant quasar-removed",
                namespace: "ws:beta",
                egress_mode: "cloud_llm",
                top_k: 8,
                token_budget: 1200,
                now_iso_opt: Some("2026-01-02T00:00:00Z"),
            },
        )
        .expect("recall before removal");
        assert!(
            before_recall.active_hits.iter().any(|h| h.uid == "AX-002"),
            "AX-002 must be live before removal"
        );

        // Remove AX-002 and rename AX-003 -> AX-099 in ws:beta, then re-sync.
        let removed_ax2 = c_beta.axioms.remove(1);
        c_beta.axioms[1].id = "AX-099".to_string();
        let wal_before = rcu.load_snapshot().last_wal_seq;
        let synced = sync_constitution_axioms_into_store(
            &pool, &rcu, &embedder, "ws:beta", &c_beta, "2026-01-01T00:00:01Z"
        )
        .expect("tombstone sync beta");
        assert_eq!(synced, 3, "expected 1 insert (AX-099) + 2 tombstones (AX-002, AX-003)");
        assert!(
            rcu.load_snapshot().last_wal_seq > wal_before,
            "tombstoning must advance RcuIndex last_wal_seq"
        );

        // SQLite state: AX-002 & AX-003 DEPRECATED in ws:beta, AX-099 & AX-HV-KEEP ACTIVE, ws:alpha untouched.
        {
            let conn = pool.acquire().unwrap();
            let b_ax2 = db::get_node_by_namespace_and_uid(&conn, "ws:beta", "AX-002").unwrap().unwrap();
            let b_ax3 = db::get_node_by_namespace_and_uid(&conn, "ws:beta", "AX-003").unwrap().unwrap();
            let b_ax99 = db::get_node_by_namespace_and_uid(&conn, "ws:beta", "AX-099").unwrap().unwrap();
            let b_hv = db::get_node_by_namespace_and_uid(&conn, "ws:beta", "AX-HV-KEEP").unwrap().unwrap();
            let a_ax2 = db::get_node_by_namespace_and_uid(&conn, "ws:alpha", "AX-002").unwrap().unwrap();
            assert_eq!(b_ax2.stage_status, StageStatus::Deprecated);
            assert_eq!(b_ax3.stage_status, StageStatus::Deprecated);
            assert_eq!(b_ax99.stage_status, StageStatus::Active);
            assert_eq!(b_hv.stage_status, StageStatus::Active);
            assert_eq!(a_ax2.stage_status, StageStatus::Active);
        }

        // RcuIndex live snapshot & recall_context have ZERO zombies for AX-002 / AX-003 in ws:beta.
        let snap = rcu.load_snapshot();
        assert!(snap.find_live_node_in_namespace("ws:beta", "AX-002").is_none());
        assert!(snap.find_live_node_in_namespace("ws:beta", "AX-003").is_none());
        assert!(snap.find_live_node_in_namespace("ws:beta", "AX-099").is_some());
        assert!(snap.find_live_node_in_namespace("ws:beta", "AX-HV-KEEP").is_some());
        assert!(snap.find_live_node_in_namespace("ws:alpha", "AX-002").is_some());

        let after_recall = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Beta tenant OIDC protocol boundary invariant quasar-removed",
                namespace: "ws:beta",
                egress_mode: "cloud_llm",
                top_k: 8,
                token_budget: 1200,
                now_iso_opt: Some("2026-01-02T00:00:00Z"),
            },
        )
        .expect("recall after removal");
        assert!(
            !after_recall.active_hits.iter().any(|h| h.uid == "AX-002" || h.uid == "AX-003"),
            "removed/renamed axioms must not appear as active zombies: {:?}",
            after_recall.active_hits
        );

        // Idempotent re-sync is a strict 0-op.
        let noop = sync_constitution_axioms_into_store(
            &pool, &rcu, &embedder, "ws:beta", &c_beta, "2026-01-03T00:00:00Z"
        )
        .expect("noop resync");
        assert_eq!(noop, 0);

        // Re-adding AX-002 re-activates it cleanly back to ACTIVE in SQLite + RcuIndex + recall.
        c_beta.axioms.push(removed_ax2);
        let reactivated = sync_constitution_axioms_into_store(
            &pool, &rcu, &embedder, "ws:beta", &c_beta, "2026-01-04T00:00:00Z"
        )
        .expect("reactivate AX-002");
        assert_eq!(reactivated, 1);
        {
            let conn = pool.acquire().unwrap();
            let b_ax2 = db::get_node_by_namespace_and_uid(&conn, "ws:beta", "AX-002").unwrap().unwrap();
            assert_eq!(b_ax2.stage_status, StageStatus::Active);
            assert_eq!(b_ax2.epistemic_status, EpistemicStatus::Constitutional);
        }
        assert!(rcu.load_snapshot().find_live_node_in_namespace("ws:beta", "AX-002").is_some());
        let reactivated_recall = execute_hybrid_recall(
            &pool,
            None,
            &rcu,
            &embedder,
            &cache,
            &RecallRequest {
                query: "Beta tenant OIDC protocol boundary invariant quasar-removed",
                namespace: "ws:beta",
                egress_mode: "cloud_llm",
                top_k: 8,
                token_budget: 1200,
                now_iso_opt: Some("2026-01-05T00:00:00Z"),
            },
        )
        .expect("recall after reactivation");
        assert!(
            reactivated_recall.active_hits.iter().any(|h| h.uid == "AX-002"),
            "re-added AX-002 must be recallable again"
        );
    }

    #[test]
    fn adr0024_preset_yaml_validation_default_profile_stability_and_hardened_writer() {
        let def = Constitution::default_profile();
        assert_eq!(def.preset, None);
        let def_yaml = def.to_yaml_string();
        assert!(
            !def_yaml.contains("\npreset:"),
            "default_profile() must omit preset key: {def_yaml}"
        );
        let roundtrip = Constitution::from_yaml_str(&def_yaml).expect("parse default yaml");
        assert_eq!(roundtrip.preset, None);
        assert_eq!(roundtrip.canonical_blake3(), def.canonical_blake3());

        // Quoted and unquoted canonical kebab-case preset values succeed.
        let mut with_preset = def.clone();
        with_preset.preset = Some(ConstitutionPreset::SystemsSecurity);
        let quoted_yaml = with_preset.to_yaml_string();
        assert!(quoted_yaml.contains("preset: \"systems-security\"\n"));
        assert_eq!(
            Constitution::from_yaml_str(&quoted_yaml).expect("quoted").preset,
            Some(ConstitutionPreset::SystemsSecurity)
        );
        let unquoted_yaml =
            quoted_yaml.replace("preset: \"systems-security\"", "preset: systems-security");
        assert_eq!(
            Constitution::from_yaml_str(&unquoted_yaml).expect("unquoted").preset,
            Some(ConstitutionPreset::SystemsSecurity)
        );

        // Empty, null, uppercase, snake_case, or unknown preset values MUST fail closed.
        for bad_line in [
            "preset:",
            "preset: null",
            "preset: ~",
            "preset: \"\"",
            "preset: \"unknown\"",
            "preset: \"web_saas\"",
            "preset: \"Web-Saas\"",
            "preset: 42",
        ] {
            let bad_yaml = quoted_yaml.replace("preset: \"systems-security\"", bad_line);
            assert!(
                Constitution::from_yaml_str(&bad_yaml).is_err(),
                "yaml_lite must fail closed on `{bad_line}`"
            );
            assert!(
                serde_yaml::from_str::<Constitution>(&bad_yaml).is_err(),
                "serde_yaml must fail closed on `{bad_line}`"
            );
        }

        // Hardened writer rejects symlinked ancestor, symlinked _genesis, and UID mismatch.
        let base = std::env::temp_dir().join(format!("cx-exo-hardened-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_ws = base.join("real_ws");
        fs::create_dir_all(&real_ws).unwrap();

        let uid_err = def
            .write_to_workspace_nofollow_for_uid(&real_ws, u32::MAX)
            .expect_err("UID mismatch must fail closed");
        assert_eq!(uid_err.kind(), io::ErrorKind::PermissionDenied);
        assert!(uid_err.to_string().contains("UID mismatch"));

        let sym_ws = base.join("sym_ws");
        std::os::unix::fs::symlink(&real_ws, &sym_ws).unwrap();
        let sym_err = def
            .write_to_workspace_nofollow(&sym_ws)
            .expect_err("symlinked workspace_root must fail closed");
        assert_eq!(sym_err.kind(), io::ErrorKind::PermissionDenied);

        let written = with_preset
            .write_to_workspace_nofollow(&real_ws)
            .expect("hardened write succeeds");
        let (reloaded, existed) = Constitution::load_from_workspace(&real_ws).unwrap();
        assert!(existed);
        assert_eq!(reloaded.preset, Some(ConstitutionPreset::SystemsSecurity));
        assert_eq!(written, real_ws.join("_genesis/constitution.yaml"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn neutral_uncalibrated_fallback_clears_mastery_and_calibrate_option_b_is_acronym_safe() {
        let def = Constitution::default_profile();
        let neutral = Constitution::neutral_uncalibrated_fallback();
        assert_eq!(neutral.version, def.version);
        assert_eq!(neutral.axioms, def.axioms);
        assert_eq!(neutral.expertise_map.guardian_watch, def.expertise_map.guardian_watch);
        assert!(neutral.expertise_map.mastery.is_empty());
        assert!(neutral.expertise_map.active_growth.is_empty());
        assert_eq!(def.expertise_map.mastery.len(), 2);

        // Missing constitution on disk returns neutral_uncalibrated_fallback().
        let dir = std::env::temp_dir().join(format!("cx-neutral-fb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (loaded, found) = Constitution::load_from_workspace(&dir).expect("load missing");
        assert!(!found);
        assert!(loaded.expertise_map.mastery.is_empty());
        assert!(loaded.expertise_map.active_growth.is_empty());
        let _ = fs::remove_dir_all(&dir);

        // Option A defaults remain byte-for-byte identical to Constitution::default_profile().
        assert_eq!(
            calibrate_constitution_from_answers(&[0u8; 12], Some("en"), None),
            def,
            "all-Option-A calibration in EN must match Constitution::default_profile() exactly"
        );

        // Option B emits distinct prose in EN and TR without generic ALL-CAPS acronym traps.
        let mut opt_b = [0u8; 12];
        opt_b[0] = 1;
        opt_b[1] = 1;
        opt_b[2] = 1;
        let en_b = calibrate_constitution_from_answers(&opt_b, Some("en"), None);
        let tr_b = calibrate_constitution_from_answers(&opt_b, Some("tr"), None);
        for i in 0..3 {
            assert_ne!(en_b.axioms[i].statement, def.axioms[i].statement);
            assert!(en_b.axioms[i].statement.trim().chars().count() >= 10);
            assert!(tr_b.axioms[i].statement.trim().chars().count() >= 10);
            for trap in ["API", "SDK", "VPC"] {
                assert!(
                    !en_b.axioms[i].statement.contains(trap)
                        && !tr_b.axioms[i].statement.contains(trap),
                    "Option B axiom {} must not contain generic ALL-CAPS trap `{trap}`",
                    en_b.axioms[i].id
                );
            }
        }
    }
}
