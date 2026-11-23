//! Cognitive Genesis (`_genesis/constitution.yaml`, `< 50 KB` loader, `12`-dilemma calibration)
//! and Exocortex Core (`steelman_challenge`, `teach_rule` with `origin_trace_id` subagent lock
//! + `PROMOTE_TEACH_RULE` HITL quarantine, `human_decide`, and `socratic_explain` ZPD bridge)
//! implementing `AC-03.1`, `AC-03.2`, and `AC-03.3` (§5.1–§5.2).

use crate::db::{
    self, CodeContextSymbolHit, SqlitePool, approve_hitl_mutation,
    enqueue_outbox_with_inherited_sensitivity, get_hitl_mutation_target_uid, get_node_by_uid,
    insert_node, list_revoked_decisions, lookup_scip_symbol_exact_or_query,
    promote_provisional_teach_rule, request_hitl_mutation,
};
use crate::rcu::{IndexedNode, RcuIndex};
use crate::retrieval::{
    RecallRequest, RevokedDecisionHit, execute_hybrid_recall, generate_csprng_nonce_hex,
    normalize_retrieval_egress,
};
use crate::schema::{
    EpistemicStatus, HitlAction, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity,
    StageStatus,
};
use crate::tensor::{Embedder, active_quant_profile_id};
use crate::yaml_lite::{from_yaml_str, yaml_quote_string};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Constitution {
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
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
        out.push_str("  mastery:\n");
        for m in &self.expertise_map.mastery {
            out.push_str(&format!("    - domain: {}\n", yaml_quote_string(&m.domain)));
            out.push_str(&format!("      level: {}\n", yaml_quote_string(&m.level)));
        }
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
        out.push('\n');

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
        out
    }

    /// Load `<workspace_root>/_genesis/constitution.yaml` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`,
    /// `< 50 KB` cap, and clean default fallback if missing (`AC-03.1`).
    pub fn load_from_workspace(workspace_root: &Path) -> io::Result<(Self, bool)> {
        let genesis_dir = workspace_root.join("_genesis");
        match fs::symlink_metadata(&genesis_dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok((Self::default_profile(), false));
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
                return Ok((Self::default_profile(), false));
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

        let euid = unsafe { libc::geteuid() };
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
        let parsed = Self::from_yaml_str(&raw)
            .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg))?;
        Ok((parsed, true))
    }

    /// Atomically write `<workspace_root>/_genesis/constitution.yaml` (`O_NOFOLLOW` + `sync_all` + `rename`)
    /// for `cortex calibrate`.
    pub fn write_to_workspace_nofollow(&self, workspace_root: &Path) -> io::Result<PathBuf> {
        let genesis_dir = workspace_root.join("_genesis");
        if let Ok(meta) = fs::symlink_metadata(&genesis_dir) {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "_genesis must not be a symlink",
                ));
            }
        } else {
            fs::create_dir_all(&genesis_dir)?;
        }

        let final_path = genesis_dir.join("constitution.yaml");
        if let Ok(meta) = fs::symlink_metadata(&final_path) {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "_genesis/constitution.yaml must not be a symlink",
                ));
            }
        }

        let yaml_bytes = self.to_yaml_string();
        if yaml_bytes.len() > MAX_CONSTITUTION_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rendered constitution.yaml exceeds 50 KiB limit",
            ));
        }

        let tmp_path = genesis_dir.join(format!("constitution.yaml.tmp.{}", std::process::id()));
        {
            let mut opts = OpenOptions::new();
            opts.write(true)
                .create(true)
                .truncate(true)
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW);
            let mut f = opts.open(&tmp_path)?;
            f.write_all(yaml_bytes.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp_path, &final_path)?;
        if let Ok(dir_fd) = FileOpenDir::open(&genesis_dir) {
            let _ = dir_fd.sync_all();
        }
        Ok(final_path)
    }

    /// Check whether `uid` corresponds to a locked axiom in this `Constitution` (used by `md_sync`).
    pub fn has_axiom_anchor(&self, uid: &str) -> bool {
        self.axioms.iter().any(|ax| ax.id == uid)
    }
}

struct FileOpenDir;
impl FileOpenDir {
    fn open(p: &Path) -> io::Result<std::fs::File> {
        std::fs::File::open(p)
    }
}

// ============================================================================
// `cortex calibrate`: 12 Scenario-Based Engineering Dilemmas (§5.1)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CalibrationDilemma {
    pub index: u8,
    pub code: &'static str,
    pub prompt: &'static str,
    pub option_a: &'static str,
    pub option_b: &'static str,
}

pub const CALIBRATION_DILEMMAS: [CalibrationDilemma; 12] = [
    CalibrationDilemma {
        index: 1,
        code: "DIL-01-IDEMPOTENCY",
        prompt: "External payment/webhook side effects under retry storms:",
        option_a: "Enforce mandatory idempotency keys, explicit timeouts, and bounded retries",
        option_b: "Rely on best-effort retries and manual reconciliation",
    },
    CalibrationDilemma {
        index: 2,
        code: "DIL-02-SQL-BOUNDARY",
        prompt: "Query construction at auth and billing boundaries:",
        option_a: "Strictly bound SQL parameters; forbid string concatenation",
        option_b: "Allow dynamic string interpolation behind internal helpers",
    },
    CalibrationDilemma {
        index: 3,
        code: "DIL-03-TENANT-ISOLATION",
        prompt: "Multi-tenant identity propagation across services:",
        option_a: "Derive tenant_id exclusively from verified session context + single-query JOIN",
        option_b: "Accept tenant_id from request query/body when convenient",
    },
    CalibrationDilemma {
        index: 4,
        code: "DIL-04-OPEN-PROTOCOLS",
        prompt: "Vendor SDK vs open protocol selection:",
        option_a: "Prefer open protocols (MCP, OIDC, OpenTelemetry) over proprietary black-box SDKs",
        option_b: "Adopt proprietary vendor-specific runtime SDKs first",
    },
    CalibrationDilemma {
        index: 5,
        code: "DIL-05-ABSTRACTION-RULE-OF-THREE",
        prompt: "When to extract a shared internal framework:",
        option_a: "Wait for >= 3 proven production use cases before abstracting (Rule of Three)",
        option_b: "Design generic plugin frameworks upfront before the first consumer",
    },
    CalibrationDilemma {
        index: 6,
        code: "DIL-06-CLOUD-EGRESS-PRIVACY",
        prompt: "Default privacy posture for local architecture & incident notes:",
        option_a: "Default `local_only` sensitivity and fail-closed `cloud_llm` egress filtering",
        option_b: "Default `public` sharing with cloud model endpoints",
    },
    CalibrationDilemma {
        index: 7,
        code: "DIL-07-FRONTEND-SYSTEMS",
        prompt: "Primary UI & state architecture experience level:",
        option_a: "Senior+ mastery in TypeScript, deterministic state machines & UI architecture",
        option_b: "Growing familiarity with frontend state orchestration",
    },
    CalibrationDilemma {
        index: 8,
        code: "DIL-08-DEVOPS-IAM",
        prompt: "Container orchestration, CI/CD & Zero-Trust IAM background:",
        option_a: "Senior+ mastery in containers, observability, CI/CD & Zero-Trust IAM",
        option_b: "Active growth area in infrastructure & IAM",
    },
    CalibrationDilemma {
        index: 9,
        code: "DIL-09-RUST-AGENTIC-GROWTH",
        prompt: "Systems programming (Rust) & neuro-symbolic agentic protocol target:",
        option_a: "Active Architect-track growth with Socratic ZPD explanations",
        option_b: "Direct reference summaries without Socratic scaffolding",
    },
    CalibrationDilemma {
        index: 10,
        code: "DIL-10-TOKEN-ECONOMICS",
        prompt: "Cloud inference token & SaaS cost governance:",
        option_a: "High guardian watch on token budgets, local quantized models & bounded fan-out",
        option_b: "Unbounded multi-agent cloud calls per commit",
    },
    CalibrationDilemma {
        index: 11,
        code: "DIL-11-SCHEMA-REVERSIBILITY",
        prompt: "Destructive DB/protocol migrations (`one_way_door`):",
        option_a: "Require Steelman counter-thesis + HITL approval before irreversible changes",
        option_b: "Auto-apply schema changes without human gate",
    },
    CalibrationDilemma {
        index: 12,
        code: "DIL-12-BILINGUAL-TERMS",
        prompt: "Primary engineering language & technical terminology:",
        option_a: "English-only engineering narrative",
        option_b: "Turkish primary narrative while preserving canonical English technical terms",
    },
];

/// Synthesize a calibrated [`Constitution`] from 12 dilemma choices (`0` = Option A, `1` = Option B).
pub fn calibrate_constitution_from_answers(
    answers: &[u8; 12],
    primary_language_override: Option<&str>,
    profile_override: Option<&str>,
) -> Constitution {
    let mut base = Constitution::default_profile();
    let lang = primary_language_override.unwrap_or(if answers[11] == 0 { "en" } else { "tr" });
    base.identity.primary_language = lang.to_string();
    base.identity.preserve_english_terms = true;
    for (axiom, statement) in base
        .axioms
        .iter_mut()
        .zip(Constitution::default_axiom_statements(lang))
    {
        axiom.statement = statement.to_string();
    }
    if let Some(prof) = profile_override.filter(|s| !s.trim().is_empty()) {
        base.identity.profile = prof.trim().to_string();
    }

    // Calibrate axiom weights in `[0.75, 0.99]` based on dilemma answers.
    let w1 = if answers[0] == 0 && answers[1] == 0 {
        0.98
    } else if answers[0] == 0 || answers[1] == 0 {
        0.90
    } else {
        0.78
    };
    let w2 = if answers[2] == 0 && answers[3] == 0 {
        0.92
    } else if answers[2] == 0 || answers[3] == 0 {
        0.86
    } else {
        0.76
    };
    let w3 = if answers[4] == 0 { 0.95 } else { 0.80 };

    if let Some(ax1) = base.axioms.get_mut(0) {
        ax1.weight = w1;
        ax1.reversibility = if answers[10] == 0 {
            Reversibility::OneWayDoor
        } else {
            Reversibility::TwoWayDoor
        };
    }
    if let Some(ax2) = base.axioms.get_mut(1) {
        ax2.weight = w2;
    }
    if let Some(ax3) = base.axioms.get_mut(2) {
        ax3.weight = w3;
    }

    if answers[6] != 0 {
        // Move frontend to active_growth if user selected option B
        if let Some(removed) = base.expertise_map.mastery.first().cloned() {
            base.expertise_map.mastery.remove(0);
            base.expertise_map.active_growth.push(ActiveGrowthEntry {
                domain: removed.domain,
                target_level: "SENIOR_PLUS".to_string(),
            });
        }
    }
    if answers[5] != 0 {
        if let Some(gw) = base.expertise_map.guardian_watch.get_mut(0) {
            gw.sensitivity = "MODERATE".to_string();
        }
    }
    if answers[9] != 0 {
        if let Some(gw) = base.expertise_map.guardian_watch.get_mut(1) {
            gw.sensitivity = "MODERATE".to_string();
        }
    }

    base
}

// ============================================================================
// §5.2 Tool 2: `cortex_steelman_challenge` (`AC-03.2`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct SteelmanRequest<'a> {
    pub decision_summary: &'a str,
    pub reversibility: Reversibility,
    pub namespace: &'a str,
    pub egress_mode: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlindSpotDimension {
    pub slot: u8,
    pub category: String,
    pub challenge_question: String,
    pub anchored_evidence: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SteelmanChallengeResponse {
    pub decision_summary: String,
    pub reversibility: Reversibility,
    pub requires_explicit_rationale: bool,
    pub counter_thesis: String,
    pub blind_spot_rubric: [BlindSpotDimension; 3],
    pub cited_axioms: Vec<ConstitutionAxiom>,
    pub guardian_alerts: Vec<GuardianWatchEntry>,
    pub revoked_decisions: Vec<RevokedDecisionHit>,
    #[serde(default)]
    pub active_pack_ids: Vec<String>,
    #[serde(default)]
    pub pack_blind_spots: Vec<String>,
}

fn rank_axioms_for_text(constitution: &Constitution, text: &str) -> Vec<ConstitutionAxiom> {
    let lower = text.to_lowercase();
    let query_words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| w.len() >= 3)
        .collect();

    let mut scored: Vec<(f64, ConstitutionAxiom)> = constitution
        .axioms
        .iter()
        .map(|ax| {
            let ax_lower = ax.statement.to_lowercase();
            let hits = query_words
                .iter()
                .filter(|&&w| ax_lower.contains(w))
                .count();
            let score = ax.weight + (hits as f64) * 0.25;
            (score, ax.clone())
        })
        .collect();

    scored.sort_by(|a, b| {
        b.0.partial_cmp(&a.0)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.1.id.cmp(&b.1.id))
    });
    scored.into_iter().map(|(_, ax)| ax).collect()
}

pub fn execute_steelman_challenge(
    cortex_pool: &SqlitePool,
    code_pool_opt: Option<&SqlitePool>,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    cache: &crate::retrieval::QueryLruCache,
    constitution: &Constitution,
    req: &SteelmanRequest<'_>,
) -> rusqlite::Result<SteelmanChallengeResponse> {
    let recall = execute_hybrid_recall(
        cortex_pool,
        code_pool_opt,
        rcu,
        embedder,
        cache,
        &RecallRequest {
            query: req.decision_summary,
            namespace: req.namespace,
            egress_mode: req.egress_mode,
            top_k: 6,
            token_budget: 2048,
            now_iso_opt: None,
        },
    )?;

    let ranked_axioms = rank_axioms_for_text(constitution, req.decision_summary);
    let primary_axiom = ranked_axioms.first().cloned().unwrap_or(ConstitutionAxiom {
        id: "AX-DEFAULT".to_string(),
        statement: "Require bounded blast radius, explicit timeouts, and tenant isolation.".to_string(),
        reversibility: Reversibility::OneWayDoor,
        weight: 0.90,
        review_horizon_days: 180,
    });

    let active_anchor = recall
        .active_hits
        .first()
        .map(|h| format!("[{}] {}: {}", h.uid, h.title, h.body))
        .unwrap_or_else(|| "No prior verified node matched in this namespace.".to_string());

    let revoked_warning = recall
        .revoked_decisions
        .first()
        .map(|r| format!("Previously revoked [{}] ({})", r.uid, r.title))
        .unwrap_or_else(|| "Zero prior revoked decisions in this namespace".to_string());

    let guardian_primary = constitution
        .expertise_map
        .guardian_watch
        .first()
        .map(|g| format!("{} ({})", g.domain, g.sensitivity))
        .unwrap_or_else(|| "Data Privacy & Compliance (STRICT)".to_string());

    let guardian_secondary = constitution
        .expertise_map
        .guardian_watch
        .get(1)
        .map(|g| format!("{} ({})", g.domain, g.sensitivity))
        .unwrap_or_else(|| "Runtime & Cost Predictability (HIGH)".to_string());

    let counter_thesis = format!(
        "STEELMAN COUNTER-THESIS ({rev}): Proceeding with `{summary}` without a bounded rollback path \
         risks violating constitutional axiom [{ax_id}] (\"{ax_stmt}\", weight={w:.2}). \
         Before locking this {rev} commitment, prove why a simpler reversible alternative anchored to \
         `{anchor}` cannot achieve the goal with lower blast radius ({revoked}).",
        rev = req.reversibility.as_str(),
        summary = req.decision_summary.trim(),
        ax_id = primary_axiom.id,
        ax_stmt = primary_axiom.statement,
        w = primary_axiom.weight,
        anchor = active_anchor,
        revoked = revoked_warning,
    );

    let blind_spot_rubric = [
        BlindSpotDimension {
            slot: 1,
            category: "Irreversibility & Failure Blast Radius".to_string(),
            challenge_question:
                "Under partial network/storage failure or retry storms, how do you roll back this decision without data corruption or schema lock-in?".to_string(),
            anchored_evidence: format!("[{}] {}", primary_axiom.id, primary_axiom.statement),
        },
        BlindSpotDimension {
            slot: 2,
            category: "Security, Multi-Tenant Isolation & Compliance".to_string(),
            challenge_question:
                "Could untrusted inputs, cross-tenant identifiers, or cloud egress leak `local_only` state or bypass session-bound authorization?".to_string(),
            anchored_evidence: format!("Guardian Watch: {guardian_primary} | Active context: {active_anchor}"),
        },
        BlindSpotDimension {
            slot: 3,
            category: "Premature Abstraction & Operational Economics".to_string(),
            challenge_question:
                "Are at least 3 concrete production use cases proven today, and is P95 latency / token / infra cost strictly bounded?".to_string(),
            anchored_evidence: format!("Guardian Watch: {guardian_secondary} | History: {revoked_warning}"),
        },
    ];

    // Also include namespace deprecated decisions directly if recall had 0 tokens.
    let revoked_decisions = if !recall.revoked_decisions.is_empty() {
        recall.revoked_decisions
    } else {
        let conn = cortex_pool.acquire()?;
        let eff_egress = normalize_retrieval_egress(req.egress_mode);
        list_revoked_decisions(&conn, req.namespace, eff_egress, 8)?
            .into_iter()
            .map(|n| RevokedDecisionHit {
                uid: n.uid,
                title: n.title,
                body: n.body,
                sensitivity: n.sensitivity,
                valid_from: n.valid_from,
            })
            .collect()
    };

    Ok(SteelmanChallengeResponse {
        decision_summary: req.decision_summary.to_string(),
        reversibility: req.reversibility,
        requires_explicit_rationale: req.reversibility == Reversibility::OneWayDoor,
        counter_thesis,
        blind_spot_rubric,
        cited_axioms: ranked_axioms,
        guardian_alerts: constitution.expertise_map.guardian_watch.clone(),
        revoked_decisions,
        active_pack_ids: Vec::new(),
        pack_blind_spots: Vec::new(),
    })
}

// ============================================================================
// §5.2 Tool 3: `cortex_teach_rule`, `approve_teach_rule`, and `human_decide` (`AC-03.2`)
// ============================================================================

#[derive(Debug)]
pub enum TeachRuleError {
    PermissionDenied(String),
    Storage(rusqlite::Error),
    Io(io::Error),
}

impl std::fmt::Display for TeachRuleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PermissionDenied(msg) => write!(f, "PermissionDenied: {msg}"),
            Self::Storage(e) => write!(f, "SQLite error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for TeachRuleError {}

impl TeachRuleError {
    pub fn into_io_error(self) -> io::Error {
        match self {
            Self::PermissionDenied(msg) => io::Error::new(io::ErrorKind::PermissionDenied, msg),
            Self::Storage(e) => io::Error::new(io::ErrorKind::Other, e.to_string()),
            Self::Io(e) => e,
        }
    }
}

impl From<rusqlite::Error> for TeachRuleError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}

impl From<io::Error> for TeachRuleError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

#[derive(Debug, Clone)]
pub struct TeachRuleRequest<'a> {
    pub uid_opt: Option<&'a str>,
    pub title: &'a str,
    pub body: &'a str,
    pub reversibility: Reversibility,
    pub namespace: &'a str,
    pub actor: &'a str,
    pub origin_trace_id: Option<&'a str>,
    pub now_iso: &'a str,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TeachRuleResult {
    pub node: NodeRecord,
    pub mutation_id: String,
    pub outbox_id: String,
    pub draft_rule_rel_path: String,
    pub draft_rule_yaml: String,
}

fn slugify_rule_id(s: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        "taught-rule".to_string()
    } else {
        trimmed.to_string()
    }
}

fn render_draft_rule_yaml(uid: &str, title: &str, body: &str, reversibility: Reversibility) -> String {
    format!(
        "# Candidate rule staged by cortex_teach_rule (PROVISIONAL — awaiting `cortex approve`)\n\
         id: {id}\n\
         status: \"PROVISIONAL\"\n\
         reversibility: {rev}\n\
         sensitivity: \"local_only\"\n\
         message: {msg}\n\
         rationale: {rat}\n",
        id = yaml_quote_string(uid),
        rev = yaml_quote_string(reversibility.as_str()),
        msg = yaml_quote_string(title),
        rat = yaml_quote_string(body),
    )
}

/// Stage a taught rule from MCP (`cortex_teach_rule`):
/// - Rejects any subagent session carrying `origin_trace_id.is_some()` with `PermissionDenied` (`AC-03.2`).
/// - Inserts node as `PROVISIONAL` + `ACTIVE` + `local_only` (quarantined out of `recall_context`).
/// - Opens a `PENDING` `PROMOTE_TEACH_RULE` row in `pending_hitl_mutations` + `RULE_CANDIDATE` in `outbox_queue`.
pub fn execute_teach_rule(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    req: &TeachRuleRequest<'_>,
) -> Result<TeachRuleResult, TeachRuleError> {
    if req.origin_trace_id.is_some() {
        return Err(TeachRuleError::PermissionDenied(
            "subagent sessions carrying origin_trace_id are forbidden from calling cortex_teach_rule"
                .to_string(),
        ));
    }

    let nonce = generate_csprng_nonce_hex()?;
    let short_hex = &nonce[..12];
    let uid = match req.uid_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => u.to_string(),
        None => format!("RULE-{}", short_hex.to_ascii_uppercase()),
    };
    let mutation_id = format!("HITL-TEACH-{short_hex}");
    let outbox_id = format!("OUTBOX-RULE-{short_hex}");

    let conn = cortex_pool.acquire()?;
    let new_node = NewNode {
        uid: uid.clone(),
        namespace: req.namespace.to_string(),
        node_type: NodeType::Rule,
        title: req.title.to_string(),
        body: req.body.to_string(),
        reversibility: req.reversibility,
        epistemic_status: EpistemicStatus::Provisional,
        stage_status: StageStatus::Active,
        sensitivity: Some(Sensitivity::LocalOnly),
        model_id: Some(active_quant_profile_id().to_string()),
        valid_from: req.now_iso.to_string(),
        origin_trace_id: None,
        review_horizon_days: Some(180),
        created_at: req.now_iso.to_string(),
    };

    let inserted = insert_node(&conn, &new_node)?;
    // `upsert_node` sees `PROVISIONAL` -> keeps quarantined out of live `DeltaOverlay` / `ActiveSnapshot`.
    rcu.upsert_node(
        Some(&conn),
        IndexedNode::from_record(&inserted),
        Vec::new(),
        req.now_iso,
    )?;

    request_hitl_mutation(
        &conn,
        &mutation_id,
        &inserted.uid,
        inserted.rev_seq,
        HitlAction::PromoteTeachRule,
        req.actor,
        "MCP cortex_teach_rule awaiting local human approval (`cortex approve`)",
        req.now_iso,
    )?;

    let slug = slugify_rule_id(&uid);
    let draft_rule_rel_path = format!(".cortex/rules/{slug}.yml");
    let draft_rule_yaml = render_draft_rule_yaml(&uid, req.title, req.body, req.reversibility);
    let outbox_payload = serde_json::json!({
        "uid": inserted.uid,
        "mutation_id": mutation_id,
        "draft_rule_path": draft_rule_rel_path,
        "title": req.title,
    })
    .to_string();

    enqueue_outbox_with_inherited_sensitivity(
        &conn,
        &outbox_id,
        req.namespace,
        "RULE_CANDIDATE",
        &outbox_payload,
        Sensitivity::LocalOnly,
        &[],
        None,
        req.now_iso,
    )?;

    Ok(TeachRuleResult {
        node: inserted,
        mutation_id,
        outbox_id,
        draft_rule_rel_path,
        draft_rule_yaml,
    })
}

/// Approve a staged `PROMOTE_TEACH_RULE` mutation (`cortex approve <mutation_id>`),
/// promoting the `PROVISIONAL` rule to `HUMAN_VERIFIED` and publishing it to `RcuIndex`.
pub fn execute_approve_teach_rule(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    mutation_id: &str,
    now_iso: &str,
    reason: &str,
) -> rusqlite::Result<NodeRecord> {
    let conn = cortex_pool.acquire()?;
    let (target_uid, action_raw) = get_hitl_mutation_target_uid(&conn, mutation_id)?
        .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
    if action_raw != HitlAction::PromoteTeachRule.as_str() {
        return Err(rusqlite::Error::InvalidParameterName(format!(
            "mutation {mutation_id} has action {action_raw}, expected PROMOTE_TEACH_RULE"
        )));
    }

    let updated_rows = approve_hitl_mutation(&conn, mutation_id, now_iso)?;
    if updated_rows == 0 {
        // Check if already approved; otherwise fail closed.
        let existing = get_node_by_uid(&conn, &target_uid)?
            .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        if existing.epistemic_status == EpistemicStatus::HumanVerified {
            return Ok(existing);
        }
    }

    let promoted = promote_provisional_teach_rule(&conn, &target_uid, now_iso, reason)?;
    let vec = embedder.embed_passage(&promoted.title, &promoted.body);
    rcu.upsert_node(Some(&conn), IndexedNode::from_record(&promoted), vec, now_iso)?;
    Ok(promoted)
}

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
/// into `cortex.sqlite` and `RcuIndex` without `PROVISIONAL` quarantine (`AC-03.2`).
pub fn execute_human_decide(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    req: &HumanDecideRequest<'_>,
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
        model_id: Some(active_quant_profile_id().to_string()),
        valid_from: req.now_iso.to_string(),
        origin_trace_id: None,
        review_horizon_days: Some(req.review_horizon_days.max(1)),
        created_at: req.now_iso.to_string(),
    };
    let rec = insert_node(&conn, &new_node)?;
    let vec = embedder.embed_passage(&rec.title, &rec.body);
    rcu.upsert_node(Some(&conn), IndexedNode::from_record(&rec), vec, req.now_iso)?;
    Ok(rec)
}

// ============================================================================
// §5.2 Tool 4: `cortex_socratic_explain` (`AC-03.3` ZPD Analogy + `code_db`)
// ============================================================================

#[derive(Debug, Clone)]
pub struct SocraticExplainRequest<'a> {
    pub concept: &'a str,
    pub scip_symbol_opt: Option<&'a str>,
    pub namespace: &'a str,
    pub egress_mode: &'a str,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SocraticExplainResponse {
    pub concept: String,
    pub is_active_growth_topic: bool,
    pub mastery: Vec<MasteryEntry>,
    pub active_growth: Vec<ActiveGrowthEntry>,
    pub code_symbols: Vec<CodeContextSymbolHit>,
    pub related_axioms: Vec<ConstitutionAxiom>,
    pub analogy_bridge: String,
    pub guiding_questions: Vec<String>,
}

pub fn execute_socratic_explain(
    code_pool_opt: Option<&SqlitePool>,
    constitution: &Constitution,
    req: &SocraticExplainRequest<'_>,
) -> rusqlite::Result<SocraticExplainResponse> {
    let concept_lower = req.concept.to_lowercase();
    let is_active_growth_topic = constitution.expertise_map.active_growth.iter().any(|ag| {
        let dom = ag.domain.to_lowercase();
        concept_lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.len() >= 3)
            .any(|w| dom.contains(w))
    }) || !constitution.expertise_map.active_growth.is_empty();

    let effective_egress = normalize_retrieval_egress(req.egress_mode);
    let code_symbols = match code_pool_opt {
        Some(pool) => {
            let conn = pool.acquire()?;
            lookup_scip_symbol_exact_or_query(
                &conn,
                req.namespace,
                effective_egress,
                req.scip_symbol_opt,
                req.concept,
                8,
            )?
        }
        None => Vec::new(),
    };

    let related_axioms = rank_axioms_for_text(constitution, req.concept);

    let mastery_anchor = constitution
        .expertise_map
        .mastery
        .first()
        .map(|m| format!("{} ({})", m.domain, m.level))
        .unwrap_or_else(|| "Distributed Systems & State Machines (SENIOR_PLUS)".to_string());

    let growth_target = constitution
        .expertise_map
        .active_growth
        .first()
        .map(|g| format!("{} -> {}", g.domain, g.target_level))
        .unwrap_or_else(|| "Systems & Protocol Architecture -> ARCHITECT".to_string());

    let sym_anchor = code_symbols
        .first()
        .map(|s| format!("`{}` in `{}`", s.display_name, s.file_path))
        .unwrap_or_else(|| format!("concept `{}`", req.concept.trim()));

    let axiom_anchor = related_axioms
        .first()
        .map(|a| format!("[{}] {}", a.id, a.statement))
        .unwrap_or_else(|| "explicit state invariants and bounded failure isolation".to_string());

    let analogy_bridge = format!(
        "ZPD Analogy Bridge (Namespace `{ns}`, Egress `{eg}`): Map `{concept}` ({sym}) onto your \
         established mastery in `{mastery}` while advancing toward `{growth}` — avoid raw boilerplate \
         copy-paste and reason from invariant ownership and transition boundaries.",
        ns = req.namespace,
        eg = req.egress_mode,
        concept = req.concept.trim(),
        sym = sym_anchor,
        mastery = mastery_anchor,
        growth = growth_target,
    );

    let guiding_questions = vec![
        format!(
            "1. State-Machine Bridge: In `{mastery_anchor}`, how would you model the valid state transitions and invariants that `{sym_anchor}` enforces here?"
        ),
        format!(
            "2. Call-Graph & Ownership Boundary: Looking at {sym_count} indexed SCIP symbol(s) for `{concept}`, which caller owns lifecycle cleanup or error propagation if a downstream step fails?",
            sym_count = code_symbols.len(),
            concept = req.concept.trim(),
        ),
        format!(
            "3. Constitutional Trade-off: How does your implementation of `{concept}` uphold `{axiom_anchor}` under concurrent load?",
            concept = req.concept.trim(),
        ),
    ];

    Ok(SocraticExplainResponse {
        concept: req.concept.to_string(),
        is_active_growth_topic,
        mastery: constitution.expertise_map.mastery.clone(),
        active_growth: constitution.expertise_map.active_growth.clone(),
        code_symbols,
        related_axioms,
        analogy_bridge,
        guiding_questions,
    })
}

/// Seed or synchronize `Constitution.axioms` (`AX-*`) into `cortex.sqlite` + `RcuIndex`
/// as `NodeType::Axiom` / `EpistemicStatus::Constitutional` without overwriting already-present axioms.
pub fn sync_constitution_axioms_into_store(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    namespace: &str,
    constitution: &Constitution,
    valid_from_iso: &str,
) -> rusqlite::Result<usize> {
    let conn = cortex_pool.acquire()?;
    let mut inserted_count = 0usize;

    for ax in &constitution.axioms {
        if db::get_node_by_uid(&conn, &ax.id)?.is_some() {
            continue;
        }
        let new_node = NewNode {
            uid: ax.id.clone(),
            namespace: namespace.to_string(),
            node_type: NodeType::Axiom,
            title: format!("Constitutional Axiom {}", ax.id),
            body: ax.statement.clone(),
            reversibility: ax.reversibility,
            epistemic_status: EpistemicStatus::Constitutional,
            stage_status: StageStatus::Active,
            sensitivity: Some(Sensitivity::Public),
            model_id: Some(active_quant_profile_id().to_string()),
            valid_from: valid_from_iso.to_string(),
            origin_trace_id: None,
            review_horizon_days: Some(ax.review_horizon_days.max(1)),
            created_at: valid_from_iso.to_string(),
        };
        let rec = db::insert_node(&conn, &new_node)?;
        let vec = embedder.embed_passage(&rec.title, &rec.body);
        rcu.upsert_node(
            Some(&conn),
            IndexedNode::from_record(&rec),
            vec,
            valid_from_iso,
        )?;
        inserted_count += 1;
    }

    Ok(inserted_count)
}
