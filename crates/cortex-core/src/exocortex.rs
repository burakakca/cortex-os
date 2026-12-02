//! Cognitive Genesis (`_genesis/constitution.yaml`, `< 50 KB` loader, `12`-dilemma calibration)
//! and Exocortex Core (`steelman_challenge`, `teach_rule` with `origin_trace_id` subagent lock +
//! `PROMOTE_TEACH_RULE` HITL quarantine, `human_decide`, and `socratic_explain` ZPD bridge)
//! implementing `AC-03.1`, `AC-03.2`, and `AC-03.3` (§5.1–§5.2).

use crate::db::{
    self, ApprovalAttestation, CodeContextSymbolHit, SqlitePool, insert_node_attested,
    list_revoked_decisions, lookup_scip_symbol_exact_or_query,
};
use crate::rcu::{IndexedNode, RcuIndex};
use crate::retrieval::{
    RecallRequest, RevokedDecisionHit, execute_hybrid_recall, generate_csprng_nonce_hex,
    normalize_retrieval_egress,
};
use crate::schema::{
    EpistemicStatus, NewNode, NodeRecord, NodeType, Reversibility, Sensitivity, StageStatus,
};
use crate::tensor::Embedder;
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
        if let Ok(meta) = fs::symlink_metadata(&final_path)
            && meta.file_type().is_symlink()
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "_genesis/constitution.yaml must not be a symlink",
            ));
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
}

struct FileOpenDir;
impl FileOpenDir {
    fn open(p: &Path) -> io::Result<std::fs::File> {
        std::fs::File::open(p)
    }
}

// ============================================================================
// `cortex calibrate`: 12 Scenario-Based Engineering Dilemmas (§5.1) — Single Source of Truth
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CalibrationDilemma {
    pub index: u8,
    pub code: &'static str,
    pub category: &'static str,
    pub prompt: &'static str,
    pub option_a: &'static str,
    pub option_b: &'static str,
}

pub const CALIBRATION_DILEMMAS: [CalibrationDilemma; 12] = [
    CalibrationDilemma {
        index: 1,
        code: "DIL-01",
        category: "Distributed Side Effects & SQL Safety",
        prompt: "When shipping payment or auth mutations under tight deadlines:",
        option_a: "Enforce idempotency keys, explicit timeouts, fault isolation, and strictly bound SQL parameters.",
        option_b: "Allow optimistic retries and dynamic query builders when behind internal VPCs.",
    },
    CalibrationDilemma {
        index: 2,
        code: "DIL-02",
        category: "Protocol Openness & Tenant Isolation",
        prompt: "When integrating external auth, telemetry, and agent protocols:",
        option_a: "Mandate open standards (MCP, OIDC, OpenTelemetry) and derive tenant_id strictly from verified session claims.",
        option_b: "Accept vendor-specific SDKs and client-supplied tenant headers behind API gateways.",
    },
    CalibrationDilemma {
        index: 3,
        code: "DIL-03",
        category: "Premature Abstraction Threshold",
        prompt: "When two modules share similar workflow plumbing:",
        option_a: "Wait until three concrete production use-cases exist before extracting a shared framework (Rule of Three).",
        option_b: "Design a generic plugin abstraction early to anticipate future product lines.",
    },
    CalibrationDilemma {
        index: 4,
        code: "DIL-04",
        category: "Frontend & UI State Architecture",
        prompt: "How would you classify your experience with Frontend Architecture, State Machines, TypeScript & Modern UI Systems?",
        option_a: "Mastery (SENIOR_PLUS) — skip boilerplate tutorials; challenge edge-case state transitions.",
        option_b: "Active Growth — provide Socratic walkthroughs on state machine invariants.",
    },
    CalibrationDilemma {
        index: 5,
        code: "DIL-05",
        category: "Container Orchestration & Zero-Trust IAM",
        prompt: "How would you classify your experience with Container Orchestration, Observability, CI/CD & Zero-Trust IAM?",
        option_a: "Mastery (SENIOR_PLUS) — assume deep familiarity with isolation, OIDC, and telemetry pipelines.",
        option_b: "Active Growth — guide step-by-step through container hardening and IAM boundaries.",
    },
    CalibrationDilemma {
        index: 6,
        code: "DIL-06",
        category: "Neuro-Symbolic Systems & Rust Kernel Design",
        prompt: "How should the Exocortex assist on Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design?",
        option_a: "Active Growth (target ARCHITECT) — use Socratic analogies bridging existing systems mastery.",
        option_b: "Mastery (SENIOR_PLUS) — treat low-level Rust concurrency and protocol framing as routine.",
    },
    CalibrationDilemma {
        index: 7,
        code: "DIL-07",
        category: "Multi-Tenant Privacy & Cryptographic Lifecycle",
        prompt: "What guardian sensitivity should apply to Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance?",
        option_a: "STRICT — require Steelman counter-theses and explicit BOLA/key-rotation verification.",
        option_b: "HIGH — flag major tenant boundary changes without blocking exploratory prototypes.",
    },
    CalibrationDilemma {
        index: 8,
        code: "DIL-08",
        category: "Inference Token Economics & Cloud Egress",
        prompt: "What guardian sensitivity should apply to Inference Token Economics, Cloud Egress & Runaway SaaS Costs?",
        option_a: "HIGH — enforce bounded context budgets, fail-closed cloud_llm egress, and cartridge caps (<= 2).",
        option_b: "STRICT — treat every external token or SaaS call as a one-way door.",
    },
    CalibrationDilemma {
        index: 9,
        code: "DIL-09",
        category: "Primary Engineering Language",
        prompt: "Which primary natural language should anchor team axioms and explanations?",
        option_a: "English ('en') across all architectural records and prompts.",
        option_b: "Turkish ('tr') while preserving canonical English technical terms.",
    },
    CalibrationDilemma {
        index: 10,
        code: "DIL-10",
        category: "Schema & Migration Reversibility",
        prompt: "When modifying persistent SQLite/PostgreSQL tables or IPC wire frames:",
        option_a: "Classify as one_way_door requiring Steelman challenge and explicit migration/rollback proof.",
        option_b: "Classify additive nullable columns as two_way_door during early sprints.",
    },
    CalibrationDilemma {
        index: 11,
        code: "DIL-11",
        category: "Subagent Autonomy & Epistemic Quarantine",
        prompt: "When background coding agents propose new architectural conventions:",
        option_a: "Quarantine as PROVISIONAL + local_only until local human terminal approval (PROMOTE_TEACH_RULE).",
        option_b: "Allow verified CI green runs to auto-promote two_way_door style conventions.",
    },
    CalibrationDilemma {
        index: 12,
        code: "DIL-12",
        category: "Axiom Review Horizon",
        prompt: "How frequently should constitutional axioms surface non-destructive review reminders?",
        option_a: "180 days — semi-annual architectural hygiene without auto-deleting active axioms.",
        option_b: "90 days — quarterly re-validation for fast-moving platform teams.",
    },
];

/// Synthesize a calibrated [`Constitution`] from 12 dilemma choices (`0` = Option A, `1` = Option B).
///
/// Every dilemma `DIL-01`..`DIL-12` applies an independent, observable effect, with `DIL-09`
/// selecting `primary_language` (`A` = `"en"`, `B` = `"tr"`), `DIL-10` controlling schema/migration
/// reversibility and `AX-001` strictness, `DIL-11` controlling convention reversibility, `AX-002`
/// weight, and subagent auto-promotion guardian watch, and `DIL-12` controlling `review_horizon_days`.
pub fn calibrate_constitution_from_answers(
    answers: &[u8; 12],
    primary_language_override: Option<&str>,
    profile_override: Option<&str>,
) -> Constitution {
    let lang = primary_language_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if answers[8] == 0 { "en" } else { "tr" });

    let horizon_days = if answers[11] == 0 { 180 } else { 90 };

    let mut mastery = Vec::new();
    let mut active_growth = Vec::new();

    let fe_domain =
        "Frontend Architecture, State Machines, TypeScript & Modern UI Systems".to_string();
    if answers[3] == 0 {
        mastery.push(MasteryEntry {
            domain: fe_domain,
            level: "SENIOR_PLUS".to_string(),
        });
    } else {
        active_growth.push(ActiveGrowthEntry {
            domain: fe_domain,
            target_level: "SENIOR_PLUS".to_string(),
        });
    }

    let ops_domain = "Container Orchestration, Observability, CI/CD & Zero-Trust IAM".to_string();
    if answers[4] == 0 {
        mastery.push(MasteryEntry {
            domain: ops_domain,
            level: "SENIOR_PLUS".to_string(),
        });
    } else {
        active_growth.push(ActiveGrowthEntry {
            domain: ops_domain,
            target_level: "SENIOR_PLUS".to_string(),
        });
    }

    let rust_domain =
        "Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design".to_string();
    if answers[5] == 0 {
        active_growth.push(ActiveGrowthEntry {
            domain: rust_domain,
            target_level: "ARCHITECT".to_string(),
        });
    } else {
        mastery.push(MasteryEntry {
            domain: rust_domain,
            level: "SENIOR_PLUS".to_string(),
        });
    }

    let mut guardian_watch = vec![
        GuardianWatchEntry {
            domain: "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance".to_string(),
            sensitivity: if answers[6] == 0 {
                "STRICT".to_string()
            } else {
                "HIGH".to_string()
            },
        },
        GuardianWatchEntry {
            domain: "Inference Token Economics, Cloud Egress & Runaway SaaS Costs".to_string(),
            sensitivity: if answers[7] == 0 {
                "HIGH".to_string()
            } else {
                "STRICT".to_string()
            },
        },
    ];
    if answers[10] != 0 {
        guardian_watch.push(GuardianWatchEntry {
            domain: "Subagent Auto-Promotion & Epistemic Quarantine".to_string(),
            sensitivity: "HIGH".to_string(),
        });
    }

    let ax1_weight = match (answers[0] == 0, answers[9] == 0) {
        (true, true) => 0.98,
        (true, false) => 0.93,
        (false, true) => 0.85,
        (false, false) => 0.80,
    };
    let ax2_weight = match (answers[1] == 0, answers[10] == 0) {
        (true, true) => 0.92,
        (true, false) => 0.88,
        (false, true) => 0.82,
        (false, false) => 0.78,
    };
    let ax3_weight = if answers[2] == 0 { 0.95 } else { 0.80 };

    let ax1_reversibility = if answers[9] == 0 {
        Reversibility::OneWayDoor
    } else {
        Reversibility::TwoWayDoor
    };
    let ax3_reversibility = if answers[10] == 0 {
        Reversibility::OneWayDoor
    } else {
        Reversibility::TwoWayDoor
    };

    let [ax1_stmt, ax2_stmt, ax3_stmt] = Constitution::default_axiom_statements(lang);
    let profile = profile_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Principal-Track Full-Stack, Distributed Systems & DevOps Engineer")
        .to_string();

    Constitution {
        version: "3.3".to_string(),
        project_id: None,
        scip_sensitivity: None,
        identity: IdentityProfile {
            profile,
            primary_language: lang.to_string(),
            preserve_english_terms: true,
        },
        expertise_map: ExpertiseMap {
            mastery,
            active_growth,
            guardian_watch,
        },
        axioms: vec![
            ConstitutionAxiom {
                id: "AX-001".to_string(),
                statement: ax1_stmt.to_string(),
                reversibility: ax1_reversibility,
                weight: ax1_weight,
                review_horizon_days: horizon_days,
            },
            ConstitutionAxiom {
                id: "AX-002".to_string(),
                statement: ax2_stmt.to_string(),
                reversibility: Reversibility::OneWayDoor,
                weight: ax2_weight,
                review_horizon_days: horizon_days,
            },
            ConstitutionAxiom {
                id: "AX-003".to_string(),
                statement: ax3_stmt.to_string(),
                reversibility: ax3_reversibility,
                weight: ax3_weight,
                review_horizon_days: horizon_days,
            },
        ],
    }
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
    pub dropped_pack_ids: Vec<String>,
    #[serde(default)]
    pub pack_blind_spots: Vec<String>,
}

fn score_axiom_overlap(axiom: &ConstitutionAxiom, text: &str) -> Vec<String> {
    let query_terms = tokenize_domain_terms(text);
    let ax_terms = tokenize_domain_terms(&axiom.statement);
    let mut matched = Vec::new();
    for qt in &query_terms {
        let qt_len = qt.chars().count();
        if qt_len < 3 {
            continue;
        }
        let hit = ax_terms.iter().any(|at| {
            let at_len = at.chars().count();
            at == qt
                || (qt_len >= 5
                    && at_len >= 5
                    && (at.starts_with(qt.as_str())
                        || qt.starts_with(at.as_str())
                        || qt.chars().take(5).eq(at.chars().take(5))))
        });
        if hit && !matched.iter().any(|m: &String| m == qt) {
            matched.push(qt.clone());
        }
    }
    matched
}

fn rank_axioms_with_overlap(
    constitution: &Constitution,
    text: &str,
) -> Vec<(usize, Vec<String>, ConstitutionAxiom)> {
    let mut scored: Vec<(usize, f64, Vec<String>, ConstitutionAxiom)> = constitution
        .axioms
        .iter()
        .map(|ax| {
            let matched = score_axiom_overlap(ax, text);
            let hits = matched.len();
            let score = (hits as f64) * 1.0 + ax.weight;
            (hits, score, matched, ax.clone())
        })
        .collect();

    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| {
                b.1.partial_cmp(&a.1)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| a.3.id.cmp(&b.3.id))
    });
    scored
        .into_iter()
        .map(|(hits, _, matched, ax)| (hits, matched, ax))
        .collect()
}

#[cfg(test)]
fn rank_axioms_for_text(constitution: &Constitution, text: &str) -> Vec<ConstitutionAxiom> {
    rank_axioms_with_overlap(constitution, text)
        .into_iter()
        .map(|(_, _, ax)| ax)
        .collect()
}

/// Extract distinct salient domain terms from a proposal or concept for grounded, non-boilerplate
/// challenge and Socratic evidence assembly (`Wave 4`).
fn extract_salient_subject_terms(text: &str, max_terms: usize) -> Vec<String> {
    let mut scored: Vec<(usize, usize, String)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (idx, raw) in text
        .split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-' && c != ':' && c != '.')
        .enumerate()
    {
        let clean = raw.trim_matches(|c: char| matches!(c, '-' | '.' | ':'));
        let lower = crate::util::normalize_unicode_lower(clean);
        let char_len = lower.chars().count();
        if char_len < 3 || is_domain_stopword(&lower) {
            continue;
        }
        if !seen.insert(lower) {
            continue;
        }
        let is_code_or_acronym = clean.contains('_')
            || clean.contains('-')
            || clean.contains("::")
            || clean.chars().any(|c| c.is_ascii_digit())
            || (clean.chars().count() >= 2 && clean.chars().all(|c| !c.is_lowercase()));
        let priority = if is_code_or_acronym { 2 } else if char_len >= 6 { 1 } else { 0 };
        scored.push((priority, idx, clean.to_string()));
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored
        .into_iter()
        .take(max_terms)
        .map(|(_, _, tok)| tok)
        .collect()
}

fn join_terms_or_fallback(terms: &[String], start: usize, len: usize, fallback: &str) -> String {
    if terms.is_empty() {
        return fallback.to_string();
    }
    let slice: Vec<&str> = terms
        .iter()
        .skip(start)
        .take(len)
        .map(String::as_str)
        .collect();
    if slice.is_empty() {
        terms
            .iter()
            .take(len.max(1))
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        slice.join(", ")
    }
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

    // Grounded axiom matching (`Wave 4`): cite only axioms with real lexical overlap against the
    // proposal instead of blindly blaming `AX-001` on unrelated UI/CLI/compression/build choices.
    let ranked_with_hits = rank_axioms_with_overlap(constitution, req.decision_summary);
    let matched_axioms: Vec<(Vec<String>, ConstitutionAxiom)> = ranked_with_hits
        .iter()
        .filter(|(hits, _, _)| *hits > 0)
        .map(|(_, terms, ax)| (terms.clone(), ax.clone()))
        .collect();
    let cited_axioms: Vec<ConstitutionAxiom> = matched_axioms
        .iter()
        .map(|(_, ax)| ax.clone())
        .collect();

    // Score `guardian_watch` domains against the proposal so unrelated guardians are not pasted
    // onto every blind-spot slot.
    let mut matched_guardians: Vec<(usize, GuardianWatchEntry)> = constitution
        .expertise_map
        .guardian_watch
        .iter()
        .filter_map(|g| {
            let s = score_domain_match(req.decision_summary, &g.domain);
            (s > 0).then(|| (s, g.clone()))
        })
        .collect();
    matched_guardians.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.domain.cmp(&b.1.domain)));

    let salient = extract_salient_subject_terms(req.decision_summary, 6);
    let primary_terms = join_terms_or_fallback(&salient, 0, 2, "proposed change");
    let secondary_terms = join_terms_or_fallback(&salient, 2, 2, &primary_terms);
    let tertiary_terms = join_terms_or_fallback(&salient, 4, 2, &secondary_terms);

    let summary_snippet =
        format_steelman_summary_snippet(req.decision_summary, MAX_STEELMAN_SUMMARY_SNIPPET_CHARS);

    let active_hit_0 = recall.active_hits.first();
    let active_hit_1 = recall.active_hits.get(1);
    let matched_revoked = recall.revoked_decisions.first();

    let format_hit_brief = |h: &crate::retrieval::RecallNodeHit| -> String {
        let snippet = crate::bpe_budget::distill_decision_body_bytes(&h.body, 110);
        format!("[{}] {}: {}", h.uid, h.title, snippet)
    };

    // Assemble a concise, proposal-grounded counter-thesis citing ONLY real matched evidence
    // (matched axiom, matched verified ADR, matched revoked decision, or proposal terms).
    let mut counter_parts: Vec<String> = vec![format!(
        "Proceeding with `{summary_snippet}` ({rev}) concentrates risk on {primary_terms}.",
        rev = req.reversibility.as_str(),
    )];
    if let Some((overlap, ax)) = matched_axioms.first() {
        let ax_snippet = crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(&ax.statement, 120);
        counter_parts.push(format!(
            "Direct tension with [{}] (matched: {}; weight={:.2}): \"{}\".",
            ax.id,
            overlap.join(", "),
            ax.weight,
            ax_snippet
        ));
    } else {
        counter_parts.push(format!(
            "No constitutional axiom matched `{primary_terms}` directly; verify whether {secondary_terms} can stay reversible before committing."
        ));
    }
    if let Some(hit) = active_hit_0 {
        counter_parts.push(format!("Existing verified constraint: {}.", format_hit_brief(hit)));
    }
    if let Some(rev) = matched_revoked {
        counter_parts.push(format!("Prior revoked precedent: [{}] {}.", rev.uid, rev.title));
    }
    let counter_thesis = counter_parts.join(" ");

    // Slot 1: Proposal mechanism & rollback surface grounded in matched axiom or proposal terms.
    let (slot1_cat, slot1_q, slot1_ev) = if let Some((overlap, ax)) = matched_axioms.first() {
        (
            format!("Axiom Tension ({})", ax.id),
            format!(
                "How does `{primary_terms}` satisfy {} without regressing `{}`?",
                ax.id,
                overlap.join("/")
            ),
            format!("[{}] {}", ax.id, ax.statement),
        )
    } else if let Some(hit) = active_hit_0 {
        (
            format!("Precedent Alignment ({})", hit.uid),
            format!(
                "Does `{primary_terms}` preserve the invariants established by {} across `{secondary_terms}`?",
                hit.uid
            ),
            format_hit_brief(hit),
        )
    } else {
        (
            format!("Rollback & Migration ({primary_terms})"),
            format!(
                "If `{primary_terms}` regresses `{secondary_terms}`, what concrete fallback reverts the change cleanly?"
            ),
            format!("Proposal scope ({}): `{primary_terms}` -> `{secondary_terms}`", req.reversibility.as_str()),
        )
    };

    // Slot 2: Matched guardian domain, secondary matched axiom, or active ADR boundary evidence.
    let (slot2_cat, slot2_q, slot2_ev) = if let Some((_, gw)) = matched_guardians.first() {
        let ev = match active_hit_0 {
            Some(hit) => format!("{} ({}) | {}", gw.domain, gw.sensitivity, format_hit_brief(hit)),
            None => format!("{} ({})", gw.domain, gw.sensitivity),
        };
        (
            format!("Guardian Scope ({})", gw.sensitivity),
            format!(
                "Under `{}`, what failure mode in `{secondary_terms}` could violate `{}`?",
                gw.domain, primary_terms
            ),
            ev,
        )
    } else if let Some((overlap, ax2)) = matched_axioms.get(1) {
        (
            format!("Secondary Axiom ({})", ax2.id),
            format!(
                "Where do `{secondary_terms}` and `{}` interact under {}?",
                overlap.join("/"),
                ax2.id
            ),
            format!("[{}] {}", ax2.id, ax2.statement),
        )
    } else if let Some(hit) = active_hit_1.or(active_hit_0) {
        (
            format!("Active Record ({})", hit.uid),
            format!(
                "What coupling between `{secondary_terms}` and `{}` needs an explicit compatibility check?",
                hit.title
            ),
            format_hit_brief(hit),
        )
    } else {
        (
            format!("Edge Cases ({secondary_terms})"),
            format!(
                "Which malformed, oversized, or degraded `{secondary_terms}` inputs could break `{primary_terms}`?"
            ),
            format!("Unmatched guardian watch; direct edge-case audit for `{secondary_terms}`"),
        )
    };

    // Slot 3: Revoked precedent, secondary guardian, or falsifiable verification criterion.
    let (slot3_cat, slot3_q, slot3_ev) = if let Some(rev) = matched_revoked {
        (
            format!("Revoked Precedent ({})", rev.uid),
            format!(
                "Why does `{primary_terms}` avoid repeating the failure behind revoked `{}`?",
                rev.title
            ),
            format!("[{}] {}: {}", rev.uid, rev.title, crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(&rev.body, 110)),
        )
    } else if let Some((_, gw2)) = matched_guardians.get(1) {
        (
            format!("Secondary Guardian ({})", gw2.sensitivity),
            format!(
                "What measurable ceiling bounds `{tertiary_terms}` under `{}`?",
                gw2.domain
            ),
            format!("{} ({})", gw2.domain, gw2.sensitivity),
        )
    } else {
        (
            format!("Falsifiable Proof ({tertiary_terms})"),
            format!(
                "What measurable test on `{tertiary_terms}` would falsify `{primary_terms}` before rollout?"
            ),
            format!("Target evidence: benchmark or regression assertion covering `{tertiary_terms}`"),
        )
    };

    let blind_spot_rubric = [
        BlindSpotDimension {
            slot: 1,
            category: slot1_cat,
            challenge_question: slot1_q,
            anchored_evidence: slot1_ev,
        },
        BlindSpotDimension {
            slot: 2,
            category: slot2_cat,
            challenge_question: slot2_q,
            anchored_evidence: slot2_ev,
        },
        BlindSpotDimension {
            slot: 3,
            category: slot3_cat,
            challenge_question: slot3_q,
            anchored_evidence: slot3_ev,
        },
    ];

    // Preserve namespace revoked-decision visibility in the structured `revoked_decisions` field
    // (respecting egress sensitivity), even when recall had zero lexical overlap.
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

    let guardian_alerts: Vec<GuardianWatchEntry> = if matched_guardians.is_empty() {
        Vec::new()
    } else {
        matched_guardians.into_iter().map(|(_, g)| g).collect()
    };

    Ok(SteelmanChallengeResponse {
        decision_summary: req.decision_summary.to_string(),
        reversibility: req.reversibility,
        requires_explicit_rationale: req.reversibility == Reversibility::OneWayDoor,
        counter_thesis,
        blind_spot_rubric,
        cited_axioms,
        guardian_alerts,
        revoked_decisions,
        active_pack_ids: Vec::new(),
        dropped_pack_ids: Vec::new(),
        pack_blind_spots: Vec::new(),
    })
}

// ============================================================================
// §5.2 Tool 3: `cortex_teach_rule`, `approve_teach_rule`, and `human_decide` (`AC-03.2`)
// ============================================================================

pub use crate::exocortex_teach::{
    RelatedRuleCandidate, TeachRuleError, TeachRuleOptions, TeachRuleOutcome, TeachRuleRequest,
    TeachRuleResult, execute_approve_teach_rule, execute_approve_teach_rule_with_options,
    execute_teach_rule, execute_teach_rule_with_options, validate_polarity_hint,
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
    let vec = embedder.embed_passage(&rec.title, &rec.body);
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

const MAX_STEELMAN_SUMMARY_SNIPPET_CHARS: usize = 160;

fn format_steelman_summary_snippet(raw: &str, max_chars: usize) -> String {
    crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(raw, max_chars)
}

fn is_domain_stopword(token: &str) -> bool {
    matches!(
        token,
        "and"
            | "the"
            | "for"
            | "with"
            | "from"
            | "into"
            | "that"
            | "this"
            | "are"
            | "not"
            | "use"
            | "via"
            | "of"
            | "in"
            | "to"
            | "on"
            | "at"
            | "by"
            | "an"
            | "as"
            | "or"
            | "is"
            | "be"
            | "it"
            | "we"
            | "do"
            | "no"
            | "if"
            | "ve"
            | "de"
            | "da"
            | "bu"
            | "bir"
            | "ile"
    )
}

fn tokenize_domain_terms(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in crate::util::normalize_unicode_lower(text)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.chars().count() >= 2 && !is_domain_stopword(w))
    {
        if !out.iter().any(|existing: &String| existing == tok) {
            out.push(tok.to_string());
        }
    }
    out
}

fn score_domain_match(concept: &str, domain: &str) -> usize {
    let concept_norm = crate::util::normalize_unicode_lower(concept);
    let domain_norm = crate::util::normalize_unicode_lower(domain);
    if concept_norm.is_empty() || domain_norm.is_empty() {
        return 0;
    }

    let concept_tokens = tokenize_domain_terms(&concept_norm);
    let domain_tokens = tokenize_domain_terms(&domain_norm);
    let mut score = 0usize;

    if concept_tokens.len() >= 2
        && (domain_norm.contains(&concept_norm) || concept_norm.contains(&domain_norm))
    {
        score += 6;
    }

    for ct in &concept_tokens {
        let ct_chars = ct.chars().count();
        if domain_tokens.iter().any(|dt| dt == ct) {
            score += 4;
        } else if ct_chars >= 4
            && domain_tokens.iter().any(|dt| {
                let dt_chars = dt.chars().count();
                (dt_chars >= 4 && (dt.starts_with(ct.as_str()) || ct.starts_with(dt.as_str())))
                    || (ct_chars >= 5
                        && dt_chars >= 5
                        && ct.chars().take(5).eq(dt.chars().take(5)))
            })
        {
            score += 2;
        }
    }
    score
}

use crate::util::next_monotonic_iso;

pub fn execute_socratic_explain(
    code_pool_opt: Option<&SqlitePool>,
    constitution: &Constitution,
    req: &SocraticExplainRequest<'_>,
) -> rusqlite::Result<SocraticExplainResponse> {
    let mut scored_mastery: Vec<(usize, usize, MasteryEntry)> = constitution
        .expertise_map
        .mastery
        .iter()
        .enumerate()
        .map(|(idx, m)| (score_domain_match(req.concept, &m.domain), idx, m.clone()))
        .collect();
    scored_mastery.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut scored_growth: Vec<(usize, usize, ActiveGrowthEntry)> = constitution
        .expertise_map
        .active_growth
        .iter()
        .enumerate()
        .map(|(idx, g)| (score_domain_match(req.concept, &g.domain), idx, g.clone()))
        .collect();
    scored_growth.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let best_mastery_score = scored_mastery.first().map_or(0, |(s, _, _)| *s);
    let best_growth_score = scored_growth.first().map_or(0, |(s, _, _)| *s);

    let ordered_mastery: Vec<MasteryEntry> =
        scored_mastery.into_iter().map(|(_, _, m)| m).collect();
    let ordered_growth: Vec<ActiveGrowthEntry> =
        scored_growth.into_iter().map(|(_, _, g)| g).collect();

    // Trigger Socratic scaffolding when `concept` matches an `active_growth` domain OR is NOT
    // matched in `mastery`; when `concept` matches `mastery` (and NOT `active_growth`), emit a
    // concise mastery-calibrated direct bridge instead of remedial Socratic drills.
    let matches_active_growth = best_growth_score > 0;
    let matches_mastery = best_mastery_score > 0;
    let is_active_growth_topic = matches_active_growth || !matches_mastery;

    let effective_egress = normalize_retrieval_egress(req.egress_mode);
    let mut code_symbols = match code_pool_opt {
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
    for sym in &mut code_symbols {
        if let Some(doc) = sym.doc_summary.as_deref()
            && doc.len() > 200
        {
            sym.doc_summary = Some(crate::scip_prune::truncate_doc_summary_utf8(doc, 200));
        }
    }

    let ranked_axioms_overlap = rank_axioms_with_overlap(constitution, req.concept);
    let matched_axioms: Vec<(Vec<String>, ConstitutionAxiom)> = ranked_axioms_overlap
        .into_iter()
        .filter(|(hits, _, _)| *hits > 0)
        .map(|(_, terms, ax)| (terms, ax))
        .collect();
    let related_axioms: Vec<ConstitutionAxiom> = matched_axioms
        .iter()
        .map(|(_, ax)| ax.clone())
        .collect();

    let is_turkish = constitution
        .identity
        .primary_language
        .trim()
        .to_ascii_lowercase()
        .starts_with("tr");

    let concept_trimmed = req.concept.trim();
    let salient = extract_salient_subject_terms(concept_trimmed, 6);
    let term_a = join_terms_or_fallback(&salient, 0, 2, concept_trimmed);
    let term_b = join_terms_or_fallback(&salient, 2, 2, &term_a);
    let term_c = join_terms_or_fallback(&salient, 4, 2, &term_b);

    let best_mastery_domain = ordered_mastery
        .first()
        .map(|m| m.domain.as_str())
        .unwrap_or("Systems Architecture");
    let best_growth_domain = ordered_growth
        .first()
        .map(|g| format!("{} -> {}", g.domain, g.target_level));

    let primary_sym = code_symbols.first();
    let sym_relations_brief = primary_sym
        .map(|s| crate::scip_prune::format_compact_scip_relations(&s.outgoing_relations, 3, 140))
        .filter(|r| !r.is_empty());

    let (analogy_bridge, guiding_questions) = if is_active_growth_topic {
        if is_turkish {
            let sym_clause = primary_sym.map_or_else(
                || format!("`{term_a}` / `{term_b}`"),
                |s| format!("`{}` (`{}`)", s.display_name, s.file_path),
            );
            let growth_clause = if matches_active_growth {
                best_growth_domain
                    .as_deref()
                    .map(|g| format!(" [{g}]"))
                    .unwrap_or_default()
            } else {
                String::new()
            };
            let q1 = format!(
                "1. Durum Makinesi Köprüsü ({term_a}): `{best_mastery_domain}` içindeki sınırlarınla {sym_clause} için geçerli geçişleri nasıl ayırırsın?"
            );
            let q2 = if let Some(s) = primary_sym {
                let rel_note = sym_relations_brief
                    .as_deref()
                    .map(|r| format!(" ({r})"))
                    .unwrap_or_default();
                format!(
                    "2. Kod Bağlamı (`{}`): `{}` dosyasındaki `{}`{rel_note} başarısız olursa temizlik sorumluluğu hangi çağıran katmanda?",
                    s.display_name, s.file_path, s.kind
                )
            } else {
                format!(
                    "2. Hata Sınırı (`{term_b}`): `{term_a}` akışında `{term_b}` bozulduğunda hangi bileşen hatayı yakalayıp izole eder?"
                )
            };
            let q3 = if let Some((overlap, ax)) = matched_axioms.first() {
                format!(
                    "3. Anayasal Kısıt ([{}]): `{term_c}` kararın `{}` ({}) ilkesini nasıl korur?",
                    ax.id,
                    overlap.join("/"),
                    crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(&ax.statement, 90)
                )
            } else {
                format!(
                    "3. Doğrulama Kriteri (`{term_c}`): `{concept_trimmed}` için `{term_c}` sınırını kanıtlayan en küçük test hangisidir?"
                )
            };
            (
                format!(
                    "ZPD Analoji Köprüsü: `{concept_trimmed}` ({sym_clause}){growth_clause} — `{best_mastery_domain}` deneyimini `{term_a}` ve `{term_b}` sınırlarına bağla."
                ),
                vec![q1, q2, q3],
            )
        } else {
            let sym_clause = primary_sym.map_or_else(
                || format!("`{term_a}`"),
                |s| format!("`{}` ({}) in `{}`", s.display_name, s.kind, s.file_path),
            );
            let bridge = if matches_active_growth {
                let g_label = best_growth_domain.as_deref().unwrap_or("Active Growth");
                format!(
                    "Active-growth bridge [{g_label}]: map `{concept_trimmed}` via {sym_clause} against `{best_mastery_domain}` focusing on `{term_a}` and `{term_b}`."
                )
            } else if let Some((overlap, ax)) = matched_axioms.first() {
                format!(
                    "Grounded bridge for `{concept_trimmed}` ({sym_clause}): align `{term_a}` with [{}] ({}).",
                    ax.id,
                    overlap.join(", ")
                )
            } else {
                format!(
                    "Concept map for `{concept_trimmed}` ({sym_clause}): isolate `{term_a}` invariants from `{term_b}` edge cases."
                )
            };
            let q1 = if let Some(s) = primary_sym {
                let doc_note = s
                    .doc_summary
                    .as_deref()
                    .filter(|d| !d.trim().is_empty())
                    .map(|d| format!(" — doc: \"{d}\""))
                    .unwrap_or_default();
                format!(
                    "1. Invariant scope (`{}` @ `{}`): what pre-condition must hold before `{term_a}` enters `{}`{doc_note}?",
                    s.display_name, s.file_path, s.display_name
                )
            } else if matches_active_growth {
                format!(
                    "1. Analogy from `{best_mastery_domain}`: how do `{term_a}` invariants compare to `{term_b}`?"
                )
            } else {
                format!(
                    "1. Core invariant (`{term_a}`): which property of `{term_a}` breaks first if `{term_b}` is omitted or malformed?"
                )
            };
            let q2 = if let Some(s) = primary_sym {
                let rel_text = sym_relations_brief
                    .as_deref()
                    .unwrap_or("direct callers/callees in workspace");
                format!(
                    "2. Call-graph ownership (`{}` -> {rel_text}): who owns cleanup and error propagation for `{term_b}`?",
                    s.display_name
                )
            } else {
                format!(
                    "2. Failure boundary (`{term_b}`): when `{term_b}` encounters partial input or resource limits, how does `{concept_trimmed}` fail closed?"
                )
            };
            let q3 = if let Some((overlap, ax)) = matched_axioms.first() {
                format!(
                    "3. Axiom check ([{}], {}): how does `{concept_trimmed}` satisfy \"{}\"?",
                    ax.id,
                    overlap.join("/"),
                    crate::bpe_budget::truncate_utf8_word_boundary_ellipsis(&ax.statement, 100)
                )
            } else {
                format!(
                    "3. Verification test (`{term_c}`): what minimal unit test proves `{term_c}` behaves deterministically inside `{concept_trimmed}`?"
                )
            };
            (bridge, vec![q1, q2, q3])
        }
    } else if is_turkish {
        let sym_note = primary_sym.map_or_else(
            || format!("`{term_a}`"),
            |s| format!("`{}` @ `{}`", s.display_name, s.file_path),
        );
        let ax_note = matched_axioms
            .first()
            .map(|(_, ax)| format!("; kısıt: [{}]", ax.id))
            .unwrap_or_default();
        (
            format!(
                "Doğrudan Uzmanlık Köprüsü (`{best_mastery_domain}`): `{concept_trimmed}` ({sym_note}) doğrudan uzmanlık alanınla eşleşiyor — uç durumlara (`{term_b}`{ax_note}) odaklan."
            ),
            Vec::new(),
        )
    } else {
        let sym_note = primary_sym.map_or_else(
            || format!("`{term_a}`"),
            |s| format!("`{}` @ `{}`", s.display_name, s.file_path),
        );
        let ax_note = matched_axioms
            .first()
            .map(|(_, ax)| format!("; constraint: [{}]", ax.id))
            .unwrap_or_default();
        (
            format!(
                "Mastery bridge (`{best_mastery_domain}`): `{concept_trimmed}` ({sym_note}) — focus on `{term_b}` edge cases{ax_note}."
            ),
            Vec::new(),
        )
    };

    Ok(SocraticExplainResponse {
        concept: req.concept.to_string(),
        is_active_growth_topic,
        mastery: ordered_mastery,
        active_growth: ordered_growth,
        code_symbols,
        related_axioms,
        analogy_bridge,
        guiding_questions,
    })
}

/// Seed or synchronize `Constitution.axioms` (`AX-*`) into `cortex.sqlite` + `RcuIndex`
/// as `NodeType::Axiom` / `EpistemicStatus::Constitutional`, updating existing constitutional
/// nodes idempotently whenever `title`, `body`, `weight`, `reversibility`, `review_horizon_days`,
/// or `epistemic_status` changed in `_genesis/constitution.yaml` (no-op when unchanged).
pub fn sync_constitution_axioms_into_store(
    cortex_pool: &SqlitePool,
    rcu: &RcuIndex,
    embedder: &dyn Embedder,
    namespace: &str,
    constitution: &Constitution,
    valid_from_iso: &str,
) -> rusqlite::Result<usize> {
    let conn = cortex_pool.acquire()?;
    let mut synced_count = 0usize;

    for ax in &constitution.axioms {
        let expected_title = format!("Constitutional Axiom {} (weight={:.2})", ax.id, ax.weight);
        let expected_horizon = ax.review_horizon_days.max(1);

        if let Some(existing) = db::get_node_by_namespace_and_uid(&conn, namespace, &ax.id)? {
            let core_changed = existing.title != expected_title
                || existing.body != ax.statement
                || existing.reversibility != ax.reversibility
                || existing.epistemic_status != EpistemicStatus::Constitutional;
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
            let vec = embedder.embed_passage(&rec.title, &rec.body);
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
        let vec = embedder.embed_passage(&rec.title, &rec.body);
        rcu.upsert_node(
            Some(&conn),
            IndexedNode::from_record(&rec),
            vec,
            valid_from_iso,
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
        assert!(tr_growth.guiding_questions[0].contains("Durum Makinesi Köprüsü"));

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
}
