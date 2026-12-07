//! Cognitive Genesis (`_genesis/constitution.yaml`, `< 50 KB` loader, `12`-dilemma calibration)
//! and Exocortex Core (`steelman_challenge`, `teach_rule` with `origin_trace_id` subagent lock +
//! `PROMOTE_TEACH_RULE` HITL quarantine, `human_decide`, and `socratic_explain` ZPD bridge)
//! implementing `AC-03.1`, `AC-03.2`, and `AC-03.3` (§5.1–§5.2).

use crate::db::{self, ApprovalAttestation, SqlitePool, insert_node_attested};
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
// §5.2 Tool 2 & Tool 4: `cortex_steelman_challenge` & `cortex_socratic_explain` (`P1.3`)
// ============================================================================

pub use crate::exocortex_cognitive::{
    BlindSpotDimension, SocraticExplainRequest, SocraticExplainResponse, SteelmanChallengeResponse,
    SteelmanRequest, execute_socratic_explain, execute_socratic_explain_grounded,
    execute_steelman_challenge, execute_steelman_challenge_for_paths,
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
    NEURAL_TEACH_RELATED_COSINE_FLOOR, RelatedRuleCandidate, TeachRuleContext, TeachRuleError,
    TeachRuleOptions, TeachRuleOutcome, TeachRuleRequest, TeachRuleResult,
    execute_approve_teach_rule, execute_approve_teach_rule_with_options, execute_teach_rule,
    execute_teach_rule_with_context, execute_teach_rule_with_options, validate_polarity_hint,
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
}
