//! `cortex calibrate`: 12 scenario-based engineering dilemmas generating
//! `_genesis/constitution.yaml` (`< 50 KB`, `O_NOFOLLOW` atomic write, `AC-03.1`).

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const MAX_CONSTITUTION_BYTES: usize = 50 * 1024;
pub const DILEMMA_COUNT: usize = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DilemmaChoice {
    A,
    B,
}

#[derive(Debug, Clone)]
pub struct EngineeringDilemma {
    pub id: &'static str,
    pub category: &'static str,
    pub prompt: &'static str,
    pub option_a: &'static str,
    pub option_b: &'static str,
    pub default_choice: DilemmaChoice,
}

pub const TWELVE_DILEMMAS: [EngineeringDilemma; DILEMMA_COUNT] = [
    EngineeringDilemma {
        id: "DIL-01",
        category: "Distributed Side Effects & SQL Safety",
        prompt: "When shipping payment or auth mutations under tight deadlines:",
        option_a: "Enforce idempotency keys, explicit timeouts, fault isolation, and strictly bound SQL parameters.",
        option_b: "Allow optimistic retries and dynamic query builders when behind internal VPCs.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-02",
        category: "Protocol Openness & Tenant Isolation",
        prompt: "When integrating external auth, telemetry, and agent protocols:",
        option_a: "Mandate open standards (MCP, OIDC, OpenTelemetry) and derive tenant_id strictly from verified session claims.",
        option_b: "Accept vendor-specific SDKs and client-supplied tenant headers behind API gateways.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-03",
        category: "Premature Abstraction Threshold",
        prompt: "When two modules share similar workflow plumbing:",
        option_a: "Wait until three concrete production use-cases exist before extracting a shared framework (Rule of Three).",
        option_b: "Design a generic plugin abstraction early to anticipate future product lines.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-04",
        category: "Frontend & UI State Architecture",
        prompt: "How would you classify your experience with Frontend Architecture, State Machines, TypeScript & Modern UI Systems?",
        option_a: "Mastery (SENIOR_PLUS) — skip boilerplate tutorials; challenge edge-case state transitions.",
        option_b: "Active Growth — provide Socratic walkthroughs on state machine invariants.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-05",
        category: "Container Orchestration & Zero-Trust IAM",
        prompt: "How would you classify your experience with Container Orchestration, Observability, CI/CD & Zero-Trust IAM?",
        option_a: "Mastery (SENIOR_PLUS) — assume deep familiarity with isolation, OIDC, and telemetry pipelines.",
        option_b: "Active Growth — guide step-by-step through container hardening and IAM boundaries.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-06",
        category: "Neuro-Symbolic Systems & Rust Kernel Design",
        prompt: "How should the Exocortex assist on Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design?",
        option_a: "Active Growth (target ARCHITECT) — use Socratic analogies bridging existing systems mastery.",
        option_b: "Mastery (SENIOR_PLUS) — treat low-level Rust concurrency and protocol framing as routine.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-07",
        category: "Multi-Tenant Privacy & Cryptographic Lifecycle",
        prompt: "What guardian sensitivity should apply to Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance?",
        option_a: "STRICT — require Steelman counter-theses and explicit BOLA/key-rotation verification.",
        option_b: "HIGH — flag major tenant boundary changes without blocking exploratory prototypes.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-08",
        category: "Inference Token Economics & Cloud Egress",
        prompt: "What guardian sensitivity should apply to Inference Token Economics, Cloud Egress & Runaway SaaS Costs?",
        option_a: "HIGH — enforce bounded context budgets, fail-closed cloud_llm egress, and cartridge caps (<= 2).",
        option_b: "STRICT — treat every external token or SaaS call as a one-way door.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-09",
        category: "Primary Engineering Language",
        prompt: "Which primary natural language should anchor team axioms and explanations?",
        option_a: "Turkish ('tr') while preserving canonical English technical terms.",
        option_b: "English ('en') across all architectural records and prompts.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-10",
        category: "Schema & Migration Reversibility",
        prompt: "When modifying persistent SQLite/PostgreSQL tables or IPC wire frames:",
        option_a: "Classify as one_way_door requiring Steelman challenge and explicit migration/rollback proof.",
        option_b: "Classify additive nullable columns as two_way_door during early sprints.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-11",
        category: "Subagent Autonomy & Epistemic Quarantine",
        prompt: "When background coding agents propose new architectural conventions:",
        option_a: "Quarantine as PROVISIONAL + local_only until local human terminal approval (PROMOTE_TEACH_RULE).",
        option_b: "Allow verified CI green runs to auto-promote two_way_door style conventions.",
        default_choice: DilemmaChoice::A,
    },
    EngineeringDilemma {
        id: "DIL-12",
        category: "Axiom Review Horizon",
        prompt: "How frequently should constitutional axioms surface non-destructive review reminders?",
        option_a: "180 days — semi-annual architectural hygiene without auto-deleting active axioms.",
        option_b: "90 days — quarterly re-validation for fast-moving platform teams.",
        default_choice: DilemmaChoice::A,
    },
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConstitutionDoc {
    pub version: String,
    pub identity: ConstitutionIdentity,
    pub expertise_map: ConstitutionExpertiseMap,
    pub axioms: Vec<ConstitutionAxiom>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConstitutionIdentity {
    pub profile: String,
    pub primary_language: String,
    pub preserve_english_terms: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConstitutionExpertiseMap {
    pub mastery: Vec<MasteryEntry>,
    pub active_growth: Vec<GrowthEntry>,
    pub guardian_watch: Vec<GuardianEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MasteryEntry {
    pub domain: String,
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrowthEntry {
    pub domain: String,
    pub target_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardianEntry {
    pub domain: String,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ConstitutionAxiom {
    pub id: String,
    pub statement: String,
    pub reversibility: String,
    pub weight: f64,
    pub review_horizon_days: i64,
}

/// Parse deterministic `--answers` input (`"A,A,B,..."` or `"AABA..."` of length 12).
pub fn parse_dilemma_answers(raw: &str) -> Result<[DilemmaChoice; DILEMMA_COUNT], String> {
    let cleaned: Vec<DilemmaChoice> = if raw.contains(',') {
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(parse_single_choice)
            .collect::<Result<Vec<_>, _>>()?
    } else {
        raw.chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| {
                let mut buf = [0u8; 4];
                parse_single_choice(c.encode_utf8(&mut buf))
            })
            .collect::<Result<Vec<_>, _>>()?
    };

    if cleaned.len() != DILEMMA_COUNT {
        return Err(format!(
            "expected exactly {DILEMMA_COUNT} dilemma answers, got {}",
            cleaned.len()
        ));
    }

    let mut arr = [DilemmaChoice::A; DILEMMA_COUNT];
    arr.copy_from_slice(&cleaned);
    Ok(arr)
}

fn parse_single_choice(token: &str) -> Result<DilemmaChoice, String> {
    match token.trim().to_ascii_uppercase().as_str() {
        "A" | "1" => Ok(DilemmaChoice::A),
        "B" | "2" => Ok(DilemmaChoice::B),
        other => Err(format!(
            "invalid dilemma choice '{other}' (expected 'A' or 'B')"
        )),
    }
}

pub fn default_dilemma_choices() -> [DilemmaChoice; DILEMMA_COUNT] {
    let mut out = [DilemmaChoice::A; DILEMMA_COUNT];
    for (idx, d) in TWELVE_DILEMMAS.iter().enumerate() {
        out[idx] = d.default_choice;
    }
    out
}

/// Run interactive 12-dilemma prompt over `reader` / `writer`.
pub fn prompt_interactive_dilemmas<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
) -> io::Result<[DilemmaChoice; DILEMMA_COUNT]> {
    writeln!(
        writer,
        "CORTEX-OS v3.3 Cognitive Genesis Calibration (12 Engineering Dilemmas)"
    )?;
    let mut choices = default_dilemma_choices();

    for (idx, dilemma) in TWELVE_DILEMMAS.iter().enumerate() {
        writeln!(
            writer,
            "\n[{}/{}] {} ({})",
            idx + 1,
            DILEMMA_COUNT,
            dilemma.id,
            dilemma.category
        )?;
        writeln!(writer, "  {}", dilemma.prompt)?;
        writeln!(writer, "  [A] {}", dilemma.option_a)?;
        writeln!(writer, "  [B] {}", dilemma.option_b)?;
        let default_label = match dilemma.default_choice {
            DilemmaChoice::A => "A",
            DilemmaChoice::B => "B",
        };
        write!(writer, "Select [A/B] (default {default_label}): ")?;
        writer.flush()?;

        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line.trim().is_empty() {
            choices[idx] = dilemma.default_choice;
        } else {
            choices[idx] = parse_single_choice(&line)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
        }
    }
    Ok(choices)
}

/// Synthesize a `ConstitutionDoc` from the 12 dilemma answers.
/// With `default_dilemma_choices()`, produces the canonical `v3.3` `_genesis/constitution.yaml` (§5.1).
pub fn build_constitution_from_choices(
    choices: &[DilemmaChoice; DILEMMA_COUNT],
) -> ConstitutionDoc {
    let primary_language = match choices[8] {
        DilemmaChoice::A => "tr".to_string(),
        DilemmaChoice::B => "en".to_string(),
    };
    let horizon_days = match choices[11] {
        DilemmaChoice::A => 180,
        DilemmaChoice::B => 90,
    };

    let mut mastery = Vec::new();
    let mut active_growth = Vec::new();

    let fe_domain =
        "Frontend Architecture, State Machines, TypeScript & Modern UI Systems".to_string();
    match choices[3] {
        DilemmaChoice::A => mastery.push(MasteryEntry {
            domain: fe_domain,
            level: "SENIOR_PLUS".to_string(),
        }),
        DilemmaChoice::B => active_growth.push(GrowthEntry {
            domain: fe_domain,
            target_level: "SENIOR_PLUS".to_string(),
        }),
    }

    let ops_domain =
        "Container Orchestration, Observability, CI/CD & Zero-Trust IAM".to_string();
    match choices[4] {
        DilemmaChoice::A => mastery.push(MasteryEntry {
            domain: ops_domain,
            level: "SENIOR_PLUS".to_string(),
        }),
        DilemmaChoice::B => active_growth.push(GrowthEntry {
            domain: ops_domain,
            target_level: "SENIOR_PLUS".to_string(),
        }),
    }

    let rust_domain =
        "Neuro-Symbolic Agentic Systems, Rust Systems Programming & Protocol Design".to_string();
    match choices[5] {
        DilemmaChoice::A => active_growth.push(GrowthEntry {
            domain: rust_domain,
            target_level: "ARCHITECT".to_string(),
        }),
        DilemmaChoice::B => mastery.push(MasteryEntry {
            domain: rust_domain,
            level: "SENIOR_PLUS".to_string(),
        }),
    }

    let guardian_watch = vec![
        GuardianEntry {
            domain: "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance".to_string(),
            sensitivity: match choices[6] {
                DilemmaChoice::A => "STRICT".to_string(),
                DilemmaChoice::B => "HIGH".to_string(),
            },
        },
        GuardianEntry {
            domain: "Inference Token Economics, Cloud Egress & Runaway SaaS Costs".to_string(),
            sensitivity: match choices[7] {
                DilemmaChoice::A => "HIGH".to_string(),
                DilemmaChoice::B => "STRICT".to_string(),
            },
        },
    ];

    let ax1_weight = match (choices[0], choices[9]) {
        (DilemmaChoice::A, DilemmaChoice::A) => 0.98,
        (DilemmaChoice::A, DilemmaChoice::B) => 0.93,
        (DilemmaChoice::B, _) => 0.85,
    };
    let ax2_weight = match (choices[1], choices[10]) {
        (DilemmaChoice::A, DilemmaChoice::A) => 0.92,
        (DilemmaChoice::A, DilemmaChoice::B) => 0.88,
        (DilemmaChoice::B, _) => 0.82,
    };
    let ax3_weight = match choices[2] {
        DilemmaChoice::A => 0.95,
        DilemmaChoice::B => 0.80,
    };

    let (ax1_stmt, ax2_stmt, ax3_stmt) = if primary_language == "tr" {
        (
            "Dağıtık yan etkilerde idempotency key, açık timeout ve hata izolasyonu uygulanır; ödeme ve kimlik doğrulama sınırlarında ham SQL dizesi birleştirme yasaktır.".to_string(),
            "Kapalı kutu bağımlılıklar yerine açık protokoller (MCP, OIDC, OpenTelemetry) seçilir; kiracı kimliği (tenant_id) yalnızca doğrulanmış oturum bağlamından okunur.".to_string(),
            "Üç gerçek kullanım senaryosu kanıtlanmadan erken soyutlama ve genel framework yazılmaz.".to_string(),
        )
    } else {
        (
            "Distributed side effects must enforce idempotency keys, explicit timeouts, and fault isolation; raw SQL string concatenation at payment and auth boundaries is forbidden.".to_string(),
            "Prefer open protocols (MCP, OIDC, OpenTelemetry) over black-box dependencies; read tenant_id strictly from verified session context.".to_string(),
            "Do not introduce premature abstractions or generic frameworks before proving three concrete production use cases.".to_string(),
        )
    };

    ConstitutionDoc {
        version: "3.3".to_string(),
        identity: ConstitutionIdentity {
            profile: "Principal-Track Full-Stack, Distributed Systems & DevOps Engineer".to_string(),
            primary_language,
            preserve_english_terms: true,
        },
        expertise_map: ConstitutionExpertiseMap {
            mastery,
            active_growth,
            guardian_watch,
        },
        axioms: vec![
            ConstitutionAxiom {
                id: "AX-001".to_string(),
                statement: ax1_stmt,
                reversibility: "one_way_door".to_string(),
                weight: ax1_weight,
                review_horizon_days: horizon_days,
            },
            ConstitutionAxiom {
                id: "AX-002".to_string(),
                statement: ax2_stmt,
                reversibility: "one_way_door".to_string(),
                weight: ax2_weight,
                review_horizon_days: horizon_days,
            },
            ConstitutionAxiom {
                id: "AX-003".to_string(),
                statement: ax3_stmt,
                reversibility: "one_way_door".to_string(),
                weight: ax3_weight,
                review_horizon_days: horizon_days,
            },
        ],
    }
}

/// Write `_genesis/constitution.yaml` safely (`O_NOFOLLOW`, `< 50 KB` cap, verified against both
/// `serde_yaml` and `cortex_core::Constitution::from_yaml_str`).
pub fn write_constitution_yaml(
    workspace_root: &Path,
    doc: &ConstitutionDoc,
) -> io::Result<PathBuf> {
    let json_val = serde_json::to_value(doc)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let core_const: cortex_core::Constitution = serde_json::from_value(json_val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    let content = core_const.to_yaml_string();
    if content.len() > MAX_CONSTITUTION_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "generated constitution.yaml exceeds 50 KB RAM ceiling",
        ));
    }

    // Verify clean round-trip across BOTH `serde_yaml` and `cortex_core::Constitution::from_yaml_str`.
    let _: ConstitutionDoc = serde_yaml::from_str(&content).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("constitution.yaml serde_yaml round-trip failed: {e}"),
        )
    })?;
    cortex_core::Constitution::from_yaml_str(&content).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("constitution.yaml cortex_core round-trip failed: {e}"),
        )
    })?;

    let genesis_dir = workspace_root.join("_genesis");
    if let Ok(meta) = fs::symlink_metadata(&genesis_dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "_genesis must be a real directory (not a symlink)",
            ));
        }
    } else {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&genesis_dir)?;
    }

    let out_path = genesis_dir.join("constitution.yaml");
    if let Ok(meta) = fs::symlink_metadata(&out_path) {
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "_genesis/constitution.yaml must not be a symlink",
            ));
        }
    }

    let tmp_path = genesis_dir.join(format!(".constitution.yaml.tmp.{}", std::process::id()));
    {
        let mut opts = OpenOptions::new();
        opts.write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW);
        let mut f = opts.open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o644))?;
    fs::rename(&tmp_path, &out_path)?;
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn twelve_dilemmas_parse_and_generate_canonical_constitution_under_50kb() {
        assert_eq!(TWELVE_DILEMMAS.len(), 12);
        let parsed = parse_dilemma_answers("A,A,A,A,A,A,A,A,A,A,A,A").expect("parse comma list");
        assert_eq!(parsed, default_dilemma_choices());

        let compact = parse_dilemma_answers("BABAABAAABAB").expect("parse compact string");
        assert_eq!(compact[0], DilemmaChoice::B);
        assert_eq!(compact[11], DilemmaChoice::B);

        let doc = build_constitution_from_choices(&parsed);
        assert_eq!(doc.version, "3.3");
        assert_eq!(doc.identity.primary_language, "tr");
        assert!(doc.identity.preserve_english_terms);
        assert_eq!(doc.expertise_map.mastery.len(), 2);
        assert_eq!(doc.expertise_map.active_growth.len(), 1);
        assert_eq!(doc.expertise_map.guardian_watch.len(), 2);
        assert_eq!(doc.axioms.len(), 3);
        assert_eq!(doc.axioms[0].id, "AX-001");
        assert_eq!(doc.axioms[0].review_horizon_days, 180);

        let tmp = std::env::temp_dir().join(format!("cx-cal-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir tmp");
        let path = write_constitution_yaml(&tmp, &doc).expect("write constitution");
        let raw = fs::read_to_string(&path).expect("read constitution");
        assert!(raw.len() < MAX_CONSTITUTION_BYTES);
        let loaded: ConstitutionDoc = serde_yaml::from_str(&raw).expect("parse written YAML");
        assert_eq!(loaded, doc);
        let _ = fs::remove_dir_all(&tmp);
    }
}
