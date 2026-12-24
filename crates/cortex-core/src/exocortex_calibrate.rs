//! `cortex calibrate` repository 12-dilemma matrix (§5.1, `AC-03.1`) — Single Source of Truth.
//!
//! Extracted from `exocortex.rs` (`ADR-0024` modularity retirement) while preserving 100%
//! re-exported public paths under `cortex_core::exocortex::*` and `cortex_core::*`.

#![forbid(unsafe_code)]

use crate::exocortex::{
    ActiveGrowthEntry, Constitution, ConstitutionAxiom, ExpertiseMap, GuardianWatchEntry,
    IdentityProfile, MAX_CONSTITUTION_BYTES, MasteryEntry,
};
use crate::fs_safe::{
    verify_no_symlink_chain_full, verify_path_euid_if_exists, write_atomic_nofollow_mode,
};
use crate::schema::Reversibility;
use serde::Serialize;
use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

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

    let [ax1_a, ax2_a, ax3_a] = Constitution::default_axiom_statements(lang);
    let [ax1_b, ax2_b, ax3_b] = if lang.eq_ignore_ascii_case("tr") {
        [
            "İzole iç ağ sınırları içinde iyimser yeniden denemeler ve parametreli dinamik sorgu oluşturuculara izin verilir; dışa açık ödeme ve kimlik doğrulama mutasyonları sıkı sınırlar gerektirir.",
            "Güvenilir giriş ağ geçitlerinin arkasında sağlayıcıya özgü istemci kütüphanelerine ve ağ geçidi onaylı tenant başlıklarına izin verilir; doğrulanmamış dış çağrılardan gelen tenant kapsamına doğrudan güvenilmez.",
            "Planlanan ürün hatları kararlı genişletme noktaları gerektirdiğinde erken eklenti soyutlamalarına izin verilir; çekirdek arayüzleri yalın ve açıkça belgelenmiş tut.",
        ]
    } else {
        [
            "Optimistic retries and parameterized dynamic query builders are permitted inside isolated private network boundaries; external-facing payment and auth mutations still require strict bounds.",
            "Vendor-specific client libraries and gateway-validated tenant headers are permitted behind trusted ingress gateways; tenant scope must never be trusted directly from unauthenticated external callers.",
            "Early plugin and extension abstractions are permitted when planned product lines require stable extension points; keep core interfaces minimal and explicitly documented.",
        ]
    };
    let ax1_stmt = if answers[0] == 0 { ax1_a } else { ax1_b };
    let ax2_stmt = if answers[1] == 0 { ax2_a } else { ax2_b };
    let ax3_stmt = if answers[2] == 0 { ax3_a } else { ax3_b };
    let profile = profile_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Principal-Track Full-Stack, Distributed Systems & DevOps Engineer")
        .to_string();

    Constitution {
        version: "3.3".to_string(),
        project_id: None,
        preset: None,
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

/// Hardened atomic writer for `_genesis/constitution.yaml` enforcing full ancestor symlink-chain
/// verification, EUID ownership verification, and `O_NOFOLLOW | O_NONBLOCK` `create_new` CSPRNG
/// atomic rename (`ADR-0024` §4.2).
pub(crate) fn write_constitution_to_workspace_nofollow_for_uid(
    constitution: &Constitution,
    workspace_root: &Path,
    expected_uid: u32,
) -> io::Result<PathBuf> {
    write_constitution_yaml_to_workspace_nofollow_for_uid(
        &constitution.to_yaml_string(),
        workspace_root,
        expected_uid,
    )
}

/// Hardened atomic writer for pre-rendered `_genesis/constitution.yaml` text, sharing every
/// ancestor, EUID, size, and atomic-rename check with
/// [`write_constitution_to_workspace_nofollow_for_uid`]. Callers own semantic validation.
pub(crate) fn write_constitution_yaml_to_workspace_nofollow_for_uid(
    yaml_text: &str,
    workspace_root: &Path,
    expected_uid: u32,
) -> io::Result<PathBuf> {
    if yaml_text.len() > MAX_CONSTITUTION_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "rendered constitution.yaml exceeds 50 KiB limit",
        ));
    }
    let genesis_dir = workspace_root.join("_genesis");
    let final_path = genesis_dir.join("constitution.yaml");
    verify_no_symlink_chain_full(&final_path)
        .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
    verify_path_euid_if_exists(workspace_root, expected_uid, true, "workspace_root")?;
    verify_path_euid_if_exists(&genesis_dir, expected_uid, true, "_genesis")?;
    verify_path_euid_if_exists(
        &final_path,
        expected_uid,
        false,
        "_genesis/constitution.yaml",
    )?;

    write_atomic_nofollow_mode(&final_path, yaml_text.as_bytes(), 0o644, 0o755)?;
    verify_path_euid_if_exists(&genesis_dir, expected_uid, true, "_genesis")?;
    if let Ok(dir_fd) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&genesis_dir)
    {
        let _ = dir_fd.sync_all();
    }
    Ok(final_path)
}
