//! Orthogonal domain archetype constitution presets (`ADR-0024` §1–§3):
//! `web-saas`, `systems-security`, `library-sdk`, `data-ml`, and `minimal` —
//! strictly decoupled from governance rigor templates (`strict`, `balanced`, `startup`)
//! and workstation-personal ZPD data (`$CORTEX_HOME/profile.yaml`).

#![forbid(unsafe_code)]

use crate::exocortex::{
    Constitution, ConstitutionAxiom, ExpertiseMap, GuardianWatchEntry, IdentityProfile,
};
use crate::policy_ratchet::controls::{PolicyControls, PolicyTemplateKind};
use crate::schema::Reversibility;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Canonical repository archetype preset (`ADR-0024` §1–§2).
///
/// Locked to exact `kebab-case` across Serde JSON (`Constitution::canonical_blake3`),
/// `_genesis/constitution.yaml`, CLI `--preset`, and `policy.lock.json` `hierarchy`
/// entries (`"preset:<kebab-name>"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConstitutionPreset {
    WebSaas,
    SystemsSecurity,
    LibrarySdk,
    DataMl,
    Minimal,
}

impl ConstitutionPreset {
    /// All five canonical presets in declaration order.
    pub const ALL: [Self; 5] = [
        Self::WebSaas,
        Self::SystemsSecurity,
        Self::LibrarySdk,
        Self::DataMl,
        Self::Minimal,
    ];

    /// Canonical `kebab-case` identifier for this preset.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WebSaas => "web-saas",
            Self::SystemsSecurity => "systems-security",
            Self::LibrarySdk => "library-sdk",
            Self::DataMl => "data-ml",
            Self::Minimal => "minimal",
        }
    }

    /// Strict exact `kebab-case` parser rejecting empty, padded, uppercase, `snake_case`,
    /// or unknown preset identifiers fail-closed.
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw {
            "web-saas" => Ok(Self::WebSaas),
            "systems-security" => Ok(Self::SystemsSecurity),
            "library-sdk" => Ok(Self::LibrarySdk),
            "data-ml" => Ok(Self::DataMl),
            "minimal" => Ok(Self::Minimal),
            other => Err(format!(
                "invalid constitution preset `{other}` (expected exact kebab-case: `web-saas`, `systems-security`, `library-sdk`, `data-ml`, or `minimal`)"
            )),
        }
    }

    /// Concise human-readable description of the repository archetype.
    pub const fn description(self) -> &'static str {
        match self {
            Self::WebSaas => {
                "Multi-tenant web/SaaS services (payment/auth idempotency, bound SQL, open-protocol tenant isolation, Rule of Three)"
            }
            Self::SystemsSecurity => {
                "Systems and security kernels (fail-closed symlink-free I/O, minimal audited unsafe/FFI, constant-time crypto, N-1 compatibility)"
            }
            Self::LibrarySdk => {
                "Reusable libraries and SDKs (SemVer public API stability, deterministic zero-global-state interfaces, minimal dependency surface)"
            }
            Self::DataMl => {
                "Data and ML pipelines (pinned dataset/model digests, zero PII leakage, reproducible offline evals, bounded compute/egress)"
            }
            Self::Minimal => {
                "Blank-slate governance (empty starter axioms and guardians; operators define custom repository invariants)"
            }
        }
    }
}

impl fmt::Display for ConstitutionPreset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ConstitutionPreset {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_str(s)
    }
}

struct PresetArchetypeBase {
    profile: &'static str,
    guardians: Vec<GuardianWatchEntry>,
    axioms: Vec<ConstitutionAxiom>,
}

fn axiom(id: &str, statement: &str, weight: f64) -> ConstitutionAxiom {
    ConstitutionAxiom {
        id: id.to_string(),
        statement: statement.to_string(),
        reversibility: Reversibility::OneWayDoor,
        weight,
        review_horizon_days: 180,
    }
}

fn guardian(domain: &str, sensitivity: &str) -> GuardianWatchEntry {
    GuardianWatchEntry {
        domain: domain.to_string(),
        sensitivity: sensitivity.to_string(),
    }
}

fn preset_archetype_base(preset: ConstitutionPreset) -> PresetArchetypeBase {
    match preset {
        ConstitutionPreset::WebSaas => {
            let [ax1, ax2, ax3] = Constitution::default_axiom_statements("en");
            PresetArchetypeBase {
                profile: "Multi-Tenant Web & SaaS Engineering Governance",
                guardians: vec![
                    guardian(
                        "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance",
                        "STRICT",
                    ),
                    guardian(
                        "Inference Token Economics, Cloud Egress & Runaway SaaS Costs",
                        "HIGH",
                    ),
                ],
                axioms: vec![
                    axiom("AX-001", ax1, 0.98),
                    axiom("AX-002", ax2, 0.92),
                    axiom("AX-003", ax3, 0.95),
                ],
            }
        }
        ConstitutionPreset::SystemsSecurity => PresetArchetypeBase {
            profile: "Systems Programming & Security Kernel Governance",
            guardians: vec![
                guardian(
                    "Memory Safety, Unsafe FFI & Symlink-Free Path Isolation",
                    "STRICT",
                ),
                guardian(
                    "Cryptographic Lifecycle, Privilege Boundaries & Supply-Chain Integrity",
                    "STRICT",
                ),
            ],
            axioms: vec![
                axiom(
                    "AX-001",
                    "All filesystem, IPC, and trust-boundary I/O must fail closed with symlink-free path isolation (O_NOFOLLOW) and explicit resource bounds.",
                    0.98,
                ),
                axiom(
                    "AX-002",
                    "Isolate minimal audited unsafe/FFI code into dedicated boundary modules and enforce constant-time comparisons for cryptographic secrets and digests.",
                    0.96,
                ),
                axiom(
                    "AX-003",
                    "Preserve N-1 wire and storage compatibility across upgrades and do not introduce premature abstractions before proving three concrete production use cases.",
                    0.94,
                ),
            ],
        },
        ConstitutionPreset::LibrarySdk => PresetArchetypeBase {
            profile: "Public Library & SDK Engineering Governance",
            guardians: vec![
                guardian(
                    "Public API SemVer Stability, Wire Contracts & Backward Compatibility",
                    "STRICT",
                ),
                guardian(
                    "Transitive Dependencies, Licensing & Supply-Chain Attack Surface",
                    "HIGH",
                ),
            ],
            axioms: vec![
                axiom(
                    "AX-001",
                    "Public API signatures, serialized wire contracts, and documented error invariants must preserve SemVer backward compatibility without silent breaking changes.",
                    0.98,
                ),
                axiom(
                    "AX-002",
                    "Expose minimal, deterministic, zero-global-state public interfaces with explicit caller-owned configuration and resource lifetimes.",
                    0.94,
                ),
                axiom(
                    "AX-003",
                    "Keep transitive dependencies, license surfaces, and default feature sets strictly minimal and audited against supply-chain regressions.",
                    0.93,
                ),
            ],
        },
        ConstitutionPreset::DataMl => PresetArchetypeBase {
            profile: "Data Engineering & Machine Learning Governance",
            guardians: vec![
                guardian(
                    "PII Redaction, Dataset Provenance & Model Artifact Integrity",
                    "STRICT",
                ),
                guardian(
                    "Compute Budgets, Reproducible Offline Evals & Schema Drift",
                    "HIGH",
                ),
            ],
            axioms: vec![
                axiom(
                    "AX-001",
                    "Pin deterministic dataset and model artifact digests and strictly forbid PII, raw credentials, or secret leakage across training and inference boundaries.",
                    0.98,
                ),
                axiom(
                    "AX-002",
                    "Require reproducible offline evaluation benchmarks and explicit input/output schema validation before promoting pipeline or model changes.",
                    0.94,
                ),
                axiom(
                    "AX-003",
                    "Enforce bounded compute, memory, and egress limits with idempotent checkpoints across all data processing and inference workflows.",
                    0.93,
                ),
            ],
        },
        ConstitutionPreset::Minimal => PresetArchetypeBase {
            profile: "Minimal Repository Governance",
            guardians: Vec::new(),
            axioms: Vec::new(),
        },
    }
}

/// Construct an orthogonal `(template, preset)` [`Constitution`] (`ADR-0024` §1).
///
/// - Every explicit preset emits `version: "3.3"`, `preset: Some(preset)`, `scip_sensitivity: None`,
///   and empty personal ZPD lists (`mastery: []`, `active_growth: []`).
/// - For non-minimal presets, `template` uniformly modulates axiom posture, review horizons,
///   guardian severities, and (for `Strict`) appends `AX-004`.
/// - For `Minimal`, both `axioms` and `guardian_watch` remain strictly empty across all templates
///   (including `Strict`) so operators supply their own domain invariants.
pub fn build_constitution_from_template_and_preset(
    template: PolicyTemplateKind,
    preset: ConstitutionPreset,
    project_id: Option<String>,
) -> Constitution {
    let normalized_project_id = project_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut base = preset_archetype_base(preset);

    if preset != ConstitutionPreset::Minimal {
        match template {
            PolicyTemplateKind::Balanced => {}
            PolicyTemplateKind::Startup => {
                for gw in &mut base.guardians {
                    if gw.sensitivity == "HIGH" {
                        gw.sensitivity = "MODERATE".to_string();
                    }
                }
                for ax in &mut base.axioms {
                    ax.review_horizon_days = 90;
                    if ax.id != "AX-001" {
                        ax.reversibility = Reversibility::TwoWayDoor;
                        ax.weight = 0.84;
                    }
                }
            }
            PolicyTemplateKind::Strict => {
                for gw in &mut base.guardians {
                    gw.sensitivity = "STRICT".to_string();
                }
                for ax in &mut base.axioms {
                    ax.reversibility = Reversibility::OneWayDoor;
                    ax.review_horizon_days = 90;
                    ax.weight = ((ax.weight * 100.0).round() + 1.0).min(99.0) / 100.0;
                }
                base.axioms.push(ConstitutionAxiom {
                    id: "AX-004".to_string(),
                    statement: "High-risk one-way-door mutations require multi-maintainer quorum approval and strict local egress isolation.".to_string(),
                    reversibility: Reversibility::OneWayDoor,
                    weight: 0.97,
                    review_horizon_days: 90,
                });
            }
        }
    }

    Constitution {
        version: "3.3".to_string(),
        project_id: normalized_project_id,
        preset: Some(preset),
        scip_sensitivity: None,
        identity: IdentityProfile {
            profile: base.profile.to_string(),
            primary_language: "en".to_string(),
            preserve_english_terms: true,
        },
        expertise_map: ExpertiseMap {
            mastery: Vec::new(),
            active_growth: Vec::new(),
            guardian_watch: base.guardians,
        },
        axioms: base.axioms,
    }
}

/// Reconcile operational [`PolicyControls`] for an orthogonal `(template, preset)` pair (`ADR-0024` §3.2).
///
/// - `Some(ConstitutionPreset::Minimal)` clears `required_axiom_ids` across all three templates
///   while preserving all operational strictness bounds (`quorum`, `egress_mode`, `tier2a`, etc.).
/// - `None` or any non-minimal domain preset preserves [`PolicyControls::from_template`] defaults.
/// - `rule_severities` and `protected_paths_tier1` remain empty across all `15` combinations.
pub fn policy_controls_from_template_and_preset(
    template: PolicyTemplateKind,
    preset: Option<ConstitutionPreset>,
) -> PolicyControls {
    let mut controls = PolicyControls::from_template(template);
    if preset == Some(ConstitutionPreset::Minimal) {
        controls.required_axiom_ids.clear();
    }
    controls
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_ratchet::controls::{check_required_axioms, merge_policy_ratchet};

    const ALL_TEMPLATES: [PolicyTemplateKind; 3] = [
        PolicyTemplateKind::Startup,
        PolicyTemplateKind::Balanced,
        PolicyTemplateKind::Strict,
    ];

    #[test]
    fn preset_kebab_case_parse_and_reject_invalid_values() {
        for preset in ConstitutionPreset::ALL {
            let s = preset.as_str();
            assert_eq!(ConstitutionPreset::parse_str(s), Ok(preset));
            assert_eq!(s.parse::<ConstitutionPreset>(), Ok(preset));
            assert_eq!(preset.to_string(), s);
            assert!(!preset.description().is_empty());

            let json = serde_json::to_string(&preset).expect("serialize json");
            assert_eq!(json, format!("\"{s}\""));
            let back: ConstitutionPreset = serde_json::from_str(&json).expect("deserialize json");
            assert_eq!(back, preset);
        }

        for bad in [
            "",
            " ",
            "Web-Saas",
            "web_saas",
            " web-saas ",
            "systems_security",
            "unknown",
            "default",
        ] {
            assert!(
                ConstitutionPreset::parse_str(bad).is_err(),
                "expected strict parse_str rejection for `{bad}`"
            );
        }
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn all_fifteen_template_preset_combinations_pass_required_axioms_and_roundtrips() {
        for template in ALL_TEMPLATES {
            for preset in ConstitutionPreset::ALL {
                let c = build_constitution_from_template_and_preset(
                    template,
                    preset,
                    Some("  acme/core  ".to_string()),
                );
                let controls = PolicyControls::from_template_and_preset(template, Some(preset));

                assert_eq!(c.version, "3.3");
                assert_eq!(c.preset, Some(preset));
                assert_eq!(c.project_id.as_deref(), Some("acme/core"));
                assert_eq!(c.scip_sensitivity, None);
                assert!(c.expertise_map.mastery.is_empty());
                assert!(c.expertise_map.active_growth.is_empty());
                assert!(controls.rule_severities.is_empty());
                assert!(controls.protected_paths_tier1.is_empty());

                if preset == ConstitutionPreset::Minimal {
                    assert!(c.axioms.is_empty());
                    assert!(c.expertise_map.guardian_watch.is_empty());
                    assert!(controls.required_axiom_ids.is_empty());
                } else {
                    match template {
                        PolicyTemplateKind::Balanced => {
                            assert_eq!(c.axioms.len(), 3);
                            assert!(c.axioms.iter().all(|a| {
                                a.reversibility == Reversibility::OneWayDoor
                                    && a.review_horizon_days == 180
                            }));
                        }
                        PolicyTemplateKind::Startup => {
                            assert_eq!(c.axioms.len(), 3);
                            assert_eq!(c.axioms[0].reversibility, Reversibility::OneWayDoor);
                            assert_eq!(c.axioms[1].reversibility, Reversibility::TwoWayDoor);
                            assert_eq!(c.axioms[2].reversibility, Reversibility::TwoWayDoor);
                            assert!(c.axioms.iter().all(|a| a.review_horizon_days == 90));
                            assert!(
                                !c.expertise_map
                                    .guardian_watch
                                    .iter()
                                    .any(|g| g.sensitivity == "HIGH"),
                                "startup must relax HIGH guardians to MODERATE for {preset}"
                            );
                        }
                        PolicyTemplateKind::Strict => {
                            assert_eq!(c.axioms.len(), 4);
                            assert_eq!(c.axioms[3].id, "AX-004");
                            assert!(c.axioms.iter().all(|a| {
                                a.reversibility == Reversibility::OneWayDoor
                                    && a.review_horizon_days == 90
                                    && a.weight <= 0.99
                            }));
                            assert!(
                                c.expertise_map
                                    .guardian_watch
                                    .iter()
                                    .all(|g| g.sensitivity == "STRICT")
                            );
                        }
                    }
                }

                let violations = check_required_axioms(&controls, &c);
                assert!(
                    violations.is_empty(),
                    "({template}, {preset}) failed check_required_axioms: {violations:?}"
                );

                // Round-trip through `to_yaml_string()`, `yaml_lite` (`from_yaml_str`), `serde_yaml`,
                // and `canonical_blake3()`.
                let yaml = c.to_yaml_string();
                assert!(yaml.contains(&format!("preset: \"{}\"\n", preset.as_str())));
                let from_lite =
                    Constitution::from_yaml_str(&yaml).expect("yaml_lite round-trip must succeed");
                assert_eq!(from_lite, c);
                assert_eq!(from_lite.canonical_blake3(), c.canonical_blake3());

                let from_serde_yaml: Constitution =
                    serde_yaml::from_str(&yaml).expect("serde_yaml round-trip must succeed");
                assert_eq!(from_serde_yaml, c);
                assert_eq!(from_serde_yaml.canonical_blake3(), c.canonical_blake3());

                // Unquoted canonical kebab-case preset scalar must also parse cleanly.
                let unquoted = yaml.replace(
                    &format!("preset: \"{}\"", preset.as_str()),
                    &format!("preset: {}", preset.as_str()),
                );
                let from_unquoted = Constitution::from_yaml_str(&unquoted)
                    .expect("unquoted canonical preset must parse");
                assert_eq!(from_unquoted.preset, Some(preset));
                assert_eq!(from_unquoted.canonical_blake3(), c.canonical_blake3());
            }
        }
    }

    #[test]
    fn ratchet_monotonicity_across_templates_and_presets() {
        // 1. Fixed preset P: Startup(P) <= Balanced(P) <= Strict(P).
        for preset in ConstitutionPreset::ALL {
            let s =
                PolicyControls::from_template_and_preset(PolicyTemplateKind::Startup, Some(preset));
            let b = PolicyControls::from_template_and_preset(
                PolicyTemplateKind::Balanced,
                Some(preset),
            );
            let t =
                PolicyControls::from_template_and_preset(PolicyTemplateKind::Strict, Some(preset));

            assert!(
                merge_policy_ratchet(&s, &b).is_ok(),
                "Startup({preset}) <= Balanced({preset})"
            );
            assert!(
                merge_policy_ratchet(&b, &t).is_ok(),
                "Balanced({preset}) <= Strict({preset})"
            );
            assert!(
                merge_policy_ratchet(&s, &t).is_ok(),
                "Startup({preset}) <= Strict({preset})"
            );

            assert!(
                merge_policy_ratchet(&b, &s).is_err(),
                "Balanced({preset}) -> Startup({preset}) must fail"
            );
            assert!(
                merge_policy_ratchet(&t, &b).is_err(),
                "Strict({preset}) -> Balanced({preset}) must fail"
            );
        }

        // 2. Fixed template T: Minimal(T) <= DomainPreset(T), and DomainPreset(T) -> Minimal(T) fails.
        for template in ALL_TEMPLATES {
            let min_c = PolicyControls::from_template_and_preset(
                template,
                Some(ConstitutionPreset::Minimal),
            );
            for domain in [
                ConstitutionPreset::WebSaas,
                ConstitutionPreset::SystemsSecurity,
                ConstitutionPreset::LibrarySdk,
                ConstitutionPreset::DataMl,
            ] {
                let dom_c = PolicyControls::from_template_and_preset(template, Some(domain));
                assert!(
                    merge_policy_ratchet(&min_c, &dom_c).is_ok(),
                    "Minimal({template}) <= {domain}({template})"
                );
                let err = merge_policy_ratchet(&dom_c, &min_c)
                    .expect_err("downgrading domain preset to minimal must fail closed");
                assert!(
                    err.iter().any(|m| m.contains("required_axiom_ids")),
                    "expected required_axiom_ids violation, got {err:?}"
                );
            }
        }
    }
}
