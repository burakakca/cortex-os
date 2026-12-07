//! Governance constitution templates (`Strict`, `Balanced`, `Startup`) and non-authoritative
//! `$CORTEX_HOME/profile.yaml` personal ZPD overlay (`ADR-0003`).

#![forbid(unsafe_code)]

use crate::exocortex::{
    ActiveGrowthEntry, Constitution, ConstitutionAxiom, GuardianWatchEntry, IdentityProfile,
    MasteryEntry,
};
use crate::fs_safe::verify_no_symlink_chain_full as verify_no_symlink_chain;
use crate::ipc_auth::current_euid;
use crate::policy_ratchet::controls::PolicyTemplateKind;
use crate::policy_ratchet::io::read_regular_utf8_nofollow_for_uid;
use crate::schema::Reversibility;
use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};

pub const MAX_PERSONAL_PROFILE_BYTES: usize = 32 * 1024;

/// Construct a [`Constitution`] from `Strict`, `Balanced`, or `Startup` governance templates.
pub fn build_constitution_from_template(
    kind: PolicyTemplateKind,
    project_id: Option<&str>,
) -> Constitution {
    let mut doc = Constitution::default_profile();
    doc.project_id = project_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    match kind {
        PolicyTemplateKind::Strict => {
            doc.identity.profile =
                "Strict Zero-Trust Enterprise & Regulated Systems Governance".to_string();
            doc.expertise_map.guardian_watch = vec![
                GuardianWatchEntry {
                    domain: "Multi-Tenant Data Privacy, Cryptographic Lifecycle & Compliance"
                        .to_string(),
                    sensitivity: "STRICT".to_string(),
                },
                GuardianWatchEntry {
                    domain:
                        "Inference Token Economics, Cloud Egress & Air-Gapped Local Isolation"
                            .to_string(),
                    sensitivity: "STRICT".to_string(),
                },
            ];
            for ax in &mut doc.axioms {
                ax.reversibility = Reversibility::OneWayDoor;
                ax.review_horizon_days = 90;
                ax.weight = (ax.weight + 0.01).min(0.99);
            }
            doc.axioms.push(ConstitutionAxiom {
                id: "AX-004".to_string(),
                statement: "High-risk one-way-door mutations require multi-maintainer quorum approval and strict local egress isolation.".to_string(),
                reversibility: Reversibility::OneWayDoor,
                weight: 0.97,
                review_horizon_days: 90,
            });
        }
        PolicyTemplateKind::Balanced => {}
        PolicyTemplateKind::Startup => {
            doc.identity.profile =
                "High-Velocity Startup Engineering with One-Way-Door Guardrails".to_string();
            doc.expertise_map.mastery = vec![MasteryEntry {
                domain: "Rapid Product Iteration, Full-Stack Delivery & Pragmatic Operations"
                    .to_string(),
                level: "SENIOR_PLUS".to_string(),
            }];
            doc.expertise_map.active_growth = vec![ActiveGrowthEntry {
                domain: "Distributed Fault Isolation & Security Boundaries".to_string(),
                target_level: "STAFF".to_string(),
            }];
            if let Some(gw) = doc.expertise_map.guardian_watch.get_mut(1) {
                gw.sensitivity = "MODERATE".to_string();
            }
            for ax in &mut doc.axioms {
                ax.review_horizon_days = 90;
                if ax.id != "AX-001" {
                    ax.reversibility = Reversibility::TwoWayDoor;
                    ax.weight = 0.84;
                }
            }
        }
    }
    doc
}

fn default_profile_version() -> String {
    "3.3".to_string()
}

/// Strictly pedagogical ZPD overlay allowed in `$CORTEX_HOME/profile.yaml` (`ADR-0003`).
/// Structurally excludes `guardian_watch` (`#[serde(deny_unknown_fields)]`) so a workstation-local
/// personal profile can NEVER weaken or override project compliance/security boundaries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalExpertiseOverlay {
    #[serde(default)]
    pub mastery: Vec<MasteryEntry>,
    #[serde(default)]
    pub active_growth: Vec<ActiveGrowthEntry>,
}

/// Developer-local ZPD & language overlay (`$CORTEX_HOME/profile.yaml` or `~/.cortex/profile.yaml`,
/// `<= 32 KiB`, `O_NOFOLLOW`, `ADR-0003`, `ADR-0024`). Rejects `guardian_watch`, `axioms`, `preset`,
/// `project_id`, `scip_sensitivity`, and any unknown/normative fields fail-closed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersonalProfile {
    #[serde(default = "default_profile_version")]
    pub version: String,
    #[serde(default)]
    pub identity: Option<IdentityProfile>,
    #[serde(default)]
    pub expertise_map: Option<PersonalExpertiseOverlay>,
}

impl PersonalProfile {
    pub fn from_yaml_str(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_PERSONAL_PROFILE_BYTES {
            return Err(format!(
                "personal profile.yaml exceeds {MAX_PERSONAL_PROFILE_BYTES} bytes limit"
            ));
        }
        serde_yaml::from_str(raw).map_err(|e| format!("invalid personal profile.yaml: {e}"))
    }

    pub fn load_from_path_nofollow(path: &Path) -> io::Result<Option<Self>> {
        Self::load_from_path_nofollow_for_uid(path, current_euid())
    }

    pub fn load_from_path_nofollow_for_uid(
        path: &Path,
        expected_uid: u32,
    ) -> io::Result<Option<Self>> {
        verify_no_symlink_chain(path)
            .map_err(|msg| io::Error::new(io::ErrorKind::PermissionDenied, msg))?;
        match read_regular_utf8_nofollow_for_uid(path, MAX_PERSONAL_PROFILE_BYTES, expected_uid) {
            Ok(raw) => Self::from_yaml_str(&raw)
                .map(Some)
                .map_err(|msg| io::Error::new(io::ErrorKind::InvalidData, msg)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Load `<cortex_home>/profile.yaml` with full ancestor symlink verification and `O_NOFOLLOW`.
    pub fn load_for_cortex_home_nofollow(cortex_home: &Path) -> io::Result<Option<Self>> {
        Self::load_from_path_nofollow(&cortex_home.join("profile.yaml"))
    }

    /// Resolve `$CORTEX_HOME/profile.yaml` first, falling back to `$HOME/.cortex/profile.yaml` (`ADR-0003`).
    pub fn load_default_home_nofollow() -> io::Result<Option<Self>> {
        if let Some(ch) = std::env::var_os("CORTEX_HOME").filter(|v| !v.is_empty()) {
            return Self::load_for_cortex_home_nofollow(Path::new(&ch));
        }
        let Some(home) = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
        else {
            return Ok(None);
        };
        Self::load_for_cortex_home_nofollow(&home.join(".cortex"))
    }
}

/// Overlay personal `identity`, `mastery`, and `active_growth` onto `repo_constitution` without
/// modifying repository `guardian_watch`, `axioms`, `preset`, `project_id`, `scip_sensitivity`,
/// or `version` (`ADR-0003`, `ADR-0024`).
pub fn merge_personal_profile_into_constitution(
    repo_constitution: &Constitution,
    personal: &PersonalProfile,
) -> Constitution {
    let mut out = repo_constitution.clone();
    if let Some(ref id) = personal.identity {
        out.identity = id.clone();
    }
    if let Some(ref exp) = personal.expertise_map {
        if !exp.mastery.is_empty() {
            out.expertise_map.mastery = exp.mastery.clone();
        }
        if !exp.active_growth.is_empty() {
            out.expertise_map.active_growth = exp.active_growth.clone();
        }
    }
    out
}
